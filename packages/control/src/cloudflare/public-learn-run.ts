import { appAccessSpec, appUsesAccess } from "./access.js";
import type { CfTokenStatus, CloudflareApi } from "./api.js";
import { cloudflareApiForInstance, isCfEnabled } from "./config.js";
import { domainForHost, listCfDomains } from "./domains.js";
import {
  ANALYTICS_LAG_MS,
  POLL_INTERVAL_MS,
  buildProposal,
  decideEnd,
  ipInRanges,
  normaliseIp,
  pollEnd,
  prefixOfPath,
  rangesToLock,
  refusalsOf,
  type LearnError,
  type LearnMode,
  type LearnSource,
  type Proposal,
  type Refusal,
  type Traffic,
} from "./public-learn.js";
import { MAX_IP_RANGES, parseStoredList, publicPathsAuditDetail } from "./public-paths.js";
import { routesChanged } from "./trigger.js";
import { getApp, updateApp, type App } from "../db/apps.js";
import { logAudit } from "../db/audit.js";
import { emitEvent } from "../db/events.js";
import { addNotice } from "../db/quarantine.js";
import {
  addTraffic,
  clearTraffic,
  deleteTrafficForIp,
  getLearning,
  listLearning,
  listTraffic,
  parseProposal,
  patchLearning,
  putLearning,
  type LearningRow,
  type TrafficKind,
} from "../db/public-learn.js";
import type { EventCode } from "../util/events.js";

/**
 * Learning mode for the IP list of public paths: lifecycle, collection (Cloudflare analytics, or the origin check as
 * fallback), the end of the period (proposal or automatic lock) and the refusal monitor after locking.
 * The rules of what goes into a proposal are pure and live in public-learn.ts.
 */

export interface Actor {
  userId: string;
  username: string;
}
export const SYSTEM: Actor = { userId: "system", username: "system" };

const DAY = 86_400_000;
const MAX_CHUNK_MS = DAY;
/** Give up waiting for analytics at the end of a period after this long and use what was collected. */
const FINISH_GRACE_MS = 6 * 3600_000;

// ── Where the data comes from ─────────────────────────────────────

function hostsOf(app: App): Array<{ host: string; zoneId: string }> {
  const domains = listCfDomains();
  const spec = appAccessSpec(app, domains, { emailDomains: [], allowedIdps: [] });
  if (!spec) return [];
  const out: Array<{ host: string; zoneId: string }> = [];
  for (const host of spec.destinations) {
    const d = domainForHost(host, domains);
    if (d) out.push({ host, zoneId: d.zoneId });
  }
  return out;
}

/** Can the stored token read Zone Analytics? Checked against the first managed zone; null when there is no token or zone. */
export async function analyticsRight(api: CloudflareApi | null = cloudflareApiForInstance()): Promise<CfTokenStatus | null> {
  const zone = listCfDomains()[0];
  if (!api || !zone) return null;
  try {
    return await api.checkAnalytics(zone.zoneId);
  } catch (err) {
    return { ok: false, message: err instanceof Error ? err.message : "Request failed." };
  }
}

export const ORIGIN_NOTE =
  "The token cannot read Zone Analytics, so Runway only sees callers that reach it through the tunnel (the origin check). " +
  "Requests that Cloudflare answers itself, and the answers the app gave, are not visible. Give the token Zone Analytics: Read for the real picture.";

// ── Lifecycle ─────────────────────────────────────────────────────

export type StartResult = { ok: true; row: LearningRow } | { ok: false; error: LearnError | "cf_off" | "no_access" | "no_paths" | "already" };

export async function startLearning(
  app: App,
  opts: { hours: number; mode: LearnMode; minRequests: number },
  actor: Actor,
  now: number = Date.now(),
  api: CloudflareApi | null = cloudflareApiForInstance()
): Promise<StartResult> {
  if (!isCfEnabled()) return { ok: false, error: "cf_off" };
  if (!appUsesAccess(app)) return { ok: false, error: "no_access" };
  if (parseStoredList(app.public_paths).length === 0) return { ok: false, error: "no_paths" };
  if (getLearning(app.id)?.state === "learning") return { ok: false, error: "already" };
  const right = await analyticsRight(api);
  const source: LearnSource = right?.ok && hostsOf(app).length > 0 ? "graphql" : "origin";
  const prev = getLearning(app.id);
  const row: LearningRow = {
    app_id: app.id,
    state: "learning",
    mode: opts.mode,
    min_requests: opts.minRequests,
    hours: opts.hours,
    started_at: new Date(now).toISOString(),
    ends_at: new Date(now + opts.hours * 3600_000).toISOString(),
    finished_at: null,
    source,
    polled_until: new Date(now).toISOString(),
    outcome: null,
    proposal: null,
    watch: prev?.watch ?? 0,
    watch_polled_until: prev?.watch_polled_until ?? null,
    last_error: null,
    unavailable: null,
  };
  clearTraffic(app.id, "learn_cf");
  clearTraffic(app.id, "learn_origin");
  putLearning(row);
  logAudit(actor.userId, actor.username, "public_learn_started", { detail: `app=${app.id} hours=${opts.hours} mode=${opts.mode} min_requests=${opts.minRequests} source=${source}` });
  emitEvent({ appId: app.id, code: "public_learn_started" }, now);
  return { ok: true, row };
}

export function stopLearning(app: App, actor: Actor): boolean {
  const row = getLearning(app.id);
  if (!row || row.state !== "learning") return false;
  patchLearning(app.id, { state: "idle", outcome: "stopped", finished_at: new Date().toISOString(), proposal: null });
  clearTraffic(app.id, "learn_cf");
  clearTraffic(app.id, "learn_origin");
  logAudit(actor.userId, actor.username, "public_learn_stopped", { detail: `app=${app.id}` });
  return true;
}

/** Throw a waiting proposal away without locking anything. */
export function dismissProposal(app: App, actor: Actor): boolean {
  const row = getLearning(app.id);
  if (!row || row.state !== "proposal") return false;
  patchLearning(app.id, { state: "idle", outcome: "dismissed", proposal: null });
  logAudit(actor.userId, actor.username, "public_learn_dismissed", { detail: `app=${app.id}` });
  return true;
}

function trafficKindOf(row: LearningRow): TrafficKind {
  return row.source === "graphql" ? "learn_cf" : "learn_origin";
}

/** Store the list, wake the reconciler, start watching. */
function applyRanges(app: App, ranges: string[], actor: Actor, outcome: string, now: number): App | undefined {
  const updated = updateApp(app.id, { public_ip_ranges: ranges.length ? JSON.stringify(ranges) : null });
  if (!updated) return undefined;
  logAudit(actor.userId, actor.username, "public_learn_locked", { detail: `${publicPathsAuditDetail(updated)} outcome=${outcome}`.slice(0, 500) });
  routesChanged();
  patchLearning(app.id, { state: "idle", outcome, finished_at: new Date(now).toISOString(), proposal: null, watch: 1, watch_polled_until: new Date(now).toISOString() });
  clearTraffic(app.id, "refused");
  emitEvent({ appId: app.id, code: "public_locked" }, now);
  addNotice(app.id, "public_locked", `The IP list of the public paths was locked (${ranges.length} ${ranges.length === 1 ? "entry" : "entries"}). Callers outside it are refused and shown on the app page.`);
  return updated;
}

export type LockResult = { ok: true; ranges: string[] } | { ok: false; error: "no_proposal" | "bad_ranges" | "not_in_proposal" | "too_many" };

/** Lock a waiting proposal: all of it, or only the chosen entries. The existing list is kept. */
export function lockProposal(app: App, chosen: string[] | undefined, actor: Actor, now: number = Date.now()): LockResult {
  const row = getLearning(app.id);
  const p = row?.state === "proposal" ? parseProposal(row) : null;
  if (!p) return { ok: false, error: "no_proposal" };
  const r = rangesToLock(p, parseStoredList(app.public_ip_ranges), chosen ?? p.items.map((i) => i.range));
  if (!r.ok) return r;
  if (!applyRanges(app, r.ranges, actor, "locked_manual", now)) return { ok: false, error: "no_proposal" };
  return { ok: true, ranges: r.ranges };
}

function finishLearning(app: App, row: LearningRow, now: number): void {
  const existing = parseStoredList(app.public_ip_ranges);
  const p = buildProposal(listTraffic(app.id, trafficKindOf(row)), existing);
  const decision = decideEnd(row.mode, p, row.min_requests);
  const at = new Date(now).toISOString();
  const summary = `app=${app.id} addresses=${p.items.reduce((n, i) => n + i.addresses.length, 0)} requests=${p.requests} entries=${p.items.length} decision=${decision}`;
  if (decision === "lock") {
    logAudit(SYSTEM.userId, SYSTEM.username, "public_learn_ended", { detail: summary });
    applyRanges(app, p.ranges, SYSTEM, "locked_auto", now);
  } else if (decision === "proposal") {
    patchLearning(app.id, { state: "proposal", outcome: "proposal", finished_at: at, proposal: JSON.stringify(p) });
    logAudit(SYSTEM.userId, SYSTEM.username, "public_learn_ended", { detail: summary });
    emitEvent({ appId: app.id, code: "public_learn_proposal" }, now);
    addNotice(app.id, "public_learn", `Learning ended: a list of ${p.items.length} ${p.items.length === 1 ? "entry" : "entries"} is proposed for the public paths. An administrator has to approve it on this page.`);
  } else if (decision === "nothing") {
    patchLearning(app.id, { state: "idle", outcome: "nothing", finished_at: at, proposal: null });
    logAudit(SYSTEM.userId, SYSTEM.username, "public_learn_ended", { detail: summary });
    emitEvent({ appId: app.id, code: "public_learn_no_result" }, now);
    addNotice(app.id, "public_learn", "Learning ended and nobody called the public paths, so there is nothing to propose. Nothing was changed.");
  } else {
    // insufficient / too_many: keep the proposal for a manual decision, never lock by itself.
    patchLearning(app.id, { state: "proposal", outcome: decision, finished_at: at, proposal: JSON.stringify(p) });
    logAudit(SYSTEM.userId, SYSTEM.username, "public_learn_ended", { detail: summary });
    emitEvent({ appId: app.id, code: "public_learn_no_result" }, now);
    addNotice(
      app.id,
      "public_learn",
      decision === "insufficient"
        ? `Learning ended with ${p.requests} request(s), fewer than the ${row.min_requests} needed to lock automatically. The proposal waits for an administrator.`
        : `Learning ended but the list would exceed ${MAX_IP_RANGES} entries, so it was not locked automatically. An administrator can pick entries.`
    );
  }
}

// ── Polling Cloudflare ────────────────────────────────────────────

async function fetchWindow(api: CloudflareApi, app: App, from: Date, to: Date, only: (t: Traffic) => Traffic | null, missing: Set<string>): Promise<Traffic[]> {
  const prefixes = parseStoredList(app.public_paths);
  const out: Traffic[] = [];
  for (const { host, zoneId } of hostsOf(app)) {
    for (const prefix of prefixes) {
      const answer = await api.pathTraffic({ zoneId, host, prefix, since: from, until: to });
      for (const m of answer.unavailable) missing.add(m);
      for (const r of answer.rows) {
        const path = prefixOfPath(r.path, prefixes);
        const ip = normaliseIp(r.ip);
        if (!path || !ip || r.count <= 0) continue;
        const t = only({
          path,
          ip,
          count: r.count,
          first: from.toISOString(),
          last: to.toISOString(),
          asn: r.asn,
          asnName: r.asnName,
          country: r.country,
          statuses: r.status ? { [String(r.status)]: r.count } : {},
        });
        if (t) out.push(t);
      }
    }
  }
  return out;
}

/** After locking: what the edge stopped (not on the list) and what the app itself answered 403 to an address on the list. */
function refusedOnly(ranges: string[]): (t: Traffic) => Traffic | null {
  return (t) => {
    if (ranges.length > 0 && !ipInRanges(t.ip, ranges)) return t;
    const n = t.statuses["403"] ?? 0;
    return n > 0 ? { ...t, count: n, statuses: { "403": n } } : null;
  };
}

/** Poll [cursor, target) in chunks; returns the new cursor and the error that stopped it, if any. */
async function pollRange(api: CloudflareApi, app: App, cursorMs: number, targetMs: number, kind: TrafficKind, only: (t: Traffic) => Traffic | null): Promise<{ cursor: number; error: string | null }> {
  const missing = new Set<string>();
  try {
    return await pollChunks(api, app, cursorMs, targetMs, kind, only, missing);
  } finally {
    rememberMissing(app.id, missing);
  }
}

async function pollChunks(api: CloudflareApi, app: App, cursorMs: number, targetMs: number, kind: TrafficKind, only: (t: Traffic) => Traffic | null, missing: Set<string>): Promise<{ cursor: number; error: string | null }> {
  let cursor = cursorMs;
  while (cursor < targetMs) {
    const end = Math.min(targetMs, cursor + MAX_CHUNK_MS);
    try {
      addTraffic(app.id, kind, await fetchWindow(api, app, new Date(cursor), new Date(end), only, missing));
    } catch (err) {
      return { cursor, error: (err instanceof Error ? err.message : "Request failed.").slice(0, 300) };
    }
    cursor = end;
  }
  return { cursor, error: null };
}

/** Keep the union of the dimensions the plan has refused, for the source note. */
function rememberMissing(appId: string, missing: Set<string>): void {
  if (missing.size === 0) return;
  const row = getLearning(appId);
  if (!row) return;
  const all = new Set([...parseStoredList(row.unavailable), ...missing]);
  patchLearning(appId, { unavailable: JSON.stringify([...all].sort()) });
}

/** What the plan does not give, in words (for the UI and the API). */
export function planNote(unavailable: string[]): string | null {
  const has = (n: string) => unavailable.includes(n);
  const lost: string[] = [];
  if (has("clientAsn")) lost.push("AS number not available on this Cloudflare plan (so no network name either)");
  else if (has("clientASNDescription")) lost.push("network name not available on this Cloudflare plan");
  if (has("clientCountryName")) lost.push("country not available on this Cloudflare plan");
  if (has("edgeResponseStatus")) lost.push("answer codes not available on this Cloudflare plan (every address is treated as a caller)");
  return lost.length ? `${lost.join("; ")}.` : null;
}

const ms = (iso: string | null): number => {
  const n = iso ? Date.parse(iso) : NaN;
  return Number.isFinite(n) ? n : 0;
};

/** One look at every app that is learning or being watched. Never throws. */
export async function publicLearnTick(now: number = Date.now(), api: CloudflareApi | null = cloudflareApiForInstance()): Promise<void> {
  if (!isCfEnabled()) return;
  for (const row of listLearning()) {
    try {
      await tickOne(row, now, api);
    } catch (err) {
      console.error("public-learn tick failed:", (err as Error).message);
    }
  }
}

async function tickOne(row: LearningRow, now: number, api: CloudflareApi | null): Promise<void> {
  const app = getApp(row.app_id);
  if (!app || app.deleted_at) {
    if (row.state === "learning") patchLearning(row.app_id, { state: "idle", outcome: "stopped", last_error: "app gone" });
    return;
  }
  if (row.state === "learning") {
    if (parseStoredList(app.public_paths).length === 0 || !appUsesAccess(app)) {
      patchLearning(app.id, { state: "idle", outcome: "stopped", finished_at: new Date(now).toISOString(), last_error: "The public paths were removed or Access was switched off." });
      clearTraffic(app.id, "learn_cf");
      clearTraffic(app.id, "learn_origin");
      logAudit(SYSTEM.userId, SYSTEM.username, "public_learn_stopped", { detail: `app=${app.id} paths removed or Access off` });
      return;
    }
    const endsAt = ms(row.ends_at);
    let cur = row;
    if (row.source === "graphql" && api) {
      const cursor = ms(row.polled_until) || ms(row.started_at);
      const target = pollEnd(now, endsAt);
      const finishing = now >= endsAt + ANALYTICS_LAG_MS && cursor < endsAt;
      if (target > cursor && (target - cursor >= POLL_INTERVAL_MS || finishing)) {
        const r = await pollRange(api, app, cursor, target, "learn_cf", (t) => t);
        patchLearning(app.id, { polled_until: new Date(r.cursor).toISOString(), last_error: r.error });
        cur = getLearning(app.id) ?? row;
      }
    }
    if (now >= endsAt) {
      const caughtUp = cur.source !== "graphql" || ms(cur.polled_until) >= endsAt;
      if (caughtUp || now >= endsAt + FINISH_GRACE_MS) finishLearning(app, cur, now);
    }
    return;
  }
  if (row.watch && api) await watchRefusals(app, row, now, api);
}

async function watchRefusals(app: App, row: LearningRow, now: number, api: CloudflareApi): Promise<void> {
  const ranges = parseStoredList(app.public_ip_ranges);
  if (ranges.length === 0 || parseStoredList(app.public_paths).length === 0 || !appUsesAccess(app)) return;
  const cursor = ms(row.watch_polled_until) || now - POLL_INTERVAL_MS;
  const target = pollEnd(now);
  if (target - cursor < POLL_INTERVAL_MS) return;
  const before = refusalsOf(listTraffic(app.id, "refused"), ranges).filter((r) => r.by === "edge").length;
  const r = await pollRange(api, app, Math.max(cursor, now - 7 * DAY), target, "refused", refusedOnly(ranges));
  patchLearning(app.id, { watch_polled_until: new Date(r.cursor).toISOString(), last_error: r.error });
  const after = refusalsOf(listTraffic(app.id, "refused"), ranges).filter((x) => x.by === "edge");
  if (after.length > before && emitEvent({ appId: app.id, code: "public_refused" as EventCode, dedupeKey: "public_refused", dedupeDays: 1 }, now) !== null) {
    logAudit(SYSTEM.userId, SYSTEM.username, "public_refused", { detail: `app=${app.id} addresses=${after.length}` });
    addNotice(app.id, "public_refused", `${after.length} address${after.length === 1 ? " was" : "es were"} refused on the public paths. Check the list on this page; a legitimate caller can be added with one click.`, 1);
  }
}

// ── Origin fallback: called by the forwardAuth check for a public-path request ──

/** Record one request seen at the origin while learning with the fallback source. Never throws. */
export function recordOriginHit(app: App, uri: string | undefined, ip: string | null, country: string | null, now: number = Date.now()): void {
  try {
    const row = getLearning(app.id);
    if (!row || row.state !== "learning" || row.source !== "origin" || !ip) return;
    const addr = normaliseIp(ip);
    const path = prefixOfPath(uri ?? "", parseStoredList(app.public_paths));
    if (!addr || !path) return;
    const at = new Date(now).toISOString();
    addTraffic(app.id, "learn_origin", [{ path, ip: addr, count: 1, first: at, last: at, asn: null, asnName: null, country: country && /^[A-Za-z]{2}$/.test(country) ? country.toUpperCase() : null, statuses: {} }]);
  } catch {
    /* a recording must never break the check */
  }
}

// ── Refusals: add an address ──────────────────────────────────────

export type AddResult = { ok: true; ranges: string[] } | { ok: false; error: "unknown_address" | "too_many" | "no_list" };

/** "Add this address": only an address that was really refused, appended to the existing list. */
export function addRefusedAddress(app: App, ipRaw: string, actor: Actor): AddResult {
  const ip = normaliseIp(ipRaw);
  const existing = parseStoredList(app.public_ip_ranges);
  if (existing.length === 0) return { ok: false, error: "no_list" };
  const seen = ip ? refusalsOf(listTraffic(app.id, "refused"), existing).find((r) => r.ip === ip && r.by === "edge") : undefined;
  if (!ip || !seen) return { ok: false, error: "unknown_address" };
  const ranges = [...new Set([...existing, ip])].sort();
  if (ranges.length > MAX_IP_RANGES) return { ok: false, error: "too_many" };
  const updated = updateApp(app.id, { public_ip_ranges: JSON.stringify(ranges) });
  if (!updated) return { ok: false, error: "unknown_address" };
  deleteTrafficForIp(app.id, "refused", ip);
  logAudit(actor.userId, actor.username, "public_ip_added", { detail: `${publicPathsAuditDetail(updated)} added=${ip}`.slice(0, 500) });
  routesChanged();
  return { ok: true, ranges };
}

// ── What the pages and the API show ───────────────────────────────

export interface LearningView {
  state: "off" | "learning" | "proposal";
  mode: LearnMode;
  min_requests: number;
  hours: number | null;
  started_at: string | null;
  ends_at: string | null;
  finished_at: string | null;
  outcome: string | null;
  source: LearnSource | null;
  source_note: string | null;
  last_error: string | null;
  /** While learning: what the proposal would be right now. When ended: the frozen proposal. */
  proposal: Proposal | null;
  watching: boolean;
  refusals: Refusal[];
}

export function learningView(app: App): LearningView {
  const row = getLearning(app.id);
  const ranges = parseStoredList(app.public_ip_ranges);
  const state = row?.state === "learning" || row?.state === "proposal" ? row.state : "off";
  const proposal = row?.state === "learning" ? buildProposal(listTraffic(app.id, trafficKindOf(row)), ranges) : parseProposal(row);
  const watching = !!row?.watch && ranges.length > 0;
  return {
    state,
    mode: row?.mode ?? "proposal",
    min_requests: row?.min_requests ?? 20,
    hours: row?.hours ?? null,
    started_at: row?.started_at ?? null,
    ends_at: row?.ends_at ?? null,
    finished_at: row?.finished_at ?? null,
    outcome: row?.outcome ?? null,
    source: row?.source ?? null,
    source_note: row?.source === "origin" ? ORIGIN_NOTE : planNote(parseStoredList(row?.unavailable)),
    last_error: row?.last_error ?? null,
    proposal,
    watching,
    refusals: watching ? refusalsOf(listTraffic(app.id, "refused"), ranges).sort((a, b) => b.count - a.count).slice(0, 100) : [],
  };
}

/** Apps for the dashboard banner: a proposal waits, or addresses were refused after locking. */
export function bannerItems(): Array<{ appId: string; kind: "proposal" | "refused"; count: number }> {
  const out: Array<{ appId: string; kind: "proposal" | "refused"; count: number }> = [];
  for (const row of listLearning()) {
    const app = getApp(row.app_id);
    if (!app || app.deleted_at) continue;
    if (row.state === "proposal") out.push({ appId: app.id, kind: "proposal", count: parseProposal(row)?.items.length ?? 0 });
    else if (row.watch) {
      const n = refusalsOf(listTraffic(app.id, "refused"), parseStoredList(app.public_ip_ranges)).filter((r) => r.by === "edge").length;
      if (n > 0) out.push({ appId: app.id, kind: "refused", count: n });
    }
  }
  return out;
}

let timer: NodeJS.Timeout | null = null;
let busy = false;
/** One look a minute; polling itself only happens hourly per app. PUBLIC_LEARN_INTERVAL_MS=0 turns it off. */
export function startPublicLearnMonitor(): void {
  const raw = process.env.PUBLIC_LEARN_INTERVAL_MS;
  const every = raw === undefined || raw.trim() === "" ? 60_000 : Number(raw);
  if (!Number.isFinite(every) || every <= 0 || timer) return;
  timer = setInterval(() => {
    if (busy) return;
    busy = true;
    void publicLearnTick().finally(() => {
      busy = false;
    });
  }, every);
  timer.unref();
}
