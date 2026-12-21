import { BlockList, isIP } from "node:net";
import { ipv6Groups } from "../util/ipv6.js";
import { MAX_IP_RANGES } from "./public-paths.js";

/**
 * Learning mode for the IP list of public paths: watch for a while who calls those paths, then propose (or set)
 * the list. Everything here is pure: no database, no network, no clock except the one that is passed in.
 */

export const LEARN_DEFAULT_HOURS = 24;
export const LEARN_MIN_HOURS = 1;
export const LEARN_MAX_HOURS = 14 * 24;
export const LEARN_DEFAULT_MIN_REQUESTS = 20;
export const LEARN_MAX_MIN_REQUESTS = 1_000_000;
/** A block (/24, /48) only replaces single addresses when at least this many different addresses sit in it. */
export const MIN_BLOCK_ADDRESSES = 3;
/** Most distinct addresses kept per app and phase; a scan of the whole internet must not fill the database. */
export const MAX_TRAFFIC_ROWS = 2000;
/** Cloudflare's analytics lag a little behind; never ask for the last minutes. */
export const ANALYTICS_LAG_MS = 5 * 60_000;
export const POLL_INTERVAL_MS = 60 * 60_000;

export type LearnMode = "proposal" | "auto";
export type LearnSource = "graphql" | "origin";

export type LearnError = "hours" | "min_requests" | "mode";
export const LEARN_MESSAGES: Record<LearnError | "cf_off" | "no_access" | "no_paths" | "already" | "not_learning" | "no_proposal" | "bad_ranges" | "not_in_proposal" | "too_many" | "no_analytics", string> = {
  hours: `The learning period is between ${LEARN_MIN_HOURS} hour and ${LEARN_MAX_HOURS / 24} days (${LEARN_MAX_HOURS} hours).`,
  min_requests: "The minimum number of requests must be a whole number of at least 1.",
  mode: 'The mode is "proposal" (an administrator approves) or "auto" (lock automatically).',
  cf_off: "Cloudflare is not switched on for this Runway.",
  no_access: "This app does not use Cloudflare Access (it is public), so there is no list to learn.",
  no_paths: "Set at least one public path first: learning watches those paths.",
  already: "Learning is already running for this app.",
  not_learning: "Learning is not running for this app.",
  no_proposal: "There is no proposal to lock.",
  bad_ranges: "ranges must be a list of addresses or CIDR ranges from the proposal.",
  not_in_proposal: "Only entries from the proposal can be locked here. Use the public paths setting for anything else.",
  too_many: `The proposal would exceed ${MAX_IP_RANGES} entries. Select fewer.`,
  no_analytics: "The Cloudflare token cannot read Zone Analytics.",
};

/** Hours from user input (a number or a numeric string); empty means the default. Pure. */
export function checkLearnHours(input: unknown): { ok: true; hours: number } | { ok: false; error: "hours" } {
  if (input === undefined || input === null || input === "") return { ok: true, hours: LEARN_DEFAULT_HOURS };
  const n = typeof input === "string" && /^\d+$/.test(input.trim()) ? Number(input) : input;
  if (typeof n !== "number" || !Number.isInteger(n) || n < LEARN_MIN_HOURS || n > LEARN_MAX_HOURS) return { ok: false, error: "hours" };
  return { ok: true, hours: n };
}

export function checkMinRequests(input: unknown): { ok: true; min: number } | { ok: false; error: "min_requests" } {
  if (input === undefined || input === null || input === "") return { ok: true, min: LEARN_DEFAULT_MIN_REQUESTS };
  const n = typeof input === "string" && /^\d+$/.test(input.trim()) ? Number(input) : input;
  if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > LEARN_MAX_MIN_REQUESTS) return { ok: false, error: "min_requests" };
  return { ok: true, min: n };
}

export function checkMode(input: unknown): { ok: true; mode: LearnMode } | { ok: false; error: "mode" } {
  if (input === undefined || input === null || input === "") return { ok: true, mode: "proposal" };
  return input === "proposal" || input === "auto" ? { ok: true, mode: input } : { ok: false, error: "mode" };
}

// ── Addresses ─────────────────────────────────────────────────────

/** Canonical text of an address (lower case, IPv4-mapped IPv6 as IPv4), or null when it is not one. Pure. */
export function normaliseIp(raw: string): string | null {
  const s = raw.trim().toLowerCase();
  const v = isIP(s);
  if (v === 4) return s;
  if (v !== 6) return null;
  const g = ipv6Groups(s);
  if (!g) return null;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return `${g[6]! >> 8}.${g[6]! & 255}.${g[7]! >> 8}.${g[7]! & 255}`;
  return s.includes("%") ? s.slice(0, s.indexOf("%")) : s;
}

/** Is the address inside one of the ranges (addresses or CIDR)? An unreadable entry matches nothing. Pure. */
export function ipInRanges(ip: string, ranges: string[]): boolean {
  const addr = normaliseIp(ip);
  if (!addr || ranges.length === 0) return false;
  const family = isIP(addr) === 4 ? "ipv4" : "ipv6";
  const list = new BlockList();
  for (const r of ranges) {
    try {
      const [a = "", len] = r.split("/");
      const n = normaliseIp(a);
      if (!n) continue;
      const fam = isIP(n) === 4 ? "ipv4" : "ipv6";
      if (len === undefined) list.addAddress(n, fam);
      else list.addSubnet(n, Number(len), fam);
    } catch {
      /* skip an entry that is not usable */
    }
  }
  return list.check(addr, family);
}

/** The block an address is grouped into: /24 for IPv4, /48 for IPv6. Pure. */
export function blockOf(ip: string): string | null {
  const addr = normaliseIp(ip);
  if (!addr) return null;
  if (isIP(addr) === 4) {
    const [a, b, c] = addr.split(".");
    return `${a}.${b}.${c}.0/24`;
  }
  const g = ipv6Groups(addr);
  return g ? `${g[0]!.toString(16)}:${g[1]!.toString(16)}:${g[2]!.toString(16)}::/48` : null;
}

// ── Paths ─────────────────────────────────────────────────────────

/** The public prefix a request path belongs to (the longest one), or null. Segment-wise, like isPublicPath. Pure. */
export function prefixOfPath(path: string, prefixes: string[]): string | null {
  const p = path.split(/[?#]/, 1)[0] ?? "";
  let best: string | null = null;
  for (const x of prefixes) if ((p === x || p.startsWith(`${x}/`)) && (!best || x.length > best.length)) best = x;
  return best;
}

// ── Collected traffic ─────────────────────────────────────────────

export interface Traffic {
  /** The public prefix the request fell under. */
  path: string;
  ip: string;
  count: number;
  /** ISO times. */
  first: string;
  last: string;
  asn: number | null;
  asnName: string | null;
  country: string | null;
  /** Status code -> count. Empty for traffic seen at the origin (no response yet there). */
  statuses: Record<string, number>;
}

export interface IpSummary {
  ip: string;
  count: number;
  first: string;
  last: string;
  asn: number | null;
  asnName: string | null;
  country: string | null;
  statuses: Record<string, number>;
  paths: string[];
}

/** Collapse rows per (path, address) to one summary per address. Pure. */
export function summariseByIp(rows: Traffic[]): IpSummary[] {
  const by = new Map<string, IpSummary>();
  for (const r of rows) {
    const ip = normaliseIp(r.ip);
    if (!ip) continue;
    let s = by.get(ip);
    if (!s) {
      s = { ip, count: 0, first: r.first, last: r.last, asn: r.asn, asnName: r.asnName, country: r.country, statuses: {}, paths: [] };
      by.set(ip, s);
    }
    s.count += r.count;
    if (r.first < s.first) s.first = r.first;
    if (r.last > s.last) s.last = r.last;
    s.asn ??= r.asn;
    s.asnName ??= r.asnName;
    s.country ??= r.country;
    for (const [k, n] of Object.entries(r.statuses)) s.statuses[k] = (s.statuses[k] ?? 0) + n;
    if (!s.paths.includes(r.path)) s.paths.push(r.path);
  }
  return [...by.values()].sort((a, b) => b.count - a.count || a.ip.localeCompare(b.ip));
}

/** Did this address ever get a real answer (2xx/3xx)? Without status information (origin source) it counts. Pure. */
export function everSucceeded(s: Pick<IpSummary, "statuses">): boolean {
  const keys = Object.keys(s.statuses);
  if (keys.length === 0) return true;
  return keys.some((k) => {
    const n = Number(k);
    return n >= 200 && n < 400;
  });
}

// ── The proposal ──────────────────────────────────────────────────

export interface ProposalItem {
  /** An address or a CIDR block, as it would be stored. */
  range: string;
  /** The distinct addresses behind it. */
  addresses: string[];
  requests: number;
  /** "Microsoft Azure (AS8075)" style labels, distinct. */
  asns: string[];
  countries: string[];
  paths: string[];
  first: string;
  last: string;
  /** Status code -> count over all addresses of the entry. */
  statuses: Record<string, number>;
}

export interface Proposal {
  items: ProposalItem[];
  /** Existing list + proposed entries, sorted: what would be stored. */
  ranges: string[];
  /** Requests of the addresses in the proposal. */
  requests: number;
  /** Addresses seen but left out: only errors came back, so they look like probes. */
  skippedAddresses: string[];
  /** The list would be longer than Runway allows. */
  tooMany: boolean;
  /** Addresses already covered by the existing list. */
  alreadyCovered: number;
}

export function asnLabel(asn: number | null, name: string | null): string | null {
  if (asn === null && !name) return null;
  return name ? (asn !== null ? `${name} (AS${asn})` : name) : `AS${asn}`;
}

/**
 * Turn what was seen into a proposal. Exact addresses by default; a /24 (IPv4) or /48 (IPv6) when at least
 * MIN_BLOCK_ADDRESSES different addresses sit in it, never anything broader. Addresses that only ever got
 * errors back are left out (probes, not callers). The existing list is kept. Pure.
 */
export function buildProposal(rows: Traffic[], existing: string[]): Proposal {
  const all = summariseByIp(rows);
  const fresh = all.filter((s) => !ipInRanges(s.ip, existing));
  const alreadyCovered = all.length - fresh.length;
  const used = fresh.filter(everSucceeded);
  const skippedAddresses = fresh.filter((s) => !everSucceeded(s)).map((s) => s.ip);

  const groups = new Map<string, IpSummary[]>();
  for (const s of used) {
    const b = blockOf(s.ip) ?? s.ip;
    groups.set(b, [...(groups.get(b) ?? []), s]);
  }
  const items: ProposalItem[] = [];
  for (const [block, members] of groups) {
    const parts = members.length >= MIN_BLOCK_ADDRESSES ? [{ range: block, members }] : members.map((m) => ({ range: m.ip, members: [m] }));
    for (const { range, members: ms } of parts) {
      const statuses: Record<string, number> = {};
      for (const m of ms) for (const [k, n] of Object.entries(m.statuses)) statuses[k] = (statuses[k] ?? 0) + n;
      items.push({
        range,
        addresses: ms.map((m) => m.ip).sort(),
        requests: ms.reduce((n, m) => n + m.count, 0),
        asns: [...new Set(ms.map((m) => asnLabel(m.asn, m.asnName)).filter((x): x is string => !!x))].sort(),
        countries: [...new Set(ms.map((m) => m.country).filter((x): x is string => !!x))].sort(),
        paths: [...new Set(ms.flatMap((m) => m.paths))].sort(),
        first: ms.map((m) => m.first).sort()[0]!,
        last: ms.map((m) => m.last).sort().at(-1)!,
        statuses,
      });
    }
  }
  items.sort((a, b) => b.requests - a.requests || a.range.localeCompare(b.range));
  const ranges = [...new Set([...existing, ...items.map((i) => i.range)])].sort();
  return {
    items,
    ranges,
    requests: items.reduce((n, i) => n + i.requests, 0),
    skippedAddresses,
    tooMany: ranges.length > MAX_IP_RANGES,
    alreadyCovered,
  };
}

/** What happens when the learning period ends. Pure. */
export type EndDecision = "lock" | "proposal" | "insufficient" | "too_many" | "nothing";
export function decideEnd(mode: LearnMode, p: Proposal, minRequests: number): EndDecision {
  if (p.items.length === 0) return "nothing";
  if (p.tooMany) return "too_many";
  if (mode !== "auto") return "proposal";
  return p.requests >= minRequests ? "lock" : "insufficient";
}

/** The ranges that may be locked from a proposal: all of it, or a chosen subset of its entries. Pure. */
export function rangesToLock(p: Proposal, existing: string[], chosen?: string[]): { ok: true; ranges: string[] } | { ok: false; error: "bad_ranges" | "not_in_proposal" | "too_many" } {
  if (chosen === undefined) return p.tooMany ? { ok: false, error: "too_many" } : { ok: true, ranges: p.ranges };
  if (!Array.isArray(chosen) || chosen.length === 0 || chosen.some((c) => typeof c !== "string")) return { ok: false, error: "bad_ranges" };
  const allowed = new Set(p.items.map((i) => i.range));
  if (chosen.some((c) => !allowed.has(c))) return { ok: false, error: "not_in_proposal" };
  const ranges = [...new Set([...existing, ...chosen])].sort();
  return ranges.length > MAX_IP_RANGES ? { ok: false, error: "too_many" } : { ok: true, ranges };
}

// ── Refusals after the list is locked ─────────────────────────────

export interface Refusal extends IpSummary {
  /** "edge": the address is not on the list, Cloudflare stopped it. "app": it is on the list and the app said 403. */
  by: "edge" | "app";
  asnLabel: string | null;
}

/**
 * Which of the traffic seen after locking was refused. An address outside the list never reaches the app (the
 * edge answers), whatever status that answer has; an address on the list that got 403 was refused by the app
 * itself. Only addresses outside the list can be added with one click. Pure.
 */
export function refusalsOf(rows: Traffic[], ranges: string[]): Refusal[] {
  const out: Refusal[] = [];
  for (const s of summariseByIp(rows)) {
    const covered = ranges.length === 0 || ipInRanges(s.ip, ranges);
    if (!covered) out.push({ ...s, by: "edge", asnLabel: asnLabel(s.asn, s.asnName) });
    else if ((s.statuses["403"] ?? 0) > 0) {
      out.push({ ...s, count: s.statuses["403"]!, by: "app", asnLabel: asnLabel(s.asn, s.asnName) });
    }
  }
  return out;
}

/** Merge a new batch of traffic into stored rows (same path+address): counts add up, times widen. Pure. */
export function mergeTraffic(old: Traffic | undefined, add: Traffic): Traffic {
  if (!old) return add;
  const statuses = { ...old.statuses };
  for (const [k, n] of Object.entries(add.statuses)) statuses[k] = (statuses[k] ?? 0) + n;
  return {
    ...old,
    count: old.count + add.count,
    first: add.first < old.first ? add.first : old.first,
    last: add.last > old.last ? add.last : old.last,
    asn: old.asn ?? add.asn,
    asnName: old.asnName ?? add.asnName,
    country: old.country ?? add.country,
    statuses,
  };
}

/** How far a poll may go: whole minutes behind the analytics lag, and not past `limit`. Pure. */
export function pollEnd(nowMs: number, limitMs?: number): number {
  const end = nowMs - ANALYTICS_LAG_MS;
  return limitMs !== undefined ? Math.min(end, limitMs) : end;
}
