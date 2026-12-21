/** Learning mode for the IP list of public paths: the pure rules, the lifecycle against a fake Cloudflare, rights and pages. */
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createApp, getApp, updateApp } from "../db/apps.js";
import { deleteSetting } from "../db/settings.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { createUserToken } from "../db/user-tokens.js";
import { resetTokenLimits } from "../middleware/token-limit.js";
import { FakeCloudflare } from "../cloudflare/fake.js";
import { FakeCfDocker } from "../cloudflare/fake-cloudflared.js";
import { saveCfSettings, setCloudflareApiFactory } from "../cloudflare/config.js";
import { setCloudflaredDocker } from "../cloudflare/cloudflared.js";
import { addCfDomain } from "../cloudflare/domains.js";
import {
  blockOf,
  buildProposal,
  checkLearnHours,
  checkMinRequests,
  checkMode,
  decideEnd,
  everSucceeded,
  ipInRanges,
  normaliseIp,
  prefixOfPath,
  rangesToLock,
  refusalsOf,
  type Traffic,
} from "../cloudflare/public-learn.js";
import {
  SYSTEM,
  addRefusedAddress,
  bannerItems,
  learningView,
  lockProposal,
  publicLearnTick,
  recordOriginHit,
  startLearning,
  stopLearning,
} from "../cloudflare/public-learn-run.js";
import { getLearning, patchLearning } from "../db/public-learn.js";
import { listEvents } from "../db/events.js";
import type { CfTrafficQuery, CfTrafficRow } from "../cloudflare/api.js";

const CSRF = "test-csrf-token";
const H = 3600_000;
const T0 = Date.parse("2026-12-21T10:00:00.000Z");
const t = (ip: string, count = 5, extra: Partial<Traffic> = {}): Traffic => ({
  path: "/api/webhook",
  ip,
  count,
  first: "2026-12-21T10:00:00.000Z",
  last: "2026-12-21T11:00:00.000Z",
  asn: 8075,
  asnName: "Microsoft Azure",
  country: "NL",
  statuses: { "200": count },
  ...extra,
});

describe("input", () => {
  it("hours: default 24, 1 hour to 14 days, whole numbers only", () => {
    expect(checkLearnHours(undefined)).toEqual({ ok: true, hours: 24 });
    expect(checkLearnHours("48")).toEqual({ ok: true, hours: 48 });
    expect(checkLearnHours(1)).toEqual({ ok: true, hours: 1 });
    expect(checkLearnHours(336)).toEqual({ ok: true, hours: 336 });
    for (const bad of [0, 337, 1.5, "x", -1, null === undefined]) expect(checkLearnHours(bad).ok, String(bad)).toBe(false);
  });
  it("min requests and mode", () => {
    expect(checkMinRequests(undefined)).toEqual({ ok: true, min: 20 });
    expect(checkMinRequests(0).ok).toBe(false);
    expect(checkMinRequests("5")).toEqual({ ok: true, min: 5 });
    expect(checkMode(undefined)).toEqual({ ok: true, mode: "proposal" });
    expect(checkMode("auto")).toEqual({ ok: true, mode: "auto" });
    expect(checkMode("yolo").ok).toBe(false);
  });
});

describe("addresses", () => {
  it("normalises and matches IPv4, IPv6 and IPv4-mapped IPv6", () => {
    expect(normaliseIp("::FFFF:203.0.113.7")).toBe("203.0.113.7");
    expect(normaliseIp("2001:DB8::1")).toBe("2001:db8::1");
    expect(normaliseIp("nope")).toBeNull();
    expect(ipInRanges("203.0.113.9", ["203.0.113.0/24"])).toBe(true);
    expect(ipInRanges("203.0.114.9", ["203.0.113.0/24"])).toBe(false);
    expect(ipInRanges("::ffff:203.0.113.9", ["203.0.113.0/24"])).toBe(true);
    expect(ipInRanges("2001:db8:1:2::5", ["2001:db8:1::/48"])).toBe(true);
    expect(ipInRanges("2001:db8:2::5", ["2001:db8:1::/48"])).toBe(false);
    expect(ipInRanges("203.0.113.9", [])).toBe(false);
    expect(ipInRanges("203.0.113.9", ["garbage", "203.0.113.9"])).toBe(true);
  });
  it("blocks are /24 and /48", () => {
    expect(blockOf("203.0.113.77")).toBe("203.0.113.0/24");
    expect(blockOf("2001:db8:1:2::5")).toBe("2001:db8:1::/48");
  });
  it("prefixOfPath is segment-wise and picks the longest", () => {
    expect(prefixOfPath("/api/webhook/nl/x?k=1", ["/api", "/api/webhook"])).toBe("/api/webhook");
    expect(prefixOfPath("/api/webhooks", ["/api/webhook"])).toBeNull();
  });
});

describe("the proposal", () => {
  it("proposes exact addresses by default", () => {
    const p = buildProposal([t("203.0.113.5"), t("198.51.100.9", 3)], []);
    expect(p.items.map((i) => i.range).sort()).toEqual(["198.51.100.9", "203.0.113.5"]);
    expect(p.requests).toBe(8);
    expect(p.items[0]!.asns).toEqual(["Microsoft Azure (AS8075)"]);
  });
  it("groups to a /24 only with at least 3 addresses in the block, and never broader", () => {
    const two = buildProposal([t("203.0.113.5"), t("203.0.113.6")], []);
    expect(two.items.map((i) => i.range).sort()).toEqual(["203.0.113.5", "203.0.113.6"]);
    const three = buildProposal([t("203.0.113.5"), t("203.0.113.6"), t("203.0.113.7")], []);
    expect(three.items).toHaveLength(1);
    expect(three.items[0]).toMatchObject({ range: "203.0.113.0/24", requests: 15 });
    expect(three.items[0]!.addresses).toHaveLength(3);
    // addresses in different /24s of one /16 are never joined
    const spread = buildProposal([t("203.0.1.5"), t("203.0.2.5"), t("203.0.3.5")], []);
    expect(spread.items.map((i) => i.range).sort()).toEqual(["203.0.1.5", "203.0.2.5", "203.0.3.5"]);
  });
  it("groups IPv6 to a /48", () => {
    const p = buildProposal([t("2001:db8:1::1"), t("2001:db8:1:2::1"), t("2001:db8:1:3::1")], []);
    expect(p.items.map((i) => i.range)).toEqual(["2001:db8:1::/48"]);
  });
  it("leaves out addresses that only got errors, keeps the existing list, skips covered addresses", () => {
    const rows = [t("203.0.113.5"), t("198.51.100.66", 9, { statuses: { "404": 9 } }), t("192.0.2.4")];
    const p = buildProposal(rows, ["192.0.2.0/24"]);
    expect(p.items.map((i) => i.range)).toEqual(["203.0.113.5"]);
    expect(p.skippedAddresses).toEqual(["198.51.100.66"]);
    expect(p.alreadyCovered).toBe(1);
    expect(p.ranges).toEqual(["192.0.2.0/24", "203.0.113.5"]);
    expect(everSucceeded({ statuses: {} })).toBe(true);
    expect(everSucceeded({ statuses: { "500": 1 } })).toBe(false);
  });
  it("is too many past 50 entries", () => {
    const rows = Array.from({ length: 51 }, (_, i) => t(`10.${i}.0.1`));
    expect(buildProposal(rows, []).tooMany).toBe(true);
  });
});

describe("what happens at the end", () => {
  const p = buildProposal([t("203.0.113.5", 25)], []);
  it("auto locks at the threshold, below it leaves a proposal, proposal mode never locks", () => {
    expect(decideEnd("auto", p, 20)).toBe("lock");
    expect(decideEnd("auto", p, 26)).toBe("insufficient");
    expect(decideEnd("proposal", p, 1)).toBe("proposal");
    expect(decideEnd("auto", buildProposal([], []), 1)).toBe("nothing");
    expect(decideEnd("auto", buildProposal(Array.from({ length: 51 }, (_, i) => t(`10.${i}.0.1`, 30)), []), 1)).toBe("too_many");
  });
  it("a manual lock takes only entries of the proposal", () => {
    expect(rangesToLock(p, ["192.0.2.1"], ["203.0.113.5"])).toEqual({ ok: true, ranges: ["192.0.2.1", "203.0.113.5"] });
    expect(rangesToLock(p, [], ["8.8.8.8"])).toEqual({ ok: false, error: "not_in_proposal" });
    expect(rangesToLock(p, [], [])).toEqual({ ok: false, error: "bad_ranges" });
  });
});

describe("refusals", () => {
  it("an address outside the list is refused by the edge; a listed one only when the app said 403", () => {
    const rows = [t("198.51.100.9", 3, { statuses: { "302": 3 } }), t("203.0.113.5", 4, { statuses: { "200": 2, "403": 2 } }), t("203.0.113.6", 4)];
    const r = refusalsOf(rows, ["203.0.113.0/24"]);
    expect(r.map((x) => [x.ip, x.by, x.count]).sort()).toEqual([["198.51.100.9", "edge", 3], ["203.0.113.5", "app", 2]]);
  });
});

// ── lifecycle against a fake Cloudflare ───────────────────────────

let sessions: Record<string, string> = {};
let tokens: Record<string, string> = {};
let appId = "";
let appKey = "";
let fake: FakeCloudflare;
let rowsOf: (q: CfTrafficQuery) => CfTrafficRow[];

beforeAll(async () => {
  migrate();
  const admin = await createUser("root", "pw-root-123456", "admin");
  const bob = await createUser("bob", "pw-bob-1234567", "member");
  sessions = { root: createSession(admin.id).token, bob: createSession(bob.id).token };
  tokens = { admin: createUserToken(admin.id, "a", "admin", 30).token };
  const a = createApp({ id: bob.id, username: "bob" });
  updateApp(a.id, { name: "Members", runtime: "node", port: 3000, domain: "members.example.app" } as never);
  appId = a.id;
  appKey = a.api_key;
  process.env.DASHBOARD_DOMAIN = "runway.example.app";
});

function turnOn(paths: string[] | null = ["/api/webhook"], ranges: string[] | null = null) {
  saveCfSettings({ enabled: true, token: "t".repeat(40), accountId: "a".repeat(32), teamDomain: "work.cloudflareaccess.com", emailDomains: "example.org", originLocked: false });
  fake = new FakeCloudflare();
  fake.zones = [{ id: "z1", name: "example.app" }];
  fake.trafficFn = (q) => rowsOf(q);
  setCloudflareApiFactory(() => fake);
  setCloudflaredDocker(new FakeCfDocker());
  addCfDomain("z1", "example.app", ["dashboard", "apps"]);
  updateApp(appId, { public_paths: paths ? JSON.stringify(paths) : null, public_ip_ranges: ranges ? JSON.stringify(ranges) : null } as never);
}
afterEach(() => {
  for (const k of ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_tunnel_id", "cf_tunnel_token", "base_domain"] as const) deleteSetting(k);
  db.exec("DELETE FROM cf_domains; DELETE FROM cf_access_apps; DELETE FROM public_learning; DELETE FROM public_traffic; DELETE FROM app_events; DELETE FROM app_notices");
  updateApp(appId, { cf_access: null, cf_access_domains: null, public_paths: null, public_ip_ranges: null } as never);
  setCloudflareApiFactory(null);
  setCloudflaredDocker(null);
  resetTokenLimits();
  rowsOf = () => [];
});
const cur = () => getApp(appId)!;
const rowFor = (ip: string, count: number, status = 200): CfTrafficRow => ({ ip, asn: 8075, asnName: "Microsoft Azure", country: "NL", status, path: "/api/webhook/nl/submission", count });
const auditActions = () => (db.prepare("SELECT action FROM audit_log ORDER BY id").all() as Array<{ action: string }>).map((r) => r.action);
const eventCodes = () => listEvents({ since: null, limit: 50, audience: { all: true } }).events.map((e) => e.code);

describe("starting", () => {
  it("is refused without Cloudflare, without paths, and for a public app", async () => {
    expect(await startLearning(cur(), { hours: 24, mode: "proposal", minRequests: 20 }, SYSTEM, T0)).toEqual({ ok: false, error: "cf_off" });
    turnOn(null);
    expect(await startLearning(cur(), { hours: 24, mode: "proposal", minRequests: 20 }, SYSTEM, T0)).toEqual({ ok: false, error: "no_paths" });
    turnOn();
    updateApp(appId, { cf_access: 0 } as never);
    expect(await startLearning(cur(), { hours: 24, mode: "proposal", minRequests: 20 }, SYSTEM, T0)).toEqual({ ok: false, error: "no_access" });
  });
  it("uses Cloudflare analytics when the token can read them, otherwise the origin check; one run at a time", async () => {
    turnOn();
    const r = await startLearning(cur(), { hours: 24, mode: "proposal", minRequests: 20 }, SYSTEM, T0);
    expect(r.ok && r.row.source).toBe("graphql");
    expect(await startLearning(cur(), { hours: 24, mode: "proposal", minRequests: 20 }, SYSTEM, T0)).toEqual({ ok: false, error: "already" });
    expect(stopLearning(cur(), SYSTEM)).toBe(true);
    fake.analytics = { ok: false, message: "no right" };
    const o = await startLearning(cur(), { hours: 24, mode: "proposal", minRequests: 20 }, SYSTEM, T0);
    expect(o.ok && o.row.source).toBe("origin");
    expect(learningView(cur()).source_note).toContain("Zone Analytics");
  });
});

describe("the learning period (Cloudflare source)", () => {
  it("collects hourly, leaves the access unchanged, and ends in a proposal", async () => {
    turnOn();
    rowsOf = (q) => (q.prefix === "/api/webhook" ? [rowFor("203.0.113.5", 6), rowFor("198.51.100.66", 2, 404)] : []);
    await startLearning(cur(), { hours: 2, mode: "proposal", minRequests: 20 }, SYSTEM, T0, fake);
    await publicLearnTick(T0 + 10 * 60_000, fake); // too early: nothing polled
    expect(fake.calls.some((c) => c.startsWith("pathTraffic"))).toBe(false);
    await publicLearnTick(T0 + H + 6 * 60_000, fake);
    expect(learningView(cur()).proposal?.requests).toBe(6);
    expect(cur().public_ip_ranges).toBeNull(); // nothing changes while learning
    await publicLearnTick(T0 + 2 * H + 6 * 60_000, fake);
    const row = getLearning(appId)!;
    expect(row.state).toBe("proposal");
    const v = learningView(cur());
    expect(v.state).toBe("proposal");
    expect(v.proposal?.items.map((i) => i.range)).toEqual(["203.0.113.5"]);
    expect(v.proposal?.skippedAddresses).toEqual(["198.51.100.66"]);
    expect(cur().public_ip_ranges).toBeNull(); // proposal mode never locks
    expect(eventCodes()).toEqual(expect.arrayContaining(["public_learn_started", "public_learn_proposal"]));
    expect(auditActions()).toEqual(expect.arrayContaining(["public_learn_started", "public_learn_ended"]));
    expect(bannerItems()).toEqual([{ appId, kind: "proposal", count: 1 }]);
    expect((db.prepare("SELECT COUNT(*) AS n FROM app_notices WHERE kind = 'public_learn'").get() as { n: number }).n).toBe(1);
  });
  it("a failing poll keeps the cursor, shows the error and tries again", async () => {
    turnOn();
    await startLearning(cur(), { hours: 3, mode: "proposal", minRequests: 20 }, SYSTEM, T0, fake);
    fake.trafficFail = "Authentication error";
    await publicLearnTick(T0 + H + 6 * 60_000, fake);
    expect(getLearning(appId)!.last_error).toContain("Authentication error");
    expect(getLearning(appId)!.polled_until).toBe(new Date(T0).toISOString());
    fake.trafficFail = null;
    rowsOf = () => [rowFor("203.0.113.5", 3)];
    await publicLearnTick(T0 + H + 12 * 60_000, fake);
    expect(getLearning(appId)!.last_error).toBeNull();
    expect(learningView(cur()).proposal?.requests).toBe(3 * 1);
  });
  it("auto mode locks at the end when enough requests were seen, and then keeps watching", async () => {
    turnOn();
    rowsOf = () => [rowFor("203.0.113.5", 25)];
    await startLearning(cur(), { hours: 1, mode: "auto", minRequests: 20 }, SYSTEM, T0, fake);
    await publicLearnTick(T0 + H + 6 * 60_000, fake);
    expect(JSON.parse(cur().public_ip_ranges!)).toEqual(["203.0.113.5"]);
    const row = getLearning(appId)!;
    expect(row).toMatchObject({ state: "idle", outcome: "locked_auto", watch: 1 });
    expect(auditActions()).toContain("public_learn_locked");
    expect(eventCodes()).toContain("public_locked");
    expect(db.prepare("SELECT detail FROM audit_log WHERE action = 'public_learn_locked'").get()).toMatchObject({ detail: expect.stringContaining("ip_ranges=203.0.113.5") });
  });
  it("auto mode below the threshold leaves a proposal instead", async () => {
    turnOn();
    rowsOf = () => [rowFor("203.0.113.5", 5)];
    await startLearning(cur(), { hours: 1, mode: "auto", minRequests: 20 }, SYSTEM, T0, fake);
    await publicLearnTick(T0 + H + 6 * 60_000, fake);
    expect(cur().public_ip_ranges).toBeNull();
    expect(getLearning(appId)).toMatchObject({ state: "proposal", outcome: "insufficient" });
    expect(eventCodes()).toContain("public_learn_no_result");
  });
  it("nobody called: nothing to propose, nothing changed", async () => {
    turnOn();
    await startLearning(cur(), { hours: 1, mode: "auto", minRequests: 1 }, SYSTEM, T0, fake);
    await publicLearnTick(T0 + H + 6 * 60_000, fake);
    expect(getLearning(appId)).toMatchObject({ state: "idle", outcome: "nothing" });
    expect(cur().public_ip_ranges).toBeNull();
  });
  it("stops by itself when the public paths are removed", async () => {
    turnOn();
    await startLearning(cur(), { hours: 5, mode: "proposal", minRequests: 20 }, SYSTEM, T0, fake);
    updateApp(appId, { public_paths: null } as never);
    await publicLearnTick(T0 + 30 * 60_000, fake);
    expect(getLearning(appId)).toMatchObject({ state: "idle", outcome: "stopped" });
  });
});

describe("a plan that does not give every field", () => {
  it("collects what it can, tells the admin what is missing, and Test connection says so", async () => {
    turnOn();
    fake.unavailable = ["clientAsn", "clientASNDescription"];
    rowsOf = () => [{ ...rowFor("203.0.113.5", 6), asn: null, asnName: null }];
    await startLearning(cur(), { hours: 1, mode: "proposal", minRequests: 20 }, SYSTEM, T0, fake);
    await publicLearnTick(T0 + H + 6 * 60_000, fake);
    expect(getLearning(appId)!.last_error).toBeNull();
    const v = learningView(cur());
    expect(v.source).toBe("graphql");
    expect(v.source_note).toContain("AS number not available on this Cloudflare plan");
    expect(v.proposal?.items[0]).toMatchObject({ range: "203.0.113.5", asns: [] });
    fake.analytics = { ok: true, message: "x", unavailable: ["clientAsn"] };
    expect(loc(await post("root", "/settings/cloudflare/test"))).toBe("/settings?cf_test=ok_analytics_partial#cloudflare");
    const html = await (await app.request("/settings?cf_test=ok_analytics_partial", { headers: { cookie: `runway_session=${sessions.root}` } })).text();
    expect(html).toContain("does not give every detail");
  });
});

describe("manual lock", () => {
  it("locks the chosen entries and keeps the existing list", async () => {
    turnOn(["/api/webhook"], ["192.0.2.0/24"]);
    rowsOf = () => [rowFor("203.0.113.5", 6), rowFor("198.51.100.9", 4)];
    await startLearning(cur(), { hours: 1, mode: "proposal", minRequests: 20 }, SYSTEM, T0, fake);
    await publicLearnTick(T0 + H + 6 * 60_000, fake);
    expect(lockProposal(cur(), ["8.8.8.8"], SYSTEM)).toEqual({ ok: false, error: "not_in_proposal" });
    const r = lockProposal(cur(), ["203.0.113.5"], SYSTEM, T0 + 2 * H);
    expect(r).toEqual({ ok: true, ranges: ["192.0.2.0/24", "203.0.113.5"] });
    expect(JSON.parse(cur().public_ip_ranges!)).toEqual(["192.0.2.0/24", "203.0.113.5"]);
    expect(lockProposal(cur(), undefined, SYSTEM)).toEqual({ ok: false, error: "no_proposal" });
  });
});

describe("the origin fallback", () => {
  it("records callers seen by the check, only for public paths and only while learning with that source", async () => {
    turnOn();
    fake.analytics = { ok: false, message: "no right" };
    await startLearning(cur(), { hours: 1, mode: "proposal", minRequests: 1 }, SYSTEM, T0, fake);
    recordOriginHit(cur(), "/api/webhook/nl/x?key=1", "203.0.113.5", "nl", T0 + 1000);
    recordOriginHit(cur(), "/api/webhook/nl/x", "203.0.113.5", "NL", T0 + 2000);
    recordOriginHit(cur(), "/other", "198.51.100.9", null, T0 + 3000);
    recordOriginHit(cur(), "/api/webhook", "not an ip", null, T0 + 3000);
    const p = learningView(cur()).proposal!;
    expect(p.items).toHaveLength(1);
    expect(p.items[0]).toMatchObject({ range: "203.0.113.5", requests: 2, countries: ["NL"] });
    await publicLearnTick(T0 + H + 1000, fake);
    expect(getLearning(appId)!.state).toBe("proposal");
    expect(fake.calls.some((c) => c.startsWith("pathTraffic"))).toBe(false);
  });
});

describe("watching after locking", () => {
  it("shows refused callers, warns once a day, and adds an address on request", async () => {
    turnOn();
    rowsOf = () => [rowFor("203.0.113.5", 25)];
    await startLearning(cur(), { hours: 1, mode: "auto", minRequests: 20 }, SYSTEM, T0, fake);
    await publicLearnTick(T0 + H + 6 * 60_000, fake);
    expect(getLearning(appId)!.watch).toBe(1);
    const lockedAt = T0 + H + 6 * 60_000;
    // two hours later Cloudflare saw a caller outside the list, and the app answered 403 to a listed one
    rowsOf = () => [rowFor("198.51.100.9", 3, 302), rowFor("203.0.113.5", 4, 403), rowFor("203.0.113.5", 9, 200)];
    await publicLearnTick(lockedAt + H + 6 * 60_000, fake);
    const v = learningView(cur());
    expect(v.watching).toBe(true);
    expect(v.refusals.map((r) => [r.ip, r.by, r.count]).sort()).toEqual([["198.51.100.9", "edge", 3], ["203.0.113.5", "app", 4]]);
    expect(eventCodes()).toContain("public_refused");
    expect(auditActions()).toContain("public_refused");
    expect(bannerItems()).toEqual([{ appId, kind: "refused", count: 1 }]);
    // an address that was never refused cannot be added
    expect(addRefusedAddress(cur(), "8.8.8.8", SYSTEM)).toEqual({ ok: false, error: "unknown_address" });
    expect(addRefusedAddress(cur(), "198.51.100.9", { userId: "u", username: "root" })).toEqual({ ok: true, ranges: ["198.51.100.9", "203.0.113.5"] });
    expect(JSON.parse(cur().public_ip_ranges!)).toEqual(["198.51.100.9", "203.0.113.5"]);
    expect(learningView(cur()).refusals.map((r) => r.ip)).toEqual(["203.0.113.5"]);
    expect(auditActions()).toContain("public_ip_added");
  });
});

// ── REST, pages, settings ─────────────────────────────────────────

const api = (method: string, path: string, who: "admin" | "key", body?: unknown) =>
  app.request(`/api/v1${path}`, {
    method,
    headers: { authorization: `Bearer ${who === "admin" ? tokens.admin : appKey}`, "x-runway-app": appId, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
const post = (who: string, path: string, fields: Record<string, string> = {}) =>
  app.request(path, { method: "POST", headers: { cookie: `runway_session=${sessions[who]}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ ...fields, _csrf: CSRF }).toString() });
const loc = (r: Response) => r.headers.get("location");

describe("REST", () => {
  it("an app key may read but not change; an administrator's token starts, reads, locks and stops", async () => {
    turnOn();
    expect(await (await api("GET", "/app/public-paths/learning", "key")).json()).toMatchObject({ state: "off", cloudflare_enabled: true });
    expect((await api("POST", "/app/public-paths/learning/start", "key", {})).status).toBe(403);
    expect(getLearning(appId)).toBeUndefined();
    const bad = await api("POST", "/app/public-paths/learning/start", "admin", { hours: 400 });
    expect(bad.status).toBe(400);
    expect(((await bad.json()) as { code: string }).code).toBe("hours");
    expect((await api("POST", "/app/public-paths/learning/start", "admin", { mode: "x" })).status).toBe(400);
    const ok = await api("POST", "/app/public-paths/learning/start", "admin", { hours: 2, mode: "auto", min_requests: 7 });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toMatchObject({ state: "learning", mode: "auto", min_requests: 7, hours: 2, source: "graphql" });
    expect((await api("POST", "/app/public-paths/learning/start", "admin", {})).status).toBe(409);
    expect((await api("POST", "/app/public-paths/learning/lock", "admin", {})).status).toBe(409);
    expect((await api("POST", "/app/public-paths/learning/stop", "admin", {})).status).toBe(200);
    expect((await api("POST", "/app/public-paths/learning/stop", "admin", {})).status).toBe(409);
    expect((await api("POST", "/app/public-paths/refused/add", "key", { ip: "198.51.100.9" })).status).toBe(403);
    expect((await api("POST", "/app/public-paths/refused/add", "admin", { ip: "198.51.100.9" })).status).toBe(409);
  });
  it("refuses with Cloudflare off", async () => {
    expect((await api("POST", "/app/public-paths/learning/start", "admin", {})).status).toBe(409);
  });
});

describe("the dashboard", () => {
  const page = async (q = "") => (await app.request(`/apps/${appId}${q}`, { headers: { cookie: `runway_session=${sessions.root}` } })).text();
  it("an administrator starts from the app page; a member cannot; the section shows the state", async () => {
    turnOn();
    expect(await page()).toContain('id="public-learn"');
    expect(loc(await post("bob", `/apps/${appId}/public-paths/learn/start`, { hours: "24" }))).toBe(`/apps/${appId}?error=cf_admin#public-learn`);
    expect(getLearning(appId)).toBeUndefined();
    expect(loc(await post("root", `/apps/${appId}/public-paths/learn/start`, { hours: "999" }))).toBe(`/apps/${appId}?error=pl_hours#public-learn`);
    expect(loc(await post("root", `/apps/${appId}/public-paths/learn/start`, { hours: "6", mode: "proposal", min_requests: "20" }))).toBe(`/apps/${appId}?saved=1#public-learn`);
    const html = await page();
    expect(html).toContain("learning");
    expect(html).toContain("Stop learning");
    expect(await page("?error=pl_hours")).toContain("between 1 hour and 14 days");
    expect(loc(await post("root", `/apps/${appId}/public-paths/learn/stop`))).toBe(`/apps/${appId}?saved=1#public-learn`);
    expect(loc(await post("root", `/apps/${appId}/public-paths/learn/stop`))).toBe(`/apps/${appId}?error=pl_not_learning#public-learn`);
  });
  it("a waiting proposal is reviewed and locked from the page; refusals have an add button; the home page has a banner", async () => {
    turnOn();
    rowsOf = () => [rowFor("203.0.113.5", 6), rowFor("198.51.100.9", 4)];
    await startLearning(cur(), { hours: 1, mode: "proposal", minRequests: 20 }, SYSTEM, T0, fake);
    await publicLearnTick(T0 + H + 6 * 60_000, fake);
    const html = await page();
    expect(html).toContain("Microsoft Azure (AS8075)");
    expect(html).toContain("Lock the selected entries");
    const home = await (await app.request("/", { headers: { cookie: `runway_session=${sessions.root}` } })).text();
    expect(home).toContain("learn-banner");
    expect(loc(await post("root", `/apps/${appId}/public-paths/learn/lock`, {}))).toBe(`/apps/${appId}?error=pl_bad_ranges#public-learn`);
    expect(loc(await post("root", `/apps/${appId}/public-paths/learn/lock`, { range: "203.0.113.5" }))).toBe(`/apps/${appId}?saved=1#public-learn`);
    expect(JSON.parse(cur().public_ip_ranges!)).toEqual(["203.0.113.5"]);
    rowsOf = () => [rowFor("198.51.100.9", 3, 302)];
    patchLearning(appId, { watch_polled_until: new Date(T0).toISOString() }); // the page locked at the real clock
    await publicLearnTick(T0 + 3 * H, fake);
    const after = await page();
    expect(after).toContain("Add this address");
    expect(loc(await post("bob", `/apps/${appId}/public-paths/refused/add`, { ip: "198.51.100.9" }))).toBe(`/apps/${appId}?error=cf_admin#public-learn`);
    expect(loc(await post("root", `/apps/${appId}/public-paths/refused/add`, { ip: "198.51.100.9" }))).toBe(`/apps/${appId}?saved=1#public-learn`);
    expect(JSON.parse(cur().public_ip_ranges!)).toEqual(["198.51.100.9", "203.0.113.5"]);
  });
  it("Test connection says whether Zone Analytics can be read", async () => {
    turnOn();
    expect(loc(await post("root", "/settings/cloudflare/test"))).toBe("/settings?cf_test=ok_analytics#cloudflare");
    fake.analytics = { ok: false, message: "x" };
    expect(loc(await post("root", "/settings/cloudflare/test"))).toBe("/settings?cf_test=ok_no_analytics#cloudflare");
    const settings = await (await app.request("/settings?cf_test=ok_no_analytics", { headers: { cookie: `runway_session=${sessions.root}` } })).text();
    expect(settings).toContain("cannot read Zone Analytics");
    expect(settings).toContain("Analytics: read");
  });
});
