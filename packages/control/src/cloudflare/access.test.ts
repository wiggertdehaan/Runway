import { generateKeyPairSync, createSign } from "node:crypto";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { Hono } from "hono";
import { db, migrate } from "../db/index.js";
import { deleteSetting, setSetting } from "../db/settings.js";
import { FakeCloudflare } from "./fake.js";
import { accessName, dashboardAccessSpecs, getAccessAud, ownsAccessName, specHash, syncAccess } from "./access.js";
import { accessBody } from "./api.js";
import { cachedJwksFetcher, verifyAccessJwt, type Jwk } from "./jwt.js";
import { cfAccessGuard, isBypassPath, setJwksFetcher } from "../middleware/cf-access.js";

beforeAll(() => migrate());

const TEAM = "wsv.cloudflareaccess.com";
const AUD = "aud-dashboard";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk: Jwk = { ...(publicKey.export({ format: "jwk" }) as unknown as Jwk), kid: "k1" };
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
function sign(claims: Record<string, unknown>, header: Record<string, unknown> = { alg: "RS256", kid: "k1" }, key = privateKey) {
  const data = `${b64(header)}.${b64(claims)}`;
  const sig = createSign("RSA-SHA256").update(data).sign(key).toString("base64url");
  return `${data}.${sig}`;
}
const now = Math.floor(Date.now() / 1000);
const good = { iss: `https://${TEAM}`, aud: [AUD], exp: now + 600, email: "a@wsvdebreek.nl" };
const keys = async () => [jwk];

describe("verifyAccessJwt", () => {
  const v = (t: string | undefined, o: Partial<Parameters<typeof verifyAccessJwt>[1]> = {}) => verifyAccessJwt(t, { teamDomain: TEAM, aud: AUD, fetchKeys: keys, ...o });
  it("accepts a good token", async () => expect(await v(sign(good))).toEqual({ ok: true, email: "a@wsvdebreek.nl" }));
  it("rejects wrong audience, issuer, expiry, not-yet", async () => {
    expect(await v(sign({ ...good, aud: ["other"] }))).toEqual({ ok: false, reason: "audience" });
    expect(await v(sign({ ...good, iss: "https://evil.cloudflareaccess.com" }))).toEqual({ ok: false, reason: "issuer" });
    expect(await v(sign({ ...good, exp: now - 3600 }))).toEqual({ ok: false, reason: "expired" });
    expect(await v(sign({ ...good, nbf: now + 3600 }))).toEqual({ ok: false, reason: "not_yet" });
  });
  it("rejects a token signed with another key, alg none, HS256 and garbage", async () => {
    const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    expect(await v(sign(good, { alg: "RS256", kid: "k1" }, other))).toEqual({ ok: false, reason: "signature" });
    expect(await v(`${b64({ alg: "none", kid: "k1" })}.${b64(good)}.`)).toEqual({ ok: false, reason: "alg" });
    expect(await v(sign(good, { alg: "HS256", kid: "k1" }))).toEqual({ ok: false, reason: "alg" });
    expect(await v(sign(good, { alg: "RS256", kid: "nope" }))).toEqual({ ok: false, reason: "kid" });
    expect(await v("a.b")).toEqual({ ok: false, reason: "malformed" });
    expect(await v(undefined)).toEqual({ ok: false, reason: "malformed" });
  });
  it("an unknown key id triggers one forced key refresh (rotation)", async () => {
    const calls: boolean[] = [];
    const r = await v(sign(good), { fetchKeys: async (_t, force) => { calls.push(!!force); return force ? [jwk] : []; } });
    expect(r.ok).toBe(true);
    expect(calls).toEqual([false, true]);
  });
});

describe("cachedJwksFetcher", () => {
  it("caches an hour, limits forced refreshes to one a minute, keeps old keys on failure", async () => {
    let t = 1_000_000;
    let n = 0;
    let fail = false;
    const f = cachedJwksFetcher(async () => {
      n++;
      if (fail) throw new Error("down");
      return new Response(JSON.stringify({ keys: [jwk] }));
    }, () => t);
    await f(TEAM); await f(TEAM);
    expect(n).toBe(1);
    await f(TEAM, true);
    expect(n).toBe(1); // forced, but tried less than a minute ago
    t += 61_000;
    await f(TEAM, true);
    expect(n).toBe(2);
    t += 3_600_000;
    fail = true;
    expect(await f(TEAM)).toEqual([jwk]);
    expect(await f(TEAM)).toEqual([jwk]);
    expect(n).toBe(3); // failure not retried on every request
  });
});

describe("Access specs and sync", () => {
  const policy = { emailDomains: ["wsvdebreek.nl"], allowedIdps: [] };
  const domains = [{ zoneId: "z1", name: "wsvdebreek.app", roles: ["dashboard" as const] }];
  afterEach(() => db.exec("DELETE FROM cf_access_apps"));

  it("dashboard: one allow application, one bypass for the token-guarded paths", () => {
    const [main, api] = dashboardAccessSpecs("Runway.WSVdebreek.app", policy);
    expect(main).toMatchObject({ name: "runway: runway.wsvdebreek.app", destinations: ["runway.wsvdebreek.app"], decision: "allow" });
    expect(api!.destinations).toEqual(["runway.wsvdebreek.app/api/v1", "runway.wsvdebreek.app/mcp", "runway.wsvdebreek.app/llms.txt"]);
    expect(api!.decision).toBe("bypass");
  });
  it("request body: e-mail domains in the allow policy, everyone in the bypass, idps only when set", () => {
    const [main, api] = dashboardAccessSpecs("d.x.app", { emailDomains: ["a.nl", "b.nl"], allowedIdps: ["i1"] });
    const m = accessBody(main!) as any;
    expect(m.policies[0].include).toEqual([{ email_domain: { domain: "a.nl" } }, { email_domain: { domain: "b.nl" } }]);
    expect(m.allowed_idps).toEqual(["i1"]);
    expect(m.auto_redirect_to_identity).toBe(true);
    expect((accessBody(api!) as any).policies[0]).toMatchObject({ decision: "bypass", include: [{ everyone: {} }] });
    expect((accessBody(dashboardAccessSpecs("d.x.app", policy)[0]!) as any).allowed_idps).toBeUndefined();
  });
  it("create, then no-op, then update on a change, then delete when unwanted", async () => {
    const api = new FakeCloudflare();
    const specs = dashboardAccessSpecs("runway.wsvdebreek.app", policy);
    expect((await syncAccess(api, specs, domains)).created).toHaveLength(2);
    expect(getAccessAud(accessName("runway.wsvdebreek.app"))).toMatch(/^aud-/);
    api.calls = [];
    const again = await syncAccess(api, specs, domains);
    expect(again).toMatchObject({ created: [], updated: [], deleted: [] });
    expect(api.calls).toEqual(["listAccessApps"]);
    const changed = dashboardAccessSpecs("runway.wsvdebreek.app", { emailDomains: ["wsvdebreek.nl", "roamler.com"], allowedIdps: [] });
    expect((await syncAccess(api, changed, domains)).updated).toEqual(["runway: runway.wsvdebreek.app"]);
    expect((await syncAccess(api, [], domains)).deleted).toHaveLength(2);
    expect(api.accessApps).toEqual([]);
  });
  it("re-creates an application that vanished in Cloudflare", async () => {
    const api = new FakeCloudflare();
    const specs = dashboardAccessSpecs("runway.wsvdebreek.app", policy);
    await syncAccess(api, specs, domains);
    api.accessApps = [];
    expect((await syncAccess(api, specs, domains)).created).toHaveLength(2);
  });
  it("never deletes another Runway's applications in the same account", async () => {
    const api = new FakeCloudflare();
    await api.createAccessApp({ name: "runway: runway.roamler.com", destinations: ["runway.roamler.com"], decision: "allow", emailDomains: ["roamler.com"], allowedIdps: [] });
    await api.createAccessApp({ name: "Somebody's own app", destinations: ["x.example.com"], decision: "allow", emailDomains: [], allowedIdps: [] });
    const r = await syncAccess(api, [], domains);
    expect(r.deleted).toEqual([]);
    expect(api.accessApps).toHaveLength(2);
    expect(ownsAccessName("runway: a.wsvdebreek.app (api)", domains)).toBe(true);
    expect(ownsAccessName("runway: runway.roamler.com", domains)).toBe(false);
  });
  it("specHash ignores order", () => {
    const a = dashboardAccessSpecs("d.x.app", { emailDomains: ["a.nl", "b.nl"], allowedIdps: [] })[0]!;
    expect(specHash(a)).toBe(specHash({ ...a, emailDomains: ["b.nl", "a.nl"] }));
  });
});

describe("cfAccessGuard on the dashboard host", () => {
  const guarded = new Hono();
  guarded.use(cfAccessGuard);
  guarded.all("*", (c) => c.text("ok"));
  const ask = (path: string, headers: Record<string, string>) => guarded.request(path, { headers });
  const on = () => {
    setSetting("cf_enabled", "1");
    setSetting("cf_team_domain", TEAM);
    process.env.DASHBOARD_DOMAIN = "runway.wsvdebreek.app";
    setJwksFetcher(keys);
    db.prepare(`INSERT OR REPLACE INTO cf_access_apps (name, access_id, aud, spec_hash) VALUES (?, 'i', ?, 'h')`).run("runway: runway.wsvdebreek.app", AUD);
  };
  afterEach(() => {
    deleteSetting("cf_enabled");
    deleteSetting("cf_team_domain");
    db.exec("DELETE FROM cf_access_apps");
    delete process.env.DASHBOARD_DOMAIN;
    delete process.env.RUNWAY_CF_ENFORCE;
    setJwksFetcher(null);
  });
  const host = { host: "runway.wsvdebreek.app" };

  it("Cloudflare off: everything passes, no key lookups", async () => {
    process.env.DASHBOARD_DOMAIN = "runway.wsvdebreek.app";
    expect((await ask("/login", host)).status).toBe(200);
  });
  it("on: no token or a bad one is 403, a good one passes", async () => {
    on();
    expect((await ask("/login", host)).status).toBe(403);
    expect((await ask("/login", { ...host, "cf-access-jwt-assertion": "x.y.z" })).status).toBe(403);
    expect((await ask("/login", { ...host, "cf-access-jwt-assertion": sign({ ...good, aud: ["other"] }) })).status).toBe(403);
    expect((await ask("/login", { ...host, "cf-access-jwt-assertion": sign(good) })).status).toBe(200);
  });
  it("a forged X-Forwarded-Host or Host trick does not skip the check", async () => {
    on();
    expect((await ask("/login", { host: "runway.wsvdebreek.app", "x-forwarded-host": "app.other.nl" })).status).toBe(403);
  });
  it("other hosts (apps, Traefik's own calls) and the token-guarded paths are not affected", async () => {
    on();
    expect((await ask("/auth/verify", { host: "control:3000" })).status).toBe(200);
    expect((await ask("/api/v1/me", host)).status).toBe(200);
    expect((await ask("/mcp", host)).status).toBe(200);
    expect((await ask("/llms.txt", host)).status).toBe(200);
    expect(isBypassPath("/api/v1x")).toBe(false);
    expect(isBypassPath("/mcpx")).toBe(false);
  });
  it("never locks out before the Access application exists, and has an emergency brake", async () => {
    on();
    db.exec("DELETE FROM cf_access_apps");
    expect((await ask("/login", host)).status).toBe(200);
    on();
    process.env.RUNWAY_CF_ENFORCE = "0";
    expect((await ask("/login", host)).status).toBe(200);
  });
});
