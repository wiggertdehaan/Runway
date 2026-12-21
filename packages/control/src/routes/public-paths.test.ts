/** Public paths per app: validation, the second Access application, the origin check, REST and the dashboard form. */
import { generateKeyPairSync, createSign } from "node:crypto";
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
import { appPublicPathsSpec } from "../cloudflare/access.js";
import { accessBody } from "../cloudflare/api.js";
import { checkIpRanges, checkPublicPaths, isPublicPath } from "../cloudflare/public-paths.js";
import { reconcileCloudflare } from "../cloudflare/reconcile.js";
import { setAppJwksFetcher } from "./cf-access.js";
import type { Jwk } from "../cloudflare/jwt.js";

const CSRF = "test-csrf-token";
const TEAM = "work.cloudflareaccess.com";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...(publicKey.export({ format: "jwk" }) as unknown as Jwk), kid: "k1" };
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
function jwt(aud: string, extra: Record<string, unknown> = {}) {
  const data = `${b64({ alg: "RS256", kid: "k1" })}.${b64({ iss: `https://${TEAM}`, aud: [aud], exp: Math.floor(Date.now() / 1000) + 600, ...extra })}`;
  return `${data}.${createSign("RSA-SHA256").update(data).sign(privateKey).toString("base64url")}`;
}

let sessions: Record<string, string> = {};
let tokens: Record<string, string> = {};
let appId = "";
let appKey = "";

beforeAll(async () => {
  migrate();
  const admin = await createUser("root", "pw-root-123456", "admin");
  const bob = await createUser("bob", "pw-bob-1234567", "member");
  sessions = { root: createSession(admin.id).token, bob: createSession(bob.id).token };
  tokens = { admin: createUserToken(admin.id, "a", "admin", 30).token };
  const a = createApp({ id: bob.id, username: "bob" });
  updateApp(a.id, { name: "Leden", runtime: "node", port: 3000, domain: "leden.example.app" } as never);
  appId = a.id;
  appKey = a.api_key;
  process.env.DASHBOARD_DOMAIN = "runway.example.app";
});

let fake: FakeCloudflare;
function turnOn() {
  saveCfSettings({ enabled: true, token: "t".repeat(40), accountId: "a".repeat(32), teamDomain: TEAM, emailDomains: "example.org", originLocked: false });
  fake = new FakeCloudflare();
  fake.zones = [{ id: "z1", name: "example.app" }];
  setCloudflareApiFactory(() => fake);
  setCloudflaredDocker(new FakeCfDocker());
  addCfDomain("z1", "example.app", ["dashboard", "apps"]);
}
afterEach(() => {
  for (const k of ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_tunnel_id", "cf_tunnel_token", "base_domain"] as const) deleteSetting(k);
  db.exec("DELETE FROM cf_domains; DELETE FROM cf_access_apps");
  updateApp(appId, { cf_access: null, cf_access_domains: null, public_paths: null, public_ip_ranges: null } as never);
  setCloudflareApiFactory(null);
  setCloudflaredDocker(null);
  setAppJwksFetcher(null);
  resetTokenLimits();
});

const post = (who: string, path: string, fields: Record<string, string> = {}) =>
  app.request(path, { method: "POST", headers: { cookie: `runway_session=${sessions[who]}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ ...fields, _csrf: CSRF }).toString() });
const loc = (r: Response) => r.headers.get("location");
const api = (method: string, path: string, who: "admin" | "key", body?: unknown) =>
  app.request(`/api/v1${path}`, {
    method,
    headers: { authorization: `Bearer ${who === "admin" ? tokens.admin : appKey}`, "x-runway-app": appId, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });


const domains = [{ zoneId: "z1", name: "example.app", roles: ["dashboard" as const, "apps" as const] }];
const row = (extra: Record<string, unknown> = {}) => ({ domain: "leden.example.app", custom_domain: null, status: "running", cf_access: null, cf_access_domains: null, public_paths: null, public_ip_ranges: null, ...extra });
const rec = { base: { domains, dashboardHost: "runway.example.app", tunnelId: "tun-1", tunnelToken: "tok", access: { emailDomains: ["example.org"], allowedIdps: [] } } };

describe("validation", () => {
  it("normalises prefixes and refuses the dangerous ones", () => {
    expect(checkPublicPaths(["/api/webhook/", "/api/webhook", "/a/b"])).toEqual({ ok: true, paths: ["/a/b", "/api/webhook"] });
    expect(checkPublicPaths([])).toEqual({ ok: true, paths: [] });
    const err = (v: unknown) => (checkPublicPaths(v) as { error?: string }).error;
    expect(err("nope")).toBe("not_a_list");
    expect(err(["api"])).toBe("not_a_path");
    expect(err(["/"])).toBe("root");
    expect(err(["//"])).toBe("root");
    expect(err(["/api/*"])).toBe("wildcard");
    expect(err(["/a/../b"])).toBe("dots");
    expect(err(["/a//b"])).toBe("dots");
    expect(err(["/a/./b"])).toBe("dots");
    expect(err(["/a%2e%2e/b"])).toBe("bad_chars");
    expect(err(["/a b"])).toBe("bad_chars");
    expect(err(["/a?x=1"])).toBe("bad_chars");
    expect(err(["/" + "a".repeat(200)])).toBe("too_long");
    expect(err(Array.from({ length: 11 }, (_, i) => `/p${i}`))).toBe("too_many");
    expect(checkPublicPaths(Array.from({ length: 10 }, (_, i) => `/p${i}`)).ok).toBe(true);
  });
  it("accepts IPv4/IPv6 addresses and ranges, refuses garbage and 'everyone'", () => {
    expect(checkIpRanges(["203.0.113.0/24", "203.0.113.7", "2001:DB8::/32", "203.0.113.0/24"])).toEqual({ ok: true, ranges: ["2001:db8::/32", "203.0.113.0/24", "203.0.113.7"] });
    const err = (v: unknown) => (checkIpRanges(v) as { error?: string }).error;
    expect(err("x")).toBe("ip_not_a_list");
    expect(err(["300.1.1.1"])).toBe("ip_invalid");
    expect(err(["1.2.3.4/33"])).toBe("ip_invalid");
    expect(err(["::1/129"])).toBe("ip_invalid");
    expect(err(["1.2.3.4/8/8"])).toBe("ip_invalid");
    expect(err(["example.com"])).toBe("ip_invalid");
    expect(err(["0.0.0.0/0"])).toBe("ip_everyone");
    expect(err(["::/0"])).toBe("ip_everyone");
    expect(err(Array.from({ length: 51 }, (_, i) => `10.0.${i}.1`))).toBe("ip_too_many");
  });
  it("isPublicPath is segment-wise and never trusts escapes", () => {
    const p = ["/api/webhook"];
    expect(isPublicPath("/api/webhook", p)).toBe(true);
    expect(isPublicPath("/api/webhook/nl/submission-change?key=abc", p)).toBe(true);
    expect(isPublicPath("/api/webhooks", p)).toBe(false);
    expect(isPublicPath("/api", p)).toBe(false);
    expect(isPublicPath("/api/webhook/../admin", p)).toBe(false);
    expect(isPublicPath("/api/webhook/%2e%2e/admin", p)).toBe(false);
    expect(isPublicPath("/api//webhook/x", p)).toBe(false);
    expect(isPublicPath("/other?next=/api/webhook/", p)).toBe(false);
    expect(isPublicPath(undefined, p)).toBe(false);
    expect(isPublicPath("/api/webhook", [])).toBe(false);
  });
});

describe("the second Access application", () => {
  it("has host+prefix destinations and a bypass policy; with an IP list the policy lists the ranges", () => {
    const spec = appPublicPathsSpec(row({ public_paths: JSON.stringify(["/api/webhook"]) }), domains)!;
    expect(spec).toMatchObject({ name: "runway: leden.example.app (public)", destinations: ["leden.example.app/api/webhook"], decision: "bypass" });
    expect(accessBody(spec).policies).toMatchObject([{ decision: "bypass", include: [{ everyone: {} }] }]);
    const ip = appPublicPathsSpec(row({ public_paths: JSON.stringify(["/api/webhook"]), public_ip_ranges: JSON.stringify(["203.0.113.0/24", "2001:db8::/32"]) }), domains)!;
    expect(accessBody(ip).policies).toMatchObject([{ decision: "bypass", include: [{ ip: { ip: "203.0.113.0/24" } }, { ip: { ip: "2001:db8::/32" } }] }]);
  });
  it("covers the custom domain too, and is absent for a public app, without paths or outside managed domains", () => {
    const paths = JSON.stringify(["/a", "/b"]);
    expect(appPublicPathsSpec(row({ custom_domain: "x.example.app", public_paths: paths }), domains)?.destinations).toEqual(["leden.example.app/a", "leden.example.app/b", "x.example.app/a", "x.example.app/b"]);
    expect(appPublicPathsSpec(row({ cf_access: 0, public_paths: paths }), domains)).toBeNull();
    expect(appPublicPathsSpec(row(), domains)).toBeNull();
    expect(appPublicPathsSpec(row({ public_paths: "not json" }), domains)).toBeNull();
    expect(appPublicPathsSpec(row({ domain: "leden.elsewhere.nl", public_paths: paths }), domains)).toBeNull();
  });
});

describe("reconcile", () => {
  it("creates, updates and cleans up the application", async () => {
    const api = new FakeCloudflare();
    const docker = new FakeCfDocker();
    const run = (apps: ReturnType<typeof row>[]) => reconcileCloudflare({ ...rec.base, apps, api, docker });
    const names = () => api.accessApps.map((a) => a.name).sort();
    await run([row()]);
    expect(names()).toEqual(["runway: leden.example.app", "runway: runway.example.app", "runway: runway.example.app (api)"]);
    // paths added: the main application is untouched, a second one appears
    let r = await run([row({ public_paths: JSON.stringify(["/api/webhook"]) })]);
    expect(r.access?.created).toEqual(["runway: leden.example.app (public)"]);
    expect(api.accessApps.find((a) => a.name.endsWith("(public)"))?.spec.destinations).toEqual(["leden.example.app/api/webhook"]);
    // IP list added: updated in place
    r = await run([row({ public_paths: JSON.stringify(["/api/webhook"]), public_ip_ranges: JSON.stringify(["203.0.113.0/24"]) })]);
    expect(r.access?.updated).toEqual(["runway: leden.example.app (public)"]);
    // nothing changed: nothing happens
    r = await run([row({ public_paths: JSON.stringify(["/api/webhook"]), public_ip_ranges: JSON.stringify(["203.0.113.0/24"]) })]);
    expect([r.access?.created, r.access?.updated, r.access?.deleted]).toEqual([[], [], []]);
    // paths removed -> second application deleted
    r = await run([row()]);
    expect(r.access?.deleted).toEqual(["runway: leden.example.app (public)"]);
    // Access off (public app) -> both of the app's applications go
    await run([row({ public_paths: JSON.stringify(["/api/webhook"]) })]);
    r = await run([row({ cf_access: 0, public_paths: JSON.stringify(["/api/webhook"]) })]);
    expect(r.access?.deleted.sort()).toEqual(["runway: leden.example.app", "runway: leden.example.app (public)"]);
    // app deleted -> both go as well
    await run([row({ public_paths: JSON.stringify(["/api/webhook"]) })]);
    r = await run([]);
    expect(r.access?.deleted.sort()).toEqual(["runway: leden.example.app", "runway: leden.example.app (public)"]);
  });
  it("a quarantined app gets no application (no public path either)", async () => {
    const api = new FakeCloudflare();
    await reconcileCloudflare({ ...rec.base, apps: [row({ status: "quarantined", public_paths: JSON.stringify(["/x"]) })], api, docker: new FakeCfDocker() });
    expect(api.accessApps.map((a) => a.name).some((n) => n.includes("leden"))).toBe(false);
  });
});

describe("the origin check (Traefik forwardAuth)", () => {
  const check = (uri: string | undefined) => app.request(`/auth/cf-access/${appId}`, { headers: { host: "control:3000", ...(uri ? { "x-forwarded-uri": uri } : {}) } });
  it("lets a public path through without a JWT and keeps asking for one everywhere else", async () => {
    turnOn();
    setAppJwksFetcher(async () => [jwk]);
    db.prepare("INSERT OR REPLACE INTO cf_access_apps (name, access_id, aud, spec_hash) VALUES (?, 'i', 'AUD', 'h')").run("runway: leden.example.app");
    updateApp(appId, { public_paths: JSON.stringify(["/api/webhook"]) } as never);
    expect((await check("/api/webhook/nl/submission-change?key=k")).status).toBe(200);
    expect((await check("/api/webhooks")).status).toBe(403);
    expect((await check("/")).status).toBe(403);
    expect((await check("/api/webhook/%2e%2e/admin")).status).toBe(403);
    expect((await check("/api/webhook/../admin")).status).toBe(403);
    expect((await check(undefined)).status).toBe(403);
    // a valid login still works everywhere
    const ok = await app.request(`/auth/cf-access/${appId}`, { headers: { host: "control:3000", "x-forwarded-uri": "/", "cf-access-jwt-assertion": jwt("AUD") } });
    expect(ok.status).toBe(200);
    // no paths stored: nothing is public
    updateApp(appId, { public_paths: null } as never);
    expect((await check("/api/webhook/x")).status).toBe(403);
  });
  it("a public app (Access off) has no check at all, so the paths do not matter there", async () => {
    turnOn();
    updateApp(appId, { cf_access: 0, public_paths: JSON.stringify(["/api/webhook"]) } as never);
    expect((await check("/api/webhook/x")).status).toBe(403); // the route has no Access check in this state
  });
});

describe("REST: /app/public-paths", () => {
  it("an app key may read but not set; an administrator's token sets, validates and audits", async () => {
    turnOn();
    expect(await (await api("GET", "/app/public-paths", "key")).json()).toMatchObject({ paths: [], ip_ranges: [], access: true, cloudflare_enabled: true });
    expect((await api("PUT", "/app/public-paths", "key", { paths: ["/api/webhook/"] })).status).toBe(403);
    expect(getApp(appId)?.public_paths).toBeNull();
    const ok = await api("PUT", "/app/public-paths", "admin", { paths: ["/api/webhook/", "/api/webhook/"], ip_ranges: ["203.0.113.0/24"] });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toMatchObject({ paths: ["/api/webhook"], ip_ranges: ["203.0.113.0/24"] });
    expect(await (await api("GET", "/app/public-paths", "key")).json()).toMatchObject({ paths: ["/api/webhook"], ip_ranges: ["203.0.113.0/24"] });
    const audit = db.prepare("SELECT detail FROM audit_log WHERE action = 'app_public_paths_changed' ORDER BY rowid DESC LIMIT 1").get() as { detail: string };
    expect(audit.detail).toContain("paths=/api/webhook");
    expect(audit.detail).toContain("ip_ranges=203.0.113.0/24");
    // omitted fields are kept
    expect(await (await api("PUT", "/app/public-paths", "admin", { paths: ["/other"] })).json()).toMatchObject({ paths: ["/other"], ip_ranges: ["203.0.113.0/24"] });
    // no paths -> no IP list either
    expect(await (await api("PUT", "/app/public-paths", "admin", { paths: [] })).json()).toMatchObject({ paths: [], ip_ranges: [] });
    expect(getApp(appId)?.public_ip_ranges).toBeNull();
  });
  it("refuses bad input with a code and stores nothing", async () => {
    turnOn();
    for (const [body, code] of [
      [{ paths: ["/"] }, "root"],
      [{ paths: ["/a/*"] }, "wildcard"],
      [{ paths: ["/a/../b"] }, "dots"],
      [{ paths: "/a" }, "not_a_list"],
      [{ paths: ["/a"], ip_ranges: ["0.0.0.0/0"] }, "ip_everyone"],
      [{ paths: ["/a"], ip_ranges: ["nope"] }, "ip_invalid"],
    ] as const) {
      const r = await api("PUT", "/app/public-paths", "admin", body);
      expect(r.status, JSON.stringify(body)).toBe(400);
      expect(((await r.json()) as { code: string }).code).toBe(code);
    }
    expect(getApp(appId)?.public_paths).toBeNull();
  });
  it("with Cloudflare off it answers 409", async () => {
    expect((await api("PUT", "/app/public-paths", "admin", { paths: ["/a"] })).status).toBe(409);
  });
});

describe("the dashboard", () => {
  const page = async () => (await app.request(`/apps/${appId}`, { headers: { cookie: `runway_session=${sessions.root}` } })).text();
  it("an administrator saves, the section explains the own-check duty, a member cannot", async () => {
    turnOn();
    const html = await page();
    expect(html).toContain('id="public-paths"');
    expect(html).toContain("These paths need their own check in the app");
    expect(loc(await post("bob", `/apps/${appId}/public-paths`, { paths: "/api/webhook/" }))).toBe(`/apps/${appId}?error=cf_admin#public-paths`);
    expect(getApp(appId)?.public_paths).toBeNull();
    expect(loc(await post("root", `/apps/${appId}/public-paths`, { paths: "/api/webhook/\n/hooks", ip_ranges: "203.0.113.0/24\n2001:db8::/32" }))).toBe(`/apps/${appId}?saved=1#public-paths`);
    expect(getApp(appId)?.public_paths).toBe(JSON.stringify(["/api/webhook", "/hooks"]));
    expect(getApp(appId)?.public_ip_ranges).toBe(JSON.stringify(["2001:db8::/32", "203.0.113.0/24"]));
    expect(await page()).toContain("/api/webhook");
    expect(loc(await post("root", `/apps/${appId}/public-paths`, { paths: "/" }))).toBe(`/apps/${appId}?error=pp_root#public-paths`);
    expect(await (await app.request(`/apps/${appId}?error=pp_root`, { headers: { cookie: `runway_session=${sessions.root}` } })).text()).toContain("whole app public");
    expect(getApp(appId)?.public_paths).not.toBeNull(); // the refused save changed nothing
    expect(loc(await post("root", `/apps/${appId}/public-paths`, { paths: "" }))).toBe(`/apps/${appId}?saved=1#public-paths`);
    expect(getApp(appId)?.public_paths).toBeNull();
    expect(getApp(appId)?.public_ip_ranges).toBeNull();
  });
  it("with Cloudflare off there is no section and the form does nothing", async () => {
    expect(await page()).not.toContain('id="public-paths"');
    expect(loc(await post("root", `/apps/${appId}/public-paths`, { paths: "/a" }))).toBe("/");
    expect(getApp(appId)?.public_paths).toBeNull();
  });
});
