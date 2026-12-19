/** Per-app Cloudflare Access: toggle, the Traefik check endpoint, the REST API, and that "off" changes nothing. */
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
import { appAccessName, appAccessSpec, appUsesAccess } from "../cloudflare/access.js";
import { reconcileCloudflare } from "../cloudflare/reconcile.js";
import { appRouteNeedsCfAccess } from "../cloudflare/enforce.js";
import { buildAppRouteDoc } from "../deploy/gateway.js";
import { setAppJwksFetcher } from "./cf-access.js";
import type { Jwk } from "../cloudflare/jwt.js";

const CSRF = "test-csrf-token";
const TEAM = "wsv.cloudflareaccess.com";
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
  updateApp(a.id, { name: "Leden", runtime: "node", port: 3000, domain: "leden.wsvdebreek.app" } as never);
  appId = a.id;
  appKey = a.api_key;
  process.env.DASHBOARD_DOMAIN = "runway.wsvdebreek.app";
});

let fake: FakeCloudflare;
function turnOn() {
  saveCfSettings({ enabled: true, token: "t".repeat(40), accountId: "a".repeat(32), teamDomain: TEAM, emailDomains: "wsvdebreek.nl", originLocked: false });
  fake = new FakeCloudflare();
  fake.zones = [{ id: "z1", name: "wsvdebreek.app" }];
  setCloudflareApiFactory(() => fake);
  setCloudflaredDocker(new FakeCfDocker());
  addCfDomain("z1", "wsvdebreek.app", ["dashboard", "apps"]);
}
afterEach(() => {
  for (const k of ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_tunnel_id", "cf_tunnel_token", "base_domain"] as const) deleteSetting(k);
  db.exec("DELETE FROM cf_domains; DELETE FROM cf_access_apps");
  updateApp(appId, { cf_access: null, cf_access_domains: null } as never);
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

describe("with Cloudflare off nothing about an app changes", () => {
  it("the route has no Access check, the card is absent and the toggle does nothing", async () => {
    expect(appRouteNeedsCfAccess(appId)).toBe(false);
    const doc = buildAppRouteDoc({ appId, containerName: "c", domain: "leden.wsvdebreek.app", port: 3000 }) as any;
    expect(JSON.stringify(doc)).not.toContain("cf-access");
    expect(doc.http.routers[`app-${appId}`].middlewares).toEqual([`app-${appId}-stripuser`]);
    expect(await (await app.request(`/apps/${appId}`, { headers: { cookie: `runway_session=${sessions.root}` } })).text()).not.toContain("Cloudflare Access");
    expect(loc(await post("root", `/apps/${appId}/cf-access`, { enabled: "" }))).toBe("/");
    expect(getApp(appId)?.cf_access).toBeNull();
    expect((await api("PUT", "/app/access", "admin", { enabled: false })).status).toBe(409);
  });
  it("the Access endpoint refuses everything", async () => {
    const r = await app.request(`/auth/cf-access/${appId}`, { headers: { host: "control:3000", "cf-access-jwt-assertion": jwt("x") } });
    expect(r.status).toBe(403);
  });
});

describe("the app's Access application", () => {
  it("is on by default, covers host and custom domain inside managed domains, and uses an own list when set", () => {
    turnOn();
    const base = { domain: "leden.wsvdebreek.app", custom_domain: "leden.example.org", status: "running", cf_access: null, cf_access_domains: null };
    const inherited = { emailDomains: ["wsvdebreek.nl"], allowedIdps: [] };
    expect(appUsesAccess(base)).toBe(true);
    expect(appAccessSpec(base, [{ zoneId: "z1", name: "wsvdebreek.app", roles: ["apps"] }], inherited)).toMatchObject({ name: "runway: leden.wsvdebreek.app", destinations: ["leden.wsvdebreek.app"], emailDomains: ["wsvdebreek.nl"] });
    expect(appAccessSpec({ ...base, cf_access_domains: "roamler.com" }, [{ zoneId: "z1", name: "wsvdebreek.app", roles: ["apps"] }], inherited)?.emailDomains).toEqual(["roamler.com"]);
    expect(appAccessSpec({ ...base, cf_access: 0 }, [{ zoneId: "z1", name: "wsvdebreek.app", roles: ["apps"] }], inherited)).toBeNull();
    expect(appAccessSpec({ ...base, domain: "x.elsewhere.nl", custom_domain: null }, [{ zoneId: "z1", name: "wsvdebreek.app", roles: ["apps"] }], inherited)).toBeNull();
  });

  it("reconcile creates it, and only then does the route ask for the JWT check", async () => {
    turnOn();
    expect(appRouteNeedsCfAccess(appId)).toBe(false); // no Access application yet: never lock an app out
    let refreshed = 0;
    const res = await reconcileCloudflare({
      api: fake,
      docker: new FakeCfDocker(),
      domains: [{ zoneId: "z1", name: "wsvdebreek.app", roles: ["dashboard", "apps"] }],
      dashboardHost: "runway.wsvdebreek.app",
      apps: [getApp(appId)!],
      tunnelId: "tun-1",
      tunnelToken: "tok",
      access: { emailDomains: ["wsvdebreek.nl"], allowedIdps: [] },
      refreshRoutes: async () => { refreshed++; return [appId]; },
    });
    expect(res.errors).toEqual([]);
    expect(fake.accessApps.map((a) => a.name).sort()).toEqual(["runway: leden.wsvdebreek.app", "runway: runway.wsvdebreek.app", "runway: runway.wsvdebreek.app (api)"]);
    expect(refreshed).toBe(1);
    expect(appRouteNeedsCfAccess(appId)).toBe(true);
    const doc = buildAppRouteDoc({ appId, containerName: "c", domain: "leden.wsvdebreek.app", port: 3000, cfAccess: true }) as any;
    expect(doc.http.routers[`app-${appId}`].middlewares).toEqual([`app-${appId}-stripuser`, `app-${appId}-cfaccess`]);
    expect(doc.http.middlewares[`app-${appId}-cfaccess`].forwardAuth).toEqual({ address: `http://control:3000/auth/cf-access/${appId}`, trustForwardHeader: false });
  });

  it("making the app public removes its Access application and the check", async () => {
    turnOn();
    const input = { api: fake, docker: new FakeCfDocker(), domains: [{ zoneId: "z1", name: "wsvdebreek.app", roles: ["apps" as const] }], tunnelId: "t", tunnelToken: "k", access: { emailDomains: ["wsvdebreek.nl"], allowedIdps: [] } };
    await reconcileCloudflare({ ...input, apps: [getApp(appId)!] });
    updateApp(appId, { cf_access: 0 } as never);
    const r = await reconcileCloudflare({ ...input, apps: [getApp(appId)!] });
    expect(r.access?.deleted).toEqual(["runway: leden.wsvdebreek.app"]);
    expect(appRouteNeedsCfAccess(appId)).toBe(false);
  });
});

describe("GET /auth/cf-access/:appId (Traefik's check)", () => {
  async function ready() {
    turnOn();
    await reconcileCloudflare({ api: fake, docker: new FakeCfDocker(), domains: [{ zoneId: "z1", name: "wsvdebreek.app", roles: ["apps"] }], apps: [getApp(appId)!], tunnelId: "t", tunnelToken: "k", access: { emailDomains: ["wsvdebreek.nl"], allowedIdps: [] } });
    setAppJwksFetcher(async () => [jwk]);
    return fake.accessApps.find((a) => a.name === "runway: leden.wsvdebreek.app")!.aud;
  }
  const ask = (headers: Record<string, string>, id = appId) => app.request(`/auth/cf-access/${id}`, { headers: { host: "control:3000", ...headers } });

  it("200 for this app's token; 403 for none, another app's audience, a forged forwarded host, an unknown app", async () => {
    const aud = await ready();
    expect((await ask({ "cf-access-jwt-assertion": jwt(aud) })).status).toBe(200);
    expect((await ask({})).status).toBe(403);
    expect((await ask({ "cf-access-jwt-assertion": jwt("aud-of-another-app") })).status).toBe(403);
    expect((await ask({ "cf-access-jwt-assertion": "a.b.c" })).status).toBe(403);
    expect((await ask({ "x-forwarded-host": "other.example.com" })).status).toBe(403);
    expect((await ask({ "cf-access-jwt-assertion": jwt(aud) }, "nosuchapp")).status).toBe(403);
  });
  it("is for Traefik only: the dashboard host answers 404", async () => {
    await ready();
    expect((await app.request(`/auth/cf-access/${appId}`, { headers: { host: "runway.wsvdebreek.app" } })).status).toBe(404);
  });
});

describe("dashboard toggle POST /apps/:id/cf-access", () => {
  it("an administrator makes an app public and back; it is audited", async () => {
    turnOn();
    expect(loc(await post("root", `/apps/${appId}/cf-access`, { enabled: "", domains: "" }))).toBe(`/apps/${appId}?saved=1#cloudflare`);
    expect(getApp(appId)?.cf_access).toBe(0);
    expect(await (await app.request(`/apps/${appId}`, { headers: { cookie: `runway_session=${sessions.root}` } })).text()).toContain("public on purpose");
    await post("root", `/apps/${appId}/cf-access`, { enabled: "1", domains: "Roamler.com" });
    expect(getApp(appId)).toMatchObject({ cf_access: 1, cf_access_domains: "roamler.com" });
    const row = db.prepare(`SELECT detail FROM audit_log WHERE action = 'app_cf_access_changed' ORDER BY id DESC LIMIT 1`).get() as { detail: string };
    expect(row.detail).toContain("domains=roamler.com");
  });
  it("the owner may narrow the domains but not make the app public", async () => {
    turnOn();
    expect(loc(await post("bob", `/apps/${appId}/cf-access`, { enabled: "", domains: "" }))).toBe(`/apps/${appId}?error=cf_admin#cloudflare`);
    expect(getApp(appId)?.cf_access).toBeNull();
    await post("bob", `/apps/${appId}/cf-access`, { enabled: "1", domains: "wsvdebreek.nl" });
    expect(getApp(appId)?.cf_access_domains).toBe("wsvdebreek.nl");
  });
  it("a bad e-mail domain stores nothing", async () => {
    turnOn();
    expect(loc(await post("root", `/apps/${appId}/cf-access`, { enabled: "1", domains: "nope" }))).toBe(`/apps/${appId}?error=cf_domains#cloudflare`);
    expect(getApp(appId)?.cf_access).toBeNull();
  });
});

describe("REST: /app/access and /cloudflare", () => {
  it("an admin token switches an app public; an app key can read and narrow but not make it public", async () => {
    turnOn();
    expect(await (await api("GET", "/app/access", "key")).json()).toMatchObject({ access: true, cloudflare_enabled: true });
    expect((await api("PUT", "/app/access", "key", { enabled: false })).status).toBe(403);
    expect((await api("PUT", "/app/access", "key", { allowed_email_domains: ["roamler.com"] })).status).toBe(200);
    expect((await api("PUT", "/app/access", "key", { allowed_email_domains: ["bad"] })).status).toBe(400);
    expect(await (await api("PUT", "/app/access", "admin", { enabled: false })).json()).toMatchObject({ access: false });
  });
  it("domains and sync are for administrators with a user token only", async () => {
    turnOn();
    expect((await api("GET", "/cloudflare", "key")).status).toBe(403);
    const list = await (await api("GET", "/cloudflare", "admin")).json();
    expect(list).toMatchObject({ enabled: true, domains: [{ name: "wsvdebreek.app", roles: ["dashboard", "apps"] }] });
    expect(await (await api("PUT", "/cloudflare/domains/wsvdebreek.app", "admin", { roles: ["own"] })).json()).toEqual({ name: "wsvdebreek.app", roles: ["own"] });
    expect((await api("PUT", "/cloudflare/domains/wsvdebreek.app", "admin", { roles: ["bogus"] })).status).toBe(400);
    expect((await api("PUT", "/cloudflare/domains/unknown.app", "admin", { roles: ["own"] })).status).toBe(404);
    expect((await api("POST", "/cloudflare/sync", "admin", {})).status).toBe(409); // no tunnel yet
    expect((await api("DELETE", "/cloudflare/domains/wsvdebreek.app", "admin")).status).toBe(200);
    expect(await (await api("GET", "/cloudflare", "admin")).json()).toMatchObject({ domains: [] });
  });
  it("with Cloudflare off the domain routes answer 409", async () => {
    expect((await api("PUT", "/cloudflare/domains/x.app", "admin", { roles: ["own"] })).status).toBe(409);
    expect((await api("POST", "/cloudflare/sync", "admin", {})).status).toBe(409);
  });
});
