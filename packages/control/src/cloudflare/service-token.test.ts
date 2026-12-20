/**
 * "API and MCP only with a Cloudflare service token": off by default and then nothing changes;
 * on, /api/v1 and /mcp leave the bypass and need the service token's Access JWT, llms.txt stays open.
 */
import { generateKeyPairSync, createSign } from "node:crypto";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { Hono } from "hono";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { deleteSetting, getSetting, setSetting } from "../db/settings.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { FakeCloudflare } from "./fake.js";
import { FakeCfDocker } from "./fake-cloudflared.js";
import { accessName, dashboardAccessSpecs, specHash } from "./access.js";
import { accessBody, SERVICE_TOKEN_NAME } from "./api.js";
import { reconcileCloudflare } from "./reconcile.js";
import { saveCfSettings, setCloudflareApiFactory } from "./config.js";
import { setCloudflaredDocker } from "./cloudflared.js";
import { addCfDomain } from "./domains.js";
import { cfAccessGuard, isBypassPath, isServicePath, setJwksFetcher } from "../middleware/cf-access.js";
import type { Jwk } from "./jwt.js";

const TEAM = "work.cloudflareaccess.com";
const HOST = "runway.example.app";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk: Jwk = { ...(publicKey.export({ format: "jwk" }) as unknown as Jwk), kid: "k1" };
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const now = Math.floor(Date.now() / 1000);
function sign(aud: string, extra: Record<string, unknown> = {}) {
  const data = `${b64({ alg: "RS256", kid: "k1" })}.${b64({ iss: `https://${TEAM}`, aud: [aud], exp: now + 600, ...extra })}`;
  return `${data}.${createSign("RSA-SHA256").update(data).sign(privateKey).toString("base64url")}`;
}
const keys = async () => [jwk];

let adminSession = "";
let memberSession = "";
beforeAll(async () => {
  migrate();
  adminSession = createSession((await createUser("root", "pw-root-123456", "admin")).id).token;
  memberSession = createSession((await createUser("mel", "pw-mel-1234567", "member")).id).token;
});

const policy = { emailDomains: ["example.org"], allowedIdps: [] };

describe("the Access applications of the dashboard", () => {
  it("default: unchanged, one bypass application with the three paths", () => {
    const specs = dashboardAccessSpecs(HOST, policy);
    expect(specs.map((s) => s.name)).toEqual([accessName(HOST), accessName(HOST, " (api)")]);
    expect(specs[1]).toMatchObject({ decision: "bypass", destinations: [`${HOST}/api/v1`, `${HOST}/mcp`, `${HOST}/llms.txt`] });
  });

  it("with a service token: /api/v1 and /mcp need it, only /llms.txt is bypassed", () => {
    const specs = dashboardAccessSpecs(HOST, policy, "st-1");
    expect(specs.map((s) => s.name)).toEqual([accessName(HOST), accessName(HOST, " (api)"), accessName(HOST, " (docs)")]);
    expect(specs[1]).toMatchObject({ decision: "service", serviceTokenId: "st-1", destinations: [`${HOST}/api/v1`, `${HOST}/mcp`] });
    expect(specs[2]).toMatchObject({ decision: "bypass", destinations: [`${HOST}/llms.txt`] });
    expect(specHash(specs[1]!)).not.toBe(specHash(dashboardAccessSpecs(HOST, policy)[1]!)); // a change is a real update
    expect(specHash(specs[1]!)).not.toBe(specHash({ ...specs[1]!, serviceTokenId: "st-2" }));
  });

  it("the Cloudflare policy is non_identity with that token only, never everyone", () => {
    const body = accessBody(dashboardAccessSpecs(HOST, policy, "st-1")[1]!) as any;
    expect(body.policies).toHaveLength(1);
    expect(body.policies[0]).toMatchObject({ decision: "non_identity", include: [{ service_token: { token_id: "st-1" } }] });
    expect(JSON.stringify(body)).not.toContain("everyone");
    expect(() => accessBody({ name: "x", destinations: ["x"], decision: "service", emailDomains: [], allowedIdps: [] })).toThrow();
  });
});

describe("reconcile", () => {
  const domains = [{ zoneId: "z1", name: "example.app", roles: ["dashboard" as const, "apps" as const] }];
  const base = (fake: FakeCloudflare, extra: Record<string, unknown> = {}) =>
    ({ api: fake, docker: new FakeCfDocker(), domains, dashboardHost: HOST, apps: [], tunnelId: "t1", tunnelToken: "tok", access: policy, ...extra }) as never;
  afterEach(() => {
    deleteSetting("cf_api_service_applied");
    db.exec("DELETE FROM cf_access_apps");
  });

  it("moves the API paths from bypass to the service policy, marks it applied, and back again", async () => {
    const fake = new FakeCloudflare();
    expect((await reconcileCloudflare(base(fake))).errors).toEqual([]);
    expect(fake.accessApps.find((a) => a.name.endsWith("(api)"))?.spec.decision).toBe("bypass");
    expect(getSetting("cf_api_service_applied")).toBeUndefined();

    const on = await reconcileCloudflare(base(fake, { apiServiceTokenId: "st-1" }));
    expect(on.errors).toEqual([]);
    expect(fake.accessApps.find((a) => a.name.endsWith("(api)"))?.spec).toMatchObject({ decision: "service", serviceTokenId: "st-1" });
    expect(fake.accessApps.find((a) => a.name.endsWith("(docs)"))?.spec.decision).toBe("bypass");
    expect(getSetting("cf_api_service_applied")).toBe("1");

    await reconcileCloudflare(base(fake));
    expect(fake.accessApps.find((a) => a.name.endsWith("(api)"))?.spec.decision).toBe("bypass");
    expect(fake.accessApps.some((a) => a.name.endsWith("(docs)"))).toBe(false); // removed again
    expect(getSetting("cf_api_service_applied")).toBeUndefined();
  });
});

describe("the guard", () => {
  const guarded = new Hono();
  guarded.use(cfAccessGuard);
  guarded.all("*", (c) => c.text("ok"));
  const ask = (path: string, headers: Record<string, string> = {}) => guarded.request(path, { headers: { host: HOST, ...headers } });
  const setup = (service: boolean, applied = true) => {
    setSetting("cf_enabled", "1");
    setSetting("cf_team_domain", TEAM);
    process.env.DASHBOARD_DOMAIN = HOST;
    setJwksFetcher(keys);
    const put = db.prepare(`INSERT OR REPLACE INTO cf_access_apps (name, access_id, aud, spec_hash) VALUES (?, 'i', ?, 'h')`);
    put.run(accessName(HOST), "aud-main");
    put.run(accessName(HOST, " (api)"), "aud-api");
    if (service) setSetting("cf_api_service_token_id", "st-1");
    if (service && applied) setSetting("cf_api_service_applied", "1");
  };
  afterEach(() => {
    for (const k of ["cf_enabled", "cf_team_domain", "cf_api_service_token_id", "cf_api_service_applied"] as const) deleteSetting(k);
    db.exec("DELETE FROM cf_access_apps");
    delete process.env.DASHBOARD_DOMAIN;
    setJwksFetcher(null);
  });

  it("option off: the API paths pass without a token, as before", async () => {
    setup(false);
    expect((await ask("/api/v1/me")).status).toBe(200);
    expect((await ask("/mcp")).status).toBe(200);
    expect((await ask("/llms.txt")).status).toBe(200);
    expect((await ask("/login")).status).toBe(403);
  });

  it("option on: /api/v1 and /mcp answer 403 without the service token's JWT, 200 with it, llms.txt stays open", async () => {
    setup(true);
    for (const p of ["/api/v1/me", "/api/v1/app/deploy", "/mcp"]) {
      const none = await ask(p);
      expect(none.status, p).toBe(403);
      expect(await none.text()).toContain("service token");
      expect((await ask(p, { "cf-access-jwt-assertion": "x.y.z" })).status).toBe(403);
      // a dashboard login JWT (the other application's audience) is not enough for the API
      expect((await ask(p, { "cf-access-jwt-assertion": sign("aud-main", { email: "a@example.org" }) })).status, p).toBe(403);
      expect((await ask(p, { "cf-access-jwt-assertion": sign("aud-api", { common_name: "client-1.access", type: "app" }) })).status, p).toBe(200);
    }
    expect((await ask("/llms.txt")).status).toBe(200);
    expect((await ask("/login")).status).toBe(403); // the dashboard still needs its own login JWT
    expect((await ask("/login", { "cf-access-jwt-assertion": sign("aud-main") })).status).toBe(200);
  });

  it("is not enforced until Cloudflare really has the policy (no lockout in between)", async () => {
    setup(true, false);
    expect((await ask("/api/v1/me")).status).toBe(200);
  });

  it("other hosts are not affected, and the path helpers are exact", async () => {
    setup(true);
    expect((await ask("/api/v1/me", { host: "control:3000" })).status).toBe(200);
    expect(isServicePath("/api/v1")).toBe(true);
    expect(isServicePath("/api/v1/app")).toBe(true);
    expect(isServicePath("/mcpx")).toBe(false);
    expect(isBypassPath("/llms.txt", true)).toBe(true);
    expect(isBypassPath("/api/v1/me", true)).toBe(false);
    expect(isBypassPath("/api/v1/me", false)).toBe(true);
  });
});

describe("the settings action", () => {
  const CSRF = "csrf-x";
  let fake: FakeCloudflare;
  const post = (who: string, action: string) =>
    app.request("/settings/cloudflare/api-service-token", {
      method: "POST",
      headers: { cookie: `runway_session=${who}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ action, _csrf: CSRF }).toString(),
    });
  const settingsPage = async () => (await app.request("/settings", { headers: { cookie: `runway_session=${adminSession}` } })).text();
  const loc = (r: Response) => r.headers.get("location") ?? "";
  function cfOn() {
    saveCfSettings({ enabled: true, token: "t".repeat(40), accountId: "a".repeat(32), teamDomain: TEAM, emailDomains: "example.org", originLocked: false });
    fake = new FakeCloudflare();
    fake.zones = [{ id: "z1", name: "example.app" }];
    setCloudflareApiFactory(() => fake);
    setCloudflaredDocker(new FakeCfDocker());
    addCfDomain("z1", "example.app", ["dashboard", "apps"]);
  }
  afterEach(() => {
    for (const k of ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_api_service_token_id", "cf_api_service_token_client_id"] as const) deleteSetting(k);
    db.exec("DELETE FROM cf_domains");
    setCloudflareApiFactory(null);
    setCloudflaredDocker(null);
  });

  it("is off by default and the page says what it does", async () => {
    cfOn();
    const html = await settingsPage();
    expect(html).toContain("API and MCP only with a Cloudflare service token");
    expect(html).toContain("Turn on and create the token");
    expect(getSetting("cf_api_service_token_id")).toBeUndefined();
  });

  it("on: creates the token, shows the secret once, audits without it; off deletes it", async () => {
    cfOn();
    expect(loc(await post(adminSession, "on"))).toContain("saved=1");
    expect(fake.calls).toContain(`createServiceToken ${SERVICE_TOKEN_NAME}`);
    const id = getSetting("cf_api_service_token_id")!;
    expect(id).toMatch(/^st-/);
    const html = await settingsPage();
    expect(html).toContain("CF-Access-Client-Id: client-");
    expect(html).toContain("CF-Access-Client-Secret: secret-");
    const audit = db.prepare("SELECT detail FROM audit_log WHERE action = 'cloudflare_api_service_token_on'").all() as Array<{ detail: string }>;
    expect(audit).toHaveLength(1);
    expect(audit[0]!.detail).not.toContain("secret");
    expect(JSON.stringify(db.prepare("SELECT * FROM settings").all())).not.toContain("secret-"); // never stored

    await post(adminSession, "rotate");
    expect(fake.calls).toContain(`deleteServiceToken ${id}`);
    expect(getSetting("cf_api_service_token_id")).not.toBe(id);

    await post(adminSession, "off");
    expect(getSetting("cf_api_service_token_id")).toBeUndefined();
    expect(fake.serviceTokens).toEqual([]);
    expect(await settingsPage()).not.toContain("Copy these now");
  });

  it("only an administrator, only with Cloudflare on", async () => {
    cfOn();
    expect(loc(await post(memberSession, "on"))).not.toContain("saved=1");
    expect(getSetting("cf_api_service_token_id")).toBeUndefined();
    deleteSetting("cf_enabled");
    expect(loc(await post(adminSession, "on"))).toContain("cf_service_off");
  });

  it("a Cloudflare error changes nothing", async () => {
    cfOn();
    fake.createServiceToken = async () => { throw new Error("boom"); };
    expect(loc(await post(adminSession, "on"))).toContain("cf_service_api");
    expect(getSetting("cf_api_service_token_id")).toBeUndefined();
  });
});
