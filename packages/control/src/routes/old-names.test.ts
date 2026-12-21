/**
 * Old names of an app: the REST API, what the gateway writes, when serving is allowed,
 * and that nothing about an old name reaches Cloudflare DNS, tunnel or Access.
 */
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import * as yaml from "js-yaml";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createApp, getApp, updateApp } from "../db/apps.js";
import { deleteSetting } from "../db/settings.js";
import { createUser } from "../db/users.js";
import { createUserToken } from "../db/user-tokens.js";
import { resetTokenLimits } from "../middleware/token-limit.js";
import { FakeCloudflare } from "../cloudflare/fake.js";
import { FakeCfDocker } from "../cloudflare/fake-cloudflared.js";
import { saveCfSettings, setCloudflareApiFactory } from "../cloudflare/config.js";
import { setCloudflaredDocker } from "../cloudflare/cloudflared.js";
import { addCfDomain } from "../cloudflare/domains.js";
import { desiredHosts } from "../cloudflare/dns.js";
import { buildIngress } from "../cloudflare/ingress.js";
import { appAccessSpec } from "../cloudflare/access.js";
import { reconcileCloudflare } from "../cloudflare/reconcile.js";
import { buildAppRouteDoc } from "../deploy/gateway.js";
import { computeOldNamePlan, servedOldNamesFor } from "../deploy/old-names-plan.js";
import { syncOldNames } from "../deploy/old-names-sync.js";
import { setRedirectorDocker, type RedirectorDocker, type RedirectorSpec, type RedirectorState } from "../deploy/redirector.js";
import { isDomainTaken, getAppByDomain } from "../db/apps.js";
import { listOldNamesForApp } from "../db/old-names.js";

const GATEWAY = process.env.GATEWAY_CONFIG_DIR!;
const REDIRECTOR = process.env.REDIRECTOR_CONFIG_DIR!;
let appId = "";
let otherId = "";
let appKey = "";
let adminToken = "";

class FakeRedirectorDocker implements RedirectorDocker {
  state: RedirectorState | null = null;
  calls: string[] = [];
  async inspect() { return this.state; }
  async remove() { this.calls.push("remove"); this.state = null; }
  async hasImage() { return true; }
  async pull() {}
  async ensureNetwork() {}
  async createAndStart(s: RedirectorSpec) { this.calls.push(`start ${s.configHash}`); this.state = { running: true, image: s.image, configHash: s.configHash }; }
}
let rd: FakeRedirectorDocker;

beforeAll(async () => {
  migrate();
  const admin = await createUser("root", "pw-root-123456", "admin");
  adminToken = createUserToken(admin.id, "a", "admin", 30).token;
  const a = createApp({ id: admin.id, username: "root" });
  updateApp(a.id, { name: "Locatie", runtime: "node", port: 3000, domain: "locatie.example.app" } as never);
  appId = a.id;
  appKey = a.api_key;
  const b = createApp({ id: admin.id, username: "root" });
  updateApp(b.id, { name: "Other", runtime: "node", port: 3000, domain: "other.example.app" } as never);
  otherId = b.id;
  process.env.DASHBOARD_DOMAIN = "runway.example.app";
});

beforeEach(() => {
  rd = new FakeRedirectorDocker();
  setRedirectorDocker(rd);
});
afterEach(() => {
  db.exec("DELETE FROM app_old_names; DELETE FROM cf_domains; DELETE FROM cf_access_apps");
  for (const k of ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_tunnel_id", "cf_tunnel_token", "cf_origin_locked", "base_domain"] as const) deleteSetting(k);
  updateApp(appId, { custom_domain: null, cf_access: null, sso_enabled: 0 } as never);
  setCloudflareApiFactory(null);
  setCloudflaredDocker(null);
  setRedirectorDocker(null);
  resetTokenLimits();
});

const api = (method: string, path: string, body?: unknown, id = appId) =>
  app.request(`/api/v1${path}`, {
    method,
    headers: { authorization: `Bearer ${adminToken}`, "x-runway-app": id, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
const json = async (r: Response) => (await r.json()) as any;
const routesFile = () => (existsSync(join(GATEWAY, "old-names.yml")) ? (yaml.load(readFileSync(join(GATEWAY, "old-names.yml"), "utf8")) as any) : null);

function cfOn(originLocked = false) {
  saveCfSettings({ enabled: true, token: "t".repeat(40), accountId: "a".repeat(32), teamDomain: "work.cloudflareaccess.com", emailDomains: "example.org", originLocked });
  const fake = new FakeCloudflare();
  fake.zones = [{ id: "z1", name: "example.app" }];
  setCloudflareApiFactory(() => fake);
  setCloudflaredDocker(new FakeCfDocker());
  addCfDomain("z1", "example.app", ["dashboard", "apps"]);
  return fake;
}

describe("adding and removing an old name", () => {
  it("stores it, writes a redirect route to the new name, and lists it", async () => {
    const r = await api("PUT", "/app/old-names", { host: "Locatie.Apps.Example.org." });
    expect(r.status).toBe(200);
    const body = await json(r);
    expect(body.names).toEqual([{ host: "locatie.apps.example.org", mode: "redirect", effective: "redirect" }]);
    expect(body.target).toBe("locatie.example.app");
    expect(body.answered_by).toBe("gateway");
    const doc = routesFile();
    expect(JSON.stringify(doc)).toContain("https://locatie.example.app$1");
    expect(JSON.stringify(doc)).toContain("noop@internal");
    expect((await json(await api("GET", "/app/old-names"))).names).toHaveLength(1);
  });

  it("removing it removes the route file", async () => {
    await api("PUT", "/app/old-names", { host: "old.apps.example.org" });
    expect(routesFile()).not.toBeNull();
    const r = await api("DELETE", "/app/old-names", { host: "old.apps.example.org" });
    expect(r.status).toBe(200);
    expect((await json(r)).names).toEqual([]);
    expect(routesFile()).toBeNull();
    expect((await api("DELETE", "/app/old-names", { host: "old.apps.example.org" })).status).toBe(404);
  });

  it("follows the app: a new custom domain becomes the redirect target", async () => {
    await api("PUT", "/app/old-names", { host: "old.apps.example.org" });
    await api("PUT", "/app/domain", { custom_domain: "locatie.example.org" });
    expect(JSON.stringify(routesFile())).toContain("https://locatie.example.org$1");
    expect(JSON.stringify(routesFile())).not.toContain("locatie.example.app$1");
  });

  it.each([
    ["junk", "not a host!", "format"],
    ["an address", "10.0.0.1", "format"],
    ["a wildcard", "*.example.org", "format"],
    ["no dot", "localhost", "format"],
    ["the dashboard", "runway.example.app", "reserved"],
    ["the app's own name", "locatie.example.app", "same_as_current"],
    ["another app's name", "other.example.app", "conflict"],
  ])("refuses %s", async (_n, host, code) => {
    const r = await api("PUT", "/app/old-names", { host });
    expect(r.status).toBe(400);
    expect((await json(r)).code ?? "conflict").toBe(code);
    expect(listOldNamesForApp(appId)).toEqual([]);
  });

  it("refuses the base domain itself, and a name another app already has as old name", async () => {
    updateApp(appId, {} as never);
    const { setSetting } = await import("../db/settings.js");
    setSetting("base_domain", "apps.example.org");
    expect((await json(await api("PUT", "/app/old-names", { host: "apps.example.org" }))).code).toBe("reserved");
    expect((await api("PUT", "/app/old-names", { host: "shared.example.org" })).status).toBe(200);
    expect((await api("PUT", "/app/old-names", { host: "shared.example.org" }, otherId)).status).toBe(400);
  });

  it("an old name cannot later be taken as anyone's name (no hijack of a redirect)", async () => {
    await api("PUT", "/app/old-names", { host: "taken.apps.example.org" });
    expect(isDomainTaken("taken.apps.example.org", otherId)).toBe(true);
    expect((await api("PUT", "/app/domain", { custom_domain: "taken.apps.example.org" }, otherId)).status).toBe(400);
    expect(getAppByDomain("taken.apps.example.org")).toBeUndefined(); // and it does not map to the app for sign-in either
  });

  it("limits the number per app", async () => {
    for (let i = 0; i < 10; i++) expect((await api("PUT", "/app/old-names", { host: `n${i}.apps.example.org` })).status).toBe(200);
    const r = await api("PUT", "/app/old-names", { host: "n10.apps.example.org" });
    expect((await json(r)).code).toBe("too_many");
  });

  it("a trashed app answers nowhere", async () => {
    await api("PUT", "/app/old-names", { host: "trash.apps.example.org" });
    updateApp(appId, { deleted_at: new Date().toISOString() } as never);
    try {
      expect(computeOldNamePlan().redirects).toEqual([]);
      await syncOldNames();
      expect(routesFile()).toBeNull();
    } finally {
      db.prepare("UPDATE apps SET deleted_at = NULL WHERE id = ?").run(appId);
    }
  });
});

describe("serving an old name (instead of redirecting)", () => {
  it("is allowed for a public app and then joins the app's own router", async () => {
    const r = await api("PUT", "/app/old-names", { host: "serve.apps.example.org", mode: "serve" });
    expect(r.status).toBe(200);
    expect((await json(r)).names[0]).toMatchObject({ mode: "serve", effective: "serve" });
    expect(servedOldNamesFor(appId)).toEqual(["serve.apps.example.org"]);
    expect(routesFile()).toBeNull(); // no redirect file: it is served
    const doc = buildAppRouteDoc({ appId, containerName: "c", domain: "locatie.example.app", port: 3000, servedHosts: servedOldNamesFor(appId) }) as any;
    expect(doc.http.routers[`app-${appId}`].rule).toBe("Host(`locatie.example.app`) || Host(`serve.apps.example.org`)");
    expect(doc.http.routers[`app-${appId}-blockmeta`].rule).toContain("serve.apps.example.org");
  });

  it("is refused for an app behind Cloudflare Access (the default with Cloudflare on), and for an SSO app", async () => {
    cfOn();
    const r = await api("PUT", "/app/old-names", { host: "serve.apps.example.org", mode: "serve" });
    expect(r.status).toBe(400);
    expect((await json(r)).code).toBe("serve_needs_public_app");
    updateApp(appId, { cf_access: 0 } as never);
    expect((await api("PUT", "/app/old-names", { host: "serve.apps.example.org", mode: "serve" })).status).toBe(200);
    updateApp(appId, { sso_enabled: 1 } as never);
    expect((await json(await api("PUT", "/app/old-names", { host: "serve2.apps.example.org", mode: "serve" }))).code).toBe("serve_not_with_sso");
  });

  it("falls back to a redirect by itself when the app stops being public", async () => {
    cfOn();
    updateApp(appId, { cf_access: 0 } as never);
    await api("PUT", "/app/old-names", { host: "serve.apps.example.org", mode: "serve" });
    expect(servedOldNamesFor(appId)).toEqual(["serve.apps.example.org"]);
    updateApp(appId, { cf_access: null } as never); // Access on again
    expect(servedOldNamesFor(appId)).toEqual([]);
    expect(computeOldNamePlan().redirects).toEqual([{ host: "serve.apps.example.org", target: "locatie.example.app" }]);
    const view = await json(await api("GET", "/app/old-names"));
    expect(view.names[0]).toMatchObject({ mode: "serve", effective: "redirect" });
  });

  it("an SSO app never serves a stored 'serve' name", async () => {
    await api("PUT", "/app/old-names", { host: "serve.apps.example.org", mode: "serve" });
    updateApp(appId, { sso_enabled: 1 } as never);
    expect(servedOldNamesFor(appId)).toEqual([]);
  });
});

describe("a 'serve' name must turn into a redirect the moment the app stops being public (no 404 gap)", () => {
  const SERVE = "serve.apps.example.org";
  const redirectsToApp = () => {
    const routes = routesFile();
    const serialized = JSON.stringify(routes);
    if (!serialized.includes(`https://locatie.example.app$1`)) return false;

    const hosts: string[] = [];
    const visit = (value: unknown) => {
      if (typeof value === "string") {
        try {
          hosts.push(new URL(value).host);
        } catch {
          // not a URL; ignore
        }
        return;
      }
      if (Array.isArray(value)) {
        for (const item of value) visit(item);
        return;
      }
      if (value && typeof value === "object") {
        for (const v of Object.values(value as Record<string, unknown>)) visit(v);
      }
    };

    visit(routes);
    return hosts.includes(SERVE);
  };

  async function servingPublicApp() {
    cfOn();
    updateApp(appId, { cf_access: 0 } as never);
    expect((await api("PUT", "/app/old-names", { host: SERVE, mode: "serve" })).status).toBe(200);
    expect(routesFile()).toBeNull(); // served by the app's own router, no redirect yet
  }

  it("REST: PUT /app/access {enabled:true} writes the redirect route right away", async () => {
    await servingPublicApp();
    expect((await api("PUT", "/app/access", { enabled: true })).status).toBe(200);
    expect(servedOldNamesFor(appId)).toEqual([]);
    expect(redirectsToApp()).toBe(true);
  });

  it("dashboard: the Access form does the same", async () => {
    await servingPublicApp();
    const { createSession } = await import("../db/sessions.js");
    const root = db.prepare("SELECT id FROM users WHERE username = 'root'").get() as { id: string };
    const t = createSession(root.id).token;
    const r = await app.request(`/apps/${appId}/cf-access`, {
      method: "POST",
      headers: { cookie: `runway_session=${t}; runway_csrf=c`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ enabled: "1", domains: "", _csrf: "c" }).toString(),
    });
    expect(r.headers.get("location")).toContain("saved=1");
    expect(redirectsToApp()).toBe(true);
  });

  it("single sign-on switched on (REST and dashboard) writes the redirect route right away", async () => {
    // Cloudflare off: a plain app serves its old name; SSO then makes it a redirect.
    expect((await api("PUT", "/app/old-names", { host: SERVE, mode: "serve" })).status).toBe(200);
    expect(routesFile()).toBeNull();
    const { setSetting } = await import("../db/settings.js");
    setSetting("oauth_google_client_id", "id");
    setSetting("oauth_google_client_secret", "secret");
    const r = await api("PUT", "/app/sso", { enabled: true, allowed_emails: ["a@example.org"] });
    expect(r.status).toBe(200);
    expect(redirectsToApp()).toBe(true);
    // and back: serving again once SSO is off
    updateApp(appId, { sso_enabled: 0 } as never);
    await syncOldNames();
    expect(routesFile()).toBeNull();
    const { createSession } = await import("../db/sessions.js");
    const root = db.prepare("SELECT id FROM users WHERE username = 'root'").get() as { id: string };
    const t = createSession(root.id).token;
    await app.request(`/apps/${appId}/sso`, {
      method: "POST",
      headers: { cookie: `runway_session=${t}; runway_csrf=c`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ enabled: "1", _csrf: "c" }).toString(),
    });
    expect(redirectsToApp()).toBe(true);
    deleteSetting("oauth_google_client_id");
    deleteSetting("oauth_google_client_secret");
  });

  it("switching Cloudflare on in Settings (which makes the app non-public) writes the redirect route right away", async () => {
    expect((await api("PUT", "/app/old-names", { host: SERVE, mode: "serve" })).status).toBe(200);
    expect(routesFile()).toBeNull();
    const fake = new FakeCloudflare();
    fake.zones = [{ id: "z1", name: "example.app" }];
    setCloudflareApiFactory(() => fake);
    setCloudflaredDocker(new FakeCfDocker());
    const { createSession } = await import("../db/sessions.js");
    const root = db.prepare("SELECT id FROM users WHERE username = 'root'").get() as { id: string };
    const t = createSession(root.id).token;
    const r = await app.request("/settings/cloudflare", {
      method: "POST",
      headers: { cookie: `runway_session=${t}; runway_csrf=c`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ enabled: "1", api_token: "t".repeat(40), account_id: "a".repeat(32), team_domain: "work.cloudflareaccess.com", email_domains: "example.org", _csrf: "c" }).toString(),
    });
    expect(r.headers.get("location")).toContain("saved=1");
    expect(servedOldNamesFor(appId)).toEqual([]);
    expect(redirectsToApp()).toBe(true);
  });
});

describe("with Cloudflare on and the ports closed: the redirector", () => {
  it("takes the names over: the gateway writes nothing, the redirector gets a Caddyfile and starts", async () => {
    await api("PUT", "/app/old-names", { host: "old.apps.example.org" });
    expect(routesFile()).not.toBeNull();
    cfOn(true);
    const sync = await syncOldNames({ docker: rd });
    expect(sync.via).toBe("redirector");
    expect(routesFile()).toBeNull();
    const caddy = readFileSync(join(REDIRECTOR, "Caddyfile"), "utf8");
    expect(caddy).toContain("old.apps.example.org {\n\tredir https://locatie.example.app{uri} permanent\n}");
    expect(caddy).not.toContain("other.example.app"); // it knows no app but the redirects
    expect(rd.calls).toHaveLength(1);
    await syncOldNames({ docker: rd });
    expect(rd.calls).toHaveLength(1); // unchanged: no restart
  });

  it("only redirects there, even a stored 'serve' name, and says so", async () => {
    updateApp(appId, { cf_access: 0 } as never);
    cfOn(true);
    // set directly: the API refuses serve while the redirector holds the ports
    const r = await api("PUT", "/app/old-names", { host: "serve.apps.example.org", mode: "serve" });
    expect((await json(r)).code).toBe("serve_not_with_redirector");
    db.prepare("INSERT INTO app_old_names (host, app_id, mode) VALUES ('serve.apps.example.org', ?, 'serve')").run(appId);
    expect(servedOldNamesFor(appId)).toEqual([]);
    expect(computeOldNamePlan().redirects).toHaveLength(1);
  });

  it("goes away again when the last name is removed, or Cloudflare is switched off", async () => {
    cfOn(true);
    await api("PUT", "/app/old-names", { host: "old.apps.example.org" });
    expect(rd.state?.running).toBe(true);
    await api("DELETE", "/app/old-names", { host: "old.apps.example.org" });
    expect(rd.state).toBeNull();
    await api("PUT", "/app/old-names", { host: "old.apps.example.org" });
    expect(rd.state?.running).toBe(true);
    deleteSetting("cf_enabled");
    await syncOldNames({ docker: rd });
    expect(rd.state).toBeNull();
    expect(routesFile()).not.toBeNull(); // the gateway answers again
  });

  it("with Cloudflare on but ports still open the gateway answers, and the API reports that 80/443 cannot be closed yet", async () => {
    cfOn(false);
    const view = await json(await api("PUT", "/app/old-names", { host: "old.apps.example.org" }));
    expect(view.answered_by).toBe("gateway");
    expect(view.ports_note).toContain("80/443");
    expect(rd.state).toBeNull();
  });
});

describe("Cloudflare never sees an old name", () => {
  it("not in DNS, tunnel ingress, Access, and a reconcile touches none of them", async () => {
    const fake = cfOn(true);
    await api("PUT", "/app/old-names", { host: "old.apps.example.org" });
    await api("PUT", "/app/old-names", { host: "old.example.app" }); // even inside a managed zone
    const apps = [{ domain: "locatie.example.app", custom_domain: null as string | null, status: "running", cf_access: null, cf_access_domains: null }];
    const domains = [{ zoneId: "z1", name: "example.app", roles: ["dashboard" as const, "apps" as const] }];
    const hosts = desiredHosts({ dashboardHost: "runway.example.app", apps }, domains);
    expect(hosts.map((h) => h.host)).toEqual(["locatie.example.app", "runway.example.app"]);
    expect(JSON.stringify(buildIngress(hosts))).not.toContain("old.");
    expect(appAccessSpec(apps[0]!, domains, { emailDomains: ["example.org"], allowedIdps: [] })?.destinations).toEqual(["locatie.example.app"]);
    const res = await reconcileCloudflare({ api: fake, docker: new FakeCfDocker(), domains, dashboardHost: "runway.example.app", apps, tunnelId: "tun-1", tunnelToken: "tok", access: { emailDomains: ["example.org"], allowedIdps: [] } } as never);
    expect(res.errors, JSON.stringify(res.errors)).toEqual([]);
    expect(JSON.stringify([...fake.ingress.values()])).not.toContain("old.");
    expect(fake.records.map((r: { name: string }) => r.name).sort()).toEqual(["locatie.example.app", "runway.example.app"]);
  });

  it("a custom domain OUTSIDE the managed zones is not in DNS, ingress or Access either", () => {
    const apps = [{ domain: "locatie.example.app", custom_domain: "locatie.elsewhere.net", status: "running", cf_access: null, cf_access_domains: null }];
    const domains = [{ zoneId: "z1", name: "example.app", roles: ["dashboard" as const, "apps" as const, "own" as const] }];
    const hosts = desiredHosts({ dashboardHost: null, apps }, domains);
    expect(hosts.map((h) => h.host)).toEqual(["locatie.example.app"]);
    expect(JSON.stringify(buildIngress(hosts))).not.toContain("elsewhere.net");
    expect(appAccessSpec(apps[0]!, domains, { emailDomains: ["example.org"], allowedIdps: [] })?.destinations).toEqual(["locatie.example.app"]);
  });
});

describe("rights", () => {
  it("an app key can manage its own app's old names and nobody else's", async () => {
    const own = await app.request("/api/v1/app/old-names", { method: "PUT", headers: { authorization: `Bearer ${appKey}`, "content-type": "application/json" }, body: JSON.stringify({ host: "mine.apps.example.org" }) });
    expect(own.status).toBe(200);
    const list = await app.request("/api/v1/app/old-names", { headers: { authorization: `Bearer ${appKey}` } });
    expect((await list.json() as any).app_id).toBe(appId);
    expect(getApp(otherId)).toBeTruthy();
    expect(listOldNamesForApp(otherId)).toEqual([]);
  });
});

describe("the dashboard", () => {
  let session = "";
  let memberSession = "";
  beforeAll(async () => {
    const { createSession } = await import("../db/sessions.js");
    const root = db.prepare("SELECT id FROM users WHERE username = 'root'").get() as { id: string };
    session = createSession(root.id).token;
    const eve = await createUser("eve", "pw-eve-1234567", "member");
    memberSession = createSession(eve.id).token;
  });
  const CSRF = "csrf-x";
  const post = (token: string, path: string, fields: Record<string, string>) =>
    app.request(path, {
      method: "POST",
      headers: { cookie: `runway_session=${token}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ ...fields, _csrf: CSRF }).toString(),
    });
  const page = async (path: string) => (await app.request(path, { headers: { cookie: `runway_session=${session}` } })).text();
  const loc = (r: Response) => r.headers.get("location") ?? "";

  it("shows the card on the app page and adds, lists and removes a name", async () => {
    expect(await page(`/apps/${appId}`)).toContain("Old names");
    const r = await post(session, `/apps/${appId}/old-names`, { host: "Locatie.Apps.Example.org" });
    expect(loc(r)).toBe(`/apps/${appId}?saved=1#old-names`);
    const html = await page(`/apps/${appId}`);
    expect(html).toContain("<code>locatie.apps.example.org</code>");
    expect(html).toContain("redirects (301) to <code>locatie.example.app</code>");
    expect(JSON.stringify(routesFile())).toContain("https://locatie.example.app$1");
    expect(loc(await post(session, `/apps/${appId}/old-names/delete`, { host: "locatie.apps.example.org" }))).toBe(`/apps/${appId}?saved=1#old-names`);
    expect(routesFile()).toBeNull();
  });

  it("shows why a name cannot be refused or served, in words", async () => {
    expect(loc(await post(session, `/apps/${appId}/old-names`, { host: "locatie.example.app" }))).toContain("old_name_error=same_as_current");
    expect(await page(`/apps/${appId}?old_name_error=same_as_current`)).toContain("different one");
    cfOn();
    expect(loc(await post(session, `/apps/${appId}/old-names`, { host: "s.apps.example.org", serve: "1" }))).toContain("old_name_error=serve_needs_public_app");
    expect(await page(`/apps/${appId}`)).toContain("only allowed for a public app");
  });

  it("escapes what it shows, and a member cannot touch someone else's app", async () => {
    expect((await post(memberSession, `/apps/${appId}/old-names`, { host: "x.apps.example.org" })).status).not.toBe(200);
    expect(listOldNamesForApp(appId)).toEqual([]);
    const { renderOldNamesCard } = await import("../ui/old-names.js");
    const html = renderOldNamesCard({ appId, target: "t.example.app", names: [{ host: '"><script>x</script>', mode: "redirect", effective: "redirect" }], answeredBy: "gateway", portsNote: null, canServe: false });
    expect(html).not.toContain("<script>");
  });

  it("the Domains page lists every old name and explains the 80/443 situation", async () => {
    cfOn(false);
    await post(session, `/apps/${appId}/old-names`, { host: "old.apps.example.org" });
    const html = await page("/domains");
    expect(html).toContain("old.apps.example.org");
    expect(html).toContain("cannot be closed while these names exist");
    expect(html).toContain("RUNWAY_GATEWAY_BIND");
    db.prepare("DELETE FROM app_old_names").run();
    cfOn(true);
    await post(session, `/apps/${appId}/old-names`, { host: "old.apps.example.org" });
    expect(await page("/domains")).toContain("The redirector container holds ports 80 and 443");
  });
});

describe("old names are held to the same reservations as custom domains", () => {
  const asMember = (host: string) =>
    app.request("/api/v1/app/old-names", { method: "PUT", headers: { authorization: `Bearer ${appKey}`, "content-type": "application/json" }, body: JSON.stringify({ host }) });

  it("nothing under the dashboard host, for anybody; the base domain itself, for anybody", async () => {
    const { setSetting } = await import("../db/settings.js");
    setSetting("base_domain", "apps.example.org");
    for (const host of ["runway.example.app", "login.runway.example.app", "a.b.runway.example.app"]) {
      expect(((await json(await asMember(host))) as { code: string }).code, host).toBe("reserved");
      expect(((await json(await api("PUT", "/app/old-names", { host }))) as { code: string }).code, `${host} (admin)`).toBe("reserved");
    }
    expect(((await json(await api("PUT", "/app/old-names", { host: "apps.example.org" }))) as { code: string }).code).toBe("reserved");
  });

  it("below the base domain only an administrator may park a name", async () => {
    const { setSetting } = await import("../db/settings.js");
    setSetting("base_domain", "apps.example.org");
    for (const host of ["crm.apps.example.org", "login.apps.example.org", "x.y.apps.example.org"]) {
      const r = await asMember(host);
      expect(r.status, host).toBe(400);
      expect(((await json(r)) as { code: string }).code).toBe("reserved");
    }
    expect(listOldNamesForApp(appId)).toEqual([]);
    expect((await api("PUT", "/app/old-names", { host: "previous.apps.example.org" })).status).toBe(200); // an admin may: a name the app had before a rename
    expect(listOldNamesForApp(appId).map((n) => n.host)).toEqual(["previous.apps.example.org"]);
    // names in another zone are fine for the owner
    expect((await asMember("old.example.net")).status).toBe(200);
  });

  it("the dashboard form follows the same rule", async () => {
    const { createSession } = await import("../db/sessions.js");
    const { setSetting } = await import("../db/settings.js");
    setSetting("base_domain", "apps.example.org");
    const bob = await createUser("memberbob", "pw-bob-12345678", "member");
    const own = createApp({ id: bob.id, username: "memberbob" });
    updateApp(own.id, { name: "Mine", runtime: "node", port: 3000, domain: "mine.apps.example.org" } as never);
    const tok = createSession(bob.id).token;
    const r = await app.request(`/apps/${own.id}/old-names`, {
      method: "POST",
      headers: { cookie: `runway_session=${tok}; runway_csrf=c`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ _csrf: "c", host: "crm.apps.example.org" }).toString(),
    });
    expect(r.headers.get("location")).toContain("old_name_error=reserved");
  });
});

describe("syncing old names leaves maintenance routes alone", () => {
  it("a stopped or quarantined app keeps its maintenance route; a running one is rewritten", async () => {
    const { writeFile, readFile } = await import("node:fs/promises");
    const MAINT = "# maintenance route written by lifecycle/quarantine\nhttp: {}\n";
    const file = join(GATEWAY, `${appId}.yml`);
    for (const status of ["stopped", "quarantined"]) {
      updateApp(appId, { status } as never);
      await writeFile(file, MAINT);
      await syncOldNames({ docker: rd });
      expect(await readFile(file, "utf8"), status).toBe(MAINT);
    }
    updateApp(appId, { status: "running" } as never);
    await writeFile(file, MAINT);
    await syncOldNames({ docker: rd });
    expect(await readFile(file, "utf8")).toContain(`app-${appId}`); // the live route is written again
  });
});

describe("renaming an app updates where its old names point", () => {
  it("POST /app/configure runs the sync even when the app was never deployed (no route file)", async () => {
    const { setSetting } = await import("../db/settings.js");
    const { rm } = await import("node:fs/promises");
    setSetting("base_domain", "example.app");
    await rm(join(GATEWAY, `${appId}.yml`), { force: true });
    await api("PUT", "/app/old-names", { host: "before.example.net" });
    expect(JSON.stringify(routesFile())).toContain("https://locatie.example.app$1");
    const r = await api("POST", "/app/configure", { name: "Plaats", runtime: "node" });
    expect(r.status).toBe(200);
    expect(getApp(appId)?.domain).toBe("plaats.example.app");
    expect(JSON.stringify(routesFile())).toContain("https://plaats.example.app$1");
    expect(JSON.stringify(routesFile())).not.toContain("locatie.example.app$1");
    updateApp(appId, { domain: "locatie.example.app" } as never);
  });
});
