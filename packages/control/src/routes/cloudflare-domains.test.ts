import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { deleteSetting, getSetting, setSetting } from "../db/settings.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { FakeCloudflare } from "../cloudflare/fake.js";
import { saveCfSettings, setCloudflareApiFactory } from "../cloudflare/config.js";
import { listCfDomains } from "../cloudflare/domains.js";
import { FakeCfDocker } from "../cloudflare/fake-cloudflared.js";
import { setCloudflaredDocker } from "../cloudflare/cloudflared.js";
import { createApp, updateApp } from "../db/apps.js";

const CSRF = "test-csrf-token";
let sessions: Record<string, string> = {};
let fake: FakeCloudflare;
let cfd: FakeCfDocker;

beforeAll(async () => {
  migrate();
  const admin = await createUser("root", "pw-root-123456", "admin");
  const alice = await createUser("alice", "pw-alice-123456", "member");
  sessions = { root: createSession(admin.id).token, alice: createSession(alice.id).token };
});

function turnOn() {
  saveCfSettings({ enabled: true, token: "t".repeat(40), accountId: "a".repeat(32), teamDomain: "work.cloudflareaccess.com", emailDomains: "example.org", originLocked: false });
  fake = new FakeCloudflare();
  fake.zones = [{ id: "z1", name: "example.app" }, { id: "z2", name: "example.com" }];
  setCloudflareApiFactory(() => fake);
  cfd = new FakeCfDocker();
  setCloudflaredDocker(cfd);
}
afterEach(() => {
  for (const k of ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_origin_locked", "cf_tunnel_id", "cf_tunnel_token", "base_domain", "cf_last_sync"] as const) deleteSetting(k);
  db.exec("DELETE FROM cf_domains");
  setCloudflareApiFactory(null);
  setCloudflaredDocker(null);
  delete process.env.DASHBOARD_DOMAIN;
});

function post(who: string, path: string, fields: Array<[string, string]> = []) {
  const body = new URLSearchParams([...fields, ["_csrf", CSRF]]);
  return app.request(path, { method: "POST", headers: { cookie: `runway_session=${sessions[who]}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" }, body: body.toString() });
}
const get = (path: string, who = "root") => app.request(path, { headers: { cookie: `runway_session=${sessions[who]}` } });
const loc = (r: Response) => r.headers.get("location");

describe("with Cloudflare off", () => {
  it("/domains does not exist: back to the overview, no sidebar link, no API call", async () => {
    fake = new FakeCloudflare();
    setCloudflareApiFactory(() => fake);
    expect(loc(await get("/domains"))).toBe("/");
    expect(await (await get("/settings")).text()).not.toContain('href="/domains"');
    expect(fake.calls).toEqual([]);
  });
});

describe("with Cloudflare on", () => {
  it("members are kept out", async () => {
    turnOn();
    expect(loc(await get("/domains", "alice"))).toBe("/?forbidden=1");
    expect(loc(await post("alice", "/domains/add", [["zone_id", "z1"], ["roles", "apps"]]))).toBe("/?forbidden=1");
  });

  it("add a zone: name comes from Cloudflare, roles stored, base domain filled once", async () => {
    turnOn();
    const r = await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "dashboard"], ["roles", "apps"]]);
    expect(loc(r)).toBe("/domains?saved=1#domains");
    expect(listCfDomains()).toEqual([{ zoneId: "z1", name: "example.app", roles: ["dashboard", "apps"] }]);
    expect(getSetting("base_domain")).toBe("example.app");
    await post("root", "/domains/add", [["zone_id", "z2"], ["roles", "apps"]]);
    expect(getSetting("base_domain")).toBe("example.app"); // not overwritten
  });

  it("refuses an unknown zone and an empty role set", async () => {
    turnOn();
    expect(loc(await post("root", "/domains/add", [["zone_id", "nope"], ["roles", "apps"]]))).toBe("/domains?error=zone_unknown");
    expect(loc(await post("root", "/domains/add", [["zone_id", "z1"]]))).toBe("/domains?error=roles");
    expect(listCfDomains()).toEqual([]);
  });

  it("tunnel, then dry-run page, then sync creates the records", async () => {
    turnOn();
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "dashboard"], ["roles", "apps"]]);
    expect(loc(await post("root", "/domains/sync"))).toBe("/domains?error=tunnel");
    expect(loc(await post("root", "/domains/tunnel"))).toBe("/domains?saved=1#tunnel");
    expect(getSetting("cf_tunnel_id")).toBeTruthy();
    const a = createApp("root");
    updateApp(a.id, { domain: "leden.example.app" } as never);
    const page = await (await get("/domains")).text();
    expect(page).toContain("runway.example.app");
    expect(page).toContain('<span class="badge badge-info">create</span>');
    expect(fake.records).toEqual([]); // viewing changed nothing
    expect(loc(await post("root", "/domains/sync"))).toMatch(/^\/domains\?sync=\d+#dns$/);
    expect(fake.records.map((r) => r.name).sort()).toEqual(["leden.example.app", "runway.example.app"]);
    expect(fake.records.every((r) => r.content.endsWith(".cfargotunnel.com"))).toBe(true);
    expect(cfd.state?.running).toBe(true);
    expect((await (await get("/domains")).text())).toContain('<span class="badge badge-ok">online</span>');
    db.prepare("DELETE FROM apps WHERE id = ?").run(a.id);
  });

  it("removing a domain removes Runway's records in it and logs", async () => {
    turnOn();
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "dashboard"]]);
    await post("root", "/domains/tunnel");
    await post("root", "/domains/sync");
    expect(fake.records).toHaveLength(1);
    await post("root", "/domains/z1/remove");
    expect(fake.records).toHaveLength(0);
    expect(listCfDomains()).toEqual([]);
    const row = db.prepare(`SELECT detail FROM audit_log WHERE action = 'cloudflare_domain_removed' ORDER BY id DESC LIMIT 1`).get() as { detail: string };
    expect(row.detail).toContain("1 record(s) removed");
  });

  it("switching Cloudflare off removes the connector; the default state never touches docker", async () => {
    turnOn();
    await post("root", "/domains/tunnel");
    await post("root", "/domains/sync");
    expect(cfd.state).not.toBeNull();
    await post("root", "/settings/cloudflare", []);
    expect(cfd.state).toBeNull();
    // already off: saving again must not call docker
    cfd.calls = [];
    await post("root", "/settings/cloudflare", []);
    expect(cfd.calls).toEqual([]);
  });

  it("a failing connector is reported as a partial sync, DNS still done", async () => {
    turnOn();
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "dashboard"]]);
    await post("root", "/domains/tunnel");
    cfd.failStart = true;
    expect(loc(await post("root", "/domains/sync"))).toBe("/domains?error=sync_partial");
    expect(fake.records).toHaveLength(1);
  });

  it("an unreachable Cloudflare shows an error, not a crash", async () => {
    turnOn();
    fake.listZones = async () => {
      throw new Error("boom");
    };
    const r = await get("/domains");
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("Cloudflare did not answer");
  });
});

describe("the Domains page layout", () => {
  it("lists the setup steps, a real table, a danger Remove with a confirmation, and Save disabled until a change", async () => {
    turnOn();
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "apps"]]);
    const page = await (await get("/domains")).text();
    expect(page).toContain('id="steps"');
    for (const t of ["Cloudflare connection", "Tunnel", "Managed domains", "Base domain is on a managed domain", "Last sync", "Ports 80/443 closed"]) expect(page).toContain(t);
    expect(page).toMatch(/<th class="role-col">Dashboard<\/th><th class="role-col">App base<\/th><th class="role-col">Own domains<\/th>/);
    expect(page).toMatch(/data-confirm="Remove example\.app\? Runway&#39;s own DNS records in this zone are deleted/);
    expect(page).toContain('class="danger btn-sm"');
    expect(page).toMatch(/data-dirty>[^]*?<button type="submit" class="btn-sm" data-save disabled>/);
    // a CSP-clean page: no inline handlers
    expect(page).not.toMatch(/\son(click|change|submit)=/i);
  });

  it("hides the add form when no zone is left", async () => {
    turnOn();
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "apps"]]);
    await post("root", "/domains/add", [["zone_id", "z2"], ["roles", "own"]]);
    const page = await (await get("/domains")).text();
    expect(page).not.toContain('action="/domains/add"');
    expect(page).toContain("Every zone this token can reach is already managed.");
  });

  it("warns when a zone has the App base role but the base domain is elsewhere, and offers Use as base domain", async () => {
    turnOn();
    setSetting("base_domain", "apps.example.org");
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "apps"]]);
    const page = await (await get("/domains")).text();
    expect(page).toContain('id="base-warning"');
    expect(page).toContain("apps get no name in example.app yet");
    expect(page).toContain('action="/domains/z1/base"');
    expect(page).toContain("Apps that exist keep the name they have now");
    expect(loc(await post("root", "/domains/z1/base"))).toBe("/domains?saved=1#steps");
    expect(getSetting("base_domain")).toBe("example.app");
    const after = await (await get("/domains")).text();
    expect(after).not.toContain('id="base-warning"');
    expect(after).not.toContain('action="/domains/z1/base"');
    const row = db.prepare(`SELECT detail FROM audit_log WHERE action = 'base_domain_changed' ORDER BY id DESC LIMIT 1`).get() as { detail: string };
    expect(row.detail).toContain("apps.example.org -> example.app");
  });

  it("refuses a zone without the App base role as base domain, and members cannot use the route", async () => {
    turnOn();
    await post("root", "/domains/add", [["zone_id", "z2"], ["roles", "own"]]);
    expect(loc(await post("root", "/domains/z2/base"))).toBe("/domains?error=base_role");
    expect(getSetting("base_domain")).toBeUndefined();
    expect((await post("alice", "/domains/z2/base")).status).not.toBe(200);
    expect(getSetting("base_domain")).toBeUndefined();
  });

  it("shows the last sync once one has run", async () => {
    turnOn();
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "dashboard"]]);
    await post("root", "/domains/tunnel");
    expect(await (await get("/domains")).text()).toContain("Not synced since this server started.");
    await post("root", "/domains/sync");
    expect(await (await get("/domains")).text()).toMatch(/\d{4}-\d\d-\d\d \d\d:\d\d UTC, no errors\./);
  });
});

describe("hosts beyond Universal SSL on the Domains page", () => {
  async function setup() {
    turnOn();
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "dashboard"], ["roles", "apps"]]);
    await post("root", "/domains/tunnel");
    const a = createApp("root");
    updateApp(a.id, { domain: "leden.runway.example.app" } as never);
    return a.id;
  }
  it("shows a hard warning, Sync now refuses, 'Publish anyway' confirms and is audited", async () => {
    const id = await setup();
    const page = await (await get("/domains")).text();
    expect(page).toContain('id="deep-warning"');
    expect(page).toContain("leden.runway.example.app");
    expect(page).toContain('name="confirm_deep_tls"');
    expect(loc(await post("root", "/domains/sync"))).toBe("/domains?error=deep_host#dns");
    expect(fake.records.map((r) => r.name)).toEqual(["runway.example.app"]);
    expect(loc(await post("root", "/domains/sync", [["confirm_deep_tls", "1"]]))).toMatch(/^\/domains\?sync=\d+#dns$/);
    expect(fake.records.map((r) => r.name).sort()).toEqual(["leden.runway.example.app", "runway.example.app"]);
    expect(await (await get("/domains")).text()).not.toContain('id="deep-warning"');
    expect(db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'cloudflare_deep_hosts_confirmed'").get()).toMatchObject({ n: 1 });
    deleteSetting("cf_deep_tls_ack");
    db.prepare("DELETE FROM apps WHERE id = ?").run(id);
  });
  it("no warning and no confirmation needed when ACM covers the host", async () => {
    const id = await setup();
    fake.certPacks["z1"] = [["*.runway.example.app"]];
    expect(await (await get("/domains")).text()).not.toContain('id="deep-warning"');
    expect(loc(await post("root", "/domains/sync"))).toMatch(/^\/domains\?sync=\d+#dns$/);
    expect(fake.records.map((r) => r.name)).toContain("leden.runway.example.app");
    db.prepare("DELETE FROM apps WHERE id = ?").run(id);
  });
  it("a base domain two levels under the zone is not saved without confirmation, and the Domains page warns", async () => {
    turnOn();
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "apps"]]);
    expect(getSetting("base_domain")).toBe("example.app");
    expect(loc(await post("root", "/settings", [["base_domain", "runway.example.app"]]))).toBe("/settings?error=deep_base&base=runway.example.app#domain");
    expect(getSetting("base_domain")).toBe("example.app");
    const s = await (await get("/settings?error=deep_base&base=runway.example.app")).text();
    expect(s).toContain('id="deep-base"');
    expect(s).toContain('name="confirm_deep_tls"');
    await post("root", "/settings", [["base_domain", "runway.example.app"], ["confirm_deep_tls", "1"]]);
    expect(getSetting("base_domain")).toBe("runway.example.app");
    deleteSetting("cf_deep_tls_ack");
    // saved without the confirmation having been remembered: the Domains page still warns
    expect(await (await get("/domains")).text()).toContain('id="base-deep-warning"');
  });
  it("a base domain directly under the zone, or one ACM covers, saves without a question", async () => {
    turnOn();
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "apps"]]);
    expect(loc(await post("root", "/settings", [["base_domain", "example.app"]]))).not.toContain("error=deep_base");
    fake.certPacks["z1"] = [["*.runway.example.app"]];
    expect(loc(await post("root", "/settings", [["base_domain", "runway.example.app"]]))).not.toContain("error=deep_base");
    expect(getSetting("base_domain")).toBe("runway.example.app");
  });
  it("a failing certificate lookup (token without the right) counts as not covered", async () => {
    turnOn();
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "apps"]]);
    fake.certPacks["z1"] = [["*.runway.example.app"]];
    fake.certPacksFail = true;
    expect(loc(await post("root", "/settings", [["base_domain", "runway.example.app"]]))).toContain("error=deep_base");
  });
});
