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
  saveCfSettings({ enabled: true, token: "t".repeat(40), accountId: "a".repeat(32), teamDomain: "wsv.cloudflareaccess.com", emailDomains: "wsvdebreek.nl", originLocked: false });
  fake = new FakeCloudflare();
  fake.zones = [{ id: "z1", name: "wsvdebreek.app" }, { id: "z2", name: "example.com" }];
  setCloudflareApiFactory(() => fake);
  cfd = new FakeCfDocker();
  setCloudflaredDocker(cfd);
}
afterEach(() => {
  for (const k of ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_origin_locked", "cf_tunnel_id", "cf_tunnel_token", "base_domain"] as const) deleteSetting(k);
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
    expect(listCfDomains()).toEqual([{ zoneId: "z1", name: "wsvdebreek.app", roles: ["dashboard", "apps"] }]);
    expect(getSetting("base_domain")).toBe("wsvdebreek.app");
    await post("root", "/domains/add", [["zone_id", "z2"], ["roles", "apps"]]);
    expect(getSetting("base_domain")).toBe("wsvdebreek.app"); // not overwritten
  });

  it("refuses an unknown zone and an empty role set", async () => {
    turnOn();
    expect(loc(await post("root", "/domains/add", [["zone_id", "nope"], ["roles", "apps"]]))).toBe("/domains?error=zone_unknown");
    expect(loc(await post("root", "/domains/add", [["zone_id", "z1"]]))).toBe("/domains?error=roles");
    expect(listCfDomains()).toEqual([]);
  });

  it("tunnel, then dry-run page, then sync creates the records", async () => {
    turnOn();
    process.env.DASHBOARD_DOMAIN = "runway.wsvdebreek.app";
    await post("root", "/domains/add", [["zone_id", "z1"], ["roles", "dashboard"], ["roles", "apps"]]);
    expect(loc(await post("root", "/domains/sync"))).toBe("/domains?error=tunnel");
    expect(loc(await post("root", "/domains/tunnel"))).toBe("/domains?saved=1#tunnel");
    expect(getSetting("cf_tunnel_id")).toBeTruthy();
    const a = createApp("root");
    updateApp(a.id, { domain: "leden.wsvdebreek.app" } as never);
    const page = await (await get("/domains")).text();
    expect(page).toContain("runway.wsvdebreek.app");
    expect(page).toContain("will be created");
    expect(fake.records).toEqual([]); // viewing changed nothing
    expect(loc(await post("root", "/domains/sync"))).toMatch(/^\/domains\?sync=\d+#dns$/);
    expect(fake.records.map((r) => r.name).sort()).toEqual(["leden.wsvdebreek.app", "runway.wsvdebreek.app"]);
    expect(fake.records.every((r) => r.content.endsWith(".cfargotunnel.com"))).toBe(true);
    expect(cfd.state?.running).toBe(true);
    expect((await (await get("/domains")).text())).toContain("<strong>running</strong>");
    db.prepare("DELETE FROM apps WHERE id = ?").run(a.id);
  });

  it("removing a domain removes Runway's records in it and logs", async () => {
    turnOn();
    process.env.DASHBOARD_DOMAIN = "runway.wsvdebreek.app";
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
    process.env.DASHBOARD_DOMAIN = "runway.wsvdebreek.app";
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
