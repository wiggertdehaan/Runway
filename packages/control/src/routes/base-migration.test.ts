/** Moving to a new base domain: existing apps, the old dashboard name, and no wildcard-DNS nag for a Cloudflare-managed base. */
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { deleteSetting, getSetting, setSetting } from "../db/settings.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { createApp, getApp, updateApp } from "../db/apps.js";
import { FakeCloudflare } from "../cloudflare/fake.js";
import { saveCfSettings, setCloudflareApiFactory } from "../cloudflare/config.js";
import { addCfDomain } from "../cloudflare/domains.js";
import { FakeCfDocker } from "../cloudflare/fake-cloudflared.js";
import { setCloudflaredDocker } from "../cloudflare/cloudflared.js";
import { setRedirectorDocker, type RedirectorDocker, type RedirectorSpec, type RedirectorState } from "../deploy/redirector.js";
import { computeOldNamePlan } from "../deploy/old-names-plan.js";
import { listOldDashboardNames, listOldNamesForApp } from "../db/old-names.js";
import { validateOldName } from "../util/old-names.js";
import { planBaseMove } from "../deploy/base-migration.js";

const CSRF = "test-csrf-token";
let sessions: Record<string, string> = {};
const ids: string[] = [];

class FakeRedirectorDocker implements RedirectorDocker {
  state: RedirectorState | null = null;
  async inspect() { return this.state; }
  async remove() { this.state = null; }
  async hasImage() { return true; }
  async pull() {}
  async ensureNetwork() {}
  async createAndStart(s: RedirectorSpec) { this.state = { running: true, image: s.image, configHash: s.configHash }; }
}

let fake: FakeCloudflare;

beforeAll(async () => {
  migrate();
  const admin = await createUser("root", "pw-root-123456", "admin");
  const alice = await createUser("alice", "pw-alice-123456", "member");
  sessions = { root: createSession(admin.id).token, alice: createSession(alice.id).token };
});

function mkApp(name: string, domain: string | null, extra: Record<string, unknown> = {}) {
  const a = createApp("root");
  updateApp(a.id, { name, runtime: "node", port: 3000, domain, ...extra } as never);
  ids.push(a.id);
  return a.id;
}

beforeEach(() => {
  setRedirectorDocker(new FakeRedirectorDocker());
  setCloudflaredDocker(new FakeCfDocker());
  fake = new FakeCloudflare();
  fake.zones = [{ id: "z1", name: "example.app" }];
  setCloudflareApiFactory(() => fake);
  saveCfSettings({ enabled: true, token: "t".repeat(40), accountId: "a".repeat(32), teamDomain: "work.cloudflareaccess.com", emailDomains: "example.org", originLocked: false });
  addCfDomain("z1", "example.app", ["dashboard", "apps"]);
  setSetting("base_domain", "example.app");
  process.env.DASHBOARD_DOMAIN = "runway.example.app";
});
afterEach(() => {
  for (const id of ids.splice(0)) db.prepare("DELETE FROM apps WHERE id = ?").run(id);
  db.exec("DELETE FROM app_old_names; DELETE FROM old_dashboard_names; DELETE FROM cf_domains; DELETE FROM cf_access_apps; DELETE FROM audit_log");
  for (const k of ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_tunnel_id", "cf_tunnel_token", "cf_origin_locked", "base_domain"] as const) deleteSetting(k);
  setCloudflareApiFactory(null);
  setCloudflaredDocker(null);
  setRedirectorDocker(null);
  delete process.env.DASHBOARD_DOMAIN;
});

function post(who: string, path: string, fields: Array<[string, string]> = []) {
  const body = new URLSearchParams([...fields, ["_csrf", CSRF]]);
  return app.request(path, { method: "POST", headers: { cookie: `runway_session=${sessions[who]}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" }, body: body.toString() });
}
const get = (path: string, who = "root") => app.request(path, { headers: { cookie: `runway_session=${sessions[who]}` } });
const loc = (r: Response) => r.headers.get("location");

describe("move apps to the base domain", () => {
  it("previews old -> new, then renames each app, keeps the old name as a 301, and writes an audit line per app", async () => {
    const shop = mkApp("Shop", "shop.apps.example.org");
    const docs = mkApp("Docs", "docs.apps.example.org");
    const done = mkApp("Done", "done.example.app");
    const page = await (await get("/domains")).text();
    expect(page).toContain('id="move"');
    expect(page).toContain("shop.apps.example.org");
    expect(page).toContain("shop.example.app");
    expect(page).not.toContain("done.example.app"); // already on the base domain: not listed
    expect(getApp(shop)!.domain).toBe("shop.apps.example.org"); // viewing changed nothing

    expect(loc(await post("root", "/domains/move-apps"))).toBe("/domains?moved=2&skipped=0#move");
    expect(getApp(shop)!.domain).toBe("shop.example.app");
    expect(getApp(docs)!.domain).toBe("docs.example.app");
    expect(getApp(done)!.domain).toBe("done.example.app");
    expect(listOldNamesForApp(shop).map((n) => [n.host, n.mode])).toEqual([["shop.apps.example.org", "redirect"]]);
    // the old name redirects to the new one, never serves
    expect(computeOldNamePlan().redirects).toEqual(
      expect.arrayContaining([
        { host: "shop.apps.example.org", target: "shop.example.app" },
        { host: "docs.apps.example.org", target: "docs.example.app" },
      ])
    );
    const lines = db.prepare(`SELECT detail FROM audit_log WHERE action = 'app_domain_moved' ORDER BY id`).all() as Array<{ detail: string }>;
    expect(lines.map((l) => l.detail).sort()).toEqual([
      "Docs: docs.apps.example.org -> docs.example.app (old name kept as 301)",
      "Shop: shop.apps.example.org -> shop.example.app (old name kept as 301)",
    ]);
    // nothing left to do afterwards
    expect(planBaseMove().items).toEqual([]);
  });

  it("does not move an app whose old name still sits under the dashboard host, and says why", async () => {
    process.env.DASHBOARD_DOMAIN = "apps.example.org"; // the dashboard has not moved yet
    const shop = mkApp("Shop", "shop.apps.example.org");
    const page = await (await get("/domains")).text();
    expect(page).toContain("Move DASHBOARD_DOMAIN first");
    expect(loc(await post("root", "/domains/move-apps"))).toBe("/domains?moved=0&skipped=1#move");
    expect(getApp(shop)!.domain).toBe("shop.apps.example.org");
    expect(listOldNamesForApp(shop)).toEqual([]);
  });

  it("skips an app whose new name is taken, and moves the rest", async () => {
    mkApp("Shop", "shop.example.app"); // owns the name
    const dup = mkApp("shop", "shop.apps.example.org"); // would get the same one
    const ok = mkApp("Docs", "docs.apps.example.org");
    expect(loc(await post("root", "/domains/move-apps"))).toBe("/domains?moved=1&skipped=1#move");
    expect(getApp(dup)!.domain).toBe("shop.apps.example.org");
    expect(getApp(ok)!.domain).toBe("docs.example.app");
  });

  it("leaves apps with a custom domain alone in the list that matters, and members cannot run it", async () => {
    const shop = mkApp("Shop", "shop.apps.example.org");
    expect((await post("alice", "/domains/move-apps")).status).not.toBe(200);
    expect(getApp(shop)!.domain).toBe("shop.apps.example.org");
  });

  it("an old name under a former dashboard host is allowed once that host is no longer the dashboard", () => {
    const id = mkApp("Shop", "shop.example.app");
    const a = getApp(id)!;
    process.env.DASHBOARD_DOMAIN = "apps.example.org";
    expect(validateOldName("shop.apps.example.org", a, { admin: true })).toEqual({ ok: false, error: "reserved" });
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    expect(validateOldName("shop.apps.example.org", a, { admin: true })).toEqual({ ok: true, host: "shop.apps.example.org" });
  });
});

describe("old dashboard names", () => {
  it("redirects the former dashboard host to the current one, via the plan, never serving", async () => {
    expect(loc(await post("root", "/domains/old-dashboard-names", [["host", "Apps.Example.org."]]))).toBe("/domains?saved=1#old-dashboard");
    expect(listOldDashboardNames().map((n) => n.host)).toEqual(["apps.example.org"]);
    const plan = computeOldNamePlan();
    expect(plan.redirects).toContainEqual({ host: "apps.example.org", target: "runway.example.app" });
    expect(plan.anyNames).toBe(true); // 80/443 cannot simply be closed without the redirector
    expect(await (await get("/domains")).text()).toContain("301 &rarr; <code>runway.example.app</code>");
  });

  it("refuses the current dashboard host, names below it, an app's name and a duplicate", async () => {
    mkApp("Shop", "shop.example.app");
    for (const host of ["runway.example.app", "x.runway.example.app", "shop.example.app", "not a host", "localhost"]) {
      expect(loc(await post("root", "/domains/old-dashboard-names", [["host", host]]))).toMatch(/^\/domains\?error=od_(reserved|conflict|format)#old-dashboard$/);
    }
    await post("root", "/domains/old-dashboard-names", [["host", "apps.example.org"]]);
    expect(loc(await post("root", "/domains/old-dashboard-names", [["host", "apps.example.org"]]))).toBe("/domains?error=od_conflict#old-dashboard");
    expect(listOldDashboardNames()).toHaveLength(1);
  });

  it("can be removed, and members cannot touch it", async () => {
    await post("root", "/domains/old-dashboard-names", [["host", "apps.example.org"]]);
    expect((await post("alice", "/domains/old-dashboard-names/delete", [["host", "apps.example.org"]])).status).not.toBe(200);
    expect(listOldDashboardNames()).toHaveLength(1);
    await post("root", "/domains/old-dashboard-names/delete", [["host", "apps.example.org"]]);
    expect(listOldDashboardNames()).toEqual([]);
    expect(computeOldNamePlan().redirects).toEqual([]);
  });

  it("is refused without a dashboard domain", async () => {
    delete process.env.DASHBOARD_DOMAIN;
    expect(loc(await post("root", "/domains/old-dashboard-names", [["host", "apps.example.org"]]))).toBe("/domains?error=od_no_dashboard#old-dashboard");
  });
});

describe("the wildcard DNS warning", () => {
  it("is not shown for a base domain Cloudflare manages (with a tunnel); the Settings card says so instead", async () => {
    setSetting("cf_tunnel_id", "tun-1");
    fake.certPacks["z1"] = [["example.app", "*.example.app"], ["*.apps.example.app"]]; // ACM covers the second level
    const r = await post("root", "/settings", [["base_domain", "apps.example.app"]]);
    expect(loc(r)).toBe("/settings?saved=1#domain"); // no dns_warning, no DNS lookup
    expect(getSetting("base_domain")).toBe("apps.example.app");
    const html = await (await get("/settings")).text();
    expect(html).toContain("which Runway manages through its tunnel");
    expect(html).toContain("no wildcard A record is needed");
  });
});
