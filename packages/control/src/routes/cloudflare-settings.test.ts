/** Settings card + POSTs for Cloudflare, against the real app and an in-memory DB. */
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { deleteSetting, getSetting } from "../db/settings.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { FakeCloudflare } from "../cloudflare/fake.js";
import { setCloudflareApiFactory } from "../cloudflare/config.js";

const CSRF = "test-csrf-token";
let sessions: Record<string, string> = {};
const TOKEN = "t".repeat(40);

beforeAll(async () => {
  migrate();
  const admin = await createUser("root", "pw-root-123456", "admin");
  const alice = await createUser("alice", "pw-alice-123456", "member");
  sessions = { root: createSession(admin.id).token, alice: createSession(alice.id).token };
});
afterEach(() => {
  for (const k of ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_origin_locked"] as const) deleteSetting(k);
  setCloudflareApiFactory(null);
});

function post(who: string | null, path: string, fields: Record<string, string> = {}) {
  const cookie = [who ? `runway_session=${sessions[who]}` : "", `runway_csrf=${CSRF}`].filter(Boolean).join("; ");
  const body = new URLSearchParams({ ...fields, _csrf: CSRF });
  return app.request(path, { method: "POST", headers: { cookie, "content-type": "application/x-www-form-urlencoded" }, body: body.toString() });
}
const get = (path: string, who: string) => app.request(path, { headers: { cookie: `runway_session=${sessions[who]}` } });
const loc = (r: Response) => r.headers.get("location");
const valid = { enabled: "1", api_token: TOKEN, account_id: "a".repeat(32), team_domain: "work.cloudflareaccess.com", email_domains: "example.org" };

describe("/settings Cloudflare card", () => {
  it("shows Off by default and never prints a stored token", async () => {
    expect(await (await get("/settings", "root")).text()).toContain("Cloudflare Zero Trust");
    await post("root", "/settings/cloudflare", valid);
    const html = await (await get("/settings", "root")).text();
    expect(html).toContain('<span class="badge badge-ok">on</span>');
    expect(html).not.toContain(TOKEN);
    expect(html).toContain("work.cloudflareaccess.com");
  });
});

describe("POST /settings/cloudflare", () => {
  it("an administrator saves, and the audit line names fields, not values", async () => {
    const r = await post("root", "/settings/cloudflare", valid);
    expect(loc(r)).toBe("/settings?saved=1#cloudflare");
    expect(getSetting("cf_enabled")).toBe("1");
    const row = db.prepare(`SELECT detail FROM audit_log WHERE action = 'cloudflare_settings_changed' ORDER BY id DESC LIMIT 1`).get() as { detail: string };
    expect(row.detail).toContain("api_token");
    expect(row.detail).not.toContain(TOKEN);
  });
  it("invalid input redirects with an error and stores nothing", async () => {
    const r = await post("root", "/settings/cloudflare", { ...valid, account_id: "nope" });
    expect(loc(r)).toBe("/settings?error=cf_account_id#cloudflare");
    expect(getSetting("cf_enabled")).toBeUndefined();
  });
  it("a member cannot change it", async () => {
    const r = await post("alice", "/settings/cloudflare", valid);
    expect(loc(r)).toBe("/?forbidden=1");
    expect(getSetting("cf_enabled")).toBeUndefined();
  });
  it("anonymous visitors are sent to login", async () => {
    const r = await post(null, "/settings/cloudflare", valid);
    expect(loc(r)).toContain("/login");
  });
});

describe("POST /settings/cloudflare/test", () => {
  it("without a token it says so and calls nothing", async () => {
    const fake = new FakeCloudflare();
    setCloudflareApiFactory(() => fake);
    expect(loc(await post("root", "/settings/cloudflare/test"))).toBe("/settings?cf_test=off#cloudflare");
    expect(fake.calls).toEqual([]);
  });
  it("reports ok and bad from the (fake) account", async () => {
    await post("root", "/settings/cloudflare", valid);
    const fake = new FakeCloudflare();
    setCloudflareApiFactory(() => fake);
    expect(loc(await post("root", "/settings/cloudflare/test"))).toBe("/settings?cf_test=ok#cloudflare");
    fake.tokenStatus = { ok: false, message: "x" };
    expect(loc(await post("root", "/settings/cloudflare/test"))).toBe("/settings?cf_test=bad#cloudflare");
  });
});
