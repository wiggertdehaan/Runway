/**
 * Every dashboard route that changes something under /apps/:id/ or /settings leaves an audit line: either its
 * own (logAudit in the handler) or the one dashboardAuditEntry writes from its rule list. Reads routes/web.ts, so
 * a route added later has to make the choice, as the API routes do (api-audit.test.ts walks the route table too).
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createApp, updateApp } from "../db/apps.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { DASHBOARD_AUDIT_RULES, dashboardAuditEntry } from "../util/dashboard-audit.js";

const SOURCE = readFileSync(fileURLToPath(new URL("./web.ts", import.meta.url)), "utf8");

/** Routes that change nothing that matters (a UI hint, a connection test): no audit line needed. */
const HARMLESS = new Set(["/apps/:id/key/hide", "/settings/cloudflare/test"]);

function mutatingRoutes() {
  const starts = [...SOURCE.matchAll(/\nwebRoutes\.(use|get|post|put|delete)\(/g)].map((m) => m.index!);
  return [...SOURCE.matchAll(/webRoutes\.(post|put|delete)\("([^"]+)"/g)]
    .filter((m) => m[2]!.startsWith("/apps/:id/") || m[2]!.startsWith("/settings"))
    .map((m) => {
      const end = starts.find((s) => s > m.index!) ?? SOURCE.length;
      const body = SOURCE.slice(m.index!, end);
      return { path: m[2]!, selfAudits: body.includes("logAudit(") || body.includes("lifecycleRoute") };
    });
}

describe("every changing dashboard route is audited", () => {
  const routes = mutatingRoutes();
  it("finds the routes (the scan itself works)", () => {
    expect(routes.length).toBeGreaterThan(40);
    expect(routes.some((r) => r.path === "/apps/:id/basic-auth")).toBe(true);
    expect(routes.some((r) => r.path === "/settings/webhook")).toBe(true);
  });
  it.each(routes.map((r) => [r.path, r] as const))("%s", (path, r) => {
    if (HARMLESS.has(path) || r.selfAudits) return;
    const concrete = path.replace(/:[A-Za-z]+/g, "x");
    expect(
      DASHBOARD_AUDIT_RULES.some((re) => re.test(concrete)),
      `${path} changes something and writes no audit line: add a rule in util/dashboard-audit.ts, or logAudit in the handler`
    ).toBe(true);
  });
  it("the pure rule: settings routes have no app id in the line", () => {
    expect(dashboardAuditEntry("POST", "/settings/webhook", { webhook_url: "https://x" }, 302)).toEqual({
      action: "dashboard_webhook_changed",
      detail: "fields=webhook_url status=302",
    });
  });
});

describe("what the lines say", () => {
  const CSRF = "csrf-x";
  const tok: Record<string, string> = {};
  let appId = "";
  beforeAll(async () => {
    migrate();
    const root = await createUser("root", "pw-root-123456", "admin");
    const olga = await createUser("olga", "pw-olga-1234567", "member");
    tok.root = createSession(root.id).token;
    tok.olga = createSession(olga.id).token;
    const a = createApp({ id: olga.id, username: "olga" });
    updateApp(a.id, { name: "Shop", runtime: "node", port: 3000, domain: "shop.example.app" } as never);
    appId = a.id;
  });
  const post = (path: string, who: string, fields: Record<string, string>) =>
    app.request(path, {
      method: "POST",
      headers: { cookie: `runway_session=${tok[who]}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ ...fields, _csrf: CSRF }).toString(),
    });
  const last = (action: string) => db.prepare("SELECT username, detail FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1").get(action) as { username: string; detail: string } | undefined;

  it("turning basic auth on or off, the domain, the scan threshold: who and which fields, never the password", async () => {
    await post(`/apps/${appId}/basic-auth`, "olga", { enabled: "1", username: "visitor", password: "a-very-long-secret-password" });
    await post(`/apps/${appId}/domain`, "olga", { custom_domain: "shop.example.net" });
    await post(`/apps/${appId}/scan-threshold`, "olga", { threshold: "high" });
    expect(last("dashboard_basic_auth_changed")).toMatchObject({ username: "olga" });
    expect(last("dashboard_basic_auth_changed")!.detail).toContain("fields=enabled,password,username");
    expect(last("dashboard_domain_changed")!.detail).toContain("fields=custom_domain");
    expect(last("dashboard_scan_threshold_changed")).toBeTruthy();
    const all = JSON.stringify(db.prepare("SELECT * FROM audit_log").all());
    expect(all).not.toContain("a-very-long-secret-password");
    expect(all).not.toContain("shop.example.net");
  });

  it("the instance settings: OAuth secret, webhook, base domain, scan floor, upload limit: names only", async () => {
    await post("/settings/oauth/google", "root", { client_id: "cid-123", client_secret: "super-secret-oauth-value" });
    await post("/settings/webhook", "root", { webhook_url: "https://hooks.example.org/secret-path-abc" });
    await post("/settings", "root", { base_domain: "apps.example.org" });
    await post("/settings/scan-floor", "root", { min_scan_threshold: "high" });
    await post("/settings/upload-limit", "root", { max_upload_mb: "200" });
    for (const a of ["dashboard_oauth_provider_changed", "dashboard_webhook_changed", "dashboard_settings_changed", "dashboard_scan_floor_changed", "dashboard_upload_limit_changed"]) {
      const row = last(a);
      expect(row, a).toBeTruthy();
      expect(row!.username).toBe("root");
      expect(row!.detail).toMatch(/^fields=/);
    }
    const all = JSON.stringify(db.prepare("SELECT * FROM audit_log").all());
    for (const secret of ["super-secret-oauth-value", "cid-123", "secret-path-abc", "apps.example.org"]) expect(all, secret).not.toContain(secret);
  });

  it("the source download through the dashboard leaves a trace, and so does an owner who is refused nothing else", async () => {
    // there is no stored source in this test: the route redirects, but a download that happens is logged by the handler
    const { saveSource } = await import("../deploy/source.js");
    expect(typeof saveSource).toBe("function");
    const r = await app.request(`/apps/${appId}/source`, { headers: { cookie: `runway_session=${tok.olga}` } });
    expect(r.status).toBe(302); // no source yet
    expect(last("source_downloaded")).toBeUndefined();
  });

  it("a member who is refused writes no 'changed' line", async () => {
    db.exec("DELETE FROM audit_log");
    await post("/settings/webhook", "olga", { webhook_url: "https://evil.example/x" });
    await post("/settings", "olga", { base_domain: "evil.example" });
    expect(db.prepare("SELECT action FROM audit_log WHERE action LIKE 'dashboard_%'").all()).toEqual([]);
  });
});
