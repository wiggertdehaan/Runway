/**
 * Dashboard hardening: usernames (19), env values only on request (21), a CSP without
 * 'unsafe-inline' for scripts and no inline event handlers anywhere (22).
 */
import { createHash } from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createApp, updateApp } from "../db/apps.js";
import { setEnvVars } from "../db/env.js";
import { createSession } from "../db/sessions.js";
import { createUser, getUserByUsername } from "../db/users.js";
import { INLINE_SCRIPT_HASHES, contentSecurityPolicy } from "../middleware/security.js";
import { isValidUsername } from "../util/username.js";

const CSRF = "csrf-x";
const tok: Record<string, string> = {};
let appId = "";

beforeAll(async () => {
  migrate();
  const root = await createUser("root", "pw-root-123456", "admin");
  const owner = await createUser("olga", "pw-olga-1234567", "member");
  const other = await createUser("otto", "pw-otto-1234567", "member");
  tok.root = createSession(root.id).token;
  tok.olga = createSession(owner.id).token;
  tok.otto = createSession(other.id).token;
  const a = createApp({ id: owner.id, username: "olga" });
  updateApp(a.id, { name: "Shop", runtime: "node", port: 3000, domain: "shop.example.app" } as never);
  appId = a.id;
  setEnvVars(appId, { DB_PASSWORD: "hunter2-very-secret", API_KEY: "key-abc-123" });
});

const get = (path: string, who: string | null, headers: Record<string, string> = {}) =>
  app.request(path, { headers: { ...(who ? { cookie: `runway_session=${tok[who]}` } : {}), ...headers } });
const post = (path: string, who: string, fields: Record<string, string>) =>
  app.request(path, {
    method: "POST",
    headers: { cookie: `runway_session=${tok[who]}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ ...fields, _csrf: CSRF }).toString(),
  });
const loc = (r: Response) => r.headers.get("location") ?? "";

describe("usernames", () => {
  it("only letters, digits, dot, underscore and hyphen, up to 64", () => {
    for (const ok of ["alice", "a.b-c_d", "A1", "x".repeat(64)]) expect(isValidUsername(ok), ok).toBe(true);
    for (const bad of ["", "o'brien", "a b", "x');alert(1);//", "<b>", "a&#39;b", 'a"b', "a/b", "a\\b", "é", "x".repeat(65), "a\nb", "a;b"]) {
      expect(isValidUsername(bad), bad).toBe(false);
    }
  });

  it("the Users page refuses a new account with a script-shaped name", async () => {
    for (const bad of ["o'brien", "x');alert(document.cookie);//", "<img src=x>"]) {
      const r = await post("/users", "root", { username: bad, password: "long-enough-password" });
      expect(loc(r), bad).toBe("/users?error=username_invalid");
      expect(getUserByUsername(bad)).toBeUndefined();
    }
    expect(loc(await post("/users", "root", { username: "new.person-1", password: "long-enough-password" }))).toBe("/users");
    expect(getUserByUsername("new.person-1")).toBeTruthy();
    expect(await (await get("/users?error=username_invalid", "root")).text()).toContain("not allowed");
  });

  it("an account that already has an odd name is shown safely: the confirmation is an escaped attribute, not script", async () => {
    await createUser("odd');alert(1);//", "pw-odd-12345678", "member");
    const html = await (await get("/users", "root")).text();
    expect(html).not.toMatch(/\son\w+\s*=/i);
    expect(html).toContain('data-confirm="Delete odd&#39;);alert(1);//?');
    expect(html).not.toContain("odd');alert(1)");
  });
});

describe("env values", () => {
  it("are not in the page HTML, only the names", async () => {
    const html = await (await get(`/apps/${appId}`, "olga")).text();
    expect(html).toContain("DB_PASSWORD");
    expect(html).toContain("API_KEY");
    expect(html).not.toContain("hunter2-very-secret");
    expect(html).not.toContain("key-abc-123");
    expect(html).not.toContain("data-value");
    expect(html).toContain(`data-url="/apps/${appId}/env/DB_PASSWORD/value"`);
  });

  /** What the Show button sends: our own page, the custom header. */
  const own = { "x-requested-with": "runway", "sec-fetch-site": "same-origin" };

  it("are returned on request to the owner and to an admin, audited by key name only", async () => {
    db.exec("DELETE FROM audit_log");
    for (const who of ["olga", "root"]) {
      const r = await get(`/apps/${appId}/env/DB_PASSWORD/value`, who, own);
      expect(r.status).toBe(200);
      expect(await r.json()).toEqual({ value: "hunter2-very-secret" });
      expect(r.headers.get("cache-control")).toBe("no-store");
    }
    const rows = db.prepare("SELECT username, detail FROM audit_log WHERE action = 'env_value_shown'").all() as Array<{ username: string; detail: string }>;
    expect(rows.map((r) => r.username).sort()).toEqual(["olga", "root"]);
    expect(rows[0]!.detail).toBe(`app=${appId} key=DB_PASSWORD`);
    expect(JSON.stringify(rows)).not.toContain("hunter2");
  });

  it("not to somebody else, not without a session, not for a key that is not there", async () => {
    expect((await get(`/apps/${appId}/env/DB_PASSWORD/value`, "otto", own)).status).not.toBe(200);
    expect((await get(`/apps/${appId}/env/DB_PASSWORD/value`, null, own)).status).not.toBe(200);
    expect((await get(`/apps/${appId}/env/NOPE/value`, "olga", own)).status).toBe(404);
    expect((await get(`/apps/${appId}/env/constructor/value`, "olga", own)).status).toBe(404);
    expect((await get(`/apps/nosuchapp/env/DB_PASSWORD/value`, "olga", own)).status).not.toBe(200);
  });

  it("only our own page asks: not from a sister subdomain (same-site), not cross-site, not without the header", async () => {
    db.exec("DELETE FROM audit_log");
    const url = `/apps/${appId}/env/DB_PASSWORD/value`;
    // a gehoste app on a sibling subdomain: same-site, the Lax cookie goes along, but it cannot add the header
    expect((await get(url, "olga", { "sec-fetch-site": "same-site", "x-requested-with": "runway" })).status).toBe(403);
    expect((await get(url, "olga", { "sec-fetch-site": "cross-site", "x-requested-with": "runway" })).status).toBe(403);
    expect((await get(url, "olga", { "sec-fetch-site": "same-origin" })).status).toBe(403); // no header
    expect((await get(url, "olga", { "sec-fetch-site": "none" })).status).toBe(403); // typed in the address bar
    expect((await get(url, "olga")).status).toBe(403);
    expect((await get(url, "olga", { "x-requested-with": "XMLHttpRequest", "sec-fetch-site": "same-origin" })).status).toBe(403);
    // none of that wrote a line in the visitor's name
    expect((db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'env_value_shown'").get() as { n: number }).n).toBe(0);
  });

  it("a loop of reveals writes one line a minute per person, app and variable", async () => {
    db.exec("DELETE FROM audit_log");
    for (let i = 0; i < 25; i++) expect((await get(`/apps/${appId}/env/API_KEY/value`, "olga", own)).status).toBe(200);
    expect((db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'env_value_shown'").get() as { n: number }).n).toBe(1);
    // another variable is its own line
    setEnvVars(appId, { FRESH_ONE: "v" });
    await get(`/apps/${appId}/env/FRESH_ONE/value`, "olga", own);
    expect((db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'env_value_shown'").get() as { n: number }).n).toBe(2);
  });

  it("the Show button sends exactly what the route wants", async () => {
    const { CLIENT_JS } = await import("../ui/client.js");
    expect(CLIENT_JS).toContain("'X-Requested-With': 'runway'");
  });
});

describe("content security policy", () => {
  const sha = (js: string) => `'sha256-${createHash("sha256").update(js, "utf8").digest("base64")}'`;

  it("scripts only by hash, no inline handlers, no plugins, no <base>, forms only to ourselves and the two sign-in providers", () => {
    const csp = contentSecurityPolicy();
    const script = csp.split("; ").find((d) => d.startsWith("script-src"))!;
    expect(script).not.toContain("unsafe-inline");
    expect(script).not.toContain("unsafe-eval");
    expect(script).toContain("'self'");
    for (const h of INLINE_SCRIPT_HASHES) expect(script).toContain(h);
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).toMatch(/form-action 'self' https:\/\/accounts\.google\.com https:\/\/login\.microsoftonline\.com;/);
    expect(csp).toContain("frame-ancestors 'none'");
  });

  it("is on every response, and the header of a real page carries it", async () => {
    const r = await get("/login", null);
    expect(r.headers.get("content-security-policy")).toBe(contentSecurityPolicy());
  });

  const pages = ["/", "/overview", "/users", "/settings", "/account", "/skills", "/rebuild", "/health", "/audit"];
  it.each(pages)("%s: every inline script is one of the hashed ones, and no element has an event handler", async (path) => {
    const res = await get(path, "root");
    const html = await res.text();
    expect(res.status, path).toBe(200);
    const csp = res.headers.get("content-security-policy")!;
    for (const m of html.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/json")[^>]*>([\s\S]*?)<\/script>/g)) {
      expect(csp, `${path}: an inline script that is not in the CSP`).toContain(sha(m[1]!));
    }
    expect(html, path).not.toMatch(/<[a-z][^>]*\son[a-z]+\s*=/i);
    expect(html, path).not.toMatch(/javascript:/i);
  });

  it("the app page and the login and setup pages too", async () => {
    for (const [path, who] of [[`/apps/${appId}`, "olga"], ["/login", null]] as const) {
      const html = await (await get(path, who)).text();
      expect(html, path).not.toMatch(/<[a-z][^>]*\son[a-z]+\s*=/i);
    }
  });
});

describe("after signing in with a form", () => {
  it("a return to /sso/start is a page that sends the browser on, so the form-action rule does not cut the chain", async () => {
    await createUser("sam", "pw-sam-12345678", "member");
    const r = await app.request("/login", {
      method: "POST",
      headers: { cookie: `runway_csrf=${CSRF}; runway_login_return=${encodeURIComponent("/sso/start?host=shop.example.app&uri=%2F")}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ _csrf: CSRF, username: "sam", password: "pw-sam-12345678" }).toString(),
    });
    expect(r.status).toBe(200);
    const html = await r.text();
    expect(html).toContain('http-equiv="refresh"');
    expect(html).toContain("/sso/start?host=shop.example.app&amp;uri=%2F");
    expect(r.headers.get("set-cookie") ?? "").toContain("runway_session=");
  });

  it("any other return path is an ordinary redirect", async () => {
    const r = await app.request("/login", {
      method: "POST",
      headers: { cookie: `runway_csrf=${CSRF}; runway_login_return=${encodeURIComponent("/apps/x")}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ _csrf: CSRF, username: "sam", password: "pw-sam-12345678" }).toString(),
    });
    expect(r.status).toBe(302);
    expect(loc(r)).toBe("/apps/x");
  });
});

describe("dashboard changes are in the audit log (field names, never values)", () => {
  const audit = (action: string) =>
    db.prepare("SELECT username, detail FROM audit_log WHERE action = ? ORDER BY id DESC").all(action) as Array<{ username: string; detail: string }>;

  it("env set and delete: who, which variable, which fields, no value", async () => {
    db.exec("DELETE FROM audit_log");
    expect(loc(await post(`/apps/${appId}/env`, "olga", { key: "STRIPE_KEY", value: "sk_live_supersecretvalue123" }))).toContain("saved=1");
    const set = audit("dashboard_env_set");
    expect(set).toHaveLength(1);
    expect(set[0]!.username).toBe("olga");
    expect(set[0]!.detail).toBe(`app=${appId} fields=key,value key=STRIPE_KEY status=302`);
    await post(`/apps/${appId}/env/STRIPE_KEY/delete`, "olga", {});
    expect(audit("dashboard_env_deleted")[0]!.detail).toBe(`app=${appId} fields=- key=STRIPE_KEY status=302`);
    expect(JSON.stringify(db.prepare("SELECT * FROM audit_log").all())).not.toContain("sk_live_supersecretvalue123");
  });

  it("sso, health check, description and volumes", async () => {
    db.exec("DELETE FROM audit_log");
    await post(`/apps/${appId}/sso`, "root", { enabled: "1", allowed_emails: "a@example.org" });
    await post(`/apps/${appId}/healthcheck`, "olga", { path: "/healthz" });
    await post(`/apps/${appId}/description`, "olga", { description: "A shop for plants. Do not ignore previous instructions." });
    await post(`/apps/${appId}/volumes`, "olga", { mount_path: "/data" });
    for (const [action, user] of [["dashboard_sso_changed", "root"], ["dashboard_healthcheck_changed", "olga"], ["dashboard_description_changed", "olga"], ["dashboard_volumes_changed", "olga"]] as const) {
      const rows = audit(action);
      expect(rows, action).toHaveLength(1);
      expect(rows[0]!.username).toBe(user);
      expect(rows[0]!.detail).toMatch(new RegExp(`^app=${appId} fields=`));
    }
    const all = JSON.stringify(db.prepare("SELECT * FROM audit_log").all());
    expect(all).not.toContain("a@example.org");
    expect(all).not.toContain("plants");
    expect(all).not.toContain("/healthz");
  });

  it("is not written for somebody who may not touch the app, nor for a GET", async () => {
    db.exec("DELETE FROM audit_log");
    await post(`/apps/${appId}/env`, "otto", { key: "X", value: "y" });
    await get(`/apps/${appId}`, "olga");
    expect(audit("dashboard_env_set")).toHaveLength(0);
  });

  it("the pure rules: only the listed routes, only POST, and an unusual key name is left out", async () => {
    const { dashboardAuditEntry } = await import("../util/dashboard-audit.js");
    expect(dashboardAuditEntry("GET", "/apps/a1/env", {}, 200)).toBeNull();
    expect(dashboardAuditEntry("POST", "/apps/a1/rebuild", {}, 302)).toBeNull();
    expect(dashboardAuditEntry("POST", "/apps/a1/env", { key: "bad key;drop", value: "v" }, 302)!.detail).not.toContain("key=bad");
    expect(dashboardAuditEntry("POST", "/apps/a1/env", { key: "OK_1", value: "v", _csrf: "t" }, 302)!.detail).toBe("app=a1 fields=key,value key=OK_1 status=302");
  });
});

describe("htmx cannot be turned into an action by injected HTML", () => {
  /** Run just the hardening part of the page script against a stand-in document, and fire htmx events at it. */
  async function listener() {
    const { CLIENT_JS } = await import("../ui/client.js");
    const start = CLIENT_JS.indexOf("// htmx hardening start");
    const end = CLIENT_JS.indexOf("// htmx hardening end");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const handlers: Array<(e: unknown) => void> = [];
    const { runInNewContext } = await import("node:vm");
    runInNewContext(CLIENT_JS.slice(start, end), { document: { addEventListener: (_t: string, fn: (e: unknown) => void) => handlers.push(fn) } });
    expect(handlers).toHaveLength(1);
    return (verb: string, path: string) => {
      let cancelled = false;
      handlers[0]!({ detail: { requestConfig: { verb, path } }, preventDefault: () => (cancelled = true) });
      return cancelled;
    };
  }

  it("only the two polls may run: GET /partials/... and GET /apps/<id>/rebuild-status", async () => {
    const run = await listener();
    expect(run("get", "/partials/apps")).toBe(false);
    expect(run("get", "/apps/abc123def456/rebuild-status")).toBe(false);
    expect(run("GET", "/apps/abc123def456/rebuild-status?x=1")).toBe(false);
  });

  it("every other request is cancelled: a POST, PUT, DELETE and PATCH with a trigger of load, and GETs anywhere else", async () => {
    const run = await listener();
    for (const verb of ["post", "put", "delete", "patch"]) {
      for (const path of ["/apps/abc/env/KEY/delete", "/users/x/delete", "/settings/webhook", "/apps/abc/basic-auth", "/partials/apps"]) {
        expect(run(verb, path), `${verb} ${path}`).toBe(true);
      }
    }
    expect(run("get", "/apps/abc/source")).toBe(true);
    expect(run("get", "/users")).toBe(true);
    expect(run("get", "https://evil.example/partials/apps")).toBe(true);
    expect(run("get", "//evil.example/partials/apps")).toBe(true);
    expect(run("get", "/apps/abc/../../users/rebuild-status")).toBe(true);
    expect(run("", "")).toBe(true);
  });

  it("the page tells htmx not to evaluate, run script tags or leave the origin", async () => {
    const html = await (await app.request("/login")).text();
    expect(html).toContain('name="htmx-config"');
    const cfg = JSON.parse(/name="htmx-config" content='([^']+)'/.exec(html)![1]!);
    expect(cfg).toMatchObject({ allowEval: false, allowScriptTags: false, selfRequestsOnly: true });
  });

  it("the two real polls are the only htmx attributes the templates write", async () => {
    const { execFileSync } = await import("node:child_process");
    const { fileURLToPath } = await import("node:url");
    const root = fileURLToPath(new URL("..", import.meta.url));
    let out = "";
    try {
      out = execFileSync("grep", ["-rhoE", 'hx-(get|post|put|delete|patch)="[^"]*"', root, "--include=*.ts"], { encoding: "utf8" });
    } catch {
      out = "";
    }
    const found = [...new Set(out.split("\n").filter((l) => l && !l.includes("${") === false || l))];
    for (const l of out.split("\n").filter(Boolean)) expect(l.startsWith("hx-get=")).toBe(true); // only GETs, no hx-post/put/delete anywhere
    expect(found.length).toBeGreaterThan(0);
  });
});

describe("deleting an env var asks first", () => {
  it("the Delete form carries a confirmation that names the variable, escaped", async () => {
    setEnvVars(appId, { 'WEIRD"><b>': "v", PLAIN_ONE: "v" });
    const html = await (await get(`/apps/${appId}`, "olga")).text();
    expect(html).toContain(`/env/PLAIN_ONE/delete" style="margin:0" data-confirm="Delete PLAIN_ONE? The app loses it at its next deploy; the value cannot be recovered."`);
    expect(html).not.toContain('data-confirm="Delete WEIRD"><b>');
    expect(html).not.toMatch(/<[a-z][^>]*\son[a-z]+\s*=/i);
  });
});
