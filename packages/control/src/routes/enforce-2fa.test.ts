/**
 * "Require 2FA" end to end against the real app: every mode, the lockout guard,
 * the setup-only middleware and its route allowlist, token refusal, SSO
 * counting on and off, forced enrolment and admin reset. In-memory database.
 */
import { createHmac } from "node:crypto";
import { flowCookie } from "./oauth-test-util.js";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createSession, sessionKey } from "../db/sessions.js";
import { clearTotp, commitTotp, createUser, setTotpPending, setUserEmail, type User } from "../db/users.js";
import { setSetting, deleteSetting } from "../db/settings.js";
import { createUserToken } from "../db/user-tokens.js";
import { createDevToken } from "../db/dev-tokens.js";
import { createApp } from "../db/apps.js";
import { createSsoSession } from "../db/sso-sessions.js";
import { resetTokenLimits } from "../middleware/token-limit.js";

const CSRF = "test-csrf-token";
const SECRET = "JBSWY3DPEHPK3PXP";

function codeFor(secret: string, now = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of secret) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const bytes = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)));
  const h = createHmac("sha1", bytes).update(counter).digest();
  const o = h[h.length - 1]! & 15;
  const n = ((h[o]! & 0x7f) << 24) | (h[o + 1]! << 16) | (h[o + 2]! << 8) | h[o + 3]!;
  return String(n % 1_000_000).padStart(6, "0");
}

const U: Record<string, User> = {};
const mk = async (name: string, role: "admin" | "member", withTotp = false) => {
  const u = await createUser(name, `pw-${name}-123456`, role);
  if (withTotp) {
    setTotpPending(u.id, SECRET);
    commitTotp(u.id);
  }
  U[name] = u;
};

beforeAll(async () => {
  migrate();
  process.env.DASHBOARD_DOMAIN = "runway.example.com";
  setSetting("oauth_google_client_id", "gid");
  setSetting("oauth_google_client_secret", "gsecret");
  await mk("root", "admin", true); // admin with TOTP
  await mk("plain-admin", "admin"); // admin without
  await mk("sam", "member"); // member without
  await mk("tina", "member", true); // member with TOTP
});

beforeEach(() => {
  deleteSetting("require_2fa");
  deleteSetting("sso_counts_as_2fa");
  db.exec("DELETE FROM audit_log");
  db.exec("DELETE FROM sessions");
  db.exec("UPDATE users SET oauth_provider=NULL, oauth_sub=NULL, email=NULL");
  for (const n of ["sam", "plain-admin"]) clearTotp(U[n]!.id);
  resetTokenLimits();
});
afterEach(() => vi.unstubAllGlobals());

const sess = (name: string, viaSso = false) => createSession(U[name]!.id, { viaSso }).token;
const ck = (tok: string) => `runway_session=${tok}; runway_csrf=${CSRF}`;
const get = (path: string, tok: string, headers: Record<string, string> = {}) =>
  app.request(path, { headers: { cookie: ck(tok), ...headers } });
const post = (path: string, tok: string, body: Record<string, string> = {}) =>
  app.request(path, {
    method: "POST",
    headers: { cookie: ck(tok), "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ _csrf: CSRF, ...body }).toString(),
  });
const loc = (r: Response) => r.headers.get("location") ?? "";
const audit = (action: string) =>
  db.prepare(`SELECT username, detail FROM audit_log WHERE action = ?`).all(action) as Array<{ username: string; detail: string }>;
const REQUIRED = "/account/2fa/required";

describe("modes", () => {
  it("off: nobody is held", async () => {
    expect((await get("/", sess("sam"))).status).toBe(200);
    expect((await get("/account", sess("plain-admin"))).status).toBe(200);
  });

  it("admins: an admin without a factor is held, a member is not", async () => {
    setSetting("require_2fa", "admins");
    expect(loc(await get("/", sess("plain-admin")))).toBe(REQUIRED);
    expect((await get("/", sess("sam"))).status).toBe(200);
    expect((await get("/", sess("root"))).status).toBe(200);
  });

  it("all: members without a factor are held too, with TOTP they are not", async () => {
    setSetting("require_2fa", "all");
    expect(loc(await get("/", sess("sam")))).toBe(REQUIRED);
    expect((await get("/", sess("tina"))).status).toBe(200);
  });

  it("an existing session is redirected on its next request (no grace period)", async () => {
    const tok = sess("sam");
    expect((await get("/", tok)).status).toBe(200);
    setSetting("require_2fa", "all");
    expect(loc(await get("/", tok))).toBe(REQUIRED);
  });
});

describe("what a held session can still reach", () => {
  beforeEach(() => setSetting("require_2fa", "all"));

  it("everything else is sent to the setup screen", async () => {
    const tok = sess("plain-admin");
    for (const p of ["/", "/apps", "/users", "/settings", "/audit", "/account", "/account/2fa/regenerate-x", "/security", "/overview", "/skills"]) {
      const r = await get(p, tok);
      expect(r.status, p).toBe(302);
      expect(loc(r), p).toBe(REQUIRED);
    }
  });

  it("state-changing routes are blocked too, nothing is created", async () => {
    const tok = sess("sam");
    for (const p of ["/account/access-tokens", "/account/tokens", "/account/password", "/account/2fa/disable", "/users", "/settings/require-2fa"]) {
      expect(loc(await post(p, tok, { name: "x" })), p).toBe(REQUIRED);
    }
    expect(db.prepare("SELECT COUNT(*) c FROM user_tokens").get()).toEqual({ c: 0 });
    expect(db.prepare("SELECT COUNT(*) c FROM dev_tokens").get()).toEqual({ c: 0 });
  });

  it("the explanation, the enable flow and sign-out work", async () => {
    const tok = sess("sam");
    const page = await get(REQUIRED, tok);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("Set up 2FA");
    expect(loc(await post("/account/2fa/start", tok))).toBe("/account/2fa/verify");
    expect((await get("/account/2fa/verify", tok)).status).toBe(200);
    // pending secret: the screen to land on is now the verify step
    expect(loc(await get("/", tok))).toBe("/account/2fa/verify");
    expect(loc(await post("/logout", tok))).toBe("/login");
  });

  it("htmx gets an HX-Redirect instead of a fragment swap", async () => {
    const r = await get("/partials/apps", sess("sam"), { "hx-request": "true" });
    expect(r.status).toBe(200);
    expect(r.headers.get("hx-redirect")).toBe(REQUIRED);
  });

  it("the admin JSON API is held as well", async () => {
    const r = await app.request("/admin/api/rebuild-all", {
      method: "POST",
      headers: { cookie: ck(sess("plain-admin")), "x-requested-with": "runway", "content-type": "application/json" },
      body: "{}",
    });
    expect(r.status).toBe(403);
    expect(await r.text()).toContain("Two-factor");
  });
});

describe("forced enrolment", () => {
  it("enabling 2FA releases the session and is audited as forced", async () => {
    setSetting("require_2fa", "all");
    const tok = sess("sam");
    await post("/account/2fa/start", tok);
    const secret = db.prepare("SELECT totp_secret s FROM users WHERE id = ?").get(U.sam!.id) as { s: string };
    const r = await post("/account/2fa/verify", tok, { code: codeFor(secret.s) });
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("backup codes");
    expect((await get("/", tok)).status).toBe(200);
    expect(audit("2fa_enrolled_forced")[0]).toMatchObject({ username: "sam", detail: "require_2fa=all" });
    expect(audit("2fa_enabled")).toHaveLength(1);
  });

  it("a voluntary enrolment (rule off) is not marked forced", async () => {
    const tok = sess("sam");
    await post("/account/2fa/start", tok);
    const secret = db.prepare("SELECT totp_secret s FROM users WHERE id = ?").get(U.sam!.id) as { s: string };
    await post("/account/2fa/verify", tok, { code: codeFor(secret.s) });
    expect(audit("2fa_enrolled_forced")).toHaveLength(0);
  });

  it("a covered person cannot turn their only factor off", async () => {
    setSetting("require_2fa", "all");
    const r = await post("/account/2fa/disable", sess("tina"), { code: codeFor(SECRET) });
    expect(loc(r)).toBe("/account?error=2fa_required");
    expect(db.prepare("SELECT totp_enabled t FROM users WHERE id = ?").get(U.tina!.id)).toEqual({ t: 1 });
  });
});

describe("saving the rule", () => {
  it("is refused for an admin who would lock themselves out", async () => {
    const r = await post("/settings/require-2fa", sess("plain-admin"), { mode: "all", sso_counts: "1" });
    expect(loc(r)).toContain("error=require_2fa_self");
    expect(db.prepare("SELECT value FROM settings WHERE key='require_2fa'").get()).toBeUndefined();
  });

  it("is accepted for an admin with TOTP, and audited with before and after", async () => {
    const r = await post("/settings/require-2fa", sess("root"), { mode: "admins", sso_counts: "1" });
    expect(loc(r)).toContain("saved=1");
    expect(db.prepare("SELECT value FROM settings WHERE key='require_2fa'").get()).toEqual({ value: "admins" });
    expect(audit("require_2fa_changed")[0]).toMatchObject({
      username: "root",
      detail: "require_2fa=off->admins sso_counts_as_2fa=on->on",
    });
  });

  it("an unchanged save writes no audit line; junk modes are ignored", async () => {
    await post("/settings/require-2fa", sess("root"), { mode: "off", sso_counts: "1" });
    await post("/settings/require-2fa", sess("root"), { mode: "bogus" });
    expect(audit("require_2fa_changed")).toHaveLength(0);
  });

  it("turning it off is always possible, also for a held admin... who can still reach it", async () => {
    setSetting("require_2fa", "admins");
    // held admin cannot reach /settings at all; the rule must be lifted by one who complies
    expect(loc(await post("/settings/require-2fa", sess("plain-admin"), { mode: "off" }))).toBe(REQUIRED);
    expect(loc(await post("/settings/require-2fa", sess("root"), { mode: "off", sso_counts: "1" }))).toContain("saved=1");
  });

  it("members cannot change it", async () => {
    const r = await post("/settings/require-2fa", sess("tina"), { mode: "all" });
    expect(loc(r)).toContain("forbidden");
    expect(db.prepare("SELECT value FROM settings WHERE key='require_2fa'").get()).toBeUndefined();
  });

  it("an SSO-only admin may save when SSO counts, not when it does not", async () => {
    const tok = sess("plain-admin", true);
    expect(loc(await post("/settings/require-2fa", tok, { mode: "all", sso_counts: "1" }))).toContain("saved=1");
    // now switching SSO-counting off would lock this very session out
    expect(loc(await post("/settings/require-2fa", tok, { mode: "all" }))).toContain("require_2fa_self");
    expect(db.prepare("SELECT value FROM settings WHERE key='sso_counts_as_2fa'").get()).toEqual({ value: "1" });
  });

  it("the settings page shows the card with the current choice", async () => {
    setSetting("require_2fa", "admins");
    const html = await (await get("/settings", sess("root"))).text();
    expect(html).toContain('id="require-2fa"');
    expect(html).toMatch(/value="admins" checked/);
  });
});

describe("tokens", () => {
  const api = (tok: string) => app.request("/api/v1/me", { headers: { authorization: `Bearer ${tok}` } });

  it("are refused with a clear 403 while the rule covers a person with no factor", async () => {
    const t = createUserToken(U.sam!.id, "ci", "read").token;
    expect((await api(t)).status).toBe(200);
    setSetting("require_2fa", "all");
    const r = await api(t);
    expect(r.status).toBe(403);
    expect(((await r.json()) as any).error).toContain("Two-factor authentication is required");
  });

  it("work for people with TOTP, and for others when the rule does not cover them", async () => {
    setSetting("require_2fa", "admins");
    expect((await api(createUserToken(U.sam!.id, "m", "read").token)).status).toBe(200);
    setSetting("require_2fa", "all");
    expect((await api(createUserToken(U.tina!.id, "t", "read").token)).status).toBe(200);
  });

  it("a linked identity counts when SSO counts, not when it does not", async () => {
    db.prepare("UPDATE users SET oauth_provider='google', oauth_sub='g1', email='sam@corp.example' WHERE id=?").run(U.sam!.id);
    const t = createUserToken(U.sam!.id, "sso", "read").token;
    setSetting("require_2fa", "all");
    expect((await api(t)).status).toBe(200);
    setSetting("sso_counts_as_2fa", "0");
    expect((await api(t)).status).toBe(403);
  });

  it("are counted as a denied request in the audit log", async () => {
    const t = createUserToken(U.sam!.id, "ci", "read").token;
    setSetting("require_2fa", "all");
    await api(t);
    const row = db.prepare(`SELECT detail FROM audit_log WHERE action='api_auth_denied'`).get() as any;
    expect(JSON.stringify(row)).toContain("2fa_required");
  });

  it("developer tokens on /mcp follow the same rule", async () => {
    const dev = createDevToken(U.sam!.id, "laptop").token;
    const call = () =>
      app.request("/mcp", {
        method: "POST",
        headers: { authorization: `Bearer ${dev}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
    expect((await call()).status).not.toBe(403);
    setSetting("require_2fa", "all");
    const r = await call();
    expect(r.status).toBe(403);
    expect(((await r.json()) as any).error).toContain("Two-factor");
  });

  it("app keys are not affected", async () => {
    setSetting("require_2fa", "all");
    const a = createApp({ name: "demo" } as any);
    const r = await app.request("/api/v1/app", { headers: { authorization: `Bearer ${(a as any).api_key}` } });
    expect(r.status).not.toBe(403);
  });
});

describe("SSO counts as 2FA", () => {
  const jwt = (p: object) => `h.${Buffer.from(JSON.stringify(p)).toString("base64url")}.s`;
  async function ssoLogin(email: string) {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(JSON.stringify({ id_token: jwt({ nonce: "N", sub: `g-${email}`, email, email_verified: true }), access_token: "a" }), { status: 200 })
      )
    );
    return app.request("/auth/google/callback?state=S&code=C", {
      headers: { cookie: flowCookie() },
    });
  }
  const sessionCookie = (r: Response) => /runway_session=([^;]+)/.exec(r.headers.get("set-cookie") ?? "")?.[1];

  it("on (default): an SSO login complies, a password login does not", async () => {
    setSetting("require_2fa", "all");
    setUserEmail(U.sam!.id, "sam@corp.example");
    const r = await ssoLogin("sam@corp.example");
    expect(loc(r)).toBe("/");
    const tok = sessionCookie(r)!;
    expect(db.prepare("SELECT via_sso v FROM sessions WHERE token=?").get(sessionKey(tok))).toEqual({ v: 1 });
    expect((await get("/", tok)).status).toBe(200);
    // same person, password session: held
    expect(loc(await get("/", sess("sam")))).toBe(REQUIRED);
  });

  it("off, no TOTP: SSO signs in but the session is held until 2FA is set up", async () => {
    setSetting("require_2fa", "all");
    setSetting("sso_counts_as_2fa", "0");
    setUserEmail(U.sam!.id, "sam@corp.example");
    const r = await ssoLogin("sam@corp.example");
    const tok = sessionCookie(r)!;
    expect(loc(await get("/", tok))).toBe(REQUIRED);
  });

  it("rule off (the default): a person with TOTP is still asked for it after SSO", async () => {
    setUserEmail(U.tina!.id, "tina@corp.example");
    const r = await ssoLogin("tina@corp.example");
    expect(loc(r)).toBe("/login/2fa");
    expect(sessionCookie(r)).toBeUndefined();
  });

  it("off, with TOTP: SSO is followed by the 2FA screen and no session yet", async () => {
    setSetting("require_2fa", "all");
    setSetting("sso_counts_as_2fa", "0");
    setUserEmail(U.tina!.id, "tina@corp.example");
    const r = await ssoLogin("tina@corp.example");
    expect(loc(r)).toBe("/login/2fa");
    expect(r.headers.get("set-cookie") ?? "").toContain("runway_preauth=");
    expect(sessionCookie(r)).toBeUndefined();
    // and the code completes the sign-in
    const pre = /runway_preauth=([^;]+)/.exec(r.headers.get("set-cookie") ?? "")![1];
    const done = await app.request("/login/2fa", {
      method: "POST",
      headers: { cookie: `runway_preauth=${pre}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ _csrf: CSRF, code: codeFor(SECRET) }).toString(),
    });
    const tok = sessionCookie(done)!;
    expect((await get("/", tok)).status).toBe(200);
  });

  it("the rule does not cover the person but they have TOTP: SSO still asks for it", async () => {
    setSetting("require_2fa", "admins");
    setSetting("sso_counts_as_2fa", "0");
    setUserEmail(U.tina!.id, "tina@corp.example");
    const r = await ssoLogin("tina@corp.example");
    expect(loc(r)).toBe("/login/2fa");
    expect(sessionCookie(r)).toBeUndefined();
  });

  it("the rule does not cover the person and they have no TOTP: SSO behaves as before", async () => {
    setSetting("require_2fa", "admins");
    setSetting("sso_counts_as_2fa", "0");
    setUserEmail(U.sam!.id, "sam@corp.example");
    const r = await ssoLogin("sam@corp.example");
    expect(loc(r)).toBe("/");
    expect(sessionCookie(r)).toBeTruthy();
  });
});

describe("admin reset", () => {
  it("a person whose 2FA is reset must set it up again at the next request", async () => {
    setSetting("require_2fa", "all");
    const tok = sess("tina");
    expect((await get("/", tok)).status).toBe(200);
    const r = await post(`/users/${U.tina!.id}/2fa/reset`, sess("root"), { code: codeFor(SECRET) });
    expect(loc(r)).toBe("/users");
    // reset ends their sessions; they sign in again and are held
    expect(loc(await get("/", tok))).toBe("/login");
    expect(loc(await get("/", sess("tina")))).toBe(REQUIRED);
    // put the shared fixture back
    setTotpPending(U.tina!.id, SECRET);
    commitTotp(U.tina!.id);
  });

  it("a reset without a session reset still holds an old session (direct clear)", async () => {
    setSetting("require_2fa", "all");
    const tok = sess("tina");
    clearTotp(U.tina!.id);
    expect(loc(await get("/", tok))).toBe(REQUIRED);
    setTotpPending(U.tina!.id, SECRET);
    commitTotp(U.tina!.id);
  });
});

describe("Users page", () => {
  it("shows TOTP, SSO and none", async () => {
    setSetting("require_2fa", "all");
    db.prepare("UPDATE users SET oauth_provider='google', oauth_sub='g9', email='pa@corp.example' WHERE id=?").run(U["plain-admin"]!.id);
    const html = await (await get("/users", sess("root"))).text();
    expect(html).toContain("2FA: TOTP");
    expect(html).toContain("2FA: SSO");
    expect(html).toContain("2FA: none (required)");
  });

  it("with SSO not counting, a linked person without TOTP shows none", async () => {
    setSetting("require_2fa", "all");
    setSetting("sso_counts_as_2fa", "0");
    db.prepare("UPDATE users SET oauth_provider='google', oauth_sub='g9', email='pa@corp.example' WHERE id=?").run(U["plain-admin"]!.id);
    const html = await (await get("/users", sess("root"))).text();
    expect(html).not.toContain("2FA: SSO");
  });
});

describe("app sign-ins (forward auth)", () => {
  it("/sso/start sends a held session to the setup screen instead of issuing a ticket", async () => {
    setSetting("require_2fa", "all");
    setSetting("base_domain", "apps.example.com");
    const a = createApp({ name: "demo" } as any) as any;
    db.prepare("UPDATE apps SET domain=?, sso_enabled=1 WHERE id=?").run("demo.apps.example.com", a.id);
    setUserEmail(U.sam!.id, "sam@corp.example");
    const r = await get("/sso/start?host=demo.apps.example.com&uri=%2F", sess("sam"));
    expect(loc(r)).toBe(REQUIRED);
    expect(db.prepare("SELECT COUNT(*) c FROM sso_tickets").get()).toEqual({ c: 0 });
  });

  it("/auth/verify refuses an existing app cookie once its owner is held, and accepts it again after setup", async () => {
    setSetting("base_domain", "apps.example.com");
    const a = createApp({ name: "fwd" } as any) as any;
    db.prepare("UPDATE apps SET domain=?, sso_enabled=1 WHERE id=?").run("fwd.apps.example.com", a.id);
    setUserEmail(U.sam!.id, "sam@corp.example");
    db.prepare("INSERT OR IGNORE INTO app_allowed_emails (app_id, email) VALUES (?, ?)").run(a.id, "sam@corp.example");
    const parent = sess("sam");
    const raw = createSsoSession({ host: "fwd.apps.example.com", appId: a.id, userId: U.sam!.id, parentToken: sessionKey(parent) });
    const verify = () =>
      app.request("/auth/verify", {
        headers: {
          "x-forwarded-host": "fwd.apps.example.com",
          "x-forwarded-uri": "/",
          "x-forwarded-proto": "https",
          cookie: `__Host-runway_sso=${raw}`,
        },
      });
    expect((await verify()).status).toBe(200);
    setSetting("require_2fa", "all");
    const held = await verify();
    expect(held.status).toBe(302);
    expect(loc(held)).toContain("/sso/start");
    // with a factor in place it works again
    setTotpPending(U.sam!.id, SECRET);
    commitTotp(U.sam!.id);
    expect((await verify()).status).toBe(200);
  });
});

describe("basic-auth apps (gate from #145)", () => {
  it("has no person to judge: the rule changes nothing for /auth/basic", async () => {
    const a = createApp({ name: "bas" } as any) as any;
    db.prepare("UPDATE apps SET basic_auth_enabled=1, basic_auth_htpasswd=? WHERE id=?").run("u:$2a$04$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234", a.id);
    const call = () => app.request(`/auth/basic/${a.id}`, { headers: { "x-forwarded-for": "203.0.113.9" } });
    const off = (await call()).status;
    setSetting("require_2fa", "all");
    expect((await call()).status).toBe(off);
    expect(off).toBe(401);
  });
});
