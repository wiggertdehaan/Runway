/**
 * Linking a Google/Microsoft identity to the signed-in account: the whole
 * flow against the real app (CSRF, cookies, audit) with the provider's token
 * endpoint stubbed. Verified address required, address and identity must be
 * free, unlinking needs a password, and only an admin can type an address.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { flowCookie } from "./oauth-test-util.js";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createHmac } from "node:crypto";
import { createSession } from "../db/sessions.js";
import { clearTotp, commitTotp, setTotpPending, createUser, createOAuthUser, getUser, getUserByEmail, setUserEmail, setPassword } from "../db/users.js";
import { setSetting } from "../db/settings.js";
import { decideLink, canUnlink } from "../auth/oauth-link.js";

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

const CSRF = "test-csrf-token";
const BASE = { origin: "http://localhost:3000" };
let adminId = "";
let sam = { id: "", tok: "" };
let adminTok = "";

beforeAll(async () => {
  migrate();
  setSetting("oauth_google_client_id", "gid");
  setSetting("oauth_google_client_secret", "gsecret");
  const root = await createUser("root", "pw-root-123456", "admin");
  adminId = root.id;
  adminTok = createSession(root.id).token;
  const s = await createUser("sam", "pw-sam-123456", "member");
  sam = { id: s.id, tok: createSession(s.id).token };
});

beforeEach(() => {
  db.exec("DELETE FROM audit_log");
  db.exec("DELETE FROM users WHERE username NOT IN ('root','sam')");
  db.exec("UPDATE users SET email = NULL, oauth_provider = NULL, oauth_sub = NULL");
});
afterEach(() => vi.unstubAllGlobals());

const loc = (r: Response) => r.headers.get("location") ?? "";
const audit = (action: string) =>
  db.prepare(`SELECT username, detail FROM audit_log WHERE action = ?`).all(action) as Array<{ username: string; detail: string }>;
const jwt = (p: object) => `h.${Buffer.from(JSON.stringify(p)).toString("base64url")}.s`;
const cookie = (tok: string, extra = "") => `runway_session=${tok}; runway_csrf=${CSRF}${extra}`;

function post(path: string, tok: string, body: Record<string, string> = {}) {
  return app.request(path, {
    method: "POST",
    headers: { cookie: cookie(tok), "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ _csrf: CSRF, ...body }).toString(),
  });
}

/** Press "Link Google" and read the transient cookies the redirect sets. */
async function startLink(tok: string) {
  const r = await post("/account/link/google", tok);
  const set = r.headers.getSetCookie?.() ?? [];
  const flowCookieHeader = set.find((c) => c.startsWith("runway_oauth="));
  const flow = db.prepare("SELECT link_user_id, session_hash FROM oauth_flows ORDER BY rowid DESC LIMIT 1").get() as
    | { link_user_id: string | null; session_hash: string | null }
    | undefined;
  return { r, flowCookieHeader, flow };
}

/** Finish the flow as the given session, with the link flag set. */
async function linkCallback(tok: string, claims: Record<string, unknown>, linkUser: string, flowSession: string = tok) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      new Response(JSON.stringify({ id_token: jwt({ nonce: "N", ...claims }), access_token: "a" }), { status: 200 })
    )
  );
  const ck = `${cookie(tok)}; ${flowCookie({ linkUserId: linkUser, sessionToken: flowSession })}`;
  return app.request(`/auth/google/callback?state=S&code=C`, { headers: { cookie: ck } });
}
const g = (email: string, extra: Record<string, unknown> = {}) => ({ sub: `g-${email}`, email, email_verified: true, ...extra });

describe("starting the link", () => {
  it("needs a session", async () => {
    const r = await app.request("/account/link/google", {
      method: "POST",
      headers: { cookie: `runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
      body: `_csrf=${CSRF}`,
    });
    expect(loc(r)).toBe("/login");
  });

  it("sends a signed-in member to the provider with a link flag for their account", async () => {
    const { r, flowCookieHeader, flow } = await startLink(sam.tok);
    expect(loc(r)).toContain("accounts.google.com");
    // The account to link is stored on the server, not in a cookie the browser can edit.
    expect(flowCookieHeader).toContain("runway_oauth=");
    expect(flow?.link_user_id).toBe(sam.id);
    expect(flow?.session_hash).toBeTruthy();
    expect(r.headers.getSetCookie().join(";")).not.toContain(sam.id);
  });

  it("is a POST: a plain GET cannot start it", async () => {
    const r = await app.request("/account/link/google", { headers: { cookie: cookie(sam.tok) } });
    expect(loc(r)).not.toContain("accounts.google.com");
  });

  it("is refused when the account is already linked", async () => {
    db.prepare("UPDATE users SET oauth_provider='google', oauth_sub='x', email='sam@corp.example' WHERE id=?").run(sam.id);
    const r = await post("/account/link/google", sam.tok);
    expect(loc(r)).toBe("/account?link_error=already_linked");
  });
});

describe("the callback in link mode", () => {
  it("sets the email and pins the identity on the current user, and audits it", async () => {
    const r = await linkCallback(sam.tok, g("Sam@Corp.Example"), sam.id);
    expect(loc(r)).toBe("/account?linked=1");
    const u = getUser(sam.id)!;
    expect(u.email).toBe("sam@corp.example");
    expect(u.oauth_provider).toBe("google");
    expect(u.oauth_sub).toBe("g-Sam@Corp.Example");
    expect(audit("oauth_linked")[0]).toMatchObject({ username: "sam", detail: "provider=google" });
    // no new session, no new account
    expect(r.headers.get("set-cookie") ?? "").not.toContain("runway_session=");
    expect(db.prepare("SELECT COUNT(*) c FROM users").get()).toEqual({ c: 2 });
  });

  it("then a normal Google login lands on that account", async () => {
    await linkCallback(sam.tok, g("sam@corp.example"), sam.id);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(JSON.stringify({ id_token: jwt({ nonce: "N", ...g("sam@corp.example") }), access_token: "a" }), { status: 200 })
      )
    );
    const r = await app.request("/auth/google/callback?state=S&code=C", {
      headers: { cookie: flowCookie() },
    });
    expect(loc(r)).toBe("/");
    expect(audit("login_oauth")[0]?.username).toBe("sam");
  });

  it("refuses an unverified address", async () => {
    const r = await linkCallback(sam.tok, g("sam@corp.example", { email_verified: false }), sam.id);
    expect(loc(r)).toBe("/account?link_error=unverified_email");
    expect(getUser(sam.id)!.email).toBeNull();
    expect(audit("oauth_link_denied")[0]?.detail).toContain("unverified_email");
  });

  it("refuses an address that belongs to another account", async () => {
    setUserEmail(adminId, "shared@corp.example");
    const r = await linkCallback(sam.tok, g("shared@corp.example"), sam.id);
    expect(loc(r)).toBe("/account?link_error=email_taken");
    expect(getUser(sam.id)!.oauth_sub).toBeNull();
    expect(getUser(adminId)!.email).toBe("shared@corp.example");
  });

  it("refuses an identity (sub) that another account already has", async () => {
    db.prepare("UPDATE users SET oauth_provider='google', oauth_sub='g-sam@corp.example', email='other@corp.example' WHERE id=?").run(adminId);
    const r = await linkCallback(sam.tok, g("sam@corp.example"), sam.id);
    expect(loc(r)).toBe("/account?link_error=identity_taken");
    expect(getUser(sam.id)!.oauth_sub).toBeNull();
  });

  it("refuses when an admin set a different address for the account", async () => {
    setUserEmail(sam.id, "sam@corp.example");
    const r = await linkCallback(sam.tok, g("someone-else@gmail.example"), sam.id);
    expect(loc(r)).toBe("/account?link_error=email_mismatch");
    expect(getUser(sam.id)!.oauth_sub).toBeNull();
  });

  it("accepts the address an admin set when the provider matches", async () => {
    setUserEmail(sam.id, "sam@corp.example");
    expect(loc(await linkCallback(sam.tok, g("SAM@corp.example"), sam.id))).toBe("/account?linked=1");
    expect(getUser(sam.id)!.oauth_sub).toBeTruthy();
  });

  it("must finish in the session that started it", async () => {
    const r = await linkCallback(adminTok, g("sam@corp.example"), sam.id);
    expect(loc(r)).toBe("/account?link_error=session");
    expect(getUser(sam.id)!.oauth_sub).toBeNull();
    expect(getUser(adminId)!.oauth_sub).toBeNull();
  });

  it("a flow started in another session of the same account does not finish here", async () => {
    const other = createSession(sam.id).token;
    const r = await linkCallback(sam.tok, g("sam@corp.example"), sam.id, other);
    expect(loc(r)).toBe("/account?link_error=session");
    expect(getUser(sam.id)!.oauth_sub).toBeNull();
  });

  it("a flow cannot be replayed: the callback uses it up", async () => {
    const ck = `${cookie(sam.tok)}; ${flowCookie({ linkUserId: sam.id, sessionToken: sam.tok })}`;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ id_token: jwt({ nonce: "N", ...g("sam@corp.example") }), access_token: "a" }), { status: 200 }))
    );
    expect(loc(await app.request("/auth/google/callback?state=S&code=C", { headers: { cookie: ck } }))).toBe("/account?linked=1");
    expect(loc(await app.request("/auth/google/callback?state=S&code=C", { headers: { cookie: ck } }))).toContain("error=oauth_state");
  });

  it("without a session at all it links nothing", async () => {
    const r = await linkCallback("no-such-token", g("sam@corp.example"), sam.id);
    expect(loc(r)).toBe("/account?link_error=session");
  });

  it("rejects a wrong state like a normal login", async () => {
    vi.stubGlobal("fetch", vi.fn());
    const r = await app.request("/auth/google/callback?state=BAD&code=C", {
      headers: { cookie: `${cookie(sam.tok)}; ${flowCookie({ linkUserId: sam.id, sessionToken: sam.tok })}` },
    });
    expect(loc(r)).toBe("/account?link_error=state");
  });
});

describe("unlinking", () => {
  it("works for an account with a password, keeps the address, audits it", async () => {
    await linkCallback(sam.tok, g("sam@corp.example"), sam.id);
    const r = await post("/account/unlink", sam.tok);
    expect(loc(r)).toBe("/account?unlinked=1");
    const u = getUser(sam.id)!;
    expect(u.oauth_sub).toBeNull();
    expect(u.oauth_provider).toBeNull();
    expect(u.email).toBe("sam@corp.example");
    expect(audit("oauth_unlinked")[0]?.detail).toBe("provider=google");
  });

  it("is refused for an account without a password (lockout)", async () => {
    const u = await createOAuthUser("sso@corp.example", "google", "g-sso");
    const tok = createSession(u.id).token;
    const r = await post("/account/unlink", tok);
    expect(loc(r)).toBe("/account?link_error=no_password");
    expect(getUser(u.id)!.oauth_sub).toBe("g-sso");
    expect(audit("oauth_unlinked")).toHaveLength(0);
  });

  it("is allowed once that account sets a password", async () => {
    const u = await createOAuthUser("sso2@corp.example", "google", "g-sso2");
    await setPassword(u.id, "a-real-password");
    const r = await post("/account/unlink", createSession(u.id).token);
    expect(loc(r)).toBe("/account?unlinked=1");
  });

  it("does nothing for an account that is not linked", async () => {
    const r = await post("/account/unlink", sam.tok);
    expect(loc(r)).toBe("/account?link_error=no_password");
  });
});

describe("the account page", () => {
  it("offers Link Google (configured) but not Microsoft (not configured)", async () => {
    const html = await (await app.request("/account", { headers: { cookie: cookie(sam.tok) } })).text();
    expect(html).toContain('action="/account/link/google"');
    expect(html).not.toContain('action="/account/link/microsoft"');
    expect(html).not.toMatch(/name="email"/);
  });

  it("shows the linked identity and Unlink", async () => {
    await linkCallback(sam.tok, g("sam@corp.example"), sam.id);
    const html = await (await app.request("/account", { headers: { cookie: cookie(sam.tok) } })).text();
    expect(html).toContain("sam@corp.example");
    expect(html).toContain('action="/account/unlink"');
  });
});

describe("an admin sets the address", () => {
  beforeEach(() => {
    db.exec("DELETE FROM used_totp_counters");
    setTotpPending(adminId, SECRET);
    commitTotp(adminId);
  });
  afterEach(() => clearTotp(adminId));

  it("without their own 2FA a hijacked admin session cannot hand out a sign-in address", async () => {
    clearTotp(adminId);
    const other = await createUser("other-admin", "pw-other-123456", "admin");
    const r = await post(`/users/${other.id}/email`, adminTok, { email: "attacker@corp.example" });
    expect(loc(r)).toBe("/users?error=email_needs_2fa");
    expect(getUser(other.id)!.email).toBeNull();
  });

  it("a wrong or missing code changes nothing", async () => {
    const other = await createUser("other-admin", "pw-other-123456", "admin");
    expect(loc(await post(`/users/${other.id}/email`, adminTok, { email: "attacker@corp.example" }))).toBe("/users?error=1");
    expect(loc(await post(`/users/${other.id}/email`, adminTok, { email: "attacker@corp.example", code: "000000" }))).toBe("/users?error=1");
    expect(getUser(other.id)!.email).toBeNull();
  });

  it("on /users, with an audit line", async () => {
    const r = await post(`/users/${sam.id}/email`, adminTok, { email: "Sam@Corp.Example", code: codeFor(SECRET) });
    expect(loc(r)).toBe("/users");
    expect(getUser(sam.id)!.email).toBe("sam@corp.example");
    expect(audit("user_email_set")[0]).toMatchObject({ username: "root", detail: "email=sam@corp.example" });
  });

  it("can clear it", async () => {
    setUserEmail(sam.id, "sam@corp.example");
    await post(`/users/${sam.id}/email`, adminTok, { email: "" });
    expect(getUser(sam.id)!.email).toBeNull();
  });

  it("rejects junk, a taken address, and a linked account", async () => {
    expect(loc(await post(`/users/${sam.id}/email`, adminTok, { email: "not-an-email" }))).toBe("/users?error=email_invalid");
    expect(loc(await post(`/users/${sam.id}/email`, adminTok, { email: "@corp.example" }))).toBe("/users?error=email_invalid");
    setUserEmail(adminId, "taken@corp.example");
    expect(loc(await post(`/users/${sam.id}/email`, adminTok, { email: "taken@corp.example" }))).toBe("/users?error=email_taken");
    db.prepare("UPDATE users SET oauth_provider='google', oauth_sub='x' WHERE id=?").run(sam.id);
    expect(loc(await post(`/users/${sam.id}/email`, adminTok, { email: "new@corp.example" }))).toBe("/users?error=email_linked");
  });

  it("is admin-only", async () => {
    const r = await post(`/users/${adminId}/email`, sam.tok, { email: "evil@corp.example" });
    expect(loc(r)).toContain("forbidden");
    expect(getUser(adminId)!.email).toBeNull();
  });
});

describe("migration", () => {
  it("OAuth-created accounts have no password, password accounts do", async () => {
    const u = await createOAuthUser("m@corp.example", "google", "g-m");
    expect(getUser(u.id)!.password_set).toBe(0);
    expect(getUser(sam.id)!.password_set).toBe(1);
    expect(getUserByEmail("m@corp.example")?.id).toBe(u.id);
  });
});

describe("decideLink (pure)", () => {
  const base = {
    provider: "google",
    sub: "s1",
    emailVerified: true,
    email: "a@b.example",
    self: { id: "u1", email: null, oauth_provider: null, oauth_sub: null },
    emailOwnerId: null,
    identityOwnerId: null,
  };
  it("links a free address and identity", () => {
    expect(decideLink(base)).toEqual({ action: "link", changed: true });
  });
  it("is idempotent for the same identity", () => {
    const self = { id: "u1", email: "a@b.example", oauth_provider: "google", oauth_sub: "s1" };
    expect(decideLink({ ...base, self, emailOwnerId: "u1", identityOwnerId: "u1" })).toEqual({ action: "link", changed: false });
  });
  it("refuses a second, different identity", () => {
    const self = { id: "u1", email: "a@b.example", oauth_provider: "google", oauth_sub: "s0" };
    expect(decideLink({ ...base, self })).toEqual({ action: "deny", reason: "already_linked" });
  });
  it("canUnlink needs both an identity and a password", () => {
    expect(canUnlink({ oauth_sub: "x", password_set: 1 })).toBe(true);
    expect(canUnlink({ oauth_sub: "x", password_set: 0 })).toBe(false);
    expect(canUnlink({ oauth_sub: null, password_set: 1 })).toBe(false);
  });
});
