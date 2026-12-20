/**
 * Cookie tossing: a hosted app on a sibling subdomain can set cookies with
 * Domain=<parent>. The helper cookies of the sign-in (OAuth flow id, 2FA
 * pre-auth marker, return path) must therefore be `__Host-` over HTTPS and
 * ONLY the prefixed name may be read there.
 */
import { beforeAll, describe, expect, it, vi } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { setSetting } from "../db/settings.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { createOAuthFlow } from "../db/oauth-flows.js";

const HTTPS = { "x-forwarded-proto": "https" };
const jwt = (p: object) => `h.${Buffer.from(JSON.stringify(p)).toString("base64url")}.s`;
let rootId = "";
let rootTok = "";

beforeAll(async () => {
  migrate();
  setSetting("oauth_google_client_id", "gid");
  setSetting("oauth_google_client_secret", "gsecret");
  const root = await createUser("root", "pw-root-123456", "admin");
  rootId = root.id;
  rootTok = createSession(root.id).token;
});

const loc = (r: Response) => r.headers.get("location") ?? "";

describe("the OAuth flow cookie", () => {
  it("is __Host- over HTTPS, host-only, and the only OAuth cookie", async () => {
    const r = await app.request("/auth/google", { headers: HTTPS });
    const set = r.headers.getSetCookie();
    expect(set).toHaveLength(1);
    expect(set[0]).toMatch(/^__Host-runway_oauth=/);
    expect(set[0]).toMatch(/Secure/i);
    expect(set[0]).toMatch(/Path=\//);
    expect(set[0]).not.toMatch(/Domain=/i);
    // nothing the flow depends on is in a cookie
    expect(set.join(";")).not.toMatch(/state|nonce|pkce|link/i);
  });

  it("a planted plain-named cookie is not read over HTTPS (login CSRF via tossing fails)", async () => {
    const id = createOAuthFlow({ provider: "google", state: "S", nonce: "N", verifier: "V", returnTo: "/" });
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ id_token: jwt({ nonce: "N", sub: "x", email: "x@corp.example", email_verified: true }), access_token: "a" }), { status: 200 })));
    const r = await app.request("/auth/google/callback?state=S&code=C", {
      headers: { ...HTTPS, cookie: `runway_oauth=${id}` },
    });
    expect(loc(r)).toBe("/login?error=oauth_state");
    expect(vi.mocked(fetch)).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("an attacker cannot make the link target an admin: it comes from the starting session", async () => {
    // A flow the attacker started in their own session cannot be finished in the admin's session,
    // and a planted flow cookie does not exist over HTTPS anyway.
    const attacker = await createUser("mallory", "pw-mallory-1234", "member");
    const atkTok = createSession(attacker.id).token;
    const id = createOAuthFlow({ provider: "google", state: "S", nonce: "N", verifier: "V", returnTo: "/account", linkUserId: rootId, sessionToken: atkTok });
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ id_token: jwt({ nonce: "N", sub: "evil", email: "evil@corp.example", email_verified: true }), access_token: "a" }), { status: 200 })));
    const r = await app.request("/auth/google/callback?state=S&code=C", {
      headers: { ...HTTPS, cookie: `__Host-runway_session=${rootTok}; __Host-runway_oauth=${id}` },
    });
    expect(loc(r)).toBe("/account?link_error=session");
    expect(db.prepare("SELECT oauth_sub FROM users WHERE id = ?").get(rootId)).toEqual({ oauth_sub: null });
    vi.unstubAllGlobals();
  });

  it("an expired or unknown flow id is refused", async () => {
    expect(loc(await app.request("/auth/google/callback?state=S&code=C", { headers: { ...HTTPS, cookie: "__Host-runway_oauth=nope" } }))).toBe("/login?error=oauth_state");
    const id = createOAuthFlow({ provider: "google", state: "S", nonce: "N", verifier: "V", returnTo: "/" });
    db.prepare("UPDATE oauth_flows SET expires_at = ? WHERE id = ?").run(Date.now() - 1, id);
    expect(loc(await app.request("/auth/google/callback?state=S&code=C", { headers: { ...HTTPS, cookie: `__Host-runway_oauth=${id}` } }))).toBe("/login?error=oauth_state");
  });
});

describe("the pre-auth and return-path cookies", () => {
  it("login sets the return path as __Host- over HTTPS", async () => {
    const r = await app.request("/login?return_to=%2Fapps%2Fx", { headers: HTTPS });
    const set = r.headers.getSetCookie().find((c) => c.includes("login_return")) ?? "";
    expect(set).toMatch(/^__Host-runway_login_return=/);
    expect(set).toMatch(/Secure/i);
    expect(set).not.toMatch(/Domain=/i);
  });

  it("a planted plain pre-auth cookie does not open the 2FA page over HTTPS", async () => {
    const { createPreauthSession } = await import("../db/preauth.js");
    const pre = createPreauthSession(rootId);
    const planted = await app.request("/login/2fa", { headers: { ...HTTPS, cookie: `runway_preauth=${pre.token}` } });
    expect(loc(planted)).toBe("/login");
    const real = await app.request("/login/2fa", { headers: { ...HTTPS, cookie: `__Host-runway_preauth=${pre.token}` } });
    expect(real.status).not.toBe(302);
  });
});
