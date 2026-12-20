/**
 * Session cookies are stored as SHA-256 keys: a copy of the database (a backup, a volume) holds nothing that
 * can be put in a browser. Rows written before that are converted at start, app sign-ins included.
 */
import { createHash } from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";
import { db, migrate } from "./index.js";
import { createUser } from "./users.js";
import { createSession, deleteAllUserSessions, deleteSession, getSessionContext, getSessionUser, sessionKey } from "./sessions.js";
import { createSsoSession, createSsoTicket, getSsoSession, redeemSsoTicket } from "./sso-sessions.js";

let userId = "";
beforeAll(async () => {
  migrate();
  userId = (await createUser("hasher", "pw-hash-1234567", "member")).id;
});

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const everything = () =>
  JSON.stringify([db.prepare("SELECT * FROM sessions").all(), db.prepare("SELECT * FROM sso_sessions").all(), db.prepare("SELECT * FROM sso_tickets").all()]);

describe("new sessions", () => {
  it("the database holds the key, never the cookie value", () => {
    const s = createSession(userId);
    expect(s.token).toHaveLength(43);
    expect(sessionKey(s.token)).toBe(sha(s.token));
    expect(db.prepare("SELECT token FROM sessions WHERE token = ?").get(s.token)).toBeUndefined();
    expect(db.prepare("SELECT token FROM sessions WHERE token = ?").get(sha(s.token))).toBeTruthy();
    expect(everything()).not.toContain(s.token);
    // and the cookie still works, the key does not (it is not a cookie value)
    expect(getSessionUser(s.token)?.id).toBe(userId);
    expect(getSessionUser(sha(s.token))).toBeUndefined();
    expect(getSessionContext(sha(s.token))).toBeUndefined();
  });

  it("app sign-ins hang off the key too, and still follow sign-out", () => {
    const s = createSession(userId);
    const ticket = createSsoTicket({ host: "app.example.com", appId: "a1", userId, dashboardToken: s.token });
    expect(everything()).not.toContain(s.token);
    const grant = redeemSsoTicket(ticket, "app.example.com")!;
    expect(grant.parentToken).toBe(sha(s.token));
    const cookie = createSsoSession({ host: "app.example.com", appId: "a1", userId, parentToken: grant.parentToken });
    expect(getSsoSession(cookie, "app.example.com")?.userId).toBe(userId);
    expect(everything()).not.toContain(s.token);
    deleteSession(s.token);
    expect(getSsoSession(cookie, "app.example.com")).toBeUndefined();
  });

  it("signing out and 'sign out everywhere' find the session by its key", () => {
    const a = createSession(userId);
    const b = createSession(userId);
    deleteSession(a.token);
    expect(getSessionUser(a.token)).toBeUndefined();
    expect(getSessionUser(b.token)?.id).toBe(userId);
    deleteAllUserSessions(userId);
    expect(getSessionUser(b.token)).toBeUndefined();
  });
});

describe("rows from before", () => {
  it("are turned into keys at start, with the app sign-ins that point at them; nobody is signed out", () => {
    const old = "OLDsessionCookie_abcdefghijklmnopqrstuvwxyz012";
    expect(old).toHaveLength(46); // any length but 64 is a cookie value, not a key
    db.prepare("INSERT INTO sessions (token, user_id, expires_at, via_sso) VALUES (?, ?, ?, 1)").run(old, userId, new Date(Date.now() + 3600_000).toISOString());
    db.prepare("INSERT INTO sso_sessions (hash, host, app_id, user_id, parent_token, expires_at) VALUES ('h1', 'old.example.com', 'a1', ?, ?, ?)").run(userId, old, Date.now() + 3600_000);
    db.prepare("INSERT INTO sso_tickets (hash, host, app_id, user_id, parent_token, expires_at) VALUES ('h2', 'old.example.com', 'a1', ?, ?, ?)").run(userId, old, Date.now() + 60_000);

    migrate();

    expect(everything()).not.toContain(old);
    expect(db.prepare("SELECT parent_token FROM sso_sessions WHERE hash = 'h1'").get()).toEqual({ parent_token: sha(old) });
    expect(db.prepare("SELECT parent_token FROM sso_tickets WHERE hash = 'h2'").get()).toEqual({ parent_token: sha(old) });
    // the browser still holds the old cookie value: it keeps working
    expect(getSessionContext(old)).toMatchObject({ viaSso: true });
    expect(getSessionContext(old)?.user.id).toBe(userId);
    // signing out removes the app sign-in that came out of it
    deleteSession(old);
    expect(db.prepare("SELECT 1 FROM sso_sessions WHERE hash = 'h1'").get()).toBeUndefined();
  });

  it("running the conversion again changes nothing", () => {
    const s = createSession(userId);
    const before = everything();
    migrate();
    migrate();
    expect(everything()).toBe(before);
    expect(getSessionUser(s.token)?.id).toBe(userId);
  });
});
