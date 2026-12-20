/**
 * Expiry is judged by instant, not by text. expires_at is stored as an ISO string
 * ("...T10:00:00.000Z") and SQLite's datetime('now') is "... 10:05:00": compared as
 * text, a session that ended minutes ago stayed valid until midnight UTC.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { db, migrate } from "./index.js";
import { createUser } from "./users.js";
import { createSession, getSessionContext, getSessionUser, deleteExpiredSessions, sessionKey } from "./sessions.js";
import { createPreauthSession, getPreauthUserId } from "./preauth.js";
import { createSsoSession, getSsoSession } from "./sso-sessions.js";

let userId = "";
beforeAll(async () => {
  migrate();
  userId = (await createUser("exp", "pw-exp-123456", "member")).id;
});

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
const minutesAhead = (m: number) => new Date(Date.now() + m * 60_000).toISOString();

describe("sessions", () => {
  it("a session that ended a minute ago is dead, even on the same UTC day", () => {
    const s = createSession(userId);
    db.prepare("UPDATE sessions SET expires_at = ? WHERE token = ?").run(minutesAgo(1), sessionKey(s.token));
    expect(getSessionUser(s.token)).toBeUndefined();
    expect(getSessionContext(s.token)).toBeUndefined();
  });
  it("one that ends in a minute is alive, and both stored forms are understood", () => {
    const s = createSession(userId);
    db.prepare("UPDATE sessions SET expires_at = ? WHERE token = ?").run(minutesAhead(1), sessionKey(s.token));
    expect(getSessionUser(s.token)?.id).toBe(userId);
    // rows written in SQLite's own format, and old ones, work the same
    db.prepare("UPDATE sessions SET expires_at = datetime('now', '+1 minute') WHERE token = ?").run(sessionKey(s.token));
    expect(getSessionUser(s.token)?.id).toBe(userId);
    db.prepare("UPDATE sessions SET expires_at = datetime('now', '-1 minute') WHERE token = ?").run(sessionKey(s.token));
    expect(getSessionUser(s.token)).toBeUndefined();
  });
  it("an unreadable expiry counts as expired", () => {
    const s = createSession(userId);
    db.prepare("UPDATE sessions SET expires_at = 'banana' WHERE token = ?").run(sessionKey(s.token));
    expect(getSessionUser(s.token)).toBeUndefined();
  });
  it("the sweep removes what has ended, and only that", () => {
    const dead = createSession(userId);
    const live = createSession(userId);
    db.prepare("UPDATE sessions SET expires_at = ? WHERE token = ?").run(minutesAgo(1), sessionKey(dead.token));
    deleteExpiredSessions();
    expect(db.prepare("SELECT 1 FROM sessions WHERE token = ?").get(sessionKey(dead.token))).toBeUndefined();
    expect(db.prepare("SELECT 1 FROM sessions WHERE token = ?").get(sessionKey(live.token))).toBeTruthy();
  });
});

describe("pre-auth (password right, second factor owed)", () => {
  it("is good for five minutes, not for the rest of the day", () => {
    const p = createPreauthSession(userId);
    expect(getPreauthUserId(p.token)).toBe(userId);
    db.prepare("UPDATE preauth_sessions SET expires_at = ? WHERE token = ?").run(minutesAgo(1), p.token);
    expect(getPreauthUserId(p.token)).toBeUndefined();
  });
});

describe("app sign-in hangs off a live parent session", () => {
  it("ends when the dashboard session has ended, in the same minute", () => {
    const parent = createSession(userId);
    const sso = createSsoSession({ host: "app.example.com", appId: "a1", userId, parentToken: sessionKey(parent.token) });
    expect(getSsoSession(sso, "app.example.com")?.userId).toBe(userId);
    db.prepare("UPDATE sessions SET expires_at = ? WHERE token = ?").run(minutesAgo(1), sessionKey(parent.token));
    expect(getSsoSession(sso, "app.example.com")).toBeUndefined();
  });
});
