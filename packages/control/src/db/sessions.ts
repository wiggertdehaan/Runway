import { randomBytes } from "node:crypto";
import { db } from "./index.js";
import type { User } from "./users.js";
import { deleteSsoForSession, deleteSsoForUser, deleteExpiredSso } from "./sso-sessions.js";

const SESSION_TTL_DAYS = 30;

export interface Session {
  token: string;
  user_id: string;
  expires_at: string;
  created_at: string;
}

export function createSession(userId: string, opts: { viaSso?: boolean } = {}): Session {
  const token = randomBytes(32).toString("base64url");
  const expiresAt = new Date(
    Date.now() + SESSION_TTL_DAYS * 24 * 60 * 60 * 1000
  ).toISOString();

  db.prepare(
    `INSERT INTO sessions (token, user_id, expires_at, via_sso) VALUES (?, ?, ?, ?)`
  ).run(token, userId, expiresAt, opts.viaSso ? 1 : 0);

  return {
    token,
    user_id: userId,
    expires_at: expiresAt,
    created_at: new Date().toISOString(),
  };
}

export function getSessionUser(token: string): User | undefined {
  const row = db
    .prepare(
      `SELECT u.*
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ? AND s.expires_at > datetime('now')`
    )
    .get(token) as unknown as User | undefined;
  return row;
}

/** The person behind a live session, and whether it came from an SSO sign-in. */
export function getSessionContext(token: string): { user: User; viaSso: boolean } | undefined {
  const row = db
    .prepare(
      `SELECT u.*, s.via_sso AS __via_sso
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ? AND s.expires_at > datetime('now')`
    )
    .get(token) as unknown as (User & { __via_sso: number }) | undefined;
  if (!row) return undefined;
  const { __via_sso, ...user } = row;
  return { user: user as User, viaSso: __via_sso === 1 };
}

export function deleteSession(token: string): void {
  // The app sign-ins that came out of this session go with it.
  deleteSsoForSession(token);
  db.prepare(`DELETE FROM sessions WHERE token = ?`).run(token);
}

export function deleteAllUserSessions(userId: string): void {
  deleteSsoForUser(userId);
  db.prepare(`DELETE FROM sessions WHERE user_id = ?`).run(userId);
}

export function deleteExpiredSessions(): void {
  deleteExpiredSso();
  db.prepare(`DELETE FROM sessions WHERE expires_at <= datetime('now')`).run();
}
