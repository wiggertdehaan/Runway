import { db } from "../db/index.js";

/**
 * A limit on guesses at an ACCOUNT's password, whatever address they come
 * from. The per-address limit (middleware/rate-limit.ts) is not enough on its
 * own: a botnet, or one host with a whole IPv6 range, spreads a word list over
 * thousands of sources and every source stays under its allowance.
 *
 * Every password check is charged to the username (lowercase) BEFORE the
 * password is looked at, in one SQLite transaction, so parallel requests
 * cannot all slip through on the same low count. A correct password forgets
 * the failures; so does an administrator unlock, a password reset, or 24 hours
 * without a failure.
 *
 * The username is counted whether or not the account exists, so the answer
 * does not tell a stranger which names are real. Rows for names that do not
 * exist stop being created once the table is large (a spray of random names
 * must not fill the disk); rows for real accounts are always kept.
 *
 * Schedule (failures since the last success): ten wrong passwords are free
 * (typos), the 11th locks for 1 minute, the 12th for 5, the 13th to 15th for
 * 15 minutes, from the 16th an hour per try. A person who forgot a password
 * is back in minutes; a guesser gets about 24 tries a day per account.
 *
 * Trade-off, stated plainly: someone can lock a known account by failing on
 * purpose. It costs them nothing but it only ever delays the sign-in by up to
 * an hour per attempt, an administrator can lift it, and SSO sign-in is not
 * affected.
 */

export const FREE_PASSWORD_ATTEMPTS = 10;
export const DECAY_MS = 24 * 60 * 60 * 1000;
/** Do not start rows for unknown names beyond this many rows. */
export const MAX_ROWS_FOR_UNKNOWN = 20_000;

/**
 * The key a typed username is counted under. Control characters are removed: that keeps variants of one name
 * (`alice`, `alice\u0001`) in ONE counter, and it means no typed name can ever equal a key of another scope,
 * which is built from control characters (see `counterKey`).
 */
export function normalizeUsername(raw: string): string {
  // eslint-disable-next-line no-control-regex
  return raw.replace(/[\u0000-\u001f\u007f]/g, "").trim().toLowerCase().slice(0, 64);
}

/**
 * Which counter. `login`: the sign-in form (any text typed there, existing account or not). `pw`: the "current
 * password" check on the Account page, a separate counter so a thief with a stolen session cannot lock the person
 * out of signing in, and nobody can lock the check by typing a name at the sign-in form (the key used to be
 * `pw:<name>`, which is just text a person can type as a username).
 */
export type LimitScope = "login" | "pw";

/** Prefix of the keys of the `pw` scope: control characters, which `normalizeUsername` always removes. */
export const PW_SCOPE_PREFIX = "\u0001pw\u0001";

export function counterKey(username: string, scope: LimitScope = "login"): string {
  const name = normalizeUsername(username);
  return scope === "pw" && name ? `${PW_SCOPE_PREFIX}${name}` : name;
}

/** How long to lock after the Nth consecutive failure. Pure. */
export function loginLockSecondsFor(failures: number): number {
  if (failures <= FREE_PASSWORD_ATTEMPTS) return 0;
  const step = failures - FREE_PASSWORD_ATTEMPTS;
  if (step === 1) return 60;
  if (step === 2) return 5 * 60;
  if (step <= 5) return 15 * 60;
  return 60 * 60;
}

interface Row {
  failures: number;
  last_failure_at: number;
  locked_until: number;
}

export type LoginBegin =
  | { allowed: true; failures: number; lockSeconds: number }
  | { allowed: false; retryAfterSeconds: number };

function readRow(name: string): Row | undefined {
  return db
    .prepare(`SELECT failures, last_failure_at, locked_until FROM login_attempts WHERE username = ?`)
    .get(name) as Row | undefined;
}

/**
 * Ask permission for ONE password check and charge it. Call before looking at
 * the password; call loginSucceeded() when it turns out to be right.
 * `exists`: whether the account is real (decides only whether a NEW row may be
 * created when the table is large).
 */
export function beginLoginAttempt(username: string, exists: boolean, now = Date.now(), scope: LimitScope = "login"): LoginBegin {
  const name = counterKey(username, scope);
  if (!name) return { allowed: true, failures: 0, lockSeconds: 0 };
  db.exec("BEGIN IMMEDIATE");
  try {
    const row = readRow(name);
    if (row && row.locked_until > now) {
      db.exec("COMMIT");
      return { allowed: false, retryAfterSeconds: Math.ceil((row.locked_until - now) / 1000) };
    }
    const decayed = !row || (row.locked_until <= now && now - row.last_failure_at > DECAY_MS);
    const failures = (decayed ? 0 : row!.failures) + 1;
    if (!row && !exists) {
      const n = (db.prepare(`SELECT COUNT(*) AS n FROM login_attempts`).get() as { n: number }).n;
      if (n >= MAX_ROWS_FOR_UNKNOWN) {
        db.exec("COMMIT");
        return { allowed: true, failures: 0, lockSeconds: 0 };
      }
    }
    const lock = loginLockSecondsFor(failures);
    db.prepare(
      `INSERT INTO login_attempts (username, failures, last_failure_at, locked_until)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(username) DO UPDATE SET
         failures = excluded.failures,
         last_failure_at = excluded.last_failure_at,
         locked_until = excluded.locked_until`
    ).run(name, failures, now, lock ? now + lock * 1000 : 0);
    db.exec("COMMIT");
    return { allowed: true, failures, lockSeconds: lock };
  } catch (err) {
    try {
      db.exec("ROLLBACK");
    } catch {
      /* already rolled back */
    }
    throw err;
  }
}

/** A correct password (or a reset, or an admin unlock): forget the failures. */
export function loginSucceeded(username: string, scope: LimitScope = "login"): void {
  db.prepare(`DELETE FROM login_attempts WHERE username = ?`).run(counterKey(username, scope));
}

export function loginLockRemainingSeconds(username: string, now = Date.now(), scope: LimitScope = "login"): number {
  const row = readRow(counterKey(username, scope));
  return row && row.locked_until > now ? Math.ceil((row.locked_until - now) / 1000) : 0;
}

export function pruneLoginAttempts(now = Date.now()): void {
  db.prepare(`DELETE FROM login_attempts WHERE locked_until <= ? AND last_failure_at < ?`).run(now, now - DECAY_MS);
}
