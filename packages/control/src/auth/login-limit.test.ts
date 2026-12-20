import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { db, migrate } from "../db/index.js";
import {
  FREE_PASSWORD_ATTEMPTS,
  MAX_ROWS_FOR_UNKNOWN,
  beginLoginAttempt,
  counterKey,
  normalizeUsername,
  PW_SCOPE_PREFIX,
  loginLockRemainingSeconds,
  loginLockSecondsFor,
  loginSucceeded,
} from "./login-limit.js";

beforeAll(() => migrate());
beforeEach(() => db.exec("DELETE FROM login_attempts"));

describe("schedule", () => {
  it("ten misses are free, then 1 min, 5 min, 15 min x3, then an hour", () => {
    expect(loginLockSecondsFor(FREE_PASSWORD_ATTEMPTS)).toBe(0);
    expect([11, 12, 13, 14, 15, 16, 40].map(loginLockSecondsFor)).toEqual([60, 300, 900, 900, 900, 3600, 3600]);
  });
});

describe("per account", () => {
  const t0 = 1_700_000_000_000;
  it("locks after ten wrong passwords and refuses even before the password is looked at", () => {
    for (let i = 0; i < 11; i++) expect(beginLoginAttempt("Admin", true, t0 + i).allowed).toBe(true);
    const r = beginLoginAttempt("admin", true, t0 + 100);
    expect(r).toMatchObject({ allowed: false });
    expect(loginLockRemainingSeconds("ADMIN ", t0 + 100)).toBeGreaterThan(50);
  });
  it("is the same account whatever the case or padding, and other accounts are not affected", () => {
    for (let i = 0; i < 11; i++) beginLoginAttempt("  Admin", true, t0);
    expect(beginLoginAttempt("admin", true, t0 + 1).allowed).toBe(false);
    expect(beginLoginAttempt("sam", true, t0 + 1).allowed).toBe(true);
  });
  it("a correct password forgets the failures", () => {
    for (let i = 0; i < 9; i++) beginLoginAttempt("admin", true, t0);
    loginSucceeded("admin");
    for (let i = 0; i < 10; i++) expect(beginLoginAttempt("admin", true, t0).allowed).toBe(true);
  });
  it("the lock ends, and failures decay after a day", () => {
    for (let i = 0; i < 11; i++) beginLoginAttempt("admin", true, t0);
    expect(beginLoginAttempt("admin", true, t0 + 61_000)).toMatchObject({ allowed: true, failures: 12 });
    const later = t0 + 3 * 24 * 3600 * 1000;
    expect(beginLoginAttempt("admin", true, later)).toMatchObject({ allowed: true, failures: 1 });
  });
  it("counts names that do not exist too, but stops creating rows for them when the table is huge", () => {
    for (let i = 0; i < 11; i++) beginLoginAttempt("ghost", false, t0);
    expect(beginLoginAttempt("ghost", false, t0 + 1).allowed).toBe(false);
    db.exec("BEGIN");
    const ins = db.prepare("INSERT INTO login_attempts (username, failures, last_failure_at, locked_until) VALUES (?, 1, 1, 0)");
    for (let i = 0; i < MAX_ROWS_FOR_UNKNOWN; i++) ins.run(`spray${i}`);
    db.exec("COMMIT");
    beginLoginAttempt("brand-new-ghost", false, t0);
    expect(db.prepare("SELECT 1 FROM login_attempts WHERE username = 'brand-new-ghost'").get()).toBeUndefined();
    beginLoginAttempt("brand-new-real", true, t0);
    expect(db.prepare("SELECT 1 FROM login_attempts WHERE username = 'brand-new-real'").get()).toBeTruthy();
  });
});

describe("the password-check counter is a scope no typed name can reach", () => {
  const t0 = 1_700_000_000_000;

  it("a typed username never equals a key of the pw scope, whatever is typed", () => {
    expect(PW_SCOPE_PREFIX).toBe("\u0001pw\u0001");
    const pwKey = counterKey("alice", "pw");
    expect(pwKey).toBe("\u0001pw\u0001alice");
    for (const typed of ["pw:alice", "PW:Alice", " pw:alice ", "\u0001pw\u0001alice", "\u0001pwalice", "pw\u0001alice", "\u0000pw\u0000alice", "alice", "pwalice", "pw alice"]) {
      expect(counterKey(typed, "login"), JSON.stringify(typed)).not.toBe(pwKey);
      expect(normalizeUsername(typed)).not.toContain("\u0001");
    }
  });

  it("variants of one name with control characters are ONE counter", () => {
    expect(normalizeUsername("alice\u0001")).toBe("alice");
    expect(counterKey("Alice\u0000\u0007")).toBe(counterKey("alice"));
    for (let i = 0; i < 11; i++) beginLoginAttempt(`alice${"\u0001".repeat(i)}`, true, t0 + i);
    expect(beginLoginAttempt("alice", true, t0 + 100).allowed).toBe(false); // the variants did not buy fresh tries
  });

  it("failures at the sign-in form for 'pw:alice' do not touch alice's password-check counter", () => {
    for (let i = 0; i < 20; i++) beginLoginAttempt("pw:alice", false, t0 + i);
    expect(beginLoginAttempt("pw:alice", false, t0 + 100).allowed).toBe(false); // that typed name is locked, as it should be
    // ...and alice's own check is untouched
    for (let i = 0; i < FREE_PASSWORD_ATTEMPTS; i++) expect(beginLoginAttempt("alice", true, t0 + 200 + i, "pw").allowed).toBe(true);
    expect(loginLockRemainingSeconds("alice", t0 + 300, "pw")).toBe(0);
  });

  it("the two counters of one account are independent in both directions", () => {
    for (let i = 0; i < 11; i++) beginLoginAttempt("alice", true, t0 + i, "pw");
    expect(beginLoginAttempt("alice", true, t0 + 100, "pw").allowed).toBe(false);
    expect(loginLockRemainingSeconds("alice", t0 + 100, "pw")).toBeGreaterThan(0);
    // signing in is not affected by a locked password check
    expect(beginLoginAttempt("alice", true, t0 + 100).allowed).toBe(true);
    expect(loginLockRemainingSeconds("alice", t0 + 100)).toBe(0);
    // and the other way round
    db.exec("DELETE FROM login_attempts");
    for (let i = 0; i < 11; i++) beginLoginAttempt("bob", true, t0 + i);
    expect(beginLoginAttempt("bob", true, t0 + 100).allowed).toBe(false);
    expect(beginLoginAttempt("bob", true, t0 + 100, "pw").allowed).toBe(true);
  });

  it("success clears only its own scope", () => {
    for (let i = 0; i < 5; i++) {
      beginLoginAttempt("alice", true, t0 + i);
      beginLoginAttempt("alice", true, t0 + i, "pw");
    }
    loginSucceeded("alice", "pw");
    expect(db.prepare("SELECT username FROM login_attempts").all()).toEqual([{ username: "alice" }]);
    loginSucceeded("alice");
    expect(db.prepare("SELECT COUNT(*) AS n FROM login_attempts").get()).toEqual({ n: 0 });
  });

  it("an empty name is not counted in either scope", () => {
    expect(counterKey("", "pw")).toBe("");
    expect(counterKey("\u0001\u0002", "pw")).toBe("");
    expect(beginLoginAttempt("\u0001", true, t0, "pw")).toMatchObject({ allowed: true, failures: 0 });
    expect(db.prepare("SELECT COUNT(*) AS n FROM login_attempts").get()).toEqual({ n: 0 });
  });
});
