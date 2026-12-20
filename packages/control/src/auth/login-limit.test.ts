import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { db, migrate } from "../db/index.js";
import {
  FREE_PASSWORD_ATTEMPTS,
  MAX_ROWS_FOR_UNKNOWN,
  beginLoginAttempt,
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
