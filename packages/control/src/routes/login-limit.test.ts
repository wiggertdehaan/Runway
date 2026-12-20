/** Password guessing against one account from many sources, and from one IPv6 range, over the real login route. */
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createUser, setPassword } from "../db/users.js";

const CSRF = "csrf-token";
beforeAll(async () => {
  migrate();
  await createUser("victim", "correct-horse-battery", "admin");
  await createUser("other", "another-good-password", "member");
});
beforeEach(() => {
  db.exec("DELETE FROM login_attempts");
  try {
    db.exec("DELETE FROM rate_limits"); // created lazily by the limiter
  } catch {
    /* not there yet */
  }
});

const login = (username: string, password: string, peer: string) =>
  app.request(
    "/login",
    {
      method: "POST",
      headers: { cookie: `runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ _csrf: CSRF, username, password }).toString(),
    },
    { incoming: { socket: { remoteAddress: peer } } }
  );
const loc = (r: Response) => r.headers.get("location") ?? "";

describe("a word list spread over many addresses", () => {
  it("locks the account after ten wrong guesses, and then even the right password is refused", async () => {
    for (let i = 0; i < 10; i++) {
      expect(loc(await login("victim", `guess-${i}`, `198.51.100.${i + 1}`))).toBe("/login?error=1");
    }
    // 11th wrong guess is still looked at (and locks)
    expect(loc(await login("victim", "guess-10", "198.51.100.50"))).toBe("/login?error=1");
    // fresh address, correct password: refused while the lock runs
    const r = await login("victim", "correct-horse-battery", "203.0.113.77");
    expect(loc(r)).toBe("/login?locked=1");
    expect(r.headers.get("set-cookie") ?? "").not.toContain("session");
  });

  it("does not lock other accounts", async () => {
    for (let i = 0; i < 12; i++) await login("victim", `guess-${i}`, `198.51.100.${i + 1}`);
    expect(loc(await login("other", "another-good-password", "203.0.113.78"))).toBe("/");
  });

  it("looks the same for a name that does not exist", async () => {
    for (let i = 0; i < 12; i++) await login("nobody", `guess-${i}`, `198.51.100.${i + 1}`);
    expect(loc(await login("nobody", "whatever-else", "203.0.113.79"))).toBe("/login?locked=1");
  });

  it("a new password from an administrator is a fresh start", async () => {
    for (let i = 0; i < 12; i++) await login("victim", `guess-${i}`, `198.51.100.${i + 1}`);
    const id = (db.prepare("SELECT id FROM users WHERE username='victim'").get() as { id: string }).id;
    await setPassword(id, "brand-new-password-1");
    expect(loc(await login("victim", "brand-new-password-1", "203.0.113.80"))).toBe("/");
  });
});

describe("one IPv6 range", () => {
  it("counts all addresses of a /64 as one source (five tries, then locked)", async () => {
    for (let i = 0; i < 5; i++) {
      expect(loc(await login("other", "nope", `2001:db8:5:6:${i}:aaaa:bbbb:cccc`))).toBe("/login?error=1");
    }
    expect(loc(await login("other", "another-good-password", "2001:db8:5:6:ffff::1"))).toBe("/login?locked=1");
    // a different /64 is not affected
    expect(loc(await login("other", "another-good-password", "2001:db8:5:7::1"))).toBe("/");
  });
});

describe("changing the password asks for the current one, and that is limited too", () => {
  async function session(username: string) {
    const { createSession } = await import("../db/sessions.js");
    const id = (db.prepare("SELECT id FROM users WHERE username = ?").get(username) as { id: string }).id;
    return createSession(id).token;
  }
  const change = (tok: string, current: string, next = "new-password-123") =>
    app.request("/account/password", {
      method: "POST",
      headers: { cookie: `runway_session=${tok}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ _csrf: CSRF, current_password: current, new_password: next, confirm_password: next }).toString(),
    });

  it("a hijacked session cannot guess the current password without end; the right one is refused while locked", async () => {
    const tok = await session("other");
    for (let i = 0; i < 11; i++) expect(loc(await change(tok, `guess-${i}`))).toBe("/account?pw_error=wrong");
    expect(loc(await change(tok, "another-good-password"))).toBe("/account?pw_error=locked");
    // signing in with the right password still works: separate counter
    expect(loc(await login("other", "another-good-password", "203.0.113.90"))).toBe("/");
  });

  it("typing 'pw:<name>' at the sign-in form cannot lock somebody's password change (M20)", async () => {
    const tok = await session("other");
    for (let i = 0; i < 15; i++) await login("pw:other", `guess-${i}`, `198.51.100.${i + 20}`);
    // the typed name is locked at the form...
    expect(loc(await login("pw:other", "x", "203.0.113.200"))).toBe("/login?locked=1");
    // ...and the change of the real account's password still works with the right current password
    expect(loc(await change(tok, "another-good-password", "fresh-password-456"))).toBe("/account?pw_saved=1");
  });

  it("an administrator's password reset clears both counters", async () => {
    const { beginLoginAttempt: begin, loginLockRemainingSeconds: remaining } = await import("../auth/login-limit.js");
    const id = (db.prepare("SELECT id FROM users WHERE username='victim'").get() as { id: string }).id;
    for (let i = 0; i < 12; i++) begin("victim", true, Date.now(), "pw");
    for (let i = 0; i < 12; i++) begin("victim", true);
    expect(remaining("victim", Date.now(), "pw")).toBeGreaterThan(0);
    expect(remaining("victim")).toBeGreaterThan(0);
    await setPassword(id, "brand-new-password-2");
    expect(remaining("victim", Date.now(), "pw")).toBe(0);
    expect(remaining("victim")).toBe(0);
  });

  it("a correct current password changes it as before", async () => {
    const tok = await session("victim");
    const id = (db.prepare("SELECT id FROM users WHERE username='victim'").get() as { id: string }).id;
    await setPassword(id, "correct-horse-battery");
    const r = await change(tok, "correct-horse-battery");
    expect(loc(r)).toBe("/account?pw_saved=1");
  });
});
