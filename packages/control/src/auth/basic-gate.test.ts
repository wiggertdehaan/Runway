import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  BasicAuthGate,
  TRUSTED_COOKIE_NAME,
  normalizeIp,
  parseBasic,
  readCookie,
  visitorIp,
  type GateApp,
  type GateConfig,
} from "./basic-gate.js";

const HASH = "$2a$12$fakefakefakefakefakefu";
const APP: GateApp = { id: "app1", htpasswd: `bob:${HASH}` };
const PASS = "twelve-chars-ok";
const auth = (user: string, pass: string) => "Basic " + Buffer.from(`${user}:${pass}`).toString("base64");
const GOOD = auth("bob", PASS);

/** A gate with a fake clock, a sleep that moves it, and a counted password check. */
function setup(config: Partial<GateConfig> = {}, app: GateApp = APP, advanceOnSleep = true) {
  let t = 1_000_000_000_000;
  const compare = vi.fn(async (pw: string) => pw === PASS);
  const sleeps: number[] = [];
  const gate = new BasicAuthGate({
    now: () => t,
    sleep: async (ms) => {
      sleeps.push(ms);
      if (advanceOnSleep) t += ms;
    },
    compare,
    secret: () => Buffer.alloc(32, 7),
    config,
  });
  return {
    gate,
    compare,
    sleeps,
    advance: (ms: number) => (t += ms),
    now: () => t,
    check: (input: { authorization?: string; cookie?: string; ip?: string; app?: GateApp }) =>
      gate.check({ app: input.app ?? app, authorization: input.authorization, cookie: input.cookie, ip: input.ip ?? "203.0.113.1" }),
  };
}
const cookieOf = (r: { setCookie?: string }) => r.setCookie!.split(";")[0]!;

describe("what counts", () => {
  it("no credentials is a challenge, never a failure and never checked", async () => {
    const s = setup();
    for (let i = 0; i < 50; i++) expect(await s.check({})).toEqual({ action: "challenge" });
    expect(s.compare).not.toHaveBeenCalled();
    expect(s.gate.sizes().ips).toBe(0);
  });
  it("an unreadable Authorization header is a challenge", async () => {
    const s = setup();
    for (const h of ["Bearer abc", "Basic", "Basic !!!", "Basic " + Buffer.from("nocolon").toString("base64")]) {
      expect(await s.check({ authorization: h })).toEqual({ action: "challenge" });
    }
  });
  it("a right password gets in and a trusted-device cookie", async () => {
    const s = setup();
    const r = await s.check({ authorization: GOOD });
    expect(r.action).toBe("allow");
    expect((r as { setCookie: string }).setCookie).toContain(`${TRUSTED_COOKIE_NAME}=`);
  });
  it("a wrong password is 'wrong' (a new challenge) and counts", async () => {
    const s = setup();
    expect(await s.check({ authorization: auth("bob", "nope") })).toEqual({ action: "wrong" });
  });
  it("a wrong user name with the right password is wrong, and the hash is still checked (same cost)", async () => {
    const s = setup();
    expect(await s.check({ authorization: auth("mallory", PASS) })).toEqual({ action: "wrong" });
    expect(s.compare).toHaveBeenCalledTimes(1);
  });
  it("a password with colons survives parsing", () => {
    expect(parseBasic(auth("bob", "a:b:c"))).toEqual({ user: "bob", pass: "a:b:c" });
  });
});

describe("successful requests are never limited", () => {
  it("thousands of authenticated requests in a row all pass, and the hash is checked once", async () => {
    const s = setup();
    for (let i = 0; i < 3000; i++) expect((await s.check({ authorization: GOOD })).action).toBe("allow");
    expect(s.compare).toHaveBeenCalledTimes(1);
    expect(s.sleeps).toEqual([]);
  });
  it("thousands with the cookie pass without any check at all", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD })) as { setCookie?: string });
    s.compare.mockClear();
    for (let i = 0; i < 3000; i++) expect((await s.check({ cookie: c })).action).toBe("allow");
    expect(s.compare).not.toHaveBeenCalled();
  });
});

describe("per source address: lockout with backoff", () => {
  it("5 wrong guesses lock the address for a minute; the password is not checked while locked", async () => {
    const s = setup();
    for (let i = 0; i < 5; i++) expect((await s.check({ authorization: auth("bob", `wrong${i}`) })).action).toBe("wrong");
    s.compare.mockClear();
    const r = await s.check({ authorization: auth("bob", "wrong5") });
    expect(r).toEqual({ action: "locked", retryAfterSec: 60 });
    expect(s.compare).not.toHaveBeenCalled();
  });
  it("a CORRECT password that was not seen before is refused during a lockout (no free guess)", async () => {
    const s = setup();
    for (let i = 0; i < 5; i++) await s.check({ authorization: auth("bob", `wrong${i}`) });
    expect((await s.check({ authorization: GOOD })).action).toBe("locked");
  });
  it("it ends on time; the next lockout is twice as long, then four times, up to the cap", async () => {
    const s = setup({ lockMaxMs: 8 * 60_000 });
    const lockOut = async (n: number) => {
      for (let i = 0; i < 5; i++) await s.check({ authorization: auth("bob", `w${n}-${i}`) });
      return s.check({ authorization: auth("bob", "x") });
    };
    expect(await lockOut(1)).toMatchObject({ retryAfterSec: 60 });
    s.advance(61_000);
    expect(await lockOut(2)).toMatchObject({ retryAfterSec: 120 });
    s.advance(121_000);
    expect(await lockOut(3)).toMatchObject({ retryAfterSec: 240 });
    s.advance(241_000);
    expect(await lockOut(4)).toMatchObject({ retryAfterSec: 480 });
    s.advance(481_000);
    expect(await lockOut(5)).toMatchObject({ retryAfterSec: 480 });
  });
  it("after a day of quiet the backoff starts over", async () => {
    const s = setup();
    for (let i = 0; i < 5; i++) await s.check({ authorization: auth("bob", `a${i}`) });
    s.advance(61_000);
    for (let i = 0; i < 5; i++) await s.check({ authorization: auth("bob", `b${i}`) });
    s.advance(25 * 3_600_000);
    for (let i = 0; i < 5; i++) await s.check({ authorization: auth("bob", `c${i}`) });
    expect(await s.check({ authorization: auth("bob", "d") })).toMatchObject({ action: "locked", retryAfterSec: 60 });
  });
  it("a success clears the count and the backoff for that address", async () => {
    const s = setup();
    for (let i = 0; i < 4; i++) await s.check({ authorization: auth("bob", `w${i}`) });
    expect((await s.check({ authorization: GOOD })).action).toBe("allow");
    for (let i = 0; i < 4; i++) expect((await s.check({ authorization: auth("bob", `v${i}`) })).action).toBe("wrong");
  });
  it("wrong guesses older than the window are forgotten", async () => {
    const s = setup();
    for (let i = 0; i < 4; i++) await s.check({ authorization: auth("bob", `w${i}`) });
    s.advance(16 * 60_000);
    for (let i = 0; i < 4; i++) expect((await s.check({ authorization: auth("bob", `v${i}`) })).action).toBe("wrong");
  });
  it("another address is not affected by a lockout", async () => {
    const s = setup();
    for (let i = 0; i < 5; i++) await s.check({ authorization: auth("bob", `w${i}`), ip: "198.51.100.1" });
    expect((await s.check({ authorization: GOOD, ip: "198.51.100.2" })).action).toBe("allow");
  });
  it("it is per app: the same address is locked on one app and fine on another", async () => {
    const s = setup();
    for (let i = 0; i < 5; i++) await s.check({ authorization: auth("bob", `w${i}`) });
    const other: GateApp = { id: "app2", htpasswd: APP.htpasswd };
    expect((await s.check({ authorization: GOOD, app: other })).action).toBe("allow");
  });
  it("parallel guesses are not free: ten at once from one address get at most 5 checks", async () => {
    const s = setup();
    let release!: () => void;
    const gateOpen = new Promise<void>((r) => (release = r));
    s.compare.mockImplementation(async () => {
      await gateOpen;
      return false;
    });
    const all = Array.from({ length: 10 }, (_, i) => s.check({ authorization: auth("bob", `p${i}`) }));
    await Promise.resolve();
    release();
    const results = await Promise.all(all);
    expect(s.compare.mock.calls.length).toBeLessThanOrEqual(5);
    expect(results.filter((r) => r.action === "locked").length).toBeGreaterThanOrEqual(5);
  });
  it("an IPv6 address is counted as its /64", async () => {
    const s = setup();
    for (let i = 0; i < 5; i++) await s.check({ authorization: auth("bob", `w${i}`), ip: normalizeIp("2001:db8:1:2:aaaa::1") });
    expect((await s.check({ authorization: auth("bob", "z"), ip: normalizeIp("2001:db8:1:2:bbbb::9") })).action).toBe("locked");
  });
});

describe("per app: a slowdown, never a lock", () => {
  /** An attack from many addresses: one wrong guess each. */
  async function attack(s: ReturnType<typeof setup>, n: number) {
    for (let i = 0; i < n; i++) await s.check({ authorization: auth("bob", `guess${i}`), ip: `192.0.2.${(i % 250) + 1}:${i}`.split(":")[0] + "." + i });
  }
  it("a few wrong guesses from anywhere cost nobody anything", async () => {
    const s = setup();
    await attack(s, 8);
    expect(s.sleeps).toEqual([]);
  });
  it("under a distributed attack checks are spaced out, up to the cap", async () => {
    const s = setup();
    await attack(s, 60);
    expect(s.sleeps.length).toBeGreaterThan(0);
    expect(Math.max(...s.sleeps)).toBeLessThanOrEqual(8_000);
    expect(s.gate.spacingFor(1000)).toBe(2_000);
    expect(s.gate.spacingFor(10)).toBe(0);
    expect(s.gate.spacingFor(15)).toBe(500);
  });
  it("the right password still gets in during the attack, just later (no hard lockout)", async () => {
    const s = setup();
    await attack(s, 120);
    const before = s.now();
    const r = await s.check({ authorization: GOOD, ip: "198.18.0.1" });
    expect(r.action).toBe("allow");
    expect(s.now() - before).toBeLessThanOrEqual(8_000);
  });
  it("a device with the cookie does not notice the attack at all", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD })) as { setCookie?: string });
    await attack(s, 200);
    s.sleeps.length = 0;
    expect((await s.check({ cookie: c, ip: "198.18.0.2" })).action).toBe("allow");
    expect(s.sleeps).toEqual([]);
  });
  it("once verified, repeated requests during the attack are not slowed (a script with -u keeps its speed)", async () => {
    const s = setup();
    await attack(s, 200);
    expect((await s.check({ authorization: GOOD, ip: "198.18.0.3" })).action).toBe("allow"); // slowed once, then remembered
    s.sleeps.length = 0;
    for (let i = 0; i < 100; i++) expect((await s.check({ authorization: GOOD, ip: "198.18.0.3" })).action).toBe("allow");
    expect(s.sleeps).toEqual([]);
  });
  it("a queue longer than the longest wait answers busy (429) instead of waiting for ever", async () => {
    // The clock does not move while sleeping, so twelve attempts at the same instant really queue up.
    const s = setup({ appFreeFailures: 0, appStepMs: 2_000, appMaxSpacingMs: 2_000, maxWaitMs: 4_000 }, APP, false);
    for (let i = 0; i < 3; i++) await s.check({ authorization: auth("bob", `seed${i}`), ip: `198.51.100.${200 + i}` });
    s.sleeps.length = 0;
    const burst = await Promise.all(
      Array.from({ length: 12 }, (_, i) => s.check({ authorization: auth("bob", `q${i}`), ip: `198.51.100.${i + 1}` }))
    );
    expect(burst.some((r) => r.action === "busy")).toBe(true);
    expect(burst.filter((r) => r.action === "wrong").length).toBeGreaterThan(0);
    expect(s.sleeps.every((ms) => ms <= 4_000)).toBe(true);
    const busy = burst.find((r) => r.action === "busy") as { retryAfterSec: number };
    expect(busy.retryAfterSec).toBeGreaterThan(0);
  });
  it("the attack ends and the app is as fast as before", async () => {
    const s = setup();
    await attack(s, 120);
    s.advance(5 * 60_000);
    s.sleeps.length = 0;
    expect((await s.check({ authorization: GOOD, ip: "198.18.0.4" })).action).toBe("allow");
    expect(s.sleeps).toEqual([]);
  });
});

describe("the credential cache", () => {
  it("remembers a verified credential for a minute, then checks again", async () => {
    const s = setup();
    await s.check({ authorization: GOOD });
    s.advance(59_000);
    await s.check({ authorization: GOOD });
    expect(s.compare).toHaveBeenCalledTimes(1);
    s.advance(2_000);
    await s.check({ authorization: GOOD });
    expect(s.compare).toHaveBeenCalledTimes(2);
  });
  it("never remembers a wrong one", async () => {
    const s = setup();
    await s.check({ authorization: auth("bob", "nope") });
    await s.check({ authorization: auth("bob", "nope") });
    expect(s.compare).toHaveBeenCalledTimes(2);
  });
  it("is tied to the stored hash: a changed password forgets it at once", async () => {
    const s = setup();
    await s.check({ authorization: GOOD });
    const changed: GateApp = { id: APP.id, htpasswd: `bob:${HASH}changed` };
    await s.check({ authorization: GOOD, app: changed });
    expect(s.compare).toHaveBeenCalledTimes(2);
  });
  it("holds a keyed hash, not the password, and stays bounded", async () => {
    const s = setup({ maxEntries: 50 });
    for (let i = 0; i < 400; i++) await s.check({ authorization: auth("bob", PASS), ip: `10.0.${i % 200}.${i}` });
    expect(s.gate.sizes().verified).toBeLessThanOrEqual(50);
  });
});

describe("the trusted-device cookie", () => {
  it("is HttpOnly, Secure, SameSite, host-only and lasts 30 days", async () => {
    const s = setup();
    const line = ((await s.check({ authorization: GOOD })) as { setCookie: string }).setCookie;
    expect(line).toContain("HttpOnly");
    expect(line).toContain("Secure");
    expect(line).toContain("SameSite=Lax");
    expect(line).toContain("Path=/");
    expect(line).not.toMatch(/Domain=/i);
    expect(line).toContain(`Max-Age=${30 * 86400}`);
    expect(line.startsWith("__Host-")).toBe(true);
  });
  it("is only given for a credentialed success, never when the cookie itself was enough", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD })) as { setCookie?: string });
    expect(await s.check({ cookie: c })).toEqual({ action: "allow" });
  });
  it("works for a request without Authorization (a browser) and next to other cookies", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD })) as { setCookie?: string });
    expect((await s.check({ cookie: `a=1; ${c}; b=2` })).action).toBe("allow");
  });
  it("is refused when tampered with, truncated, or garbage", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD })) as { setCookie?: string });
    for (const bad of [c + "x", c.slice(0, -3), c.replace("v1.", "v2."), `${TRUSTED_COOKIE_NAME}=`, `${TRUSTED_COOKIE_NAME}=v1.1.x`, "junk"]) {
      expect((await s.check({ cookie: bad })).action, bad).toBe("challenge");
    }
  });
  it("cannot have its expiry extended", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD })) as { setCookie?: string });
    const [, exp, mac] = /^[^=]+=v1\.(\d+)\.(.+)$/.exec(c)!;
    const forged = `${TRUSTED_COOKIE_NAME}=v1.${Number(exp) + 86_400_000 * 365}.${mac}`;
    expect((await s.check({ cookie: forged })).action).toBe("challenge");
  });
  it("expires after 30 days", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD })) as { setCookie?: string });
    s.advance(29 * 86_400_000);
    expect((await s.check({ cookie: c })).action).toBe("allow");
    s.advance(2 * 86_400_000);
    expect((await s.check({ cookie: c })).action).toBe("challenge");
  });
  it("is for one app only", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD })) as { setCookie?: string });
    expect((await s.check({ cookie: c, app: { id: "app2", htpasswd: APP.htpasswd } })).action).toBe("challenge");
  });
  it("ends when the password changes", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD })) as { setCookie?: string });
    const changed: GateApp = { id: APP.id, htpasswd: `bob:${HASH}new` };
    expect((await s.check({ cookie: c, app: changed })).action).toBe("challenge");
  });
  it("is not valid with another server secret (a rotated or other install's secret)", async () => {
    const a = setup();
    const c = cookieOf((await a.check({ authorization: GOOD })) as { setCookie?: string });
    const other = new BasicAuthGate({ now: a.now, sleep: async () => {}, compare: async () => true, secret: () => Buffer.alloc(32, 9) });
    expect(other.cookieValid(APP, c)).toBe(false);
  });
  it("does not contain the hash or the password", async () => {
    const s = setup();
    const line = ((await s.check({ authorization: GOOD })) as { setCookie: string }).setCookie;
    expect(line).not.toContain(PASS);
    expect(line).not.toContain(HASH);
    expect(line).not.toContain(createHash("sha256").update(APP.htpasswd).digest("hex"));
  });
  it("a locked address with a valid cookie still gets in (the cookie is checked first)", async () => {
    const s = setup();
    const c = cookieOf((await s.check({ authorization: GOOD, ip: "198.51.100.50" })) as { setCookie?: string });
    for (let i = 0; i < 5; i++) await s.check({ authorization: auth("bob", `w${i}`), ip: "198.51.100.50" });
    expect((await s.check({ cookie: c, ip: "198.51.100.50" })).action).toBe("allow");
  });
});

describe("helpers", () => {
  it("visitorIp: without a proxy the last entry (the connection's own address)", () => {
    expect(visitorIp("203.0.113.9", 0)).toBe("203.0.113.9");
    expect(visitorIp("1.1.1.1, 203.0.113.9", 0)).toBe("203.0.113.9");
  });
  it("visitorIp: behind N proxies, N entries before the last", () => {
    expect(visitorIp("198.51.100.7, 172.18.0.1", 1)).toBe("198.51.100.7");
    expect(visitorIp("6.6.6.6, 198.51.100.7, 172.18.0.1", 1)).toBe("198.51.100.7");
    expect(visitorIp("6.6.6.6, 198.51.100.7, 172.18.0.1", 2)).toBe("6.6.6.6");
  });
  it("visitorIp: too few entries fall back to the last (never to something a client wrote first)", () => {
    expect(visitorIp("172.18.0.1", 1)).toBe("172.18.0.1");
    expect(visitorIp("172.18.0.1", 3)).toBe("172.18.0.1");
  });
  it("visitorIp: nothing at all", () => {
    expect(visitorIp(undefined, 0)).toBe("unknown");
    expect(visitorIp("", 1)).toBe("unknown");
  });
  it("normalizeIp: ports, brackets, v4-mapped, v6 /64", () => {
    expect(normalizeIp("203.0.113.9:5555")).toBe("203.0.113.9");
    expect(normalizeIp("[2001:db8::1]:443")).toBe("2001:0db8:0000:0000::/64");
    expect(normalizeIp("::ffff:203.0.113.9")).toBe("203.0.113.9");
    expect(normalizeIp("2001:db8:1:2:3:4:5:6")).toBe("2001:0db8:0001:0002::/64");
  });
  it("readCookie", () => {
    expect(readCookie("a=1; b=2", "b")).toBe("2");
    expect(readCookie("a=1", "b")).toBeNull();
    expect(readCookie(undefined, "b")).toBeNull();
  });
});
