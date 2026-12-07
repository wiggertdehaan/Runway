/**
 * GET /auth/basic/:appId, the endpoint Traefik calls for apps with basic auth:
 * what Traefik gets back for each situation, that it fails closed, that it is
 * for Traefik only, and that changing the password ends trusted devices.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createApp, updateApp } from "../db/apps.js";
import { getSetting } from "../db/settings.js";
import { buildHtpasswd } from "../deploy/gateway.js";
import { cookieSecret } from "./basic-gate.js";

const DASH = "runway.example.com";
const PASS = "twelve-chars-ok";
const basic = (u: string, p: string) => "Basic " + Buffer.from(`${u}:${p}`).toString("base64");
let id = "";
let key = "";
let n = 0;
const nextIp = () => `203.0.113.${++n}`;

beforeAll(() => {
  migrate();
  process.env.DASHBOARD_DOMAIN = DASH;
  const a = createApp();
  updateApp(a.id, {
    name: "Tool",
    runtime: "node",
    port: 3000,
    domain: "tool.example.com",
    basic_auth_enabled: 1,
    basic_auth_username: "bob",
    basic_auth_htpasswd: buildHtpasswd("bob", PASS),
  } as never);
  id = a.id;
  key = a.api_key;
});

function gate(appId: string, headers: Record<string, string> = {}, ip = nextIp(), method = "GET") {
  // what Traefik's forwardAuth sends: its own Host, the visitor's address last in X-Forwarded-For
  return app.request(`http://control:3000/auth/basic/${appId}`, {
    method,
    headers: { host: "control:3000", "x-forwarded-for": ip, ...headers },
  });
}

describe("answers", () => {
  it("no credentials: 401 with the browser challenge, not cacheable", async () => {
    const r = await gate(id);
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toMatch(/^Basic realm=/);
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(r.headers.get("set-cookie")).toBeNull();
  });
  it("right credentials: 200 and a trusted-device cookie", async () => {
    const r = await gate(id, { authorization: basic("bob", PASS) });
    expect(r.status).toBe(200);
    const c = r.headers.get("set-cookie")!;
    expect(c).toMatch(/^__Host-runway_basic=v1\./);
    expect(c).toMatch(/HttpOnly/);
    expect(c).toMatch(/Secure/);
  });
  it("the cookie alone is enough for a browser", async () => {
    const first = await gate(id, { authorization: basic("bob", PASS) });
    const cookie = first.headers.get("set-cookie")!.split(";")[0]!;
    // Traefik's forwardAuth always asks with GET (the visitor's method travels in X-Forwarded-Method).
    const r = await gate(id, { cookie, "x-forwarded-method": "POST" }, nextIp());
    expect(r.status).toBe(200);
    expect(r.headers.get("set-cookie")).toBeNull();
  });
  it("wrong credentials: 401 and the challenge again", async () => {
    const r = await gate(id, { authorization: basic("bob", "not-the-password") });
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toBeTruthy();
  });
  it("a garbage Authorization header is just a challenge", async () => {
    expect((await gate(id, { authorization: "Bearer xyz" })).status).toBe(401);
  });
});

describe("lockout", () => {
  it("5 wrong guesses from one address, then 429 with Retry-After; another address is fine", async () => {
    const ip = nextIp();
    for (let i = 0; i < 5; i++) expect((await gate(id, { authorization: basic("bob", `bad${i}`) }, ip)).status).toBe(401);
    const locked = await gate(id, { authorization: basic("bob", "bad6") }, ip);
    expect(locked.status).toBe(429);
    expect(Number(locked.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(locked.headers.get("www-authenticate")).toBeNull();
    expect((await gate(id, { authorization: basic("bob", PASS) }, nextIp())).status).toBe(200);
  });
  it("only the last X-Forwarded-For entry counts: a client cannot pick its own address", async () => {
    const real = nextIp();
    for (let i = 0; i < 5; i++) await gate(id, { authorization: basic("bob", `s${i}`) }, `10.1.1.${i}, ${real}`);
    const r = await gate(id, { authorization: basic("bob", "s9") }, `10.9.9.9, ${real}`);
    expect(r.status).toBe(429);
  });
  it("a visitor with a cookie is not locked out with the rest of their address", async () => {
    const ip = nextIp();
    const cookie = (await gate(id, { authorization: basic("bob", PASS) }, ip)).headers.get("set-cookie")!.split(";")[0]!;
    for (let i = 0; i < 6; i++) await gate(id, { authorization: basic("bob", `t${i}`) }, ip);
    expect((await gate(id, { cookie }, ip)).status).toBe(200);
  });
});

describe("fails closed", () => {
  const mk = (over: Record<string, unknown>) => {
    const a = createApp();
    updateApp(a.id, { name: "X", runtime: "node", port: 3000, domain: `${a.id}.example.com`, ...over } as never);
    return a.id;
  };
  const htpasswd = buildHtpasswd("bob", PASS);
  it("unknown app", async () => {
    expect((await gate("doesnotexist")).status).toBe(403);
  });
  it("an app that has basic auth off (a stale route file)", async () => {
    const other = mk({ basic_auth_enabled: 0 });
    expect((await gate(other, { authorization: basic("bob", PASS) })).status).toBe(403);
  });
  it("an app without a stored hash", async () => {
    expect((await gate(mk({ basic_auth_enabled: 1, basic_auth_htpasswd: null }))).status).toBe(403);
  });
  it("an app that switched to SSO (SSO takes precedence, this check must not open the door)", async () => {
    const other = mk({ basic_auth_enabled: 1, basic_auth_htpasswd: htpasswd, sso_enabled: 1 });
    expect((await gate(other, { authorization: basic("bob", PASS) })).status).toBe(403);
  });
  it("an app in the trash", async () => {
    const other = mk({ basic_auth_enabled: 1, basic_auth_htpasswd: htpasswd, deleted_at: new Date().toISOString() });
    expect((await gate(other, { authorization: basic("bob", PASS) })).status).toBe(403);
  });
  it("a broken stored hash is a refusal, not a crash or an open door", async () => {
    const other = mk({ basic_auth_enabled: 1, basic_auth_htpasswd: "bob:notabcrypthash" });
    const r = await gate(other, { authorization: basic("bob", PASS) });
    expect([401, 403]).toContain(r.status);
  });
});

describe("for Traefik only", () => {
  it("is not served on the dashboard host, whatever the visitor sends", async () => {
    const r = await app.request(`http://${DASH}/auth/basic/${id}`, {
      headers: { host: DASH, authorization: basic("bob", PASS), "x-forwarded-for": nextIp() },
    });
    expect(r.status).toBe(404);
  });
});

describe("changing the password ends trusted devices", () => {
  it("a cookie from before a new password is refused, and the new password gets a new cookie", async () => {
    const other = createApp();
    updateApp(other.id, { name: "Y", runtime: "node", port: 3000, domain: "y.example.com", basic_auth_enabled: 1, basic_auth_username: "bob", basic_auth_htpasswd: buildHtpasswd("bob", PASS) } as never);
    const old = (await gate(other.id, { authorization: basic("bob", PASS) })).headers.get("set-cookie")!.split(";")[0]!;
    expect((await gate(other.id, { cookie: old })).status).toBe(200);
    const r = await app.request("/api/v1/app/basic-auth", {
      method: "PUT",
      headers: { authorization: `Bearer ${other.api_key}`, "content-type": "application/json" },
      body: JSON.stringify({ enabled: true, username: "bob", password: "a-brand-new-password" }),
    });
    expect(r.status).toBe(200);
    expect((await gate(other.id, { cookie: old })).status).toBe(401);
    const fresh = await gate(other.id, { authorization: basic("bob", "a-brand-new-password") });
    expect(fresh.status).toBe(200);
    expect((await gate(other.id, { authorization: basic("bob", PASS) })).status).toBe(401);
  });
});

describe("the cookie secret", () => {
  it("is made once, kept in the settings, and stable", () => {
    const a = cookieSecret();
    expect(a).toHaveLength(32);
    expect(getSetting("basic_auth_cookie_secret")).toMatch(/^[0-9a-f]{64}$/);
    expect(cookieSecret().equals(a)).toBe(true);
    void db;
    void key;
  });
});
