/**
 * Basic auth password rules at the API and the dashboard: 12 characters when
 * set or changed, a generated password returned once, and an existing app is
 * not broken (its hash keeps working; the dashboard's "leave blank to keep").
 */
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import bcrypt from "bcryptjs";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { createApp, getApp, updateApp } from "../db/apps.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { setSetting } from "../db/settings.js";
import { buildHtpasswd } from "../deploy/gateway.js";
import { resetTokenLimits } from "../middleware/token-limit.js";

const CSRF = "test-csrf";
let key = "";
let id = "";
let session = "";

beforeAll(async () => {
  migrate();
  setSetting("base_domain", "example.com");
  const u = await createUser("alice", "pw-alice-123456", "member");
  session = createSession(u.id).token;
  const a = createApp({ id: u.id, username: "alice" });
  updateApp(a.id, { name: "Tool", runtime: "node", port: 3000 } as never);
  key = a.api_key;
  id = a.id;
});
beforeEach(() => {
  resetTokenLimits();
  updateApp(id, { basic_auth_enabled: 0, basic_auth_username: null, basic_auth_htpasswd: null } as never);
});

const put = (body: unknown) =>
  app.request("/api/v1/app/basic-auth", {
    method: "PUT",
    headers: { authorization: `Bearer ${key}`, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
const form = (fields: Record<string, string>) =>
  app.request(`/apps/${id}/basic-auth`, {
    method: "POST",
    headers: { cookie: `runway_session=${session}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ ...fields, _csrf: CSRF }).toString(),
  });

describe("API", () => {
  it("a password under 12 characters is refused and nothing changes", async () => {
    for (const pw of ["short", "elevenchars", "a".repeat(11)]) {
      const r = await put({ enabled: true, username: "bob", password: pw });
      expect(r.status).toBe(400);
      expect((await r.json()).error).toContain("at least 12");
    }
    expect(getApp(id)!.basic_auth_enabled).toBe(0);
  });
  it("12 characters is accepted and stored as a bcrypt hash that verifies", async () => {
    const r = await put({ enabled: true, username: "bob", password: "twelve-chars" });
    expect(r.status).toBe(200);
    const body = await r.json();
    expect(body.generated_password).toBeUndefined();
    const hash = getApp(id)!.basic_auth_htpasswd!.split(":").slice(1).join(":");
    expect(bcrypt.compareSync("twelve-chars", hash)).toBe(true);
  });
  it("a password over 72 bytes is refused", async () => {
    expect((await put({ enabled: true, username: "bob", password: "x".repeat(73) })).status).toBe(400);
  });
  it("a non-text password is refused", async () => {
    expect((await put({ enabled: true, username: "bob", password: 123456789012 })).status).toBe(400);
  });
  it("no password: Runway generates 28 characters, returns them once, keeps only a hash", async () => {
    const r = await put({ enabled: true, username: "bob" });
    expect(r.status).toBe(200);
    expect(r.headers.get("cache-control")).toBe("no-store");
    const body = await r.json();
    expect(body.generated_password).toHaveLength(28);
    const stored = getApp(id)!;
    expect(stored.basic_auth_htpasswd).not.toContain(body.generated_password);
    expect(bcrypt.compareSync(body.generated_password, stored.basic_auth_htpasswd!.split(":").slice(1).join(":"))).toBe(true);
    // nowhere else: not in the audit log, not in the config
    const audit = JSON.stringify(db.prepare(`SELECT * FROM audit_log`).all());
    expect(audit).not.toContain(body.generated_password);
    const cfg = JSON.stringify(await (await app.request("/api/v1/app", { headers: { authorization: `Bearer ${key}` } })).json());
    expect(cfg).not.toContain(body.generated_password);
  });
  it("an empty or null password also generates, and each call gives a new one", async () => {
    const a = await (await put({ enabled: true, username: "bob", password: "" })).json();
    const b = await (await put({ enabled: true, username: "bob", password: null })).json();
    expect(a.generated_password).toHaveLength(28);
    expect(b.generated_password).toHaveLength(28);
    expect(a.generated_password).not.toBe(b.generated_password);
  });
  it("disabling needs no password and returns none", async () => {
    await put({ enabled: true, username: "bob" });
    const r = await put({ enabled: false });
    expect(r.status).toBe(200);
    expect((await r.json()).generated_password).toBeUndefined();
    expect(getApp(id)!.basic_auth_enabled).toBe(0);
  });
  it("the username is still checked", async () => {
    expect((await put({ enabled: true, username: "b b", password: "twelve-chars" })).status).toBe(400);
  });
});

describe("existing apps are not broken", () => {
  it("an app with an old short password keeps its hash and keeps being served", async () => {
    updateApp(id, { basic_auth_enabled: 1, basic_auth_username: "old", basic_auth_htpasswd: buildHtpasswd("old", "abc123") } as never);
    // other settings and route rewrites do not touch or re-check the password
    const { appBasicAuth } = await import("../deploy/gateway.js");
    expect(appBasicAuth(getApp(id)!)).toEqual({ htpasswd: getApp(id)!.basic_auth_htpasswd });
  });
  it("dashboard: leaving the password blank keeps the short old one (rename only)", async () => {
    const old = buildHtpasswd("old", "abc123");
    updateApp(id, { basic_auth_enabled: 1, basic_auth_username: "old", basic_auth_htpasswd: old } as never);
    const r = await form({ enabled: "1", username: "renamed", password: "" });
    expect(r.status).toBe(302);
    expect(getApp(id)!.basic_auth_htpasswd).toBe(old);
    expect(getApp(id)!.basic_auth_username).toBe("renamed");
  });
  it("dashboard: changing it to a new short password is refused, the old one stays", async () => {
    const old = buildHtpasswd("old", "abc123");
    updateApp(id, { basic_auth_enabled: 1, basic_auth_username: "old", basic_auth_htpasswd: old } as never);
    const r = await form({ enabled: "1", username: "old", password: "short12" });
    expect(r.headers.get("location")).toContain("error=basic_auth_password");
    expect(getApp(id)!.basic_auth_htpasswd).toBe(old);
  });
  it("dashboard: turning it on needs 12; 12 works", async () => {
    expect((await form({ enabled: "1", username: "bob", password: "short" })).headers.get("location")).toContain("error=basic_auth_password");
    expect(getApp(id)!.basic_auth_enabled).toBe(0);
    await form({ enabled: "1", username: "bob", password: "twelve-chars" });
    expect(getApp(id)!.basic_auth_enabled).toBe(1);
  });
  it("the app page explains the rule and shows the error, as text", async () => {
    const html = await (await app.request(`/apps/${id}?error=basic_auth_password`, { headers: { cookie: `runway_session=${session}` } })).text();
    expect(html).toContain("at least 12 characters");
    expect(html).toContain("too short");
    const evil = await (await app.request(`/apps/${id}?error=<script>x</script>`, { headers: { cookie: `runway_session=${session}` } })).text();
    expect(evil).not.toContain("<script>x</script>");
  });
});
