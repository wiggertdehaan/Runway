/** The default threshold through every way an app comes into being, and what a blocked deploy tells an agent. */
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

// A gateway folder of its own: files other test files write there (old names, routes) must not meet ours.
vi.hoisted(() => {
  process.env.GATEWAY_CONFIG_DIR = require("node:fs").mkdtempSync(require("node:path").join(require("node:os").tmpdir(), "runway-test-gw-scan-"));
});

const deployApp = vi.hoisted(() => vi.fn());
vi.mock("../deploy/index.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../deploy/index.js")>();
  return { ...real, deployApp };
});

import { app } from "../app.js";
import { migrate } from "../db/index.js";
import { getApp, updateApp } from "../db/apps.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { createUserToken } from "../db/user-tokens.js";
import { ScanBlockedError } from "../deploy/index.js";
import { resetTokenLimits } from "../middleware/token-limit.js";

const CSRF = "test-csrf-token";

/** The smallest tar the upload check accepts: one file. */
function tarOne(): Buffer {
  const h = Buffer.alloc(512);
  const put = (v: string, off: number, len: number) => h.write(v.slice(0, len), off, len, "latin1");
  const data = Buffer.from("FROM node\n");
  put("Dockerfile", 0, 100);
  put("0000644\0", 100, 8);
  put("0000000\0", 108, 8);
  put("0000000\0", 116, 8);
  put(data.length.toString(8).padStart(11, "0") + "\0", 124, 12);
  put("00000000000\0", 136, 12);
  h.fill(0x20, 148, 156);
  put("0", 156, 1);
  put("ustar\0", 257, 6);
  put("00", 263, 2);
  let sum = 0;
  for (const b of h) sum += b;
  put(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8);
  return Buffer.concat([h, data, Buffer.alloc(512 - data.length), Buffer.alloc(1024)]);
}
let token = "";
let session = "";
beforeAll(async () => {
  migrate();
  const u = await createUser("owner", "pw-owner-123456", "admin");
  token = createUserToken(u.id, "t", "deploy", 30).token;
  session = createSession(u.id).token;
});
beforeEach(() => resetTokenLimits());

const req = (method: string, path: string, key: string, appId: string | null, body?: unknown, extra: Record<string, string> = {}) =>
  app.request(`/api/v1${path}`, {
    method,
    headers: { authorization: `Bearer ${key}`, ...(appId ? { "x-runway-app": appId } : {}), "content-type": "application/json", ...extra },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

describe("every way to make an app starts it at critical", () => {
  it("API (and so the MCP): POST /apps", async () => {
    const id = ((await (await req("POST", "/apps", token, null)).json()) as { id: string }).id;
    expect(getApp(id)!.scan_threshold).toBe("critical-fixable");
    const cfg = (await (await req("POST", "/app/configure", token, id, { name: "Shop", runtime: "node" })).json()) as { scan_threshold: string; effective_scan_threshold: string };
    expect(cfg).toMatchObject({ scan_threshold: "critical-fixable", effective_scan_threshold: "critical-fixable" });
    // an explicit choice at configure time still wins
    const id2 = ((await (await req("POST", "/apps", token, null)).json()) as { id: string }).id;
    expect(((await (await req("POST", "/app/configure", token, id2, { name: "Lab", runtime: "node", scan_threshold: "none" })).json()) as { scan_threshold: string }).scan_threshold).toBe("none");
  });
  it("dashboard: POST /apps", async () => {
    const r = await app.request("/apps", {
      method: "POST",
      headers: { cookie: `runway_session=${session}; runway_csrf=${CSRF}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ _csrf: CSRF }).toString(),
    });
    const id = new URL(r.headers.get("location")!, "http://x").searchParams.get("new")!;
    expect(getApp(id)!.scan_threshold).toBe("critical-fixable");
  });
});

describe("the new value is choosable and understood", () => {
  it("API: set it, read it back, and see an unknown value refused", async () => {
    const id = ((await (await req("POST", "/apps", token, null)).json()) as { id: string }).id;
    await req("POST", "/app/configure", token, id, { name: `V${Math.random().toString(36).slice(2, 8)}`, runtime: "node" });
    expect(((await (await req("PUT", "/app/scan-threshold", token, id, { threshold: "critical" })).json()) as { scan_threshold: string }).scan_threshold).toBe("critical");
    expect(((await (await req("PUT", "/app/scan-threshold", token, id, { threshold: "critical-fixable" })).json()) as { scan_threshold: string }).scan_threshold).toBe("critical-fixable");
    const bad = await req("PUT", "/app/scan-threshold", token, id, { threshold: "critical-ish" });
    expect(bad.status).toBe(400);
    expect(((await bad.json()) as { error: string }).error).toContain("critical-fixable");
  });
  it("dashboard: the app page offers it with a label that says what it does, and saves it", async () => {
    const id = ((await (await req("POST", "/apps", token, null)).json()) as { id: string }).id;
    await req("POST", "/app/configure", token, id, { name: `P${Math.random().toString(36).slice(2, 8)}`, runtime: "node" });
    const cookie = `runway_session=${session}; runway_csrf=${CSRF}`;
    const html = await (await app.request(`/apps/${id}`, { headers: { cookie } })).text();
    expect(html).toContain('<option value="critical-fixable" selected>');
    expect(html).toContain("Critical with a fix");
    expect(html).toContain("even one with no fix yet");
    await app.request(`/apps/${id}/scan-threshold`, { method: "POST", headers: { cookie, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ _csrf: CSRF, threshold: "none" }).toString() });
    expect(getApp(id)!.scan_threshold).toBe("none");
  });
  it("a deploy that goes live with an unfixed critical says so in its answer", async () => {
    const id = ((await (await req("POST", "/apps", token, null)).json()) as { id: string }).id;
    await req("POST", "/app/configure", token, id, { name: `N${Math.random().toString(36).slice(2, 8)}`, runtime: "node" });
    deployApp.mockImplementationOnce(async () => ({
      app_id: id, image_tag: "runway-app-x:1", container_id: "c", container_name: "n", domain: null, log_tail: "", base_images: [],
      scan: { status: "warned", counts: { critical: 1, high: 0, medium: 0, low: 0, unknown: 0 }, findings: [{ id: "CVE-2026-5", severity: "CRITICAL", source: "image", pkg: "zlib1g", version: "1.2" }] },
    }));
    const r = await app.request("/api/v1/app/deploy", { method: "POST", headers: { authorization: `Bearer ${token}`, "x-runway-app": id, "content-type": "application/x-tar" }, body: new Uint8Array(tarOne()) });
    const body = (await r.json()) as Record<string, any>;
    expect(r.status).toBe(200);
    expect(body.status).toBe("deployed");
    expect(body.notice).toContain("no published fix yet (CVE-2026-5)");
    expect(body.unfixed_critical).toEqual(["CVE-2026-5"]);
  });
  it("an app set to 'none' gets no such notice", async () => {
    const id = ((await (await req("POST", "/apps", token, null)).json()) as { id: string }).id;
    await req("POST", "/app/configure", token, id, { name: `Q${Math.random().toString(36).slice(2, 8)}`, runtime: "node", scan_threshold: "none" });
    deployApp.mockImplementationOnce(async () => ({
      app_id: id, image_tag: "x:1", container_id: "c", container_name: "n", domain: null, log_tail: "", base_images: [],
      scan: { status: "warned", counts: { critical: 1, high: 0, medium: 0, low: 0, unknown: 0 }, findings: [{ id: "CVE-2026-5", severity: "CRITICAL", source: "image" }] },
    }));
    const r = await app.request("/api/v1/app/deploy", { method: "POST", headers: { authorization: `Bearer ${token}`, "x-runway-app": id, "content-type": "application/x-tar" }, body: new Uint8Array(tarOne()) });
    expect(((await r.json()) as Record<string, unknown>).notice).toBeUndefined();
  });
});

describe("what a blocked deploy says", () => {
  async function blockedBody(findings: unknown[], threshold = "critical") {
    const id = ((await (await req("POST", "/apps", token, null)).json()) as { id: string }).id;
    await req("POST", "/app/configure", token, id, { name: `B${Math.random().toString(36).slice(2, 8)}`, runtime: "node", scan_threshold: threshold });
    updateApp(id, { runtime: "node" } as never);
    deployApp.mockImplementationOnce(async () => {
      throw new ScanBlockedError({ status: "blocked", counts: { critical: 1, high: 0, medium: 0, low: 0, unknown: 0 }, findings: findings as never }, "runway-app-x:1", 7);
    });
    const r = await app.request("/api/v1/app/deploy", { method: "POST", headers: { authorization: `Bearer ${token}`, "x-runway-app": id, "content-type": "application/x-tar" }, body: new Uint8Array(tarOne()) });
    return { status: r.status, body: (await r.json()) as Record<string, any> };
  }
  it("a critical with a fix: names it, says a fix exists, says what to do", async () => {
    const { status, body } = await blockedBody([{ id: "CVE-2026-1", severity: "CRITICAL", source: "image", pkg: "libfoo", version: "1.0", fixedVersion: "1.1" }]);
    expect(status).toBe(409);
    expect(body.status).toBe("blocked");
    expect(body.explanation.fix_available).toBe(true);
    expect(body.explanation.summary).toContain("CVE-2026-1 in libfoo 1.0, fixed in 1.1");
    expect(body.hint).toContain("newer base image");
    expect(body.hint).toContain("scan-threshold");
    expect(body.hint).toContain("GET /api/v1/app/deploys/7/scan");
  });
  it("a critical without a fix: says so and points at another base image", async () => {
    const { body } = await blockedBody([{ id: "CVE-2026-2", severity: "CRITICAL", source: "image", pkg: "libbar", version: "2.0" }]);
    expect(body.explanation).toMatchObject({ fix_available: false, unfixable: true });
    expect(body.hint).toContain("different base image");
  });
});
