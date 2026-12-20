import { beforeAll, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { migrate } from "../db/index.js";
import { bodyLimitBytes, isDeployUpload } from "./body-limit.js";
import { checkEnvLimits, clampTail, MAX_ENV_VARS } from "../util/env-limits.js";

beforeAll(() => migrate());

const FORM = { "content-type": "application/x-www-form-urlencoded", cookie: "__Host-runway_csrf=x" };

describe("request body cap", () => {
  it("refuses a huge form POST to /login by Content-Length, before anything reads it", async () => {
    const r = await app.request("/login", {
      method: "POST",
      headers: { ...FORM, "x-forwarded-proto": "https", "content-length": String(50 * 1024 * 1024) },
      body: "a=b",
    });
    expect(r.status).toBe(413);
  });

  it("cuts off a body with no Content-Length once it passes the cap", async () => {
    const chunk = new Uint8Array(256 * 1024).fill(97);
    let sent = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(ctl) {
        if (sent >= 8) return ctl.close();
        sent++;
        ctl.enqueue(chunk);
      },
    });
    const r = await app.request("/login", {
      method: "POST",
      headers: { ...FORM, "x-forwarded-proto": "https" },
      body: stream,
      // @ts-expect-error node fetch needs duplex for a stream body
      duplex: "half",
    });
    expect(r.status).toBe(413);
    // The stream was not drained to the end: it stopped at the cap (1 MB = 4 chunks, plus the one that tripped it).
    expect(sent).toBeLessThan(8);
  });

  it("covers the API too, but not the deploy upload", async () => {
    const big = { "content-length": String(10 * 1024 * 1024), "content-type": "application/json", authorization: "Bearer rwy_nothing" };
    expect((await app.request("/api/v1/app/env", { method: "PUT", headers: big, body: "{}" })).status).toBe(413);
    expect((await app.request("/mcp", { method: "POST", headers: big, body: "{}" })).status).toBe(413);
    expect(isDeployUpload("POST", "/api/v1/app/deploy")).toBe(true);
    expect(isDeployUpload("PUT", "/api/v1/app/deploy")).toBe(false);
    // The deploy path is not stopped by this middleware: it reaches auth (401), not 413.
    const r = await app.request("/api/v1/app/deploy", { method: "POST", headers: { ...big, "content-type": "application/x-tar" }, body: "x" });
    expect(r.status).toBe(401);
  });

  it("lets a normal form through", async () => {
    const r = await app.request("/login", { method: "POST", headers: FORM, body: "username=a&password=b" });
    expect(r.status).not.toBe(413);
  });

  it("has a default of 1 MB and ignores a bad override", () => {
    expect(bodyLimitBytes()).toBe(1024 * 1024);
    process.env.RUNWAY_BODY_LIMIT_BYTES = "banana";
    expect(bodyLimitBytes()).toBe(1024 * 1024);
    process.env.RUNWAY_BODY_LIMIT_BYTES = "2097152";
    expect(bodyLimitBytes()).toBe(2097152);
    delete process.env.RUNWAY_BODY_LIMIT_BYTES;
  });
});

describe("env var and log bounds", () => {
  it("refuses too many, too long and too large", () => {
    const many = Object.fromEntries(Array.from({ length: MAX_ENV_VARS }, (_, i) => [`K${i}`, "v"]));
    expect(checkEnvLimits(many, { NEW: "v" })).toMatch(/at most/);
    expect(checkEnvLimits(many, { K1: "changed" })).toBeNull();
    expect(checkEnvLimits(many, { NEW: "v" }, ["K1"])).toBeNull();
    expect(checkEnvLimits({}, { ["A".repeat(129)]: "v" })).toMatch(/longer/);
    expect(checkEnvLimits({}, { A: "x".repeat(33 * 1024) })).toMatch(/larger/);
  });
  it("clamps the log tail", () => {
    expect(clampTail(undefined)).toBe(200);
    expect(clampTail("abc")).toBe(200);
    expect(clampTail("-5")).toBe(1);
    expect(clampTail("999999999")).toBe(5000);
    expect(clampTail("50")).toBe(50);
  });
});
