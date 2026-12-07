import { describe, expect, it } from "vitest";
import {
  BASIC_AUTH_MIN_PASSWORD,
  BASIC_AUTH_FLOOD_GUARD,
  checkBasicAuthPassword,
  generatePassword,
  proxyDepthFromEnv,
} from "./basic-auth.js";

describe("checkBasicAuthPassword", () => {
  it("needs 12 characters", () => {
    expect(BASIC_AUTH_MIN_PASSWORD).toBe(12);
    expect(checkBasicAuthPassword("a".repeat(11))).toMatch(/at least 12/);
    expect(checkBasicAuthPassword("a".repeat(12))).toBeNull();
    expect(checkBasicAuthPassword("")).not.toBeNull();
  });
  it("refuses more than bcrypt reads (72 bytes), counted in bytes", () => {
    expect(checkBasicAuthPassword("a".repeat(72))).toBeNull();
    expect(checkBasicAuthPassword("a".repeat(73))).toMatch(/at most 72/);
    expect(checkBasicAuthPassword("é".repeat(37))).toMatch(/at most 72/);
  });
});

describe("generatePassword", () => {
  it("is 28 characters from a look-alike-free, shell-safe alphabet", () => {
    for (let i = 0; i < 50; i++) {
      const p = generatePassword();
      expect(p).toHaveLength(28);
      expect(p).toMatch(/^[a-km-zA-HJ-NP-Z2-9]+$/);
      expect(checkBasicAuthPassword(p)).toBeNull();
    }
  });
  it("differs every time and uses the whole alphabet (no bias to a few characters)", () => {
    const seen = new Set<string>();
    const chars = new Set<string>();
    for (let i = 0; i < 400; i++) {
      const p = generatePassword();
      seen.add(p);
      for (const c of p) chars.add(c);
    }
    expect(seen.size).toBe(400);
    expect(chars.size).toBeGreaterThanOrEqual(54);
  });
});

describe("proxyDepthFromEnv", () => {
  it("0 by default and for anything that is not a small whole number", () => {
    for (const v of [undefined, "", " ", "x", "-1", "1.5", "9", "NaN"]) expect(proxyDepthFromEnv(v), String(v)).toBe(0);
  });
  it("accepts 0 to 5", () => {
    expect(proxyDepthFromEnv("1")).toBe(1);
    expect(proxyDepthFromEnv("5")).toBe(5);
  });
});

describe("the flood guard", () => {
  it("is far above what a person or an app does, and a page with many assets is a burst below it", () => {
    expect(BASIC_AUTH_FLOOD_GUARD.average).toBeGreaterThanOrEqual(50);
    expect(BASIC_AUTH_FLOOD_GUARD.burst).toBeGreaterThanOrEqual(200);
  });
});
