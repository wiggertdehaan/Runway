import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { migrate } from "../db/index.js";
import { deleteSetting, setSetting } from "../db/settings.js";
import { checkGeneratedDomain, validateCustomDomain } from "./domain.js";

beforeAll(() => migrate());
afterEach(() => {
  delete process.env.DASHBOARD_DOMAIN;
  deleteSetting("base_domain");
});

describe("names reserved for the control plane", () => {
  it("the dashboard host and everything below it can never be an app's custom domain", () => {
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    for (const host of ["runway.example.app", "Runway.Example.App.", "login.runway.example.app", "a.b.runway.example.app"]) {
      expect(validateCustomDomain(host, "app1"), host).toEqual({ ok: false, error: "reserved" });
      expect(checkGeneratedDomain(host, "app1"), host).toBe("reserved");
    }
  });

  it("look-alikes and neighbours are fine", () => {
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    for (const host of ["notrunway.example.app", "runway.example.app.evil.example", "example.app", "shop.example.app", "xrunway.example.app"]) {
      expect(validateCustomDomain(host, "app1"), host).toEqual({ ok: true, domain: host });
    }
  });

  it("the base domain and its subdomains stay reserved", () => {
    setSetting("base_domain", "apps.example.org");
    expect(validateCustomDomain("apps.example.org", "a")).toEqual({ ok: false, error: "reserved" });
    expect(validateCustomDomain("x.apps.example.org", "a")).toEqual({ ok: false, error: "reserved" });
    expect(validateCustomDomain("example.org", "a")).toEqual({ ok: true, domain: "example.org" });
  });

  it("without a dashboard domain nothing is reserved by accident", () => {
    expect(validateCustomDomain("anything.example.com", "a")).toEqual({ ok: true, domain: "anything.example.com" });
  });
});
