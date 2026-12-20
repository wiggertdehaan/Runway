/** /llms.txt: a configured dashboard domain gives one cacheable text; without one the text follows the Host header and must never be cached. */
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { migrate } from "../db/index.js";

beforeAll(() => migrate());

afterEach(() => {
  delete process.env.DASHBOARD_DOMAIN;
});

describe("/llms.txt caching", () => {
  it("with DASHBOARD_DOMAIN: the same text for everybody, cacheable, whatever Host says", async () => {
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    const r = await app.request("/llms.txt", { headers: { host: "evil.example" } });
    expect(r.status).toBe(200);
    expect(r.headers.get("cache-control")).toBe("public, max-age=60");
    const text = await r.text();
    expect(text).toContain("https://runway.example.app");
    expect(text).not.toContain("evil.example");
  });

  it("without it: built from the Host header, so no-store and Vary", async () => {
    delete process.env.DASHBOARD_DOMAIN;
    const r = await app.request("http://attacker.example/llms.txt", { headers: { host: "attacker.example" } });
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(r.headers.get("vary")).toMatch(/Host/i);
    expect(await r.text()).toContain("attacker.example");
  });

  it("tells an agent what would otherwise trip it up", async () => {
    process.env.DASHBOARD_DOMAIN = "runway.example.app";
    const text = await (await app.request("/llms.txt")).text();
    for (const needle of ["deploy` scope", "runway_set_env", "AGENTS.md", "<untrusted_text>", "Retry-After", "not synced yet", "docker/dockerfile", "413"]) {
      expect(text).toContain(needle);
    }
  });
});
