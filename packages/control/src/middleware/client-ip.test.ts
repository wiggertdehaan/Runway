/** getClientIp and the Cloudflare visitor address: forged proxy headers are ignored, with and without Cloudflare. */
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { setCloudflaredAddresses } from "../cloudflare/peer.js";
import { Hono } from "hono";
import { migrate } from "../db/index.js";
import { deleteSetting, setSetting } from "../db/settings.js";
import { getClientIp } from "./rate-limit.js";

beforeAll(() => migrate());
afterEach(() => {
  for (const k of ["cf_enabled", "cf_origin_locked"] as const) deleteSetting(k);
  delete process.env.RUNWAY_PROXY_DEPTH;
});

const h = new Hono();
h.get("/ip", (c) => c.text(getClientIp(c)));
const ask = async (headers: Record<string, string>, peer = "172.19.0.5") =>
  (await h.request("/ip", { headers }, { incoming: { socket: { remoteAddress: peer } } })).text();

describe("without Cloudflare (default)", () => {
  it("ignores a forged leftmost X-Forwarded-For: the address Traefik saw counts", async () => {
    expect(await ask({ "x-forwarded-for": "6.6.6.6, 203.0.113.9" })).toBe("203.0.113.9");
    expect(await ask({ "x-forwarded-for": "1.1.1.1, 2.2.2.2, 203.0.113.9" })).toBe("203.0.113.9");
  });
  it("a lone entry is that address", async () => {
    expect(await ask({ "x-forwarded-for": "203.0.113.9" })).toBe("203.0.113.9");
  });
  it("behind N known proxies it counts N from the right, still not from the left", async () => {
    process.env.RUNWAY_PROXY_DEPTH = "1";
    expect(await ask({ "x-forwarded-for": "6.6.6.6, 198.51.100.7, 172.70.0.1" })).toBe("198.51.100.7");
  });
  it("a peer that is not on a private network gets no say: its socket address is used", async () => {
    expect(await ask({ "x-forwarded-for": "6.6.6.6" }, "8.8.4.4")).toBe("8.8.4.4");
  });
  it("CF-Connecting-IP means nothing while Cloudflare is off", async () => {
    expect(await ask({ "cf-connecting-ip": "6.6.6.6", "x-forwarded-for": "203.0.113.9" })).toBe("203.0.113.9");
  });
});

describe("with Cloudflare on", () => {
  it("CF-Connecting-IP from an unproven request is ignored (a client can send it too)", async () => {
    setSetting("cf_enabled", "1");
    expect(await ask({ "cf-connecting-ip": "6.6.6.6", "x-forwarded-for": "203.0.113.9" })).toBe("203.0.113.9");
  });
  it("is used for a request that provably came out of the cloudflared container, not because an admin ticked 'ports closed'", async () => {
    setSetting("cf_enabled", "1");
    setSetting("cf_origin_locked", "1");
    // ticked only: the header could have been written by anybody who reaches Traefik, so it is not believed
    expect(await ask({ "cf-connecting-ip": "198.51.100.77", "x-forwarded-for": "6.6.6.6, 172.19.0.9" })).toBe("172.19.0.9");
    // cloudflared's own address is the last X-Forwarded-For entry (the one Traefik wrote): now it is
    setCloudflaredAddresses(["172.19.0.9"]);
    expect(await ask({ "cf-connecting-ip": "198.51.100.77", "x-forwarded-for": "6.6.6.6, 172.19.0.9" })).toBe("198.51.100.77");
    setCloudflaredAddresses([]);
  });
  it("a malformed CF-Connecting-IP is ignored, and a forged X-Forwarded-For still never wins", async () => {
    setSetting("cf_enabled", "1");
    setSetting("cf_origin_locked", "1");
    expect(await ask({ "cf-connecting-ip": "not-an-ip", "x-forwarded-for": "6.6.6.6, 172.19.0.9" })).toBe("172.19.0.9");
  });
  it("a request whose Access JWT was verified may use it", async () => {
    setSetting("cf_enabled", "1");
    const g = new Hono();
    g.use(async (c, next) => {
      (c as unknown as { set: (k: string, v: unknown) => void }).set("cfVerified", true);
      await next();
    });
    g.get("/ip", (c) => c.text(getClientIp(c)));
    const r = await g.request("/ip", { headers: { "cf-connecting-ip": "198.51.100.77" } }, { incoming: { socket: { remoteAddress: "172.19.0.5" } } });
    expect(await r.text()).toBe("198.51.100.77");
  });
});
