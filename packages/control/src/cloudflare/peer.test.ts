/**
 * The visitor address behind the tunnel: believed only for requests that provably came out of the cloudflared
 * container, whatever "ports closed" says; and "ports closed" is measured, not just ticked.
 */
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { Hono } from "hono";
import { app } from "../app.js";
import { migrate } from "../db/index.js";
import { deleteSetting, setSetting } from "../db/settings.js";
import { createSession } from "../db/sessions.js";
import { createUser } from "../db/users.js";
import { getClientIp } from "../middleware/rate-limit.js";
import {
  checkGatewayPorts, exposedGatewayPorts, lastForwarded, portsClosedWarning, refreshCloudflaredAddresses,
  requestCameThroughTunnel, setCloudflaredAddresses, setContainerInspector, type ContainerInspector,
} from "./peer.js";

let adminSession = "";
beforeAll(async () => {
  migrate();
  adminSession = createSession((await createUser("root", "pw-root-123456", "admin")).id).token;
});
afterEach(() => {
  for (const k of ["cf_enabled", "cf_origin_locked", "cf_team_domain", "cf_account_id", "cf_api_token", "cf_allowed_email_domains"] as const) deleteSetting(k);
  setCloudflaredAddresses([]);
  setContainerInspector(null);
});

const CLOUDFLARED = "172.19.0.7";
const h = new Hono();
h.get("/ip", (c) => c.text(getClientIp(c)));
// Traefik (172.19.0.2) is the peer control sees; what it adds to X-Forwarded-For is the peer IT saw.
const ask = async (headers: Record<string, string>) => (await h.request("/ip", { headers }, { incoming: { socket: { remoteAddress: "172.19.0.2" } } })).text();

describe("where a request came from", () => {
  it("the last X-Forwarded-For entry is the address Traefik itself saw", () => {
    expect(lastForwarded("6.6.6.6, 172.19.0.7")).toBe("172.19.0.7");
    expect(lastForwarded("172.19.0.7")).toBe("172.19.0.7");
    expect(lastForwarded("::ffff:172.19.0.7")).toBe("172.19.0.7");
    expect(lastForwarded("")).toBeNull();
    expect(lastForwarded("not-an-ip")).toBeNull();
    setCloudflaredAddresses([CLOUDFLARED]);
    expect(requestCameThroughTunnel("1.2.3.4, 172.19.0.7")).toBe(true);
    expect(requestCameThroughTunnel("172.19.0.7, 1.2.3.4")).toBe(false); // the client wrote the first one
    expect(requestCameThroughTunnel(undefined)).toBe(false);
  });
});

describe("CF-Connecting-IP", () => {
  const cfOn = (locked: boolean) => {
    setSetting("cf_enabled", "1");
    if (locked) setSetting("cf_origin_locked", "1");
  };

  it("is believed for a request that came out of cloudflared: two visitors behind the tunnel are two sources", async () => {
    cfOn(false);
    setCloudflaredAddresses([CLOUDFLARED]);
    expect(await ask({ "cf-connecting-ip": "198.51.100.10", "x-forwarded-for": `${CLOUDFLARED}` })).toBe("198.51.100.10");
    expect(await ask({ "cf-connecting-ip": "198.51.100.11", "x-forwarded-for": `${CLOUDFLARED}` })).toBe("198.51.100.11");
  });

  it("is ignored when the connection did not come from cloudflared, whatever 'ports closed' says (a client picks its own address otherwise)", async () => {
    cfOn(true); // ticked, but port 443 may still be open
    setCloudflaredAddresses([CLOUDFLARED]);
    // a client that reached Traefik directly: Traefik's X-Forwarded-For ends with ITS address, not cloudflared's
    expect(await ask({ "cf-connecting-ip": "198.51.100.99", "x-forwarded-for": "203.0.113.5" })).toBe("203.0.113.5");
    // and a forged header chain does not help: only the last entry counts
    expect(await ask({ "cf-connecting-ip": "198.51.100.99", "x-forwarded-for": `${CLOUDFLARED}, 203.0.113.5` })).toBe("203.0.113.5");
  });

  it("is ignored while cloudflared's address is not known (Docker unreachable, tunnel not up)", async () => {
    cfOn(true);
    expect(await ask({ "cf-connecting-ip": "198.51.100.99", "x-forwarded-for": "172.19.0.7" })).toBe("172.19.0.7");
  });

  it("means nothing with Cloudflare off", async () => {
    setCloudflaredAddresses([CLOUDFLARED]);
    expect(await ask({ "cf-connecting-ip": "198.51.100.99", "x-forwarded-for": CLOUDFLARED })).toBe(CLOUDFLARED);
  });

  it("a malformed header is ignored", async () => {
    cfOn(false);
    setCloudflaredAddresses([CLOUDFLARED]);
    expect(await ask({ "cf-connecting-ip": "not-an-ip", "x-forwarded-for": CLOUDFLARED })).toBe(CLOUDFLARED);
  });
});

const fakeInspector = (data: Record<string, ReturnType<ContainerInspector["inspect"]> extends Promise<infer T> ? T : never>): ContainerInspector => ({
  async inspect(name) {
    if (!(name in data)) throw new Error("docker down");
    return data[name] ?? null;
  },
});

describe("reading cloudflared's address from Docker", () => {
  it("takes the addresses on its networks", async () => {
    setContainerInspector(fakeInspector({ "runway-cloudflared": { networks: { "runway-internal": ["172.19.0.7"] }, ports: {} } }));
    await refreshCloudflaredAddresses();
    expect(requestCameThroughTunnel("9.9.9.9, 172.19.0.7")).toBe(true);
  });
  it("trusts nothing when the container is gone or Docker does not answer", async () => {
    setCloudflaredAddresses([CLOUDFLARED]);
    setContainerInspector(fakeInspector({ "runway-cloudflared": null }));
    await refreshCloudflaredAddresses();
    expect(requestCameThroughTunnel(`1.1.1.1, ${CLOUDFLARED}`)).toBe(false);
    setCloudflaredAddresses([CLOUDFLARED]);
    setContainerInspector({ inspect: async () => { throw new Error("no docker"); } });
    await refreshCloudflaredAddresses();
    expect(requestCameThroughTunnel(`1.1.1.1, ${CLOUDFLARED}`)).toBe(false);
  });
});

describe("'ports closed' is measured", () => {
  it("a published 80 or 443 on every interface is exposed; loopback and other ports are not", () => {
    const p = (hostIp: string, hostPort = "443") => [{ hostIp, hostPort }];
    expect(exposedGatewayPorts({ "443/tcp": p("0.0.0.0") })).toHaveLength(1);
    expect(exposedGatewayPorts({ "443/tcp": p("") })).toHaveLength(1);
    expect(exposedGatewayPorts({ "80/tcp": p("::", "80") })).toHaveLength(1);
    expect(exposedGatewayPorts({ "443/tcp": p("192.0.2.4") })).toHaveLength(1);
    expect(exposedGatewayPorts({ "443/tcp": p("127.0.0.1", "18443"), "80/tcp": p("127.0.0.1", "18080") })).toEqual([]);
    expect(exposedGatewayPorts({ "8080/tcp": p("0.0.0.0", "8080"), "443/tcp": null })).toEqual([]);
  });

  it("the warning only appears once the box is ticked, and says what to do", async () => {
    setContainerInspector(fakeInspector({ "runway-gateway": { networks: {}, ports: { "443/tcp": [{ hostIp: "0.0.0.0", hostPort: "443" }] } } }));
    const exposed = await checkGatewayPorts();
    expect(exposed.state).toBe("exposed");
    expect(portsClosedWarning(false, exposed)).toBeNull();
    expect(portsClosedWarning(true, exposed)).toContain("0.0.0.0:443");
    expect(portsClosedWarning(true, exposed)).toContain("RUNWAY_GATEWAY_BIND");
    setContainerInspector(fakeInspector({ "runway-gateway": { networks: {}, ports: { "443/tcp": [{ hostIp: "127.0.0.1", hostPort: "18443" }] } } }));
    expect(portsClosedWarning(true, await checkGatewayPorts())).toBeNull();
    setContainerInspector({ inspect: async () => { throw new Error("x"); } });
    expect(portsClosedWarning(true, await checkGatewayPorts())).toContain("cannot check");
  });

  it("the Settings page shows it", async () => {
    setSetting("cf_enabled", "1");
    setSetting("cf_origin_locked", "1");
    setContainerInspector(fakeInspector({ "runway-gateway": { networks: {}, ports: { "443/tcp": [{ hostIp: "0.0.0.0", hostPort: "443" }] } } }));
    const html = await (await app.request("/settings", { headers: { cookie: `runway_session=${adminSession}` } })).text();
    expect(html).toContain('id="ports-warning"');
    expect(html).toContain("0.0.0.0:443");
    setContainerInspector(fakeInspector({ "runway-gateway": { networks: {}, ports: {} } }));
    expect(await (await app.request("/settings", { headers: { cookie: `runway_session=${adminSession}` } })).text()).not.toContain('id="ports-warning"');
  });
});
