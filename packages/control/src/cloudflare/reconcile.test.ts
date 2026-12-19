import { beforeAll, describe, expect, it } from "vitest";
import { migrate } from "../db/index.js";
import { FakeCloudflare } from "./fake.js";
import { buildIngress } from "./ingress.js";
import { reconcileCloudflare } from "./reconcile.js";
import { FakeCfDocker } from "./fake-cloudflared.js";
import { onRoutesChanged, routesChanged } from "./trigger.js";

beforeAll(() => migrate());

class D extends FakeCfDocker { get fail() { return this.failStart; } set fail(v: boolean) { this.failStart = v; } }
const domains = [{ zoneId: "z1", name: "wsvdebreek.app", roles: ["dashboard" as const, "apps" as const] }];
const apps = [{ domain: "leden.wsvdebreek.app", custom_domain: null, status: "running", cf_access: null, cf_access_domains: null }];
const base = { domains, dashboardHost: "runway.wsvdebreek.app", apps, tunnelId: "tun-1", tunnelToken: "tok", access: { emailDomains: ["wsvdebreek.nl"], allowedIdps: [] } };

describe("buildIngress", () => {
  it("one rule per host to the gateway, sorted, ending in the 404 catch-all", () => {
    const r = buildIngress([{ host: "b.x.app", role: "apps" }, { host: "a.x.app", role: "apps" }, { host: "a.x.app", role: "apps" }], "https://gw:443");
    expect(r.map((x) => x.hostname ?? x.service)).toEqual(["a.x.app", "b.x.app", "http_status:404"]);
    expect(r[0]).toMatchObject({ service: "https://gw:443", originRequest: { noTLSVerify: true, originServerName: "a.x.app" } });
  });
  it("with no hosts it is only the catch-all", () => {
    expect(buildIngress([])).toEqual([{ service: "http_status:404" }]);
  });
});

describe("reconcileCloudflare", () => {
  it("sets ingress, DNS and container from the app list", async () => {
    const api = new FakeCloudflare();
    const docker = new D();
    const r = await reconcileCloudflare({ ...base, api, docker });
    expect(r).toMatchObject({ hosts: 2, ingress: "ok", container: "started", errors: [] });
    expect(api.ingress.get("tun-1")?.map((x) => x.hostname ?? x.service)).toEqual(["leden.wsvdebreek.app", "runway.wsvdebreek.app", "http_status:404"]);
    expect(api.records.map((x) => x.name).sort()).toEqual(["leden.wsvdebreek.app", "runway.wsvdebreek.app"]);
    expect(docker.state?.running).toBe(true);
  });
  it("a second run changes nothing", async () => {
    const api = new FakeCloudflare();
    const docker = new D();
    await reconcileCloudflare({ ...base, api, docker });
    const r = await reconcileCloudflare({ ...base, api, docker });
    expect(r.container).toBe("unchanged");
    expect(r.dns?.actions.every((a) => a.kind === "keep")).toBe(true);
  });
  it("steps are independent: a failing ingress call does not stop DNS or the container", async () => {
    const api = new FakeCloudflare();
    api.putTunnelIngress = async () => { throw new Error("nope"); };
    const docker = new D();
    const r = await reconcileCloudflare({ ...base, api, docker });
    expect(r.ingress).toBe("failed");
    expect(r.container).toBe("started");
    expect(api.records).toHaveLength(2);
    expect(r.errors).toEqual(["ingress: nope"]);
  });
  it("a failing container does not stop DNS and never leaks the token", async () => {
    const docker = new D();
    docker.fail = true;
    const r = await reconcileCloudflare({ ...base, api: new FakeCloudflare(), docker });
    expect(r.container).toBe("failed");
    expect(JSON.stringify(r)).not.toContain("tok\"");
  });
  it("an app that is removed drops out of ingress and DNS", async () => {
    const api = new FakeCloudflare();
    const docker = new D();
    await reconcileCloudflare({ ...base, api, docker });
    await reconcileCloudflare({ ...base, api, docker, apps: [] });
    expect(api.records.map((x) => x.name)).toEqual(["runway.wsvdebreek.app"]);
    expect(api.ingress.get("tun-1")).toHaveLength(2);
  });
});

describe("routesChanged hook", () => {
  it("is a no-op without a listener and survives a throwing one", () => {
    onRoutesChanged(null);
    expect(() => routesChanged()).not.toThrow();
    onRoutesChanged(() => { throw new Error("x"); });
    expect(() => routesChanged()).not.toThrow();
    onRoutesChanged(null);
  });
});
