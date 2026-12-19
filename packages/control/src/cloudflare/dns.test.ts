import { describe, expect, it } from "vitest";
import { DNS_COMMENT } from "./api.js";
import { FakeCloudflare } from "./fake.js";
import { desiredHosts, planDns, syncDns, tunnelTarget } from "./dns.js";
import { domainForHost, parseRoles, type CfDomain } from "./domains.js";

const wsv: CfDomain = { zoneId: "z1", name: "wsvdebreek.app", roles: ["dashboard", "apps"] };
const own: CfDomain = { zoneId: "z2", name: "example.com", roles: ["own"] };
const domains = [wsv, own];

describe("domains", () => {
  it("parseRoles keeps known roles once", () => {
    expect(parseRoles("apps, own,nope,apps")).toEqual(["apps", "own"]);
    expect(parseRoles(["dashboard"])).toEqual(["dashboard"]);
    expect(parseRoles(undefined)).toEqual([]);
  });
  it("domainForHost picks the longest suffix and never a partial label", () => {
    const sub: CfDomain = { zoneId: "z3", name: "x.wsvdebreek.app", roles: ["apps"] };
    expect(domainForHost("a.x.wsvdebreek.app", [wsv, sub])?.zoneId).toBe("z3");
    expect(domainForHost("evilwsvdebreek.app", [wsv])).toBeUndefined();
    expect(domainForHost("wsvdebreek.app", [wsv])?.zoneId).toBe("z1");
  });
});

describe("desiredHosts", () => {
  const apps = [
    { domain: "leden.wsvdebreek.app", custom_domain: null, status: "running" },
    { domain: "old.elsewhere.nl", custom_domain: "shop.example.com", status: "running" },
    { domain: "x.example.com", custom_domain: null, status: "running" }, // generated host in an "own"-only domain
  ];
  it("only wants hosts in a managed domain with the matching role", () => {
    const got = desiredHosts({ dashboardHost: "runway.wsvdebreek.app", apps }, domains);
    expect(got).toEqual([
      { host: "leden.wsvdebreek.app", role: "apps" },
      { host: "runway.wsvdebreek.app", role: "dashboard" },
      { host: "shop.example.com", role: "own" },
    ]);
  });
  it("wants nothing when no domain is managed", () => {
    expect(desiredHosts({ dashboardHost: "runway.wsvdebreek.app", apps }, [])).toEqual([]);
  });
});

describe("syncDns with the fake", () => {
  const target = tunnelTarget("tun-1");
  const desired = [
    { host: "leden.wsvdebreek.app", role: "apps" as const },
    { host: "runway.wsvdebreek.app", role: "dashboard" as const },
  ];

  it("creates what is missing, keeps what is right, corrects what is wrong, removes what is unused", async () => {
    const api = new FakeCloudflare();
    api.records = [
      { id: "a", zoneId: "z1", type: "CNAME", name: "runway.wsvdebreek.app", content: target, comment: DNS_COMMENT },
      { id: "b", zoneId: "z1", type: "CNAME", name: "leden.wsvdebreek.app", content: "old.cfargotunnel.com", comment: DNS_COMMENT },
      { id: "c", zoneId: "z1", type: "CNAME", name: "gone.wsvdebreek.app", content: target, comment: DNS_COMMENT },
    ];
    const r = await syncDns(api, { desired: [...desired, { host: "new.wsvdebreek.app", role: "apps" }], domains, tunnelId: "tun-1" });
    expect(r.actions.map((a) => `${a.kind} ${a.host}`).sort()).toEqual([
      "create new.wsvdebreek.app",
      "delete gone.wsvdebreek.app",
      "keep runway.wsvdebreek.app",
      "update leden.wsvdebreek.app",
    ]);
    expect(r.failed).toEqual([]);
    expect(api.records.map((x) => `${x.name} ${x.content}`).sort()).toEqual([
      `leden.wsvdebreek.app ${target}`,
      `new.wsvdebreek.app ${target}`,
      `runway.wsvdebreek.app ${target}`,
    ]);
  });

  it("never touches a record it did not make: it is a conflict", async () => {
    const api = new FakeCloudflare();
    api.records = [
      { id: "x", zoneId: "z1", type: "A", name: "runway.wsvdebreek.app", content: "203.0.113.5", comment: "" },
      { id: "y", zoneId: "z1", type: "CNAME", name: "somebody.wsvdebreek.app", content: "elsewhere.net", comment: "hand made" },
    ];
    const r = await syncDns(api, { desired, domains, tunnelId: "tun-1" });
    expect(r.actions.find((a) => a.host === "runway.wsvdebreek.app")).toMatchObject({ kind: "conflict", existing: "A 203.0.113.5" });
    expect(api.records.find((x) => x.id === "x")?.content).toBe("203.0.113.5");
    expect(api.records.some((x) => x.id === "y")).toBe(true);
    expect(api.calls.some((c) => c.startsWith("delete") && c.includes("y"))).toBe(false);
  });

  it("dry run plans and changes nothing", async () => {
    const api = new FakeCloudflare();
    const r = await syncDns(api, { desired, domains, tunnelId: "tun-1", dryRun: true });
    expect(r.actions.every((a) => a.kind === "create")).toBe(true);
    expect(api.records).toEqual([]);
    expect(api.calls.some((c) => c.startsWith("create"))).toBe(false);
  });

  it("a failing call is reported per host and does not stop the rest", async () => {
    const api = new FakeCloudflare();
    const orig = api.createCname.bind(api);
    api.createCname = async (z, n, t) => {
      if (n.startsWith("leden")) throw new Error("rate limited");
      return orig(z, n, t);
    };
    const r = await syncDns(api, { desired, domains, tunnelId: "tun-1" });
    expect(r.failed).toEqual([{ host: "leden.wsvdebreek.app", message: "rate limited" }]);
    expect(api.records.map((x) => x.name)).toEqual(["runway.wsvdebreek.app"]);
  });

  it("planDns: a managed record in a zone that left the list is not touched", () => {
    const managed = new Map([["zGone", [{ id: "q", name: "a.gone.nl", content: target, comment: DNS_COMMENT }]]]);
    expect(planDns([], domains, target, managed, new Map())).toEqual([]);
  });
});
