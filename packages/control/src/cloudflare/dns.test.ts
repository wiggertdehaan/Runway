import { describe, expect, it } from "vitest";
import { DNS_COMMENT } from "./api.js";
import { FakeCloudflare } from "./fake.js";
import { desiredHosts, planDns, syncDns, tunnelTarget } from "./dns.js";
import { domainForHost, parseRoles, type CfDomain } from "./domains.js";

const work: CfDomain = { zoneId: "z1", name: "example.app", roles: ["dashboard", "apps"] };
const own: CfDomain = { zoneId: "z2", name: "example.com", roles: ["own"] };
const domains = [work, own];

describe("domains", () => {
  it("parseRoles keeps known roles once", () => {
    expect(parseRoles("apps, own,nope,apps")).toEqual(["apps", "own"]);
    expect(parseRoles(["dashboard"])).toEqual(["dashboard"]);
    expect(parseRoles(undefined)).toEqual([]);
  });
  it("domainForHost picks the longest suffix and never a partial label", () => {
    const sub: CfDomain = { zoneId: "z3", name: "x.example.app", roles: ["apps"] };
    expect(domainForHost("a.x.example.app", [work, sub])?.zoneId).toBe("z3");
    expect(domainForHost("evilexample.app", [work])).toBeUndefined();
    expect(domainForHost("example.app", [work])?.zoneId).toBe("z1");
  });
});

describe("desiredHosts", () => {
  const apps = [
    { domain: "leden.example.app", custom_domain: null, status: "running" },
    { domain: "old.elsewhere.nl", custom_domain: "shop.example.com", status: "running" },
    { domain: "x.example.com", custom_domain: null, status: "running" }, // generated host in an "own"-only domain
  ];
  it("only wants hosts in a managed domain with the matching role", () => {
    const got = desiredHosts({ dashboardHost: "runway.example.app", apps }, domains);
    expect(got).toEqual([
      { host: "leden.example.app", role: "apps" },
      { host: "runway.example.app", role: "dashboard" },
      { host: "shop.example.com", role: "own" },
    ]);
  });
  it("wants nothing when no domain is managed", () => {
    expect(desiredHosts({ dashboardHost: "runway.example.app", apps }, [])).toEqual([]);
  });
});

describe("syncDns with the fake", () => {
  const target = tunnelTarget("tun-1");
  const desired = [
    { host: "leden.example.app", role: "apps" as const },
    { host: "runway.example.app", role: "dashboard" as const },
  ];

  it("creates what is missing, keeps what is right, corrects what is wrong, removes what is unused", async () => {
    const api = new FakeCloudflare();
    api.records = [
      { id: "a", zoneId: "z1", type: "CNAME", name: "runway.example.app", content: target, comment: DNS_COMMENT },
      { id: "b", zoneId: "z1", type: "CNAME", name: "leden.example.app", content: "old.cfargotunnel.com", comment: DNS_COMMENT },
      { id: "c", zoneId: "z1", type: "CNAME", name: "gone.example.app", content: target, comment: DNS_COMMENT },
    ];
    const r = await syncDns(api, { desired: [...desired, { host: "new.example.app", role: "apps" }], domains, tunnelId: "tun-1" });
    expect(r.actions.map((a) => `${a.kind} ${a.host}`).sort()).toEqual([
      "create new.example.app",
      "delete gone.example.app",
      "keep runway.example.app",
      "update leden.example.app",
    ]);
    expect(r.failed).toEqual([]);
    expect(api.records.map((x) => `${x.name} ${x.content}`).sort()).toEqual([
      `leden.example.app ${target}`,
      `new.example.app ${target}`,
      `runway.example.app ${target}`,
    ]);
  });

  it("never touches a record it did not make: it is a conflict", async () => {
    const api = new FakeCloudflare();
    api.records = [
      { id: "x", zoneId: "z1", type: "A", name: "runway.example.app", content: "203.0.113.5", comment: "" },
      { id: "y", zoneId: "z1", type: "CNAME", name: "somebody.example.app", content: "elsewhere.net", comment: "hand made" },
    ];
    const r = await syncDns(api, { desired, domains, tunnelId: "tun-1" });
    expect(r.actions.find((a) => a.host === "runway.example.app")).toMatchObject({ kind: "conflict", existing: "A 203.0.113.5" });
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
    expect(r.failed).toEqual([{ host: "leden.example.app", message: "rate limited" }]);
    expect(api.records.map((x) => x.name)).toEqual(["runway.example.app"]);
  });

  it("planDns: a managed record in a zone that left the list is not touched", () => {
    const managed = new Map([["zGone", [{ id: "q", name: "a.gone.nl", content: target, comment: DNS_COMMENT }]]]);
    expect(planDns([], domains, target, managed, new Map())).toEqual([]);
  });
});
