import { describe, expect, it } from "vitest";
import { createCloudflareApi, type FetchLike } from "./api.js";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

describe("real client (fetch stubbed)", () => {
  it("verifyToken sends the token as a bearer header only", async () => {
    let seen: { url: string; auth: string } | undefined;
    const f: FetchLike = async (url, init) => {
      seen = { url, auth: String((init?.headers as Record<string, string>).authorization) };
      return json({ success: true, result: { status: "active" } });
    };
    const r = await createCloudflareApi({ token: "SECRET" }, f).verifyToken();
    expect(r.ok).toBe(true);
    expect(seen?.url).toBe("https://api.cloudflare.com/client/v4/user/tokens/verify");
    expect(seen?.auth).toBe("Bearer SECRET");
    expect(JSON.stringify(r)).not.toContain("SECRET");
  });
  it("a refused token is a clean not-ok, not a throw", async () => {
    const f: FetchLike = async () => json({ success: false, errors: [{ message: "Invalid API Token" }] }, 401);
    expect(await createCloudflareApi({ token: "x" }, f).verifyToken()).toEqual({ ok: false, message: "Invalid API Token" });
  });
  it("listZones pages through and scopes to the account", async () => {
    const urls: string[] = [];
    const f: FetchLike = async (url) => {
      urls.push(url);
      const page = Number(new URL(url).searchParams.get("page"));
      return json({ success: true, result: [{ id: `z${page}`, name: `d${page}.nl` }], result_info: { page, total_pages: 2 } });
    };
    const zones = await createCloudflareApi({ token: "x", accountId: "acc" }, f).listZones();
    expect(zones).toEqual([{ id: "z1", name: "d1.nl" }, { id: "z2", name: "d2.nl" }]);
    expect(urls[0]).toContain("account.id=acc");
  });
});

describe("Zone Analytics (GraphQL)", () => {
  const ZONE = "0123456789abcdef0123456789abcdef";
  const q = { zoneId: ZONE, host: "app.example.app", prefix: "/api/webhook", since: new Date("2026-12-21T10:00:00Z"), until: new Date("2026-12-21T11:00:00Z") };
  const ok = (groups: unknown[]) => new Response(JSON.stringify({ data: { viewer: { zones: [{ httpRequestsAdaptiveGroups: groups }] } }, errors: null }), { status: 200 });
  const fieldErr = (f: string) => new Response(JSON.stringify({ data: null, errors: [{ message: `zone '${ZONE}' does not have access to the field '${f}' from the path` }] }), { status: 200 });
  /** A fake endpoint that refuses the listed (lower case) fields and records every query. */
  function plan(refused: string[], onOk: unknown[] = [{ count: 3, dimensions: { clientIP: "203.0.113.5", clientCountryName: "NL", edgeResponseStatus: 200, clientRequestPath: "/api/webhook/x" } }]) {
    const queries: string[] = [];
    const f: FetchLike = async (_u, init) => {
      const query = (JSON.parse(String(init?.body)) as { query: string }).query;
      queries.push(query);
      const dims = /dimensions \{([^}]*)\}/.exec(query)?.[1]?.split(/\s+/).filter(Boolean) ?? [];
      const bad = dims.find((d) => refused.includes(d.toLowerCase()));
      return bad ? fieldErr(bad.toLowerCase()) : ok(onOk);
    };
    return { f, queries };
  }

  it("a field the plan does not give is not a token problem: ask again without it (ASN takes its description along)", async () => {
    const { f, queries } = plan(["clientasn"]);
    const r = await createCloudflareApi({ token: "t" }, f).pathTraffic(q);
    expect(queries).toHaveLength(2);
    expect(queries[1]).not.toMatch(/clientAsn|clientASNDescription/);
    expect(queries[1]).toContain("clientIP");
    expect(r.unavailable).toEqual(["clientAsn", "clientASNDescription"]);
    expect(r.rows).toEqual([{ ip: "203.0.113.5", asn: null, asnName: null, country: "NL", status: 200, path: "/api/webhook/x", count: 3 }]);
  });
  it("matches the field name case-insensitively and drops several fields in turn", async () => {
    const { f, queries } = plan(["clientcountryname", "clientasndescription"]);
    const r = await createCloudflareApi({ token: "t" }, f).pathTraffic(q);
    expect(queries).toHaveLength(3);
    expect(r.unavailable.sort()).toEqual(["clientASNDescription", "clientCountryName"]);
  });
  it("gives up after a few retries", async () => {
    const f: FetchLike = async () => fieldErr("somethingelse");
    await expect(createCloudflareApi({ token: "t" }, f).pathTraffic(q)).rejects.toMatchObject({ status: 400, fieldName: "somethingelse" });
  });
  it("the address itself is required: a plain message, not a token message", async () => {
    const { f } = plan(["clientip"]);
    const err = await createCloudflareApi({ token: "t" }, f).pathTraffic(q).catch((e: Error) => e);
    expect((err as Error).message).toContain("does not give 'clientip'");
    expect((err as Error).message).not.toContain("token");
  });
  it("a filter the plan refuses is reported as such, without retry", async () => {
    let n = 0;
    const f: FetchLike = async () => {
      n++;
      return fieldErr("clientRequestPath_like");
    };
    const err = await createCloudflareApi({ token: "t" }, f).pathTraffic(q).catch((e: Error) => e);
    expect(n).toBe(1);
    expect((err as Error).message).toContain("does not allow filtering on 'clientRequestPath_like'");
    expect((err as Error).message).not.toContain("token");
  });
  it("a real refusal (403, not authorized) is a token error and is not retried", async () => {
    for (const res of [
      () => new Response(JSON.stringify({ data: null, errors: [{ message: "not authorized to access this zone" }] }), { status: 200 }),
      () => new Response(JSON.stringify({ errors: [{ message: "Forbidden" }] }), { status: 403 }),
      () => new Response(JSON.stringify({ data: null, errors: [{ message: `zone '${ZONE}' does not have access to the path` }] }), { status: 200 }),
    ]) {
      let n = 0;
      const f: FetchLike = async () => (n++, res());
      const err = await createCloudflareApi({ token: "t" }, f).pathTraffic(q).catch((e: Error) => e);
      expect(n).toBe(1);
      expect((err as Error).message).toContain("The token cannot read Zone Analytics");
      expect((err as unknown as { status: number }).status).toBe(403);
    }
  });
  it("Test connection tries the same dimensions and filter, and names what the plan lacks", async () => {
    const { f, queries } = plan(["clientasn"]);
    const r = await createCloudflareApi({ token: "t" }, f).checkAnalytics(ZONE);
    expect(r).toMatchObject({ ok: true, unavailable: ["clientAsn", "clientASNDescription"] });
    expect(r.message).toContain("clientAsn");
    expect(queries[0]).toContain('clientRequestPath_like: "/%"');
    const full = await createCloudflareApi({ token: "t" }, plan([]).f).checkAnalytics(ZONE);
    expect(full).toEqual({ ok: true, message: "Zone Analytics can be read." });
    const denied = await createCloudflareApi({ token: "t" }, async () => new Response("{}", { status: 403 })).checkAnalytics(ZONE);
    expect(denied.ok).toBe(false);
  });
});
