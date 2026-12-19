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
