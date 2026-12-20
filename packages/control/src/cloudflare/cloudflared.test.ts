import { describe, expect, it } from "vitest";
import { FakeCfDocker } from "./fake-cloudflared.js";
import { cloudflaredImage, DEFAULT_CLOUDFLARED_IMAGE, ensureCloudflared, removeCloudflared, type CloudflaredSpec } from "./cloudflared.js";

const spec: CloudflaredSpec = { name: "runway-cloudflared", image: "cloudflare/cloudflared:1", network: "runway-internal", token: "tok" };

describe("ensureCloudflared", () => {
  it("the default is pinned to a release and a digest, and is itself an accepted override", () => {
    expect(DEFAULT_CLOUDFLARED_IMAGE).toMatch(/^cloudflare\/cloudflared:\d{4}\.\d{1,2}\.\d+@sha256:[a-f0-9]{64}$/);
    expect(cloudflaredImage({ CLOUDFLARED_IMAGE: DEFAULT_CLOUDFLARED_IMAGE })).toBe(DEFAULT_CLOUDFLARED_IMAGE);
  });

  it("starts it, pulling the image only when missing", async () => {
    const d = new FakeCfDocker();
    expect(await ensureCloudflared(d, spec)).toBe("started");
    expect(d.calls).toEqual(["pull cloudflare/cloudflared:1", "start cloudflare/cloudflared:1"]);
  });
  it("leaves a matching running container alone", async () => {
    const d = new FakeCfDocker();
    await ensureCloudflared(d, spec);
    d.calls = [];
    expect(await ensureCloudflared(d, spec)).toBe("unchanged");
    expect(d.calls).toEqual([]);
  });
  it("replaces it when the token, image or running state differ", async () => {
    const d = new FakeCfDocker();
    await ensureCloudflared(d, spec);
    expect(await ensureCloudflared(d, { ...spec, token: "other" })).toBe("recreated");
    d.state = { ...d.state!, running: false };
    expect(await ensureCloudflared(d, { ...spec, token: "other" })).toBe("recreated");
    expect(await ensureCloudflared(d, { ...spec, token: "other", image: "cloudflare/cloudflared:2" })).toBe("recreated");
  });
  it("removeCloudflared reports whether there was one", async () => {
    const d = new FakeCfDocker();
    expect(await removeCloudflared(d)).toBe(false);
    await ensureCloudflared(d, spec);
    expect(await removeCloudflared(d)).toBe(true);
    expect(d.state).toBeNull();
  });
});

describe("cloudflaredImage", () => {
  it("defaults, accepts an override, rejects junk", () => {
    expect(cloudflaredImage({})).toBe(DEFAULT_CLOUDFLARED_IMAGE);
    expect(cloudflaredImage({ CLOUDFLARED_IMAGE: "cloudflare/cloudflared:2026.1.0" })).toBe("cloudflare/cloudflared:2026.1.0");
    expect(cloudflaredImage({ CLOUDFLARED_IMAGE: "x; rm -rf /" })).toBe(DEFAULT_CLOUDFLARED_IMAGE);
  });
});
