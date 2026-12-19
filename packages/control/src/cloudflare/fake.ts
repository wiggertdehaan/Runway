import type { CfTokenStatus, CfZone, CloudflareApi } from "./api.js";

/** In-memory Cloudflare for tests: no network, records what was asked. */
export class FakeCloudflare implements CloudflareApi {
  calls: string[] = [];
  tokenStatus: CfTokenStatus = { ok: true, message: "Token is active." };
  zones: CfZone[] = [];

  async verifyToken() {
    this.calls.push("verifyToken");
    return this.tokenStatus;
  }
  async listZones() {
    this.calls.push("listZones");
    return this.zones;
  }
}
