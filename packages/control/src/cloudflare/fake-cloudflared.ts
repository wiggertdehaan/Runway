import type { CloudflaredDocker, CloudflaredSpec, CloudflaredState } from "./cloudflared.js";

/** In-memory stand-in for the one container Runway manages for the tunnel. */
export class FakeCfDocker implements CloudflaredDocker {
  state: CloudflaredState | null = null;
  images = new Set<string>();
  calls: string[] = [];
  failStart = false;
  async inspect() {
    return this.state;
  }
  async remove(n: string) {
    this.calls.push(`remove ${n}`);
    this.state = null;
  }
  async hasImage(i: string) {
    return this.images.has(i);
  }
  async pull(i: string) {
    this.calls.push(`pull ${i}`);
    this.images.add(i);
  }
  async createAndStart(s: CloudflaredSpec) {
    if (this.failStart) throw new Error("docker down");
    this.calls.push(`start ${s.image}`);
    this.state = { running: true, image: s.image, env: [`TUNNEL_TOKEN=${s.token}`] };
  }
}
