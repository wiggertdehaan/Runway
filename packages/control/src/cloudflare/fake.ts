import { DNS_COMMENT, type CfIngressRule, type CfDnsRecord, type CfTokenStatus, type CfTunnel, type CfZone, type CloudflareApi } from "./api.js";

interface FakeRecord extends CfDnsRecord {
  zoneId: string;
  type: string;
}

/** In-memory Cloudflare for tests: no network, records what was asked. */
export class FakeCloudflare implements CloudflareApi {
  calls: string[] = [];
  tokenStatus: CfTokenStatus = { ok: true, message: "Token is active." };
  zones: CfZone[] = [];
  records: FakeRecord[] = [];
  tunnels: CfTunnel[] = [];
  ingress = new Map<string, CfIngressRule[]>();
  private seq = 0;

  async verifyToken() {
    this.calls.push("verifyToken");
    return this.tokenStatus;
  }
  async listZones() {
    this.calls.push("listZones");
    return this.zones;
  }
  async listManagedCnames(zoneId: string) {
    this.calls.push(`listManagedCnames ${zoneId}`);
    return this.records.filter((r) => r.zoneId === zoneId && r.type === "CNAME" && r.comment === DNS_COMMENT);
  }
  async findRecord(zoneId: string, name: string) {
    this.calls.push(`findRecord ${name}`);
    const r = this.records.find((x) => x.zoneId === zoneId && x.name === name);
    return r ? { id: r.id, type: r.type, content: r.content, comment: r.comment } : null;
  }
  async createCname(zoneId: string, name: string, target: string) {
    this.calls.push(`createCname ${name} ${target}`);
    const r: FakeRecord = { id: `r${++this.seq}`, zoneId, type: "CNAME", name, content: target, comment: DNS_COMMENT };
    this.records.push(r);
    return r;
  }
  async updateCname(zoneId: string, id: string, name: string, target: string) {
    this.calls.push(`updateCname ${name} ${target}`);
    const r = this.records.find((x) => x.id === id && x.zoneId === zoneId)!;
    r.content = target;
    r.name = name;
    r.comment = DNS_COMMENT;
    return r;
  }
  async deleteRecord(zoneId: string, id: string) {
    this.calls.push(`deleteRecord ${id}`);
    this.records = this.records.filter((r) => !(r.id === id && r.zoneId === zoneId));
  }
  async findTunnel(name: string) {
    this.calls.push(`findTunnel ${name}`);
    return this.tunnels.find((t) => t.name === name) ?? null;
  }
  async createTunnel(name: string) {
    this.calls.push(`createTunnel ${name}`);
    const t = { id: `tun-${++this.seq}`, name };
    this.tunnels.push(t);
    return t;
  }
  async getTunnelToken(id: string) {
    this.calls.push(`getTunnelToken ${id}`);
    return `token-for-${id}`;
  }
  async putTunnelIngress(id: string, ingress: CfIngressRule[]) {
    this.calls.push(`putTunnelIngress ${id} ${ingress.length}`);
    this.ingress.set(id, ingress);
  }
}
