import { DNS_COMMENT, type CfTrafficQuery, type CfTrafficRow, type CfAccessApp, type CfAccessSpec, type CfIngressRule, type CfDnsRecord, type CfTokenStatus, type CfTunnel, type CfZone, type CloudflareApi } from "./api.js";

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
  accessApps: Array<CfAccessApp & { spec: CfAccessSpec }> = [];
  /** Host names per active certificate pack, by zone id; `certPacksFail` makes the call refuse (no permission). */
  certPacks: Record<string, string[][]> = {};
  certPacksFail = false;
  /** Zone Analytics: the answer of checkAnalytics, the rows pathTraffic returns (filtered by the caller's function), a failure switch. */
  analytics: CfTokenStatus = { ok: true, message: "Zone Analytics can be read." };
  trafficFn: (q: CfTrafficQuery) => CfTrafficRow[] = () => [];
  trafficFail: string | null = null;
  /** Dimensions the fake "plan" does not give (reported with every pathTraffic answer). */
  unavailable: string[] = [];
  private seq = 0;

  async checkAnalytics(zoneId: string) {
    this.calls.push(`checkAnalytics ${zoneId}`);
    return this.analytics;
  }
  async pathTraffic(q: CfTrafficQuery) {
    this.calls.push(`pathTraffic ${q.host} ${q.prefix} ${q.since.toISOString()} ${q.until.toISOString()}`);
    if (this.trafficFail) throw new Error(this.trafficFail);
    return { rows: this.trafficFn(q), unavailable: this.unavailable };
  }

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
  async listCertificatePacks(zoneId: string) {
    this.calls.push(`listCertificatePacks ${zoneId}`);
    if (this.certPacksFail) throw new Error("Authentication error");
    return this.certPacks[zoneId] ?? [];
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
  async listAccessApps() {
    this.calls.push("listAccessApps");
    return this.accessApps.map(({ id, name, aud }) => ({ id, name, aud }));
  }
  async createAccessApp(spec: CfAccessSpec) {
    this.calls.push(`createAccessApp ${spec.name}`);
    const a = { id: `acc-${++this.seq}`, name: spec.name, aud: `aud-${this.seq}`, spec };
    this.accessApps.push(a);
    return { id: a.id, name: a.name, aud: a.aud };
  }
  async updateAccessApp(id: string, spec: CfAccessSpec) {
    this.calls.push(`updateAccessApp ${spec.name}`);
    const a = this.accessApps.find((x) => x.id === id)!;
    a.spec = spec;
    a.name = spec.name;
    return { id: a.id, name: a.name, aud: a.aud };
  }
  serviceTokens: Array<{ id: string; clientId: string }> = [];
  async createServiceToken(name: string) {
    this.calls.push(`createServiceToken ${name}`);
    const t = { id: `st-${++this.seq}`, clientId: `client-${this.seq}.access`, clientSecret: `secret-${this.seq}-0123456789abcdef` };
    this.serviceTokens.push({ id: t.id, clientId: t.clientId });
    return t;
  }
  async deleteServiceToken(id: string) {
    this.calls.push(`deleteServiceToken ${id}`);
    this.serviceTokens = this.serviceTokens.filter((t) => t.id !== id);
  }
  async deleteAccessApp(id: string) {
    this.calls.push(`deleteAccessApp ${id}`);
    this.accessApps = this.accessApps.filter((x) => x.id !== id);
  }
}
