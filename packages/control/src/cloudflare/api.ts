/**
 * The part of the Cloudflare API Runway uses, behind an interface so the
 * rest of the code (and every test) never talks to a real account. The real
 * client is a thin fetch wrapper; tests use cloudflare/fake.ts.
 */

export interface CfZone {
  id: string;
  name: string;
}

export interface CfTokenStatus {
  ok: boolean;
  /** Analytics check: dimensions this zone's plan does not offer (the rest works). */
  unavailable?: string[];
  /** Human-readable reason when not ok. Never contains the token. */
  message: string;
}

export interface CfDnsRecord {
  id: string;
  name: string;
  content: string;
  comment: string;
}

/** Marks DNS records Runway made, so it never touches or deletes anyone else's. */
export const DNS_COMMENT = "runway-managed";

export interface CfIngressRule {
  hostname?: string;
  service: string;
  originRequest?: Record<string, unknown>;
}

/** What Runway wants an Access application to be. */
export interface CfAccessSpec {
  /** Unique, starts with ACCESS_NAME_PREFIX: how Runway recognises its own. */
  name: string;
  /** Hostnames and host+path destinations, e.g. "runway.x.app" or "runway.x.app/api/v1". */
  destinations: string[];
  /** allow: e-mail domains log in; bypass: nobody is asked; service: only a request carrying the Cloudflare service token. */
  decision: "allow" | "bypass" | "service";
  /** For service: the Cloudflare id of the service token the policy lets in. */
  serviceTokenId?: string;
  /** For allow: who may in. Ignored for bypass (everyone). */
  emailDomains: string[];
  /** Identity providers (ids) offered at login. Empty = all that are enabled. */
  allowedIdps: string[];
  /** For bypass: only these IP addresses / CIDR ranges are let through (empty = everyone). */
  ipRanges?: string[];
}

export interface CfAccessApp {
  id: string;
  name: string;
  /** The audience tag the JWT of this application carries. */
  aud: string;
}

export const ACCESS_NAME_PREFIX = "runway: ";

/** A Cloudflare Access service token. The secret exists only in the answer to its creation. */
export interface CfServiceToken {
  id: string;
  clientId: string;
}
export interface CfCreatedServiceToken extends CfServiceToken {
  clientSecret: string;
}
export const SERVICE_TOKEN_NAME = "runway: API and MCP";

export interface CfTunnel {
  id: string;
  name: string;
}

/** One group of Cloudflare's HTTP request analytics: who called which path, with what answer. */
export interface CfTrafficRow {
  ip: string;
  asn: number | null;
  asnName: string | null;
  country: string | null;
  status: number;
  path: string;
  /** Cloudflare's (sampled, scaled) request count. */
  count: number;
}

export interface CfTrafficQuery {
  zoneId: string;
  host: string;
  /** Path prefix, e.g. /api/webhook (matched as a prefix; the caller narrows to whole segments). */
  prefix: string;
  since: Date;
  until: Date;
}

export interface CloudflareApi {
  /** Is the token valid and active? */
  verifyToken(): Promise<CfTokenStatus>;
  /** Can the token read Zone Analytics (GraphQL) for this zone? */
  checkAnalytics(zoneId: string): Promise<CfTokenStatus>;
  /**
   * Request analytics grouped by client address, status and path for one host and path prefix. Dimensions the zone's
   * plan does not offer are left out (and named in `unavailable`); the rows then carry null for them.
   */
  pathTraffic(q: CfTrafficQuery): Promise<{ rows: CfTrafficRow[]; unavailable: string[] }>;
  /** Zones the token can see (for the account, when an account id is set). */
  listZones(): Promise<CfZone[]>;
  /** CNAME records Runway manages in a zone (the ones carrying DNS_COMMENT). */
  listManagedCnames(zoneId: string): Promise<CfDnsRecord[]>;
  /** The CNAME for exactly this name, managed by Runway or not (to spot conflicts). */
  findRecord(zoneId: string, name: string): Promise<{ id: string; type: string; content: string; comment: string } | null>;
  /** Proxied CNAME to target, tagged with DNS_COMMENT. */
  createCname(zoneId: string, name: string, target: string): Promise<CfDnsRecord>;
  updateCname(zoneId: string, id: string, name: string, target: string): Promise<CfDnsRecord>;
  deleteRecord(zoneId: string, id: string): Promise<void>;
  /** The tunnel with this name, if it exists (and is not deleted). */
  findTunnel(name: string): Promise<CfTunnel | null>;
  /** A new remotely-managed tunnel. */
  createTunnel(name: string): Promise<CfTunnel>;
  /** The run token cloudflared needs. A secret: store it like one. */
  getTunnelToken(tunnelId: string): Promise<string>;
  /** Access applications whose name starts with ACCESS_NAME_PREFIX. */
  listAccessApps(): Promise<CfAccessApp[]>;
  createAccessApp(spec: CfAccessSpec): Promise<CfAccessApp>;
  updateAccessApp(id: string, spec: CfAccessSpec): Promise<CfAccessApp>;
  deleteAccessApp(id: string): Promise<void>;
  /** A new Access service token for the API and MCP paths (the secret is returned once). */
  createServiceToken(name: string): Promise<CfCreatedServiceToken>;
  deleteServiceToken(id: string): Promise<void>;
  /** Host names of the active certificate packs of a zone (`*.sub.example.com` for a wildcard). Rejects when Cloudflare refuses. */
  listCertificatePacks(zoneId: string): Promise<string[][]>;
  /** Replace the ingress rules of a remotely-managed tunnel. */
  putTunnelIngress(tunnelId: string, ingress: CfIngressRule[]): Promise<void>;
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

const BASE = "https://api.cloudflare.com/client/v4";

/** Request body for an Access application with one inline policy. */
export function accessBody(spec: CfAccessSpec): Record<string, unknown> {
  if (spec.decision === "service") {
    if (!spec.serviceTokenId) throw new Error("A service policy needs a service token id");
    return {
      name: spec.name,
      type: "self_hosted",
      destinations: spec.destinations.map((uri) => ({ type: "public", uri })),
      session_duration: "24h",
      app_launcher_visible: false,
      policies: [
        {
          name: "Runway: API service token",
          decision: "non_identity",
          precedence: 1,
          include: [{ service_token: { token_id: spec.serviceTokenId } }],
        },
      ],
    };
  }
  const allow = spec.decision === "allow";
  return {
    name: spec.name,
    type: "self_hosted",
    destinations: spec.destinations.map((uri) => ({ type: "public", uri })),
    session_duration: "24h",
    app_launcher_visible: false,
    ...(allow && spec.allowedIdps.length > 0
      ? { allowed_idps: spec.allowedIdps, auto_redirect_to_identity: spec.allowedIdps.length === 1 }
      : {}),
    policies: [
      {
        name: allow ? "Runway: allowed e-mail domains" : spec.ipRanges?.length ? "Runway: no login, listed IP ranges only (own check)" : "Runway: no login (own token check)",
        decision: allow ? "allow" : "bypass",
        precedence: 1,
        include: allow
          ? spec.emailDomains.map((domain) => ({ email_domain: { domain } }))
          : spec.ipRanges?.length
            ? spec.ipRanges.map((ip) => ({ ip: { ip } }))
            : [{ everyone: {} }],
      },
    ],
  };
}

/** What learning mode asks Cloudflare for per request group; a plan may refuse some of it (see `dimensions`). */
export const TRAFFIC_DIMENSIONS = ["clientIP", "clientAsn", "clientASNDescription", "clientCountryName", "edgeResponseStatus", "clientRequestPath"] as const;
const MAX_FIELD_RETRIES = 4;

export class CloudflareError extends Error {
  constructor(message: string, readonly status?: number, /** A GraphQL field the zone's plan does not give (not a rights problem). */ readonly fieldName?: string) {
    super(message);
    this.name = "CloudflareError";
  }
}

interface CfEnvelope<T> {
  success: boolean;
  result: T;
  errors?: Array<{ code?: number; message?: string }>;
  result_info?: { page: number; total_pages: number };
}

/** Real client. The token only ever goes into the Authorization header. */
export function createCloudflareApi(
  opts: { token: string; accountId?: string },
  fetchImpl: FetchLike = fetch
): CloudflareApi {
  async function call<T>(path: string, init: RequestInit = {}): Promise<CfEnvelope<T>> {
    const res = await fetchImpl(`${BASE}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${opts.token}`,
        "content-type": "application/json",
        ...(init.headers ?? {}),
      },
      signal: init.signal ?? AbortSignal.timeout(15_000),
    });
    let body: CfEnvelope<T> | undefined;
    try {
      body = (await res.json()) as CfEnvelope<T>;
    } catch {
      /* not JSON */
    }
    if (!res.ok || !body?.success) {
      const msg = body?.errors?.map((e) => e.message).filter(Boolean).join("; ");
      throw new CloudflareError(msg || `Cloudflare answered HTTP ${res.status}`, res.status);
    }
    return body;
  }

  /** One GraphQL query on httpRequestsAdaptiveGroups of a zone. Refusals (no right) come back as CloudflareError 403. */
  async function graphql(zoneId: string, args: string, selection: string): Promise<Array<Record<string, unknown>>> {
    if (!/^[0-9a-f]{32}$/i.test(zoneId)) throw new CloudflareError("Not a Cloudflare zone id.", 400);
    const query = `query { viewer { zones(filter: {zoneTag: "${zoneId}"}) { httpRequestsAdaptiveGroups(${args}) { ${selection} } } } }`;
    const res = await fetchImpl(`${BASE}/graphql`, {
      method: "POST",
      headers: { authorization: `Bearer ${opts.token}`, "content-type": "application/json" },
      body: JSON.stringify({ query }),
      signal: AbortSignal.timeout(30_000),
    });
    let body: { data?: { viewer?: { zones?: Array<{ httpRequestsAdaptiveGroups?: Array<Record<string, unknown>> }> } } | null; errors?: Array<{ message?: string }> | null } | undefined;
    try {
      body = (await res.json()) as typeof body;
    } catch {
      /* not JSON */
    }
    if (!res.ok || body?.errors?.length) {
      const msg = body?.errors?.map((e) => e.message).filter(Boolean).join("; ") || `Cloudflare answered HTTP ${res.status}`;
      // A field the plan does not give ("zone 'x' does not have access to the field 'clientasn' from the path") is
      // not a rights problem of the token: say which field, and let the caller ask again without it.
      const field = /does not have access to the field '([^']+)'/i.exec(msg)?.[1] ?? /cannot query field "([^"]+)"/i.exec(msg)?.[1];
      if (field) throw new CloudflareError(msg, 400, field);
      const denied = res.status === 401 || res.status === 403 || /not authori[sz]ed|authentication error|permission|does not have access to the (path|zone)/i.test(msg);
      throw new CloudflareError(denied ? `The token cannot read Zone Analytics (${msg})` : msg, denied ? 403 : res.status || 400);
    }
    const zone = body?.data?.viewer?.zones?.[0];
    if (!zone) throw new CloudflareError("The token cannot read Zone Analytics for this zone (zone not visible).", 403);
    return zone.httpRequestsAdaptiveGroups ?? [];
  }

  /**
   * httpRequestsAdaptiveGroups with the usual dimensions. When the plan refuses a dimension, ask again without it (an
   * AS number takes its description with it), at most MAX_FIELD_RETRIES times. A filter field the plan refuses, or the
   * address itself, is an error in plain words (never "the token cannot read").
   */
  async function dimensions(zoneId: string, args: string): Promise<{ groups: Array<Record<string, unknown>>; unavailable: string[] }> {
    let dims = [...TRAFFIC_DIMENSIONS];
    const unavailable: string[] = [];
    for (let attempt = 0; ; attempt++) {
      try {
        return { groups: await graphql(zoneId, args, `count dimensions { ${dims.join(" ")} }`), unavailable };
      } catch (err) {
        const field = err instanceof CloudflareError ? err.fieldName : undefined;
        if (!field || attempt >= MAX_FIELD_RETRIES) throw err;
        const lc = field.toLowerCase();
        if (/^(datetime|clientrequesthttphost|clientrequestpath)_/.test(lc)) {
          throw new CloudflareError(`Cloudflare does not allow filtering on '${field}' for this zone on its plan, so the callers of a path cannot be listed.`, 400, field);
        }
        const gone = dims.filter((d) => d.toLowerCase() === lc || (lc === "clientasn" && d === "clientASNDescription"));
        if (gone.length === 0 || gone.includes("clientIP")) {
          throw new CloudflareError(`Cloudflare does not give '${field}' on this zone's plan, so the callers cannot be listed.`, 400, field);
        }
        dims = dims.filter((d) => !gone.includes(d));
        unavailable.push(...gone);
      }
    }
  }

  const acct = () => {
    if (!opts.accountId) throw new CloudflareError("No account id is set.");
    return encodeURIComponent(opts.accountId);
  };
  type Rec = { id: string; name: string; type: string; content: string; comment?: string | null };
  const toRec = (r: Rec): CfDnsRecord => ({ id: r.id, name: r.name, content: r.content, comment: r.comment ?? "" });
  const body = (name: string, target: string) =>
    JSON.stringify({ type: "CNAME", name, content: target, proxied: true, ttl: 1, comment: DNS_COMMENT });

  return {
    async verifyToken() {
      try {
        const r = await call<{ status: string }>("/user/tokens/verify");
        return r.result.status === "active"
          ? { ok: true, message: "Token is active." }
          : { ok: false, message: `Token status is "${r.result.status}".` };
      } catch (err) {
        return { ok: false, message: err instanceof Error ? err.message : "Request failed." };
      }
    },
    async checkAnalytics(zoneId) {
      const end = new Date(Date.now() - 10 * 60_000);
      const since = new Date(end.getTime() - 3600_000);
      try {
        // The same dimensions and filter fields learning mode uses, so a plan limit shows here and not in a learning period.
        const r = await dimensions(zoneId, `limit: 1, filter: {datetime_geq: "${since.toISOString()}", datetime_lt: "${end.toISOString()}", clientRequestPath_like: "/%"}`);
        return { ok: true, message: r.unavailable.length ? `Zone Analytics can be read, but this plan does not give: ${r.unavailable.join(", ")}.` : "Zone Analytics can be read.", ...(r.unavailable.length ? { unavailable: r.unavailable } : {}) };
      } catch (err) {
        return { ok: false, message: err instanceof Error ? err.message : "Request failed." };
      }
    },
    async pathTraffic(q) {
      if (!/^[A-Za-z0-9.-]{1,253}$/.test(q.host) || !/^[A-Za-z0-9\-_.~/:@!$&'()+,;=]{1,200}$/.test(q.prefix)) return { rows: [], unavailable: [] };
      const filter =
        `datetime_geq: "${q.since.toISOString()}", datetime_lt: "${q.until.toISOString()}", ` +
        `clientRequestHTTPHost: "${q.host}", clientRequestPath_like: "${q.prefix}%"`;
      const { groups, unavailable } = await dimensions(q.zoneId, `limit: 10000, filter: {${filter}}, orderBy: [count_DESC]`);
      const rows = groups.flatMap((g) => {
        const d = (g.dimensions ?? {}) as Record<string, unknown>;
        if (typeof d.clientIP !== "string") return [];
        const asn = d.clientAsn === undefined || d.clientAsn === null ? null : Number(d.clientAsn);
        return [
          {
            ip: d.clientIP,
            asn: Number.isFinite(asn) ? asn : null,
            asnName: typeof d.clientASNDescription === "string" && d.clientASNDescription ? d.clientASNDescription : null,
            country: typeof d.clientCountryName === "string" && d.clientCountryName ? d.clientCountryName : null,
            status: Number(d.edgeResponseStatus) || 0,
            path: typeof d.clientRequestPath === "string" ? d.clientRequestPath : q.prefix,
            count: Number(g.count) || 0,
          },
        ];
      });
      return { rows, unavailable };
    },
    async listZones() {
      const zones: CfZone[] = [];
      for (let page = 1; page <= 20; page++) {
        const q = new URLSearchParams({ per_page: "50", page: String(page) });
        if (opts.accountId) q.set("account.id", opts.accountId);
        const r = await call<Array<{ id: string; name: string }>>(`/zones?${q}`);
        for (const z of r.result) zones.push({ id: z.id, name: z.name });
        if (!r.result_info || page >= r.result_info.total_pages) break;
      }
      return zones;
    },
    async listManagedCnames(zoneId) {
      const out: CfDnsRecord[] = [];
      for (let page = 1; page <= 50; page++) {
        const q = new URLSearchParams({ type: "CNAME", "comment.exact": DNS_COMMENT, per_page: "100", page: String(page) });
        const r = await call<Rec[]>(`/zones/${encodeURIComponent(zoneId)}/dns_records?${q}`);
        out.push(...r.result.map(toRec));
        if (!r.result_info || page >= r.result_info.total_pages) break;
      }
      return out;
    },
    async findRecord(zoneId, name) {
      const q = new URLSearchParams({ name, per_page: "5" });
      const r = await call<Rec[]>(`/zones/${encodeURIComponent(zoneId)}/dns_records?${q}`);
      const x = r.result[0];
      return x ? { id: x.id, type: x.type, content: x.content, comment: x.comment ?? "" } : null;
    },
    async createCname(zoneId, name, target) {
      const r = await call<Rec>(`/zones/${encodeURIComponent(zoneId)}/dns_records`, { method: "POST", body: body(name, target) });
      return toRec(r.result);
    },
    async updateCname(zoneId, id, name, target) {
      const r = await call<Rec>(`/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(id)}`, { method: "PUT", body: body(name, target) });
      return toRec(r.result);
    },
    async deleteRecord(zoneId, id) {
      await call(`/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(id)}`, { method: "DELETE" });
    },
    async listCertificatePacks(zoneId) {
      const r = await call<Array<{ status?: string; hosts?: string[] }>>(`/zones/${encodeURIComponent(zoneId)}/ssl/certificate_packs?status=all`);
      return r.result.filter((p) => p.status === "active" && Array.isArray(p.hosts)).map((p) => p.hosts!.map(String));
    },
    async findTunnel(name) {
      const q = new URLSearchParams({ name, is_deleted: "false" });
      const r = await call<Array<{ id: string; name: string }>>(`/accounts/${acct()}/cfd_tunnel?${q}`);
      const t = r.result.find((x) => x.name === name);
      return t ? { id: t.id, name: t.name } : null;
    },
    async createTunnel(name) {
      const r = await call<{ id: string; name: string }>(`/accounts/${acct()}/cfd_tunnel`, {
        method: "POST",
        body: JSON.stringify({ name, config_src: "cloudflare" }),
      });
      return { id: r.result.id, name: r.result.name };
    },
    async getTunnelToken(tunnelId) {
      const r = await call<string>(`/accounts/${acct()}/cfd_tunnel/${encodeURIComponent(tunnelId)}/token`);
      return r.result;
    },
    async putTunnelIngress(tunnelId, ingress) {
      await call(`/accounts/${acct()}/cfd_tunnel/${encodeURIComponent(tunnelId)}/configurations`, {
        method: "PUT",
        body: JSON.stringify({ config: { ingress } }),
      });
    },
    async listAccessApps() {
      const out: CfAccessApp[] = [];
      for (let page = 1; page <= 50; page++) {
        const q = new URLSearchParams({ per_page: "100", page: String(page) });
        const r = await call<Array<{ id: string; name: string; aud: string }>>(`/accounts/${acct()}/access/apps?${q}`);
        for (const a of r.result) if (a.name?.startsWith(ACCESS_NAME_PREFIX)) out.push({ id: a.id, name: a.name, aud: a.aud });
        if (!r.result_info || page >= r.result_info.total_pages) break;
      }
      return out;
    },
    async createAccessApp(spec) {
      const r = await call<{ id: string; name: string; aud: string }>(`/accounts/${acct()}/access/apps`, { method: "POST", body: JSON.stringify(accessBody(spec)) });
      return { id: r.result.id, name: r.result.name, aud: r.result.aud };
    },
    async updateAccessApp(id, spec) {
      const r = await call<{ id: string; name: string; aud: string }>(`/accounts/${acct()}/access/apps/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(accessBody(spec)) });
      return { id: r.result.id, name: r.result.name, aud: r.result.aud };
    },
    async deleteAccessApp(id) {
      await call(`/accounts/${acct()}/access/apps/${encodeURIComponent(id)}`, { method: "DELETE" });
    },
    async createServiceToken(name) {
      const r = await call<{ id: string; client_id: string; client_secret: string }>(`/accounts/${acct()}/access/service_tokens`, {
        method: "POST",
        body: JSON.stringify({ name, duration: "8760h" }),
      });
      return { id: r.result.id, clientId: r.result.client_id, clientSecret: r.result.client_secret };
    },
    async deleteServiceToken(id) {
      await call(`/accounts/${acct()}/access/service_tokens/${encodeURIComponent(id)}`, { method: "DELETE" });
    },
  };
}
