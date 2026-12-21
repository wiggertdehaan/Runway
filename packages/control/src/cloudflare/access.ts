import { createHash } from "node:crypto";
import { db } from "../db/index.js";
import { ACCESS_NAME_PREFIX, type CfAccessSpec, type CloudflareApi } from "./api.js";
import { parseEmailDomains } from "./config.js";
import { domainForHost, type CfDomain } from "./domains.js";
import { parseStoredList } from "./public-paths.js";

/** Paths of the dashboard host that have their own token check and must not sit behind a browser login. */
export const DASHBOARD_BYPASS_PATHS = ["/api/v1", "/mcp", "/llms.txt"] as const;

export function accessName(host: string, suffix = ""): string {
  return `${ACCESS_NAME_PREFIX}${host.toLowerCase()}${suffix}`;
}

export interface AccessPolicyInput {
  emailDomains: string[];
  allowedIdps: string[];
}

/** The paths that stay behind a Cloudflare service token while that option is on (llms.txt stays public). */
export const API_SERVICE_PATHS = ["/api/v1", "/mcp"] as const;
export const DOCS_PATHS = ["/llms.txt"] as const;

/**
 * The Access applications of the dashboard: one that lets in the allowed
 * e-mail domains, and one that leaves the token-guarded API paths (REST, MCP,
 * llms.txt) alone. Access picks the most specific path, so the second wins on
 * its paths. Those paths keep their own Bearer-token checks and rate limits.
 *
 * With `apiServiceTokenId` (an instance option, off by default) /api/v1 and /mcp are NOT
 * bypassed: they sit behind Access with a policy that only lets in requests carrying that
 * service token (CF-Access-Client-Id / -Secret). The Runway token stays required on top.
 * Only llms.txt, the public instructions, stays open.
 */
export function dashboardAccessSpecs(host: string, policy: AccessPolicyInput, apiServiceTokenId?: string): CfAccessSpec[] {
  const h = host.toLowerCase();
  const main: CfAccessSpec = { name: accessName(h), destinations: [h], decision: "allow", emailDomains: policy.emailDomains, allowedIdps: policy.allowedIdps };
  if (apiServiceTokenId) {
    return [
      main,
      { name: accessName(h, " (api)"), destinations: API_SERVICE_PATHS.map((p) => `${h}${p}`), decision: "service", serviceTokenId: apiServiceTokenId, emailDomains: [], allowedIdps: [] },
      { name: accessName(h, " (docs)"), destinations: DOCS_PATHS.map((p) => `${h}${p}`), decision: "bypass", emailDomains: [], allowedIdps: [] },
    ];
  }
  return [
    main,
    { name: accessName(h, " (api)"), destinations: DASHBOARD_BYPASS_PATHS.map((p) => `${h}${p}`), decision: "bypass", emailDomains: [], allowedIdps: [] },
  ];
}

export function specHash(spec: CfAccessSpec): string {
  const norm = {
    n: spec.name,
    d: [...spec.destinations].sort(),
    k: spec.decision,
    t: spec.serviceTokenId ?? "",
    e: [...spec.emailDomains].sort(),
    i: [...spec.allowedIdps].sort(),
    ...(spec.ipRanges?.length ? { r: [...spec.ipRanges].sort() } : {}),
  };
  return createHash("sha256").update(JSON.stringify(norm)).digest("hex");
}

/**
 * Does this instance own the application? An account can hold the Access
 * applications of several Runways; each may only delete its own, and "own"
 * means the hostname in the name sits inside one of this instance's domains.
 */
export function ownsAccessName(name: string, domains: CfDomain[]): boolean {
  if (!name.startsWith(ACCESS_NAME_PREFIX)) return false;
  const host = name.slice(ACCESS_NAME_PREFIX.length).split(" ")[0] ?? "";
  return !!domainForHost(host, domains);
}

export function getAccessAud(name: string): string | undefined {
  const r = db.prepare(`SELECT aud FROM cf_access_apps WHERE name = ?`).get(name) as { aud: string } | undefined;
  return r?.aud;
}

function rows(): Map<string, { access_id: string; aud: string; spec_hash: string }> {
  const all = db.prepare(`SELECT name, access_id, aud, spec_hash FROM cf_access_apps`).all() as Array<{ name: string; access_id: string; aud: string; spec_hash: string }>;
  return new Map(all.map((r) => [r.name, r]));
}

export interface AccessSyncResult {
  created: string[];
  updated: string[];
  deleted: string[];
  failed: Array<{ name: string; message: string }>;
}

const msg = (err: unknown) => (err instanceof Error ? err.message : "Request failed.");

/**
 * Make the Access applications in Cloudflare match `desired`. Only
 * applications named "runway: <host>" with a host in this instance's domains are ever deleted. An application is
 * updated when its spec changed since the last sync or when it vanished from
 * Cloudflare (then it is created again, and gets a new audience tag).
 */
export async function syncAccess(api: CloudflareApi, desired: CfAccessSpec[], domains: CfDomain[]): Promise<AccessSyncResult> {
  const res: AccessSyncResult = { created: [], updated: [], deleted: [], failed: [] };
  const remote = new Map((await api.listAccessApps()).map((a) => [a.name, a]));
  const known = rows();
  const upsert = db.prepare(
    `INSERT INTO cf_access_apps (name, access_id, aud, spec_hash) VALUES (?, ?, ?, ?)
     ON CONFLICT(name) DO UPDATE SET access_id = excluded.access_id, aud = excluded.aud, spec_hash = excluded.spec_hash`
  );
  const wanted = new Set<string>();
  for (const spec of desired) {
    wanted.add(spec.name);
    const hash = specHash(spec);
    const r = remote.get(spec.name);
    const k = known.get(spec.name);
    try {
      if (!r) {
        const a = await api.createAccessApp(spec);
        upsert.run(spec.name, a.id, a.aud, hash);
        res.created.push(spec.name);
      } else if (!k || k.spec_hash !== hash || k.access_id !== r.id) {
        const a = await api.updateAccessApp(r.id, spec);
        upsert.run(spec.name, a.id, a.aud, hash);
        res.updated.push(spec.name);
      } else if (k.aud !== r.aud) {
        upsert.run(spec.name, r.id, r.aud, hash);
      }
    } catch (err) {
      res.failed.push({ name: spec.name, message: msg(err) });
    }
  }
  // Runway's own applications that are no longer wanted (an app switched off or deleted).
  for (const r of remote.values()) {
    if (wanted.has(r.name) || !ownsAccessName(r.name, domains)) continue;
    try {
      await api.deleteAccessApp(r.id);
      db.prepare(`DELETE FROM cf_access_apps WHERE name = ?`).run(r.name);
      res.deleted.push(r.name);
    } catch (err) {
      res.failed.push({ name: r.name, message: msg(err) });
    }
  }
  return res;
}

export interface AccessApp {
  id?: string;
  domain: string | null;
  custom_domain: string | null;
  status: string;
  cf_access: number | null;
  cf_access_domains: string | null;
  /** JSON list of public path prefixes and of IP ranges (see public-paths.ts). */
  public_paths?: string | null;
  public_ip_ranges?: string | null;
}

/** Access is the default for every app once Cloudflare is on; 0 is a deliberate "public". */
export function appUsesAccess(app: Pick<AccessApp, "cf_access">): boolean {
  return app.cf_access !== 0;
}

/**
 * The Access application of one app: its generated host and its custom
 * domain, as destinations, but only those inside this instance's domains. Named
 * after the first such host, so the name says which instance owns it.
 */
export function appAccessSpec(app: AccessApp, domains: CfDomain[], inherited: AccessPolicyInput): CfAccessSpec | null {
  if (!appUsesAccess(app)) return null;
  const hosts = [app.domain, app.custom_domain]
    .filter((h): h is string => !!h)
    .map((h) => h.toLowerCase())
    .filter((h) => !!domainForHost(h, domains));
  if (hosts.length === 0) return null;
  const own = parseEmailDomains(app.cf_access_domains ?? "");
  return {
    name: accessName(hosts[0]!),
    destinations: hosts,
    decision: "allow",
    emailDomains: own.length > 0 ? own : inherited.emailDomains,
    allowedIdps: inherited.allowedIdps,
  };
}

/** The name an app's Access application has, if it has one. */
export function appAccessName(app: AccessApp, domains: CfDomain[]): string | null {
  return appAccessSpec(app, domains, { emailDomains: [], allowedIdps: [] })?.name ?? null;
}

/**
 * The second Access application of an app with public paths: its hosts + each path prefix as destinations, a
 * bypass policy (everyone, or only the listed IP ranges). Access picks the most specific destination, so it wins
 * on those paths and the app's own login application keeps the rest. Only exists while the app itself uses Access
 * (an app that is public needs no exception) and has at least one path.
 */
export function appPublicPathsSpec(app: AccessApp, domains: CfDomain[]): CfAccessSpec | null {
  const main = appAccessSpec(app, domains, { emailDomains: [], allowedIdps: [] });
  const paths = parseStoredList(app.public_paths);
  if (!main || paths.length === 0) return null;
  const ips = parseStoredList(app.public_ip_ranges);
  return {
    name: accessName(main.destinations[0]!, " (public)"),
    destinations: main.destinations.flatMap((h) => paths.map((p) => `${h}${p}`)),
    decision: "bypass",
    emailDomains: [],
    allowedIdps: [],
    ...(ips.length > 0 ? { ipRanges: ips } : {}),
  };
}
