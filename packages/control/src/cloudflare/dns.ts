import { DNS_COMMENT, type CfDnsRecord, type CloudflareApi } from "./api.js";
import { domainForHost, type CfDomain, type DomainRole } from "./domains.js";
import { hostsWithoutCertificate } from "./ssl.js";

/** A hostname Runway wants in DNS, and the role of the domain it must sit in. */
export interface DesiredHost {
  host: string;
  role: DomainRole;
}

/**
 * Which hostnames Runway wants to see in Cloudflare DNS, from what the
 * instance already knows: the dashboard host, each app's generated hostname
 * and each app's custom domain. A host is only wanted when its domain is
 * managed AND carries the matching role: a domain added as "own" never gets
 * records for generated app hosts.
 */
export function desiredHosts(
  input: {
    dashboardHost?: string | null;
    apps: Array<{ domain: string | null; custom_domain: string | null; status: string }>;
  },
  domains: CfDomain[]
): DesiredHost[] {
  const out = new Map<string, DesiredHost>();
  const add = (host: string | null | undefined, role: DomainRole) => {
    if (!host) return;
    const h = host.toLowerCase();
    const d = domainForHost(h, domains);
    if (d && d.roles.includes(role)) out.set(h, { host: h, role });
  };
  add(input.dashboardHost, "dashboard");
  for (const a of input.apps) {
    // Quarantined apps keep their hostname (the maintenance page is served there).
    add(a.domain, "apps");
    add(a.custom_domain, "own");
  }
  return [...out.values()].sort((a, b) => a.host.localeCompare(b.host));
}

export type DnsAction =
  | { kind: "create"; zoneId: string; host: string }
  | { kind: "update"; zoneId: string; host: string; recordId: string }
  | { kind: "delete"; zoneId: string; host: string; recordId: string }
  | { kind: "keep"; zoneId: string; host: string }
  /** Not published: the host is deeper than one level under its zone and no certificate covers it (see ssl.ts). */
  | { kind: "blocked"; zoneId: string; host: string }
  /** A record for this name exists that Runway did not make: never overwritten. */
  | { kind: "conflict"; zoneId: string; host: string; existing: string };

/**
 * Pure planner. `managed` is what Runway's own records look like now (per
 * zone); `foreign` says, for desired hosts that have no managed record, what
 * else already sits on that name. Records Runway did not make are never
 * updated or deleted.
 */
export function planDns(
  desired: DesiredHost[],
  domains: CfDomain[],
  target: string,
  managed: Map<string, CfDnsRecord[]>,
  foreign: Map<string, string>,
  blocked: Set<string> = new Set()
): DnsAction[] {
  const actions: DnsAction[] = [];
  const wanted = new Set<string>();
  for (const { host } of desired) {
    const zone = domainForHost(host, domains);
    if (!zone) continue;
    wanted.add(host);
    const rec = (managed.get(zone.zoneId) ?? []).find((r) => r.name.toLowerCase() === host);
    if (blocked.has(host)) {
      // Nothing new is published for it. A record Runway already made stays as it is: pulling it
      // would turn a "cannot be confirmed" into an outage for a host that may well work.
      actions.push(rec ? { kind: "keep", zoneId: zone.zoneId, host } : { kind: "blocked", zoneId: zone.zoneId, host });
    } else if (rec) {
      actions.push(rec.content.toLowerCase() === target.toLowerCase() ? { kind: "keep", zoneId: zone.zoneId, host } : { kind: "update", zoneId: zone.zoneId, host, recordId: rec.id });
    } else if (foreign.has(host)) {
      actions.push({ kind: "conflict", zoneId: zone.zoneId, host, existing: foreign.get(host)! });
    } else {
      actions.push({ kind: "create", zoneId: zone.zoneId, host });
    }
  }
  for (const zone of domains) {
    for (const rec of managed.get(zone.zoneId) ?? []) {
      if (!wanted.has(rec.name.toLowerCase())) actions.push({ kind: "delete", zoneId: zone.zoneId, host: rec.name.toLowerCase(), recordId: rec.id });
    }
  }
  return actions;
}

export function tunnelTarget(tunnelId: string): string {
  return `${tunnelId}.cfargotunnel.com`;
}

export interface DnsSyncResult {
  actions: DnsAction[];
  /** Hosts whose Cloudflare call failed, with a message that never holds the token. */
  failed: Array<{ host: string; message: string }>;
  /** Hosts that were not published for lack of a certificate (and no administrator confirmation). */
  blocked: string[];
}

/**
 * Bring Cloudflare DNS in line with the desired hosts. `dryRun` only plans.
 * Every record Runway writes carries DNS_COMMENT; anything without it is left
 * alone, and a name that already holds somebody else's record is reported as a
 * conflict instead of being overwritten.
 */
export async function syncDns(
  api: CloudflareApi,
  input: {
    desired: DesiredHost[];
    domains: CfDomain[];
    tunnelId: string;
    dryRun?: boolean;
    /** Parents (`runway.example.app`) an administrator confirmed to publish without a covering certificate. */
    deepAck?: string[];
  }
): Promise<DnsSyncResult> {
  const target = tunnelTarget(input.tunnelId);
  const managed = new Map<string, CfDnsRecord[]>();
  for (const d of input.domains) managed.set(d.zoneId, await api.listManagedCnames(d.zoneId));
  const foreign = new Map<string, string>();
  for (const { host } of input.desired) {
    const zone = domainForHost(host, input.domains);
    if (!zone) continue;
    if ((managed.get(zone.zoneId) ?? []).some((r) => r.name.toLowerCase() === host)) continue;
    const other = await api.findRecord(zone.zoneId, host);
    if (other) foreign.set(host, `${other.type} ${other.content}`);
  }
  const blocked = new Set((await hostsWithoutCertificate(api, input.desired.map((d) => d.host), input.domains, input.deepAck)).map((d) => d.host));
  const actions = planDns(input.desired, input.domains, target, managed, foreign, blocked);
  const failed: DnsSyncResult["failed"] = [];
  const blockedList = actions.filter((a) => a.kind === "blocked").map((a) => a.host);
  if (input.dryRun) return { actions, failed, blocked: blockedList };
  for (const a of actions) {
    try {
      if (a.kind === "create") await api.createCname(a.zoneId, a.host, target);
      else if (a.kind === "update") await api.updateCname(a.zoneId, a.recordId, a.host, target);
      else if (a.kind === "delete") await api.deleteRecord(a.zoneId, a.recordId);
    } catch (err) {
      failed.push({ host: a.host, message: err instanceof Error ? err.message : "Request failed." });
    }
  }
  return { actions, failed, blocked: blockedList };
}

export { DNS_COMMENT };
