import { db } from "../db/index.js";

/**
 * Domains (Cloudflare zones) Runway may manage, each with one or more roles:
 *   dashboard - the dashboard's own hostname (DASHBOARD_DOMAIN) lives here
 *   apps      - the base domain app subdomains are made on
 *   own       - custom domains of single apps
 * A role set instead of one role, because the usual setup is one domain that
 * is both dashboard and app base (runway.example.app and *.example.app).
 */
export const DOMAIN_ROLES = ["dashboard", "apps", "own"] as const;
export type DomainRole = (typeof DOMAIN_ROLES)[number];

export interface CfDomain {
  zoneId: string;
  name: string;
  roles: DomainRole[];
}

export function parseRoles(input: unknown): DomainRole[] {
  const list = Array.isArray(input) ? input : String(input ?? "").split(",");
  const out: DomainRole[] = [];
  for (const r of list) {
    const v = String(r).trim();
    if ((DOMAIN_ROLES as readonly string[]).includes(v) && !out.includes(v as DomainRole)) out.push(v as DomainRole);
  }
  return out;
}

type Row = { zone_id: string; name: string; roles: string };
const toDomain = (r: Row): CfDomain => ({ zoneId: r.zone_id, name: r.name, roles: parseRoles(r.roles) });

export function listCfDomains(): CfDomain[] {
  return (db.prepare(`SELECT zone_id, name, roles FROM cf_domains ORDER BY name`).all() as Row[]).map(toDomain);
}

export function getCfDomain(zoneId: string): CfDomain | undefined {
  const r = db.prepare(`SELECT zone_id, name, roles FROM cf_domains WHERE zone_id = ?`).get(zoneId) as Row | undefined;
  return r ? toDomain(r) : undefined;
}

export function addCfDomain(zoneId: string, name: string, roles: DomainRole[]): void {
  db.prepare(
    `INSERT INTO cf_domains (zone_id, name, roles) VALUES (?, ?, ?)
     ON CONFLICT(zone_id) DO UPDATE SET name = excluded.name, roles = excluded.roles`
  ).run(zoneId, name.toLowerCase(), roles.join(","));
}

export function setCfDomainRoles(zoneId: string, roles: DomainRole[]): boolean {
  return db.prepare(`UPDATE cf_domains SET roles = ? WHERE zone_id = ?`).run(roles.join(","), zoneId).changes > 0;
}

export function removeCfDomain(zoneId: string): boolean {
  return db.prepare(`DELETE FROM cf_domains WHERE zone_id = ?`).run(zoneId).changes > 0;
}

/** The managed domain a hostname belongs to (longest matching suffix), if any. */
export function domainForHost(host: string, domains: CfDomain[]): CfDomain | undefined {
  const h = host.toLowerCase().replace(/\.$/, "");
  let best: CfDomain | undefined;
  for (const d of domains) {
    if (h === d.name || h.endsWith(`.${d.name}`)) {
      if (!best || d.name.length > best.name.length) best = d;
    }
  }
  return best;
}

/** The managed zone that holds the base domain with the "App base" role, or null. Pure. */
export function baseDomainZone(baseDomain: string, domains: CfDomain[]): CfDomain | null {
  const b = baseDomain.trim().toLowerCase();
  if (!b) return null;
  return domains.find((d) => d.roles.includes("apps") && (b === d.name || b.endsWith(`.${d.name}`))) ?? null;
}
