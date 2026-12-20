import type { CloudflareApi } from "./api.js";
import { domainForHost, type CfDomain } from "./domains.js";

/**
 * Cloudflare's free Universal SSL certificate covers the zone apex and ONE level
 * of subdomain (`example.app` and `*.example.app`). A host two levels down
 * (`app.runway.example.app`) gets a TLS handshake failure at the edge unless
 * Advanced Certificate Manager or Total TLS issued a certificate that covers it.
 */

/** Labels between a host and its zone: `a.example.app` in `example.app` is 1, `a.b.example.app` is 2. Pure. */
export function levelsUnderZone(host: string, zoneName: string): number {
  const h = host.toLowerCase().replace(/\.$/, "");
  const z = zoneName.toLowerCase();
  if (h === z || !h.endsWith(`.${z}`)) return 0;
  return h.slice(0, -(z.length + 1)).split(".").length;
}

/** Does this host sit deeper than Universal SSL reaches? Pure. */
export function isBeyondUniversalSsl(host: string, zoneName: string): boolean {
  return levelsUnderZone(host, zoneName) > 1;
}

/** The name a wildcard on this host would have to be (`*.runway.example.app` for `app.runway.example.app`). */
export function wildcardFor(host: string): string {
  const i = host.indexOf(".");
  return i < 0 ? host : `*.${host.slice(i + 1)}`;
}

/** The parent a deep host hangs under (`runway.example.app`): what an admin confirms. */
export function parentOf(host: string): string {
  const i = host.indexOf(".");
  return i < 0 ? host : host.slice(i + 1);
}

/** Is `host` covered by one of these certificate-pack host names (exact or one-level wildcard)? Pure. */
export function coveredByPackHosts(host: string, packHosts: string[]): boolean {
  const h = host.toLowerCase();
  const w = wildcardFor(h);
  return packHosts.some((p) => {
    const x = p.toLowerCase();
    return x === h || x === w;
  });
}

/**
 * Hosts of the certificate packs of a zone that are ready to serve. A failing call
 * (missing permission, outage) is "nothing known", never "covered".
 */
export async function certificateHosts(api: CloudflareApi, zoneId: string): Promise<string[]> {
  try {
    return (await api.listCertificatePacks(zoneId)).flat();
  } catch {
    return [];
  }
}

export interface DeepHost {
  host: string;
  zoneName: string;
  /** `runway.example.app`: the level an admin confirms. */
  parent: string;
}

/**
 * Of these hosts, the ones that would get no certificate: deeper than one level under their zone,
 * not covered by an ACM / Total TLS pack, and not confirmed by an administrator (`acked` holds
 * the parents that were confirmed). The pack lookup only happens for zones that have such a host.
 */
export async function hostsWithoutCertificate(
  api: CloudflareApi,
  hosts: string[],
  domains: CfDomain[],
  acked: string[] = []
): Promise<DeepHost[]> {
  const ack = new Set(acked.map((a) => a.toLowerCase()));
  const deep: Array<DeepHost & { zoneId: string }> = [];
  for (const raw of hosts) {
    const host = raw.toLowerCase();
    const zone = domainForHost(host, domains);
    if (!zone || !isBeyondUniversalSsl(host, zone.name)) continue;
    if (ack.has(parentOf(host))) continue;
    deep.push({ host, zoneName: zone.name, parent: parentOf(host), zoneId: zone.zoneId });
  }
  const packs = new Map<string, string[]>();
  const out: DeepHost[] = [];
  for (const d of deep) {
    if (!packs.has(d.zoneId)) packs.set(d.zoneId, await certificateHosts(api, d.zoneId));
    if (!coveredByPackHosts(d.host, packs.get(d.zoneId)!)) out.push({ host: d.host, zoneName: d.zoneName, parent: d.parent });
  }
  return out;
}

/** Same check for a base domain: its apps would be `<name>.<base>`. */
export async function baseDomainLacksCertificate(api: CloudflareApi, base: string, domains: CfDomain[], acked: string[] = []): Promise<DeepHost | null> {
  const b = base.trim().toLowerCase();
  const zone = domainForHost(b, domains);
  if (!zone) return null;
  // The apps live one label below the base, so the base itself being one level deep already makes apps two deep.
  const sample = `app.${b}`;
  const r = await hostsWithoutCertificate(api, [sample], domains, acked);
  return r[0] ? { host: b, zoneName: zone.name, parent: b } : null;
}

export const DEEP_HOST_MESSAGE =
  "Cloudflare's free Universal SSL certificate only covers one level under the zone. Visitors to these names get a TLS handshake failure until Advanced Certificate Manager or Total TLS covers them.";
