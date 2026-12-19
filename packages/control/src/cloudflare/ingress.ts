import type { CfIngressRule } from "./api.js";
import type { DesiredHost } from "./dns.js";

export const GATEWAY_ORIGIN = `https://${process.env.GATEWAY_CONTAINER || "runway-gateway"}:443`;

/**
 * Ingress rules for the tunnel: one per hostname, all to the gateway (Traefik)
 * so every existing router, middleware, SSO and basic-auth rule keeps working
 * unchanged. Traefik's certificate is not verified: the hop is inside the
 * Docker network, and with ports 80/443 closed Let's Encrypt cannot issue
 * anyway. The last rule is Cloudflare's required catch-all.
 */
export function buildIngress(hosts: DesiredHost[], origin = GATEWAY_ORIGIN): CfIngressRule[] {
  const seen = new Set<string>();
  const rules: CfIngressRule[] = [];
  for (const { host } of hosts) {
    if (seen.has(host)) continue;
    seen.add(host);
    rules.push({ hostname: host, service: origin, originRequest: { noTLSVerify: true, originServerName: host } });
  }
  rules.sort((a, b) => a.hostname!.localeCompare(b.hostname!));
  rules.push({ service: "http_status:404" });
  return rules;
}
