import type { Context, Next } from "hono";
import { accessName, getAccessAud, DASHBOARD_BYPASS_PATHS } from "../cloudflare/access.js";
import { getCfConfig, isCfEnabled } from "../cloudflare/config.js";
import { cachedJwksFetcher, verifyAccessJwt, type JwksFetcher } from "../cloudflare/jwt.js";

let fetchKeys: JwksFetcher = cachedJwksFetcher();
/** Tests inject their own key source. */
export function setJwksFetcher(f: JwksFetcher | null): void {
  fetchKeys = f ?? cachedJwksFetcher();
}

export function hostOf(c: Context): string {
  return (c.req.header("host") ?? "").toLowerCase().replace(/:\d+$/, "");
}

export function isBypassPath(path: string): boolean {
  return DASHBOARD_BYPASS_PATHS.some((p) => path === p || path.startsWith(p.endsWith(".txt") ? p : `${p}/`));
}

/**
 * With Cloudflare on, the dashboard host only answers requests that carry a
 * valid Access JWT, so going round the tunnel (straight to Traefik on 443)
 * gets nothing. Never locks anyone out by accident:
 *  - off when Cloudflare is off (the default): one settings read, then next();
 *  - off until the Access application of the dashboard exists (its audience is unknown);
 *  - off with RUNWAY_CF_ENFORCE=0, the emergency brake;
 *  - the token-guarded paths (REST, MCP, llms.txt) are exempt, like in Access.
 * A verified request is marked so the visitor address from Cloudflare may be trusted.
 */
export async function cfAccessGuard(c: Context, next: Next) {
  if (!isCfEnabled() || process.env.RUNWAY_CF_ENFORCE === "0") return next();
  const dash = process.env.DASHBOARD_DOMAIN?.toLowerCase();
  if (!dash || hostOf(c) !== dash || isBypassPath(c.req.path)) return next();
  const aud = getAccessAud(accessName(dash));
  const team = getCfConfig().teamDomain;
  if (!aud || !team) return next();
  const r = await verifyAccessJwt(c.req.header("cf-access-jwt-assertion"), { teamDomain: team, aud, fetchKeys });
  if (!r.ok) {
    return c.text("Forbidden: this dashboard is only reachable through Cloudflare Access.", 403);
  }
  (c as Context & { set: (k: string, v: unknown) => void }).set("cfVerified", true);
  return next();
}
