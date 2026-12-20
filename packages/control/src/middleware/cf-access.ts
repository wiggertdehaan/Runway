import type { Context, Next } from "hono";
import { normalizeHost } from "../auth/forward-auth.js";
import { requestHost } from "./internal-routes.js";
import { accessName, getAccessAud, API_SERVICE_PATHS, DASHBOARD_BYPASS_PATHS, DOCS_PATHS } from "../cloudflare/access.js";
import { getSetting } from "../db/settings.js";
import { getCfConfig, isCfEnabled } from "../cloudflare/config.js";
import { cachedJwksFetcher, verifyAccessJwt, type JwksFetcher } from "../cloudflare/jwt.js";

let fetchKeys: JwksFetcher = cachedJwksFetcher();
/** Tests inject their own key source. */
export function setJwksFetcher(f: JwksFetcher | null): void {
  fetchKeys = f ?? cachedJwksFetcher();
}

/**
 * The host a request was addressed to, in the one normal form used for every host check
 * (lower case, no port, no trailing dot). A guard that compared the raw header was skipped by
 * `Host: dashboard.example.org.`, which Traefik may still route to the dashboard.
 */
export function hostOf(c: Context): string {
  return requestHost(c.req.header("host"), c.req.url);
}

const underPath = (path: string, p: string) => path === p || path.startsWith(p.endsWith(".txt") ? p : `${p}/`);

/** Is this path exempt from the browser login? With the service-token option only the public docs are. */
export function isBypassPath(path: string, serviceMode = false): boolean {
  const list: readonly string[] = serviceMode ? DOCS_PATHS : DASHBOARD_BYPASS_PATHS;
  return list.some((p) => underPath(path, p));
}

/** With the service-token option on, /api/v1 and /mcp need the Access JWT of the service token. */
export function isServicePath(path: string): boolean {
  return API_SERVICE_PATHS.some((p) => underPath(path, p));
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
  const dash = normalizeHost(process.env.DASHBOARD_DOMAIN) || undefined;
  const serviceMode = !!getSetting("cf_api_service_token_id") && getSetting("cf_api_service_applied") === "1";
  if (!dash || hostOf(c) !== dash || isBypassPath(c.req.path, serviceMode)) return next();
  // In service mode the API paths belong to the "(api)" Access application, not the dashboard's.
  const aud = getAccessAud(serviceMode && isServicePath(c.req.path) ? accessName(dash, " (api)") : accessName(dash));
  const team = getCfConfig().teamDomain;
  if (!aud || !team) return next();
  const r = await verifyAccessJwt(c.req.header("cf-access-jwt-assertion"), { teamDomain: team, aud, fetchKeys });
  if (!r.ok) {
    return c.text(
      serviceMode && isServicePath(c.req.path)
        ? "Forbidden: the API is only reachable with this instance's Cloudflare service token."
        : "Forbidden: this dashboard is only reachable through Cloudflare Access.",
      403
    );
  }
  (c as Context & { set: (k: string, v: unknown) => void }).set("cfVerified", true);
  return next();
}
