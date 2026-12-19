/**
 * GET /auth/cf-access/:appId, the check Traefik's forwardAuth makes in front of
 * an app that sits behind Cloudflare Access (deploy/gateway.ts). A valid Access
 * JWT for THIS app's application is a 200; everything else is a 403, so a
 * request that skipped the tunnel and reached Traefik directly gets nothing.
 * Like /auth/verify it is for Traefik only (middleware/internal-routes.ts).
 */
import { Hono } from "hono";
import { appAccessName, getAccessAud } from "../cloudflare/access.js";
import { getCfConfig, isCfEnabled } from "../cloudflare/config.js";
import { listCfDomains } from "../cloudflare/domains.js";
import { cachedJwksFetcher, verifyAccessJwt, type JwksFetcher } from "../cloudflare/jwt.js";
import { getApp } from "../db/apps.js";

let fetchKeys: JwksFetcher = cachedJwksFetcher();
export function setAppJwksFetcher(f: JwksFetcher | null): void {
  fetchKeys = f ?? cachedJwksFetcher();
}

export const cfAccessRoutes = new Hono();

cfAccessRoutes.get("/auth/cf-access/:appId", async (c) => {
  try {
    const app = getApp(c.req.param("appId"));
    const team = getCfConfig().teamDomain;
    if (!isCfEnabled() || !app || app.deleted_at || !team) return c.text("Forbidden", 403);
    const name = appAccessName(app, listCfDomains());
    const aud = name ? getAccessAud(name) : undefined;
    if (!aud) return c.text("Forbidden", 403);
    const r = await verifyAccessJwt(c.req.header("cf-access-jwt-assertion"), { teamDomain: team, aud, fetchKeys });
    return r.ok ? c.body(null, 200) : c.text("Forbidden", 403);
  } catch {
    return c.text("Forbidden", 403);
  }
});
