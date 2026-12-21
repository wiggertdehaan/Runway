/**
 * GET /auth/cf-access/:appId, the check Traefik's forwardAuth makes in front of
 * an app that sits behind Cloudflare Access (deploy/gateway.ts). A valid Access
 * JWT for THIS app's application is a 200; everything else is a 403, so a
 * request that skipped the tunnel and reached Traefik directly gets nothing.
 * While the application does not exist yet (its audience is unknown) the answer is 503:
 * closed, and saying why, never "open until it is ready".
 * Like /auth/verify it is for Traefik only (middleware/internal-routes.ts).
 */
import { Hono } from "hono";
import { appAccessName, getAccessAud } from "../cloudflare/access.js";
import { getCfConfig, isCfEnabled } from "../cloudflare/config.js";
import { listCfDomains } from "../cloudflare/domains.js";
import { cachedJwksFetcher, verifyAccessJwt, type JwksFetcher } from "../cloudflare/jwt.js";
import { getApp } from "../db/apps.js";
import { isPublicPath, parseStoredList } from "../cloudflare/public-paths.js";
import { recordOriginHit } from "../cloudflare/public-learn-run.js";
import { cloudflareVisitorIp } from "../middleware/rate-limit.js";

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
    if (!name) return c.text("Forbidden", 403);
    // A public path (an administrator's exception, its own check in the app): Cloudflare lets it through
    // without a login, so there is no JWT to ask for. Traefik passes the original address in X-Forwarded-Uri.
    if (isPublicPath(c.req.header("x-forwarded-uri"), parseStoredList(app.public_paths))) {
      // Learning with the origin fallback: note who calls (the address only counts when it provably came through the tunnel).
      recordOriginHit(app, c.req.header("x-forwarded-uri"), cloudflareVisitorIp(c), c.req.header("cf-ipcountry") ?? null);
      return c.body(null, 200);
    }
    if (!aud) return c.text("Access is not set up for this app yet. Try again in a minute.", 503);
    const r = await verifyAccessJwt(c.req.header("cf-access-jwt-assertion"), { teamDomain: team, aud, fetchKeys });
    return r.ok ? c.body(null, 200) : c.text("Forbidden", 403);
  } catch {
    return c.text("Forbidden", 403);
  }
});
