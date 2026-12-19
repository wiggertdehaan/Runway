/**
 * GET /auth/basic/:appId, the endpoint Traefik's forwardAuth calls for every
 * request to an app with basic auth (see deploy/gateway.ts). Traefik serves the
 * request on a 200 and otherwise sends our answer (status, headers) to the
 * visitor. Like /auth/verify it is for Traefik only: the dashboard host answers
 * 404 for it (middleware/internal-routes.ts and the gateway's control-internal
 * router), and anything unexpected is a "no".
 */
import { cloudflareVisitorIp } from "../middleware/rate-limit.js";
import { randomBytes } from "node:crypto";
import bcrypt from "bcryptjs";
import { Hono } from "hono";
import { getApp } from "../db/apps.js";
import { getSetting, setSetting } from "../db/settings.js";
import { BasicAuthGate, visitorIp } from "../auth/basic-gate.js";
import { proxyDepthFromEnv } from "../util/basic-auth.js";

let secret: Buffer | null = null;

/** The signing secret of trusted-device cookies: made once, kept in the settings table. */
export function cookieSecret(): Buffer {
  if (secret) return secret;
  let hex = getSetting("basic_auth_cookie_secret");
  if (!hex || !/^[0-9a-f]{64}$/.test(hex)) {
    hex = randomBytes(32).toString("hex");
    setSetting("basic_auth_cookie_secret", hex);
  }
  secret = Buffer.from(hex, "hex");
  return secret;
}

export const basicGate = new BasicAuthGate({
  now: Date.now,
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  compare: (password, hash) => bcrypt.compare(password, hash),
  secret: cookieSecret,
});

export const basicGateRoutes = new Hono();

const CHALLENGE = 'Basic realm="Runway", charset="UTF-8"';

basicGateRoutes.get("/auth/basic/:appId", async (c) => {
  c.header("Cache-Control", "no-store");
  try {
    const app = getApp(c.req.param("appId"));
    // A stale route file for an app that no longer has basic auth, or has SSO
    // instead, must not become an open door.
    if (!app || app.deleted_at || !app.basic_auth_enabled || !app.basic_auth_htpasswd || app.sso_enabled) {
      return c.text("Forbidden", 403);
    }
    const result = await basicGate.check({
      app: { id: app.id, htpasswd: app.basic_auth_htpasswd },
      authorization: c.req.header("authorization"),
      cookie: c.req.header("cookie"),
      ip: cloudflareVisitorIp(c) ?? visitorIp(c.req.header("x-forwarded-for"), proxyDepthFromEnv()),
    });
    switch (result.action) {
      case "allow":
        if (result.setCookie) c.header("Set-Cookie", result.setCookie);
        return c.body(null, 200);
      case "challenge":
      case "wrong":
        c.header("WWW-Authenticate", CHALLENGE);
        return c.text("Authentication required", 401);
      case "locked":
      case "busy":
        c.header("Retry-After", String(result.retryAfterSec));
        return c.text("Too many attempts. Try again later.", 429);
    }
  } catch (err) {
    // Fail closed: an error while deciding is a "no".
    console.error("[basic-gate] error:", (err as Error).message);
    return c.text("Forbidden", 403);
  }
});
