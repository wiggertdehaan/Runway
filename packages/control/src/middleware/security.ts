import { createHash } from "node:crypto";
import type { Context, Next } from "hono";
import { GOOGLE, MICROSOFT } from "../auth/oauth.js";
import { CLIENT_JS, PREPAINT_JS } from "../ui/client.js";
import { PALETTE_JS } from "../ui/palette.js";

/**
 * The only inline scripts a page carries are three fixed strings of this program (theme before
 * first paint, the page's own behaviour, the command palette). They are allowed by HASH, so a script
 * that gets into a page through a missed escape does not run: `script-src` has no 'unsafe-inline'.
 * Event handlers are not allowed at all (see ui/client.ts: handlers are data- attributes).
 */
export const INLINE_SCRIPT_HASHES: readonly string[] = [PREPAINT_JS, CLIENT_JS, PALETTE_JS].map(
  (js) => `'sha256-${createHash("sha256").update(js, "utf8").digest("base64")}'`
);

/**
 * Where a form on our pages may send the browser. Chromium also applies this to the redirects that
 * follow a submission, and the sign-in with Google or Microsoft starts as a POST that redirects to
 * the provider: those two origins are named, nothing else is.
 */
export const FORM_ACTION_ORIGINS: readonly string[] = [GOOGLE.authUrl, MICROSOFT.authUrl].map((u) => new URL(u).origin);

export function contentSecurityPolicy(): string {
  return [
    "default-src 'self'",
    `script-src 'self' ${INLINE_SCRIPT_HASHES.join(" ")}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    `form-action 'self' ${FORM_ACTION_ORIGINS.join(" ")}`,
    "frame-ancestors 'none'",
  ].join("; ");
}

/**
 * Set baseline security response headers on every HTML/JSON response.
 * These aren't magic — they nudge modern browsers into stricter behavior
 * and keep Chrome from flagging forms with password fields as "not secure"
 * on HTTPS pages that lack HSTS.
 */
export async function securityHeaders(c: Context, next: Next) {
  await next();

  // HSTS — tell browsers (and Chrome's HTTPS-first heuristics) that
  // this host is HTTPS-only. 1 year; do not set `preload` or
  // `includeSubDomains` without explicit user consent because apps
  // deployed under the same base domain may still be bootstrapping.
  c.header("Strict-Transport-Security", "max-age=31536000");

  // Prevent authenticated HTML/JSON responses (which include API keys,
  // OAuth client secrets, TOTP secrets, backup codes) from being
  // written to disk by browsers or shared proxy caches. Session-bearing
  // requests are identified by the presence of the session cookie —
  // this is intentionally coarser than "c.get('user')" because error
  // responses short-circuit before the user is loaded.
  const hasSessionCookie =
    c.req.header("cookie")?.includes("runway_session=") ?? false;
  // Versioned static assets (/assets/*) are public and immutable, so they
  // keep their own Cache-Control instead of being forced to no-store.
  // The favicon is public and the same for everyone, so it may be cached too.
  if (hasSessionCookie && !c.req.path.startsWith("/assets/") && c.req.path !== "/favicon.svg") {
    c.header("Cache-Control", "no-store");
  }

  // Block MIME sniffing so an HTML-looking response served with a
  // different content-type cannot be reinterpreted.
  c.header("X-Content-Type-Options", "nosniff");

  // Reduce referrer leakage to third parties (htmx is self-hosted, but apps link out).
  c.header("Referrer-Policy", "strict-origin-when-cross-origin");

  // Do not render the dashboard inside a frame of another origin.
  c.header("X-Frame-Options", "DENY");

  // CSP: self-hosted resources only (htmx is served from /assets, no third-party script origin).
  // Inline STYLES are still needed for the server-rendered HTML; inline SCRIPTS are only the three
  // fixed ones, by hash; no inline event handlers, no plugins, no <base>, forms only to ourselves.
  c.header("Content-Security-Policy", contentSecurityPolicy());
}
