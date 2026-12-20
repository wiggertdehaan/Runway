import type { Context, Next } from "hono";
import { requestCameThroughTunnel } from "../cloudflare/peer.js";
import { db } from "../db/index.js";
import { isIP } from "node:net";
import { visitorIp } from "../auth/basic-gate.js";
import { proxyDepthFromEnv } from "../util/basic-auth.js";
import { getCfConfig, isCfEnabled } from "../cloudflare/config.js";
import { logDeniedAudit } from "../db/audit.js";
import { sourceKey } from "../util/ip-key.js";

const DEFAULT_MAX_ATTEMPTS = 5;
const DEFAULT_WINDOW_MS = 15 * 60 * 1000;

// Coarse flood guard per source address. The allowance that matters is the one
// per key (token-limit.ts); this one only has to stop a single address from
// hammering the API, and many people can share one address, so it is generous.
const API_IP_DEFAULT = 600;
const API_WINDOW_MS = 60 * 1000;

function apiMaxRequests(): number {
  const raw = process.env.API_IP_RATE_LIMIT;
  if (raw && /^\d+$/.test(raw.trim())) {
    const n = Number(raw.trim());
    if (Number.isSafeInteger(n) && n >= 1) return Math.min(n, 1_000_000);
  }
  return API_IP_DEFAULT;
}

function ensureTable() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS rate_limits (
      key TEXT PRIMARY KEY,
      count INTEGER NOT NULL DEFAULT 1,
      first_attempt INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    )
  `);
}

let tableReady = false;
function init() {
  if (!tableReady) {
    ensureTable();
    tableReady = true;
  }
}

/**
 * Resolve the IP to key the rate limiter on. The earlier version
 * blindly trusted `X-Forwarded-For[0]`, which any unauthenticated
 * client could set from the outside — bypassing the lockout entirely
 * by rotating a header value per request. We now only trust XFF when
 * the direct connecting socket is on a Docker bridge (i.e. the only
 * real peer the app ever has is Traefik). Requests that somehow
 * reach this process directly from the public internet fall back to
 * the raw socket address.
 */
export function getClientIp(c: Context): string {
  const remote = getSocketRemoteAddress(c);
  // Optional (Cloudflare on): the visitor address Cloudflare saw, but only for a
  // request that provably came through Cloudflare. Otherwise a client could
  // choose its own address with a header.
  const cf = cloudflareVisitorIp(c);
  if (cf) return cf;
  if (remote && isTrustedProxy(remote)) {
    // NOT the leftmost entry: that is whatever the client wrote. Count from the
    // right, past the proxies we know about (RUNWAY_PROXY_DEPTH); with none
    // that is the address Traefik itself saw.
    const forwarded = c.req.header("x-forwarded-for");
    if (forwarded) {
      const ip = visitorIp(forwarded, proxyDepthFromEnv());
      if (ip !== "unknown") return ip;
    }
  }
  return remote ?? "unknown";
}

export function cloudflareVisitorIp(c: Context): string | null {
  if (!isCfEnabled()) return null;
  const header = c.req.header("cf-connecting-ip")?.trim();
  if (!header || !isIP(header)) return null;
  const verified = (c as Context & { get: (k: string) => unknown }).get("cfVerified") === true;
  // Believed only for a request that provably came out of the cloudflared container (cloudflare/peer.ts).
  // The "ports closed" tick is a statement, not proof: with a port still open, a header is whatever the client wrote.
  return verified || requestCameThroughTunnel(c.req.header("x-forwarded-for")) ? header : null;
}

function getSocketRemoteAddress(c: Context): string | null {
  // @hono/node-server surfaces the underlying IncomingMessage through
  // `c.env.incoming`. Guard every hop since other runtimes shape
  // `env` differently.
  const env = (c as unknown as { env?: { incoming?: any } }).env;
  const incoming = env?.incoming;
  const raw: unknown = incoming?.socket?.remoteAddress;
  if (typeof raw !== "string" || !raw) return null;
  // IPv4-mapped IPv6 ("::ffff:172.18.0.3") → normalise to the IPv4
  // form so the private-range check matches.
  const mapped = raw.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  return mapped ? mapped[1]! : raw;
}

function isTrustedProxy(ip: string): boolean {
  if (!isIP(ip)) return false;
  // Only Traefik (or another component on a Docker bridge) should be
  // calling us directly. All Docker-assigned bridge subnets fall
  // inside the ranges below. `127.0.0.1` is here so `pnpm dev`
  // against localhost still exercises the XFF code path in tests.
  return (
    ip === "127.0.0.1" ||
    ip === "::1" ||
    ip.startsWith("10.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip) ||
    ip.startsWith("192.168.")
  );
}

function getEntry(key: string, windowMs: number): { count: number; firstAttempt: number } | null {
  init();
  const now = Date.now();
  const row = db
    .prepare(`SELECT count, first_attempt FROM rate_limits WHERE key = ?`)
    .get(key) as { count: number; first_attempt: number } | undefined;

  if (!row) return null;
  if (now - row.first_attempt > windowMs) {
    db.prepare(`DELETE FROM rate_limits WHERE key = ?`).run(key);
    return null;
  }
  return { count: row.count, firstAttempt: row.first_attempt };
}

export function isRateLimited(
  ip: string,
  maxAttempts = DEFAULT_MAX_ATTEMPTS,
  windowMs = DEFAULT_WINDOW_MS
): boolean {
  const entry = getEntry(`login:${sourceKey(ip)}`, windowMs);
  if (!entry) return false;
  return entry.count >= maxAttempts;
}

export function recordFailedAttempt(
  ip: string,
  windowMs = DEFAULT_WINDOW_MS
): void {
  init();
  const now = Date.now();
  const key = `login:${sourceKey(ip)}`;
  const entry = getEntry(key, windowMs);

  if (!entry) {
    db.prepare(
      `INSERT OR REPLACE INTO rate_limits (key, count, first_attempt, updated_at)
       VALUES (?, 1, ?, ?)`
    ).run(key, now, now);
  } else {
    db.prepare(
      `UPDATE rate_limits SET count = count + 1, updated_at = ? WHERE key = ?`
    ).run(now, key);
  }
}

export function clearAttempts(ip: string): void {
  init();
  db.prepare(`DELETE FROM rate_limits WHERE key = ?`).run(`login:${sourceKey(ip)}`);
}

export function remainingLockoutSeconds(
  ip: string,
  windowMs = DEFAULT_WINDOW_MS
): number {
  const entry = getEntry(`login:${sourceKey(ip)}`, windowMs);
  if (!entry) return 0;
  const elapsed = Date.now() - entry.firstAttempt;
  if (elapsed > windowMs) return 0;
  return Math.ceil((windowMs - elapsed) / 1000);
}

export async function apiRateLimit(c: Context, next: Next) {
  if (!c.req.path.startsWith("/api/")) {
    return next();
  }

  init();
  const ip = getClientIp(c);
  const key = `api:${sourceKey(ip)}`;
  const now = Date.now();
  const entry = getEntry(key, API_WINDOW_MS);

  if (entry && entry.count >= apiMaxRequests()) {
    // S12: one counted row per source and window, not one line per refusal.
    try {
      logDeniedAudit({ actorType: "api-key", action: "api_rate_limited", ip });
    } catch (err) {
      console.error("audit write failed:", (err as Error).message);
    }
    const retry = Math.max(
      1,
      Math.ceil((API_WINDOW_MS - (now - entry.firstAttempt)) / 1000)
    );
    return c.json({ error: "Rate limit exceeded. Try again later." }, 429, {
      "Retry-After": String(retry),
    });
  }

  if (!entry) {
    db.prepare(
      `INSERT OR REPLACE INTO rate_limits (key, count, first_attempt, updated_at)
       VALUES (?, 1, ?, ?)`
    ).run(key, now, now);
  } else {
    db.prepare(
      `UPDATE rate_limits SET count = count + 1, updated_at = ? WHERE key = ?`
    ).run(now, key);
  }

  await next();
}

export function cleanupExpiredEntries(): void {
  init();
  const cutoff = Date.now() - DEFAULT_WINDOW_MS;
  db.prepare(`DELETE FROM rate_limits WHERE first_attempt < ?`).run(cutoff);
}
