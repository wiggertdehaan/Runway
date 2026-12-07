/**
 * Rules for an app's basic-auth password and the brute-force limit in front of
 * it. Pure: no database, no I/O.
 */
import { randomBytes } from "node:crypto";

/** Shortest password accepted when basic auth is set or changed. Existing hashes are untouched. */
export const BASIC_AUTH_MIN_PASSWORD = 12;
/** Longest, so a bcrypt input stays sane (bcrypt itself only reads 72 bytes). */
export const BASIC_AUTH_MAX_PASSWORD = 72;
/** Length of a password Runway generates. */
export const GENERATED_PASSWORD_LENGTH = 28;

export function checkBasicAuthPassword(password: string): string | null {
  if (password.length < BASIC_AUTH_MIN_PASSWORD) {
    return `password must be at least ${BASIC_AUTH_MIN_PASSWORD} characters (leave it out to have Runway generate a strong one)`;
  }
  if (Buffer.byteLength(password, "utf8") > BASIC_AUTH_MAX_PASSWORD) {
    return `password must be at most ${BASIC_AUTH_MAX_PASSWORD} bytes`;
  }
  return null;
}

// No look-alikes (0 O 1 l I) and no characters that need escaping in a shell or a URL.
const ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/** A random password from a CSPRNG, uniform over the alphabet (rejection sampling, no modulo bias). */
export function generatePassword(length = GENERATED_PASSWORD_LENGTH): string {
  const limit = 256 - (256 % ALPHABET.length);
  let out = "";
  while (out.length < length) {
    for (const b of randomBytes(length * 2)) {
      if (b < limit && out.length < length) out += ALPHABET[b % ALPHABET.length];
    }
  }
  return out;
}

/**
 * The limit on requests to an app that has basic auth, per source address
 * (Traefik rateLimit, a token bucket). A page with its scripts, styles and
 * images is a burst; a password guesser is a stream.
 *
 * - `average` / `period`: the sustained rate, 2 requests a second = 120 a
 *   minute per address.
 * - `burst`: 100 requests at once pass untouched, which covers a page load with
 *   dozens of assets (an SPA with 60-80 chunks included).
 * Over the limit Traefik answers 429. Every request counts, not only wrong
 * passwords (Traefik cannot tell them apart before the auth check).
 */
export const BASIC_AUTH_RATE = { average: 2, period: "1s", burst: 100 } as const;

/**
 * How many proxies sit between the internet and Traefik (Cloudflare = 1).
 * 0 (the default) means the connection's own address is the visitor, which a
 * client cannot forge. With N > 0 the visitor is the Nth address from the right
 * of X-Forwarded-For, which only the proxies we trust append to. Wrong in
 * either direction is safe but not right: too low and everybody behind the
 * proxy shares one bucket, too high and a client can pick its own address.
 *
 * It only means something together with the gateway's
 * `forwardedHeaders.trustedIPs` (RUNWAY_TRUSTED_PROXIES, docker-compose.yml):
 * Traefik drops X-Forwarded-For from a peer it does not trust, and the limiter
 * then falls back to the peer's address. Checked against a real Traefik 3.7.
 */
export function proxyDepthFromEnv(raw: string | undefined = process.env.RUNWAY_PROXY_DEPTH): number {
  if (raw === undefined || raw.trim() === "") return 0;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 && n <= 5 ? n : 0;
}
