import { createPublicKey, verify as cryptoVerify } from "node:crypto";

/**
 * Check the Cloudflare Access JWT (Cf-Access-Jwt-Assertion): RS256 signature
 * against the team's published keys, issuer, audience and time. Without this a
 * request that skips the tunnel and reaches Traefik directly would skip Access
 * too. No dependencies: node:crypto reads the JWK itself.
 */
export interface Jwk {
  kid?: string;
  kty?: string;
  n?: string;
  e?: string;
  [k: string]: unknown;
}

/** `force`: the key id was not in what you gave me last time, look again (the fetcher limits how often). */
export type JwksFetcher = (teamDomain: string, force?: boolean) => Promise<Jwk[]>;

export type JwtResult = { ok: true; email?: string } | { ok: false; reason: "malformed" | "alg" | "kid" | "signature" | "issuer" | "audience" | "expired" | "not_yet" };

const b64 = (s: string) => Buffer.from(s, "base64url");

export async function verifyAccessJwt(
  token: string | undefined,
  opts: { teamDomain: string; aud: string; now?: number; fetchKeys: JwksFetcher; leewaySeconds?: number }
): Promise<JwtResult> {
  if (!token) return { ok: false, reason: "malformed" };
  const parts = token.split(".");
  if (parts.length !== 3) return { ok: false, reason: "malformed" };
  let header: { alg?: string; kid?: string };
  let claims: { iss?: string; aud?: string | string[]; exp?: number; nbf?: number; email?: string };
  try {
    header = JSON.parse(b64(parts[0]!).toString("utf8"));
    claims = JSON.parse(b64(parts[1]!).toString("utf8"));
  } catch {
    return { ok: false, reason: "malformed" };
  }
  // Only RS256: never "none", never a key-confusion HS256.
  if (header.alg !== "RS256" || !header.kid) return { ok: false, reason: "alg" };
  let jwk = (await opts.fetchKeys(opts.teamDomain)).find((k) => k.kid === header.kid);
  if (!jwk) jwk = (await opts.fetchKeys(opts.teamDomain, true)).find((k) => k.kid === header.kid);
  if (!jwk || jwk.kty !== "RSA") return { ok: false, reason: "kid" };
  let valid = false;
  try {
    valid = cryptoVerify("RSA-SHA256", Buffer.from(`${parts[0]}.${parts[1]}`), createPublicKey({ key: jwk as never, format: "jwk" }), b64(parts[2]!));
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, reason: "signature" };
  if (claims.iss !== `https://${opts.teamDomain}`) return { ok: false, reason: "issuer" };
  const auds = Array.isArray(claims.aud) ? claims.aud : claims.aud ? [claims.aud] : [];
  if (!auds.includes(opts.aud)) return { ok: false, reason: "audience" };
  const now = Math.floor((opts.now ?? Date.now()) / 1000);
  const leeway = opts.leewaySeconds ?? 30;
  if (typeof claims.exp !== "number" || claims.exp + leeway < now) return { ok: false, reason: "expired" };
  if (typeof claims.nbf === "number" && claims.nbf - leeway > now) return { ok: false, reason: "not_yet" };
  return { ok: true, email: claims.email };
}

/**
 * Real key fetcher with a cache: keys are kept an hour, and a forced look
 * (unknown key id, so probably a rotation) happens at most once a minute. A
 * failed fetch keeps the old keys and is not retried on every request.
 */
export function cachedJwksFetcher(
  fetchImpl: (url: string) => Promise<Response> = (u) => fetch(u, { signal: AbortSignal.timeout(10_000) }),
  clock: () => number = Date.now
): JwksFetcher & { reset(): void } {
  const cache = new Map<string, { keys: Jwk[]; fetchedAt: number; triedAt: number }>();
  const f = (async (team: string, force = false) => {
    const hit = cache.get(team);
    const now = clock();
    if (hit) {
      const fresh = now - hit.fetchedAt < 60 * 60 * 1000;
      const recentlyTried = now - hit.triedAt < 60 * 1000;
      if ((fresh && !force) || recentlyTried) return hit.keys;
    }
    try {
      const res = await fetchImpl(`https://${team}/cdn-cgi/access/certs`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = (await res.json()) as { keys?: Jwk[] };
      const keys = Array.isArray(body.keys) ? body.keys : [];
      cache.set(team, { keys, fetchedAt: now, triedAt: now });
      return keys;
    } catch {
      cache.set(team, { keys: hit?.keys ?? [], fetchedAt: hit?.fetchedAt ?? 0, triedAt: now });
      return hit?.keys ?? [];
    }
  }) as JwksFetcher & { reset(): void };
  f.reset = () => cache.clear();
  return f;
}
