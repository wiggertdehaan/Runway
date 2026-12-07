/**
 * The gate in front of an app that has basic auth (Traefik forwardAuth calls it
 * on every request, see routes/basic-gate.ts).
 *
 * What it decides, in this order:
 *  1. A valid trusted-device cookie: in. Counts for nothing, delays for nothing.
 *  2. No credentials: 401 with the browser challenge. Not a failure.
 *  3. A credential that was verified a moment ago (cache): in. Never limited.
 *  4. A source address that has used up its wrong guesses: 429 and a lockout
 *     that doubles every time it is earned. The password is not even checked
 *     (so a lockout cannot be used to burn CPU, and the answer for a correct
 *     guess during a lockout is the same as for a wrong one).
 *  5. The per-app slowdown: when many wrong guesses hit the app from anywhere,
 *     checks are spaced out one by one. It is a delay, not a lock: somebody
 *     with the right password still gets in, just later, and a device with the
 *     cookie never notices. A queue longer than a few seconds answers 429.
 *  6. The real check (bcrypt, async). Only a WRONG credential counts.
 *
 * Only failures are counted; a successful request is never limited by this
 * code. State lives in memory (one control process): a restart forgets
 * lockouts and slowdowns, never the cookies (they are signed).
 *
 * Time, sleeping and the password check are injected so every branch can be
 * tested without waiting or hashing.
 */
import { createHmac, createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const TRUSTED_COOKIE_NAME = "__Host-runway_basic";

export interface GateConfig {
  /** Wrong guesses per source address and app before a lockout. */
  ipFailLimit: number;
  /** Window those guesses are counted in. */
  ipWindowMs: number;
  /** First lockout; doubles at every further one. */
  lockBaseMs: number;
  lockMaxMs: number;
  /** Quiet time after which the doubling starts over. */
  levelDecayMs: number;
  /** Wrong guesses from any address within this window are the app's "attack level". */
  appWindowMs: number;
  /** Up to this many wrong guesses a window cost nothing extra. */
  appFreeFailures: number;
  /** Beyond that every extra guess adds this much spacing between checks... */
  appStepMs: number;
  /** ...up to this. */
  appMaxSpacingMs: number;
  /** Longest a check may wait for its turn; longer answers 429. */
  maxWaitMs: number;
  /** How long a verified credential is remembered. */
  cacheTtlMs: number;
  /** How long a trusted device stays trusted. */
  cookieTtlMs: number;
  /** Bounds on the in-memory tables. */
  maxEntries: number;
}

export const DEFAULT_GATE_CONFIG: GateConfig = {
  ipFailLimit: 5,
  ipWindowMs: 15 * 60_000,
  lockBaseMs: 60_000,
  lockMaxMs: 60 * 60_000,
  levelDecayMs: 24 * 60 * 60_000,
  appWindowMs: 60_000,
  appFreeFailures: 10,
  appStepMs: 100,
  appMaxSpacingMs: 2_000,
  maxWaitMs: 8_000,
  cacheTtlMs: 60_000,
  cookieTtlMs: 30 * 24 * 60 * 60_000,
  maxEntries: 20_000,
};

export interface GateApp {
  id: string;
  /** The stored "user:bcrypt-hash" line. */
  htpasswd: string;
}

export interface GateInput {
  app: GateApp;
  /** The Authorization header as sent, or undefined. */
  authorization?: string | undefined;
  /** The Cookie header as sent, or undefined. */
  cookie?: string | undefined;
  /** The visitor's address (already resolved, see visitorIp). */
  ip: string;
}

export type GateResult =
  | { action: "allow"; setCookie?: string }
  | { action: "challenge" }
  | { action: "wrong" }
  | { action: "locked"; retryAfterSec: number }
  | { action: "busy"; retryAfterSec: number };

export interface GateDeps {
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  /** Does the password match this bcrypt hash? */
  compare: (password: string, hash: string) => Promise<boolean>;
  /** Server-side secret that signs trusted-device cookies. */
  secret: () => Buffer;
  config?: Partial<GateConfig>;
}

interface IpState {
  fails: number[];
  pending: number;
  lockedUntil: number;
  level: number;
  lastFailAt: number;
}

interface AppState {
  fails: number[];
  nextSlotAt: number;
}

const b64u = (b: Buffer) => b.toString("base64url");

/** The first colon splits user and password; a password may contain colons. */
export function parseBasic(header: string | undefined): { user: string; pass: string } | null {
  if (!header) return null;
  const m = /^Basic\s+([A-Za-z0-9+/=_-]+)\s*$/i.exec(header);
  if (!m) return null;
  let text: string;
  try {
    text = Buffer.from(m[1]!, "base64").toString("utf8");
  } catch {
    return null;
  }
  const i = text.indexOf(":");
  if (i < 0) return null;
  return { user: text.slice(0, i), pass: text.slice(i + 1) };
}

/** Read one cookie out of a Cookie header. */
export function readCookie(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

/**
 * The visitor's address from X-Forwarded-For as Traefik's forwardAuth sends it:
 * whatever the entrypoint believed (nothing, unless a trusted proxy is
 * configured) followed by the connection's own address. With `depth` proxies in
 * front, the visitor is that many entries before the last. Too few entries fall
 * back to the last one, which is always an address Traefik saw itself.
 * IPv6 is reduced to its /64: a single machine owns a whole /64.
 */
export function visitorIp(xff: string | undefined, depth: number): string {
  const parts = (xff ?? "")
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return "unknown";
  const idx = parts.length - 1 - depth;
  return normalizeIp(parts[idx >= 0 ? idx : parts.length - 1]!);
}

export function normalizeIp(raw: string): string {
  let ip = raw.trim().toLowerCase();
  const bracket = /^\[([^\]]+)\](?::\d+)?$/.exec(ip);
  if (bracket) ip = bracket[1]!;
  else if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(ip)) ip = ip.replace(/:\d+$/, "");
  ip = ip.replace(/%.*$/, "");
  if (!ip.includes(":")) return ip;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
  if (mapped) return mapped[1]!;
  const [head, tail = ""] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const fill = ip.includes("::") ? Array(Math.max(0, 8 - h.length - t.length)).fill("0") : [];
  const groups = [...h, ...fill, ...t].map((g) => g.padStart(4, "0"));
  return groups.length === 8 ? `${groups.slice(0, 4).join(":")}::/64` : ip;
}

export class BasicAuthGate {
  readonly cfg: GateConfig;
  private readonly deps: GateDeps;
  private readonly ips = new Map<string, IpState>();
  private readonly apps = new Map<string, AppState>();
  private readonly verified = new Map<string, number>();
  /** Keyed per process: a remembered credential is a keyed hash, never the password. */
  private readonly cacheKey = randomBytes(32);
  private calls = 0;

  constructor(deps: GateDeps) {
    this.deps = deps;
    this.cfg = { ...DEFAULT_GATE_CONFIG, ...(deps.config ?? {}) };
  }

  // ── cookie ──

  private fingerprint(app: GateApp): string {
    return createHash("sha256").update(app.htpasswd).digest("hex");
  }

  private sign(app: GateApp, exp: number): string {
    return b64u(createHmac("sha256", this.deps.secret()).update(`v1|${app.id}|${this.fingerprint(app)}|${exp}`).digest());
  }

  /** The Set-Cookie line that marks this device as trusted for this app. */
  trustedCookie(app: GateApp): string {
    const exp = this.deps.now() + this.cfg.cookieTtlMs;
    const value = `v1.${exp}.${this.sign(app, exp)}`;
    return `${TRUSTED_COOKIE_NAME}=${value}; Path=/; Max-Age=${Math.floor(this.cfg.cookieTtlMs / 1000)}; HttpOnly; Secure; SameSite=Lax`;
  }

  /**
   * Valid = signed by us, for THIS app, for the password as it is now (a changed
   * password changes the fingerprint and ends every trusted device), not expired.
   */
  cookieValid(app: GateApp, cookieHeader: string | undefined): boolean {
    const raw = readCookie(cookieHeader, TRUSTED_COOKIE_NAME);
    if (!raw) return false;
    const m = /^v1\.(\d{1,15})\.([A-Za-z0-9_-]{20,80})$/.exec(raw);
    if (!m) return false;
    const exp = Number(m[1]);
    if (!(exp > this.deps.now())) return false;
    const want = Buffer.from(this.sign(app, exp));
    const got = Buffer.from(m[2]!);
    return want.length === got.length && timingSafeEqual(want, got);
  }

  // ── credential cache ──

  private cacheId(app: GateApp, user: string, pass: string): string {
    return createHmac("sha256", this.cacheKey).update(`${app.id}\0${app.htpasswd}\0${user}\0${pass}`).digest("base64url");
  }

  // ── the decision ──

  async check(input: GateInput): Promise<GateResult> {
    const { app } = input;
    const now = this.deps.now();
    if (++this.calls % 500 === 0) this.sweep(now);

    if (this.cookieValid(app, input.cookie)) return { action: "allow" };

    const cred = parseBasic(input.authorization);
    if (!cred) return { action: "challenge" };

    const id = this.cacheId(app, cred.user, cred.pass);
    const until = this.verified.get(id);
    if (until !== undefined && until > now) return { action: "allow", setCookie: this.trustedCookie(app) };
    if (until !== undefined) this.verified.delete(id);

    // Per source address: lockout with backoff.
    const ipKey = `${app.id}|${input.ip}`;
    const ip = this.ipState(ipKey, now);
    if (ip.lockedUntil > now) return { action: "locked", retryAfterSec: Math.ceil((ip.lockedUntil - now) / 1000) };
    // Guesses already running count as failures: ten parallel requests are not ten free tries.
    if (ip.fails.length + ip.pending >= this.cfg.ipFailLimit) {
      return { action: "locked", retryAfterSec: Math.max(1, Math.ceil(this.cfg.ipWindowMs / 1000 / 60)) };
    }

    // Per app: a delay, never a lock.
    const wait = this.reserveSlot(app.id, now);
    if (wait > this.cfg.maxWaitMs) return { action: "busy", retryAfterSec: Math.ceil(wait / 1000) };

    ip.pending++;
    try {
      if (wait > 0) await this.deps.sleep(wait);
      const [storedUser, ...rest] = app.htpasswd.split(":");
      const hash = rest.join(":");
      // Always run the hash check, also for a wrong user name: same cost either way.
      const passOk = await this.deps.compare(cred.pass, hash);
      const ok = passOk && cred.user === storedUser;
      if (ok) {
        this.verified.set(id, this.deps.now() + this.cfg.cacheTtlMs);
        ip.fails.length = 0;
        ip.level = 0;
        return { action: "allow", setCookie: this.trustedCookie(app) };
      }
      this.recordFailure(app.id, ip);
      return { action: "wrong" };
    } finally {
      ip.pending--;
    }
  }

  // ── state ──

  private ipState(key: string, now: number): IpState {
    let s = this.ips.get(key);
    if (!s) {
      s = { fails: [], pending: 0, lockedUntil: 0, level: 0, lastFailAt: 0 };
      this.ips.set(key, s);
    }
    s.fails = s.fails.filter((t) => now - t < this.cfg.ipWindowMs);
    if (s.level > 0 && s.lockedUntil <= now && now - s.lastFailAt > this.cfg.levelDecayMs) s.level = 0;
    return s;
  }

  private recordFailure(appId: string, ip: IpState): void {
    const now = this.deps.now();
    ip.fails.push(now);
    ip.lastFailAt = now;
    const app = this.appState(appId);
    app.fails.push(now);
    if (app.fails.length > 2000) app.fails.splice(0, app.fails.length - 2000);
    if (ip.fails.length >= this.cfg.ipFailLimit) {
      ip.level++;
      ip.lockedUntil = now + Math.min(this.cfg.lockMaxMs, this.cfg.lockBaseMs * 2 ** (ip.level - 1));
      ip.fails.length = 0;
    }
  }

  private appState(appId: string): AppState {
    let s = this.apps.get(appId);
    if (!s) {
      s = { fails: [], nextSlotAt: 0 };
      this.apps.set(appId, s);
    }
    return s;
  }

  /** Spacing between checks for an app, from how many wrong guesses it saw lately. */
  spacingFor(failures: number): number {
    const extra = failures - this.cfg.appFreeFailures;
    return extra <= 0 ? 0 : Math.min(this.cfg.appMaxSpacingMs, extra * this.cfg.appStepMs);
  }

  /** Take the next turn for a check; returns how long to wait for it. */
  private reserveSlot(appId: string, now: number): number {
    const s = this.appState(appId);
    s.fails = s.fails.filter((t) => now - t < this.cfg.appWindowMs);
    const spacing = this.spacingFor(s.fails.length);
    if (spacing === 0 && s.nextSlotAt <= now) return 0;
    const start = Math.max(now, s.nextSlotAt);
    const wait = start - now;
    // A turn that would be refused anyway must not push the queue further out.
    if (wait <= this.cfg.maxWaitMs) s.nextSlotAt = start + spacing;
    return wait;
  }

  private sweep(now: number): void {
    for (const [k, v] of this.verified) if (v <= now) this.verified.delete(k);
    for (const [k, s] of this.ips) {
      if (s.pending === 0 && s.lockedUntil <= now && s.level === 0 && s.fails.every((t) => now - t >= this.cfg.ipWindowMs)) this.ips.delete(k);
    }
    for (const [k, s] of this.apps) {
      if (s.fails.every((t) => now - t >= this.cfg.appWindowMs) && s.nextSlotAt <= now) this.apps.delete(k);
    }
    for (const m of [this.verified, this.ips] as Array<Map<string, unknown>>) {
      while (m.size > this.cfg.maxEntries) m.delete(m.keys().next().value as string);
    }
  }

  /** For tests and the health page: how much is held. */
  sizes(): { ips: number; apps: number; verified: number } {
    return { ips: this.ips.size, apps: this.apps.size, verified: this.verified.size };
  }
}
