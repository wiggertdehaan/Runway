/** GET /auth/google|microsoft needs no sign-in and writes a row per call: limited per source, and the table is capped. */
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { app } from "../app.js";
import { db, migrate } from "../db/index.js";
import { setSetting } from "../db/settings.js";
import { MAX_OAUTH_FLOWS } from "../db/oauth-flows.js";
import { OAUTH_START_MAX } from "./oauth.js";

beforeAll(() => {
  migrate();
  setSetting("oauth_google_client_id", "gid");
  setSetting("oauth_google_client_secret", "gsecret");
  setSetting("oauth_microsoft_client_id", "mid");
  setSetting("oauth_microsoft_client_secret", "msecret");
});
beforeEach(() => {
  db.exec("DELETE FROM oauth_flows");
  try {
    db.exec("DELETE FROM rate_limits");
  } catch {
    /* created lazily */
  }
});

const start = (provider: string, peer: string) => app.request(`/auth/${provider}`, {}, { incoming: { socket: { remoteAddress: peer } } });
const rows = () => (db.prepare("SELECT COUNT(*) AS n FROM oauth_flows").get() as { n: number }).n;

describe("starting a sign-in", () => {
  it("is limited per source: past the allowance a source gets 429 and writes nothing more", async () => {
    for (let i = 0; i < OAUTH_START_MAX; i++) expect((await start(i % 2 ? "google" : "microsoft", "203.0.113.5")).status).toBe(302);
    expect(rows()).toBe(OAUTH_START_MAX);
    const r = await start("google", "203.0.113.5");
    expect(r.status).toBe(429);
    expect(r.headers.get("retry-after")).toBe("60");
    for (let i = 0; i < 50; i++) await start("google", "203.0.113.5");
    expect(rows()).toBe(OAUTH_START_MAX); // the flood did not grow the table
  });

  it("another source is not affected, and an IPv6 range counts as one source", async () => {
    for (let i = 0; i < OAUTH_START_MAX; i++) await start("google", "203.0.113.5");
    expect((await start("google", "203.0.113.5")).status).toBe(429);
    expect((await start("google", "203.0.113.6")).status).toBe(302);
    for (let i = 0; i < OAUTH_START_MAX; i++) await start("google", `2001:db8:1:2:${i}::1`);
    expect((await start("google", "2001:db8:1:2:ffff::9")).status).toBe(429);
    expect((await start("google", "2001:db8:1:3::9")).status).toBe(302);
  });
});

describe("the table of flows in progress", () => {
  const fill = (n: number, expiresAt: number) => {
    db.exec("BEGIN");
    const ins = db.prepare("INSERT INTO oauth_flows (id, provider, state, nonce, verifier, return_to, expires_at) VALUES (?, 'google', 's', 'n', 'v', '/', ?)");
    for (let i = 0; i < n; i++) ins.run(`f${i}-${expiresAt}`, expiresAt);
    db.exec("COMMIT");
  };

  it("cannot be filled past its ceiling from outside: 503, nothing written", async () => {
    fill(MAX_OAUTH_FLOWS, Date.now() + 60_000);
    const r = await start("google", "198.51.100.1");
    expect(r.status).toBe(503);
    expect(r.headers.get("retry-after")).toBe("300");
    expect(rows()).toBe(MAX_OAUTH_FLOWS);
  });

  it("expired rows do not count: they are removed first, then there is room again", async () => {
    fill(MAX_OAUTH_FLOWS, Date.now() - 1000);
    expect((await start("google", "198.51.100.2")).status).toBe(302);
    expect(rows()).toBe(1);
  });
});
