/**
 * The Access guard judges the host the way every other host check does: lower case, no port, no trailing
 * dot. `Host: dashboard.example.app.` (Traefik may still route it to the dashboard) must not skip it.
 */
import { generateKeyPairSync, createSign } from "node:crypto";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { Hono } from "hono";
import { db, migrate } from "../db/index.js";
import { deleteSetting, setSetting } from "../db/settings.js";
import { accessName } from "./access.js";
import { cfAccessGuard, hostOf, setJwksFetcher } from "../middleware/cf-access.js";
import { normalizeHost } from "../auth/forward-auth.js";
import type { Jwk } from "./jwt.js";

const TEAM = "work.cloudflareaccess.com";
const HOST = "runway.example.app";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk: Jwk = { ...(publicKey.export({ format: "jwk" }) as unknown as Jwk), kid: "k1" };
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const sign = (aud: string) => {
  const data = `${b64({ alg: "RS256", kid: "k1" })}.${b64({ iss: `https://${TEAM}`, aud: [aud], exp: Math.floor(Date.now() / 1000) + 600 })}`;
  return `${data}.${createSign("RSA-SHA256").update(data).sign(privateKey).toString("base64url")}`;
};

beforeAll(() => migrate());

const guarded = new Hono();
guarded.use(cfAccessGuard);
guarded.all("*", (c) => c.text("ok"));
const ask = (path: string, host: string, headers: Record<string, string> = {}) => guarded.request(path, { headers: { host, ...headers } });

function setup(service: boolean) {
  setSetting("cf_enabled", "1");
  setSetting("cf_team_domain", TEAM);
  process.env.DASHBOARD_DOMAIN = HOST;
  setJwksFetcher(async () => [jwk]);
  const put = db.prepare(`INSERT OR REPLACE INTO cf_access_apps (name, access_id, aud, spec_hash) VALUES (?, 'i', ?, 'h')`);
  put.run(accessName(HOST), "aud-main");
  put.run(accessName(HOST, " (api)"), "aud-api");
  if (service) {
    setSetting("cf_api_service_token_id", "st-1");
    setSetting("cf_api_service_applied", "1");
  }
}
afterEach(() => {
  for (const k of ["cf_enabled", "cf_team_domain", "cf_api_service_token_id", "cf_api_service_applied"] as const) deleteSetting(k);
  db.exec("DELETE FROM cf_access_apps");
  delete process.env.DASHBOARD_DOMAIN;
  setJwksFetcher(null);
});

const VARIANTS = [HOST, `${HOST}.`, `${HOST}..`, HOST.toUpperCase(), `${HOST.toUpperCase()}.`, `${HOST}:443`, `${HOST}.:443`, `${HOST.toUpperCase()}.:8443`, ` ${HOST} `];

describe("every spelling of the dashboard host gets the Access check", () => {
  it.each(VARIANTS)("dashboard page, Host: %j", async (host) => {
    setup(false);
    expect((await ask("/login", host)).status).toBe(403);
    expect((await ask("/login", host, { "cf-access-jwt-assertion": "x.y.z" })).status).toBe(403);
    expect((await ask("/login", host, { "cf-access-jwt-assertion": sign("aud-main") })).status).toBe(200);
  });

  it.each(VARIANTS)("/api/v1 and /mcp in service-token mode, Host: %j", async (host) => {
    setup(true);
    for (const path of ["/api/v1/apps", "/api/v1/app/env", "/mcp"]) {
      expect((await ask(path, host)).status, path).toBe(403);
      expect((await ask(path, host, { "cf-access-jwt-assertion": sign("aud-main") })).status, `${path} with the dashboard's JWT`).toBe(403);
      expect((await ask(path, host, { "cf-access-jwt-assertion": sign("aud-api") })).status, `${path} with the service token's JWT`).toBe(200);
    }
    expect((await ask("/llms.txt", host)).status).toBe(200);
  });

  it("another host (an app, Traefik's own call) is still left alone", async () => {
    setup(true);
    expect((await ask("/login", "shop.example.app")).status).toBe(200);
    expect((await ask("/auth/verify", "control:3000")).status).toBe(200);
    expect((await ask("/login", `notrunway.example.app.`)).status).toBe(200);
    expect((await ask("/login", `${HOST}.evil.example`)).status).toBe(200);
  });
});

describe("normalizeHost", () => {
  it("lower case, no port, no trailing dots, one definition for every check", () => {
    expect(normalizeHost("Dash.Example.ORG.:443")).toBe("dash.example.org");
    expect(normalizeHost("dash.example.org..")).toBe("dash.example.org");
    expect(normalizeHost(undefined)).toBe("");
    const c = { req: { header: () => `${HOST}.:443`, url: "http://x/" } } as never;
    expect(hostOf(c)).toBe(HOST);
  });
});
