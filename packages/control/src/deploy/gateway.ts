import { mkdir, writeFile, unlink, access, readFile } from "node:fs/promises";
import { servedOldNamesFor } from "./old-names-plan.js";
import { join } from "node:path";
import * as yaml from "js-yaml";
import bcrypt from "bcryptjs";
import type { App } from "../db/apps.js";
import { BASIC_AUTH_FLOOD_GUARD, proxyDepthFromEnv } from "../util/basic-auth.js";
import { TRUSTED_COOKIE_NAME } from "../auth/basic-gate.js";
import { routesChanged } from "../cloudflare/trigger.js";
import { appRouteNeedsCfAccess } from "../cloudflare/enforce.js";

const GATEWAY_CONFIG_DIR =
  process.env.GATEWAY_CONFIG_DIR || "/gateway-config";

/** The dashboard's route document. Pure, so the matchers can be asserted. */
export function buildDashboardRouteDoc(domain: string): Record<string, unknown> {
  return {
    http: {
      routers: {
        control: {
          rule: `Host(\`${domain}\`)`,
          entryPoints: ["websecure"],
          service: "control",
          tls: { certResolver: "letsencrypt" },
        },
        // S23: /auth/verify and /maintenance are for Traefik's own calls
        // (forwardAuth and the quarantine rewrite reach control through the
        // service URL, not through this router), so the dashboard's public
        // address must not serve them. A higher priority than the router
        // above, and an allow-list that matches no source answers 403.
        "control-internal": {
          rule: `Host(\`${domain}\`) && (Path(\`/auth/verify\`) || Path(\`/maintenance\`) || PathPrefix(\`/auth/basic/\`) || PathPrefix(\`/auth/cf-access/\`))`,
          priority: 100000,
          entryPoints: ["websecure"],
          service: "control",
          tls: { certResolver: "letsencrypt" },
          middlewares: ["control-internal-deny"],
        },
      },
      middlewares: {
        "control-internal-deny": {
          ipAllowList: { sourceRange: ["255.255.255.255/32"] },
        },
      },
      services: {
        control: {
          loadBalancer: {
            servers: [{ url: "http://control:3000" }],
          },
        },
      },
    },
  };
}

/**
 * Write the static dashboard route into the shared gateway config
 * directory. Called at control startup so Traefik finds the route
 * as soon as the volume is populated. Idempotent.
 */
export async function writeDashboardRoute(domain: string): Promise<void> {
  await mkdir(GATEWAY_CONFIG_DIR, { recursive: true });
  const path = join(GATEWAY_CONFIG_DIR, "dashboard.yml");
  await writeFile(path, yaml.dump(buildDashboardRouteDoc(domain)), "utf8");
}

export interface AppRouteConfig {
  appId: string;
  containerName: string;
  domain: string;
  customDomain?: string | null;
  port: number;
  basicAuth?: { htpasswd: string } | null;
  ssoEnabled?: boolean;
  /**
   * Cloudflare Access is on for this app: Traefik first asks control to check
   * the Access JWT, so a request that skipped the tunnel gets nothing. Left
   * out (the default) the route is exactly what it was before.
   */
  cfAccess?: boolean;
  /** Proxies in front of Traefik; defaults to RUNWAY_PROXY_DEPTH. Only used with basic auth. */
  proxyDepth?: number;
  /**
   * Old names this app ALSO answers on (a public app whose owner chose "serve"). They join the
   * app's own router, so the same middleware guards them. Filled from the database when left out.
   */
  servedHosts?: string[];
}

/**
 * Build a Traefik-compatible htpasswd line for a single user using
 * bcrypt, which is a slow password hashing scheme suitable for
 * password storage.
 */
export function buildHtpasswd(username: string, password: string): string {
  const hash = bcrypt.hashSync(password, 12);
  return `${username}:${hash}`;
}

/**
 * Read the basicAuth block for an app from the DB record, or null if
 * disabled or not configured. Keeps gateway call sites from having to
 * know about column names.
 */
export function appBasicAuth(app: App): { htpasswd: string } | null {
  if (!app.basic_auth_enabled || !app.basic_auth_htpasswd) return null;
  return { htpasswd: app.basic_auth_htpasswd };
}

/**
 * Build the Traefik dynamic config document for a single app. Split
 * out from writeAppRoute so the routing rules can be asserted without
 * touching the filesystem - the matchers below are easy to get subtly
 * wrong and impossible to eyeball.
 */
export function buildAppRouteDoc(cfg: AppRouteConfig): Record<string, unknown> {
  const routerKey = `app-${cfg.appId}`;
  const useBasicAuth = !cfg.ssoEnabled && !!cfg.basicAuth?.htpasswd;
  const useSso = !!cfg.ssoEnabled;

  const basicGateKey = `${routerKey}-basicgate`;
  const forwardAuthKey = `${routerKey}-forwardauth`;

  const stripUserKey = `${routerKey}-stripuser`;

  const middlewares: Record<string, unknown> = {};
  // S23: the app may trust X-Forwarded-User to mean "Runway signed this person
  // in". Only forwardAuth may set it, so whatever the client sent is dropped
  // first, on EVERY app (an empty value deletes the header in Traefik). For an
  // SSO app forwardAuth then sets it from the verified session.
  middlewares[stripUserKey] = {
    headers: { customRequestHeaders: { "X-Forwarded-User": "" } },
  };
  const rateLimitKey = `${routerKey}-ratelimit`;
  if (useBasicAuth) {
    // The password check is NOT done by Traefik: control checks it (forwardAuth)
    // so that only wrong guesses are counted, with lockouts per source address,
    // a slowdown per app and a trusted-device cookie (auth/basic-gate.ts). The
    // hash therefore never appears in a route file. On a 2xx Traefik hands the
    // cookie control sets on to the visitor (addAuthCookiesToResponse).
    middlewares[basicGateKey] = {
      forwardAuth: {
        address: `http://control:3000/auth/basic/${cfg.appId}`,
        trustForwardHeader: true,
        addAuthCookiesToResponse: [TRUSTED_COOKIE_NAME],
      },
    };
    // Only a flood guard, far above what a person or an app does: every request
    // now costs a call to control, and Traefik can refuse a flood more cheaply.
    // Not the brute-force protection (that is the gate), and it never limits
    // normal use. The source address is the same one the gate uses.
    const depth = cfg.proxyDepth ?? proxyDepthFromEnv();
    middlewares[rateLimitKey] = {
      rateLimit: {
        ...BASIC_AUTH_FLOOD_GUARD,
        ...(depth > 0 ? { sourceCriterion: { ipStrategy: { depth } } } : {}),
      },
    };
  }
  if (useSso) {
    middlewares[forwardAuthKey] = {
      forwardAuth: {
        address: "http://control:3000/auth/verify",
        // /auth/verify decides WHICH app is being visited from X-Forwarded-Host.
        // With trustForwardHeader Traefik passes on whatever a client (or a
        // proxy in front, like Cloudflare) put in that header, and a forged
        // value would pick another app's rules. Without it Traefik fills
        // X-Forwarded-Host/-Proto/-Uri itself, from the request it routed.
        trustForwardHeader: false,
        authResponseHeaders: ["X-Forwarded-User"],
      },
    };
  }

  const cfAccessKey = `${routerKey}-cfaccess`;
  if (cfg.cfAccess) {
    middlewares[cfAccessKey] = {
      forwardAuth: {
        address: `http://control:3000/auth/cf-access/${cfg.appId}`,
        // The check only needs the JWT header, which is always passed on.
        trustForwardHeader: false,
      },
    };
  }
  const routerMiddlewares: string[] = [stripUserKey];
  if (cfg.cfAccess) routerMiddlewares.push(cfAccessKey);
  if (useSso) routerMiddlewares.push(forwardAuthKey);
  else if (useBasicAuth) routerMiddlewares.push(rateLimitKey, basicGateKey);

  const routers: Record<string, unknown> = {};
  const allDomains = [cfg.domain];
  if (cfg.customDomain) allDomains.push(cfg.customDomain);
  for (const h of cfg.servedHosts ?? []) if (!allDomains.includes(h)) allDomains.push(h);

  // One router for every hostname of the app, so the same middleware
  // (forwardAuth for SSO apps, basicAuth otherwise) guards all of them.
  // A separate router per host is how the custom domain once ended up
  // without SSO; do not split them again.
  const hostRule = allDomains.map((d) => `Host(\`${d}\`)`).join(" || ");
  const router: Record<string, unknown> = {
    rule: hostRule,
    entryPoints: ["websecure"],
    service: routerKey,
    tls: {
      certResolver: "letsencrypt",
      ...(allDomains.length > 1
        ? { domains: allDomains.map((d) => ({ main: d })) }
        : {}),
    },
  };
  router.middlewares = routerMiddlewares;
  routers[routerKey] = router;

  // Build metadata must never be served by an app container. The static
  // preset copies the whole build context into the nginx webroot, so any
  // repo without a strict .dockerignore leaks its Dockerfile, README and
  // dotfiles (including .github/ and .env). Blocking at the gateway makes
  // the guarantee hold for every app regardless of what its image holds,
  // and survives redeploys. Traefik has no native deny middleware; an
  // ipAllowList whose range matches no source address returns 403.
  // Note: the matchers are Go RE2 - no lookahead - so .well-known is
  // carved out with Traefik's ! operator instead, otherwise ACME
  // HTTP-01 renewal would break for every app.
  const denyKey = `${routerKey}-denyall`;
  middlewares[denyKey] = {
    ipAllowList: { sourceRange: ["255.255.255.255/32"] },
  };
  routers[`${routerKey}-blockmeta`] = {
    rule:
      `(${allDomains.map((d) => `Host(\`${d}\`)`).join(" || ")})` +
      " && !PathPrefix(`/.well-known/`)" +
      " && (PathRegexp(`(^|/)Dockerfile$`)" +
      " || PathRegexp(`/[.]`)" +
      " || PathRegexp(`(^|/)(README|CLAUDE|AGENTS|HISTORY)[.]md$`))",
    priority: 100000,
    entryPoints: ["websecure"],
    service: routerKey,
    tls: { certResolver: "letsencrypt" },
    middlewares: [denyKey],
  };

  const doc: Record<string, unknown> = {
    http: {
      routers,
      services: {
        [routerKey]: {
          loadBalancer: {
            servers: [{ url: `http://${cfg.containerName}:${cfg.port}` }],
          },
        },
      },
      ...(Object.keys(middlewares).length > 0 ? { middlewares } : {}),
    },
  };

  return doc;
}

/**
 * Write a Traefik dynamic config file for a single app. Traefik
 * watches the shared config directory and picks up new files
 * without requiring a reload.
 */
export async function writeAppRoute(
  cfg: AppRouteConfig,
  opts: { /** Do not tell the Cloudflare reconciler (it is the caller). */ silent?: boolean; /** Leave the file alone when it would not change. */ onlyIfChanged?: boolean } = {}
): Promise<boolean> {
  await mkdir(GATEWAY_CONFIG_DIR, { recursive: true });
  const path = join(GATEWAY_CONFIG_DIR, `${cfg.appId}.yml`);
  // With Cloudflare off this is false and the route is what it always was.
  const full: AppRouteConfig = {
    ...cfg,
    cfAccess: cfg.cfAccess ?? appRouteNeedsCfAccess(cfg.appId),
    // Old names a public app also serves; empty for everyone else.
    servedHosts: cfg.servedHosts ?? servedOldNamesFor(cfg.appId),
  };
  const text = yaml.dump(buildAppRouteDoc(full));
  if (opts.onlyIfChanged) {
    try {
      if ((await readFile(path, "utf8")) === text) return false;
    } catch {
      /* no file yet: write it */
    }
  }
  await writeFile(path, text, "utf8");
  if (!opts.silent) routesChanged();
  return true;
}

/** True when the app already has a route file in the gateway config. */
export async function appRouteExists(appId: string): Promise<boolean> {
  try {
    await access(join(GATEWAY_CONFIG_DIR, `${appId}.yml`));
    return true;
  } catch {
    return false;
  }
}

export async function deleteAppRoute(appId: string): Promise<void> {
  const path = join(GATEWAY_CONFIG_DIR, `${appId}.yml`);
  try {
    await unlink(path);
  } catch (err: any) {
    if (err.code !== "ENOENT") throw err;
  }
  routesChanged();
}

export interface MaintenanceRouteConfig {
  appId: string;
  domain: string;
  customDomain?: string | null;
}

/**
 * Traefik config for a QUARANTINED app: the app's hosts are routed to the
 * control plane's public /maintenance page instead of the (stopped)
 * container. No SSO/basic-auth: the page carries no app data. Pure, so
 * the matcher can be asserted in tests.
 */
export function buildMaintenanceRouteDoc(
  cfg: MaintenanceRouteConfig
): Record<string, unknown> {
  const routerKey = `app-${cfg.appId}`;
  const allDomains = [cfg.domain];
  if (cfg.customDomain) allDomains.push(cfg.customDomain);
  return {
    http: {
      routers: {
        [routerKey]: {
          rule: allDomains.map((d) => `Host(\`${d}\`)`).join(" || "),
          entryPoints: ["websecure"],
          service: `${routerKey}-maintenance`,
          tls: {
            certResolver: "letsencrypt",
            ...(cfg.customDomain
              ? { domains: allDomains.map((d) => ({ main: d })) }
              : {}),
          },
          middlewares: [`${routerKey}-maintenance-path`],
        },
      },
      middlewares: {
        [`${routerKey}-maintenance-path`]: {
          replacePath: { path: "/maintenance" },
        },
      },
      services: {
        [`${routerKey}-maintenance`]: {
          loadBalancer: { servers: [{ url: "http://control:3000" }] },
        },
      },
    },
  };
}

/** Replace the app's route file with the maintenance route. */
export async function writeMaintenanceRoute(
  cfg: MaintenanceRouteConfig
): Promise<void> {
  await mkdir(GATEWAY_CONFIG_DIR, { recursive: true });
  const path = join(GATEWAY_CONFIG_DIR, `${cfg.appId}.yml`);
  await writeFile(path, yaml.dump(buildMaintenanceRouteDoc(cfg)), "utf8");
  routesChanged();
}
