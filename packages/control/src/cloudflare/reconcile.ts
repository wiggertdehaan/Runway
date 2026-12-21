import { getSetting } from "../db/settings.js";
import { refreshCloudflaredAddresses, setCloudflaredAddresses } from "./peer.js";
import { deleteSetting, setSetting } from "../db/settings.js";
import { listApps } from "../db/apps.js";
import type { CloudflareApi } from "./api.js";
import { CLOUDFLARED_CONTAINER, INTERNAL_NETWORK, cloudflaredImage, ensureCloudflared, type CloudflaredDocker, type CloudflaredOutcome } from "./cloudflared.js";
import { cloudflareApiForInstance, getCfConfig, isCfEnabled } from "./config.js";
import { appAccessSpec, appPublicPathsSpec, dashboardAccessSpecs, syncAccess, type AccessSyncResult } from "./access.js";
import { desiredHosts, syncDns, type DnsSyncResult } from "./dns.js";
import { listCfDomains, type CfDomain } from "./domains.js";
import { getDeepAck } from "./ssl-ack.js";
import { buildIngress } from "./ingress.js";
import { refreshCfAccessRoutes } from "./routes.js";
import { onRoutesChanged } from "./trigger.js";

export interface ReconcileInput {
  api: CloudflareApi;
  docker: CloudflaredDocker;
  domains: CfDomain[];
  dashboardHost?: string | null;
  apps: Array<{ domain: string | null; custom_domain: string | null; status: string; cf_access: number | null; cf_access_domains: string | null; public_paths?: string | null; public_ip_ranges?: string | null }>;
  tunnelId: string;
  tunnelToken: string;
  image?: string;
  /** Rewrites the routes of apps whose Access check changed; injected so tests need no gateway directory. */
  refreshRoutes?: () => Promise<string[]>;
  /** Set while "API and MCP only with a Cloudflare service token" is on: the id of that token. */
  apiServiceTokenId?: string;
  /** Who gets through Access (from the settings). */
  access: { emailDomains: string[]; allowedIdps: string[] };
  /** Parents an administrator confirmed to publish without a covering certificate. */
  deepAck?: string[];
}

export interface ReconcileResult {
  hosts: number;
  /** Apps whose gateway route was rewritten because their Access check changed. */
  routesRefreshed: string[];
  ingress: "ok" | "failed";
  dns: DnsSyncResult | null;
  access: AccessSyncResult | null;
  container: CloudflaredOutcome | "failed";
  /** Short messages, never holding a token. */
  errors: string[];
}

const msg = (err: unknown) => (err instanceof Error ? err.message : "Request failed.");

/**
 * Bring Cloudflare (ingress rules, DNS records) and the local cloudflared
 * container in line with the apps. Each step stands alone: a failing DNS call
 * must not stop the tunnel container from starting, and the other way round.
 * Safe to run repeatedly.
 */
export async function reconcileCloudflare(i: ReconcileInput): Promise<ReconcileResult> {
  const hosts = desiredHosts({ dashboardHost: i.dashboardHost, apps: i.apps }, i.domains);
  const res: ReconcileResult = { hosts: hosts.length, routesRefreshed: [], ingress: "ok", dns: null, access: null, container: "unchanged", errors: [] };
  // ORDER MATTERS: the Access applications first, then the way in (ingress rule, DNS record). A host that
  // is reachable through the tunnel before its Access application exists is open; the other way round
  // nothing is reachable until it is protected. (Should this step fail, the routes answer 503 for an app
  // whose application is unknown, see cloudflare/enforce.ts, instead of letting requests through.)
  try {
    // The dashboard always sits behind Access once Cloudflare is on (no toggle: it is the control plane).
    const specs = i.dashboardHost && desiredHosts({ dashboardHost: i.dashboardHost, apps: [] }, i.domains).length > 0 ? dashboardAccessSpecs(i.dashboardHost, i.access, i.apiServiceTokenId) : [];
    // Every app is behind Access unless it was made public on purpose.
    for (const a of i.apps) {
      if (a.status === "quarantined") continue;
      const spec = appAccessSpec(a, i.domains, i.access);
      if (spec && !specs.some((x) => x.name === spec.name)) specs.push(spec);
      // Paths the app checks itself (a webhook): a second application, bypass, only for those paths.
      const pub = appPublicPathsSpec(a, i.domains);
      if (pub && !specs.some((x) => x.name === pub.name)) specs.push(pub);
    }
    res.access = await syncAccess(i.api, specs, i.domains);
    for (const f of res.access.failed) res.errors.push(`access ${f.name}: ${f.message}`);
    // The guard only starts demanding the service token on /api/v1 and /mcp once Cloudflare
    // really has the policy (until then those paths still answer without it, not a lockout).
    if (i.apiServiceTokenId) {
      if (res.access.failed.length === 0) setSetting("cf_api_service_applied", "1");
    } else {
      deleteSetting("cf_api_service_applied");
    }
  } catch (err) {
    res.errors.push(`access: ${msg(err)}`);
  }
  try {
    if (i.refreshRoutes) res.routesRefreshed = await i.refreshRoutes();
  } catch (err) {
    res.errors.push(`routes: ${msg(err)}`);
  }
  try {
    await i.api.putTunnelIngress(i.tunnelId, buildIngress(hosts));
  } catch (err) {
    res.ingress = "failed";
    res.errors.push(`ingress: ${msg(err)}`);
  }
  try {
    res.dns = await syncDns(i.api, { desired: hosts, domains: i.domains, tunnelId: i.tunnelId, deepAck: i.deepAck });
    for (const f of res.dns.failed) res.errors.push(`dns ${f.host}: ${f.message}`);
    for (const h of res.dns.blocked) res.errors.push(`dns ${h}: not published, no certificate covers a host this deep (Universal SSL stops one level under the zone)`);
  } catch (err) {
    res.errors.push(`dns: ${msg(err)}`);
  }
  try {
    res.container = await ensureCloudflared(i.docker, {
      name: CLOUDFLARED_CONTAINER,
      image: i.image ?? cloudflaredImage(),
      network: INTERNAL_NETWORK,
      token: i.tunnelToken,
    });
  } catch (err) {
    res.container = "failed";
    res.errors.push(`container: ${msg(err)}`);
  }
  return res;
}

/** Reconcile with this instance's own state; null when CF is off or there is no tunnel yet. */
export async function reconcileInstance(docker: CloudflaredDocker): Promise<ReconcileResult | null> {
  const api = cloudflareApiForInstance();
  const tunnelId = getSetting("cf_tunnel_id");
  const tunnelToken = getSetting("cf_tunnel_token");
  if (!isCfEnabled() || !api || !tunnelId || !tunnelToken) {
    setCloudflaredAddresses([]); // nothing is believed without a tunnel
    return null;
  }
  const result = await reconcileCloudflare({
    api,
    docker,
    domains: listCfDomains(),
    dashboardHost: process.env.DASHBOARD_DOMAIN,
    apps: listApps(),
    tunnelId,
    tunnelToken,
    access: { emailDomains: getCfConfig().allowedEmailDomains, allowedIdps: getCfConfig().allowedIdps },
    apiServiceTokenId: getSetting("cf_api_service_token_id") || undefined,
    deepAck: getDeepAck(),
    refreshRoutes: refreshCfAccessRoutes,
  });
  // The visitor address from Cloudflare is believed only for requests that came out of this container.
  await refreshCloudflaredAddresses();
  setSetting("cf_last_sync", JSON.stringify({ at: new Date().toISOString(), errors: result.errors.length }));
  return result;
}

/**
 * Wire the integration into the running server: a debounced reconcile after
 * any route change, one at startup and a slow heartbeat (so a container that
 * was removed by hand comes back). All of it is a no-op while CF is off.
 */
export function startCloudflareReconciler(opts: { docker: CloudflaredDocker; log?: (m: string) => void; debounceMs?: number; intervalMs?: number }) {
  const { docker, log = () => {} } = opts;
  let timer: NodeJS.Timeout | null = null;
  let running = false;
  let again = false;
  const run = async () => {
    if (!isCfEnabled()) return;
    if (running) {
      again = true;
      return;
    }
    running = true;
    try {
      const r = await reconcileInstance(docker);
      if (r && r.errors.length > 0) log(`Cloudflare sync: ${r.errors.join("; ")}`);
    } catch (err) {
      log(`Cloudflare sync failed: ${msg(err)}`);
    } finally {
      running = false;
      if (again) {
        again = false;
        schedule();
      }
    }
  };
  const schedule = () => {
    if (!isCfEnabled()) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => void run(), opts.debounceMs ?? 3000);
    timer.unref?.();
  };
  onRoutesChanged(schedule);
  schedule();
  const hb = setInterval(() => void run(), opts.intervalMs ?? 10 * 60 * 1000);
  hb.unref?.();
  return { run, stop: () => { onRoutesChanged(null); clearInterval(hb); if (timer) clearTimeout(timer); } };
}
