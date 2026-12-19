import { getSetting } from "../db/settings.js";
import { listApps } from "../db/apps.js";
import type { CloudflareApi } from "./api.js";
import { CLOUDFLARED_CONTAINER, INTERNAL_NETWORK, cloudflaredImage, ensureCloudflared, type CloudflaredDocker, type CloudflaredOutcome } from "./cloudflared.js";
import { cloudflareApiForInstance, getCfConfig, isCfEnabled } from "./config.js";
import { dashboardAccessSpecs, syncAccess, type AccessSyncResult } from "./access.js";
import { desiredHosts, syncDns, type DnsSyncResult } from "./dns.js";
import { listCfDomains, type CfDomain } from "./domains.js";
import { buildIngress } from "./ingress.js";
import { onRoutesChanged } from "./trigger.js";

export interface ReconcileInput {
  api: CloudflareApi;
  docker: CloudflaredDocker;
  domains: CfDomain[];
  dashboardHost?: string | null;
  apps: Array<{ domain: string | null; custom_domain: string | null; status: string }>;
  tunnelId: string;
  tunnelToken: string;
  image?: string;
  /** Who gets through Access (from the settings). */
  access: { emailDomains: string[]; allowedIdps: string[] };
}

export interface ReconcileResult {
  hosts: number;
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
  const res: ReconcileResult = { hosts: hosts.length, ingress: "ok", dns: null, access: null, container: "unchanged", errors: [] };
  try {
    await i.api.putTunnelIngress(i.tunnelId, buildIngress(hosts));
  } catch (err) {
    res.ingress = "failed";
    res.errors.push(`ingress: ${msg(err)}`);
  }
  try {
    res.dns = await syncDns(i.api, { desired: hosts, domains: i.domains, tunnelId: i.tunnelId });
    for (const f of res.dns.failed) res.errors.push(`dns ${f.host}: ${f.message}`);
  } catch (err) {
    res.errors.push(`dns: ${msg(err)}`);
  }
  try {
    // The dashboard always sits behind Access once Cloudflare is on (no toggle: it is the control plane).
    const specs = i.dashboardHost && desiredHosts({ dashboardHost: i.dashboardHost, apps: [] }, i.domains).length > 0 ? dashboardAccessSpecs(i.dashboardHost, i.access) : [];
    res.access = await syncAccess(i.api, specs, i.domains);
    for (const f of res.access.failed) res.errors.push(`access ${f.name}: ${f.message}`);
  } catch (err) {
    res.errors.push(`access: ${msg(err)}`);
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
  if (!isCfEnabled() || !api || !tunnelId || !tunnelToken) return null;
  return reconcileCloudflare({
    api,
    docker,
    domains: listCfDomains(),
    dashboardHost: process.env.DASHBOARD_DOMAIN,
    apps: listApps(),
    tunnelId,
    tunnelToken,
    access: { emailDomains: getCfConfig().allowedEmailDomains, allowedIdps: getCfConfig().allowedIdps },
  });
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
