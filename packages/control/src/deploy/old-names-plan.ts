import { getApp, listApps } from "../db/apps.js";
import { listOldDashboardNames, listOldNames, listOldNamesForApp } from "../db/old-names.js";
import { normalizeHost } from "../db/domain-index.js";
import { currentCf, effectiveMode, primaryHost, redirectorWanted } from "../util/old-names.js";
import type { RedirectEntry } from "./redirects.js";

/**
 * What every old name does right now, decided from the database. The one place
 * that turns "stored mode" into "what is served": a name serves the app only
 * when every condition holds (util/old-names.ts effectiveMode), in every other
 * case, and whenever anything is unclear, it redirects.
 */
export interface OldNamePlan {
  /** Names that answer with a redirect, and where to. */
  redirects: RedirectEntry[];
  /** Hosts an app also answers on (public apps only), by app id. */
  served: Map<string, string[]>;
  /** The redirector holds 80/443 (Cloudflare on, ports closed) instead of the gateway. */
  useRedirector: boolean;
  /** Any old name exists at all (so 80/443 cannot simply be closed without the redirector). */
  anyNames: boolean;
}

export function computeOldNamePlan(): OldNamePlan {
  const cf = currentCf();
  const names = listOldNames();
  const plan: OldNamePlan = { redirects: [], served: new Map(), useRedirector: false, anyNames: false };
  for (const n of names) {
    const app = getApp(n.app_id);
    if (!app || app.deleted_at) continue; // a trashed app answers nowhere
    plan.anyNames = true;
    const target = primaryHost(app);
    if (!target || target === n.host) continue; // nothing to point at yet
    const redirectorOn = redirectorWanted(cf, true);
    const mode = redirectorOn ? "redirect" : effectiveMode(n, app, cf);
    if (mode === "serve") {
      const list = plan.served.get(app.id) ?? [];
      list.push(n.host);
      plan.served.set(app.id, list);
    } else {
      plan.redirects.push({ host: n.host, target });
    }
  }
  // Old names of the dashboard itself: always a redirect, to the dashboard's current host.
  const dash = normalizeHost(process.env.DASHBOARD_DOMAIN ?? "");
  for (const n of listOldDashboardNames()) {
    plan.anyNames = true;
    if (dash && n.host !== dash) plan.redirects.push({ host: n.host, target: dash });
  }
  plan.useRedirector = redirectorWanted(cf, plan.anyNames);
  return plan;
}

/** Hosts this app also answers on (route files call this when they are written). */
export function servedOldNamesFor(appId: string): string[] {
  const app = getApp(appId);
  if (!app || app.deleted_at) return [];
  const own = listOldNamesForApp(appId);
  if (own.length === 0) return [];
  const cf = currentCf();
  if (redirectorWanted(cf, true)) return [];
  return own.filter((n) => effectiveMode(n, app, cf) === "serve").map((n) => n.host);
}
