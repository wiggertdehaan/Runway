/**
 * Move the generated names of existing apps to the current base domain. Changing the base domain only affects
 * new apps; this is the explicit action for the rest: per app old name -> new name, and the old name becomes an
 * old name of the app (a 301 to the new one). Apps on a custom domain are untouched (their generated name is not
 * the one people use), and nothing is changed for an app that cannot be moved cleanly: it is listed with why.
 */
import { db } from "../db/index.js";
import { getApp, listApps, updateApp, type App } from "../db/apps.js";
import { getSetting, slugify } from "../db/settings.js";
import { normalizeHost } from "../db/domain-index.js";
import { MAX_OLD_NAMES_PER_APP, addOldName, listOldNamesForApp } from "../db/old-names.js";
import { checkGeneratedDomain, isUniqueViolation } from "../util/domain.js";
import { isReservedOldName } from "../util/old-names.js";
import { appRouteExists, writeAppRoute, appBasicAuth } from "./gateway.js";
import { appContainerName } from "./index.js";
import { syncOldNames } from "./old-names-sync.js";
import { logAudit } from "../db/audit.js";
import { routesChanged } from "../cloudflare/trigger.js";

export type MoveProblem = "name_taken" | "reserved" | "old_name_reserved" | "too_many_old_names" | "no_name";

export const MOVE_PROBLEM_TEXT: Record<MoveProblem, string> = {
  name_taken: "The new name is already used by another app or old name.",
  reserved: "The new name falls under the dashboard host.",
  old_name_reserved:
    "The current name sits under the dashboard host, which cannot be an old name while it is still the dashboard. Move DASHBOARD_DOMAIN first, then run this again.",
  too_many_old_names: `The app already has ${MAX_OLD_NAMES_PER_APP} old names.`,
  no_name: "The app has no name to derive a new host from.",
};

export interface MoveItem {
  appId: string;
  appName: string;
  from: string;
  to: string;
  problem: MoveProblem | null;
}

export interface MovePlan {
  base: string;
  items: MoveItem[];
  movable: number;
}

/** What would change, without changing anything. Pure reads. */
export function planBaseMove(): MovePlan {
  const base = normalizeHost(getSetting("base_domain") ?? "");
  const items: MoveItem[] = [];
  if (!base) return { base, items, movable: 0 };
  for (const a of listApps()) {
    if (a.deleted_at || !a.domain) continue;
    const slug = slugify(a.name ?? "");
    const from = normalizeHost(a.domain);
    if (!slug) {
      items.push({ appId: a.id, appName: a.name ?? a.id, from, to: "", problem: "no_name" });
      continue;
    }
    const to = `${slug}.${base}`;
    if (from === to) continue;
    let problem: MoveProblem | null = null;
    const gen = checkGeneratedDomain(to, a.id);
    if (gen === "reserved") problem = "reserved";
    else if (gen === "conflict") problem = "name_taken";
    else if (isReservedOldName(from, true)) problem = "old_name_reserved";
    else if (listOldNamesForApp(a.id).length >= MAX_OLD_NAMES_PER_APP) problem = "too_many_old_names";
    items.push({ appId: a.id, appName: a.name ?? a.id, from, to, problem });
  }
  return { base, items, movable: items.filter((i) => !i.problem).length };
}

export interface MoveResult {
  moved: MoveItem[];
  skipped: MoveItem[];
}

async function refreshRoute(app: App): Promise<void> {
  if (!app.domain || !(await appRouteExists(app.id))) return;
  await writeAppRoute({
    appId: app.id,
    containerName: appContainerName(app.id),
    domain: app.domain,
    customDomain: app.custom_domain,
    port: app.port,
    basicAuth: appBasicAuth(app),
    ssoEnabled: !!app.sso_enabled,
  });
}

/** Do it: each app in one transaction (new name + old name together or not at all), an audit line per app, then one sync. */
export async function applyBaseMove(actor: { id: string; username: string }): Promise<MoveResult> {
  const plan = planBaseMove(); // re-planned at the moment of the click, never taken from the form
  const result: MoveResult = { moved: [], skipped: plan.items.filter((i) => i.problem) };
  for (const item of plan.items.filter((i) => !i.problem)) {
    const before = getApp(item.appId);
    if (!before) continue;
    try {
      db.exec("BEGIN");
      try {
        updateApp(item.appId, { domain: item.to });
        addOldName(item.from, item.appId, "redirect");
        db.exec("COMMIT");
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }
    } catch (err) {
      if (!isUniqueViolation(err)) throw err;
      result.skipped.push({ ...item, problem: "name_taken" });
      continue;
    }
    const after = getApp(item.appId);
    if (after) await refreshRoute(after); // the route file holds the old host until it is rewritten
    logAudit(actor.id, actor.username, "app_domain_moved", { detail: `${item.appName}: ${item.from} -> ${item.to} (old name kept as 301)` });
    result.moved.push(item);
  }
  await syncOldNames();
  if (result.moved.length > 0) routesChanged(); // DNS records and Access for the new names, also for apps without a route file
  return result;
}
