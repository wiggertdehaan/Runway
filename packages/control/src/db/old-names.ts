import { db } from "./index.js";

/**
 * Old host names of an app that now lives on another name. By default such a
 * name answers ONLY with a permanent redirect to the app's current name (never
 * with the app), so it is not a way around the access rules of the new name.
 * Stored apart from `apps.domain` / `apps.custom_domain` on purpose: everything
 * that derives hosts from those columns (DNS records, tunnel ingress, Cloudflare
 * Access) never sees an old name.
 */
export type OldNameMode = "redirect" | "serve";

export interface OldName {
  host: string;
  app_id: string;
  mode: OldNameMode;
  created_at: string;
}

export const MAX_OLD_NAMES_PER_APP = 10;

const asMode = (m: unknown): OldNameMode => (m === "serve" ? "serve" : "redirect");

export function listOldNames(): OldName[] {
  const rows = db.prepare(`SELECT host, app_id, mode, created_at FROM app_old_names ORDER BY host`).all() as unknown as OldName[];
  return rows.map((r) => ({ ...r, mode: asMode(r.mode) }));
}

export function listOldNamesForApp(appId: string): OldName[] {
  const rows = db
    .prepare(`SELECT host, app_id, mode, created_at FROM app_old_names WHERE app_id = ? ORDER BY host`)
    .all(appId) as unknown as OldName[];
  return rows.map((r) => ({ ...r, mode: asMode(r.mode) }));
}

export function getOldName(host: string): OldName | undefined {
  const r = db.prepare(`SELECT host, app_id, mode, created_at FROM app_old_names WHERE host = ?`).get(host.toLowerCase()) as unknown as OldName | undefined;
  return r ? { ...r, mode: asMode(r.mode) } : undefined;
}

export function addOldName(host: string, appId: string, mode: OldNameMode = "redirect"): void {
  db.prepare(`INSERT INTO app_old_names (host, app_id, mode) VALUES (?, ?, ?)`).run(host.toLowerCase(), appId, asMode(mode));
}

export function setOldNameMode(host: string, appId: string, mode: OldNameMode): boolean {
  return db.prepare(`UPDATE app_old_names SET mode = ? WHERE host = ? AND app_id = ?`).run(asMode(mode), host.toLowerCase(), appId).changes > 0;
}

export function removeOldName(host: string, appId: string): boolean {
  return db.prepare(`DELETE FROM app_old_names WHERE host = ? AND app_id = ?`).run(host.toLowerCase(), appId).changes > 0;
}

/**
 * Old names of the DASHBOARD itself (instance level, not per app): after the dashboard moved to a new host the
 * old one only ever answers with a redirect to the new one. There is no "serve" mode for these.
 */
export const MAX_OLD_DASHBOARD_NAMES = 10;

export function listOldDashboardNames(): Array<{ host: string; created_at: string }> {
  return db.prepare(`SELECT host, created_at FROM old_dashboard_names ORDER BY host`).all() as unknown as Array<{ host: string; created_at: string }>;
}

export function addOldDashboardName(host: string): void {
  db.prepare(`INSERT INTO old_dashboard_names (host) VALUES (?)`).run(host.toLowerCase());
}

export function removeOldDashboardName(host: string): boolean {
  return db.prepare(`DELETE FROM old_dashboard_names WHERE host = ?`).run(host.toLowerCase()).changes > 0;
}
