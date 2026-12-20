import type { App } from "../db/apps.js";
import { addOldName, getOldName, removeOldName, setOldNameMode, type OldNameMode } from "../db/old-names.js";
import { normalizeHost } from "../db/domain-index.js";
import { isUniqueViolation } from "../util/domain.js";
import { canServeOldNames, currentCf, validateOldName, type OldNameError } from "../util/old-names.js";
import { syncOldNames, type OldNameSyncResult } from "./old-names-sync.js";

/**
 * The one place that adds, changes and removes an old name, used by the REST API
 * and the dashboard so both apply the same rules.
 */
export type OldNameAction =
  | { ok: true; host: string; sync: OldNameSyncResult }
  | { ok: false; error: OldNameError | "not_found" };

export async function saveOldName(app: App, rawHost: string, mode: OldNameMode, opts: { admin?: boolean } = {}): Promise<OldNameAction> {
  const host = normalizeHost(rawHost ?? "");
  const existing = host ? getOldName(host) : undefined;
  if (existing && existing.app_id !== app.id) return { ok: false, error: "conflict" };
  if (mode === "serve") {
    const ok = canServeOldNames(app, currentCf());
    if (!ok.ok) return { ok: false, error: ok.error };
  }
  if (existing) {
    setOldNameMode(existing.host, app.id, mode);
  } else {
    const check = validateOldName(rawHost, app, { admin: opts.admin });
    if (!check.ok) return { ok: false, error: check.error };
    try {
      addOldName(check.host, app.id, mode);
    } catch (err) {
      if (isUniqueViolation(err)) return { ok: false, error: "conflict" };
      throw err;
    }
  }
  return { ok: true, host: existing?.host ?? host, sync: await syncOldNames() };
}

export async function deleteOldName(app: App, rawHost: string): Promise<OldNameAction> {
  const host = normalizeHost(rawHost ?? "");
  if (!host || !removeOldName(host, app.id)) return { ok: false, error: "not_found" };
  return { ok: true, host, sync: await syncOldNames() };
}

