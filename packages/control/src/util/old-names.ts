import { getSetting } from "../db/settings.js";
import { db } from "../db/index.js";
import { normalizeHost } from "../db/domain-index.js";
import { isCfEnabled } from "../cloudflare/config.js";
import { MAX_OLD_DASHBOARD_NAMES, MAX_OLD_NAMES_PER_APP, listOldDashboardNames, listOldNamesForApp, type OldName, type OldNameMode } from "../db/old-names.js";

export type OldNameError =
  | "format"
  | "reserved"
  | "conflict"
  | "same_as_current"
  | "too_many"
  | "serve_needs_public_app"
  | "serve_not_with_sso"
  | "serve_not_with_redirector";

export type OldNameCheck = { ok: true; host: string } | { ok: false; error: OldNameError };

export const OLD_NAME_MESSAGES: Record<OldNameError, string> = {
  format: "That is not a valid host name.",
  reserved: "That name is reserved (the dashboard or the base domain itself).",
  conflict: "That name is already used by an app or as an old name.",
  same_as_current: "That is the app's current name: an old name must be a different one.",
  too_many: `An app can have at most ${MAX_OLD_NAMES_PER_APP} old names.`,
  serve_needs_public_app: "Serving an old name is only allowed for a public app (Cloudflare Access off). Without that the old name would be a way around the access rules; it redirects instead.",
  serve_not_with_sso: "Serving an old name is not possible for an app with single sign-on: sign-in is tied to the app's current name. It redirects instead.",
  serve_not_with_redirector: "While the redirector holds ports 80/443 (Cloudflare on, ports closed) old names only redirect.",
};

interface AppForNames {
  id: string;
  domain: string | null;
  custom_domain: string | null;
  sso_enabled?: number | null;
  cf_access?: number | null;
}

/** The name an app is reached on now: its custom domain, else its generated one. */
export function primaryHost(app: Pick<AppForNames, "domain" | "custom_domain">): string | null {
  const h = app.custom_domain || app.domain;
  return h ? normalizeHost(h) : null;
}

/**
 * The reservations an old name is held to: nothing under the CURRENT dashboard host (so once the dashboard has moved
 * away, its former host is free again), never the base domain itself, and below the base domain only for an admin.
 */
export function isReservedOldName(host: string, admin: boolean): boolean {
  const dash = normalizeHost(process.env.DASHBOARD_DOMAIN ?? "");
  const base = normalizeHost(getSetting("base_domain") ?? "");
  if ((dash && (host === dash || host.endsWith(`.${dash}`))) || (base && host === base)) return true;
  return !!(base && host.endsWith(`.${base}`) && !admin);
}

/**
 * Validate a new old name for `app` (format, reserved, conflicts, limit). Held to the same reservations as a
 * custom domain: nothing under the dashboard host, never the base domain itself, and below the base domain only
 * names an ADMINISTRATOR adds (a member could otherwise park `login.<base>` or `crm.<base>` on any app, with
 * "serve" make it answer there, or keep a colleague from ever using that name).
 */
export function validateOldName(raw: string, app: AppForNames, opts: { admin?: boolean } = {}): OldNameCheck {
  const host = normalizeHost(raw ?? "");
  if (!host || host.length > 253 || !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(host) || !host.includes(".") || host.includes("..")) {
    return { ok: false, error: "format" };
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.split(".").some((l) => l.length === 0 || l.length > 63)) return { ok: false, error: "format" };
  if (isReservedOldName(host, !!opts.admin)) return { ok: false, error: "reserved" };
  const own = [app.domain, app.custom_domain].filter((x): x is string => !!x).map(normalizeHost);
  if (own.includes(host)) return { ok: false, error: "same_as_current" };
  const taken = db
    .prepare(`SELECT 1 AS t FROM apps WHERE lower(domain) = ? OR lower(custom_domain) = ? LIMIT 1`)
    .get(host, host);
  const old = db.prepare(`SELECT 1 AS t FROM app_old_names WHERE host = ? LIMIT 1`).get(host);
  if (taken || old) return { ok: false, error: "conflict" };
  if (listOldNamesForApp(app.id).length >= MAX_OLD_NAMES_PER_APP) return { ok: false, error: "too_many" };
  return { ok: true, host };
}

/** Is the redirector (not the gateway) the one that holds 80/443 for old names? */
export function redirectorWanted(cf: { enabled: boolean; originLocked: boolean }, hasNames: boolean): boolean {
  return cf.enabled && cf.originLocked && hasNames;
}

/**
 * May this app serve its old names (instead of redirecting)? Only when nothing
 * stands in front of the app's own name: Cloudflare off, or the app made
 * public on purpose; never with single sign-on (its sign-in is bound to the
 * current name), never while the redirector holds the ports.
 */
export function canServeOldNames(
  app: Pick<AppForNames, "sso_enabled" | "cf_access">,
  cf: { enabled: boolean; originLocked: boolean },
  hasNames = true
): { ok: true } | { ok: false; error: OldNameError } {
  if (redirectorWanted(cf, hasNames)) return { ok: false, error: "serve_not_with_redirector" };
  if (cf.enabled && app.cf_access !== 0) return { ok: false, error: "serve_needs_public_app" };
  if (app.sso_enabled) return { ok: false, error: "serve_not_with_sso" };
  return { ok: true };
}

/** What a stored name really does right now: serve only when everything allows it, otherwise redirect. */
export function effectiveMode(name: Pick<OldName, "mode">, app: AppForNames, cf: { enabled: boolean; originLocked: boolean }): OldNameMode {
  if (name.mode !== "serve") return "redirect";
  return canServeOldNames(app, cf).ok ? "serve" : "redirect";
}

export function currentCf(): { enabled: boolean; originLocked: boolean } {
  return { enabled: isCfEnabled(), originLocked: getSetting("cf_origin_locked") === "1" };
}

/** An old name of the dashboard (administrators only): a plain host that is not in use for anything else. */
export function validateOldDashboardName(raw: string): OldNameCheck | { ok: false; error: "no_dashboard" | "too_many" } {
  const host = normalizeHost(raw ?? "");
  if (!host || host.length > 253 || !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(host) || !host.includes(".") || host.includes("..")) return { ok: false, error: "format" };
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.split(".").some((l) => l.length === 0 || l.length > 63)) return { ok: false, error: "format" };
  if (!normalizeHost(process.env.DASHBOARD_DOMAIN ?? "")) return { ok: false, error: "no_dashboard" };
  if (isReservedOldName(host, true)) return { ok: false, error: "reserved" };
  const taken = db.prepare(`SELECT 1 AS t FROM apps WHERE lower(domain) = ? OR lower(custom_domain) = ? LIMIT 1`).get(host, host);
  const old = db.prepare(`SELECT 1 AS t FROM app_old_names WHERE host = ? LIMIT 1`).get(host);
  const dashOld = db.prepare(`SELECT 1 AS t FROM old_dashboard_names WHERE host = ? LIMIT 1`).get(host);
  if (taken || old || dashOld) return { ok: false, error: "conflict" };
  if (listOldDashboardNames().length >= MAX_OLD_DASHBOARD_NAMES) return { ok: false, error: "too_many" };
  return { ok: true, host };
}

export const OLD_DASHBOARD_MESSAGES: Record<string, string> = {
  format: OLD_NAME_MESSAGES.format,
  reserved: "That name is the dashboard's own host (or below it), or the base domain itself.",
  conflict: "That name is already used by an app, an old app name or another old dashboard name.",
  too_many: `At most ${MAX_OLD_DASHBOARD_NAMES} old dashboard names.`,
  no_dashboard: "This instance has no dashboard domain (DASHBOARD_DOMAIN), so there is nothing to redirect to.",
};
