import { getSetting, setSetting, deleteSetting } from "../db/settings.js";
import { createCloudflareApi, type CloudflareApi } from "./api.js";

/**
 * Cloudflare Zero Trust is OPTIONAL per instance. Everything here reads the
 * `cf_enabled` flag first; with it off (the default, and what every existing
 * installation has) no other module may change what Runway does.
 */

export interface CfConfig {
  enabled: boolean;
  accountId: string;
  /** Team domain of Cloudflare Access, e.g. "myteam.cloudflareaccess.com". */
  teamDomain: string;
  /** E-mail domains allowed through Access, e.g. ["roamler.com"]. */
  allowedEmailDomains: string[];
  /** True once an API token is stored (the token itself is never shown). */
  hasToken: boolean;
  /** Admin says ports 80/443 are closed: only then is CF-Connecting-IP trusted on apps. */
  originLocked: boolean;
}

export function isCfEnabled(): boolean {
  return getSetting("cf_enabled") === "1";
}

export function getCfToken(): string | undefined {
  return getSetting("cf_api_token") || undefined;
}

export function getCfConfig(): CfConfig {
  return {
    enabled: isCfEnabled(),
    accountId: getSetting("cf_account_id") ?? "",
    teamDomain: getSetting("cf_team_domain") ?? "",
    allowedEmailDomains: parseEmailDomains(getSetting("cf_allowed_email_domains") ?? ""),
    hasToken: !!getCfToken(),
    originLocked: getSetting("cf_origin_locked") === "1",
  };
}

type ApiFactory = (token: string, accountId?: string) => CloudflareApi;
let apiFactory: ApiFactory = (token, accountId) => createCloudflareApi({ token, accountId });

/** Tests swap in a fake here; production never calls this. */
export function setCloudflareApiFactory(f: ApiFactory | null): void {
  apiFactory = f ?? ((token, accountId) => createCloudflareApi({ token, accountId }));
}

export function cloudflareApiFor(token: string, accountId?: string): CloudflareApi {
  return apiFactory(token, accountId);
}

/** The client for this instance, or null when CF is off or has no token. */
export function cloudflareApiForInstance(): CloudflareApi | null {
  const token = getCfToken();
  if (!isCfEnabled() || !token) return null;
  return apiFactory(token, getSetting("cf_account_id") || undefined);
}

const EMAIL_DOMAIN = /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;

/** "@Roamler.com" -> "roamler.com"; null when it is not a plausible domain. */
export function normalizeEmailDomain(input: string): string | null {
  const d = input.trim().toLowerCase().replace(/^@/, "");
  return EMAIL_DOMAIN.test(d) ? d : null;
}

/** Split a stored/typed list (commas, spaces, newlines), drop invalid, dedupe. */
export function parseEmailDomains(input: string): string[] {
  const out: string[] = [];
  for (const part of input.split(/[\s,;]+/)) {
    const d = normalizeEmailDomain(part);
    if (d && !out.includes(d)) out.push(d);
  }
  return out;
}

const TEAM_DOMAIN = /^[a-z0-9-]+\.cloudflareaccess\.com$/;
const ACCOUNT_ID = /^[a-f0-9]{32}$/;

/** "https://Team.cloudflareaccess.com/" -> "team.cloudflareaccess.com"; null if invalid. */
export function normalizeTeamDomain(input: string): string | null {
  const d = input.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  return TEAM_DOMAIN.test(d) ? d : null;
}

export function normalizeAccountId(input: string): string | null {
  const v = input.trim().toLowerCase();
  return ACCOUNT_ID.test(v) ? v : null;
}

export type CfSettingsInput = {
  enabled: boolean;
  /** Empty = keep the stored token. */
  token: string;
  accountId: string;
  teamDomain: string;
  emailDomains: string;
  originLocked: boolean;
};

export type CfSettingsResult =
  | { ok: true; changed: string[] }
  | { ok: false; error: "account_id" | "team_domain" | "email_domains" | "token_missing" | "token_bad" };

/**
 * Validate and store the Cloudflare settings. Nothing is stored unless every
 * field is valid. Turning CF on needs a token (new or stored), an account id,
 * a team domain and at least one e-mail domain: without those Access could
 * only be misconfigured. Turning it off keeps the other values for later.
 * Returns the names of what changed (never values) for the audit log.
 */
export function saveCfSettings(input: CfSettingsInput): CfSettingsResult {
  const accountRaw = input.accountId.trim();
  const accountId = accountRaw ? normalizeAccountId(accountRaw) : "";
  if (accountId === null) return { ok: false, error: "account_id" };
  const teamRaw = input.teamDomain.trim();
  const teamDomain = teamRaw ? normalizeTeamDomain(teamRaw) : "";
  if (teamDomain === null) return { ok: false, error: "team_domain" };
  const domains = parseEmailDomains(input.emailDomains);
  const typed = input.emailDomains.split(/[\s,;]+/).filter(Boolean);
  if (typed.length !== domains.length && typed.some((t) => !normalizeEmailDomain(t))) {
    return { ok: false, error: "email_domains" };
  }
  const token = input.token.trim();
  if (token && !/^[A-Za-z0-9_-]{20,200}$/.test(token)) return { ok: false, error: "token_bad" };
  const haveToken = !!token || !!getCfToken();
  if (input.enabled) {
    if (!haveToken) return { ok: false, error: "token_missing" };
    if (!accountId) return { ok: false, error: "account_id" };
    if (!teamDomain) return { ok: false, error: "team_domain" };
    if (domains.length === 0) return { ok: false, error: "email_domains" };
  }

  const changed: string[] = [];
  const put = (name: string, key: Parameters<typeof setSetting>[0], value: string, current: string | undefined) => {
    if (value === (current ?? "")) return;
    if (value) setSetting(key, value);
    else deleteSetting(key);
    changed.push(name);
  };
  put("enabled", "cf_enabled", input.enabled ? "1" : "", getSetting("cf_enabled"));
  if (token) {
    setSetting("cf_api_token", token);
    changed.push("api_token");
  }
  put("account_id", "cf_account_id", accountId, getSetting("cf_account_id"));
  put("team_domain", "cf_team_domain", teamDomain, getSetting("cf_team_domain"));
  put("allowed_email_domains", "cf_allowed_email_domains", domains.join(","), getSetting("cf_allowed_email_domains"));
  put("origin_locked", "cf_origin_locked", input.originLocked ? "1" : "", getSetting("cf_origin_locked"));
  return { ok: true, changed };
}
