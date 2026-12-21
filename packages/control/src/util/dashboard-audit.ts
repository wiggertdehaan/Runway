/**
 * What the dashboard writes to the audit log for an app change made through a form. The same changes
 * made through the API are logged by middleware/api-audit.ts; without this a person with a borrowed or
 * hijacked session could turn off sign-in for an app or replace a secret, and nothing would say who
 * did it or when. Like the API log it says WHAT changed (field names, the env var NAME), never values.
 */
import { finalizeDetail } from "./audit-detail.js";

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

interface Rule {
  re: RegExp;
  action: string;
}

// Routes (under /apps/:id/ and /settings) that change something and have no audit line of their own. A test
// (routes/dashboard-audit-coverage.test.ts) reads routes/web.ts and fails for a POST route there that is neither in
// this list, nor audits itself, nor is on its short list of harmless ones: a new route has to make that choice.
const RULES: Rule[] = [
  { re: /^\/apps\/[^/]+\/sso$/, action: "dashboard_sso_changed" },
  { re: /^\/apps\/[^/]+\/sso\/email\/delete$/, action: "dashboard_sso_email_removed" },
  { re: /^\/apps\/[^/]+\/healthcheck$/, action: "dashboard_healthcheck_changed" },
  { re: /^\/apps\/[^/]+\/description$/, action: "dashboard_description_changed" },
  { re: /^\/apps\/[^/]+\/env$/, action: "dashboard_env_set" },
  { re: /^\/apps\/[^/]+\/env\/[^/]+\/delete$/, action: "dashboard_env_deleted" },
  { re: /^\/apps\/[^/]+\/volumes$/, action: "dashboard_volumes_changed" },
  { re: /^\/apps\/[^/]+\/volumes\/delete$/, action: "dashboard_volumes_deleted" },
  // what stands in front of an app, which code it runs, and what the instance trusts
  { re: /^\/apps\/[^/]+\/basic-auth$/, action: "dashboard_basic_auth_changed" },
  { re: /^\/apps\/[^/]+\/domain$/, action: "dashboard_domain_changed" },
  { re: /^\/apps\/[^/]+\/rollback\/[^/]+$/, action: "dashboard_rollback" },
  { re: /^\/apps\/[^/]+\/scan-threshold$/, action: "dashboard_scan_threshold_changed" },
  { re: /^\/apps\/[^/]+\/scan-floor-exempt$/, action: "dashboard_scan_floor_exempt_changed" },
  { re: /^\/apps\/[^/]+\/public-paths\/(learn\/(start|stop|lock)|refused\/add)$/, action: "dashboard_public_learn_changed" },
  { re: /^\/apps\/[^/]+\/skills$/, action: "dashboard_skills_changed" },
  { re: /^\/settings$/, action: "dashboard_settings_changed" },
  { re: /^\/settings\/scan-floor$/, action: "dashboard_scan_floor_changed" },
  { re: /^\/settings\/upload-limit$/, action: "dashboard_upload_limit_changed" },
  { re: /^\/settings\/image-retention$/, action: "dashboard_image_retention_changed" },
  { re: /^\/settings\/prune-build-cache$/, action: "dashboard_build_cache_pruned" },
  { re: /^\/settings\/oauth\/(google|microsoft)$/, action: "dashboard_oauth_provider_changed" },
  { re: /^\/settings\/webhook$/, action: "dashboard_webhook_changed" },
];

/** The names of the rules, for the coverage test. */
export const DASHBOARD_AUDIT_RULES: readonly RegExp[] = RULES.map((r) => r.re);

export function dashboardAuditEntry(
  method: string,
  path: string,
  body: Record<string, unknown> | null,
  status: number
): { action: string; detail: string } | null {
  if (method !== "POST") return null;
  const rule = RULES.find((r) => r.re.test(path));
  if (!rule) return null;
  const parts = path.split("/");
  const isApp = parts[1] === "apps";
  const appId = isApp ? (parts[2] ?? "") : "";
  const fields = Object.keys(body ?? {})
    .filter((k) => k !== "_csrf")
    .map((k) => k.replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 40))
    .filter(Boolean)
    .sort();
  const bits = [...(isApp ? [`app=${appId.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40)}`] : []), `fields=${fields.join(",") || "-"}`];
  // The name of an environment variable is not a secret (the API log records it too); its value never is logged.
  let key: string | undefined;
  if (rule.action === "dashboard_env_deleted") {
    try {
      key = decodeURIComponent(parts[4] ?? "");
    } catch {
      key = undefined;
    }
  } else if (rule.action === "dashboard_env_set" && typeof body?.["key"] === "string") {
    key = body["key"].trim();
  }
  if (key && ENV_NAME.test(key)) bits.push(`key=${key}`);
  bits.push(`status=${status}`);
  return { action: rule.action, detail: finalizeDetail(bits.join(" ")) };
}
