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

// Routes under /apps/:id/ that change something and have no audit line of their own.
const RULES: Rule[] = [
  { re: /^\/apps\/[^/]+\/sso$/, action: "dashboard_sso_changed" },
  { re: /^\/apps\/[^/]+\/sso\/email\/delete$/, action: "dashboard_sso_email_removed" },
  { re: /^\/apps\/[^/]+\/healthcheck$/, action: "dashboard_healthcheck_changed" },
  { re: /^\/apps\/[^/]+\/description$/, action: "dashboard_description_changed" },
  { re: /^\/apps\/[^/]+\/env$/, action: "dashboard_env_set" },
  { re: /^\/apps\/[^/]+\/env\/[^/]+\/delete$/, action: "dashboard_env_deleted" },
  { re: /^\/apps\/[^/]+\/volumes$/, action: "dashboard_volumes_changed" },
  { re: /^\/apps\/[^/]+\/volumes\/delete$/, action: "dashboard_volumes_deleted" },
];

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
  const appId = parts[2] ?? "";
  const fields = Object.keys(body ?? {})
    .filter((k) => k !== "_csrf")
    .map((k) => k.replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 40))
    .filter(Boolean)
    .sort();
  const bits = [`app=${appId.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40)}`, `fields=${fields.join(",") || "-"}`];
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
