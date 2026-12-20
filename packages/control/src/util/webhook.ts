import { getSetting } from "../db/settings.js";
import { pinnedFetch } from "./pinned-fetch.js";

export async function notifyDeployFailure(
  appName: string,
  appId: string,
  error: string
): Promise<void> {
  const url = getSetting("webhook_url");
  if (!url) return;

  // pinnedFetch checks the address and connects to exactly the addresses it checked
  // (a name that passed at save time may resolve elsewhere now, and again a moment later).

  try {
    await pinnedFetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: `Deploy failed for ${appName || appId}: ${error}`,
        app_id: appId,
        app_name: appName,
        error,
        timestamp: new Date().toISOString(),
      }),
      signal: AbortSignal.timeout(5000),
      redirect: "error",
    });
  } catch {
    // Best-effort — don't let webhook failures break deploys
  }
}

/**
 * Report the outcome of a rebuild run through the same webhook the
 * deploy-failure and rescan notices use.
 */
export async function notifyRebuildSummary(
  text: string,
  runId: number
): Promise<void> {
  const url = getSetting("webhook_url");
  if (!url) return;
  try {
    await pinnedFetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text,
        rebuild_run_id: runId,
        timestamp: new Date().toISOString(),
      }),
      signal: AbortSignal.timeout(5000),
      redirect: "error",
    });
  } catch {
    // Best-effort — a webhook failure must not affect the run.
  }
}

/**
 * Generic admin notice over the configured webhook (quarantine events,
 * automatic minor jumps, major-available notices). Same SSRF re-check and
 * best-effort behaviour as the other notices.
 */
export async function notifyAdminWebhook(
  text: string,
  extra: Record<string, unknown> = {}
): Promise<void> {
  const url = getSetting("webhook_url");
  if (!url) return;
  try {
    await pinnedFetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, ...extra, timestamp: new Date().toISOString() }),
      signal: AbortSignal.timeout(5000),
      redirect: "error",
    });
  } catch {
    // Best-effort — never break the caller.
  }
}
