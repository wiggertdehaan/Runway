import { deleteSetting, getSetting, setSetting } from "../db/settings.js";
import type { CloudflareApi } from "./api.js";

/** One tunnel per instance, named so two Runways in one account never share one. */
export function tunnelNameFor(dashboardHost: string | undefined | null): string {
  const base = (dashboardHost ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return `runway-${base || "instance"}`.slice(0, 60);
}

export function getTunnelId(): string | undefined {
  return getSetting("cf_tunnel_id") || undefined;
}

/**
 * Make sure this instance has a tunnel in the account and remember its id and
 * run token. Reuses an existing tunnel of the same name (a second click, or a
 * restored database) instead of making a duplicate.
 */
export async function ensureTunnel(api: CloudflareApi, dashboardHost: string | undefined | null): Promise<{ id: string; created: boolean }> {
  const existingId = getTunnelId();
  if (existingId && getSetting("cf_tunnel_token")) return { id: existingId, created: false };
  const name = tunnelNameFor(dashboardHost);
  const found = await api.findTunnel(name);
  const tunnel = found ?? (await api.createTunnel(name));
  const token = await api.getTunnelToken(tunnel.id);
  setSetting("cf_tunnel_id", tunnel.id);
  setSetting("cf_tunnel_token", token);
  return { id: tunnel.id, created: !found };
}

export function forgetTunnel(): void {
  deleteSetting("cf_tunnel_id");
  deleteSetting("cf_tunnel_token");
}
