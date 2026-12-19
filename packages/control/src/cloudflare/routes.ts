import { appBasicAuth, appRouteExists, writeAppRoute } from "../deploy/gateway.js";
import { needsRouteRefresh } from "../deploy/gateway-sync.js";
import { appContainerName } from "../deploy/index.js";
import { listApps } from "../db/apps.js";

/**
 * Rewrite the route of every running app whose Access check changed (switched
 * on once its Access application exists, off when it is made public or
 * Cloudflare is switched off). Only files that would differ are written, and
 * silently, so this never triggers another reconcile. Returns the app ids.
 */
export async function refreshCfAccessRoutes(): Promise<string[]> {
  const changed: string[] = [];
  for (const a of listApps()) {
    if (!needsRouteRefresh(a) || !(await appRouteExists(a.id))) continue;
    const wrote = await writeAppRoute(
      {
        appId: a.id,
        containerName: appContainerName(a.id),
        domain: a.domain!,
        customDomain: a.custom_domain,
        port: a.port,
        basicAuth: appBasicAuth(a),
        ssoEnabled: !!a.sso_enabled,
      },
      { silent: true, onlyIfChanged: true }
    );
    if (wrote) changed.push(a.id);
  }
  return changed;
}
