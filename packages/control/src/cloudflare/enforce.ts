import { getApp } from "../db/apps.js";
import { appAccessName, appUsesAccess, getAccessAud } from "./access.js";
import { isCfEnabled } from "./config.js";
import { listCfDomains } from "./domains.js";

/**
 * Should this app's route make Traefik check the Access JWT? With Cloudflare on, Access on for the app
 * and at least one of its hosts inside a managed domain (so an Access application is expected for it).
 * NOT dependent on that application existing yet: until Cloudflare has it (a new app before the first
 * sync, an app back from quarantine, a failed API call) the check answers 503 (routes/cf-access.ts),
 * so the window is closed rather than open. An app none of whose hosts is inside a managed domain has
 * no Access application to wait for and is served as before. With Cloudflare off the first test is
 * false and nothing else is read.
 */
export function appRouteNeedsCfAccess(appId: string): boolean {
  if (!isCfEnabled()) return false;
  const app = getApp(appId);
  if (!app || !appUsesAccess(app)) return false;
  return !!appAccessName(app, listCfDomains());
}
