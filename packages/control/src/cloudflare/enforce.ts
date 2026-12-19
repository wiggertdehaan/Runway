import { getApp } from "../db/apps.js";
import { appAccessName, appUsesAccess, getAccessAud } from "./access.js";
import { isCfEnabled } from "./config.js";
import { listCfDomains } from "./domains.js";

/**
 * Should this app's route make Traefik check the Access JWT? Only with
 * Cloudflare on, Access on for the app AND its Access application existing
 * (its audience known): before that a check could only lock the app out.
 * With Cloudflare off the first test is false and nothing else is read.
 */
export function appRouteNeedsCfAccess(appId: string): boolean {
  if (!isCfEnabled()) return false;
  const app = getApp(appId);
  if (!app || !appUsesAccess(app)) return false;
  const name = appAccessName(app, listCfDomains());
  return !!name && !!getAccessAud(name);
}
