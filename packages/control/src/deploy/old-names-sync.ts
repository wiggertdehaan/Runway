import { createHash } from "node:crypto";
import { needsRouteRefresh } from "./gateway-sync.js";
import { mkdir, readFile, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { listApps } from "../db/apps.js";
import { appBasicAuth, appRouteExists, writeAppRoute } from "./gateway.js";
import { appContainerName } from "./index.js";
import { computeOldNamePlan } from "./old-names-plan.js";
import { buildCaddyfile, buildOldNameRoutesDoc } from "./redirects.js";
import {
  REDIRECTOR_CONTAINER,
  ensureRedirector,
  getRedirectorDocker,
  redirectorImage,
  removeRedirector,
  type RedirectorDocker,
} from "./redirector.js";
import * as yaml from "js-yaml";

const GATEWAY_CONFIG_DIR = () => process.env.GATEWAY_CONFIG_DIR || "/gateway-config";
const REDIRECTOR_CONFIG_DIR = () => process.env.REDIRECTOR_CONFIG_DIR || "/redirector-config";
const ROUTES_FILE = "old-names.yml";

export interface OldNameSyncResult {
  via: "gateway" | "redirector" | "none";
  redirects: number;
  errors: string[];
}

async function writeIfChanged(path: string, text: string): Promise<void> {
  try {
    if ((await readFile(path, "utf8")) === text) return;
  } catch {
    /* no file yet */
  }
  await writeFile(path, text, "utf8");
}

async function removeFile(path: string): Promise<void> {
  try {
    await unlink(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
}

const msg = (e: unknown) => (e instanceof Error ? e.message : "failed");

/**
 * Bring the gateway, the redirector container and the apps' route files in line
 * with the old names. Each step stands alone; nothing here throws. Safe to run
 * repeatedly (called after every change, at start and hourly).
 */
export async function syncOldNames(deps: { docker?: RedirectorDocker; acmeEmail?: string } = {}): Promise<OldNameSyncResult> {
  const plan = computeOldNamePlan();
  const res: OldNameSyncResult = { via: "none", redirects: plan.redirects.length, errors: [] };
  const routesPath = join(GATEWAY_CONFIG_DIR(), ROUTES_FILE);

  try {
    if (plan.useRedirector) {
      res.via = "redirector";
      // The gateway serves no old names; the redirector does.
      await removeFile(routesPath);
      const caddyfile = buildCaddyfile(plan.redirects, deps.acmeEmail ?? process.env.ACME_EMAIL);
      await mkdir(REDIRECTOR_CONFIG_DIR(), { recursive: true });
      await writeIfChanged(join(REDIRECTOR_CONFIG_DIR(), "Caddyfile"), caddyfile);
      const d = deps.docker ?? (await getRedirectorDocker());
      await ensureRedirector(d, {
        name: REDIRECTOR_CONTAINER,
        image: redirectorImage(),
        configHash: createHash("sha256").update(caddyfile).digest("hex").slice(0, 16),
      });
    } else {
      // Not wanted (or Cloudflare off): the gateway answers, and a leftover redirector goes away.
      const doc = buildOldNameRoutesDoc(plan.redirects);
      await mkdir(GATEWAY_CONFIG_DIR(), { recursive: true });
      if (doc) {
        res.via = "gateway";
        await writeIfChanged(routesPath, yaml.dump(doc));
      } else {
        await removeFile(routesPath);
      }
      try {
        const d = deps.docker ?? (await getRedirectorDocker());
        await removeRedirector(d);
      } catch (err) {
        // No Docker to ask (tests, dev): nothing to remove either.
        if (deps.docker) res.errors.push(`redirector: ${msg(err)}`);
      }
    }
  } catch (err) {
    res.errors.push(msg(err));
  }

  // Apps that also answer on an old name (public ones) have it in their own route; rewrite
  // the routes that now differ, silently (no Cloudflare reconcile for this).
  try {
    for (const a of listApps()) {
      // The same rule as every other route refresher: a stopped or quarantined app has a MAINTENANCE route
      // (deploy/lifecycle.ts, quarantine.ts), which must not be overwritten with the live one.
      if (!needsRouteRefresh(a) || !(await appRouteExists(a.id))) continue;
      await writeAppRoute(
        {
          appId: a.id,
          containerName: appContainerName(a.id),
          domain: a.domain!, // needsRouteRefresh says there is one
          customDomain: a.custom_domain,
          port: a.port,
          basicAuth: appBasicAuth(a),
          ssoEnabled: !!a.sso_enabled,
        },
        { silent: true, onlyIfChanged: true }
      );
    }
  } catch (err) {
    res.errors.push(`routes: ${msg(err)}`);
  }
  return res;
}
