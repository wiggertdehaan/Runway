import type { Readable } from "node:stream";
import { appDeployLocks, deploySlots, maxQueuedDeploys } from "./slots.js";
import { getApp, setDescriptionIfEmpty, updateApp, type App } from "../db/apps.js";
import { readmeDescription } from "./readme.js";
import { unfixedNotice } from "./block-explain.js";
import {
  recordDeploy,
  getPreviousSuccessfulDeploy,
  getDeploy,
  getSuccessfulImageTags,
} from "../db/deploys.js";
import { getEnvVars } from "../db/env.js";
import { getVolumes } from "../db/volumes.js";
import {
  buildImageFromTar,
  docker,
  getContainerLogs,
  getContainerStatus,
  removeContainerByName,
  removeImageByTag,
  runContainer,
  stopContainerByName,
} from "./docker.js";
import { appBasicAuth, deleteAppRoute, writeAppRoute } from "./gateway.js";
import { removeAppNetwork, networkNameForContainer, type NetworkDocker } from "./networks.js";
import {
  buildScanResult,
  effectiveThreshold,
  emptyCounts,
  isValidThreshold,
  scanImage,
  scanSource,
  trivyAvailable,
  type Finding,
  countSeverity,
  type ScanResult,
  type Threshold,
} from "./scan.js";
import { getKeepImageVersions, getSetting } from "../db/settings.js";
import { preflightCheckTar, PreflightRejectedError } from "./preflight.js";
import { saveSource, pruneOldSources, deleteAllSources } from "./source.js";
import { waitForHealthy } from "./health.js";
import { insertPeriodicScan } from "../db/periodic-scans.js";
import {
  extractUsedBaseImages,
  type BasePlan,
  type UsedBaseImage,
} from "./base-images.js";
export { PreflightRejectedError } from "./preflight.js";

function dockerSafeId(appId: string): string {
  return appId.toLowerCase().replace(/[^a-z0-9-]/g, "-");
}

export function appContainerName(appId: string): string {
  return `runway-app-${dockerSafeId(appId)}`;
}

/**
 * The base image name for an app (no tag). Each deploy produces a
 * unique version tag (see newImageTag); the base name is shared
 * across versions so the Docker image reference always groups them.
 */
export function appImageName(appId: string): string {
  return `runway-app-${dockerSafeId(appId)}`;
}

/**
 * Generate a fresh, unique image tag for one build. Tags are
 * monotonically sortable (leading timestamp) so sorting by tag
 * approximates deploy order even without the deploys table.
 */
export function newImageTag(appId: string): string {
  const ts = Date.now().toString(36);
  const rnd = Math.random().toString(36).slice(2, 8);
  return `${appImageName(appId)}:v${ts}-${rnd}`;
}

function volumeSafeName(mountPath: string): string {
  return mountPath.replace(/^\//, "").replace(/[^a-z0-9]/gi, "-").toLowerCase();
}

export function buildVolumeBinds(appId: string) {
  const volumes = getVolumes(appId);
  return volumes.map(
    (v) =>
      `runway-data-${dockerSafeId(appId)}-${volumeSafeName(v.mount_path)}:${v.mount_path}`
  );
}

export interface DeployInput {
  app: App;
  tar: Readable | Buffer;
  /** Build without the BuildKit layer cache (used by rebuilds). */
  noCache?: boolean;
  /** Refuse (DeployQueueFullError) instead of waiting when the line for a deploy slot is long. Uploads set it. */
  rejectWhenBusy?: boolean;
  /**
   * After starting the new container, wait for it to be healthy. If it
   * is not, put the previous image back and throw UnhealthyDeployError.
   * Regular deploys keep the old fire-and-forget behaviour.
   */
  verifyHealth?: boolean;
  /** Don't overwrite the stored source snapshot (rebuilds reuse it). */
  skipSourceSave?: boolean;
  /**
   * Base-image patch plan (rebuilds only): a build-time Dockerfile copy
   * and/or build-args. The stored source is never modified.
   */
  basePlan?: BasePlan;
  /**
   * Rebuild gate. When set it REPLACES the app's scan-threshold gate:
   * the new image goes live only if the gate allows it (typically "not
   * worse than what is running now"). Plain deploys leave this unset
   * and keep the threshold gate.
   */
  scanGate?: (scan: ScanResult) => { allow: boolean; reason?: string };
  /**
   * Build + scan only: no container, no route, no status change, no
   * deploy record, and the image is removed again. Used to probe whether
   * a newer (e.g. major) base would resolve findings.
   */
  dryRun?: boolean;
  /**
   * The app is quarantined: if the new container is not healthy, do NOT
   * restore the previous (vulnerable) version, keep the app offline.
   */
  keepOffline?: boolean;
}

export interface DeployResult {
  /** True when the app was stopped by a person: the new version is built and recorded but not started. */
  stopped?: boolean;
  app_id: string;
  image_tag: string;
  container_id: string;
  container_name: string;
  domain: string | null;
  log_tail: string;
  scan: ScanResult;
  /** Base images (tag + digest) used by this build. */
  base_images: UsedBaseImage[];
}

/**
 * Thrown when a deploy is halted because the scan produced findings at
 * or above the app's configured severity threshold. The existing
 * container keeps running; the new image is built but never started.
 */
export class ScanBlockedError extends Error {
  scan: ScanResult;
  imageTag: string;
  deployId: number;
  baseImages: UsedBaseImage[] = [];
  constructor(
    scan: ScanResult,
    imageTag: string,
    deployId: number,
    reason?: string
  ) {
    const top = scan.findings[0];
    super(
      reason ??
        (top
          ? `Deploy blocked by scan: ${top.severity} ${top.id}${top.pkg ? ` in ${top.pkg}` : ""}`
          : "Deploy blocked by scan")
    );
    this.scan = scan;
    this.imageTag = imageTag;
    this.deployId = deployId;
  }
}

/**
 * Thrown when verifyHealth is set and the new container never became
 * healthy. By the time this is thrown the previous image is running
 * again (`restored`), or nothing could be restored (first deploy).
 */
export class UnhealthyDeployError extends Error {
  imageTag: string;
  restored: boolean;
  scan: ScanResult;
  baseImages: UsedBaseImage[] = [];
  constructor(reason: string, imageTag: string, restored: boolean, scan: ScanResult) {
    super(
      `New container unhealthy (${reason}); ${restored ? "restored the previous deploy" : "no previous deploy to restore"}`
    );
    this.imageTag = imageTag;
    this.restored = restored;
    this.scan = scan;
  }
}

async function runScans(
  tarBuffer: Buffer | null,
  imageTag: string,
  threshold: Threshold
): Promise<ScanResult> {
  if (!trivyAvailable()) {
    return {
      status: "skipped",
      counts: emptyCounts(),
      findings: [],
      error: "trivy binary not found",
    };
  }

  const findings: Finding[] = [];
  const errors: string[] = [];

  if (tarBuffer) {
    try {
      findings.push(...(await scanSource(tarBuffer)));
    } catch (err: any) {
      errors.push(`source scan failed: ${err?.message ?? err}`);
    }
  }

  try {
    findings.push(...(await scanImage(imageTag)));
  } catch (err: any) {
    errors.push(`image scan failed: ${err?.message ?? err}`);
  }

  // Both legs failed and nothing was found → truly skipped.
  if (errors.length === (tarBuffer ? 2 : 1) && findings.length === 0) {
    return {
      status: "skipped",
      counts: emptyCounts(),
      findings: [],
      error: errors.join("; "),
    };
  }

  const result = buildScanResult(findings, threshold);
  if (errors.length > 0) {
    result.error = errors.join("; ");
  }
  return result;
}

async function pruneOldImages(appId: string): Promise<void> {
  const tags = getSuccessfulImageTags(appId);
  const toRemove = tags.slice(getKeepImageVersions());
  for (const tag of toRemove) {
    try {
      await removeImageByTag(tag);
    } catch {
      // Pruning is best-effort — never fail a deploy because cleanup
      // tripped on something weird.
    }
  }
}

export function resolveThreshold(app: App): Threshold {
  const appThreshold: Threshold = isValidThreshold(app.scan_threshold)
    ? app.scan_threshold
    : "none";
  const serverFloor = (getSetting("min_scan_threshold") ?? "none") as Threshold;
  const exempt = !!app.scan_floor_exempt;
  return effectiveThreshold(appThreshold, serverFloor, exempt);
}

/**
 * One deploy, at most `maxConcurrentDeploys()` at a time (deploy/slots.ts): the rest wait.
 * `rejectWhenBusy` (set for uploads over the API) refuses instead of queueing without limit.
 */
export async function deployApp(input: DeployInput): Promise<DeployResult> {
  // First this app's own turn (no two builds of one app at once), then a slot in the total.
  return appDeployLocks.run(input.app.id, () =>
    deploySlots.run(() => runDeploy(input), input.rejectWhenBusy ? { maxQueue: maxQueuedDeploys() } : {})
  );
}

async function runDeploy(input: DeployInput): Promise<DeployResult> {
  const { app, tar } = input;
  const imageTag = newImageTag(app.id);
  const containerName = appContainerName(app.id);
  const threshold = resolveThreshold(app);
  // Read before the status flips to "building" below.
  const priorStatus = getApp(app.id)?.status ?? app.status;
  const wasStopped = priorStatus === "stopped";

  const tarBuffer = Buffer.isBuffer(tar) ? tar : null;

  // Block obvious cloud-metadata probes in the build context before we
  // hand it to BuildKit. Network isolation stops control-plane access
  // from build sandboxes; this catches the remaining link-local /
  // cloud-metadata reach-out with minimal false-positive risk.
  if (tarBuffer) preflightCheckTar(tarBuffer);

  if (!input.dryRun) updateApp(app.id, { status: "building" });

  const build = await buildImageFromTar(tarBuffer ?? tar, {
    imageTag,
    cacheNamespace: app.id,
    noCache: input.noCache,
    dockerfileOverride: input.basePlan?.dockerfile,
    buildArgs: input.basePlan?.buildArgs,
  });
  const baseImages = extractUsedBaseImages(build.log, input.basePlan?.patches);

  if (!input.dryRun) updateApp(app.id, { status: "scanning" });

  const scan = await runScans(tarBuffer, imageTag, threshold);

  let blockReason: string | undefined;
  let blocked = scan.status === "blocked";
  if (input.scanGate) {
    // The rebuild gate decides instead of the threshold. A threshold-level
    // "blocked" that the gate let through is just a warning on record.
    const verdict = input.scanGate(scan);
    blocked = !verdict.allow;
    blockReason = verdict.reason;
    if (!blocked && scan.status === "blocked") scan.status = "warned";
  }
  const unfixed = unfixedNotice(scan.findings, threshold);
  const scanSummary = { status: scan.status, counts: scan.counts, ...(unfixed ? { unfixed_critical: unfixed.count } : {}) };

  if (input.dryRun) {
    await removeImageByTag(imageTag).catch(() => {});
    return {
      app_id: app.id,
      image_tag: imageTag,
      container_id: "",
      container_name: containerName,
      domain: app.domain,
      log_tail: "dry run",
      scan,
      base_images: baseImages,
    };
  }

  if (blocked) {
    const deploy = recordDeploy(app.id, imageTag, "blocked", {
      silentEvent: !!input.scanGate,
      log: blockReason ? `${build.log}\n[runway] blocked: ${blockReason}` : build.log,
      scanStatus: "blocked",
      scanSummary: { status: "blocked", counts: scan.counts },
      scanReport: { ...scan, status: "blocked" },
      baseImages,
    });
    // Nothing was started and the running container (if any) never stopped: the app is what it was before. Leaving it
    // on "scanning" would show a running app as busy and make stop, restart, delete and rebuild answer "busy".
    updateApp(app.id, { status: priorStatus });
    const err = new ScanBlockedError(scan, imageTag, deploy.id, blockReason);
    err.baseImages = baseImages;
    throw err;
  }

  // A deploy to an app somebody stopped: build, scan and record the new
  // version, but do not start it. The app stays stopped until Start (the old
  // container is removed so Start creates one from the new image).
  const keepStopped = !input.keepOffline && !input.dryRun && wasStopped;
  if (keepStopped) await removeContainerByName(containerName).catch(() => {});
  else updateApp(app.id, { status: "starting" });

  const env = getEnvVars(app.id);

  const previousTag = app.image_tag;
  const run = keepStopped
    ? { containerId: "" }
    : await runContainer({
    appId: app.id,
    containerName,
    imageTag,
    port: app.port,
    env,
    volumes: buildVolumeBinds(app.id),
    cpuLimit: app.cpu_limit,
    memoryLimit: app.memory_limit,
    hardening: app.hardening_profile,
    readonlyRootfs: app.readonly_rootfs === 1,
    healthCheckPath: app.health_check_path,
  });

  if (input.verifyHealth && !keepStopped) {
    const health = await waitForHealthy(containerName, {
      hasHealthcheck: !!app.health_check_path,
    });
    if (!health.healthy) {
      let restored = false;
      if (input.keepOffline) {
        // Quarantined app: never fall back to the vulnerable version.
        await stopContainerByName(containerName).catch(() => {});
        updateApp(app.id, { status: "quarantined" });
      } else if (previousTag) {
        try {
          const back = await runContainer({
            appId: app.id,
            containerName,
            imageTag: previousTag,
            port: app.port,
            env,
            volumes: buildVolumeBinds(app.id),
            cpuLimit: app.cpu_limit,
            memoryLimit: app.memory_limit,
            hardening: app.hardening_profile,
            readonlyRootfs: app.readonly_rootfs === 1,
            healthCheckPath: app.health_check_path,
          });
          updateApp(app.id, { status: "running", container_id: back.containerId });
          restored = true;
        } catch {
          updateApp(app.id, { status: "failed" });
        }
      } else {
        await removeContainerByName(containerName).catch(() => {});
        updateApp(app.id, { status: "failed" });
      }
      recordDeploy(app.id, imageTag, "unhealthy", {
        silentEvent: !!input.scanGate,
        log: `${build.log}\n[runway] unhealthy: ${health.reason}; ${restored ? "restored " + previousTag : "nothing restored"}`,
        scanStatus: scan.status,
        scanSummary,
        scanReport: scan,
        baseImages,
      });
      removeImageByTag(imageTag).catch(() => {});
      const unhealthy = new UnhealthyDeployError(health.reason, imageTag, restored, scan);
      unhealthy.baseImages = baseImages;
      throw unhealthy;
    }
  }

  if (app.domain && !keepStopped) {
    await writeAppRoute({
      appId: app.id,
      containerName,
      domain: app.domain,
      customDomain: app.custom_domain,
      port: app.port,
      basicAuth: appBasicAuth(app),
      ssoEnabled: !!app.sso_enabled,
    });
  }

  updateApp(app.id, {
    status: keepStopped ? "stopped" : "running",
    image_tag: imageTag,
    container_id: keepStopped ? null : run.containerId,
  });

  // First deploy of an app without a description: take it from the README.
  // setDescriptionIfEmpty never overwrites one that is there (also not one set
  // while this deploy was running). Best effort, a deploy never fails on it.
  if (tarBuffer && !app.description?.trim()) {
    try {
      const fromReadme = readmeDescription(tarBuffer);
      if (fromReadme) setDescriptionIfEmpty(app.id, fromReadme);
    } catch {
      // ignore
    }
  }

  const deploy = recordDeploy(app.id, imageTag, "success", {
    silentEvent: !!input.scanGate,
    log: build.log,
    scanStatus: scan.status,
    scanSummary,
    scanReport: scan,
    baseImages,
  });

  // The deploy-time scan is also the baseline for the daily rescan and for
  // quarantine evaluation, so a fresh deploy is judged on its own image
  // and not on the previous one.
  if (scan.status !== "skipped") {
    try {
      const imageFindings = scan.findings.filter((f) => f.source === "image");
      insertPeriodicScan({
        app_id: app.id,
        image_tag: imageTag,
        scan_status: scan.status,
        counts: countSeverity(imageFindings),
        findings: imageFindings,
        error: null,
      });
    } catch {
      // best effort
    }
  }

  // Persist the build context per deploy so the project source can later
  // be pulled back to a fresh working directory (runway_pull / GET
  // /api/v1/app/source). Best-effort: don't fail the deploy if the disk
  // write trips. Only saved on a successful deploy so a broken upload
  // never replaces a previous good source.
  if (tarBuffer && !input.skipSourceSave) {
    try {
      saveSource(app.id, deploy.id, tarBuffer);
      pruneOldSources(app.id);
    } catch {
      // ignore
    }
  }

  await pruneOldImages(app.id);

  const logTail = build.log.split("\n").slice(-20).join("\n");

  return {
    app_id: app.id,
    image_tag: imageTag,
    container_id: run.containerId,
    container_name: containerName,
    domain: app.domain,
    log_tail: logTail,
    scan,
    base_images: baseImages,
    ...(keepStopped ? { stopped: true } : {}),
  };
}

export async function rollbackApp(
  app: App,
  targetDeployId?: number
): Promise<DeployResult> {
  const currentTag = app.image_tag ?? undefined;

  let prev: { id: number; image_tag: string | null; status: string } | undefined;
  if (targetDeployId !== undefined) {
    prev = getDeploy(app.id, targetDeployId);
    if (!prev) {
      throw new Error(`Deploy #${targetDeployId} not found for this app`);
    }
    if (prev.status !== "success") {
      throw new Error(
        `Deploy #${targetDeployId} has status '${prev.status}', only successful deploys can be restored`
      );
    }
    if (!prev.image_tag) {
      throw new Error(`Deploy #${targetDeployId} has no image to roll back to`);
    }
    if (prev.image_tag === app.image_tag) {
      throw new Error(
        `Deploy #${targetDeployId} is already the currently running image`
      );
    }
  } else {
    prev = getPreviousSuccessfulDeploy(app.id, currentTag);
    if (!prev || !prev.image_tag) {
      throw new Error("No previous successful deploy to roll back to");
    }
  }

  const containerName = appContainerName(app.id);
  const env = getEnvVars(app.id);

  updateApp(app.id, { status: "starting" });

  const run = await runContainer({
    appId: app.id,
    containerName,
    imageTag: prev.image_tag,
    port: app.port,
    env,
    volumes: buildVolumeBinds(app.id),
    cpuLimit: app.cpu_limit,
    memoryLimit: app.memory_limit,
    hardening: app.hardening_profile,
    readonlyRootfs: app.readonly_rootfs === 1,
    healthCheckPath: app.health_check_path,
  });

  if (app.domain) {
    await writeAppRoute({
      appId: app.id,
      containerName,
      domain: app.domain,
      customDomain: app.custom_domain,
      port: app.port,
      basicAuth: appBasicAuth(app),
      ssoEnabled: !!app.sso_enabled,
    });
  }

  updateApp(app.id, {
    status: "running",
    image_tag: prev.image_tag,
    container_id: run.containerId,
  });

  recordDeploy(app.id, prev.image_tag, "success", { log: "Rolled back", rollback: true });

  return {
    app_id: app.id,
    image_tag: prev.image_tag,
    container_id: run.containerId,
    container_name: containerName,
    domain: app.domain,
    log_tail: `Rolled back to ${prev.image_tag} (deploy #${prev.id})`,
    scan: {
      status: "skipped",
      counts: emptyCounts(),
      findings: [],
      error: "rollback reuses existing image",
    },
    base_images: [],
  };
}

/**
 * Bring an app back online from its current image: used when a
 * quarantine is lifted (resolved or exempted). Recreates the container
 * (named volumes are untouched) and restores the normal gateway route.
 */
export async function restoreApp(app: App): Promise<void> {
  if (!app.image_tag) throw new Error("app has no image to start");
  const containerName = appContainerName(app.id);
  updateApp(app.id, { status: "starting" });
  const run = await runContainer({
    appId: app.id,
    containerName,
    imageTag: app.image_tag,
    port: app.port,
    env: getEnvVars(app.id),
    volumes: buildVolumeBinds(app.id),
    cpuLimit: app.cpu_limit,
    memoryLimit: app.memory_limit,
    hardening: app.hardening_profile,
    readonlyRootfs: app.readonly_rootfs === 1,
    healthCheckPath: app.health_check_path,
  });
  if (app.domain) {
    await writeAppRoute({
      appId: app.id,
      containerName,
      domain: app.domain,
      customDomain: app.custom_domain,
      port: app.port,
      basicAuth: appBasicAuth(app),
      ssoEnabled: !!app.sso_enabled,
    });
  }
  updateApp(app.id, { status: "running", container_id: run.containerId });
}

export async function destroyApp(app: App): Promise<void> {
  const containerName = appContainerName(app.id);
  await removeContainerByName(containerName);
  // The network goes with the app (after the container: it must be empty).
  // A failure here leaves an empty network that the reconcile sweep removes.
  await removeAppNetwork(docker as unknown as NetworkDocker, networkNameForContainer(containerName)).catch(() => {});
  await deleteAppRoute(app.id);
  deleteAllSources(app.id);
}

export async function getAppStatus(app: App) {
  const name = appContainerName(app.id);
  const status = await getContainerStatus(name);
  return {
    app_id: app.id,
    stored_status: app.status,
    container_name: name,
    container: status,
  };
}

export async function getAppLogs(app: App, tail = 200) {
  const name = appContainerName(app.id);
  const logs = await getContainerLogs(name, tail);
  return {
    app_id: app.id,
    container_name: name,
    logs,
  };
}
