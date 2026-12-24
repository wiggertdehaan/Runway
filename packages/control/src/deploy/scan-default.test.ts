/**
 * New apps start at the 'critical' scan threshold; apps that exist keep what they have. And a blocked deploy leaves
 * a running app exactly as it was (its status, its container), so nothing about the new default can take it offline.
 */
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

// A gateway folder of its own: files other test files write there (old names, routes) must not meet ours.
vi.hoisted(() => {
  process.env.GATEWAY_CONFIG_DIR = require("node:fs").mkdtempSync(require("node:path").join(require("node:os").tmpdir(), "runway-test-gw-scan-"));
});

const calls = vi.hoisted(() => [] as string[]);
vi.mock("./docker.js", async (orig) => {
  const real = await orig<typeof import("./docker.js")>();
  return {
    ...real,
    buildImageFromTar: vi.fn(async () => ({ log: "built" })),
    runContainer: vi.fn(async (o: { imageTag: string }) => {
      calls.push(`create:${o.imageTag}`);
      return { containerId: "c1" };
    }),
    removeImageByTag: vi.fn(async () => true),
    removeContainerByName: vi.fn(async () => void calls.push("remove")),
    stopContainerByName: vi.fn(async () => void calls.push("stop")),
    containerImageTag: vi.fn(async () => null),
    startContainerByName: vi.fn(async () => {}),
  };
});
const findings = vi.hoisted(() => ({ image: [] as unknown[] }));
vi.mock("./scan.js", async (orig) => {
  const real = await orig<typeof import("./scan.js")>();
  return { ...real, trivyAvailable: () => true, scanSource: vi.fn(async () => []), scanImage: vi.fn(async () => findings.image as never) };
});
vi.mock("./source.js", () => ({ saveSource: vi.fn(), pruneOldSources: vi.fn(), deleteAllSources: vi.fn() }));
vi.mock("./gateway.js", async (orig) => {
  const real = await orig<typeof import("./gateway.js")>();
  return { ...real, writeAppRoute: vi.fn(async () => {}), writeMaintenanceRoute: vi.fn(async () => {}) };
});
vi.mock("./health.js", () => ({ waitForHealthy: vi.fn(async () => ({ healthy: true, reason: "ok" })), judgeHealth: vi.fn() }));

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { db, migrate } from "../db/index.js";
import { NEW_APP_SCAN_THRESHOLD, createApp, getApp, updateApp } from "../db/apps.js";
import { deleteSetting } from "../db/settings.js";
import { deployApp, ScanBlockedError } from "./index.js";
import { stopApp } from "./lifecycle.js";

const work = mkdtempSync(join(tmpdir(), "runway-scandef-"));
beforeAll(() => migrate());
beforeEach(() => {
  db.exec("DELETE FROM apps");
  deleteSetting("min_scan_threshold");
  calls.length = 0;
  findings.image = [];
});
function tar(): Buffer {
  const dir = join(work, `s${Math.random().toString(36).slice(2)}`);
  mkdirSync(dir);
  writeFileSync(join(dir, "Dockerfile"), "FROM node");
  const out = `${dir}.tar`;
  execFileSync("tar", ["-cf", out, "-C", dir, "./Dockerfile"]);
  return readFileSync(out);
}
const crit = { id: "CVE-2026-1111", severity: "CRITICAL", source: "image", pkg: "libfoo", version: "1.0" };
let n = 0;
const running = (id: string) => updateApp(id, { name: "R", runtime: "node", port: 3000, domain: `r${++n}.example.com`, image_tag: "old:v1", status: "running", container_id: "c0" } as never)!;

describe("the default for a new app", () => {
  it("is critical-fixable", () => {
    expect(NEW_APP_SCAN_THRESHOLD).toBe("critical-fixable");
    expect(createApp().scan_threshold).toBe("critical-fixable");
    expect(createApp({ id: "u1", username: "bob" }).scan_threshold).toBe("critical-fixable");
  });
  it("an app that exists keeps what it has: a row made without a threshold is 'none', and migrate() does not touch rows", () => {
    // What an installation from before this default has in every row: the column default.
    db.prepare(`INSERT INTO apps (id, api_key, name, runtime) VALUES ('legacy1', 'hashed:legacy1', 'Old', 'node')`).run();
    updateApp("legacy1", { scan_threshold: "critical" });
    db.prepare(`INSERT INTO apps (id, api_key, name, runtime) VALUES ('legacy2', 'hashed:legacy2', 'Old2', 'node')`).run();
    migrate();
    migrate();
    expect(getApp("legacy1")!.scan_threshold).toBe("critical"); // an existing value keeps its meaning too
    expect(getApp("legacy2")!.scan_threshold).toBe("none");
    const col = (db.prepare(`PRAGMA table_info(apps)`).all() as Array<{ name: string; dflt_value: string | null }>).find((c) => c.name === "scan_threshold");
    expect(col?.dflt_value).toBe("'none'");
  });
  it("an owner or admin can change it per app as before", () => {
    const a = createApp();
    expect(updateApp(a.id, { scan_threshold: "high" })!.scan_threshold).toBe("high");
    expect(updateApp(a.id, { scan_threshold: "none" })!.scan_threshold).toBe("none");
  });
});

describe("a blocked deploy never takes a running app offline", () => {
  it("a new app refuses a build with a fixable critical finding and the running container is not touched", async () => {
    const a = running(createApp().id);
    findings.image = [{ ...crit, fixedVersion: "1.1" }];
    await expect(deployApp({ app: a, tar: tar() })).rejects.toBeInstanceOf(ScanBlockedError);
    expect(calls.filter((c) => c.startsWith("create:") || c === "stop" || c === "remove")).toEqual([]);
    const after = getApp(a.id)!;
    expect(after.status).toBe("running"); // not left on "scanning"
    expect(after.image_tag).toBe("old:v1");
    expect(after.container_id).toBe("c0");
  });
  it("the app can still be stopped afterwards (it is not 'busy')", async () => {
    const a = running(createApp().id);
    findings.image = [{ ...crit, fixedVersion: "1.1" }];
    await deployApp({ app: a, tar: tar() }).catch(() => {});
    const r = await stopApp(a.id);
    expect(r).toMatchObject({ ok: true });
  });
  it("a first deploy that is blocked leaves the app as it was, not 'scanning'", async () => {
    const a = updateApp(createApp().id, { name: "F", runtime: "node", port: 3000, domain: "f.example.com" } as never)!;
    const before = getApp(a.id)!.status;
    findings.image = [{ ...crit, fixedVersion: "1.1" }];
    await deployApp({ app: a, tar: tar() }).catch(() => {});
    expect(getApp(a.id)!.status).toBe(before);
  });
  it("a stopped app stays stopped when its new deploy is blocked", async () => {
    const a = updateApp(createApp().id, { name: "S", runtime: "node", port: 3000, domain: "s.example.com", image_tag: "old:v1", status: "stopped", stopped_at: new Date().toISOString() } as never)!;
    findings.image = [{ ...crit, fixedVersion: "1.1" }];
    await deployApp({ app: a, tar: tar() }).catch(() => {});
    expect(getApp(a.id)!.status).toBe("stopped");
  });
  it("a critical vulnerability with no published fix does NOT block a new app: it goes live as warned, with the count recorded", async () => {
    const a = running(createApp().id);
    findings.image = [crit]; // no fixedVersion
    const r = await deployApp({ app: a, tar: tar() });
    expect(r.scan.status).toBe("warned");
    expect(calls.some((c) => c.startsWith("create:"))).toBe(true);
    expect(getApp(a.id)!.status).toBe("running");
    const row = db.prepare(`SELECT status, scan_summary FROM deploys WHERE app_id = ? ORDER BY id DESC LIMIT 1`).get(a.id) as { status: string; scan_summary: string };
    expect(JSON.parse(row.scan_summary)).toMatchObject({ status: "warned", unfixed_critical: 1 });
  });
  it("the same finding blocks an app set to critical, and never blocks one set to none", async () => {
    const hard = running(createApp().id);
    updateApp(hard.id, { scan_threshold: "critical" });
    findings.image = [crit];
    await expect(deployApp({ app: getApp(hard.id)!, tar: tar() })).rejects.toBeInstanceOf(ScanBlockedError);
    const open = running(createApp().id);
    updateApp(open.id, { scan_threshold: "none" });
    await expect(deployApp({ app: getApp(open.id)!, tar: tar() })).resolves.toBeTruthy();
  });
  it("a high finding does not block a new app; an app at 'none' is never blocked", async () => {
    const a = running(createApp().id);
    findings.image = [{ ...crit, severity: "HIGH" }];
    await expect(deployApp({ app: a, tar: tar() })).resolves.toMatchObject({ image_tag: expect.any(String) });
    const old = running(createApp().id);
    updateApp(old.id, { scan_threshold: "none" });
    findings.image = [crit];
    await expect(deployApp({ app: getApp(old.id)!, tar: tar() })).resolves.toMatchObject({ image_tag: expect.any(String) });
  });
  it("a rebuild's own gate replaces the threshold: a critical the running version already has does not block it", async () => {
    const a = running(createApp().id);
    findings.image = [crit];
    const r = await deployApp({ app: a, tar: tar(), scanGate: () => ({ allow: true, reason: "not worse than the running version" }) });
    expect(r.image_tag).toBeTruthy();
    expect(getApp(a.id)!.status).toBe("running");
    expect(r.scan.status).toBe("warned");
  });
});
