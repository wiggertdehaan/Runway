import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync, utimesSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { cleanupStaleWorkDirs, makeWorkDir, makeWorkDirSync, workRoot } from "./workdir.js";

let base = "";
beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), "workdir-test-"));
  process.env.DB_PATH = join(base, "data", "runway.db");
  delete process.env.RUNWAY_WORK_DIR;
});
afterEach(() => {
  rmSync(base, { recursive: true, force: true });
  delete process.env.DB_PATH;
  delete process.env.RUNWAY_WORK_DIR;
});

describe("workdir", () => {
  it("lives next to the database (the data volume), not in the system temp dir", () => {
    expect(workRoot()).toBe(join(base, "data", "work"));
    const d = makeWorkDirSync("runway-scan-");
    expect(dirname(d)).toBe(workRoot());
    expect(d.startsWith(join(base, "data"))).toBe(true); // under the data folder, wherever the system temp dir is
    expect((statSync(workRoot()).mode & 0o777).toString(8)).toBe("700");
  });
  it("can be moved with RUNWAY_WORK_DIR, and the async form agrees", async () => {
    process.env.RUNWAY_WORK_DIR = join(base, "elsewhere");
    const d = await makeWorkDir("runway-img-");
    expect(dirname(d)).toBe(join(base, "elsewhere"));
    expect(existsSync(d)).toBe(true);
  });
  it("sweeps old runway folders after a crash, and nothing else", async () => {
    const old = makeWorkDirSync("runway-scan-");
    const fresh = makeWorkDirSync("runway-deps-");
    const foreign = join(workRoot(), "not-ours");
    mkdirSync(foreign);
    const past = new Date(Date.now() - 3 * 3600_000);
    utimesSync(old, past, past);
    utimesSync(foreign, past, past);
    expect(await cleanupStaleWorkDirs()).toBe(1);
    expect(existsSync(old)).toBe(false);
    expect(existsSync(fresh)).toBe(true);
    expect(existsSync(foreign)).toBe(true);
  });
  it("no source file writes scratch data to the system temp dir any more", async () => {
    const { execFileSync } = await import("node:child_process");
    const { fileURLToPath } = await import("node:url");
    let out = "";
    try {
      out = execFileSync("grep", ["-rln", "tmpdir()", fileURLToPath(new URL("..", import.meta.url)), "--include=*.ts"], { encoding: "utf8" });
    } catch {
      out = ""; // grep exits 1 on no match
    }
    const offenders = out.split("\n").filter((f) => f && !/(\.test\.ts|test-setup\.ts)$/.test(f) && !/util\/workdir\.ts$/.test(f));
    expect(offenders).toEqual([]);
  });
});
