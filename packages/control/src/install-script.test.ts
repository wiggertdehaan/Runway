/**
 * install.sh builds and starts things as root from a git checkout. It says which commit that is, and
 * refuses a checkout that is not the commit the caller expected, before anything is built. The check
 * is exercised for real: the part of the script that decides runs against a throw-away repository.
 */
import { describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const INSTALL = fileURLToPath(new URL("../../../install.sh", import.meta.url));

/** The block between the markers is plain shell: run it with a given checkout and RUNWAY_COMMIT. */
function runCheck(repoDir: string, env: Record<string, string>) {
  const text = readFileSync(INSTALL, "utf8");
  const start = text.indexOf("  INSTALLED_COMMIT=");
  const end = text.indexOf("  # One-time token");
  const block = text.slice(start, end);
  const script = `
log() { echo "LOG $*"; }
warn() { echo "WARN $*"; }
error() { echo "ERR $*" >&2; }
RUNWAY_DIR="${repoDir}"
RUNWAY_REPO="https://example.com/r.git"
${block}
echo REACHED_BUILD
`;
  const f = join(repoDir, "..", `check-${Math.random().toString(36).slice(2)}.sh`);
  writeFileSync(f, script);
  const r = spawnSync("bash", [f], { encoding: "utf8", env: { PATH: process.env.PATH, ...env } });
  rmSync(f, { force: true });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

function repo() {
  const dir = mkdtempSync(join(tmpdir(), "install-test-"));
  const git = (...a: string[]) => spawnSync("git", ["-C", dir, ...a], { encoding: "utf8" });
  spawnSync("git", ["init", "-q", dir]);
  writeFileSync(join(dir, "f"), "x");
  git("add", "f");
  spawnSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "c"]);
  return { dir, head: git("rev-parse", "HEAD").stdout.trim() };
}

describe("install.sh source check", () => {
  it("is valid bash and documents RUNWAY_COMMIT", () => {
    expect(spawnSync("bash", ["-n", INSTALL]).status).toBe(0);
    expect(readFileSync(INSTALL, "utf8")).toContain("RUNWAY_COMMIT");
  });

  it("shows the commit and goes on when it matches (full hash, a prefix, upper case)", () => {
    const { dir, head } = repo();
    try {
      for (const want of [head, head.slice(0, 7), head.slice(0, 12).toUpperCase()]) {
        const r = runCheck(dir, { RUNWAY_VERSION: "v1.0.0", RUNWAY_COMMIT: want });
        expect(r.code, want).toBe(0);
        expect(r.out).toContain(`commit ${head}`);
        expect(r.out).toContain("REACHED_BUILD");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stops before building when the commit is not the expected one", () => {
    const { dir, head } = repo();
    try {
      for (const want of ["deadbeef", "0000000000000000000000000000000000000000", head.slice(0, 6), "xyz1234"]) {
        const r = runCheck(dir, { RUNWAY_VERSION: "v1.0.0", RUNWAY_COMMIT: want });
        expect(r.code, want).toBe(1);
        expect(r.out).not.toContain("REACHED_BUILD");
        expect(r.err).toMatch(/Nothing was built|hexadecimal/);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("without RUNWAY_COMMIT a pinned tag is accepted quietly, the tip of main gets a warning", () => {
    const { dir } = repo();
    try {
      const tag = runCheck(dir, { RUNWAY_VERSION: "v1.0.0" });
      expect(tag.code).toBe(0);
      expect(tag.out).not.toContain("WARN");
      const main = runCheck(dir, { RUNWAY_VERSION: "main" });
      expect(main.code).toBe(0);
      expect(main.out).toContain("WARN Installing the tip of main");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
