/** scripts/backup-db.sh: a backup of the database is as secret as the database, so only its owner may read it. */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("../../../../scripts/backup-db.sh", import.meta.url));

// A stand-in for `sqlite3 DB ".backup 'FILE'"` that creates FILE with the process's umask, like sqlite does.
const FAKE_SQLITE = `#!/usr/bin/env bash
file="\${2#.backup \\'}"; file="\${file%\\'}"
echo "database contents" > "$file"
`;

let dir = "";
let bin = "";
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "backup-test-"));
  bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "sqlite3"), FAKE_SQLITE);
  chmodSync(join(bin, "sqlite3"), 0o755);
  writeFileSync(join(dir, "runway.db"), "x");
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function run(backupDir: string, umask = "022") {
  return spawnSync("bash", ["-c", `umask ${umask}; exec bash "${SCRIPT}" "${backupDir}"`], {
    encoding: "utf8",
    env: { PATH: `${bin}:${process.env.PATH}`, DB_PATH: join(dir, "runway.db") },
  });
}
const mode = (p: string) => statSync(p).mode & 0o777;

describe("scripts/backup-db.sh", () => {
  it("is valid bash", () => {
    expect(spawnSync("bash", ["-n", SCRIPT]).status).toBe(0);
  });

  it("creates the folder 700 and the backup 600, whatever the caller's umask", () => {
    for (const umask of ["022", "000"]) {
      const target = join(dir, `backups-${umask}`);
      const r = run(target, umask);
      expect(r.status, r.stderr).toBe(0);
      expect(mode(target)).toBe(0o700);
      const files = readdirSync(target).filter((f) => f.startsWith("runway-"));
      expect(files).toHaveLength(1);
      expect(mode(join(target, files[0]!))).toBe(0o600);
    }
  });

  it("tightens a folder that already exists with open permissions", () => {
    const target = join(dir, "old");
    mkdirSync(target, { mode: 0o755 });
    chmodSync(target, 0o755);
    expect(run(target).status).toBe(0);
    expect(mode(target)).toBe(0o700);
  });
});
