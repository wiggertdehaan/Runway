/**
 * Scratch space for scans, Dockerfile analysis, dependency updates and image
 * reads. It lives on the DATA volume, not in /tmp: /tmp is a tmpfs in the compose
 * file, so everything written there is RAM, and a few big scans at once (a
 * source tree unpacked, an image saved to a tar) push control into the memory
 * limit and take SSO and deploys with it.
 */
import { mkdirSync, mkdtempSync } from "node:fs";
import { mkdtemp, mkdir, readdir, rm, stat } from "node:fs/promises";
import { dirname, join } from "node:path";

export function workRoot(): string {
  const configured = process.env.RUNWAY_WORK_DIR?.trim();
  if (configured) return configured;
  const db = process.env.DB_PATH || join(process.cwd(), "runway.db");
  return join(dirname(db), "work");
}

/** A new private (0700) directory under the work root. */
export function makeWorkDirSync(prefix: string): string {
  const root = workRoot();
  mkdirSync(root, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(root, prefix));
}

export async function makeWorkDir(prefix: string): Promise<string> {
  const root = workRoot();
  await mkdir(root, { recursive: true, mode: 0o700 });
  return mkdtemp(join(root, prefix));
}

/**
 * Remove work folders a crash left behind (a tmpfs forgets them on restart, a
 * volume does not). Only our own `runway-*` folders, and only old ones.
 */
export async function cleanupStaleWorkDirs(maxAgeMs = 60 * 60 * 1000, now = Date.now()): Promise<number> {
  const root = workRoot();
  let names: string[];
  try {
    names = await readdir(root);
  } catch {
    return 0;
  }
  let removed = 0;
  for (const name of names) {
    if (!/^runway-[a-z]+-[A-Za-z0-9]+$/.test(name)) continue;
    const p = join(root, name);
    try {
      const st = await stat(p);
      if (now - st.mtimeMs > maxAgeMs) {
        await rm(p, { recursive: true, force: true });
        removed += 1;
      }
    } catch {
      /* gone already */
    }
  }
  return removed;
}
