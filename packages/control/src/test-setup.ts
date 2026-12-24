/**
 * Runs before every test file, in that file's own worker. Each file gets private folders for everything the code writes to
 * disk by a path from the environment. They used to be shared (one folder under the system temp dir for all files), and
 * files running in parallel then deleted and rewrote each other's route files, old-name files and uploads: a test would
 * fail now and then without anything being wrong. The variables are set here, before the test file imports the modules that
 * read them. A test that wants a folder of its own can still set the variable itself; it only has to do that before its imports.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll } from "vitest";

const base = mkdtempSync(join(tmpdir(), "runway-test-"));
const own = (name: string): string => mkdtempSync(join(base, `${name}-`));

process.env.GATEWAY_CONFIG_DIR = own("gateway");
process.env.REDIRECTOR_CONFIG_DIR = own("redirector");
process.env.UPLOAD_DIR = own("uploads");
process.env.RUNWAY_WORK_DIR = own("work");

afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});
