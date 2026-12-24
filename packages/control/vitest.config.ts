import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Only the sources: a previous `pnpm build` leaves compiled copies of
    // the tests in dist/ that must not run (or double-count).
    include: ["src/**/*.test.ts"],
    // Modules that import db/index.ts open a database at import time. With
    // several test files in parallel workers a shared on-disk file races on
    // its WAL pragma ("database is locked"), so tests get a private
    // in-memory database each.
    // Folders the code writes to (gateway routes, uploads, scratch space, the redirector config) are made per test file in
    // src/test-setup.ts, so files running in parallel cannot touch each other's files.
    setupFiles: ["src/test-setup.ts"],
    env: {
      DB_PATH: ":memory:",
    },
  },
});
