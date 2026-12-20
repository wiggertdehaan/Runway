/**
 * This repository is public. Examples, tests, docs and UI placeholders use the
 * reserved names of RFC 2606 (example.com, example.org, example.app) and invented
 * people and teams. No local paths of whoever built it, no tailnet hostnames.
 * (A list of real customer or club names cannot live here: it would be the leak.)
 */
import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));

function trackedFiles(): string[] {
  try {
    return execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8" }).split("\0").filter(Boolean);
  } catch {
    return []; // not a git checkout (a Docker copy): nothing to scan
  }
}

const SKIP = /(^|\/)(pnpm-lock\.yaml|LICENSE)$|\.(png|jpe?g|gif|ico|svg|woff2?)$|repo-hygiene\.test\.ts$/;

describe("repository hygiene", () => {
  const files = trackedFiles().filter((f) => !SKIP.test(f));
  const text = (f: string) => {
    try {
      return readFileSync(join(ROOT, f), "utf8");
    } catch {
      return "";
    }
  };
  it("has no local home paths, tailnet hostnames or private workspace paths", () => {
    const bad = /\/Users\/(?!you\b|name\b|\$)[A-Za-z][\w.-]*|\/home\/(?!you\b|user\b|runway\b|\$)[a-z][\w.-]*\/|~\/cnc\b|\.ts\.net\b/;
    const hits = files.filter((f) => bad.test(text(f)));
    expect(hits).toEqual([]);
  });
});
