/**
 * Client side of S06: leave out symlinks that point outside the project (the
 * server refuses the whole upload for one), and stop early at the upload limit.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { list as listTar } from "tar";
import { assertSafeProjectRoot, isSafeLinkTarget, isSecretPath, maxUploadBytes, tarProjectDetailed, UploadTooLargeLocalError } from "./tar.js";

describe("isSafeLinkTarget", () => {
  it("accepts links that stay inside", () => {
    expect(isSafeLinkTarget("link", "file.txt")).toBe(true);
    expect(isSafeLinkTarget("a/link", "../file.txt")).toBe(true);
    expect(isSafeLinkTarget("a/b/link", "../../file.txt")).toBe(true);
    expect(isSafeLinkTarget("a/link", "./c")).toBe(true);
  });
  it("refuses links that leave, are absolute, or use .. after a real segment", () => {
    expect(isSafeLinkTarget("link", "/etc/passwd")).toBe(false);
    expect(isSafeLinkTarget("link", "..")).toBe(false);
    expect(isSafeLinkTarget("a/link", "../../x")).toBe(false);
    expect(isSafeLinkTarget("link", "a/b/..")).toBe(false);
    expect(isSafeLinkTarget("link", "C:\\x")).toBe(false);
    expect(isSafeLinkTarget("link", "")).toBe(false);
  });
});

describe("maxUploadBytes", () => {
  it("defaults to 100 MB and follows RUNWAY_MAX_UPLOAD_MB", () => {
    expect(maxUploadBytes({})).toBe(100 * 1024 * 1024);
    expect(maxUploadBytes({ RUNWAY_MAX_UPLOAD_MB: "250" })).toBe(250 * 1024 * 1024);
    expect(maxUploadBytes({ RUNWAY_MAX_UPLOAD_MB: "nope" })).toBe(100 * 1024 * 1024);
    expect(maxUploadBytes({ RUNWAY_MAX_UPLOAD_MB: "-5" })).toBe(100 * 1024 * 1024);
  });
});

describe("tarProjectDetailed", () => {
  let root = "";
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "runway-mcp-tar-"));
    writeFileSync(join(root, "Dockerfile"), "FROM scratch\n");
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src/app.js"), "1\n");
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  it("packs a project and keeps an inside symlink", async () => {
    symlinkSync("app.js", join(root, "src/alias"));
    const r = await tarProjectDetailed(root);
    expect(r.skippedLinks).toEqual([]);
    expect(r.fileCount).toBe(3);
    expect(r.buffer.length).toBeGreaterThan(0);
  });

  it("leaves out symlinks that point outside, and says which", async () => {
    symlinkSync("/etc/passwd", join(root, "abs"));
    symlinkSync("../../outside", join(root, "src/up"));
    symlinkSync("app.js", join(root, "src/alias"));
    const r = await tarProjectDetailed(root);
    expect(r.skippedLinks.sort()).toEqual(["abs", "src/up"]);
    expect(r.fileCount).toBe(3); // Dockerfile, app.js, alias
  });

  it("stops with a clear message when the tar would pass the limit", async () => {
    writeFileSync(join(root, "big.bin"), Buffer.alloc(300 * 1024));
    await expect(tarProjectDetailed(root, 100 * 1024)).rejects.toBeInstanceOf(UploadTooLargeLocalError);
    await expect(tarProjectDetailed(root, 100 * 1024)).rejects.toThrow(/upload limit/);
  });
});

describe("credentials never leave the machine", () => {
  let root = "";
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "runway-mcp-secret-"));
    writeFileSync(join(root, "Dockerfile"), "FROM scratch\n");
    writeFileSync(join(root, "app.js"), "1\n");
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  async function names(buffer: Buffer): Promise<string[]> {
    const out: string[] = [];
    const file = join(root, "..", `${Date.now()}-${Math.random().toString(36).slice(2)}.tar`);
    writeFileSync(file, buffer);
    try {
      await listTar({ file, onReadEntry: (e) => void out.push(e.path) });
    } finally {
      rmSync(file, { force: true });
    }
    return out;
  }

  it("leaves out .mcp.json, .env*, .claude, .ssh, .aws, .npmrc, *.pem and id_* at any depth, and names them", async () => {
    writeFileSync(join(root, ".mcp.json"), '{"env":{"RUNWAY_APP_KEY":"rwy_secretvalue"}}');
    writeFileSync(join(root, ".env"), "DB=secret");
    writeFileSync(join(root, ".env.production"), "DB=secret");
    writeFileSync(join(root, ".env.example"), "DB=");
    writeFileSync(join(root, ".npmrc"), "//registry:_authToken=abc");
    writeFileSync(join(root, "server.pem"), "-----BEGIN-----");
    writeFileSync(join(root, "id_ed25519"), "-----BEGIN OPENSSH-----");
    writeFileSync(join(root, "id_helper.py"), "print(1)");
    for (const d of [".claude", ".ssh", ".aws", "sub/.claude"]) {
      mkdirSync(join(root, d), { recursive: true });
      writeFileSync(join(root, d, "settings.json"), '{"token":"x"}');
    }
    writeFileSync(join(root, "sub/deep.env.pem"), "x");
    const r = await tarProjectDetailed(root);
    const inTar = await names(r.buffer);
    expect(inTar.sort()).toEqual([".env.example", "Dockerfile", "app.js", "id_helper.py"].sort());
    expect(r.buffer.toString("latin1")).not.toContain("rwy_secretvalue");
    expect(r.omittedSecrets).toEqual(
      expect.arrayContaining([".mcp.json", ".env", ".env.production", ".npmrc", "server.pem", "id_ed25519", ".claude/", ".ssh/", ".aws/", "sub/.claude/", "sub/deep.env.pem"])
    );
    expect(r.omittedSecrets).not.toContain(".env.example");
  });

  it("even when an ignore file re-includes them", async () => {
    writeFileSync(join(root, ".gitignore"), "!.env\n!.mcp.json\n");
    writeFileSync(join(root, ".env"), "DB=secret");
    writeFileSync(join(root, ".mcp.json"), "{}");
    const r = await tarProjectDetailed(root);
    expect(await names(r.buffer)).not.toContain(".env");
    expect(r.omittedSecrets).toEqual(expect.arrayContaining([".env", ".mcp.json"]));
  });

  it("isSecretPath is about names, not substrings", () => {
    expect(isSecretPath("src/environment.ts", false)).toBe(false);
    expect(isSecretPath("src/claude/notes.md", false)).toBe(false);
    expect(isSecretPath("docs/pem.md", false)).toBe(false);
    expect(isSecretPath(".claude/x/y.json", false)).toBe(true);
    expect(isSecretPath("a/.ssh", true)).toBe(true);
  });
});

describe("the project root", () => {
  it("refuses the home folder, the filesystem root and anything that contains home", () => {
    const home = mkdtempSync(join(tmpdir(), "runway-home-"));
    mkdirSync(join(home, "proj"));
    try {
      expect(() => assertSafeProjectRoot(home, home)).toThrow(/home folder/);
      expect(() => assertSafeProjectRoot("/", home)).toThrow(/home folder/);
      expect(() => assertSafeProjectRoot(tmpdir(), home)).toThrow(/home folder/);
      expect(() => assertSafeProjectRoot(join(home, "proj"), home)).not.toThrow();
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
  it("tarProjectDetailed applies it", async () => {
    await expect(tarProjectDetailed("/")).rejects.toThrow(/home folder/);
    await expect(tarProjectDetailed(process.env.HOME ?? "/")).rejects.toThrow(/home folder/);
  });
});
