/**
 * `# syntax=<image>` makes BuildKit run that image as the builder, which can ask for cache mounts under any id
 * and runs inside the privileged daemon: only Docker's own Dockerfile frontend is allowed.
 */
import { describe, expect, it } from "vitest";
import { PreflightRejectedError, assertNoCustomSyntax, customSyntaxFrontend } from "./preflight.js";

describe("customSyntaxFrontend", () => {
  it("finds a frontend of somebody else, whatever the spelling of the directive", () => {
    for (const text of [
      "# syntax=docker.io/someone/frontend\nFROM node:24-slim\n",
      "#syntax=evil.example/frontend:1\nFROM scratch",
      "# SYNTAX = registry.example.org/x/y@sha256:" + "a".repeat(64) + "\nFROM scratch",
      "\n\n# syntax=someone/frontend\nFROM scratch", // blank lines first
      "# escape=`\n# syntax=someone/frontend\nFROM scratch", // another directive first
      "# a comment\n# syntax=someone/frontend\nFROM scratch", // after a comment, still before any instruction
      "# syntax=someone/frontend\r\nFROM scratch\r\n", // Windows line ends
      "  # syntax=ghcr.io/x/y\nFROM scratch",
    ]) {
      expect(customSyntaxFrontend(text), JSON.stringify(text.slice(0, 40))).not.toBeNull();
    }
    expect(customSyntaxFrontend("# syntax=docker.io/someone/frontend\nFROM scratch")).toBe("docker.io/someone/frontend");
  });

  it("Docker's own frontend is fine, by tag or digest", () => {
    for (const ref of ["docker/dockerfile:1", "docker/dockerfile:1.7-labs", "docker.io/docker/dockerfile:1.7", "docker/dockerfile", `docker/dockerfile:1@sha256:${"b".repeat(64)}`]) {
      expect(customSyntaxFrontend(`# syntax=${ref}\nFROM scratch`), ref).toBeNull();
    }
  });

  it("look-alikes of the official name are not", () => {
    for (const ref of ["docker/dockerfile-x:1", "evil/docker/dockerfile:1", "docker.io.evil.example/docker/dockerfile:1", "docker/dockerfile:1,evil", "mydocker/dockerfile:1"]) {
      expect(customSyntaxFrontend(`# syntax=${ref}\nFROM scratch`), ref).not.toBeNull();
    }
  });

  it("a plain Dockerfile, and a comment that only mentions it later, are fine", () => {
    expect(customSyntaxFrontend("FROM node:24-slim\nRUN echo hi\n")).toBeNull();
    expect(customSyntaxFrontend("FROM node:24-slim\n# syntax=someone/frontend (just a comment, after an instruction)\n")).toBeNull();
    expect(customSyntaxFrontend("# build the app\n# syntax is explained in the docs\nFROM scratch")).toBeNull();
    expect(customSyntaxFrontend("")).toBeNull();
  });
});

describe("assertNoCustomSyntax", () => {
  it("refuses with a reason and a hint, and does not echo control characters", () => {
    let caught: unknown;
    try {
      assertNoCustomSyntax("# syntax=evil.example/f‮\nFROM scratch");
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(PreflightRejectedError);
    const e = caught as PreflightRejectedError;
    expect(e.message).toContain("its own build frontend");
    expect(e.message).not.toContain("‮");
    expect(e.hint).toContain("Remove the '# syntax=' line");
    expect(e.pattern).toBe("custom syntax frontend");
  });
  it("lets a normal Dockerfile through", () => {
    expect(() => assertNoCustomSyntax("# syntax=docker/dockerfile:1\nFROM scratch")).not.toThrow();
    expect(() => assertNoCustomSyntax("FROM scratch")).not.toThrow();
  });
  it("the metadata preflight keeps its message and hint", () => {
    const e = new PreflightRejectedError("cloud metadata (link-local)");
    expect(e.message).toContain("Cloud metadata endpoints are blocked");
    expect(e.hint).toContain("cloud metadata");
  });
});
