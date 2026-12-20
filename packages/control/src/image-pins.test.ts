/**
 * Everything Runway runs as root or lets near untrusted input is pinned by digest, not only by tag:
 * a tag can be moved under us. Reads the files at the repository root; in a copy without them
 * (a Docker context) there is nothing to check.
 */
import { describe, expect, it } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { DEFAULT_CLOUDFLARED_IMAGE } from "./cloudflare/cloudflared.js";

const root = (p: string) => fileURLToPath(new URL(`../../../${p}`, import.meta.url));
const DIGEST = /@sha256:[a-f0-9]{64}$/;

describe("images are pinned by digest", () => {
  it("the images in docker-compose.yml", () => {
    if (!existsSync(root("docker-compose.yml"))) return;
    const images = [...readFileSync(root("docker-compose.yml"), "utf8").matchAll(/^\s+image:\s*(\S+)\s*$/gm)].map((m) => m[1]!);
    expect(images.length).toBeGreaterThanOrEqual(2);
    for (const image of images) expect(image, image).toMatch(DIGEST);
  });

  it("the Trivy binary copied into the control image (and not an ancient release)", () => {
    if (!existsSync(root("packages/control/Dockerfile"))) return;
    const text = readFileSync(root("packages/control/Dockerfile"), "utf8");
    const m = /^COPY --from=(aquasec\/trivy:(\d+)\.(\d+)\.(\d+)@sha256:[a-f0-9]{64})\s/m.exec(text);
    expect(m, "COPY --from=aquasec/trivy:<release>@sha256:<digest>").toBeTruthy();
    expect(Number(m![3])).toBeGreaterThanOrEqual(70);
  });

  it("the cloudflared container Runway starts", () => {
    expect(DEFAULT_CLOUDFLARED_IMAGE).toMatch(DIGEST);
  });
});
