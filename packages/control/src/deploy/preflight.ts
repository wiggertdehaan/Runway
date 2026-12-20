/**
 * Pre-build inspection of the uploaded build context. Complements the
 * Trivy scan (which looks at the built image and secret patterns) with
 * a small set of byte-level rejects that catch the most common
 * build-time SSRF patterns BEFORE the build reaches BuildKit.
 *
 * Rationale: buildkit now sits on its own isolated Docker network
 * (`runway-build`), so a RUN step can no longer reach the control
 * plane or other apps over Docker DNS. It CAN still hit the cloud
 * metadata endpoint on the host network namespace (169.254.169.254
 * and friends). The real control is at network level: scripts/egress-rules.sh
 * refuses traffic from app and build networks to the metadata range, the host
 * and private ranges. This scan is only a warning layer on top of that: it
 * finds the literal strings, and a decimal or hex address, a DNS name or an
 * address built at run time gets past it (S15). Do not rely on it alone.
 */

const BLOCKED_PATTERNS: { needle: Buffer; label: string }[] = [
  { needle: Buffer.from("169.254.169.254"), label: "cloud metadata (link-local)" },
  { needle: Buffer.from("metadata.google.internal"), label: "GCE metadata hostname" },
  { needle: Buffer.from("metadata.azure.com"), label: "Azure metadata hostname" },
  { needle: Buffer.from("100.100.100.200"), label: "Alibaba Cloud metadata" },
  { needle: Buffer.from("fd00:ec2::254"), label: "AWS IMDS (IPv6)" },
];

export class PreflightRejectedError extends Error {
  pattern: string;
  /** What to do about it, for the API answer. */
  hint: string;
  constructor(pattern: string, message?: string, hint?: string) {
    super(message ?? `Build context references ${pattern}. Cloud metadata endpoints are blocked at upload time.`);
    this.pattern = pattern;
    this.hint = hint ?? "Remove references to cloud metadata endpoints from your build context.";
  }
}

/**
 * The only syntax frontends a Dockerfile may name. `# syntax=<image>` makes BuildKit run THAT image as the
 * builder: it produces the build graph itself, so it can ask for cache mounts under any id (the per-app
 * namespace BUILDKIT_CACHE_MOUNT_NS is a request to the standard frontend, not a wall) and it runs inside
 * the privileged BuildKit daemon. Docker's own frontend honours the namespace; anything else is refused.
 */
const OFFICIAL_FRONTEND = /^(docker\.io\/)?docker\/dockerfile(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$/;

/** The disallowed `# syntax=` reference in the leading comment lines of a Dockerfile, or null. Pure. */
export function customSyntaxFrontend(dockerfile: string): string | null {
  for (const raw of dockerfile.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "") continue;
    if (!line.startsWith("#")) break; // parser directives only count before the first instruction
    const m = /^#\s*syntax\s*=\s*(\S+)/i.exec(line);
    if (m) return OFFICIAL_FRONTEND.test(m[1]!) ? null : m[1]!;
  }
  return null;
}

export function assertNoCustomSyntax(dockerfile: string): void {
  const ref = customSyntaxFrontend(dockerfile);
  if (ref) {
    const shown = ref.replace(/[^\x21-\x7e]/g, "?").slice(0, 80);
    throw new PreflightRejectedError(
      "custom syntax frontend",
      `The Dockerfile asks for its own build frontend ("# syntax=${shown}"). Runway only builds with Docker's standard Dockerfile frontend.`,
      "Remove the '# syntax=' line from the Dockerfile (or use docker/dockerfile:<version>)."
    );
  }
}

export function preflightCheckTar(tar: Buffer): void {
  for (const { needle, label } of BLOCKED_PATTERNS) {
    if (tar.includes(needle)) {
      throw new PreflightRejectedError(label);
    }
  }
}
