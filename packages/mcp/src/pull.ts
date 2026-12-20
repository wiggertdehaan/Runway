import * as tar from "tar";

/**
 * What `runway_pull` is willing to write to disk.
 *
 * The server's source snapshot is data, not instructions. It is the app's own
 * code, but it can also carry files that a developer's EDITOR or AGENT runs
 * on its own the moment the folder is opened: agent settings with hooks,
 * MCP server definitions, editor tasks, an .envrc, git hooks, a devcontainer.
 * Writing those next to the user's tools would turn "pull the source" into
 * "run whatever the snapshot says". So they are left out, and the tool says
 * which, so a person can look at them on purpose.
 *
 * Also left out: anything that is not a plain file or folder (symlinks, hard
 * links, devices), and the setuid/setgid/sticky mode bits.
 */

/** Folders (matched at any depth, case-insensitive) that are never written. */
const BLOCKED_DIRS = new Set([
  ".claude",
  ".cursor",
  ".windsurf",
  ".vscode",
  ".idea",
  ".devcontainer",
  ".husky",
  ".githooks",
  ".git",
]);

/** Files (by name, case-insensitive) that are never written. */
const BLOCKED_FILES = new Set([".mcp.json", ".envrc", ".cursorrules", ".windsurfrules", ".gitconfig"]);

/** Path segments of an archive member, with both `/` and `\` as separators. */
function segments(path: string): string[] {
  return path
    .split(/[\\/]+/)
    .filter((s) => s !== "" && s !== ".")
    .map((s) => s.toLowerCase());
}

/** Why this member is not written, or null when it may be. */
export function pullBlockReason(path: string, type: string): string | null {
  if (type !== "File" && type !== "Directory" && type !== "OldFile" && type !== "ContiguousFile") return "link-or-special";
  const parts = segments(path);
  if (parts.length === 0) return null;
  const dirs = type === "Directory" ? parts : parts.slice(0, -1);
  if (dirs.some((d) => BLOCKED_DIRS.has(d))) return "agent-or-editor-config";
  const name = parts[parts.length - 1]!;
  if (type !== "Directory" && BLOCKED_FILES.has(name)) return "agent-or-editor-config";
  return null;
}

export interface PullReport {
  written: string[];
  skippedConfig: string[];
  skippedSpecial: string[];
  entryCount: number;
}

/** Largest source download accepted, bytes. RUNWAY_MAX_PULL_MB overrides (default 200). */
export function maxPullBytes(env: NodeJS.ProcessEnv = process.env): number {
  const mb = parseInt(env.RUNWAY_MAX_PULL_MB ?? "", 10);
  return (Number.isFinite(mb) && mb > 0 ? mb : 200) * 1024 * 1024;
}

/** The most members a pulled archive may have. */
export const MAX_PULL_ENTRIES = 100_000;

export class PullTooLargeError extends Error {
  constructor(limit: number) {
    super(
      `The source download is larger than ${Math.round(limit / (1024 * 1024))} MB, so it was not unpacked. ` +
        `Set RUNWAY_MAX_PULL_MB to raise the limit if you trust this server.`
    );
    this.name = "PullTooLargeError";
  }
}

/**
 * Unpack a pulled archive into `dest`, writing only what pullBlockReason allows.
 * (The tar library itself already refuses absolute paths and `..`, and will not
 * write through a symlink in the target.)
 */
export async function extractPulled(buffer: Buffer, dest: string): Promise<PullReport> {
  const report: PullReport = { written: [], skippedConfig: [], skippedSpecial: [], entryCount: 0 };
  if (buffer.length > maxPullBytes()) throw new PullTooLargeError(maxPullBytes());
  await tar.extract({
    input: buffer,
    cwd: dest,
    filter: (path, entry) => {
      const type = (entry as { type?: string }).type ?? "File";
      report.entryCount += 1;
      if (report.entryCount > MAX_PULL_ENTRIES) throw new PullTooLargeError(maxPullBytes());
      const reason = pullBlockReason(path, type);
      if (reason === "agent-or-editor-config") {
        report.skippedConfig.push(path.replace(/^\.\//, ""));
        return false;
      }
      if (reason) {
        report.skippedSpecial.push(path.replace(/^\.\//, ""));
        return false;
      }
      // No setuid / setgid / sticky bits from a server's archive.
      const e = entry as { mode?: number };
      if (typeof e.mode === "number") e.mode = e.mode & 0o777;
      if (type !== "Directory") report.written.push(path.replace(/^\.\//, ""));
      return true;
    },
  });
  return report;
}

export function renderPullReport(report: PullReport): string[] {
  const lines: string[] = [];
  const shown = report.written.slice(0, 20);
  lines.push(
    `Wrote ${report.written.length} file(s)` +
      (shown.length ? `: ${shown.join(", ")}${report.written.length > shown.length ? `, ... (${report.written.length - shown.length} more)` : ""}.` : ".")
  );
  if (report.skippedConfig.length > 0) {
    lines.push(
      `NOT written (editor/agent configuration that would run on its own once the folder is opened): ` +
        `${report.skippedConfig.slice(0, 10).join(", ")}${report.skippedConfig.length > 10 ? `, ... (${report.skippedConfig.length - 10} more)` : ""}. ` +
        `Look at them in the Runway dashboard if you need them.`
    );
  }
  if (report.skippedSpecial.length > 0) {
    lines.push(
      `NOT written (links or special files): ${report.skippedSpecial.slice(0, 10).join(", ")}${report.skippedSpecial.length > 10 ? ", ..." : ""}.`
    );
  }
  return lines;
}
