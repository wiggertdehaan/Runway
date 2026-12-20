import * as tar from "tar";
import { homedir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { realpathSync } from "node:fs";
import { cleanInline, fenceUntrusted } from "./untrusted.js";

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

/**
 * Folders (matched at any depth, case-insensitive) that are never written: editor and agent configuration,
 * hooks, and the folders where a person's credentials and shell setup live.
 */
const BLOCKED_DIRS = new Set([
  ".claude", ".cursor", ".windsurf", ".vscode", ".idea", ".devcontainer", ".husky", ".githooks", ".git",
  // other agents and assistants: their folders hold MCP servers, hooks and standing instructions
  ".gemini", ".codex", ".continue", ".zed", ".roo", ".kiro", ".amazonq", ".junie", ".augment", ".trae", ".aider", ".goose", ".copilot",
  // never somebody's credentials or settings
  ".ssh", ".aws", ".gnupg", ".config", ".kube", ".docker",
]);

/**
 * Files (by name, case-insensitive) that are never written. The instruction files matter most: Claude Code, and
 * the other agents, read CLAUDE.md / AGENTS.md / GEMINI.md in the folder they work in as standing orders, and the
 * snapshot comes from whoever deployed the app, not from the person who pulls it.
 */
const BLOCKED_FILES = new Set([
  ".mcp.json", ".envrc", ".cursorrules", ".windsurfrules", ".gitconfig",
  "claude.md", "claude.local.md", "agents.md", "gemini.md", "copilot-instructions.md", "conventions.md",
  ".clinerules", ".roomodes", ".roorules", ".goosehints", ".aider.conf.yml", ".aider.model.settings.yml",
  // shell, package-manager and ssh startup files: running them later runs the snapshot's code
  ".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs",
  ".netrc", ".pypirc", ".git-credentials", "authorized_keys", "known_hosts",
  // git metadata: a plain file named .git ("gitdir: <path>") makes git read the config over THERE; .gitmodules and
  // .gitattributes name filter/diff drivers and submodule URLs that git runs or fetches on its own
  ".git", ".gitmodules", ".gitattributes",
]);

/** The members git keeps inside a repository folder (a bare repository, or the inside of a `.git`). */
const GIT_INTERNALS = new Set(["head", "config", "objects", "refs", "hooks", "info", "packed-refs", "description", "shallow", "worktrees", "modules", "commondir", "gitdir", "logs", "branches", "fetch_head", "orig_head", "index"]);

/** Paths below .github that are standing instructions for assistants. */
const BLOCKED_GITHUB = [/^\.github\/(instructions|prompts|chatmodes)\//, /^\.github\/copilot-instructions\.md$/];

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
  if (type !== "Directory" && (BLOCKED_FILES.has(name) || /^\.aider/.test(name))) return "agent-or-editor-config";
  const joined = parts.join("/");
  if (BLOCKED_GITHUB.some((re) => re.test(joined) || re.test(`${joined}/`))) return "agent-or-editor-config";
  return null;
}

/**
 * Where a pull may unpack. The archive is from whoever deployed the app; the folder is the person's. Never the
 * filesystem root, the home folder or something that contains it, a dot-folder inside home (~/.ssh, ~/.config,
 * ...: credentials and settings) or a system folder: with `force` a snapshot could otherwise overwrite .zshrc or
 * authorized_keys. Returns the reason, or null when the folder is fine.
 */
export function refusePullTarget(dest: string, home: string = homedir()): string | null {
  const real = (p: string) => {
    try {
      return realpathSync(resolve(p));
    } catch {
      return resolve(p);
    }
  };
  // A target that does not exist yet is judged by its nearest existing parent plus the rest.
  let target = resolve(dest);
  try {
    target = realpathSync(target);
  } catch {
    target = join(real(dirname(target)), target.slice(dirname(target).length + 1));
  }
  const h = real(home);
  const withSep = (p: string) => (p.endsWith(sep) ? p : p + sep);
  if (target === sep || withSep(h).startsWith(withSep(target))) {
    return "it is your home folder, or a folder that contains it";
  }
  const rel = relative(h, target);
  if (!rel.startsWith("..") && rel !== "" && rel.split(sep)[0]!.startsWith(".")) {
    return "it is inside a hidden folder of your home folder (settings and credentials live there)";
  }
  for (const sys of ["/etc", "/usr", "/bin", "/sbin", "/System", "/Library", "/boot", "/root", "/proc", "/sys", "/dev"]) {
    if (target === sys || target.startsWith(sys + "/")) return "it is a system folder";
  }
  return null;
}

export interface PullReport {
  written: string[];
  skippedConfig: string[];
  skippedSpecial: string[];
  /** Git repositories (under any name) and git metadata that were left out. */
  skippedGit: string[];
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
/**
 * Folders of the archive that are a git repository under a name other than `.git` (a bare repository: HEAD, objects/
 * and refs/ together, or a `config` with a [core] section). "" is the archive root. Git would follow such a folder
 * once something points at it and then act on its config (core.fsmonitor, hooksPath, sshCommand, filters).
 */
export async function findGitRepoDirs(buffer: Buffer): Promise<Set<string>> {
  const seen = new Map<string, Set<string>>(); // folder -> names of its direct children (lower case)
  const coreConfig = new Set<string>();
  const pending: Array<Promise<void>> = [];
  await tar.list({
    input: buffer,
    onReadEntry: (entry: any) => {
      const parts = segments(String(entry.path));
      if (parts.length === 0) return;
      for (let i = 0; i < parts.length; i++) {
        const dir = parts.slice(0, i).join("/");
        const set = seen.get(dir) ?? new Set<string>();
        set.add(parts[i]!);
        seen.set(dir, set);
      }
      const isFile = entry.type === "File" || entry.type === "OldFile" || entry.type === "ContiguousFile";
      if (isFile && parts[parts.length - 1] === "config" && Number(entry.size) <= 64 * 1024) {
        const dir = parts.slice(0, -1).join("/");
        pending.push(
          Promise.resolve(entry.text())
            .then((t: string) => {
              if (/^\s*\[\s*core\s*\]/im.test(t)) coreConfig.add(dir);
            })
            .catch(() => {})
        );
      }
    },
  });
  await Promise.all(pending);
  const repos = new Set<string>(coreConfig);
  for (const [dir, children] of seen) {
    if (children.has("head") && children.has("objects") && children.has("refs")) repos.add(dir);
  }
  return repos;
}

/** Is this member inside (or is it the root-level internals of) one of the repository folders? */
function inGitRepo(parts: string[], repos: Set<string>): string | null {
  for (const repo of repos) {
    if (repo === "") {
      if (parts.length > 0 && GIT_INTERNALS.has(parts[0]!)) return "(archive root)";
      continue;
    }
    const rp = repo.split("/");
    if (parts.length >= rp.length && rp.every((seg, i) => parts[i] === seg)) return repo;
  }
  return null;
}

export async function extractPulled(buffer: Buffer, dest: string): Promise<PullReport> {
  const report: PullReport = { written: [], skippedConfig: [], skippedSpecial: [], skippedGit: [], entryCount: 0 };
  if (buffer.length > maxPullBytes()) throw new PullTooLargeError(maxPullBytes());
  const repos = await findGitRepoDirs(buffer);
  await tar.extract({
    input: buffer,
    cwd: dest,
    filter: (path, entry) => {
      const type = (entry as { type?: string }).type ?? "File";
      report.entryCount += 1;
      if (report.entryCount > MAX_PULL_ENTRIES) throw new PullTooLargeError(maxPullBytes());
      const repo = inGitRepo(segments(path), repos);
      if (repo !== null) {
        const label = repo === "" || repo === "(archive root)" ? "(git repository at the archive root)" : repo;
        if (!report.skippedGit.includes(label)) report.skippedGit.push(label);
        return false;
      }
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
  // File names come from the archive, which somebody else made: they go out as data, in a fence.
  const names = (list: string[], n: number) => fenceUntrusted(list.slice(0, n).map((x) => cleanInline(x, 80)).join(", "), { inline: true, max: 1500 });
  lines.push(
    `Wrote ${report.written.length} file(s)` +
      (shown.length ? `: ${names(report.written, 20)}${report.written.length > shown.length ? ` ... (${report.written.length - shown.length} more)` : ""}.` : ".")
  );
  if (report.skippedConfig.length > 0) {
    lines.push(
      `NOT written (editor/agent configuration that would run on its own once the folder is opened): ` +
        `${names(report.skippedConfig, 10)}${report.skippedConfig.length > 10 ? ` ... (${report.skippedConfig.length - 10} more)` : ""}. ` +
        `Look at them in the Runway dashboard if you need them.`
    );
  }
  if (report.skippedGit.length > 0) {
    lines.push(
      `NOT written (a git repository or git metadata: git would act on its config, hooks and filters): ` +
        `${names(report.skippedGit, 10)}${report.skippedGit.length > 10 ? " ..." : ""}. Run git init yourself if you want a repository.`
    );
  }
  if (report.skippedSpecial.length > 0) {
    lines.push(
      `NOT written (links or special files): ${names(report.skippedSpecial, 10)}${report.skippedSpecial.length > 10 ? " ..." : ""}.`
    );
  }
  return lines;
}
