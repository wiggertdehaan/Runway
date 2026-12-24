import { NEW_APP_SCAN_THRESHOLD, meetsThreshold, unfixedCritical, type Finding, type ScanResult, type Threshold } from "./scan.js";

/**
 * A blocked deploy, in plain words: which finding, whether a fix exists, and what the person or agent can do.
 * Pure. Package names, versions and ids come from the scan (they are data about the image); the advice is ours.
 */

export interface BlockedFinding {
  id: string;
  severity: string;
  /** vulnerability in an installed package, a secret in the source, or a Dockerfile problem. */
  kind: "vulnerability" | "secret" | "misconfiguration";
  package?: string;
  installed_version?: string;
  /** The version that fixes it, when one is published. */
  fixed_in?: string;
}

export interface BlockExplanation {
  summary: string;
  findings: BlockedFinding[];
  /** How many findings met the threshold (the list above is capped). */
  total: number;
  /** At least one finding has a published fix. */
  fix_available: boolean;
  /** At least one vulnerability has no published fix yet. */
  unfixable: boolean;
  advice: string[];
}

const SHOWN = 5;

/** The next looser value, for the advice on lowering a threshold on purpose. Higher severities are stricter, not looser. */
const LOOSER: Partial<Record<Threshold, Threshold>> = {
  low: "medium",
  medium: "high",
  high: "critical",
  critical: "critical-fixable",
  "critical-fixable": "none",
};
const SEVERITY_ORDER: Record<string, number> = { UNKNOWN: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

function kindOf(f: Finding): BlockedFinding["kind"] {
  return f.source === "secret" ? "secret" : f.source === "misconfig" ? "misconfiguration" : "vulnerability";
}

function describe(f: BlockedFinding): string {
  const what = f.kind === "vulnerability" ? f.id : f.kind === "secret" ? `a secret (${f.id})` : `a Dockerfile problem (${f.id})`;
  const where = f.package ? ` in ${f.package}${f.installed_version ? ` ${f.installed_version}` : ""}` : "";
  const fix = f.kind === "vulnerability" ? (f.fixed_in ? `, fixed in ${f.fixed_in}` : ", no fix published yet") : "";
  return `${what}${where}${fix}`;
}

/** The findings that made the threshold block, worst first. `threshold` is the effective one. */
export function blockingFindings(findings: Finding[], threshold: Threshold): Finding[] {
  return findings
    .filter((f) => meetsThreshold([f], threshold))
    .sort((a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0));
}

export function explainBlock(scan: Pick<ScanResult, "findings">, threshold: Threshold): BlockExplanation {
  const blocking = blockingFindings(scan.findings, threshold);
  const findings: BlockedFinding[] = blocking.slice(0, SHOWN).map((f) => ({
    id: f.id,
    severity: f.severity.toLowerCase(),
    kind: kindOf(f),
    ...(f.pkg ? { package: f.pkg } : {}),
    ...(f.version ? { installed_version: f.version } : {}),
    ...(f.fixedVersion ? { fixed_in: f.fixedVersion } : {}),
  }));
  const vulns = blocking.filter((f) => kindOf(f) === "vulnerability");
  const fixable = vulns.some((f) => !!f.fixedVersion);
  const unfixable = vulns.some((f) => !f.fixedVersion);
  const hasSecret = blocking.some((f) => kindOf(f) === "secret");
  const hasConfig = blocking.some((f) => kindOf(f) === "misconfiguration");

  const list = findings.map(describe).join("; ");
  const more = blocking.length > findings.length ? `; and ${blocking.length - findings.length} more` : "";
  const rule =
    threshold === "critical-fixable"
      ? "it blocks critical findings that have a published fix"
      : threshold === "critical"
        ? "it blocks any critical finding, with or without a fix"
        : `it blocks '${threshold}' findings and worse`;
  const summary =
    blocking.length === 0
      ? "The security scan blocked this deploy."
      : `The security scan blocked this deploy: ${blocking.length} ${blocking.length === 1 ? "finding" : "findings"} (${list}${more}). ` +
        `This app's scan threshold is '${threshold}'${threshold === NEW_APP_SCAN_THRESHOLD ? ", the default for new apps" : ""}: ${rule}.`;

  const advice: string[] = ["The previous version, if there is one, keeps running."];
  if (vulns.length > 0 && fixable) {
    advice.push("A fix exists: build on a newer base image (change the tag in your Dockerfile's FROM line, or rebuild so the latest patch is pulled) or update the package, then deploy again.");
  }
  if (vulns.length > 0 && unfixable) {
    advice.push(
      "For findings with no published fix, a newer image of the same base will not help yet: use a different base image that does not contain the package (an Alpine-based or a distroless variant; Debian-based images, slim ones included, share most Debian packages), or wait for a fix."
    );
  }
  if (hasSecret) advice.push("Remove the secret from the source, rotate it (it has been in a build context), and pass it to the app as an environment variable instead.");
  if (hasConfig) advice.push("Fix the Dockerfile problem named above and deploy again.");
  const looser = LOOSER[threshold];
  if (vulns.length > 0 && looser) {
    advice.push(
      `If you accept the risk for now, an owner or admin can lower the threshold on purpose (app page, Security, or PUT /api/v1/app/scan-threshold with {"threshold":"${looser}"}), then deploy again. Do not lower it without asking the owner.`
    );
  }
  return { summary, findings, total: blocking.length, fix_available: fixable, unfixable, advice };
}

export interface UnfixedNotice {
  count: number;
  ids: string[];
  text: string;
}

/**
 * For a deploy that went live under `critical-fixable` while the image carries critical vulnerabilities nobody has fixed
 * yet: say so in words, so the person and their agent do not read "warned" as "clean". Null when there is nothing to say.
 */
export function unfixedNotice(findings: Finding[], threshold: Threshold): UnfixedNotice | null {
  if (threshold !== "critical-fixable") return null;
  const open = unfixedCritical(findings);
  if (open.length === 0) return null;
  const ids = [...new Set(open.map((f) => f.id))];
  const shown = ids.slice(0, 3).join(", ") + (ids.length > 3 ? `, +${ids.length - 3} more` : "");
  return {
    count: ids.length,
    ids: ids.slice(0, 10),
    text:
      `This version went live with ${ids.length} critical ${ids.length === 1 ? "vulnerability" : "vulnerabilities"} that ha${ids.length === 1 ? "s" : "ve"} no published fix yet (${shown}). ` +
      "It was not blocked because this app blocks only critical findings that can be fixed. They are in the scan report; a newer base image may drop them later, so look again after the next rebuild.",
  };
}
