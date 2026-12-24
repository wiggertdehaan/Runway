import { describe, it, expect } from "vitest";
import {
  NEW_APP_SCAN_THRESHOLD,
  THRESHOLD_LABELS,
  buildScanResult,
  effectiveThreshold,
  isFixable,
  isValidThreshold,
  meetsThreshold,
  parseTrivyOutput,
  THRESHOLDS,
  unfixedCritical,
  type Finding,
  type Threshold,
} from "./scan.js";

describe("isValidThreshold", () => {
  it("accepts every value in THRESHOLDS", () => {
    for (const t of THRESHOLDS) expect(isValidThreshold(t)).toBe(true);
  });

  it("rejects unknown strings, numbers, null, undefined", () => {
    expect(isValidThreshold("severe")).toBe(false);
    expect(isValidThreshold("")).toBe(false);
    expect(isValidThreshold(2)).toBe(false);
    expect(isValidThreshold(null)).toBe(false);
    expect(isValidThreshold(undefined)).toBe(false);
  });
});

describe("effectiveThreshold", () => {
  // Stricter = blocks more = lower numeric order.
  // none = never blocks; low = blocks on low+; critical = only critical.

  it("returns the app threshold when the floor is 'none'", () => {
    expect(effectiveThreshold("medium", "none", false)).toBe("medium");
    expect(effectiveThreshold("none", "none", false)).toBe("none");
  });

  it("returns the app threshold when the app is exempt", () => {
    expect(effectiveThreshold("none", "high", true)).toBe("none");
    expect(effectiveThreshold("critical", "low", true)).toBe("critical");
  });

  it("picks the stricter of the two when not exempt", () => {
    // app=critical (lax) vs floor=high (stricter) → floor wins
    expect(effectiveThreshold("critical", "high", false)).toBe("high");
    // app=low (strict) vs floor=high (less strict) → app wins
    expect(effectiveThreshold("low", "high", false)).toBe("low");
    // equal → either works; impl returns appThreshold
    expect(effectiveThreshold("medium", "medium", false)).toBe("medium");
  });

  it("treats app='none' as the laxest, so a real floor always wins", () => {
    const cases: Threshold[] = ["low", "medium", "high", "critical"];
    for (const floor of cases) {
      expect(effectiveThreshold("none", floor, false)).toBe(floor);
    }
  });
});

describe("parseTrivyOutput", () => {
  it("keeps the package type and path, which tell app packages from OS ones", () => {
    const raw = JSON.stringify({
      Results: [
        { Target: "img (alpine 3.24.4)", Class: "os-pkgs", Type: "alpine", Vulnerabilities: [{ VulnerabilityID: "CVE-1", PkgName: "musl", InstalledVersion: "1.2.5", FixedVersion: "1.2.6", Severity: "HIGH" }] },
        { Target: "Python", Class: "lang-pkgs", Type: "python-pkg", Vulnerabilities: [{ VulnerabilityID: "CVE-2", PkgName: "pillow", InstalledVersion: "12.3.0", FixedVersion: "13.0.0", Severity: "CRITICAL" }] },
        { Target: "Node.js", Class: "lang-pkgs", Type: "node-pkg", Vulnerabilities: [{ VulnerabilityID: "CVE-3", PkgName: "qs", PkgPath: "app/node_modules/qs/package.json", InstalledVersion: "6.14.2", FixedVersion: "6.16.1", Severity: "medium" }] },
      ],
    });
    const out = parseTrivyOutput(raw);
    expect(out.map((x) => x.pkgType)).toEqual(["alpine", "python-pkg", "node-pkg"]);
    expect(out[1].pkgPath).toBeUndefined();
    expect(out[2]).toMatchObject({ pkg: "qs", pkgPath: "app/node_modules/qs/package.json", severity: "MEDIUM", source: "image" });
  });
  it("returns nothing for empty or broken output", () => {
    expect(parseTrivyOutput("")).toEqual([]);
    expect(parseTrivyOutput("not json")).toEqual([]);
  });
});

describe("critical-fixable", () => {
  const vuln = (over: Partial<Finding>): Finding => ({ id: "CVE-2026-1", severity: "CRITICAL", source: "image", pkg: "p", version: "1", ...over });

  it("blocks a critical vulnerability that has a published fix, not one that has none", () => {
    expect(meetsThreshold([vuln({ fixedVersion: "2" })], "critical-fixable")).toBe(true);
    expect(meetsThreshold([vuln({})], "critical-fixable")).toBe(false);
    expect(buildScanResult([vuln({})], "critical-fixable").status).toBe("warned");
    expect(buildScanResult([vuln({ fixedVersion: "2" })], "critical-fixable").status).toBe("blocked");
  });
  it("a secret or a Dockerfile problem is always fixable, and lower severities never block it", () => {
    expect(meetsThreshold([vuln({ source: "secret" })], "critical-fixable")).toBe(true);
    expect(meetsThreshold([vuln({ source: "misconfig" })], "critical-fixable")).toBe(true);
    expect(meetsThreshold([vuln({ severity: "HIGH", fixedVersion: "2" })], "critical-fixable")).toBe(false);
  });
  it("the existing values mean exactly what they meant: critical still blocks without a fix", () => {
    expect(meetsThreshold([vuln({})], "critical")).toBe(true);
    expect(meetsThreshold([vuln({ severity: "HIGH" })], "critical")).toBe(false);
    expect(meetsThreshold([vuln({ severity: "HIGH" })], "high")).toBe(true);
    expect(meetsThreshold([vuln({})], "none")).toBe(false);
    expect(meetsThreshold([vuln({ severity: "LOW" })], "low")).toBe(true);
  });
  it("as a server floor it sits between critical and none: stricter than none, looser than critical", () => {
    expect(effectiveThreshold("none", "critical-fixable", false)).toBe("critical-fixable");
    expect(effectiveThreshold("critical", "critical-fixable", false)).toBe("critical");
    expect(effectiveThreshold("critical-fixable", "critical", false)).toBe("critical");
    expect(effectiveThreshold("high", "critical-fixable", false)).toBe("high");
    expect(effectiveThreshold("critical-fixable", "high", false)).toBe("high");
    expect(effectiveThreshold("none", "critical-fixable", true)).toBe("none");
  });
  it("is a valid value, last among the severities, with a label for every value", () => {
    expect(isValidThreshold("critical-fixable")).toBe(true);
    expect(THRESHOLDS).toEqual(["none", "low", "medium", "high", "critical", "critical-fixable"]);
    for (const t of THRESHOLDS) expect(THRESHOLD_LABELS[t], t).toBeTruthy();
    expect(NEW_APP_SCAN_THRESHOLD).toBe("critical-fixable");
  });
  it("isFixable and unfixedCritical", () => {
    expect(isFixable(vuln({}))).toBe(false);
    expect(isFixable(vuln({ fixedVersion: "2" }))).toBe(true);
    expect(unfixedCritical([vuln({}), vuln({ id: "CVE-2", fixedVersion: "2" }), vuln({ id: "CVE-3", severity: "HIGH" })]).map((f) => f.id)).toEqual(["CVE-2026-1"]);
  });
});
