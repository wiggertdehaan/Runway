import { describe, expect, it } from "vitest";
import { blockingFindings, explainBlock, unfixedNotice } from "./block-explain.js";
import type { Finding } from "./scan.js";

const f = (over: Partial<Finding>): Finding => ({ id: "CVE-2026-0001", severity: "CRITICAL", source: "image", pkg: "libfoo", version: "1.2", ...over });

describe("explainBlock", () => {
  it("names the finding and says a fix exists, with what to do", () => {
    const e = explainBlock({ findings: [f({ fixedVersion: "1.3" }), f({ id: "CVE-2026-0002", severity: "LOW" })] }, "critical");
    expect(e.total).toBe(1);
    expect(e.fix_available).toBe(true);
    expect(e.unfixable).toBe(false);
    expect(e.summary).toContain("CVE-2026-0001 in libfoo 1.2, fixed in 1.3");
    expect(e.summary).not.toContain("default for new apps"); // critical is no longer the default
    expect(e.summary).toContain("any critical finding, with or without a fix");
    expect(e.findings).toEqual([{ id: "CVE-2026-0001", severity: "critical", kind: "vulnerability", package: "libfoo", installed_version: "1.2", fixed_in: "1.3" }]);
    const advice = e.advice.join(" ");
    expect(advice).toContain("newer base image");
    expect(advice).toContain("keeps running");
    expect(advice).toContain('{"threshold":"critical-fixable"}'); // the next looser value, never a stricter one like high
    expect(advice).toContain("Do not lower it without asking the owner");
  });
  it("a critical without a published fix points at another base image, not at a newer one", () => {
    const e = explainBlock({ findings: [f({})] }, "critical");
    expect(e.fix_available).toBe(false);
    expect(e.unfixable).toBe(true);
    expect(e.summary).toContain("no fix published yet");
    const advice = e.advice.join(" ");
    expect(advice).toContain("will not help yet");
    expect(advice).toContain("different base image");
    expect(advice).toContain("Alpine-based or a distroless");
  });
  it("mixes: some fixable, some not, says both", () => {
    const e = explainBlock({ findings: [f({ fixedVersion: "1.3" }), f({ id: "CVE-2026-0003" })] }, "critical");
    expect(e.fix_available && e.unfixable).toBe(true);
    expect(e.total).toBe(2);
  });
  it("a secret or a Dockerfile problem gets its own advice and no vulnerability advice", () => {
    const e = explainBlock({ findings: [f({ id: "aws-access-key", source: "secret", pkg: undefined, version: undefined }), f({ id: "DS-0002", source: "misconfig", severity: "CRITICAL", pkg: undefined, version: undefined })] }, "critical");
    const advice = e.advice.join(" ");
    expect(advice).toContain("Remove the secret");
    expect(advice).toContain("Dockerfile problem");
    expect(advice).not.toContain("lower the threshold");
    expect(e.findings.map((x) => x.kind)).toEqual(["secret", "misconfiguration"]);
  });
  it("lists at most five and counts the rest; worst first", () => {
    const many = Array.from({ length: 8 }, (_, i) => f({ id: `CVE-2026-${100 + i}`, severity: i === 7 ? "CRITICAL" : "HIGH" }));
    const e = explainBlock({ findings: many }, "high");
    expect(e.total).toBe(8);
    expect(e.findings).toHaveLength(5);
    expect(e.findings[0]!.id).toBe("CVE-2026-107");
    expect(e.summary).toContain("and 3 more");
  });
  it("only findings that meet the threshold count; 'none' blocks nothing", () => {
    expect(blockingFindings([f({ severity: "HIGH" })], "critical")).toEqual([]);
    expect(blockingFindings([f({})], "none")).toEqual([]);
    expect(explainBlock({ findings: [] }, "critical").summary).toBe("The security scan blocked this deploy.");
  });
});

describe("critical-fixable", () => {
  it("a blocked deploy under the default says it blocks fixable criticals and points at 'none' as the way down", () => {
    const e = explainBlock({ findings: [f({ fixedVersion: "1.3" }), f({ id: "CVE-2026-9" })] }, "critical-fixable");
    expect(e.total).toBe(1);
    expect(e.findings.map((x) => x.id)).toEqual(["CVE-2026-0001"]);
    expect(e.summary).toContain("default for new apps");
    expect(e.summary).toContain("blocks critical findings that have a published fix");
    const advice = e.advice.join(" ");
    expect(advice).toContain("A fix exists");
    expect(advice).toContain('{"threshold":"none"}');
  });
  it("lowering never suggests a stricter value", () => {
    for (const t of ["low", "medium", "high", "critical"] as const) {
      const advice = explainBlock({ findings: [f({ severity: "CRITICAL", fixedVersion: "1" })] }, t).advice.join(" ");
      const m = /\{"threshold":"([a-z-]+)"\}/.exec(advice)?.[1];
      expect(["medium", "high", "critical", "critical-fixable"]).toContain(m);
    }
  });
  it("a deploy that went live with unfixed criticals gets a notice, only under critical-fixable", () => {
    const n = unfixedNotice([f({}), f({ id: "CVE-2026-2", fixedVersion: "2" }), f({ id: "CVE-2026-3", severity: "HIGH" })], "critical-fixable");
    expect(n?.count).toBe(1);
    expect(n?.ids).toEqual(["CVE-2026-0001"]);
    expect(n?.text).toContain("no published fix yet");
    expect(n?.text).toContain("not blocked because this app blocks only critical findings that can be fixed");
    expect(unfixedNotice([f({})], "critical")).toBeNull();
    expect(unfixedNotice([f({})], "none")).toBeNull();
    expect(unfixedNotice([f({ fixedVersion: "2" })], "critical-fixable")).toBeNull();
  });
});
