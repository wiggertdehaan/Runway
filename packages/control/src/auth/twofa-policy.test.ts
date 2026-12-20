import { describe, expect, it } from "vitest";
import {
  adminMaySave,
  isSetupPath,
  methodOf,
  parseMode,
  parseSsoCounts,
  ruleApplies,
  sessionCompliant,
  ssoNeedsTotpStep,
  tokenCompliant,
  type Policy,
  type PolicyUser,
} from "./twofa-policy.js";

const user = (o: Partial<PolicyUser> = {}): PolicyUser => ({
  role: "member",
  totp_enabled: 0,
  totp_secret: null,
  oauth_sub: null,
  ...o,
});
const totp = { totp_enabled: 1, totp_secret: "S" };
const P = (mode: Policy["mode"], ssoCounts = true): Policy => ({ mode, ssoCounts });

describe("parsing", () => {
  it("defaults: rule off, SSO counts", () => {
    expect(parseMode(undefined)).toBe("off");
    expect(parseMode("")).toBe("off");
    expect(parseSsoCounts(undefined)).toBe(true);
    expect(parseSsoCounts("0")).toBe(false);
    expect(parseSsoCounts("1")).toBe(true);
  });
  it("an unknown stored mode fails closed", () => {
    expect(parseMode("admins")).toBe("admins");
    expect(parseMode("garbage")).toBe("all");
  });
});

describe("who the rule covers", () => {
  it("off: nobody, admins: admins, all: everybody", () => {
    expect(ruleApplies(P("off"), user({ role: "admin" }))).toBe(false);
    expect(ruleApplies(P("admins"), user({ role: "admin" }))).toBe(true);
    expect(ruleApplies(P("admins"), user())).toBe(false);
    expect(ruleApplies(P("all"), user())).toBe(true);
  });
});

describe("sessions", () => {
  it("a password session needs TOTP once covered", () => {
    expect(sessionCompliant(P("all"), user(), { viaSso: false })).toBe(false);
    expect(sessionCompliant(P("all"), user(totp), { viaSso: false })).toBe(true);
    expect(sessionCompliant(P("all"), user({ oauth_sub: "x" }), { viaSso: false })).toBe(false);
  });
  it("an SSO session complies only when SSO counts", () => {
    expect(sessionCompliant(P("all", true), user(), { viaSso: true })).toBe(true);
    expect(sessionCompliant(P("all", false), user(), { viaSso: true })).toBe(false);
    expect(sessionCompliant(P("all", false), user(totp), { viaSso: true })).toBe(true);
  });
  it("is always fine when the rule does not cover the person", () => {
    expect(sessionCompliant(P("off"), user(), { viaSso: false })).toBe(true);
    expect(sessionCompliant(P("admins"), user(), { viaSso: false })).toBe(true);
  });
});

describe("tokens", () => {
  it("TOTP, or a linked identity when SSO counts", () => {
    expect(tokenCompliant(P("all"), user())).toBe(false);
    expect(tokenCompliant(P("all"), user(totp))).toBe(true);
    expect(tokenCompliant(P("all", true), user({ oauth_sub: "x" }))).toBe(true);
    expect(tokenCompliant(P("all", false), user({ oauth_sub: "x" }))).toBe(false);
    expect(tokenCompliant(P("off"), user())).toBe(true);
  });
});

describe("the Users column and the SSO second step", () => {
  it("methodOf", () => {
    expect(methodOf(P("all"), user(totp))).toBe("totp");
    expect(methodOf(P("all", true), user({ oauth_sub: "x" }))).toBe("sso");
    expect(methodOf(P("all", false), user({ oauth_sub: "x" }))).toBe("none");
    expect(methodOf(P("all"), user())).toBe("none");
    expect(methodOf(P("all", true), user({ ...totp, oauth_sub: "x" }))).toBe("totp");
  });
  it("a TOTP step follows SSO for anyone who has TOTP, unless the rule covers them and SSO counts", () => {
    expect(ssoNeedsTotpStep(P("all", false), user(totp))).toBe(true);
    expect(ssoNeedsTotpStep(P("all", true), user(totp))).toBe(false);
    expect(ssoNeedsTotpStep(P("all", false), user())).toBe(false);
    // The default (rule off): an authenticator someone turned on is not skipped by coming in through SSO.
    expect(ssoNeedsTotpStep(P("off", false), user(totp))).toBe(true);
    expect(ssoNeedsTotpStep(P("off", true), user(totp))).toBe(true);
    expect(ssoNeedsTotpStep(P("off", true), user())).toBe(false);
    // The rule covers admins only: a member with TOTP still gets the step, an admin whose SSO counts does not.
    expect(ssoNeedsTotpStep(P("admins", true), user({ ...totp, role: "member" }))).toBe(true);
    expect(ssoNeedsTotpStep(P("admins", true), user({ ...totp, role: "admin" }))).toBe(false);
  });
});

describe("lockout guard", () => {
  const admin = user({ role: "admin" });
  it("turning the rule off is always allowed", () => {
    expect(adminMaySave(P("off"), admin, { viaSso: false })).toBe(true);
  });
  it("an admin without a factor cannot switch it on", () => {
    expect(adminMaySave(P("admins"), admin, { viaSso: false })).toBe(false);
    expect(adminMaySave(P("all"), admin, { viaSso: false })).toBe(false);
  });
  it("TOTP or an SSO session (when it counts) is enough", () => {
    expect(adminMaySave(P("all"), { ...admin, ...totp }, { viaSso: false })).toBe(true);
    expect(adminMaySave(P("all", true), admin, { viaSso: true })).toBe(true);
    expect(adminMaySave(P("all", false), admin, { viaSso: true })).toBe(false);
  });
  it("a member-admin on 'admins' mode is judged as admin; rule for admins only does not lock members", () => {
    expect(adminMaySave(P("admins"), { ...admin, ...totp }, { viaSso: false })).toBe(true);
  });
});

describe("setup-only allowlist", () => {
  it("lets the setup flow and sign-out through, nothing else", () => {
    for (const p of ["/logout", "/account/2fa/required", "/account/2fa/start", "/account/2fa/verify", "/account/2fa/cancel", "/account/2fa/verify/"]) {
      expect(isSetupPath(p)).toBe(true);
    }
    for (const p of ["/", "/account", "/apps", "/users", "/settings", "/account/access-tokens", "/account/2fa/disable", "/account/2fa/regenerate", "/account/password", "/account/2fa/verify/../x"]) {
      expect(isSetupPath(p)).toBe(false);
    }
  });
});
