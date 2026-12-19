import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { migrate } from "../db/index.js";
import { getSetting, deleteSetting, setSetting } from "../db/settings.js";
import {
  getCfConfig,
  isCfEnabled,
  normalizeAccountId,
  normalizeEmailDomain,
  normalizeTeamDomain,
  parseEmailDomains,
  saveCfSettings,
  cloudflareApiForInstance,
} from "./config.js";

beforeAll(() => migrate());
const KEYS = ["cf_enabled", "cf_api_token", "cf_account_id", "cf_team_domain", "cf_allowed_email_domains", "cf_origin_locked"] as const;
afterEach(() => KEYS.forEach((k) => deleteSetting(k)));

const ACCOUNT = "a".repeat(32);
const TOKEN = "t".repeat(40);
const good = {
  enabled: true,
  token: TOKEN,
  accountId: ACCOUNT,
  teamDomain: "wsv.cloudflareaccess.com",
  emailDomains: "@WSVdebreek.nl, roamler.com",
  originLocked: false,
};

describe("normalizers", () => {
  it("e-mail domains", () => {
    expect(normalizeEmailDomain(" @Roamler.com ")).toBe("roamler.com");
    expect(normalizeEmailDomain("nope")).toBeNull();
    expect(parseEmailDomains("a.nl, b.nl;a.nl\nbad c.com")).toEqual(["a.nl", "b.nl", "c.com"]);
  });
  it("team domain and account id", () => {
    expect(normalizeTeamDomain("https://Team.cloudflareaccess.com/")).toBe("team.cloudflareaccess.com");
    expect(normalizeTeamDomain("team.example.com")).toBeNull();
    expect(normalizeAccountId(ACCOUNT.toUpperCase())).toBe(ACCOUNT);
    expect(normalizeAccountId("short")).toBeNull();
  });
});

describe("default state", () => {
  it("is off, with nothing configured", () => {
    expect(isCfEnabled()).toBe(false);
    expect(getCfConfig()).toEqual({ enabled: false, accountId: "", teamDomain: "", allowedEmailDomains: [], allowedIdps: [], hasToken: false, originLocked: false });
    expect(cloudflareApiForInstance()).toBeNull();
  });
});

describe("saveCfSettings", () => {
  it("stores valid settings and reports names, not values", () => {
    const r = saveCfSettings(good);
    expect(r).toEqual({ ok: true, changed: expect.arrayContaining(["enabled", "api_token", "account_id", "team_domain", "allowed_email_domains"]) });
    expect(JSON.stringify(r)).not.toContain(TOKEN);
    expect(getCfConfig()).toMatchObject({ enabled: true, hasToken: true, allowedEmailDomains: ["wsvdebreek.nl", "roamler.com"] });
  });
  it("blank token keeps the stored one", () => {
    saveCfSettings(good);
    const r = saveCfSettings({ ...good, token: "", emailDomains: "x.nl" });
    expect(r.ok).toBe(true);
    expect(getSetting("cf_api_token")).toBe(TOKEN);
  });
  it("refuses to switch on without a token, account, team domain or e-mail domain", () => {
    expect(saveCfSettings({ ...good, token: "" })).toEqual({ ok: false, error: "token_missing" });
    expect(saveCfSettings({ ...good, accountId: "" })).toEqual({ ok: false, error: "account_id" });
    expect(saveCfSettings({ ...good, teamDomain: "" })).toEqual({ ok: false, error: "team_domain" });
    expect(saveCfSettings({ ...good, emailDomains: "" })).toEqual({ ok: false, error: "email_domains" });
    expect(isCfEnabled()).toBe(false);
  });
  it("stores nothing when a field is invalid", () => {
    expect(saveCfSettings({ ...good, accountId: "zzz" })).toEqual({ ok: false, error: "account_id" });
    expect(saveCfSettings({ ...good, emailDomains: "ok.nl, not a domain" })).toEqual({ ok: false, error: "email_domains" });
    expect(saveCfSettings({ ...good, token: "short" })).toEqual({ ok: false, error: "token_bad" });
    expect(getSetting("cf_api_token")).toBeUndefined();
    expect(getSetting("cf_enabled")).toBeUndefined();
  });
  it("switching off keeps the rest for later", () => {
    saveCfSettings(good);
    expect(saveCfSettings({ ...good, enabled: false, token: "" })).toMatchObject({ ok: true });
    expect(isCfEnabled()).toBe(false);
    expect(getCfConfig()).toMatchObject({ hasToken: true, teamDomain: "wsv.cloudflareaccess.com" });
  });
  it("an instance with CF off gets no api client even with a token", () => {
    setSetting("cf_api_token", TOKEN);
    expect(cloudflareApiForInstance()).toBeNull();
  });
});
