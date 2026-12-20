import { describe, expect, it } from "vitest";
import { PUBLIC_MAIL_DOMAINS, checkAppAccessDomains } from "./access-domains.js";

const instance = ["example.org", "example.com"];

describe("which e-mail domains an app may let in", () => {
  it("an owner may narrow the instance list, not widen it", () => {
    expect(checkAppAccessDomains(["example.org"], { isAdmin: false, instance })).toEqual({ ok: true, domains: ["example.org"] });
    expect(checkAppAccessDomains(["Example.ORG", "example.com"], { isAdmin: false, instance })).toEqual({ ok: true, domains: ["example.org", "example.com"] });
    expect(checkAppAccessDomains(["partner.example.net"], { isAdmin: false, instance })).toEqual({ ok: false, error: "not_allowed", domain: "partner.example.net" });
    expect(checkAppAccessDomains(["example.org", "evil.example"], { isAdmin: false, instance })).toMatchObject({ ok: false, domain: "evil.example" });
    // a look-alike or a sub-domain is another domain
    expect(checkAppAccessDomains(["mail.example.org"], { isAdmin: false, instance })).toMatchObject({ ok: false });
    expect(checkAppAccessDomains(["example.org.evil.example"], { isAdmin: false, instance })).toMatchObject({ ok: false });
  });

  it("an administrator may add a domain outside the instance list", () => {
    expect(checkAppAccessDomains(["partner.example.net"], { isAdmin: true, instance })).toEqual({ ok: true, domains: ["partner.example.net"] });
  });

  it("a public mail domain is refused for everybody, an administrator included", () => {
    for (const d of ["gmail.com", "GMAIL.COM", "outlook.com", "hotmail.nl", "icloud.com", "proton.me", "ziggo.nl"]) {
      for (const isAdmin of [false, true]) {
        expect(checkAppAccessDomains([d], { isAdmin, instance: [d.toLowerCase(), ...instance] }), `${d} admin=${isAdmin}`).toMatchObject({ ok: false, error: "public_mail" });
      }
    }
    expect(PUBLIC_MAIL_DOMAINS.has("gmail.com")).toBe(true);
  });

  it("saving what the app already has is not a widening", () => {
    const current = ["partner.example.net"];
    expect(checkAppAccessDomains(["partner.example.net"], { isAdmin: false, instance, current })).toMatchObject({ ok: true });
    expect(checkAppAccessDomains(["partner.example.net", "other.example.net"], { isAdmin: false, instance, current })).toMatchObject({ ok: false, domain: "other.example.net" });
  });
});
