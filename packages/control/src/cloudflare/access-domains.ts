import { getCfConfig, parseEmailDomains } from "./config.js";

/**
 * Who may be let in by an app's Access application is the most important setting of that app. An administrator
 * decides which e-mail domains the instance trusts (Settings); an app's own list may only NARROW that:
 * an owner, or whoever holds the app's key, cannot widen it. Domains anybody can get an address on
 * (gmail.com and the like) are never allowed in a list, not even by an administrator: that would make the app
 * public in everything but name.
 */
export const PUBLIC_MAIL_DOMAINS: ReadonlySet<string> = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "outlook.nl", "hotmail.com", "hotmail.nl", "live.com", "live.nl", "msn.com",
  "yahoo.com", "yahoo.nl", "yahoo.co.uk", "ymail.com", "icloud.com", "me.com", "mac.com", "aol.com",
  "proton.me", "protonmail.com", "pm.me", "tutanota.com", "tuta.io", "tutamail.com", "gmx.com", "gmx.net", "gmx.de", "web.de",
  "mail.com", "zoho.com", "yandex.com", "yandex.ru", "mail.ru", "qq.com", "163.com", "126.com", "duck.com",
  "ziggo.nl", "kpnmail.nl", "planet.nl", "hetnet.nl", "home.nl", "xs4all.nl", "online.nl", "chello.nl", "casema.nl",
]);

export type AppDomainsCheck =
  | { ok: true; domains: string[] }
  | { ok: false; error: "public_mail" | "not_allowed"; domain: string };

/**
 * Check the e-mail domains someone wants for one app. `current` is what the app already has (saving it
 * again is not a widening); `isAdmin` may add domains outside the instance list, but never a public mail domain.
 */
export function checkAppAccessDomains(
  wanted: string[],
  opts: { isAdmin: boolean; current?: string[]; instance?: string[] }
): AppDomainsCheck {
  const instance = opts.instance ?? getCfConfig().allowedEmailDomains;
  const known = new Set([...instance, ...(opts.current ?? [])]);
  const domains = parseEmailDomains(wanted.join(","));
  for (const d of domains) {
    if (PUBLIC_MAIL_DOMAINS.has(d)) return { ok: false, error: "public_mail", domain: d };
    if (!opts.isAdmin && !known.has(d)) return { ok: false, error: "not_allowed", domain: d };
  }
  return { ok: true, domains };
}

export const APP_DOMAINS_MESSAGES = {
  public_mail: "That is a public mail domain: anybody can get an address there, so listing it would make the app public.",
  not_allowed: "Only an administrator can let in a domain that is not in the instance list (Settings, Cloudflare). You can narrow the list, not widen it.",
} as const;
