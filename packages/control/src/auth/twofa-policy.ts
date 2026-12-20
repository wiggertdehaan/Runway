/**
 * Pure rules for "everyone must use a second factor". No database, no
 * request: callers pass in the policy, the user and the session.
 *
 * A person is compliant when they have a second factor the policy accepts:
 *   - TOTP turned on, or
 *   - `ssoCounts` is on and they signed in through Google/Microsoft (for a
 *     session) or have a linked identity (for a token, which has no sign-in).
 * A password login always needs TOTP once the rule covers the person.
 */

export type RequireMode = "off" | "admins" | "all";

export const REQUIRE_MODES: RequireMode[] = ["off", "admins", "all"];

export interface Policy {
  mode: RequireMode;
  /** An SSO sign-in satisfies the rule (default on). */
  ssoCounts: boolean;
}

export interface PolicyUser {
  role: string;
  totp_enabled: number;
  totp_secret: string | null;
  oauth_sub: string | null;
}

export function parseMode(raw: string | null | undefined): RequireMode {
  if (raw === undefined || raw === null || raw === "") return "off";
  // A stored value we do not know fails closed, not open.
  return (REQUIRE_MODES as string[]).includes(raw) ? (raw as RequireMode) : "all";
}

export function parseSsoCounts(raw: string | null | undefined): boolean {
  return raw === undefined || raw === null || raw === "" ? true : raw === "1";
}

/** Does the rule cover this person at all? */
export function ruleApplies(policy: Policy, user: Pick<PolicyUser, "role">): boolean {
  if (policy.mode === "all") return true;
  if (policy.mode === "admins") return user.role === "admin";
  return false;
}

export function hasTotp(user: Pick<PolicyUser, "totp_enabled" | "totp_secret">): boolean {
  return user.totp_enabled === 1 && !!user.totp_secret;
}

/** A browser session: TOTP, or an SSO-born session when SSO counts. */
export function sessionCompliant(
  policy: Policy,
  user: PolicyUser,
  session: { viaSso: boolean }
): boolean {
  if (!ruleApplies(policy, user)) return true;
  return hasTotp(user) || (policy.ssoCounts && session.viaSso);
}

/** A token has no sign-in: TOTP, or a linked identity when SSO counts. */
export function tokenCompliant(policy: Policy, user: PolicyUser): boolean {
  if (!ruleApplies(policy, user)) return true;
  return hasTotp(user) || (policy.ssoCounts && !!user.oauth_sub);
}

/** What the Users page shows: TOTP, SSO (counts as a factor), or none. */
export function methodOf(policy: Policy, user: PolicyUser): "totp" | "sso" | "none" {
  if (hasTotp(user)) return "totp";
  if (policy.ssoCounts && user.oauth_sub) return "sso";
  return "none";
}

/**
 * After an SSO login, is the TOTP step still owed? Yes whenever the person has
 * TOTP, unless the administrator has made the rule cover them AND said that an
 * SSO sign-in counts as the second factor. With the rule off (the default) a
 * person who set up an authenticator keeps being asked for it: a second factor
 * you turned on yourself must not disappear because you came in through Google.
 */
export function ssoNeedsTotpStep(policy: Policy, user: PolicyUser): boolean {
  if (!hasTotp(user)) return false;
  return !(ruleApplies(policy, user) && policy.ssoCounts);
}

/**
 * May an admin switch the rule on (or change it) from this session? Only if
 * they themselves comply under the new policy: otherwise they lock themselves
 * out the moment they save.
 */
export function adminMaySave(next: Policy, admin: PolicyUser, session: { viaSso: boolean }): boolean {
  return next.mode === "off" || sessionCompliant(next, admin, session);
}

/** The routes a non-compliant session may still reach (set 2FA up, sign out). */
export const SETUP_ONLY_PATHS = [
  "/logout",
  "/account/2fa/required",
  "/account/2fa/start",
  "/account/2fa/verify",
  "/account/2fa/cancel",
] as const;

export function isSetupPath(path: string): boolean {
  return (SETUP_ONLY_PATHS as readonly string[]).includes(path.replace(/\/+$/, "") || "/");
}
