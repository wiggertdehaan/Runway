import { getUser } from "../db/users.js";
import { getPolicy } from "../db/twofa-policy.js";
import { tokenCompliant } from "../auth/twofa-policy.js";

/**
 * Tokens (`rwu_` and `rwd_`) belong to a person. While the 2FA rule covers
 * that person and they have neither TOTP nor (when SSO counts) a linked
 * identity, their tokens are refused with a message that says why and what to
 * do. App keys (`rwy_`) belong to an app, not a person, and are not affected.
 */
export const TWOFA_TOKEN_MESSAGE =
  "Two-factor authentication is required on this Runway server. Sign in to the dashboard, set up 2FA on your Account page, then retry. This token works again afterwards.";

export function tokenRefusedFor2fa(userId: string): boolean {
  const user = getUser(userId);
  return !!user && !tokenCompliant(getPolicy(), user);
}
