/**
 * Pure rules for linking a Google/Microsoft identity to the account that is
 * signed in. The callers pass in what they looked up; nothing here touches the
 * database or the network.
 */

export type LinkDenyReason =
  | "unverified_email"
  | "already_linked"
  | "email_mismatch"
  | "email_taken"
  | "identity_taken";

export type LinkDecision =
  | { action: "link"; changed: boolean }
  | { action: "deny"; reason: LinkDenyReason };

export interface LinkInput {
  provider: string;
  sub: string;
  emailVerified: boolean;
  /** Address from the provider, lowercase. */
  email: string;
  self: {
    id: string;
    email: string | null;
    oauth_provider: string | null;
    oauth_sub: string | null;
  };
  /** Id of the account that already holds this address, if any. */
  emailOwnerId: string | null;
  /** Id of the account already pinned to this provider identity, if any. */
  identityOwnerId: string | null;
}

/**
 * An unverified address never links. The address and the identity must both be
 * free (or already ours). An account keeps one identity: replacing it means
 * unlinking first. An address an admin already set must match the provider's,
 * otherwise the wrong Google account was probably picked.
 */
export function decideLink(i: LinkInput): LinkDecision {
  if (!i.emailVerified || !i.sub || !i.email) {
    return { action: "deny", reason: "unverified_email" };
  }
  if (i.emailOwnerId && i.emailOwnerId !== i.self.id) {
    return { action: "deny", reason: "email_taken" };
  }
  if (i.identityOwnerId && i.identityOwnerId !== i.self.id) {
    return { action: "deny", reason: "identity_taken" };
  }
  if (i.self.oauth_sub) {
    const same = i.self.oauth_provider === i.provider && i.self.oauth_sub === i.sub;
    return same ? { action: "link", changed: false } : { action: "deny", reason: "already_linked" };
  }
  if (i.self.email && i.self.email.toLowerCase() !== i.email.toLowerCase()) {
    return { action: "deny", reason: "email_mismatch" };
  }
  return { action: "link", changed: true };
}

/** Can the identity be removed without locking the person out? */
export function canUnlink(user: { oauth_sub: string | null; password_set: number }): boolean {
  return !!user.oauth_sub && user.password_set !== 0;
}

export const LINK_ERRORS: Record<string, string> = {
  unverified_email: "That provider has not verified the address, so it cannot be linked.",
  already_linked: "This account is already linked to another identity. Unlink it first.",
  email_mismatch: "The address of that account differs from the one an admin set for you. Pick the matching account or ask an admin.",
  email_taken: "That address already belongs to another Runway account.",
  identity_taken: "That Google/Microsoft account is already linked to another Runway account.",
  no_password: "Set a password first: without one, unlinking would lock you out.",
  session: "Your session changed during sign-in. Try again.",
  state: "The sign-in could not be verified. Try again.",
  exchange: "The provider did not accept the sign-in. Try again.",
};
