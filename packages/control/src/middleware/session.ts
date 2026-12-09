import type { Context, Next } from "hono";
import { readSessionToken } from "./cookies.js";
import { getSessionContext } from "../db/sessions.js";
import { getPolicy } from "../db/twofa-policy.js";
import { isSetupPath, sessionCompliant } from "../auth/twofa-policy.js";
import { countUsers, isAdmin } from "../db/users.js";
import type { User } from "../db/users.js";
import { getApp, isAppOwner } from "../db/apps.js";

export type WebEnv = { Variables: { user: User; viaSso: boolean } };

/** Where a session that does not meet the 2FA rule is sent: pending setup, or the explanation. */
export function twoFaSetupTarget(user: User): string {
  return user.totp_secret && user.totp_enabled !== 1 ? "/account/2fa/verify" : "/account/2fa/required";
}

/**
 * Require an authenticated web session. Redirects:
 *   - to /setup if no users exist yet (first-run)
 *   - to /login if not signed in
 */
export async function requireSession(c: Context<WebEnv>, next: Next) {
  if (countUsers() === 0) {
    return c.redirect("/setup");
  }

  const token = readSessionToken(c);
  if (!token) return c.redirect("/login");

  const ctx = getSessionContext(token);
  if (!ctx) return c.redirect("/login");
  const { user, viaSso } = ctx;

  // The rule is judged on every request, not once at login: switching it on,
  // an admin resetting someone's 2FA or an old session all land here. A
  // session that does not comply can only set 2FA up or sign out.
  if (!sessionCompliant(getPolicy(), user, { viaSso }) && !isSetupPath(c.req.path)) {
    const target = twoFaSetupTarget(user);
    // htmx would swap the page into a fragment; ask it to navigate instead.
    if (c.req.header("hx-request")) {
      c.header("HX-Redirect", target);
      return c.body(null, 200);
    }
    return c.redirect(target);
  }

  c.set("user", user);
  c.set("viaSso", viaSso);
  await next();
}

/**
 * Chain after requireSession: block member accounts from admin-only
 * routes (user management, server settings, audit, health).
 */
export async function requireAdmin(c: Context<WebEnv>, next: Next) {
  const user = c.get("user");
  if (!user || !isAdmin(user)) {
    return c.redirect("/?forbidden=1");
  }
  await next();
}

/**
 * Chain after requireSession on /apps/:id[/*]: allow access only when
 * the user is admin or owns the app (by user id, never by name). Apps
 * without an owner (pre-v0.3 rows, or the owner was deleted) are
 * admin-only.
 */
export async function requireAppAccess(c: Context<WebEnv>, next: Next) {
  const user = c.get("user");
  const id = c.req.param("id");
  if (!user || !id) return c.redirect("/?forbidden=1");
  if (isAdmin(user)) return next();
  const app = getApp(id);
  if (!app || !isAppOwner(user, app)) {
    return c.redirect("/?forbidden=1");
  }
  await next();
}
