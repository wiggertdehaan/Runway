import { Hono } from "hono";
import { setCookie, getCookie } from "hono/cookie";
import {
  GOOGLE,
  MICROSOFT,
  buildAuthUrl,
  exchangeCode,
  decodeIdToken,
  isEmailVerified,
  generateState,
  generateNonce,
  generatePkcePair,
  type OAuthProvider,
} from "../auth/oauth.js";
import { timingSafeEqual } from "node:crypto";
import { getSetting } from "../db/settings.js";
import {
  getUserByEmail,
  createOAuthUser,
  bindOAuthIdentity,
  getUserByOAuthIdentity,
  linkOAuthIdentity,
  unlinkOAuthIdentity,
  type User,
} from "../db/users.js";
import { decideLink, canUnlink, LINK_ERRORS } from "../auth/oauth-link.js";
import { decideOAuthLogin, safeReturnTo } from "../auth/oauth-access.js";
import { isAccessAllowed, consumeInvite } from "../db/oauth-access.js";
import { createSession, getSessionUser, getSessionContext } from "../db/sessions.js";
import { tokenRefusedFor2fa } from "../middleware/twofa-token.js";
import { createPreauthSession } from "../db/preauth.js";
import { getPolicy } from "../db/twofa-policy.js";
import { sessionCompliant, ssoNeedsTotpStep } from "../auth/twofa-policy.js";
import { createSsoTicket, redeemSsoTicket, createSsoSession, getSsoSession } from "../db/sso-sessions.js";
import { getUser } from "../db/users.js";
import { createOAuthFlow, takeOAuthFlow, hashSessionToken, OAuthFlowLimitError } from "../db/oauth-flows.js";
import { getClientIp, isRateLimited, recordFailedAttempt } from "../middleware/rate-limit.js";
import { sourceKey } from "../util/ip-key.js";
import {
  LOGIN_RETURN_COOKIE,
  PREAUTH_COOKIE,
  deleteHostCookie,
  readHostCookie,
  setHostCookie,
  readSessionToken,
  setSessionCookie,
  ssoCookieName,
  ssoCookieOptions,
} from "../middleware/cookies.js";
import { getAppByDomain } from "../db/apps.js";
import { isEmailAllowedForApp } from "../db/app-emails.js";
import { logAudit } from "../db/audit.js";
import {
  decideForwardAuth,
  normalizeHost,
  safeAppPath,
  takeTicket,
  withTicket,
  type ForwardAuthDecision,
} from "../auth/forward-auth.js";

export const oauthRoutes = new Hono();

// The only OAuth cookie: a random id of a server-side flow (state, nonce, PKCE
// verifier, return path, account to link). `__Host-` over HTTPS, so a sibling
// subdomain cannot plant it; see db/oauth-flows.ts.
export const FLOW_COOKIE = "runway_oauth";
/** Starts of a sign-in per source and window. */
export const OAUTH_START_MAX = 20;
export const OAUTH_START_WINDOW_MS = 60 * 1000;

function dashboardOrigin(): string {
  const domain = process.env.DASHBOARD_DOMAIN;
  return domain ? `https://${domain}` : "http://localhost:3000";
}

/**
 * Where a browser may be sent after a sign-in: a RELATIVE path on the dashboard, nothing else. An app
 * host is reached through the ticket flow (/sso/start, itself a relative path), never by a link that
 * says "after login go to https://...": app hosts and custom domains are chosen by people who can
 * deploy, so "one of our hosts" is not a trustworthy destination (a look-alike page on a custom domain
 * right after a real Google sign-in).
 */
export function safeReturn(raw: string | undefined | null): string {
  return safeReturnTo(raw, () => false);
}

function getProviderConfig(
  provider: OAuthProvider
): { clientId: string; clientSecret: string } | null {
  const prefix = provider.name === "google" ? "oauth_google" : "oauth_microsoft";
  const clientId = getSetting(`${prefix}_client_id` as any);
  const clientSecret = getSetting(`${prefix}_client_secret` as any);
  if (!clientId || !clientSecret) return null;
  return { clientId, clientSecret };
}

function callbackUrl(provider: OAuthProvider): string {
  return `${dashboardOrigin()}/auth/${provider.name}/callback`;
}

// ── OAuth start ─────────────────────────────────────────

function beginAuth(c: any, provider: OAuthProvider, returnTo: string, link?: { userId: string; sessionToken: string }) {
  const config = getProviderConfig(provider);
  if (!config) {
    return c.text(`${provider.name} OAuth is not configured`, 500);
  }

  const state = generateState();
  const nonce = generateNonce();
  const pkce = generatePkcePair();

  let flowId: string;
  try {
    flowId = createOAuthFlow({
    provider: provider.name,
    state,
    nonce,
    verifier: pkce.verifier,
    returnTo,
    // The account to link comes from the session that pressed "Link", never
    // from anything the browser sends back later.
    linkUserId: link?.userId ?? null,
    sessionToken: link?.sessionToken ?? null,
    });
  } catch (err) {
    if (err instanceof OAuthFlowLimitError) return c.text("Too many sign-ins are in progress. Try again in a few minutes.", 503, { "Retry-After": "300" });
    throw err;
  }
  setHostCookie(c, FLOW_COOKIE, flowId, 300);

  const url = buildAuthUrl(provider, config.clientId, callbackUrl(provider), {
    state,
    nonce,
    codeChallenge: pkce.challenge,
  });
  return c.redirect(url);
}

function startHandler(provider: OAuthProvider) {
  // S17: only a relative path or one of our own hosts survives.
  return (c: any) => {
    // Every start writes a row and costs a redirect to the provider, and needs no sign-in: limit it per source
    // (an IPv6 range counts as one source), like the login form.
    const key = `oauth:${sourceKey(getClientIp(c))}`;
    if (isRateLimited(key, OAUTH_START_MAX, OAUTH_START_WINDOW_MS)) {
      return c.text("Too many sign-in attempts. Try again in a minute.", 429, { "Retry-After": "60" });
    }
    recordFailedAttempt(key, OAUTH_START_WINDOW_MS);
    return beginAuth(c, provider, safeReturn(c.req.query("return_to")));
  };
}

/**
 * Constant-time cookie comparison. Random 192-bit values make naive
 * string compare safe in practice, but tests and future code may run
 * this against shorter tokens where timing leaks would matter.
 */
function safeCookieEquals(a: string | undefined, b: string | undefined): boolean {
  if (!a || !b) return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

oauthRoutes.get("/auth/google", startHandler(GOOGLE));
oauthRoutes.get("/auth/microsoft", startHandler(MICROSOFT));

// ── OAuth callback ──────────────────────────────────────

function callbackHandler(provider: OAuthProvider) {
  return async (c: any) => {
    const config = getProviderConfig(provider);
    if (!config) {
      return c.text(`${provider.name} OAuth is not configured`, 500);
    }

    // Take the flow (single use) and clear its cookie up front: neither may
    // outlive this callback, even on an error path.
    const stateParam = c.req.query("state");
    const flow = takeOAuthFlow(readHostCookie(c, FLOW_COOKIE));
    deleteHostCookie(c, FLOW_COOKIE);

    // Linking comes from the signed-in Account page and ends back there. It
    // is decided by what the server stored when the flow started.
    const linking = !!flow?.linkUserId;
    const fail = (code: string, linkCode: string) =>
      c.redirect(linking ? `/account?link_error=${linkCode}` : `/login?error=${code}`);

    if (!flow || flow.provider !== provider.name) {
      return fail("oauth_state", "state");
    }
    if (!stateParam || !safeCookieEquals(stateParam, flow.state)) {
      return fail("oauth_state", "state");
    }

    const code = c.req.query("code");
    if (!code) {
      return fail("oauth_no_code", "exchange");
    }

    let email: string;
    let sub: string;
    let verified: boolean;
    try {
      const tokens = await exchangeCode(
        provider,
        config.clientId,
        config.clientSecret,
        code,
        callbackUrl(provider),
        flow.verifier
      );
      const claims = decodeIdToken(tokens.id_token);
      if (!claims.nonce || !safeCookieEquals(claims.nonce, flow.nonce)) {
        return fail("oauth_nonce", "state");
      }
      if (!claims.email) {
        return fail("oauth_no_email", "unverified_email");
      }
      email = claims.email.toLowerCase();
      sub = claims.sub;
      verified = isEmailVerified(provider.name, claims);
    } catch (err: any) {
      console.error(`OAuth callback error (${provider.name}):`, err?.message);
      return fail("oauth_exchange", "exchange");
    }

    if (linking) {
      const token = readSessionToken(c);
      const self = token ? getSessionUser(token) : undefined;
      // The flow must finish in the very session that started it: same
      // account AND same session token (not merely the same user).
      if (
        !self ||
        self.id !== flow.linkUserId ||
        !token ||
        !flow.sessionHash ||
        !safeCookieEquals(hashSessionToken(token), flow.sessionHash)
      ) {
        return c.redirect("/account?link_error=session");
      }
      const decision = decideLink({
        provider: provider.name,
        sub,
        emailVerified: verified,
        email,
        self,
        emailOwnerId: getUserByEmail(email)?.id ?? null,
        identityOwnerId: getUserByOAuthIdentity(provider.name, sub)?.id ?? null,
      });
      if (decision.action === "deny") {
        logAudit(self.id, self.username, "oauth_link_denied", {
          detail: `provider=${provider.name} reason=${decision.reason}`,
        });
        return c.redirect(`/account?link_error=${decision.reason}`);
      }
      if (decision.changed) {
        linkOAuthIdentity(self.id, email, provider.name, sub);
        logAudit(self.id, self.username, "oauth_linked", { detail: `provider=${provider.name}` });
      }
      return c.redirect("/account?linked=1");
    }

    // S01: an unverified address never signs in or links, and a stranger
    // only gets an account when an admin allowed their address or domain
    // (or invited them). Every refusal looks the same to the visitor; the
    // reason goes to the audit log for the admin.
    const existing = getUserByEmail(email);
    const decision = decideOAuthLogin({
      provider: provider.name,
      sub,
      emailVerified: verified,
      existing: existing
        ? { oauth_provider: existing.oauth_provider, oauth_sub: existing.oauth_sub }
        : null,
      allowed: !existing && verified ? isAccessAllowed(email) : false,
    });
    if (decision.action === "deny") {
      logAudit("unknown", email, "oauth_denied", {
        detail: `provider=${provider.name} reason=${decision.reason}`,
      });
      return c.redirect("/login?error=oauth_denied");
    }

    let user: User;
    if (decision.action === "provision") {
      try {
        user = await createOAuthUser(email, provider.name, sub);
        consumeInvite(email);
        logAudit(user.id, user.username, "user_created_oauth", { detail: `provider=${provider.name}` });
      } catch (err: any) {
        // Race condition: another request created the user
        const raced = getUserByEmail(email);
        if (!raced) throw err;
        user = raced;
      }
    } else {
      user = existing!;
      if (decision.bindIdentity) bindOAuthIdentity(user.id, provider.name, sub);
    }

    // Validate again, cheap and keeps the rule in one place.
    const returnTo = safeReturn(flow.returnTo);

    // "SSO counts as 2FA" is off and the rule covers this person: SSO is only
    // the first step, the authenticator code follows on the usual 2FA screen.
    if (ssoNeedsTotpStep(getPolicy(), user)) {
      const preauth = createPreauthSession(user.id);
      setHostCookie(c, PREAUTH_COOKIE, preauth.token, 5 * 60);
      // /login/2fa reads the path from its own cookie, which only holds
      // dashboard-relative paths.
      if (returnTo.startsWith("/")) setHostCookie(c, LOGIN_RETURN_COOKIE, returnTo, 5 * 60);
      logAudit(user.id, user.username, "login_oauth_pending_2fa", { detail: `provider=${provider.name}` });
      return c.redirect("/login/2fa");
    }

    // Create session
    const session = createSession(user.id, { viaSso: true });
    setSessionCookie(c, session.token);

    logAudit(user.id, user.username, "login_oauth", { detail: `provider=${provider.name}` });

    return c.redirect(returnTo);
  };
}

oauthRoutes.get("/auth/google/callback", callbackHandler(GOOGLE));
oauthRoutes.get("/auth/microsoft/callback", callbackHandler(MICROSOFT));

// ── Link / unlink (signed-in) ───────────────────────────
//
// The provider's verified address becomes the account's address; there is no
// free-text email field for members, so nobody can claim an address that is
// not theirs. POSTs are CSRF-checked by the global middleware.

function signedInUser(c: any): User | undefined {
  const token = readSessionToken(c);
  return token ? getSessionUser(token) : undefined;
}

function providerByName(name: string): OAuthProvider | null {
  return name === "google" ? GOOGLE : name === "microsoft" ? MICROSOFT : null;
}

oauthRoutes.post("/account/link/:provider", (c) => {
  const user = signedInUser(c);
  if (!user) return c.redirect("/login");
  const provider = providerByName(c.req.param("provider"));
  if (!provider) return c.redirect("/account");
  if (user.oauth_sub) return c.redirect("/account?link_error=already_linked");
  if (!getProviderConfig(provider)) return c.redirect("/account?link_error=exchange");
  const sessionToken = readSessionToken(c);
  if (!sessionToken) return c.redirect("/login");
  return beginAuth(c, provider, "/account", { userId: user.id, sessionToken });
});

oauthRoutes.post("/account/unlink", (c) => {
  const user = signedInUser(c);
  if (!user) return c.redirect("/login");
  if (!canUnlink(user)) return c.redirect("/account?link_error=no_password");
  const provider = user.oauth_provider ?? "unknown";
  unlinkOAuthIdentity(user.id);
  logAudit(user.id, user.username, "oauth_unlinked", { detail: `provider=${provider}` });
  return c.redirect("/account?unlinked=1");
});

// ── Forward-auth verify ─────────────────────────────────
//
// S02: an app host has its own sign-in, separate from the dashboard session.
//   1. No app cookie: send the visitor to the dashboard (/sso/start), where
//      the host-only dashboard cookie proves who they are.
//   2. The dashboard hands back a one-time ticket in the URL of THIS host.
//   3. Here the ticket is swapped for a cookie that only this host's
//      forward-auth accepts, and the URL is cleaned.
// The dashboard cookie is never sent to an app, and the app cookie is no use
// on the dashboard.

oauthRoutes.get("/auth/verify", (c) => {
  const forwardedHost = c.req.header("x-forwarded-host");
  const forwardedUri = c.req.header("x-forwarded-uri") ?? "/";
  const forwardedProto = c.req.header("x-forwarded-proto") ?? "https";
  const secure = forwardedProto.split(",")[0]?.trim() === "https";
  const host = normalizeHost(forwardedHost);
  const { uri: cleanUri, ticket } = takeTicket(safeAppPath(forwardedUri));

  // Fail closed: any error while deciding (database, parsing) is a "no".
  let decision: ForwardAuthDecision;
  try {
    const app = host ? getAppByDomain(host) : undefined;

    if (ticket !== null && app && app.sso_enabled) {
      const grant = redeemSsoTicket(ticket, host);
      const user = grant && grant.appId === app.id ? getUser(grant.userId) : undefined;
      if (!grant || !user || !user.email || !isEmailAllowedForApp(app.id, user.email)) {
        // Used, expired, for another host, or no longer allowed. No bounce
        // back to the dashboard: with cookies blocked that would loop.
        return c.text(
          "This sign-in link has expired or was already used. Open the app again to sign in.",
          403
        );
      }
      const token = createSsoSession({
        host,
        appId: app.id,
        userId: user.id,
        parentToken: grant.parentToken,
      });
      setCookie(c, ssoCookieName(secure), token, ssoCookieOptions(secure));
      logAudit(user.id, user.username, "sso_login", { detail: `app=${app.id} host=${host}` });
      return c.redirect(`${forwardedProto.split(",")[0]?.trim() || "https"}://${host}${cleanUri}`, 302);
    }

    const raw = getCookie(c, ssoCookieName(secure));
    const grant = raw && app ? getSsoSession(raw, host) : undefined;
    const user = grant && app && grant.appId === app.id ? getUser(grant.userId) : undefined;
    decision = decideForwardAuth({
      host,
      app,
      // An app sign-in of someone the 2FA rule now refuses is treated as signed out.
      hasSession: !!user && !tokenRefusedFor2fa(user.id),
      user,
      emailAllowed: isEmailAllowedForApp,
    });
  } catch (err) {
    console.error("forward-auth failed, denying:", err);
    return c.text("Forbidden", 403);
  }

  if (decision.action === "deny") return c.text(decision.message, decision.status);
  if (decision.action === "login") {
    return c.redirect(ssoStartUrl(host, cleanUri), 302);
  }
  c.header("X-Forwarded-User", decision.user);
  return c.text("OK", 200);
});

function ssoStartUrl(host: string, uri: string): string {
  return `${dashboardOrigin()}${ssoStartPath(host, uri)}`;
}

function ssoStartPath(host: string, uri: string): string {
  return `/sso/start?host=${encodeURIComponent(host)}&uri=${encodeURIComponent(uri)}`;
}

/**
 * Dashboard side of the handshake. Needs the host-only dashboard session; the
 * target must be a known SSO app host (its Runway address or its custom
 * domain), which is what keeps this from being an open redirect.
 */
oauthRoutes.get("/sso/start", (c) => {
  const host = normalizeHost(c.req.query("host"));
  const uri = safeAppPath(c.req.query("uri"));
  const app = host ? getAppByDomain(host) : undefined;
  if (!app || !app.sso_enabled) return c.text("Forbidden", 403);

  const token = readSessionToken(c);
  const ctx = token ? getSessionContext(token) : undefined;
  const user = ctx?.user;
  if (!token || !user) {
    return c.redirect(`/login?return_to=${encodeURIComponent(ssoStartPath(host, uri))}`, 302);
  }
  if (!sessionCompliant(getPolicy(), user, { viaSso: ctx!.viaSso })) {
    // Same screen as the dashboard: set 2FA up first.
    return c.redirect("/account/2fa/required", 302);
  }
  if (!user.email || !isEmailAllowedForApp(app.id, user.email)) {
    return c.text("Forbidden: your email is not in the allowlist for this app", 403);
  }

  const ticket = createSsoTicket({ host, appId: app.id, userId: user.id, dashboardToken: token });
  const scheme = dashboardOrigin().startsWith("https") ? "https" : "http";
  return c.redirect(`${scheme}://${host}${withTicket(uri, ticket)}`, 302);
});
