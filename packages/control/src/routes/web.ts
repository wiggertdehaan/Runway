import { readFileSync } from "node:fs";
import { checkGatewayPorts, portsClosedWarning } from "../cloudflare/peer.js";
import { checkAppAccessDomains } from "../cloudflare/access-domains.js";
import { dashboardAuditEntry } from "../util/dashboard-audit.js";
import { USERNAME_HINT, isValidUsername } from "../util/username.js";
import { SERVICE_TOKEN_NAME } from "../cloudflare/api.js";
import { routesChanged } from "../cloudflare/trigger.js";
import { renderOldNamesCard, renderOldNamesOverview } from "../ui/old-names.js";
import { addOldDashboardName, listOldDashboardNames, listOldNames, listOldNamesForApp, removeOldDashboardName } from "../db/old-names.js";
import { OLD_DASHBOARD_MESSAGES, OLD_NAME_MESSAGES, canServeOldNames, currentCf, primaryHost, validateOldDashboardName } from "../util/old-names.js";
import { MOVE_PROBLEM_TEXT, applyBaseMove, planBaseMove } from "../deploy/base-migration.js";
import { computeOldNamePlan, servedOldNamesFor } from "../deploy/old-names-plan.js";
import { deleteOldName, saveOldName } from "../deploy/old-names-actions.js";
import { syncOldNames } from "../deploy/old-names-sync.js";
import { Hono } from "hono";
import { html, raw } from "hono/html";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { Context, Next } from "hono";
import { HTMX_INTEGRITY, HTMX_PATH } from "./assets.js";
import { APP_CSS } from "../ui/styles.js";
import { CLIENT_JS, PREPAINT_JS } from "../ui/client.js";
import { appStatus, countStates, type AppStatus } from "../ui/status.js";
import { homeChips, needsAttention, renderChips } from "../ui/home.js";
import { navCount, renderSecurityPage, type SecurityApp } from "../ui/security-page.js";
import { PALETTE_CSS, PALETTE_JS, buildPaletteItems, paletteButtons, renderPalette } from "../ui/palette.js";
import {
  deployReason,
  mayRebuild,
  mayRescan,
  rescanBlockedReason,
  rebuildBlockedReason,
  rebuildLine,
  renderKevBlock,
  renderRebuildLine,
} from "../ui/app-page.js";
import { renderMaintenance } from "../ui/maintenance.js";
import { renderHardening } from "../ui/hardening.js";
import { renderOwnerCard } from "../ui/owner.js";
import { clearSetupToken, currentSetupToken, setupTokenMatches } from "../auth/setup-token.js";
import { parseHardeningMode } from "../deploy/hardening.js";
import { renderEarlierRun, renderRunResult, runHeading } from "../ui/rebuild-result.js";

const APP_VERSION = (() => {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
    return pkg.version ?? "dev";
  } catch {
    return "dev";
  }
})();
import { getAppByDomain, listApps, createApp, deleteApp, deletedAppsVisibleTo, getApp, ownerUsernameOf, setAppOwner, type App } from "../db/apps.js";
import { getEnvVars, setEnvVars, deleteEnvVar } from "../db/env.js";
import { checkEnvLimits } from "../util/env-limits.js";
import { getVolumes, setVolumes, deleteVolume } from "../db/volumes.js";
import {
  createDevToken,
  deleteDevToken,
  listDevTokens,
} from "../db/dev-tokens.js";
import { getAppSkillIds, setAppSkillIds } from "../db/app-skills.js";
import {
  deleteCustomSkill,
  deleteSkillFiles,
  getSkill,
  listAllSkills,
  listEnabledSkills,
  putSkillFile,
  setSkillEnabled,
  upsertSkill,
} from "../db/skills.js";
import {
  bundleSha256,
  fetchSkillBundle,
  isTrustedSource,
  listTrustedOrgs,
  mimeForPath,
  parseSkillSource,
  sourceUrl,
} from "../skills/registry.js";
import * as yaml from "js-yaml";
import { getAppStats, getAppStatsBulk, type AppStats } from "../deploy/stats.js";
import { formatActivity, formatBytes, formatRelative, type ActivityTone } from "../util/format.js";
import { getBucketsBulk } from "../db/activity.js";

const SPARKLINE_HOURS = 7 * 24;
import {
  authenticate,
  clearTotp,
  commitTotp,
  countUsers,
  createUser,
  deleteUser,
  getUser,
  getUserByUsername,
  getUserByEmail,
  isAdmin,
  isTotpEnabled,
  listUsers,
  setPassword,
  setUserEmail,
  setTotpPending,
  setUserRole,
  countAdmins,
  type Role,
  type User,
  ROLES,
} from "../db/users.js";
import { safeReturn } from "./oauth.js";
import { safeReturnTo } from "../auth/oauth-access.js";
import { parseAccessEntry } from "../auth/oauth-access.js";
import { canUnlink, LINK_ERRORS } from "../auth/oauth-link.js";
import { addAccess, listAccess, removeAccess } from "../db/oauth-access.js";
import { createSession, deleteAllUserSessions, deleteSession, getSessionContext } from "../db/sessions.js";
import {
  createPreauthSession,
  deletePreauthSession,
  getPreauthUserId,
  recordPreauthFailure,
} from "../db/preauth.js";
import { generateTotpSecret, totpUri } from "../auth/totp.js";
import { verifyAndConsumeTotp } from "../db/totp-history.js";
import {
  MAX_FAILURES_PER_PREAUTH,
  SEVERE_AT,
  beginAttempt,
  lockRemainingSeconds,
  lockedUsers,
  recordSuccess as recordTwoFactorSuccess,
  unlock as unlockTwoFactor,
  waitText,
} from "../auth/twofa-limit.js";
import { verifyPassword } from "../auth/password.js";
import { beginLoginAttempt, loginSucceeded } from "../auth/login-limit.js";
import { sourceKey } from "../util/ip-key.js";
import {
  consumeBackupCode,
  deleteBackupCodes,
  generateBackupCodes,
  getBackupCodeStatus,
  storeBackupCodes,
} from "../auth/backup-codes.js";
import { toDataURL as qrDataUrl } from "qrcode";
import {
  getSetting,
  setSetting,
  deleteSetting,
  normalizeBaseDomain,
  slugify,
  getMaxUploadMb,
  clampUploadMb,
  MAX_UPLOAD_MB_CEILING,
  getKeepImageVersions,
  clampKeepImageVersions,
  KEEP_IMAGE_VERSIONS_FLOOR,
  KEEP_IMAGE_VERSIONS_CEILING,
} from "../db/settings.js";
import { runCachePrune } from "../deploy/cache-pruner.js";
import { peopleError, peopleSummary, renderPersonCard, type PersonRow } from "../ui/people.js";
import { renderEmptyState } from "../ui/empty-state.js";
import {
  RebuildBusyError,
  activeRebuildRun,
  activeRebuildRunId,
  previewRebuildSelection,
  rebuildableApps,
  startRebuildRun,
} from "../deploy/rebuild.js";
import { renderRebuildActions } from "../ui/rebuild-actions.js";
import {
  SCHEDULE_TZ,
  normalizeTime,
  readSchedule,
  saveSchedule,
} from "../deploy/rebuild-scheduler.js";
import {
  getRebuildRun,
  listRebuildRuns,
  type RebuildAppResult,
  type RebuildRun,
} from "../db/rebuild-runs.js";
import {
  requireAdmin,
  requireAppAccess,
  requireSession,
  twoFaSetupTarget,
  type WebEnv,
} from "../middleware/session.js";
import { getPolicy } from "../db/twofa-policy.js";
import {
  REQUIRE_MODES,
  adminMaySave,
  hasTotp,
  methodOf,
  parseMode,
  ruleApplies,
  sessionCompliant,
  tokenCompliant,
  type Policy,
} from "../auth/twofa-policy.js";
import {
  LOGIN_RETURN_COOKIE,
  PREAUTH_COOKIE,
  deleteHostCookie,
  readHostCookie,
  setHostCookie,
  clearSessionCookie,
  expireLegacySessionCookie,
  readSessionToken,
  setSessionCookie,
} from "../middleware/cookies.js";
import { logAudit, getRecentAuditEntries, apiAuditRetentionDays } from "../db/audit.js";
import { parseAuditFilter, renderAuditFilters, renderAuditRows } from "../ui/audit.js";
import { appVisibleTo, appsVisibleTo, isAppOwner, previousKeyActive, revokePreviousKey, rotateAppKey, updateApp } from "../db/apps.js";
import { forgetKey, peekKey, rememberKey } from "../util/key-reveal.js";
import {
  createUserToken,
  getUserTokenById,
  listAllUserTokens,
  listUserTokens,
  revokeUserToken,
  TokenLimitError,
} from "../db/user-tokens.js";
import { deleteDevTokenAsAdmin, listAllDevTokens } from "../db/dev-tokens.js";
import { grantableScopes, isScope, USER_TOKEN_DEFAULT_DAYS, USER_TOKEN_MAX_DAYS } from "../util/token-scopes.js";
import { legacyExpiryNotice, renderNewTokenForm, renderTokenTable } from "../ui/token-lists.js";
import { getLatestDeployWithScan, getLatestDeploys, parseBaseImages, recentDeploys } from "../db/deploys.js";
import { agoText } from "../host/readings.js";
import { describeBaseImage, lineOf, parseImageRef } from "../deploy/base-images.js";
import {
  addNotice,
  deleteExemption,
  getActiveExemption,
  getExemption,
  getQuarantine,
  listNotices,
  listQuarantine,
  setExemption,
} from "../db/quarantine.js";
import { deadlineOf, evaluateAppQuarantine } from "../deploy/quarantine.js";
import { getKevList, kevCacheInfo } from "../deploy/kev.js";
import { notifyAdminWebhook } from "../util/webhook.js";
import { clampQuarantineTermDays, getQuarantineTermDays } from "../db/settings.js";
import { getLatestPeriodicScan, listPeriodicScanAppIds } from "../db/periodic-scans.js";
import {
  renderKevStatus,
  renderSecurityAttention,
  type AtRiskApp,
} from "./security-view.js";
import { rescanApp } from "../deploy/periodic-scanner.js";
import { activeRescan, endRescan, tryBeginRescan } from "../deploy/rescan-guard.js";
import { THRESHOLDS, isValidThreshold, effectiveThreshold, type Threshold, type ScanResult, type Finding } from "../deploy/scan.js";
import { appBasicAuth, buildHtpasswd, writeAppRoute } from "../deploy/gateway.js";
import { getAppAllowedEmails, addAppAllowedEmail, removeAppAllowedEmail } from "../db/app-emails.js";
import { appContainerName, destroyApp, rollbackApp } from "../deploy/index.js";
import {
  latestSource,
  sourceForDeploy,
  hasSourceForDeploy,
  SOURCE_RETENTION,
} from "../deploy/source.js";
import { readFile } from "node:fs/promises";
import { runHealthChecks, cachedHealth } from "../overview/health.js";
import { buildOverview, parsePeriod, parseTime as parseOverviewTime, type OverviewApp } from "../overview/build.js";
import { gatherDbInputs, gatherHostInput } from "../overview/gather.js";
import { renderOverview } from "../ui/overview.js";
import {
  checkName,
  faviconVersion,
  getInstanceIdentity,
  normalizeHex,
  pageTitle,
} from "../instance/identity.js";
import { identityErrorFromQuery, renderInstanceCard, renderMark } from "../ui/instance-card.js";
import { cfErrorFromQuery, renderCloudflareCard } from "../ui/cloudflare-card.js";
import { DOMAIN_ERRORS, renderDomainsPage } from "../ui/domains.js";
import { baseDomainZone } from "../cloudflare/domains.js";
import { renderAppAccessCard, renderPublicPathsSection } from "../ui/app-access.js";
import { checkIpRanges, checkPublicPaths, publicPathsAuditDetail } from "../cloudflare/public-paths.js";
import { renderLearnBanner, renderLearningSection } from "../ui/public-learn.js";
import { checkLearnHours, checkMinRequests, checkMode } from "../cloudflare/public-learn.js";
import { addRefusedAddress, bannerItems, dismissProposal, learningView, lockProposal, startLearning, stopLearning, analyticsRight } from "../cloudflare/public-learn-run.js";
import { parseEmailDomains } from "../cloudflare/config.js";
import { addCfDomain, getCfDomain, listCfDomains, parseRoles, removeCfDomain, setCfDomainRoles } from "../cloudflare/domains.js";
import { desiredHosts, syncDns } from "../cloudflare/dns.js";
import { DEEP_HOST_MESSAGE, baseDomainLacksCertificate, hostsWithoutCertificate } from "../cloudflare/ssl.js";
import { addDeepAck, getDeepAck } from "../cloudflare/ssl-ack.js";
import { getCloudflaredDocker, removeCloudflared, CLOUDFLARED_CONTAINER } from "../cloudflare/cloudflared.js";
import { reconcileInstance } from "../cloudflare/reconcile.js";
import { ensureTunnel, getTunnelId, tunnelNameFor } from "../cloudflare/tunnel.js";
import { cloudflareApiFor, cloudflareApiForInstance, getCfConfig, isCfEnabled, saveCfSettings } from "../cloudflare/config.js";
import { requestHost } from "../middleware/internal-routes.js";
import { csrfField, injectCsrfFields } from "../middleware/csrf.js";
import { cleanDescription } from "../util/description.js";
import { checkBasicAuthPassword } from "../util/basic-auth.js";
import {
  confirmationName,
  failureStatus,
  purgeApp,
  restartApp,
  restoreFromTrash,
  startApp,
  stopApp,
  trashApp,
  type LifecycleResult,
} from "../deploy/lifecycle.js";
import {
  renderAppActions,
  renderDeleteDialog,
  renderDeleteMenuItem,
  renderLifecycleMenuItems,
  renderLifecycleNote,
  renderStoppedBanner,
  renderTrashRow,
} from "../ui/lifecycle.js";
import { renderDescriptionBlock, renderDescriptionLine } from "../ui/description.js";
import { checkWildcardDns } from "../util/dns-check.js";
import { validateCustomDomain } from "../util/domain.js";
import { assertSafeOutboundUrl } from "../util/ssrf-guard.js";
import {
  clearAttempts,
  getClientIp,
  isRateLimited,
  recordFailedAttempt,
  remainingLockoutSeconds,
} from "../middleware/rate-limit.js";

export const webRoutes = new Hono<WebEnv>();

/**
 * Did this request reach us over HTTPS? Checks the URL scheme and
 * respects X-Forwarded-Proto from Traefik, which terminates TLS.
 * Used to decide whether to set the Secure flag on session cookies —
 * we want it in production but not in local dev where the dashboard
 * runs on http://localhost:3000.
 */
function isSecureRequest(c: Context): boolean {
  const forwarded = c.req.header("x-forwarded-proto");
  if (forwarded) return forwarded.split(",")[0]?.trim() === "https";
  return new URL(c.req.url).protocol === "https:";
}

// PREAUTH_COOKIE and LOGIN_RETURN_COOKIE live in middleware/cookies.ts: the
// Google/Microsoft callback sets them too when a TOTP step follows SSO.

/**
 * Where the browser goes after a sign-in FORM was submitted. `form-action` in the CSP also covers
 * the redirects that follow a submission, and a person who came from an SSO app lands on /sso/start,
 * which redirects to the app's own host. So that chain must not start at the form: for that one
 * path the answer is a small page that sends the browser on (a navigation of its own), everything
 * else is an ordinary redirect.
 */
function redirectAfterLogin(c: Context, path: string) {
  if (!path.startsWith("/sso/start")) return c.redirect(path);
  const target = escapeHtml(path);
  return c.html(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="refresh" content="0;url=${target}"><title>Signing in</title></head><body><p>Signing you in&hellip; <a href="${target}">Continue</a></p></body></html>`
  );
}

function takeLoginReturn(c: Context): string {
  const raw = readHostCookie(c, LOGIN_RETURN_COOKIE);
  if (raw !== undefined) deleteHostCookie(c, LOGIN_RETURN_COOKIE);
  return safeReturnTo(raw, () => false);
}

// ── Helpers ──────────────────────────────────────────────
function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function layout(
  title: string,
  body: string,
  opts?: { username?: string; userId?: string; csrf?: string; isAdmin?: boolean }
) {
  const username = opts?.username;
  const userId = opts?.userId;
  const csrf = opts?.csrf;
  const admin = opts?.isAdmin ?? false;
  if (csrf) {
    // Same regex as injectCsrfFields(); kept inline because layout
    // already has the rendered csrf string and doesn't need a Context.
    body = body.replace(
      /(<form\s[^>]*method="POST"[^>]*>)/gi,
      `$1${csrf}`
    );
  }
  const icon = (d: string) =>
    `<svg class="ic" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const link = (href: string, label: string, d: string) =>
    `<a class="nav-link" href="${href}" title="${label}">${icon(d)}<span class="lb">${label}</span></a>`;
  const adminLinks = admin
    ? [
        link("/rebuild", "Rebuild", '<path d="M3 12a9 9 0 0 1 15.5-6.2L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-15.5 6.2L3 16"/><path d="M3 21v-5h5"/>'),
        link("/audit", "Audit", '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>'),
        link("/health", "Health", '<path d="M3 12h4l3-8 4 16 3-8h4"/>'),
        link("/users", "Users", '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.5-3.5 3.2-5.5 6.5-5.5s6 2 6.5 5.5"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.8c2 .6 3.3 2.4 3.5 5.2"/>'),
        link("/skills", "Skills", '<path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z"/>'),
        ...(isCfEnabled() ? [link("/domains", "Domains", '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>')] : []),
        link("/settings", "Settings", '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>'),
      ].join("")
    : "";
  // One read of the apps this viewer may see feeds the sidebar counter and the palette.
  const visibleApps = username && userId ? appsVisibleTo(userId, admin) : [];
  const secCount = username ? navCount(collectAtRisk(visibleApps).size) : "";
  const palBtn = paletteButtons();
  const paletteHtml = username ? renderPalette(buildPaletteItems({ admin, apps: visibleApps })) : "";
  const securityLink = `<a class="nav-link" href="/security" title="Security${secCount ? ` (${secCount} need attention)` : ""}">${icon('<path d="M12 3 4 6v6c0 4.5 3.2 8 8 9 4.8-1 8-4.5 8-9V6z"/><path d="m9 12 2 2 4-4"/>')}<span class="lb">Security</span>${secCount ? `<span class="nav-count" aria-label="${escapeHtml(secCount)} need attention">${escapeHtml(secCount)}</span>` : ""}</a>`;
  // Sidebar tips: one clear main button, the number of apps behind "Apps", and
  // the last deploys with relative times.
  const appCount = visibleApps.length > 0 ? `<span class="nav-count neutral" aria-label="${visibleApps.length} apps">${visibleApps.length}</span>` : "";
  const newAppBtn = username
    ? `<form method="POST" action="/apps" class="side-new">${csrf ?? ""}<button type="submit" class="side-primary" title="New app">${icon('<path d="M12 5v14M5 12h14"/>')}<span class="lb">New app</span></button></form>`
    : "";
  const recent = username
    ? recentDeploys(visibleApps.map((a) => a.id)).map((r) => {
        const a = visibleApps.find((x) => x.id === r.app_id);
        const when = agoText(Date.now() - Date.parse(`${r.at.replace(" ", "T")}Z`));
        return a ? `<a href="/apps/${encodeURIComponent(a.id)}" title="Deployed ${escapeHtml(when)}"><span class="nm">${escapeHtml(a.name ?? a.id)}</span><span class="when">${escapeHtml(when)}</span></a>` : "";
      }).join("")
    : "";
  const recentHtml = recent ? `<div class="side-recent"><h2>Recent</h2>${recent}</div>` : "";
  const themeBtn = (cls: string) =>
    `<button type="button" class="${cls}" data-act="theme" aria-pressed="false" title="Toggle light/dark theme">
       <span class="theme-ic-light">${icon('<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>')}</span>
       <span class="theme-ic-dark">${icon('<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>')}</span>
       <span class="lb">Theme</span>
     </button>`;
  const inst = getInstanceIdentity();
  const mark = renderMark(inst.color);
  const instName = inst.name ? `<small class="inst-name">${escapeHtml(inst.name)}</small>` : "";
  const brandTitle = escapeHtml(inst.name ? `Runway ${inst.name}` : "Runway");
  const shell = username
    ? `<div class="shell">
         <aside class="side" aria-label="Sidebar"${inst.color ? ` data-inst style="--inst:${escapeHtml(inst.color)}"` : ""}>
           <div class="side-head">
             <a class="brand" href="/" title="${brandTitle}">${mark}<span class="lb">Runway${instName}</span></a>
             ${palBtn.top}
             <button type="button" class="menu-btn" id="menubtn" aria-label="Menu" aria-expanded="false" aria-controls="side-body">${icon('<path d="M4 7h16M4 12h16M4 17h16"/>')}</button>
           </div>
           <div class="side-body" id="side-body">
             ${newAppBtn}
             ${palBtn.side}
             <nav class="side-nav" aria-label="Main">
               ${link("/overview", "Overview", '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.5 5h13l3.5 7v6a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-6z"/>')}
               ${link("/", "Apps", '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>').replace("</a>", `${appCount}</a>`)}
               ${securityLink}
               ${adminLinks}
             </nav>
             ${recentHtml}
             <div class="side-foot">
               <div class="side-meta">v${escapeHtml(APP_VERSION)} &middot; <a href="https://github.com/wiggertdehaan/Runway" target="_blank" rel="noopener noreferrer" title="Documentation">Docs</a></div>
               ${themeBtn("side-btn")}
               <button type="button" class="side-btn collapse-btn" data-act="collapse" aria-expanded="true" title="Collapse sidebar">${icon('<path class="collapse-ic" d="m15 6-6 6 6 6"/>')}<span class="lb">Collapse</span></button>
               <a class="side-user" href="/account" title="Account"><span class="av" aria-hidden="true">${escapeHtml(username.slice(0, 1).toUpperCase())}</span><span class="lb">${escapeHtml(username)}</span></a>
               <form method="POST" action="/logout">
                 ${csrf ?? ""}
                 <button type="submit" class="side-btn" title="Log out">${icon('<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>')}<span class="lb">Logout</span></button>
               </form>
             </div>
           </div>
         </aside>
         <main class="main" id="main"><div class="page">${body}</div></main>
       </div>`
    : `<div class="bare-top">${themeBtn("side-btn")}</div>
       <main class="page" id="main">${body}</main>`;

  // No colour: the standard icon inline. With a colour: the public /favicon.svg,
  // versioned by the colour so a browser fetches it again after a change.
  const faviconLink = inst.color
    ? `<link rel="icon" type="image/svg+xml" href="/favicon.svg?v=${faviconVersion(inst.color)}" />`
    : `<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230a0a0a'/%3E%3Cpath d='M7 16 25 8l-5 17-4-7z' fill='none' stroke='%23fff' stroke-width='2' stroke-linejoin='round'/%3E%3C/svg%3E" />`;

  return html`<!doctype html>
    <html lang="en">
      <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <meta name="color-scheme" content="light dark" />
        <meta name="htmx-config" content='{"allowEval":false,"allowScriptTags":false,"selfRequestsOnly":true,"historyCacheSize":0,"includeIndicatorStyles":false}' />
        <title>${pageTitle(title, inst.name)}</title>
        ${raw(faviconLink)}
        <script>${raw(PREPAINT_JS)}</script>
        <script src="${HTMX_PATH}" integrity="${HTMX_INTEGRITY}"></script>
        <style>${raw(APP_CSS + PALETTE_CSS)}</style>
      </head>
      <body>
        <a class="skip" href="#main">Skip to content</a>
        ${raw(shell)}
        ${raw(paletteHtml)}
        <script>${raw(CLIENT_JS)}</script>
        ${username ? html`<script>${raw(PALETTE_JS)}</script>` : ""}
      </body>
    </html>`;
}

function authLayout(title: string, body: string, csrf?: string) {
  // Before signing in you should already see which server this is: the colour
  // and name are the same two values /instance.json gives to anyone.
  const inst = getInstanceIdentity();
  const heading = inst.color
    ? `<h1 class="has-mark">${renderMark(inst.color, { large: true })}<span>Runway</span></h1>`
    : "<h1>&#9992; Runway</h1>";
  const namePill = inst.name ? `<p class="inst-pill">${escapeHtml(inst.name)}</p>` : "";
  return layout(
    title,
    `<div class="auth-card">
      <div class="auth-brand">
        ${heading}
        ${namePill}
        <p>Deploy AI apps to your own server</p>
      </div>
      ${body}
    </div>`,
    { csrf }
  );
}

// ── Public routes (no auth) ──────────────────────────────

const SETUP_WINDOW_MS = 15 * 60 * 1000;
const SETUP_MAX_PER_IP = 5;
const SETUP_MAX_TOTAL = 30;

webRoutes.get("/setup", (c) => {
  if (countUsers() > 0) return c.redirect("/login");
  const error = c.req.query("error");
  const errorMsg =
    error === "wait"
      ? '<div class="error">Too many attempts. Wait a few minutes and try again.</div>'
      : error === "token"
        ? '<div class="error">That setup token is not right.</div>'
        : error === "username"
          ? `<div class="error">That username is not allowed. ${USERNAME_HINT}</div>`
          : "";
  return c.html(
    authLayout(
      "Setup",
      `
      <h1>Welcome to Runway</h1>
      <p class="hint">Create the first admin account and configure your base domain.</p>
      ${errorMsg}
      <form method="POST" action="/setup">
        <input type="password" name="setup_token" placeholder="Setup token" aria-label="Setup token" autocomplete="off" autocapitalize="none" spellcheck="false" required autofocus />
        <p class="hint">
          One-time token that proves you installed this server. The installer printed it; on the server run
          <span class="key">docker logs runway-control 2>&amp;1 | grep -i "setup token"</span>.
        </p>
        <input type="text" name="username" placeholder="Username" aria-label="Username" autocomplete="username" autocapitalize="none" spellcheck="false" required />
        <input type="password" name="password" placeholder="Password (min 8 characters)" aria-label="Password" autocomplete="new-password" minlength="8" required />
        <input type="text" name="base_domain" placeholder="Base domain (optional, e.g. runway.example.com)" aria-label="Base domain" autocomplete="off" />
        <p class="hint">
          Point a wildcard DNS record <span class="key">*.your-domain</span> to this server.
          Each app will get its own subdomain automatically.
        </p>
        <button type="submit">Create account</button>
      </form>
    `,
      csrfField(c)
    )
  );
});

webRoutes.post("/setup", async (c) => {
  if (countUsers() > 0) return c.redirect("/login");

  // S19: nobody becomes the first admin without the one-time setup token.
  // Wrong guesses are counted per address and for the whole server; the answer
  // never says more than "not right", and the token never goes into a URL.
  const ip = getClientIp(c);
  if (isRateLimited(`setup:${sourceKey(ip)}`, SETUP_MAX_PER_IP, SETUP_WINDOW_MS) || isRateLimited("setup:all", SETUP_MAX_TOTAL, SETUP_WINDOW_MS)) {
    return c.redirect("/setup?error=wait");
  }
  const body = await c.req.parseBody();
  const expected = currentSetupToken();
  if (!expected || !setupTokenMatches(body["setup_token"] as string | undefined, expected.token)) {
    recordFailedAttempt(`setup:${sourceKey(ip)}`, SETUP_WINDOW_MS);
    recordFailedAttempt("setup:all", SETUP_WINDOW_MS);
    console.warn(`Setup attempt with a wrong token from ${ip}`);
    return c.redirect("/setup?error=token");
  }
  clearAttempts(`setup:${sourceKey(ip)}`);

  const username = (body["username"] as string | undefined)?.trim();
  const password = body["password"] as string | undefined;
  const baseDomainRaw = body["base_domain"] as string | undefined;

  if (!username || !password || password.length < 8) {
    return c.redirect("/setup");
  }
  if (!isValidUsername(username)) return c.redirect("/setup?error=username");

  const user = await createUser(username, password, "admin");
  // Setup is done: the token is of no further use (setup stays closed).
  clearSetupToken();

  if (baseDomainRaw && baseDomainRaw.trim()) {
    const normalized = normalizeBaseDomain(baseDomainRaw);
    if (normalized) setSetting("base_domain", normalized);
  }

  const session = createSession(user.id);
  setSessionCookie(c, session.token);
  logAudit(user.id, user.username, "user_created", {
    targetUserId: user.id,
    targetUsername: user.username,
  });
  return c.redirect("/?welcome=1");
});

webRoutes.get("/login", (c) => {
  if (countUsers() === 0) return c.redirect("/setup");
  expireLegacySessionCookie(c);
  const wanted = safeReturnTo(c.req.query("return_to"), () => false);
  if (wanted !== "/") {
    setHostCookie(c, LOGIN_RETURN_COOKIE, wanted, 5 * 60);
  }
  const error = c.req.query("error");
  const locked = c.req.query("locked");
  const ip = getClientIp(c);
  const remaining = isRateLimited(ip) ? remainingLockoutSeconds(ip) : 0;

  const errorMsg = remaining
    ? `<div class="error">Too many failed attempts. Try again in ${Math.ceil(remaining / 60)} minute${remaining > 60 ? "s" : ""}.</div>`
    : locked
      ? `<div class="error">Too many failed attempts. Try again later.</div>`
      : error
        ? '<div class="error">Invalid username or password.</div>'
        : "";

  // S17: do not even pass an off-site target on to the OAuth start route.
  const returnTo = c.req.query("return_to") ? safeReturn(c.req.query("return_to")) : "";
  const returnParam = returnTo ? `?return_to=${encodeURIComponent(returnTo)}` : "";

  const hasGoogle = !!getSetting("oauth_google_client_id");
  const hasMicrosoft = !!getSetting("oauth_microsoft_client_id");

  const oauthButtons = (hasGoogle || hasMicrosoft)
    ? `<div style="margin-top:1rem;border-top:1px solid var(--line2);padding-top:1rem">
        ${hasGoogle ? `<a href="/auth/google${returnParam}" style="display:block;text-align:center;padding:0.6rem;margin-bottom:0.5rem;background:#1a73e8;color:#fff;text-decoration:none;border-radius:4px;font-size:0.9rem">Sign in with Google</a>` : ""}
        ${hasMicrosoft ? `<a href="/auth/microsoft${returnParam}" style="display:block;text-align:center;padding:0.6rem;background:#0078d4;color:#fff;text-decoration:none;border-radius:4px;font-size:0.9rem">Sign in with Microsoft</a>` : ""}
      </div>`
    : "";

  const oauthError = error === "oauth_state" || error === "oauth_no_code" || error === "oauth_exchange" || error === "oauth_no_email" || error === "oauth_nonce"
    ? '<div class="error">OAuth login failed. Please try again.</div>'
    : error === "oauth_denied"
      ? '<div class="error">This account cannot sign in here yet. Ask your administrator for an invitation.</div>'
      : "";

  return c.html(
    authLayout(
      "Login",
      `
      <h1>Sign in</h1>
      ${errorMsg}
      ${oauthError}
      <form method="POST" action="/login">
        <input type="text" name="username" placeholder="Username" aria-label="Username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus />
        <input type="password" name="password" placeholder="Password" aria-label="Password" autocomplete="current-password" required />
        <button type="submit">Sign in</button>
      </form>
      <p class="hint" style="margin-top:1rem;text-align:center">Trouble signing in? Ask your administrator.</p>
      ${oauthButtons}
    `,
      csrfField(c)
    )
  );
});

webRoutes.post("/login", async (c) => {
  const ip = getClientIp(c);
  if (isRateLimited(ip)) return c.redirect("/login?locked=1");

  const body = await c.req.parseBody();
  const username = (body["username"] as string | undefined)?.trim();
  const password = body["password"] as string | undefined;

  if (!username || !password) {
    recordFailedAttempt(ip);
    return c.redirect("/login?error=1");
  }

  // The account's own limit (auth/login-limit.ts): checked and charged BEFORE
  // the password is looked at, whatever address the guess comes from.
  const gate = beginLoginAttempt(username, !!getUserByUsername(username));
  if (!gate.allowed) {
    recordFailedAttempt(ip);
    return c.redirect("/login?locked=1");
  }

  const user = await authenticate(username, password);
  if (!user) {
    recordFailedAttempt(ip);
    logAudit("unknown", username, "login_failed", {
      detail: `IP: ${ip}`,
    });
    if (gate.lockSeconds > 0) {
      logAudit("unknown", username, "login_account_locked", {
        detail: `${gate.failures} wrong passwords in a row; locked for ${waitText(gate.lockSeconds)}`,
      });
    }
    return c.redirect("/login?error=1");
  }

  loginSucceeded(user.username);
  clearAttempts(ip);

  if (isTotpEnabled(user)) {
    const preauth = createPreauthSession(user.id);
    setHostCookie(c, PREAUTH_COOKIE, preauth.token, 5 * 60);
    return c.redirect("/login/2fa");
  }

  const session = createSession(user.id);
  setSessionCookie(c, session.token);
  logAudit(user.id, user.username, "login");
  return redirectAfterLogin(c, takeLoginReturn(c));
});

// ── Second factor ────────────────────────────────────────

// The per-IP limit on second-factor guesses has its own key, so a correct
// password (which clears the login counter) does not wipe it. It is generous
// on purpose: one office behind one address must not lock itself out. The
// per-user counter (auth/twofa-limit.ts) is the real brake.
const TWOFA_IP_SCOPE = (ip: string) => `2fa:${sourceKey(ip)}`;
const TWOFA_IP_MAX = 30;

/**
 * Check a second factor for a user, charging the attempt to that user
 * BEFORE the code is looked at (S09). Used by the sign-in and by every
 * signed-in action that asks for a code (turn 2FA off, new backup codes,
 * reset someone else's 2FA), so a hijacked session cannot be used to guess
 * either.
 *
 *  - "locked": too many failures. The code was not even looked at, so a
 *    correct code gets the same answer as a wrong one.
 *  - "bad": wrong, malformed or already used. All of these look the same.
 */
async function verifySecondFactor(
  user: User,
  raw: string,
  opts: { allowBackup: boolean; ip: string; via?: string }
): Promise<"ok" | "bad" | "locked"> {
  const begin = beginAttempt(user.id);
  if (!begin.allowed) return "locked";

  const code = raw.replace(/\s+/g, "");
  let ok = false;
  if (/^\d{6}$/.test(code)) {
    ok = verifyAndConsumeTotp(user.id, user.totp_secret!, code);
  } else if (opts.allowBackup) {
    ok = await consumeBackupCode(user.id, code);
  }
  if (ok) {
    recordTwoFactorSuccess(user.id);
    return "ok";
  }

  const where = `IP: ${opts.ip}${opts.via ? `, ${opts.via}` : ""}`;
  logAudit(user.id, user.username, "2fa_failed", { detail: where });
  if (begin.lockSeconds > 0) {
    logAudit(user.id, user.username, "2fa_locked", {
      detail: `locked for ${waitText(begin.lockSeconds)} after ${begin.failures} failed attempts; ${where}`,
    });
  }
  if (begin.failures === SEVERE_AT) {
    logAudit(user.id, user.username, "2fa_bruteforce_suspected", {
      detail: `${begin.failures} failed second-factor attempts in a row; an administrator can lift the lock on the Users page; ${where}`,
    });
  }
  return "bad";
}

webRoutes.get("/login/2fa", (c) => {
  const token = readHostCookie(c, PREAUTH_COOKIE);
  if (!token || !getPreauthUserId(token)) return c.redirect("/login");
  const error = c.req.query("error");
  const locked = c.req.query("locked");
  const ip = getClientIp(c);
  const userId = getPreauthUserId(token);
  // The per-user lock (S09) is the one that matters; the per-IP limit is a
  // second line of defence with its own scope so it is not wiped by a
  // correct password.
  const userLock = userId ? lockRemainingSeconds(userId) : 0;
  const remaining = userLock
    ? userLock
    : isRateLimited(TWOFA_IP_SCOPE(ip), TWOFA_IP_MAX)
      ? remainingLockoutSeconds(TWOFA_IP_SCOPE(ip))
      : 0;

  const errorMsg = remaining
    ? `<div class="error">Too many failed attempts. Try again in ${waitText(remaining)}.</div>`
    : locked
      ? `<div class="error">Too many failed attempts. Try again later.</div>`
      : error
        ? '<div class="error">That code did not work. Try again.</div>'
        : "";

  return c.html(
    authLayout(
      "Two-factor authentication",
      `
      <h1>Two-factor code</h1>
      <p class="hint">Enter the 6-digit code from your authenticator, or
        one of your backup codes if you've lost access.</p>
      ${errorMsg}
      <form method="POST" action="/login/2fa">
        <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code"
               placeholder="123456" required autofocus />
        <button type="submit">Verify</button>
      </form>
      <form method="POST" action="/login/2fa/cancel" style="margin-top:0.75rem">
        <button type="submit" class="ghost" style="width:100%">Cancel and sign out</button>
      </form>
    `,
      csrfField(c)
    )
  );
});

webRoutes.post("/login/2fa", async (c) => {
  const ip = getClientIp(c);
  if (isRateLimited(TWOFA_IP_SCOPE(ip), TWOFA_IP_MAX)) return c.redirect("/login/2fa?locked=1");

  const token = readHostCookie(c, PREAUTH_COOKIE);
  if (!token) return c.redirect("/login");
  const userId = getPreauthUserId(token);
  if (!userId) {
    deleteHostCookie(c, PREAUTH_COOKIE);
    return c.redirect("/login");
  }
  const user = getUser(userId);
  if (!user || !isTotpEnabled(user)) return c.redirect("/login");

  const body = await c.req.parseBody();
  const raw = (body["code"] as string | undefined) ?? "";

  const result = await verifySecondFactor(user, raw, { allowBackup: true, ip });
  if (result === "locked") return c.redirect("/login/2fa?locked=1");
  if (result === "bad") {
    recordFailedAttempt(TWOFA_IP_SCOPE(ip));
    // After a handful of misses on this one pre-auth session it is
    // destroyed: the password has to be entered again, and that does not
    // reset the per-user counter.
    if (recordPreauthFailure(token) >= MAX_FAILURES_PER_PREAUTH) {
      deletePreauthSession(token);
      deleteHostCookie(c, PREAUTH_COOKIE);
      return c.redirect("/login?locked=1");
    }
    return c.redirect("/login/2fa?error=1");
  }

  clearAttempts(TWOFA_IP_SCOPE(ip));

  deletePreauthSession(token);
  deleteHostCookie(c, PREAUTH_COOKIE);

  const session = createSession(user.id);
  setSessionCookie(c, session.token);
  logAudit(user.id, user.username, "login_2fa");
  return redirectAfterLogin(c, takeLoginReturn(c));
});

webRoutes.post("/login/2fa/cancel", (c) => {
  const token = readHostCookie(c, PREAUTH_COOKIE);
  if (token) deletePreauthSession(token);
  deleteHostCookie(c, PREAUTH_COOKIE);
  return c.redirect("/login");
});

webRoutes.post("/logout", (c) => {
  const token = readSessionToken(c);
  if (token) deleteSession(token);
  clearSessionCookie(c);
  return c.redirect("/login");
});

// ── Protected routes ─────────────────────────────────────

async function trashGuard(c: Context<WebEnv>, next: Next) {
  const app = getApp(c.req.param("id") ?? "");
  if (app?.deleted_at) {
    const last = c.req.path.split("/").filter(Boolean).pop();
    if (c.req.method === "POST" && (last === "restore" || last === "purge")) return next();
    return c.redirect("/");
  }
  return next();
}

webRoutes.use("/", requireSession);
webRoutes.use("/partials/*", requireSession);
webRoutes.use("/security", requireSession);
webRoutes.use("/overview", requireSession);
webRoutes.use("/apps", requireSession);
webRoutes.use("/apps/*", requireSession);
webRoutes.use("/apps/:id", requireAppAccess);
webRoutes.use("/apps/:id/*", requireAppAccess);
// Form changes that have no audit line of their own are logged here (field names, never values).
async function auditDashboardChange(c: Context<WebEnv>, next: Next) {
  const parsed =
    c.req.method === "POST" && (c.req.header("content-type") ?? "").includes("application/x-www-form-urlencoded")
      ? ((await c.req.parseBody().catch(() => null)) as Record<string, unknown> | null)
      : null;
  await next();
  const user = c.get("user");
  const entry = user ? dashboardAuditEntry(c.req.method, c.req.path, parsed, c.res.status) : null;
  if (entry && user) logAudit(user.id, user.username, entry.action, { detail: entry.detail });
}
webRoutes.use("/apps/:id/*", auditDashboardChange);
// An app in the trash can only be restored or removed for good: every other
// /apps/:id page or action goes back to the list.
webRoutes.use("/apps/:id", trashGuard);
webRoutes.use("/apps/:id/*", trashGuard);
webRoutes.use("/users", requireSession);
webRoutes.use("/users/*", requireSession);
webRoutes.use("/users", requireAdmin);
webRoutes.use("/users/*", requireAdmin);
webRoutes.use("/settings", requireSession);
webRoutes.use("/settings/*", requireSession);
webRoutes.use("/settings", requireAdmin);
webRoutes.use("/settings/*", requireAdmin);
// After the admin check: a refused request writes no "changed" line.
webRoutes.use("/settings", auditDashboardChange);
webRoutes.use("/settings/*", auditDashboardChange);
webRoutes.use("/domains", requireSession);
webRoutes.use("/domains/*", requireSession);
webRoutes.use("/domains", requireAdmin);
webRoutes.use("/domains/*", requireAdmin);
webRoutes.use("/audit", requireSession);
webRoutes.use("/audit", requireAdmin);
webRoutes.use("/skills", requireSession);
webRoutes.use("/skills/*", requireSession);
webRoutes.use("/skills", requireAdmin);
webRoutes.use("/skills/*", requireAdmin);
webRoutes.use("/account", requireSession);
webRoutes.use("/account/*", requireSession);
webRoutes.use("/rebuild", requireSession);
webRoutes.use("/rebuild", requireAdmin);
webRoutes.use("/rebuild/*", requireSession);
webRoutes.use("/rebuild/*", requireAdmin);
webRoutes.use("/health", requireSession);
webRoutes.use("/health", requireAdmin);

/** "auto-patched" / "auto-minor 1.29→1.30" badge for a used base image, or "". */
function baseBadge(b: { image: string; auto_patched_from?: string; auto_minor_from?: string }): string {
  if (b.auto_minor_from) {
    const to = lineOf(parseImageRef(b.image)?.tag ?? "") ?? "?";
    return ` <span class="badge badge-running" title="Escalated to a newer minor line because a vulnerability could not be fixed in ${escapeHtml(b.auto_minor_from)}">auto-minor ${escapeHtml(b.auto_minor_from)}&rarr;${escapeHtml(to)}</span>`;
  }
  if (b.auto_patched_from) {
    return ` <span class="badge badge-running" title="Raised automatically from ${escapeHtml(b.auto_patched_from)}">auto-patched</span>`;
  }
  return "";
}

function fmtUtc(iso: string | null | undefined): string {
  if (!iso) return "?";
  const t = Date.parse(iso);
  return Number.isFinite(t) ? new Date(t).toISOString().slice(0, 16).replace("T", " ") + " UTC" : "?";
}

/**
 * Apps (out of the given ones) that are in a KEV grace term or
 * quarantined, keyed by app id, in the shape the dashboard views take.
 */
function collectAtRisk(apps: App[]): Map<string, AtRiskApp> {
  const rows = new Map(listQuarantine().map((r) => [r.app_id, r]));
  const termMs = getQuarantineTermDays() * 86_400_000;
  const out = new Map<string, AtRiskApp>();
  for (const a of apps) {
    const q = rows.get(a.id);
    if (!q) continue;
    out.set(a.id, {
      id: a.id,
      name: a.name ?? a.id,
      owner: ownerUsernameOf(a),
      state: q.state,
      cves: Object.keys(q.kev_first_seen),
      deadline: deadlineOf(q, termMs),
      quarantinedAt: q.quarantined_at,
      exemptUntil: getActiveExemption(a.id)?.until ?? null,
    });
  }
  return out;
}

/** App-page section: quarantine status, exemption, owner notices. */
function renderQuarantineSection(app: App, admin: boolean): string {
  const q = getQuarantine(app.id);
  const ex = getExemption(app.id);
  const exActive = !!getActiveExemption(app.id);
  const notices = listNotices(app.id, 10);
  if (!q && !ex && notices.length === 0) return "";
  const termMs = getQuarantineTermDays() * 86_400_000;

  const status = q
    ? q.state === "quarantined"
      ? `<p><span class="badge badge-quarantined">quarantined</span> since ${escapeHtml(fmtUtc(q.quarantined_at))}. Visitors see a maintenance page; the container is stopped, data and volumes are kept. It comes back online automatically when a rebuild or deploy resolves ${escapeHtml(Object.keys(q.kev_first_seen).join(", "))}.</p>`
      : `<p><span class="badge badge-building">term running</span> Actively exploited: ${escapeHtml(Object.keys(q.kev_first_seen).join(", "))}. Fix it before ${escapeHtml(fmtUtc(deadlineOf(q, termMs)))} or the app is taken offline.</p>`
    : "";
  const exemption = ex
    ? `<p class="meta">Exemption ${exActive ? "active" : "expired"}: until ${escapeHtml(fmtUtc(ex.until))}, by ${escapeHtml(ex.granted_by)}. Reason: ${escapeHtml(ex.reason)}</p>`
    : "";
  const forms =
    admin && (q || ex)
      ? `<details class="exempt"${ex && exActive ? " open" : ""}>
          <summary>${exActive ? "Change or remove the exemption" : "Give this app more time (exemption)"}</summary>
          <p class="hint">An exemption postpones taking the app offline until the date you pick. It needs a reason and is kept in the audit log.</p>
          <form method="POST" action="/apps/${encodeURIComponent(app.id)}/quarantine-exception" style="display:grid;gap:0.5rem;max-width:32rem;margin:0.5rem 0">
            <input type="text" name="reason" required minlength="5" maxlength="500" placeholder="Reason (required, kept in the audit log)" />
            <label class="meta">Until <input type="date" name="until" required /></label>
            <div><button type="submit" style="width:auto">${exActive ? "Update" : "Grant"} exemption</button></div>
          </form>
          ${ex ? `<form method="POST" action="/apps/${encodeURIComponent(app.id)}/quarantine-exception/remove" style="margin:0"><button type="submit" class="ghost" style="width:auto">Remove exemption</button></form>` : ""}
        </details>`
      : "";
  const list = notices.length
    ? `<ul style="margin:0.5rem 0 0 1.25rem">${notices
        .map((n) => `<li><span class="meta">${escapeHtml(formatRelative(n.created_at))}</span> ${escapeHtml(n.message)}</li>`)
        .join("")}</ul>`
    : "";
  return `<div class="card" id="quarantine">
    <h2>Security notices</h2>
    ${status}${exemption}${forms}${list}
  </div>`;
}

/**
 * HTML for the apps area of the dashboard. Rendered inline on first
 * page load and swapped in every few seconds via
 * `GET /partials/apps` so new deploys, status transitions, and
 * memory/cpu changes surface without a manual refresh.
 *
 * The search input is marked with `hx-preserve` so its value and
 * focus survive every swap. After each swap the dashboard script
 * re-runs `filterApps()` against the fresh cards.
 */
async function renderAppsLive(
  user: User,
  dashboardDomain: string
): Promise<string> {
  const admin = isAdmin(user);
  const apps = admin
    ? listApps()
    : listApps().filter((a) => a.owner_user_id === user.id);
  // Pre-fetch live container state + memory + image size for every
  // app so each card renders with real values inline. Without this
  // the outer swap would paint "..." placeholders that a second
  // round-trip then fills in — visible flicker on every 5s refresh.
  const allStats = await getAppStatsBulk(apps);
  const buckets = getBucketsBulk(
    apps.map((a) => a.id),
    SPARKLINE_HOURS
  );
  const now = Date.now();
  const atRisk = collectAtRisk(apps);
  const statuses = apps.map((app, i) =>
    statusOf(app, allStats[i] ?? null, atRisk.get(app.id), now)
  );
  const trashed = deletedAppsVisibleTo(user.id, admin);
  const trashRows = trashed
    .map((a) =>
      renderTrashRow(
        { id: a.id, name: a.name, description: a.description, domain: a.domain, custom_domain: a.custom_domain, deleted_at: a.deleted_at! },
        { admin, expectedName: confirmationName(a), now: Date.now() }
      )
    )
    .join("");
  const appRows = apps
    .map((app, i) =>
      renderAppRow(
        app,
        dashboardDomain,
        allStats[i] ?? null,
        {
          lastRequestAt: app.last_request_at,
          buckets: buckets.get(app.id) ?? [],
        },
        statuses[i],
        admin,
        user.id
      )
    )
    .join("");

  // Unconfigured apps (no name or runtime yet) have no state: they count
  // in "All" and in nothing else.
  const configuredIdx = apps.map((a, i) => (a.name && a.runtime ? i : -1)).filter((i) => i >= 0);
  const chips = homeChips(
    countStates(configuredIdx.map((i) => statuses[i])),
    configuredIdx.filter((i) => needsAttention(statuses[i])).length,
    apps.length - configuredIdx.length
  );
  if (trashed.length > 0) {
    if (chips.length === 0) chips.push({ key: "all", label: "All", count: 0 });
    chips.push({ key: "deleted", label: "Deleted", count: trashed.length });
  }

  // The search input is rendered (and preserved) whenever there are
  // any apps, not only past the old >=4 threshold, so its value
  // survives live updates even if the app count briefly dips.
  const filterBlock =
    apps.length > 0 || trashed.length > 0
      ? `<div class="dashboard-filter" id="app-search-wrap" hx-preserve="true">
          <input type="search" id="app-search" placeholder="Search apps..." data-filter-apps style="font-size:0.85rem" />
        </div>`
      : "";

  const header =
    apps.length > 0 || trashed.length > 0
      ? `<div class="apps-bar">
          ${renderChips(chips)}
          ${filterBlock}
        </div>`
      : "";

  const body =
    apps.length === 0 && trashed.length === 0
      ? renderEmptyState({ dashboardDomain })
      : `<table class="apps-tbl">
          <thead><tr><th>App</th><th>Status</th><th>Address</th><th>Runtime</th><th>Traffic, 7 days</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>${appRows}${trashRows}</tbody>
        </table>
         <p id="no-match" class="meta" style="display:none;text-align:center;padding:2rem 0">No apps match your filter.</p>`;

  const scannedIds = listPeriodicScanAppIds();
  const runningApps = apps.filter((a) => a.status === "running");
  const kevStatus = renderKevStatus(
    kevCacheInfo(),
    {
      running: runningApps.length,
      scanned: runningApps.filter((a) => scannedIds.has(a.id)).length,
    },
    atRisk.size,
    now,
    admin
  );

  return `${renderSecurityAttention([...atRisk.values()], now, admin)}${header}${kevStatus}${body}`;
}

webRoutes.get("/overview", async (c) => {
  const user = c.get("user");
  const admin = isAdmin(user);
  const now = Date.now();
  const period = parsePeriod(c.req.query("period"));
  // The one place rights are decided: the apps this viewer may see. Everything
  // the overview shows is built from these and from nothing else.
  const apps = appsVisibleTo(user.id, admin);
  const atRisk = collectAtRisk(apps);
  const allStats = await getAppStatsBulk(apps);
  const overviewApps: OverviewApp[] = apps.map((app, i) => {
    const st = statusOf(app, allStats[i] ?? null, atRisk.get(app.id), now);
    return {
      id: app.id,
      name: app.name,
      createdAt: parseOverviewTime(app.created_at) ?? now,
      configured: !!(app.name && app.runtime),
      state: st.state,
      reason: st.reason,
      ownerless: app.owner_user_id === null,
    };
  });
  const dbInputs = gatherDbInputs({ appIds: apps.map((a) => a.id), viewer: { id: user.id, admin }, now });
  const health = admin ? await cachedHealth().catch(() => null) : null;
  // Server figures are for administrators: an owner's request never touches them.
  const host = admin ? gatherHostInput(now, period) : null;
  const view = buildOverview(
    { viewer: { admin }, apps: overviewApps, kev: [...atRisk.values()], health, host, ...dbInputs },
    now,
    period
  );
  return c.html(
    layout("Overview", renderOverview(view, { admin }), {
      username: user.username,
      userId: user.id,
      csrf: csrfField(c),
      isAdmin: admin,
    })
  );
});

webRoutes.get("/security", async (c) => {
  const user = c.get("user");
  const admin = isAdmin(user);
  const apps = appsVisibleTo(user.id, admin);
  const now = Date.now();
  const atRisk = collectAtRisk(apps);
  const allStats = await getAppStatsBulk(apps);
  const rows: SecurityApp[] = apps.map((app, i) => ({
    id: app.id,
    name: app.name ?? app.id,
    owner: ownerUsernameOf(app),
    kev: atRisk.get(app.id),
    status: statusOf(app, allStats[i] ?? null, atRisk.get(app.id), now),
    hasImage: !!app.image_tag,
  }));
  const scannedIds = listPeriodicScanAppIds();
  const running = apps.filter((a) => a.status === "running");
  const kevStatusHtml = renderKevStatus(
    kevCacheInfo(),
    { running: running.length, scanned: running.filter((a) => scannedIds.has(a.id)).length },
    atRisk.size,
    now,
    admin
  );
  return c.html(
    layout(
      "Security",
      renderSecurityPage({ apps: rows, now, admin, kevStatusHtml, termDays: getQuarantineTermDays() }),
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: admin }
    )
  );
});

webRoutes.get("/", async (c) => {
  const user = c.get("user");
  const baseDomain = getSetting("base_domain");
  const dashboardDomain = process.env.DASHBOARD_DOMAIN ?? "";
  const appsHtml = await renderAppsLive(user, dashboardDomain);

  return c.html(
    layout(
      "Dashboard",
      `
      ${c.req.query("forbidden") ? '<div class="card" style="border-color:var(--err);color:var(--err);margin-bottom:1.5rem"><strong>Not allowed.</strong> That page is admin-only. Ask an administrator if you need access.</div>' : ""}
      ${c.req.query("welcome") ? `
        <div class="card" style="border-color:var(--ok);color:var(--ok);margin-bottom:1.5rem">
          <strong>Welcome to Runway!</strong> Your admin account is ready.
          Create your first app below to get started.
        </div>
      ` : ""}
      ${c.req.query("new") ? `
        <div class="card" style="border-color:var(--line2);margin-bottom:1.5rem">
          <strong style="color:var(--tx)">New app created.</strong>
          <p style="margin:0.5rem 0 0;font-size:0.9rem;color:var(--tx)">
            Scroll down to the highlighted card, click
            <em>Copy deploy instruction</em>, and paste it into
            <a href="https://claude.ai/code" target="_blank" rel="noopener noreferrer" style="color:var(--tx)">Claude Code</a>
            inside your project directory. Claude reads your Dockerfile (or generates one),
            packages the project, uploads it, and the server builds &amp; runs the container.
            The app's URL appears on the card once it's live.
          </p>
        </div>
      ` : ""}
      <div class="flex between" style="margin-bottom:1rem;align-items:flex-start;flex-wrap:wrap;gap:0.75rem">
        <h1 style="margin:0">Apps</h1>
        <div style="display:flex;flex-direction:column;align-items:flex-end;gap:0.5rem">
          <div class="flex" style="gap:0.5rem;flex-wrap:wrap;justify-content:flex-end">
            <form method="POST" action="/apps" style="margin:0">
              ${csrfField(c)}
              <button type="submit" style="width:auto">+ New app</button>
            </form>
            <details style="margin:0" data-toggle-target="new-app-with-skills">
              <summary class="ghost" style="cursor:pointer;display:inline-block;padding:0.5rem 0.85rem;background:var(--bg-card);color:var(--text);border:1px solid var(--border);border-radius:6px;font-size:0.85rem;list-style:none">+ with skills&hellip;</summary>
            </details>
          </div>
          <form method="POST" action="/apps" id="new-app-with-skills" style="display:none;margin:0;padding:1rem 1.25rem;background:var(--bg-card);border:1px solid var(--border);border-radius:8px;min-width:360px;max-width:480px">
            ${csrfField(c)}
            ${renderCreateAppSkillPicker(listEnabledSkills())}
            <div class="flex" style="gap:0.5rem;margin-top:0.85rem;justify-content:flex-end">
              <button type="submit" style="width:auto">Create with selected skills</button>
            </div>
            <p class="meta" style="font-size:0.7rem;margin:0.6rem 0 0;line-height:1.4">
              You can revisit this list anytime on the app's detail
              page. Built-in skills are reachable over MCP for every
              app — this list only prioritises which skills the agent
              reads first for this app.
            </p>
          </form>
        </div>
      </div>
      ${isAdmin(user) && isCfEnabled() ? renderLearnBanner(bannerItems().map((b) => ({ ...b, name: getApp(b.appId)?.name ?? b.appId }))) : ""}
      ${!baseDomain && isAdmin(user) ? '<p class="hint">No base domain configured. <a href="/settings" style="color:var(--brand)">Set one in settings</a> to get automatic subdomains.</p>' : ""}
      ${c.req.query("trashed") ? '<div class="card" style="border-color:var(--ok);color:var(--ok);margin-bottom:1rem">The app was moved to the trash. Open the <strong>Deleted</strong> filter to restore it within 7 days.</div>' : ""}
      <div id="apps-live" hx-get="/partials/apps" hx-trigger="every 5s" hx-swap="innerHTML">
        ${appsHtml}
      </div>
      ${renderDeleteDialog()}
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

webRoutes.get("/partials/apps", async (c) => {
  const user = c.get("user");
  const dashboardDomain = process.env.DASHBOARD_DOMAIN ?? "";
  const html = await renderAppsLive(user, dashboardDomain);
  // Partials don't go through layout(), so inject CSRF tokens here
  // ourselves — the dashboard refresh swaps these cards in every 5s
  // and their delete forms need a fresh hidden _csrf input.
  return c.html(injectCsrfFields(html, c));
});

webRoutes.post("/apps", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody({ all: true });
  const raw = body["skill_ids"];
  const requested = Array.isArray(raw)
    ? (raw.filter((v) => typeof v === "string") as string[])
    : typeof raw === "string"
      ? [raw]
      : [];
  const enabled = new Set(listEnabledSkills().map((s) => s.id));
  const valid = requested.filter((id) => enabled.has(id));

  const app = createApp({ id: user.id, username: user.username });
  // S10: createApp hands the plaintext back once. Keep it in memory for this
  // person, so the home page can show it for a few minutes.
  rememberKey(app.id, user.id, app.api_key);
  if (valid.length > 0) {
    setAppSkillIds(app.id, valid);
  }
  return c.redirect(`/?new=${encodeURIComponent(app.id)}`);
});

/**
 * Skill multiselect rendered into the "+ with skills…" panel on the
 * dashboard. Built-in skills (lifecycle helpers like runway-bootstrap
 * and runway-deploy) are pre-checked because they apply to every
 * app; curated and custom skills start unchecked so the admin can
 * opt them in deliberately. Each row is one line with a small (i)
 * tooltip carrying the SKILL.md description, so the panel stays
 * compact even with a dozen skills enabled.
 */
function renderCreateAppSkillPicker(skills: ReturnType<typeof listEnabledSkills>): string {
  if (skills.length === 0) {
    return `<p class="meta" style="margin:0;font-size:0.8rem">No skills configured yet — create the app and configure them later.</p>`;
  }
  const rows = skills
    .map((s) => {
      const tooltip = s.description
        ? `<span title="${escapeHtml(s.description)}" style="display:inline-block;width:1rem;height:1rem;line-height:1rem;text-align:center;font-size:0.7rem;border:1px solid var(--border);border-radius:50%;color:var(--text-muted);cursor:help;flex-shrink:0">i</span>`
        : "";
      return `
        <label style="display:flex;gap:0.5rem;align-items:center;font-size:0.85rem;cursor:pointer;padding:0.2rem 0">
          <input type="checkbox" name="skill_ids" value="${escapeHtml(s.id)}" ${s.layer === "builtin" ? "checked" : ""} />
          <strong style="flex-shrink:0">${escapeHtml(s.name)}</strong>
          <span class="meta" style="font-size:0.65rem;text-transform:uppercase;letter-spacing:0.04em;flex-shrink:0">${escapeHtml(s.layer)}</span>
          ${tooltip}
        </label>`;
    })
    .join("");
  return `
    <strong style="font-size:0.85rem">Skills for this app</strong>
    <div style="display:flex;flex-direction:column;gap:0.15rem;margin-top:0.5rem;max-height:280px;overflow-y:auto">
      ${rows}
    </div>
  `;
}

function renderDeployHistory(
  app: ReturnType<typeof listApps>[number]
): string {
  const deploys = getLatestDeploys(app.id, 7);
  if (deploys.length === 0) {
    return `
      <div class="card" id="deploys">
        <h2>Deploy history</h2>
        <p class="meta">No deploys yet.</p>
      </div>
    `;
  }

  const rows = deploys
    .map((d) => {
      const isCurrent = !!(
        app.image_tag &&
        d.image_tag &&
        d.image_tag === app.image_tag &&
        d.status === "success"
      );
      const statusColor =
        d.status === "success"
          ? "var(--ok)"
          : d.status === "blocked"
          ? "var(--err)"
          : d.status === "warned"
          ? "var(--warn)"
          : d.status === "failed"
          ? "var(--err)"
          : "var(--mu)";
      const statusLabel = escapeHtml(d.status);
      const when = escapeHtml(formatRelative(d.created_at));
      const tagShort = d.image_tag
        ? escapeHtml(d.image_tag.split(":").pop() ?? d.image_tag)
        : '<span class="meta">—</span>';
      const bases = parseBaseImages(d);
      const baseCell = bases.length
        ? bases
            .map((b) => {
              const short = b.image.replace(/^docker\.io\/(library\/)?/, "");
              return `<div style="font-family:monospace;font-size:0.72rem" title="${escapeHtml(describeBaseImage(b))} — ${escapeHtml(b.digest)}">${escapeHtml(short)}${baseBadge(b)}</div>`;
            })
            .join("")
        : '<span class="meta" style="font-size:0.75rem">—</span>';
      const sourceCell = hasSourceForDeploy(app.id, d.id)
        ? `<a href="/apps/${encodeURIComponent(app.id)}/source?deploy=${d.id}" class="ghost" style="font-size:0.75rem;padding:0.25rem 0.5rem;text-decoration:none">Download</a>`
        : '<span class="meta" style="font-size:0.75rem">—</span>';
      const canRollback =
        d.status === "success" && !!d.image_tag && !isCurrent;
      const action = isCurrent
        ? '<span class="meta" style="font-size:0.75rem">current</span>'
        : canRollback
        ? `<form method="POST" action="/apps/${encodeURIComponent(app.id)}/rollback/${d.id}" style="margin:0" data-confirm="Restore deploy #${d.id}? The current container will be replaced.">
             <button type="submit" class="ghost" style="font-size:0.75rem;padding:0.25rem 0.5rem">Restore</button>
           </form>`
        : "";
      const reason = deployReason(d);
      return `
        <tr style="border-bottom:1px solid var(--line)">
          <td style="padding:0.4rem 0.75rem;font-family:monospace;font-size:0.8rem">#${d.id}</td>
          <td style="padding:0.4rem 0.75rem"><span style="color:${statusColor};font-size:0.8rem">${statusLabel}</span>${reason ? `<div class="meta deploy-reason">${escapeHtml(reason)}${d.status === "blocked" ? ' <a href="#scan">See findings</a>' : ""}</div>` : ""}</td>
          <td style="padding:0.4rem 0.75rem;font-family:monospace;font-size:0.75rem" title="${escapeHtml(d.image_tag ?? "")}">${tagShort}</td>
          <td style="padding:0.4rem 0.75rem">${baseCell}</td>
          <td style="padding:0.4rem 0.75rem;font-size:0.8rem" class="meta">${when}</td>
          <td style="padding:0.4rem 0.75rem">${sourceCell}</td>
          <td style="padding:0.4rem 0.75rem;text-align:right">${action}</td>
        </tr>
      `;
    })
    .join("");

  return `
    <div class="card" id="deploys">
      <h2>Deploy history</h2>
      <p class="hint" style="margin:0.5rem 0 1rem">
        Most recent deploys first. Restoring a previous deploy replaces the
        running container with that image. Env vars, volumes, and domain
        config are preserved. Download pulls that deploy's source tarball
        (the last ${SOURCE_RETENTION} snapshots are kept).
      </p>
      <div style="overflow-x:auto">
        <table class="deploys-table" style="width:100%;border-collapse:collapse">
          <thead>
            <tr style="text-align:left;border-bottom:1px solid var(--line)">
              <th style="padding:0.5rem 0.75rem;font-size:0.8rem">Deploy</th>
              <th style="padding:0.5rem 0.75rem;font-size:0.8rem">Status</th>
              <th style="padding:0.5rem 0.75rem;font-size:0.8rem">Image</th>
              <th style="padding:0.5rem 0.75rem;font-size:0.8rem">Base image</th>
              <th style="padding:0.5rem 0.75rem;font-size:0.8rem">When</th>
              <th style="padding:0.5rem 0.75rem;font-size:0.8rem">Source</th>
              <th style="padding:0.5rem 0.75rem"></th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;
}

function renderScanSection(
  app: ReturnType<typeof listApps>[number],
  admin: boolean,
  canRebuild = false,
  rebuildDisabledReason: string | null = null,
  canRescan = false
): string {
  const thresholdOptions = THRESHOLDS.map((t) => {
    const selected = app.scan_threshold === t ? " selected" : "";
    const labels: Record<Threshold, string> = {
      none: "None — never block (warn only)",
      low: "Low — block on any finding",
      medium: "Medium — block on medium+ findings",
      high: "High — block on high/critical",
      critical: "Critical — block only on critical",
    };
    return `<option value="${t}"${selected}>${escapeHtml(labels[t])}</option>`;
  }).join("");

  const serverFloor = (getSetting("min_scan_threshold") ?? "none") as Threshold;
  const exempt = !!app.scan_floor_exempt;
  const effective = effectiveThreshold(app.scan_threshold as Threshold, serverFloor, exempt);
  const floorApplies = effective !== app.scan_threshold && serverFloor !== "none";

  const floorNote = floorApplies
    ? `<p style="color:var(--warn);font-size:0.8rem;margin:0.5rem 0">
         &#9888; Server-wide floor <strong>${escapeHtml(serverFloor)}</strong> raises
         this app's effective threshold above its per-app setting.
       </p>`
    : "";

  const exemptToggle = admin
    ? `<form method="POST" action="/apps/${encodeURIComponent(app.id)}/scan-floor-exempt" style="margin:0.5rem 0 1rem">
        <label style="display:flex;align-items:center;gap:0.5rem;font-size:0.85rem">
          <input type="checkbox" name="exempt" value="1"${exempt ? " checked" : ""} data-autosubmit />
          Exempt from server-wide scan floor
          ${exempt ? '<span class="meta">(using per-app threshold only)</span>' : ""}
        </label>
      </form>`
    : "";

  const periodic = getLatestPeriodicScan(app.id);
  let periodicHtml = "";
  if (periodic) {
    let counts: Partial<ScanResult["counts"]> = {};
    try {
      const parsed = JSON.parse(periodic.scan_summary) as { counts?: ScanResult["counts"] };
      counts = parsed.counts ?? {};
    } catch {
      /* keep counts empty */
    }
    const when = formatRelative(periodic.created_at);
    const summary = periodic.error
      ? `error: ${escapeHtml(periodic.error)}`
      : `${counts.critical ?? 0} critical, ${counts.high ?? 0} high, ${counts.medium ?? 0} medium, ${counts.low ?? 0} low`;
    const stale = periodic.image_tag !== app.image_tag
      ? ` <span class="meta" style="font-size:0.7rem">(against <code>${escapeHtml(periodic.image_tag)}</code>, app now on <code>${escapeHtml(app.image_tag ?? "?")}</code>)</span>`
      : "";
    periodicHtml = `
      <p class="meta" style="margin:0.5rem 0;font-size:0.8rem">
        Last background rescan ${escapeHtml(when)} — ${summary}${stale}.
      </p>`;
  } else {
    periodicHtml = `
      <p class="meta" style="margin:0.5rem 0;font-size:0.8rem">
        No background rescan yet. The scheduler reruns Trivy daily on
        every running app's current image to surface CVEs published
        after the deploy gate ran.
      </p>`;
  }
  // Rescan is for the owner as well as the admin, same rule as rebuild.
  const rescanButton = canRescan
    ? `<form method="POST" action="/apps/${encodeURIComponent(app.id)}/rescan" style="margin:0 0 0.5rem">
          <button type="submit" class="ghost" style="font-size:0.8rem;padding:0.3rem 0.7rem">Rescan now</button>
        </form>`
    : "";

  // Rebuild is for the owner as well as the admin; the switches below stay admin-only.
  const rebuildButton = canRebuild
    ? `<form method="POST" action="/apps/${encodeURIComponent(app.id)}/rebuild" style="margin:0 0 0.5rem" data-confirm="Rebuild this app from source without cache? It can take a few minutes.">
        <button type="submit" class="ghost" style="font-size:0.8rem;padding:0.3rem 0.7rem">Rebuild (no cache)</button>
      </form>`
    : rebuildDisabledReason
      ? `<p class="meta" style="margin:0 0 0.5rem;font-size:0.8rem">${escapeHtml(rebuildDisabledReason)}</p>`
      : "";

  // Five switches, each posting to the same admin-only endpoint as before.
  // Owners see the state read-only.
  const rebuildControls = app.image_tag ? renderMaintenance(app, admin) : "";

  const latest = getLatestDeployWithScan(app.id);
  let reportHtml = '<p class="meta">No scan has run yet. Deploy the app to generate a report.</p>';
  if (latest?.scan_report) {
    try {
      const report: ScanResult = JSON.parse(latest.scan_report);
      const findings = report.findings ?? [];
      if (findings.length === 0) {
        reportHtml = `<p style="color:var(--ok)">&#10003; No findings in deploy #${latest.id} (image <code>${escapeHtml(latest.image_tag ?? "?")}</code>).</p>`;
      } else {
        const sevRank: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
        const threshRank: Record<string, number> = { none: -1, low: 1, medium: 2, high: 3, critical: 4 };
        const effectiveRank = threshRank[effective] ?? -1;

        const relevant = findings.filter(
          (f) => (sevRank[f.severity] ?? 0) >= effectiveRank && effectiveRank > 0
        );
        const below = findings.filter(
          (f) => effectiveRank <= 0 || (sevRank[f.severity] ?? 0) < effectiveRank
        );

        const showAll = effective === "none";
        const visible = showAll
          ? [...findings].sort((a, b) => (sevRank[b.severity] ?? 0) - (sevRank[a.severity] ?? 0))
          : [...relevant].sort((a, b) => (sevRank[b.severity] ?? 0) - (sevRank[a.severity] ?? 0));

        const hasImageFindings = visible.some((f) => f.source === "image");

        const makeRow = (f: Finding) => {
          const isLow = f.severity === "LOW" || f.severity === "UNKNOWN";
          const opacity = isLow ? "opacity:0.5" : "";
          return `
          <tr style="${opacity}">
            <td style="padding:0.4rem 0.6rem"><span class="badge badge-${
              f.severity === "CRITICAL" || f.severity === "HIGH"
                ? "failed"
                : "stopped"
            }" style="font-size:0.65rem">${escapeHtml(f.severity)}</span></td>
            <td style="padding:0.4rem 0.6rem;font-size:0.75rem">${escapeHtml(f.source)}</td>
            <td style="padding:0.4rem 0.6rem;font-size:0.75rem"><code>${escapeHtml(f.id)}</code></td>
            <td style="padding:0.4rem 0.6rem;font-size:0.75rem">${
              f.pkg ? `<code>${escapeHtml(f.pkg)}${f.version ? `@${escapeHtml(f.version)}` : ""}</code>` : escapeHtml(f.location ?? "")
            }</td>
            <td style="padding:0.4rem 0.6rem;font-size:0.75rem">${
              f.fixedVersion ? `<code>${escapeHtml(f.fixedVersion)}</code>` : '<span class="meta">—</span>'
            }</td>
            <td style="padding:0.4rem 0.6rem;font-size:0.75rem">${escapeHtml(f.title ?? "")}</td>
          </tr>`;
        };

        const rows = visible.slice(0, 50).map(makeRow).join("");
        const more =
          visible.length > 50
            ? `<p class="meta" style="margin-top:0.5rem">Showing first 50 of ${visible.length} findings at this threshold.</p>`
            : "";

        // Summarize below-threshold findings
        const belowCounts: Record<string, number> = {};
        for (const f of below) {
          belowCounts[f.severity] = (belowCounts[f.severity] ?? 0) + 1;
        }
        const belowParts = ["HIGH", "MEDIUM", "LOW", "UNKNOWN"]
          .filter((s) => (belowCounts[s] ?? 0) > 0)
          .map((s) => `${belowCounts[s]} ${s.toLowerCase()}`);
        const belowSummary =
          belowParts.length > 0 && !showAll
            ? `<p class="meta" style="margin-top:0.5rem;opacity:0.7">Below threshold (not shown): ${belowParts.join(", ")}.</p>`
            : "";

        const imageHint = hasImageFindings
          ? `<p class="hint" style="font-size:0.75rem;margin-top:0.5rem;opacity:0.7">
              Findings with source <strong>image</strong> come from OS packages
              in the base Docker image, not from your code. Update the base image
              tag in your Dockerfile or add <code>RUN apk upgrade</code> /
              <code>RUN apt-get update &amp;&amp; apt-get upgrade -y</code> to fix them.
            </p>`
          : "";

        reportHtml = `
          <p class="meta" style="margin-bottom:0.5rem">Deploy #${latest.id} — status <strong>${escapeHtml(report.status)}</strong> — ${report.counts.critical} critical, ${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.low} low.</p>
          ${visible.length > 0 ? `
          <div style="overflow-x:auto">
            <table style="width:100%;border-collapse:collapse;font-size:0.8rem">
              <thead>
                <tr style="text-align:left;border-bottom:1px solid var(--line)">
                  <th style="padding:0.4rem 0.6rem">Severity</th>
                  <th style="padding:0.4rem 0.6rem">Source</th>
                  <th style="padding:0.4rem 0.6rem">ID</th>
                  <th style="padding:0.4rem 0.6rem">Package / location</th>
                  <th style="padding:0.4rem 0.6rem">Fixed in</th>
                  <th style="padding:0.4rem 0.6rem">Title</th>
                </tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
          ${more}` : `<p style="color:var(--ok);margin-bottom:0.5rem">&#10003; No findings at or above the effective threshold.</p>`}
          ${belowSummary}
          ${imageHint}
        `;
      }
    } catch {
      reportHtml = '<p class="meta">Scan report could not be parsed.</p>';
    }
  }

  return `
    <div class="card" id="scan">
      <h2>Security scan</h2>
      <p class="hint" style="margin:0.5rem 0 1rem">
        Every deploy is scanned with Trivy for image vulnerabilities, secrets
        in source, and Dockerfile misconfigurations. Pick the severity at
        which a deploy should be blocked. The scan still runs when set to
        None — you'll just see findings instead of having the deploy halted.
      </p>
      <form method="POST" action="/apps/${encodeURIComponent(app.id)}/scan-threshold" style="margin-bottom:0.5rem">
        <div class="flex">
          <select name="threshold" style="flex:1">${thresholdOptions}</select>
          <button type="submit">Save</button>
        </div>
      </form>
      ${floorNote}
      ${exemptToggle}
      ${periodicHtml}
      ${rescanButton}
      ${rebuildButton}
      ${rebuildControls}
      ${reportHtml}
    </div>
  `;
}

/**
 * The app's one status, from everything the dashboard already knows:
 * the database row, Docker's live container state, the KEV term and the
 * latest deploy's scan summary.
 */
function statusOf(
  app: ReturnType<typeof listApps>[number],
  stats: AppStats | null,
  kev: AtRiskApp | undefined,
  now: number
): AppStatus {
  return appStatus({
    dbStatus: app.status,
    containerState: stats?.containerState ?? null,
    kev,
    scanSummary: getLatestDeployWithScan(app.id)?.scan_summary ?? null,
    now,
  });
}

/** The status word with a coloured dot; the reason (if any) is the tooltip. */
function renderStatusChip(s: AppStatus): string {
  const title = s.reason ? ` title="${escapeHtml(s.reason)}"` : "";
  return `<span class="st st-${s.state}"${title}><span class="dot" aria-hidden="true"></span>${escapeHtml(s.label)}</span>`;
}

/** The single security chip, linking to where the details live. Empty when there is nothing to say. */
function renderSecurityChip(appId: string, s: AppStatus): string {
  const c = s.security;
  if (!c) return "";
  const title = c.detail ? ` title="${escapeHtml(c.detail)}"` : "";
  return `<a href="/apps/${encodeURIComponent(appId)}#${c.target}" class="tag tag-${c.tone}"${title}>${escapeHtml(c.label)}</a>`;
}

function activityToneColor(tone: ActivityTone): string {
  switch (tone) {
    case "active":
      return "var(--status-success)";
    case "recent":
      return "var(--text)";
    case "idle":
    case "none":
    default:
      return "var(--text-muted)";
  }
}

/**
 * Inline SVG sparkline of hourly request counts. Bars stretch to the
 * card width via preserveAspectRatio="none" so we don't have to know
 * the column size at render time. Renders nothing when there is no
 * traffic at all — the "No traffic yet" label carries that case.
 */
function renderSparkline(buckets: number[], tone: ActivityTone): string {
  if (buckets.length === 0) return "";
  const max = buckets.reduce((m, v) => (v > m ? v : m), 0);
  if (max === 0) {
    return `<div style="height:20px;border-radius:3px;background:var(--bg);border:1px solid var(--border)" title="No requests in the last 7 days"></div>`;
  }
  const color =
    tone === "active"
      ? "var(--status-success)"
      : tone === "recent"
        ? "var(--brand)"
        : "var(--text-muted)";
  const w = buckets.length;
  const h = 24;
  const bars = buckets
    .map((c, i) => {
      if (c === 0) return "";
      const barH = Math.max(1, (c / max) * h);
      return `<rect x="${i}" y="${(h - barH).toFixed(2)}" width="0.9" height="${barH.toFixed(2)}" fill="${color}" />`;
    })
    .join("");
  return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" width="100%" height="20" style="display:block" aria-hidden="true">${bars}</svg>`;
}

function renderActivityCell(
  lastRequestAt: string | null,
  buckets: number[]
): string {
  const { label, tone } = formatActivity(lastRequestAt);
  const total = buckets.reduce((s, v) => s + v, 0);
  const tooltip = total > 0 ? `${total} requests in the last 7 days` : "";
  return `<div title="${escapeHtml(tooltip)}">
      <span class="act-label" style="color:${activityToneColor(tone)}">${escapeHtml(label)}</span>
      ${renderSparkline(buckets, tone)}
    </div>`;
}

/**
 * One app as a table row on desktop and as a card on a phone (same
 * markup, the stylesheet switches). The name links to the app page; the
 * row carries the attributes the client filter reads (data-status,
 * data-attn, data-name, data-domain).
 */
function renderAppRow(
  app: ReturnType<typeof listApps>[number],
  dashboardDomain: string,
  stats: AppStats | null = null,
  activity: { lastRequestAt: string | null; buckets: number[] } | null = null,
  status: AppStatus | null = null,
  admin = false,
  viewerId = ""
): string {
  const configured = !!(app.name && app.runtime);
  const id = encodeURIComponent(app.id);
  const displayName = app.name ?? app.id;
  const nameCell = configured
    ? `<a class="app-name" href="/apps/${id}">${escapeHtml(displayName)}</a>${renderDescriptionLine(app.description)}${
        admin ? `<div class="meta">${escapeHtml(ownerUsernameOf(app) ?? "No owner (admin only)")}</div>` : ""
      }`
    : `<a class="app-name" href="/apps/${id}"><span class="meta">Unconfigured</span></a>`;

  const domain = app.custom_domain ?? app.domain;
  const domainCell = domain
    ? `<a href="https://${encodeURI(domain)}" target="_blank" rel="noopener noreferrer">${escapeHtml(domain)} &#8599;</a>`
    : `<span class="meta">&mdash;</span>`;

  const llmsTxtUrl = dashboardDomain ? `https://${dashboardDomain}/llms.txt` : "/llms.txt";
  // S10: keys are stored hashed, so the dashboard has a key to show only for a
  // few minutes after it was made (see util/key-reveal.ts), and only to the
  // person who made it. Otherwise the instruction carries a placeholder.
  const revealedKey = viewerId ? peekKey(app.id, viewerId) : null;
  const claudeInstruction = `Fetch ${llmsTxtUrl} and deploy this project using API key ${revealedKey ?? "<paste your API key here>"}`;

  const st = status ?? statusOf(app, stats, undefined, Date.now());
  const statusCell = configured
    ? `<div class="app-status">${renderStatusChip(st)}${renderSecurityChip(app.id, st)}</div>`
    : `<span class="meta">Not deployed</span>`;

  // Runtime and memory in one cell; image size and uptime go in the tooltip.
  const resTitle = stats
    ? `Image ${formatBytes(stats.imageBytes)}, up ${formatRelative(stats.startedAt)}`
    : "";
  const resCell = configured
    ? `<span title="${escapeHtml(resTitle)}">${escapeHtml(app.runtime!)}${stats ? ` &middot; ${escapeHtml(formatBytes(stats.memoryBytes))}` : ""}</span>`
    : "";

  const activityCell =
    configured && activity ? renderActivityCell(activity.lastRequestAt, activity.buckets) : "";

  const overflowMenu = `
    <details class="overflow-menu">
      <summary aria-label="More actions for ${escapeHtml(displayName)}">&#8943;</summary>
      <div class="overflow-dropdown">
        <a href="/apps/${id}" class="overflow-item" style="text-decoration:none">${configured ? "Open app page" : "Set up"}</a>
        <button type="button" data-copy="${escapeHtml(claudeInstruction)}">Copy deploy instruction</button>
        ${
          revealedKey
            ? `<button type="button" data-copy="${escapeHtml(revealedKey)}">Copy API key</button>`
            : `<a href="/apps/${id}#access" class="overflow-item" style="text-decoration:none">Rotate API key</a>`
        }
        ${renderLifecycleMenuItems(app.id, app.status, !!app.image_tag)}
        ${renderDeleteMenuItem(app.id, confirmationName(app))}
      </div>
    </details>`;

  const key = configured ? st.state : "new";
  const attn = configured && needsAttention(st) ? "1" : "0";
  const attrs = `data-app-row data-name="${escapeHtml(displayName)}" data-domain="${escapeHtml(domain ?? "")}" data-status="${key}" data-attn="${attn}"`;

  if (!configured) {
    return `
    <tr class="app-row status-new" ${attrs}>
      <td colspan="6" class="c-name">
        ${nameCell}
        <div class="setup">
          <p class="meta" style="margin:0 0 0.5rem">Paste this in <a href="https://claude.ai/code" target="_blank" rel="noopener" style="color:var(--tx)">Claude Code</a> inside your project:</p>
          <pre style="background:var(--bg2);border:1px solid var(--line);border-radius:var(--r1);padding:0.4rem 0.6rem;margin:0 0 0.5rem;font-size:0.7rem;white-space:pre-wrap;word-break:break-all;color:var(--tx);user-select:all">${escapeHtml(claudeInstruction)}</pre>
          <button type="button" style="padding:0.25rem 0.75rem;font-size:0.8rem;width:auto" data-copy="${escapeHtml(claudeInstruction)}">Copy</button>
          ${
            revealedKey
              ? `<p class="meta" style="margin:0.5rem 0 0">This key is shown for a few minutes only and is stored as a hash. Copy it now.</p>`
              : `<p class="meta" style="margin:0.5rem 0 0">Keys are not stored in a readable form. <a href="/apps/${id}#access" style="color:var(--tx)">Rotate the key</a> to get a new one.</p>`
          }
        </div>
        <div class="c-menu">${overflowMenu}</div>
      </td>
    </tr>`;
  }

  return `
    <tr class="app-row status-${key}" ${attrs}>
      <td class="c-name">${nameCell}</td>
      <td class="c-status">${statusCell}</td>
      <td class="c-url">${domainCell}</td>
      <td class="c-res">${resCell}</td>
      <td class="c-act">${activityCell}</td>
      <td class="c-menu">${overflowMenu}</td>
    </tr>`;
}

webRoutes.get("/apps/:id/stats", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app || !app.runtime) return c.text("");
  const stats = await getAppStats(app);
  return c.html(`
    <div class="stats">
      <div><div class="stat-label">Runtime</div><div class="stat-value">${escapeHtml(app.runtime)}</div></div>
      <div><div class="stat-label">Image</div><div class="stat-value">${formatBytes(stats.imageBytes)}</div></div>
      <div><div class="stat-label">Memory</div><div class="stat-value">${formatBytes(stats.memoryBytes)}</div></div>
      <div><div class="stat-label">Uptime</div><div class="stat-value">${escapeHtml(formatRelative(stats.startedAt))}</div></div>
    </div>
  `);
});

/** The notice key shown on the app page after a lifecycle action. */
function lifecycleKey(r: LifecycleResult, ok: { changed: string; same: string }): string {
  if (r.ok) return r.changed ? ok.changed : ok.same;
  return r.code === "busy" || r.code === "quarantined" || r.code === "no_image" || r.code === "unhealthy" ? r.code : "error";
}

async function lifecycleRoute(
  c: Context<WebEnv>,
  action: "stop" | "start" | "restart",
  run: (id: string) => Promise<LifecycleResult>
) {
  const user = c.get("user");
  const id = c.req.param("id") ?? "";
  let r: LifecycleResult;
  try {
    r = await run(id);
  } catch (err) {
    console.error(`[lifecycle] ${action} ${id} failed:`, err);
    logAudit(user.id, user.username, `app_${action}_failed`, { detail: id });
    return c.redirect(`/apps/${encodeURIComponent(id)}?lc=error`);
  }
  if (r.ok && r.changed) logAudit(user.id, user.username, `app_${action === "restart" ? "restarted" : action === "stop" ? "stopped" : "started"}`, { detail: id });
  const key = lifecycleKey(r, {
    changed: action === "stop" ? "stopped" : action === "restart" ? "restarted" : "started",
    same: action === "stop" ? "stopped-noop" : "started-noop",
  });
  return c.redirect(`/apps/${encodeURIComponent(id)}?lc=${key}`);
}

webRoutes.post("/apps/:id/stop", (c) => lifecycleRoute(c, "stop", stopApp));
webRoutes.post("/apps/:id/start", (c) => lifecycleRoute(c, "start", startApp));
webRoutes.post("/apps/:id/restart", (c) => lifecycleRoute(c, "restart", restartApp));

// Delete = the trash. The name must be typed (the dialog does it in the browser,
// this checks it again). Nothing is destroyed here: that is the purge.
webRoutes.post("/apps/:id/delete", async (c) => {
  const user = c.get("user");
  const id = c.req.param("id") ?? "";
  if (!getApp(id)) return c.redirect("/");
  const body = await c.req.parseBody();
  const r = await trashApp(id, body["confirm"]).catch((err) => {
    console.error(`[lifecycle] delete ${id} failed:`, err);
    return null;
  });
  if (!r) return c.redirect(`/apps/${encodeURIComponent(id)}?lc=error`);
  if (!r.ok) {
    if (r.code === "confirm") return c.text(r.message, failureStatus(r.code));
    return c.redirect(`/apps/${encodeURIComponent(id)}?lc=${r.code === "busy" ? "busy" : "error"}`);
  }
  logAudit(user.id, user.username, "app_deleted", { detail: `${id}: moved to the trash` });
  return c.redirect("/?trashed=1");
});

webRoutes.post("/apps/:id/restore", async (c) => {
  const user = c.get("user");
  const id = c.req.param("id") ?? "";
  const r = await restoreFromTrash(id);
  if (r.ok) logAudit(user.id, user.username, "app_restored", { detail: `${id}: restored from the trash (stopped)` });
  return c.redirect(r.ok ? `/apps/${encodeURIComponent(id)}` : "/");
});

// "Delete now": only an administrator, only from the trash, name typed again.
webRoutes.post("/apps/:id/purge", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/?forbidden=1");
  const id = c.req.param("id") ?? "";
  const body = await c.req.parseBody();
  const r = await purgeApp(id, { confirm: body["confirm"] }).catch((err) => {
    console.error(`[lifecycle] purge ${id} failed:`, err);
    return null;
  });
  if (r && !r.ok && r.code === "confirm") return c.text(r.message, failureStatus(r.code));
  if (r?.ok) logAudit(user.id, user.username, "app_purged", { detail: `${id}: removed for good (delete now)` });
  return c.redirect("/");
});

/**
 * The API-key card on the Access tab (S10, S11). A stored key cannot be shown;
 * a new one is shown here once, for a few minutes, to the person who made it.
 */
function renderApiKeyCard(app: App, revealed: string | null): string {
  const id = encodeURIComponent(app.id);
  const hint = app.api_key_hint ? `<code>${escapeHtml(`rwy_…${app.api_key_hint}`)}</code>` : "";
  const overlap = previousKeyActive(app)
    ? `<p class="meta" style="margin:0.75rem 0 0">The previous key still works until ${escapeHtml(app.prev_key_expires_at ?? "")} UTC.
         <form method="POST" action="/apps/${id}/key/end-overlap" style="display:inline"><button type="submit" class="ghost" style="width:auto;padding:0.2rem 0.6rem">End it now</button></form></p>`
    : "";
  const fresh = revealed
    ? `<div class="notice" style="border:1px solid var(--ok);border-radius:var(--r1);padding:0.75rem;margin:0.75rem 0">
         <strong>New key. Copy it now: it is not shown again.</strong>
         <pre style="background:var(--bg2);border:1px solid var(--line);border-radius:var(--r1);padding:0.5rem 0.6rem;margin:0.5rem 0;word-break:break-all;white-space:pre-wrap;user-select:all">${escapeHtml(revealed)}</pre>
         <button type="button" style="width:auto;padding:0.25rem 0.75rem;font-size:0.8rem" data-copy="${escapeHtml(revealed)}">Copy key</button>
         <form method="POST" action="/apps/${id}/key/hide" style="display:inline"><button type="submit" class="ghost" style="width:auto;padding:0.25rem 0.75rem;font-size:0.8rem">I have copied it</button></form>
       </div>`
    : "";
  return `
            <div class="card" id="api-key">
              <h2>API key</h2>
              <p class="hint" style="margin:0.5rem 0 0.75rem">
                The key that lets a script, a CI job or an agent deploy this app.
                It is kept as a one-way hash, so an existing key cannot be shown again${hint ? ` (yours ends in ${hint})` : ""}.
                Lost it, or shared it where you should not have? Rotate it.
              </p>
              ${fresh}
              <form method="POST" action="/apps/${id}/key/rotate">
                <div class="flex" style="gap:0.5rem;flex-wrap:wrap;align-items:center">
                  <label for="key-grace" class="meta">Old key</label>
                  <select id="key-grace" name="grace" style="width:auto">
                    <option value="0">stops working now</option>
                    <option value="60">keeps working for 1 hour</option>
                    <option value="1440">keeps working for 24 hours</option>
                    <option value="10080">keeps working for 7 days</option>
                  </select>
                  <button type="submit">Rotate key</button>
                </div>
              </form>
              ${overlap}
            </div>
`;
}

webRoutes.post("/apps/:id/key/rotate", async (c) => {
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  // requireAppAccess has already limited /apps/:id/* to admins and the owner.
  if (!app || !appVisibleTo(user, app)) return c.redirect("/?forbidden=1");
  const body = await c.req.parseBody();
  const raw = Number(body["grace"]);
  const grace = [0, 60, 1440, 10080].includes(raw) ? raw : 0;
  const rotated = rotateAppKey(app.id, grace);
  if (!rotated) return c.redirect("/?forbidden=1");
  rememberKey(app.id, user.id, rotated.key);
  logAudit(user.id, user.username, "app_key_rotated", {
    detail: `${app.id} overlap ${grace} min${isAppOwner(user, app) ? "" : " (by administrator)"}`,
  });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}#access`);
});

webRoutes.post("/apps/:id/key/end-overlap", (c) => {
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app || !appVisibleTo(user, app)) return c.redirect("/?forbidden=1");
  if (revokePreviousKey(app.id)) {
    logAudit(user.id, user.username, "app_key_overlap_ended", { detail: app.id });
  }
  return c.redirect(`/apps/${encodeURIComponent(app.id)}#access`);
});

webRoutes.post("/apps/:id/key/hide", (c) => {
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app || !appVisibleTo(user, app)) return c.redirect("/?forbidden=1");
  if (peekKey(app.id, user.id)) forgetKey(app.id);
  return c.redirect(`/apps/${encodeURIComponent(app.id)}#access`);
});

// ── App detail (env vars + volumes) ─────────────────────

webRoutes.get("/apps/:id", async (c) => {
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const admin = isAdmin(user);
  const now = Date.now();
  const stats = app.runtime ? await getAppStats(app).catch(() => null) : null;
  const kev = collectAtRisk([app]).get(app.id);
  const status = statusOf(app, stats, kev, now);
  const running = activeRebuildRun();
  const blockedReason =
    rebuildBlockedReason(app) ??
    (running ? "A rebuild is already running. Only one runs at a time." : null);
  const canRebuild = mayRebuild(user, app) && blockedReason === null;
  const canRescan = mayRescan(user, app) && rescanBlockedReason(app) === null && activeRescan() === null;
  const rescanFlag = c.req.query("rescan");
  const rescanNote =
    rescanFlag === "busy"
      ? '<div class="error">A rescan is already running. Only one runs at a time; try again when it is done.</div>'
      : rescanFlag === "blocked"
        ? `<div class="error">${escapeHtml(rescanBlockedReason(app) ?? "This app cannot be rescanned right now.")}</div>`
        : "";
  const rebuildFlag = c.req.query("rebuild");
  const rebuildNote =
    rebuildFlag === "busy"
      ? '<div class="error">A rebuild is already running. Only one runs at a time; try again when it is done.</div>'
      : rebuildFlag === "blocked"
        ? `<div class="error">${escapeHtml(rebuildBlockedReason(app) ?? "This app cannot be rebuilt yet.")}</div>`
        : "";
  const appUrlHost = app.custom_domain || app.domain;
  const lastDeploy = getLatestDeploys(app.id, 1)[0];

  const env = getEnvVars(app.id);
  const volumes = getVolumes(app.id);
  const allSkills = listEnabledSkills();
  const selectedSkillIds = new Set(getAppSkillIds(app.id));
  const saved = c.req.query("saved");
  const rollbackError = c.req.query("rollback_error");
  const domainError = c.req.query("domain_error");
  const domainErrorMessage =
    domainError === "conflict"
      ? "That domain is already used by another app."
      : domainError === "reserved"
        ? "That domain is reserved for the control plane or for automatic subdomains."
        : domainError === "format"
          ? "That isn't a valid domain name."
          : null;

  const envRows = Object.entries(env)
    .map(
      ([key, value]) => `
      <tr>
        <td style="padding:0.5rem 0.75rem"><code>${escapeHtml(key)}</code></td>
        <td style="padding:0.5rem 0.75rem">
          <code class="secret-value">••••••••</code>
          <button type="button" class="ghost" style="padding:0.15rem 0.4rem;font-size:0.7rem;margin-left:0.25rem" data-toggle-secret data-url="/apps/${encodeURIComponent(app.id)}/env/${encodeURIComponent(key)}/value">Show</button>
        </td>
        <td style="padding:0.5rem 0.75rem">
          <form method="POST" action="/apps/${encodeURIComponent(app.id)}/env/${encodeURIComponent(key)}/delete" style="margin:0" data-confirm="Delete ${escapeHtml(key)}? The app loses it at its next deploy; the value cannot be recovered.">
            <button class="danger" type="submit" style="padding:0.25rem 0.5rem;font-size:0.75rem">Delete</button>
          </form>
        </td>
      </tr>`
    )
    .join("");

  const volRows = volumes
    .map(
      (v) => `
      <tr>
        <td style="padding:0.5rem 0.75rem"><code>${escapeHtml(v.mount_path)}</code></td>
        <td style="padding:0.5rem 0.75rem" class="meta">${escapeHtml(v.created_at)}</td>
        <td style="padding:0.5rem 0.75rem">
          <form method="POST" action="/apps/${encodeURIComponent(app.id)}/volumes/delete" style="margin:0">
            <input type="hidden" name="mount_path" value="${escapeHtml(v.mount_path)}" />
            <button class="danger" type="submit" style="padding:0.25rem 0.5rem;font-size:0.75rem">Delete</button>
          </form>
        </td>
      </tr>`
    )
    .join("");

  return c.html(
    layout(
      app.name ?? "App",
      `
      <p class="crumb"><a href="/">&larr; Apps</a></p>
      <header class="app-head">
        <div class="app-head-top">
          <h1>${escapeHtml(app.name ?? app.id)}</h1>
          ${renderStatusChip(status)}
          ${renderSecurityChip(app.id, status)}
        </div>
        <p class="app-head-meta meta">
          ${appUrlHost ? `<a href="https://${escapeHtml(appUrlHost)}" target="_blank" rel="noopener noreferrer">${escapeHtml(appUrlHost)} &#8599;</a>` : "No domain yet"}
          ${app.runtime ? `<span>${escapeHtml(app.runtime)}</span>` : ""}
          <span>${lastDeploy ? `Last deploy ${escapeHtml(formatRelative(lastDeploy.created_at))}` : "Not deployed yet"}</span>
          ${admin ? `<span>${ownerUsernameOf(app) ? `Owner ${escapeHtml(ownerUsernameOf(app)!)}` : "No owner (admin only)"}</span>` : ""}
        </p>
        ${renderDescriptionBlock(app.id, app.description, true)}
        ${renderAppActions(app.id, app.status, !!app.image_tag, confirmationName(app))}
      </header>
      ${renderLifecycleNote(c.req.query("lc"))}
      ${renderStoppedBanner(app, fmtUtc)}
      ${renderDeleteDialog()}
      ${saved ? '<div class="card" style="border-color:var(--ok);color:var(--ok)">Saved.</div>' : ""}
      ${rebuildNote}
      ${rescanNote}
      ${
        kev
          ? renderKevBlock({
              app: { id: app.id, name: app.name ?? app.id },
              kev,
              now,
              canRebuild,
              rebuildDisabledReason: mayRebuild(user, app) ? blockedReason : "Only the app's owner or an admin can rebuild it.",
              canRescan,
              isAdmin: admin,
            })
          : ""
      }
      ${rollbackError ? `<div class="card" style="border-color:var(--err);color:var(--err)"><strong>Rollback failed:</strong> ${escapeHtml(rollbackError)}</div>` : ""}

      <div class="tabs">
        <input type="radio" name="app-tab" id="tab-deploys" checked />
        <label for="tab-deploys">Deploys</label>
        <input type="radio" name="app-tab" id="tab-security" />
        <label for="tab-security">Security${status.security && status.security.tone !== "ok" && status.security.tone !== "neutral" ? ' <span class="tab-dot" aria-label="needs attention"></span>' : ""}</label>
        <input type="radio" name="app-tab" id="tab-config" />
        <label for="tab-config">Config</label>
        <input type="radio" name="app-tab" id="tab-access" />
        <label for="tab-access">Access</label>

        <div class="tab-panels" style="width:100%">
          <!-- ── Deploys tab ────────────────────────── -->
          <div class="tab-panel panel-deploys">
            ${renderRebuildLine(rebuildLine(listRebuildRuns(10), app.id, running), app.id, (iso) => (iso ? formatRelative(iso) : ""))}
            ${renderDeployHistory(app)}
          </div>

          <!-- ── Security tab ───────────────────────── -->
          <div class="tab-panel panel-security">
            ${renderQuarantineSection(app, admin)}
            ${renderScanSection(app, admin, canRebuild, mayRebuild(user, app) ? blockedReason : null, canRescan)}
          </div>

          <!-- ── Access tab ─────────────────────────── -->
          <div class="tab-panel panel-access">
            ${renderApiKeyCard(app, peekKey(app.id, user.id))}
            <div class="card">
              <h2>Custom domain</h2>
              <p class="hint" style="margin:0.5rem 0 1rem">
                Point a CNAME or A record to the Runway server, then enter the domain here.
                Traefik will issue a Let's Encrypt certificate automatically.
              </p>
              ${domainErrorMessage ? `<div class="error" style="margin-bottom:0.75rem">${escapeHtml(domainErrorMessage)}</div>` : ""}
              <form method="POST" action="/apps/${encodeURIComponent(app.id)}/domain">
                <div class="flex">
                  <input type="text" name="custom_domain" value="${escapeHtml(app.custom_domain ?? "")}" placeholder="app.example.com" style="flex:1" />
                  <button type="submit">Save</button>
                </div>
              </form>
            </div>

            ${(() => {
              const cf = currentCf();
              const serve = canServeOldNames(app, cf);
              const plan = computeOldNamePlan();
              return renderOldNamesCard({
                appId: app.id,
                target: primaryHost(app),
                names: listOldNamesForApp(app.id).map((n) => ({ host: n.host, mode: n.mode, effective: servedOldNamesFor(app.id).includes(n.host) ? "serve" : "redirect" })),
                error: c.req.query("old_name_error"),
                answeredBy: plan.useRedirector ? "redirector" : "gateway",
                portsNote: plan.anyNames && !plan.useRedirector && cf.enabled ? "Old names exist, so ports 80/443 stay open on the gateway for now (see Domains)." : null,
                canServe: serve.ok,
                serveWhyNot: serve.ok ? undefined : OLD_NAME_MESSAGES[serve.error],
              });
            })()}

            <div class="card">
              <h2>Basic auth</h2>
              <p class="hint" style="margin:0.5rem 0 1rem">
                Put HTTP basic auth in front of this app at the gateway. The password needs at least 12 characters.
                Only wrong passwords are counted: after 5 from one address that address is locked out for a while. A correct login is never limited, and a browser that logged in is trusted for 30 days.
              </p>
              ${
                c.req.query("error") === "basic_auth_password"
                  ? '<div class="error">That password is too short. Use at least 12 characters (and at most 72 bytes).</div>'
                  : c.req.query("error") === "basic_auth_username"
                    ? '<div class="error">The username may only contain letters, digits and . _ - @</div>'
                    : ""
              }
              <form method="POST" action="/apps/${encodeURIComponent(app.id)}/basic-auth">
                <label style="display:flex;align-items:center;gap:0.5rem;margin-bottom:0.75rem">
                  <input type="checkbox" name="enabled" value="1"${app.basic_auth_enabled ? " checked" : ""} data-feature-toggle />
                  Require basic auth
                </label>
                <div class="feature-body${app.basic_auth_enabled ? "" : " disabled"}">
                  <div class="flex" style="margin-bottom:0.5rem">
                    <input type="text" name="username" value="${escapeHtml(app.basic_auth_username ?? "")}" placeholder="username" autocomplete="off" style="flex:1" />
                    <input type="password" name="password" placeholder="${app.basic_auth_enabled ? "leave blank to keep" : "password (12+ characters)"}" autocomplete="new-password" style="flex:1" />
                  </div>
                </div>
                <button type="submit" style="margin-top:0.5rem">Save</button>
              </form>
            </div>

            ${isCfEnabled() ? renderAppAccessCard(app, isAdmin(user), c.req.query("error")) : ""}
            ${isCfEnabled() ? renderPublicPathsSection(app, isAdmin(user), c.req.query("error")) : ""}
            ${isCfEnabled() ? renderLearningSection(app, learningView(app), isAdmin(user), c.req.query("error")) : ""}

            <div class="card" id="sso">
              <h2>SSO protection</h2>
              <p class="hint" style="margin:0.5rem 0 1rem">
                Protect this app with Single Sign-On, on its Runway address and on its custom domain.${app.sso_enabled && app.basic_auth_enabled ? ' <strong style="color:var(--status-warn)">SSO takes precedence over basic auth.</strong>' : ""}
              </p>
              <form method="POST" action="/apps/${encodeURIComponent(app.id)}/sso">
                <label style="display:flex;align-items:center;gap:0.5rem;margin-bottom:0.75rem">
                  <input type="checkbox" name="enabled" value="1"${app.sso_enabled ? " checked" : ""} data-feature-toggle />
                  Enable SSO
                </label>
                <div class="feature-body${app.sso_enabled ? "" : " disabled"}">
                  <h3 style="margin:0 0 0.5rem;font-size:0.85rem">Allowed emails</h3>
                  ${(() => {
                    const emails = getAppAllowedEmails(app.id);
                    return emails.length > 0
                      ? `<div style="margin-bottom:0.5rem">${emails.map((e) =>
                          `<div style="display:flex;align-items:center;gap:0.5rem;margin-bottom:0.25rem">
                            <code style="flex:1;font-size:0.8rem">${escapeHtml(e)}</code>
                            <button type="submit" class="ghost" formaction="/apps/${encodeURIComponent(app.id)}/sso/email/delete" formmethod="post" name="email" value="${escapeHtml(e)}" style="font-size:0.7rem;padding:0.15rem 0.4rem;color:var(--status-error)">&times;</button>
                          </div>`
                        ).join("")}</div>`
                      : '<p class="meta" style="margin-bottom:0.5rem;font-size:0.8rem">No emails in allow list.</p>';
                  })()}
                  <div class="flex">
                    <input type="email" name="new_email" placeholder="user@example.com" style="flex:1" />
                  </div>
                </div>
                <button type="submit" style="margin-top:0.5rem">Save</button>
              </form>
            </div>
          </div>

          <!-- ── Config tab ─────────────────────────── -->
          <div class="tab-panel panel-config">
            <div class="card">
              <h2>Health check</h2>
              <p class="hint" style="margin:0.5rem 0 1rem">
                HTTP path to probe inside the container every 30 seconds. Leave empty to disable.
                Takes effect on the next deploy.
              </p>
              <form method="POST" action="/apps/${encodeURIComponent(app.id)}/healthcheck">
                <div class="flex">
                  <input type="text" name="path" value="${escapeHtml(app.health_check_path ?? "")}" placeholder="/health" style="flex:1" />
                  <button type="submit">Save</button>
                </div>
              </form>
            </div>

            ${renderHardening(app, admin)}

            ${admin ? renderOwnerCard(app, ownerUsernameOf(app), listUsers().map((u) => ({ id: u.id, username: u.username, role: u.role }))) : ""}

            <div class="card">
              <h2>Environment variables</h2>
              <p class="hint" style="margin:0.5rem 0 1rem">
                Set secrets and configuration here. Changes take effect on the next deploy.
              </p>
              ${
                Object.keys(env).length > 0
                  ? `<div style="overflow-x:auto;margin-bottom:1rem">
                      <table style="width:100%;border-collapse:collapse;font-size:0.85rem">
                        <thead>
                          <tr style="text-align:left;border-bottom:1px solid var(--line)">
                            <th style="padding:0.5rem 0.75rem">Key</th>
                            <th style="padding:0.5rem 0.75rem">Value</th>
                            <th style="padding:0.5rem 0.75rem"></th>
                          </tr>
                        </thead>
                        <tbody>${envRows}</tbody>
                      </table>
                    </div>`
                  : '<p class="meta" style="margin-bottom:1rem">No environment variables set.</p>'
              }
              <form method="POST" action="/apps/${encodeURIComponent(app.id)}/env">
                <div class="flex">
                  <input type="text" name="key" placeholder="KEY" pattern="[A-Za-z_][A-Za-z0-9_]*" required style="width:12rem" />
                  <input type="text" name="value" placeholder="value" required style="flex:1" />
                  <button type="submit">Add</button>
                </div>
              </form>
            </div>

            <div class="card">
              <h2>Persistent volumes</h2>
              <p class="hint" style="margin:0.5rem 0 1rem">
                Mount paths inside the container that persist across redeploys.
                Data is stored in named Docker volumes. Changes take effect on the next deploy.
              </p>
              ${
                volumes.length > 0
                  ? `<div style="overflow-x:auto;margin-bottom:1rem">
                      <table style="width:100%;border-collapse:collapse;font-size:0.85rem">
                        <thead>
                          <tr style="text-align:left;border-bottom:1px solid var(--line)">
                            <th style="padding:0.5rem 0.75rem">Mount path</th>
                            <th style="padding:0.5rem 0.75rem">Added</th>
                            <th style="padding:0.5rem 0.75rem"></th>
                          </tr>
                        </thead>
                        <tbody>${volRows}</tbody>
                      </table>
                    </div>`
                  : '<p class="meta" style="margin-bottom:1rem">No volumes configured.</p>'
              }
              <form method="POST" action="/apps/${encodeURIComponent(app.id)}/volumes">
                <div class="flex">
                  <input type="text" name="mount_path" placeholder="/app/data" pattern="/.*" required style="flex:1" />
                  <button type="submit">Add</button>
                </div>
              </form>
            </div>

            <div class="card">
              <h2>Suggested skills</h2>
              <p class="hint" style="margin:0.5rem 0 1rem">
                Select the skills most relevant to this app. Suggestions only —
                Claude Code still sees every enabled skill via the MCP server,
                but the agent uses this list to prioritize what to read first
                for this app.
              </p>
              ${
                allSkills.length === 0
                  ? '<p class="meta">No skills available yet. Built-ins ship with Runway; admins can add custom ones from the Skills page.</p>'
                  : `<form method="POST" action="/apps/${encodeURIComponent(app.id)}/skills">
                      <div style="display:flex;flex-direction:column;gap:0.4rem;margin-bottom:0.75rem">
                        ${allSkills
                          .map(
                            (s) => `
                          <label style="display:flex;gap:0.6rem;align-items:flex-start;font-size:0.85rem;cursor:pointer">
                            <input type="checkbox" name="skill_ids" value="${escapeHtml(s.id)}" ${selectedSkillIds.has(s.id) ? "checked" : ""} style="margin-top:0.2rem" />
                            <span>
                              <strong>${escapeHtml(s.name)}</strong>
                              <span class="meta" style="margin-left:0.5rem;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.04em">${escapeHtml(s.layer)}</span>
                              ${s.description ? `<br /><span class="meta" style="font-size:0.8rem">${escapeHtml(s.description)}</span>` : ""}
                            </span>
                          </label>`,
                          )
                          .join("")}
                      </div>
                      <button type="submit">Save suggestions</button>
                    </form>`
              }
            </div>
          </div>
        </div>
      </div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: admin }
    )
  );
});

webRoutes.post("/apps/:id/domain", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const raw = (body["custom_domain"] as string | undefined) ?? "";
  const validation = validateCustomDomain(raw, app.id);
  if (!validation.ok) {
    return c.redirect(
      `/apps/${encodeURIComponent(app.id)}?domain_error=${validation.error}`
    );
  }
  const updated = updateApp(app.id, { custom_domain: validation.domain });
  if (updated?.domain) {
    await writeAppRoute({
      appId: updated.id,
      containerName: appContainerName(updated.id),
      domain: updated.domain,
      customDomain: updated.custom_domain,
      port: updated.port,
      basicAuth: appBasicAuth(updated),
      ssoEnabled: !!updated.sso_enabled,
    });
  }
  // Old names redirect to the app's current name, which just changed.
  await syncOldNames();
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1`);
});

webRoutes.post("/apps/:id/old-names", async (c) => {
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const done = await saveOldName(app, String(body["host"] ?? ""), body["serve"] === "1" ? "serve" : "redirect", { admin: isAdmin(user) });
  if (!done.ok) return c.redirect(`/apps/${encodeURIComponent(app.id)}?old_name_error=${done.error}#old-names`);
  logAudit(user.id, user.username, "old_name_saved", { detail: `app=${app.id} host=${done.host}${body["serve"] === "1" ? " mode=serve" : ""}` });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#old-names`);
});

webRoutes.post("/apps/:id/old-names/delete", async (c) => {
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const done = await deleteOldName(app, String(body["host"] ?? ""));
  if (!done.ok) return c.redirect(`/apps/${encodeURIComponent(app.id)}?old_name_error=not_found#old-names`);
  logAudit(user.id, user.username, "old_name_removed", { detail: `app=${app.id} host=${done.host}` });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#old-names`);
});

webRoutes.post("/apps/:id/rollback/:deployId", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const deployId = parseInt(c.req.param("deployId"), 10);
  if (Number.isNaN(deployId)) {
    return c.redirect(`/apps/${encodeURIComponent(app.id)}?error=bad_deploy_id#deploys`);
  }
  try {
    await rollbackApp(app, deployId);
    return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#deploys`);
  } catch (err: any) {
    const msg = encodeURIComponent(err?.message ?? "rollback failed");
    return c.redirect(
      `/apps/${encodeURIComponent(app.id)}?rollback_error=${msg}#deploys`
    );
  }
});

webRoutes.get("/apps/:id/source", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");

  const deployParam = c.req.query("deploy");
  let ref = null as ReturnType<typeof latestSource>;
  let suffix = "source";
  if (deployParam !== undefined) {
    const deployId = parseInt(deployParam, 10);
    if (!Number.isInteger(deployId) || deployId < 1) {
      return c.redirect(`/apps/${encodeURIComponent(app.id)}?error=bad_deploy_id#deploys`);
    }
    ref = sourceForDeploy(app.id, deployId);
    suffix = `deploy-${deployId}`;
  } else {
    ref = latestSource(app.id);
  }
  if (!ref) {
    return c.redirect(`/apps/${encodeURIComponent(app.id)}?error=no_source#deploys`);
  }

  let buf: Buffer;
  try {
    buf = await readFile(ref.path);
  } catch {
    return c.redirect(`/apps/${encodeURIComponent(app.id)}?error=no_source#deploys`);
  }
  const base = slugify(app.name ?? app.id) || app.id;
  // Reading the source is as sensitive as it is through the API (AUDITED_READS there): who took it, and when.
  const user = c.get("user");
  logAudit(user.id, user.username, "source_downloaded", { detail: `app=${app.id} ${suffix}` });
  c.header("Content-Type", "application/x-tar");
  c.header("Content-Length", String(ref.bytes));
  c.header("Content-Disposition", `attachment; filename="${base}-${suffix}.tar"`);
  return c.body(new Uint8Array(buf));
});

webRoutes.post("/apps/:id/basic-auth", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const enabled = body["enabled"] === "1";
  const username = ((body["username"] as string | undefined) ?? "").trim();
  const password = (body["password"] as string | undefined) ?? "";

  let patch: Parameters<typeof updateApp>[1];
  if (!enabled) {
    patch = {
      basic_auth_enabled: 0,
      basic_auth_username: null,
      basic_auth_htpasswd: null,
    };
  } else {
    if (!username || !/^[A-Za-z0-9._\-@]+$/.test(username)) {
      return c.redirect(
        `/apps/${encodeURIComponent(app.id)}?error=basic_auth_username#basic-auth`
      );
    }
    // Empty password while already enabled keeps the existing hash
    // (lets users rename or leave untouched without re-entering it).
    const keepExisting =
      password.length === 0 && app.basic_auth_enabled && app.basic_auth_htpasswd;
    // Only a password being set or changed is held to the rule; a kept hash is not.
    if (!keepExisting && checkBasicAuthPassword(password) !== null) {
      return c.redirect(
        `/apps/${encodeURIComponent(app.id)}?error=basic_auth_password#basic-auth`
      );
    }
    patch = {
      basic_auth_enabled: 1,
      basic_auth_username: username,
      basic_auth_htpasswd: keepExisting
        ? app.basic_auth_htpasswd
        : buildHtpasswd(username, password),
    };
  }

  const updated = updateApp(app.id, patch);
  if (updated?.domain) {
    await writeAppRoute({
      appId: updated.id,
      containerName: appContainerName(updated.id),
      domain: updated.domain,
      customDomain: updated.custom_domain,
      port: updated.port,
      basicAuth: appBasicAuth(updated),
      ssoEnabled: !!updated.sso_enabled,
    });
  }
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1`);
});

webRoutes.post("/apps/:id/scan-threshold", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const threshold = body["threshold"] as string | undefined;
  if (isValidThreshold(threshold)) {
    updateApp(app.id, { scan_threshold: threshold });
  }
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#scan`);
});

/**
 * Rescan one app's current image with Trivy. An admin, or the app's owner:
 * requireAppAccess already turns every other member away for /apps/:id/*,
 * and mayRescan() says the same again here so the rule survives a
 * reordering of the middleware. An app without an owner is admin-only.
 * One manual rescan at a time for everybody (it runs inline and Trivy is
 * heavy); every rescan is audited.
 */
webRoutes.post("/apps/:id/rescan", async (c) => {
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app || !mayRescan(user, app)) return c.redirect("/?forbidden=1");
  const back = (flag: string) => c.redirect(`/apps/${encodeURIComponent(app.id)}?rescan=${flag}#scan`);
  if (rescanBlockedReason(app)) return back("blocked");
  if (!tryBeginRescan(app.id)) return back("busy");
  try {
    // Run inline so the page reload reflects the new periodic-scan row.
    await rescanApp(app);
  } finally {
    endRescan(app.id);
  }
  logAudit(user.id, user.username, "app_rescanned", {
    detail: `${app.id}${isAdmin(user) ? "" : " (by owner)"}`,
  });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#scan`);
});

webRoutes.post("/apps/:id/scan-floor-exempt", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const exempt = body["exempt"] === "1" ? 1 : 0;
  updateApp(app.id, { scan_floor_exempt: exempt });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#scan`);
});

webRoutes.post("/apps/:id/sso", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const enabled = body["enabled"] === "1" ? 1 : 0;
  const newEmail = ((body["new_email"] as string | undefined) ?? "").trim().toLowerCase();

  updateApp(app.id, { sso_enabled: enabled });
  if (newEmail && newEmail.includes("@")) {
    addAppAllowedEmail(app.id, newEmail);
  }

  const updated = getApp(app.id);
  if (updated?.domain) {
    await writeAppRoute({
      appId: updated.id,
      containerName: appContainerName(updated.id),
      domain: updated.domain,
      customDomain: updated.custom_domain,
      port: updated.port,
      basicAuth: appBasicAuth(updated),
      ssoEnabled: !!updated.sso_enabled,
    });
  }
  await syncOldNames(); // SSO on: old names redirect instead of serving
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#sso`);
});

/**
 * Cloudflare Access for one app. Making an app public is the risky direction,
 * so only an administrator may do it; an owner may switch Access back on and
 * narrow the e-mail domains. The change reaches Cloudflare with the next sync
 * (a few seconds: the route write below triggers it).
 */
webRoutes.post("/apps/:id/cf-access", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const wantOn = body["enabled"] === "1";
  if (!wantOn && !isAdmin(user)) return c.redirect(`/apps/${encodeURIComponent(app.id)}?error=cf_admin#cloudflare`);
  const typed = String(body["domains"] ?? "").split(/[\s,;]+/).filter(Boolean);
  const domains = parseEmailDomains(typed.join(","));
  if (domains.length !== typed.length) return c.redirect(`/apps/${encodeURIComponent(app.id)}?error=cf_domains#cloudflare`);
  // The app's own list may only narrow the instance list; widening it, and any public mail domain, is refused.
  const allowed = checkAppAccessDomains(domains, { isAdmin: isAdmin(user), current: parseEmailDomains(app.cf_access_domains ?? "") });
  if (!allowed.ok) return c.redirect(`/apps/${encodeURIComponent(app.id)}?error=cf_domains_${allowed.error}#cloudflare`);
  updateApp(app.id, { cf_access: wantOn ? 1 : 0, cf_access_domains: domains.join(",") || null });
  logAudit(user.id, user.username, "app_cf_access_changed", {
    detail: `app=${app.id} access=${wantOn ? "on" : "off (public)"} domains=${domains.join(",") || "inherited"}`,
  });
  // Rewrite the route (and so wake the reconciler); that is also what puts the JWT check in or takes it out.
  if (app.domain) {
    await writeAppRoute({
      appId: app.id,
      containerName: appContainerName(app.id),
      domain: app.domain,
      customDomain: app.custom_domain,
      port: app.port,
      basicAuth: appBasicAuth(app),
      ssoEnabled: !!app.sso_enabled,
    });
  }
  // Making the app non-public turns "serve" old names into redirects: write those routes now.
  await syncOldNames();
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#cloudflare`);
});

/** Public paths of one app (outside Access, own check in the app), optionally for an IP list only. Administrators only. */
webRoutes.post("/apps/:id/public-paths", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const back = (q: string) => c.redirect(`/apps/${encodeURIComponent(app.id)}?${q}#public-paths`);
  if (!isAdmin(user)) return back("error=cf_admin");
  const body = await c.req.parseBody();
  const lines = (k: string) => String(body[k] ?? "").split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean);
  const paths = checkPublicPaths(lines("paths"));
  if (!paths.ok) return back(`error=pp_${paths.error}`);
  const ips = checkIpRanges(lines("ip_ranges"));
  if (!ips.ok) return back(`error=pp_${ips.error}`);
  const updated = updateApp(app.id, {
    public_paths: paths.paths.length ? JSON.stringify(paths.paths) : null,
    public_ip_ranges: paths.paths.length && ips.ranges.length ? JSON.stringify(ips.ranges) : null,
  });
  logAudit(user.id, user.username, "app_public_paths_changed", { detail: publicPathsAuditDetail(updated ?? app) });
  routesChanged();
  return back("saved=1");
});

/** Learning mode for the IP list of the public paths. Administrators only; every handler answers with the same redirect shape. */
function learnRoute(action: "start" | "stop" | "lock") {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return async (c: any) => {
    if (!isCfEnabled()) return c.redirect("/");
    const user = c.get("user");
    const app = getApp(c.req.param("id") ?? "");
    if (!app) return c.redirect("/");
    const back = (q: string) => c.redirect(`/apps/${encodeURIComponent(app.id)}?${q}#public-learn`);
    if (!isAdmin(user)) return back("error=cf_admin");
    const body = await c.req.parseBody({ all: true });
    const one = (k: string) => String(Array.isArray(body[k]) ? body[k][0] : (body[k] ?? ""));
    const actor = { userId: user.id, username: user.username };
    if (action === "start") {
      const hours = checkLearnHours(one("hours"));
      if (!hours.ok) return back(`error=pl_${hours.error}`);
      const mode = checkMode(one("mode"));
      if (!mode.ok) return back(`error=pl_${mode.error}`);
      const min = checkMinRequests(one("min_requests"));
      if (!min.ok) return back(`error=pl_${min.error}`);
      const r = await startLearning(app, { hours: hours.hours, mode: mode.mode, minRequests: min.min }, actor);
      return r.ok ? back("saved=1") : back(`error=pl_${r.error}`);
    }
    if (action === "stop") {
      if (!stopLearning(app, actor) && !dismissProposal(app, actor)) return back("error=pl_not_learning");
      return back("saved=1");
    }
    const raw = body["range"];
    const chosen = raw === undefined ? [] : (Array.isArray(raw) ? raw : [raw]).map(String);
    const r = lockProposal(app, chosen, actor);
    return r.ok ? back("saved=1") : back(`error=pl_${r.error}`);
  };
}
webRoutes.post("/apps/:id/public-paths/learn/start", learnRoute("start"));
webRoutes.post("/apps/:id/public-paths/learn/stop", learnRoute("stop"));
webRoutes.post("/apps/:id/public-paths/learn/lock", learnRoute("lock"));
webRoutes.post("/apps/:id/public-paths/refused/add", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const back = (q: string) => c.redirect(`/apps/${encodeURIComponent(app.id)}?${q}#public-learn`);
  if (!isAdmin(user)) return back("error=cf_admin");
  const body = await c.req.parseBody();
  const r = addRefusedAddress(app, String(body["ip"] ?? ""), { userId: user.id, username: user.username });
  return r.ok ? back("saved=1") : back(`error=pl_${r.error === "too_many" ? "too_many" : "no_proposal"}`);
});

webRoutes.post("/apps/:id/sso/email/delete", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const email = (body["email"] as string | undefined) ?? "";
  removeAppAllowedEmail(app.id, email);
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#sso`);
});

webRoutes.post("/apps/:id/healthcheck", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const path = (body["path"] as string | undefined)?.trim() || null;
  const validPath = path && /^\/[a-zA-Z0-9._\-/?=&%]*$/.test(path) ? path : null;
  updateApp(app.id, { health_check_path: validPath });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1`);
});

// requireAppAccess limits /apps/:id/* to admins and the app's owner.
webRoutes.post("/apps/:id/description", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const checked = cleanDescription(body["description"]);
  if (!checked.ok) return c.text(checked.error, 400);
  updateApp(app.id, { description: checked.value });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1`);
});

/**
 * One env value, on request ("Show"). The values are not in the page HTML (the page can be cached, saved,
 * read by an extension or a screen-share): they are fetched here when somebody asks, and the request is
 * audited (key name only). requireAppAccess has already limited /apps/:id/* to admins and the app's owner.
 */
const envRevealSeen = new Map<string, number>();
/** One audit line per person, app and variable per minute: a reveal is recorded, a loop of them is not a flood. */
function shouldAuditEnvReveal(userId: string, appId: string, key: string, now = Date.now()): boolean {
  const k = `${userId}|${appId}|${key}`;
  const last = envRevealSeen.get(k);
  if (last !== undefined && now - last < 60_000) return false;
  if (envRevealSeen.size >= 2000) {
    for (const [kk, t] of envRevealSeen) if (now - t >= 60_000) envRevealSeen.delete(kk);
    if (envRevealSeen.size >= 2000) envRevealSeen.clear();
  }
  envRevealSeen.set(k, now);
  return true;
}

webRoutes.get("/apps/:id/env/:key/value", (c) => {
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app) return c.json({ error: "not found" }, 404);
  // Only our own page, by its own request. A page of an app on a sister subdomain is "same-site" and the Lax
  // cookie goes along with its fetch, so SameSite alone does not stop it: it could make the browser of an
  // administrator ask here in a loop and fill the audit log with lines in that person's name. A custom header
  // cannot be added to a cross-origin request without a preflight that this route never answers, and the
  // browser says where the request came from.
  const site = c.req.header("sec-fetch-site");
  if ((site !== undefined && site !== "same-origin") || c.req.header("x-requested-with") !== "runway") {
    return c.json({ error: "forbidden" }, 403);
  }
  const key = c.req.param("key");
  const env = getEnvVars(app.id);
  if (!Object.prototype.hasOwnProperty.call(env, key)) return c.json({ error: "not found" }, 404);
  // After the checks above, and at most once a minute per person, app and variable.
  if (shouldAuditEnvReveal(user.id, app.id, key)) {
    logAudit(user.id, user.username, "env_value_shown", { detail: `app=${app.id} key=${key}` });
  }
  return c.json({ value: env[key] }, 200, { "Cache-Control": "no-store" });
});

webRoutes.post("/apps/:id/env", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const key = (body["key"] as string | undefined)?.trim();
  const value = body["value"] as string | undefined;
  if (key && /^[A-Za-z_][A-Za-z0-9_]*$/.test(key) && value !== undefined) {
    const tooBig = checkEnvLimits(getEnvVars(app.id), { [key]: value });
    if (tooBig) return c.text(tooBig, 400);
    setEnvVars(app.id, { [key]: value });
  }
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1`);
});

webRoutes.post("/apps/:id/env/:key/delete", (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  deleteEnvVar(app.id, c.req.param("key"));
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1`);
});

webRoutes.post("/apps/:id/volumes", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const mountPath = (body["mount_path"] as string | undefined)?.trim();
  if (
    mountPath &&
    mountPath !== "/" &&
    !mountPath.includes("..") &&
    /^\/[a-zA-Z0-9._\-/]+$/.test(mountPath)
  ) {
    const existing = getVolumes(app.id).map((v) => v.mount_path);
    if (!existing.includes(mountPath)) {
      setVolumes(app.id, [...existing, mountPath]);
    }
  }
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1`);
});

webRoutes.post("/apps/:id/volumes/delete", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const mountPath = body["mount_path"] as string | undefined;
  if (mountPath) {
    deleteVolume(app.id, mountPath);
  }
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1`);
});

webRoutes.post("/apps/:id/skills", async (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody({ all: true });
  const raw = body["skill_ids"];
  const requested = Array.isArray(raw)
    ? (raw.filter((v) => typeof v === "string") as string[])
    : typeof raw === "string"
      ? [raw]
      : [];
  // Drop ids that don't match an enabled skill — silent filter so a
  // checkbox for a since-disabled skill doesn't leave stale entries.
  const enabled = new Set(listEnabledSkills().map((s) => s.id));
  const valid = requested.filter((id) => enabled.has(id));
  setAppSkillIds(app.id, valid);
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#tab-config`);
});

// ── Users management ─────────────────────────────────────

webRoutes.get("/users", (c) => {
  const current = c.get("user");
  const users = listUsers();
  const error = c.req.query("error");
  const adminCount = countAdmins();
  const allApps = listApps();
  const ctx = { currentUserId: current.id, adminCount };
  const locked = lockedUsers();
  const usersPolicy = getPolicy();
  const people: PersonRow[] = users.map((u) => ({
    id: u.id,
    username: u.username,
    role: u.role === "admin" ? "admin" : "member",
    totpEnabled: isTotpEnabled(u),
    twoFaMethod: methodOf(usersPolicy, u),
    twoFaRequired: ruleApplies(usersPolicy, u),
    email: u.email,
    ssoProvider: u.oauth_sub ? u.oauth_provider : null,
    twoFaLockedUntil: locked.get(u.id) ?? null,
    createdAt: u.created_at,
    appNames: allApps
      .filter((a) => a.owner_user_id === u.id)
      .map((a) => a.name ?? a.id),
  }));
  const rows = people.map((p) => renderPersonCard(p, ctx)).join("");

  return c.html(
    layout(
      "Users",
      `
      <h1>Users</h1>
      <p class="hint">${escapeHtml(peopleSummary(people))}</p>
      ${peopleError(error)}
      <form method="POST" action="/users" class="card">
        <h2>Add a user</h2>
        <p class="hint">They sign in with this password (min 8 characters). Share it with them privately and ask them to change it on their Account page and turn on 2FA.</p>
        <div class="flex">
          <input type="text" name="username" placeholder="Username" aria-label="Username" autocomplete="off" autocapitalize="none" spellcheck="false" required />
          <input type="password" name="password" placeholder="Temporary password" aria-label="Temporary password (min 8 characters)" autocomplete="new-password" minlength="8" required />
          <button type="submit">Add user</button>
        </div>
      </form>
      ${renderOAuthAccessCard(error)}
      ${renderAdminTokensCard(c.req.query("token_revoked"))}
      ${rows}
    `,
      { username: current.username, userId: current.id, csrf: csrfField(c), isAdmin: isAdmin(current) }
    )
  );
});

function renderAdminTokensCard(revoked: string | undefined): string {
  const userTokens = listAllUserTokens().map((t) => ({ ...t, hint: t.token_hint }));
  const devTokens = listAllDevTokens().map((t) => ({
    id: t.id,
    name: t.name,
    hint: t.token_hint,
    scope: null,
    expires_at: t.expires_at,
    expiry_assigned: t.expiry_assigned,
    last_used_at: t.last_used_at,
    revoked_at: null,
    username: t.username,
  }));
  return `<div class="card" id="api-tokens">
      <h2>Tokens</h2>
      <p class="hint">Every access token and skill token on this server. Revoking one ends it at once; the person can make a new one. The tokens themselves are never shown.</p>
      ${revoked ? '<p style="color:var(--ok)">Token revoked.</p>' : ""}
      <h3 style="font-size:0.95rem;margin:1rem 0 0.25rem">Access tokens</h3>
      ${renderTokenTable(userTokens, {
        revokeAction: (t) => `/users/tokens/${t.id}/revoke`,
        showOwner: true,
        empty: "Nobody has made an access token yet.",
        confirmText: "Revoke this token? Whatever uses it loses access straight away.",
      })}
      <h3 style="font-size:0.95rem;margin:1rem 0 0.25rem">Skill tokens</h3>
      ${renderTokenTable(devTokens, {
        revokeAction: (t) => `/users/dev-tokens/${t.id}/revoke`,
        showOwner: true,
        empty: "Nobody has made a skill token yet.",
        confirmText: "Revoke this token? Claude Code sessions using it lose access.",
      })}
    </div>`;
}

webRoutes.post("/users/tokens/:id/revoke", (c) => {
  const current = c.get("user");
  const id = c.req.param("id");
  const done = revokeUserToken(id, current.id);
  if (done) {
    const owner = getUser(done.user_id);
    logAudit(current.id, current.username, "user_token_revoked", {
      targetUserId: done.user_id,
      targetUsername: owner?.username,
      detail: `${id} (by administrator)`,
    });
  }
  return c.redirect("/users?token_revoked=1#api-tokens");
});

webRoutes.post("/users/dev-tokens/:id/revoke", (c) => {
  const current = c.get("user");
  const id = c.req.param("id");
  const done = deleteDevTokenAsAdmin(id);
  if (done) {
    const owner = getUser(done.user_id);
    logAudit(current.id, current.username, "dev_token_revoked", {
      targetUserId: done.user_id,
      targetUsername: owner?.username,
      detail: `${id} (by administrator)`,
    });
  }
  return c.redirect("/users?token_revoked=1#api-tokens");
});

function renderOAuthAccessCard(error: string | undefined): string {
  const configured =
    !!getSetting("oauth_google_client_id") || !!getSetting("oauth_microsoft_client_id");
  const rows = listAccess();
  const list = rows.length
    ? rows
        .map((r) => {
          const label =
            r.kind === "domain"
              ? `Everyone at <strong>@${escapeHtml(r.value)}</strong>`
              : `<strong>${escapeHtml(r.value)}</strong>${r.one_time ? ' <span class="tag">Invitation, one use</span>' : ""}`;
          return `<li class="flex" style="justify-content:space-between;align-items:center;margin:0.4rem 0">
            <span>${label}</span>
            <form method="POST" action="/users/oauth-access/${r.id}/delete"><button type="submit" class="ghost">Remove</button></form>
          </li>`;
        })
        .join("")
    : '<li class="hint">Nobody yet. People with Google or Microsoft cannot create an account until you add them.</li>';
  const msg =
    error === "oauth_access_invalid"
      ? '<div class="error">Enter an email address (ann@example.com) or a domain (example.com).</div>'
      : "";
  return `<div class="card" id="oauth-access">
      <h2>Sign in with Google or Microsoft</h2>
      <p class="hint">${
        configured
          ? "Only these people can create an account by signing in with Google or Microsoft. Anyone who already has an account keeps signing in as before."
          : "Google and Microsoft sign-in is not set up (see Settings, Single Sign-On). Once it is, only the people below can create an account."
      } Adding a whole domain lets everyone with that address in, so use it only for a domain you control (not gmail.com).</p>
      ${msg}
      <ul style="list-style:none;padding:0">${list}</ul>
      <form method="POST" action="/users/oauth-access">
        <div class="flex">
          <input type="text" name="entry" placeholder="ann@example.com or example.com" aria-label="Email address or domain" autocomplete="off" autocapitalize="none" spellcheck="false" required style="flex:1" />
          <label style="white-space:nowrap"><input type="checkbox" name="invite" value="1" /> One use</label>
          <button type="submit">Allow</button>
        </div>
      </form>
    </div>`;
}

webRoutes.post("/users/oauth-access", async (c) => {
  const body = await c.req.parseBody();
  const entry = parseAccessEntry(String(body["entry"] ?? ""));
  if (!entry) return c.redirect("/users?error=oauth_access_invalid#oauth-access");
  const current = c.get("user");
  const added = addAccess(entry, {
    invite: body["invite"] === "1",
    createdBy: current.username,
  });
  if (added) {
    logAudit(current.id, current.username, "oauth_access_added", {
      detail: `${entry.kind}=${entry.value}${body["invite"] === "1" && entry.kind === "email" ? " (invitation)" : ""}`,
    });
  }
  return c.redirect("/users#oauth-access");
});

webRoutes.post("/users/oauth-access/:id/delete", (c) => {
  const id = Number(c.req.param("id"));
  const current = c.get("user");
  if (Number.isInteger(id) && removeAccess(id)) {
    logAudit(current.id, current.username, "oauth_access_removed", { detail: `id=${id}` });
  }
  return c.redirect("/users#oauth-access");
});

webRoutes.post("/users", async (c) => {
  const body = await c.req.parseBody();
  const username = (body["username"] as string | undefined)?.trim();
  const password = body["password"] as string | undefined;

  if (!username || !password || password.length < 8) {
    return c.redirect("/users");
  }
  if (!isValidUsername(username)) return c.redirect("/users?error=username_invalid");

  if (getUserByUsername(username)) {
    return c.redirect("/users");
  }

  const current = c.get("user");
  const newUser = await createUser(username, password);
  logAudit(current.id, current.username, "user_created", {
    targetUserId: newUser.id,
    targetUsername: newUser.username,
  });
  return c.redirect("/users");
});

/**
 * An admin sets (or clears) the address a person signs in with through Google
 * or Microsoft, so their first SSO login lands on their own account and apps.
 * Members have no such field: they could claim an address that is not theirs.
 */
webRoutes.post("/users/:id/email", async (c) => {
  const current = c.get("user");
  const target = getUser(c.req.param("id"));
  if (!target) return c.redirect("/users");
  if (target.oauth_sub) return c.redirect("/users?error=email_linked");
  const raw = (((await c.req.parseBody())["email"] as string | undefined) ?? "").trim().toLowerCase();
  let email: string | null = null;
  if (raw) {
    const entry = parseAccessEntry(raw);
    if (!entry || entry.kind !== "email") return c.redirect("/users?error=email_invalid");
    const owner = getUserByEmail(entry.value);
    if (owner && owner.id !== target.id) return c.redirect("/users?error=email_taken");
    // Whoever controls this address can sign in as the person through Google
    // or Microsoft, admin accounts included. Setting it therefore needs the
    // acting admin's own second factor: a hijacked admin session without it
    // cannot hand itself (or an attacker) another account.
    if (!isTotpEnabled(current)) return c.redirect("/users?error=email_needs_2fa");
    const checked = await verifySecondFactor(current, ((await c.req.parseBody())["code"] as string | undefined) ?? "", {
      allowBackup: false,
      ip: getClientIp(c),
      via: "admin sign-in address change",
    });
    if (checked === "locked") return c.redirect("/users?error=2fa_locked");
    if (checked !== "ok") return c.redirect("/users?error=1");
    email = entry.value;
  }
  setUserEmail(target.id, email);
  logAudit(current.id, current.username, "user_email_set", {
    targetUserId: target.id,
    targetUsername: target.username,
    detail: email ? `email=${email}` : "email=cleared",
  });
  return c.redirect("/users");
});

webRoutes.post("/users/:id/delete", (c) => {
  const current = c.get("user");
  const id = c.req.param("id");
  if (id === current.id) return c.redirect("/users");
  const target = getUser(id);
  if (!target) return c.redirect("/users");
  // Refuse to delete the last remaining admin — otherwise nobody
  // can manage users or server settings afterwards.
  if (target.role === "admin" && countAdmins() <= 1) {
    return c.redirect("/users?error=last_admin");
  }
  const orphaned = deleteUser(id) ?? 0;
  logAudit(current.id, current.username, "user_deleted", {
    targetUserId: target.id,
    targetUsername: target.username,
    detail: orphaned > 0 ? `${orphaned} app(s) now without an owner (admin-only)` : undefined,
  });
  return c.redirect("/users");
});

webRoutes.post("/users/:id/role", async (c) => {
  const current = c.get("user");
  const id = c.req.param("id");
  if (id === current.id) return c.redirect("/users");
  const target = getUser(id);
  if (!target) return c.redirect("/users");

  const body = await c.req.parseBody();
  const nextRole = body["role"] as string | undefined;
  if (nextRole !== "admin" && nextRole !== "member") {
    return c.redirect("/users");
  }
  // Never demote the last admin.
  if (target.role === "admin" && nextRole === "member" && countAdmins() <= 1) {
    return c.redirect("/users?error=last_admin");
  }

  setUserRole(target.id, nextRole as Role);
  logAudit(current.id, current.username, "role_changed", {
    targetUserId: target.id,
    targetUsername: target.username,
    detail: `${target.role} -> ${nextRole}`,
  });
  return c.redirect("/users");
});

/**
 * Admin reset of another user's 2FA. Useful when someone loses
 * their authenticator and all their backup codes. Intentionally
 * refuses to reset the current user's own 2FA — that has to go
 * through /account so the flow actually requires a current code.
 */
webRoutes.post("/users/:id/2fa/reset", async (c) => {
  const current = c.get("user");
  const id = c.req.param("id");
  if (id === current.id) return c.redirect("/account");

  const target = getUser(id);
  if (!target) return c.redirect("/users");

  // Resetting another user's 2FA is a privileged destructive action: it
  // downgrades that user back to password-only. Require the acting admin
  // to have their own 2FA enabled AND provide a current code, so a freshly
  // created admin account cannot be used to strip 2FA from existing users.
  if (!isTotpEnabled(current)) {
    return c.redirect("/users?error=needs_2fa");
  }
  const body = await c.req.parseBody();
  const code = (body["code"] as string | undefined) ?? "";
  const checked = await verifySecondFactor(current, code, {
    allowBackup: false,
    ip: getClientIp(c),
    via: "admin 2FA reset",
  });
  if (checked === "locked") return c.redirect("/users?error=2fa_locked");
  if (checked !== "ok") return c.redirect("/users?error=1");

  clearTotp(target.id);
  recordTwoFactorSuccess(target.id);
  deleteBackupCodes(target.id);
  // Invalidate any active sessions for the target so a stale session
  // cannot continue to act with the pre-reset 2FA trust level.
  deleteAllUserSessions(target.id);
  logAudit(current.id, current.username, "2fa_reset", {
    targetUserId: target.id,
    targetUsername: target.username,
  });
  return c.redirect("/users");
});

/**
 * Lift the second-factor lock of a person who tripped it (S09). Admin-only
 * through the /users/* guard, and CSRF-checked like every POST. Writes an
 * audit line so an unlock after a suspected attack is on record.
 */
webRoutes.post("/users/:id/2fa/unlock", (c) => {
  const current = c.get("user");
  const target = getUser(c.req.param("id"));
  if (!target) return c.redirect("/users");
  if (unlockTwoFactor(target.id)) {
    logAudit(current.id, current.username, "2fa_unlocked", {
      targetUserId: target.id,
      targetUsername: target.username,
    });
  }
  return c.redirect("/users");
});

// ── Settings ─────────────────────────────────────────────

webRoutes.get("/settings", async (c) => {
  const portsWarning = isCfEnabled() ? portsClosedWarning(getCfConfig().originLocked, await checkGatewayPorts()) : null;
  const user = c.get("user");
  const baseDomain = getSetting("base_domain") ?? "";
  const webhookUrl = getSetting("webhook_url") ?? "";
  const minScanThreshold = getSetting("min_scan_threshold") ?? "none";
  const maxUploadMb = getMaxUploadMb();
  const keepImageVersions = getKeepImageVersions();
  const policy = getPolicy();
  const googleClientId = getSetting("oauth_google_client_id") ?? "";
  const microsoftClientId = getSetting("oauth_microsoft_client_id") ?? "";
  const saved = c.req.query("saved");
  const dnsWarning = c.req.query("dns_warning");
  const error = c.req.query("error");
  const webhookError =
    error === "webhook_bad_scheme"
      ? "Webhook URL must use https://."
      : error === "webhook_private"
        ? "Webhook hostname resolves to an internal or loopback address and was rejected."
        : error === "webhook_dns"
          ? "Could not resolve webhook hostname via DNS."
          : error === "webhook_invalid"
            ? "Webhook URL is not valid."
            : null;

  return c.html(
    layout(
      "Settings",
      `
      <h1>Settings</h1>
      ${saved ? '<div class="card" style="border-color:var(--ok);color:var(--ok)">Settings saved.</div>' : ""}
      ${dnsWarning ? `<div class="error">${escapeHtml(dnsWarning)}</div>` : ""}
      ${webhookError ? `<div class="error">${escapeHtml(webhookError)}</div>` : ""}

      <div class="settings-layout">
        <nav class="settings-nav">
          <a href="#domain">Base domain</a>
          <a href="#identity">Instance identity</a>
          <a href="#notifications">Notifications</a>
          <a href="#scan-floor">Scan floor</a>
          <a href="#upload-limit">Upload limit</a>
          <a href="#image-retention">Image retention</a>
          <a href="#require-2fa">Two-factor</a>
          <a href="#sso">Single Sign-On</a>
          <a href="#cloudflare">Cloudflare</a>
        </nav>
        <div>
          <div class="card" id="domain">
            <h2>Base domain</h2>
            <p class="hint" style="margin:0.5rem 0 1rem">
              Wildcard domain for app subdomains. Point <span class="key">*.your-domain</span> to this server.
            </p>
            ${(() => {
              const pending = error === "deep_base" ? normalizeBaseDomain(c.req.query("base") ?? "") : null;
              if (!pending) return "";
              return `<div class="error" id="deep-base">${escapeHtml(DEEP_HOST_MESSAGE)} Apps on <code>${escapeHtml(pending)}</code> would sit two levels under the zone. Nothing was saved. Use a name directly under the zone, or turn on Advanced Certificate Manager / Total TLS for it in Cloudflare, or confirm that you know this.
                <form method="POST" action="/settings" class="inline-form" style="margin-top:0.5rem"><input type="hidden" name="base_domain" value="${escapeHtml(pending)}" /><input type="hidden" name="confirm_deep_tls" value="1" />${csrfField(c)}<button type="submit" class="danger btn-sm">Save anyway</button></form></div>`;
            })()}
            <form method="POST" action="/settings">
              <div class="flex">
                <input type="text" name="base_domain" value="${escapeHtml(baseDomain)}" placeholder="runway.example.com" style="flex:1" />
                <button type="submit">Save</button>
              </div>
            </form>
            ${(() => {
              const z = baseDomain ? cfManagedBase(baseDomain) : null;
              if (!z) return "";
              return `<p class="hint" style="margin:0.75rem 0 0"><span class="badge badge-ok">Cloudflare</span> <code>${escapeHtml(baseDomain)}</code> is in the zone <code>${escapeHtml(z.name)}</code>, which Runway manages through its tunnel: it creates the DNS records itself, so no wildcard A record is needed. Status and records are on <a href="/domains">Domains</a>.</p>`;
            })()}
          </div>

          ${renderInstanceCard(getInstanceIdentity(), identityErrorFromQuery(error))}

          <div class="card" id="notifications">
            <h2>Notifications</h2>
            <p class="hint" style="margin:0.5rem 0 1rem">
              Webhook URL called on deploy failures, rebuild results and security events (KEV quarantine, automatic updates). Works with Slack, Discord, ntfy.
            </p>
            <form method="POST" action="/settings/webhook">
              <div class="flex">
                <input type="url" name="webhook_url" value="${escapeHtml(webhookUrl)}" placeholder="https://hooks.slack.com/..." style="flex:1" />
                <button type="submit">Save</button>
              </div>
            </form>
          </div>

          <div class="card" id="scan-floor">
            <h2>Scan floor</h2>
            <p class="hint" style="margin:0.5rem 0 1rem">
              Server-wide minimum severity at which deploys are blocked.
              Apps can be stricter but not looser. Admins can exempt individual apps.
            </p>
            <form method="POST" action="/settings/scan-floor">
              <div class="flex">
                <select name="threshold" style="flex:1">
                  ${THRESHOLDS.map((t) => {
                    const sel = t === minScanThreshold ? " selected" : "";
                    const labels: Record<string, string> = {
                      none: "None — no server-wide floor",
                      low: "Low — block on any finding",
                      medium: "Medium — block on medium+",
                      high: "High — block on high/critical",
                      critical: "Critical — block only on critical",
                    };
                    return `<option value="${t}"${sel}>${escapeHtml(labels[t] ?? t)}</option>`;
                  }).join("")}
                </select>
                <button type="submit">Save</button>
              </div>
            </form>
          </div>

          <div class="card" id="upload-limit">
            <h2>Upload limit</h2>
            <p class="hint" style="margin:0.5rem 0 1rem">
              Maximum size of a deploy tarball, in megabytes. The whole upload
              is buffered in memory, so very large values can exhaust the
              control container. Max ${MAX_UPLOAD_MB_CEILING} MB.
            </p>
            <form method="POST" action="/settings/upload-limit">
              <div class="flex">
                <input type="number" name="max_upload_mb" value="${maxUploadMb}" min="1" max="${MAX_UPLOAD_MB_CEILING}" step="1" style="flex:1" />
                <button type="submit">Save</button>
              </div>
            </form>
          </div>

          <div class="card" id="image-retention">
            <h2>Image retention</h2>
            <p class="hint" style="margin:0.5rem 0 1rem">
              How many most-recent successful image versions to keep per app.
              Older images are pruned from the local Docker cache after each
              deploy. Build cache layers are evicted weekly (older than 7d).
              Lower values save disk; higher values give more rollback history.
            </p>
            <form method="POST" action="/settings/image-retention">
              <div class="flex">
                <input type="number" name="keep_image_versions" value="${keepImageVersions}" min="${KEEP_IMAGE_VERSIONS_FLOOR}" max="${KEEP_IMAGE_VERSIONS_CEILING}" step="1" style="flex:1" />
                <button type="submit">Save</button>
              </div>
            </form>
            <form method="POST" action="/settings/prune-build-cache" style="margin-top:0.75rem">
              <button type="submit" class="ghost" style="width:auto" data-confirm="Prune the build cache? The next builds will be slower while it refills.">Prune build cache now</button>
              <span class="hint" style="margin-left:0.75rem">Runs <code>buildctl prune --keep-duration 168h</code>.</span>
            </form>
          </div>

          <div class="card" id="require-2fa">
            <h2>Require two-factor authentication</h2>
            <p class="hint" style="margin:0.5rem 0 1rem">
              Choose who must use a second factor. Someone who does not comply can only set 2FA up or sign out, on
              their next request, with no grace period; their access tokens stop working until they do.
              A password sign-in always needs an authenticator code once the rule covers the person.
            </p>
            ${error === "require_2fa_self" ? '<div class="error">Not saved: your own session would not comply, so you would lock yourself out. Turn on 2FA on your Account page first (or, when SSO counts, sign in with Google or Microsoft).</div>' : ""}
            <form method="POST" action="/settings/require-2fa">
              <div style="display:flex;flex-direction:column;gap:0.5rem">
                <label><input type="radio" name="mode" value="off" ${policy.mode === "off" ? "checked" : ""} /> Off</label>
                <label><input type="radio" name="mode" value="admins" ${policy.mode === "admins" ? "checked" : ""} /> Administrators only</label>
                <label><input type="radio" name="mode" value="all" ${policy.mode === "all" ? "checked" : ""} /> Everyone</label>
                <label style="margin-top:0.5rem"><input type="checkbox" name="sso_counts" value="1" ${policy.ssoCounts ? "checked" : ""} /> Signing in with Google or Microsoft counts as the second factor</label>
              </div>
              <p class="hint" style="margin:0.5rem 0">With that box off, people with an authenticator are also asked for a code after an SSO sign-in, and people without one must set it up.</p>
              <button type="submit">Save</button>
            </form>
          </div>

          <div class="card" id="sso">
            <h2>Single Sign-On</h2>
            <p class="hint" style="margin:0.5rem 0 1rem">
              OAuth2 providers for dashboard login and per-app SSO.
            </p>

            <details style="margin-bottom:1rem;background:var(--bg-inset);padding:0.75rem 1rem;border-radius:6px;border:1px solid var(--border)">
              <summary style="cursor:pointer;font-size:0.85rem;font-weight:500;color:var(--brand)">
                ${googleClientId ? "&#9679; Google — Connected" : "&#9675; Google — Not configured"}
              </summary>
              <div style="margin-top:0.75rem;font-size:0.8rem;line-height:1.6;color:var(--text-muted)">
                <ol style="margin:0 0 0.75rem 1.25rem">
                  <li>Open <a href="https://console.cloud.google.com/apis/credentials" target="_blank" rel="noopener" style="color:var(--brand)">Google Cloud Console</a></li>
                  <li>Create OAuth client ID (type: Web application)</li>
                  <li>Redirect URI: <code style="font-size:0.75rem">${escapeHtml(baseDomain ? `https://${baseDomain}/auth/google/callback` : "(set base domain first)")}</code></li>
                </ol>
                <form method="POST" action="/settings/oauth/google">
                  <div style="display:grid;gap:0.5rem">
                    <input type="text" name="client_id" value="${escapeHtml(googleClientId)}" placeholder="Client ID" />
                    <input type="password" name="client_secret" value="" placeholder="${googleClientId ? "Secret (leave blank to keep)" : "Client secret"}" autocomplete="new-password" />
                    <div><button type="submit" style="width:auto">Save Google</button></div>
                  </div>
                </form>
              </div>
            </details>

            <details style="background:var(--bg-inset);padding:0.75rem 1rem;border-radius:6px;border:1px solid var(--border)">
              <summary style="cursor:pointer;font-size:0.85rem;font-weight:500;color:var(--brand)">
                ${microsoftClientId ? "&#9679; Microsoft — Connected" : "&#9675; Microsoft — Not configured"}
              </summary>
              <div style="margin-top:0.75rem;font-size:0.8rem;line-height:1.6;color:var(--text-muted)">
                <ol style="margin:0 0 0.75rem 1.25rem">
                  <li>Open <a href="https://portal.azure.com/#blade/Microsoft_AAD_RegisteredApps/ApplicationsListBlade" target="_blank" rel="noopener" style="color:var(--brand)">Azure Portal</a></li>
                  <li>Register app, add redirect URI (type: Web):<br/><code style="font-size:0.75rem">${escapeHtml(baseDomain ? `https://${baseDomain}/auth/microsoft/callback` : "(set base domain first)")}</code></li>
                  <li>Under Certificates &amp; secrets, create a client secret</li>
                </ol>
                <form method="POST" action="/settings/oauth/microsoft">
                  <div style="display:grid;gap:0.5rem">
                    <input type="text" name="client_id" value="${escapeHtml(microsoftClientId)}" placeholder="Client ID" />
                    <input type="password" name="client_secret" value="" placeholder="${microsoftClientId ? "Secret (leave blank to keep)" : "Client secret"}" autocomplete="new-password" />
                    <div><button type="submit" style="width:auto">Save Microsoft</button></div>
                  </div>
                </form>
              </div>
            </details>
          </div>

          ${renderCloudflareCard(getCfConfig(), {
            error: cfErrorFromQuery(error),
            portsWarning,
            test: c.req.query("cf_test") ? cfTestText(c.req.query("cf_test")!) : null,
            serviceToken: (() => {
              const raw = peekKey(CF_SERVICE_REVEAL, user.id);
              const [clientId, secret] = raw ? raw.split("\n") : [];
              return {
                on: !!getSetting("cf_api_service_token_id"),
                clientId: getSetting("cf_api_service_token_client_id") || undefined,
                reveal: clientId && secret ? { clientId, secret } : null,
              };
            })(),
          })}
        </div>
      </div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

/** Short, fixed outcomes only: nothing a remote server said is put in a URL. */
function cfTestText(code: string): string {
  return code === "ok" || code === "ok_analytics" || code === "ok_analytics_partial" || code === "ok_no_analytics" ? code : code === "off" ? "Store an API token first." : "Cloudflare did not accept the token. Check that it is active and not expired.";
}

/** Cloudflare settings (admin-only through the /settings/* guard). */
webRoutes.post("/settings/cloudflare", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const f = (k: string): string => (typeof body[k] === "string" ? (body[k] as string) : "");
  const wasEnabled = isCfEnabled();
  const res = saveCfSettings({
    enabled: f("enabled") === "1",
    token: f("api_token"),
    accountId: f("account_id"),
    teamDomain: f("team_domain"),
    emailDomains: f("email_domains"),
    originLocked: f("origin_locked") === "1",
    idps: f("idps"),
  });
  if (!res.ok) {
    const code = { account_id: "cf_account_id", team_domain: "cf_team_domain", email_domains: "cf_email_domains", token_missing: "cf_token_missing", token_bad: "cf_token_bad", idps: "cf_idps" }[res.error];
    return c.redirect(`/settings?error=${code}#cloudflare`);
  }
  if (wasEnabled && !isCfEnabled()) {
    // Switched off: the connector must not keep serving the apps. Records and the tunnel stay in Cloudflare.
    try {
      await removeCloudflared(await getCloudflaredDocker());
    } catch (err) {
      console.log(`Could not remove the cloudflared container: ${err instanceof Error ? err.message : err}`);
    }
  }
  if (res.changed.length > 0) {
    // Names of what changed, never values (the token is a secret).
    logAudit(user.id, user.username, "cloudflare_settings_changed", { detail: res.changed.join(", ") });
  }
  // Cloudflare on/off and "ports closed" decide who answers old names and whether they serve: follow now.
  await syncOldNames();
  return c.redirect("/settings?saved=1#cloudflare");
});

const CF_SERVICE_REVEAL = "cf-api-service-token";

/**
 * "API and MCP only with a Cloudflare service token" (off by default). On: a service token is
 * made in Cloudflare (its secret is shown once, kept in memory ten minutes), /api/v1 and /mcp
 * move from a bypass to a service-token policy at the next sync. Off: the token is deleted and
 * the paths go back to the bypass. The Runway token is required either way.
 */
webRoutes.post("/settings/cloudflare/api-service-token", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const action = String(body["action"] ?? "");
  const api = cloudflareApiForInstance();
  if (!isCfEnabled() || !api) return c.redirect("/settings?error=cf_service_off#cloudflare");
  const oldId = getSetting("cf_api_service_token_id");
  try {
    if (action === "on" || action === "rotate") {
      const t = await api.createServiceToken(SERVICE_TOKEN_NAME);
      setSetting("cf_api_service_token_id", t.id);
      setSetting("cf_api_service_token_client_id", t.clientId);
      if (oldId) await api.deleteServiceToken(oldId).catch(() => undefined);
      rememberKey(CF_SERVICE_REVEAL, user.id, `${t.clientId}\n${t.clientSecret}`);
      logAudit(user.id, user.username, action === "on" ? "cloudflare_api_service_token_on" : "cloudflare_api_service_token_rotated", { detail: `client_id=${t.clientId}` });
    } else if (action === "off") {
      if (oldId) await api.deleteServiceToken(oldId).catch(() => undefined);
      deleteSetting("cf_api_service_token_id");
      deleteSetting("cf_api_service_token_client_id");
      forgetKey(CF_SERVICE_REVEAL);
      logAudit(user.id, user.username, "cloudflare_api_service_token_off");
    } else {
      return c.redirect("/settings#cloudflare");
    }
  } catch {
    return c.redirect("/settings?error=cf_service_api#cloudflare");
  }
  routesChanged(); // reconcile: the Access policy of /api/v1 and /mcp follows
  return c.redirect("/settings?saved=1#cloudflare-api-token");
});

webRoutes.post("/settings/cloudflare/test", async (c) => {
  const token = getSetting("cf_api_token");
  if (!token) return c.redirect("/settings?cf_test=off#cloudflare");
  const api = cloudflareApiFor(token, getSetting("cf_account_id") || undefined);
  const status = await api.verifyToken();
  if (!status.ok) return c.redirect("/settings?cf_test=bad#cloudflare");
  // The token works. Zone Analytics: Read is optional (learning mode uses it); say whether it is there.
  const analytics = await analyticsRight(api);
  return c.redirect(`/settings?cf_test=${analytics === null ? "ok" : analytics.ok ? (analytics.unavailable?.length ? "ok_analytics_partial" : "ok_analytics") : "ok_no_analytics"}#cloudflare`);
});

// ── Domains (Cloudflare) ─────────────────────────────────
// Only reachable and only shown while Cloudflare is switched on; with it off
// every /domains URL goes back to the overview, as if the page did not exist.

function currentDesiredHosts() {
  return desiredHosts({ dashboardHost: process.env.DASHBOARD_DOMAIN, apps: listApps() }, listCfDomains());
}

webRoutes.get("/domains", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const q = c.req.query.bind(c.req);
  const api = cloudflareApiForInstance();
  const domains = listCfDomains();
  let available: Awaited<ReturnType<NonNullable<typeof api>["listZones"]>> = [];
  let actions: Awaited<ReturnType<typeof syncDns>>["actions"] = [];
  let apiError: string | null = null;
  let baseNoCert: Awaited<ReturnType<typeof baseDomainLacksCertificate>> = null;
  const tunnelId = getTunnelId();
  let tunnelRunning: boolean | null = null;
  let connection: { state: "ok" | "bad" | "unknown"; message?: string } = { state: "unknown" };
  if (api) {
    try {
      const v = await api.verifyToken();
      connection = v.ok ? { state: "ok" } : { state: "bad", message: v.message };
    } catch {
      connection = { state: "unknown" };
    }
    try {
      if (tunnelId) tunnelRunning = !!(await (await getCloudflaredDocker()).inspect(CLOUDFLARED_CONTAINER))?.running;
    } catch {
      tunnelRunning = null;
    }
    try {
      const known = new Set(domains.map((d) => d.zoneId));
      available = (await api.listZones()).filter((z) => !known.has(z.id));
      if (tunnelId) actions = (await syncDns(api, { desired: currentDesiredHosts(), domains, tunnelId, dryRun: true, deepAck: getDeepAck() })).actions;
    } catch {
      apiError = DOMAIN_ERRORS.cf_api!;
    }
    try {
      const b = getSetting("base_domain") ?? "";
      if (b && baseDomainZone(b, domains)) baseNoCert = await baseDomainLacksCertificate(api, b, domains, getDeepAck());
    } catch {
      /* the check is advice; the sync gate is the one that holds */
    }
  }
  return c.html(
    layout(
      "Domains",
      renderDomainsPage({
        domains,
        available,
        connection,
        tunnelId,
        tunnelName: tunnelId ? tunnelNameFor(process.env.DASHBOARD_DOMAIN) : undefined,
        tunnelRunning,
        lastSync: (() => {
          try {
            const v = JSON.parse(getSetting("cf_last_sync") ?? "null");
            return v && typeof v.at === "string" ? { at: v.at as string, errors: Number(v.errors) || 0 } : null;
          } catch {
            return null;
          }
        })(),
        actions,
        move: planBaseMove(),
        moveProblemText: MOVE_PROBLEM_TEXT,
        dashboardHost: process.env.DASHBOARD_DOMAIN ?? "",
        oldDashboardNames: listOldDashboardNames().map((n) => n.host),
        baseDomain: getSetting("base_domain") ?? "",
        baseNoCert: !!baseNoCert,
        originLocked: getCfConfig().originLocked,
        portsWarning: portsClosedWarning(getCfConfig().originLocked, await checkGatewayPorts()),
        oldNames: renderOldNamesOverview({
          rows: listOldNames().flatMap((n) => {
            const a = getApp(n.app_id);
            if (!a || a.deleted_at) return [];
            return [{ host: n.host, appName: a.name ?? a.id, target: primaryHost(a), effective: servedOldNamesFor(a.id).includes(n.host) ? ("serve" as const) : ("redirect" as const) }];
          }),
          answeredBy: computeOldNamePlan().useRedirector ? "redirector" : "gateway",
          cfEnabled: isCfEnabled(),
          originLocked: getCfConfig().originLocked,
        }),
        flash: { saved: !!q("saved"), moved: q("moved") ? { moved: Number(q("moved")) || 0, skipped: Number(q("skipped")) || 0 } : null, error: DOMAIN_ERRORS[q("error") ?? ""] ?? (q("error")?.startsWith("od_") ? (OLD_DASHBOARD_MESSAGES[q("error")!.slice(3)] ?? null) : null), sync: q("sync") ? `DNS synced: ${Number(q("sync")) || 0} change(s).` : null, apiError },
      }),
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: true }
    )
  );
});

webRoutes.post("/domains/tunnel", async (c) => {
  const user = c.get("user");
  const api = cloudflareApiForInstance();
  if (!api) return c.redirect("/domains?error=cf_off");
  try {
    const t = await ensureTunnel(api, process.env.DASHBOARD_DOMAIN);
    logAudit(user.id, user.username, "cloudflare_tunnel_ready", { detail: t.created ? "created" : "reused" });
  } catch {
    return c.redirect("/domains?error=cf_api");
  }
  return c.redirect("/domains?saved=1#tunnel");
});

webRoutes.post("/domains/add", async (c) => {
  const user = c.get("user");
  const api = cloudflareApiForInstance();
  if (!api) return c.redirect("/domains?error=cf_off");
  const body = await c.req.parseBody({ all: true });
  const zoneId = String(Array.isArray(body["zone_id"]) ? body["zone_id"][0] : body["zone_id"] ?? "");
  const roles = parseRoles(body["roles"]);
  if (roles.length === 0) return c.redirect("/domains?error=roles");
  let zones;
  try {
    zones = await api.listZones();
  } catch {
    return c.redirect("/domains?error=cf_api");
  }
  // The name comes from Cloudflare, never from the form.
  const zone = zones.find((z) => z.id === zoneId);
  if (!zone) return c.redirect("/domains?error=zone_unknown");
  addCfDomain(zone.id, zone.name, roles);
  // First app-base domain on an instance without a base domain: use it, so new apps get names there.
  if (roles.includes("apps") && !getSetting("base_domain")) setSetting("base_domain", zone.name);
  logAudit(user.id, user.username, "cloudflare_domain_added", { detail: `${zone.name} (${roles.join(", ")})` });
  return c.redirect("/domains?saved=1#domains");
});

webRoutes.post("/domains/sync", async (c) => {
  const user = c.get("user");
  if (!cloudflareApiForInstance()) return c.redirect("/domains?error=cf_off");
  if (!getTunnelId()) return c.redirect("/domains?error=tunnel");
  try {
    // Hosts deeper than one level under their zone get no certificate from Universal SSL. Only an explicit
    // confirmation (the page's "Publish anyway" form) lets them through; it is remembered per parent name.
    if ((await c.req.parseBody())["confirm_deep_tls"] === "1") {
      const api = cloudflareApiForInstance();
      const deep = api ? await hostsWithoutCertificate(api, currentDesiredHosts().map((h) => h.host), listCfDomains(), getDeepAck()) : [];
      if (deep.length > 0) {
        const parents = [...new Set(deep.map((d) => d.parent))];
        addDeepAck(parents);
        logAudit(user.id, user.username, "cloudflare_deep_hosts_confirmed", { detail: parents.join(", ") });
      }
    }
    const res = await reconcileInstance(await getCloudflaredDocker());
    if (!res) return c.redirect("/domains?error=cf_off");
    const changed = (res.dns?.actions ?? []).filter((a) => a.kind === "create" || a.kind === "update" || a.kind === "delete").length - (res.dns?.failed.length ?? 0);
    logAudit(user.id, user.username, "cloudflare_synced", {
      detail: `${Math.max(changed, 0)} dns changed, access +${res.access?.created.length ?? 0}/~${res.access?.updated.length ?? 0}/-${res.access?.deleted.length ?? 0}, ${(res.dns?.actions ?? []).filter((a) => a.kind === "conflict").length} conflict(s), tunnel ${res.container}, ingress ${res.ingress}, ${res.errors.length} error(s)`,
    });
    if ((res.dns?.blocked.length ?? 0) > 0) {
      console.log(`Cloudflare sync: ${res.errors.join("; ")}`);
      return c.redirect("/domains?error=deep_host#dns");
    }
    if (res.errors.length > 0) {
      console.log(`Cloudflare sync: ${res.errors.join("; ")}`);
      return c.redirect("/domains?error=sync_partial");
    }
    return c.redirect(`/domains?sync=${Math.max(changed, 0)}#dns`);
  } catch {
    return c.redirect("/domains?error=cf_api");
  }
});

webRoutes.post("/domains/:zoneId/roles", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const zoneId = c.req.param("zoneId");
  const d = getCfDomain(zoneId);
  if (!d) return c.redirect("/domains?error=zone_unknown");
  const roles = parseRoles((await c.req.parseBody({ all: true }))["roles"]);
  if (roles.length === 0) return c.redirect("/domains?error=roles");
  setCfDomainRoles(zoneId, roles);
  logAudit(user.id, user.username, "cloudflare_domain_roles", { detail: `${d.name} (${roles.join(", ")})` });
  return c.redirect("/domains?saved=1#domains");
});

/** Move the generated names of existing apps to the base domain; the old names become 301s. Re-planned here, never trusted from the form. */
webRoutes.post("/domains/move-apps", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const r = await applyBaseMove({ id: user.id, username: user.username });
  logAudit(user.id, user.username, "apps_moved_to_base_domain", { detail: `${r.moved.length} moved, ${r.skipped.length} skipped` });
  return c.redirect(`/domains?moved=${r.moved.length}&skipped=${r.skipped.length}#move`);
});

webRoutes.post("/domains/old-dashboard-names", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const body = await c.req.parseBody();
  const check = validateOldDashboardName(typeof body["host"] === "string" ? body["host"] : "");
  if (!check.ok) return c.redirect(`/domains?error=od_${check.error}#old-dashboard`);
  try {
    addOldDashboardName(check.host);
  } catch {
    return c.redirect("/domains?error=od_conflict#old-dashboard");
  }
  logAudit(user.id, user.username, "old_dashboard_name_added", { detail: check.host });
  await syncOldNames();
  return c.redirect("/domains?saved=1#old-dashboard");
});

webRoutes.post("/domains/old-dashboard-names/delete", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const body = await c.req.parseBody();
  const host = typeof body["host"] === "string" ? body["host"].toLowerCase() : "";
  if (host && removeOldDashboardName(host)) {
    logAudit(user.id, user.username, "old_dashboard_name_removed", { detail: host });
    await syncOldNames();
  }
  return c.redirect("/domains?saved=1#old-dashboard");
});

webRoutes.post("/domains/:zoneId/base", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const d = getCfDomain(c.req.param("zoneId"));
  if (!d) return c.redirect("/domains?error=zone_unknown");
  if (!d.roles.includes("apps")) return c.redirect("/domains?error=base_role");
  const before = getSetting("base_domain") ?? "";
  setSetting("base_domain", d.name);
  logAudit(user.id, user.username, "base_domain_changed", { detail: `${before || "(none)"} -> ${d.name} (from Domains)` });
  return c.redirect("/domains?saved=1#steps");
});

webRoutes.post("/domains/:zoneId/remove", async (c) => {
  if (!isCfEnabled()) return c.redirect("/");
  const user = c.get("user");
  const d = getCfDomain(c.req.param("zoneId"));
  if (!d) return c.redirect("/domains?error=zone_unknown");
  // Runway's own records in the zone go with it (best effort); anything it did not make is untouched.
  let cleaned = 0;
  const api = cloudflareApiForInstance();
  if (api) {
    try {
      for (const r of await api.listManagedCnames(d.zoneId)) {
        await api.deleteRecord(d.zoneId, r.id);
        cleaned++;
      }
    } catch {
      /* the domain is forgotten anyway; leftover records can be removed in Cloudflare */
    }
  }
  removeCfDomain(d.zoneId);
  logAudit(user.id, user.username, "cloudflare_domain_removed", { detail: `${d.name}, ${cleaned} record(s) removed` });
  return c.redirect("/domains?saved=1#domains");
});

/** The managed zone when this base domain is handled through Cloudflare (on, tunnel made, zone with App base), else null. */
function cfManagedBase(base: string) {
  if (!isCfEnabled() || !getTunnelId()) return null;
  return baseDomainZone(base, listCfDomains());
}

webRoutes.post("/settings", async (c) => {
  const body = await c.req.parseBody();
  const input = (body["base_domain"] as string | undefined) ?? "";

  if (!input.trim()) {
    // Empty clears the setting
    setSetting("base_domain", "");
    return c.redirect("/settings?saved=1");
  }

  const normalized = normalizeBaseDomain(input);
  if (!normalized) return c.redirect("/settings");

  // `<sub>.<zone>` puts every app two levels under the zone, where Universal SSL has no certificate.
  // Ask for an explicit confirmation before saving, unless ACM / Total TLS covers it.
  if (isCfEnabled() && body["confirm_deep_tls"] !== "1") {
    const api = cloudflareApiForInstance();
    const domains = listCfDomains();
    if (api && baseDomainZone(normalized, domains) && (await baseDomainLacksCertificate(api, normalized, domains, getDeepAck()))) {
      return c.redirect(`/settings?error=deep_base&base=${encodeURIComponent(normalized)}#domain`);
    }
  }
  if (body["confirm_deep_tls"] === "1" && isCfEnabled() && baseDomainZone(normalized, listCfDomains())) {
    addDeepAck([normalized]);
    const user = c.get("user");
    logAudit(user.id, user.username, "cloudflare_deep_hosts_confirmed", { detail: `base domain ${normalized}` });
  }

  setSetting("base_domain", normalized);

  // A base domain in a zone Cloudflare manages (with a tunnel) gets its records from Runway itself: no wildcard A record to ask for.
  if (cfManagedBase(normalized)) return c.redirect("/settings?saved=1#domain");
  const dns = await checkWildcardDns(normalized);
  if (!dns.ok) {
    return c.redirect(`/settings?saved=1&dns_warning=${encodeURIComponent(dns.message)}`);
  }
  return c.redirect("/settings?saved=1");
});

/**
 * Colour and name of this instance (display only). Admin-only through the
 * `/settings/*` guard, CSRF through the global check. The colour is a swatch,
 * a custom hex value or nothing; the name is cleaned and must pass the
 * character set. Nothing is stored unless everything is valid.
 */
webRoutes.post("/settings/instance-identity", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const field = (k: string): string => {
    const v = body[k];
    return typeof v === "string" ? v : "";
  };
  const before = getInstanceIdentity();

  let color: string | null = null;
  let name: string | null = null;
  if (field("action") !== "reset") {
    const choice = field("color_choice") || "none";
    if (choice === "custom") {
      color = normalizeHex(field("color_custom"));
      if (!color) return c.redirect("/settings?error=instance_color#identity");
    } else if (choice !== "none") {
      color = normalizeHex(choice);
      if (!color) return c.redirect("/settings?error=instance_color#identity");
    }
    const checked = checkName(field("instance_name"));
    if (!checked.ok) {
      return c.redirect(`/settings?error=${checked.reason === "too_long" ? "instance_name_long" : "instance_name_chars"}#identity`);
    }
    name = checked.name || null;
  }

  if (color) setSetting("instance_color", color);
  else deleteSetting("instance_color");
  if (name) setSetting("instance_name", name);
  else deleteSetting("instance_name");

  if (color !== before.color || name !== before.name) {
    logAudit(user.id, user.username, "instance_identity_changed", {
      detail: `color ${before.color ?? "standard"} -> ${color ?? "standard"}; name "${before.name ?? ""}" -> "${name ?? ""}"`,
    });
  }
  return c.redirect("/settings?saved=1#identity");
});

/**
 * The 2FA rule. Saving is refused when the admin's own session would not
 * comply under the new rule (lockout guard); every change is audited.
 */
webRoutes.post("/settings/require-2fa", async (c) => {
  const current = c.get("user");
  const body = await c.req.parseBody();
  const rawMode = String(body["mode"] ?? "");
  if (!(REQUIRE_MODES as string[]).includes(rawMode)) return c.redirect("/settings#require-2fa");
  const next: Policy = { mode: parseMode(rawMode), ssoCounts: body["sso_counts"] === "1" };
  if (!adminMaySave(next, current, { viaSso: c.get("viaSso") })) {
    return c.redirect("/settings?error=require_2fa_self#require-2fa");
  }
  const before = getPolicy();
  if (before.mode === next.mode && before.ssoCounts === next.ssoCounts) {
    return c.redirect("/settings?saved=1#require-2fa");
  }
  setSetting("require_2fa", next.mode);
  setSetting("sso_counts_as_2fa", next.ssoCounts ? "1" : "0");
  logAudit(current.id, current.username, "require_2fa_changed", {
    detail: `require_2fa=${before.mode}->${next.mode} sso_counts_as_2fa=${before.ssoCounts ? "on" : "off"}->${next.ssoCounts ? "on" : "off"}`,
  });
  return c.redirect("/settings?saved=1#require-2fa");
});

webRoutes.post("/settings/scan-floor", async (c) => {
  const body = await c.req.parseBody();
  const threshold = body["threshold"] as string | undefined;
  if (isValidThreshold(threshold)) {
    setSetting("min_scan_threshold", threshold);
  }
  return c.redirect("/settings?saved=1");
});

webRoutes.post("/settings/upload-limit", async (c) => {
  const body = await c.req.parseBody();
  const parsed = parseInt((body["max_upload_mb"] as string | undefined) ?? "", 10);
  if (Number.isFinite(parsed)) {
    // Clamp on write so the stored value matches what getMaxUploadMb()
    // enforces on read. Ignore non-numeric input (keep current setting).
    setSetting("max_upload_mb", String(clampUploadMb(parsed)));
  }
  return c.redirect("/settings?saved=1");
});

webRoutes.post("/settings/image-retention", async (c) => {
  const body = await c.req.parseBody();
  const parsed = parseInt(
    (body["keep_image_versions"] as string | undefined) ?? "",
    10
  );
  if (Number.isFinite(parsed)) {
    setSetting("keep_image_versions", String(clampKeepImageVersions(parsed)));
  }
  return c.redirect("/settings?saved=1");
});

webRoutes.post("/settings/prune-build-cache", async (c) => {
  // Fire-and-forget: pruning can take several seconds on a large
  // cache, and we don't want the admin's POST to hang. runCachePrune
  // logs success/failure to the control container logs.
  runCachePrune();
  return c.redirect("/settings?saved=1");
});

// ── Rebuild (admin) ─────────────────────────────────────
// Rebuild apps from their stored source without the BuildKit cache so
// base-image and apt fixes actually land. See deploy/rebuild.ts.

const WEEKDAY_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

webRoutes.get("/rebuild", async (c) => {
  const user = c.get("user");
  const schedule = readSchedule();
  const runs = listRebuildRuns(5);
  const running = activeRebuildRunId() !== null;
  const latest = runs[0];
  const preview = await previewRebuildSelection({ kevTimeoutMs: 4000 });
  const flash =
    c.req.query("busy") ? '<div class="error">A rebuild run is already in progress.</div>'
    : c.req.query("none") === "all" ? '<div class="card" style="margin-bottom:1rem">No app has been deployed yet, so there is nothing to rebuild.</div>'
    : c.req.query("none") ? '<div class="card" style="margin-bottom:1rem">Nothing needs a rebuild: no app has an actively exploited vulnerability, a critical finding with a fix, or dependency updates waiting.</div>'
    : c.req.query("saved") ? '<div class="card" style="margin-bottom:1rem">Saved.</div>'
    : c.req.query("started") ? '<div class="card" style="margin-bottom:1rem">Rebuild started. Apps are rebuilt one after another; this page refreshes while it runs.</div>'
    : "";
  const dayOptions = WEEKDAY_NAMES.map(
    (n, i) => `<option value="${i}"${i === schedule.day ? " selected" : ""}>${n}</option>`
  ).join("");
  const rel = { relative: (iso: string) => formatRelative(iso) };
  const history = runs.slice(1).map((r) => renderEarlierRun(r, rel)).join("");

  const termMs = getQuarantineTermDays() * 86_400_000;
  const qRows = listQuarantine();
  const quarantineTable = qRows.length
    ? `<table class="apps-tbl sec-tbl" style="margin-top:1rem" aria-label="Apps with an actively exploited vulnerability"><thead><tr><th>App</th><th>State</th><th>Actively exploited</th><th>Term ends</th><th>Exemption</th></tr></thead><tbody>${qRows
        .map((q) => {
          const a = getApp(q.app_id);
          const ex = getActiveExemption(q.app_id);
          return `<tr class="sec-row ${q.state === "quarantined" ? "sec-row-err" : "sec-row-warn"}">
            <td class="sc-app" data-label="App"><a class="app-name" href="/apps/${encodeURIComponent(q.app_id)}#quarantine">${escapeHtml(a?.name ?? q.app_id)}</a></td>
            <td class="sc-state" data-label="State"><span class="tag ${q.state === "quarantined" ? "tag-err" : "tag-warn"}">${q.state === "quarantined" ? "Offline" : "Term running"}</span></td>
            <td class="sc-cve" data-label="Actively exploited"><code>${escapeHtml(Object.keys(q.kev_first_seen).join(", "))}</code></td>
            <td class="meta" data-label="Term ends">${escapeHtml(fmtUtc(deadlineOf(q, termMs)))}</td>
            <td class="meta" data-label="Exemption">${ex ? escapeHtml(`until ${fmtUtc(ex.until)}: ${ex.reason}`) : "&mdash;"}</td>
          </tr>`;
        })
        .join("")}</tbody></table>`
    : '<p class="meta" style="margin-top:1rem">No app has an actively exploited vulnerability right now.</p>';

  return c.html(
    layout(
      "Rebuild",
      `
      ${running ? '<meta http-equiv="refresh" content="10" />' : ""}
      <div class="container">
        <div class="rr-head">
          <div>
            <h1>Rebuild</h1>
            <p class="meta rr-lead">Keeps every app on the newest safe base image and dependencies. Apps are rebuilt one after another; live apps keep serving until their own swap.</p>
          </div>
        </div>
        ${flash}
        ${renderRebuildActions({
          issues: preview.issues.map((r) => ({
            id: r.app.id,
            name: r.app.name ?? r.app.id,
            reason: r.reason,
            optedOut: r.optedOut,
            quarantined: r.quarantined,
          })),
          all: preview.all.map((a) => ({ id: a.id, name: a.name ?? a.id })),
          running,
          confirmAll: c.req.query("confirm") === "all",
          kevStale: preview.kevStale,
        })}
        <details class="attn-how rr-how">
          <summary>How a rebuild works</summary>
          <p class="meta">
            Each app is rebuilt from its stored source <strong>without the BuildKit cache</strong>. Exact patch pins in
            <code>FROM</code> (e.g. <code>nginx:1.30.6-alpine</code>) are raised to the newest patch of the same minor in a
            build-time copy (per-app opt-out). A rebuild goes live only if it is not worse than the running version (no new
            critical, no new actively exploited CVE) and the new container passes its health check; otherwise the old version
            keeps running and the reason is shown here. A container that fails its health check is replaced by the previous
            deploy automatically. Critical and high are the findings before and after; actively exploited (CISA KEV) CVEs are
            listed when there are any.
          </p>
        </details>

        <h2 class="sec-h">${latest ? `Run #${latest.id} result` : "No runs yet"}</h2>
        ${
          latest
            ? `${runHeading(latest, rel)}${renderRunResult(latest, rel)}`
            : '<p class="meta">Nothing has been rebuilt yet.</p>'
        }
        ${history ? `<h2 class="sec-h">Earlier runs</h2>${history}` : ""}

        <h2 class="sec-h">Settings</h2>
        <div class="card">
          <h2>Automatic weekly rebuild</h2>
          <p class="meta">
            Rebuilds only apps whose latest scan shows an actively exploited CVE (CISA KEV) or a critical
            finding that has a fix, and that haven't opted out on their app page. The outcome is sent to the
            notification webhook. Times are ${escapeHtml(SCHEDULE_TZ)}.
          </p>
          <form method="POST" action="/rebuild/schedule">
            <label><input type="checkbox" name="enabled" value="1"${schedule.enabled ? " checked" : ""} /> Enabled</label>
            <div style="display:flex;gap:0.5rem;margin:0.75rem 0">
              <select name="day">${dayOptions}</select>
              <input type="time" name="time" value="${escapeHtml(schedule.time)}" required />
            </div>
            <button type="submit" style="width:auto">Save schedule</button>
          </form>
        </div>

        <div class="card">
          <h2>KEV quarantine term</h2>
          <p class="meta">
            An actively exploited CVE (CISA KEV) in a running app's runtime packages starts a term and notifies the
            owner and the webhook on day 0. If it is still there when the term ends and one last rebuild (with minor
            escalation) did not fix it, the app is quarantined: visitors get a maintenance page and the container is
            stopped (data and volumes stay). It returns automatically once a rebuild or deploy resolves it. Admins can
            grant a time-boxed exemption on the app page. Ordinary criticals never quarantine.
          </p>
          <form method="POST" action="/rebuild/quarantine-term" style="display:flex;gap:0.5rem;align-items:center">
            <label>Term (days) <input type="number" name="days" step="any" min="0.001" max="90" value="${escapeHtml(String(getQuarantineTermDays()))}" style="width:7rem" required /></label>
            <button type="submit" style="width:auto">Save</button>
          </form>
          ${quarantineTable}
        </div>
      </div>`,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: true }
    )
  );
});

/**
 * Start a manual run from the Rebuild page. Two modes, both admin-only
 * (the whole /rebuild tree is):
 *  - "issues" (default, also for anything unrecognised): the apps the
 *    page just listed, chosen by the same function as the weekly run. If
 *    none qualifies nothing starts.
 *  - "all": every deployed app, but only with `confirm=all`, which the
 *    confirmation panel on the page sends. Without it the visitor is sent
 *    back to that panel, so a stray or forged POST cannot rebuild the lot.
 * One run at a time stays the rule for both.
 */
webRoutes.post("/rebuild/run", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const mode = body["mode"] === "all" ? "all" : "issues";
  if (mode === "all" && body["confirm"] !== "all") return c.redirect("/rebuild?confirm=all");
  if (activeRebuildRunId() !== null) return c.redirect("/rebuild?busy=1");
  try {
    if (mode === "all") {
      const n = rebuildableApps().length;
      if (n === 0) return c.redirect("/rebuild?none=all");
      const id = startRebuildRun({ trigger: "manual" });
      logAudit(user.id, user.username, "rebuild_all_started", { detail: `run ${id} (mode all, ${n} apps)` });
    } else {
      const { issues } = await previewRebuildSelection();
      if (issues.length === 0) return c.redirect("/rebuild?none=1");
      const id = startRebuildRun({
        trigger: "manual",
        appIds: issues.map((r) => r.app.id),
        onlyWithIssues: true,
      });
      logAudit(user.id, user.username, "rebuild_issues_started", {
        detail: `run ${id} (mode issues, ${issues.length} apps)`,
      });
    }
  } catch (err) {
    if (err instanceof RebuildBusyError) return c.redirect("/rebuild?busy=1");
    throw err;
  }
  return c.redirect("/rebuild?started=1");
});

webRoutes.post("/rebuild/schedule", async (c) => {
  const body = await c.req.parseBody();
  const time = normalizeTime(body["time"] as string | undefined);
  const day = parseInt((body["day"] as string | undefined) ?? "", 10);
  if (time && Number.isInteger(day) && day >= 0 && day <= 6) {
    saveSchedule({ enabled: body["enabled"] === "1", day, time });
  }
  return c.redirect("/rebuild?saved=1");
});

/**
 * Rebuild one app from its stored source. An admin, or the app's owner:
 * requireAppAccess already turned every other member away for
 * /apps/:id/*, and mayRebuild() says the same again here so the rule
 * survives a reordering of the middleware. Same limit for everyone: one
 * run at a time. Every run is audited when it starts and when it ends.
 */
webRoutes.post("/apps/:id/rebuild", async (c) => {
  const user = c.get("user");
  const app = getApp(c.req.param("id"));
  if (!app || !mayRebuild(user, app)) return c.redirect("/?forbidden=1");
  const admin = isAdmin(user);
  const back = (flag: string) =>
    admin && flag !== "blocked"
      ? c.redirect(flag === "busy" ? "/rebuild?busy=1" : "/rebuild?started=1")
      : c.redirect(`/apps/${encodeURIComponent(app.id)}?rebuild=${flag}#deploys`);
  if (rebuildBlockedReason(app)) return back("blocked");
  try {
    const id = startRebuildRun({
      trigger: "manual",
      appIds: [app.id],
      onFinished: (results) => {
        const r = results.find((x) => x.app_id === app.id) ?? results[0];
        logAudit(user.id, user.username, "app_rebuild_finished", {
          detail: `${app.id} run ${id}: ${r?.outcome ?? "no result"}${r?.detail ? ` (${r.detail.slice(0, 200)})` : ""}`,
        });
      },
    });
    logAudit(user.id, user.username, "app_rebuild_started", {
      detail: `${app.id} run ${id}${admin ? "" : " (by owner)"}`,
    });
  } catch (err) {
    if (err instanceof RebuildBusyError) return back("busy");
    throw err;
  }
  return back("started");
});

/** Rebuild line of one app, polled while a run is busy. Same access rule as the page. */
webRoutes.get("/apps/:id/rebuild-status", (c) => {
  const app = getApp(c.req.param("id"));
  if (!app) return c.text("", 404);
  return c.html(
    renderRebuildLine(
      rebuildLine(listRebuildRuns(10), app.id, activeRebuildRun()),
      app.id,
      (iso) => (iso ? formatRelative(iso) : "")
    )
  );
});

webRoutes.post("/apps/:id/auto-patch", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  updateApp(app.id, { auto_patch_base: body["enabled"] === "1" ? 1 : 0 });
  logAudit(user.id, user.username, "app_auto_patch_toggled", {
    detail: `${app.id} -> ${body["enabled"] === "1" ? "on" : "off"}`,
  });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#scan`);
});

webRoutes.post("/apps/:id/auto-rebuild", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  updateApp(app.id, { auto_rebuild: body["enabled"] === "1" ? 1 : 0 });
  logAudit(user.id, user.username, "app_auto_rebuild_toggled", {
    detail: `${app.id} -> ${body["enabled"] === "1" ? "on" : "off"}`,
  });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#scan`);
});

// JSON admin API for scripts. Session-authenticated (not per-app
// Bearer keys): the per-app key model is untouched. State-changing
// calls must carry `X-Requested-With: runway`, which a cross-site form
// cannot set; the session cookie is SameSite=Lax as a second layer.
async function adminApi(c: any, next: any) {
  const token = readSessionToken(c);
  const ctx = token ? getSessionContext(token) : undefined;
  const user = ctx?.user;
  if (!user || !ctx) return c.json({ error: "Not signed in" }, 401);
  if (!sessionCompliant(getPolicy(), user, { viaSso: ctx.viaSso })) {
    return c.json({ error: "Two-factor authentication is required. Set it up on the Account page." }, 403);
  }
  if (!isAdmin(user)) return c.json({ error: "Admin only" }, 403);
  if (c.req.method !== "GET" && c.req.header("x-requested-with") !== "runway") {
    return c.json({ error: "Missing X-Requested-With: runway header" }, 400);
  }
  c.set("user", user);
  await next();
}
webRoutes.use("/admin/api/*", adminApi);

webRoutes.post("/admin/api/rebuild-all", async (c) => {
  const user = c.get("user");
  try {
    const id = startRebuildRun({ trigger: "manual" });
    logAudit(user.id, user.username, "rebuild_all_started", { detail: `run ${id} (api)` });
    return c.json({ status: "started", run_id: id }, 202);
  } catch (err) {
    if (err instanceof RebuildBusyError) {
      return c.json({ error: err.message, run_id: activeRebuildRunId() }, 409);
    }
    throw err;
  }
});

webRoutes.get("/admin/api/rebuild-runs", (c) =>
  c.json({ runs: listRebuildRuns(20) })
);

webRoutes.get("/admin/api/rebuild-runs/:id", (c) => {
  const run = getRebuildRun(parseInt(c.req.param("id"), 10));
  return run ? c.json(run) : c.json({ error: "Run not found" }, 404);
});

webRoutes.post("/rebuild/quarantine-term", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const days = parseFloat((body["days"] as string | undefined) ?? "");
  if (Number.isFinite(days)) {
    const clamped = clampQuarantineTermDays(days);
    setSetting("quarantine_term_days", String(clamped));
    logAudit(user.id, user.username, "quarantine_term_changed", { detail: `${clamped} day(s)` });
  }
  return c.redirect("/rebuild?saved=1");
});

webRoutes.post("/apps/:id/hardening", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const raw = String(body["profile"] ?? "").trim();
  // "" = inherit the server default; anything else must be a known profile.
  // An unknown value changes nothing: a typo must not turn hardening off.
  const profile = raw === "" ? null : parseHardeningMode(raw);
  if (raw !== "" && profile === null) {
    return c.redirect(`/apps/${encodeURIComponent(app.id)}#hardening`);
  }
  const readonly = body["readonly"] === "1" ? 1 : 0;
  updateApp(app.id, { hardening_profile: profile, readonly_rootfs: readonly });
  logAudit(user.id, user.username, "app_hardening_changed", {
    detail: `${app.id}: profile=${profile ?? "server default"}, read-only rootfs=${readonly ? "on" : "off"}`,
  });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#hardening`);
});

webRoutes.post("/apps/:id/owner", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const raw = String(body["owner"] ?? "").trim();
  const target = raw === "" ? null : raw;
  const back = `/apps/${encodeURIComponent(app.id)}#owner`;
  const previousName = ownerUsernameOf(app);
  const moved = setAppOwner(app.id, target);
  // An unknown user id changes nothing and says nothing more than "not saved".
  if (!moved.ok) return c.redirect(back);
  const nextName = target ? getUser(target)?.username ?? null : null;
  logAudit(user.id, user.username, "app_owner_assigned", {
    targetUserId: target ?? undefined,
    targetUsername: nextName ?? undefined,
    detail: `${app.id}: ${previousName ?? "no owner"} -> ${nextName ?? "no owner"}`,
  });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#owner`);
});

webRoutes.post("/apps/:id/auto-minor", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  updateApp(app.id, { auto_minor_base: body["enabled"] === "1" ? 1 : 0 });
  logAudit(user.id, user.username, "app_auto_minor_toggled", {
    detail: `${app.id} -> ${body["enabled"] === "1" ? "on" : "off"}`,
  });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#scan`);
});

webRoutes.post("/apps/:id/auto-deps", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  updateApp(app.id, { auto_update_deps: body["enabled"] === "1" ? 1 : 0 });
  logAudit(user.id, user.username, "app_auto_deps_toggled", {
    detail: `${app.id} -> ${body["enabled"] === "1" ? "on" : "off"}`,
  });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#scan`);
});

webRoutes.post("/apps/:id/auto-deps-major", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  updateApp(app.id, { auto_update_deps_major: body["enabled"] === "1" ? 1 : 0 });
  logAudit(user.id, user.username, "app_auto_deps_major_toggled", {
    detail: `${app.id} -> ${body["enabled"] === "1" ? "on" : "off"}`,
  });
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#scan`);
});

const MAX_EXEMPTION_DAYS = 90;

webRoutes.post("/apps/:id/quarantine-exception", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  const body = await c.req.parseBody();
  const reason = ((body["reason"] as string | undefined) ?? "").trim();
  const untilRaw = ((body["until"] as string | undefined) ?? "").trim();
  // A bare date means "through the end of that day (UTC)".
  const until = /^\d{4}-\d{2}-\d{2}$/.test(untilRaw)
    ? Date.parse(`${untilRaw}T23:59:59Z`)
    : Date.parse(untilRaw);
  const now = Date.now();
  const back = `/apps/${encodeURIComponent(app.id)}`;
  if (reason.length < 5 || reason.length > 500) return c.redirect(`${back}?error=exception_reason#quarantine`);
  if (!Number.isFinite(until) || until <= now || until > now + MAX_EXEMPTION_DAYS * 86_400_000) {
    return c.redirect(`${back}?error=exception_date#quarantine`);
  }
  const untilIso = new Date(until).toISOString();
  setExemption({ app_id: app.id, reason, until: untilIso, granted_by: user.username });
  logAudit(user.id, user.username, "quarantine_exemption_granted", {
    detail: `${app.id} until ${untilIso}: ${reason}`.slice(0, 500),
  });
  const msg = `quarantine exemption granted by ${user.username} until ${fmtUtc(untilIso)}: ${reason}`;
  addNotice(app.id, "exemption", msg);
  await notifyAdminWebhook(`Runway ${app.name ?? app.id}: ${msg}`, { app_id: app.id, event: "exemption" });
  // Apply right away: lifts an existing quarantine instead of waiting for the next tick.
  const kev = await getKevList();
  if (kev.fetchedAt !== null) await evaluateAppQuarantine(app, kev.ids, false);
  return c.redirect(`${back}?saved=1#quarantine`);
});

webRoutes.post("/apps/:id/quarantine-exception/remove", async (c) => {
  const user = c.get("user");
  if (!isAdmin(user)) return c.redirect("/");
  const app = getApp(c.req.param("id"));
  if (!app) return c.redirect("/");
  deleteExemption(app.id);
  logAudit(user.id, user.username, "quarantine_exemption_removed", { detail: app.id });
  addNotice(app.id, "exemption", `quarantine exemption removed by ${user.username}`);
  return c.redirect(`/apps/${encodeURIComponent(app.id)}?saved=1#quarantine`);
});

/**
 * Public maintenance page. The gateway routes a quarantined app's hosts
 * here (path rewritten to /maintenance). Deliberately generic: no app
 * name, no reason, no CVE ids.
 */
webRoutes.get("/maintenance", (c) => {
  // Only the app's state picks the sentence; the page still names nothing.
  const host = requestHost(c.req.header("host"), c.req.url);
  const target = host ? getAppByDomain(host) : undefined;
  const offlineReason =
    target && (target.deleted_at || target.status === "stopped")
      ? "This app is switched off for now. Please check back later."
      : "This site is offline for security maintenance. Please check back later.";
  c.header("Retry-After", "3600");
  c.header("Cache-Control", "no-store");
  c.header("X-Robots-Tag", "noindex");
  return c.html(
    `<!doctype html><html lang="en"><head><meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" /><title>Temporarily offline</title>
    <style>body{font-family:system-ui,sans-serif;background:#faf7f2;color:#2b2926;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:1rem}main{max-width:32rem;text-align:center}h1{font-size:1.5rem}p{color:#6b665e;line-height:1.5}@media (prefers-color-scheme:dark){body{background:#1d1b18;color:#ece8e1}p{color:#a39d93}}</style></head>
    <body><main><h1>Temporarily offline</h1><p>${offlineReason}</p></main></body></html>`,
    503
  );
});

webRoutes.post("/settings/oauth/google", async (c) => {
  const body = await c.req.parseBody();
  const clientId = ((body["client_id"] as string | undefined) ?? "").trim();
  const clientSecret = ((body["client_secret"] as string | undefined) ?? "").trim();
  if (clientId) setSetting("oauth_google_client_id", clientId);
  else deleteSetting("oauth_google_client_id");
  if (clientSecret) setSetting("oauth_google_client_secret", clientSecret);
  // Empty secret keeps existing value (don't wipe on blank)
  return c.redirect("/settings?saved=1");
});

webRoutes.post("/settings/oauth/microsoft", async (c) => {
  const body = await c.req.parseBody();
  const clientId = ((body["client_id"] as string | undefined) ?? "").trim();
  const clientSecret = ((body["client_secret"] as string | undefined) ?? "").trim();
  if (clientId) setSetting("oauth_microsoft_client_id", clientId);
  else deleteSetting("oauth_microsoft_client_id");
  if (clientSecret) setSetting("oauth_microsoft_client_secret", clientSecret);
  return c.redirect("/settings?saved=1");
});

webRoutes.post("/settings/webhook", async (c) => {
  const body = await c.req.parseBody();
  const url = ((body["webhook_url"] as string | undefined) ?? "").trim();
  if (!url) {
    setSetting("webhook_url", "");
    return c.redirect("/settings?saved=1#notifications");
  }
  const check = await assertSafeOutboundUrl(url);
  if (!check.ok) {
    const reason =
      check.error === "bad_scheme"
        ? "webhook_bad_scheme"
        : check.error === "private_target"
          ? "webhook_private"
          : check.error === "dns_failure"
            ? "webhook_dns"
            : "webhook_invalid";
    return c.redirect(`/settings?error=${reason}#notifications`);
  }
  setSetting("webhook_url", url);
  return c.redirect("/settings?saved=1#notifications");
});

// ── Audit log ───────────────────────────────────────────

webRoutes.get("/audit", (c) => {
  const user = c.get("user");
  const filter = parseAuditFilter(c.req.query("type"));
  const entries = getRecentAuditEntries(100, filter);
  const rows = renderAuditRows(entries);

  return c.html(
    layout(
      "Audit log",
      `
      <h1>Audit log</h1>
      ${renderAuditFilters(filter)}
      <div class="card" style="overflow-x:auto">
        <table style="width:100%;border-collapse:collapse;font-size:0.85rem">
          <thead>
            <tr style="text-align:left;border-bottom:1px solid var(--line)">
              <th style="padding:0.5rem 0.75rem">Time</th>
              <th style="padding:0.5rem 0.75rem">Who</th>
              <th style="padding:0.5rem 0.75rem">Action</th>
              <th style="padding:0.5rem 0.75rem">Target</th>
              <th style="padding:0.5rem 0.75rem">Detail</th>
            </tr>
          </thead>
          <tbody>
            ${entries.length === 0 ? '<tr><td colspan="5" class="meta" style="padding:0.75rem">No audit entries yet.</td></tr>' : rows}
          </tbody>
        </table>
      </div>
      <p class="hint">Calls made with an app key or the MCP route are listed with the app that made them. Field names are recorded, never values. Refused attempts are counted per source and ten-minute window instead of one line each. API lines are kept for ${apiAuditRetentionDays()} days.</p>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

// ── Skills (admin) ──────────────────────────────────────

const SKILL_FRONTMATTER_RE = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/;

function parseSkillFrontmatter(source: string): {
  name?: string;
  description?: string;
  version?: string;
} {
  const match = source.match(SKILL_FRONTMATTER_RE);
  if (!match) return {};
  try {
    const parsed = yaml.load(match[1]!);
    if (!parsed || typeof parsed !== "object") return {};
    return parsed as { name?: string; description?: string; version?: string };
  } catch {
    return {};
  }
}

const MAX_SKILL_MD_BYTES = 200 * 1024;

webRoutes.get("/skills", (c) => {
  const user = c.get("user");
  const error = c.req.query("error");
  const detail = c.req.query("detail");
  const saved = c.req.query("saved");
  const skills = listAllSkills();

  const errorMessage =
    error === "no_frontmatter"
      ? "SKILL.md is missing the YAML frontmatter block (---)."
      : error === "no_name"
        ? "Frontmatter must include a `name` field."
        : error === "no_description"
          ? "Frontmatter must include a `description` field."
          : error === "bad_id"
            ? "Could not derive a valid id from the name (use letters/digits)."
            : error === "managed"
              ? "That id is reserved for a built-in skill — pick a different name."
              : error === "too_large"
                ? `SKILL.md exceeds ${MAX_SKILL_MD_BYTES / 1024} KB.`
                : error === "bad_source"
                  ? "Could not parse the source — expected `owner/repo` or `owner/repo/path`."
                  : error === "untrusted"
                    ? "That source is not in the trusted-org whitelist. Tick the override box if you really want to import it."
                    : error === "fetch_failed"
                      ? `Could not import: ${detail ? detail : "unknown error"}.`
                      : null;

  const layerBadge = (layer: string) => {
    const cls =
      layer === "custom"
        ? "badge-running"
        : layer === "curated"
          ? "badge-starting"
          : "badge-created";
    return `<span class="badge ${cls}">${escapeHtml(layer)}</span>`;
  };

  const rows = skills
    .map((s) => {
      const enabledToggle = `<form method="POST" action="/skills/${encodeURIComponent(s.id)}/toggle" style="margin:0">
        <input type="hidden" name="enabled" value="${s.enabled ? 0 : 1}" />
        <button type="submit" class="ghost" style="padding:0.25rem 0.6rem;font-size:0.75rem">${s.enabled ? "Disable" : "Enable"}</button>
      </form>`;
      const deleteBtn = s.is_managed
        ? '<span class="meta" style="font-size:0.75rem">built-in</span>'
        : `<form method="POST" action="/skills/${encodeURIComponent(s.id)}/delete" style="margin:0" data-confirm="Delete this skill? Apps that suggest it lose the suggestion.">
            <button type="submit" class="danger" style="padding:0.25rem 0.6rem;font-size:0.75rem">Delete</button>
          </form>`;
      const signedBadge =
        s.layer === "curated"
          ? s.signed
            ? '<span class="badge badge-running" title="Source is in the trusted-org whitelist">signed</span>'
            : '<span class="badge badge-stopped" title="Source not in whitelist; admin imported with override">unverified</span>'
          : "";
      const sourceLine = s.source_url
        ? `<p class="meta" style="margin:0.25rem 0 0;font-size:0.75rem">source: <a href="${escapeHtml(s.source_url)}" target="_blank" rel="noopener">${escapeHtml(s.source_url.replace(/^https:\/\/github\.com\//, ""))}</a>${s.bundle_sha256 ? ` · sha256 <code>${escapeHtml(s.bundle_sha256.slice(0, 12))}</code>` : ""}</p>`
        : "";
      return `
        <div class="card">
          <div class="flex between" style="gap:1rem;flex-wrap:wrap;align-items:flex-start">
            <div style="flex:1;min-width:0">
              <div class="flex" style="gap:0.6rem;flex-wrap:wrap;align-items:center">
                <h2 style="margin:0">${escapeHtml(s.name)}</h2>
                ${layerBadge(s.layer)}
                ${signedBadge}
                ${s.enabled ? "" : '<span class="badge badge-stopped">disabled</span>'}
                <span class="meta" style="font-size:0.75rem"><code>${escapeHtml(s.id)}</code> v${escapeHtml(s.version)}</span>
              </div>
              ${s.description ? `<p class="meta" style="margin:0.4rem 0 0;font-size:0.85rem">${escapeHtml(s.description)}</p>` : ""}
              ${sourceLine}
            </div>
            <div class="flex" style="gap:0.5rem;flex-wrap:wrap">
              ${enabledToggle}
              ${deleteBtn}
            </div>
          </div>
        </div>
      `;
    })
    .join("");

  const trustedList = listTrustedOrgs()
    .map((o) => `<code>${escapeHtml(o)}</code>`)
    .join(", ");

  return c.html(
    layout(
      "Skills",
      `
      <h1>Skills</h1>
      <p class="hint" style="margin-bottom:1.5rem">
        Skills served via this Runway instance's MCP endpoint
        (<code>/mcp</code>). Built-ins ship with the platform; curated
        skills are imported from a public GitHub bundle; custom skills
        are pasted in below.
      </p>
      ${saved === "added" ? '<div class="card" style="border-color:var(--ok);color:var(--ok)">Skill added.</div>' : ""}
      ${saved === "imported" ? '<div class="card" style="border-color:var(--ok);color:var(--ok)">Skill imported.</div>' : ""}
      ${saved === "toggled" ? '<div class="card" style="border-color:var(--ok);color:var(--ok)">Updated.</div>' : ""}
      ${saved === "deleted" ? '<div class="card" style="border-color:var(--ok);color:var(--ok)">Skill deleted.</div>' : ""}
      ${errorMessage ? `<div class="error">${escapeHtml(errorMessage)}</div>` : ""}

      ${skills.length > 0 ? rows : '<p class="meta">No skills loaded yet.</p>'}

      <div class="card" style="margin-top:1.5rem">
        <h2>Import curated skill</h2>
        <p class="hint" style="margin:0.5rem 0 1rem">
          Pull a skill from a public GitHub repo. Paste a source like
          <code>anthropics/skills/pdf</code> or a GitHub URL such as
          <code>https://github.com/vercel-labs/agent-skills/tree/main/find-skills</code>.
          The bundle's <code>SKILL.md</code> + companion files are
          fetched, hashed, and stored under the <em>curated</em> layer.
        </p>
        <p class="hint" style="margin:0 0 1rem;font-size:0.8rem">
          Trusted publishers (signed): ${trustedList}.
        </p>
        <form method="POST" action="/skills/import">
          <input type="text" name="source" required placeholder="anthropics/skills/pdf" style="width:100%;font-family:monospace;font-size:0.9rem;padding:0.5rem;background:var(--bg2);border:1px solid var(--line);border-radius:6px;color:var(--tx)" />
          <label class="meta" style="display:block;margin-top:0.6rem;font-size:0.8rem">
            <input type="checkbox" name="allow_untrusted" value="1" style="vertical-align:middle" />
            I have reviewed this source and want to import even though
            it is not in the trusted-org whitelist.
          </label>
          <button type="submit" style="margin-top:0.75rem">Import skill</button>
        </form>
      </div>

      <div class="card" style="margin-top:1.5rem">
        <h2>Add custom skill</h2>
        <p class="hint" style="margin:0.5rem 0 1rem">
          Paste a SKILL.md file. Must start with a YAML frontmatter
          block (<code>---</code>) containing <code>name</code> and
          <code>description</code>. Max ${MAX_SKILL_MD_BYTES / 1024} KB.
        </p>
        <form method="POST" action="/skills">
          <textarea name="skill_md" rows="14" required style="width:100%;font-family:monospace;font-size:0.85rem;padding:0.6rem;background:var(--bg2);border:1px solid var(--line);border-radius:6px;color:var(--tx)" placeholder="---&#10;name: my-skill&#10;description: When and why to use this skill.&#10;---&#10;&#10;# Skill content here"></textarea>
          <button type="submit" style="margin-top:0.75rem">Add skill</button>
        </form>
      </div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

webRoutes.post("/skills", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const skillMd = (body["skill_md"] as string | undefined) ?? "";

  if (skillMd.length > MAX_SKILL_MD_BYTES) {
    return c.redirect("/skills?error=too_large");
  }
  if (!SKILL_FRONTMATTER_RE.test(skillMd)) {
    return c.redirect("/skills?error=no_frontmatter");
  }

  const fm = parseSkillFrontmatter(skillMd);
  const name = (fm.name ?? "").trim();
  const description = (fm.description ?? "").trim();
  if (!name) return c.redirect("/skills?error=no_name");
  if (!description) return c.redirect("/skills?error=no_description");

  const id = slugify(name);
  if (!id) return c.redirect("/skills?error=bad_id");

  const existing = getSkill(id);
  if (existing && existing.is_managed) {
    return c.redirect("/skills?error=managed");
  }

  upsertSkill({
    id,
    layer: "custom",
    name,
    description,
    version: fm.version ?? "0.1.0",
    is_managed: false,
  });
  putSkillFile(id, "SKILL.md", new TextEncoder().encode(skillMd), "text/markdown");

  logAudit(user.id, user.username, "skill_uploaded", { detail: id });
  return c.redirect("/skills?saved=added");
});

webRoutes.post("/skills/import", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const sourceInput = ((body["source"] as string | undefined) ?? "").trim();
  const allowUntrusted = body["allow_untrusted"] === "1";

  const src = parseSkillSource(sourceInput);
  if (!src) return c.redirect("/skills?error=bad_source");

  const trusted = isTrustedSource(src.owner);
  if (!trusted && !allowUntrusted) {
    return c.redirect("/skills?error=untrusted");
  }

  let files;
  try {
    files = await fetchSkillBundle(src);
  } catch (err) {
    const detail = (err as Error).message ?? "fetch failed";
    return c.redirect(
      `/skills?error=fetch_failed&detail=${encodeURIComponent(detail)}`,
    );
  }

  const skillMdFile = files.find((f) => f.path === "SKILL.md")!;
  const skillMdText = new TextDecoder().decode(skillMdFile.content);
  if (skillMdText.length > MAX_SKILL_MD_BYTES) {
    return c.redirect("/skills?error=too_large");
  }
  if (!SKILL_FRONTMATTER_RE.test(skillMdText)) {
    return c.redirect("/skills?error=no_frontmatter");
  }

  const fm = parseSkillFrontmatter(skillMdText);
  const name = (fm.name ?? "").trim();
  const description = (fm.description ?? "").trim();
  if (!name) return c.redirect("/skills?error=no_name");
  if (!description) return c.redirect("/skills?error=no_description");

  const id = slugify(name);
  if (!id) return c.redirect("/skills?error=bad_id");

  const existing = getSkill(id);
  if (existing && existing.is_managed) {
    return c.redirect("/skills?error=managed");
  }

  const sha = bundleSha256(files);

  upsertSkill({
    id,
    layer: "curated",
    name,
    description,
    version: fm.version ?? "0.1.0",
    is_managed: false,
    source_url: sourceUrl(src),
    signed: trusted,
    bundle_sha256: sha,
    approved_by: user.id,
  });

  // Re-import: drop stale files first so renamed/removed assets don't
  // linger in our copy.
  deleteSkillFiles(id);
  for (const f of files) {
    putSkillFile(id, f.path, f.content, mimeForPath(f.path));
  }

  logAudit(user.id, user.username, "skill_imported", {
    detail: `${id} ${trusted ? "signed" : "unverified"} sha256=${sha.slice(0, 12)} from ${src.owner}/${src.repo}${src.path ? "/" + src.path : ""}`,
  });
  return c.redirect("/skills?saved=imported");
});

webRoutes.post("/skills/:id/toggle", async (c) => {
  const user = c.get("user");
  const id = c.req.param("id");
  const body = await c.req.parseBody();
  const enabled = body["enabled"] === "1";
  const ok = setSkillEnabled(id, enabled);
  if (ok) {
    logAudit(
      user.id,
      user.username,
      enabled ? "skill_enabled" : "skill_disabled",
      { detail: id },
    );
  }
  return c.redirect("/skills?saved=toggled");
});

webRoutes.post("/skills/:id/delete", async (c) => {
  const user = c.get("user");
  const id = c.req.param("id");
  const ok = deleteCustomSkill(id);
  if (ok) {
    logAudit(user.id, user.username, "skill_deleted", { detail: id });
  }
  return c.redirect(ok ? "/skills?saved=deleted" : "/skills?error=managed");
});

// ── Health check ────────────────────────────────────────

webRoutes.get("/health", async (c) => {
  const user = c.get("user");
  const checks = await runHealthChecks();

  const allOk = checks.every((ch) => ch.ok);
  const failCount = checks.filter((ch) => !ch.ok).length;
  const summaryText = allOk
    ? `All ${checks.length} components healthy`
    : `${failCount} issue${failCount !== 1 ? "s" : ""} detected`;
  const summaryColor = allOk ? "var(--status-success)" : "var(--status-error)";

  const tiles = checks
    .map(
      (ch) => `
      <div class="health-tile"${!ch.ok ? ' style="border-color:var(--status-error-bg)"' : ""}>
        <div class="health-dot ${ch.ok ? "ok" : "fail"}"></div>
        <div>
          <div style="font-weight:600;font-size:0.9rem;margin-bottom:0.2rem">${escapeHtml(ch.name)}</div>
          <div class="meta" style="font-size:0.8rem">${escapeHtml(ch.detail)}</div>
        </div>
      </div>`
    )
    .join("");

  return c.html(
    layout(
      "Health",
      `
      <div class="flex between" style="margin-bottom:1.5rem">
        <h1 style="margin-bottom:0">System health</h1>
        <span style="color:${summaryColor};font-size:0.85rem;font-weight:500">${summaryText}</span>
      </div>
      <div class="health-grid">${tiles}</div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

// ── Account (self-service 2FA) ───────────────────────────

function publicBaseUrl(c: Context): string {
  if (process.env.DASHBOARD_DOMAIN) {
    return `https://${process.env.DASHBOARD_DOMAIN}`;
  }
  return new URL(c.req.url).origin;
}

webRoutes.get("/account", (c) => {
  const user = c.get("user");
  const enabled = isTotpEnabled(user);
  const backup = enabled ? getBackupCodeStatus(user.id) : null;
  const error = c.req.query("error");
  const pwError = c.req.query("pw_error");
  const pwSaved = c.req.query("pw_saved");
  const tokenRevoked = c.req.query("token_revoked");
  const tokens = listDevTokens(user.id);
  const accessTokens = listUserTokens(user.id);

  const passwordCard = `
    <div class="card">
      <h2>Password</h2>
      <p class="meta" style="margin-top:0.5rem;margin-bottom:0.75rem">
        Changing your password signs you out of other devices.
      </p>
      ${pwSaved ? '<p style="color:var(--ok);margin:0 0 0.75rem">Password updated.</p>' : ""}
      ${pwError === "wrong" ? '<div class="error" style="margin-bottom:0.75rem">Current password is incorrect.</div>' : ""}
      ${pwError === "locked" ? '<div class="error" style="margin-bottom:0.75rem">Too many wrong passwords. Try again later.</div>' : ""}
      ${pwError === "short" ? '<div class="error" style="margin-bottom:0.75rem">New password must be at least 8 characters.</div>' : ""}
      ${pwError === "mismatch" ? '<div class="error" style="margin-bottom:0.75rem">New passwords do not match.</div>' : ""}
      <form method="POST" action="/account/password">
        <div class="flex" style="flex-direction:column;gap:0.5rem;align-items:stretch">
          <input type="password" name="current_password" placeholder="Current password" autocomplete="current-password" required />
          <input type="password" name="new_password" placeholder="New password (min 8)" autocomplete="new-password" minlength="8" required />
          <input type="password" name="confirm_password" placeholder="Confirm new password" autocomplete="new-password" minlength="8" required />
          <button type="submit" style="align-self:flex-start">Change password</button>
        </div>
      </form>
    </div>
  `;

  const linkError = c.req.query("link_error");
  const providerLabel = user.oauth_provider === "microsoft" ? "Microsoft" : "Google";
  const ssoConfigured = (p: "google" | "microsoft") =>
    !!getSetting(`oauth_${p}_client_id` as any) && !!getSetting(`oauth_${p}_client_secret` as any);
  const linkButtons = (["google", "microsoft"] as const)
    .filter(ssoConfigured)
    .map(
      (p) => `<form method="POST" action="/account/link/${p}" style="margin:0">
          <button type="submit" style="width:auto">Link ${p === "google" ? "Google" : "Microsoft"}</button>
        </form>`
    )
    .join("");
  const ssoCard = `
    <div class="card" id="sso">
      <h2>Single sign-on</h2>
      ${c.req.query("linked") ? '<p style="color:var(--ok);margin:0.5rem 0 0">Linked.</p>' : ""}
      ${c.req.query("unlinked") ? '<p style="color:var(--ok);margin:0.5rem 0 0">Unlinked.</p>' : ""}
      ${linkError ? `<div class="error" style="margin-top:0.5rem">${escapeHtml(LINK_ERRORS[linkError] ?? "Linking failed.")}</div>` : ""}
      ${
        user.oauth_sub
          ? `<p class="meta" style="margin-top:0.5rem">
              Linked to ${escapeHtml(providerLabel)} as <strong>${escapeHtml(user.email ?? "")}</strong>.
              You can sign in with it and keep this account and its apps.
            </p>
            ${
              canUnlink(user)
                ? `<form method="POST" action="/account/unlink" style="margin-top:0.75rem" data-confirm="Unlink ${escapeHtml(providerLabel)}? You can still sign in with your password.">
                    <button class="danger" type="submit" style="width:auto">Unlink</button>
                  </form>`
                : `<p class="meta" style="margin-top:0.5rem">This account has no password, so it cannot be unlinked.</p>`
            }`
          : `<p class="meta" style="margin-top:0.5rem">
              ${user.email ? `Address on this account: <strong>${escapeHtml(user.email)}</strong>. ` : ""}Link a Google or Microsoft account so signing in with it opens
              this account instead of a new one. The address must be verified by the provider${user.email ? " and match the one above" : ""}.
            </p>
            ${linkButtons ? `<div class="flex" style="gap:0.5rem;margin-top:0.75rem">${linkButtons}</div>` : '<p class="meta" style="margin-top:0.5rem">No SSO provider is set up on this server.</p>'}`
      }
    </div>
  `;

  const twofaCard = enabled
    ? `
      <div class="card">
        <h2>Two-factor authentication</h2>
        <p class="meta" style="margin-top:0.5rem">
          Enabled. You will be asked for a code from your authenticator
          on every sign in.
        </p>
        <p class="meta" style="margin-top:0.5rem">
          Backup codes: <strong>${backup!.unused}</strong> unused of ${backup!.total}.
        </p>
        <div class="flex" style="margin-top:0.75rem;gap:0.5rem">
          <form method="POST" action="/account/2fa/regenerate" style="margin:0">
            <input type="text" name="code" inputmode="numeric"
                   placeholder="Current code" required
                   style="width:9rem" />
            <button type="submit">Regenerate backup codes</button>
          </form>
        </div>
        <form method="POST" action="/account/2fa/disable" style="margin-top:0.75rem">
          <div class="flex">
            <input type="text" name="code" inputmode="numeric"
                   placeholder="Current code" required
                   style="width:9rem" />
            <button class="danger" type="submit">Disable 2FA</button>
          </div>
        </form>
      </div>
    `
    : `
      <div class="card">
        <h2>Two-factor authentication</h2>
        <p class="meta" style="margin-top:0.5rem">
          Not enabled. Add a second factor to harden sign in — any
          authenticator app works (1Password, Google Authenticator,
          Authy, …).
        </p>
        <form method="POST" action="/account/2fa/start" style="margin-top:0.75rem">
          <button type="submit">Enable two-factor authentication</button>
        </form>
      </div>
    `;

  const tokensRows = tokens.length
    ? `<table style="width:100%;border-collapse:collapse;margin-top:0.75rem;font-size:0.9rem">
        <thead>
          <tr style="text-align:left;color:var(--text-muted);font-weight:500">
            <th style="padding:0.4rem 0.6rem 0.4rem 0">Name</th>
            <th style="padding:0.4rem 0.6rem">Last used</th>
            <th style="padding:0.4rem 0.6rem">Expires</th>
            <th style="padding:0.4rem 0.6rem">Created</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          ${tokens
            .map(
              (t) => `
            <tr style="border-top:1px solid var(--border)">
              <td style="padding:0.5rem 0.6rem 0.5rem 0">${escapeHtml(t.name)}${t.token_hint ? ` <span class="meta"><code>…${escapeHtml(t.token_hint)}</code></span>` : ""}</td>
              <td style="padding:0.5rem 0.6rem;color:var(--text-muted)">${t.last_used_at ? escapeHtml(formatRelative(t.last_used_at)) : "never"}</td>
              <td style="padding:0.5rem 0.6rem;color:var(--text-muted)">${t.expires_at ? escapeHtml(t.expires_at.slice(0, 10)) : "never"}${t.expiry_assigned === 1 ? ' <span class="tag tag-warn" title="This token had no expiry. The upgrade gave it one. Make a new token before then and revoke this one.">set by upgrade</span>' : ""}</td>
              <td style="padding:0.5rem 0.6rem;color:var(--text-muted)">${escapeHtml(formatRelative(t.created_at))}</td>
              <td style="padding:0.5rem 0 0.5rem 0.6rem;text-align:right">
                <form method="POST" action="/account/tokens/${escapeHtml(t.id)}/delete" style="margin:0" data-confirm="Revoke this token? Any Claude Code session using it will lose access.">
                  <button type="submit" class="danger" style="padding:0.25rem 0.6rem;font-size:0.75rem;width:auto">Revoke</button>
                </form>
              </td>
            </tr>`,
            )
            .join("")}
        </tbody>
      </table>`
    : `<p class="meta" style="margin-top:0.75rem">You have no developer tokens yet.</p>`;

  const accessTokenRevoked = c.req.query("access_token_revoked");
  const accessTokensCard = `
    <div class="card" id="access-tokens">
      <h2>Access tokens</h2>
      <p class="meta" style="margin-top:0.5rem">
        One token that reaches every app you may see on this Runway server, for scripts,
        CI and coding agents. It can do what you can do here, and no more: the scope
        you pick narrows it further. Each token expires, and you can revoke it at any time.
        A token is shown once, when you create it.
      </p>
      ${accessTokenRevoked ? '<p style="color:var(--ok);margin:0.75rem 0 0">Token revoked.</p>' : ""}
      ${c.req.query("access_token_error") === "limit" ? '<div class="error" style="margin-top:0.75rem">You have too many active tokens. Revoke one first.</div>' : ""}
      ${renderTokenTable(
        accessTokens.map((t) => ({ ...t, hint: t.token_hint })),
        {
          revokeAction: (t) => `/account/access-tokens/${t.id}/delete`,
          empty: "You have no access tokens yet.",
          confirmText: "Revoke this token? Anything using it will lose access straight away.",
        }
      )}
      ${renderNewTokenForm({ admin: isAdmin(user) })}
    </div>
  `;

  const tokensCard = `
    <div class="card">
      <h2>Skill MCP tokens</h2>
      <p class="meta" style="margin-top:0.5rem">
        Connect Claude Code to this Runway instance's skill server.
        Each token is tied to your account; the token is shown only
        once when you generate it.
      </p>
      ${tokenRevoked ? '<p style="color:var(--ok);margin:0.75rem 0 0">Token revoked.</p>' : ""}
      ${tokensRows}
      <form method="POST" action="/account/tokens" style="margin-top:0.75rem">
        <div class="flex" style="gap:0.5rem">
          <input type="text" name="name" placeholder="Token label (e.g. laptop)" required maxlength="60" style="flex:1" />
          <button type="submit" style="width:auto">Generate token</button>
        </div>
      </form>
    </div>
  `;

  return c.html(
    layout(
      "Account",
      `
      <h1>Account</h1>
      ${legacyExpiryNotice(tokens.map((t) => ({ expires_at: t.expires_at, revoked_at: null, expiry_assigned: t.expiry_assigned })))}
      ${
        error === "locked"
          ? `<div class="error">Too many failed attempts. Try again in ${waitText(lockRemainingSeconds(user.id) || 60)}.</div>`
          : error === "2fa_required"
            ? '<div class="error">An administrator requires two-factor authentication, so it cannot be turned off.</div>'
            : error
            ? '<div class="error">That code did not work. Try again.</div>'
            : ""
      }
      <div class="card">
        <h2>${escapeHtml(user.username)}</h2>
        <p class="meta" style="margin-top:0.5rem">
          Member since ${escapeHtml(user.created_at)}
        </p>
      </div>
      ${passwordCard}
      ${ssoCard}
      ${twofaCard}
      ${accessTokensCard}
      ${tokensCard}
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

webRoutes.post("/account/tokens", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const name = ((body["name"] as string | undefined) ?? "").trim();
  if (!name || name.length > 60) {
    return c.redirect("/account");
  }

  const created = createDevToken(user.id, name);
  logAudit(user.id, user.username, "dev_token_created", { detail: name });

  const base = publicBaseUrl(c);
  const mcpUrl = `${base}/mcp`;
  const installCmd = `claude mcp add runway-skills --transport http ${mcpUrl} --header "Authorization: Bearer ${created.token}"`;

  return c.html(
    layout(
      "Token created",
      `
      <h1>Developer token created</h1>
      <div class="card">
        <h2>${escapeHtml(created.name)}</h2>
        <p class="meta" style="margin-top:0.5rem">
          <strong>This is the only time the token will be shown.</strong>
          Store it in your password manager if you want to keep a copy.
        </p>
        <p style="margin-top:0.75rem;font-size:0.85rem">Token:</p>
        <pre style="background:var(--bg2);border:1px solid var(--line);border-radius:6px;padding:0.6rem 0.75rem;margin:0.25rem 0 0;font-family:monospace;font-size:0.85rem;user-select:all;word-break:break-all;white-space:pre-wrap">${escapeHtml(created.token)}</pre>
        <button type="button" style="margin-top:0.5rem;padding:0.3rem 0.7rem;font-size:0.8rem;width:auto" data-copy="${escapeHtml(created.token)}">Copy token</button>

        <p style="margin-top:1.5rem;font-size:0.85rem">
          Paste this into a terminal to register the skill server with
          <a href="https://claude.ai/code" target="_blank" rel="noopener noreferrer" style="color:var(--brand)">Claude Code</a>:
        </p>
        <pre style="background:var(--bg2);border:1px solid var(--line);border-radius:6px;padding:0.6rem 0.75rem;margin:0.25rem 0 0;font-family:monospace;font-size:0.8rem;user-select:all;word-break:break-all;white-space:pre-wrap">${escapeHtml(installCmd)}</pre>
        <button type="button" style="margin-top:0.5rem;padding:0.3rem 0.7rem;font-size:0.8rem;width:auto" data-copy="${escapeHtml(installCmd)}">Copy install command</button>

        <div style="margin-top:1.5rem">
          <a href="/account" style="color:var(--brand)">Back to account</a>
        </div>
      </div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

webRoutes.post("/account/access-tokens", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const name = String(body["name"] ?? "").trim();
  const scopeRaw = String(body["scope"] ?? "read");
  const days = Number(body["days"]);
  if (!name || name.length > 60) return c.redirect("/account#access-tokens");
  // The scope is checked against the person's role here and again on every use.
  const scope = isScope(scopeRaw) && grantableScopes(user.role).includes(scopeRaw) ? scopeRaw : "read";
  let created;
  try {
    created = createUserToken(
      user.id,
      name,
      scope,
      Number.isFinite(days) && days >= 1 ? Math.min(days, USER_TOKEN_MAX_DAYS) : USER_TOKEN_DEFAULT_DAYS
    );
  } catch (err) {
    if (err instanceof TokenLimitError) return c.redirect("/account?access_token_error=limit#access-tokens");
    throw err;
  }
  // The audit line names the token by id and says what it may do; never the token.
  logAudit(user.id, user.username, "user_token_created", {
    detail: `${created.id} ${scope} until ${created.expires_at.slice(0, 10)}`,
  });
  const base = publicBaseUrl(c);
  return c.html(
    layout(
      "Token created",
      `
      <h1>Access token created</h1>
      <div class="card">
        <h2>${escapeHtml(created.name)}</h2>
        <p class="meta" style="margin-top:0.5rem">
          <strong>This is the only time the token will be shown.</strong>
          Store it in your password manager or a secret store. It is valid until
          ${escapeHtml(created.expires_at.slice(0, 10))} and can do: ${escapeHtml(created.scope)}.
        </p>
        <pre style="background:var(--bg2);border:1px solid var(--line);border-radius:6px;padding:0.6rem 0.75rem;margin:0.75rem 0 0;font-family:monospace;font-size:0.85rem;user-select:all;word-break:break-all;white-space:pre-wrap">${escapeHtml(created.token)}</pre>
        <button type="button" style="margin-top:0.5rem;padding:0.3rem 0.7rem;font-size:0.8rem;width:auto" data-copy="${escapeHtml(created.token)}">Copy token</button>
        <p class="meta" style="margin-top:1rem">Check that it works (server: <code>${escapeHtml(base)}</code>): <code>GET /api/v1/me</code> with the header <code>Authorization: Bearer &lt;token&gt;</code>.</p>
        <div style="margin-top:1.5rem"><a href="/account#access-tokens" style="color:var(--brand)">Back to account</a></div>
      </div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

webRoutes.post("/account/access-tokens/:id/delete", (c) => {
  const user = c.get("user");
  const id = c.req.param("id");
  const token = getUserTokenById(id);
  // Only your own. Someone else's id gets the same answer as an unknown one.
  if (token && token.user_id === user.id && revokeUserToken(id, user.id)) {
    logAudit(user.id, user.username, "user_token_revoked", { detail: `${id} (by owner)` });
    return c.redirect("/account?access_token_revoked=1#access-tokens");
  }
  return c.redirect("/account#access-tokens");
});

webRoutes.post("/account/tokens/:id/delete", async (c) => {
  const user = c.get("user");
  const id = c.req.param("id");
  const removed = deleteDevToken(id, user.id);
  if (removed) {
    logAudit(user.id, user.username, "dev_token_revoked", { detail: id });
  }
  return c.redirect("/account?token_revoked=1");
});

webRoutes.post("/account/password", async (c) => {
  const user = c.get("user");
  const body = await c.req.parseBody();
  const current = (body["current_password"] as string | undefined) ?? "";
  const next = (body["new_password"] as string | undefined) ?? "";
  const confirm = (body["confirm_password"] as string | undefined) ?? "";

  // Checking the current password is a password guess like any other: the same
  // schedule as signing in (auth/login-limit.ts), under its own counter so a
  // thief with a stolen session cannot lock the person out of signing in, and
  // charged before the password is looked at.
  const gate = beginLoginAttempt(user.username, true, Date.now(), "pw");
  if (!gate.allowed) return c.redirect("/account?pw_error=locked");
  const ok = await verifyPassword(current, user.password_hash);
  if (!ok) {
    if (gate.lockSeconds > 0) {
      logAudit(user.id, user.username, "password_check_locked", {
        detail: `${gate.failures} wrong current passwords in a row; locked for ${waitText(gate.lockSeconds)}`,
      });
    }
    return c.redirect("/account?pw_error=wrong");
  }
  loginSucceeded(user.username, "pw");
  if (next.length < 8) {
    return c.redirect("/account?pw_error=short");
  }
  if (next !== confirm) {
    return c.redirect("/account?pw_error=mismatch");
  }

  await setPassword(user.id, next);

  // Invalidate every existing session (including this one) and mint a
  // fresh one so the current tab stays signed in. Other devices are
  // logged out on their next request.
  deleteAllUserSessions(user.id);
  const oldToken = readSessionToken(c);
  if (oldToken) deleteSession(oldToken);
  const session = createSession(user.id);
  setSessionCookie(c, session.token);

  logAudit(user.id, user.username, "password_changed", {
    targetUserId: user.id,
    targetUsername: user.username,
  });

  return c.redirect("/account?pw_saved=1");
});

/**
 * Start the enable flow: generate a fresh pending secret, render the
 * QR + raw secret, and ask the user to verify a code from their app.
 */
webRoutes.post("/account/2fa/start", async (c) => {
  const user = c.get("user");
  if (isTotpEnabled(user)) return c.redirect("/account");

  const secret = generateTotpSecret();
  setTotpPending(user.id, secret);

  return c.redirect("/account/2fa/verify");
});

webRoutes.get("/account/2fa/verify", async (c) => {
  const user = c.get("user");
  if (isTotpEnabled(user)) return c.redirect("/account");
  if (!user.totp_secret) return c.redirect("/account");

  const uri = totpUri(user.totp_secret, user.username, "Runway");
  const qr = await qrDataUrl(uri, { margin: 1, width: 220 });
  const error = c.req.query("error");

  return c.html(
    layout(
      "Enable 2FA",
      `
      <h1>Enable two-factor authentication</h1>
      <div class="card">
        <h2>1. Scan the QR code</h2>
        <p class="meta" style="margin:0.5rem 0 1rem">
          Open your authenticator app (1Password, Google Authenticator,
          Authy, …) and scan this QR code. Or paste the secret below
          manually.
        </p>
        <img src="${qr}" alt="TOTP QR code" style="background:#fff;padding:0.5rem;border-radius:6px" />
        <p class="meta" style="margin-top:0.75rem">
          Secret: <span class="key">${escapeHtml(user.totp_secret)}</span>
        </p>
      </div>
      <div class="card">
        <h2>2. Enter the 6-digit code</h2>
        ${error ? '<div class="error" style="margin-top:0.75rem">That code did not match. Make sure your device clock is correct and try again.</div>' : ""}
        <form method="POST" action="/account/2fa/verify" style="margin-top:0.75rem">
          <div class="flex">
            <input type="text" name="code" inputmode="numeric"
                   autocomplete="one-time-code"
                   placeholder="123456" required autofocus
                   style="width:9rem" />
            <button type="submit">Verify and enable</button>
          </div>
        </form>
        <form method="POST" action="/account/2fa/cancel" style="margin-top:0.5rem">
          <button type="submit" class="ghost">Cancel</button>
        </form>
      </div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

/**
 * Where a session that does not meet the 2FA rule lands (see requireSession).
 * Explains why and starts the usual enable flow.
 */
webRoutes.get("/account/2fa/required", (c) => {
  const user = c.get("user");
  const policy = getPolicy();
  if (sessionCompliant(policy, user, { viaSso: c.get("viaSso") })) return c.redirect("/account");
  const target = twoFaSetupTarget(user);
  if (target !== "/account/2fa/required") return c.redirect(target);
  return c.html(
    layout(
      "Two-factor authentication required",
      `
      <h1>Set up two-factor authentication</h1>
      <div class="card">
        <p class="meta" style="margin-top:0.5rem">
          An administrator requires two-factor authentication ${policy.mode === "admins" ? "for administrators" : "for everyone"} on this Runway server.
          Until you set it up you can only do that or sign out. Any authenticator app works
          (1Password, Google Authenticator, Authy, …).
          ${policy.ssoCounts ? "Signing in with Google or Microsoft also counts." : ""}
        </p>
        <div class="flex" style="margin-top:0.75rem;gap:0.5rem">
          <form method="POST" action="/account/2fa/start" style="margin:0">
            <button type="submit">Set up 2FA</button>
          </form>
          <form method="POST" action="/logout" style="margin:0">
            <button type="submit" class="ghost">Sign out</button>
          </form>
        </div>
      </div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

webRoutes.post("/account/2fa/verify", async (c) => {
  const user = c.get("user");
  if (isTotpEnabled(user)) return c.redirect("/account");
  if (!user.totp_secret) return c.redirect("/account");

  const body = await c.req.parseBody();
  const code = ((body["code"] as string | undefined) ?? "").trim();
  if (!verifyAndConsumeTotp(user.id, user.totp_secret, code)) {
    return c.redirect("/account/2fa/verify?error=1");
  }

  // Was this enrolment forced? Judged before the change: the rule covers the
  // person and nothing else satisfied it.
  const forced = !sessionCompliant(getPolicy(), user, { viaSso: c.get("viaSso") });
  commitTotp(user.id);
  const codes = generateBackupCodes(10);
  await storeBackupCodes(user.id, codes);
  logAudit(user.id, user.username, "2fa_enabled");
  if (forced) logAudit(user.id, user.username, "2fa_enrolled_forced", { detail: `require_2fa=${getPolicy().mode}` });

  return c.html(
    layout(
      "Backup codes",
      `
      <h1>Two-factor authentication enabled</h1>
      <div class="card">
        <h2>Save these backup codes</h2>
        <p class="meta" style="margin-top:0.5rem">
          Each code can be used exactly once to sign in if you lose
          access to your authenticator. <strong>This is the only time
          they will be shown</strong> — store them somewhere safe
          (e.g. your password manager). You can generate new ones
          later from the account page, which invalidates the old set.
        </p>
        <pre style="margin-top:1rem;padding:1rem;background:var(--bg2);border:1px solid var(--line);border-radius:6px;font-family:monospace;font-size:0.95rem;line-height:1.6">${codes.map((c) => escapeHtml(c)).join("\n")}</pre>
        <div style="margin-top:1rem">
          <a href="/account" style="color:var(--tx)">I've saved them — back to account</a>
        </div>
      </div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});

webRoutes.post("/account/2fa/cancel", (c) => {
  const user = c.get("user");
  if (!isTotpEnabled(user)) clearTotp(user.id);
  return c.redirect("/account");
});

webRoutes.post("/account/2fa/disable", async (c) => {
  const user = c.get("user");
  if (!isTotpEnabled(user)) return c.redirect("/account");

  // While the rule covers this person, turning TOTP off is only possible when
  // something else (a linked identity, when SSO counts) still satisfies it.
  if (!tokenCompliant(getPolicy(), { ...user, totp_enabled: 0, totp_secret: null })) {
    return c.redirect("/account?error=2fa_required");
  }
  const body = await c.req.parseBody();
  const code = (body["code"] as string | undefined) ?? "";
  const checked = await verifySecondFactor(user, code, {
    allowBackup: true,
    ip: getClientIp(c),
    via: "turn 2FA off",
  });
  if (checked === "locked") return c.redirect("/account?error=locked");
  if (checked !== "ok") return c.redirect("/account?error=1");

  clearTotp(user.id);
  deleteBackupCodes(user.id);
  logAudit(user.id, user.username, "2fa_disabled");
  return c.redirect("/account");
});

webRoutes.post("/account/2fa/regenerate", async (c) => {
  const user = c.get("user");
  if (!isTotpEnabled(user)) return c.redirect("/account");

  const body = await c.req.parseBody();
  const code = (body["code"] as string | undefined) ?? "";
  const checked = await verifySecondFactor(user, code, {
    allowBackup: false,
    ip: getClientIp(c),
    via: "new backup codes",
  });
  if (checked === "locked") return c.redirect("/account?error=locked");
  if (checked !== "ok") return c.redirect("/account?error=1");

  const codes = generateBackupCodes(10);
  await storeBackupCodes(user.id, codes);
  logAudit(user.id, user.username, "backup_codes_regenerated");

  return c.html(
    layout(
      "Backup codes",
      `
      <h1>New backup codes</h1>
      <div class="card">
        <h2>Save these backup codes</h2>
        <p class="meta" style="margin-top:0.5rem">
          Your previous backup codes have been invalidated. Store
          these new ones somewhere safe.
        </p>
        <pre style="margin-top:1rem;padding:1rem;background:var(--bg2);border:1px solid var(--line);border-radius:6px;font-family:monospace;font-size:0.95rem;line-height:1.6">${codes.map((c) => escapeHtml(c)).join("\n")}</pre>
        <div style="margin-top:1rem">
          <a href="/account" style="color:var(--tx)">I've saved them — back to account</a>
        </div>
      </div>
    `,
      { username: user.username, userId: user.id, csrf: csrfField(c), isAdmin: isAdmin(user) }
    )
  );
});
