/**
 * The Users page, as pure functions: one card per person with a neutral
 * role label, a 2FA label that is amber (not red) when it is off, the
 * apps they own, and the admin actions.
 *
 * Red means "something is wrong". A normal role ("member") is not an
 * error, so roles are plain tags; "2FA off" is a nudge, so it is amber.
 * The caller does the database work and the CSRF injection (layout()
 * adds the hidden field to every POST form).
 *
 * Nothing here changes who may do what: the same four forms post to the
 * same four routes, and those routes keep every server-side check.
 */

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export interface PersonRow {
  id: string;
  username: string;
  role: "admin" | "member";
  totpEnabled: boolean;
  /** Which second factor counts for this person right now. */
  twoFaMethod?: "totp" | "sso" | "none";
  /** True when the instance-wide rule covers this person. */
  twoFaRequired?: boolean;
  /** When the second-factor lock ends (ms since epoch), or null when not locked. */
  twoFaLockedUntil?: number | null;
  createdAt: string;
  /** Address on the account (set by an admin or by linking Google/Microsoft). */
  email?: string | null;
  /** Provider the account is linked to, if any. */
  ssoProvider?: string | null;
  /** Names of the apps this person created. Admins see all apps anyway. */
  appNames: string[];
}

export interface PeopleContext {
  currentUserId: string;
  adminCount: number;
}

/** Neutral role tag. A member is a normal state, so no status colour. */
export function roleTag(role: "admin" | "member"): string {
  return `<span class="tag">${role === "admin" ? "Admin" : "Member"}</span>`;
}

/**
 * The factor behind a person's 2FA: TOTP, SSO (linked identity, when SSO
 * counts) or none. With the rule on and nothing in place, "none" is amber and
 * says they are held at the setup screen.
 */
export function methodTag(method: "totp" | "sso" | "none", required = false): string {
  if (method === "totp") return '<span class="tag tag-ok" title="Authenticator app">2FA: TOTP</span>';
  if (method === "sso") return '<span class="tag tag-ok" title="Signs in with Google or Microsoft, which counts as the second factor">2FA: SSO</span>';
  return required
    ? '<span class="tag tag-warn" title="Required, but not set up: this person can only set up 2FA or sign out">2FA: none (required)</span>'
    : '<span class="tag tag-warn" title="This person has no second factor">2FA: none</span>';
}

/** 2FA on is green, 2FA off is amber: a recommendation, not an error. */
export function twoFaTag(enabled: boolean): string {
  return enabled
    ? '<span class="tag tag-ok">2FA on</span>'
    : '<span class="tag tag-warn" title="This person has not turned on two-factor authentication">2FA off</span>';
}

/** "all apps", "no apps yet", or up to three names plus a count. */
export function appsLabel(role: "admin" | "member", names: string[]): string {
  if (role === "admin") return "Manages all apps";
  if (names.length === 0) return "No apps yet";
  const shown = names.slice(0, 3).join(", ");
  const more = names.length - 3;
  return more > 0 ? `${shown} and ${more} more` : shown;
}

/** An admin cannot demote or delete themselves, nor the last admin. */
export function canChangeRole(row: Pick<PersonRow, "id" | "role">, ctx: PeopleContext): boolean {
  const isLastAdmin = row.role === "admin" && ctx.adminCount <= 1;
  return row.id !== ctx.currentUserId && !isLastAdmin;
}

/** Amber "locked" tag: too many wrong 2FA codes. Only shown while it lasts. */
export function lockTag(lockedUntil: number | null | undefined, now = Date.now()): string {
  if (!lockedUntil || lockedUntil <= now) return "";
  const minutes = Math.max(1, Math.ceil((lockedUntil - now) / 60000));
  return `<span class="tag tag-warn" title="Too many wrong two-factor codes. It lifts by itself.">2FA locked, ${minutes} min</span>`;
}

function actions(row: PersonRow, ctx: PeopleContext): string {
  if (row.id === ctx.currentUserId) return '<span class="meta">This is you</span>';
  const id = encodeURIComponent(row.id);
  const unlockForm = lockTag(row.twoFaLockedUntil)
    ? `<form method="POST" action="/users/${id}/2fa/unlock" class="inline-form">
         <button type="submit" class="ghost">Unlock 2FA</button>
       </form>`
    : "";
  const roleForm = canChangeRole(row, ctx)
    ? `<form method="POST" action="/users/${id}/role" class="inline-form">
         <input type="hidden" name="role" value="${row.role === "admin" ? "member" : "admin"}" />
         <button type="submit" class="ghost">${row.role === "admin" ? "Make member" : "Make admin"}</button>
       </form>`
    : "";
  // The code field belongs to the person pressing the button: an admin
  // proves it is really them before another person's 2FA is removed.
  const resetForm = row.totpEnabled
    ? `<form method="POST" action="/users/${id}/2fa/reset" class="inline-form reset-2fa">
         <label class="meta" for="code-${escapeHtml(row.id)}">Reset 2FA: confirm with your own code</label>
         <span class="flex">
           <input type="text" id="code-${escapeHtml(row.id)}" name="code" inputmode="numeric" autocomplete="one-time-code" placeholder="Your own 6-digit code" required />
           <button type="submit" class="ghost">Reset 2FA</button>
         </span>
       </form>`
    : "";
  // An admin may set the address (members cannot: that would let them claim
  // someone else's). With a linked identity the address is the provider's.
  const emailForm = row.ssoProvider
    ? ""
    : `<form method="POST" action="/users/${id}/email" class="inline-form">
         <label class="meta" for="email-${escapeHtml(row.id)}">Email for Google/Microsoft sign-in (empty removes it)</label>
         <span class="flex">
           <input type="email" id="email-${escapeHtml(row.id)}" name="email" value="${escapeHtml(row.email ?? "")}" placeholder="name@example.com" maxlength="254" />
         </span>
         <span class="flex">
           <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" placeholder="Your own 6-digit code (to set an address)" />
           <button type="submit" class="ghost">Save email</button>
         </span>
       </form>`;
  const deleteForm = `<form method="POST" action="/users/${id}/delete" class="inline-form" data-confirm="Delete ${escapeHtml(row.username)}? Their sign-in stops working. Their apps stay, with no owner: only admins can manage them.">
       <button class="danger" type="submit">Delete</button>
     </form>`;
  return `<div class="person-actions">${unlockForm}${roleForm}${emailForm}${resetForm}${deleteForm}</div>`;
}

export function renderPersonCard(row: PersonRow, ctx: PeopleContext): string {
  return `
    <div class="card person">
      <div class="person-main">
        <div class="person-head">
          <h2>${escapeHtml(row.username)}</h2>
          ${roleTag(row.role)}
          ${row.twoFaMethod ? methodTag(row.twoFaMethod, row.twoFaRequired) : twoFaTag(row.totpEnabled)}
          ${lockTag(row.twoFaLockedUntil)}
        </div>
        <p class="meta">${escapeHtml(appsLabel(row.role, row.appNames))}${row.email ? ` &middot; ${escapeHtml(row.email)}${row.ssoProvider ? ` (${escapeHtml(row.ssoProvider)})` : ""}` : ""} &middot; added ${escapeHtml(row.createdAt)}</p>
      </div>
      ${actions(row, ctx)}
    </div>`;
}

/** The sentence under the page title: how many people, what roles can do. */
export function peopleSummary(rows: Array<Pick<PersonRow, "role">>): string {
  const n = rows.length;
  return `${n} ${n === 1 ? "person" : "people"}. Members can deploy and manage their own apps. Admins manage everything.`;
}

/** Error banner for the redirect codes the routes already use. */
export function peopleError(code: string | undefined): string {
  if (!code) return "";
  const msg =
    code === "last_admin"
      ? "Refused: that would leave zero admins. Make another user an admin first."
      : code === "needs_2fa"
        ? "Turn on 2FA on your own account before resetting it for others."
        : code === "username_invalid"
          ? "That username is not allowed. Use letters, digits, dot, underscore or hyphen (at most 64)."
        : code === "email_needs_2fa"
          ? "Turn on 2FA on your own account before setting a sign-in address for someone: whoever controls that address can sign in as that person."
        : code === "email_invalid"
          ? "That is not a valid email address."
          : code === "email_taken"
            ? "Another account already has that address."
            : code === "email_linked"
              ? "This account is linked to a Google/Microsoft identity; its address follows that identity."
        : code === "2fa_locked"
          ? "Too many wrong 2FA codes on your account. Try again in a few minutes."
          : "That 2FA code did not work. Use the current code from your own authenticator app.";
  return `<div class="error">${escapeHtml(msg)}</div>`;
}
