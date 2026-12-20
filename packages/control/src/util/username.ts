/**
 * What a username may be: letters, digits, dot, underscore, hyphen, 1 to 64 characters. The name is shown
 * on pages, in confirmations and in the audit log; with this alphabet no character in it means anything to
 * HTML, a script or a log line, whatever code handles it later. Existing accounts keep working (pages
 * escape every name anyway); new ones, from the setup wizard and the Users page, must pass.
 */
export const USERNAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

export function isValidUsername(name: string | undefined | null): name is string {
  return typeof name === "string" && USERNAME_RE.test(name);
}

export const USERNAME_HINT = "Use letters, digits, dot, underscore or hyphen (at most 64).";
