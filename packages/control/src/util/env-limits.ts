/**
 * Bounds on an app's environment variables: how many, how long a name, how
 * large a value. Pure, so the API and the dashboard apply the same rules.
 */
export const MAX_ENV_VARS = 200;
export const MAX_ENV_KEY_LENGTH = 128;
export const MAX_ENV_VALUE_BYTES = 32 * 1024;

/** An error message, or null when the change fits. */
export function checkEnvLimits(
  existing: Record<string, string>,
  upserts: Record<string, string>,
  deletes: string[] = []
): string | null {
  const after = new Set(Object.keys(existing));
  for (const k of deletes) after.delete(k);
  for (const [key, value] of Object.entries(upserts)) {
    if (key.length > MAX_ENV_KEY_LENGTH) return `Env var name '${key.slice(0, 20)}...' is longer than ${MAX_ENV_KEY_LENGTH} characters`;
    if (Buffer.byteLength(value, "utf8") > MAX_ENV_VALUE_BYTES) return `Env var '${key}' is larger than ${MAX_ENV_VALUE_BYTES / 1024} KB`;
    after.add(key);
  }
  if (after.size > MAX_ENV_VARS) return `An app can have at most ${MAX_ENV_VARS} env vars`;
  return null;
}

/** `tail` for the log endpoint: a whole number between 1 and 5000, default 200. */
export const MAX_LOG_TAIL = 5000;
export function clampTail(raw: string | undefined): number {
  const n = raw ? parseInt(raw, 10) : 200;
  if (!Number.isFinite(n)) return 200;
  return Math.min(Math.max(n, 1), MAX_LOG_TAIL);
}
