import { createHash, randomBytes } from "node:crypto";
import { db } from "./index.js";

/**
 * One row per OAuth sign-in (or link) attempt in progress. State, nonce, PKCE
 * verifier, return path and the account to link to live HERE, not in cookies:
 * the browser only holds a random flow id in a `__Host-` cookie. A sibling
 * subdomain therefore cannot choose which `code` the callback accepts, and a
 * link flow is tied to the session that started it.
 *
 * A flow is single use: the callback takes it (and deletes it) before it looks
 * at anything else. Expiry is epoch milliseconds, compared as numbers.
 */

export const OAUTH_FLOW_TTL_MS = 5 * 60 * 1000;
/** Most flows in progress at once (each lives five minutes): the table cannot be filled from outside. */
export const MAX_OAUTH_FLOWS = 5000;

export class OAuthFlowLimitError extends Error {
  constructor() {
    super("Too many sign-ins in progress");
    this.name = "OAuthFlowLimitError";
  }
}

export interface OAuthFlow {
  id: string;
  provider: string;
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
  /** Account to link the identity to; null for a plain sign-in. */
  linkUserId: string | null;
  /** SHA-256 of the session token that started a link flow; null for a plain sign-in. */
  sessionHash: string | null;
}

export function hashSessionToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function createOAuthFlow(input: {
  provider: string;
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
  linkUserId?: string | null;
  sessionToken?: string | null;
}): string {
  const id = randomBytes(32).toString("base64url");
  db.prepare(
    `DELETE FROM oauth_flows WHERE expires_at <= ?`
  ).run(Date.now());
  const open = (db.prepare(`SELECT COUNT(*) AS n FROM oauth_flows`).get() as { n: number }).n;
  if (open >= MAX_OAUTH_FLOWS) throw new OAuthFlowLimitError();
  db.prepare(
    `INSERT INTO oauth_flows (id, provider, state, nonce, verifier, return_to, link_user_id, session_hash, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    input.provider,
    input.state,
    input.nonce,
    input.verifier,
    input.returnTo,
    input.linkUserId ?? null,
    input.sessionToken ? hashSessionToken(input.sessionToken) : null,
    Date.now() + OAUTH_FLOW_TTL_MS
  );
  return id;
}

/** Fetch and delete the flow. Unknown, expired and already-used all give undefined. */
export function takeOAuthFlow(id: string | undefined): OAuthFlow | undefined {
  if (!id) return undefined;
  const row = db
    .prepare(`DELETE FROM oauth_flows WHERE id = ? RETURNING *`)
    .get(id) as
    | {
        id: string;
        provider: string;
        state: string;
        nonce: string;
        verifier: string;
        return_to: string;
        link_user_id: string | null;
        session_hash: string | null;
        expires_at: number;
      }
    | undefined;
  if (!row || row.expires_at <= Date.now()) return undefined;
  return {
    id: row.id,
    provider: row.provider,
    state: row.state,
    nonce: row.nonce,
    verifier: row.verifier,
    returnTo: row.return_to,
    linkUserId: row.link_user_id,
    sessionHash: row.session_hash,
  };
}
