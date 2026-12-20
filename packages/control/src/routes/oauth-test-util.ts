import { createOAuthFlow } from "../db/oauth-flows.js";

/** A server-side OAuth flow plus the cookie header a browser would send for it (plain name: tests run over http). */
export function flowCookie(
  opts: {
    provider?: string;
    state?: string;
    nonce?: string;
    verifier?: string;
    returnTo?: string;
    linkUserId?: string;
    sessionToken?: string;
  } = {}
): string {
  const id = createOAuthFlow({
    provider: opts.provider ?? "google",
    state: opts.state ?? "S",
    nonce: opts.nonce ?? "N",
    verifier: opts.verifier ?? "V",
    returnTo: opts.returnTo ?? "/",
    linkUserId: opts.linkUserId,
    sessionToken: opts.sessionToken,
  });
  return `runway_oauth=${id}`;
}
