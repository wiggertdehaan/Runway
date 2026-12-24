# Threat model

What Runway protects, against whom, where the trust boundaries are and which measures hold
them, with a pointer to the code. `docs/security.md` is the detailed security description and
`SECURITY.md` is how to report a vulnerability; this page is the map for someone changing the
code. Paths are relative to `packages/control/src/` unless they start with `packages/`.

## What we protect

| Asset | Why it matters |
|---|---|
| The Docker socket on the host | Whoever holds it is root on the host. |
| Apps' environment variables and data | They contain the secrets of the apps' owners. |
| The SQLite database | Password hashes, token hashes, OAuth client secrets, audit log. |
| Sessions and tokens | They are the identity of people and agents. |
| What runs in an app container | Integrity of the deployed code and its base image. |
| Availability of the apps | A patching job must not take a working app down. |
| TLS certificates, the build cache | Impersonation; cross-app leaks through shared caches. |

## Against whom

| Actor | Trust |
|---|---|
| Admin | Trusted like root on the platform. |
| App owner (member) | Trusted with their own apps only. |
| Deploying agent (app key or user token) | Trusted to run code in the builder, limited to what its scope and app allow. |
| App code and uploaded source | Untrusted. |
| Anonymous visitor of an app | Untrusted; may be stopped by SSO or basic auth at the gateway. |
| Other apps on the same host | Untrusted towards each other. |
| Network attacker, scanner, brute-forcer | Untrusted. |
| Supply chain (base images, packages, vulnerability feeds) | Checked, not trusted. |
| A compromised or prompt-injected agent | Possible: text from apps must not become instructions. |
| Cloudflare (when switched on) | Trusted for what it is asked to do, not for the origin's headers unless the request provably came through the tunnel. |

## Trust boundaries and measures

| Boundary | Measure | Where |
|---|---|---|
| Internet to gateway | HTTPS; Traefik reads routes from files and has no Docker socket; dashboard/API of Traefik off | `docker-compose.yml`, `deploy/gateway.ts` |
| Gateway to control | `/auth/verify` and `/maintenance` answer only Traefik (deny rule plus host check); `X-Forwarded-User` stripped first on every app route | `middleware/internal-routes.ts`, `auth/forward-auth.ts` |
| Visitor to app | SSO (own host-only cookie per app host) or basic auth with lockout, decided at the gateway | `auth/forward-auth.ts`, `middleware/cookies.ts` |
| Browser to dashboard | Host-only `__Host-` cookies, hashed sessions, CSRF, CSP without inline script, per-account and per-address lockout, 2FA with per-user limit | `middleware/cookies.ts`, `db/sessions.ts`, `middleware/security.ts`, `auth/login-limit.ts`, `auth/twofa-limit.ts` |
| Agent to API/MCP | Hashed tokens with scope ladder `read < deploy < admin`, expiry, per-token rate limit, one audit middleware for every write | `util/token-hash.ts`, `util/token-scopes.ts`, `middleware/token-limit.ts`, `middleware/api-audit.ts` |
| Upload to builder | Streamed under a size limit, checked entry by entry, unpacked without a shell; Dockerfile frontend restricted to Docker's own; builds in a separate BuildKit on its own network with per-app cache namespace | `deploy/upload.ts`, `deploy/safe-tar.ts`, `deploy/preflight.ts` |
| Builder/scan to running app | Trivy secrets, misconfiguration and CVE scan against a per-app threshold; blocked means never started | `deploy/scan.ts`, `deploy/gate.ts` |
| App to host and other apps | One network per app; capabilities dropped, `no-new-privileges`, process limit; HostConfig is an allowlist (no socket mounts, privileged, host namespaces) | `deploy/networks.ts`, `deploy/hardening.ts` |
| App to the outside | Opt-in host firewall rules against metadata address, private ranges and the host | `scripts/egress-rules.sh` |
| Control to the internet | Configured URLs go through a pinned-address fetch with SSRF checks and no redirects | `util/pinned-fetch.ts`, `util/ssrf-guard.ts` |
| Patching to running app | A rebuild goes live only if not worse and healthy, else the old version returns; actively exploited CVEs get a term, a last rebuild, then quarantine | `deploy/rebuild.ts`, `deploy/gate.ts`, `deploy/quarantine.ts` |
| App output to agent | Events are fixed codes; app-supplied text is cut, cleaned and fenced as untrusted data; credentials never reach the model | `util/events.ts`, `packages/mcp/src/untrusted.ts`, `packages/mcp/src/registry.ts` |
| Agent machine to server | The MCP client never uploads secret files, and refuses to pull files that would change the agent's own configuration | `packages/mcp/src/tar.ts`, `packages/mcp/src/pull.ts` |
| Cloudflare to origin | `CF-Connecting-IP` is believed only from the tunnel's own container; apps with a managed host always carry the Access check and answer 503 until it exists | `cloudflare/peer.ts`, `cloudflare/enforce.ts` |
| First start | The first admin needs a one-time setup token | `auth/setup-token.ts` |

Tests pin the coverage that is easy to lose: a new API route must be classified by scope and by
audit (`middleware/api-audit.ts` tests), and a new changing dashboard route must be audited
(`routes/dashboard-audit-coverage.test.ts`).

## Accepted on purpose

These are stated limits of the design, also listed in `docs/security.md` under Known limits.
They are not bugs to fix in passing.

- Control runs as root with the Docker socket; a compromise of control is root on the host.
- BuildKit is privileged; anyone who may deploy can run code in a build step, so deploy rights
  are trusted.
- The egress rules are opt-in for an existing server and cover IPv4 only.
- Google and Microsoft ID tokens are decoded, not signature-verified (they arrive over a direct
  HTTPS code exchange).
- Rate-limit counters live in the memory of the one control process.
- Environment variables are readable by the app's owner, admins and holders of the app's key.
- The CSP allows inline styles (not scripts).
- Event ids are global, so gaps between ids reveal that other apps had events, nothing more.
- A person's account can be kept locked by someone failing on purpose; SSO sign-in is unaffected.

## What an agent does not need to be afraid of

- **Running tests, the dev server and the verify skill.** Tests use fake Docker and a fake
  Cloudflare; the verify skill starts its own stack on loopback with throwaway data.
- **The pure helpers.** Validation, parsing and decision logic are pure functions with tests
  beside them; changing them with a test is the normal way to work.
- **The things listed above.** Root with the socket, a privileged builder and inline styles are
  known and accepted. Do not rework them as a side effect of another task.
- **Words in the docs that look like secrets.** `example.*` hosts, documentation addresses
  (`203.0.113.0/24`) and `rwu_`-style placeholders are placeholders.

## What an agent must be careful with

Anything that changes who can do what, what leaves the server, or what a visitor can reach.
When you add or change code:

- a new API route: decide its scope and its audit entry; a new route is never a free read;
- a new request to a configured URL: use `pinnedFetch`, never a bare `fetch`;
- a new string that comes from an app, a build or a scan and reaches an agent: fence it;
- a new cookie or token: host-only, hashed at rest, shown once, never logged;
- a new HostConfig field for app containers: add it to the allowlist together with a check;
- a new page or form: no inline script or handler; escape everything.

Do not put a newly found weakness in this file or in a commit message: report it to the
maintainer privately (`SECURITY.md`).
