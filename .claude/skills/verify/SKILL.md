---
name: verify
description: Prove a change to Runway works in the real product, not only in unit tests. Starts an isolated local Runway with throwaway data, then walks the core routes (set up and sign in, deploy a sample app and open it, shield it and check an outsider is refused, roll back, stop and start, delete) and prints PASS/FAIL per check. Use before saying a change to Runway is done, after touching deploy, gateway, auth, access, rollback or lifecycle code, or when asked to verify, smoke-test or "run it".
---

# Verify Runway end to end

Unit tests use a fake Docker and a fake Cloudflare. This skill runs the real thing: the
real control plane, Traefik, BuildKit and Trivy on your local Docker, with one sample app.
It touches nothing outside its own compose project and the containers it starts.

## Run it

```bash
.claude/skills/verify/verify.sh all     # up, run, down (down also when run fails)
```

Or in steps, to look around in between:

```bash
.claude/skills/verify/verify.sh up      # builds the control image from this checkout, starts the stack
.claude/skills/verify/verify.sh run     # the checks below; exit code 1 when any FAIL
.claude/skills/verify/verify.sh down    # removes the stack, its volumes and the sample app's containers
```

Needs `docker compose`, `curl`, `jq` and `tar`. The first run downloads images and the Trivy
database (several minutes, about 1 GB of disk); later runs are faster. The whole walk takes a
few minutes after that.

How it stays contained:

- Compose project `runwayverify`, ports only on `127.0.0.1` (HTTPS 18443, HTTP 18080;
  override with `VERIFY_HTTPS_PORT` / `VERIFY_HTTP_PORT`). Ports 80 and 443 are not used.
- Every host name (`runway.verify.example.test`, `verify-sample.verify.example.test`) is
  resolved to `127.0.0.1` by `curl --resolve`; nothing needs DNS and nothing is reachable
  from outside. TLS is the gateway's own certificate (`curl -k`); Let's Encrypt is never reached.
- The script refuses to start when a container called `runway-control`, `runway-gateway`
  or `runway-buildkit` already exists, because it cannot tell whose it is. It never stops or
  removes anything it did not start. `down` removes only the compose project and the app ids it
  recorded in its own state directory (`tmp/runway-verify`, gitignored).
- `compose.override.yml` drops the gateway's `net.mptcp` sysctl, which some local Docker kernels
  (OrbStack, Docker Desktop) do not have. The production compose file is not changed.

## What you must see, route by route

| Route | Done by | Good looks like |
|---|---|---|
| First start | `GET /setup`, `POST /setup` | A wrong setup token is refused (`error=token`); the right one creates the admin, signs in, and `/setup` then redirects to `/login`. |
| Sign in | `POST /login` | Wrong password: no session, redirect with an error. Right password: 302 and the dashboard (`/`) opens with that cookie. Anonymous `/` redirects to sign in. |
| Overview | `GET /overview` | 200 and the page title. |
| Traefik-only routes | `GET /auth/verify` on the dashboard host | 403 or 404, never 200. |
| API token | `POST /account/access-tokens` | A `rwu_` token appears once; `GET /api/v1/me` without it is 401, with it names the admin. |
| Create + configure | `POST /api/v1/apps`, `POST /api/v1/app/configure` | The app gets `<name>.<base domain>`. |
| Deploy | `POST /api/v1/app/deploy` (tar) | `status: deployed`; the app answers `sample v1` on its own address; it shows on the dashboard; the scan is recorded (`warned` is expected: the sample uses the plain `node` base image and the default threshold blocks nothing); the deploy list marks one image current. |
| Deploy again | same, with v2 | `sample v2` is served. |
| Shield: basic auth | `PUT /api/v1/app/basic-auth` | No credentials: 401. Wrong password: 401. Right password: 200 with the app. After switching off: 200 for anyone. |
| Shield: sign-in (SSO) | `PUT /api/v1/app/sso` | An outsider without a session gets a 302 to the dashboard host and never sees the app body. After switching off the app is open again. |
| Roll back | `POST /api/v1/app/rollback` | `status: rolled_back`; the app answers `sample v1`; the current image is v1's image again. |
| Stop / start | `POST /app/stop`, `/app/start` | Stopped: visitors get 503 (the switched-off page). Started: v1 answers again after the health check. |
| Delete | `DELETE /api/v1/app` | A wrong name is refused (`code: confirm`); the exact name moves the app to the trash (`in_trash`); the address no longer serves it; a user token gets 404 for it afterwards; the audit page lists `app_created`. |

If a check fails, read the line: it says what it wanted and what it got. Then
`docker logs runway-control`, and `docker logs runway-gateway` for routing problems.
A freshly deployed app can take a few seconds to appear behind Traefik; the script waits for it.

## Not covered (say so when you report)

This is local and has no real internet identity, so these are **not** exercised:

- Cloudflare: tunnel, DNS, Access, public paths and learning mode (they need a real account;
  their logic is covered by unit tests with a fake Cloudflare).
- Real DNS, Let's Encrypt certificates, ports 80/443, a custom domain, old-name redirects.
- Google and Microsoft sign-in, 2FA, the "require 2FA" rule, email-allowlisted SSO sign-in as a
  person who is on the list (only the outsider side is checked).
- More than one user: that a member cannot see another member's apps.
- The MCP server and `/mcp` skill server (they call the same API; run `pnpm test` for them).
- KEV countdown and quarantine, scheduled rebuilds, dependency and base-image updates, daily
  rescans, the webhook.
- The host firewall rules (`scripts/egress-rules.sh`), IPv6, a real browser rendering.

Add a check to `verify.sh` when your change makes one of these cheap to cover locally.

## When you change Runway

- Run `pnpm typecheck` and `pnpm test` first, then this. The unit tests are the fast loop;
  this is the proof that the pieces still work together.
- Keep the sample app tiny and the script free of real names, hosts and addresses: the
  repository is public.
- A new core route belongs in `verify.sh` with the line "what good looks like" in the table above.
