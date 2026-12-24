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

Needs `docker compose`, `curl`, `jq`, `tar` and, for the MCP step, `node` 24 and `pnpm install` done
(the script builds `packages/mcp/dist` itself when it is missing; without it the MCP step says SKIP). The first run downloads images and the Trivy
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
| Traefik-only routes | `GET /auth/verify` on the dashboard host | 403 (the gateway's deny rule; control's own 404 is the second lock), never 200. |
| API token | `POST /account/access-tokens` | A `rwu_` token appears once; `GET /api/v1/me` without it is 401, with it names the admin. |
| Create + configure | `POST /api/v1/apps`, `POST /api/v1/app/configure` | The app gets `<name>.<base domain>` and starts with scan threshold `critical-fixable` (the default for new apps: it blocks critical findings that have a published fix). |
| Deploy | `POST /api/v1/app/deploy` (tar) | `status: deployed`; the app answers `sample v1` on its own address; it shows on the dashboard; the scan is recorded as `warned`. When the plain `node` base image carries critical findings that have no published fix (it does at the time of writing), the answer has a `notice` and `unfixed_critical`, and the app page chip says `no fix yet for N critical`: the deploy goes live, with a warning in words. |
| Blocked deploy | upload `sample-blocked` (an end-of-life Alpine base with a fixable critical); then the node sample at threshold `critical` | At the default: HTTP 409 `status: blocked` with an `explanation` (a fix exists) and a `hint` in words that names a looser value to lower to on purpose; the running app still answers v1, is `running` (not left on `scanning`), is still the current image and can be restarted. At `critical` the plain node base is blocked as well (no fix needed there) and the hint points at a different base image. |
| Deploy again | same, with v2 | `sample v2` is served. |
| Shield: basic auth | `PUT /api/v1/app/basic-auth` | No credentials: 401. Wrong password: 401. Right password: 200 with the app. After switching off: 200 for anyone. |
| Shield: sign-in (SSO) | `PUT /api/v1/app/sso` | An outsider without a session gets a 302 to the dashboard host and never sees the app body. After switching off the app is open again. |
| Roll back | `POST /api/v1/app/rollback` | `status: rolled_back`; the app answers `sample v1`; the current image is v1's image again. |
| Stop / start | `POST /app/stop`, `/app/start` | Stopped: visitors get 503 (the switched-off page). Started: v1 answers again after the health check. |
| Member against member | two members, each with an app (`POST /users`, `POST /apps`) | Member B cannot open, change, deploy to, roll back, rebuild, delete, read the env, logs, source or deploy list of A's app, in the dashboard or over the API with B's own token (404 or a redirect, never data); B's lists, events and audit/users/settings pages show nothing of A. A's app key only ever reaches A (the app named in `X-Runway-App` or `?app=` is ignored), cannot list or create apps and sees no events of B. At the end A's app still answers v1, its env is unchanged, it is not stopped, renamed or deleted, and its key still works. |
| MCP | `mcp-drive.mjs` starts `packages/mcp/dist` over stdio with a home that holds a decoy `~/.runway/config.json` | `RUNWAY_URL` + `RUNWAY_TOKEN` win over that file (the whole walk would fail otherwise): `runway_list_runways` says `config_source.kind: environment`, that the file is not used, and offers one Runway; `RUNWAY_URL` alone next to the file is refused with a message. A new app starts at `critical-fixable`. `runway_create_app`, `runway_configure`, `runway_deploy` (from the sample project), `runway_status` (running) and `runway_logs` work; a token with only the read scope can get the status but is refused `runway_deploy` and `runway_create_app` (403); no token appears in any answer. |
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
- The `/mcp` skill server (`rwd_` skill tokens), MCP Tasks, several Runways in one config
  (`~/.runway/config.json`: the MCP check uses one server and an empty home on purpose) and
  `runway_pull`.
- Members: the check is one pair of members with one app each. Other admin-only routes, the
  per-app e-mail allowlist and ownerless apps are not walked.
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
