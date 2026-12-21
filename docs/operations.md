# Operations

Running Runway day to day: updating it, keeping the apps on it patched, reading
the server figures and limiting what apps can reach.

- [Update Runway](#update-runway)
- [Keep apps patched](#keep-apps-patched)
- [KEV countdown and quarantine](#kev-countdown-and-quarantine)
- [The trash and purge](#the-trash-and-purge)
- [Server figures](#server-figures)
- [Limit what apps can reach (egress rules)](#limit-what-apps-can-reach-egress-rules)
- [Health, audit and backups](#health-audit-and-backups)
- [Upgrade notes](#upgrade-notes)

## Update Runway

Runway's own containers (gateway, BuildKit, control) are pinned in
`docker-compose.yml`: Traefik and BuildKit each on an exact release, never
`latest`. To update, from the install directory (`/opt/runway`):

```bash
git pull                        # picks up new pins and control changes
docker compose pull             # fetch the pinned images
docker compose up -d --build    # recreate what changed, rebuild control
```

This sequence is safe in a scheduled job. `up -d` only recreates containers whose
image or config changed, and deployed apps live in separate containers that are
not touched. To move BuildKit or Traefik to a newer release, change the tag in
`docker-compose.yml` first.

Recreating the gateway detaches it from the app networks. Control reattaches it by
itself, at startup and once a minute, so routes that answer 502 right after an update
come back within a minute. To do it at once, run `docker compose restart control`.

## Keep apps patched

An app only becomes safe when it is rebuilt. The **Rebuild** page (admins) does
that from the stored source with `buildctl --no-cache`, through the normal scan
gate. A new container that is not healthy within two minutes is replaced by the
previous version automatically.

**Two buttons.**

- **Rebuild apps with issues** is the default: the same selection as the weekly
  run (an actively exploited CVE, a critical finding that has a fix, or a
  dependency update Runway may apply), plus apps that have automatic rebuild
  switched off, because a person asked. It lists which apps it will touch and
  why, and is disabled with "Nothing needs a rebuild" when there are none.
- **Rebuild all apps** sits behind a confirmation in the page.

Rebuilds run one app after another, one run at a time. Each app gets a result
(rebuilt, old version kept, failed, skipped) with the findings before and after,
including actively exploited CVEs from the CISA KEV catalogue. An owner can also
rebuild their own app from its page, under the same one-at-a-time rule.

**The weekly run.** Default Sunday 05:00 Europe/Amsterdam, configurable on the
Rebuild page. It rebuilds only apps with issues. An app can opt out on its page.
The result goes to the notification webhook.

**Automatic maintenance.** Each app page has an **Automatic maintenance** card
with five switches, changed by admins and written to the audit log:

- **Weekly rebuild**: include the app in the weekly run (default on).
- **Patch the base image**: when a `FROM` pins an exact patch
  (`nginx:1.30.6-alpine`), a rebuild looks up the newest patch of the same
  major.minor and variant in the registry and builds with it from a build-time
  copy of the Dockerfile. Your stored source is never changed. Never a different
  minor or major. Digest pins and floating tags (`1.30-alpine`, `node:24`,
  `latest`) are left alone (default on).
- **Minor escalation**: if patching still leaves an actively exploited CVE or a
  critical with a fix, Runway tries the lowest newer minor line of the same major
  and variant, up to three lines, for the final stage only. A minor is used only
  if it resolves all targeted findings, is not worse than the running version
  and passes its health check (default on).
- **Update vulnerable dependencies**: on rebuild, Runway raises your own Python
  (`requirements.txt`) and Node (`package.json`, with `package-lock.json`)
  packages that have a known vulnerability with a fix, within the installed major
  version. An update goes live only if the scan improves and the app still
  starts. The changed files are saved as a new source snapshot, and your upload
  stays in the earlier one. Not handled yet: yarn, pnpm and bun lockfiles,
  `pyproject.toml`, Pipfile, hash-pinned requirements (default on).
- **Allow major updates**: off by default. A health check only proves the app
  starts, not that a major update leaves it working, so while this is off a
  rebuild only reports the major update that is available.

**The rebuild gate.** A rebuild goes live only if it is not worse than the running
version (no new CRITICAL and no new actively exploited CVE compared with a fresh
scan of the running image) and the new container passes its health check.
Otherwise the old version keeps running and the reason is reported. The app's own
`scan_threshold` still gates normal deploys, not rebuilds.

**Scripting.** `POST /admin/api/rebuild-all` (returns 202 and a `run_id`) and
`GET /admin/api/rebuild-runs[/<id>]` need an admin dashboard session cookie and the
header `X-Requested-With: runway`. App keys and user tokens cannot call them.

## KEV countdown and quarantine

An actively exploited CVE (on CISA's Known Exploited Vulnerabilities list) in a
running app's runtime packages (build stages never count) starts a term, 7 days by
default and an admin setting on the Rebuild page. The owner gets a notice on day 0
(app page, dashboard and webhook), the app page shows the countdown at the top
with three steps in plain words (rebuild now, ask your agent with a prompt you can
copy, get more time from an admin), and `kev_*` events are raised for agents.

When the term ends, Runway makes one last rebuild attempt, with minor escalation.
If the CVE is still there, the app is **quarantined**: its hostnames are routed to a
public maintenance page (HTTP 503) and the container is stopped. Named volumes and
data stay. As soon as a rebuild or deploy produces an image without the CVE the app
comes back by itself, and it is never restored to the vulnerable image. An admin can
grant a time-boxed **exemption** (a reason and an end date, at most 90 days, audited)
on the app page, which lifts an active quarantine. Ordinary criticals never
quarantine anything.

## The trash and purge

Deleting an app in the dashboard, API or MCP moves it to the trash. It is stopped,
hidden from the lists and from every job (rebuilds, scans, health, quarantine), and
keeps its row, container, image, volumes, environment, stored source and address for
7 days. Its domain stays reserved: no other app can take the name or the hostname
meanwhile. The owner or an admin restores it from the **Deleted** filter; it returns
as a stopped app. A trashed app's key answers HTTP 410.

**Purge.** Control removes trashed apps older than 7 days: once at every start (so a
long downtime catches up) and then every hour, logged as `[trash] purged <id>`. A
purge removes the container, the app's network, the gateway route and the stored
sources, then the database row, which takes the app's deploys, settings and events with
it. The sweep is idempotent and one failing app does not stop the rest; a failed one is
retried at the next sweep. An admin can purge at once with **Delete now** in the trash
(name typed again). Every purge is in the audit log (`app_purged`); the app's own events
go with the app.

**Named Docker volumes are not removed** by a purge, as before: an app's data volumes
(`runway-data-<id>-...`) stay on the server until you remove them yourself
(`docker volume ls`, `docker volume rm`). Do that only when you are sure the data is
not needed, because it cannot be recovered.

**Stopped apps** (stopped by a person, as opposed to quarantined) are skipped by the
weekly rebuild and manual rebuilds, the health watcher, the daily scans and the KEV
quarantine; their KEV fix period pauses and continues at Start.

## Server figures

On `/overview`, admins also see the server's disk, CPU, memory and Docker data
(volumes, images, build cache). Runway reads them from inside its own container,
with no extra mount or privilege:

- CPU and memory from `/proc`, every minute, kept as 5-minute means
- disk from `statfs` on the data volume, every 5 minutes
- Docker data from `docker system df` and `buildctl du` over the Docker socket it
  already uses, every 15 minutes

They are kept 60 days. A disk at 80% puts an item under "This week" in the overview
inbox, at 90% under "Needs you now".

The readings distrust themselves. When a value looks like the container's own view
and not the host's (a memory limit not smaller than `MemTotal`, a tiny or
memory-backed data volume), the page shows it grey as "Container view, not the
host" and writes one `host_metrics_container_view` line to the audit log. A reading
that fails keeps the previous value with "measured N min ago", or says "No data
yet". `HOST_METRICS_INTERVAL_MS=0` turns the measuring off.

To check on the host that the numbers are real, compare:

```bash
df -h /var/lib/docker                       # Use% should equal the Disk figure
head -1 /proc/meminfo                       # MemTotal on the host ...
docker exec runway-control head -1 /proc/meminfo   # ... should be the same inside
docker system df                            # roughly the Data figure (decimal GB)
```

## Limit what apps can reach (egress rules)

Every app runs on its own Docker network, so apps cannot reach each other or the
control plane by name. What they can reach outside Docker is a host firewall
matter, so it is an explicit, reversible step. A **new installation turns it on for you**
(and keeps it on after a reboot); an update of an existing server leaves its network
behaviour alone until you run `enable`.
`scripts/egress-rules.sh` refuses traffic from the app and build networks to the
cloud metadata address (`169.254.169.254`), private ranges (RFC1918, `100.64.0.0/10`
which includes Tailscale) and the host itself, and leaves the internet alone. It
only ever matches those interfaces, so SSH and the rest of the host are untouched.

```bash
sudo /opt/runway/scripts/egress-rules.sh plan      # show what it would do, change nothing
sudo /opt/runway/scripts/egress-rules.sh enable    # apply now AND after every reboot / Docker restart (systemd unit)
sudo /opt/runway/scripts/egress-rules.sh disable   # stop the unit, remove it and the rules
sudo /opt/runway/scripts/egress-rules.sh apply     # install the rules for now only (safe to repeat)
sudo /opt/runway/scripts/egress-rules.sh status     # first line: ACTIVE or NOT ACTIVE, then reboot survival and IPv6
sudo /opt/runway/scripts/egress-rules.sh remove    # roll back
sudo /opt/runway/scripts/egress-rules.sh persist   # only print that systemd unit
```

Options: `--allow-net 10.20.0.0/24` lets apps reach a private destination after all
(an internal API over a VPN), and `--allow-dns IP` names a resolver that is a private
address. The rules live in the kernel only, so they are gone after a reboot unless the unit is
installed (`enable`; the options you pass are written into it). After `apply`, check from an app container
that DNS and the internet still work and that the metadata address does not answer.
**The rules cover IPv4 only.** Nothing filters IPv6: if Docker has IPv6 enabled on the host, app containers can reach IPv6 destinations (including IPv6 addresses inside your network) unfiltered. `egress-rules.sh status` says whether the rules are active, whether they survive a reboot (the systemd unit) and what Docker's IPv6 setting is; run it after every reboot of an older server. Turning the rules on for a server that was installed before they were the default is a step on that server (`egress-rules.sh enable`), Runway does not do it for you. The installer runs `enable` on a new installation; `RUNWAY_EGRESS=0` skips it, `RUNWAY_EGRESS=1` also does it on an update. On a host without systemd it falls back to `apply` and says the rules will not survive a reboot.

## API and MCP only with a Cloudflare service token (optional)

With Cloudflare on, `/api/v1`, `/mcp` and `/llms.txt` sit outside the browser login (they have
their own Runway token check), so claude.ai connectors and agents work. **Settings → Cloudflare
→ API and MCP only with a Cloudflare service token** (off by default) closes that gap: Runway
creates a service token in your Cloudflare account, `/api/v1` and `/mcp` move behind Access with
a policy that only lets in requests carrying it (`CF-Access-Client-Id` and
`CF-Access-Client-Secret`), and `/llms.txt` stays public. The Runway token stays required on top.
The secret is shown once on the settings page (kept in memory for ten minutes, never stored).
**New token** replaces it, **Turn off** deletes it and puts the bypass back. Runway starts
demanding the token only once Cloudflare really has the new policy, so enabling it never leaves a
gap. The API token needs the right to edit Access service tokens. Clients that cannot send extra
headers (some hosted connectors) stop working while the option is on, which is why it is off by
default.

## Moving to a new base domain

Changing the base domain in Settings only affects apps made afterwards. To move the rest, with Cloudflare on, use
**Domains, Move apps to the base domain**: it lists every app whose generated name is not on the base domain
(old name, new name, and why an app is skipped), and one confirmation renames them. Each old name stays as a
301 redirect to the new one, and every app gets its own audit line. Apps with a custom domain are not touched. An
app whose current name sits under the dashboard host is skipped until `DASHBOARD_DOMAIN` has moved: the dashboard's
own host cannot also be an old name.

The dashboard's former host can redirect too: **Domains, Old dashboard names** (a 301 to the current dashboard
host, path kept, never anything else; point its DNS at this server). A name under a former dashboard host is
accepted as an old name of an app as soon as that host is no longer `DASHBOARD_DOMAIN`.

For a base domain inside a zone Cloudflare manages (with a tunnel), Runway creates the DNS records itself, so
Settings and the Health page show the Cloudflare status instead of asking for a wildcard A record.

**Public paths per app.** An administrator can exempt path prefixes of one app from the Cloudflare login (app page, Access tab, "Public paths"; `PUT /api/v1/app/public-paths`; MCP `runway_set_public_paths`), for a caller that cannot sign in, such as a webhook. Runway makes a second Access application `runway: <host> (public)` with the host plus each prefix as destinations and a bypass policy; Access picks the most specific destination, as it does for the dashboard's API paths. The app must check these paths itself. With an IP list the policy only lets in those addresses and Cloudflare refuses the others, but the origin cannot see that: keep ports 80/443 closed (see above), otherwise a request that skips the tunnel is not subject to the list. Deleting the app or switching Access off removes the second application on the next sync. Old names stay redirects for these paths: serving them would go round the IP list.

**Learning the IP list.** On the app page (Access tab, "Learn the IP list"; `POST /api/v1/app/public-paths/learning/start`; MCP `runway_public_learning`) an administrator can let Runway watch who calls the public paths before the list is set: 1 hour to 14 days (default 24 hours), access unchanged meanwhile. Source: Cloudflare GraphQL analytics (`httpRequestsAdaptiveGroups` by client address, AS, country, status and path) when the token has *Zone, Analytics: Read* (Test connection says whether it does); polled hourly and stored by Runway, because the Free plan samples and only looks back about a day. Without that right Runway falls back to the origin check, which only sees callers that arrive through the tunnel and knows no answer codes or networks. The result is a proposal: exact addresses, grouped to a /24 or /48 only when at least 3 addresses sit in it (never broader), addresses that only got errors left out, existing entries kept. Per app the choice is "propose, I approve" (default) or "lock automatically" when at least N requests (default 20) were seen. After locking, refused callers are watched (needs Zone Analytics: Read) and shown with a one-click "Add this address", because a cloud sender often has more outgoing addresses than one day shows. Some Cloudflare plans do not offer every analytics field (for example the AS number): Runway then leaves it out, still collects the addresses, and says on the app page what is missing; Test connection reports the same before you start. Start, end, lock and refusals are in the audit log, as `public_*` events, as owner notices and as a banner on the dashboard.

**Hosts two levels under the zone.** Cloudflare's free Universal SSL certificate covers `example.app` and `*.example.app` only. A base domain such as `runway.example.app` makes every app `app.runway.example.app`, which gets a TLS handshake failure. Runway therefore does not publish such a host (Sync and the background sync both skip it, the Domains page lists it under DNS records), and Settings does not save such a base domain, until an administrator confirms ("Publish anyway" / "Save anyway", audited) or Advanced Certificate Manager / Total TLS covers it: Runway reads `GET /zones/:id/ssl/certificate_packs` and lifts the block by itself when an active pack has `*.runway.example.app`. When that call fails (a token without the right), the host counts as not covered. Records Runway already made are never pulled by this check.

## Old names of an app

An app that moved to another name (a new domain, a move to Cloudflare) can keep its
**old name** alive: **Access tab → Old names**, `PUT /api/v1/app/old-names` or the
`runway_set_old_name` MCP tool. The old name answers **only** with a permanent redirect (301,
path and query kept) to the app's current name, never with the app, so it is no way around the
access rules of the new name. Point the old name's DNS at the server; Runway gets its own
Let's Encrypt certificate for it. Old names are stored apart from the app's own names, so they
never reach Cloudflare DNS, the tunnel or Access.

A name can be set to **serve** (answer as the app too) but only for a public app: Cloudflare
Access off for that app, no single sign-on. It falls back to redirecting by itself when the app
stops being public.

**Ports 80 and 443.** Without Cloudflare the gateway answers old names, as for everything.
With Cloudflare on you normally want the gateway to publish nothing (all traffic comes through
the tunnel), but old names are reached on the server's own address. Hence the **redirector**: a
separate, minimal Caddy container (`runway-redirector`) that Runway starts when Cloudflare is
on, "ports closed" is ticked in Settings and old names exist. It holds 80/443 and only
redirects these names: no Docker socket, no network to the apps or control, read-only root
filesystem, every capability dropped but binding a low port, 128 MB. A request for an app's name
sent straight to the server's address gets a 404 (80) or no certificate (443), never the app.
To get there, move the gateway off the ports (`.env`: `RUNWAY_GATEWAY_BIND=127.0.0.1`,
`RUNWAY_GATEWAY_HTTP_PORT=18080`, `RUNWAY_GATEWAY_HTTPS_PORT=18443`), `docker compose up -d`,
and tick "ports closed". The **Domains** page lists every old name and says who answers and why
80/443 cannot be closed yet. The redirector is replaced when its list changes (a short blip for
the old names only) and removed when the last name goes or Cloudflare is switched off.

## Health, audit and backups

- **Health** (admins): a page with the checks for Docker, BuildKit, wildcard DNS,
  Traefik and the scanner (binary, cache and vulnerability database).
- **Audit** (admins): every admin action, sign-in and failed attempt, and what API
  keys and tokens did (which field changed, never the value). Refused requests are
  counted in one line per source and ten minutes. Filter on everything, people,
  API and MCP, or refused.
- **Backups**: `scripts/backup-db.sh` makes a consistent SQLite snapshot with
  `sqlite3 .backup` (the `sqlite3` command must be installed) and keeps the last 7.
  See [Configuration](configuration.md#where-state-lives) for the volumes.

## Upgrade notes

Things that change behaviour for people when you upgrade from an older install:

- **Sessions.** The first start after the host-only cookie change ends every
  dashboard session once, so everyone signs in again.
- **App keys.** Keys are stored as hashes and cannot be shown again. Existing keys
  keep working. Rotate one on the app page when you need a new copy.
- **Per-app networks.** Apps deployed before the change stay on the shared
  `runway-apps` network until their next deploy or rebuild. Control logs how many.
- **Container hardening** applies to an app at its next deploy or rebuild.
  `RUNWAY_HARDENING=relaxed` is the emergency brake.
- **OAuth sign-in** no longer creates accounts for everyone. Fill the allowlist on the
  **Users** page before people sign in with Google or Microsoft for the first time.
- **Duplicate domains.** If two apps already share a domain, Runway logs it and writes a
  `domain_duplicates_detected` audit line instead of failing; rename one of the apps.
- **Ownerless apps.** Apps whose owner no longer exists become admin-only
  (`app_owner_unlinked` in the audit log). Assign an owner on the app's **Config** tab.
- **Basic auth** (0.52 and 0.53). Passwords set from now on need 12 characters; existing
  ones keep working. In 0.53 the password check moves from Traefik to control: at the first
  start control rewrites the route file of every app with basic auth (nobody needs to
  redeploy), a signing secret for trusted-device cookies is made once
  (`basic_auth_cookie_secret` in the settings), and lockouts are kept in memory. People who
  are already signed in keep working (the browser sends its credentials again and gets a
  cookie). If control is down, apps with basic auth are closed. Run `docker compose up -d` once so the
  gateway picks up `RUNWAY_TRUSTED_PROXIES`.
- **App descriptions** (0.49 and 0.50). The first start of 0.50 fills empty descriptions
  once, in the background, from the stored sources (`[description-backfill]` lines in
  the control log; it does not delay the start).
- **Stop and the trash** (0.51). Existing apps are unaffected: nothing is stopped or in
  the trash until somebody does it. The purge sweep starts with control.
- **Skill tokens** (`rwd_`) that had no expiry got one of 90 days at the upgrade.
