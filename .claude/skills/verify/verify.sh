#!/usr/bin/env bash
# Verify Runway end to end on a local Docker, with throwaway data and nothing real behind it.
#   verify.sh up      start an isolated stack (compose project "runwayverify", 127.0.0.1 only)
#   verify.sh run     walk the core routes and print PASS/FAIL per check (exit 1 on any FAIL)
#   verify.sh down    remove the stack, its volumes and the sample app's containers/images
#   verify.sh all     up, run, down (down also when run fails)
# Needs: docker compose, curl, jq, tar. No Cloudflare, no DNS, no real tokens: everything resolves to 127.0.0.1.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
DIR="${VERIFY_DIR:-$ROOT/tmp/runway-verify}"          # state of this run (gitignored)
PROJECT="runwayverify"
DASH="runway.verify.example.test"                      # dashboard host (never resolves outside this script)
BASE="verify.example.test"                             # base domain: apps live at <name>.verify.example.test
HTTPS_PORT="${VERIFY_HTTPS_PORT:-18443}"
HTTP_PORT="${VERIFY_HTTP_PORT:-18080}"
APP_NAME="verify-sample"
APP_HOST="$APP_NAME.$BASE"
ADMIN_USER="verifyadmin"
ADMIN_PASS="verify-pass-$(date +%s)"
SETUP_TOKEN="verify-setup-token-0123456789"
COMPOSE=(docker compose -p "$PROJECT" --env-file "$DIR/env" -f "$ROOT/docker-compose.yml" -f "$HERE/compose.override.yml")

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "PASS  $1"; }
fail() { FAIL=$((FAIL + 1)); echo "FAIL  $1  ::  $2"; }
expect() { # expect "<what you must see>" "<got>" "<want, substring>"
  if [[ "$2" == *"$3"* ]]; then pass "$1"; else fail "$1" "wanted '$3', got '${2:0:160}'"; fi
}

# Traefik reloads its files and the app starts after the answer: poll until the app host says what we expect.
wait_for() { # wait_for <substring> [seconds]
  local end=$((SECONDS + ${2:-45})) body=""
  while (( SECONDS < end )); do
    body="$(apphost "https://$APP_HOST:$HTTPS_PORT/")"
    [[ "$body" == *"$1"* ]] && { echo "$body"; return 0; }
    sleep 2
  done
  echo "$body"
}

# Any app host, and calls as someone else: capi <token> <app id> METHOD PATH [curl args].
hget() { local h="$1"; shift; curl -sk --max-time 60 --resolve "$h:$HTTPS_PORT:127.0.0.1" "$@"; }
capi() {
  local t="$1" a="$2" m="$3" p="$4"; shift 4
  dash -X "$m" "https://$DASH:$HTTPS_PORT/api/v1$p" -H "Authorization: Bearer $t" -H "X-Runway-App: $a" "$@"
}
code_of() { "$@" -o /dev/null -w '%{http_code}'; }
refused() { # refused "<what B must not be able to do>" <http code>: 4xx and never 2xx
  [[ "$2" =~ ^(302|303|400|401|403|404|410)$ ]] && pass "$1" || fail "$1" "got HTTP $2"
}
login_jar() { # login_jar <jar> <user> <pass>
  local c; c="$(dash -c "$1" "https://$DASH:$HTTPS_PORT/login" | csrf_of)"
  dash -b "$1" -c "$1" -o /dev/null -d "_csrf=$c&username=$2&password=$3" "https://$DASH:$HTTPS_PORT/login"
}
new_member_app() { # new_member_app <jar> <name> -> prints "<app id> <app key>"
  local c id key
  c="$(dash -b "$1" "https://$DASH:$HTTPS_PORT/" | csrf_of)"
  id="$(dash -b "$1" -o /dev/null -w '%{redirect_url}' -d "_csrf=$c" "https://$DASH:$HTTPS_PORT/apps" | sed 's/.*new=//')"
  key="$(dash -b "$1" "https://$DASH:$HTTPS_PORT/?new=$id" | grep -o 'rwy_[A-Za-z0-9_-]*' | head -1)"
  echo "$id $key"
}

# curl against the dashboard or an app host; every name resolves to this machine, TLS is the gateway's self-made certificate.
dash() { curl -sk --max-time 60 --resolve "$DASH:$HTTPS_PORT:127.0.0.1" "$@"; }
apphost() { curl -sk --max-time 60 --resolve "$APP_HOST:$HTTPS_PORT:127.0.0.1" "$@"; }
api() { # api METHOD PATH [curl args]; JSON bodies via ajson (uses the admin user token and the app picked by X-Runway-App)
  local m="$1" p="$2"; shift 2
  dash -X "$m" "https://$DASH:$HTTPS_PORT/api/v1$p" -H "Authorization: Bearer $TOKEN" -H "X-Runway-App: ${APP_ID:-}" \
    "$@"
}
ajson() { local m="$1" p="$2" b="${3:-{\}}"; api "$m" "$p" -H "Content-Type: application/json" -d "$b"; }
csrf_of() { grep -o 'name="_csrf" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'; }

cmd_up() {
  mkdir -p "$DIR"
  cat > "$DIR/env" <<ENV
DASHBOARD_DOMAIN=$DASH
ACME_EMAIL=verify@example.test
SETUP_TOKEN=$SETUP_TOKEN
RUNWAY_GATEWAY_BIND=127.0.0.1
RUNWAY_GATEWAY_HTTP_PORT=$HTTP_PORT
RUNWAY_GATEWAY_HTTPS_PORT=$HTTPS_PORT
ENV
  if docker ps -a --format '{{.Names}}' | grep -qE '^runway-(control|gateway|buildkit)$'; then
    echo "A container named runway-control/-gateway/-buildkit already exists on this Docker. Not touching it; stop here." >&2
    return 2
  fi
  "${COMPOSE[@]}" up -d --build || return 1
  for _ in $(seq 1 60); do
    [[ "$(dash -o /dev/null -w '%{http_code}' "https://$DASH:$HTTPS_PORT/login")" =~ ^(200|302)$ ]] && return 0
    sleep 2
  done
  echo "Runway did not come up; see: docker logs runway-control" >&2
  return 1
}

cmd_down() {
  # Only what this script made: the compose project, and the app containers/networks/images whose ids it recorded.
  if [[ -f "$DIR/app_ids" ]]; then
    while read -r id; do
      [[ -n "$id" ]] || continue
      docker rm -f "runway-app-$id" >/dev/null 2>&1
      docker network rm "runway-net-$id" >/dev/null 2>&1
      docker images --format '{{.Repository}}:{{.Tag}}' | grep "^runway-app-$id:" | xargs -r docker rmi >/dev/null 2>&1
    done < "$DIR/app_ids"
  fi
  "${COMPOSE[@]}" down -v --remove-orphans 2>&1 | tail -3
  rm -rf "$DIR"
}

make_blocked_tar() { # the sample whose base image the scan blocks
  tar -cf "$1" -C "$HERE/sample-blocked" .
}

make_tar() { # make_tar <version> <out.tar>: the sample app with VERSION set
  local w; w="$(mktemp -d)"
  cp "$HERE"/sample-app/{Dockerfile,server.js} "$w/"
  echo "$1" > "$w/VERSION"
  tar -cf "$2" -C "$w" .
  rm -rf "$w"
}

cmd_run() {
  [[ -f "$DIR/env" ]] || { echo "Run 'verify.sh up' first." >&2; return 2; }
  local jar="$DIR/jar" out csrf

  echo "== 1. First start: setup, sign-in, sign-out"
  expect "anonymous visitor is sent to sign in" "$(dash -o /dev/null -w '%{http_code} %{redirect_url}' "https://$DASH:$HTTPS_PORT/")" "302"
  csrf="$(dash -c "$jar" "https://$DASH:$HTTPS_PORT/setup" | csrf_of)"
  expect "setup with a wrong token is refused" "$(dash -b "$jar" -o /dev/null -w '%{redirect_url}' -d "_csrf=$csrf&setup_token=wrong-token-0000000000&username=$ADMIN_USER&password=$ADMIN_PASS" "https://$DASH:$HTTPS_PORT/setup")" "error=token"
  expect "setup with the token creates the first admin" "$(dash -b "$jar" -c "$jar" -o /dev/null -w '%{http_code}' -d "_csrf=$csrf&setup_token=$SETUP_TOKEN&username=$ADMIN_USER&password=$ADMIN_PASS&base_domain=$BASE" "https://$DASH:$HTTPS_PORT/setup")" "302"
  expect "the dashboard opens with that session" "$(dash -b "$jar" -o /dev/null -w '%{http_code}' "https://$DASH:$HTTPS_PORT/")" "200"
  expect "setup is closed afterwards" "$(dash -o /dev/null -w '%{redirect_url}' "https://$DASH:$HTTPS_PORT/setup")" "/login"
  local jar2="$DIR/jar2"
  csrf="$(dash -c "$jar2" "https://$DASH:$HTTPS_PORT/login" | csrf_of)"
  expect "a wrong password does not sign in" "$(dash -b "$jar2" -c "$jar2" -o /dev/null -w '%{redirect_url}' -d "_csrf=$csrf&username=$ADMIN_USER&password=not-the-password" "https://$DASH:$HTTPS_PORT/login")" "error"
  csrf="$(dash -b "$jar2" -c "$jar2" "https://$DASH:$HTTPS_PORT/login" | csrf_of)"
  expect "the right password signs in" "$(dash -b "$jar2" -c "$jar2" -o /dev/null -w '%{http_code}' -d "_csrf=$csrf&username=$ADMIN_USER&password=$ADMIN_PASS" "https://$DASH:$HTTPS_PORT/login")" "302"
  expect "that session opens the dashboard" "$(dash -b "$jar2" -o /dev/null -w '%{http_code}' "https://$DASH:$HTTPS_PORT/")" "200"
  expect "the overview page renders" "$(dash -b "$jar" "https://$DASH:$HTTPS_PORT/overview")" "Overview"
  code="$(dash -o /dev/null -w '%{http_code}' "https://$DASH:$HTTPS_PORT/auth/verify")"
  [[ "$code" == 403 || "$code" == 404 ]] && pass "/auth/verify is not reachable on the dashboard host (Traefik-only route)" || fail "/auth/verify is not reachable on the dashboard host" "got $code"

  echo "== 2. A user token for the API"
  csrf="$(dash -b "$jar" "https://$DASH:$HTTPS_PORT/account" | csrf_of)"
  out="$(dash -b "$jar" -d "_csrf=$csrf&name=verify&scope=admin&days=1" "https://$DASH:$HTTPS_PORT/account/access-tokens")"
  TOKEN="$(echo "$out" | grep -o 'rwu_[A-Za-z0-9_-]*' | head -1)"
  [[ -n "$TOKEN" ]] && pass "an admin token was created" || { fail "an admin token was created" "no token in the answer"; return 1; }
  expect "the API refuses a call without a token" "$(dash -o /dev/null -w '%{http_code}' "https://$DASH:$HTTPS_PORT/api/v1/me")" "401"
  expect "the token identifies the admin" "$(api GET /me)" "$ADMIN_USER"
  expect "/llms.txt is public and describes the API" "$(dash "https://$DASH:$HTTPS_PORT/llms.txt")" "/api/v1"

  echo "== 3. Create and configure an app"
  APP_ID="$(api POST /apps | jq -r '.id // empty')"
  [[ -n "$APP_ID" ]] && pass "an app was created" || { fail "an app was created" "no id"; return 1; }
  echo "$APP_ID" >> "$DIR/app_ids"
  out="$(ajson POST /app/configure "{\"name\":\"$APP_NAME\",\"runtime\":\"node\"}")"
  expect "configure gives the app its address" "$out" "$APP_HOST"
  expect "a new app starts with scan threshold critical-fixable (the default)" "$(echo "$out" | jq -r '.scan_threshold + " " + .effective_scan_threshold')" "critical-fixable critical-fixable"

  echo "== 4. Deploy v1 and open it"
  make_tar v1 "$DIR/v1.tar"
  out="$(api POST /app/deploy -H "Content-Type: application/x-tar" --data-binary "@$DIR/v1.tar" --max-time 900)"
  expect "deploy v1 succeeds at the default threshold (the plain node base image goes live)" "$(echo "$out" | jq -r '.status // .error')" "deployed"
  V1_CRIT="$(echo "$out" | jq -r '.scan.counts.critical // 0')"
  if [[ "$V1_CRIT" -gt 0 ]]; then
    # The base image has critical findings, but none with a published fix (else the default would have blocked it): the
    # deploy is a warning, and the answer must say so in words, also for an agent that only reads the status.
    expect "..., with critical findings that have no published fix, it says so in a notice" "$(echo "$out" | jq -r '.notice')" "no published fix yet"
    expect "..., and lists them" "$(echo "$out" | jq -r '.unfixed_critical | length')" "$V1_CRIT"
    expect "..., and the app page chip says it" "$(dash -b "$jar" "https://$DASH:$HTTPS_PORT/apps/$APP_ID")" "no fix yet for"
  else
    echo "NOTE  the sample's base image has no critical findings today: the 'no fix' notice is not exercised"
  fi
  expect "the app answers on its own address (v1)" "$(wait_for "sample v1")" "sample v1"
  expect "the app shows in the dashboard" "$(dash -b "$jar" "https://$DASH:$HTTPS_PORT/")" "$APP_NAME"
  expect "the app page opens" "$(dash -b "$jar" -o /dev/null -w '%{http_code}' "https://$DASH:$HTTPS_PORT/apps/$APP_ID")" "200"
  expect "the security scan ran and is recorded" "$(api GET /app/scan | jq -r '.scan.status // "none"')" "warned"
  V1_TAG="$(api GET '/app/deploys?limit=5' | jq -r '.current_image_tag')"
  [[ "$V1_TAG" == runway-app-* ]] && pass "the deploy is in the history and is the current image" || fail "the deploy is in the history and is the current image" "no current image"

  echo "== 4b. A blocked deploy leaves the running app alone"
  make_blocked_tar "$DIR/blocked.tar"
  out="$(api POST /app/deploy -H "Content-Type: application/x-tar" --data-binary "@$DIR/blocked.tar" --max-time 900)"
  expect "a build with a critical finding that HAS a fix is blocked at the default" "$(echo "$out" | jq -r '.status')" "blocked"
  expect "..., and says in words which finding and why" "$(echo "$out" | jq -r '.explanation.summary')" "blocks critical findings that have a published fix"
  expect "..., that a fix exists" "$(echo "$out" | jq -r '.explanation.fix_available | tostring')" "true"
  expect "..., what to do" "$(echo "$out" | jq -r '.hint')" "newer base image"
  expect "..., and how to lower it on purpose, to a LOOSER value" "$(echo "$out" | jq -r '.hint')" '"threshold":"none"'
  expect "the running app is not touched: still answers v1" "$(apphost "https://$APP_HOST:$HTTPS_PORT/")" "sample v1"
  expect "..., its status is running (not left on scanning)" "$(api GET /app | jq -r .status)" "running"
  expect "..., and it is still the current image" "$(api GET '/app/deploys?limit=5' | jq -r '.current_image_tag')" "$V1_TAG"
  expect "..., and it can still be restarted (it is not 'busy')" "$(api POST /app/restart | jq -r '.status // .error')" "running"
  if [[ "$V1_CRIT" -gt 0 ]]; then
    expect "threshold critical can be chosen" "$(ajson PUT /app/scan-threshold '{"threshold":"critical"}' | jq -r '.scan_threshold // .error')" "critical"
    out="$(api POST /app/deploy -H "Content-Type: application/x-tar" --data-binary "@$DIR/v1.tar" --max-time 900)"
    expect "at critical the same base image IS blocked: a critical without a fix counts there" "$(echo "$out" | jq -r '.status')" "blocked"
    expect "..., and the message says no fix is published and points at another base image" "$(echo "$out" | jq -r '.hint')" "different base image"
    expect "the running app is still v1 and running" "$(wait_for "sample v1"):$(api GET /app | jq -r .status)" "running"
    expect "threshold critical-fixable can be chosen again" "$(ajson PUT /app/scan-threshold '{"threshold":"critical-fixable"}' | jq -r '.scan_threshold // .error')" "critical-fixable"
  fi

  echo "== 5. Deploy v2"
  make_tar v2 "$DIR/v2.tar"
  out="$(api POST /app/deploy -H "Content-Type: application/x-tar" --data-binary "@$DIR/v2.tar" --max-time 900)"
  expect "deploy v2 succeeds" "$(echo "$out" | jq -r '.status // .error')" "deployed"
  expect "the app now answers v2" "$(wait_for "sample v2")" "sample v2"

  echo "== 6. Shield the app and check an outsider is refused"
  expect "basic auth can be switched on" "$(ajson PUT /app/basic-auth '{"enabled":true,"username":"guest","password":"verify-guest-password-1"}' | jq -r 'if .error then .error else (.basic_auth.enabled | tostring) end')" "true"
  sleep 3
  expect "no credentials: refused (401)" "$(apphost -o /dev/null -w '%{http_code}' "https://$APP_HOST:$HTTPS_PORT/")" "401"
  expect "wrong password: refused (401)" "$(apphost -o /dev/null -w '%{http_code}' -u guest:wrong-password-123 "https://$APP_HOST:$HTTPS_PORT/")" "401"
  expect "right password: let in" "$(apphost -u guest:verify-guest-password-1 "https://$APP_HOST:$HTTPS_PORT/")" "sample v2"
  expect "basic auth can be switched off" "$(ajson PUT /app/basic-auth '{"enabled":false}' | jq -r 'if .error then .error else (.basic_auth.enabled | tostring) end')" "false"
  sleep 3
  expect "open again after switching it off" "$(apphost -o /dev/null -w '%{http_code}' "https://$APP_HOST:$HTTPS_PORT/")" "200"
  expect "sign-in (SSO) can be switched on for one address" "$(ajson PUT /app/sso '{"enabled":true,"allowed_emails":["someone@example.org"]}' | jq -r '.sso_enabled // .error')" "true"
  sleep 3
  out="$(apphost -o /dev/null -w '%{http_code} %{redirect_url}' "https://$APP_HOST:$HTTPS_PORT/")"
  expect "an outsider without a session is sent to the dashboard sign-in" "$out" "302 https://$DASH"
  [[ "$(apphost "https://$APP_HOST:$HTTPS_PORT/")" == *"sample"* ]] && fail "the app body is not served to an outsider" "body leaked" || pass "the app body is not served to an outsider"
  expect "sign-in can be switched off again" "$(ajson PUT /app/sso '{"enabled":false}' | jq -r 'if .error then .error else (.sso_enabled | tostring) end')" "false"
  sleep 3

  echo "== 7. Roll back"
  expect "rollback to the previous deploy" "$(ajson POST /app/rollback '{}' | jq -r '.status // .error')" "rolled_back"
  sleep 3
  expect "the app answers v1 again" "$(wait_for "sample v1")" "sample v1"
  expect "the history says v1's image is current again" "$(api GET '/app/deploys?limit=5' | jq -r '.current_image_tag')" "$V1_TAG"

  echo "== 8. Stop, start, delete"
  expect "stop switches the app off" "$(api POST /app/stop | jq -r '.status // .error')" "stopped"
  expect "visitors get the switched-off page (503)" "$(apphost -o /dev/null -w '%{http_code}' "https://$APP_HOST:$HTTPS_PORT/")" "503"
  expect "start brings it back" "$(api POST /app/start | jq -r '.status // .error')" "running"
  expect "the app answers again" "$(wait_for "sample v1")" "sample v1"
  expect "delete needs the exact name" "$(ajson DELETE /app '{"confirm":"wrong"}')" "\"code\":\"confirm\""
  expect "delete moves the app to the trash" "$(ajson DELETE /app "{\"confirm\":\"$APP_NAME\"}" | jq -r '.status // .error')" "in_trash"
  expect "the app no longer answers as the app" "$(apphost "https://$APP_HOST:$HTTPS_PORT/" | grep -c 'sample v1')" "0"
  expect "the trashed app is gone for the API (404 for a user token, 410 for the app's own key)" "$(api GET /app -o /dev/null -w '%{http_code}')" "404"
  expect "the audit log shows what happened" "$(dash -b "$jar" "https://$DASH:$HTTPS_PORT/audit")" "app_created"

  echo "== 9. Member against member"
  local PA="verify-pass-a-$(date +%s)" PB="verify-pass-b-$(date +%s)" ja="$DIR/jar-a" jb="$DIR/jar-b"
  for u in member-a member-b; do
    csrf="$(dash -b "$jar" "https://$DASH:$HTTPS_PORT/users" | csrf_of)"
    p="$PA"; [[ $u == member-b ]] && p="$PB"
    dash -b "$jar" -o /dev/null -d "_csrf=$csrf&username=$u&password=$p" "https://$DASH:$HTTPS_PORT/users"
  done
  login_jar "$ja" member-a "$PA"; login_jar "$jb" member-b "$PB"
  expect "member A signs in" "$(dash -b "$ja" -o /dev/null -w '%{http_code}' "https://$DASH:$HTTPS_PORT/")" "200"
  expect "member B signs in" "$(dash -b "$jb" -o /dev/null -w '%{http_code}' "https://$DASH:$HTTPS_PORT/")" "200"
  read -r A_ID A_KEY <<< "$(new_member_app "$ja")"
  read -r B_ID B_KEY <<< "$(new_member_app "$jb")"
  [[ -n "$A_ID" && "$A_KEY" == rwy_* && -n "$B_ID" && "$B_KEY" == rwy_* && "$A_ID" != "$B_ID" ]] \
    && pass "each member created an app and got its key" || { fail "each member created an app and got its key" "A=$A_ID B=$B_ID"; return 1; }
  echo "$A_ID" >> "$DIR/app_ids"; echo "$B_ID" >> "$DIR/app_ids"
  local A_HOST="verify-a.$BASE"
  csrf="$(dash -b "$ja" "https://$DASH:$HTTPS_PORT/account" | csrf_of)"
  local TOKEN_A TOKEN_B
  TOKEN_A="$(dash -b "$ja" -d "_csrf=$csrf&name=verify-a&scope=deploy&days=1" "https://$DASH:$HTTPS_PORT/account/access-tokens" | grep -o 'rwu_[A-Za-z0-9_-]*' | head -1)"
  csrf="$(dash -b "$jb" "https://$DASH:$HTTPS_PORT/account" | csrf_of)"
  TOKEN_B="$(dash -b "$jb" -d "_csrf=$csrf&name=verify-b&scope=deploy&days=1" "https://$DASH:$HTTPS_PORT/account/access-tokens" | grep -o 'rwu_[A-Za-z0-9_-]*' | head -1)"
  expect "each member got a deploy token" "$TOKEN_A $TOKEN_B" "rwu_"
  # A configures and deploys through its own app key, with a secret in the environment; B gets a secret of its own.
  curl_key() { local k="$1" m="$2" p="$3"; shift 3; dash -X "$m" "https://$DASH:$HTTPS_PORT/api/v1$p" -H "Authorization: Bearer $k" "$@"; }
  curl_key "$A_KEY" POST /app/configure -H "Content-Type: application/json" -d '{"name":"verify-a","runtime":"node"}' >/dev/null
  curl_key "$B_KEY" POST /app/configure -H "Content-Type: application/json" -d '{"name":"verify-b","runtime":"node"}' >/dev/null
  curl_key "$A_KEY" PUT /app/env -H "Content-Type: application/json" -d '{"env":{"SECRET_A":"secret-of-a-111"}}' >/dev/null
  curl_key "$B_KEY" PUT /app/env -H "Content-Type: application/json" -d '{"env":{"SECRET_B":"secret-of-b-222"}}' >/dev/null
  make_tar v1 "$DIR/a.tar"
  expect "A deploys its app with its own key" "$(curl_key "$A_KEY" POST /app/deploy -H "Content-Type: application/x-tar" --data-binary "@$DIR/a.tar" --max-time 900 | jq -r '.status // .error')" "deployed"
  expect "A's app answers" "$(for _ in $(seq 1 20); do b="$(hget "$A_HOST" "https://$A_HOST:$HTTPS_PORT/")"; [[ "$b" == *sample* ]] && break; sleep 2; done; echo "$b")" "sample v1"
  expect "an app made in the dashboard starts at critical-fixable too (B did not touch it)" "$(curl_key "$B_KEY" GET /app | jq -r .scan_threshold)" "critical-fixable"
  expect "B sees its own app" "$(capi "$TOKEN_B" "$B_ID" GET /app | jq -r .name)" "verify-b"

  echo "-- B against A's app, through the dashboard"
  local base="https://$DASH:$HTTPS_PORT"
  local hdr=(-H "X-Requested-With: runway" -H "Sec-Fetch-Site: same-origin")
  csrf="$(dash -b "$jb" "$base/" | csrf_of)"
  refused "B cannot open A's app page" "$(code_of dash -b "$jb" "$base/apps/$A_ID")"
  [[ "$(dash -b "$jb" -L "$base/apps/$A_ID")" == *verify-a* ]] && fail "A's app page does not show A's app to B" "the page names it" || pass "A's app page does not show A's app to B"
  [[ "$(dash -b "$jb" "$base/")" == *verify-a* ]] && fail "B's app list does not contain A's app" "listed" || pass "B's app list does not contain A's app"
  b="$(dash -b "$jb" "${hdr[@]}" "$base/apps/$A_ID/env/SECRET_A/value")"
  [[ "$b" == *secret-of-a* ]] && fail "B cannot read A's env value" "the value came back" || pass "B cannot read A's env value"
  refused "B cannot download A's source" "$(code_of dash -b "$jb" "$base/apps/$A_ID/source")"
  for act in "env|key=PWNED&value=1" "description|description=owned" "stop|" "restart|" "rollback/1|" "rebuild|" "rescan|" "basic-auth|enabled=1&username=x&password=hackerhacker12" "scan-threshold|threshold=none" "domain|custom_domain=evil.example.test" "delete|confirm=verify-a" "purge|confirm=verify-a" "key/rotate|"; do
    refused "B cannot POST /apps/<A>/${act%%|*}" "$(code_of dash -b "$jb" -d "_csrf=$csrf&${act#*|}" "$base/apps/$A_ID/${act%%|*}")"
  done
  refused "B cannot read the audit log" "$(code_of dash -b "$jb" "$base/audit")"
  refused "B cannot open the users page" "$(code_of dash -b "$jb" "$base/users")"
  refused "B cannot open the settings page" "$(code_of dash -b "$jb" "$base/settings")"

  echo "-- B against A's app, through the API (B's own token, A's app id)"
  for call in "GET|/app" "GET|/app/env" "GET|/app/logs" "GET|/app/status" "GET|/app/deploys" "GET|/app/scan" "GET|/app/source" "GET|/app/old-names" "PUT|/app/env" "PUT|/app/description" "POST|/app/stop" "POST|/app/rollback" "POST|/app/rebuild" "POST|/app/rotate-key" "DELETE|/app"; do
    m="${call%%|*}"; pth="${call#*|}"
    refused "B's token cannot $m $pth on A's app" "$(code_of capi "$TOKEN_B" "$A_ID" "$m" "$pth" -H "Content-Type: application/json" -d '{"env":{"PWNED":"1"},"confirm":"verify-a","description":"owned"}')"
  done
  refused "B's token cannot deploy to A's app" "$(code_of capi "$TOKEN_B" "$A_ID" POST /app/deploy -H "Content-Type: application/x-tar" --data-binary "@$DIR/v2.tar")"
  refused "B's token cannot name A's app with ?app=" "$(code_of dash -H "Authorization: Bearer $TOKEN_B" "$base/api/v1/app?app=$A_ID")"
  b="$(capi "$TOKEN_B" "$B_ID" GET /apps)"
  [[ "$b" == *"$A_ID"* ]] && fail "B's app list over the API does not contain A's app" "listed" || pass "B's app list over the API does not contain A's app"
  b="$(dash -H "Authorization: Bearer $TOKEN_B" "$base/api/v1/events?limit=200")"
  [[ "$b" == *"$A_ID"* ]] && fail "B's events do not mention A's app" "listed" || pass "B's events do not mention A's app"

  echo "-- A's app key against B"
  expect "A's key says it is A's app, whatever app B's id is named" "$(capi "$A_KEY" "$B_ID" GET /app | jq -r .id)" "$A_ID"
  expect "A's key with ?app=<B> still gives A's app" "$(dash -H "Authorization: Bearer $A_KEY" "$base/api/v1/app?app=$B_ID" | jq -r .id)" "$A_ID"
  b="$(capi "$A_KEY" "$B_ID" GET /app/env)"
  [[ "$b" == *secret-of-a* && "$b" != *secret-of-b* ]] && pass "A's key reads only A's environment" || fail "A's key reads only A's environment" "${b:0:120}"
  refused "A's key cannot list apps (account routes need a user token)" "$(code_of capi "$A_KEY" "$B_ID" GET /apps)"
  refused "A's key cannot create apps" "$(code_of capi "$A_KEY" "$B_ID" POST /apps)"
  b="$(capi "$A_KEY" "$B_ID" GET /events?limit=200)"
  [[ "$b" == *"$B_ID"* ]] && fail "A's key sees no events of B's app" "listed" || pass "A's key sees no events of B's app"

  echo "-- and A's app is exactly as A left it"
  expect "A's app still answers v1" "$(hget "$A_HOST" "https://$A_HOST:$HTTPS_PORT/")" "sample v1"
  b="$(curl_key "$A_KEY" GET /app/env)"
  [[ "$b" == *secret-of-a* && "$b" != *PWNED* ]] && pass "A's environment is untouched" || fail "A's environment is untouched" "${b:0:120}"
  expect "A's app is not stopped, trashed or renamed" "$(curl_key "$A_KEY" GET /app | jq -r '.name + " " + .status')" "verify-a running"
  expect "A's description is untouched" "$(curl_key "$A_KEY" GET /app | jq -r '.description // "none"' | grep -vc owned)" "1"
  expect "A's scan threshold, custom domain and basic auth are untouched" "$(curl_key "$A_KEY" GET /app | jq -r '[.scan_threshold, (.custom_domain // "none")] | join(" ")')" "critical-fixable none"
  expect "..., custom domain still empty" "$(curl_key "$A_KEY" GET /app | jq -r '.custom_domain // "none"')" "none"
  expect "..., and still no basic auth in front of A's app" "$(hget "$A_HOST" -o /dev/null -w '%{http_code}' "https://$A_HOST:$HTTPS_PORT/")" "200"
  expect "A's key still works (not rotated)" "$(curl_key "$A_KEY" GET /app -o /dev/null -w '%{http_code}')" "200"

  echo "== 10. The MCP server"
  if [[ ! -f "$ROOT/packages/mcp/dist/index.js" ]]; then
    (cd "$ROOT" && pnpm --filter @runway/mcp build >/dev/null 2>&1) || true
  fi
  if [[ ! -f "$ROOT/packages/mcp/dist/index.js" ]] || ! command -v node >/dev/null; then
    echo "SKIP  MCP: no node or no built packages/mcp/dist (run: pnpm install && pnpm mcp:build)"
  else
    csrf="$(dash -b "$jar" "https://$DASH:$HTTPS_PORT/account" | csrf_of)"
    local READ_TOKEN mcp
    READ_TOKEN="$(dash -b "$jar" -d "_csrf=$csrf&name=verify-read&scope=read&days=1" "https://$DASH:$HTTPS_PORT/account/access-tokens" | grep -o 'rwu_[A-Za-z0-9_-]*' | head -1)"
    mkdir -p "$DIR/mcp-home"
    mcp="$(MCP_HOME="$DIR/mcp-home" MCP_ROOT="$ROOT" RUNWAY_URL="https://$DASH:$HTTPS_PORT" MCP_TOKEN="$TOKEN" MCP_READ_TOKEN="$READ_TOKEN" MCP_PROJECT="$HERE/sample-app" MCP_APP_NAME="verify-mcp" node "$HERE/mcp-drive.mjs" 2>"$DIR/mcp.err")"
    if ! echo "$mcp" | jq -e . >/dev/null 2>&1; then
      fail "the MCP driver ran" "$(head -c 200 "$DIR/mcp.err")"
    else
      local mid; mid="$(echo "$mcp" | jq -r '.app_id')"
      [[ -n "$mid" && "$mid" != null ]] && echo "$mid" >> "$DIR/app_ids"
      expect "RUNWAY_URL + RUNWAY_TOKEN beat a ~/.runway/config.json that points elsewhere (the walk works)" "$(echo "$mcp" | jq -r '.runways.config_source.kind')" "environment"
      expect "..., and list_runways says the file exists but is not used" "$(echo "$mcp" | jq -r '.runways.config_source.not_used')" "not used"
      expect "..., and only the one Runway from the environment is offered" "$(echo "$mcp" | jq -r '[.runways.runways[].name] | join(",")')" "default"
      expect "RUNWAY_URL without RUNWAY_TOKEN next to a config file is refused" "$(echo "$mcp" | jq -r '.half_pair_refused | tostring')" "true"
      expect "..., with a message that says what to set" "$(echo "$mcp" | jq -r '.half_pair_error')" "RUNWAY_TOKEN is not"
      expect "the MCP server lists the deploy tools" "$(echo "$mcp" | jq -r '.tools | join(" ")')" "runway_deploy"
      [[ -n "$mid" && "$mid" != null ]] && pass "runway_create_app returned an app id" || fail "runway_create_app returned an app id" "$(echo "$mcp" | jq -c .create)"
      expect "a new app made over MCP starts at critical-fixable" "$(echo "$mcp" | jq -r '.config.text')" "critical-fixable"
      expect "runway_set_scan_threshold accepts critical-fixable and explains it" "$(echo "$mcp" | jq -r '.threshold.text')" "published fix"
      expect "runway_configure names it" "$(echo "$mcp" | jq -r '.configure.text')" "verify-mcp.$BASE"
      expect "runway_deploy deploys the sample project" "$(echo "$mcp" | jq -r '.deploy.text')" "deployed"
      expect "the deployed app answers over its address" "$(for _ in $(seq 1 20); do b="$(hget "verify-mcp.$BASE" "https://verify-mcp.$BASE:$HTTPS_PORT/")"; [[ "$b" == *sample* ]] && break; sleep 2; done; echo "$b")" "sample v1"
      expect "runway_status says it is running" "$(echo "$mcp" | jq -r '.status.text')" "running"
      expect "runway_logs answers without an error" "$(echo "$mcp" | jq -r '.logs.isError | tostring')" "false"
      expect "a read-only token can ask for status" "$(echo "$mcp" | jq -r '.read_status.isError | tostring')" "false"
      expect "a read-only token is refused a deploy" "$(echo "$mcp" | jq -r '.read_deploy.isError | tostring')" "true"
      expect "..., and the refusal says why" "$(echo "$mcp" | jq -r '.read_deploy.text')" "403"
      expect "a read-only token cannot create an app" "$(echo "$mcp" | jq -r '.read_create.isError | tostring')" "true"
      [[ "$mcp" == *"$TOKEN"* || "$mcp" == *"$READ_TOKEN"* ]] && fail "no token appears in anything the MCP server returned" "a token leaked" || pass "no token appears in anything the MCP server returned"
    fi
  fi

  echo
  echo "Result: $PASS passed, $FAIL failed"
  [[ $FAIL -eq 0 ]]
}

[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0 2>/dev/null
case "${1:-}" in
  up) cmd_up ;;
  run) cmd_run ;;
  down) cmd_down ;;
  all) cmd_up && { cmd_run; rc=$?; }; cmd_down; exit "${rc:-1}" ;;
  *) sed -n '2,8p' "${BASH_SOURCE[0]}"; exit 2 ;;
esac
