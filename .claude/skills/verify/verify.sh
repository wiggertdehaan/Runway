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

  echo "== 4. Deploy v1 and open it"
  make_tar v1 "$DIR/v1.tar"
  out="$(api POST /app/deploy -H "Content-Type: application/x-tar" --data-binary "@$DIR/v1.tar" --max-time 900)"
  expect "deploy v1 succeeds" "$(echo "$out" | jq -r '.status // .error')" "deployed"
  expect "the app answers on its own address (v1)" "$(wait_for "sample v1")" "sample v1"
  expect "the app shows in the dashboard" "$(dash -b "$jar" "https://$DASH:$HTTPS_PORT/")" "$APP_NAME"
  expect "the app page opens" "$(dash -b "$jar" -o /dev/null -w '%{http_code}' "https://$DASH:$HTTPS_PORT/apps/$APP_ID")" "200"
  expect "the security scan ran and is recorded" "$(api GET /app/scan | jq -r '.scan.status // "none"')" "warned"
  V1_TAG="$(api GET '/app/deploys?limit=5' | jq -r '.current_image_tag')"
  [[ "$V1_TAG" == runway-app-* ]] && pass "the deploy is in the history and is the current image" || fail "the deploy is in the history and is the current image" "no current image"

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
