#!/usr/bin/env bash
# Runway egress rules for app containers (S04 / S15). Run on the Docker HOST,
# as root. Not part of the default install: it is an explicit, reversible step.
#
#   egress-rules.sh plan      Show what `apply` would do. Changes nothing, needs no root.
#   egress-rules.sh apply     Create the rules (idempotent: safe to run again).
#   egress-rules.sh status    Show whether the rules are installed. Exit 0 = installed.
#   egress-rules.sh remove    ROLLBACK: delete every rule and chain this script created.
#   egress-rules.sh persist   Print a systemd unit that re-applies the rules at boot (installs nothing).
#   egress-rules.sh enable    Install that unit, enable it and start it now: the rules are applied and
#                        come back after every reboot and every Docker restart. Needs root and systemd.
#   egress-rules.sh disable   Stop and remove the unit and delete the rules (the opposite of enable).
#
# Options (before or after the command):
#   --dry-run            Print the commands instead of running them (plan is the same thing).
#   --allow-dns IP[,IP]  Resolver(s) the apps may reach even though they are private addresses.
#                        Detected from /etc/resolv.conf when not given; `plan` prints what it found.
#   --allow-net CIDR[,CIDR]  Private destinations the apps may reach after all (an internal API over a
#                        VPN, a private package registry), e.g. --allow-net 10.20.0.0/24. Not applied to
#                        the host itself. Repeat the option, or comma-separate, for several.
#   --no-host-guard      Only filter traffic that is forwarded (leave the INPUT rules out).
#
# What it does. App containers are on bridge networks whose interface names
# start with `rwa-` (see deploy/networks.ts), plus the old shared network and
# the BuildKit network, which are looked up by name. For traffic that comes
# from those interfaces:
#
#   FORWARD path (chain RUNWAY-EGRESS, called from DOCKER-USER):
#     - answers to connections that came in, and traffic inside one bridge
#       (gateway <-> app), pass untouched;
#     - to the detected resolvers on port 53: allowed;
#     - to link-local (cloud metadata, 169.254.0.0/16), RFC1918 (10/8,
#       172.16/12, 192.168/16) and 100.64.0.0/10 (carrier-grade NAT and
#       Tailscale): refused with an ICMP "administratively prohibited";
#     - everything else (the internet) is left to Docker as before.
#   INPUT path (chain RUNWAY-HOSTGUARD): anything an app container sends to the
#     host itself (its bridge address, its public IP) is refused, except
#     answers to connections the host started.
#
# It never touches traffic that does not enter through one of those
# interfaces, so SSH and everything else on the host is unaffected. Rules live in
# the kernel only: they are gone after a reboot unless the unit is installed
# (`enable`; `persist` only prints it). The options you pass to `enable` or
# `persist` (--allow-dns, --allow-net, --no-host-guard) are written into the unit.
#
# Test overrides (used by the test suite; not for production):
#   RUNWAY_EGRESS_BRIDGES   comma list of extra interface selectors (skips the docker lookup)
#   RUNWAY_EGRESS_DNS       comma list of resolvers (skips /etc/resolv.conf detection)
#   RUNWAY_EGRESS_NETWORKS  space-separated Docker network names to look up
#   RUNWAY_EGRESS_SKIP_ROOT_CHECK=1  skip the root check (the tests put a fake iptables first in PATH)
#   RUNWAY_EGRESS_UNIT_DIR  where `enable` writes the unit (default /etc/systemd/system)
#   RUNWAY_EGRESS_SYSTEMCTL the systemctl to call (default: systemctl)
set -euo pipefail

FWD_CHAIN="RUNWAY-EGRESS"
IN_CHAIN="RUNWAY-HOSTGUARD"
APP_BRIDGES="rwa+"
NETWORKS="${RUNWAY_EGRESS_NETWORKS:-runway-apps runway-build}"
PRIVATE_NETS="169.254.0.0/16 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10"
REJECT="-j REJECT --reject-with icmp-admin-prohibited"

DRY=0
HOST_GUARD=1
EXTRA_DNS=""
ALLOW_NETS=""
CMD=""

die() { echo "egress-rules: $*" >&2; exit 1; }

usage() { awk 'NR>1 && /^#/ { sub(/^# ?/, ""); print; next } NR>1 { exit }' "$0"; }

while [ $# -gt 0 ]; do
  case "$1" in
    plan|apply|status|remove|persist|enable|disable) CMD="$1" ;;
    --dry-run) DRY=1 ;;
    --no-host-guard) HOST_GUARD=0 ;;
    --allow-dns) shift; [ $# -gt 0 ] || die "--allow-dns needs a value"; EXTRA_DNS="${EXTRA_DNS:+$EXTRA_DNS,}$1" ;;
    --allow-net) shift; [ $# -gt 0 ] || die "--allow-net needs a value"; ALLOW_NETS="${ALLOW_NETS:+$ALLOW_NETS,}$1" ;;
    -h|--help|help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
  shift
done
[ -n "$CMD" ] || { usage; exit 1; }
if [ "$CMD" = "plan" ]; then DRY=1; CMD="apply"; fi

# ── helpers ──────────────────────────────────────────────

ipt() {
  if [ "$DRY" = 1 ]; then echo "iptables -w $*"; else iptables -w "$@"; fi
}

# Resolvers the apps may use. Loopback ones are skipped: Docker already
# handles those on its own, and they are not reachable from a container.
detect_dns() {
  if [ -n "${RUNWAY_EGRESS_DNS:-}" ]; then
    echo "$RUNWAY_EGRESS_DNS" | tr ',' '\n'
  else
    for f in /etc/resolv.conf /run/systemd/resolve/resolv.conf; do
      [ -r "$f" ] && awk '$1=="nameserver"{print $2}' "$f"
    done
  fi
  [ -n "$EXTRA_DNS" ] && echo "$EXTRA_DNS" | tr ',' '\n'
  return 0
}

# Only resolvers inside the blocked ranges need an exception; a public resolver is reachable anyway.
dns_list() {
  detect_dns | tr -d ' ' | grep -E '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.)[0-9.]+$' | sort -u || true
}

# Destinations the admin allowed on purpose, one per line, validated as IPv4 CIDRs.
allow_list() {
  [ -n "$ALLOW_NETS" ] || return 0
  echo "$ALLOW_NETS" | tr ',' '\n' | tr -d ' ' | while read -r n; do
    [ -n "$n" ] || continue
    echo "$n" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' || die "--allow-net: not an IPv4 address or CIDR: $n"
    echo "$n"
  done
}

# Interface selectors, one per line: rwa+ and the bridges of the named networks.
interfaces() {
  echo "$APP_BRIDGES"
  if [ -n "${RUNWAY_EGRESS_BRIDGES:-}" ]; then
    echo "$RUNWAY_EGRESS_BRIDGES" | tr ',' '\n'
    return 0
  fi
  command -v docker >/dev/null 2>&1 || { echo "egress-rules: docker not found, only rwa+ networks are covered" >&2; return 0; }
  for net in $NETWORKS; do
    id=$(docker network inspect -f '{{.Id}}' "$net" 2>/dev/null || true)
    [ -n "$id" ] || { echo "egress-rules: network $net not found, skipped" >&2; continue; }
    name=$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$net" 2>/dev/null || true)
    [ -n "$name" ] && [ "$name" != "<no value>" ] || name="br-$(echo "$id" | cut -c1-12)"
    echo "$name"
  done
}

require_root_and_chains() {
  [ "$DRY" = 1 ] && return 0
  if [ "${RUNWAY_EGRESS_SKIP_ROOT_CHECK:-}" != 1 ]; then
    [ "$(id -u)" -eq 0 ] || die "run as root (sudo), or use plan to see what would happen"
  fi
  command -v iptables >/dev/null 2>&1 || die "iptables not found"
  iptables -w -n -L DOCKER-USER >/dev/null 2>&1 || die "chain DOCKER-USER does not exist: is Docker running?"
}

ensure_chain() {
  if [ "$DRY" = 1 ]; then echo "# create chain $1, or flush it when it exists"; echo "iptables -w -N $1  (or -F $1)"; return 0; fi
  if iptables -w -n -L "$1" >/dev/null 2>&1; then iptables -w -F "$1"; else iptables -w -N "$1"; fi
}

ensure_jump() { # parent chain
  if [ "$DRY" = 1 ]; then echo "iptables -w -I $1 1 -j $2   # only when not there yet"; return 0; fi
  iptables -w -C "$1" -j "$2" 2>/dev/null || iptables -w -I "$1" 1 -j "$2"
}

drop_jump() {
  if [ "$DRY" = 1 ]; then echo "iptables -w -D $1 -j $2   # while present"; return 0; fi
  while iptables -w -C "$1" -j "$2" 2>/dev/null; do iptables -w -D "$1" -j "$2"; done
}

drop_chain() {
  if [ "$DRY" = 1 ]; then echo "iptables -w -F $1; iptables -w -X $1   # when it exists"; return 0; fi
  if iptables -w -n -L "$1" >/dev/null 2>&1; then iptables -w -F "$1"; iptables -w -X "$1"; fi
}

# ── commands ─────────────────────────────────────────────

do_apply() {
  require_root_and_chains
  dns="$(dns_list)"
  allow="$(allow_list)"
  ifaces="$(interfaces)"
  if [ "$DRY" = 1 ]; then
    echo "# interfaces covered:"; echo "$ifaces" | sed 's/^/#   /'
    echo "# resolvers allowed on port 53 (only those inside the blocked ranges matter): $(echo "$dns" | tr '\n' ' ')"
    [ -z "$allow" ] || echo "# private destinations allowed on purpose: $(echo "$allow" | tr '\n' ' ')"
    [ -n "$dns" ] || echo "# none found: if the host resolver is a private address, pass --allow-dns IP or DNS in app containers will stop working"
  fi

  ensure_chain "$FWD_CHAIN"
  ipt -A "$FWD_CHAIN" -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
  ipt -A "$FWD_CHAIN" -m physdev --physdev-is-bridged -j RETURN
  echo "$ifaces" | while read -r i; do
    [ -n "$i" ] || continue
    echo "$dns" | while read -r d; do
      [ -n "$d" ] || continue
      ipt -A "$FWD_CHAIN" -i "$i" -d "$d" -p udp --dport 53 -j RETURN
      ipt -A "$FWD_CHAIN" -i "$i" -d "$d" -p tcp --dport 53 -j RETURN
    done
    echo "$allow" | while read -r a; do
      [ -n "$a" ] || continue
      ipt -A "$FWD_CHAIN" -i "$i" -d "$a" -j RETURN
    done
    for n in $PRIVATE_NETS; do
      ipt -A "$FWD_CHAIN" -i "$i" -d "$n" $REJECT
    done
  done
  ensure_jump DOCKER-USER "$FWD_CHAIN"

  if [ "$HOST_GUARD" = 1 ]; then
    ensure_chain "$IN_CHAIN"
    ipt -A "$IN_CHAIN" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    echo "$ifaces" | while read -r i; do
      [ -n "$i" ] || continue
      echo "$dns" | while read -r d; do
        [ -n "$d" ] || continue
        ipt -A "$IN_CHAIN" -i "$i" -d "$d" -p udp --dport 53 -j ACCEPT
        ipt -A "$IN_CHAIN" -i "$i" -d "$d" -p tcp --dport 53 -j ACCEPT
      done
      ipt -A "$IN_CHAIN" -i "$i" $REJECT
    done
    ensure_jump INPUT "$IN_CHAIN"
  fi
  [ "$DRY" = 1 ] || echo "egress-rules: applied. Not persistent by themselves: '$0 enable' keeps them across reboots."
}

do_remove() {
  require_root_and_chains
  drop_jump DOCKER-USER "$FWD_CHAIN"
  drop_jump INPUT "$IN_CHAIN"
  drop_chain "$FWD_CHAIN"
  drop_chain "$IN_CHAIN"
  [ "$DRY" = 1 ] || echo "egress-rules: removed."
}

do_status() {
  command -v iptables >/dev/null 2>&1 || die "iptables not found"
  ok=1
  fwd="NOT installed"; guard="NOT installed"
  iptables -w -C DOCKER-USER -j "$FWD_CHAIN" 2>/dev/null && fwd="installed"
  iptables -w -C INPUT -j "$IN_CHAIN" 2>/dev/null && guard="installed"
  [ "$fwd" = installed ] || ok=0

  # The verdict first, in words, then the details.
  if [ "$ok" = 1 ]; then
    echo "EGRESS RULES: ACTIVE (IPv4). Apps and builds cannot reach the cloud metadata address, private networks or the host."
  else
    echo "EGRESS RULES: NOT ACTIVE. Apps and builds on this server CAN reach the cloud metadata address, private networks (Tailscale included) and the host."
    echo "              Turn them on with:  sudo $0 enable   (plan shows what it would do)"
  fi
  echo
  echo "forward rules:  $fwd (DOCKER-USER -> $FWD_CHAIN)"
  echo "host guard:     $guard (INPUT -> $IN_CHAIN)"

  # After a reboot? Only the systemd unit brings the rules back.
  if command -v "${RUNWAY_EGRESS_SYSTEMCTL:-systemctl}" >/dev/null 2>&1; then
    if systemctl_cmd is-enabled "$UNIT_NAME" >/dev/null 2>&1; then
      echo "after a reboot: YES (systemd unit $UNIT_NAME is enabled)"
    else
      echo "after a reboot: NO. The rules live in the kernel only until the next reboot or Docker restart; '$0 enable' installs the unit."
    fi
  else
    echo "after a reboot: NO (no systemd here): run '$0 apply' at every boot yourself."
  fi

  # What these rules never cover.
  echo "IPv6:           NOT FILTERED. These rules are IPv4 only (iptables); nothing blocks IPv6 destinations from app containers."
  if command -v docker >/dev/null 2>&1; then
    v6="$(docker info --format '{{.IPv6}}' 2>/dev/null || true)"
    case "$v6" in
      true) echo "                Docker has IPv6 ENABLED on this host: apps can reach IPv6 addresses unfiltered. Disable it, or add ip6tables rules yourself." ;;
      false) echo "                Docker has IPv6 disabled on this host, so containers have no IPv6 route: nothing to filter today." ;;
      *) echo "                Could not ask Docker whether IPv6 is enabled; check 'docker network inspect bridge | grep -i ipv6'." ;;
    esac
  fi

  if [ "$fwd" = installed ]; then
    echo; echo "--- $FWD_CHAIN"; iptables -w -n -v -L "$FWD_CHAIN"
  fi
  if [ "$guard" = installed ]; then
    echo; echo "--- $IN_CHAIN"; iptables -w -n -v -L "$IN_CHAIN"
  fi
  [ "$ok" = 1 ]
}

# The options to carry into the unit, validated: they end up on an ExecStart line
# that systemd runs as root, so nothing but plain addresses may pass.
unit_options() {
  local out=""
  if [ -n "$EXTRA_DNS" ]; then
    echo "$EXTRA_DNS" | grep -Eq '^[0-9a-fA-F.:,]+$' || die "--allow-dns: not a plain address list: $EXTRA_DNS"
    out="$out --allow-dns $EXTRA_DNS"
  fi
  if [ -n "$ALLOW_NETS" ]; then
    allow_list >/dev/null || exit 1 # dies on anything that is not an IPv4 address or CIDR
    echo "$ALLOW_NETS" | grep -Eq '^[0-9./,]+$' || die "--allow-net: not a plain address list: $ALLOW_NETS"
    out="$out --allow-net $ALLOW_NETS"
  fi
  [ "$HOST_GUARD" = 1 ] || out="$out --no-host-guard"
  echo "$out"
}

unit_text() {
  here="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
  # `|| exit 1`: errexit does not reach into a command substitution, a validation failure must stop here.
  opts="$(unit_options)" || exit 1
  cat <<EOF
[Unit]
Description=Runway egress rules for app containers
After=docker.service network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$here apply$opts
ExecStop=$here remove

[Install]
WantedBy=multi-user.target
EOF
}

do_persist() {
  text="$(unit_text)" || exit 1
  echo "# /etc/systemd/system/runway-egress.service   (print only: nothing was installed)"
  printf '%s\n' "$text"
}

UNIT_NAME="runway-egress.service"
systemctl_cmd() { "${RUNWAY_EGRESS_SYSTEMCTL:-systemctl}" "$@"; }

need_systemd() {
  command -v "${RUNWAY_EGRESS_SYSTEMCTL:-systemctl}" >/dev/null 2>&1 || die "systemctl not found: this host has no systemd. Use apply, and re-apply it at boot another way."
  if [ "${RUNWAY_EGRESS_SKIP_ROOT_CHECK:-}" != 1 ]; then
    [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
  fi
}

do_enable() {
  need_systemd
  unit_dir="${RUNWAY_EGRESS_UNIT_DIR:-/etc/systemd/system}"
  text="$(unit_text)" || exit 1 # validates the options before anything is written
  printf '%s\n' "$text" > "${unit_dir:?}/${UNIT_NAME:?}"
  chmod 644 "${unit_dir:?}/${UNIT_NAME:?}"
  systemctl_cmd daemon-reload
  # enable --now starts the unit, whose ExecStart is `apply`: the rules exist when this returns.
  systemctl_cmd enable --now "$UNIT_NAME"
  echo "egress-rules: enabled. The rules are applied now and again at every boot and Docker restart."
}

do_disable() {
  need_systemd
  unit_dir="${RUNWAY_EGRESS_UNIT_DIR:-/etc/systemd/system}"
  systemctl_cmd disable --now "$UNIT_NAME" 2>/dev/null || true
  rm -f "${unit_dir:?}/${UNIT_NAME:?}"
  systemctl_cmd daemon-reload
  do_remove
  echo "egress-rules: disabled and removed."
}

case "$CMD" in
  apply) do_apply ;;
  remove) do_remove ;;
  status) do_status ;;
  persist) do_persist ;;
  enable) do_enable ;;
  disable) do_disable ;;
esac
