#!/usr/bin/env bash
# Prove that point 36 works on a real host: kill a unit, watch the reachability
# cache say `failed`, start it again, watch the cache say `active`.
#
#   sudo ./packaging/proxmox/uptime-drill.sh
#   sudo ./packaging/proxmox/uptime-drill.sh --unit paneld.service --yes
#
# The cache is filled by `paneld`'s sampler once a minute; this script only
# reads it through `panelctl uptime`, which is the same report the dashboard
# shows. Nothing is written except the unit state it deliberately breaks.
#
# What it does NOT prove: the notification. `unit-failed:<unit>` is published by
# the ten-minute scan against the channels configured on `/notifications` -
# check those separately (`journalctl -u paneld | grep "notifications
# delivered"`).
#
# Why SIGKILL and not SIGSTOP: `systemctl stop`ed or `kill -STOP`ped processes
# keep `ActiveState=active`, so the unit health (which reads exactly that) would
# see nothing. A frozen nginx is what the *site* probe reports - it stops
# answering, the streak reaches three and `site-down:<slug>` fires. Two signals,
# two sources; this drill covers the unit side.
set -uo pipefail

unit=nginx.service
assume_yes=0
wait_secs=${DRILL_WAIT:-180}
out=$(mktemp)
trap 'rm -f "$out"' EXIT

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}
step() { printf '\n==> %s\n' "$*"; }
ok() { printf '  ok    %s\n' "$*"; }
bad() { printf '  FAIL  %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
usage: uptime-drill.sh [options]

  --unit NAME      unit to break and start again (nginx.service)
  --yes            skip the confirmation prompt
  -h, --help       this text

The environment variable DRILL_WAIT sets the seconds each wait allows (180).
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --unit) unit=${2:?--unit needs a value}; shift 2 ;;
    --yes) assume_yes=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo); systemctl and panelctl need it"
command -v panelctl >/dev/null || die "panelctl is not in PATH"
command -v systemctl >/dev/null || die "systemctl is not in PATH"
systemctl cat "$unit" >/dev/null 2>&1 || die "$unit does not exist on this host"

case "$wait_secs" in
  '' | *[!0-9]*) die "DRILL_WAIT needs a number of seconds, got: $wait_secs" ;;
esac

# The unit has to be healthy before the drill: a unit that is already down
# proves nothing, and the restore step at the end would be a guess.
if ! systemctl is-active --quiet "$unit"; then
  die "$unit is not active - bring it up first, then drill"
fi

printf 'kodimans-panel uptime drill, %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
printf '  host %s, unit %s, wait %ss per step\n' "$(hostname)" "$unit" "$wait_secs"

if [ "$assume_yes" -eq 0 ]; then
  printf '\nThis kills %s (SIGKILL) and starts it again a few seconds later.\n' "$unit"
  printf 'Users of this host see the outage. Continue? [y/N] '
  read -r answer
  case "$answer" in
    y | Y | yes) ;;
    *) printf 'aborted\n'; exit 1 ;;
  esac
fi

# Whatever happens below, the unit does not stay down: a drill that leaves the
# host broken is worse than no drill.
restore() {
  if ! systemctl is-active --quiet "$unit"; then
    systemctl start "$unit" >/dev/null 2>&1 || true
  fi
}
trap 'restore; rm -f "$out"' EXIT INT TERM

# One line of `panelctl uptime` per unit: `<unit> <failed|active> <text>`.
unit_is() {
  panelctl uptime >"$out" 2>&1 || true
  awk -v want_unit="$unit" -v want_state="$1" \
    '$1 == want_unit && $2 == want_state { found = 1 } END { exit !found }' "$out"
}

wait_for() {
  local want=$1 deadline=$((SECONDS + wait_secs))
  while :; do
    unit_is "$want" && return 0
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 10
  done
}

step "before"
if unit_is active; then
  ok "$unit is reported active"
else
  bad "$unit is not reported active - the cache is stale or the sampler is off"
  printf '        %s\n' "$(head -5 "$out" | tr '\n' ' ')"
  exit 1
fi

step "kill"
# `--kill-who=all` also takes the workers; without it nginx's master dies and
# the workers keep the port open for a moment.
systemctl kill -s KILL --kill-who=all "$unit" || die "systemctl kill failed"
if wait_for failed; then
  ok "$unit is reported failed (the sampler saw it)"
else
  bad "$unit was not reported failed within ${wait_secs}s"
  printf '        last report:\n'
  sed 's/^/        /' "$out"
  exit 1
fi

step "restore"
systemctl start "$unit" || die "systemctl start failed - check the journal"
if wait_for active; then
  ok "$unit is reported active again"
else
  bad "$unit was not reported active within ${wait_secs}s"
  sed 's/^/        /' "$out"
  exit 1
fi

step "summary"
printf '  the cache followed a real unit failure and its recovery\n'
printf 'drill passed\n'
