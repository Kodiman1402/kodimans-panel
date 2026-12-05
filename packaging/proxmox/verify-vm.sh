#!/usr/bin/env bash
# Report the health of kodimans-panel inside a VM - above all after a reboot.
#
#   sudo ./packaging/proxmox/verify-vm.sh
#   sudo ./packaging/proxmox/verify-vm.sh --require ufw,panel-backup.timer
#   sudo ./packaging/proxmox/verify-vm.sh --web-base https://127.0.0.1 --insecure
#
# The smoke test answers "does the package work". This answers "did the machine
# come back the way it went down": units enabled *and* active, no failed units,
# socket/token/database with the expected owner and mode, the UI behind nginx,
# the backup timer scheduled and - if asked - the firewall.
#
# It only reads: nothing is created, started or changed, so it is safe on a
# running system. Unlike smoke-test.sh it keeps going after a failed check and
# reports every one of them - after a reboot you want the whole picture, not the
# first symptom - and exits 1 if anything failed:
#
#   ssh -i key user@vm 'sudo bash /tmp/verify-vm.sh --require ufw,panel-backup.timer'
#
# Booting is not over when SSH answers. Both units are `Type=simple`, so
# `systemctl is-active` is true before the socket is bound and before the UI
# listens; --wait (default 60s) is the budget for those waits.
set -uo pipefail

ui=${UI_URL:-http://127.0.0.1:8443}
web=${WEB_BASE:-http://127.0.0.1}
require=""
wait_secs=60
check_web=1
insecure=0

failures=0
checks=0

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}
step() { printf '\n==> %s\n' "$*"; }
ok() {
  checks=$((checks + 1))
  printf '  ok    %s\n' "$*"
}
bad() {
  checks=$((checks + 1))
  failures=$((failures + 1))
  printf '  FAIL  %s\n' "$*" >&2
}
# A warning is not a check: it reports a state that is legitimate on some hosts
# (ufw off, timer not enabled yet) but worth seeing.
note() { printf '  warn  %s\n' "$*"; }

usage() {
  cat <<'EOF'
usage: verify-vm.sh [options]

  --require LIST    comma-separated units that must be enabled and active, plus
                    the word `ufw` for an active firewall;
                    e.g. --require ufw,panel-backup.timer
  --ui URL          panel-web address for /healthz (http://127.0.0.1:8443)
  --web-base URL    nginx front for the panel (http://127.0.0.1); answered with
                    301 to https://..., it continues against that address
  --no-web          skip the checks through nginx (package-only install)
  --insecure        pass -k to curl (self-signed certificate)
  --wait SECONDS    budget for a starting daemon (60)
  -h, --help        this text
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --require) require=${2:?--require needs a value}; shift 2 ;;
    --ui) ui=${2:?--ui needs a value}; shift 2 ;;
    --web-base) web=${2:?--web-base needs a value}; shift 2 ;;
    --no-web) check_web=0; shift ;;
    --insecure) insecure=1; shift ;;
    --wait) wait_secs=${2:?--wait needs a value}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

case "$wait_secs" in
  '' | *[!0-9]*) die "--wait needs a number of seconds, got: $wait_secs" ;;
esac
[ "$(id -u)" -eq 0 ] || die "run as root (sudo); ufw and nginx read root-only state"
command -v curl >/dev/null || die "curl is required (apt install curl)"

require_ufw=0
required_units=()
if [ -n "$require" ]; then
  IFS=',' read -r -a wanted <<<"$require"
  for entry in "${wanted[@]}"; do
    case "$entry" in
      '') ;;
      # `ufw` is not a panel unit and `systemctl is-enabled ufw` says nothing
      # about whether the rules are on, so it is checked in the firewall step.
      ufw) require_ufw=1 ;;
      *) required_units+=("$entry") ;;
    esac
  done
fi

printf 'kodimans-panel verification, %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
# `uptime -p` already starts with "up"; strip it instead of printing "up up".
since=$(uptime -p 2>/dev/null | sed 's/^up //')
printf '  host %s, kernel %s, up %s\n' "$(hostname)" "$(uname -r)" \
  "${since:-$(uptime | sed 's/^ *//')}"

step "package"
status=$(dpkg-query -W -f='${Status}' kodimans-panel 2>/dev/null || true)
version=$(dpkg-query -W -f='${Version}' kodimans-panel 2>/dev/null || true)
if [ "$status" = "install ok installed" ]; then
  ok "kodimans-panel $version"
else
  bad "kodimans-panel is not installed (dpkg status: ${status:-not found})"
fi
# The binaries report the version compiled in from Cargo.toml, the package
# carries what was handed to dpkg. A difference is legitimate for a revision
# build (0.1.2+backup.2 holds 0.1.2 binaries), so this warns instead of failing
# - but an unexpected difference means the installed files are not the ones the
# version number promises.
if [ -n "$version" ]; then
  upstream=${version%%-*}
  upstream=${upstream%%+*}
  for bin in paneld panel-web; do
    if ! command -v "$bin" >/dev/null; then
      bad "$bin is not in PATH"
      continue
    fi
    reported=$("$bin" --version 2>/dev/null | awk 'NF {print $NF}' | sed -n '1p')
    case "$reported" in
      '') bad "$bin --version printed nothing" ;;
      "$upstream") ok "$bin $reported matches the package version" ;;
      *) note "$bin reports $reported, package is $version — binary not rebuilt?" ;;
    esac
  done
fi

step "units"
for unit in nginx paneld panel-web; do
  active=$(systemctl is-active "$unit" 2>/dev/null || true)
  enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
  if [ "$active" = active ] && [ "$enabled" = enabled ]; then
    ok "$unit enabled, active"
  else
    bad "$unit is ${active:-inactive}/${enabled:-unknown} (want active/enabled)"
  fi
done
for unit in ${required_units[@]+"${required_units[@]}"}; do
  active=$(systemctl is-active "$unit" 2>/dev/null || true)
  enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
  if [ "$active" = active ] && [ "$enabled" = enabled ]; then
    ok "$unit enabled, active (--require)"
  elif [ -z "$enabled" ]; then
    bad "$unit is not installed (--require)"
  else
    bad "$unit is ${active:-inactive}/${enabled} (--require, want active/enabled)"
  fi
done

step "sandbox"
# paneld writes these paths; `ProtectSystem=strict` makes everything else
# read-only, so a missing entry does not fail at install time but on the first
# site change - exactly how a PHP pool below /etc/php/<version>/fpm/pool.d
# turned into "Read-only file system (os error 30)" in the smoke test.
rw=$(systemctl show paneld -p ReadWritePaths 2>/dev/null | sed 's/^ReadWritePaths=//')
# systemd reports the entries as written in the unit; a leading `-` ("ignore if
# missing") would defeat every comparison below.
rw_plain=$(printf '%s' "$rw" | tr ' ' '\n' | sed 's/^-//' | tr '\n' ' ')
if [ -z "$rw" ]; then
  bad "paneld reports no ReadWritePaths"
else
  for path in /etc/nginx /etc/paneld /var/www /var/lib/paneld /var/log/nginx /run/paneld /etc/kodimans /etc/ssh; do
    case " $rw_plain " in
      *" $path "*) ok "paneld may write $path" ;;
      *) bad "paneld cannot write $path (missing in ReadWritePaths)" ;;
    esac
  done
fi
# `/settings` and `/notifications` render `panel.toml` in the UI and let paneld
# write it (`ConfigWrite`). The reverse — handing `/etc/kodimans` to `panelweb` —
# would let a compromised UI repoint `profile`, `sites_enabled` or `php_etc`.
ui_rw=$(systemctl show panel-web -p ReadWritePaths 2>/dev/null \
  | sed 's/^ReadWritePaths=//; s/^-//g')
case " $ui_rw " in
  *" /etc/kodimans "*) bad "panel-web may write /etc/kodimans — the config belongs to paneld" ;;
  *) ok "panel-web cannot write /etc/kodimans (settings go through paneld)" ;;
esac
if [ -f /etc/kodimans/panel.toml ]; then
  perms=$(stat -c '%a %U:%G' /etc/kodimans/panel.toml)
  case "$perms" in
    "640 root:kodimans") ok "/etc/kodimans/panel.toml is 0640 root:kodimans" ;;
    *) note "/etc/kodimans/panel.toml is $perms (want 0640 root:kodimans)" ;;
  esac
fi
# Only where MariaDB is installed: the slow-query log drop-in goes into
# /etc/mysql/conf.d and MariaDB opens its log file below /var/log/mysql while
# it starts. 0.2.1 listed neither, so the first save answered "Read-only file
# system" - a setting that looked saved and never reached the database.
if [ -d /etc/mysql ]; then
  for path in /etc/mysql /var/log/mysql; do
    case " $rw_plain " in
      *" $path "*) ok "paneld may write $path" ;;
      *) bad "paneld cannot write $path (missing in ReadWritePaths)" ;;
    esac
  done
  if [ -d /var/log/mysql ]; then
    ok "/var/log/mysql exists (MariaDB can open the slow log)"
  else
    bad "/var/log/mysql is missing - mariadb would not start with the slow log enabled"
  fi
fi
# Only where PHP is installed: the pool file lives below the versioned dir, so
# the whole /etc/php is what the unit has to allow.
php_fpm=""
for cand in /etc/php/*/fpm; do
  if [ -d "$cand" ]; then
    php_fpm=$cand
    break
  fi
done
if [ -n "$php_fpm" ]; then
  case " $rw_plain " in
    *" /etc/php "*) ok "paneld may write /etc/php (php sites)" ;;
    *) bad "paneld cannot write /etc/php although $php_fpm exists" ;;
  esac
fi
# The UI deletes backup files through paneld (`BackupRemove`), so the sandbox
# needs write access to the directory the daemon lists. Without it the click
# ends with "Read-only file system (os error 30)" - the same class of bug as
# the PHP pool above, and invisible to the smoke test, which only reads.
backup_dir=$(systemctl show paneld -p Environment 2>/dev/null \
  | sed -n 's/.*PANEL_BACKUP_DIR=\([^ ]*\).*/\1/p')
if [ -n "$backup_dir" ]; then
  case " $rw_plain " in
    *" $backup_dir "*) ok "paneld may delete backups in $backup_dir" ;;
    *) bad "paneld cannot delete backups: $backup_dir is not in ReadWritePaths" ;;
  esac
elif [ -d /var/backups/kodimans-panel ]; then
  case " $rw_plain " in
    *" /var/backups "*|*" /var/backups/kodimans-panel "*)
      ok "paneld may delete backups in /var/backups/kodimans-panel" ;;
    *) bad "paneld cannot delete backups: /var/backups/kodimans-panel is not in ReadWritePaths" ;;
  esac
fi

step "failed units"
# Over a TTY (`ssh -tt`) systemd puts the `●` marker into its own column, so the
# unit name is the *second* field; in a pipe it is the first. Reading only the
# first field made the check report `1 failed: ●` while `systemctl status ●`
# answered "Invalid unit name" - the name that mattered was never printed.
# Drop the marker and fall back to the second column.
failed_units=()
while read -r first second _; do
  unit=${first#●}
  unit=${unit#\*}
  [ -n "$unit" ] || unit=${second:-}
  [ -n "$unit" ] && failed_units+=("$unit")
done < <(systemctl list-units --state=failed --no-legend --no-pager 2>/dev/null)
if [ "${#failed_units[@]}" -eq 0 ]; then
  ok "no unit is in a failed state"
else
  bad "${#failed_units[@]} failed: ${failed_units[*]}"
  for unit in "${failed_units[@]}"; do
    systemctl --no-pager status "$unit" 2>&1 | sed -n '1p' | sed 's/^/        /' >&2
    journalctl -u "$unit" --no-pager -n 5 2>&1 | sed 's/^/        /' >&2
  done
fi

step "uptime"
# `panelctl uptime` reads the cache the dashboard shows: the last probe round,
# every site with a vhost, and the catalogue with its live state. Exit code 2
# means "a site is down or a unit failed" - a finding, not a broken command, so
# its output is printed and the run is not failed for it.
if command -v panelctl >/dev/null; then
  uptime_out=$(panelctl uptime 2>&1)
  uptime_rc=$?
  case "$uptime_rc" in
    0) ok "panelctl uptime: no site down, no unit failed" ;;
    2) note "panelctl uptime reports an outage (exit 2) - the lines below say which" ;;
    *) bad "panelctl uptime failed (exit $uptime_rc)" ;;
  esac
  printf '%s\n' "$uptime_out" | sed 's/^/        /'
  # No round yet is the state right after a `paneld` restart: the first round
  # starts after 20 seconds, and the report says so instead of pretending.
  case "$uptime_out" in
    *"has not finished yet"*) note "no probe round yet (paneld restarted less than 20s ago?)" ;;
  esac
else
  note "panelctl is not in PATH (package-only install?)"
fi

step "docker inventory"
# The three readings behind the "Auslastung" column and the volumes/networks
# card. Read-only, and a host without docker is normal: the note keeps it out
# of the failure count. A container that is stopped has no sample, so the
# command prints "no usage sample" on an idle host - that is not an error.
if ! command -v docker >/dev/null; then
  note "docker is not installed - the /docker page stays off"
elif ! command -v panelctl >/dev/null; then
  note "panelctl is not in PATH (package-only install?)"
else
  docker_out=$(panelctl docker inventory 2>&1)
  docker_rc=$?
  if [ "$docker_rc" -ne 0 ]; then
    bad "panelctl docker inventory failed (exit $docker_rc)"
  else
    docker_vols=$(printf '%s\n' "$docker_out" | sed -n 's/^volumes (\([0-9]*\))$/\1/p')
    docker_nets=$(printf '%s\n' "$docker_out" | sed -n 's/^networks (\([0-9]*\))$/\1/p')
    if [ -z "$docker_vols" ] && [ -z "$docker_nets" ]; then
      note "docker answers, but the inventory is empty (see the lines below)"
    else
      ok "docker inventory: ${docker_vols:-?} volume(s), ${docker_nets:-?} network(s)"
    fi
  fi
  printf '%s\n' "$docker_out" | sed 's/^/        /'
fi

step "docker df"
# The disk card's source (`docker system df`), read-only like the inventory.
# A daemon that answers but prints no rows is a note: older clients do not know
# `system df`, and that is a host detail, not a broken panel.
if ! command -v docker >/dev/null; then
  note "docker is not installed - the disk card stays off"
elif ! command -v panelctl >/dev/null; then
  note "panelctl is not in PATH (package-only install?)"
else
  df_out=$(panelctl docker df 2>&1)
  df_rc=$?
  if [ "$df_rc" -ne 0 ]; then
    bad "panelctl docker df failed (exit $df_rc)"
  elif printf '%s\n' "$df_out" | grep -q '^Images '; then
    ok "docker df: $(printf '%s\n' "$df_out" | grep -c ' total ') row(s) from system df"
  else
    note "docker system df printed no rows (see the lines below)"
  fi
  printf '%s\n' "$df_out" | sed 's/^/        /'
fi

step "docker daemon.json"
# Read-only on purpose: saving restarts the daemon and every container, which
# is a decision for the page (`/docker/daemon`), not for a verification run.
# The file itself is the check: when it exists it has to parse, and the panel
# has to name the keys it does not model instead of silently dropping them.
if ! command -v panelctl >/dev/null; then
  note "panelctl is not in PATH (package-only install?)"
else
  daemon_out=$(panelctl docker daemon 2>&1)
  daemon_rc=$?
  if [ "$daemon_rc" -ne 0 ]; then
    bad "panelctl docker daemon failed (exit $daemon_rc)"
  elif printf '%s\n' "$daemon_out" | grep -q 'daemon.json'; then
    ok "docker daemon: $(printf '%s\n' "$daemon_out" | head -n 1)"
  else
    note "docker daemon settings are unreadable (see the lines below)"
  fi
  printf '%s\n' "$daemon_out" | sed 's/^/        /'
fi

step "runtime files"
# Poll instead of checking once: after a reboot the units are "active" for a
# moment before paneld has bound the socket and written the token.
wait_for() {
  local path=$1 deadline
  deadline=$((SECONDS + wait_secs))
  until [ -e "$path" ]; do
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 0.2
  done
}
report_mode() {
  local path=$1 want=$2 owner=$3 have
  have=$(stat -c '%a %U:%G' "$path")
  if [ "$(stat -c '%a' "$path")" = "$want" ] && [ "$(stat -c '%U:%G' "$path")" = "$owner" ]; then
    ok "$path $have"
  else
    bad "$path is $have, want $want $owner"
  fi
}
if wait_for /run/paneld/paneld.sock; then
  # paneld runs as root (it writes /etc/nginx); the socket is reachable for
  # panel-web through its Group=kodimans, not through the owner.
  report_mode /run/paneld/paneld.sock 660 root:kodimans
else
  bad "/run/paneld/paneld.sock did not appear within ${wait_secs}s (paneld did not start)"
fi
if wait_for /run/paneld/ipc.token; then
  report_mode /run/paneld/ipc.token 640 root:kodimans
else
  bad "/run/paneld/ipc.token did not appear within ${wait_secs}s"
fi
db=/var/lib/kodimans-panel-web/panel.db
if wait_for "$db"; then
  if [ "$(stat -c '%U' "$db")" = panelweb ]; then
    ok "$db $(stat -c '%a %U:%G' "$db")"
  else
    bad "$db is owned by $(stat -c '%U:%G' "$db"), want panelweb"
  fi
else
  bad "$db did not appear within ${wait_secs}s (panel-web did not start)"
fi

step "UI on $ui"
health=""
deadline=$((SECONDS + wait_secs))
while [ "$SECONDS" -lt "$deadline" ]; do
  if health=$(curl -fsS -m 5 "$ui/healthz" 2>/dev/null); then
    break
  fi
  health=""
  sleep 1
done
if [ -n "$health" ]; then
  ok "$ui/healthz $health"
  case "$health" in
    *'"status":"ok"'*) ;;
    *) bad "/healthz does not report status ok" ;;
  esac
else
  bad "no answer on $ui/healthz within ${wait_secs}s"
  journalctl -u paneld -u panel-web --no-pager -n 20 2>&1 | sed 's/^/        /' >&2
fi

step "nginx"
if config_test=$(nginx -t 2>&1); then
  ok "nginx -t passed"
else
  bad "nginx -t failed:"
  printf '%s\n' "$config_test" | sed 's/^/        /' >&2
fi

if [ "$check_web" -eq 1 ]; then
  step "panel behind $web"
  curl_opts=(-s -o /dev/null -m 5 -w '%{http_code} %{redirect_url}')
  if [ "$insecure" -eq 1 ]; then
    curl_opts+=(-k)
  fi
  # `/` redirects: to /setup while the wizard is still open, to /login once an
  # admin exists. Both are correct, so the check follows the redirect instead of
  # demanding one of the two. With the TLS template in front, the first hop is
  # `http://…/` -> `https://…/`; the UI then lives on 443 and the same chain
  # starts over there, so the base switches once and the rest runs against it.
  base=$web
  read -r code target < <(curl "${curl_opts[@]}" "$base/" 2>/dev/null || printf '000')
  case "$code:$target" in
    30[1278]:https://*)
      ok "$web/ -> $code $target (TLS front)"
      base=${target%/}
      # A certificate issued for the public name is correct for that name and
      # "wrong" for 127.0.0.1 - dialing the loopback address is what this script
      # does, so failing here would report a healthy deployment as broken. Ask
      # curl why it refused and step back to -k only for a name mismatch; a
      # self-signed certificate ("self-signed certificate" in the same message)
      # keeps failing on purpose, because that one has no name at all and the
      # operator should see it.
      if [ "$insecure" -eq 0 ]; then
        hostport=${base#https://}
        hostport=${hostport%%/*}
        case "$hostport" in
          127.0.0.1* | localhost* | '[::1]'*)
            why=$(curl -sS -o /dev/null "https://$hostport/" 2>&1 || true)
            case "$why" in
              *'no alternative certificate subject name'* | *"certificate's \"subjectAltName\" does not match"*)
                note "certificate is valid for a name, not for $hostport - continuing with -k"
                curl_opts+=(-k)
                insecure=1
                ;;
            esac
            ;;
        esac
      fi
      read -r code target < <(curl "${curl_opts[@]}" "$base/" 2>/dev/null || printf '000')
      ;;
  esac
  follow=0
  case "$code" in
    301 | 302 | 303 | 307 | 308)
      ok "$base/ -> $code ${target:-<no location>}"
      follow=1
      ;;
    200) bad "$base/ served 200, expected a redirect to /login" ;;
    *)
      case "$base:$insecure" in
        https://*:0)
          # curl exit 60 (untrusted certificate) surfaces as no answer at all;
          # without the hint this reads like a dead nginx.
          bad "$base/ answered ${code:-000}, expected a redirect (self-signed? pass --insecure)"
          ;;
        *) bad "$base/ answered ${code:-000}, expected a redirect" ;;
      esac
      ;;
  esac
  # Only follow a real redirect: with no answer at all the "target" is the 000
  # placeholder, and reporting it a second time as a bad Location is noise.
  if [ "$follow" -eq 1 ]; then
    case "$target" in
      *'/login'* | *'/setup'*)
        read -r code _ < <(curl "${curl_opts[@]}" "$target" 2>/dev/null || printf '000')
        if [ "$code" = 200 ]; then
          ok "$target 200"
        else
          bad "$target answered ${code:-000}, expected 200"
        fi
        ;;
      '') bad "$base/ redirected without a Location header" ;;
      *) bad "$base/ redirects to $target, expected /login or /setup" ;;
    esac
  fi
  # The UI's own health endpoint has to survive the proxy too: this is the path a
  # monitoring probe uses, and a broken proxy_pass shows up nowhere else.
  read -r code target < <(curl "${curl_opts[@]}" "$base/healthz" 2>/dev/null || printf '000')
  if [ "$code" = 200 ]; then
    ok "$base/healthz 200 through nginx"
  else
    bad "$base/healthz answered ${code:-000} through nginx, expected 200"
  fi
  # The per-site log page is a route with a session check in front. Without a
  # login it must redirect: that one request proves the route exists in the
  # installed build *and* that the guard is not missing.
  read -r code target < <(curl "${curl_opts[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' \
    "$base/sites/demo/logs" 2>/dev/null || printf '000')
  case "$code:$target" in
    303:*'/login'*) ok "$base/sites/demo/logs -> 303 $target" ;;
    *)
      bad "$base/sites/demo/logs answered ${code:-000} (${target:-<no location>}), expected 303 to /login"
      ;;
  esac
  # The certificate overview is the second read-only page that reads from the
  # daemon (openssl behind the socket). Same check: the route exists in the
  # installed build and the session guard is in front of it.
  read -r code target < <(curl "${curl_opts[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' \
    "$base/certificates" 2>/dev/null || printf '000')
  case "$code:$target" in
    303:*'/login'*) ok "$base/certificates -> 303 $target" ;;
    *)
      bad "$base/certificates answered ${code:-000} (${target:-<no location>}), expected 303 to /login"
      ;;
  esac
  # The backup overview reads a root-only directory through the daemon; the
  # POST next to it is the only action on the page.
  read -r code target < <(curl "${curl_opts[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' \
    "$base/backups" 2>/dev/null || printf '000')
  case "$code:$target" in
    303:*'/login'*) ok "$base/backups -> 303 $target" ;;
    *)
      bad "$base/backups answered ${code:-000} (${target:-<no location>}), expected 303 to /login"
      ;;
  esac
  # The audit export is a GET without a form; the session guard in front of it
  # must redirect like the page it belongs to.
  read -r code target < <(curl "${curl_opts[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' \
    "$base/audit.csv" 2>/dev/null || printf '000')
  case "$code:$target" in
    303:*'/login'*) ok "$base/audit.csv -> 303 $target" ;;
    *)
      bad "$base/audit.csv answered ${code:-000} (${target:-<no location>}), expected 303 to /login"
      ;;
  esac
  # The panel's own upload page (`/files`, since 0.3.6) is a GET with the
  # session guard in front. The path did not exist before, so a 404 here means
  # the installed binary is older than its package version - exactly the state
  # that started this check: 0.3.5 with a hand-copied binary answered 404 while
  # `dpkg-query -W` already said 0.3.6.
  read -r code target < <(curl "${curl_opts[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' \
    "$base/files" 2>/dev/null || printf '000')
  case "$code:$target" in
    303:*'/login'*) ok "$base/files -> 303 $target" ;;
    *)
      bad "$base/files answered ${code:-000} (${target:-<no location>}), expected 303 to /login"
      ;;
  esac
else
  note "checks through nginx skipped (--no-web)"
fi

step "backup timer"
if systemctl list-unit-files panel-backup.timer --no-legend --no-pager 2>/dev/null | grep -q .; then
  enabled=$(systemctl is-enabled panel-backup.timer 2>/dev/null || true)
  next=$(systemctl list-timers panel-backup.timer --no-legend --no-pager 2>/dev/null \
    | awk 'NF {print $1, $2, $3; exit}')
  if [ "$enabled" = enabled ] && [ -n "$next" ]; then
    ok "panel-backup.timer enabled, next run $next"
  elif [ "$enabled" != enabled ]; then
    # Not a failure: the package ships the timer switched off and leaves the
    # decision to the admin.
    note "panel-backup.timer installed but not enabled (systemctl enable --now panel-backup.timer)"
  else
    bad "panel-backup.timer is enabled but has no next run scheduled"
  fi
  copies=$(find /var/backups/kodimans-panel -maxdepth 1 -name 'panel-*.db' 2>/dev/null | wc -l)
  if [ "$copies" -eq 1 ]; then
    ok "1 database copy in /var/backups/kodimans-panel"
  elif [ "$copies" -gt 1 ]; then
    ok "$copies database copies in /var/backups/kodimans-panel"
  else
    note "no database copy in /var/backups/kodimans-panel yet (timer has not run)"
  fi
else
  note "panel-backup.timer is not installed (package older than 0.1.2?)"
fi

step "ddns updater"
helper=/usr/lib/kodimans-panel/kodimans-ddns
if [ -x "$helper" ]; then
  ok "kodimans-ddns installed"
  # Same rule as the backup timer: shipped off, enabling it is the operator's
  # call - the line has to be reachable from outside for it to make sense.
  ddns_enabled=$(systemctl is-enabled kodimans-ddns.timer 2>/dev/null || true)
  ddns_next=$(systemctl list-timers kodimans-ddns.timer --no-legend --no-pager 2>/dev/null \
    | awk 'NF {print $1, $2, $3; exit}')
  if [ "$ddns_enabled" = enabled ] && [ -n "$ddns_next" ]; then
    ok "kodimans-ddns.timer enabled, next run $ddns_next"
  elif [ "$ddns_enabled" = enabled ]; then
    bad "kodimans-ddns.timer is enabled but has no next run scheduled"
  else
    note "kodimans-ddns.timer not enabled (systemctl enable --now kodimans-ddns.timer)"
  fi
  if [ -f /etc/kodimans-panel/ddns.env ]; then
    ok "ddns.env present"
  else
    note "no /etc/kodimans-panel/ddns.env - the unit has no DDNS_ZONE yet"
  fi
else
  note "kodimans-ddns is not installed (package older than this build?)"
fi

step "firewall"
if command -v ufw >/dev/null; then
  fw_state=$(ufw status 2>/dev/null | sed -n 's/^Status: //p')
  fw_rules=$(ufw status 2>/dev/null | sed -n '4,$p' | grep -c ALLOW 2>/dev/null || true)
  if [ "$fw_state" = active ]; then
    ok "ufw active, ${fw_rules:-0} allow rule(s)"
  elif [ "$require_ufw" -eq 1 ]; then
    bad "ufw is ${fw_state:-not readable} (--require ufw, want active)"
  else
    note "ufw is ${fw_state:-not readable} (expected on a hardened host)"
  fi
elif [ "$require_ufw" -eq 1 ]; then
  bad "ufw is not installed (--require ufw)"
else
  note "ufw is not installed"
fi

step "summary"
printf '  %d checks, %d failed\n' "$checks" "$failures"
if [ "$failures" -gt 0 ]; then
  printf 'verification FAILED\n' >&2
  exit 1
fi
printf 'verification passed\n'

