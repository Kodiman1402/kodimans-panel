#!/usr/bin/env bash
# Post-install smoke test for kodimans-panel on Ubuntu 24.04.
#
#   sudo ./packaging/smoke-test.sh
#
# Expects the package to be installed and nginx to be running. Creates a
# throw-away site, checks the wiring between the units (socket, token, database,
# proxy), drives two ZIP deploys, a rollback and one Git deploy through
# `panelctl`, and removes the site again. Exits non-zero on the first failed
# check so CI can attach the journal.
set -euo pipefail

config=${PANEL_CONFIG:-/etc/kodimans/panel.toml}
export PANEL_CONFIG="$config"
ui=${UI_URL:-http://127.0.0.1:8443}
# `*.invalid` would be the obvious throw-away name, but panel-core rejects the
# RFC 6761 TLDs (local, localhost, localdomain, invalid, test); example.com is
# reserved for documentation and passes validation.
domain=${SMOKE_DOMAIN:-smoke.example.com}
slug=smoke

step() { printf '\n==> %s\n' "$*"; }
fail() {
  printf 'FAILED: %s\n' "$*" >&2
  exit 1
}

# Both units are `Type=simple`, so `systemctl restart` returns before paneld has
# bound the socket, written the token or created the database. Poll instead of
# racing the daemon (CI and slow VMs lose that race reliably).
wait_for() {
  local path=$1 limit=${2:-30} deadline
  deadline=$((SECONDS + limit))
  until [ -e "$path" ]; do
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 0.2
  done
}

# `git` and `ssh-keygen` come from the cloud-init/package list, not from the
# panel package: name a missing tool here instead of failing halfway through
# the deploy step.
for tool in panelctl curl git ssh-keygen awk; do
  command -v "$tool" >/dev/null \
    || fail "$tool is missing — install the package dependencies first (apt install git openssh-client)"
done

step "units"
for unit in nginx paneld panel-web; do
  systemctl is-active --quiet "$unit" || fail "$unit is not active"
  printf '  %-10s active\n' "$unit"
done
# Active is not enough: a unit that is enabled=disabled disappears with the
# next reboot. `apt-get purge` + install used to leave exactly that state
# behind, because deb-systemd-helper kept its "already enabled" state.
for unit in paneld panel-web; do
  [ "$(systemctl is-enabled "$unit" 2>/dev/null)" = enabled ] \
    || fail "$unit is not enabled — the panel would not come back after a reboot"
done

# Since 0.4.2 the templates (nginx vhost, fail2ban) live under
# /usr/share/kodimans-panel/examples, because base images blank out
# /usr/share/doc via `path-exclude=/usr/share/doc/*` and install.sh needs the
# vhost template on a first run. Both paths have to resolve to the same file:
# the old one is a symlink since 0.4.2 and postinst converts the empty
# directory an upgrade from <= 0.4.1 leaves behind. A package built the old way
# fails here, not only on an ubuntu-base image.
step "package templates"
tmpl=/usr/share/kodimans-panel/examples/kodimans-panel-ui.conf
[ -f "$tmpl" ] \
  || fail "$tmpl is missing — templates before 0.4.2 lived under /usr/share/doc only, which base images drop"
[ -f /usr/share/doc/kodimans-panel/examples/kodimans-panel-ui.conf ] \
  || fail "/usr/share/doc/kodimans-panel/examples does not resolve — on an upgrade from <= 0.4.1 dpkg leaves an empty directory there and postinst has to replace it with the symlink"
printf '  templates under /usr/share/kodimans-panel/examples, old path resolves\n'

# The Firewall page talks to the packet filter through the daemon, so the
# sandbox has to allow it: AF_NETLINK for `iptables`, CAP_NET_ADMIN to change
# rules, /etc/ufw to persist them and a writable TMPDIR because ufw writes its
# files through `mkstemp`. A missing piece is invisible to `is-active`: the page
# shows "Couldn't determine iptables version" or a rule silently disappears on
# the next `ufw reload`.
step "firewall wiring"
unit_file=$(systemctl show -p FragmentPath --value paneld.service)
for needle in \
  "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK" \
  "CAP_NET_ADMIN" \
  "Environment=TMPDIR=/run/paneld" \
  "/etc/ufw" \
  "/run/ufw.lock" \
  "/run/mysqld"; do
  grep -qF -- "$needle" "$unit_file" \
    || fail "paneld.service is missing '$needle' — the firewall or database page cannot work"
done
printf '  netlink, CAP_NET_ADMIN, /etc/ufw, TMPDIR and /run/mysqld are wired\n'

# PostgreSQL runs every statement as `runuser -u postgres -- psql` (the cluster
# only answers the system user `postgres`). systemd withholds CAP_SETUID from the
# *permitted* set of a unit that combines `User=`, `NoNewPrivileges=` and
# `PrivateDevices=`; 0.3.7 shipped without `AmbientCapabilities=`, so `systemctl
# show` still listed cap_setuid in the bounding set while every click on
# /databases/postgres answered "runuser: cannot set user id: Operation not
# permitted". The bounding set cannot tell the two states apart — read the
# effective set of the running daemon.
step "postgres wiring"
caps=$(awk '/^CapEff:/ {print $2}' \
  "/proc/$(systemctl show -p MainPID --value paneld.service)/status" 2>/dev/null || true)
[ -n "$caps" ] || fail "cannot read paneld's effective capabilities from /proc"
# Bit 7 is CAP_SETUID.
if [ $(( (16#$caps >> 7) & 1 )) -eq 0 ]; then
  fail "paneld has no effective CAP_SETUID — PostgreSQL answers 'runuser: cannot set user id' (AmbientCapabilities missing?)"
fi
printf '  CAP_SETUID is effective, runuser -u postgres works\n'

# `/etc/cron.d` and `/var/log/kodimans` are where a site's jobs and their output
# live. `ProtectSystem=strict` makes both read-only unless the running unit
# lists them; 0.1.14 missed that and every cron save failed with "i/o error on
# /var/log/kodimans: Read-only file system" while the page itself looked fine.
# The list is read back from systemd, not grepped from the unit file: a comment
# mentioning the path would satisfy grep and hide the bug.
step "cron wiring"
paths=$(systemctl show -p ReadWritePaths --value paneld.service)
# systemd reports the entries as written in the unit. A leading `-` means
# "ignore this entry when the path is missing", so comparisons below run on the
# list without those prefixes.
paths_plain=$(printf '%s' "$paths" | tr ' ' '\n' | sed 's/^-//' | tr '\n' ' ')
# The reverse direction: an entry *without* the prefix must exist on this host,
# otherwise systemd aborts the start with status 226/NAMESPACE
# ("Failed to set up mount namespacing: /etc/mysql: No such file or directory").
# 0.4.1 shipped with /etc/mysql, /var/log/mysql, /etc/php and /etc/ufw listed
# that way - fine on the test VM, fatal on a fresh base image where none of them
# is installed.
for entry in $paths; do
  case "$entry" in
    -*) continue ;;
  esac
  [ -e "$entry" ] \
    || fail "paneld.service lists $entry without a leading '-' but it does not exist — systemd fails the start with 226/NAMESPACE"
done
for dir in /etc/cron.d /var/log/kodimans; do
  case " $paths_plain " in
    *" $dir "*) ;;
    *) fail "paneld.service does not list $dir in ReadWritePaths — every cron save would fail" ;;
  esac
  [ -d "$dir" ] || fail "$dir is missing — postinst has to create it before the unit starts"
done
# SSH: the settings page writes sshd_config.d/kodimans-ssh.conf and the SFTP
# accounts write their Match blocks next to it. 0.3.0 shipped without the
# entry, so every save died with "Read-only file system" and the page could
# only answer 422 - the setting looked refused, not broken.
step "ssh wiring"
case " $paths_plain " in
  *" /etc/ssh "*) ;;
  *) fail "paneld.service does not list /etc/ssh in ReadWritePaths — every SSH save would fail" ;;
esac
[ -d /etc/ssh/sshd_config.d ] || fail "/etc/ssh/sshd_config.d is missing — postinst has to create it before the unit starts"
printf '  /etc/cron.d and /var/log/kodimans are writable for paneld\n'

# Slow-query log: paneld writes /etc/mysql/conf.d/kodimans-slow.cnf and MariaDB
# opens the log file while it starts. 0.2.1 was missing both paths and answered
# "Read-only file system" on the first save; the log directory is just as
# important, because a missing one keeps MariaDB from starting at all. Only
# checked on hosts that really run MariaDB (no dependency, so no hard failure).
if [ -d /etc/mysql ]; then
  step "slow-query log wiring"
  for dir in /etc/mysql /var/log/mysql; do
    case " $paths_plain " in
      *" $dir "*) ;;
      *) fail "paneld.service does not list $dir in ReadWritePaths — saving the slow-query log would fail" ;;
    esac
    [ -d "$dir" ] || fail "$dir is missing — postinst has to create it before MariaDB starts"
  done
  printf '  /etc/mysql and /var/log/mysql are writable for paneld\n'
fi

# `panel.toml` is edited in the UI but written by paneld: `/settings` and
# `/notifications` render the document and send it over the socket. 0.2.x let
# `panel-web` write the file and every save on a real host answered "I/O error
# on /etc/kodimans/panel.toml.tmp: Read-only file system (os error 30)" — the
# UI is unprivileged and `ProtectSystem=strict` makes /etc read-only for it.
step "settings wiring"
case " $paths_plain " in
  *" /etc/kodimans "*) ;;
  *) fail "paneld.service does not list /etc/kodimans in ReadWritePaths — saving the settings would fail" ;;
esac
ui_paths=$(systemctl show -p ReadWritePaths --value panel-web.service)
case " $ui_paths " in
  *" /etc/kodimans "*)
    fail "panel-web.service may write /etc/kodimans — the config has to go through paneld" ;;
esac
if [ -f /etc/kodimans/panel.toml ]; then
  [ "$(stat -c '%a %U:%G' /etc/kodimans/panel.toml)" = "640 root:kodimans" ] \
    || fail "/etc/kodimans/panel.toml is not 0640 root:kodimans"
fi
printf '  paneld may write /etc/kodimans, panel-web may not\n'

step "permissions"
for path in /run/paneld/paneld.sock /run/paneld/ipc.token; do
  wait_for "$path" || fail "$path does not exist after 30s (paneld did not start)"
  printf '  %-26s %s\n' "$path" "$(stat -c '%a %U:%G' "$path")"
done
[ "$(stat -c '%a' /run/paneld/paneld.sock)" = 660 ] || fail "socket is not 0660"
[ "$(stat -c '%a' /run/paneld/ipc.token)" = 640 ] || fail "token is not 0640"
[ "$(stat -c '%G' /run/paneld/paneld.sock)" = kodimans ] || fail "socket group is not kodimans"
db=/var/lib/kodimans-panel-web/panel.db
wait_for "$db" || fail "UI database $db is missing (panel-web did not start)"
[ "$(stat -c '%U' "$db")" = panelweb ] || fail "$db is not owned by panelweb"
printf '  %-26s %s\n' "$db" "$(stat -c '%a %U:%G' "$db")"

# The backup helper ships with the package but is never enabled on its own; run
# it into a throw-away directory so the check stays side-effect free.
step "backup"
helper=/usr/lib/kodimans-panel/panel-backup
[ -x "$helper" ] || fail "$helper is missing — the package did not install it"
# Below /var/backups on purpose: `PrivateTmp=yes` gives the unit its own /tmp, so
# a mktemp directory there would be written into a tmpfs that vanishes with the
# service — the helper would look successful and leave nothing behind.
backupdir=/var/backups/kodimans-panel-smoke
rm -rf "$backupdir"
# Run it the way the timer does — through the unit. A direct call hides sandbox
# mistakes: an empty CapabilityBoundingSet once took root's DAC bypass away, and
# the helper then reported a missing database while working fine by hand.
dropin=/run/systemd/system/panel-backup.service.d
install -d "$dropin"
printf '[Service]\nEnvironment=PANEL_BACKUP_DIR=%s\n' "$backupdir" > "$dropin/smoke.conf"
systemctl daemon-reload
started=1
systemctl start panel-backup.service || started=0
rm -rf "$dropin"
systemctl daemon-reload
[ "$started" = 1 ] || fail "panel-backup.service failed (journalctl -u panel-backup)"
copy=$(find "$backupdir" -maxdepth 1 -name 'panel-*.db' -size +0 | sed -n 1p)
[ -n "$copy" ] || fail "panel-backup wrote no database copy"
# A `cp` of a live database would pass `-s` but fail here.
[ "$(head -c 15 "$copy")" = "SQLite format 3" ] \
  || fail "the database copy is not a SQLite file"
for name in paneld-etc nginx-sites www; do
  [ -n "$(find "$backupdir" -maxdepth 1 -name "$name-*.tgz" -size +0)" ] \
    || fail "panel-backup wrote no $name archive"
done
# The daemon configuration is not below /etc/paneld: it lives in
# /etc/kodimans/panel.toml. A copy without it restores the database and the
# sites but not the profile, the paths, the ports or acme_email.
member=${config#/etc/}
etc_archive=$(find "$backupdir" -maxdepth 1 -name 'paneld-etc-*.tgz' -size +0 | sed -n 1p)
listing=$(tar -tzf "$etc_archive")
printf '%s\n' "$listing" | grep -qx "$member" \
  || fail "the paneld-etc archive lacks $member"
# Retention: an old copy has to disappear on the next run, otherwise the helper
# fills the disk while looking healthy.
touch -d '30 days ago' "$backupdir/panel-1999-01-01.db"
PANEL_BACKUP_DIR="$backupdir" "$helper" >/dev/null
[ ! -e "$backupdir/panel-1999-01-01.db" ] || fail "panel-backup kept a 30-day-old copy"
rm -rf "$backupdir"
printf '  unit run, database copy, three archives, retention ok\n'

# The certificate check also ships disabled; run it through the unit once so the
# sandbox is exercised, then feed it the two answers that matter. A check that
# never fails would be decoration — and one that fails on a healthy certificate
# would be worse than none.
step "certificate check"
helper=/usr/lib/kodimans-panel/panel-cert-check
[ -x "$helper" ] || fail "$helper is missing — the package did not install it"
certs=/var/lib/kodimans-panel-smoke
rm -rf "$certs"
install -d -m 0755 "$certs"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 90 \
  -subj "/CN=$domain" -keyout "$certs/key-long.pem" -out "$certs/long.pem" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3 \
  -subj "/CN=$domain" -keyout "$certs/key-short.pem" -out "$certs/short.pem" 2>/dev/null
dropin=/run/systemd/system/panel-cert-check.service.d
install -d "$dropin"
printf '[Service]\nEnvironment=PANEL_CERT_FILE=%s/long.pem\n' "$certs" > "$dropin/smoke.conf"
systemctl daemon-reload
systemctl start panel-cert-check.service \
  || fail "panel-cert-check.service failed on a 90-day certificate (journalctl -u panel-cert-check)"
rm -rf "$dropin"
systemctl daemon-reload
# 3 days left against the default of 30: the unit has to go red, otherwise a
# broken acme.sh cron stays invisible until the browser complains.
if PANEL_CERT_FILE="$certs/short.pem" "$helper" >/dev/null 2>&1; then
  fail "panel-cert-check accepted a certificate that expires in 3 days"
fi
# No certificate installed (self-signed UI, or certbot elsewhere) is not a fault.
if ! PANEL_CERT_FILE="$certs/none.pem" "$helper" >/dev/null 2>&1; then
  fail "panel-cert-check failed on a missing certificate although the host has none"
fi
rm -rf "$certs"
printf '  unit run, 3-day certificate rejected, missing certificate ignored\n'


step "panelctl"
paneld --config "$config" --print-config >/dev/null || fail "paneld --print-config failed"
panelctl doctor | sed 's/^/  /'
panelctl ping | sed 's/^/  /'
# Without PANEL_CONFIG the CLI has to discover the packaged config by itself.
# If it silently fell back to profile defaults, `group` would read `none` - and
# `panelctl site apply` would reset /run/paneld to 0700, cutting panel-web off
# from the socket.
discovered=$(cd / && env -u PANEL_CONFIG panelctl doctor 2>&1) \
  || fail "panelctl doctor without PANEL_CONFIG failed: $discovered"
if printf '%s\n' "$discovered" | grep -qE '^group +none'; then
  fail "panelctl without PANEL_CONFIG ignored $config (profile defaults: group none)"
fi
printf '  panelctl finds %s without PANEL_CONFIG\n' "$config"

# `/update` reads apt and systemd; the report has to arrive even on a host that
# never opened the page, and it has to carry the index unit — that unit is the
# way out of a stale candidate (a fresh release would otherwise not appear).
updates=$(panelctl update status 2>&1) \
  || fail "panelctl update status failed: $updates"
printf '%s\n' "$updates" | grep -q 'kodimans-panel' \
  || fail "panelctl update status did not report the panel package: $updates"
printf '%s\n' "$updates" | grep -q 'kodimans-update-index' \
  || fail "panelctl update status does not show the index run: $updates"
printf '  panelctl update status reports both targets and the index unit\n'

# The probe cache feeds the reachability column on /sites, the card on
# /monitoring and the `site-down` / `unit-failed` alarms. It is filled by a
# background sampler 20 s after `paneld` starts, then once a minute, so a run
# right after a restart legitimately answers "the first probe round has not
# finished yet" (observed on the test VM: the first run failed here). Wait that
# round out instead of failing on the honest answer; a round takes a few
# seconds, the limit only covers a slow host.
# A site created further down appears after the next round (up to 60 s later);
# waiting that out would only slow the run, so the site itself is not asserted.
# `panelctl uptime` exits 2 when a site or a unit is down, and that must fail
# the run: the "units" step above only proves that three of them are active.
step "uptime"
deadline=$((SECONDS + 90))
while :; do
  uptime=$(panelctl uptime 2>&1) && rc=0 || rc=$?
  case "$uptime" in
    *"has not finished yet"*)
      [ "$SECONDS" -lt "$deadline" ] || break
      sleep 2
      ;;
    *) break ;;
  esac
done
printf '%s\n' "$uptime" | sed 's/^/  /'
case "$rc" in
  0) ;;
  2) fail "panelctl uptime reports a site or unit down: $uptime" ;;
  *) fail "panelctl uptime failed (exit $rc): $uptime" ;;
esac
printf '%s\n' "$uptime" | grep -qE 'nginx.service|paneld.service' \
  || fail "panelctl uptime does not list the catalogue units: $uptime"

step "ui"
deadline=$((SECONDS + 30))
until code=$(curl -s -o /tmp/smoke-healthz.json -w '%{http_code}' "$ui/healthz") && [ "$code" = 200 ]; do
  [ "$SECONDS" -lt "$deadline" ] || fail "GET $ui/healthz did not return 200 within 30s (last: ${code:-no response})"
  sleep 0.5
done
grep -q '"status":"ok"' /tmp/smoke-healthz.json || fail "unexpected /healthz body"
printf '  healthz ok: %s\n' "$(cat /tmp/smoke-healthz.json)"
code=$(curl -s -o /dev/null -w '%{http_code}' "$ui/setup")
case "$code" in
  200|303) printf '  setup reachable (%s)\n' "$code" ;;
  *) fail "GET $ui/setup returned $code" ;;
esac
if [ "$code" = 200 ]; then
  setup_html=$(curl -fsS "$ui/setup")
  for button in kofi:bd3548 webseite:087560 telegram:096fae handbuch:7042b4; do
    name=${button%:*}
    color=${button#*:}
    grep -Fq "class=\"brand-$name\"" <<< "$setup_html" || fail "missing button $name"
    grep -Fq ".brand-$name { background: #$color;" <<< "$setup_html" || fail "missing color for $name"
  done
  printf '  all four project buttons and colors verified\n'
fi
# The backup page reads a root-only directory through the daemon. Without a
# session it has to redirect: that proves the route is in the installed build
# and that the guard is in front of it.
code=$(curl -s -o /dev/null -w '%{http_code}' "$ui/backups")
case "$code" in
  303) printf '  backup page guarded (%s)\n' "$code" ;;
  *) fail "GET $ui/backups returned $code, expected 303 to /login" ;;
esac
# Same guard in front of the audit export; it is the one route that hands out
# the whole log as a file, so it must not answer without a session.
code=$(curl -s -o /dev/null -w '%{http_code}' "$ui/audit.csv")
case "$code" in
  303) printf '  audit export guarded (%s)\n' "$code" ;;
  *) fail "GET $ui/audit.csv returned $code, expected 303 to /login" ;;
esac

step "audit retention"
# The retention is the only switch this test flips, so the conffile and the
# running unit are restored by the same trap that would run after a failure.
config_backup=$(mktemp)
cp "$config" "$config_backup"
trap 'cp "$config_backup" "$config"; systemctl restart panel-web >/dev/null 2>&1 || true; rm -f "$config_backup"' EXIT

# One row older than the retention, written as the database owner: a root
# writer would leave root-owned -wal/-shm files behind and lock panel-web out.
setpriv --reuid="$(id -u panelweb)" --regid="$(id -g panelweb)" --clear-groups \
  python3 - "$db" <<'PY'
import sqlite3
import sys
import time

with sqlite3.connect(sys.argv[1]) as conn:
    # A repeated run on the same VM still holds the old rows of the previous
    # one, and the count below would then be about both runs. The site is
    # throw-away, so drop everything older than the cutoff first.
    conn.execute(
        "DELETE FROM audit_log WHERE at < ?",
        (int(time.time()) - 86_400,),
    )
    conn.execute(
        "INSERT INTO audit_log (at, actor, action, detail) VALUES (?, ?, ?, ?)",
        (int(time.time()) - 90 * 86_400, "smoke-retention", "login_failed", "retention probe"),
    )
PY
# The switch has to go above the first table. Appending it to the end of the
# file puts it inside whatever table happens to be last — a compose stack, for
# instance — and panel-web then refuses to start with "unknown field
# `audit_keep_days`". Found on the test VM on 2.12.2026, where panel.toml ended
# with a `[[docker_stacks.services]]` block.
#
# An existing `audit_keep_days` line is dropped first: `/settings` writes the
# key into the conffile, so an acceptance that flipped the retention leaves one
# behind and the second copy is `duplicate key \`audit_keep_days\` in document
# root` — panel-web does not start at all. Found on the test VM on 5.12.2026
# (a leftover `audit_keep_days = 2` from that morning). The trap restores the
# whole file, so removing the line is undone with everything else.
python3 - "$config" <<'PY'
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    lines = handle.read().splitlines()

out, added = [], False
for line in lines:
    if line.lstrip().startswith("audit_keep_days"):
        continue
    if not added and line.lstrip().startswith("["):
        out.append("audit_keep_days = 1")
        added = True
    out.append(line)
if not added:
    out.append("audit_keep_days = 1")

with open(path, "w", encoding="utf-8") as handle:
    handle.write("\n".join(out) + "\n")
PY
systemctl restart panel-web
deadline=$((SECONDS + 30))
until code=$(curl -s -o /dev/null -w '%{http_code}' "$ui/healthz") && [ "$code" = 200 ]; do
  [ "$SECONDS" -lt "$deadline" ] || fail "panel-web did not come back within 30s after the retention restart"
  sleep 0.5
done

# The startup prune runs before the UI answers, so the row is gone by now.
left=$(python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True) as conn:
    print(conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE actor = 'smoke-retention'"
    ).fetchone()[0])
PY
)
[ "$left" = 0 ] || fail "audit_keep_days = 1 left the old row in place (count $left)"
detail=$(python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True) as conn:
    row = conn.execute(
        "SELECT detail FROM audit_log WHERE action = 'audit_prune' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    print(row[0] if row else "")
PY
)
[ "$detail" = "1 Eintrag älter als 1 Tag" ] || fail "unexpected audit_prune entry: '$detail'"
printf '  old row pruned, logged as: %s\n' "$detail"

# Restore and reload before the next step, so the rest of the run sees the
# packaged configuration.
cp "$config_backup" "$config"
rm -f "$config_backup"
systemctl restart panel-web
trap - EXIT
deadline=$((SECONDS + 30))
until code=$(curl -s -o /dev/null -w '%{http_code}' "$ui/healthz") && [ "$code" = 200 ]; do
  [ "$SECONDS" -lt "$deadline" ] || fail "panel-web did not come back within 30s after restoring the config"
  sleep 0.5
done

step "site lifecycle"
panelctl site remove "$slug" >/dev/null 2>&1 || true
panelctl site apply --name "Smoke" --domain "$domain" | sed 's/^/  /'
grep -qs "server_name .*$domain" "/etc/nginx/sites-available/$slug.conf" \
  || fail "vhost for $domain was not written"
[ -L "/etc/nginx/sites-enabled/$slug.conf" ] || fail "vhost for $slug is not enabled"
# Ubuntu's default vhost answers plain `GET /` with 200 as well, so a status
# code alone proves nothing: the request has to be served by *our* vhost. The
# marker lives in the site's own docroot, and the poll absorbs the fact that
# nginx applies a reload asynchronously (the reload command returns before the
# new workers answer requests).
marker=kodimans-smoke-ok
printf '%s\n' "$marker" > "/var/www/$slug/current/smoke.txt" \
  || fail "cannot write the marker into /var/www/$slug/current"
deadline=$((SECONDS + 30))
until curl -fsS -H "Host: $domain" "http://127.0.0.1/smoke.txt" 2>/dev/null | grep -qx "$marker"; do
  [ "$SECONDS" -lt "$deadline" ] \
    || fail "the vhost for $domain did not serve the marker within 30s"
  sleep 0.2
done
printf '  http://%s/smoke.txt served the marker\n' "$domain"
# The vhost's access log proves the request really went through that server
# block. Production logs live in `/var/log/nginx`, which the distribution
# logrotate rotates (see the `Layout` docs).
grep -qs 'GET /smoke.txt' "/var/log/nginx/$slug.access.log" \
  || fail "no request in /var/log/nginx/$slug.access.log — the vhost did not log it"
rm -f "/var/www/$slug/current/smoke.txt"

# Deploys are what users actually depend on, so the smoke test drives them
# through `panelctl` instead of trusting the unit tests alone: two ZIP releases,
# a rollback, the protection of the active release and one Git release. The
# archives are tiny fixtures checked in next to this script (see fixtures/).
step "deploy"
fixtures=$(cd "$(dirname "$0")" && pwd)/fixtures
[ -f "$fixtures/zip-v1.zip" ] || fail "fixture $fixtures/zip-v1.zip is missing"

# The line `release list` marks with "(active)" is the release `current` points
# at, i.e. the one being served - parsing that beats guessing release names.
active_release() { panelctl release list "$slug" | awk '/ \(active\)$/ { print $1 }'; }
# `curl -f` turns a 404 into an error; the poll absorbs the moment between the
# symlink switch and a worker answering from the new release.
expect_body() {
  local needle=$1 limit=30 deadline body
  deadline=$((SECONDS + limit))
  while :; do
    body=$(curl -fsS -H "Host: $domain" "http://127.0.0.1/index.html" 2>/dev/null || true)
    case "$body" in
      *"$needle"*) return 0 ;;
    esac
    [ "$SECONDS" -lt "$deadline" ] \
      || fail "no '$needle' from http://$domain/index.html within ${limit}s (last: ${body:-no body})"
    sleep 0.2
  done
}

panelctl deploy zip "$slug" --file "$fixtures/zip-v1.zip" | sed 's/^/  /'
first=$(active_release)
[ -n "$first" ] || fail "release list marks no active release after the first deploy"
expect_body zip-release-one
printf '  %s serves /index.html\n' "$first"

panelctl deploy zip "$slug" --file "$fixtures/zip-v2.zip" | sed 's/^/  /'
second=$(active_release)
[ "$second" != "$first" ] || fail "the second deploy reused the release name $first"
expect_body zip-release-two
printf '  %s replaces %s\n' "$second" "$first"

# Rollback: only the symlink moves, the release itself stays on disk.
panelctl release activate "$slug" "$first" | sed 's/^/  /'
expect_body zip-release-one
printf '  rolled back to %s\n' "$first"

# `current` must never point at a deleted release, so the active one is refused.
if panelctl release remove "$slug" "$first" >/dev/null 2>&1; then
  fail "removing the active release $first succeeded"
fi
panelctl release remove "$slug" "$second" | sed 's/^/  /'
listing=$(panelctl release list "$slug")
printf '%s\n' "$listing" | sed 's/^/  /'
if printf '%s\n' "$listing" | grep -qF "$second"; then
  fail "release $second is still listed after it was removed"
fi
printf '  active release protected, old one deleted\n'

# Every deploy records a SHA-256 manifest outside the docroot. `panelctl
# integrity` compares the active release with it and exits 2 on a deviation, so
# a timer can watch it without the browser.
step "integrity manifest"
manifest_dir="/var/www/$slug/manifests"
[ -d "$manifest_dir" ] || fail "no manifest directory at $manifest_dir"
manifest_count=$(find "$manifest_dir" -name '*.json' | wc -l)
[ "$manifest_count" -ge 1 ] || fail "no integrity manifest was written for $slug"
printf '  %s manifest(s) in %s\n' "$manifest_count" "$manifest_dir"
integrity=$(panelctl integrity "$slug" 2>&1) && rc=0 || rc=$?
[ "$rc" -eq 0 ] || fail "panelctl integrity failed before any change (exit $rc): $integrity"
printf '%s\n' "$integrity" | grep -q 'clean' \
  || fail "panelctl integrity does not call the fresh release clean: $integrity"
printf '  the active release matches its manifest\n'
# One appended line is enough to make the comparison speak, and the release is
# throw-away (the site is removed at the end of this script).
printf '<!-- smoke -->\n' >> "/var/www/$slug/current/index.html" \
  || fail "cannot modify /var/www/$slug/current/index.html"
integrity=$(panelctl integrity "$slug" 2>&1) && rc=0 || rc=$?
[ "$rc" -eq 2 ] || fail "panelctl integrity reports no deviation after an edit (exit $rc): $integrity"
printf '%s\n' "$integrity" | grep -q '1 modified' \
  || fail "panelctl integrity does not name the edited file: $integrity"
printf '  a modified file is reported with exit 2\n'

# Git deploys go through the same activate-and-prune path. A local bare
# repository keeps the test offline; `file://` is the only non-https scheme
# paneld accepts.
step "git deploy"
worktree=$(mktemp -d)
repo=$worktree/smoke.git
work=$worktree/work
git init --quiet --bare "$repo"
git init --quiet --initial-branch=main "$work"
printf 'git-release-one\n' > "$work/index.html"
git -C "$work" -c user.name="Smoke Test" -c user.email=smoke@example.com add index.html
git -C "$work" -c user.name="Smoke Test" -c user.email=smoke@example.com \
  commit --quiet -m "smoke deploy"
git -C "$work" push --quiet "$repo" main
panelctl deploy git "$slug" --repo "file://$repo" --branch main | sed 's/^/  /'
expect_body git-release-one
printf '  git release serves /index.html\n'
rm -rf "$worktree"

# The ssh path: a key per site, mode 0600, and nothing pinned yet (SSH itself
# stays off in this config). No network involved — `ssh-keyscan` only runs in
# `panelctl git trust`, which is an operator step, not a smoke test.
step "ssh deploy key"
# `panelctl git key` refuses to overwrite on purpose. A previous run that
# stopped before its `rm -f` below would turn this step into a failure about a
# leftover file instead of about the key, so the test starts from a clean key.
key=/var/lib/paneld/git/keys/$slug
rm -f "$key" "$key.pub"
panelctl git key "$slug" | grep -q '^ssh-ed25519 ' \
  || fail "panelctl git key did not print a public key"
[ -f "$key" ] || fail "deploy key $key is missing"
mode=$(stat -c '%a' "$key")
[ "$mode" = "600" ] || fail "deploy key mode is $mode, expected 600"
panelctl git show | grep -q "$slug" || fail "panelctl git show does not list $slug"
rm -f "$key" "$key.pub"
printf '  deploy key created with 0600 and no host pinned\n'

nginx -t >/dev/null 2>&1 || fail "nginx -t fails after the site was applied"
panelctl site remove "$slug" >/dev/null
[ ! -e "/etc/nginx/sites-enabled/$slug.conf" ] || fail "site was not removed"
printf '  site created and removed again\n'

step "cleanup"
# `panelctl site remove` keeps the docroot on purpose; the smoke test wants a
# clean base for the next run, so the releases go with it.
if [ -n "$slug" ]; then
  rm -rf "/var/www/$slug"
fi
rm -f /tmp/smoke-healthz.json
echo
echo "smoke test passed"
