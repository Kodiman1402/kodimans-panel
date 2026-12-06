#!/usr/bin/env bash
# Upgrade/purge lifecycle test for kodimans-panel on Ubuntu 24.04.
#
#   sudo ./packaging/lifecycle-test.sh --upgrade dist/kodimans-panel_0.1.3_amd64.deb
#
# The smoke test answers "does a fresh install work?". This script answers the
# two questions a package has to survive afterwards:
#
#   1. `apt-get install` of a *newer* version keeps the state: vhost, releases,
#      `current`, `panel.db`, IPC socket and the conffile.
#   2. `apt-get purge` removes the panel's own state (config, database, daemon
#      directories) but never the websites: `/var/www` and `/etc/nginx` stay and
#      the vhost keeps serving. A reinstall plus `panelctl site apply` re-adopts
#      the kept site with its release history.
#
# Both halves are destructive by design - the script purges the panel and drops
# the UI database. Run it on a throw-away machine (CI, the Proxmox test VM): it
# refuses to run while the panel already has sites unless --force is given.
#
# Exits non-zero on the first failed check so CI can attach the journal.
set -euo pipefail

# `apt-get`/dpkg messages are grepped below, and they are translated: on a
# German host the upgrade line reads "Entpacken von … über …" instead of
# "Unpacking … over …". Pinning the C locale is cheaper than teaching the
# script every translation.
export LC_ALL=C

usage() {
  cat <<'EOF'
usage: sudo ./packaging/lifecycle-test.sh --upgrade <newer .deb> [--force]

  --upgrade FILE  newer kodimans-panel .deb (PKG_VERSION=x.y.z ./packaging/build-deb.sh)
  --force         run even if the panel already has other sites (the test purges the database)
EOF
}

upgrade=
force=0
while [ $# -gt 0 ]; do
  case $1 in
    --upgrade)
      upgrade=${2:-}
      [ -n "$upgrade" ] || { usage >&2; exit 2; }
      shift 2
      ;;
    --force)
      force=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      printf 'unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done
[ -n "$upgrade" ] || { usage >&2; exit 2; }

config=${PANEL_CONFIG:-/etc/kodimans/panel.toml}
export PANEL_CONFIG="$config"
ui=${UI_URL:-http://127.0.0.1:8443}
# example.com is reserved for documentation and passes the TLD validation in
# panel-core (`*.invalid` does not - see smoke-test.sh).
domain=${LIFECYCLE_DOMAIN:-lifecycle.example.com}
slug=lifecycle
apt_log=/tmp/lifecycle-apt.log

step() { printf '\n==> %s\n' "$*"; }
fail() {
  printf 'FAILED: %s\n' "$*" >&2
  exit 1
}

# Both units are `Type=simple`: `systemctl` returns before the daemon has bound
# the socket and written the token, so poll instead of racing it.
wait_for() {
  local path=$1 limit=${2:-30} deadline
  deadline=$((SECONDS + limit))
  until [ -e "$path" ]; do
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 0.2
  done
}

wait_active() {
  local unit=$1 limit=${2:-30} deadline
  deadline=$((SECONDS + limit))
  until systemctl is-active --quiet "$unit"; do
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 0.2
  done
}

# A unit that is not running says why only in its status and journal - print
# both before failing, otherwise the failure is a one-liner without a cause.
unit_report() {
  local unit=$1
  printf '  %s is %s\n' "$unit" "$(systemctl is-enabled "$unit" 2>&1 || true)"
  systemctl status --no-pager --lines=4 "$unit" 2>&1 | sed 's/^/  /' || true
  journalctl -u "$unit" -n 12 --no-pager 2>&1 | sed 's/^/  /' || true
}

# `/healthz` is the cheapest proof that paneld, the IPC token and panel.db are
# wired up: panel-web answers it through the socket, without a session.
healthz() {
  local limit=30 deadline body
  deadline=$((SECONDS + limit))
  while :; do
    body=$(curl -fsS "$ui/healthz" 2>/dev/null || true)
    case $body in
      *'"status":"ok"'*)
        printf '%s' "$body"
        return 0
        ;;
    esac
    [ "$SECONDS" -lt "$deadline" ] \
      || fail "GET $ui/healthz is not ok within ${limit}s (last: ${body:-no response})"
    sleep 0.2
  done
}

# Field readers for the flat JSON `/healthz` returns: jq is not a dependency of
# the package and the body has a fixed shape.
json_str() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
json_num() { printf '%s' "$1" | sed -n "s/.*\"$2\":\([0-9][0-9]*\).*/\1/p"; }
# Two patterns instead of `\(true\|false\)`: GNU sed reads that as an
# alternation, BSD sed as a literal. The script runs on Ubuntu, but a helper
# that silently returns "" on the workstation is not worth the saved line.
json_bool() {
  printf '%s' "$1" \
    | sed -n -e "s/.*\"$2\":true.*/true/p" -e "s/.*\"$2\":false.*/false/p"
}

# The release `current` points at, i.e. the one being served.
active_release() { panelctl release list "$slug" | awk '/ \(active\)$/ { print $1 }'; }

# Release names in `releases/`, space separated. The same string is compared
# before and after the upgrade and the purge, so any change in the history shows
# up as a difference. A glob instead of `ls` (shellcheck SC2012) and instead of
# `find -printf` (GNU only), so the helper also runs on the workstation.
release_names() {
  local path
  for path in "/var/www/$slug/releases"/*/; do
    [ -d "$path" ] || continue
    basename "$path"
  done | sort | tr '\n' ' '
}

# `curl -f` turns a 404 into an error; the poll absorbs the moment between the
# symlink switch and a worker answering from the new release.
expect_body() {
  local needle=$1 limit=30 deadline body
  deadline=$((SECONDS + limit))
  while :; do
    body=$(curl -fsS -H "Host: $domain" "http://127.0.0.1/index.html" 2>/dev/null || true)
    case $body in
      *"$needle"*) return 0 ;;
    esac
    [ "$SECONDS" -lt "$deadline" ] \
      || fail "no '$needle' from http://$domain/index.html within ${limit}s (last: ${body:-no body})"
    sleep 0.2
  done
}

# The TLS half of the purge check: a self-signed certificate on loopback, so
# `nginx -t` and the reload really load the file the vhost names - a grep for
# the path would pass even when nginx cannot read the file.
expect_tls_body() {
  local needle=$1 limit=30 deadline body
  deadline=$((SECONDS + limit))
  while :; do
    body=$(curl -fsSk "https://127.0.0.1:8443/" 2>/dev/null || true)
    case $body in
      *"$needle"*) return 0 ;;
    esac
    [ "$SECONDS" -lt "$deadline" ] \
      || fail "no '$needle' from https://127.0.0.1:8443/ within ${limit}s (last: ${body:-no body})"
    sleep 0.2
  done
}

step "preflight"
[ "$(id -u)" = 0 ] || fail "run as root: sudo $0 --upgrade <newer .deb>"
for tool in panelctl curl awk dpkg dpkg-deb apt-get systemctl sha256sum; do
  command -v "$tool" >/dev/null \
    || fail "$tool is missing - install the package and its dependencies first (apt install nginx git openssl)"
done
# `apt-get` only treats an argument as a file when it is absolute or starts
# with `./`; a bare `dist/x.deb` is parsed as `Release/Paket` and fails with
# "Veröffentlichung »…« für »dist« konnte nicht gefunden werden".
upgrade_dir=$(cd "$(dirname "$upgrade")" 2>/dev/null && pwd) \
  || fail "$upgrade does not exist"
upgrade=$upgrade_dir/$(basename "$upgrade")
[ -f "$upgrade" ] || fail "$upgrade does not exist"
installed=$(dpkg-query -W -f='${Version}' kodimans-panel 2>/dev/null) \
  || fail "kodimans-panel is not installed: install the older .deb first, then pass the newer one as --upgrade"
[ "$(dpkg-deb --field "$upgrade" Package)" = kodimans-panel ] \
  || fail "$upgrade is not a kodimans-panel package"
target=$(dpkg-deb --field "$upgrade" Version)
arch=$(dpkg-deb --field "$upgrade" Architecture)
[ "$arch" = "$(dpkg --print-architecture)" ] \
  || fail "$upgrade is $arch but this machine is $(dpkg --print-architecture) - build it here or pass --source to the VM script"
# The same version would be a reinstall, not an upgrade, and `apt-get` refuses
# it anyway - the swap over the old installation is what this test is about.
dpkg --compare-versions "$target" gt "$installed" \
  || fail "$upgrade is $target, $installed is installed - build the newer one with PKG_VERSION=<newer than $installed>"
printf '  installed %s -> %s (%s)\n' "$installed" "$target" "$arch"
for unit in nginx paneld panel-web; do
  systemctl is-active --quiet "$unit" \
    || fail "$unit is not active - start it, or run ./packaging/smoke-test.sh first"
done

step "state before the upgrade"
healthz_json=$(healthz)
sites=$(json_num "$healthz_json" sites)
sites=${sites:-0}
# `/healthz` counts the `*.conf` entries in sites-enabled, so a run that died
# between `site apply` and `cleanup` leaves exactly one such entry - ours. Any
# other vhost belongs to somebody and needs --force.
own=0
if [ -e "/etc/nginx/sites-enabled/$slug.conf" ]; then
  own=1
fi
foreign=$((sites - own))
if [ "$foreign" -gt 0 ] && [ "$force" -eq 0 ]; then
  fail "the panel already has $foreign other site(s) and this test purges its database - re-run with --force on a throw-away machine"
fi
if [ "$own" -eq 1 ]; then
  printf '  a leftover test vhost is enabled, it gets recreated below\n'
fi

fixtures=$(cd "$(dirname "$0")" && pwd)/fixtures
[ -f "$fixtures/zip-v1.zip" ] || fail "fixture $fixtures/zip-v1.zip is missing"
panelctl site remove "$slug" >/dev/null 2>&1 || true
rm -rf "/var/www/$slug"
panelctl site apply --name Lifecycle --domain "$domain" | sed 's/^/  /'
panelctl deploy zip "$slug" --file "$fixtures/zip-v1.zip" >/dev/null
first=$(active_release)
panelctl deploy zip "$slug" --file "$fixtures/zip-v2.zip" >/dev/null
second=$(active_release)
if [ -z "$first" ] || [ "$first" = "$second" ]; then
  fail "the two ZIP deploys did not produce two releases (first: ${first:-none}, second: ${second:-none})"
fi
# Roll back, so the snapshots below also prove that `current` survives: the new
# version has to keep pointing at the older release, not fall back to a
# placeholder.
panelctl release activate "$slug" "$first" >/dev/null
expect_body zip-release-one

releases_before=$(release_names)
current_before=$(readlink "/var/www/$slug/current")
listing_before=$(panelctl release list "$slug")
vhost=/etc/nginx/sites-available/$slug.conf
vhost_before=$(sha256sum "$vhost" | awk '{print $1}')
config_before=$(sha256sum "$config" | awk '{print $1}')
db=/var/lib/kodimans-panel-web/panel.db
db_before=$(stat -c %s "$db")
# Read `/healthz` again on purpose: the copy from the start of this step predates
# the test's own site, so `sites` there is 0 on a fresh machine. Reusing it made
# the upgrade look broken ("reports 1 site(s) after the upgrade, expected 0") -
# always on a fresh runner, and only accidentally green when a leftover vhost
# from an aborted run was already enabled.
healthz_json=$(healthz)
setup_before=$(json_bool "$healthz_json" setup)
sites_before=$(json_num "$healthz_json" sites)
# `/healthz` reports `panel_system::VERSION`, i.e. the version compiled in from
# Cargo.toml. `PKG_VERSION=` only changes the deb metadata (and the unit
# templates), so a repo-only rebuild such as 0.1.0 -> 0.1.0+lifecycle.1 still
# says 0.1.0. Accept both spellings instead of demanding the package version.
binary_version=${target%%[+-]*}
paneld_pid_before=$(systemctl show -p MainPID --value paneld)
printf '  releases %s\n' "$releases_before"
printf '  current  -> %s\n' "$(basename "$current_before")"
printf '  vhost    %s...\n' "$(printf '%s' "$vhost_before" | cut -c1-12)"
printf '  panel.db %s bytes, %s site(s), setup=%s\n' "$db_before" "$sites_before" "$setup_before"

# `apt-get` (not `dpkg -i`) on purpose: it is what an operator runs, and it
# refuses a downgrade instead of unpacking one.
step "upgrade $installed -> $target"
if ! apt-get install -y "$upgrade" >"$apt_log" 2>&1; then
  sed 's/^/  /' "$apt_log"
  fail "apt-get install $upgrade failed"
fi
grep -q "Unpacking kodimans-panel ($target) over" "$apt_log" || {
  sed 's/^/  /' "$apt_log"
  fail "apt-get did not unpack $target over $installed"
}
now=$(dpkg-query -W -f='${Version}' kodimans-panel)
[ "$now" = "$target" ] || fail "dpkg reports $now after the upgrade, expected $target"
printf '  dpkg reports %s\n' "$now"

for unit in nginx paneld panel-web; do
  if ! wait_active "$unit"; then
    unit_report "$unit"
    fail "$unit is not active after the upgrade"
  fi
  printf '  %-10s active\n' "$unit"
done
wait_for /run/paneld/ipc.token || fail "/run/paneld/ipc.token is missing after the upgrade"
[ "$(stat -c '%a' /run/paneld/paneld.sock)" = 660 ] \
  || fail "the socket is not 0660 after the upgrade"
[ "$(stat -c '%G' /run/paneld/paneld.sock)" = kodimans ] \
  || fail "the socket group is not kodimans after the upgrade"

healthz_json=$(healthz)
reported=$(json_str "$healthz_json" paneld)
if [ "$reported" != "$target" ] && [ "$reported" != "$binary_version" ]; then
  fail "/healthz reports paneld $reported, expected $binary_version (compiled in) or $target"
fi
# Swapping the binary is not enough: the proof that the upgrade took effect is
# that the daemon is a new process, not the old one still running.
paneld_pid_after=$(systemctl show -p MainPID --value paneld)
[ "$paneld_pid_after" != "$paneld_pid_before" ] \
  || fail "paneld still runs as PID $paneld_pid_after - the upgrade did not restart it"
printf '  paneld %s (compiled in), restarted PID %s -> %s\n' \
  "$reported" "$paneld_pid_before" "$paneld_pid_after"
# `setup` means "there is at least one admin row": it flips to false if the
# upgrade dropped panel.db or replaced it with an empty one.
[ "$(json_bool "$healthz_json" setup)" = "$setup_before" ] \
  || fail "setup flipped to $(json_bool "$healthz_json" setup) - the upgrade lost the admin account"
[ "$(json_num "$healthz_json" sites)" = "$sites_before" ] \
  || fail "the panel reports $(json_num "$healthz_json" sites) site(s) after the upgrade, expected $sites_before"
printf '  /healthz ok: %s\n' "$healthz_json"

[ "$(readlink "/var/www/$slug/current")" = "$current_before" ] \
  || fail "current no longer points at $(basename "$current_before")"
[ "$(release_names)" = "$releases_before" ] \
  || fail "the release list on disk changed during the upgrade"
[ "$(panelctl release list "$slug")" = "$listing_before" ] \
  || fail "panelctl release list differs after the upgrade"
[ "$(sha256sum "$vhost" | awk '{print $1}')" = "$vhost_before" ] \
  || fail "the vhost was rewritten by the upgrade"
# dpkg's conffile rule, not a rewrite: a *pristine* conffile is replaced by the
# new package's file, a *customized* one is kept. 0.3.8 adds comments only (the
# knobs for 2FA, dns-01, the CT monitor and `age` backups), so both outcomes are
# correct - but nothing between them is. Demanding "never touched" failed on the
# first upgrade that ships a changed conffile, on a machine whose copy was never
# edited: exactly the case dpkg documents.
config_after=$(sha256sum "$config" | awk '{print $1}')
shipped_config=$(dpkg-deb --fsys-tarfile "$upgrade" \
  | tar -xO ./etc/kodimans/panel.toml | sha256sum | awk '{print $1}')
if [ "$config_after" = "$config_before" ]; then
  config_note="kept (customized)"
elif [ "$config_after" = "$shipped_config" ]; then
  config_note="already the package's own copy (pristine, or kept across a downgrade)"
else
  fail "the upgrade left $config neither as it was nor as the package ships it"
fi
db_after=$(stat -c %s "$db")
[ "$db_after" -ge "$db_before" ] || fail "panel.db shrank from $db_before to $db_after bytes"
[ "$(stat -c '%U' "$db")" = panelweb ] || fail "$db is not owned by panelweb after the upgrade"
printf '  vhost, releases, current and panel.db (%s -> %s bytes) unchanged; conffile %s\n' \
  "$db_before" "$db_after" "$config_note"
expect_body zip-release-one
nginx -t >/dev/null 2>&1 || fail "nginx -t fails after the upgrade"
printf '  the site still serves its old release\n'

# `postrm` keeps /etc/paneld/ssl when a vhost still names it: without the files
# `nginx -t` fails with "cannot load certificate" and the website stops. This
# builds exactly that situation with a real certificate, so the purge check
# below runs against nginx instead of against a description of nginx.
step "panel TLS in use"
cert_dir="/etc/paneld/ssl/$slug"
vhost_without_tls="$vhost.before-tls"
tls_check=0
if ! command -v openssl >/dev/null 2>&1; then
  printf '  note: openssl missing, the certificate half of the purge check is skipped\n'
else
  mkdir -p "$cert_dir"
  chmod 700 "$cert_dir"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$domain" \
    -keyout "$cert_dir/privkey.pem" -out "$cert_dir/fullchain.pem" >/dev/null 2>&1 \
    || fail "openssl could not create the test certificate"
  chmod 600 "$cert_dir/privkey.pem" "$cert_dir/fullchain.pem"
  cp "$vhost" "$vhost_without_tls"
  cat >>"$vhost" <<EOF

# lifecycle-test: a certificate from the panel, loopback only
server {
  listen 127.0.0.1:8443 ssl;
  server_name lifecycle.test;
  ssl_certificate $cert_dir/fullchain.pem;
  ssl_certificate_key $cert_dir/privkey.pem;
  location / { return 200 "tls-release-one\n"; }
}
EOF
  nginx -t >/dev/null 2>&1 || fail "nginx -t fails with the test certificate in the vhost"
  systemctl reload nginx
  expect_tls_body tls-release-one
  vhost_before=$(sha256sum "$vhost" | awk '{print $1}')
  tls_check=1
  printf '  %s is named by %s and answers over TLS\n' "$cert_dir" "$vhost"
fi

step "purge"
if ! apt-get purge -y kodimans-panel >"$apt_log" 2>&1; then
  sed 's/^/  /' "$apt_log"
  fail "apt-get purge kodimans-panel failed"
fi
for path in /usr/bin/paneld /usr/bin/panel-web /usr/bin/panelctl \
  /usr/lib/systemd/system/paneld.service /usr/lib/systemd/system/panel-web.service \
  /etc/kodimans /var/lib/paneld /var/lib/kodimans-panel-web /run/paneld; do
  [ ! -e "$path" ] || fail "$path survived apt-get purge"
done
if systemctl is-active --quiet paneld; then fail "paneld is still running after the purge"; fi
if systemctl is-active --quiet panel-web; then fail "panel-web is still running after the purge"; fi
printf '  binaries, units, %s and the panel state are gone\n' "$config"

# The other half of postrm's contract: websites are user data, not
# configuration. `/var/www` and `/etc/nginx` have to survive untouched, and
# nginx keeps serving because the vhost and its docroot are still there.
[ -d "/var/www/$slug/releases" ] || fail "/var/www/$slug/releases disappeared with the purge"
[ "$(release_names)" = "$releases_before" ] \
  || fail "the kept releases differ from before the purge"
[ "$(readlink "/var/www/$slug/current")" = "$current_before" ] \
  || fail "current no longer points at $(basename "$current_before") after the purge"
[ "$(sha256sum "$vhost" | awk '{print $1}')" = "$vhost_before" ] \
  || fail "the purge rewrote $vhost"
[ -L "/etc/nginx/sites-enabled/$slug.conf" ] || fail "the vhost is no longer enabled after the purge"
nginx -t >/dev/null 2>&1 || fail "nginx -t fails after the purge"
expect_body zip-release-one
printf '  /var/www/%s and %s survived, nginx still serves the site\n' "$slug" "$vhost"

# The certificate half: the purge has to keep what a vhost still names, and it
# has to say so. Afterwards the test puts the original vhost back, so the
# reinstall below starts from the same state every other run sees.
if [ "$tls_check" = 1 ]; then
  [ -f "$cert_dir/fullchain.pem" ] \
    || fail "the purge removed a certificate that $vhost still names"
  nginx -t >/dev/null 2>&1 \
    || fail "nginx -t fails after the purge although the certificate was kept"
  grep -q '/etc/paneld/ssl' "$apt_log" \
    || fail "the purge kept /etc/paneld/ssl without saying why"
  expect_tls_body tls-release-one
  printf '  /etc/paneld/ssl survived the purge, nginx -t ok, the TLS site answers\n'
  mv "$vhost_without_tls" "$vhost"
  rm -rf /etc/paneld/ssl
  rmdir /etc/paneld 2>/dev/null || true
  nginx -t >/dev/null 2>&1 || fail "nginx -t fails after restoring the vhost"
  systemctl reload nginx
  vhost_before=$(sha256sum "$vhost" | awk '{print $1}')
fi
# postrm does not delete the system user and group. Note it instead of failing,
# so the test documents what a purge currently does instead of freezing it.
if getent passwd panelweb >/dev/null || getent group kodimans >/dev/null; then
  printf '  note: user panelweb / group kodimans still exist (postrm leaves them)\n'
fi

step "reinstall $target"
if ! apt-get install -y "$upgrade" >"$apt_log" 2>&1; then
  sed 's/^/  /' "$apt_log"
  fail "apt-get install $upgrade failed after the purge"
fi
[ "$(dpkg-query -W -f='${Version}' kodimans-panel)" = "$target" ] \
  || fail "dpkg does not report $target after the reinstall"
for unit in nginx paneld panel-web; do
  if ! wait_active "$unit"; then
    unit_report "$unit"
    fail "$unit is not active after the reinstall"
  fi
done
# A reinstall must leave the units *enabled* as well: "active now, disabled for
# the next boot" means the panel disappears after the first reboot. This is the
# regression guard for deb-systemd-helper state surviving a purge.
for unit in paneld panel-web; do
  enabled=$(systemctl is-enabled "$unit" 2>&1 || true)
  [ "$enabled" = enabled ] \
    || fail "$unit is '$enabled' after the reinstall - it would not come back after a reboot"
done
printf '  paneld and panel-web are enabled (they start again after a reboot)\n'
wait_for /run/paneld/ipc.token || fail "/run/paneld/ipc.token is missing after the reinstall"
[ "$(stat -c '%a' /run/paneld/paneld.sock)" = 660 ] \
  || fail "the socket is not 0660 after the reinstall"
panelctl ping | sed 's/^/  /'
healthz_json=$(healthz)
reported=$(json_str "$healthz_json" paneld)
if [ "$reported" != "$target" ] && [ "$reported" != "$binary_version" ]; then
  fail "/healthz reports paneld $reported after the reinstall, expected $binary_version (compiled in) or $target"
fi
# the websites are not part of that state and are checked below.
[ "$(json_bool "$healthz_json" setup)" = false ] \
  || fail "setup is $(json_bool "$healthz_json" setup) after purge and reinstall - the database was not recreated"
printf '  /healthz ok, setup=%s, sites=%s (the purge dropped the database on purpose)\n' \
  "$(json_bool "$healthz_json" setup)" "$(json_num "$healthz_json" sites)"

step "re-adopt the kept site"
# `site apply` must not replace the kept release with a fresh placeholder:
# ensure_placeholder returns the existing active release when there is one.
panelctl site apply --name Lifecycle --domain "$domain" | sed 's/^/  /'
[ "$(readlink "/var/www/$slug/current")" = "$current_before" ] \
  || fail "site apply replaced the active release with a placeholder"
[ "$(release_names)" = "$releases_before" ] \
  || fail "site apply touched the kept releases"
[ "$(panelctl release list "$slug")" = "$listing_before" ] \
  || fail "panelctl release list differs after re-adopting the site"
expect_body zip-release-one
nginx -t >/dev/null 2>&1 || fail "nginx -t fails after re-adopting the site"
printf '  the site is back in the panel with its release history:\n'
panelctl release list "$slug" | sed 's/^/    /'

step "cleanup"
panelctl site remove "$slug" >/dev/null
rm -rf "/var/www/$slug"
rm -f "$apt_log"
echo
echo "lifecycle test passed: $installed -> $target, purge kept the websites, reinstall re-adopted them"
