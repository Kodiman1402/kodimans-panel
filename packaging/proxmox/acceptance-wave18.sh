#!/usr/bin/env bash
# Play the acceptance of Welle 18 (restore probe) on a real host.
#
#   sudo ./packaging/proxmox/acceptance-wave18.sh
#   sudo ./packaging/proxmox/acceptance-wave18.sh --backups /var/backups/kodimans-panel
#
# `verify-waves.sh` reads the state and answers one question: does the probe call
# the directory restorable? This script plays the steps of `docs/OFFEN.md` §2
# that a machine can play alone — and it is **destructive by design**: for the
# counter-tests it lays the newest `www-*.tgz` and every `panel-*.db` aside and
# puts them back afterwards. An `EXIT` trap restores both even when a `die`
# stops the run, so the backup directory does not keep a synthetic archive.
#
# Covered: (1) the run from the CLI and the report file, (2) both journal lines,
# (4) a file that does not match its manifest — built from a synthetic release,
# because a host without a deploy carries no manifest, (5) a missing part, and
# (9) a clean run at the end.
#
# Left to a human and printed as `todo`: (3) a second run during the first (the
# run takes milliseconds), (6) the age alarm (the scan runs hourly), (7) the
# button on `/backups`, (8) the `backup_probe` row in `/audit`.
set -uo pipefail

backups=${BACKUP_DIR:-/var/backups/kodimans-panel}
root=${PANEL_ROOT:-/var/lib/paneld}
report=""
work=$(mktemp -d)
www_orig=""
db_aside=0

checks=0
failures=0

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
note() { printf '  warn  %s\n' "$*"; }
todo() { printf '  todo  %s\n' "$*"; }

# Put back what the counter-tests took away. Runs on every exit path, including
# the one a `die` takes: a half-run must not leave a synthetic archive in the
# directory the probe reads.
#
# The trap below is the only caller, and the two shellchecks disagree on how to
# say that: 0.9 (the version in CI) cannot follow `trap` and calls the whole
# body unreachable (SC2317), 0.11 recognises the reference and only flags the
# function as unused (SC2329). Both are switched off here instead of one per
# version, so the file passes with the local and the CI shellcheck alike.
# shellcheck disable=SC2317,SC2329
cleanup() {
  local rc=$?
  local f
  if [ -n "$www_orig" ] && [ -f "$work/www-orig.tgz" ]; then
    cp -p "$work/www-orig.tgz" "$www_orig"
  fi
  if [ "$db_aside" -gt 0 ]; then
    for f in "$work/db"/*.db; do
      [ -e "$f" ] && mv "$f" "$backups/"
    done
  fi
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
usage: acceptance-wave18.sh [options]

  --backups PATH   backup directory (/var/backups/kodimans-panel)
  --root PATH      daemon state directory (/var/lib/paneld)
  -h, --help       this text

Root is required: the script starts the probe through the daemon socket, reads
`backup-probe.json`, and moves backup files aside for the counter-tests.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --backups) backups=${2:?--backups needs a value}; shift 2 ;;
    --root) root=${2:?--root needs a value}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

report=$root/backup-probe.json

step "Pre-flight"
command -v panelctl >/dev/null 2>&1 || die "panelctl is missing — is the package installed?"
[ -d "$backups" ] || die "$backups does not exist — run panel-backup.service once first"
newest=$(find "$backups" -maxdepth 1 -name 'www-*.tgz' -printf '%T@ %p\n' 2>/dev/null |
  sort -rn | head -1 | cut -d' ' -f2-)
[ -n "$newest" ] || die "no www-*.tgz in $backups — there is nothing to lay aside"
cp -p "$newest" "$work/www-orig.tgz" || die "cannot copy $newest aside"
www_orig=$newest
ok "panelctl, $backups and a copy of $(basename "$newest") are there"

step "(1) one run from the CLI"
out=$(panelctl backup-probe --run 2>&1)
rc=$?
printf '%s\n' "$out" | sed 's/^/  | /'
if [ "$rc" -eq 0 ]; then
  ok "exit 0"
else
  bad "exit $rc, expected 0"
fi
case "$out" in
  *"restore probe: passed"*) ok "the report says 'passed'" ;;
  *) bad "the report does not say 'passed'" ;;
esac
mode=$(stat -c '%a %U %G' "$report" 2>/dev/null)
if [ "$mode" = "600 root root" ]; then
  ok "$report is 600 root root"
else
  bad "$report is ${mode:-missing}, expected 600 root root"
fi
parts=$(grep -c '"status": "ok"' "$report" 2>/dev/null)
if [ "${parts:-0}" -ge 4 ]; then
  ok "all four parts are 'ok'"
else
  bad "${parts:-0} of 4 parts are 'ok'"
fi
sites=$(grep -o '"sites": [0-9]*' "$report" 2>/dev/null | head -1 | tr -dc '0-9')
note "sites=${sites:-?} — sites without a manifest are skipped, not failed"

step "(2) the journal names start and end"
log=$(journalctl -u paneld --since -15min --no-pager 2>/dev/null | grep -i 'restore probe')
printf '%s\n' "$log" | sed 's/^/  | /'
case "$log" in
  *"restore probe started"*) ok "journal says 'restore probe started'" ;;
  *) bad "journal does not say 'restore probe started'" ;;
esac
case "$log" in
  *"restore probe passed"*) ok "journal says 'restore probe passed'" ;;
  *) bad "journal does not say 'restore probe passed'" ;;
esac

step "(3) a second run during the first"
todo "by hand: start two 'panelctl backup-probe --run' at once — the second must answer 'busy'"
todo "the run takes milliseconds, so this cannot be timed from a script"

step "(4) counter-test: a file that does not match its manifest"
# A release the way a deploy leaves it: `current -> releases/r1`, the manifest
# beside it. Built here because a host that never deployed a site has none, and
# a counter-test needs one file the manifest knows.
mk_www() { # $1 = target archive, $2 = sha256 for index.html
  rm -rf "$work/tree"
  mkdir -p "$work/tree/demo/releases/r1" "$work/tree/demo/manifests"
  printf 'hallo\n' > "$work/tree/demo/releases/r1/index.html"
  ln -sfn releases/r1 "$work/tree/demo/current"
  printf '{"slug":"demo","release":"r1","created":0,"files":[{"path":"index.html","sha256":"%s","size":6}]}\n' \
    "$2" > "$work/tree/demo/manifests/r1.json"
  (cd "$work/tree" && tar -czf "$1" .)
}
mk_www "$work/www-good.tgz" "$(printf 'hallo\n' | sha256sum | cut -d' ' -f1)"
mk_www "$work/www-bad.tgz" "$(printf '%064d' 0)"

cp -p "$work/www-good.tgz" "$www_orig"
good=$(panelctl backup-probe --run 2>&1)
rc=$?
printf '%s\n' "$good" | grep -i 'www' | sed 's/^/  | /'
if [ "$rc" -eq 0 ]; then
  ok "matching manifest -> exit 0"
else
  bad "matching manifest -> exit $rc, expected 0"
fi
case "$good" in
  *"alle Prüfsummen stimmen"*) ok "the report counts the checksum" ;;
  *) bad "the report does not say 'alle Prüfsummen stimmen'" ;;
esac

cp -p "$work/www-bad.tgz" "$www_orig"
bad_out=$(panelctl backup-probe --run 2>&1)
rc=$?
printf '%s\n' "$bad_out" | sed 's/^/  | /'
if [ "$rc" -ne 0 ]; then
  ok "wrong checksum -> exit $rc"
else
  bad "wrong checksum -> exit 0"
fi
case "$bad_out" in
  *"stimmt nicht mit dem Manifest"*) ok "the finding names the file" ;;
  *) bad "the finding does not say 'stimmt nicht mit dem Manifest'" ;;
esac

cp -p "$work/www-orig.tgz" "$www_orig"
ok "$(basename "$www_orig") is back in place"

step "(5) counter-test: no database copy"
mkdir -p "$work/db"
for f in "$backups"/panel-*.db; do
  [ -e "$f" ] || continue
  mv "$f" "$work/db/" && db_aside=$((db_aside + 1))
done
if [ "$db_aside" -eq 0 ]; then
  todo "no panel-*.db in $backups — nothing to take away"
else
  miss=$(panelctl backup-probe --run 2>&1)
  rc=$?
  printf '%s\n' "$miss" | sed 's/^/  | /'
  if [ "$rc" -ne 0 ]; then
    ok "no database -> exit $rc"
  else
    bad "no database -> exit 0"
  fi
  case "$miss" in
    *"keine Sicherung"*) ok "the finding names the missing part" ;;
    *) bad "the finding does not say 'keine Sicherung'" ;;
  esac
  for f in "$work/db"/*.db; do
    [ -e "$f" ] && mv "$f" "$backups/"
  done
  ok "$db_aside database copy/copies are back in place"
  db_aside=0
fi

step "(6) the age of the last probe"
todo "by hand: set 'at' in $report back nine days, then wait for the hourly scan"
todo "expected: the warning 'Die letzte Restore-Probe ist 9 Tage alt'"

step "(7) the button on /backups"
todo "by hand: during a run the page shows the button disabled"

step "(8) /audit"
audit_db=/var/lib/kodimans-panel-web/panel.db
row=""
if [ -f "$audit_db" ] && command -v sqlite3 >/dev/null 2>&1; then
  row=$(sqlite3 "$audit_db" \
    "select action from audit_log where action like '%backup_probe%' order by id desc limit 1;" 2>/dev/null)
fi
if [ -n "$row" ]; then
  ok "audit_log names $row"
else
  todo "by hand: the button on /backups writes 'backup_probe' (the CLI does not)"
fi

step "(9) the last run is clean again"
final=$(panelctl backup-probe --run 2>&1)
rc=$?
printf '%s\n' "$final" | sed 's/^/  | /'
if [ "$rc" -eq 0 ]; then
  ok "exit 0"
else
  bad "exit $rc, expected 0"
fi
case "$final" in
  *"restore probe: passed"*) ok "the report says 'passed' again" ;;
  *) bad "the report does not say 'passed'" ;;
esac

step "Result"
if [ "$failures" -eq 0 ]; then
  printf '  %d checks, no failure\n' "$checks"
else
  printf '  %d checks, %d failure(s)\n' "$checks" "$failures" >&2
fi
exit $((failures > 0))
