#!/usr/bin/env bash
# Did the open waves arrive on this VM? Reads state, changes nothing.
#
#   sudo ./packaging/proxmox/verify-waves.sh
#   sudo ./packaging/proxmox/verify-waves.sh --api http://127.0.0.1:8443 --token /root/.panel-token
#
# `verify-vm.sh` answers "did the machine come back the way it went down" —
# units, sockets, firewall, nginx. This answers a different question: do the
# things that were only ever tested with `cargo test` actually exist on this
# host? Each section is one entry of `docs/OFFEN.md` — §2 while it waits for
# acceptance, §1 and `docs/ROADMAP.md` once it has been accepted — and each line is a
# statement that is either true or not:
#
#   ok    measured and right
#   FAIL  measured and wrong (exit 1)
#   warn  a state that is legitimate on some hosts (monitor switched off)
#   skip  the precondition is missing, so there is nothing to measure
#   todo  cannot be measured from here; the line says what to do by hand
#
# The `todo` lines are the parts of §2 that need a human (a TOTP code, a second
# certificate, an ACME staging round). Everything else is a file, a permission
# bit, a journal line, a row in the database or an answer from the API.
#
# Nothing is written: no file is created, no unit is started, no restart. Safe
# on a running system, also while the panel is in use.
set -uo pipefail

conf=/etc/kodimans/panel.toml
root=/var/lib/paneld
db=/var/lib/kodimans-panel-web/panel.db
backups=/var/backups/kodimans-panel
api=""
token=""
insecure=0
hours_ct=36
# The production profile puts the sites here; `--www` is not offered because
# every other path in this script is the installed default too.
www=/var/www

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
note() { printf '  warn  %s\n' "$*"; }
skip() { printf '  skip  %s\n' "$*"; }
todo() { printf '  todo  %s\n' "$*"; }

usage() {
  cat <<'EOF'
usage: verify-waves.sh [options]

  --conf PATH       panel.toml (/etc/kodimans/panel.toml)
  --root PATH       daemon state directory (/var/lib/paneld)
  --db PATH         UI database (/var/lib/kodimans-panel-web/panel.db)
  --backups PATH    backup directory (/var/backups/kodimans-panel)
  --api URL         panel-web base, e.g. http://127.0.0.1:8443; enables the
                    JSON API checks (needs --token)
  --token VALUE     bearer token, or the path of a file holding it
  --insecure        pass -k to curl (self-signed certificate behind the proxy)
  --hours N         age at which a report stops counting as current (36)
  -h, --help        this text
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --conf) conf=${2:?--conf needs a value}; shift 2 ;;
    --root) root=${2:?--root needs a value}; shift 2 ;;
    --db) db=${2:?--db needs a value}; shift 2 ;;
    --backups) backups=${2:?--backups needs a value}; shift 2 ;;
    --api) api=${2:?--api needs a value}; shift 2 ;;
    --token) token=${2:?--token needs a value}; shift 2 ;;
    --insecure) insecure=1; shift ;;
    --hours) hours_ct=${2:?--hours needs a value}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || note "not running as root: the daemon's state files may be unreadable"
[ -f "$conf" ] || die "no $conf (--conf?)"
command -v journalctl >/dev/null || die "journalctl is missing"

# A token on the command line ends up in the shell history; a path does not.
if [ -n "$token" ] && [ -f "$token" ]; then
  token=$(tr -d '[:space:]' <"$token")
fi

# The value of `key = value` outside a comment, or empty when the line is
# absent. `require_2fa_for_admins` is commented out in the shipped file, so a
# plain grep would report a setting nobody made.
conf_value() {
  sed -nE "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\"?([^\"#]*)\"?.*/\1/p" "$conf" |
    head -n1 | sed -E 's/[[:space:]]+$//'
}

# Age of a file in hours; prints nothing when it does not exist.
age_hours() {
  [ -e "$1" ] || return 0
  local mtime now
  mtime=$(stat -c %Y "$1" 2>/dev/null) || return 0
  now=$(date +%s)
  echo $(((now - mtime) / 3600))
}

# `mode owner group` of a file, the same three fields `ls -l` shows first.
perm() { stat -c '%a %U %G' "$1" 2>/dev/null; }

# How often a pattern appears in a unit's journal within the last N hours.
journal_hits() {
  journalctl -u "$1" --since "-$2 hours" --no-pager -o cat 2>/dev/null |
    grep -cE "$3"
}

step "second factor as a duty (wave 20)"
required=$(conf_value require_2fa_for_admins)
if [ "$required" != "true" ]; then
  skip "require_2fa_for_admins is not set — the duty is off, nothing to verify"
else
  ok "panel.toml requires a second factor for admin accounts"
  if command -v sqlite3 >/dev/null && [ -r "$db" ]; then
    unguarded=$(sqlite3 "$db" \
      "select count(*) from users where role = 'admin' and totp_confirmed_at is null" 2>/dev/null)
    case "$unguarded" in
      '' | *[!0-9]*) bad "cannot read the users table of $db" ;;
      0) ok "every admin account has a confirmed factor" ;;
      *)
        names=$(sqlite3 "$db" \
          "select username from users where role = 'admin' and totp_confirmed_at is null" 2>/dev/null |
          tr '\n' ' ')
        bad "$unguarded admin account(s) without a factor: ${names}— they reach /account only"
        ;;
    esac
  else
    todo "sqlite3 is missing or $db unreadable: sqlite3 $db \"select username, role, totp_confirmed_at from users;\""
  fi
  todo "deactivation probe: POST /account/2fa/disable with password and code must answer 422, /audit must show totp_disable_failed"
  todo "timedatectl — a drifting clock produces codes the panel refuses"
fi

step "certificate transparency (wave 21)"
ct_state=$(conf_value ct_monitor)
ct_file="$root/ct.json"
if [ "$ct_state" = "false" ]; then
  skip "ct_monitor = false — no loop, no card on /certificates"
  if [ -e "$ct_file" ]; then
    note "an old $ct_file stays behind; the page shows no card, and the file must not grow"
  fi
else
  if [ ! -e "$ct_file" ]; then
    bad "$ct_file is missing — the first round runs ten minutes after paneld starts"
  else
    read -r ct_mode ct_owner ct_group < <(perm "$ct_file")
    if [ "$ct_mode" = "600" ] && [ "$ct_owner" = "root" ] && [ "$ct_group" = "root" ]; then
      ok "$ct_file is $ct_mode $ct_owner $ct_group"
    else
      bad "$ct_file is ${ct_mode:-?} ${ct_owner:-?} ${ct_group:-?} — expected 600 root root"
    fi
    age=$(age_hours "$ct_file")
    if [ -z "$age" ]; then
      bad "cannot stat $ct_file"
    elif [ "$age" -gt "$hours_ct" ]; then
      bad "the last round is ${age}h old (limit ${hours_ct}h) — no network, or the loop stopped"
    else
      ok "the last round is ${age}h old"
    fi
    if grep -q '"foreign":\["' "$ct_file" 2>/dev/null; then
      note "$ct_file names foreign hosts — /notifications should carry ct:<domain>"
    fi
  fi
  hits=$(journal_hits paneld 24 'ct round finished')
  if [ "${hits:-0}" -gt 0 ]; then
    ok "journal: 'ct round finished' seen ${hits}x in 24h"
  else
    bad "journal: no 'ct round finished' in 24h (journalctl -u paneld | grep ct)"
  fi
  todo "card on /certificates: date, entries > 0 and the issuer (Let's Encrypt: CN=R3/CN=E5)"
  todo "foreign-name probe: a second certificate for one domain, then the name must appear under 'fremde Namen'"
fi

step "backup restore probe (wave 18)"
probe="$root/backup-probe.json"
if [ ! -e "$probe" ]; then
  note "no $probe — the probe runs after the first backup (panel-backup.timer)"
else
  read -r probe_mode probe_owner probe_group < <(perm "$probe")
  if [ "$probe_mode" = "600" ] && [ "$probe_owner" = "root" ] && [ "$probe_group" = "root" ]; then
    ok "$probe is $probe_mode $probe_owner $probe_group"
  else
    bad "$probe is ${probe_mode:-?} ${probe_owner:-?} ${probe_group:-?} — expected 600 root root"
  fi
  age=$(age_hours "$probe")
  if [ -z "$age" ]; then
    bad "cannot stat $probe"
  elif [ "$age" -gt 48 ]; then
    bad "the last probe is ${age}h old — panel-backup.timer has not run since"
  else
    ok "the last probe is ${age}h old"
  fi
  if grep -q '"ok":[[:space:]]*true' "$probe"; then
    ok "the probe calls the directory restorable"
  else
    bad "the probe did not call the directory restorable — grep problems $probe"
  fi
fi

step "encrypted remote copies (wave 19)"
recipient=$(conf_value age_recipient)
if [ -z "$recipient" ]; then
  skip "no [backup] age_recipient — copies leave the host in clear text"
else
  case "$recipient" in
    age1*) ok "age_recipient is set (${recipient:0:12}…)" ;;
    *) bad "age_recipient does not look like an age public key: $recipient" ;;
  esac
  if command -v age >/dev/null; then
    ok "age is installed ($(age --version 2>/dev/null | head -n1))"
  else
    bad "age is not installed — every upload fails at the encryption step"
  fi
  hits=$(journal_hits panel-backup.service 48 '\.age')
  if [ "${hits:-0}" -gt 0 ]; then
    ok "journal: an .age name appears ${hits}x in the last 48h"
  else
    note "journal: no .age name in 48h — no run yet, or nothing was uploaded"
  fi
  todo "restore probe by hand: copy one .age file off the remote, age -d with the private key, panelctl restore-host must accept the plain file"
  todo "retention: remote_backup_keep = 2 with three uploads — the oldest .age files disappear, foreign files stay"
fi

step "traffic quota (wave 17)"
stats="$root/stats"
if [ ! -d "$stats" ]; then
  skip "no $stats yet — no day has been recorded"
else
  quotas=$(find "$stats" -maxdepth 1 -name '*.quota' -type f 2>/dev/null | wc -l | tr -d ' ')
  if [ "$quotas" -gt 0 ]; then
    ok "$quotas site(s) have a quota file in $stats"
  else
    note "no *.quota in $stats — no site has a traffic allowance"
  fi
  todo "cross the allowance of one site: /notifications must carry quota:<slug> once, and only once"
fi

step "host rebuild (wave 14)"
if [ ! -d "$backups" ]; then
  skip "no $backups — nothing to rebuild from"
else
  if find "$backups" -maxdepth 1 -name 'vor-restore-*.tgz' 2>/dev/null | grep -q .; then
    newest=$(find "$backups" -maxdepth 1 -name 'vor-restore-*.tgz' -printf '%T@ %p\n' 2>/dev/null |
      sort -n | tail -n1 | cut -d' ' -f2-)
    ok "a rebuild left its safety copy behind: ${newest##*/}"
  else
    todo "no vor-restore-*.tgz yet: panelctl restore-host --dir $backups (plan, exit 0), then --apply --yes"
  fi
fi

step "read-only JSON API v1 (wave 22)"
if [ -z "$api" ] || [ -z "$token" ]; then
  skip "no --api/--token — create one under /account/tokens (scope read) and pass it with --token"
else
  curl_args=(-sS -m 10)
  [ "$insecure" = 1 ] && curl_args+=(-k)
  body=$(mktemp) || die "mktemp failed"
  trap 'rm -f "$body"' EXIT

  # $1 path, $2 what the body should carry, $3 a pattern that proves it.
  check_api() {
    local code
    code=$(curl "${curl_args[@]}" -H "Authorization: Bearer $token" \
      -o "$body" -w '%{http_code}' "$api$1" 2>/dev/null) || code=000
    if [ "$code" = "200" ] && grep -qE "$3" "$body"; then
      ok "$1 answers 200 and carries $2"
    else
      bad "$1 answered $code: $(head -c 160 "$body" 2>/dev/null)"
    fi
  }

  check_api /api/v1/sites "the site list" '"sites":\['
  check_api /api/v1/monitoring "the recorded buckets" '"monitoring":\{.*"buckets":\['
  check_api /api/v1/certificates "the certificate list" '"certificates":\{.*"certs":\['

  # The credential rule: without a token a machine endpoint answers 401 and a
  # sentence, never the login page a script would have to parse.
  code=$(curl "${curl_args[@]}" -o "$body" -w '%{http_code}' "$api/api/v1/sites" 2>/dev/null) || code=000
  if [ "$code" = "401" ] && grep -q '"error"' "$body"; then
    ok "without a token: 401 with a JSON error"
  else
    bad "without a token: $code — expected 401 with {\"error\": …}"
  fi
  todo "a token without the read scope must answer 403 and name 'read' in the message"
fi

step "postgresql restore (wave 23)"

# The two clients the restore needs; without them the page explains itself and
# there is nothing to measure here.
for bin in psql pg_dump; do
  if command -v "$bin" >/dev/null 2>&1; then
    ok "$bin is installed"
  else
    skip "$bin is missing — the PostgreSQL restore cannot run on this host"
  fi
done

# A safety copy is the file that makes a restore reversible: `<db>-sicherung-<unix>.sql`
# in the dump directory, created `0600` by the daemon.
copies=$(find "$backups" -maxdepth 1 -name '*-sicherung-*.sql' -type f 2>/dev/null | wc -l)
if [ "$copies" -eq 0 ]; then
  todo "no PostgreSQL safety copy yet — upload a dump on /databases/postgres/detail, then rerun"
else
  ok "$copies PostgreSQL safety copy/copies in $backups"
  open_copy=$(find "$backups" -maxdepth 1 -name '*-sicherung-*.sql' -type f -perm /077 2>/dev/null | head -1)
  if [ -z "$open_copy" ]; then
    ok "every safety copy is 0600"
  else
    bad "$open_copy is readable for others — a copy of the data must not be"
  fi
fi

# The UI's own rows: a restore is only offered for a database the panel created.
if [ ! -f "$db" ]; then
  skip "$db does not exist — nothing to read"
elif ! command -v sqlite3 >/dev/null 2>&1; then
  skip "sqlite3 is missing — the panel database is not read here"
else
  owned=$(sqlite3 "$db" 'select count(*) from pg_databases' 2>/dev/null || echo '')
  if [ -n "$owned" ]; then
    ok "$owned panel-owned PostgreSQL database(s) recorded"
  else
    skip "pg_databases could not be read (needs wave 13)"
  fi
fi

todo "by hand: upload a dump, then check the 400/422 counter-tests of OFFEN.md §2 (7)"

step "file trash (wave 26)"
# A deletion moves the entry to `<www>/<slug>/.trash/<day>/<seq>`, with
# `<seq>.path` next to it holding the original path. The pair is the whole
# point: without the record nothing can be restored, so an unpaired tree is a
# finding (the next delete prunes it). `/system`'s Limits/OOM columns need a
# session and stay a hand step.
if [ ! -d "$www" ]; then
  skip "$www does not exist — nothing to read"
else
  trash_sites=0
  trash_entries=0
  trash_unpaired=0
  for site_dir in "$www"/*; do
    [ -d "$site_dir/.trash" ] || continue
    trash_sites=$((trash_sites + 1))
    for day_dir in "$site_dir/.trash"/*; do
      [ -d "$day_dir" ] || continue
      for item in "$day_dir"/*; do
        [ -d "$item" ] || continue
        trash_entries=$((trash_entries + 1))
        [ -f "$item.path" ] || trash_unpaired=$((trash_unpaired + 1))
      done
    done
  done
  if [ "$trash_sites" -eq 0 ]; then
    todo "no .trash yet — delete one file on /sites/<slug>/files, then rerun"
  else
    ok "$trash_entries trash entr(y/ies) in $trash_sites site(s)"
    if [ "$trash_unpaired" -eq 0 ]; then
      ok "every entry carries its <seq>.path record"
    else
      bad "$trash_unpaired entr(y/ies) without a record — not restorable, pruned on the next delete"
    fi
  fi
fi
todo "by hand: /system shows Limits and OOM, and unbegrenzt — acceptance-wave26.sh step 7"

step "summary"
if [ "$failures" -eq 0 ]; then
  printf '  all %d measurement(s) passed\n' "$checks"
  exit 0
fi
printf '  %d of %d measurement(s) failed\n' "$failures" "$checks" >&2
exit 1


