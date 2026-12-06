#!/usr/bin/env bash
# Play Welle 25 on a real PostgreSQL cluster: click "Anlegen" twice, compare the
# password the panel shows with the one the server accepts, and repair a role
# that someone set to NOLOGIN.
#
#   sudo ./packaging/proxmox/acceptance-postgres-idempotent.sh
#   sudo ./packaging/proxmox/acceptance-postgres-idempotent.sh \
#     --web-base https://127.0.0.1 --insecure --keep
#
# The script needs an admin session and a PostgreSQL cluster, so it runs on the
# panel host as root: it creates a temporary admin (`accept-w25`, Argon2id hash
# from PHP so the password never leaves the file), logs in like a browser
# (CSRF cookie plus form field), posts `POST /databases/postgres/create` three
# times and checks what the server did. The pair `site_w25accept`/`s_w25accept`
# and the account are removed at the end; `--keep` leaves the database for a
# second look.
#
# Before this wave the second POST answered 422 ("role already exists"); after
# it both clicks answer 303 and the password of the last click is the one that
# works. That difference is what this script asserts — everything else (the
# MariaDB path, the pages) is covered by `cargo test` and stays untouched.
set -uo pipefail

web=${WEB_BASE:-http://127.0.0.1}
insecure=0
keep=0
stem=w25accept
wait_secs=60
panel_db=${PANEL_DB:-}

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

usage() {
  cat <<'EOF'
usage: acceptance-postgres-idempotent.sh [options]

  --web-base URL   panel front (default http://127.0.0.1)
  --insecure       pass -k to curl (self-signed certificate)
  --keep           leave `site_w25accept` in place after the run
  --stem NAME      short name to create (default w25accept; becomes site_<stem>)
  --wait SECONDS   budget for one request (60)
  -h, --help       this text

Root is required: the script writes one row into the panel database, calls
`runuser -u postgres -- psql` and reads the panel database with sqlite3.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --web-base) web=${2:?--web-base needs a value}; shift 2 ;;
    --insecure) insecure=1; shift ;;
    --keep) keep=1; shift ;;
    --stem) stem=${2:?--stem needs a value}; shift 2 ;;
    --wait) wait_secs=${2:?--wait needs a value}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

case "$wait_secs" in
  '' | *[!0-9]*) die "--wait needs a number of seconds, got: $wait_secs" ;;
esac
# The stem becomes `site_<stem>` and `s_<stem>`; anything else is a typo that
# `pgsql::ids_for` would refuse and that would look like a broken panel.
case "$stem" in
  '' | *[!a-z0-9_]*) die "--stem wants a-z, 0-9 and _, got: $stem" ;;
esac

db="site_$stem"
role="s_$stem"
user="accept-w25"
password=""

[ "$(id -u)" -eq 0 ] || die "run this as root (sqlite3 on the panel database, runuser, psql)"
command -v curl >/dev/null || die "curl is required (apt install curl)"
command -v sqlite3 >/dev/null || die "sqlite3 is required (apt install sqlite3)"
command -v php >/dev/null || die "php is required for the Argon2id hash"
php -r 'exit(defined("PASSWORD_ARGON2ID") ? 0 : 1);' ||
  die "this php has no PASSWORD_ARGON2ID (apt install php8.3-cli)"
command -v runuser >/dev/null || die "runuser is required (util-linux)"

if [ -z "$panel_db" ]; then
  # `[web] db = "…"`; there is no other place for the path.
  panel_db=$(sed -n 's/^db *= *"\(.*\)"/\1/p' /etc/kodimans/panel.toml 2>/dev/null | head -1)
fi
[ -n "$panel_db" ] || panel_db=/var/lib/kodimans-panel-web/panel.db
[ -f "$panel_db" ] || die "no panel database at $panel_db (set PANEL_DB)"

web=${web%/}
case "$web" in
  http://* | https://*) ;;
  *) die "--web-base must start with http:// or https://, got: $web" ;;
esac

jar=$(mktemp "${TMPDIR:-/tmp}/kodimans-cookies.XXXXXX") || die "mktemp failed"
body=$(mktemp "${TMPDIR:-/tmp}/kodimans-body.XXXXXX") || die "mktemp failed"

# Everything this script creates, in reverse order: the account, the row, the
# database. A failed acceptance must not leave a database behind just because
# the panel answered a 500 halfway through.
cleanup() {
  [ -z "${jar:-}" ] || rm -f "$jar"
  [ -z "${body:-}" ] || rm -f "$body"
  [ -n "${panel_db:-}" ] || return 0
  sqlite3 -cmd '.timeout 5000' "$panel_db" "DELETE FROM users WHERE username = '$user';" >/dev/null 2>&1 || true
  if [ "$keep" -eq 0 ]; then
    runuser -u postgres -- psql -X -q -t -A >/dev/null 2>&1 <<SQL || true
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$db' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS "$db";
DROP ROLE IF EXISTS "$role";
SQL
    sqlite3 -cmd '.timeout 5000' "$panel_db" "DELETE FROM pg_databases WHERE name = '$db';" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

sql() { sqlite3 -cmd '.timeout 5000' "$panel_db" "$1"; }
psqlq() { runuser -u postgres -- psql -X -q -t -A -v ON_ERROR_STOP=1 "$@" 2>&1; }

curl_opts=(-sS -b "$jar" -c "$jar" --max-time "$wait_secs" -o "$body" -w '%{http_code} %{redirect_url}')
[ "$insecure" -eq 1 ] && curl_opts+=(-k)

code=""
loc=""
req() {
  local method=$1 path=$2 out
  shift 2
  : >"$body"
  out=$(curl "${curl_opts[@]}" -X "$method" "$web$path" "$@" 2>/dev/null) || out=000
  read -r code loc <<<"$out"
  [ -n "${code:-}" ] || code=000
}
csrf() {
  tr '\n' ' ' <"$body" |
    grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'
}
alert() {
  local flat text
  flat=$(tr '\n' ' ' <"$body")
  text=$(printf '%s' "$flat" | grep -o '<div class="flash [^"]*"><p>[^<]*' | head -1 | sed 's/.*<p>//')
  [ -n "$text" ] || text=$(printf '%s' "$flat" | grep -o '<div class="alert"><p>[^<]*' | head -1 | sed 's/.*<p>//')
  printf '%s' "$text" | cut -c1-180
}

step "Pre-flight"
psqlq -c 'SELECT 1;' | grep -qx '1' ||
  die "no PostgreSQL cluster (runuser -u postgres -- psql failed); apt install postgresql"
ok "psql answers as the system user postgres"
# The panel does the same call as root through `runuser`: systemd withholds
# CAP_SETUID from a unit that combines `User=`, `NoNewPrivileges=` and
# `PrivateDevices=`, and `systemctl show` keeps listing the capability in the
# bounding set while the effective set does not have it. Without the check the
# first POST would answer 422 with "runuser: cannot set user id" and the cause
# would look like a bug in the panel.
paneld_pid=$(systemctl show -p MainPID --value paneld.service 2>/dev/null || true)
caps=$(awk '/^CapEff:/ {print $2}' "/proc/$paneld_pid/status" 2>/dev/null || true)
if [ -n "$caps" ]; then
  if [ $(( (16#$caps >> 7) & 1 )) -eq 0 ]; then
    die "paneld has no effective CAP_SETUID — PostgreSQL actions fail with 'runuser: cannot set user id'; add 'AmbientCapabilities=CAP_SETUID CAP_SETGID' to paneld.service and restart it"
  fi
  ok "paneld may setuid (runuser -u postgres works for the daemon too)"
else
  note "cannot read paneld's effective capabilities — skipping the CAP_SETUID check"
fi
sql "SELECT 1;" | grep -qx '1' || die "cannot read $panel_db"
ok "panel database readable ($panel_db)"

step "A temporary admin for the clicks"
# Existing rows stay untouched: this account lives for one run and is removed by
# the trap. `printf | php` keeps the password out of `argv` and `ps`.
password=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)
[ -n "$password" ] || die "could not read /dev/urandom"
hash=$(printf '%s' "$password" | php -r 'echo password_hash(stream_get_contents(STDIN), PASSWORD_ARGON2ID);')
[ -n "$hash" ] || die "php returned no hash"
now=$(date +%s)
sql "INSERT INTO users (username, password_hash, role, created_at, updated_at) \
VALUES ('$user', '$hash', 'admin', $now, $now);" >/dev/null ||
  die "could not insert $user into $panel_db"
sql "SELECT role FROM users WHERE username = '$user';" | grep -qx admin ||
  die "the temporary account did not land as admin"
ok "account $user created (role admin)"

step "Log in like a browser"
has_session() { awk -v name=rp_session '$6 == name { found = 1 } END { exit !found }' "$jar"; }
req GET /login
case "$code" in
  200) ok "GET /login -> 200" ;;
  301 | 302 | 308) die "GET /login redirects to '$loc' — try --web-base $loc" ;;
  *) die "GET /login answered $code" ;;
esac
token=$(csrf)
[ -n "$token" ] || die "no CSRF field on /login — is $web the panel?"
req POST /login \
  --data-urlencode "csrf=$token" \
  --data-urlencode "username=$user" \
  --data-urlencode "password=$password"
case "$code" in
  303)
    case "$loc" in
      */login/2fa) die "the account needs a second factor; this script cannot type a TOTP code" ;;
    esac
    if has_session; then ok "POST /login -> 303 with rp_session"; else bad "303 but no session cookie"; fi
    ;;
  401) die "login refused for $user — the Argon2id hash did not match" ;;
  *) die "login answered $code (${loc:-no redirect})" ;;
esac
req GET /
if [ "$code" = 200 ] && grep -q 'Abmelden' "$body"; then
  ok "session works (GET / -> 200 with the logout control)"
else
  bad "GET / with the session cookie -> $code, logout control missing"
fi

step "The page renders the form the acceptance posts"
req GET /databases/postgres
[ "$code" = 200 ] || die "GET /databases/postgres answered $code"
token=$(csrf)
[ -n "$token" ] || die "no CSRF field on /databases/postgres"
ok "form and token on /databases/postgres"
# Baseline: a run with --keep leaves three rows behind, and the next run must
# not count them as its own clicks.
audit_before=$(sql "SELECT count(*) FROM audit_log WHERE action = 'postgres_create' AND target = '$db';")

step "First click: create $db and the role $role"
req POST /databases/postgres/create \
  --data-urlencode "name=$stem" \
  --data-urlencode "csrf=$token"
case "$code" in
  303) ok "first POST answered 303 -> ${loc:-?}" ;;
  *) bad "first POST answered $code (${loc:-no redirect}) $(alert)" ;;
esac
case "$loc" in
  *"/databases/postgres?ok=created"*) ok "redirect names ?ok=created" ;;
  *) bad "redirect is ${loc:-none}, expected ?ok=created" ;;
esac
if [ "$(psqlq -c "SELECT count(*) FROM pg_database WHERE datname = '$db';")" = 1 ]; then
  ok "pg_database lists $db exactly once"
else
  bad "pg_database does not list $db exactly once"
fi
if grep -qx t <<<"$(psqlq -c "SELECT rolcanlogin FROM pg_roles WHERE rolname = '$role';")"; then
  ok "role $role exists with LOGIN"
else
  bad "role $role is missing or cannot log in"
fi
first_password=$(sql "SELECT password FROM pg_databases WHERE name = '$db';")
if [ -n "$first_password" ] &&
  runuser -u postgres -- env PGPASSWORD="$first_password" psql -X -q -t -A \
    -h 127.0.0.1 -U "$role" -d "$db" -c 'SELECT 1;' 2>/dev/null | grep -qx 1; then
  ok "the password on the page works against the server"
else
  bad "the password from $panel_db does not authenticate $role"
fi

step "Second click: the same name is a repair, not a 422"
req POST /databases/postgres/create \
  --data-urlencode "name=$stem" \
  --data-urlencode "csrf=$token"
case "$code" in
  303) ok "second POST answered 303 (422 before Welle 25)" ;;
  *) bad "second POST answered $code, expected 303: $(alert)" ;;
esac
if [ "$(psqlq -c "SELECT count(*) FROM pg_database WHERE datname = '$db';")" = 1 ]; then
  ok "still exactly one $db on the cluster"
else
  bad "$db exists more than once"
fi
second_password=$(sql "SELECT password FROM pg_databases WHERE name = '$db';")
if [ "$second_password" != "$first_password" ]; then
  ok "the panel stored a new password for the repair"
else
  bad "the password did not change on the second click"
fi
if [ -n "$second_password" ] && runuser -u postgres -- env PGPASSWORD="$second_password" psql \
  -X -q -t -A -h 127.0.0.1 -U "$role" -d "$db" -c 'SELECT 1;' 2>/dev/null | grep -qx 1; then
  ok "the new password works"
else
  bad "the new password does not authenticate $role"
fi

step "Half a pair: a role someone set to NOLOGIN"
psqlq -c "ALTER ROLE \"$role\" WITH NOLOGIN;" >/dev/null ||
  die "could not set NOLOGIN on $role"
if grep -qx f <<<"$(psqlq -c "SELECT rolcanlogin FROM pg_roles WHERE rolname = '$role';")"; then
  ok "role is NOLOGIN (the half state)"
else
  bad "role did not accept NOLOGIN"
fi
req POST /databases/postgres/create \
  --data-urlencode "name=$stem" \
  --data-urlencode "csrf=$token"
case "$code" in
  303) ok "the repair click answered 303" ;;
  *) bad "the repair click answered $code: $(alert)" ;;
esac
if grep -qx t <<<"$(psqlq -c "SELECT rolcanlogin FROM pg_roles WHERE rolname = '$role';")"; then
  ok "role can log in again"
else
  bad "role is still NOLOGIN"
fi
third_password=$(sql "SELECT password FROM pg_databases WHERE name = '$db';")
if [ -n "$third_password" ] && runuser -u postgres -- env PGPASSWORD="$third_password" psql \
  -X -q -t -A -h 127.0.0.1 -U "$role" -d "$db" -c 'SELECT 1;' 2>/dev/null | grep -qx 1; then
  ok "the password of the repair click works"
else
  bad "the password of the repair click does not authenticate $role"
fi

step "MariaDB is not touched"
if mysql -N -e 'SELECT 1;' >/dev/null 2>&1; then
  if mysql -N -e 'SHOW DATABASES;' 2>/dev/null | grep -qx "$db"; then
    bad "MariaDB knows $db — the PostgreSQL path wrote into the wrong engine"
  else
    ok "no $db in MariaDB"
  fi
else
  note "the MariaDB client cannot log in here; the MariaDB side was not checked"
fi

step "The audit log names the clicks"
audit_after=$(sql "SELECT count(*) FROM audit_log WHERE action = 'postgres_create' AND target = '$db';")
clicks=$((audit_after - audit_before))
if [ "$clicks" = 3 ]; then
  ok "audit_log grew by 3 postgres_create rows (one per click)"
else
  bad "audit_log grew by $clicks rows for $db, expected 3"
fi

step "Result"
if [ "$failures" -eq 0 ]; then
  printf '  %d checks, no failure\n' "$checks"
else
  printf '  %d checks, %d failure(s)\n' "$checks" "$failures" >&2
fi
[ "$keep" -eq 1 ] && note "--keep: $db stays in place"
[ "$failures" -eq 0 ]
