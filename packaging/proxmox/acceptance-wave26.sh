#!/usr/bin/env bash
# Play the Welle 26 acceptance run (file trash, process limits) over HTTP.
#
#   sudo ./packaging/proxmox/acceptance-wave26.sh --site demo \
#     --password-file /root/.panel-acceptance-pw
#
# `docs/OFFEN.md` §2 lists eight steps for Welle 26. Seven of them talk to the
# panel and are played here; the eighth is `packaging/lifecycle-test.sh
# --upgrade`, which purges the panel and cannot run from inside a session.
#
# The script logs in like a browser (CSRF cookie plus form field), creates and
# deletes files through the panel's own forms and reads the trash page back. It
# checks the host side too - the `.trash` tree, the `<seq>.path` record, the
# prune by timestamp and the audit rows - but only as root; without root the
# HTTP answers are judged alone and every host check says so.
#
# It changes state on purpose: it creates and deletes `acceptance-*` entries in
# one site and leaves the trash a few entries longer (unless the prune check
# removes one). Run it on a test machine.
#
# The password never appears on the command line (no `ps` leak) and is never
# printed: it comes from a file, mode 0600, or from --ask-password.
set -uo pipefail

web=${WEB_BASE:-http://127.0.0.1}
user=${PANEL_USER:-}
password_file=""
ask_password=0
insecure=0
site=""
www=/var/www
keep=0
wait_secs=60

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
# A 400 from the CSRF guard is not a rejection of the input under test; without
# this distinction "refused -> 4xx" would be green on a broken token too.
csrf_rejected() {
  [ -n "${body:-}" ] && [ -r "${body:-}" ] &&
    tr '\n' ' ' <"$body" | grep -q 'Formular abgelaufen'
}
bad() {
  checks=$((checks + 1))
  failures=$((failures + 1))
  local hint=""
  if csrf_rejected; then
    hint=" [CSRF: Formular abgelaufen]"
  fi
  printf '  FAIL  %s%s\n' "$*" "$hint" >&2
}
note() { printf '  warn  %s\n' "$*"; }

usage() {
  cat <<'EOF'
usage: acceptance-wave26.sh --site SLUG --password-file FILE [options]
       acceptance-wave26.sh --site SLUG --ask-password [options]

  --site SLUG           site the files are created in (required)
  --password-file FILE  file with the password of an admin account (0600)
  --ask-password        read the password from the terminal instead (no echo);
                        it is written to a file in /dev/shm and removed on exit
  --user NAME           account to log in as (env PANEL_USER)
  --web-base URL        panel front (http://127.0.0.1)
  --insecure            pass -k to curl (self-signed certificate)
  --www DIR             where the sites live (/var/www, the production profile)
  --keep                leave the `acceptance-*` entries in place for a look
  --wait SECONDS        budget for the panel to answer (60)
  -h, --help            this text
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --site) site=${2:?--site needs a slug}; shift 2 ;;
    --password-file) password_file=${2:?--password-file needs a value}; shift 2 ;;
    --ask-password) ask_password=1; shift ;;
    --user) user=${2:?--user needs a value}; shift 2 ;;
    --web-base) web=${2:?--web-base needs a value}; shift 2 ;;
    --insecure) insecure=1; shift ;;
    --www) www=${2:?--www needs a directory}; shift 2 ;;
    --keep) keep=1; shift ;;
    --wait) wait_secs=${2:?--wait needs a value}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

case "$wait_secs" in
  '' | *[!0-9]*) die "--wait needs a number of seconds, got: $wait_secs" ;;
esac
# The slug travels into a path (`/sites/<slug>/files`) and into a host path
# (`/var/www/<slug>`); anything but a slug is a typo.
[ -n "$site" ] || die "--site (the slug of a site) is required"
case "$site" in
  *[!a-z0-9-]* | -*) die "--site wants a slug (a-z, 0-9, -), got: $site" ;;
esac

# One trap for everything this script creates. `--ask-password` may die before
# the cookie jars exist, so every variable is read with a default (`set -u`).
#
# The trap below is the only caller, and the two shellchecks disagree on how to
# say that: 0.9 (the version in CI) cannot follow `trap` and calls the whole
# body unreachable (SC2317), 0.11 recognises the reference and only flags the
# function as unused (SC2329). Both are switched off here instead of one per
# version, so the file passes with the local and the CI shellcheck alike.
# shellcheck disable=SC2317,SC2329
cleanup() {
  [ -z "${jar:-}" ] || rm -f "$jar"
  [ -z "${body:-}" ] || rm -f "$body"
  [ -z "${ask_password_file:-}" ] || rm -f "$ask_password_file"
}
trap cleanup EXIT

[ -n "$password_file" ] || [ "$ask_password" = 1 ] ||
  die "--password-file (the password of an admin account) or --ask-password is required"
if [ "$ask_password" = 1 ]; then
  [ -z "$password_file" ] || die "use either --password-file or --ask-password, not both"
  [ -t 0 ] || die "--ask-password needs a terminal; run it without piping input"
  # /dev/shm is tmpfs, so the password never reaches the disk, and the trap
  # removes it even when a check dies halfway.
  password_file=$(mktemp /dev/shm/acceptance-pw.XXXXXX) || die "mktemp in /dev/shm failed"
  ask_password_file=$password_file
  printf 'password for %s (no echo): ' "${user:-the admin account}" >&2
  IFS= read -rs password || die "could not read the password"
  printf '\n' >&2
  [ -n "$password" ] || die "empty password"
  umask 077
  printf '%s' "$password" >"$password_file"
  unset password
fi
[ -r "$password_file" ] || die "cannot read $password_file"

# No trailing slash, so `$web/sites` is always one slash.
web=${web%/}
case "$web" in
  http://* | https://*) ;;
  *) die "--web-base must start with http:// or https://, got: $web" ;;
esac

jar=$(mktemp "${TMPDIR:-/tmp}/kodimans-cookies.XXXXXX")
body=$(mktemp "${TMPDIR:-/tmp}/kodimans-body.XXXXXX")

curl_opts=(-sS -b "$jar" -c "$jar" --max-time 60 -o "$body" -w '%{http_code} %{redirect_url}')
if [ "$insecure" -eq 1 ]; then
  curl_opts+=(-k)
fi

code=""
loc=""
# req METHOD PATH [--data-urlencode k=v ...]; sets $code (and $loc for a
# redirect) and leaves the answer in $body. A transport error becomes 000, so
# every check stays a plain comparison instead of a `set -e` abort.
req() {
  local method=$1 path=$2 out
  shift 2
  # Empty the body first: `curl -o` leaves the old content in place when the
  # request fails, and a check against stale HTML is worse than no check.
  : >"$body"
  out=$(curl "${curl_opts[@]}" -X "$method" "$web$path" "$@" 2>/dev/null) || out=000
  read -r code loc <<<"$out"
  [ -n "${code:-}" ] || code=000
}

# The CSRF token goes into every rendered form; that value is exactly what the
# POST handler compares.
csrf() {
  tr '\n' ' ' <"$body" |
    grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'
}
has_session() {
  awk -v name=rp_session '$6 == name { found = 1 } END { exit !found }' "$jar"
}
# The reason behind a 422 is either a plain sentence or the re-rendered page
# with `<div class="alert"><p>…</p></div>`. Print the alert first.
answer_hint() {
  local flat alert
  flat=$(tr '\n' ' ' <"$body" | sed -e 's|<style>.*</style>||')
  alert=$(printf '%s' "$flat" |
    sed -n 's|.*<div class="alert"><p>\([^<]*\)</p></div>.*|\1|p' | head -1)
  if [ -n "$alert" ]; then
    printf '%s' "$alert" | cut -c1-200
    return 0
  fi
  printf '%s' "$flat" |
    sed -e 's/<[^>]*>/ /g' -e 's/  */ /g' -e 's/^ //' | cut -c1-160
}
# Does the last answer carry a piece of text (newlines folded)?
page_has() { tr '\n' ' ' <"$body" | grep -q -- "$1"; }

step "reachable"
deadline=$((SECONDS + wait_secs))
insecure_curl=()
if [ "$insecure" -eq 1 ]; then
  insecure_curl=(-k)
fi
# /login, not /healthz: behind nginx only the panel's own port has the health
# endpoint. -L follows the usual 301 from http to https, so the effective
# address is what every later request compares against.
attempted=""
until [ "${attempted%% *}" = 200 ]; do
  attempted=$(curl -sSL ${insecure_curl[@]+"${insecure_curl[@]}"} --max-time 10 -o /dev/null \
    -w '%{http_code} %{url_effective}' "$web/login" 2>/dev/null) || attempted="000 $web/login"
  [ "${attempted%% *}" = 200 ] && break
  if [ "$SECONDS" -ge "$deadline" ]; then
    die "no 200 on $web/login within ${wait_secs}s (last answer: $attempted);
  the panel answers https - add --insecure for the self-signed certificate"
  fi
  sleep 2
done
ok "GET /login -> 200 ($web)"
effective=${attempted#* }
base=${effective%/login}
if [ -n "$base" ] && [ "$base" != "$web" ]; then
  note "the panel redirects to $base - continuing there"
  web=$base
fi

step "login as ${user:-the admin account}"
req GET /login
case "$code" in
  200) ok "GET /login -> 200" ;;
  303)
    case "$loc" in
      */setup) die "the panel has no account yet ($loc) - run /setup, then repeat" ;;
      *) die "GET /login redirects to '$loc' - is this the panel?" ;;
    esac
    ;;
  *) bad "GET /login -> $code" ;;
esac
token=$(csrf)
[ -n "$token" ] || die "no csrf token on /login - is $web the panel?"
password=$(cat "$password_file")
# A file written on a Mac ends its line with CRLF; `$(cat)` drops the trailing
# newline but keeps the CR, and the login would fail with a correct password.
case "$password" in
  *$'\r'*) die "$password_file contains a CR - write it on the VM, not with an editor that saves CRLF" ;;
esac
req POST /login --data-urlencode "csrf=$token" \
  --data-urlencode "username=${user:-admin}" --data-urlencode "password=$password"
case "$code" in
  303)
    case "$loc" in
      */login/2fa) die "the account needs a second factor; this script cannot type a TOTP code" ;;
    esac
    if has_session; then
      ok "POST /login -> 303 with rp_session"
    else
      bad "POST /login -> 303 but no session cookie"
    fi
    ;;
  401) die "login refused for ${user:-admin} - wrong password, or the name is off (panelctl account list)" ;;
  *) bad "POST /login -> $code (${loc:-no redirect}): $(answer_hint)" ;;
esac
unset password

# --- host side ----------------------------------------------------------------
# The panel's production profile puts the sites under /var/www: `<www>/<slug>`
# is the site root, `current` the active release, `.trash` the paper basket.
site_root=$www/$site
trash_root=$site_root/.trash
current=$site_root/current
host=0
if [ "$(id -u)" = 0 ] && [ -d "$site_root" ]; then
  host=1
else
  note "not root (or $site_root is missing): the trash layout, the prune and the audit rows are judged over HTTP only"
fi

req GET "/sites/$site/files"
case "$code" in
  200) ok "GET /sites/$site/files -> 200" ;;
  *) die "GET /sites/$site/files -> $code ($(answer_hint)); wrong slug, or the panel has no files page for it" ;;
esac
session_csrf=$(csrf)
[ -n "$session_csrf" ] || die "no csrf token on the files page"

# A fresh name per run, so a leftover from an aborted run cannot pass for this
# one's evidence.
stamp=$(date -u +%Y%m%d%H%M%S)
name="acceptance-$stamp.txt"
body_text="welle-26 $stamp"

# One POST against the files page; the caller reads $code and $body.
files_post() { # action [extra --data-urlencode pairs]
  local action=$1
  shift
  req POST "/sites/$site/files/$action" --data-urlencode "csrf=$session_csrf" "$@"
}

# Create a file (or directory) and give it a body, so a restore has something
# to prove. Two requests, like a browser: the form writes the entry, the editor
# writes the text.
make_file() { # name [content] [dir]
  local entry=$1 text=${2:-} dir=${3:-} rel
  files_post new --data-urlencode "path=$dir" --data-urlencode "name=$entry" \
    --data-urlencode "kind=file" >/dev/null
  if [ "$code" != 303 ] && [ "$code" != 200 ]; then
    bad "anlegen $dir$entry -> $code: $(answer_hint)"
    return 1
  fi
  if [ -n "$text" ]; then
    rel=$dir$entry
    files_post save --data-urlencode "path=$rel" --data-urlencode "text=$text" >/dev/null
    if [ "$code" != 303 ] && [ "$code" != 200 ]; then
      bad "schreiben $rel -> $code: $(answer_hint)"
      return 1
    fi
  fi
  return 0
}

make_dir() { # name [parent]
  files_post new --data-urlencode "path=${2:-}" --data-urlencode "name=$1" \
    --data-urlencode "kind=dir" >/dev/null
  if [ "$code" != 303 ] && [ "$code" != 200 ]; then
    bad "Verzeichnis ${2:-}$1 -> $code: $(answer_hint)"
    return 1
  fi
  return 0
}

# Trash one entry through the panel and report the answer in $code.
trash_it() { # rel path
  files_post delete --data-urlencode "path=$1" >/dev/null
}

# Newest `.path` record whose content is exactly that release path. Newest
# first matters: step 3 deletes the same name twice.
marker_for() { # rel path -> file
  [ "$host" = 1 ] || return 1
  find "$trash_root" -type f -name '*.path' -printf '%T@ %p\n' 2>/dev/null |
    sort -rn | cut -d' ' -f2- |
    while IFS= read -r candidate; do
      if [ "$(cat "$candidate" 2>/dev/null)" = "$1" ]; then
        printf '%s' "$candidate"
        break
      fi
    done
}

# `<day>/<seq>` from a marker file.
id_of() { # marker -> id
  local day seq
  day=$(basename "$(dirname "$1")")
  seq=$(basename "$1" .path)
  printf '%s/%s' "$day" "$seq"
}

step "1. delete one file: out of the release, into .trash, in the audit log"
make_file "$name" "$body_text" || exit 1
req GET "/sites/$site/files/download?path=$name"
if [ "$code" = 200 ] && grep -qF "$body_text" "$body"; then
  ok "the file is there before the delete (download -> 200)"
else
  bad "download before the delete -> $code, body without the marker"
fi

trash_it "$name"
case "$code" in
  303) ok "POST /files/delete -> 303" ;;
  *) bad "POST /files/delete -> $code: $(answer_hint)" ;;
esac
req GET "/sites/$site/files/download?path=$name"
# `download_file` answers a refused chunk with the rendered page and status
# 200 on purpose (it explains why), so "gone" is proven by the missing content
# - the `current` check below is the hard one.
if [ "$code" = 404 ]; then
  ok "the file is gone from the release (download -> 404)"
elif grep -qF "$body_text" "$body"; then
  bad "the deleted file is still served (download -> $code)"
else
  ok "the download refuses the deleted file: $code, $(answer_hint)"
fi

entry_id=""
if [ "$host" = 1 ]; then
  if [ ! -e "$current/$name" ]; then
    ok "not in $current any more"
  else
    bad "$current/$name still exists"
  fi
  marker=$(marker_for "$name")
  if [ -n "$marker" ] && [ -f "$marker" ] &&
    [ -d "$(dirname "$marker")/$(basename "$marker" .path)" ]; then
    ok "<seq>/ and <seq>.path are in $(dirname "$marker")"
    entry_id=$(id_of "$marker")
  else
    bad "no <seq>/<seq>.path pair for $name under $trash_root"
  fi
fi
req GET /audit
if page_has 'file_trash'; then
  ok "/audit names file_trash"
else
  bad "/audit does not mention file_trash"
fi

# One POST against the restore path; the id comes from the trash page, never
# from a hand-written form, because the daemon resolves the path itself.
restore_it() { # id
  files_post trash/restore --data-urlencode "id=$1"
}

step "2. the trash page lists it, and puts it back"
req GET "/sites/$site/files/trash"
if [ "$code" = 200 ]; then
  ok "GET /sites/$site/files/trash -> 200"
else
  bad "GET /sites/$site/files/trash -> $code"
fi
if page_has '<th>Pfad</th><th>Typ</th><th>Größe</th><th>Gelöscht</th>'; then
  ok "the table names path, type, size and day"
else
  bad "the trash table header is missing"
fi
if page_has "<code>$name</code></td><td>Datei</td>"; then
  ok "$name is listed as a file"
else
  bad "$name is not listed as a file: $(answer_hint)"
fi
page_id=$(tr '\n' ' ' <"$body" |
  grep -o 'name="id" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//')
if [ -n "$page_id" ]; then
  ok "the form carries id $page_id"
  if [ -n "$entry_id" ] && [ "$page_id" != "$entry_id" ]; then
    note "the page's id ($page_id) differs from the newest marker ($entry_id) - another entry of this run"
  fi
else
  bad "no id in the restore form"
  page_id=$entry_id
fi

restore_it "$page_id"
case "$code" in
  303)
    case "$loc" in
      *'?ok=1') ok "POST /files/trash/restore -> 303 ?ok=1" ;;
      *) bad "restore -> 303 to '$loc' (expected ?ok=1)" ;;
    esac
    ;;
  *) bad "restore -> $code: $(answer_hint)" ;;
esac
req GET "/sites/$site/files/download?path=$name"
if [ "$code" = 200 ] && grep -qF "$body_text" "$body"; then
  ok "the file is back with its old content"
else
  bad "download after the restore -> $code, body without the marker"
fi
if [ "$host" = 1 ]; then
  leftover=$(marker_for "$name")
  if [ -z "$leftover" ]; then
    ok "the marker is gone ($(dirname "$trash_root"))"
  else
    bad "the marker survived the restore: $leftover"
  fi
fi
req GET /audit
if page_has 'file_restore'; then
  ok "/audit names file_restore"
else
  bad "/audit does not mention file_restore"
fi

step "3. the same name twice: two entries, both go back one after the other"
trash_it "$name"
case "$code" in
  303) ok "first delete -> 303" ;;
  *) bad "first delete -> $code: $(answer_hint)" ;;
esac
first_id=""
if [ "$host" = 1 ]; then
  first_marker=$(marker_for "$name")
  [ -n "$first_marker" ] && first_id=$(id_of "$first_marker")
fi
make_file "$name" "$body_text-zwei" || exit 1
trash_it "$name"
case "$code" in
  303) ok "second delete -> 303" ;;
  *) bad "second delete -> $code: $(answer_hint)" ;;
esac
second_id=""
if [ "$host" = 1 ]; then
  second_marker=$(marker_for "$name")
  [ -n "$second_marker" ] && second_id=$(id_of "$second_marker")
  if [ -n "$first_id" ] && [ -n "$second_id" ] && [ "$first_id" != "$second_id" ]; then
    ok "two different <seq> for one path ($first_id, $second_id)"
  else
    bad "the two deletes did not produce two ids (${first_id:-none}, ${second_id:-none})"
  fi
fi
# Without root the ids come from the page, which lists newest first.
if [ -z "$first_id" ] || [ -z "$second_id" ]; then
  req GET "/sites/$site/files/trash"
  mapfile -t ids < <(tr '\n' ' ' <"$body" | grep -o 'name="id" value="[^"]*"' |
    sed 's/.*value="//; s/"$//')
  if [ "${#ids[@]}" -ge 2 ]; then
    ok "the page lists ${#ids[@]} entries"
    first_id=${ids[1]}
    second_id=${ids[0]}
  else
    bad "the trash page lists ${#ids[@]} entries, expected at least 2"
  fi
fi
restore_it "$first_id"
case "$code" in
  303) ok "the older entry ($first_id) goes back -> 303" ;;
  *) bad "restore $first_id -> $code: $(answer_hint)" ;;
esac
restore_it "$second_id"
if [ "$code" = 422 ] && page_has 'gibt es wieder'; then
  ok "the second entry ($second_id) is refused: the path is taken again"
else
  bad "restore $second_id -> $code (expected 422 'gibt es wieder')"
fi
req GET "/sites/$site/files/download?path=$name"
if [ "$code" = 200 ] && grep -qF "$body_text" "$body"; then
  ok "the restored content is the first version"
else
  bad "after the two restores the download -> $code, content is not the first version"
fi

step "4. an occupied path is not overwritten"
trash_it "$name"
make_file "$name" "belegt-$stamp" || exit 1
occupied_id=""
if [ "$host" = 1 ]; then
  occupied_marker=$(marker_for "$name")
  [ -n "$occupied_marker" ] && occupied_id=$(id_of "$occupied_marker")
fi
if [ -z "$occupied_id" ]; then
  req GET "/sites/$site/files/trash"
  occupied_id=$(tr '\n' ' ' <"$body" |
    grep -o 'name="id" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//')
fi
restore_it "$occupied_id"
if [ "$code" = 422 ] && page_has 'gibt es wieder'; then
  ok "restore onto an occupied path -> 422 'gibt es wieder'"
else
  bad "restore onto an occupied path -> $code (expected 422)"
fi
req GET "/sites/$site/files/download?path=$name"
if [ "$code" = 200 ] && grep -qF "belegt-$stamp" "$body"; then
  ok "the new file is untouched"
else
  bad "the new file was changed: download -> $code"
fi
trash_it "$name"

step "5. a directory: non-empty is refused, empty goes to the trash"
dir="acceptance-dir-$stamp"
make_dir "$dir" || exit 1
make_file "innen-$stamp.txt" "innen" "$dir/" || exit 1
trash_it "$dir"
if [ "$code" = 422 ] && page_has 'ist nicht leer'; then
  ok "deleting a non-empty directory -> 422 'ist nicht leer'"
else
  bad "deleting a non-empty directory -> $code (expected 422)"
fi
trash_it "$dir/innen-$stamp.txt"
case "$code" in
  303) ok "the file inside goes first -> 303" ;;
  *) bad "the file inside -> $code: $(answer_hint)" ;;
esac
trash_it "$dir"
case "$code" in
  303) ok "the now empty directory goes to the trash -> 303" ;;
  *) bad "the empty directory -> $code: $(answer_hint)" ;;
esac
req GET "/sites/$site/files/trash"
if page_has "<code>$dir</code></td><td>Verzeichnis</td>"; then
  ok "$dir is listed as a directory"
else
  bad "$dir is not listed as a directory"
fi
dir_id=$(tr '\n' ' ' <"$body" |
  grep -o 'name="id" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//')
restore_it "$dir_id"
case "$code" in
  303) ok "the directory goes back -> 303" ;;
  *) bad "restore of the directory -> $code: $(answer_hint)" ;;
esac
if [ "$host" = 1 ]; then
  if [ -d "$current/$dir" ] && [ -z "$(ls -A "$current/$dir" 2>/dev/null)" ]; then
    ok "$dir is back and empty"
  else
    bad "$dir is not back, or not empty"
  fi
fi

step "6. the 14-day retention prunes an older entry on the next delete"
if [ "$host" = 1 ]; then
  aged=$(marker_for "$name")
  if [ -n "$aged" ]; then
    day_dir=$(dirname "$aged")
    seq=$(basename "$aged" .path)
    old=$(( $(date +%s) - 15 * 86400 ))
    # The age lives in the <seq>, which is the deletion's unix timestamp; the
    # day directory is only a bucket. Renaming both keeps the pair intact.
    mv "$day_dir/$seq" "$day_dir/$old" && mv "$aged" "$day_dir/$old.path"
    if [ -d "$day_dir/$old" ] && [ -f "$day_dir/$old.path" ]; then
      ok "aged entry renamed to $old (15 days old)"
    else
      bad "renaming the aged entry failed"
    fi
    prune_name="acceptance-prune-$stamp.txt"
    make_file "$prune_name" "prune" || exit 1
    trash_it "$prune_name"
    case "$code" in
      303) ok "one more delete runs the prune -> 303" ;;
      *) bad "the delete that runs the prune -> $code: $(answer_hint)" ;;
    esac
    if [ ! -e "$day_dir/$old" ] && [ ! -e "$day_dir/$old.path" ]; then
      ok "the 15-day-old entry is gone"
    else
      bad "the aged entry $day_dir/$old survived the prune"
    fi
    fresh_marker=$(marker_for "$prune_name")
    if [ -n "$fresh_marker" ]; then
      ok "the new entry is still there"
    else
      bad "the new entry was pruned as well"
    fi
  else
    bad "no marker for $name to age"
  fi
else
  note "retention: skipped without root - the age is a host-side rename"
fi

step "7. /system shows the limits and the OOM score"
req GET /system
if [ "$code" = 200 ]; then
  ok "GET /system -> 200"
else
  bad "GET /system -> $code"
fi
if page_has '<th>Limits</th><th>OOM</th>'; then
  ok "the process table has the Limits and OOM columns"
else
  bad "the Limits/OOM columns are missing"
fi
if tr '\n' ' ' <"$body" | grep -Eq '<td>[0-9]+ / ([0-9]+|unbegrenzt)</td>'; then
  ok "at least one row carries '<nofile> / <nproc>'"
else
  bad "no row carries a '<nofile> / <nproc>' pair"
fi
if tr '\n' ' ' <"$body" | grep -Eq '</td><td>[0-9]+</td><td><code>'; then
  ok "at least one row carries an OOM score"
else
  bad "no row carries an OOM score"
fi
if page_has 'heißt kein Limit'; then
  ok "the hint explains 'unbegrenzt' and the dash"
else
  bad "the hint below the table is missing"
fi

# --- tidy up ------------------------------------------------------------------
# The trash keeps what this run deleted on purpose (that is what a paper
# basket is for). Only the entries that still sit in the release are removed,
# so a second run starts from a clean docroot.
if [ "$keep" -eq 0 ] && [ "$host" = 1 ]; then
  for leftover in "$current/$name" "$current/acceptance-prune-$stamp.txt" "$current/$dir"; do
    [ -e "$leftover" ] || continue
    rel=${leftover#"$current"/}
    trash_it "$rel"
    [ "$code" = 303 ] || note "could not remove $rel ($code)"
  done
fi

printf '\n%d checks, %d failures\n' "$checks" "$failures"
if [ "$failures" -ne 0 ]; then
  printf 'FAILED: Welle 26 acceptance has %d failing check(s)\n' "$failures" >&2
  exit 1
fi
printf 'OK: Welle 26 acceptance passed (trash, restore, retention, limits)\n'
