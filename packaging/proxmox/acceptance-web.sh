#!/usr/bin/env bash
# Play the acceptance paths that need a logged-in browser - over HTTP.
#
#   sudo ./packaging/proxmox/acceptance-web.sh \
#     --password-file /root/.panel-acceptance-pw --user Kodiman
#   sudo ./packaging/proxmox/acceptance-web.sh --web-base https://127.0.0.1 \
#     --insecure --password-file ... --firewall
#
# The VM acceptance in docs/WORKLOG.md left three paths to hand-clicking
# because they need an admin session: registry login/logout, saving the daemon
# settings with and without a change, and a firewall rule without a port. This
# script plays them with curl: it logs in like a browser (CSRF cookie plus form
# field), posts the same forms, and asserts what the panel promises — no
# password in the answer, no restart when nothing changed, a portless rule only
# with a source.
#
# The password never appears on the command line (no `ps` leak) and is never
# printed: it comes from a file, mode 0600, like /root/.panel-test-pw.
#
# Without --firewall the script only reads and posts forms that the panel
# anyway refuses (empty source, broken size) — nothing on the host changes.
# With --firewall it creates one rule for 203.0.113.7 (TEST-NET-3, not routed)
# and deletes it again; `--keep-rule` leaves it for a second look.
set -uo pipefail

web=${WEB_BASE:-http://127.0.0.1}
user=${PANEL_USER:-}
password_file=""
ask_password=0
insecure=0
firewall=0
keep_rule=0
added_rule=0
site=""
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
# this distinction "invalid size -> 4xx" would be green on a broken token too.
csrf_rejected() {
  [ -n "${body:-}" ] && [ -r "${body:-}" ] &&
    tr '\n' ' ' <"$body" | grep -q 'Formular abgelaufen'
}
bad() {
  checks=$((checks + 1))
  failures=$((failures + 1))
  # Without this hint a broken token looks like five different panel problems.
  local hint=""
  if csrf_rejected; then
    hint=" [CSRF: Formular abgelaufen]"
  fi
  printf '  FAIL  %s%s\n' "$*" "$hint" >&2
}
note() { printf '  warn  %s\n' "$*"; }

usage() {
  cat <<'EOF'
usage: acceptance-web.sh --password-file FILE [options]
       acceptance-web.sh --ask-password [options]

  --password-file FILE  file with the password of an admin account (0600)
  --ask-password        read the password from the terminal instead (no echo);
                        it is written to a file in /dev/shm and removed on exit
  --user NAME           account to log in as (env PANEL_USER)
  --web-base URL        panel front (http://127.0.0.1)
  --insecure            pass -k to curl (self-signed certificate)
  --firewall            also create and delete a portless ufw rule
  --keep-rule           leave that rule in place for a second look
  --site SLUG           also play Welle 10 (47-51) against that site:
                        history, website protection, SSH, WordPress, files
  --wait SECONDS        budget for the panel to answer (60)
  -h, --help            this text

Welle 10 (--site) changes state: it switches the protection rules on and off
again, saves the SSH settings that are already in place, changes MaxAuthTries
and puts it back, uploads one file and deletes it again. Run it on a test
machine. The host checks (file modes, nginx -t, an HTTP probe through nginx,
panelctl render) run only as root; without root only the HTTP paths are judged.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --password-file) password_file=${2:?--password-file needs a value}; shift 2 ;;
    --ask-password) ask_password=1; shift ;;
    --user) user=${2:?--user needs a value}; shift 2 ;;
    --web-base) web=${2:?--web-base needs a value}; shift 2 ;;
    --insecure) insecure=1; shift ;;
    --firewall) firewall=1; shift ;;
    --keep-rule) keep_rule=1; shift ;;
    --site) site=${2:?--site needs a slug}; shift 2 ;;
    --wait) wait_secs=${2:?--wait needs a value}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

case "$wait_secs" in
  '' | *[!0-9]*) die "--wait needs a number of seconds, got: $wait_secs" ;;
esac
# The slug travels into a path (`/sites/<slug>/...`) and into a file name
# (`/etc/nginx/sites-enabled/<slug>.conf`); anything but a slug is a typo.
if [ -n "$site" ]; then
  case "$site" in
    *[!a-z0-9-]* | -* ) die "--site wants a slug (a-z, 0-9, -), got: $site" ;;
  esac
fi
# One trap for everything this script creates. `--ask-password` may die before
# the cookie jars exist, so every variable is read with a default (`set -u`).
cleanup() {
  [ -z "${jar:-}" ] || rm -f "$jar"
  [ -z "${body:-}" ] || rm -f "$body"
  [ -z "${ask_password_file:-}" ] || rm -f "$ask_password_file"
  [ -z "${upload_tmp:-}" ] || rm -f "$upload_tmp"
  # An abort after the rule was added must not leave a block behind. 203.0.113.7
  # is TEST-NET-3: whatever this deletes was written by this script.
  if [ "${added_rule:-0}" -eq 1 ] && [ "${keep_rule:-0}" -eq 0 ]; then
    ufw --force delete deny from 203.0.113.7 >/dev/null 2>&1 || true
    printf '  warn  removed the 203.0.113.7 rule that was still in place\n' >&2
  fi
}
trap cleanup EXIT

[ -n "$password_file" ] || [ "$ask_password" = 1 ] ||
  die "--password-file (the password of an admin account) or --ask-password is required"
if [ "$ask_password" = 1 ]; then
  [ -z "$password_file" ] || die "use either --password-file or --ask-password, not both"
  # `read -s` without echo only exists in bash - /bin/sh is dash here and
  # answers `Illegal option -s`. This script has a bash shebang, so it works.
  [ -t 0 ] || die "--ask-password needs a terminal; run it without piping input"
  # /dev/shm is tmpfs, so the password never reaches the disk, and the trap
  # removes it even when a check dies halfway.
  password_file=$(mktemp /dev/shm/acceptance-pw.XXXXXX) || die "mktemp in /dev/shm failed"
  # `cleanup` (set up further down) removes it; this variable is what it looks at.
  ask_password_file=$password_file
  printf 'password for %s (no echo): ' "${user:-the admin account}" >&2
  IFS= read -rs password || die "could not read the password"
  printf '\n' >&2
  [ -n "$password" ] || die "empty password"
  printf '%s' "$password" >"$password_file"
  unset password
fi
[ -f "$password_file" ] || die "no such file: $password_file"
# A world-readable password file is a finding of its own; refuse instead of
# pretending the test is harmless. 600 and 400 are fine (the last two digits are
# the group/other rights), everything else gets a word.
mode=$(stat -c '%a' "$password_file" 2>/dev/null || stat -f '%Lp' "$password_file")
case "$mode" in
  *00) ;;
  *) note "$password_file is $mode; 600 keeps it private" ;;
esac
[ -s "$password_file" ] || die "$password_file is empty"
command -v curl >/dev/null || die "curl is required (apt install curl)"
[ -n "$user" ] || die "--user is required (or set PANEL_USER); admins see the forms"

# One typo in the URL and every check reports the same 404. Take the scheme and
# no trailing slash, so `$web/login` is always one slash.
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
# Where a string appears on the page, so a failure names the place instead of
# leaving the next reader to guess.
where() {
  tr '\n' ' ' <"$body" | grep -o ".\{0,50\}$1.\{0,30\}" | head -1
}

# The CSRF token goes into every rendered form; that value is exactly what the
# POST handler compares. The cookie jar is the wrong source: after the redirect
# from http to https it holds an http and an https variant of `rp_csrf`, and the
# older one still carries the guest token from before the login.
csrf() {
  tr '\n' ' ' <"$body" |
    grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'
}
has_session() {
  awk -v name=rp_session '$6 == name { found = 1 } END { exit !found }' "$jar"
}
# Visible text of the last answer. A 422 without a reason is a riddle; the page
# usually says what it refused, and that sentence belongs in the log.
# The reason behind a 422 is either a plain sentence (form extraction) or the
# re-rendered page with `<div class="alert"><p>…</p></div>`. Print the alert
# first: the page text alone starts with the title and the stylesheet, which
# says nothing about the failure ("Kodimans Server Panel — SSH /* Dark-Theme …").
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
# Text of the rendered form field / select / textarea, for the unchanged-save
# below. Values are HTML-escaped on the way out; a value with `&`, `<` or `>`
# would come back double-escaped, so those are skipped instead of guessed.
text_value() {
  sed -n 's/.*name="'"$1"'" value="\([^"]*\)".*/\1/p' "$body" | head -1
}
# The rendered <select> is a single line:
#   <select name="log_driver"><option value="">nicht gesetzt</option>
#   <option value="json-file" selected>json-file …</option></select>
# An empty value is a state of its own ("nicht gesetzt"), so "the field is not
# on the page" and "the field is empty" must not look the same: the exit status
# says whether the field exists, the output is the chosen value (maybe empty).
select_value() {
  tr '\n' ' ' <"$body" |
    awk -v tag="<select name=\"$1\">" '
      {
        at = index($0, tag)
        if (at == 0) { exit 1 }
        rest = substr($0, at + length(tag))
        stop = index(rest, "</select>")
        if (stop > 0) { rest = substr(rest, 1, stop - 1) }
        chosen = index(rest, " selected")
        if (chosen == 0) { print ""; exit 0 }
        head = substr(rest, 1, chosen + 8)
        value = ""
        while (match(head, /value="[^"]*"/)) {
          value = substr(head, RSTART + 7, RLENGTH - 8)
          head = substr(head, RSTART + RLENGTH)
        }
        print value
      }'
}
# A field the page does not show at all - a different thing than an empty one.
has_field() {
  tr '\n' ' ' <"$body" | grep -q "name=\"$1\""
}
area_value() {
  # The rendered <textarea> spans two lines (`name=` on the first, the value on
  # the second), so newlines are folded first. A value that had line breaks of
  # its own comes back with spaces, which is why the caller skips the
  # unchanged-save when the result contains one.
  tr '\n' ' ' <"$body" |
    sed -n 's/.*<textarea name="'"$1"'"[^>]*>\([^<]*\)<\/textarea>.*/\1/p' | head -1
}
simple_value() {
  case "$1" in
    *'&'* | *'<'* | *'>'*) return 1 ;;
  esac
  return 0
}

# --- Welle 10 -----------------------------------------------------------------
# The site form carries 23 controls and every one of them is `#[serde(default)]`
# on the server: a POST with only the three protection boxes would erase name,
# domain, preset and the limits. So the form is replayed from the page itself
# and only the switches under test are set on top of what the page shows.
html_decode() {
  sed 's/&lt;/</g; s/&gt;/>/g; s/&quot;/"/g; s/&#39;/'"'"'/g; s/&amp;/\&/g'
}
field_text() { text_value "$1" | html_decode; }
field_area() { area_value "$1" | html_decode; }
# A rendered checkbox looks like `name="hotlink" value="on" checked`; an
# unchecked one has no ` checked`, and only a checked one is sent.
box_on() { tr '\n' ' ' <"$body" | grep -q "name=\"$1\" value=\"on\" checked"; }
# stat -c is Linux, -f is a Mac; both print the octal mode.
mode_of() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null; }
# Seconds are too coarse for "the second save must not touch the file": two
# saves can land in the same second. GNU stat gives nanoseconds.
mtime_of() { stat -c '%y' "$1" 2>/dev/null || stat -f '%Fm' "$1" 2>/dev/null; }

form_args=()
# site_form_args on|off on|off on|off  (methods, paths, scanners)
site_form_args() {
  local f flag
  form_args=()
  add() { form_args+=(--data-urlencode "$1=$2"); }
  add csrf "$(csrf)"
  for f in name primary_domain upstream redirect_to max_body_mb timeout_secs \
           rate_rps rate_burst rate_conns; do
    add "$f" "$(field_text "$f")"
  done
  for f in aliases proxy_routes; do
    add "$f" "$(field_area "$f")"
  done
  for f in kind preset tls php; do
    add "$f" "$(select_value "$f")"
  done
  for f in websocket assets_cache redirect_permanent hotlink; do
    if box_on "$f"; then add "$f" on; fi
  done
  flag=protection_methods; [ "$1" = on ] && add "$flag" on
  flag=protection_paths; [ "$2" = on ] && add "$flag" on
  flag=protection_scanners; [ "$3" = on ] && add "$flag" on
}

# One multipart upload, because `req` only sends urlencoded fields. The name is
# the one the browser would send for the chosen file.
upload_file() { # URL CSRF LOCALFILE REMOTENAME
  local out
  : >"$body"
  out=$(curl "${curl_opts[@]}" -X POST "$web$1" \
    -F "csrf=$2" -F "dir=" -F "file=@$3;filename=$4" 2>/dev/null) || out=000
  read -r code loc <<<"$out"
  [ -n "${code:-}" ] || code=000
}

# Everything the host checks need, in one place. Without root they stay empty
# and each step says that it judged the HTTP answer only.
welle10_init() {
  host_checks=0
  if [ "$(id -u)" = 0 ]; then host_checks=1; fi
  nginx_conf=/etc/nginx/sites-enabled/$site.conf
  limits_conf=/etc/nginx/conf.d/kodimans-limits.conf
  ssh_fragment=/etc/ssh/sshd_config.d/kodimans-ssh.conf
  stats_file=""
  docroot=""
  domain=""
  if [ "$host_checks" = 1 ]; then
    # `root` in panel.toml is where the daemon keeps `stats/` and the sites.
    if [ -r /etc/kodimans/panel.toml ]; then
      panel_root=$(sed -n 's/^root[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
        /etc/kodimans/panel.toml | head -1)
      if [ -n "$panel_root" ]; then stats_file=$panel_root/stats/$site.log; fi
    fi
    if [ -f "$nginx_conf" ]; then
      # The last `root` of the vhost is the one that serves: the ACME location
      # points at the site directory, the site itself at the active release.
      docroot=$(sed -n 's/.*[[:space:]]root "\([^"]*\)";.*/\1/p' "$nginx_conf" | tail -1)
      domain=$(sed -n 's/^[[:space:]]*server_name \(.*\);.*/\1/p' "$nginx_conf" |
        head -1 | awk '{print $1}')
    fi
  fi
}

# A real request through nginx on port 80, addressed at the site's own name, so
# a rule that only exists in the file cannot pass for one that is served.
web_probe() { # [-A agent] PATH
  curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
    --resolve "$domain:80:127.0.0.1" "$@"
}

# nginx finishes a reload asynchronously: the master signals the workers and
# old ones keep serving until they are done. A single probe right after the
# POST would therefore judge the *previous* configuration - which is exactly
# how a correct rule looks broken. Poll until the expected code shows up.
web_expect() { # expected seconds [-A agent] PATH
  local want=$1 deadline=$((SECONDS + $2)) got=000
  shift 2
  while :; do
    got=$(web_probe "$@")
    [ "$got" = "$want" ] && break
    [ "$SECONDS" -ge "$deadline" ] && break
    sleep 0.3
  done
  printf '%s' "$got"
}

welle10_history() {
  step "Welle 10 / 47: Verlauf /sites/$site/stats/history"
  req GET "/sites/$site/stats/history"
  case "$code" in
    200) ok "GET /sites/$site/stats/history -> 200" ;;
    *) bad "GET /sites/$site/stats/history -> $code"; return ;;
  esac
  if [ "$host_checks" = 1 ] && [ -n "$stats_file" ] && [ -f "$stats_file" ]; then
    day=$(awk -F'\t' '$1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ { print $1; exit }' \
      "$stats_file")
    if [ -n "$day" ]; then
      if grep -q "$day" "$body"; then
        ok "the page shows $day, a day from $stats_file"
      else
        bad "the page does not show $day, which $stats_file carries"
      fi
    else
      note "$stats_file has no day row yet (the merge runs every ten minutes)"
    fi
    hmode=$(mode_of "$stats_file")
    if [ "$hmode" = 600 ]; then
      ok "$stats_file is 0600"
    else
      bad "$stats_file is $hmode, not 0600"
    fi
  else
    note "no stats file for $site (needs root, /etc/kodimans/panel.toml and a written history) - the day and mode checks were skipped"
  fi
  # The export is promised to be exactly the lines of the page and to carry
  # counters, never a client address.
  req GET "/sites/$site/stats/history?format=csv"
  case "$code" in
    200)
      if head -1 "$body" | tr -d '\r' | grep -q '^day,'; then
        ok "?format=csv -> 200 with a day column"
      else
        bad "the csv has no day header: $(head -1 "$body" | cut -c1-50)"
      fi
      if tr -d '\r' <"$body" | grep -Eq '([0-9]{1,3}\.){3}[0-9]{1,3}'; then
        bad "the csv carries an address: $(tr -d '\r' <"$body" |
          grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1)"
      else
        ok "the csv carries counters only, no client address"
      fi
      ;;
    *) bad "?format=csv -> $code" ;;
  esac
}

welle10_protection() {
  step "Welle 10 / 48: Website-Schutz /sites/$site"
  req GET "/sites/$site"
  if [ "$code" != 200 ]; then
    bad "GET /sites/$site -> $code (there is no form to replay)"
    return
  fi
  if ! has_field protection_scanners; then
    bad "the site form shows no protection switches"
    return
  fi
  ok "GET /sites/$site -> 200 with the three switches"
  site_form_args on on on
  req POST "/sites/$site" "${form_args[@]}"
  case "$loc" in
    *ok=updated*) ok "the three switches were saved (ok=updated)" ;;
    *) bad "POST /sites/$site with the switches -> $code (${loc:-no redirect})" ;;
  esac

  if [ "$host_checks" = 1 ] && [ -f "$nginx_conf" ]; then
    nginx_bin=$(command -v nginx || echo /usr/sbin/nginx)
    if "$nginx_bin" -t >/dev/null 2>&1; then
      ok "nginx -t passes with the protection rules"
    else
      bad "nginx -t fails: $("$nginx_bin" -t 2>&1 | tail -1)"
    fi
    for needle in 'return 405;' 'wp-config' 'deny all;'; do
      if grep -qF "$needle" "$nginx_conf"; then
        ok "the vhost carries '$needle'"
      else
        bad "the vhost has no '$needle'"
      fi
    done
    if [ -f "$limits_conf" ] && grep -q "kodimans_scanner_$site" "$limits_conf"; then
      ok "$limits_conf carries the scanner map of $site"
    else
      bad "$limits_conf carries no scanner map for $site"
    fi
    if [ -n "$domain" ]; then
      served=$(web_expect 200 8 -A 'Mozilla/5.0' "http://$domain/")
      if [ "$served" = 200 ]; then
        ok "the site still answers 200 on / ($domain)"
      else
        bad "the site answers $served on / - the switches broke it"
      fi
      guarded=$(web_expect 403 8 "http://$domain/wp-config.php")
      if [ "$guarded" = 403 ]; then
        ok "wp-config.php -> 403"
      else
        bad "wp-config.php -> $guarded, not 403"
      fi
      scanner=$(web_expect 403 8 -A 'sqlmap/1.7' "http://$domain/")
      if [ "$scanner" = 403 ]; then
        ok "a scan tool (sqlmap) -> 403"
      else
        bad "a scan tool -> $scanner, not 403"
      fi
    else
      note "no server_name in $nginx_conf - the HTTP probes were skipped"
    fi
  else
    note "host checks need root and $nginx_conf - only the HTTP answer was judged"
  fi

  # Back to the state before: the three switches are the only difference, and
  # the form is replayed again so name, domain and limits stay as they are.
  req GET "/sites/$site"
  if [ "$code" != 200 ]; then
    bad "GET /sites/$site before switching off -> $code (the rules stay on)"
    return
  fi
  site_form_args off off off
  req POST "/sites/$site" "${form_args[@]}"
  case "$loc" in
    *ok=updated*) ok "the switches were taken off again (ok=updated)" ;;
    *) bad "POST /sites/$site without the switches -> $code (${loc:-no redirect})" ;;
  esac
  if [ "$host_checks" = 1 ] && [ -f "$nginx_conf" ]; then
    if grep -qF 'return 405;' "$nginx_conf"; then
      bad "the vhost still carries the method rule after switching it off"
    else
      ok "the method rule is gone from the vhost"
    fi
    if [ -n "$domain" ]; then
      after=$(web_expect 200 8 -A 'sqlmap/1.7' "http://$domain/")
      if [ "$after" = 403 ]; then
        bad "the scanner is still refused after switching off"
      else
        ok "the scanner is served again ($after)"
      fi
    fi
  fi
}

welle10_ssh() {
  step "Welle 10 / 49: SSH-Einstellungen /security/ssh"
  req GET /security/ssh
  if [ "$code" != 200 ]; then
    bad "GET /security/ssh -> $code"
    return
  fi
  if ! has_field max_auth_tries; then
    bad "the page has no SSH form (a read-only role?)"
    return
  fi
  ok "GET /security/ssh -> 200 with the form"
  port=$(field_text port)
  tries=$(field_text max_auth_tries)
  if [ -z "$port" ] || [ -z "$tries" ]; then
    die "the SSH form shows no port/max_auth_tries - the page changed"
  fi
  # The password box is carried over, never set: posting without it would turn
  # PasswordAuthentication off and lock the account out.
  ssh_sent=""
  pw_arg=()
  if box_on password_auth; then pw_arg=(--data-urlencode password_auth=on); fi
  root_arg=()
  if box_on root_login; then root_arg=(--data-urlencode root_login=on); fi

  ssh_save() { # port tries
    ssh_sent="port=$1 tries=$2"
    token=$(csrf)
    if [ -z "$token" ]; then
      bad "no csrf token on /security/ssh - a POST without it is refused"
      return
    fi
    req POST /security/ssh --data-urlencode "csrf=$token" \
      --data-urlencode "port=$1" --data-urlencode "max_auth_tries=$2" \
      ${pw_arg[@]+"${pw_arg[@]}"} ${root_arg[@]+"${root_arg[@]}"}
  }
  # A 422 is either the form extractor (a missing field) or the page telling
  # why it refused. Both sentences are in the answer, so print them.
  ssh_fail() { # what -> code
    local hint
    hint=$(answer_hint)
    bad "$1 -> $2 (${loc:-no redirect}; sent $ssh_sent)${hint:+; answer: $hint}"
  }

  ssh_save "$port" "$tries"
  case "$loc" in
    *ok=saved*) ok "saving the values that are already in place -> ok=saved" ;;
    *) ssh_fail "saving the current SSH settings" "$code" ;;
  esac

  if [ "$host_checks" = 1 ]; then
    if [ -f "$ssh_fragment" ]; then
      ok "$ssh_fragment was written"
    else
      bad "$ssh_fragment does not exist"
    fi
    first=$(mtime_of "$ssh_fragment")
    # The same values a second time must not rewrite the file - that is what
    # "prüft und lädt nicht erneut" promises.
    req GET /security/ssh
    ssh_save "$port" "$tries"
    second=$(mtime_of "$ssh_fragment")
    if [ -z "$first" ]; then
      bad "no mtime for $ssh_fragment - the first save did not write it"
    elif [ "$first" = "$second" ]; then
      ok "a second save with the same values leaves the file alone"
    else
      bad "the second save rewrote $ssh_fragment ($first -> $second)"
    fi
    # Port 80 belongs to nginx: refused before the file is touched.
    req GET /security/ssh
    ssh_save 80 "$tries"
    if [ "$code" = 422 ]; then
      ok "port 80 -> 422"
    else
      bad "port 80 -> $code, not 422"
    fi
    third=$(mtime_of "$ssh_fragment")
    if [ -n "$second" ] && [ "$third" = "$second" ]; then
      ok "the refused port left the file untouched"
    else
      bad "the refused port rewrote $ssh_fragment"
    fi
    # One real change and back: MaxAuthTries, which cannot lock anyone out.
    new_tries=4
    if [ "$tries" = 4 ]; then new_tries=5; fi
    req GET /security/ssh
    ssh_save "$port" "$new_tries"
    case "$loc" in
      *ok=saved*) ok "MaxAuthTries $tries -> $new_tries -> ok=saved" ;;
      *) ssh_fail "changing MaxAuthTries" "$code" ;;
    esac
    if grep -q "MaxAuthTries $new_tries" "$ssh_fragment" 2>/dev/null; then
      ok "the fragment carries 'MaxAuthTries $new_tries'"
    else
      bad "the fragment does not carry 'MaxAuthTries $new_tries'"
    fi
    sshd_bin=$(command -v sshd || echo /usr/sbin/sshd)
    live=$("$sshd_bin" -T 2>/dev/null | awk '/^maxauthtries /{print $2}')
    if [ "$live" = "$new_tries" ]; then
      ok "sshd -T reports maxauthtries $new_tries (the reload happened)"
    else
      bad "sshd -T reports maxauthtries '${live:-none}', expected $new_tries"
    fi
    req GET /security/ssh
    ssh_save "$port" "$tries"
    case "$loc" in
      *ok=saved*) ok "MaxAuthTries back to $tries" ;;
      *) ssh_fail "restoring MaxAuthTries" "$code" ;;
    esac
    live=$("$sshd_bin" -T 2>/dev/null | awk '/^maxauthtries /{print $2}')
    if [ "$live" = "$tries" ]; then
      ok "sshd -T is back at $tries"
    else
      bad "sshd -T is at '${live:-none}', expected $tries"
    fi
  else
    note "host checks need root - the fragment and sshd -T were not judged"
  fi
}

welle10_wordpress() {
  step "Welle 10 / 50: WordPress /sites/$site/wordpress"
  req GET "/sites/$site/wordpress"
  if [ "$code" != 200 ]; then
    bad "GET /sites/$site/wordpress -> $code"
  else
    ok "GET /sites/$site/wordpress -> 200"
    if grep -q 'Keine Installation gefunden' "$body"; then
      ok "the page says there is no installation (a hint, not an error)"
    elif grep -qi 'härtung' "$body"; then
      ok "the page names the hardening rules of the preset"
    else
      bad "the page neither reports 'keine Installation' nor the hardening"
    fi
  fi
  # The renderer is the truth for the preset, and `panelctl render` writes
  # nothing: it shows what a WordPress preset would put into the vhost on this
  # very machine.
  if [ "$host_checks" = 1 ] && command -v panelctl >/dev/null; then
    wp_vhost=$(panelctl render --name welle10-probe --domain welle10-probe.example.com \
      --preset wordpress --php 8.3 2>&1)
    if [ -z "$wp_vhost" ]; then
      bad "panelctl render printed nothing for the wordpress preset"
    else
      for needle in 'xmlrpc.php' 'wp-config' 'readme.html' 'license.txt' '_login'; do
        if printf '%s' "$wp_vhost" | grep -qF "$needle"; then
          ok "the wordpress preset renders '$needle'"
        else
          bad "the wordpress preset does not render '$needle'"
        fi
      done
      if printf '%s' "$wp_vhost" | grep -q 'uploads'; then
        ok "the wordpress preset guards wp-content/uploads"
      else
        bad "the wordpress preset does not guard uploads"
      fi
    fi
    plain_vhost=$(panelctl render --name welle10-plain --domain welle10-plain.example.com 2>&1)
    if printf '%s' "$plain_vhost" | grep -q 'xmlrpc'; then
      bad "a site without the preset renders the wordpress rules too"
    else
      ok "a site without the preset renders none of them"
    fi
  else
    note "host checks need root and panelctl - the rendered vhost was not judged"
  fi
}

welle10_files() {
  step "Welle 10 / 51: Dateien /sites/$site/files"
  req GET "/sites/$site/files"
  if [ "$code" != 200 ]; then
    bad "GET /sites/$site/files -> $code"
    return
  fi
  if ! has_field file; then
    bad "the file page shows no upload field"
    return
  fi
  ok "GET /sites/$site/files -> 200 with the upload field"
  name=acceptance-welle10.txt
  upload_tmp=$(mktemp "${TMPDIR:-/tmp}/welle10-upload.XXXXXX") || die "mktemp failed"
  printf 'welle10 acceptance\n' >"$upload_tmp"

  upload_file "/sites/$site/files/upload" "$(csrf)" "$upload_tmp" "$name"
  case "$code" in
    303) ok "upload of $name -> 303" ;;
    *) bad "upload of $name -> $code" ;;
  esac

  target=""
  if [ "$host_checks" = 1 ] && [ -n "$docroot" ]; then
    target=$docroot/$name
    if [ -f "$target" ]; then
      ok "$name landed in $docroot"
      umode=$(mode_of "$target")
      if [ "$umode" = 644 ]; then
        ok "$name is 0644"
      else
        bad "$name is $umode, not 0644"
      fi
      if grep -q 'welle10 acceptance' "$target"; then
        ok "the content arrived unchanged"
      else
        bad "the content did not arrive"
      fi
    else
      bad "$name is not in $docroot"
    fi
  fi

  # An existing name is never overwritten.
  printf 'second write\n' >"$upload_tmp"
  req GET "/sites/$site/files"
  upload_file "/sites/$site/files/upload" "$(csrf)" "$upload_tmp" "$name"
  if [ -n "$target" ] && [ -f "$target" ]; then
    if grep -q 'welle10 acceptance' "$target"; then
      ok "a second upload of the same name did not overwrite it ($code)"
    else
      bad "the second upload overwrote $name"
    fi
  else
    case "$code" in
      303) bad "a second upload of the same name reported success" ;;
      *) ok "a second upload of the same name is refused ($code)" ;;
    esac
  fi

  # 4755 is a privilege escalation, not a repair: refused before the daemon.
  mode_post() { # mode
    req GET "/sites/$site/files"
    req POST "/sites/$site/files/mode" --data-urlencode "csrf=$(csrf)" \
      --data-urlencode "dir=" --data-urlencode "name=$name" --data-urlencode "mode=$1"
  }
  mode_post 4755
  if [ "$code" = 422 ]; then
    ok "mode 4755 -> 422"
  else
    bad "mode 4755 -> $code, not 422"
  fi
  mode_post 640
  case "$code" in
    303) ok "mode 640 -> 303" ;;
    *) bad "mode 640 -> $code" ;;
  esac
  if [ -n "$target" ] && [ -f "$target" ]; then
    umode=$(mode_of "$target")
    if [ "$umode" = 640 ]; then
      ok "$name is 640 on disk"
    else
      bad "$name is $umode on disk, not 640"
    fi
  fi
  mode_post 644
  case "$code" in
    303) ok "mode 644 -> 303" ;;
    *) bad "mode 644 -> $code" ;;
  esac
  if [ -n "$target" ] && [ -f "$target" ]; then
    umode=$(mode_of "$target")
    if [ "$umode" = 644 ]; then
      ok "$name is 0644 again"
    else
      bad "$name is $umode, not 0644"
    fi
  fi

  # Nothing stays behind.
  req GET "/sites/$site/files"
  req POST "/sites/$site/files/delete" --data-urlencode "csrf=$(csrf)" \
    --data-urlencode "path=$name"
  case "$code" in
    303) ok "delete of $name -> 303" ;;
    *) bad "delete of $name -> $code" ;;
  esac
  if [ -n "$target" ]; then
    if [ -e "$target" ]; then
      bad "$name is still on disk"
    else
      ok "$name is gone from disk"
    fi
  fi
  rm -f "$upload_tmp"
  upload_tmp=""
}


printf 'kodimans-panel web acceptance, %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
printf '  panel %s, account %s, firewall %s\n' "$web" "$user" \
  "$([ "$firewall" -eq 1 ] && echo yes || echo 'no (read-only)')"

step "reachable"
deadline=$((SECONDS + wait_secs))
insecure_curl=()
if [ "$insecure" -eq 1 ]; then
  insecure_curl=(-k)
fi
# /login, not /healthz: behind nginx only the panel's own port has the health
# endpoint, /login is part of every deployment. -L follows the usual 301 from
# http to https; the last effective URL is reported when nothing answers, so a
# forgotten --insecure or a wrong scheme is one sentence instead of a minute of
# silence. `${arr[@]+...}` keeps an empty array legal under `set -u` on bash 3.
attempted=""
until [ "${attempted%% *}" = 200 ]; do
  attempted=$(curl -sSL ${insecure_curl[@]+"${insecure_curl[@]}"} --max-time 10 -o /dev/null \
    -w '%{http_code} %{url_effective}' "$web/login" 2>/dev/null) || attempted="000 $web/login"
  [ "${attempted%% *}" = 200 ] && break
  if [ "$SECONDS" -ge "$deadline" ]; then
    die "no 200 on $web/login within ${wait_secs}s (last answer: $attempted);
  the panel answers https - add --insecure for the self-signed certificate
  (or pass --web-base https://127.0.0.1 directly)"
  fi
  sleep 2
done
ok "GET /login -> 200 ($web)"
# nginx answers http with a 301 to https. Following it once and keeping the
# effective address means every later request compares against the address that
# really serves the panel, instead of checking 301s all over the place.
effective=${attempted#* }
base=${effective%/login}
if [ -n "$base" ] && [ "$base" != "$web" ]; then
  note "the panel redirects to $base - continuing there"
  web=$base
fi

step "login as $user"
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
[ -n "$token" ] || die "no rp_csrf cookie after GET /login - is $web the panel?"
password=$(cat "$password_file")
# A file written on a Mac ends its line with CRLF; `$(cat)` drops the trailing
# newline but keeps the CR, and the login would fail with a correct password.
case "$password" in
  *$'\r'*) die "$password_file contains a CR - write it on the VM, not with an editor that saves CRLF" ;;
esac
req POST /login --data-urlencode "csrf=$token" \
  --data-urlencode "username=$user" --data-urlencode "password=$password"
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
  401) die "login refused for $user - wrong password in $password_file, or the name is off (panelctl account list)" ;;
  *) bad "POST /login -> $code (${loc:-no redirect})" ;;
esac
req GET /
if [ "$code" = 200 ] && grep -q 'Abmelden' "$body"; then
  ok "session works (GET / -> 200 with the logout control)"
else
  bad "GET / with the session cookie -> $code, logout control missing"
fi

step "registry login and logout (/docker/registries)"
req GET /docker/registries
if [ "$code" = 200 ]; then
  ok "GET /docker/registries -> 200"
else
  bad "GET /docker/registries -> $code"
fi
token=$(csrf)
# `registry.invalid` is reserved for exactly this (RFC 2606): docker resolves
# nothing and answers at once, so the path runs without a real registry and
# without valid credentials. The password is a marker, not a secret - a leak
# becomes visible.
marker="panel-acceptance-$(date -u +%s)"
req POST /docker/registries/login --data-urlencode "csrf=$token" \
  --data-urlencode "server=registry.invalid" --data-urlencode "username=probe" \
  --data-urlencode "password=$marker"
case "$code" in
  5* | 000) bad "registry login attempt -> $code (a refusal must not be a server error)" ;;
  4*) if csrf_rejected; then
    bad "registry login attempt -> 400 (the form was rejected, not the login)"
  else
    ok "registry login attempt answered with $code (docker login refused)"
  fi ;;
  *) ok "registry login attempt answered with $code (docker login refused)" ;;
esac
if grep -qF -- "$marker" "$body"; then
  bad "the answer contains the password"
else
  ok "the password is not echoed"
fi
req GET /docker/registries
if grep -qF -- "$marker" "$body"; then
  bad "the page shows the password after a failed login"
else
  ok "the page does not show the password"
fi
token=$(csrf)
req POST /docker/registries/logout --data-urlencode "csrf=$token" \
  --data-urlencode "server=registry.invalid"
case "$code" in
  5* | 000) bad "registry logout -> $code" ;;
  4*) if csrf_rejected; then
    bad "registry logout -> 400 (the form was rejected)"
  else
    ok "registry logout for an unknown server answered with $code"
  fi ;;
  *) ok "registry logout for an unknown server answered with $code" ;;
esac


step "daemon settings (/docker/daemon)"
req GET /docker/daemon
if [ "$code" = 200 ]; then
  ok "GET /docker/daemon -> 200"
else
  bad "GET /docker/daemon -> $code"
fi
token=$(csrf)
restart_before=""
if command -v systemctl >/dev/null 2>&1 && [ "$(systemctl is-active docker 2>/dev/null)" = active ]; then
  restart_before=$(systemctl show docker.service -p ActiveEnterTimestampMonotonic --value 2>/dev/null)
else
  note "docker.service is not active here; the restart check has nothing to compare"
fi
# Saving the rendered values unchanged must not restart the daemon. The values
# come from the form itself, so this does not depend on the guest's settings.
mirrors=$(area_value registry_mirrors)
driver=$(select_value log_driver)
size=$(text_value log_max_size)
files=$(text_value log_max_file)
cgroup=$(select_value cgroup_driver)
iptables=$(select_value iptables)
ipv6=$(select_value ipv6)
missing=""
for field in registry_mirrors log_driver log_max_size log_max_file \
  cgroup_driver iptables ipv6; do
  has_field "$field" || missing="$missing $field"
done
for value in "$mirrors" "$driver" "$size" "$files" "$cgroup" "$iptables" "$ipv6"; do
  simple_value "$value" || missing="$missing (escaped value)"
done
# A folded multi-line textarea cannot be told apart from a single value with
# spaces, so the unchanged-save would send something else - skip instead.
case "$mirrors" in
  *' '*) missing="$missing registry_mirrors (multi-line)" ;;
esac
if [ -n "$missing" ]; then
  note "could not read the rendered form (missing:$missing); the daemon checks are skipped"
else
  # Both posts send the complete rendered form, so a refusal can only come from
  # the one field under test. Sending just `log_max_size` would hand the daemon
  # empty values for every other field - that is a write, not a validation test.
  # The CSRF token is per session (HMAC over the session id), so one read after
  # the GET is enough - a read after a POST would see an empty body.
  req POST /docker/daemon/save --data-urlencode "csrf=$token" \
    --data-urlencode "registry_mirrors=$mirrors" \
    --data-urlencode "log_driver=$driver" \
    --data-urlencode "log_max_size=keine-zahl" \
    --data-urlencode "log_max_file=$files" \
    --data-urlencode "cgroup_driver=$cgroup" \
    --data-urlencode "iptables=$iptables" \
    --data-urlencode "ipv6=$ipv6"
  case "$code" in
    4*) if csrf_rejected; then
      bad "an invalid log size -> 400 (the form was rejected, not the value)"
    else
      ok "an invalid log size is refused with $code (everything else unchanged)"
    fi ;;
    *) bad "an invalid log size -> $code (expected a 4xx before any change)" ;;
  esac
  req POST /docker/daemon/save --data-urlencode "csrf=$token" \
    --data-urlencode "registry_mirrors=$mirrors" \
    --data-urlencode "log_driver=$driver" \
    --data-urlencode "log_max_size=$size" \
    --data-urlencode "log_max_file=$files" \
    --data-urlencode "cgroup_driver=$cgroup" \
    --data-urlencode "iptables=$iptables" \
    --data-urlencode "ipv6=$ipv6"
  case "$loc" in
    *ok=unchanged*) ok "saving the unchanged values answers ok=unchanged (no restart)" ;;
    *ok=saved) bad "saving unchanged values reports a restart (ok=saved)" ;;
    *) bad "unchanged save -> $code (${loc:-no redirect})" ;;
  esac
fi
if [ -n "$restart_before" ]; then
  restart_after=$(systemctl show docker.service -p ActiveEnterTimestampMonotonic --value 2>/dev/null)
  if [ "$restart_before" = "$restart_after" ]; then
    ok "docker.service was not restarted"
  else
    bad "docker.service restarted ($restart_before -> $restart_after)"
  fi
else
  note "docker.service is not active here; the restart check is skipped"
fi

step "firewall rule without a port (/firewall)"
req GET /firewall
if [ "$code" = 200 ] && grep -q 'action="/firewall/add"' "$body"; then
  ok "GET /firewall -> 200 with the rule form"
else
  bad "GET /firewall -> $code without the rule form (admin? ufw available?)"
fi
token=$(csrf)
# Portless *and* sourceless would mean "block everything for everybody"; the
# panel refuses that, so this check changes nothing on the host.
req POST /firewall/add --data-urlencode "csrf=$token" \
  --data-urlencode "action=deny" --data-urlencode "port=" \
  --data-urlencode "proto=any" --data-urlencode "from="
case "$code" in
  4*)
    if grep -q 'ohne Port gilt für jede Adresse' "$body"; then
      ok "portless rule without a source is refused with the promised sentence"
    else
      bad "portless rule without a source was refused without naming the reason"
    fi
    ;;
  *) bad "portless rule without a source -> $code (expected 4xx)" ;;
esac
if [ "$firewall" -eq 1 ]; then
  req POST /firewall/add --data-urlencode "csrf=$token" \
    --data-urlencode "action=deny" --data-urlencode "port=" \
    --data-urlencode "proto=any" --data-urlencode "from=203.0.113.7"
  case "$loc" in
    *ok=added*) ok "portless rule for 203.0.113.7 was added"; added_rule=1 ;;
    *) bad "adding the portless rule -> $code (${loc:-no redirect})" ;;
  esac
  req GET /firewall
  if [ "$added_rule" -eq 0 ]; then
    note "the rule is not in place; the listing and delete checks are skipped"
  elif [ "$code" != 200 ]; then
    bad "GET /firewall after adding -> $code (the listing cannot be judged)"
  elif grep -q 'name="from" value="203\.0\.113\.7"' "$body"; then
    # The hidden `from` field belongs to the remove form of one row, so this is
    # the rule itself and not a mention in a message.
    ok "the rule is listed"
  else
    bad "the rule is not listed after adding it"
  fi
  if [ "$added_rule" -eq 1 ] && [ "$keep_rule" -eq 0 ]; then
    token=$(csrf)
    req POST /firewall/remove --data-urlencode "csrf=$token" \
      --data-urlencode "action=deny" --data-urlencode "port=" \
      --data-urlencode "proto=any" --data-urlencode "from=203.0.113.7"
    case "$loc" in
      *ok=removed*) ok "the rule was removed again"; added_rule=0 ;;
      *) bad "removing the rule -> $code (${loc:-no redirect})" ;;
    esac
    req GET /firewall
    if [ "$code" != 200 ]; then
      bad "GET /firewall after removing -> $code (the listing cannot be judged)"
    elif grep -q 'name="from" value="203\.0\.113\.7"' "$body"; then
      bad "the rule is still listed after removing it: $(where 203.0.113.7)"
    else
      ok "the rule is gone"
    fi
  elif [ "$added_rule" -eq 1 ]; then
    note "--keep-rule: 203.0.113.7 stays blocked; remove it by hand"
  fi
else
  note "no --firewall: the create/delete path was not played"
fi

if [ -n "$site" ]; then
  welle10_init
  welle10_history
  welle10_protection
  welle10_ssh
  welle10_wordpress
  welle10_files
else
  note "no --site: the Welle 10 paths (47-51) were not played"
fi

step "logout"
# The token lives in the last rendered page; the Welle 10 steps end with a
# redirect, so the page is fetched again instead of trusting the history.
req GET /
token=$(csrf)
req POST /logout --data-urlencode "csrf=$token"
case "$code" in
  5* | 000) bad "POST /logout -> $code" ;;
  4*) if csrf_rejected; then
    bad "POST /logout -> 400 (the form was rejected)"
  else
    ok "POST /logout -> $code"
  fi ;;
  *) ok "POST /logout -> $code" ;;
esac
req GET /login
if [ "$code" = 200 ]; then
  ok "GET /login -> 200 again (session ended)"
else
  bad "GET /login after logout -> $code"
fi

printf '\n%d checks, %d failed\n' "$checks" "$failures"
if [ "$failures" -ne 0 ]; then
  exit 1
fi
echo "web acceptance passed."

