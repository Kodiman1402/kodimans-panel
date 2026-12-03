#!/usr/bin/env bash
# Check the *published* APT repository the way a client sees it: over HTTP,
# against the key the site ships, with nothing taken from the local tree.
#
#   ./packaging/apt/verify-published.sh \
#     --url https://kodiman1402.github.io/kodimans-panel-apt --version 0.3.4
#
#   --deb dist/kodimans-panel_0.3.4_amd64.deb   # also compare bytes
#   --arch amd64                                # default: amd64
#   --suite stable                              # default: stable
#
# Why this exists next to selftest.sh: selftest.sh builds a repository and
# points apt at it via `file://`. It proves that the metadata and the signature
# are correct, but by construction it never sees what the webserver sends. The
# failure modes live on that side - a 404 at the root nobody notices, a stale
# InRelease from a cache, a pool file that differs from the index. 0.3.3
# shipped exactly one of those: the landing page was missing from the build and
# only ever existed in the branch.
#
# What it proves, in order - the same chain apt walks:
#   1. InRelease carries a signature by the key published next to it,
#   2. the fingerprint on the landing page is that key,
#   3. Packages and Packages.gz match the hashes in InRelease,
#   4. the index names the requested version,
#   5. the .deb in the pool matches size and SHA256 from the index,
#   6. (with --deb) the published package is the file that was built.
#
# Deliberately no apt and no sudo: it runs wherever curl, gpgv and gzip exist,
# including the workstation, so the check does not depend on a VM being at hand.
set -euo pipefail

export LC_ALL=C

url=""
version=""
arch=amd64
local_deb=""
# The suite has to be known before InRelease can be fetched - reading it out of
# that file would be circular. It only exists to find the file; what the file
# itself claims is checked below.
declared_suite=stable

usage() {
  # Everything up to `set -euo` is the header comment, so the help text follows
  # the file instead of a line range that has to be re-counted on every edit.
  sed -n '2,/^set -euo/p' "$0" | sed -e 's/^# \{0,1\}//' -e '/^set -euo/d'
}

while [ $# -gt 0 ]; do
  case $1 in
    --url)
      url=${2:?--url needs a base URL}
      shift 2
      ;;
    --version)
      version=${2:?--version needs a value}
      shift 2
      ;;
    --arch)
      arch=${2:?--arch needs a value}
      shift 2
      ;;
    --suite)
      declared_suite=${2:?--suite needs a value}
      shift 2
      ;;
    --deb)
      local_deb=${2:?--deb needs a file}
      shift 2
      ;;
    --help | -h)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1 (see --help)" >&2
      exit 1
      ;;
  esac
done

[ -n "$url" ] || {
  echo "--url is required (see --help)" >&2
  exit 1
}
[ -n "$version" ] || {
  # Naming the version is not a convenience: without it the check could pass
  # against an older index that happens to be cached upstream.
  echo "--version is required (see --help)" >&2
  exit 1
}
url=${url%/}

# macOS has no sha256sum unless coreutils is installed; both write "<hash>  f".
if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

for tool in curl gpgv gpg gzip awk; do
  command -v "$tool" >/dev/null || {
    echo "$tool is required (apt install gnupg curl gzip)" >&2
    exit 1
  }
done

# A cache can serve yesterday's index; a `no-cache` request makes the answer
# mean something, otherwise this check passes while the site is stale.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/apt-published.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

step() { printf '\n==> %s\n' "$*"; }
fail() {
  printf 'FAILED: %s\n' "$*" >&2
  exit 1
}

fetch() { # <path relative to the repository root> <output file>
  local code
  code=$(curl -sS --max-time 60 -H 'Cache-Control: no-cache' \
    -o "$2" -w '%{http_code}' "$url/$1") || fail "cannot fetch $url/$1"
  case $code in
    200) ;;
    404) fail "$url/$1 answers 404 - the file is missing from the branch" ;;
    *) fail "$url/$1 answers HTTP $code" ;;
  esac
  [ -s "$2" ] || fail "$url/$1 returned an empty body"
}

# --- signature -------------------------------------------------------------
# The public key is fetched from the same place a client gets it from, so a
# replaced key is noticed: a signature that verifies against the key the site
# serves *and* the page advertises is the only combination that means anything.
step "fetching the published key and InRelease"
fetch kodimans-panel-archive.asc "$tmp/key.asc"
grep -q 'BEGIN PGP PUBLIC KEY BLOCK' "$tmp/key.asc" ||
  fail "kodimans-panel-archive.asc is not an armored public key"
fetch "dists/$declared_suite/InRelease" "$tmp/InRelease"

# gpgv is what apt runs; it reads a binary keyring, not an armored file, so the
# key is dearmored instead of imported into a keyring of ours - an import would
# consult the key's own self-signature, which apt never does. The throw-away
# homedir keeps the check away from the operator's ~/.gnupg, which may be
# missing, locked or carry its own trust database.
step "verifying InRelease with gpgv"
export GNUPGHOME="$tmp/gnupg"
install -d -m 0700 "$GNUPGHOME"
gpg --batch --quiet --dearmor <"$tmp/key.asc" >"$tmp/key.gpg" ||
  fail "cannot dearmor the published key"
gpgv --keyring "$tmp/key.gpg" --status-fd 3 "$tmp/InRelease" 3>"$tmp/status" \
  2>"$tmp/gpgv.log" || {
  cat "$tmp/gpgv.log" >&2
  fail "InRelease is not signed by the published key"
}
signed_by=$(awk '/^\[GNUPG:\] VALIDSIG/ { print $3; exit }' "$tmp/status")
[ -n "$signed_by" ] ||
  fail "gpgv accepts InRelease but reports no valid signature"
echo "    signed by $signed_by"

suite=$(awk '/^Suite: / { print $2; exit }' "$tmp/InRelease")
component=$(awk '/^Components: / { print $2; exit }' "$tmp/InRelease")
[ -n "$suite" ] || fail "InRelease names no suite"
[ -n "$component" ] || fail "InRelease names no component"
[ "$suite" = "$declared_suite" ] ||
  fail "InRelease in dists/$declared_suite/ says Suite: $suite"
echo "    suite $suite, component $component"

# --- landing page ----------------------------------------------------------
# The page is part of the repository, not decoration: 0.3.3 answered 404 at the
# root for a while because the file only ever lived in the branch.
step "checking the landing page"
fetch "" "$tmp/index.html"
if grep -qi '<script' "$tmp/index.html"; then
  fail "the landing page carries JavaScript; this project ships none"
fi
page_fpr=$(grep -oE '[0-9A-F]{40}' "$tmp/index.html" | head -1)
[ -n "$page_fpr" ] || fail "the landing page spells out no key fingerprint"
[ "$page_fpr" = "$signed_by" ] ||
  fail "the page advertises $page_fpr but $signed_by signed InRelease"
echo "    fingerprint matches the signature"

# --- index hashes ----------------------------------------------------------
# Release paths are anchored at dists/<suite>/ , which is where apt resolves
# them. Anything else verifies here and 404s for every client - the mistake the
# selftest calls out, only this time on the served tree.
step "matching the index files against InRelease"
packages_gz="$component/binary-$arch/Packages.gz"
packages="$component/binary-$arch/Packages"
for file in "$packages" "$packages_gz"; do
  read -r want_size want_hash < <(
    awk -v want="$file" '
      /^[A-Za-z0-9-]+:/ { block = $1 }
      block == "SHA256:" && NF == 3 && $3 == want { print $2, $1; exit }
    ' "$tmp/InRelease"
  )
  [ -n "${want_hash:-}" ] || fail "InRelease lists no SHA256 for $file"
  fetch "dists/$suite/$file" "$tmp/$(basename "$file")"
  got_hash=$(sha256 "$tmp/$(basename "$file")")
  got_size=$(wc -c <"$tmp/$(basename "$file")" | tr -d ' ')
  [ "$got_hash" = "$want_hash" ] ||
    fail "$file: SHA256 $got_hash, InRelease says $want_hash"
  [ "$got_size" = "$want_size" ] ||
    fail "$file: $got_size bytes, InRelease says $want_size"
  echo "    $file ok ($got_size bytes)"
done

# --- the package entry -----------------------------------------------------
step "looking up kodimans-panel=$version in the index"
gzip -dc "$tmp/Packages.gz" >"$tmp/Packages"
# Paragraph mode: every stanza is one record, the fields are its lines.
entry=$(
  awk -v want="$version" '
    BEGIN { RS = ""; FS = "\n" }
    {
      name = ver = ""
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^Package: /) name = substr($i, 10)
        if ($i ~ /^Version: /) ver = substr($i, 10)
      }
      if (name == "kodimans-panel" && ver == want) { print; exit }
    }
  ' "$tmp/Packages"
)
if [ -z "$entry" ]; then
  # Naming what is there, not only what is missing: a typo in --version and a
  # repository that was never updated look identical otherwise.
  have=$(
    awk '
      BEGIN { RS = ""; FS = "\n" }
      {
        name = ver = ""
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^Package: /) name = substr($i, 10)
          if ($i ~ /^Version: /) ver = substr($i, 10)
        }
        if (name == "kodimans-panel") print "      " ver
      }
    ' "$tmp/Packages"
  )
  printf '%s\n' "index has:" "$have" >&2
  fail "the index names no kodimans-panel=$version"
fi
field() {
  printf '%s\n' "$entry" |
    awk -v k="$1: " \
      'index($0, k) == 1 { print substr($0, length(k) + 1); exit }'
}
pool_path=$(field Filename)
deb_size=$(field Size)
deb_hash=$(field SHA256)
[ -n "$pool_path" ] || fail "the index entry for $version has no Filename"
[ -n "$deb_size" ] || fail "the index entry for $version has no Size"
[ -n "$deb_hash" ] || fail "the index entry for $version has no SHA256"
# `Filename` is anchored at the repository root, unlike the Release hashes.
case $pool_path in
  pool/*) ;;
  *) fail "index Filename '$pool_path' is not below pool/" ;;
esac
echo "    $pool_path ($deb_size bytes, ${deb_hash:0:8}...)"

# --- the file in the pool --------------------------------------------------
step "downloading the package from the pool"
fetch "$pool_path" "$tmp/published.deb"
got_size=$(wc -c <"$tmp/published.deb" | tr -d ' ')
got_hash=$(sha256 "$tmp/published.deb")
[ "$got_size" = "$deb_size" ] ||
  fail "pool file is $got_size bytes, the index says $deb_size"
[ "$got_hash" = "$deb_hash" ] ||
  fail "pool file has SHA256 $got_hash, the index says $deb_hash"
echo "    size and hash match the index"

if [ -n "$local_deb" ]; then
  [ -f "$local_deb" ] || fail "no such file: $local_deb"
  local_hash=$(sha256 "$local_deb")
  [ "$local_hash" = "$got_hash" ] ||
    fail "$local_deb has $local_hash, the pool ships $got_hash"
  echo "    $local_deb is the published file"
fi

printf '\nOK: published APT repository verified'
printf ' (signature, landing page, index, pool)\n'
