#!/usr/bin/env bash
# End-to-end check of the APT repository: signing, indexing and what apt does
# with it.
#
#   ./packaging/apt/selftest.sh                       # two throw-away packages
#   ./packaging/apt/selftest.sh --deb dist/kodimans-panel_*.deb
#
# Runs unprivileged: every apt invocation gets its own `Dir` so the system's
# lists, sources and dpkg status are never touched. Creates a throw-away
# signing key in a temporary GNUPGHOME - the real archive key is never used.
#
# What it proves, in order:
#   1. build-repo.sh produces a repository that `apt-get update` accepts,
#   2. both package versions resolve (the index keeps history),
#   3. a tampered `Packages.gz` is rejected (the signature covers the hashes),
#   4. a repository signed with a foreign key is rejected.
set -euo pipefail

export LC_ALL=C
# The self test builds throw-away `.deb` files, and `dpkg-deb` rejects a control
# directory outside 0755..0775: under an operator umask of 077 every `mkdir`
# creates 0700 and the test fails on a permission error that is not the subject.
umask 022

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

debs=""
while [ $# -gt 0 ]; do
  case $1 in
    --deb)
      path=${2:?--deb needs a file}
      shift 2
      if [ -z "$debs" ]; then debs=$path; else debs=$debs'
'$path; fi
      ;;
    --help | -h)
      sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "unknown argument: $1 (see --help)" >&2
      exit 1
      ;;
  esac
done

for tool in apt-get dpkg dpkg-deb gpg gzip; do
  command -v "$tool" >/dev/null || {
    echo "$tool is required (apt install dpkg-dev gnupg)" >&2
    exit 1
  }
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/apt-selftest.XXXXXX")
cleanup() {
  gpgconf --homedir "$tmp/gnupg" --kill all >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

step() { printf '\n==> %s\n' "$*"; }
fail() {
  printf 'FAILED: %s\n' "$*" >&2
  exit 1
}

# --- the architecture under test -------------------------------------------
# Taken from the packages, not from the host: `dpkg --print-architecture` with
# Homebrew's dpkg answers `darwin-arm64`, and apt would then look for an index
# that build-repo.sh never writes. A package that is `Architecture: all` only
# gets a `binary-all` index when the repository has no arch-specific package.
host_arch() {
  case $(uname -m) in
    x86_64 | amd64) echo amd64 ;;
    arm64 | aarch64) echo arm64 ;;
    *) return 1 ;;
  esac
}

# --- packages under test ---------------------------------------------------
if [ -z "$debs" ]; then
  arch=$(host_arch) ||
    fail "unsupported machine $(uname -m); pass --deb <file> instead"
  step "building two throw-away packages"
  make_deb() {
    local dir="$tmp/pkg-$1"
    mkdir -p "$dir/DEBIAN" "$dir/usr/share/doc/dummy-panel"
    cat > "$dir/DEBIAN/control" <<EOF
Package: dummy-panel
Version: $1
Architecture: $arch
Maintainer: Repository Selftest <selftest@example.invalid>
Section: admin
Priority: optional
Description: throw-away package for the repository self-test
 Built by packaging/apt/selftest.sh; never installed.
EOF
    printf '%s\n' "$1" > "$dir/usr/share/doc/dummy-panel/version"
    dpkg-deb --root-owner-group --build "$dir" \
      "$tmp/dummy-panel_$1_$arch.deb" >/dev/null
  }
  make_deb 1.0.0
  make_deb 1.1.0
  debs="$tmp/dummy-panel_1.0.0_$arch.deb
$tmp/dummy-panel_1.1.0_$arch.deb"
else
  # The real package: the repository must carry it, not only a dummy.
  first=$(printf '%s\n' "$debs" | sed -n 1p)
  [ -n "$(dpkg-deb --field "$first" Package)" ] ||
    fail "cannot read Package from $first"
  specific=$(printf '%s\n' "$debs" | while IFS= read -r deb; do
    [ -n "$deb" ] || continue
    dpkg-deb --field "$deb" Architecture
  done | grep -v '^all$' | sort -u || true)
  case $(printf '%s' "$specific" | grep -c . || true) in
    0) arch=all ;; # arch-independent only: build-repo.sh writes binary-all
    1) arch=$specific ;;
    *)
      fail "packages cover more than one architecture: $(printf '%s' "$specific" | tr '\n' ' ')"
      ;;
  esac
fi

# --- throw-away signing key ------------------------------------------------
step "creating a throw-away signing key"
export GNUPGHOME="$tmp/gnupg"
install -d -m 0700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key "Repository Selftest <selftest@example.invalid>" \
  ed25519 sign 1d >/dev/null 2>&1 || fail "gpg could not create a key"
fpr=$(gpg --list-keys --with-colons selftest@example.invalid |
  awk -F: '$1 == "fpr" { print $10; exit }')
[ -n "$fpr" ] || fail "cannot read the test key fingerprint"
echo "    $fpr"

# --- build the repository --------------------------------------------------
step "building the repository"
deb_args=()
while IFS= read -r deb; do
  [ -n "$deb" ] || continue
  deb_args+=(--deb "$deb")
done <<EOF
$debs
EOF
./packaging/apt/build-repo.sh --out "$tmp/repo" --fresh \
  ${deb_args[@]+"${deb_args[@]}"} --key "$fpr" --gpg-home "$GNUPGHOME" \
  --export-key > "$tmp/build.log" 2>&1 ||
  {
    cat "$tmp/build.log" >&2
    fail "build-repo.sh failed"
  }
key_file="$tmp/repo/kodimans-panel-archive.asc"
[ -s "$key_file" ] || fail "no public key exported"
[ -s "$tmp/repo/dists/stable/InRelease" ] || fail "no InRelease"
[ -s "$tmp/repo/dists/stable/Release.gpg" ] || fail "no Release.gpg"
packages_gz="$tmp/repo/dists/stable/main/binary-$arch/Packages.gz"
[ -s "$packages_gz" ] || fail "no Packages.gz for $arch"
# `gh-pages` runs with `.nojekyll`, so nothing generates a directory listing:
# without this file the root of the published URL answers 404 while apt keeps
# working, which no apt-side check would ever notice.
[ -s "$tmp/repo/index.html" ] || fail "no index.html at the repository root"
# The tree is served by a webserver running as another user. A caller with a
# strict umask would otherwise publish 0600 files: the signature verifies here
# and every client sees a 403 that apt reports as a connection failure.
for f in "$tmp/repo/dists/stable/InRelease" "$tmp/repo/dists/stable/Release" \
  "$tmp/repo/dists/stable/Release.gpg" "$packages_gz" "$tmp/repo/index.html"; do
  [ "$(stat -c '%a' "$f")" = 644 ] || fail "$f is not world-readable; a webserver cannot serve it"
done
grep -q "main/binary-$arch/Packages.gz" "$tmp/repo/dists/stable/Release" ||
  fail "Release does not list Packages.gz"
# `SHA256:` paths are anchored at dists/<suite>/. With a `dists/stable/` prefix
# apt asks for <base>/dists/stable/dists/stable/..., silently drops the index
# (indices are fail-ignore) and then reports only "Unable to locate package".
if awk '/^SHA256:/ { f = 1; next } f && NF == 3 && $3 ~ /^dists\//' \
  "$tmp/repo/dists/stable/Release" | grep -q .; then
  fail "Release lists paths from the repository root; apt resolves them relative to dists/<suite>/"
fi

# --- apt against the repository -------------------------------------------
# Everything apt needs lives under $tmp: `Dir` moves lists, cache and sources
# there, and `Dir::Etc::trusted*` is disabled so only the key named in
# `signed-by=` can authenticate the archive. No root, no /var/lib/apt.
apt_dir="$tmp/apt"
: > "$tmp/empty-trusted"
setup_apt() { # <keyring-file>
  rm -rf "$apt_dir"
  # apt 2.7 and later read `preferences.d`, `apt.conf.d`, `sources.list.d` and
  # `trusted.gpg.d` below `Dir::Etc` eagerly and treat a missing directory as a
  # hard error ("E: Unable to read .../apt/preferences.d/ - DirectoryExists"),
  # which then surfaces as "Unable to locate package". Older releases ignored
  # the gap, so this tree has to exist even though nothing goes into it.
  mkdir -p "$apt_dir/state/lists/partial" "$apt_dir/cache/archives/partial" \
    "$apt_dir/etc/apt.conf.d" "$apt_dir/etc/preferences.d" \
    "$apt_dir/etc/sources.list.d" "$apt_dir/etc/trusted.gpg.d"
  : > "$apt_dir/status"
  : > "$apt_dir/etc/apt.conf"
  : > "$apt_dir/etc/preferences"
  printf 'deb [signed-by=%s] file://%s stable main\n' "$1" "$tmp/repo" \
    > "$apt_dir/etc/sources.list"
}
apt_get() {
  apt-get -o Dir="$apt_dir" \
    -o Dir::Etc="$apt_dir/etc" \
    -o Dir::State="$apt_dir/state" \
    -o Dir::State::status="$apt_dir/status" \
    -o Dir::Cache="$apt_dir/cache" \
    -o Dir::Etc::main="$apt_dir/etc/apt.conf" \
    -o Dir::Etc::parts="$apt_dir/etc/apt.conf.d" \
    -o Dir::Etc::preferences="$apt_dir/etc/preferences" \
    -o Dir::Etc::prefparts="$apt_dir/etc/preferences.d" \
    -o Dir::Etc::sourcelist="$apt_dir/etc/sources.list" \
    -o Dir::Etc::sourceparts="$apt_dir/etc/sources.list.d" \
    -o Dir::Etc::trusted="$tmp/empty-trusted" \
    -o Dir::Etc::trustedparts=- \
    -o APT::Architecture="$arch" \
    -o APT::Architectures::="$arch" \
    -o Debug::NoLocking=1 \
    -o Acquire::Languages=none \
    "$@"
}

step "apt-get update against the signed repository"
setup_apt "$key_file"
apt_get update > "$tmp/update.log" 2>&1 || {
  cat "$tmp/update.log" >&2
  fail "apt-get update rejected the repository"
}
if grep -q '^W:' "$tmp/update.log"; then
  # A warning here is usually "Conflicting distribution" or a missing field,
  # which apt tolerates today and rejects in a later release.
  grep '^W:' "$tmp/update.log" >&2
  fail "apt-get update printed warnings"
fi

step "resolving the packages from the index"
while IFS= read -r deb; do
  [ -n "$deb" ] || continue
  name=$(dpkg-deb --field "$deb" Package)
  version=$(dpkg-deb --field "$deb" Version)
  # `all` packages sit in every architecture index, everything else only in
  # its own - so a package built for another architecture must be reported as
  # a wrong input, not as "cannot resolve".
  deb_arch=$(dpkg-deb --field "$deb" Architecture)
  case $deb_arch in
    all | "$arch") ;;
    *) fail "$name is $deb_arch but this repository is indexed as $arch" ;;
  esac
  # `apt-get download --print-uris` asks the resolver for the file it would
  # fetch. Unlike `install`, it does not walk Depends: the isolated tree has an
  # empty dpkg status, so the real package's dependencies (adduser, php-fpm)
  # would never be found there and the check would fail for the wrong reason.
  uris=$(apt_get download --print-uris "$name=$version" 2>&1) || {
    printf '%s\n' "$uris" >&2
    fail "apt cannot resolve $name=$version"
  }
  case $uris in
    # apt prints file: URIs with a single slash (`file:/tmp/...`), not with the
    # empty authority of a URL (`file:///tmp/...`).
    *"file:$tmp/repo/pool/"*) ;;
    *)
      # `apt-get download` skips a package whose file already sits in the
      # current directory: rc=0 and no URI at all, which the message below
      # would report as "outside the pool" while the pool is perfectly fine.
      if [ -z "$uris" ]; then
        for f in "$PWD/$name"_*.deb; do
          [ -f "$f" ] || continue
          fail "apt printed no URI for $name=$version, but $f exists: apt-get download skips a package file that is already in the working directory. Run the test from another directory or pass a path outside it"
        done
      fi
      printf '%s\n' "$uris" >&2
      fail "apt resolved $name=$version outside the pool"
      ;;
  esac
  echo "    $name=$version -> pool"
done < <(printf '%s\n' "$debs")

# --- a tampered index must be rejected ------------------------------------
step "tampering with Packages.gz"
cp "$packages_gz" "$tmp/Packages.gz.orig"
# Append a line instead of editing one: the edit must change the file even when
# the package under test has no second version (`--deb dist/...`), and reading
# plus truncating the same path in one pipeline is the mistake shellcheck warns
# about (SC2094).
{
  gzip -dc "$tmp/Packages.gz.orig"
  printf 'X-Tampered: repository selftest\n'
} | gzip -9n > "$tmp/Packages.gz.tampered"
cp "$tmp/Packages.gz.tampered" "$packages_gz"
# A `file:` source is not re-fetched when size and mtime still look the same,
# and the appended line can land in the same second. Dropping the downloaded
# lists forces the next update to fetch the index and compare it against the
# hashes in Release - the check this step is about.
rm -rf "$apt_dir/state/lists"
mkdir -p "$apt_dir/state/lists/partial"
if apt_get update > "$tmp/update-tampered.log" 2>&1; then
  cat "$tmp/update-tampered.log" >&2
  fail "apt accepted a Packages.gz that does not match Release"
fi
echo "    rejected, as intended: $(grep -m1 '^E:' "$tmp/update-tampered.log" || true)"
cp "$tmp/Packages.gz.orig" "$packages_gz"

# --- a foreign key must be rejected ---------------------------------------
# Same content, different signer: without the key that signed the archive,
# `signed-by` must refuse it. This is the check that makes the signature worth
# anything - a repository that only *has* an InRelease file is not verified.
step "signing with a key the client does not trust"
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key "Stranger <stranger@example.invalid>" ed25519 sign 1d \
  >/dev/null 2>&1 || fail "gpg could not create the second key"
stranger=$(gpg --list-keys --with-colons stranger@example.invalid |
  awk -F: '$1 == "fpr" { print $10; exit }')
gpg --armor --export "$stranger" > "$tmp/stranger.asc"
setup_apt "$tmp/stranger.asc"
if apt_get update > "$tmp/update-stranger.log" 2>&1; then
  cat "$tmp/update-stranger.log" >&2
  fail "apt trusted a repository signed by an unknown key"
fi
echo "    rejected, as intended"

step "the restored repository is accepted again"
setup_apt "$key_file"
apt_get update > "$tmp/update-again.log" 2>&1 || {
  cat "$tmp/update-again.log" >&2
  fail "apt-get update failed after restoring Packages.gz"
}

printf '\nOK: signed APT repository verified (apt-get update, resolution, tampering, foreign key)\n'
