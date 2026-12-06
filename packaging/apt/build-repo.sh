#!/usr/bin/env bash
# Build a signed APT repository from .deb files (no aptly, no reprepro).
#
#   ./packaging/apt/build-repo.sh                       # dist/*.deb -> dist/apt
#   ./packaging/apt/build-repo.sh --fresh               # rebuild from scratch
#   APT_GPG_KEY=<fingerprint> ./packaging/apt/build-repo.sh
#   ./packaging/apt/build-repo.sh --deb dist/foo_1.0_amd64.deb --deb ...
#
# Layout (what `deb https://host/apt stable main` expects):
#
#   dist/apt/
#   ├── dists/stable/Release, InRelease, Release.gpg
#   ├── dists/stable/main/binary-<arch>/Packages(.gz)
#   ├── pool/main/<prefix>/<package>/<file>.deb
#   ├── kodimans-panel-archive.asc        # public key, served next to dists/
#   ├── install.sh                        # copy of packaging/install.sh
#   └── index.html                        # landing page for the published root
#
# A signature is not optional: an unsigned repository is worth nothing, because
# anybody who can answer the HTTP request can also replace the package. The
# only exception is --unsigned, meant for a quick look at the generated
# metadata on a machine without gpg (apt then needs [trusted=yes]).
set -euo pipefail

# apt compares the `Date:` field and parses weekday/month names, so every
# format string here runs in the C locale.
export LC_ALL=C
export TZ=UTC
# The tree is published: a webserver running as another user must be able to
# read it. An operator with a strict umask (077) would otherwise ship
# `InRelease` and `Release.gpg` as 0600 - the signature verifies locally and
# every client gets a 403 that apt reports as a connection failure. The mode
# is fixed below as well, because existing files keep theirs.
umask 022

root=$(cd "$(dirname "$0")/../.." && pwd)
# Where this script lives: the published files it ships next to the repository
# (the `index.html` template) sit there, so a copy of this script outside the
# tree still finds them.
self_dir=$(cd "$(dirname "$0")" && pwd)
cd "$root"

usage() {
  # Everything after the shebang up to the first code line - the header grows
  # with the script, and a fixed line range silently cuts the help text. Two
  # `sed` passes because a `{ … }` group on one line is GNU-only.
  sed -n '2,/^set /p' "$0" | sed -e '/^set /d' -e 's/^# \{0,1\}//'
}

out="$root/dist/apt"
suite=stable
component=main
fresh=0
unsigned=0
gpg_home=${APT_GPG_HOME:-${GNUPGHOME:-}}
key=${APT_GPG_KEY:-}
passphrase_file=${APT_GPG_PASSPHRASE_FILE:-}
export_key=0
debs=""

while [ $# -gt 0 ]; do
  case $1 in
    --out) out=${2:?--out needs a directory}; shift 2 ;;
    --suite) suite=${2:?--suite needs a name}; shift 2 ;;
    --component) component=${2:?--component needs a name}; shift 2 ;;
    --deb)
      path=${2:?--deb needs a file}
      shift 2
      if [ -z "$debs" ]; then debs=$path; else debs=$debs'
'$path; fi
      ;;
    --key) key=${2:?--key needs a fingerprint}; shift 2 ;;
    --gpg-home) gpg_home=${2:?--gpg-home needs a directory}; shift 2 ;;
    --passphrase-file) passphrase_file=${2:?--passphrase-file needs a file}; shift 2 ;;
    --export-key) export_key=1; shift ;;
    --fresh) fresh=1; shift ;;
    --unsigned) unsigned=1; shift ;;
    --help | -h) usage; exit 0 ;;
    *)
      echo "unknown argument: $1 (see --help)" >&2
      exit 1
      ;;
  esac
done

for tool in dpkg-deb dpkg-scanpackages gzip sha256sum; do
  command -v "$tool" >/dev/null \
    || {
      echo "$tool is required (apt install dpkg-dev gzip coreutils)" >&2
      exit 1
    }
done

if [ "$unsigned" -eq 0 ]; then
  command -v gpg >/dev/null \
    || {
      echo "gpg is required to sign the repository (apt install gnupg)" >&2
      echo "use --unsigned only to inspect the metadata without a signature" >&2
      exit 1
    }
  if [ -z "$key" ]; then
    echo "no signing key: set APT_GPG_KEY or pass --key (see new-key.sh)" >&2
    exit 1
  fi
fi

# The list is newline-separated so paths with spaces survive. The default is
# read lazily: a `dist/` with no packages must fail, not silently build an empty
# index.
list_debs() {
  if [ -n "$debs" ]; then
    printf '%s\n' "$debs"
  else
    for deb in "$root"/dist/*.deb; do
      [ -f "$deb" ] && printf '%s\n' "$deb"
    done
  fi
}

if [ -z "$(list_debs)" ]; then
  echo "no .deb files: build one with packaging/build-deb.sh or pass --deb" >&2
  exit 1
fi

if [ "$fresh" -eq 1 ]; then
  echo "==> removing $out for a fresh repository"
  rm -rf "$out"
fi
mkdir -p "$out"

# --- pool ------------------------------------------------------------------
# Debian's pool naming: `libfoo` lives under pool/main/libf/, everything else
# under pool/main/<first letter>/. Keeping it identical to Debian means an
# operator who later mirrors the repo sees no surprises.
echo "==> copying packages into the pool"
while IFS= read -r deb; do
  [ -n "$deb" ] || continue
  [ -f "$deb" ] || {
    echo "no such file: $deb" >&2
    exit 1
  }
  pkg=$(dpkg-deb --field "$deb" Package 2>/dev/null) || {
    echo "not a Debian package: $deb" >&2
    exit 1
  }
  version=$(dpkg-deb --field "$deb" Version)
  arch=$(dpkg-deb --field "$deb" Architecture)
  for field in "$pkg" "$version" "$arch"; do
    [ -n "$field" ] || {
      echo "$deb has no Package/Version/Architecture field" >&2
      exit 1
    }
  done
  case $pkg in
    lib*) prefix=$(printf '%s' "$pkg" | cut -c1-4) ;;
    *) prefix=$(printf '%s' "$pkg" | cut -c1) ;;
  esac
  dir="$out/pool/$component/$prefix/$pkg"
  mkdir -p "$dir"
  # Same name, same content: skip the copy, so a rebuild does not churn mtimes.
  if ! { [ -f "$dir/$(basename "$deb")" ] \
    && cmp -s "$deb" "$dir/$(basename "$deb")"; }; then
    install -m 0644 "$deb" "$dir/$(basename "$deb")"
  fi
  echo "    $pkg $version ($arch)"
done < <(list_debs)

# --- Packages per architecture --------------------------------------------
# `--multiversion` keeps every version in the index, so `apt-get install
# kodimans-panel=<old>` keeps working after a release. Without it
# dpkg-scanpackages warns and silently drops all but one.
archs=$(cd "$out" && find pool -name '*.deb' -print | while IFS= read -r f; do
  dpkg-deb --field "$f" Architecture
done | sort -u)
[ -n "$archs" ] || {
  echo "no packages found in $out/pool" >&2
  exit 1
}
# Debian ships `Architecture: all` packages inside every architecture index -
# that is what dpkg-scanpackages does, and apt expects to find them there. A
# separate binary-all would therefore list each of them twice, so it is only
# used when the repository has no architecture-specific package at all.
specific_archs=$(printf '%s\n' "$archs" | grep -v '^all$' || true)
if [ -n "$specific_archs" ]; then
  archs=$specific_archs
fi

echo "==> indexing $archs"
for arch in $archs; do
  dir="$out/dists/$suite/$component/binary-$arch"
  mkdir -p "$dir"
  # Run in the repo root and pass `pool` relative: that is what makes the
  # `Filename:` fields relative to the repository root, which is what apt
  # resolves against the `deb` line.
  (cd "$out" && dpkg-scanpackages --multiversion --arch "$arch" pool) \
    > "$dir/Packages"
  gzip -9n -c "$dir/Packages" > "$dir/Packages.gz"
done
# Drop indices of architectures that no longer have packages (e.g. after
# switching a release from arm64 to amd64), otherwise `Architectures:` and the
# tree disagree and apt fetches a second, stale index.
if [ -d "$out/dists/$suite/$component" ]; then
  for dir in "$out/dists/$suite/$component"/binary-*; do
    [ -d "$dir" ] || continue
    known=0
    for arch in $archs; do
      [ "$dir" = "$out/dists/$suite/$component/binary-$arch" ] && known=1
    done
    [ "$known" -eq 1 ] || rm -rf "$dir"
  done
fi

# --- Release ---------------------------------------------------------------
# The hashes must cover exactly the files apt will fetch. `Release`, `InRelease`
# and `Release.gpg` are excluded - they are the signature over this list.
release_dir="$out/dists/$suite"
arch_line=$(printf '%s\n' "$archs" | paste -sd' ' -)
{
  printf 'Origin: Kodimans Server Panel\n'
  printf 'Label: Kodimans Server Panel\n'
  printf 'Suite: %s\n' "$suite"
  printf 'Codename: %s\n' "$suite"
  printf 'Date: %s\n' "$(date -u '+%a, %d %b %Y %H:%M:%S UTC')"
  printf 'Architectures: %s\n' "$arch_line"
  printf 'Components: %s\n' "$component"
  printf 'Description: Kodimans Server Panel - Debian repository\n'
  printf 'Acquire-By-Hash: no\n'
  printf 'SHA256:\n'
  # The paths are relative to dists/<suite>/ - that is the directory apt
  # anchors them at. A `dists/stable/...` prefix here makes apt request
  # <base>/dists/stable/dists/stable/main/..., drop the index as missing and
  # carry on without an error: the signature verifies, nothing is fetched, and
  # the only symptom is "Unable to locate package" much later.
  (cd "$release_dir" && find . -type f \
    ! -name Release ! -name InRelease ! -name Release.gpg | sort |
    sed 's|^\./||') |
    while IFS= read -r file; do
      size=$(wc -c < "$release_dir/$file" | tr -d ' ')
      hash=$(sha256sum "$release_dir/$file" | cut -d' ' -f1)
      printf ' %s %16s %s\n' "$hash" "$size" "$file"
    done
} > "$release_dir/Release"

echo "==> wrote $release_dir/Release"
sed -n '1,9p' "$release_dir/Release"

# --- signature -------------------------------------------------------------
# Word splitting is avoided even for the keyring path: `${arr[@]+"${arr[@]}"}`
# expands to nothing when the array is empty, which keeps `set -u` happy on
# bash 3.2 as well as on the bash 5 that Ubuntu ships.
gpg_args=()
if [ -n "$gpg_home" ]; then
  gpg_args+=(--homedir "$gpg_home")
fi
if [ -n "$passphrase_file" ]; then
  gpg_args+=(--pinentry-mode loopback --passphrase-file "$passphrase_file")
fi

gpg_run() {
  gpg ${gpg_args[@]+"${gpg_args[@]}"} "$@"
}

sign() {
  # `gpg` reports a protected key without a terminal as "Inappropriate ioctl
  # for device", which reads like a tty problem and not like a missing
  # passphrase. Translate it, so the next operator does not debug the wrong
  # thing - and never leave a half signed repository behind.
  if ! gpg_run --batch --yes --local-user "$key" --digest-algo SHA512 "$@"; then
    echo "signing failed with key $key" >&2
    if [ -z "$passphrase_file" ]; then
      echo "  a passphrase-protected key cannot prompt without a terminal" >&2
      echo "  pass --passphrase-file <file> (or APT_GPG_PASSPHRASE_FILE)" >&2
    else
      echo "  the passphrase in $passphrase_file did not unlock the key" >&2
    fi
    exit 1
  fi
}

if [ "$unsigned" -eq 1 ]; then
  echo "warning: repository is UNSIGNED (--unsigned); apt needs [trusted=yes]" >&2
  rm -f "$release_dir/InRelease" "$release_dir/Release.gpg"
else
  echo "==> signing with $key"
  rm -f "$release_dir/InRelease" "$release_dir/Release.gpg"
  # `Release.gpg` is what apt < 1.4 reads, `InRelease` (a clearsigned Release)
  # is what current apt prefers. Both are written so a client never has to
  # fall back to an unauthenticated fetch.
  sign --armor --detach-sign --output "$release_dir/Release.gpg" \
    "$release_dir/Release"
  sign --clearsign --output "$release_dir/InRelease" "$release_dir/Release"
  # Verify what was just written: a signing failure that still exits 0 (wrong
  # key, empty keyring) would otherwise only show up on a client.
  gpg_run --batch --verify "$release_dir/InRelease" >/dev/null
  gpg_run --batch --verify "$release_dir/Release.gpg" \
    "$release_dir/Release" >/dev/null
fi

# --- public key ------------------------------------------------------------
if [ "$export_key" -eq 1 ]; then
  if [ "$unsigned" -eq 1 ]; then
    echo "--export-key needs a signing key" >&2
    exit 1
  fi
  echo "==> exporting the public key"
  # Fail loudly instead of shipping a zero-byte .asc: an empty key file makes
  # `signed-by=` fail on the client with a message that points nowhere.
  key_tmp="$out/.archive-key.asc"
  gpg_run --batch --armor --export "$key" > "$key_tmp"
  if [ ! -s "$key_tmp" ]; then
    rm -f "$key_tmp"
    echo "key $key is not in the keyring; nothing to export" >&2
    exit 1
  fi
  mv "$key_tmp" "$out/kodimans-panel-archive.asc"
  chmod 0644 "$out/kodimans-panel-archive.asc"
  echo "    $out/kodimans-panel-archive.asc"
fi

# --- landing page ----------------------------------------------------------
# `gh-pages` has no directory listing (`.nojekyll`), so without an `index.html`
# the root of the published URL answers 404 while `dists/…` and the packages
# keep working - and apt never notices, because it fetches below `dists/`.
# The file used to live only in the published branch, which every rebuild
# replaces; the template next to this script is copied in instead.
landing="$self_dir/index.html"
if [ ! -f "$landing" ]; then
  echo "missing template: $landing (the published root needs an index.html)" >&2
  exit 1
fi
echo "==> writing the landing page"
install -m 0644 "$landing" "$out/index.html"
echo "    $out/index.html"

# --- installer -------------------------------------------------------------
# The one-liner in the docs and on the landing page fetches `install.sh` from
# this root. It therefore comes from the same origin as the key it verifies -
# no second trust anchor, no second URL to keep in sync. A partial tree (the
# isolated fixture build-repo-test.sh assembles) has no installer; then the
# repository simply ships without one instead of failing.
installer="$self_dir/../install.sh"
if [ -f "$installer" ]; then
  echo "==> copying the installer"
  install -m 0755 "$installer" "$out/install.sh"
  echo "    $out/install.sh"
fi

# --- permissions -----------------------------------------------------------
# Files written earlier in this run may predate the umask above (an incremental
# build reuses them), so the modes are normalised explicitly. Only the index is
# touched: the pool keeps whatever `cp` gave it, which is 0644 for a package
# from `dist/`.
if [ -d "$out/dists" ]; then
  find "$out/dists" -type d -exec chmod 0755 {} +
  find "$out/dists" -type f -exec chmod 0644 {} +
fi

echo
echo "repository: $out"
echo "publish it and add on the client:"
echo "  curl -fsSL https://<repo-host>/apt/kodimans-panel-archive.asc \\"
echo "    | sudo tee /usr/share/keyrings/kodimans-panel-archive.asc >/dev/null"
echo "  echo 'deb [signed-by=/usr/share/keyrings/kodimans-panel-archive.asc] https://<repo-host>/apt $suite $component' \\"
echo "    | sudo tee /etc/apt/sources.list.d/kodimans-panel.list"
