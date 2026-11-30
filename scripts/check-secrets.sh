#!/usr/bin/env bash
# check-secrets.sh - gitleaks for this repository.
#
#   ./scripts/check-secrets.sh                            # whole history
#   ./scripts/check-secrets.sh --range origin/main..HEAD # what a push adds
#   ./scripts/check-secrets.sh --worktree                # files of HEAD, no git
#
# The history scan is the one that matters: a secret that was committed and
# deleted again is still in every clone. --worktree covers what a checkout
# contains right now, including files git never saw (but without target/ and
# dist/, which is why it exports HEAD instead of walking the working tree:
# those two directories hold gigabytes of build output).
#
# gitleaks is not vendored. The release tarball is downloaded into
# ~/.cache/kodimans-panel-secrets and verified against the checksums.txt of the
# same release before it is used, so an intercepted download fails loudly
# instead of running. An installed gitleaks is used as is; pin a different
# release with GITLEAKS_VERSION=x.y.z or --version x.y.z.
#
# Exit 1 means a secret was found - that is the point of the check, not a
# broken script. --redact is always on, so the finding is printed without the
# secret and CI logs stay publishable.
set -euo pipefail

version=${GITLEAKS_VERSION:-8.30.1}
max_mb=5
mode=history
range=
binary=${GITLEAKS:-}
print_binary=0

usage() {
  cat <<'EOF'
usage: check-secrets.sh [options]

  --history             scan every commit (default)
  --range <a..b>        scan only that revision range (e.g. origin/main..HEAD)
  --worktree            export HEAD into a temporary directory and scan the
                        files, without .git, target/ and dist/
  --max-megabytes <n>   skip files larger than n MiB (default 5)
  --gitleaks <path>     use this binary instead of one from PATH or a download
  --version <x.y.z>     download that gitleaks release (default 8.30.1)
  --print-binary        print the gitleaks binary that would be used and exit;
                        fetches and verifies it if it is not there yet, so
                        `bin=$(check-secrets.sh --print-binary)` works for
                        hand-run scans
  -h, --help            this text
EOF
}

die() {
  printf 'check-secrets: %s\n' "$*" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case $1 in
    --history) mode=history ;;
    --worktree) mode=worktree ;;
    --range)
      shift
      [ $# -gt 0 ] || die '--range needs a revision range'
      mode=history
      range=$1
      ;;
    --max-megabytes)
      shift
      case ${1:-} in
        '' | *[!0-9]*) die '--max-megabytes needs a number' ;;
      esac
      max_mb=$1
      ;;
    --gitleaks)
      shift
      [ -n "${1:-}" ] || die '--gitleaks needs a path'
      binary=$1
      ;;
    --version)
      shift
      [ -n "${1:-}" ] || die '--version needs a version'
      version=$1
      ;;
    --print-binary) print_binary=1 ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "unknown option: $1"
      ;;
  esac
  shift
done

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || die "cannot enter $root"
git rev-parse --git-dir >/dev/null 2>&1 || die "$root is not a git checkout"

fetch() { # url destination
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1" || die "download failed: $1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1" || die "download failed: $1"
  else
    die 'need curl or wget to download gitleaks'
  fi
}

# The release ships one checksums file for all platforms; only the line of the
# asset we actually downloaded is verified, the others would just fail as
# missing files. A name that is not listed at all means the file we are about
# to run was never part of the release - that is not a checksum problem, so it
# gets its own message.
verify_checksum() { # directory asset
  (cd "$1" && grep " $2\$" sums >one) ||
    die "checksums.txt has no line for $2 - refusing to run it"
  (cd "$1" &&
    if command -v sha256sum >/dev/null 2>&1; then
      # "…: OK" is diagnostic; on stdout it would end up in
      # bin=$(check-secrets.sh --print-binary).
      sha256sum -c one >&2
    else
      shasum -a 256 -c one >&2
    fi)
}

platform() {
  case $(uname -s) in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) die "unsupported OS: $(uname -s)" ;;
  esac
  case $(uname -m) in
    x86_64 | amd64) arch=x64 ;;
    arm64 | aarch64) arch=arm64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
  # Per version and platform, so an upgrade never overwrites the binary a
  # concurrent run is executing.
  cache_root="${XDG_CACHE_HOME:-$HOME/.cache}/kodimans-panel-secrets"
  cache_dir="$cache_root/gitleaks-${version}-${os}-${arch}"
}

download() {
  platform
  asset="gitleaks_${version}_${os}_${arch}.tar.gz"
  base="https://github.com/gitleaks/gitleaks/releases/download/v${version}"
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/gitleaks.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  fetch "$base/$asset" "$tmp/$asset"
  fetch "$base/gitleaks_${version}_checksums.txt" "$tmp/sums"
  if ! verify_checksum "$tmp" "$asset"; then
    die "checksum mismatch for $asset - refusing to run it"
  fi
  tar -xzf "$tmp/$asset" -C "$tmp" gitleaks
  mkdir -p "$cache_dir"
  # Installing under a temporary name first keeps a half-written file from
  # being executed; both moves stay on the cache filesystem.
  mv "$tmp/gitleaks" "$cache_dir/gitleaks.new"
  chmod 0755 "$cache_dir/gitleaks.new"
  mv "$cache_dir/gitleaks.new" "$cache_dir/gitleaks"
  rm -rf "$tmp"
  trap - EXIT
  binary=$cache_dir/gitleaks
}

if [ -z "$binary" ]; then
  if command -v gitleaks >/dev/null 2>&1; then
    binary=$(command -v gitleaks)
  else
    platform
    # A cached binary was verified when it was written, so it is reused
    # without contacting the network again.
    if [ -x "$cache_dir/gitleaks" ]; then
      binary=$cache_dir/gitleaks
    else
      download
    fi
  fi
fi
[ -x "$binary" ] || die "$binary is not executable"

if [ "$print_binary" = 1 ]; then
  printf '%s\n' "$binary"
  exit 0
fi

# --redact keeps the secret out of the output; --max-target-megabytes skips
# archives and binaries (a .deb or the history bundle under dist/ is not text).
args=(--redact -v --max-target-megabytes "$max_mb")
# gitleaks picks up .gitleaks.toml from the scan root on its own, but being
# explicit means an exception list can never be bypassed by moving the file.
[ -f "$root/.gitleaks.toml" ] && args+=(-c "$root/.gitleaks.toml")

if [ "$mode" = worktree ]; then
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/repohead.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  git archive HEAD | tar -x -C "$tmp"
  if ! (cd "$tmp" && "$binary" dir "${args[@]}" .); then
    printf 'check-secrets: secret(s) found in HEAD of %s\n' "$root" >&2
    exit 1
  fi
else
  if [ -n "$range" ]; then
    args+=(--log-opts "$range")
  fi
  if ! "$binary" git "${args[@]}" .; then
    printf 'check-secrets: secret(s) found in the history of %s\n' "$root" >&2
    exit 1
  fi
fi
