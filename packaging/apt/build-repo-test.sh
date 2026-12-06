#!/usr/bin/env bash
# Edge cases of build-repo.sh that selftest.sh never reaches: pool naming,
# stale indices, --fresh, the landing page, unusual file names, rejected
# inputs.
#
#   ./packaging/apt/build-repo-test.sh
#
# Needs dpkg-deb and dpkg-scanpackages (apt install dpkg-dev), but no gpg:
# every repository is built with --unsigned, the signing path belongs to
# selftest.sh.
set -uo pipefail

export LC_ALL=C
# The test builds throw-away packages, and `dpkg-deb` rejects a control
# directory whose mode is wider than 0755..0775: under an operator umask of 077
# every `mkdir` creates 0700, and every build in here fails with "control
# directory has bad permissions" - a message that has nothing to do with the
# thing under test. The only deliberate restriction is the umask 077 block at
# the end, which checks what `build-repo.sh` publishes.
umask 022

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root" || exit 1
build="$root/packaging/apt/build-repo.sh"

w=$(mktemp -d "${TMPDIR:-/tmp}/apt-repo-test.XXXXXX")
cleanup() { rm -rf "$w"; }
trap cleanup EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok    %s\n' "$*"; }
no() { fail=$((fail + 1)); printf 'FAIL  %s\n' "$*"; }
# check "<description>" <command...>: runs the command, so the assertions stay
# plain shell instead of strings that need eval.
check() {
  local desc=$1
  shift
  if "$@" >/dev/null 2>&1; then ok "$desc"; else no "$desc"; fi
}

make_deb() { # name version arch
  local dir="$w/stage-$1-$2-$3"
  mkdir -p "$dir/DEBIAN" "$dir/usr/share/doc/$1"
  printf 'Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: T <t@example.org>\nDescription: d\n' \
    "$1" "$2" "$3" >"$dir/DEBIAN/control"
  printf 'x\n' >"$dir/usr/share/doc/$1/f"
  dpkg-deb --root-owner-group --build "$dir" "$w/${1}_${2}_${3}.deb" >/dev/null 2>&1
}

release_hashes_match() { # all SHA256 lines of Release against the files
  local h f
  while read -r h f; do
    # Release paths are relative to dists/<suite>/ - that is where apt anchors
    # them. Resolving them against the repository root would accept a format
    # apt cannot fetch a single index from.
    [ "$(sha256sum "$w/r2/dists/stable/$f" | cut -d' ' -f1)" = "$h" ] || return 1
  done < <(awk '/^SHA256:/ { f = 1; next } f && NF == 3 { print $1, $3 }' \
    "$w/r2/dists/stable/Release")
}

make_deb libfoo 1.0.0 all
make_deb libfoo 1.1.0 all
make_deb app 2.0.0 amd64
make_deb app 2.1.0 arm64
# Same package, file name with a space: the pool path comes from the control
# file, the file name is kept verbatim.
cp "$w/app_2.0.0_amd64.deb" "$w/with space_2.0.0_amd64.deb"

printf '==> usage and rejected arguments\n'
help=$("$build" --help)
check "--help prints the layout block" grep -q 'pool/main/<prefix>/<package>' <<<"$help"
check "--help prints no code" test -z "$(grep 'set -euo' <<<"$help")"
rc=0
"$build" --nope >"$w/out" 2>&1 || rc=$?
check "unknown argument exits 1" test "$rc" -eq 1
check "unknown argument is named" grep -q 'unknown argument: --nope' "$w/out"
rc=0
"$build" --out "$w/r1" --unsigned --deb "$w/missing.deb" >"$w/out" 2>&1 || rc=$?
check "missing .deb exits 1" test "$rc" -eq 1
check "missing .deb is named" grep -q "no such file: $w/missing.deb" "$w/out"
printf 'junk\n' >"$w/junk.deb"
rc=0
"$build" --out "$w/r1" --unsigned --deb "$w/junk.deb" >"$w/out" 2>&1 || rc=$?
check "non-deb exits 1" test "$rc" -eq 1
check "non-deb is named" grep -q "not a Debian package: $w/junk.deb" "$w/out"
# An empty dist/ must fail instead of writing an empty index. The script always
# reads <repo>/dist, so this needs a skeleton root.
mkdir -p "$w/iso/packaging/apt" "$w/iso/dist"
cp "$build" "$w/iso/packaging/apt/build-repo.sh"
rc=0
"$w/iso/packaging/apt/build-repo.sh" --out "$w/r0" --unsigned >"$w/out" 2>&1 || rc=$?
check "empty dist/ exits 1" test "$rc" -eq 1
check "empty dist/ is explained" grep -q 'no .deb files' "$w/out"

printf '==> pool layout and indices\n'
rc=0
"$build" --out "$w/r2" --unsigned \
  --deb "$w/libfoo_1.0.0_all.deb" --deb "$w/libfoo_1.1.0_all.deb" \
  --deb "$w/app_2.0.0_amd64.deb" --deb "$w/app_2.1.0_arm64.deb" \
  --deb "$w/with space_2.0.0_amd64.deb" >"$w/out" 2>&1 || rc=$?
check "mixed build exits 0" test "$rc" -eq 0
check "lib* uses the four-character prefix" \
  test -f "$w/r2/pool/main/libf/libfoo/libfoo_1.0.0_all.deb"
check "other names use one character" \
  test -f "$w/r2/pool/main/a/app/app_2.0.0_amd64.deb"
check "a file name with a space survives" \
  test -f "$w/r2/pool/main/a/app/with space_2.0.0_amd64.deb"
check "both versions stay in the index" \
  test "$(grep -c '^Version: 1\.[01]\.0$' "$w/r2/dists/stable/main/binary-amd64/Packages")" -eq 2
check "an all package sits in the amd64 index" \
  grep -q 'libfoo/libfoo_1.1.0_all.deb' "$w/r2/dists/stable/main/binary-amd64/Packages"
check "the arm64 index exists" \
  test -s "$w/r2/dists/stable/main/binary-arm64/Packages.gz"
check "no binary-all next to arch-specific ones" \
  test ! -d "$w/r2/dists/stable/main/binary-all"
check "Architectures lists both" \
  grep -qx 'Architectures: amd64 arm64' "$w/r2/dists/stable/Release"
check "no InRelease/Release.gpg with --unsigned" \
  test ! -f "$w/r2/dists/stable/InRelease" -a ! -f "$w/r2/dists/stable/Release.gpg"
check "Filename is relative to the repo root" \
  test -z "$(grep '^Filename: /' "$w/r2/dists/stable/main/binary-amd64/Packages")"
check "Release hashes match the files" release_hashes_match
check "Release paths are relative to dists/stable" \
  test -z "$(awk '/^SHA256:/ { f = 1; next } f && NF == 3 && $3 ~ /^dists\//' \
    "$w/r2/dists/stable/Release")"

printf '==> rebuilds and stale metadata\n'
before=$(find "$w/r2/pool" -type f | wc -l | tr -d ' ')
"$build" --out "$w/r2" --unsigned --deb "$w/app_2.0.0_amd64.deb" >"$w/out" 2>&1
after=$(find "$w/r2/pool" -type f | wc -l | tr -d ' ')
check "a rebuild does not duplicate pool files" test "$before" = "$after"
check "a rebuild keeps the other architecture" \
  test -s "$w/r2/dists/stable/main/binary-arm64/Packages"
# The last arm64 package goes away: its index must disappear, otherwise apt
# fetches a stale index that `Architectures:` no longer announces.
rm -f "$w/r2/pool/main/a/app/app_2.1.0_arm64.deb"
"$build" --out "$w/r2" --unsigned --deb "$w/app_2.0.0_amd64.deb" >"$w/out" 2>&1
check "an orphaned arch index is removed" \
  test ! -d "$w/r2/dists/stable/main/binary-arm64"
check "Release drops the removed architecture" \
  test -z "$(grep 'Architectures:.*arm64' "$w/r2/dists/stable/Release")"
# A file deleted from the pool leaves the index; the other version stays.
# Explicit --deb: without it the script would read <repo>/dist, which makes the
# check depend on whatever the last build left behind.
rm -f "$w/r2/pool/main/libf/libfoo/libfoo_1.0.0_all.deb"
"$build" --out "$w/r2" --unsigned \
  --deb "$w/libfoo_1.1.0_all.deb" --deb "$w/app_2.0.0_amd64.deb" >"$w/out" 2>&1
check "a deleted pool file leaves the index" \
  test -z "$(grep 'libfoo_1.0.0_all.deb' "$w/r2/dists/stable/main/binary-amd64/Packages")"
check "the remaining version stays" \
  grep -q 'libfoo_1.1.0_all.deb' "$w/r2/dists/stable/main/binary-amd64/Packages"

printf '==> all-only repositories, --fresh and refusals\n'
"$build" --out "$w/r3" --unsigned --deb "$w/libfoo_1.1.0_all.deb" >"$w/out" 2>&1
check "an all-only repo gets binary-all" \
  test -s "$w/r3/dists/stable/main/binary-all/Packages.gz"
check "an all-only repo declares Architectures: all" \
  grep -qx 'Architectures: all' "$w/r3/dists/stable/Release"
printf 'KEY\n' >"$w/r3/kodimans-panel-archive.asc"
rc=0
"$build" --out "$w/r3" --unsigned --fresh \
  --deb "$w/libfoo_1.1.0_all.deb" >"$w/out" 2>&1 || rc=$?
check "--fresh exits 0" test "$rc" -eq 0
check "--fresh removes the exported key file too" \
  test ! -f "$w/r3/kodimans-panel-archive.asc"
check "--fresh republishes the landing page" test -s "$w/r3/index.html"
check "--fresh rebuilds from a single package" \
  test "$(find "$w/r3/pool" -name '*.deb' | wc -l | tr -d ' ')" -eq 1
rc=0
"$build" --out "$w/r4" --unsigned --export-key \
  --deb "$w/libfoo_1.1.0_all.deb" >"$w/out" 2>&1 || rc=$?
check "--export-key with --unsigned exits 1" test "$rc" -eq 1
check "--export-key explains itself" \
  grep -q -- '--export-key needs a signing key' "$w/out"
# Signing is mandatory: without --unsigned and without a key the build stops.
rc=0
"$build" --out "$w/r5" --deb "$w/libfoo_1.1.0_all.deb" >"$w/out" 2>&1 || rc=$?
check "a build without gpg or key exits 1" test "$rc" -eq 1
check "the missing key is explained" \
  grep -qE 'gpg is required|no signing key' "$w/out"

printf '==> suite and component\n'
rc=0
"$build" --out "$w/r6" --unsigned --suite testing --component extra \
  --deb "$w/libfoo_1.1.0_all.deb" >"$w/out" 2>&1 || rc=$?
check "--suite/--component build exits 0" test "$rc" -eq 0
check "--suite/--component change the tree" \
  test -s "$w/r6/dists/testing/extra/binary-all/Packages.gz"
check "the client hint repeats suite and component" grep -q 'apt testing extra' "$w/out"

printf '==> the landing page\n'
# The published root is a plain `index.html`: `gh-pages` runs with `.nojekyll`,
# so nothing generates a directory listing, and the page used to exist only in
# the published branch - every rebuild replaced the tree and lost it.
check "the published root gets an index.html" test -s "$w/r2/index.html"
check "the landing page is world-readable" \
  test -n "$(find "$w/r2/index.html" -maxdepth 0 -perm -644)"
check "the landing page carries no JavaScript" \
  test -z "$(grep -i '<script' "$w/r2/index.html" || true)"
# It sits outside dists/: Release hashes the index, and apt must not fetch a
# document it never asked for.
check "the landing page stays out of Release" \
  test -z "$(grep 'index\.html' "$w/r2/dists/stable/Release" || true)"
# The template is looked up next to the script, not under the source root: a
# copy of build-repo.sh elsewhere still publishes the page, and a tree without
# the template fails loudly instead of shipping a 404 root.
cp "$w/libfoo_1.1.0_all.deb" "$w/iso/dist/"
rc=0
"$w/iso/packaging/apt/build-repo.sh" --out "$w/r8" --unsigned >"$w/out" 2>&1 || rc=$?
check "a missing landing-page template exits 1" test "$rc" -eq 1
check "the missing template is named" grep -q 'missing template' "$w/out"
cp "$root/packaging/apt/index.html" "$w/iso/packaging/apt/"
rc=0
"$w/iso/packaging/apt/build-repo.sh" --out "$w/r8" --unsigned >"$w/out" 2>&1 || rc=$?
check "a script outside the tree finds its template" test "$rc" -eq 0
check "an outside tree publishes the page" test -s "$w/r8/index.html"

printf '==> the installer\n'
# The one-liner the docs advertise fetches install.sh from this root, so it has
# to be in the published tree and executable - and it must stay out of Release
# for the same reason as index.html: apt fetches below dists/ only.
check "the published root gets install.sh" test -s "$w/r2/install.sh"
check "install.sh is executable" \
  test -n "$(find "$w/r2/install.sh" -maxdepth 0 -perm -755)"
check "install.sh stays out of Release" \
  test -z "$(grep 'install\.sh' "$w/r2/dists/stable/Release" || true)"
check "a tree without install.sh still builds" test -s "$w/r8/index.html"

printf '==> permissions\n'
# The tree is served by a webserver as another user. An operator with a strict
# umask must not end up publishing 0600 files: the signature would verify here
# and every client would see a 403 that apt reports as a failed connection.
rc=0
( umask 077
  "$build" --out "$w/r7" --unsigned --deb "$w/libfoo_1.1.0_all.deb" >"$w/out" 2>&1
) || rc=$?
check "a build under umask 077 exits 0" test "$rc" -eq 0
# `-perm -644` means "at least world-readable" and is portable to the BSD find
# of the machine this test also runs on; `ls -l | cut -c1-10` is not (SC2012).
check "Release is readable for the webserver" \
  test -n "$(find "$w/r7/dists/stable/Release" -maxdepth 0 -perm -644)"
check "Packages is readable for the webserver" \
  test -n "$(find "$w/r7/dists/stable/main/binary-all/Packages" -maxdepth 0 -perm -644)"
check "dists directories stay traversable" \
  test -n "$(find "$w/r7/dists/stable" -maxdepth 0 -perm -755)"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
