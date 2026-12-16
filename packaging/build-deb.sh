#!/usr/bin/env bash
# Build an installable kodimans-panel .deb from this workspace.
#
#   ./packaging/build-deb.sh              # version from Cargo.toml
#   PKG_VERSION=0.1.0-rc1 ./packaging/build-deb.sh
#
# Needs cargo (workspace checkout), dpkg-deb (apt install dpkg-dev) and Linux.
# No network access is required beyond the cargo cache: the script does not use
# cargo-deb or any Debian build helper.
#
# Linux only on purpose: `cargo build` on macOS produces Mach-O binaries and
# `dpkg-deb` (there via `brew install dpkg`) packs them into a Debian package
# without a word. Such a .deb cannot be installed on Ubuntu - `dist/` held one
# from the 0.1.2 preparation, complete with the old maintainer address. Build in
# the test VM (packaging/proxmox) or in CI instead.
set -euo pipefail

# `dpkg-deb --build` refuses a staging tree whose mode is outside 0755..0775.
# Under an operator umask of 077 the staging directory would be 0700 and the
# build would die with "control directory has bad permissions", which points
# nowhere. Package contents are meant to be world-readable anyway.
umask 022

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

# Before anything else: this script packs ELF binaries, so it only makes sense
# where those are produced. The check exists because the opposite happened once.
case $(uname -s) in
  Linux) ;;
  *)
    echo "this builds a Debian package and must run on Linux; on $(uname -s)" >&2
    echo "on macOS cargo builds Mach-O binaries and dpkg-deb packs them anyway." >&2
    echo "Use the test VM (packaging/proxmox) or CI - see packaging/README.md." >&2
    exit 1
    ;;
esac

pkg=kodimans-panel
out="$root/dist"
# `sed -n 1p` reads the whole stream (unlike `head -n1`, which can kill the
# writer with SIGPIPE and make `pipefail` abort this script).
from_cargo=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | sed -n '1p')
# `PKG_VERSION` is the documented override. A `VERSION` inherited from the
# environment is only honoured when it looks like a version: Ubuntu's
# /etc/os-release defines `VERSION=24.04.5 LTS (Noble Numbat)`, and a script
# that sources it (packaging/proxmox/vm-bootstrap.sh) exported it, which once
# produced a package named after the distribution.
version=${PKG_VERSION:-}
if [ -z "$version" ]; then
  case ${VERSION:-} in
    '' | *[!0-9A-Za-z.+~:-]*) version=$from_cargo ;;
    *) version=$VERSION ;;
  esac
fi
if [ -z "$version" ]; then
  echo "cannot read the version from Cargo.toml; set PKG_VERSION=x.y.z" >&2
  exit 1
fi
case "$version" in
  *[!0-9A-Za-z.+~:-]*)
    echo "version '$version' is not a valid Debian version" >&2
    exit 1
    ;;
esac

# The binaries report the version compiled into them (Cargo.toml); the package
# label comes from PKG_VERSION. In Debian notation everything after the last
# '-' or '+' is a revision, so only a differing upstream part is suspicious:
# then `apt` believes the package is newer than the code inside it.
revision_free=${version%%[-+]*}
if [ -n "$from_cargo" ] && [ "$revision_free" != "$from_cargo" ]; then
  echo "warning: package ${version}, but the binaries report ${from_cargo}" >&2
  echo "         (only revisions after '-' or '+' are free; bump Cargo.toml" >&2
  echo "          when the code changes, e.g. 0.1.3 or 0.1.2+lifecycle.1)" >&2
fi

case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *)
    echo "unsupported architecture: $(uname -m)" >&2
    exit 1
    ;;
esac

for tool in cargo dpkg-deb; do
  command -v "$tool" >/dev/null \
    || {
      echo "$tool is required (apt install dpkg-dev / brew install dpkg)" >&2
      exit 1
    }
done

stage="$root/target/deb/${pkg}_${version}_${arch}"
deb="$out/${pkg}_${version}_${arch}.deb"

echo "==> building ${pkg} ${version} (${arch})"
cargo build --release --locked -p paneld -p panel-web -p panel-cli

echo "==> staging $stage"
rm -rf "$stage"
install -d \
  "$stage/DEBIAN" \
  "$stage/usr/bin" \
  "$stage/usr/lib/systemd/system" \
  "$stage/usr/lib/sysusers.d" \
  "$stage/usr/lib/$pkg" \
  "$stage/etc/kodimans" \
  "$stage/usr/share/doc/$pkg"

for bin in paneld panel-web panelctl; do
  install -m 0755 "target/release/$bin" "$stage/usr/bin/$bin"
done

# Admin helpers, deliberately not in $PATH: /usr/lib/<paket>/ is where Debian
# puts scripts that nothing else calls.
install -m 0755 packaging/bin/panel-backup "$stage/usr/lib/$pkg/panel-backup"
install -m 0755 packaging/bin/panel-cert-check "$stage/usr/lib/$pkg/panel-cert-check"
install -m 0755 packaging/bin/kodimans-ddns "$stage/usr/lib/$pkg/kodimans-ddns"
install -d -m 0755 "$stage/usr/lib/$pkg/apps"
install -m 0644 packaging/apps/{manager,lan,dockhand,hermes,openclaw}.py "$stage/usr/lib/$pkg/apps/"

install -m 0644 packaging/systemd/kodimans-lan@.service "$stage/usr/lib/systemd/system/"
install -m 0644 packaging/systemd/paneld.service \
  packaging/systemd/panel-web.service \
  packaging/systemd/panel-backup.service \
  packaging/systemd/panel-backup.timer \
  packaging/systemd/panel-cert-check.service \
  packaging/systemd/panel-cert-check.timer \
  packaging/systemd/kodimans-ddns.service \
  packaging/systemd/kodimans-ddns.timer "$stage/usr/lib/systemd/system/"
install -m 0644 packaging/sysusers/kodimans-panel.conf \
  "$stage/usr/lib/sysusers.d/kodimans-panel.conf"
# 0640 root:kodimans is what panel-web needs to read the config; the postinst
# sets the ownership, dpkg only transports the mode.
install -m 0640 packaging/etc/panel.toml "$stage/etc/kodimans/panel.toml"

install -m 0644 README.md "$stage/usr/share/doc/$pkg/README.md"
# Vorlage für den Reverse Proxy der UI. Nur Beispiel, kein Conffile und nicht
# aktiviert: welcher Port/welche Domain gilt, entscheidet der Betreiber.
# Ablage unter /usr/share/<pkg>, nicht unter /usr/share/doc: Basisimages
# (ubuntu-base, Docker) blenden /usr/share/doc per dpkg.cfg.d/excludes aus, und
# der Erstlauf braucht die Vorlage. Der alte Pfad bleibt als Symlink, damit
# Verweise aus älteren Anleitungen weiter aufgehen; beim Upgrade von <= 0.4.1
# kann dpkg ihn nicht anlegen (das Verzeichnis der alten Version ist beim
# Entpacken noch da) - `postinst` setzt ihn dort nach.
install -d "$stage/usr/share/$pkg/examples"
install -m 0644 packaging/etc/nginx/kodimans-panel-ui.conf \
  packaging/etc/nginx/kodimans-panel-ui-tls.conf \
  "$stage/usr/share/$pkg/examples/"
# fail2ban-Filter und -Jail für das Login. Ebenfalls nur Beispiel: fail2ban ist
# eine eigene Entscheidung, muss installiert sein und bannt Adressen, was auf
# einem fremden Rechner niemand unbeabsichtigt bekommen soll.
install -d "$stage/usr/share/$pkg/examples/fail2ban"
install -m 0644 packaging/etc/fail2ban/filter.d/kodimans-panel-login.conf \
  "$stage/usr/share/$pkg/examples/fail2ban/"
install -m 0644 packaging/etc/fail2ban/jail.d/kodimans-panel-login.local \
  "$stage/usr/share/$pkg/examples/fail2ban/"
ln -s "../../$pkg/examples" "$stage/usr/share/doc/$pkg/examples"
# Which manuals end up in the package decides how the README refers to them
# (see the block below); collected here, used there.
docs_shipped=""
for doc in CHANGELOG.md docs/OFFEN.md docs/INSTALL-UBUNTU.md docs/ARCHITECTURE.md \
  docs/SECURITY.md LICENSE-MIT LICENSE-APACHE; do
  [ -f "$doc" ] || continue
  install -m 0644 "$doc" "$stage/usr/share/doc/$pkg/$(basename "$doc")"
  docs_shipped="$docs_shipped $(basename "$doc")"
done

# Debian puts the manuals flat next to the README, the workspace keeps them under
# docs/. Every reference in the README reads [`docs/NAME`](docs/NAME) - or, in
# prose and without a link, `docs/NAME`. In the package that path does not exist,
# so those links are dead - and shipping half a megabyte of manuals only to
# satisfy README links is not what this package is for. The reference therefore
# becomes plain code text: without the directory for a manual that is shipped
# (the file sits beside it), unchanged with `docs/` for the ones the package
# leaves out (ROADMAP, RELEASE, FUNKTIONEN, PLAN-WELLE-*, ABNAHME-*, WORKLOG).
# The name stays readable, the dead link does not.
docdir="$stage/usr/share/doc/$pkg"
readme="$docdir/README.md"
readme_links=$(grep -c '](docs/' "$readme" || true)
readme_tmp="$readme.tmp"
# Keep the small button graphics available offline. Link the full-size gallery
# to the release sources so it does not add several MB to every package.
install -d -m 0755 "$docdir/buttons"
install -m 0644 docs/handbuch/*.svg "$docdir/buttons/"
sed -E -e 's@][(]docs/handbuch/([a-z0-9-]+\.svg)[)]@](buttons/\1)@g' \
  -e "s@][(]docs/handbuch/screenshots/([a-z0-9-]+\.png)[)]@](https://raw.githubusercontent.com/Kodiman1402/kodimans-panel/v$from_cargo/docs/handbuch/screenshots/\1)@g" \
  "$readme" >"$readme_tmp"
mv "$readme_tmp" "$readme"
for name in $docs_shipped; do
  sed -E "s|\[[^]]*docs/${name}[^]]*\][(]docs/${name}(#[A-Za-z0-9._-]+)?[)]|\`$name\`|g" \
    "$readme" >"$readme_tmp"
  mv "$readme_tmp" "$readme"
done
# shellcheck disable=SC2016  # \1 is a sed back-reference, not a shell variable
sed -E 's|\[[^]]*`(docs/[A-Za-z0-9._-]+\.md)`[^]]*\][(]docs/[A-Za-z0-9._-]+\.md(#[A-Za-z0-9._-]+)?[)]|`\1`|g' \
  "$readme" >"$readme_tmp"
mv "$readme_tmp" "$readme"
# Prose names a manual without linking it ("described in
# `docs/ARCHITECTURE.md`"), which none of the link patterns above ever sees. For
# a shipped manual the directory has to go here too - the file lies beside the
# README, so `docs/ARCHITECTURE.md` would name a path the package does not have
# while the link to the same manual a page earlier reads `ARCHITECTURE.md`.
readme_spans=0
for name in $docs_shipped; do
  found=$(grep -c -F "\`docs/${name}\`" "$readme" || true)
  readme_spans=$((readme_spans + found))
  sed "s|\`docs/${name}\`|\`${name}\`|g" "$readme" >"$readme_tmp"
  mv "$readme_tmp" "$readme"
done
# A README that still points into docs/ would be installed as-is; fail the build
# instead of shipping it silently. The second loop covers the prose form, which
# the link pattern cannot see: a shipped manual must not keep the prefix.
if grep -q '](docs/' "$readme"; then
  echo "README still links into docs/ - extend the patterns in this script" >&2
  exit 1
fi
for name in $docs_shipped; do
  if grep -q -F "\`docs/${name}\`" "$readme"; then
    echo "README still names \`docs/${name}\` - the file ships beside it" >&2
    exit 1
  fi
done
links_word="links"
if [ "$readme_links" = 1 ]; then links_word="link"; fi
spans_word="references"
if [ "$readme_spans" = 1 ]; then spans_word="reference"; fi
echo "==> README: ${readme_links} ${links_word} to docs/ rewritten," \
  "${readme_spans} prose ${spans_word} shortened for the package"

install -m 0755 packaging/debian/postinst "$stage/DEBIAN/postinst"
install -m 0755 packaging/debian/prerm "$stage/DEBIAN/prerm"
install -m 0755 packaging/debian/postrm "$stage/DEBIAN/postrm"

printf '/etc/kodimans/panel.toml\n' > "$stage/DEBIAN/conffiles"

size=$(( $(du -sk "$stage" | cut -f1) - $(du -sk "$stage/DEBIAN" | cut -f1) ))
sed -e "s/@VERSION@/$version/" \
  -e "s/@ARCH@/$arch/" \
  -e "s/@SIZE@/$size/" \
  packaging/debian/control.in > "$stage/DEBIAN/control"

if command -v md5sum >/dev/null 2>&1; then
  (cd "$stage" && find . -path ./DEBIAN -prune -o -type f -print | sed 's|^\./||' \
    | sort | xargs md5sum > DEBIAN/md5sums)
fi

mkdir -p "$out"
echo "==> packing $deb"
rm -f "$deb"
dpkg-deb --root-owner-group --build "$stage" "$deb" >/dev/null

dpkg-deb --info "$deb"
echo
echo "install with: sudo dpkg -i $deb"
