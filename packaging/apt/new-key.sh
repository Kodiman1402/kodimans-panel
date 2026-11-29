#!/usr/bin/env bash
# Create the signing key for the APT repository.
#
#   ./packaging/apt/new-key.sh --home /root/.gnupg/panel-archive
#
# The key is created once per archive and then used by build-repo.sh. It is
# sign-only on purpose: it must never encrypt anything, and a key that only
# signs cannot be mistaken for a key that protects secrets.
#
# Keep a backup of the keyring (the .rev file too): losing it means clients
# must re-import a new key by hand, and an expired or revoked key makes every
# `apt-get update` fail until the operator ships a new one.
set -euo pipefail

export LC_ALL=C

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

name="Kodimans Server Panel Archive"
email="Kodiman1402@users.noreply.github.com"
# Deliberately not ${GNUPGHOME:-...}: an exported GNUPGHOME is usually the
# operator's own keyring, and the archive key must never end up in there.
home=$HOME/.gnupg/kodimans-panel-archive
expire=3y
algo=ed25519
passphrase_file=""
force=0
out="$root/dist/apt/kodimans-panel-archive.asc"

while [ $# -gt 0 ]; do
  case $1 in
    --home) home=${2:?--home needs a directory}; shift 2 ;;
    --name) name=${2:?--name needs a value}; shift 2 ;;
    --email) email=${2:?--email needs a value}; shift 2 ;;
    --expire) expire=${2:?--expire needs a value like 3y}; shift 2 ;;
    --algo)
      algo=${2:?--algo needs ed25519 or rsa4096}
      shift 2
      ;;
    --passphrase-file) passphrase_file=${2:?--passphrase-file needs a file}; shift 2 ;;
    --out) out=${2:?--out needs a file}; shift 2 ;;
    --force) force=1; shift ;;
    --help | -h)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "unknown argument: $1 (see --help)" >&2
      exit 1
      ;;
  esac
done

case $algo in
  ed25519) key_type="ed25519 sign $expire" ;;
  rsa4096) key_type="rsa4096 sign $expire" ;;
  *)
    echo "--algo is ed25519 or rsa4096, not '$algo'" >&2
    exit 1
    ;;
esac

command -v gpg >/dev/null || {
  echo "gpg is required (apt install gnupg)" >&2
  exit 1
}

# 0700: gpg refuses a world-readable home, and the private key inside is the
# only thing standing between a client and a swapped package.
install -d -m 0700 "$home"
uid="$name <$email>"

if gpg --homedir "$home" --list-keys "$email" >/dev/null 2>&1; then
  echo "a key for $email already exists in $home:" >&2
  gpg --homedir "$home" --list-keys --with-colons "$email" |
    awk -F: '$1 == "fpr" { print "  " $10; exit }' >&2
  echo "refusing to create a second one; remove it first or pass --email" >&2
  exit 1
fi

args=(--homedir "$home" --batch --pinentry-mode loopback)
if [ -n "$passphrase_file" ]; then
  [ -s "$passphrase_file" ] || {
    echo "passphrase file is empty: $passphrase_file" >&2
    exit 1
  }
  args+=(--passphrase-file "$passphrase_file")
else
  echo "warning: creating a key without a passphrase (use --passphrase-file" >&2
  echo "         for the real archive key)" >&2
  args+=(--passphrase '')
fi

echo "==> generating a sign-only key in $home"
# shellcheck disable=SC2086  # key_type is three words by construction
gpg ${args[@]+"${args[@]}"} --quick-generate-key "$uid" $key_type

fpr=$(gpg --homedir "$home" --list-keys --with-colons "$email" |
  awk -F: '$1 == "fpr" { print $10; exit }')
[ -n "$fpr" ] || {
  echo "could not read the fingerprint of the new key" >&2
  exit 1
}

mkdir -p "$(dirname "$out")"
# Export into a temporary file and only then move it into place. The default
# target is the key that clients already hold, so a throw-away keyring used for
# a test must never replace it silently: the repository would still verify here
# and every client would refuse it with NO_PUBKEY after the upload.
export_tmp="$out.tmp.$$"
trap 'rm -f "$export_tmp"' EXIT
gpg --homedir "$home" --armor --export "$fpr" > "$export_tmp"
if [ -s "$out" ] && ! cmp -s "$export_tmp" "$out"; then
  previous=$(gpg --show-keys --with-colons "$out" 2>/dev/null |
    awk -F: '$1 == "fpr" { print $10; exit }')
  if [ "$force" -ne 1 ]; then
    echo "$out already holds a different key" >&2
    echo "  there:     ${previous:-unreadable}" >&2
    echo "  new:       $fpr" >&2
    echo "clients that imported the old key would reject the repository." >&2
    echo "re-run with --force to replace it anyway." >&2
    exit 1
  fi
  echo "warning: replacing the public key in $out" >&2
  echo "  was: ${previous:-unreadable}" >&2
  echo "  now: $fpr" >&2
fi
mv "$export_tmp" "$out"
chmod 0644 "$out"

gpg --homedir "$home" --fingerprint "$fpr"
echo
echo "fingerprint: $fpr"
echo "public key:  $out"
echo
echo "the key expires in $expire; before that, extend it with"
echo "  gpg --homedir $home --quick-set-expire $fpr $expire"
echo "and re-export the public key with the build-repo.sh run below."
echo
echo "sign the repository with:"
echo "  APT_GPG_HOME=$home APT_GPG_KEY=$fpr ./packaging/apt/build-repo.sh --export-key"
