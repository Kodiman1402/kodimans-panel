#!/usr/bin/env bash
# Remove a throw-away kodimans-panel test VM together with its disks and the
# rendered cloud-init snippet.
#
# Run on the Proxmox host as root:
#
#   ./packaging/proxmox/destroy-vm.sh --vmid 902
#   ./packaging/proxmox/destroy-vm.sh --vmid 902 --snippets local --yes
#
# Safe to repeat: a missing VM is not an error, so a failed run can be cleaned
# up by simply calling the script again.
set -euo pipefail

vmid=""
snippets="local"
assume_yes=0

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}
step() { printf '\n==> %s\n' "$*"; }

usage() {
  cat <<'EOF'
usage: destroy-vm.sh --vmid N [options]

  --vmid N          VMID to remove (required)
  --snippets STORE  storage that holds the cloud-init snippet (local)
  --yes             do not ask for confirmation (needed without a TTY)
  -h, --help        this text
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --vmid) vmid=${2:?--vmid needs a value}; shift 2 ;;
    --snippets) snippets=${2:?--snippets needs a value}; shift 2 ;;
    --yes | -y) assume_yes=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[ -n "$vmid" ] || die "--vmid is required"
case "$vmid" in
  '' | *[!0-9]*) die "--vmid must be numeric, got: $vmid" ;;
esac
[ "$(id -u)" -eq 0 ] || die "run this on the Proxmox host as root"
command -v qm >/dev/null || die "qm not found - is this a Proxmox VE host?"

if qm status "$vmid" >/dev/null 2>&1; then
  name=$(qm config "$vmid" | sed -n 's/^name: //p')
  if [ "$assume_yes" -eq 0 ]; then
    [ -t 0 ] || die "no TTY; pass --yes to remove VM $vmid non-interactively"
    printf 'destroy VM %s (%s) including its disks? [y/N] ' "$vmid" "${name:-unnamed}"
    read -r answer
    case "$answer" in
      y | Y | yes | YES) ;;
      *) die "aborted" ;;
    esac
  fi
  if [ "$(qm status "$vmid" | awk '{ print $2 }')" = running ]; then
    step "stopping VM $vmid"
    qm stop "$vmid" --timeout 60 --skiplock >/dev/null 2>&1 || qm stop "$vmid" --skiplock >/dev/null 2>&1 || true
  fi
  step "destroying VM $vmid"
  qm destroy "$vmid" --purge --destroy-unreferenced-disks --skiplock >/dev/null
  echo "VM $vmid removed"
else
  echo "VM $vmid does not exist; nothing to destroy"
fi

snippet_file=$(pvesm path "$snippets:snippets/kodimans-$vmid-user.yaml" 2>/dev/null || true)
[ -n "$snippet_file" ] || snippet_file="/var/lib/vz/snippets/kodimans-$vmid-user.yaml"
if [ -e "$snippet_file" ]; then
  rm -f "$snippet_file"
  echo "removed $snippet_file"
fi
