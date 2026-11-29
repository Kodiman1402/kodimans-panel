#!/usr/bin/env bash
# Provision a throw-away Ubuntu 24.04 VM on Proxmox VE for testing
# kodimans-panel.
#
# Run on the Proxmox host as root:
#
#   ./packaging/proxmox/create-vm.sh --vmid 902 --storage local-lvm \
#     --snippets local --ssh-key /root/.ssh/authorized_keys
#
# The script downloads the Ubuntu cloud image (cached under
# /var/lib/vz/template/iso), verifies its SHA256 checksum, imports it as
# scsi0, attaches a cloud-init drive whose user-data comes from
# cloud-init/user-data.tmpl and starts the guest. cloud-init installs nginx,
# git, openssl, qemu-guest-agent and the build dependencies, and creates the
# user "ubuntu" with the given SSH keys and passwordless sudo.
#
# It refuses to touch an existing VMID and removes the half-built VM again if
# a later step fails, so a retry always starts from scratch. Delete the VM
# with destroy-vm.sh; the next step after creation is push-and-test.sh from
# your workstation.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

vmid=""
name="kodimans-test"
storage="local-lvm"
snippets="local"
bridge="vmbr0"
cores=4
memory=4096
disk=20G
image=""
image_dir="/var/lib/vz/template/iso"
ssh_keys=()
start=1
wait_secs=300
verify=1

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}
warn() { printf 'warning: %s\n' "$*" >&2; }
step() { printf '\n==> %s\n' "$*"; }

usage() {
  cat <<'EOF'
usage: create-vm.sh --vmid N [options]

  --vmid N            free VMID on this node (required)
  --name NAME         VM name and hostname                (kodimans-test)
  --storage STORE     storage for the VM disk             (local-lvm)
  --snippets STORE    storage with snippets enabled        (local)
  --bridge BRIDGE     network bridge                      (vmbr0)
  --cores N           vCPUs                                (4)
  --memory MB         RAM in MiB                           (4096)
  --disk SIZE         disk size, only grows the image      (20G)
  --image FILE        local cloud image, skips download and checksum
  --image-dir DIR     download cache  (/var/lib/vz/template/iso)
  --ssh-key FILE      public key file, repeatable
                      (default: /root/.ssh/authorized_keys)
  --no-start          create the VM but do not boot it
  --wait SECONDS      how long to wait for the guest agent IP (300)
  --no-checksum       skip SHA256 verification of the image
  -h, --help          this text

Enable snippets once per storage if the check fails:
  pvesm set local --content iso,vztmpl,backup,snippets
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --vmid) vmid=${2:?--vmid needs a value}; shift 2 ;;
    --name) name=${2:?--name needs a value}; shift 2 ;;
    --storage) storage=${2:?--storage needs a value}; shift 2 ;;
    --snippets) snippets=${2:?--snippets needs a value}; shift 2 ;;
    --bridge) bridge=${2:?--bridge needs a value}; shift 2 ;;
    --cores) cores=${2:?--cores needs a value}; shift 2 ;;
    --memory) memory=${2:?--memory needs a value}; shift 2 ;;
    --disk) disk=${2:?--disk needs a value}; shift 2 ;;
    --image) image=${2:?--image needs a value}; shift 2 ;;
    --image-dir) image_dir=${2:?--image-dir needs a value}; shift 2 ;;
    --ssh-key) ssh_keys+=("${2:?--ssh-key needs a value}"); shift 2 ;;
    --wait) wait_secs=${2:?--wait needs a value}; shift 2 ;;
    --no-start) start=0; shift ;;
    --no-checksum) verify=0; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[ -n "$vmid" ] || die "--vmid is required"
case "$vmid" in
  '' | *[!0-9]*) die "--vmid must be numeric, got: $vmid" ;;
esac
[ "$vmid" -ge 100 ] || die "--vmid must be >= 100 (PVE reserves 1-99)"

[ "$(id -u)" -eq 0 ] || die "run this on the Proxmox host as root"
for tool in qm pvesm sha256sum curl awk; do
  command -v "$tool" >/dev/null || die "$tool not found - is this a Proxmox VE host?"
done

if qm status "$vmid" >/dev/null 2>&1; then
  die "VM $vmid already exists; pick another VMID or run destroy-vm.sh --vmid $vmid"
fi

snippet_vol="$snippets:snippets/kodimans-$vmid-user.yaml"
snippet_file=$(pvesm path "$snippet_vol" 2>/dev/null || true)
if [ -z "$snippet_file" ]; then
  if [ "$snippets" = local ]; then
    snippet_file="/var/lib/vz/snippets/kodimans-$vmid-user.yaml"
  else
    die "cannot resolve a path for $snippet_vol; is '$snippets' a directory storage?"
  fi
fi

# Match the storage name inside awk on purpose: `pvesm ... | grep -q` would
# kill pvesm's writer with SIGPIPE on a hit and `pipefail` would then report a
# perfectly enabled storage as disabled.
if ! pvesm status --content snippets 2>/dev/null \
  | awk -v want="$snippets" 'NR > 1 && $1 == want { found = 1 } END { exit !found }'; then
  die "storage '$snippets' has snippets disabled; enable it with:
  pvesm set $snippets --content iso,vztmpl,backup,snippets"
fi

if [ "${#ssh_keys[@]}" -eq 0 ]; then
  for candidate in /root/.ssh/authorized_keys "${HOME:-/root}/.ssh/authorized_keys"; do
    if [ -s "$candidate" ]; then
      ssh_keys+=("$candidate")
      break
    fi
  done
fi
[ "${#ssh_keys[@]}" -gt 0 ] || die "no SSH key found; pass --ssh-key FILE (the VM has no password login)"
for key_file in "${ssh_keys[@]}"; do
  [ -r "$key_file" ] || die "cannot read SSH key file: $key_file"
done

case $(uname -m) in
  x86_64 | amd64) image_arch=amd64 ;;
  aarch64 | arm64) image_arch=arm64 ;;
  *) die "unsupported host architecture: $(uname -m)" ;;
esac

image_name="noble-server-cloudimg-$image_arch.img"
image_base="https://cloud-images.ubuntu.com/noble/current"

if [ -n "$image" ]; then
  # A caller-supplied image is used as-is: the published SHA256SUMS only
  # covers the file names above.
  verify=0
else
  image="$image_dir/$image_name"
  install -d "$image_dir"
  if [ ! -f "$image" ]; then
    step "downloading $image_base/$image_name"
    curl -fsSL --retry 3 --retry-delay 2 -o "$image.part" "$image_base/$image_name"
    mv "$image.part" "$image"
  fi
fi
[ -f "$image" ] || die "cloud image not found: $image"

if [ "$verify" -eq 1 ]; then
  step "verifying the checksum of $(basename "$image")"
  sums="$image_dir/SHA256SUMS"
  curl -fsSL --retry 3 -o "$sums" "$image_base/SHA256SUMS" \
    || die "cannot download $image_base/SHA256SUMS (use --no-checksum to skip)"
  expected=$(awk -v f="$(basename "$image")" '{ n = $2; sub(/^\*/, "", n) } n == f { print $1; exit }' "$sums")
  [ -n "$expected" ] || die "no checksum for $(basename "$image") in $sums"
  actual=$(sha256sum "$image" | awk '{ print $1 }')
  [ "$actual" = "$expected" ] || die "checksum mismatch for $image (expected $expected, got $actual)"
fi

keys_file=$(mktemp "${TMPDIR:-/tmp}/kodimans-keys.XXXXXX")
for key_file in "${ssh_keys[@]}"; do
  while IFS= read -r line; do
    case "$line" in
      '' | '#'*) continue ;;
    esac
    case "$line" in
      ssh-* | ecdsa-* | sk-*) ;;
      *)
        warn "skipping a line in $key_file that is not an SSH public key"
        continue
        ;;
    esac
    printf '      - "%s"\n' "$line" >>"$keys_file"
  done <"$key_file"
done
[ -s "$keys_file" ] || {
  rm -f "$keys_file"
  die "none of the key files contains an SSH public key"
}

step "rendering cloud-init user-data to $snippet_file"
install -d "$(dirname "$snippet_file")"
awk -v host="$name" -v keys="$keys_file" '
  /^@@SSH_KEYS@@$/ { while ((getline line < keys) > 0) print line; next }
  { gsub(/@@HOSTNAME@@/, host); print }
' "$here/cloud-init/user-data.tmpl" >"$snippet_file"
rm -f "$keys_file"
grep -q '^#cloud-config' "$snippet_file" || die "rendered user-data lost its #cloud-config header"
if ! grep -q '^      - "ssh-' "$snippet_file"; then
  warn "no ssh-* key made it into the user-data - check --ssh-key"
fi

created=0
on_error() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ] && [ "$created" -eq 1 ]; then
    warn "creation failed; removing the incomplete VM $vmid again"
    qm stop "$vmid" --skiplock >/dev/null 2>&1 || true
    qm destroy "$vmid" --purge --destroy-unreferenced-disks --skiplock >/dev/null 2>&1 || true
    rm -f "$snippet_file"
  fi
  exit "$rc"
}
trap on_error EXIT

step "creating VM $vmid ($name, ${cores} vCPU, ${memory} MiB, $disk)"
qm create "$vmid" \
  --name "$name" \
  --ostype l26 \
  --memory "$memory" \
  --cores "$cores" \
  --cpu host \
  --scsihw virtio-scsi-single \
  --net0 "virtio,bridge=$bridge" \
  --agent "enabled=1" \
  --serial0 socket \
  --vga serial0 \
  --onboot 0 \
  --protection 0 >/dev/null
created=1

step "importing $(basename "$image") into $storage"
qm importdisk "$vmid" "$image" "$storage" >/dev/null
unused=$(qm config "$vmid" | sed -n 's/^unused0: //p')
[ -n "$unused" ] || die "importdisk left no unused disk behind"
qm set "$vmid" --scsi0 "$unused,discard=on,ssd=1" >/dev/null

step "resizing scsi0 to $disk"
qm resize "$vmid" scsi0 "$disk" >/dev/null

step "attaching the cloud-init drive"
qm set "$vmid" \
  --ide2 "$storage:cloudinit" \
  --boot "order=scsi0" \
  --citype nocloud \
  --ciupgrade 0 \
  --ipconfig0 "ip=dhcp" \
  --cicustom "user=$snippet_vol" >/dev/null
qm cloudinit update "$vmid" >/dev/null

guest_ip() {
  qm guest cmd "$vmid" network-get-interfaces 2>/dev/null \
    | grep -o '"ip-address"[[:space:]]*:[[:space:]]*"[0-9.]*"' \
    | sed 's/.*"\([0-9.]*\)"/\1/' \
    | grep -v '^127\.' \
    | head -n1 || true
}

ip=""
if [ "$start" -eq 1 ]; then
  step "starting VM $vmid"
  qm start "$vmid" >/dev/null
  step "waiting up to ${wait_secs}s for the guest agent IP"
  deadline=$((SECONDS + wait_secs))
  while [ "$SECONDS" -lt "$deadline" ]; do
    ip=$(guest_ip)
    [ -n "$ip" ] && break
    sleep 5
  done
fi

echo
qm config "$vmid" | grep -E '^(name|memory|cores|net0|scsi0|ide2|boot|agent|serial0):' | sed 's/^/  /'
echo
if [ "$start" -eq 0 ]; then
  echo "VM $vmid created but not started. Start it with: qm start $vmid"
elif [ -z "$ip" ]; then
  warn "no IP from the guest agent yet; check the console with: qm terminal $vmid"
  echo "once the VM is up, run from your workstation:"
  echo "  ./packaging/proxmox/push-and-test.sh --host ubuntu@<vm-ip> --source"
else
  echo "VM $vmid is up at $ip (user ubuntu, key-only login). Next, from your workstation:"
  echo
  echo "  ./packaging/proxmox/push-and-test.sh --host ubuntu@$ip --source"
  echo
  echo "or, with a matching .deb:"
  echo "  ./packaging/proxmox/push-and-test.sh --host ubuntu@$ip --deb dist/kodimans-panel_*.deb"
fi
echo
echo "remove the VM again with: ./packaging/proxmox/destroy-vm.sh --vmid $vmid"
