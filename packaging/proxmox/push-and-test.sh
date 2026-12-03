#!/usr/bin/env bash
# Install kodimans-panel in the Proxmox test VM and run the smoke test.
#
# Runs on your workstation (macOS or Linux), not on the Proxmox host:
#
#   ./packaging/proxmox/push-and-test.sh --host ubuntu@203.0.113.50 --source
#   ./packaging/proxmox/push-and-test.sh --host ubuntu@203.0.113.50 \
#     --deb dist/kodimans-panel_0.1.2_amd64.deb
#
# --source packs the workspace (tracked plus untracked, non-ignored files),
# copies it into the VM, installs a Rust toolchain there and builds the .deb in
# the guest. Use it whenever the workstation architecture differs from the VM
# (arm64 Mac -> amd64 VM); it is also the only way to test uncommitted code.
#
# --deb copies a package that was built for the guest architecture. Without
# either flag the newest dist/*.deb is used if its architecture matches, and
# --source otherwise.
#
# With --pve root@proxmox --vmid 902 the script takes a snapshot before
# installing and rolls back to it when the test fails, so a second run starts
# from a pristine guest.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

target=""
deb=""
mode=""
version=""
key=""
wait_secs=600
keep=0
run_smoke=1
run_verify=1
run_drill=1
pve=""
vmid=""
snapshot=1
snapname="kodimans-pre-test"

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}
warn() { printf 'warning: %s\n' "$*" >&2; }
step() { printf '\n==> %s\n' "$*"; }

usage() {
  cat <<'EOF'
usage: push-and-test.sh --host user@ip [options]

  --host USER@IP     SSH target in the test VM (required)
  --source           build the .deb inside the VM from the workspace
  --version X.Y.Z    build the in-VM package with this version (--source only);
                     needed when the guest already has a higher version, because
                     apt refuses to install a downgrade
  --deb FILE         install this .deb (architecture must match the VM)
  --key FILE         SSH identity for the guest and the Proxmox host
  --wait SECONDS     wait this long for SSH (600)
  --pve USER@HOST    Proxmox host for snapshot/rollback
  --vmid N           VMID of the test VM on that host
  --no-snapshot      never take a snapshot, even with --pve/--vmid
  --skip-smoke       install and start only
  --skip-verify      skip verify-vm.sh after the smoke test
  --skip-drill       skip uptime-drill.sh (it kills nginx.service on purpose)
  --keep             leave the copied files in the guest's /tmp
  -h, --help         this text
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --host) target=${2:?--host needs a value}; shift 2 ;;
    --deb) deb=${2:?--deb needs a value}; shift 2 ;;
    --source) mode=source; shift ;;
    --version) version=${2:?--version needs a value}; shift 2 ;;
    --key) key=${2:?--key needs a value}; shift 2 ;;
    --wait) wait_secs=${2:?--wait needs a value}; shift 2 ;;
    --pve) pve=${2:?--pve needs a value}; shift 2 ;;
    --vmid) vmid=${2:?--vmid needs a value}; shift 2 ;;
    --no-snapshot) snapshot=0; shift ;;
    --skip-smoke) run_smoke=0; shift ;;
    --skip-verify) run_verify=0; shift ;;
    --skip-drill) run_drill=0; shift ;;
    --keep) keep=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[ -n "$target" ] || die "--host user@ip is required"
case "$target" in
  *@*) ;;
  *) die "--host must look like user@ip, got: $target" ;;
esac
for tool in ssh scp tar; do
  command -v "$tool" >/dev/null || die "$tool is required"
done
if [ "$snapshot" -eq 1 ] && { [ -z "$pve" ] || [ -z "$vmid" ]; }; then
  snapshot=0
fi

ssh_opts=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 -o BatchMode=yes)
# The in-VM build keeps the connection idle for a quarter of an hour; without
# keepalives a NAT in between may drop the mapping and the log just stops
# (observed once: no output after the build started, while the guest kept
# working). ServerAliveInterval turns that into a clear "connection closed".
ssh_opts+=(-o ServerAliveInterval=30 -o ServerAliveCountMax=120)
if [ -n "$key" ]; then
  [ -f "$key" ] || die "no such key file: $key"
  ssh_opts+=(-i "$key")
fi
# The remote commands are built locally on purpose (paths, mode, flags), so
# SC2029 ("expands on the client side") is intended here.
# shellcheck disable=SC2029
on_vm() { ssh "${ssh_opts[@]}" "$target" "$@"; }
# A second variant that forces a pty on the guest. Its stdio is line buffered,
# so every line reaches the caller while the step is still running — a plain
# pipe is block buffered, and that is why the log sat at 76 bytes on 3.12.2026
# while the guest kept building. `sudo -n` goes with it: with a pty an
# unconfigured sudo would sit there asking for a password instead of failing.
# shellcheck disable=SC2029
on_vm_tty() { ssh -tt "${ssh_opts[@]}" "$target" "$@"; }
# shellcheck disable=SC2029
on_pve() { ssh "${ssh_opts[@]}" "$pve" "$@"; }

step "waiting up to ${wait_secs}s for SSH on $target"
deadline=$((SECONDS + wait_secs))
ssh_err=$(mktemp "${TMPDIR:-/tmp}/kodimans-ssh.XXXXXX")
until on_vm true 2>"$ssh_err"; do
  if grep -qi 'permission denied' "$ssh_err"; then
    rm -f "$ssh_err"
    die "SSH authentication for $target failed; the key must match the one injected at create-vm.sh"
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    sed 's/^/  ssh: /' "$ssh_err" >&2 || true
    rm -f "$ssh_err"
    die "SSH to $target did not come up; check 'qm terminal <vmid>' on the Proxmox host"
  fi
  sleep 5
done
rm -f "$ssh_err"

remote_arch=$(on_vm 'dpkg --print-architecture')
printf '  guest architecture: %s\n' "$remote_arch"

pkg_arch() {
  if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -f "$1" Architecture
  else
    echo unknown
  fi
}

newest_deb() {
  local best="" f
  for f in "$root"/dist/kodimans-panel_*.deb; do
    [ -f "$f" ] || continue
    if [ -z "$best" ] || [ "$f" -nt "$best" ]; then
      best=$f
    fi
  done
  printf '%s' "$best"
}

# The guest build is the first time this code is compiled for Linux: a missing
# `cfg(target_os = "linux")` guard, a typo in a systemd path or a crate that
# only builds on Linux costs a full guest build (15+ minutes) before anyone sees
# it. Check locally against a Linux target when one is installed; say so plainly
# when it is not, instead of letting the macOS build look like proof.
linux_preflight() {
  local tgt=x86_64-unknown-linux-gnu installed
  step "Linux pre-flight ($tgt)"
  if ! command -v cargo >/dev/null 2>&1; then
    warn "cargo is not installed here - the guest build is the first Linux compile"
    return
  fi
  installed=$(rustup target list --installed 2>/dev/null || true)
  if ! printf '%s\n' "$installed" | grep -qx "$tgt"; then
    warn "$tgt is not installed here (rustup target add $tgt) - the guest build"
    warn "is the first Linux compile, so Linux-only errors surface after 15 minutes"
    return
  fi
  # check, not build: no linker for the target is needed and it is a minute
  # instead of a quarter of an hour.
  cargo check --workspace --all-targets --target "$tgt" \
    || die "cargo check for $tgt failed - fix that before spending a guest build"
  printf '  %s check passed\n' "$tgt"
}

pack_workspace() {
  linux_preflight
  step "packing the workspace"
  payload="$root/target/vm-test/panel-src.tar.gz"
  install -d "$(dirname "$payload")"
  # macOS' bsdtar stores extended attributes as AppleDouble companions in the
  # archive even though `._*` files do not exist in the working tree. GNU tar
  # extracts them, and `sqlx::migrate!` then rejects `._0002_*.sql` with
  # "error parsing migration filename" - a build failure that only shows up in
  # the guest. COPYFILE_DISABLE=1 switches the companions off on macOS (GNU tar
  # ignores the variable), the --exclude patterns cover anything else that
  # already contains `._*` bytes (exported checkouts, build caches), and
  # --no-xattrs keeps the `LIBARCHIVE.xattr.*` pax headers out of the archive
  # (GNU tar warns about every single one while extracting).
  if git -C "$root" rev-parse --git-dir >/dev/null 2>&1; then
    (cd "$root" && git ls-files -z --cached --others --exclude-standard \
      | COPYFILE_DISABLE=1 tar --null -T - -czf "$payload" --no-xattrs \
          --exclude='._*' --exclude='.DS_Store')
  else
    COPYFILE_DISABLE=1 tar -czf "$payload" -C "$root" --no-xattrs \
      --exclude ./.git --exclude ./target --exclude ./dist \
      --exclude '._*' --exclude '.DS_Store' .
  fi
  printf '  %s (%s)\n' "$payload" "$(du -h "$payload" | cut -f1)"
}

payload=""
if [ "$mode" = source ]; then
  pack_workspace
elif [ -z "$deb" ]; then
  candidate=$(newest_deb)
  if [ -n "$candidate" ] && [ "$(pkg_arch "$candidate")" = "$remote_arch" ]; then
    deb=$candidate
    printf '  using %s\n' "$deb"
  elif [ -n "$candidate" ]; then
    warn "$(basename "$candidate") is $(pkg_arch "$candidate"), the guest is $remote_arch - building inside the VM instead"
    mode=source
    pack_workspace
  else
    printf '  no .deb in dist/ - building inside the VM\n'
    mode=source
    pack_workspace
  fi
fi

if [ -z "$mode" ]; then
  mode=deb
fi

if [ -n "$version" ]; then
  [ "$mode" = source ] \
    || die "--version only applies to --source; a prebuilt .deb carries its own version"
  case "$version" in
    *[!0-9A-Za-z.+~-]*) die "--version must look like 0.1.1, got: $version" ;;
  esac
fi

if [ "$mode" = deb ]; then
  [ -f "$deb" ] || die "no such file: $deb"
  deb=$(cd "$(dirname "$deb")" && pwd)/$(basename "$deb")
  deb_arch=$(pkg_arch "$deb")
  if [ "$deb_arch" != "$remote_arch" ]; then
    die "$(basename "$deb") is $deb_arch, the guest is $remote_arch; run again with --source"
  fi
  payload=$deb
fi

snapshot_taken=0
if [ "$snapshot" -eq 1 ]; then
  step "snapshot '$snapname' on VM $vmid"
  on_pve "qm snapshot $vmid $snapname --description 'push-and-test'" >/dev/null
  snapshot_taken=1
fi

step "copying $(basename "$payload") to $target:/tmp"
scp -q "${ssh_opts[@]}" \
  "$payload" \
  "$root/packaging/proxmox/vm-bootstrap.sh" \
  "$root/packaging/proxmox/verify-vm.sh" \
  "$root/packaging/proxmox/uptime-drill.sh" \
  "$target:/tmp/"

# The smoke test looks for its archives next to itself (`fixtures/`), so the
# script cannot travel alone: with only /tmp/smoke-test.sh in the guest it
# stopped at "fixture /tmp/fixtures/zip-v1.zip is missing".
step "copying the smoke test with its fixtures"
on_vm "rm -rf /tmp/panel-smoke && mkdir -p /tmp/panel-smoke"
scp -q "${ssh_opts[@]}" "$root/packaging/smoke-test.sh" "$target:/tmp/panel-smoke/"
scp -q "${ssh_opts[@]}" -r "$root/packaging/fixtures" "$target:/tmp/panel-smoke/"

cmd="sudo -n bash /tmp/vm-bootstrap.sh --mode $mode"
cmd="$cmd${version:+ --version $version}"
if [ "$mode" = deb ]; then
  cmd="$cmd --deb /tmp/$(basename "$deb")"
else
  cmd="$cmd --tarball /tmp/$(basename "$payload")"
fi
cmd="$cmd --smoke /tmp/panel-smoke/smoke-test.sh"
if [ "$run_smoke" -eq 0 ]; then
  cmd="$cmd --skip-smoke"
fi

install -d "$root/dist"
log="$root/dist/vm-test-$(date -u +%Y%m%dT%H%M%SZ).log"
: >"$log"

# Stream a remote command into the log line by line. The pty variant from above
# does the work: without it a long step looks exactly like a dead one, because
# the guest's stdout is block buffered and the caller sees nothing for minutes
# (the 3.12.2026 run: 76 bytes while the whole job finished). The pty turns
# newlines into CRLF, hence the tr; the exit code comes from PIPESTATUS.
stream_guest() {
  local out=$1
  shift
  on_vm_tty "$@" 2>&1 | tr -d '\r' | tee -a "$out"
  return "${PIPESTATUS[0]}"
}

# When a step fails, the interesting part is often the guest's own log: stdout
# only carries what the bootstrap printed, while systemd/apt/dpkg write their
# diagnostics into the journal or into /var/log/kodimans-vm-test.log.
guest_log() {
  local lines=${1:-60}
  warn "last $lines lines of /var/log/kodimans-vm-test.log in the guest:"
  on_vm "sudo -n tail -n $lines /var/log/kodimans-vm-test.log" 2>&1 | sed 's/^/  | /' || true
}

step "installing and testing inside the VM"
set +e
stream_guest "$log" "$cmd"
rc=$?
# A second ssh call, not `&&` behind the first: in a chained run the session
# stayed open without delivering anything after the bootstrap (the 15-minute
# build keeps the channel idle), and the report was lost. Two calls, two exit
# codes, one log - and the report gets a channel of its own.
if [ "$rc" -eq 0 ] && [ "$run_verify" -eq 1 ]; then
  step "checking the installed state"
  stream_guest "$log" "sudo -n bash /tmp/verify-vm.sh"
  rc=$?
fi
if [ "$rc" -eq 0 ] && [ "$run_verify" -eq 1 ] && [ "$run_drill" -eq 1 ]; then
  # Deliberately kills nginx.service and starts it again, so it runs last: no
  # later step sees a host with the UI down. The drill proves the unit half of
  # the uptime cache (SIGKILL -> `failed` -> `active`); the site half stays a
  # manual `systemctl stop nginx` (see the WORKLOG).
  step "uptime drill (kills nginx.service on purpose)"
  stream_guest "$log" "sudo -n bash /tmp/uptime-drill.sh --unit nginx.service --yes"
  rc=$?
fi
set -e

if [ "$rc" -ne 0 ]; then
  guest_log 60
  if [ "$snapshot_taken" -eq 1 ]; then
    warn "test failed; rolling VM $vmid back to '$snapname'"
    on_pve "qm stop $vmid --skiplock >/dev/null 2>&1 || true; qm rollback $vmid $snapname" >/dev/null \
      || warn "rollback failed; inspect with 'qm listsnapshot $vmid' on $pve"
  fi
  die "VM test failed (exit $rc); log: $log"
fi

if [ "$snapshot_taken" -eq 1 ]; then
  step "dropping snapshot '$snapname'"
  on_pve "qm delsnapshot $vmid $snapname" >/dev/null \
    || warn "could not drop the snapshot; remove it with 'qm delsnapshot $vmid $snapname'"
fi

if [ "$keep" -eq 0 ]; then
  on_vm "rm -rf /tmp/$(basename "$payload") /tmp/vm-bootstrap.sh /tmp/verify-vm.sh /tmp/panel-smoke" \
    || warn "could not clean up /tmp in the guest"
fi

echo
echo "VM test passed."
echo "  log:   $log"
echo "  guest: ssh $target 'sudo tail -n 40 /var/log/kodimans-vm-test.log'"
echo "  cleanup: ./packaging/proxmox/destroy-vm.sh --vmid <vmid>   (on the Proxmox host)"
