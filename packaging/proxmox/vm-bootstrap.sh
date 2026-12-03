#!/usr/bin/env bash
# Install and verify kodimans-panel inside a throw-away Ubuntu 24.04 VM.
#
# This runs *in the guest*. push-and-test.sh copies it to /tmp and starts it
# with sudo:
#
#   sudo ./vm-bootstrap.sh --mode deb --deb /tmp/kodimans-panel_0.1.2_amd64.deb \
#     --smoke /tmp/smoke-test.sh
#   sudo ./vm-bootstrap.sh --mode source --tarball /tmp/panel-src.tar.gz
#
# "deb" installs a package built elsewhere (the architecture must match the
# guest, which is why push-and-test.sh checks it first). "source" installs a
# Rust toolchain via rustup, builds the workspace with packaging/build-deb.sh
# and installs the result - the fallback whenever the workstation is arm64 and
# the VM is amd64.
#
# Everything is logged to /var/log/kodimans-vm-test.log and to stdout, so the
# caller can stream it and keep a copy in the guest for post-mortem.
set -euo pipefail

mode=""
deb=""
tarball=""
version=""
smoke=""
log="/var/log/kodimans-vm-test.log"
run_smoke=1
ui="http://127.0.0.1:8443"

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}
warn() { printf 'warning: %s\n' "$*" >&2; }

# Silence and death look the same from the caller's side: on 3.12.2026 the log
# stopped after "base packages" while the guest kept building for another hour
# and finished with "VM test passed". So every step says how long the run has
# been going, and a heartbeat keeps writing while a long step (apt, rustup,
# cargo) is busy — a line in the log then proves the channel is alive, not just
# the process.
started=$SECONDS
current_step=""
heartbeat_pid=""
start_heartbeat() {
  (
    trap 'kill "${slp:-0}" 2>/dev/null; exit 0' TERM INT
    while :; do
      sleep 30 &
      slp=$!
      wait "$slp" || exit 0
      now=$((SECONDS - started))
      printf '  ... %dm%02ds, still in "%s"\n' "$((now / 60))" "$((now % 60))" "$current_step"
    done
  ) &
  heartbeat_pid=$!
}
stop_heartbeat() {
  if [ -n "$heartbeat_pid" ]; then
    kill "$heartbeat_pid" 2>/dev/null || true
    wait "$heartbeat_pid" 2>/dev/null || true
    heartbeat_pid=""
  fi
}
step() {
  stop_heartbeat
  now=$((SECONDS - started))
  printf '\n==> %s (+%dm%02ds)\n' "$*" "$((now / 60))" "$((now % 60))"
  current_step=$*
  start_heartbeat
}

usage() {
  cat <<'EOF'
usage: vm-bootstrap.sh --mode deb|source [options]

  --mode deb        install a prebuilt package (needs --deb)
  --mode source     build the package inside the VM (needs --tarball)
  --deb FILE        path to kodimans-panel_*.deb
  --tarball FILE    workspace tarball created by push-and-test.sh
  --version X.Y.Z   build the package with this version (source mode only)
  --smoke FILE      smoke-test.sh to run (default: from the tarball)
  --skip-smoke      install and start the units only
  --log FILE        log file (/var/log/kodimans-vm-test.log)
  -h, --help        this text
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) mode=${2:?--mode needs a value}; shift 2 ;;
    --deb) deb=${2:?--deb needs a value}; shift 2 ;;
    --tarball) tarball=${2:?--tarball needs a value}; shift 2 ;;
    --version) version=${2:?--version needs a value}; shift 2 ;;
    --smoke) smoke=${2:?--smoke needs a value}; shift 2 ;;
    --log) log=${2:?--log needs a value}; shift 2 ;;
    --skip-smoke) run_smoke=0; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run this inside the VM as root (sudo)"
case "$mode" in
  deb | source) ;;
  '') die "--mode deb|source is required" ;;
  *) die "--mode must be deb or source, got: $mode" ;;
esac
export DEBIAN_FRONTEND=noninteractive

if [ -r /etc/os-release ]; then
  # Probe in a subshell on purpose: sourcing os-release in this shell would
  # overwrite and re-export `VERSION`, and build-deb.sh then built a package
  # called "kodimans-panel 24.04.5 LTS (Noble Numbat)". It also keeps the
  # shell free of PRETTY_NAME and friends.
  os_release=$(
    # shellcheck disable=SC1091
    . /etc/os-release
    printf '%s:%s:%s' "${ID:-}" "${VERSION_ID:-}" "${PRETTY_NAME:-unknown}"
  )
  case "${os_release%%:*}:$(printf '%s' "${os_release#*:}" | cut -d: -f1)" in
    ubuntu:24.04) ;;
    *) warn "expected Ubuntu 24.04, found $(printf '%s' "$os_release" | cut -d: -f3-)" ;;
  esac
fi

install -d "$(dirname "$log")"
exec > >(tee -a "$log") 2>&1
# The `tee` above is a child of this shell — and so is every process the script
# starts. A child that survives the script (apt's daily job, a `setsid` from a
# package, a build helper that leaves a daemon behind) keeps the write end of
# that pipe open, and the caller's `ssh` then sits there long after "VM test
# passed": its stdout never sees EOF. That was the "channel hung after a
# successful run" in Lauf 2 (3.12.2026) — measured on the guest by starting a
# `setsid sleep 20` behind the same redirect: ssh returned 20 s late while the
# script itself had finished.
#
# `$!` is the pid of the substitution, so the end of the script can close our
# own write end and then end the tee itself. Nothing else can: the pipe's
# readers are gone once we stop writing, but a grandchild's copy lives on.
tee_pid=$!
# Close the channel on every exit path, `die` included: our write end goes
# first, the tee gets a moment to flush, and then it is ended. A grandchild
# holding the pipe can no longer keep the caller's session open — the script
# says what it has to say and the channel closes.
close_log() {
  # The heartbeat holds another copy of the write end, so it has to go first —
  # otherwise the caller's ssh waits for a pipe that is still open.
  stop_heartbeat
  exec 1>&- 2>&-
  for _ in $(seq 1 20); do
    kill -0 "$tee_pid" 2>/dev/null || return 0
    sleep 0.05
  done
  kill -TERM "$tee_pid" 2>/dev/null || true
}
trap close_log EXIT
printf '==> kodimans-panel VM test, %s, %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$(uname -m)"

step "base packages"
# A dead mirror used to look like a hung build: apt waits for the TCP timeout on
# every A/AAAA record before it retries. Cap that and retry once, so a broken
# mirror ends in a message instead of ten silent minutes.
apt_opts=(-o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20
  -o Acquire::Retries=2)
apt-get "${apt_opts[@]}" update -qq \
  || die "apt-get update failed — mirror reachable? check /etc/apt/sources.list.d/"
apt-get "${apt_opts[@]}" install -y -qq --no-install-recommends \
  nginx git openssl ca-certificates curl dpkg-dev >/dev/null
printf '  nginx %s\n' "$(nginx -v 2>&1 | sed 's/^nginx version: //')"

if [ "$mode" = source ]; then
  [ -f "$tarball" ] || die "tarball not found: $tarball"
  step "Rust toolchain"
  # Ubuntu's cargo is 1.75, too old for this workspace (Cargo.lock v4, edition
  # 2024). Compare the installed cargo against `rust-version` from the tarball
  # instead of only asking whether *some* cargo exists.
  msrv=$(tar -xzOf "$tarball" Cargo.toml 2>/dev/null \
    | sed -n 's/^rust-version = "\(.*\)"/\1/p' | sed -n '1p')
  [ -n "$msrv" ] || msrv=1.94
  # true when version $1 is at least version $2 (`sort -V` is in coreutils).
  at_least() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | sed -n '1p')" = "$2" ]; }
  have=$(cargo --version 2>/dev/null | awk '{print $2}')
  if [ -z "$have" ] || ! at_least "$have" "$msrv"; then
    apt-get install -y -qq --no-install-recommends build-essential pkg-config >/dev/null
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh
    sh /tmp/rustup-init.sh -y --profile minimal --component clippy,rustfmt --no-modify-path >/dev/null
    hash -r
  fi
  export PATH="/root/.cargo/bin:$PATH"
  have=$(cargo --version | awk '{print $2}')
  at_least "$have" "$msrv" || die "cargo $have is older than the workspace MSRV $msrv"
  printf '  cargo %s (workspace MSRV %s)\n' "$have" "$msrv"

  step "building the .deb from $tarball"
  rm -rf /tmp/panel-src
  install -d /tmp/panel-src
  tar -xzf "$tarball" -C /tmp/panel-src
  if ! (cd /tmp/panel-src && PKG_VERSION="$version" ./packaging/build-deb.sh >/tmp/build-deb.log 2>&1); then
    tail -n 40 /tmp/build-deb.log >&2
    die "packaging/build-deb.sh failed, full log: /tmp/build-deb.log"
  fi
  tail -n 5 /tmp/build-deb.log
  # `find | head -n1` would kill find with SIGPIPE when a stale second .deb is
  # around, and `pipefail` would abort here; -print -quit stops find itself.
  deb=$(find /tmp/panel-src/dist -maxdepth 1 -name 'kodimans-panel_*.deb' -print -quit)
  [ -n "$deb" ] || die "build-deb.sh produced no .deb in /tmp/panel-src/dist"
  smoke=${smoke:-/tmp/panel-src/packaging/smoke-test.sh}
fi

[ -n "$deb" ] || die "--deb is required in deb mode"
[ -f "$deb" ] || die "no such file: $deb"

step "architecture check"
host_arch=$(dpkg --print-architecture)
deb_arch=$(dpkg-deb -f "$deb" Architecture)
printf '  guest %s, package %s (%s)\n' "$host_arch" "$deb_arch" "$(basename "$deb")"
if [ "$host_arch" != "$deb_arch" ]; then
  die "package is $deb_arch but this guest is $host_arch; re-run push-and-test.sh with --source"
fi

step "installing $(basename "$deb")"
# A test run routinely installs a build that sorts *below* the one already in
# the guest (0.1.2 after 0.1.2+verify.1, or tls.1 after verify.1 - apt compares
# "t" < "v"). Refusing that turned a working package into a failed run, so a
# downgrade is accepted here explicitly; production hosts never see this script.
# `--reinstall` covers the other half: a rerun from the same source version
# (0.1.3 over the 0.1.3 built a minute earlier) is "already the newest version"
# for apt, and without it the new binaries never reach the disk - the smoke test
# would then exercise the previous build and verify-vm.sh would rightly complain
# that the binaries report a different version than the package.
#
# The conffile options are not cosmetic: a release that touches `panel.toml`
# (a new comment is enough) makes dpkg ask which version to keep, and without an
# answer `apt-get` waits on that question forever - the run hangs *after* the
# package was unpacked, with a half-configured panel. `confold` keeps the
# operator's file, which is what an unattended upgrade must do; the test then
# proves the new binaries, not a silently replaced config.
apt-get install -y -qq --allow-downgrades --reinstall \
  -o Dpkg::Options::=--force-confdef \
  -o Dpkg::Options::=--force-confold \
  "$deb" >/dev/null
dpkg-query -W -f='  ${Package} ${Version} (${Architecture})\n' kodimans-panel

step "starting the units"
systemctl enable --now nginx >/dev/null 2>&1 || true
systemctl restart paneld panel-web
# The package leaves the two timers enabled but untouched (whether a backup runs
# nightly is the operator's call). `dpkg --purge` drops even the recorded
# activation state, so after a reinstall they would sit there without a next
# run and `verify-vm.sh` would report "enabled but has no next run scheduled".
# Starting them here makes the run independent of the guest's previous life.
systemctl enable --now panel-backup.timer kodimans-ddns.timer >/dev/null 2>&1 || true
up=0
for _ in $(seq 1 60); do
  if curl -fsS "$ui/healthz" >/dev/null 2>&1; then
    up=1
    break
  fi
  sleep 2
done
if [ "$up" -eq 0 ]; then
  systemctl --no-pager status paneld panel-web || true
  journalctl -u paneld -u panel-web --no-pager | tail -n 40 || true
  die "the UI did not answer on $ui/healthz"
fi
printf '  %s\n' "$(curl -fsS "$ui/healthz")"

if [ "$run_smoke" -eq 1 ]; then
  if [ -z "$smoke" ] || [ ! -f "$smoke" ]; then
    die "smoke test not found: ${smoke:-<none>}"
  fi
  step "smoke test"
  bash "$smoke"
else
  warn "smoke test skipped (--skip-smoke)"
fi

step "result"
for unit in nginx paneld panel-web; do
  printf '  %-10s %s\n' "$unit" "$(systemctl is-active "$unit")"
done
stat -c '  %n %a %U:%G' \
  /run/paneld/paneld.sock \
  /run/paneld/ipc.token \
  /var/lib/kodimans-panel-web/panel.db
echo
echo "VM test passed; full log: $log"
