#!/usr/bin/env bash
# Host-side convenience wrapper: deploy (once) then run a mode on the device.
#   ./tools/run.sh --permissive-selinux
#   ./tools/run.sh --disable-sig-enforcing
#   ./tools/run.sh --full-bakasu       # 43499 -> KernelSU
#   ./tools/run.sh --root-shell
set -u
export MSYS_NO_PATHCONV=1   # Git Bash: do not rewrite /data/... adb paths
HERE="$(cd "$(dirname "$0")/.." && pwd)"
WORK=/data/local/tmp/dco-exploit
ADB="${ADB:-adb}"

if [ $# -lt 1 ]; then
  echo "usage: $0 <mode>   (--permissive-selinux|--disable-sig-enforcing|--full-bakasu|--root-shell)"
  exit 2
fi

# Deploy on every run (idempotent, cheap) so the device always matches sources.
bash "$HERE/tools/deploy.sh" >/dev/null || exit 1

echo "=== running: $* ==="
$ADB shell "cd $WORK && ./dco-exploit $*"
