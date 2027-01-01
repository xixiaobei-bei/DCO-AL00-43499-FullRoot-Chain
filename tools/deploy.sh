#!/usr/bin/env bash
# Deploy the SELF-CONTAINED dco-exploit binary to the device.
# build/dco-exploit embeds every runtime artifact (43499 payloads/KSU ko/scripts)
# and extracts them into $WORK at startup, so this is the ONLY file to push.
set -u
export MSYS_NO_PATHCONV=1   # Git Bash: never rewrite the /data/... adb target
HERE="$(cd "$(dirname "$0")/.." && pwd)"
WORK=/data/local/tmp/dco-exploit
ADB="${ADB:-adb}"
BIN="${1:-$HERE/build/dco-exploit}"

[ -f "$BIN" ] || { echo "missing $BIN; run 'make' first" >&2; exit 1; }

echo "=== deploy single self-contained binary -> $WORK/dco-exploit ==="
$ADB shell "mkdir -p $WORK"
dir="$(cd "$(dirname "$BIN")" && pwd)"
base="$(basename "$BIN")"
( cd "$dir" && $ADB push "./$base" "$WORK/dco-exploit" )
$ADB shell "chmod 755 $WORK/dco-exploit"
echo "=== deployed. ==="
$ADB shell "cd $WORK && ls -la dco-exploit"
