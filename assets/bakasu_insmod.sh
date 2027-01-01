#!/system/bin/sh
# --full-bakasu post-root step: runs as uid=0 with CAP_SYS_MODULE from the
# single-run 43499 donor-root chain (gl_preload_root.so). The chain already
# wrote: selinux enforcing=0, cap_effective, cap_bset, securebits cleared,
# setresuid(0,0,0) and sig_enforce=0. No DirtyFrag, no Magisk, no second 43499
# run: lower kptr_restrict so libksud can resolve symbols, then insmod the
# embedded KernelSU ko immediately in the same root process.
set -u
WD=${1:-.}
cd "$WD" || exit 1

echo "[bakasu] uid=$(id -u) enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null) sig=$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)"

# Already loaded: idempotent no-op.
if grep -qi kernelsu /proc/modules 2>/dev/null; then
    echo "[bakasu] kernelsu already loaded, skip"
    grep -i kernelsu /proc/modules
    [ -n "${DCO_ROOT_MARKER:-}" ] && echo "already loaded" > "$DCO_ROOT_MARKER"
    exit 0
fi

for f in libksud.so kernelsu_shim_v3.ko; do
    [ -f "$f" ] || { echo "[bakasu] missing $f"; exit 2; }
done

# kptr_restrict=2 makes /proc/kallsyms all zeros -> libksud relocation
# overflows (type 275). Root can lower it (permissive SELinux now).
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null

# Chain wrote sig_enforce=0 just before waking us; poll briefly only as a
# fallback in case the write is still in flight.
S=$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null | tr -d '\n')
i=0
while [ "$S" != "N" ] && [ "$i" -lt 200 ]; do
    sleep 0.005
    S=$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null | tr -d '\n')
    i=$((i + 1))
done
echo "[bakasu] sig=$S poll=$i"

./libksud.so insmod ./kernelsu_shim_v3.ko 2>&1
RC=$?
echo "[bakasu] INSMOD_RC=$RC"

if [ "$RC" = "0" ] && grep -qi kernelsu /proc/modules 2>/dev/null; then
    grep -i kernelsu /proc/modules
    ./libksud.so debug version 2>&1
    ./libksud.so debug info 2>&1
    echo "[bakasu] SUCCESS kernelsu loaded (single-run 43499 chain)"
    [ -n "${DCO_ROOT_MARKER:-}" ] && echo "KSU_OK" > "$DCO_ROOT_MARKER"
    exit 0
fi

echo "[bakasu] FAIL rc=$RC sig=$S"
exit 1
