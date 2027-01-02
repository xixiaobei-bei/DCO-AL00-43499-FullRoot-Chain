# DCO-43499 — One-shot Root / Permissive / KernelSU exploit chain

[中文](README.md)

## Usage

Download the `dco-exploit` binary from the Release, then run:

```sh
adb push build/dco-exploit /data/local/tmp/dco-exploit/dco-exploit
adb shell chmod +x /data/local/tmp/dco-exploit/dco-exploit

adb shell /data/local/tmp/dco-exploit/dco-exploit --permissive-selinux      # disable SELinux only
adb shell /data/local/tmp/dco-exploit/dco-exploit --disable-sig-enforcing   # disable sig only (run permissive first)
adb shell /data/local/tmp/dco-exploit/dco-exploit --full-bakasu             # full chain: one donor-root -> uid=0+caps -> sigoff -> load BakaSU/KernelSU ko
adb shell /data/local/tmp/dco-exploit/dco-exploit --root-shell              # one-shot 43499 chain -> root shell (4 walks, sig untouched)
adb shell /data/local/tmp/dco-exploit/dco-exploit --root-shell --disable-sig-enforcing  # same + also disable sig (4 walks; needed before insmod for KSU)
```

On first run the binary prints `[embed] extracted N artifacts to ...`, meaning self-extraction is done. All artifacts then live under `/data/local/tmp/dco-exploit`.

Four flags provide four capabilities:

| Flag | Underlying bug | Effect |
|---|---|---|
| `--permissive-selinux` | CVE-2026-43499 (futex PI dangling-waiter UAF) | writes `selinux_state.enforcing = 0` (Permissive) |
| `--disable-sig-enforcing` | CVE-2026-43499 write primitive | writes kernel `sig_enforce = 0` (allow unsigned modules) |
| `--full-bakasu` | 4-walk 43499 chain + zero-parasite sysctl r/w + libksud insmod | 4 walks: selinux=0 -> sysctl entry self-pointer -> both sysctl entries mode=0666; then the loader process uses `/proc/sys/vm/user_reserve_kbytes` and `/proc/sys/vm/admin_reserve_kbytes` for arbitrary 8-byte kernel read/write: walks the task list by pid to find the fresh donor -> reads cred -> clears securebits, sets cap_effective/cap_bset -> writes `sig_enforce=0` -> repairs the entries -> donor setresuid(0), `echo 0 > kptr_restrict`, `libksud.so insmod kernelsu_shim_v3.ko` loads the embedded BakaSU/KernelSU ko |
| `--root-shell` | 4-walk 43499 chain + zero-parasite sysctl r/w | same 4 walks and sysctl r/w: finds the fresh donor's cred and patches it -> donor setresuid(0) -> execve an interactive root shell (uid=0, keeps CAP_SYS_MODULE/SYS_ADMIN etc.). `sig_enforce` is NOT touched by default; with `--disable-sig-enforcing` it is cleared via sysctl inside the same 4 walks (no extra walk), needed before `./libksud.so insmod ./kernelsu_shim_v3.ko` in the root shell. The 5/5 hit is a genuine mm_struct; it is probabilistic (~40%-50% of hits are good). A bad match aborts the loader right after the first walk shows `pselect ret=0`, and the wrapper starts a fresh loader to retry. root is per-boot only; a reboot resets it |

**`--full-bakasu`** ignores `--permissive-selinux` / `--disable-sig-enforcing` (permissive and sigoff are already performed in the chain).

**How the chain runs**: the 4 walks are: `selinux_state.enforcing=0` -> the `user_reserve_kbytes` entry's `data` points to itself (the collateral write only hits the entry's own maxlen/mode field) -> `mode=0666` on both entries. The loader (uid 2000) then opens the two sysctl files and gets zero-parasite arbitrary 8-byte kernel read/write via `pwrite(A, &B.data)` + `pwrite(A, target)` + `pwrite(B, value)` / `read(B)`: it walks `init_task.tasks` from the tail via `.prev`, matches the donor pid, reads `task->cred`, writes `cred+0x24=0` (securebits=0), `cred+0x38`/`cred+0x40` (cap_effective / cap_bset), writes `sig_enforce=0` (`--full-bakasu`), verifies by reading back, repairs the entries to maxlen 8 / mode 0644, and sends SIGUSR1 to wake the donor: the donor calls `setresuid(0,0,0)` and execs `bakasu_insmod.sh`. The script lowers `kptr_restrict` (`echo 0 > /proc/sys/kernel/kptr_restrict`; otherwise `/proc/kallsyms` is all zeros and libksud cannot resolve symbol addresses), confirms `sig_enforce=N`, immediately runs `./libksud.so insmod ./kernelsu_shim_v3.ko`, verifies `/proc/modules` and `libksud.so debug version/info`, and writes the success marker `.bakasu_ok`. Success is indicated by `.bakasu_ok` in the work directory.

**`--root-shell`** is a standalone mode: it ignores `--permissive-selinux` / `--full-bakasu` (permissive is a fixed step of its chain); the only flag it combines with is `--disable-sig-enforcing`. Success is indicated by `.root_shell_ok` in the work directory (`ROOT_SHELL_OK uid=0`). When stdin is not a tty (e.g. `adb shell "cmd"` or piped input) the root shell script starts a plain `sh` to read stdin, so no tty / job-control warnings are printed.

## Repository layout

```
.
├── Makefile              # make produces a single self-contained ELF in one step
├── README.md / README_en.md
├── src/
│   ├── main.c            # main CLI: argument parsing + single-run 43499 chain
│   ├── assets.S          # .incbin: links 43499 payloads / KSU load chain / scripts into the ELF
│   ├── embed.c/.h        # runtime self-extraction
│   └── loader.c          # dlopen loader for the 43499 preload payload
├── assets/               # embedded assets
│   ├── gl_preload*.so, gl_preload_root.so, root_shell.sh  # 43499 write payloads and root shell script
│   └── kernelsu_shim_v3.ko, libksud.so, bakasu_insmod.sh  # BakaSU/KernelSU load chain
├── tools/
│   ├── deploy.sh         # push only that one self-contained binary
│   └── run.sh            # one-shot runner (host side)
└── build/                # build output (generated by make)
```

## Building

Requires the Android NDK (specified via the `ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT` environment variables, or `make NDK=/path/to/ndk`). Target `aarch64-linux-android21`.

```sh
make                    # -> build/dco-exploit (single self-contained ELF, ~7.4 MB)
make clean
```


## Prerequisites / known limitations

- Only the specific 5.10.136 kernel described above is supported (the write targets static offsets).
- When `--disable-sig-enforcing` is used alone while SELinux is still Enforcing, the `sysfs` readback is denied and success cannot be confirmed automatically; run `--permissive-selinux` first.
- The 43499 primitive is probabilistic: a true KernelSnitch 5/5 hit occurs roughly once every 6-10 attempts, and about 40%-50% of hits are good matches (the rest are bad matches where the reclaimed page did not land; the first walk shows `pselect ret=0` and the loader aborts safely before retrying). Time to success depends on drawing a good match: usually tens of seconds to a few minutes. It works both on the lock screen and after unlocking.
- `--root-shell` root lives only for the current boot; SELinux stays permissive until reboot.
- Log lines carry a `[milliseconds]` monotonic timestamp prefix and the `ROOT PROOF` label is `DCO-AL00`.

## Credits & license

This project stands on the following public work, split by the kind of contribution.

**Code / binary asset sources**

- [djakh564/LIO-AL00-Proot](https://github.com/djakh564/LIO-AL00-Proot) (GPL-3.0) — the direct source of this project's 43499 payloads such as `gl_preload.so` and the `LIO_*` environment-variable system, targeting HUAWEI Mate 30 Pro 4G (LIO-AL00, Kirin 990 / HarmonyOS 4.2 / Linux 5.10.43). The KernelSnitch side channel, exp64 write primitive, configfs arbitrary read/write, fk3 cred takeover and hvc3 SELinux disguise all come from this project.
- [KernelSU](https://github.com/tiann/KernelSU) — upstream root solution and UAPI; [BakaSU](https://github.com/Baka-SU/BakaSU) (formerly ReSukiSU) — the source baseline for the shipped ko and libksud (kernel/ GPL-2.0, remainder GPL-3.0+).

**Vulnerability research and device ports (ideas only, no code reused)**

- [Original CVE-2026-43499 / GhostLock research](https://github.com/NebuSec/CyberMeowfia/tree/main/IonStack/CVE-2026-43499) (IonStack / NebuSec); the direct upstream of the LIO chain [IonStack-HW](https://github.com/qwe28256/IonStack-HW) and the vulnerability analysis [Linuxoid-cn/CVE-2026-43499-Poc-Analysis](https://github.com/Linuxoid-cn/CVE-2026-43499-Poc-Analysis).
- [zfgysyuef/CVE-2026-43499-ALN](https://github.com/zfgysyuef/CVE-2026-43499-ALN) — port for HUAWEI Mate60 Pro (ALN-AL00, 5.10.43). This project referenced its architectural ideas of a parameterised launcher and hash-pinned artifacts
- Other public ports of the same CVE, used to cross-check approaches: Galaxy Z Fold4 (SM-F9360, 5.10.236), Galaxy S24 series (SM-S92X0, 6.1.x), HONOR Pad 9 (HEY2-W09, 5.10.252), plus [x-spy/CVE-2026-43499-popsicle](https://github.com/x-spy/CVE-2026-43499-popsicle), [Colorful-glassblock/duchamp-root](https://github.com/Colorful-glassblock/duchamp-root), [woshimaniubi8/CVE-2026-43499-root-KernelSU](https://github.com/woshimaniubi8/CVE-2026-43499-root-KernelSU).

For authorised-device security research and education only.
