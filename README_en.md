# DCO-43499 — One-shot Root / Permissive / KernelSU exploit chain (43499-only)

[中文](README.md)

## Usage

Download the `dco-exploit` binary from the Release, then run:

```sh
adb push build/dco-exploit /data/local/tmp/dco-exploit/dco-exploit
adb shell chmod +x /data/local/tmp/dco-exploit/dco-exploit

adb shell /data/local/tmp/dco-exploit/dco-exploit --permissive-selinux      # disable SELinux only
adb shell /data/local/tmp/dco-exploit/dco-exploit --disable-sig-enforcing   # disable sig only (run permissive first)
adb shell /data/local/tmp/dco-exploit/dco-exploit --full-bakasu             # full chain (43499 only): one donor-root -> uid=0+caps -> sigoff -> load BakaSU/KernelSU ko
adb shell /data/local/tmp/dco-exploit/dco-exploit --root-shell              # one-shot 43499 chain -> root shell (7 walks, sig untouched)
adb shell /data/local/tmp/dco-exploit/dco-exploit --root-shell --disable-sig-enforcing  # same + also disable sig (8 walks; needed before insmod for KSU)
```

On first run the binary prints `[embed] extracted N artifacts to ...`, meaning self-extraction is done. All artifacts then live under `/data/local/tmp/dco-exploit`.

Four flags provide four capabilities:

| Flag | Underlying bug | Effect |
|---|---|---|
| `--permissive-selinux` | CVE-2026-43499 (futex PI dangling-waiter UAF) | writes `selinux_state.enforcing = 0` (Permissive) |
| `--disable-sig-enforcing` | CVE-2026-43499 write primitive | writes kernel `sig_enforce = 0` (allow unsigned modules) |
| `--full-bakasu` | one 43499 donor-root chain (8 walks) + libksud insmod | in the same root process: permissive + cap_effective + cap_bset + clear securebits + setresuid(0) + `sig_enforce=0` -> clear `kptr_restrict` -> `libksud.so insmod kernelsu_shim_v3.ko` loads the embedded BakaSU/KernelSU ko. **No DirtyFrag, no Magisk, no second 43499 run** |
| `--root-shell` | single-process 43499 chain (7 walks) | inside one loader process: locate task (tasks.prev -> donor.parent -> parent.pid) -> read cred -> selinux=0 -> cap_effective -> cap_bset -> clear securebits -> the fresh donor itself setresuid(0) -> execve an interactive root shell (uid=0, keeps CAP_SYS_MODULE/SYS_ADMIN etc.). `sig_enforce` is NOT touched by default; only when `--disable-sig-enforcing` is also passed does it add one `sig_enforce=0` write (8 walks), needed before `./libksud.so insmod ./kernelsu_shim_v3.ko` in the root shell. The 5/5 hit is a genuine mm_struct; it is probabilistic (~40%-50% of hits are good). A bad match aborts the loader right after the first walk shows `pselect ret=0`, and the wrapper starts a fresh loader to retry. Exiting the root shell no longer reboots the device (root is per-boot only; a reboot resets it) |

**`--full-bakasu` is the pure 43499 full chain**: it runs one donor-root 9-slot payload (it ignores `--permissive-selinux` / `--disable-sig-enforcing`, since permissive and sigoff are inside the chain). The old DirtyFrag/Magisk chain has been removed from the binary; `--full-magiskd` / `--no-magisk` are retired (passing them errors out and points to `--full-bakasu`).

**The sigoff->insmod window in `--full-bakasu`**: `sig_enforce=0` is the last walk (slot7) of the 43499 chain; only after it does the loader wake the donor, which setresuid(0)s and execs `bakasu_insmod.sh`. The script first lowers `kptr_restrict` (`echo 0 > /proc/sys/kernel/kptr_restrict`; otherwise `/proc/kallsyms` is all zeros and libksud relocation overflows with type 275), then briefly polls `sig_enforce=N` and immediately runs `./libksud.so insmod ./kernelsu_shim_v3.ko`, verifies `/proc/modules` and `libksud.so debug version/info`, and writes the success marker `.bakasu_ok`. Success is indicated by `.bakasu_ok` in the work directory.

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
│   ├── loader.c          # dlopen loader for the 43499 preload payload
│   ├── xfrm_sa.c/.h      # historical (old DirtyFrag chain; not built any more)
│   ├── kgsh4.c           # historical (old @dfks channel client; not built any more)
│   └── df/               # historical (old DirtyFrag source; not built any more)
├── assets/               # embedded assets (other legacy DirtyFrag/Magisk files kept on disk only)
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

Legacy DirtyFrag/Magisk assets are no longer embedded; the binary does not contain `dfexp` / `IpsecBridge.dex` / `magisk` files.

## Prerequisites / known limitations

- Only the specific 5.10.136 kernel described above is supported (the write targets static offsets).
- When `--disable-sig-enforcing` is used alone while SELinux is still Enforcing, the `sysfs` readback is denied and success cannot be confirmed automatically; run `--permissive-selinux` first.
- The 43499 primitive is probabilistic: a true KernelSnitch 5/5 hit occurs roughly once every 6-10 attempts, and about 40%-50% of hits are good matches (the rest are bad matches where the reclaimed page did not land; the first walk shows `pselect ret=0` and the loader aborts safely before retrying). Time to success depends on drawing a good match: usually tens of seconds to a few minutes.
- `--root-shell` exiting no longer triggers a reboot (donor-root design: the root shell is exec'd by the fresh donor process itself and never touches the loader's child parent pointers). Root lives only for the current boot; SELinux stays permissive until reboot.
- Log lines carry a `[milliseconds]` monotonic timestamp prefix, the `ROOT PROOF` label is `DCO-AL00`, and KernelSnitch is sped up (collision sampling 128->32, early-exit bruteforce; per-attempt time roughly halved).
- `--full-magiskd` / `--no-magisk` were removed (old DirtyFrag + Magisk chain); the full chain is only `--full-bakasu` (43499 -> KernelSU).

## Credits & license

This project stands on the following public work, split by the kind of contribution.

**Code / binary asset sources**

- [djakh564/LIO-AL00-Proot](https://github.com/djakh564/LIO-AL00-Proot) (GPL-3.0) — the direct source of this project's 43499 payloads such as `gl_preload.so` and the `LIO_*` environment-variable system, targeting HUAWEI Mate 30 Pro 4G (LIO-AL00, Kirin 990 / HarmonyOS 4.2 / Linux 5.10.43). The KernelSnitch side channel, exp64 write primitive, configfs arbitrary read/write, fk3 cred takeover, hvc3 SELinux disguise and Magisk live chain all come from this project.
- [Magisk](https://github.com/topjohnwu/Magisk) — live install / avd_setup mechanism; the Huawei live script port references [Winkmoon](https://github.com/Winkmoon).
- [DirtyFrag](https://github.com/mitschud/DirtyFrag) (CVE-2026-43284, IPsec/ESP page-cache write) and its upstream [diabl0w/DFRoot](https://github.com/diabl0w/DFRoot).
- [KernelSU](https://github.com/tiann/KernelSU) — upstream root solution and UAPI; [BakaSU](https://github.com/Baka-SU/BakaSU) (formerly ReSukiSU) — the source baseline for the shipped ko and libksud (kernel/ GPL-2.0, remainder GPL-3.0+).

**Vulnerability research and device ports (ideas only, no code reused)**

- [Original CVE-2026-43499 / GhostLock research](https://github.com/NebuSec/CyberMeowfia/tree/main/IonStack/CVE-2026-43499) (IonStack / NebuSec); the direct upstream of the LIO chain [IonStack-HW](https://github.com/qwe28256/IonStack-HW) and the vulnerability analysis [Linuxoid-cn/CVE-2026-43499-Poc-Analysis](https://github.com/Linuxoid-cn/CVE-2026-43499-Poc-Analysis).
- [zfgysyuef/CVE-2026-43499-ALN](https://github.com/zfgysyuef/CVE-2026-43499-ALN) — port for HUAWEI Mate60 Pro (ALN-AL00, 5.10.43). This project referenced its architectural ideas of a parameterised launcher and hash-pinned artifacts
- Other public ports of the same CVE, used to cross-check approaches: Galaxy Z Fold4 (SM-F9360, 5.10.236), Galaxy S24 series (SM-S92X0, 6.1.x), HONOR Pad 9 (HEY2-W09, 5.10.252), plus [x-spy/CVE-2026-43499-popsicle](https://github.com/x-spy/CVE-2026-43499-popsicle), [Colorful-glassblock/duchamp-root](https://github.com/Colorful-glassblock/duchamp-root), [woshimaniubi8/CVE-2026-43499-root-KernelSU](https://github.com/woshimaniubi8/CVE-2026-43499-root-KernelSU).
- DirtyFrag port write-ups: [MEIZU 20 Pro (5.15.119)](https://github.com/h5hg6vy8nt-hue/meizu20pro-temp-root), [iQOO Neo8 (PD2301, 5.10.246)](https://github.com/yunjianj/iqooNeo8-V2301A-DirtyFrag).

For authorised-device security research and education only.
