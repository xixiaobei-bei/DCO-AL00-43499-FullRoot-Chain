# DCO-43499 — 一键 Root / Permissive / KernelSU 利用链

[English](README_en.md)

## 使用

从Release下载dco-exploit二进制文件，随后执行：

```sh
adb push build/dco-exploit /data/local/tmp/dco-exploit/dco-exploit
adb shell chmod +x /data/local/tmp/dco-exploit/dco-exploit

adb shell /data/local/tmp/dco-exploit/dco-exploit --permissive-selinux      # 只关 SELinux
adb shell /data/local/tmp/dco-exploit/dco-exploit --disable-sig-enforcing   # 只关 sig（建议先 permissive）
adb shell /data/local/tmp/dco-exploit/dco-exploit --full-bakasu             # 完整链：一次 donor-root → uid=0+caps → 关 sig → 加载 BakaSU/KernelSU ko
adb shell /data/local/tmp/dco-exploit/dco-exploit --root-shell              # 单次 43499 直出 root shell（4 walk，不关 sig）
adb shell /data/local/tmp/dco-exploit/dco-exploit --root-shell --disable-sig-enforcing  # 同上，4 walk，同时关 sig（准备加载 KSU 时用）
```

二进制首次运行会打印 `[embed] extracted N artifacts to ...`，即自解压完成。之后所有资产都在 `/data/local/tmp/dco-exploit`。

四个参数对应四种能力：

| 参数 | 底层漏洞 | 效果 |
|---|---|---|
| `--permissive-selinux` | CVE-2026-43499（futex PI 悬垂 waiter UAF） | 把 `selinux_state.enforcing` 写为 0（Permissive） |
| `--disable-sig-enforcing` | CVE-2026-43499 写原语 | 把内核 `sig_enforce` 写为 0（允许加载未签名 ko） |
| `--full-bakasu` | 4-walk 43499 链 + 零寄生 sysctl 读写 + libksud insmod | 4 个 walk：selinux=0 → sysctl 表项自指 → 两个 sysctl 表项 mode=0666；随后 loader 进程用 `/proc/sys/vm/user_reserve_kbytes` 与 `/proc/sys/vm/admin_reserve_kbytes` 获得任意内核 8 字节读写：沿 task 链表按 pid 找到 fresh donor → 读 cred → 清 securebits、写 cap_effective/cap_bset → 写 `sig_enforce=0` → 修复表项 → donor setresuid(0) 后 `echo 0 > kptr_restrict` → `libksud.so insmod kernelsu_shim_v3.ko` 加载内嵌 BakaSU/KernelSU ko |
| `--root-shell` | 4-walk 43499 链 + 零寄生 sysctl 读写 | 同上 4 个 walk 与 sysctl 读写：找到 fresh donor 的 cred 并 patch → donor setresuid(0) → execve 交互式 root shell（uid=0，保留 CAP_SYS_MODULE/SYS_ADMIN 等 cap）。默认**不关** `sig_enforce`；加 `--disable-sig-enforcing` 时在同 4 个 walk 内用 sysctl 写 `sig_enforce=0`（不增加 walk），用于在 root shell 里 `./libksud.so insmod ./kernelsu_shim_v3.ko` 加载 KernelSU。命中是真 5/5 mm_struct（概率性，约 40%–50% 是好匹配）；坏匹配在第一个 walk `pselect ret=0` 时立即中止当前 loader，由外层自动重开新 loader 重试。root 仅本 boot 有效，重启后恢复 |

**`--full-bakasu`** 会忽略 `--permissive-selinux` / `--disable-sig-enforcing`（permissive 与 sigoff 已在链内执行）。

**链的执行过程**：4 个 walk 依次为：`selinux_state.enforcing=0` → `user_reserve_kbytes` 表项的 `data` 指向自身（自指，附带写只落在表项自身的 maxlen/mode 字段上）→ 两个表项的 `mode=0666`。随后 loader（uid 2000）打开这两个 sysctl 文件，通过 `pwrite(A, &B.data)` + `pwrite(A, target)` + `pwrite(B, value)` / `read(B)` 做零寄生的任意内核 8 字节读写：从 `init_task.tasks` 尾部沿 `.prev` 按 pid 找到 donor 的 `task_struct`，读 `cred` 指针，写 `cred+0x24=0`（securebits=0）、`cred+0x38`/`cred+0x40`（cap_effective / cap_bset），写 `sig_enforce=0`（`--full-bakasu`），读取回验后把表项 maxlen/mode 修复回 8/0644，然后发 SIGUSR1 唤醒 donor：donor `setresuid(0,0,0)` 并 exec `bakasu_insmod.sh`。脚本 `echo 0 > /proc/sys/kernel/kptr_restrict`（否则 `/proc/kallsyms` 全 0，libksud 无法解析符号地址），确认 `sig_enforce=N` 后立刻 `./libksud.so insmod ./kernelsu_shim_v3.ko`，验证 `/proc/modules` 与 `libksud.so debug version/info` 后写成功标记 `.bakasu_ok`。成功判定以工作目录下 `.bakasu_ok` 为准。

**`--root-shell`** 是独立模式，会忽略 `--permissive-selinux` / `--full-bakasu`（permissive 是链内固定步骤）；唯一可与它组合的是 `--disable-sig-enforcing`。成功判定以工作目录下 `.root_shell_ok`（内容 `ROOT_SHELL_OK uid=0`）为准；没有 tty 时（如 `adb shell "命令"` 或管道输入）脚本会用普通 `sh` 读 stdin，不打印 tty/job-control 警告。

## 仓库结构

```
.
├── Makefile              # make 一步产出单个自包含 ELF
├── README.md / README_en.md
├── src/
│   ├── main.c            # 主 CLI：参数解析 + 43499 单程链编排
│   ├── assets.S          # .incbin：把 43499 payload / KSU 加载链 / 脚本编进 ELF
│   ├── embed.c/.h        # 运行时自解压
│   └── loader.c          # 43499 preload payload 的 dlopen loader
├── assets/               # 被嵌入的资产
│   ├── gl_preload*.so, gl_preload_root.so, root_shell.sh  # 43499 写原语 payload 与 root shell 脚本
│   └── kernelsu_shim_v3.ko, libksud.so, bakasu_insmod.sh  # BakaSU/KernelSU 加载链
├── tools/
│   ├── deploy.sh         # 只 push 那一个自包含二进制
│   └── run.sh            # 一键运行（host 侧）
└── build/                # 编译产物（make 生成）
```

## 编译

需要 Android NDK（通过 `ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT` 环境变量指定，或 `make NDK=/path/to/ndk`）。目标 `aarch64-linux-android21`。

```sh
make                    # → build/dco-exploit（单个自包含 ELF，约 7.4 MB）
make clean
```


## 前置条件 / 已知限制

- 仅支持上述 5.10.136 的具体内核（写目标为静态偏移）。
- `--disable-sig-enforcing` 单独使用时，若 SELinux 仍为 Enforcing，`sysfs` 读回会被拒绝，无法自动确认成功；建议先执行 `--permissive-selinux`。
- 43499 落地有概率性：KernelSnitch 真 5/5 命中约每 6–10 次尝试一次，其中约 40%–50% 是好匹配（其余是 reclaimed 页未就位、首个 walk `pselect ret=0` 的坏匹配，会安全中止并自动重试）。成功所需时间取决于抽中好匹配，通常几十秒到几分钟；锁屏态与解锁态均可运行。
- `--root-shell` 的 root 权限仅在本 boot 有效，SELinux 保持 permissive 直到重启。
- 日志带 `[毫秒时间戳]` 前缀，`ROOT PROOF` 标签为 `DCO-AL00`。

## 致谢与许可

本项目建立在以下公开工作之上，按贡献性质分为两类。

**代码 / 二进制资产来源**

- [djakh564/LIO-AL00-Proot](https://github.com/djakh564/LIO-AL00-Proot)（GPL-3.0）—— 本项目 `gl_preload.so` 等 43499 payload 与 `LIO_*` 环境变量体系的直接来源，目标 HUAWEI Mate 30 Pro 4G（LIO-AL00，Kirin 990 / HarmonyOS 4.2 / Linux 5.10.43）。KernelSnitch 侧信道、exp64 写原语、configfs 任意读写、fk3 cred 接管、hvc3 SELinux 伪装均出自该项目。
- [KernelSU](https://github.com/tiann/KernelSU) —— 上游 root 方案与 UAPI；[BakaSU](https://github.com/Baka-SU/BakaSU)（前 ReSukiSU）—— 本项目 ko 与 libksud 的源码基线（kernel 目录 GPL-2.0，其余 GPL-3.0+）。

**漏洞研究与机型移植参考（仅参考思路，未使用其代码）**

- [CVE-2026-43499 / GhostLock 原始研究](https://github.com/NebuSec/CyberMeowfia/tree/main/IonStack/CVE-2026-43499)（IonStack / NebuSec）；LIO 链路的直接上游 [IonStack-HW](https://github.com/qwe28256/IonStack-HW) 与漏洞分析 [Linuxoid-cn/CVE-2026-43499-Poc-Analysis](https://github.com/Linuxoid-cn/CVE-2026-43499-Poc-Analysis)。
- [zfgysyuef/CVE-2026-43499-ALN](https://github.com/zfgysyuef/CVE-2026-43499-ALN) —— HUAWEI Mate60 Pro（ALN-AL00，5.10.43）移植。本项目参考其参数化启动器 + 哈希固定产物的架构思路
- 同一 CVE 的其他机型公开移植，用于交叉核对思路：Galaxy Z Fold4（SM-F9360，5.10.236）、Galaxy S24 系列（SM-S92X0，6.1.x）、HONOR Pad 9（HEY2-W09，5.10.252），以及 [x-spy/CVE-2026-43499-popsicle](https://github.com/x-spy/CVE-2026-43499-popsicle)、[Colorful-glassblock/duchamp-root](https://github.com/Colorful-glassblock/duchamp-root)、[woshimaniubi8/CVE-2026-43499-root-KernelSU](https://github.com/woshimaniubi8/CVE-2026-43499-root-KernelSU)。

本项目仅供授权设备上的安全研究与教学使用。
