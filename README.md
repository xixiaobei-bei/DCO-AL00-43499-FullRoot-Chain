# DCO-43499 — 一键 Root / Permissive / Magisk / KernelSU 利用链

[English](README_en.md)

## 使用

从Release下载dco-exploit二进制文件，随后执行：

```sh
adb push build/dco-exploit /data/local/tmp/dco-exploit/dco-exploit
adb shell chmod +x /data/local/tmp/dco-exploit/dco-exploit

adb shell /data/local/tmp/dco-exploit/dco-exploit --permissive-selinux      # 只关 SELinux
adb shell /data/local/tmp/dco-exploit/dco-exploit --disable-sig-enforcing   # 只关 sig（建议先 permissive）
adb shell /data/local/tmp/dco-exploit/dco-exploit --full-magiskd            # 完整链，拉起 Magisk
adb shell /data/local/tmp/dco-exploit/dco-exploit --full-bakasu             # 完整链 + 加载 BakaSU/KernelSU ko + 停 Magisk
```

二进制首次运行会打印 `[embed] extracted N artifacts to ...`，即自解压完成。之后所有资产都在 `/data/local/tmp/dco-exploit`。

四个参数对应四种能力：

| 参数 | 底层漏洞 | 效果 |
|---|---|---|
| `--permissive-selinux` | CVE-2026-43499（futex PI 悬垂 waiter UAF） | 把 `selinux_state.enforcing` 写为 0（Permissive） |
| `--disable-sig-enforcing` | CVE-2026-43499 写原语 | 把内核 `sig_enforce` 写为 0（允许加载未签名 ko） |
| `--full-magiskd` | 43499 + DirtyFrag + Magisk live | 完整链：关 SELinux → init 域 root → 拉起 Magisk daemon 并授权 shell |
| `--full-bakasu` | 上述完整链 + 原子 sigoff + libksud insmod | 加载 Magisk 拿 root → 原子关 sig 并立刻 insmod 内嵌 BakaSU/KernelSU ko → `su -c "magisk --stop"` 让 KernelSU 接管 root |

**`--full-magiskd` / `--full-bakasu` 会忽略 `--permissive-selinux` 和 `--disable-sig-enforcing`**：它们内部已经包含 permissive 步骤，且 sig 只在确有需要时才关，避免重复触发导致异常。它们还是**幂等**的：若 `@dfks` root 通道已存活就跳过 DirtyFrag，若 magiskd 已运行就跳过安装，不会重复触发有 reboot 风险的漏洞。

### `--full-bakasu` 的原子窗口

厂商守护进程会在几秒内把 `sig_enforce` 从 N 复位回 Y。因此内嵌的
`bakasu_insmod.sh` 在**同一 shell 会话内**：后台跑 `LIO_SIGOFF=1` payload（输出到文件而非管道，避免 loader 卡死），
tight-poll `sig_enforce`，一旦读到 N 就**立即**用 `libksud.so insmod` 加载 v3 ko，不给复位的时间窗。
v3 ko 带 `KSU_DCO_KEEP_PERMISSIVE`，加载后 SELinux 保持 permissive，Magisk root 仍然有效；
最后 `su -c "magisk --stop"` 停掉 magiskd，把 root 交给 KernelSU。

## 仓库结构

```
.
├── Makefile              # make 一步产出单个自包含 ELF
├── README.md / README_en.md
├── java/
│   ├── IpsecBridge.java  # 最小 IpSecManager helper（替代 DirtyFrag App）
│   └── build_dex.sh      # javac + d8 编译 IpsecBridge.dex（跨平台）
├── src/
│   ├── main.c            # 主 CLI：参数解析 + 四个阶段编排
│   ├── assets.S          # .incbin：把所有资产编进 ELF
│   ├── embed.c/.h        # 运行时自解压
│   ├── xfrm_sa.c/.h      # netlink XFRM 直建（shell 无 CAP_NET_ADMIN，参考/备选）
│   ├── loader.c          # 43499 preload payload 的 dlopen loader
│   ├── kgsh4.c           # @dfks init 域 root 通道客户端
│   └── df/               # DirtyFrag native exploit 源码（审计用）
├── assets/               # 哈希固定的已验证资产（全部被嵌入）
│   ├── IpsecBridge.dex, gl_preload*.so, dfroot_stageM3.so
│   ├── magisk*, busybox, live.sh
│   ├── kernelsu_shim_v3.ko, libksud.so, bakasu_insmod.sh  # BakaSU/KernelSU 加载链
│   └── magisk-assets/*.sh  # Magisk boot-patch 脚本（6 个）
├── tools/
│   ├── deploy.sh         # 只 push 那一个自包含二进制
│   └── run.sh            # 一键运行（host 侧）
└── build/                # 编译产物（make 生成）
```

## 编译

需要 Android NDK（通过 `ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT` 环境变量指定，或 `make NDK=/path/to/ndk`）。目标 `aarch64-linux-android21`。

```sh
make                    # → build/dco-exploit（单个自包含 ELF，约 11 MB）
make clean
make dex                # 可选：重新编译内嵌的 IpsecBridge.dex
make dfexp-src          # 可选：从源码重建 DirtyFrag payload（审计用）
```

`build_dex.sh` 跨平台（Linux/WSL 与 Windows Git Bash 均可），按以下顺序自动定位 `android.jar` 和 `d8.jar`：环境变量 `ANDROID_JAR` / `D8_JAR` → `$ANDROID_HOME` / `$ANDROID_SDK_ROOT` → `$HOME/Android/Sdk`。d8 统一以 `java -cp d8.jar com.android.tools.r8.D8` 调用，两端产出哈希一致。

> `dfexp` 运行时使用哈希固定的 `assets/dfroot_stageM3.so`，不是源码编译产物；后者仅作可审计备选。

## 前置条件 / 已知限制

- 仅支持上述 5.10.136 的具体内核（写目标为静态偏移）。
- `--disable-sig-enforcing` 单独使用时，若 SELinux 仍为 Enforcing，`sysfs` 读回会被拒绝，无法自动确认成功；建议先执行 `--permissive-selinux`。
- 43499 落地有概率性；失败重启属已知风险，属主需知悉。

## 致谢与许可

本项目建立在以下公开工作之上，按贡献性质分为两类。

**代码 / 二进制资产来源**

- [djakh564/LIO-AL00-Proot](https://github.com/djakh564/LIO-AL00-Proot)（GPL-3.0）—— 本项目 `gl_preload.so` 等 43499 payload 与 `LIO_*` 环境变量体系的直接来源，目标 HUAWEI Mate 30 Pro 4G（LIO-AL00，Kirin 990 / HarmonyOS 4.2 / Linux 5.10.43）。KernelSnitch 侧信道、exp64 写原语、configfs 任意读写、fk3 cred 接管、hvc3 SELinux 伪装与 Magisk live 链路均出自该项目。
- [Magisk](https://github.com/topjohnwu/Magisk) —— live install / avd_setup 机制；华为 live 脚本移植参考 [Winkmoon](https://github.com/Winkmoon)。
- [DirtyFrag](https://github.com/mitschud/DirtyFrag)（CVE-2026-43284，IPsec/ESP 页缓存写）及其上游 [diabl0w/DFRoot](https://github.com/diabl0w/DFRoot)。
- [KernelSU](https://github.com/tiann/KernelSU) —— 上游 root 方案与 UAPI；[BakaSU](https://github.com/Baka-SU/BakaSU)（前 ReSukiSU）—— 本项目 ko 与 libksud 的源码基线（kernel 目录 GPL-2.0，其余 GPL-3.0+）。

**漏洞研究与机型移植参考（仅参考思路，未使用其代码）**

- [CVE-2026-43499 / GhostLock 原始研究](https://github.com/NebuSec/CyberMeowfia/tree/main/IonStack/CVE-2026-43499)（IonStack / NebuSec）；LIO 链路的直接上游 [IonStack-HW](https://github.com/qwe28256/IonStack-HW) 与漏洞分析 [Linuxoid-cn/CVE-2026-43499-Poc-Analysis](https://github.com/Linuxoid-cn/CVE-2026-43499-Poc-Analysis)。
- [zfgysyuef/CVE-2026-43499-ALN](https://github.com/zfgysyuef/CVE-2026-43499-ALN) —— HUAWEI Mate60 Pro（ALN-AL00，5.10.43）移植。本项目参考其参数化启动器 + 哈希固定产物的架构思路
- 同一 CVE 的其他机型公开移植，用于交叉核对思路：Galaxy Z Fold4（SM-F9360，5.10.236）、Galaxy S24 系列（SM-S92X0，6.1.x）、HONOR Pad 9（HEY2-W09，5.10.252），以及 [x-spy/CVE-2026-43499-popsicle](https://github.com/x-spy/CVE-2026-43499-popsicle)、[Colorful-glassblock/duchamp-root](https://github.com/Colorful-glassblock/duchamp-root)、[woshimaniubi8/CVE-2026-43499-root-KernelSU](https://github.com/woshimaniubi8/CVE-2026-43499-root-KernelSU)。
- DirtyFrag 的机型移植文档：[MEIZU 20 Pro（5.15.119）](https://github.com/h5hg6vy8nt-hue/meizu20pro-temp-root)、[iQOO Neo8（PD2301，5.10.246）](https://github.com/yunjianj/iqooNeo8-V2301A-DirtyFrag)。

本项目仅供授权设备上的安全研究与教学使用。
