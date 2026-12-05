#!/system/bin/sh
#####################################################################
#  Magisk ADB Live Setup  ——  设备端执行脚本
#
#  由 magisk-adb.sh 自动推送到 /data/local/tmp/magisk-adb 并调用，
#  一般不需要手动运行。
#
#  流程移植自 Magisk 官方 v31.1  scripts/avd_setup.sh：
#  https://github.com/topjohnwu/Magisk/blob/v31.1/scripts/avd_setup.sh
#  官方用它给「已 root（adb root）的模拟器/调试机」做 Magisk 的
#  live（临时）安装：不动 boot 镜像、不写系统分区，重启即失效。
#####################################################################

# 默认用脚本自身所在目录，使 exploit 自解压到任意工作目录后都能直接跑；
# 也可用 RDIR 环境变量覆盖（兼容旧的 magisk-adb.sh 调用方式）。
_SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd)
RDIR="${RDIR:-${_SELF_DIR:-/data/local/tmp/magisk-adb}}"
MAGISKBIN=/data/adb/magisk

################################
# 第一步：改用自带的 busybox sh
################################
if [ -z "${FIRST_STAGE:-}" ]; then
    FIRST_STAGE=1
    export FIRST_STAGE
    ASH_STANDALONE=1
    export ASH_STANDALONE
    if [ -x "$RDIR/busybox" ]; then
        exec "$RDIR/busybox" sh "$0" "$@"
    fi
fi

ui()   { echo "$*"; }
warn() { echo "!  $*" >&2; }
die()  { echo "!! $*" >&2; exit 1; }

# 和 magisk 二进制里 get_magisk_tmp() 完全一致的探测顺序
get_mtmp() {
    if [ -e /debug_ramdisk/.magisk ]; then
        echo /debug_ramdisk
    elif [ -e /sbin/.magisk ]; then
        echo /sbin
    else
        echo ""
    fi
}

have_zygote() { pidof zygote64 zygote >/dev/null 2>&1; }
ensure_zygote() {
    if ! have_zygote; then
        warn "zygote 未运行，重新拉起"
        start
    fi
}

# 当前目录存在名为 magisk 的文件时，mount 会失败，先挪开
mount_tmpfs() {
    _mt_target=$1
    _mt_moved=0
    if [ -e ./magisk ]; then
        mv magisk magisk.tmp
        _mt_moved=1
    fi
    mount -t tmpfs -o mode=0755 magisk "$_mt_target"
    _mt_rc=$?
    if [ "$_mt_moved" = 1 ]; then
        mv magisk.tmp magisk
    fi
    return $_mt_rc
}

need_root() {
    [ "$(id -u)" = 0 ] || die "需要 root 权限：请先执行 adb root（只有 userdebug / eng 固件支持）"
}

# 包名或 uid -> uid
resolve_uid() {
    case "$1" in
        ''|*[!0-9]*)
            cmd package list packages -U "$1" 2>/dev/null \
                | tr ' ' '\n' | sed -n 's/^uid://p' | head -n 1
            ;;
        *)
            echo "$1"
            ;;
    esac
}

grant_one() {
    _go_uid=$1
    [ -n "$_go_uid" ] || return 1
    # policies 表：policy 0=Query 1=Deny 2=Allow 3=Restrict；until=0 表示永久
    "$MAGISKTMP/magisk" --sqlite \
        "INSERT OR REPLACE INTO policies (uid,policy,until,logging,notification) VALUES($_go_uid,2,0,1,1)" \
        >/dev/null 2>&1
}

reset_bootloop() {
    [ -n "${MAGISKTMP:-}" ] && [ -x "$MAGISKTMP/magisk" ] || return 0
    "$MAGISKTMP/magisk" --sqlite \
        "INSERT OR REPLACE INTO settings (key,value) VALUES('bootloop',0)" >/dev/null 2>&1
}

################################
# up：模拟开机流程，拉起 Magisk
################################
cmd_up() {
    need_root

    _up_old=$(get_mtmp)
    if pidof magiskd >/dev/null 2>&1; then
        if [ -z "$_up_old" ] || [ ! -e "$_up_old/.magisk/live" ]; then
            if [ -z "${FORCE:-}" ]; then
                die "检测到正式安装的 Magisk 守护进程(magiskd)正在运行。
   本工具只做「临时 live 安装」，请先在正式环境里卸载 Magisk，
   或者加 --force 强行继续（不推荐）。"
            fi
            warn "已有 magiskd 在运行，--force：继续"
        fi
    fi

    [ -d "$RDIR" ] || die "找不到 $RDIR，请用 magisk-adb.sh 运行"
    cd "$RDIR" || die "无法进入 $RDIR"
    [ -f magisk ] || die "缺少 $RDIR/magisk，请用 magisk-adb.sh 运行"
    [ -f busybox ] || die "缺少 $RDIR/busybox，请用 magisk-adb.sh 运行"

    # 任何情况下都别把设备丢在「没有 zygote」的状态
    trap ensure_zygote EXIT INT TERM HUP

    ui "== Magisk ADB Live Setup (Magisk 31.1) =="
    ui "API: $(getprop ro.build.version.sdk)   ABI: $(getprop ro.product.cpu.abi)   SELinux: $(getenforce 2>/dev/null)"

    ############################################################
    ui ""
    ui "[1/7] 停止原有 magiskd 与 zygote"
    ############################################################
    if [ -n "$_up_old" ] && [ -x "$_up_old/magisk" ]; then
        "$_up_old/magisk" --stop >/dev/null 2>&1
    fi
    "$RDIR/magisk" --stop >/dev/null 2>&1
    stop
    sleep 1
    # 只卸载我们自己上次挂的 tmpfs，别碰系统的 /debug_ramdisk
    [ -e /debug_ramdisk/.magisk ] && umount -l /debug_ramdisk 2>/dev/null
    [ -e /sbin/.magisk ] && umount -l /sbin 2>/dev/null

    ############################################################
    ui "[2/7] 建立 Magisk 临时目录 (tmpfs)"
    ############################################################
    if [ -d /debug_ramdisk ] && [ ! -L /debug_ramdisk ]; then
        # Android 10+ (2-stage init)，对应官方脚本的 "Android Q+ without sbin" 分支
        MAGISKTMP=/debug_ramdisk
        mount_tmpfs "$MAGISKTMP" || die "无法在 $MAGISKTMP 上挂载 tmpfs"
    elif mount | grep -q ' rootfs '; then
        # Android 7.x - 8.0 传统 rootfs
        mount -o rw,remount / || die "无法把 / remount 成可写"
        rm -rf /root
        mkdir -p /root /sbin 2>/dev/null
        chmod 750 /root /sbin
        ln /sbin/* /root 2>/dev/null
        mount -o ro,remount /
        mount_tmpfs /sbin || die "无法在 /sbin 上挂载 tmpfs"
        chcon u:object_r:rootfs:s0 /sbin 2>/dev/null
        ln -sf /root/* /sbin 2>/dev/null
        MAGISKTMP=/sbin
    elif [ -e /sbin ]; then
        # Android 9 传统 system-as-root
        mount_tmpfs /sbin || die "无法在 /sbin 上挂载 tmpfs"
        chcon u:object_r:rootfs:s0 /sbin 2>/dev/null
        mkdir -p /dev/sysroot
        _up_block=$(mount | grep ' / ' | awk '{ print $1 }')
        [ "$_up_block" = "/dev/root" ] && _up_block=/dev/block/vda1
        mount -o ro "$_up_block" /dev/sysroot 2>/dev/null
        for _up_f in /dev/sysroot/sbin/*; do
            [ ! -e "$_up_f" ] && break
            if [ -L "$_up_f" ]; then
                cp -af "$_up_f" /sbin 2>/dev/null
            else
                _up_sf="/sbin/$(basename "$_up_f")"
                : > "$_up_sf" 2>/dev/null
                mount -o bind "$_up_f" "$_up_sf" 2>/dev/null
            fi
        done
        umount -l /dev/sysroot 2>/dev/null
        rm -rf /dev/sysroot
        MAGISKTMP=/sbin
    else
        die "本机既没有 /debug_ramdisk 也没有 /sbin，无法建立 Magisk 临时目录"
    fi
    ui "    MAGISKTMP = $MAGISKTMP"

    ############################################################
    ui "[3/7] 部署 $MAGISKBIN"
    ############################################################
    mkdir -p "$MAGISKBIN" || die "无法创建 $MAGISKBIN"
    chmod 755 "$MAGISKBIN"
    mkdir -p /data/adb/modules /data/adb/modules_update \
             /data/adb/post-fs-data.d /data/adb/service.d
    cp -af "$RDIR"/assets/*.sh "$MAGISKBIN"/ || die "复制 assets 失败"

    _up_files="magisk magiskpolicy"
    if [ -e /system/bin/linker ] && [ -e /system/bin/linker64 ] && [ -f magisk32 ]; then
        _up_files="$_up_files magisk32"
    fi
    for _up_f in $_up_files; do
        [ -f "$_up_f" ] || die "缺少 $RDIR/$_up_f"
        chmod 755 "$_up_f"
        cp -af "$_up_f" "$MAGISKTMP/$_up_f" || die "复制 $_up_f 到 $MAGISKTMP 失败"
        cp -af "$_up_f" "$MAGISKBIN/$_up_f"
    done
    for _up_f in magiskboot magiskinit busybox; do
        [ -f "$_up_f" ] || die "缺少 $RDIR/$_up_f"
        chmod 755 "$_up_f"
        cp -af "$_up_f" "$MAGISKBIN/$_up_f"
    done

    ln -sf ./magisk "$MAGISKTMP/su"
    ln -sf ./magisk "$MAGISKTMP/resetprop"
    ln -sf ./magiskpolicy "$MAGISKTMP/supolicy"

    mkdir -p "$MAGISKTMP/.magisk/device" "$MAGISKTMP/.magisk/worker"
    mount_tmpfs "$MAGISKTMP/.magisk/worker" || die "无法挂载 worker tmpfs"
    mount --make-private "$MAGISKTMP/.magisk/worker" 2>/dev/null \
        || mount -o rprivate "$MAGISKTMP/.magisk/worker" 2>/dev/null \
        || mount -o private "$MAGISKTMP/.magisk/worker" 2>/dev/null
    : > "$MAGISKTMP/.magisk/config"
    : > "$MAGISKTMP/.magisk/live"
    export MAGISKTMP
    ui "    二进制已就位"

    ############################################################
    ui "[4/7] 预初始化与 SELinux 规则"
    ############################################################
    # magiskd reads the zygisk flag from settings only on first start; later
    # sqlite writes do not rebuild the engine. Preset it before this first run.
    "$MAGISKTMP/magisk" --sqlite \
        "INSERT OR REPLACE INTO settings (key,value) VALUES('zygisk',1)" \
        >/dev/null 2>&1 \
        && ui "    zygisk 已预置为 1（magiskd 首次启动即启用）"
    MAKEDEV=1 "$MAGISKTMP/magisk" --preinit-device 2>/dev/null \
        || warn "--preinit-device 失败（可能无影响）"

    # ---------------------------------------------------------------
    # Skip magiskpolicy --live by default: the exploit points
    # selinux_state.policy at a synthetic policydb, and magiskpolicy --live
    # would write real rules into it and crash init. magiskd/su/manager do not
    # need this step. Set FORCE_MAGISKPOLICY=1 to force the original behavior.
    # ---------------------------------------------------------------
    if [ -n "${FORCE_MAGISKPOLICY:-}" ]; then
    if [ -d /sys/fs/selinux ]; then
        _up_rule="$MAGISKTMP/.magisk/preinit/sepolicy.rule"
        _up_rc=""
        [ -f "$_up_rule" ] && _up_rc="--apply $_up_rule"
        if [ -f /vendor/etc/selinux/precompiled_sepolicy ]; then
            "$MAGISKTMP/magiskpolicy" --load /vendor/etc/selinux/precompiled_sepolicy \
                --live --magisk $_up_rc
        elif [ -f /sepolicy ]; then
            "$MAGISKTMP/magiskpolicy" --load /sepolicy --live --magisk $_up_rc
        else
            "$MAGISKTMP/magiskpolicy" --live --magisk $_up_rc
        fi
        [ $? -ne 0 ] && warn "加载 SELinux 规则失败（Enforcing 下可能影响部分功能）"
    fi
    else
        ui "    跳过 magiskpolicy（伪造 policy 与 --live 冲突）"
    fi

    ############################################################
    ui "[5/7] 安装模块"
    ############################################################
    if [ $# -gt 0 ]; then
        for _up_zip in "$@"; do
            ui "    -> $(basename "$_up_zip")"
            # BOOTMODE=true 表示「已开机状态安装」，模块先进 modules_update，
            # 随后 post-fs-data 会把它升级到 modules 并挂载
            if BOOTMODE=true MAGISKTMP="$MAGISKTMP" "$MAGISKTMP/magisk" \
                    --install-module "$_up_zip"; then
                ui "       完成"
            else
                warn "模块安装失败: $_up_zip"
            fi
        done
    else
        ui "    (没有指定模块，跳过)"
    fi

    ############################################################
    ui "[6/7] 模拟开机流程 (post-fs-data -> zygote -> service)"
    ############################################################
    setprop sys.boot_completed 0 2>/dev/null
    if ! grep -q ' /cache ' /proc/mounts; then
        mount -t tmpfs -o mode=0755 tmpfs /cache 2>/dev/null
    fi

    "$MAGISKTMP/magisk" --post-fs-data || warn "post-fs-data 阶段报告错误"

    start
    _up_n=0
    while [ "$_up_n" -lt 30 ]; do
        have_zygote && break
        sleep 1
        _up_n=$((_up_n + 1))
    done
    have_zygote && ui "    zygote 已启动" || warn "zygote 未在 30 秒内启动"

    "$MAGISKTMP/magisk" --service
    sleep 2
    "$MAGISKTMP/magisk" --boot-complete

    # 复位 bootloop 计数，避免下次被判定为安全模式而禁用全部模块
    reset_bootloop

    ############################################################
    ui "[7/7] 总结"
    ############################################################
    ui ""
    ui "   MAGISKTMP : $MAGISKTMP"
    ui "   Magisk    : $("$MAGISKTMP/magisk" -c 2>/dev/null)"
    if pidof magiskd >/dev/null 2>&1; then
        ui "   magiskd   : 运行中"
    else
        ui "   magiskd   : 未运行（请看上面的错误信息）"
    fi
    _up_n=0
    for _up_d in /data/adb/modules/*; do
        [ -d "$_up_d" ] || continue
        [ "$(basename "$_up_d")" = ".core" ] && continue
        case "$(basename "$_up_d")" in
            *lost+found*) continue ;;
        esac
        _up_n=$((_up_n + 1))
    done
    ui "   模块数量  : $_up_n"
    ui ""
    ui "   自检: adb shell su -c id      (应输出 uid=0(root))"
    ui "   注意: live 安装重启后失效，重启后重新跑一次本脚本即可。"
}

################################
# 其它子命令
################################
cmd_grant() {
    need_root
    MAGISKTMP=$(get_mtmp)
    [ -n "$MAGISKTMP" ] && [ -x "$MAGISKTMP/magisk" ] \
        || die "Magisk 还没拉起来，请先执行 up"
    [ $# -gt 0 ] || die "用法: grant <包名|uid> [更多...]"
    for _g_t in "$@"; do
        _g_uid=$(resolve_uid "$_g_t")
        if [ -z "$_g_uid" ]; then
            warn "找不到 $_g_t 的 uid"
            continue
        fi
        if grant_one "$_g_uid"; then
            ui "已授权 root: $_g_t (uid=$_g_uid)"
        else
            warn "授权失败: $_g_t (uid=$_g_uid)"
        fi
    done
}

cmd_revoke() {
    need_root
    MAGISKTMP=$(get_mtmp)
    [ -n "$MAGISKTMP" ] || die "Magisk 还没拉起来"
    [ $# -gt 0 ] || die "用法: revoke <包名|uid> [更多...]"
    for _r_t in "$@"; do
        _r_uid=$(resolve_uid "$_r_t")
        [ -n "$_r_uid" ] || { warn "找不到 $_r_t"; continue; }
        "$MAGISKTMP/magisk" --sqlite \
            "DELETE FROM policies WHERE uid=$_r_uid" >/dev/null 2>&1
        ui "已取消授权: $_r_t (uid=$_r_uid)"
    done
}

cmd_status() {
    MAGISKTMP=$(get_mtmp)
    ui "API Level : $(getprop ro.build.version.sdk)"
    ui "ABI       : $(getprop ro.product.cpu.abi)"
    ui "SELinux   : $(getenforce 2>/dev/null)"
    ui "shell uid : $(id -u)"
    if [ -n "$MAGISKTMP" ] && [ -x "$MAGISKTMP/magisk" ]; then
        if [ -e "$MAGISKTMP/.magisk/live" ]; then
            ui "MAGISKTMP : $MAGISKTMP  (live 临时安装)"
        else
            ui "MAGISKTMP : $MAGISKTMP"
        fi
        ui "Magisk    : $("$MAGISKTMP/magisk" -c 2>/dev/null)"
        if pidof magiskd >/dev/null 2>&1; then
            ui "magiskd   : 运行中"
        else
            ui "magiskd   : 未运行"
        fi
    else
        ui "MAGISKTMP : (无)"
        ui "Magisk    : 未拉起"
    fi
    ui "---------- 已装模块 ----------"
    _s_n=0
    for _s_d in /data/adb/modules/* /data/adb/modules_update/*; do
        [ -d "$_s_d" ] || continue
        _s_name=$(basename "$_s_d")
        case "$_s_name" in
            .core|lost+found) continue ;;
        esac
        case "$_s_d" in
            */modules_update/*) _s_state="待生效" ;;
            *)
                if [ -e "$_s_d/disable" ]; then
                    _s_state="已禁用"
                elif [ -e "$_s_d/remove" ]; then
                    _s_state="待删除"
                else
                    _s_state="启用"
                fi
                ;;
        esac
        ui "  [$_s_state] $_s_name"
        _s_n=$((_s_n + 1))
    done
    [ "$_s_n" = 0 ] && ui "  (无)"
}

cmd_stop() {
    need_root
    MAGISKTMP=$(get_mtmp)
    if [ -n "$MAGISKTMP" ] && [ -x "$MAGISKTMP/magisk" ]; then
        "$MAGISKTMP/magisk" --stop >/dev/null 2>&1
    fi
    stop
    sleep 1
    [ -e /debug_ramdisk/.magisk ] && umount -l /debug_ramdisk 2>/dev/null
    [ -e /sbin/.magisk ] && umount -l /sbin 2>/dev/null
    start
    ui "已停止 live Magisk，zygote 已重启（Magisk 相关挂载已卸载）"
    ui "提示：/data/adb/magisk 与已安装模块仍在，需要清除见 clean"
}

cmd_clean() {
    cmd_stop
    rm -rf "$RDIR"
    ui "已删除 $RDIR"
}

################
# 参数分发
################
ACTION=${1:-status}
[ $# -gt 0 ] && shift

case "$ACTION" in
    up)      cmd_up "$@" ;;
    grant)   cmd_grant "$@" ;;
    revoke)  cmd_revoke "$@" ;;
    status)  cmd_status ;;
    stop)    cmd_stop ;;
    clean)   cmd_clean ;;
    *)
        echo "未知子命令: $ACTION" >&2
        echo "可用: up | grant | revoke | status | stop | clean" >&2
        exit 2
        ;;
esac
