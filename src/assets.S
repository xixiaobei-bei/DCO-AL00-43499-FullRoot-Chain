/*
 * assets.S - embed every runtime artifact into the single exploit binary.
 *
 * Each asset is emitted as [name]_start / [name]_end symbol pair in .rodata.
 * main.c walks a table of these pairs and writes them to the workdir at
 * startup (self-extraction), so deployment needs only ONE binary pushed to
 * the device. No external dex / .so / magisk / script files required.
 *
 * .incbin paths are relative to the directory make invokes clang from
 * (the repository root). See Makefile target for build/dco-exploit.
 */
        .section .rodata
        .balign 8

.macro EMBED name, path
        .global \name\()_start
        .global \name\()_end
\name\()_start:
        .incbin "\path"
\name\()_end:
        .byte 0
        .balign 8
.endm

        /* 43499 write-primitive payloads */
        EMBED a_gl_preload,        "assets/gl_preload.so"
        EMBED a_gl_preload_sigoff, "assets/gl_preload_sigoff.so"

        /* DirtyFrag init-domain payload */
        EMBED a_dfexp,             "assets/dfroot_stageM3.so"

        /* IPsec SA helper (app_process dex) */
        EMBED a_ipsec_dex,         "assets/IpsecBridge.dex"

        /* Loader + root-channel client (built from source by make) */
        EMBED a_loader,            "build/loader"
        EMBED a_kgsh4,             "build/kgsh4"

        /* Magisk live-install suite */
        EMBED a_magisk,            "assets/magisk"
        EMBED a_busybox,           "assets/busybox"
        EMBED a_magiskboot,        "assets/magiskboot"
        EMBED a_magiskinit,        "assets/magiskinit"
        EMBED a_magiskpolicy,      "assets/magiskpolicy"
        EMBED a_live_sh,           "assets/live.sh"

        /* BakaSU / KernelSU LKM load chain (--full-bakasu) */
        EMBED a_bakasu_ko,         "assets/kernelsu_shim_v3.ko"
        EMBED a_libksud,           "assets/libksud.so"
        EMBED a_bakasu_sh,         "assets/bakasu_insmod.sh"

        /* Magisk boot-patch helper scripts */
        EMBED a_ma_addon,          "assets/magisk-assets/addon.d.sh"
        EMBED a_ma_appfunc,        "assets/magisk-assets/app_functions.sh"
        EMBED a_ma_bootpatch,      "assets/magisk-assets/boot_patch.sh"
        EMBED a_ma_moduleinst,     "assets/magisk-assets/module_installer.sh"
        EMBED a_ma_uninstall,      "assets/magisk-assets/uninstaller.sh"
        EMBED a_ma_utilfunc,       "assets/magisk-assets/util_functions.sh"
