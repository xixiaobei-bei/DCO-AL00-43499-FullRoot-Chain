/*
 * assets.S - embed every runtime artifact into the single exploit binary.
 *
 * Each asset is emitted as [name]_start / [name]_end symbol pair in .rodata.
 * main.c walks a table of these pairs and writes them to the workdir at
 * startup (self-extraction), so deployment needs only ONE binary pushed to
 * the device. No external .so / .ko / script files required.
 *
 * Everything here belongs to the pure CVE-2026-43499 chain: write-primitive
 * payloads, the single-run root payload, and the KernelSU ko loader. No
 * DirtyFrag / Magisk artifacts are embedded.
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
        /* single-run donor-root chain (root + caps + permissive + sigoff) */
        EMBED a_gl_preload_root,   "assets/gl_preload_root.so"
        EMBED a_root_shell_sh,     "assets/root_shell.sh"

        /* loader (built from source by make) */
        EMBED a_loader,            "build/loader"

        /* BakaSU / KernelSU LKM load chain (--full-bakasu) */
        EMBED a_bakasu_ko,         "assets/kernelsu_shim_v3.ko"
        EMBED a_libksud,           "assets/libksud.so"
        EMBED a_bakasu_sh,         "assets/bakasu_insmod.sh"
