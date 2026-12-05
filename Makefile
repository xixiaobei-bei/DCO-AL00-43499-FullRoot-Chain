# dco-exploit build
#
# Target: arm64 Android 12 / kernel 5.10.136 (CVE-2026-43499 write primitive).
# Host: Linux or Windows Git Bash with an Android NDK (r27c or compatible).
# Override the toolchain with `make NDK=/path/to/ndk`.
#
#   make            build the single self-contained binary build/dco-exploit
#   make clean      remove build/
#   make dex        rebuild the embedded IpsecBridge.dex (JDK + d8)
#   make dfexp-src  build the DirtyFrag payload from source (audit only)
#
# build/dco-exploit is a SELF-CONTAINED ELF: it embeds the 43499 payloads,
# DirtyFrag payload, IpsecBridge dex, Magisk live suite and helper scripts via
# assets.S/.incbin, and self-extracts them into /data/local/tmp/dco-exploit at
# runtime. Deploy ONE file; no external artifacts needed.

NDK ?= $(ANDROID_NDK_HOME)
ifeq ($(NDK),)
NDK := $(ANDROID_NDK_ROOT)
endif
TC  := $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin
CC  := $(TC)/aarch64-linux-android21-clang
STRIP := $(TC)/llvm-strip

CFLAGS   := -O2 -Wall -Wextra -fno-stack-protector -fomit-frame-pointer -Isrc -Isrc/df
LDFLAGS  := -Wl,-z,max-page-size=16384
OUT      := build

# Artifacts embedded into the final ELF via src/assets.S
EMBEDDED := assets/gl_preload.so assets/gl_preload_sigoff.so \
            assets/dfroot_stageM3.so assets/IpsecBridge.dex \
            assets/magisk assets/busybox assets/magiskboot \
            assets/magiskinit assets/magiskpolicy assets/live.sh \
            assets/kernelsu_shim_v3.ko assets/libksud.so assets/bakasu_insmod.sh \
            assets/magisk-assets/addon.d.sh \
            assets/magisk-assets/app_functions.sh \
            assets/magisk-assets/boot_patch.sh \
            assets/magisk-assets/module_installer.sh \
            assets/magisk-assets/uninstaller.sh \
            assets/magisk-assets/util_functions.sh

.PHONY: all clean dex dfexp-src
all: $(OUT)/dco-exploit

$(OUT):
	mkdir -p $(OUT)

# IpsecBridge.dex is a build input (embedded). Rebuild if source changed;
# use the checked-in dex otherwise. Fully cross-platform.
dex:
	cd java && bash build_dex.sh

# Helper binaries that get embedded (built from source, then incbin'd).
$(OUT)/loader: src/loader.c | $(OUT)
	$(CC) $(CFLAGS) $< -ldl -pthread -o $@
	$(STRIP) $@

$(OUT)/kgsh4: src/kgsh4.c | $(OUT)
	$(CC) $(CFLAGS) $< -o $@
	$(STRIP) $@

# The single self-contained exploit binary.
# assets.S incbins $(OUT)/loader and $(OUT)/kgsh4 plus $(EMBEDDED); all must
# exist before this link step.
$(OUT)/dco-exploit: src/main.c src/xfrm_sa.c src/xfrm_sa.h \
                    src/embed.c src/embed.h src/assets.S \
                    $(OUT)/loader $(OUT)/kgsh4 $(EMBEDDED) | $(OUT)
	$(CC) $(CFLAGS) src/main.c src/xfrm_sa.c src/embed.c src/assets.S \
	  $(LDFLAGS) -ldl -pthread -o $@
	$(STRIP) $@
	@echo "built $@ (self-contained, all runtime artifacts embedded)"

# Optional: rebuild the DirtyFrag payload from source for auditing.
# The runtime uses the hash-pinned assets/dfroot_stageM3.so instead.
dfexp-src: src/df/exp.c src/df/libcxx.S src/df/svc_stub.S \
           src/df/aes256.h src/df/include.inc src/df/ko_select.h \
           src/df/splicehelper src/df/ko/*.ko | $(OUT)
	cd src/df && $(CC) $(CFLAGS) -I. \
	  exp.c libcxx.S svc_stub.S elf_parser.c \
	  $(LDFLAGS) -llog -o ../../$(OUT)/dfexp
	$(STRIP) $(OUT)/dfexp

clean:
	rm -rf $(OUT)
