/*
 * embed.c - self-extraction of the artifacts linked into this binary by
 * assets.S. This is what makes dco-exploit a single self-contained file:
 * push only this one ELF to the device, it writes dex/.so/magisk/scripts
 * into the workdir itself before running the exploit chain.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "embed.h"

/* Symbol pairs emitted by assets.S. */
#define DECL(n) extern const unsigned char n##_start[], n##_end[]
DECL(a_gl_preload);
DECL(a_gl_preload_sigoff);
DECL(a_dfexp);
DECL(a_ipsec_dex);
DECL(a_loader);
DECL(a_kgsh4);
DECL(a_magisk);
DECL(a_busybox);
DECL(a_magiskboot);
DECL(a_magiskinit);
DECL(a_magiskpolicy);
DECL(a_live_sh);
DECL(a_bakasu_ko);
DECL(a_libksud);
DECL(a_bakasu_sh);
DECL(a_ma_addon);
DECL(a_ma_appfunc);
DECL(a_ma_bootpatch);
DECL(a_ma_moduleinst);
DECL(a_ma_uninstall);
DECL(a_ma_utilfunc);
#undef DECL

struct asset {
    const char *path;            /* relative to workdir */
    const unsigned char *start;
    const unsigned char *end;
    mode_t mode;
};

#define A(path, sym, m) { path, sym##_start, sym##_end, m }
static const struct asset g_assets[] = {
    A("gl_preload.so",        a_gl_preload,        0644),
    A("gl_preload_sigoff.so", a_gl_preload_sigoff, 0644),
    A("dfexp",                a_dfexp,             0755),
    A("IpsecBridge.dex",      a_ipsec_dex,         0644),
    A("loader",               a_loader,            0755),
    A("kgsh4",                a_kgsh4,             0755),
    A("magisk",               a_magisk,            0755),
    A("busybox",              a_busybox,           0755),
    A("magiskboot",           a_magiskboot,        0755),
    A("magiskinit",           a_magiskinit,        0755),
    A("magiskpolicy",         a_magiskpolicy,      0755),
    A("live.sh",              a_live_sh,           0755),
    A("kernelsu_shim_v3.ko",  a_bakasu_ko,         0644),
    A("libksud.so",           a_libksud,           0755),
    A("bakasu_insmod.sh",     a_bakasu_sh,         0755),
    A("assets/addon.d.sh",         a_ma_addon,      0755),
    A("assets/app_functions.sh",   a_ma_appfunc,    0755),
    A("assets/boot_patch.sh",      a_ma_bootpatch,  0755),
    A("assets/module_installer.sh",a_ma_moduleinst, 0755),
    A("assets/uninstaller.sh",     a_ma_uninstall,  0755),
    A("assets/util_functions.sh",  a_ma_utilfunc,   0755),
};
#undef A

static unsigned long asize(const struct asset *a)
{
    return (unsigned long)(a->end - a->start);
}

int mkdir_p(const char *path);   /* defined below */

void embed_info(void)
{
    unsigned long total = 0;
    size_t i;
    for (i = 0; i < sizeof(g_assets)/sizeof(g_assets[0]); i++)
        total += asize(&g_assets[i]);
    fprintf(stderr, "[embed] %u artifacts embedded, %lu bytes\n",
            (unsigned)(sizeof(g_assets)/sizeof(g_assets[0])), total);
}

static int write_one(const char *workdir, const struct asset *a)
{
    char path[1024], tmp[1040];
    struct stat st;
    FILE *f;
    unsigned long n = asize(a);

    snprintf(path, sizeof(path), "%s/%s", workdir, a->path);

    /* Idempotent: correct size already on disk -> leave it alone. */
    if (stat(path, &st) == 0 && (unsigned long)st.st_size == n) {
        chmod(path, a->mode);
        return 0;
    }

    /* Ensure parent dir exists (e.g. workdir/assets). */
    {
        char dir[1024], *p;
        snprintf(dir, sizeof(dir), "%s", path);
        p = strrchr(dir, '/');
        if (p) { *p = 0; mkdir_p(dir); }
    }

    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    f = fopen(tmp, "wb");
    if (!f) {
        fprintf(stderr, "[embed] cannot write %s: %s\n", tmp, strerror(errno));
        return -1;
    }
    if (fwrite(a->start, 1, n, f) != n) {
        fprintf(stderr, "[embed] short write to %s\n", tmp);
        fclose(f); unlink(tmp);
        return -1;
    }
    if (fclose(f) != 0) { unlink(tmp); return -1; }
    if (rename(tmp, path) != 0) {
        fprintf(stderr, "[embed] rename %s -> %s: %s\n", tmp, path, strerror(errno));
        unlink(tmp); return -1;
    }
    chmod(path, a->mode);
    return 0;
}

/* Recursive mkdir for workdir/assets; simple two-level implementation. */
int mkdir_p(const char *path)
{
    char buf[1024];
    char *p;
    if (!path || !*path) return 0;
    snprintf(buf, sizeof(buf), "%s", path);
    for (p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            if (mkdir(buf, 0777) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(buf, 0777) != 0 && errno != EEXIST) return -1;
    return 0;
}

int embed_extract(const char *workdir)
{
    size_t i;
    if (mkdir_p(workdir) != 0) {
        fprintf(stderr, "[embed] cannot create %s: %s\n", workdir, strerror(errno));
        return -1;
    }
    for (i = 0; i < sizeof(g_assets)/sizeof(g_assets[0]); i++) {
        if (write_one(workdir, &g_assets[i]) != 0) return -1;
    }
    fprintf(stderr, "[embed] extracted %u artifacts to %s\n",
            (unsigned)(sizeof(g_assets)/sizeof(g_assets[0])), workdir);
    return 0;
}
