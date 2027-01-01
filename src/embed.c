/*
 * embed.c - self-extraction of the artifacts linked into this binary by
 * assets.S. This is what makes dco-exploit a single self-contained file:
 * push only this one ELF to the device, it writes the 43499 payloads, KSU ko
 * loader and helper scripts into the workdir itself before running the chain.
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
DECL(a_gl_preload_root);
DECL(a_root_shell_sh);
DECL(a_loader);
DECL(a_bakasu_ko);
DECL(a_libksud);
DECL(a_bakasu_sh);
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
    A("gl_preload_root.so",   a_gl_preload_root,   0644),
    A("root_shell.sh",        a_root_shell_sh,     0755),
    A("loader",               a_loader,            0755),
    A("kernelsu_shim_v3.ko",  a_bakasu_ko,         0644),
    A("libksud.so",           a_libksud,           0755),
    A("bakasu_insmod.sh",     a_bakasu_sh,         0755),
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

    /* Idempotent ONLY when size AND content match.  A sudden device reboot
     * right after extraction can leave correct-sized but zero-filled files
     * (data still in page cache); a size-only check would then skip repair
     * forever and stage an empty loader.  Compare a checksum of the bytes. */
    if (stat(path, &st) == 0 && (unsigned long)st.st_size == n) {
        FILE *ef = fopen(path, "rb");
        int same = 1;
        if (!ef) {
            same = 0;
        } else {
            unsigned long off = 0;
            while (off < n) {
                unsigned char buf[8192];
                size_t want = (n - off > sizeof(buf)) ? sizeof(buf) : (n - off);
                if (fread(buf, 1, want, ef) != want ||
                    memcmp(buf, a->start + off, want) != 0) {
                    same = 0;
                    break;
                }
                off += want;
            }
            fclose(ef);
        }
        if (same) {
            chmod(path, a->mode);
            return 0;
        }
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
