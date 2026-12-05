/*
 * loader.c - minimal dlopen driver for the 43499 preload payload.
 *
 * The payload's ELF constructors spawn the futex PI-walker threads that drive
 * the kernel UAF write primitive. This loader only dlopen()s the .so and
 * returns; the worker threads keep the process alive on their own. Rebuilt
 * from source so the chain has no dependency on a prebuilt loader binary.
 *
 * Build: aarch64-linux-android21-clang -ldl -pthread loader.c -o loader
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

int main(int argc, char **argv)
{
    const char *so = (argc > 1) ? argv[1] : "/data/local/tmp/gl_preload.so";
    void *h;

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    fprintf(stderr, "[loader] pid=%d so=%s\n", (int)getpid(), so);

    h = dlopen(so, RTLD_NOW | RTLD_GLOBAL);
    if (!h) {
        fprintf(stderr, "[loader] DLOPEN FAILED: %s\n", dlerror());
        return 1;
    }
    fprintf(stderr, "[loader] DLOPEN OK\n");

    /* Do not dlclose(): the worker threads still reference the library. */
    (void)g_stop;
    return 0;
}
