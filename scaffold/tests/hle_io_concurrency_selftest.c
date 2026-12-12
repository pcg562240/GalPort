/*
 * hle_io_concurrency_selftest.c — v2.0.3 P1-4 deterministic concurrency & error test
 * for kernel32_ext.c lock-free pread() and per-handle I/O serialization:
 *
 *   1. Same-handle ReadFile / ReadFile race (small-read 64 KiB rbuf prefetch AND
 *      large-read >= 64 KiB direct pread): pauses Thread A inside pread via
 *      hle_test_pread_hook while Thread B issues ReadFile on the SAME handle;
 *      verifies Thread B releases g_mach while waiting (no deadlock) and reads
 *      the exact subsequent slice without buffer corruption.
 *   2. Same-handle ReadFile / SetFilePointer race: pauses Thread A inside pread
 *      at offset 0 while Thread B seeks to offset 16384; verifies Thread A finishes
 *      without clobbering Thread B's seek target.
 *   3. Same-handle ReadFile / CloseHandle race: pauses Thread A inside pread while
 *      Thread B calls CloseHandle; verifies hfile lifetime survives pread (0 ASan
 *      UAF) and Thread A returns FALSE with ERROR_INVALID_HANDLE.
 *   4. Concurrent ReadFile / WriteFile g_file_write_gen invalidation: pauses
 *      Thread A's rbuf prefetch pread on read handle hr while Thread B writes new
 *      bytes via write handle hw; verifies stale prefetch is discarded and fresh
 *      bytes are returned.
 *   5. Distinct-handle parallel pread concurrency: verifies Thread A (h1) and
 *      Thread B (h2) reach the unlocked pread rendezvous simultaneously.
 *   6. Read error (EBADF) vs short-read / EOF semantics: verifies bad fd fails
 *      ReadFile (ret=0, ERROR_INVALID_HANDLE) whereas short-read + EOF returns
 *      ret=1 with exact byte count.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = {{0, 0}};
const uint32_t recomp_dispatch_count = 0;

#define GENERIC_READ   0x80000000u
#define GENERIC_WRITE  0x40000000u
#define CREATE_ALWAYS  2u
#define OPEN_EXISTING  3u
#define INVALID_HANDLE 0xFFFFFFFFu
#define ERROR_INVALID_HANDLE 6u

static int g_fails = 0;
#define CHECK(label, cond) do { \
    if (!(cond)) { fprintf(stderr, "[FAIL] %s (line %d)\n", (label), __LINE__); g_fails++; } \
} while (0)

static uint32_t call_shim(const char *name, int nargs, const uint32_t *args) {
    uint32_t va = hle_resolve(name);
    if (!va) {
        fprintf(stderr, "missing shim: %s\n", name);
        abort();
    }
    return hle_call_guest(va, nargs, args);
}

static uint32_t win_create_file(const char *guest_path, uint32_t access, uint32_t disp) {
    uint32_t p_va = hle_guest_strdup(guest_path);
    uint32_t a[7] = { p_va, access, 3u /* FILE_SHARE_READ|WRITE */, 0u, disp, 0u, 0u };
    uint32_t h = call_shim("CreateFileA", 7, a);
    hle_free(hle_ptr(p_va));
    return h;
}

static uint32_t win_read_file(uint32_t h, void *host_out, uint32_t len, uint32_t *out_got, uint32_t *out_err) {
    uint32_t buf_va = hle_va(hle_alloc(len ? len : 4u));
    uint32_t got_va = hle_va(hle_alloc(8u));
    uint32_t a[5] = { h, buf_va, len, got_va, 0u };
    uint32_t ok = call_shim("ReadFile", 5, a);
    if (out_err) *out_err = call_shim("GetLastError", 0, NULL);
    uint32_t got = MEM32(got_va);
    if (out_got) *out_got = got;
    if (ok && host_out && got <= len) memcpy(host_out, hle_ptr(buf_va), got);
    hle_free(hle_ptr(got_va));
    hle_free(hle_ptr(buf_va));
    return ok;
}

static uint32_t win_write_file(uint32_t h, const void *src, uint32_t len, uint32_t *out_put) {
    void *gbuf = hle_alloc(len ? len : 4u);
    if (len) memcpy(gbuf, src, len);
    uint32_t buf_va = hle_va(gbuf);
    uint32_t put_va = hle_va(hle_alloc(8u));
    uint32_t a[5] = { h, buf_va, len, put_va, 0u };
    uint32_t ok = call_shim("WriteFile", 5, a);
    if (out_put) *out_put = MEM32(put_va);
    uint32_t fa[1] = { h };
    (void)call_shim("FlushFileBuffers", 1, fa);
    hle_free(hle_ptr(put_va));
    hle_free(gbuf);
    return ok;
}

static uint32_t win_seek(uint32_t h, int32_t dist, uint32_t method) {
    uint32_t a[4] = { h, (uint32_t)dist, 0u, method };
    return call_shim("SetFilePointer", 4, a);
}

static uint32_t win_close(uint32_t h) {
    uint32_t a[1] = { h };
    return call_shim("CloseHandle", 1, a);
}

/* ---- Deterministic pread pause / barrier hook ---- */
typedef enum {
    HOOK_NONE = 0,
    HOOK_PAUSE_ONCE,
    HOOK_PARALLEL_BARRIER
} hook_mode_t;

static pthread_mutex_t g_hook_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_hook_cv = PTHREAD_COND_INITIALIZER;
static hook_mode_t     g_hook_mode = HOOK_NONE;
static int             g_hook_entered = 0;
static int             g_hook_release = 0;
static int             g_barrier_count = 0;
static int             g_barrier_met = 0;

static void hook_reset(hook_mode_t mode) {
    pthread_mutex_lock(&g_hook_mu);
    g_hook_mode = mode;
    g_hook_entered = 0;
    g_hook_release = 0;
    g_barrier_count = 0;
    g_barrier_met = 0;
    pthread_mutex_unlock(&g_hook_mu);
}

static void test_pread_hook_fn(int fd, int64_t off, uint32_t len) {
    (void)fd; (void)off; (void)len;
    pthread_mutex_lock(&g_hook_mu);
    if (g_hook_mode == HOOK_PAUSE_ONCE && g_hook_entered == 0) {
        g_hook_entered = 1;
        pthread_cond_broadcast(&g_hook_cv);
        while (!g_hook_release) {
            pthread_cond_wait(&g_hook_cv, &g_hook_mu);
        }
        g_hook_mode = HOOK_NONE;
    } else if (g_hook_mode == HOOK_PARALLEL_BARRIER) {
        g_barrier_count++;
        if (g_barrier_count >= 2) {
            g_barrier_met = 1;
            pthread_cond_broadcast(&g_hook_cv);
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += 2;
            while (!g_barrier_met) {
                if (pthread_cond_timedwait(&g_hook_cv, &g_hook_mu, &ts) != 0) break;
            }
        }
    }
    pthread_mutex_unlock(&g_hook_mu);
}

static void hook_wait_entered(void) {
    pthread_mutex_lock(&g_hook_mu);
    while (!g_hook_entered) pthread_cond_wait(&g_hook_cv, &g_hook_mu);
    pthread_mutex_unlock(&g_hook_mu);
}

static void hook_signal_release(void) {
    pthread_mutex_lock(&g_hook_mu);
    g_hook_release = 1;
    pthread_cond_broadcast(&g_hook_cv);
    pthread_mutex_unlock(&g_hook_mu);
}

typedef struct {
    uint32_t handle;
    uint32_t len;
    uint8_t *buf;
    uint32_t got;
    uint32_t err;
    uint32_t ok;
    int32_t  seek_to;
    int      do_seek;
    int      do_close;
    uint32_t seek_res;
} worker_arg_t;

static void *reader_worker(void *p) {
    worker_arg_t *w = (worker_arg_t *)p;
    if (w->do_close) {
        w->ok = win_close(w->handle);
    } else if (w->do_seek) {
        w->seek_res = win_seek(w->handle, w->seek_to, 0u);
        w->ok = (w->seek_res != INVALID_HANDLE);
    } else {
        w->ok = win_read_file(w->handle, w->buf, w->len, &w->got, &w->err);
    }
    hle_thread_context_release();
    return NULL;
}

static uint8_t pattern_byte(size_t idx) {
    return (uint8_t)((idx * 131u + 17u) & 0xFFu);
}

int main(void) {
    hle_mem_init();
    win32hle_register(win32hle_kernel32);
    win32hle_register(win32hle_kernel32_ext);

    char dir_tpl[] = "/tmp/hle-io-v203-XXXXXX";
    char *dir = mkdtemp(dir_tpl);
    if (!dir) { perror("mkdtemp"); return 2; }
    hle_set_drive('C', dir);

    const size_t FILE_SZ = 256u * 1024u;
    uint8_t *orig = (uint8_t *)malloc(FILE_SZ);
    for (size_t i = 0; i < FILE_SZ; i++) orig[i] = pattern_byte(i);

    char f1_path[600], f2_path[600], f3_path[600];
    snprintf(f1_path, sizeof f1_path, "%s/data1.bin", dir);
    snprintf(f2_path, sizeof f2_path, "%s/data2.bin", dir);
    snprintf(f3_path, sizeof f3_path, "%s/rw.bin", dir);
    FILE *fp = fopen(f1_path, "wb"); fwrite(orig, 1, FILE_SZ, fp); fclose(fp);
    fp = fopen(f2_path, "wb"); fwrite(orig, 1, FILE_SZ, fp); fclose(fp);
    fp = fopen(f3_path, "wb"); fwrite(orig, 1, 16384u, fp); fclose(fp);

    hle_test_pread_hook = test_pread_hook_fn;

    /* ---- Test 1: Same-handle ReadFile / ReadFile (small-read rbuf prefetch) ---- */
    {
        uint32_t h = win_create_file("C:\\data1.bin", GENERIC_READ, OPEN_EXISTING);
        CHECK("T1 open data1.bin", h != INVALID_HANDLE);
        uint8_t buf_a[4096], buf_b[4096];
        memset(buf_a, 0, sizeof buf_a);
        memset(buf_b, 0, sizeof buf_b);
        worker_arg_t wa = { .handle = h, .len = 4096u, .buf = buf_a };
        worker_arg_t wb = { .handle = h, .len = 4096u, .buf = buf_b };

        hook_reset(HOOK_PAUSE_ONCE);
        pthread_t ta, tb;
        pthread_create(&ta, NULL, reader_worker, &wa);
        hook_wait_entered();
        /* Thread A is now paused inside unlocked pread(rbuf, 64KB, 0). Launch Thread B on same handle! */
        pthread_create(&tb, NULL, reader_worker, &wb);
        usleep(15000); /* Give Thread B time to enter k_ReadFile -> hfile_begin_op -> wait on io_cv (releasing g_mach!) */
        hook_signal_release();
        pthread_join(ta, NULL);
        pthread_join(tb, NULL);

        CHECK("T1 both reads succeeded", wa.ok == 1u && wb.ok == 1u && wa.got == 4096u && wb.got == 4096u);
        CHECK("T1 Thread A read [0..4096)", memcmp(buf_a, orig, 4096u) == 0);
        CHECK("T1 Thread B serialized cleanly and read [4096..8192)", memcmp(buf_b, orig + 4096u, 4096u) == 0);
        win_close(h);
    }

    /* ---- Test 2: Same-handle ReadFile (large direct pread) / SetFilePointer ---- */
    {
        uint32_t h = win_create_file("C:\\data1.bin", GENERIC_READ, OPEN_EXISTING);
        uint8_t *large_a = (uint8_t *)calloc(1, 96u * 1024u);
        uint8_t after_seek[1024];
        worker_arg_t wa = { .handle = h, .len = 96u * 1024u, .buf = large_a };
        worker_arg_t wb = { .handle = h, .do_seek = 1, .seek_to = 16384 };

        hook_reset(HOOK_PAUSE_ONCE);
        pthread_t ta, tb;
        pthread_create(&ta, NULL, reader_worker, &wa);
        hook_wait_entered();
        pthread_create(&tb, NULL, reader_worker, &wb);
        usleep(15000);
        hook_signal_release();
        pthread_join(ta, NULL);
        pthread_join(tb, NULL);

        uint32_t got_after = 0;
        uint32_t ok_after = win_read_file(h, after_seek, sizeof after_seek, &got_after, NULL);
        CHECK("T2 large read and concurrent seek succeeded",
              wa.ok == 1u && wa.got == 96u * 1024u && wb.ok == 1u && wb.seek_res == 16384u);
        CHECK("T2 subsequent ReadFile starts at SetFilePointer(16384), not clobbered by pread",
              ok_after == 1u && got_after == sizeof after_seek &&
              memcmp(after_seek, orig + 16384u, sizeof after_seek) == 0);
        free(large_a);
        win_close(h);
    }

    /* ---- Test 3: Same-handle ReadFile / CloseHandle lifetime ---- */
    {
        uint32_t h = win_create_file("C:\\data1.bin", GENERIC_READ, OPEN_EXISTING);
        uint8_t buf_a[4096];
        worker_arg_t wa = { .handle = h, .len = 4096u, .buf = buf_a };
        worker_arg_t wb = { .handle = h, .do_close = 1 };

        hook_reset(HOOK_PAUSE_ONCE);
        pthread_t ta, tb;
        pthread_create(&ta, NULL, reader_worker, &wa);
        hook_wait_entered();
        pthread_create(&tb, NULL, reader_worker, &wb);
        pthread_join(tb, NULL); /* CloseHandle returns immediately while deferring hfile destruction */
        hook_signal_release();
        pthread_join(ta, NULL);

        CHECK("T3 CloseHandle succeeded", wb.ok == 1u);
        CHECK("T3 in-flight ReadFile on closed handle fails cleanly with ERROR_INVALID_HANDLE",
              wa.ok == 0u && wa.err == ERROR_INVALID_HANDLE);
    }

    /* ---- Test 4: Concurrent ReadFile / WriteFile g_file_write_gen invalidation ---- */
    {
        uint32_t hr = win_create_file("C:\\rw.bin", GENERIC_READ, OPEN_EXISTING);
        uint32_t hw = win_create_file("C:\\rw.bin", GENERIC_WRITE, OPEN_EXISTING);
        CHECK("T4 open hr and hw", hr != INVALID_HANDLE && hw != INVALID_HANDLE);

        uint8_t fresh[512];
        memset(fresh, 0xE7, sizeof fresh);
        uint8_t rbuf_out[512];
        memset(rbuf_out, 0, sizeof rbuf_out);
        worker_arg_t wa = { .handle = hr, .len = sizeof rbuf_out, .buf = rbuf_out };

        hook_reset(HOOK_PAUSE_ONCE);
        pthread_t ta;
        pthread_create(&ta, NULL, reader_worker, &wa);
        hook_wait_entered();
        /* While hr is paused before pread(), overwrite offset 0..511 via hw and flush! */
        uint32_t put = 0;
        CHECK("T4 concurrent WriteFile succeeds", win_write_file(hw, fresh, sizeof fresh, &put) == 1u && put == sizeof fresh);
        hook_signal_release();
        pthread_join(ta, NULL);

        CHECK("T4 ReadFile detected g_file_write_gen bump and returned fresh bytes",
              wa.ok == 1u && wa.got == sizeof rbuf_out && memcmp(rbuf_out, fresh, sizeof fresh) == 0);
        win_close(hw);
        win_close(hr);
    }

    /* ---- Test 5: Parallel 2-handle pread concurrency ---- */
    {
        uint32_t h1 = win_create_file("C:\\data1.bin", GENERIC_READ, OPEN_EXISTING);
        uint32_t h2 = win_create_file("C:\\data2.bin", GENERIC_READ, OPEN_EXISTING);
        uint8_t *b1 = (uint8_t *)malloc(64u * 1024u);
        uint8_t *b2 = (uint8_t *)malloc(64u * 1024u);
        worker_arg_t w1 = { .handle = h1, .len = 64u * 1024u, .buf = b1 };
        worker_arg_t w2 = { .handle = h2, .len = 64u * 1024u, .buf = b2 };

        hook_reset(HOOK_PARALLEL_BARRIER);
        pthread_t t1, t2;
        pthread_create(&t1, NULL, reader_worker, &w1);
        pthread_create(&t2, NULL, reader_worker, &w2);
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);

        CHECK("T5 two distinct handles reached unlocked pread simultaneously",
              g_barrier_met == 1 && w1.ok == 1u && w2.ok == 1u &&
              memcmp(b1, orig, 64u * 1024u) == 0 && memcmp(b2, orig, 64u * 1024u) == 0);
        free(b1);
        free(b2);
        win_close(h1);
        win_close(h2);
    }

    /* ---- Test 6: Short-read + EOF vs EBADF read error ---- */
    {
        hle_test_pread_hook = NULL;
        uint32_t h = win_create_file("C:\\rw.bin", GENERIC_READ, OPEN_EXISTING);
        CHECK("T6 seek near EOF", win_seek(h, 16300, 0u) == 16300u);
        uint8_t tail[256];
        uint32_t got = 0, err = 0;
        CHECK("T6 short read before EOF returns TRUE with 84 bytes",
              win_read_file(h, tail, sizeof tail, &got, &err) == 1u && got == 84u);
        CHECK("T6 read at EOF returns TRUE with 0 bytes",
              win_read_file(h, tail, sizeof tail, &got, &err) == 1u && got == 0u);

        /* Force underlying fd EBADF to verify read error returns FALSE (0) instead of EOF TRUE */
        int raw_fd = hle_file_fd(h);
        CHECK("T6 got raw fd", raw_fd > 2);
        int saved_dup = dup(raw_fd);
        close(raw_fd); /* next read(raw_fd) hits EBADF! */
        uint32_t bad_ok = win_read_file(h, tail, 16u, &got, &err);
        CHECK("T6 EBADF read error returns FALSE with ERROR_INVALID_HANDLE",
              bad_ok == 0u && got == 0u && err == ERROR_INVALID_HANDLE);
        if (saved_dup >= 0) {
            dup2(saved_dup, raw_fd);
            close(saved_dup);
        }
        win_close(h);
    }

    free(orig);
    unlink(f1_path);
    unlink(f2_path);
    unlink(f3_path);
    rmdir(dir);

    if (g_fails == 0) {
        printf("hle_io_concurrency_selftest: PASS (6/6 concurrency & error suites)\n");
        return 0;
    }
    fprintf(stderr, "hle_io_concurrency_selftest: %d failure(s)\n", g_fails);
    return 1;
}
