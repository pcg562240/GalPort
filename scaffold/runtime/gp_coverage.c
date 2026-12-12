/*
 * gp_coverage.c — Multi-module lock-free function-entry coverage & verified snapshot exporter (v2.0.1).
 *
 * Call gp_coverage_init(cfg->game_id) (or gp_coverage_init_with_build_id) BEFORE chdir()
 * into the game folder so relative GP_COVERAGE_OUT paths resolve reliably against launch CWD.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if !defined(_WIN32) && (!defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L)
#define _POSIX_C_SOURCE 200809L
#endif

#include "gp_coverage.h"

#if GP_COVERAGE_COMPILED_IN

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "recomp_types.h"

#define GP_COV_UNKNOWN_SAMPLE_CAP 16u

typedef struct {
    uint32_t va;
    uint32_t pad;
    uint64_t calls;
} gp_cov_entry_t;

typedef struct {
    uint32_t va;
    uint64_t calls;
} gp_cov_row_t;

typedef struct {
    FILE *fp;
    long bytes_written;
    int failed;
    int err_code;
} gp_json_writer_t;

uint64_t g_gp_cov_state = 0ull;

static gp_cov_entry_t *g_cov_entries = NULL;
static uint32_t g_cov_entry_count = 0;
static uint32_t *g_cov_hash_to_idx1 = NULL; /* 0 = empty, else (entry_idx + 1) */
static uint32_t g_cov_hash_mask = 0;

static uint64_t g_cov_unknown_hits = 0;
static uint32_t g_cov_unknown_sample[GP_COV_UNKNOWN_SAMPLE_CAP];
static uint64_t g_cov_checkpoint_every = 0;
static uint64_t g_cov_total_hits_approx = 0;

static char g_cov_out_path[1024];
static char g_cov_target[128];
static char g_cov_build_id[128];
static char g_cov_run_id[128];
static char g_cov_run_nonce[128];
static int g_cov_final_flushed = 0;
static int g_cov_atexit_registered = 0;
static int g_cov_last_errno = 0;
static unsigned g_cov_tmp_seq = 0u;
static pthread_mutex_t g_cov_write_mu = PTHREAD_MUTEX_INITIALIZER;

/* Optional weak chaining into win32hle's ExitProcess hook (`hle_on_exit`) so `_exit()`
 * inside `hle_exit()` never skips coverage persistence (PIT-033). */
#if !defined(_MSC_VER)
__attribute__((weak)) void (*hle_on_exit)(int code) = NULL;
static void (*g_prev_hle_on_exit)(int code) = NULL;

static void gp_cov_on_hle_exit(int code)
{
    gp_coverage_flush();
    if (g_prev_hle_on_exit && g_prev_hle_on_exit != gp_cov_on_hle_exit) {
        g_prev_hle_on_exit(code);
    }
}
#endif

static inline uint32_t gp_cov_hash_va(uint32_t va)
{
    uint32_t x = va * 2654435761u;
    return x ^ (x >> 15);
}

static int cmp_cov_desc(const void *a, const void *b)
{
    const gp_cov_row_t *ra = (const gp_cov_row_t *)a;
    const gp_cov_row_t *rb = (const gp_cov_row_t *)b;
    if (rb->calls > ra->calls) return 1;
    if (rb->calls < ra->calls) return -1;
    return (ra->va > rb->va) - (ra->va < rb->va);
}

static void jw_putc(gp_json_writer_t *w, int ch)
{
    if (w->failed) return;
    errno = 0;
    if (fputc(ch, w->fp) == EOF) {
        w->failed = 1;
        w->err_code = errno ? errno : EIO;
    } else {
        w->bytes_written += 1;
    }
}

static void jw_puts(gp_json_writer_t *w, const char *s)
{
    if (w->failed || !s) return;
    size_t len = strlen(s);
    if (len == 0u) return;
    errno = 0;
    if (fwrite(s, 1u, len, w->fp) != len) {
        w->failed = 1;
        w->err_code = errno ? errno : EIO;
    } else {
        w->bytes_written += (long)len;
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 2, 3)))
#endif
static void jw_printf(gp_json_writer_t *w, const char *fmt, ...)
{
    if (w->failed) return;
    va_list ap;
    va_start(ap, fmt);
    errno = 0;
    int n = vfprintf(w->fp, fmt, ap);
    va_end(ap);
    if (n < 0) {
        w->failed = 1;
        w->err_code = errno ? errno : EIO;
    } else {
        w->bytes_written += (long)n;
    }
}

static void jw_json_escaped(gp_json_writer_t *w, const char *s)
{
    jw_putc(w, '"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if (c == '"' || c == '\\') {
                jw_putc(w, '\\');
                jw_putc(w, (int)c);
            } else if (c == '\n') {
                jw_puts(w, "\\n");
            } else if (c == '\r') {
                jw_puts(w, "\\r");
            } else if (c == '\t') {
                jw_puts(w, "\\t");
            } else if (c < 0x20u) {
                jw_printf(w, "\\u%04X", (unsigned)c);
            } else {
                jw_putc(w, (int)c);
            }
        }
    }
    jw_putc(w, '"');
}

static int gp_coverage_write_snapshot(int is_final)
{
    pthread_mutex_lock(&g_cov_write_mu);
    if ((__atomic_load_n(&g_gp_cov_state, __ATOMIC_ACQUIRE) & 1ull) == 0ull ||
        !g_cov_entries || !g_cov_out_path[0]) {
        g_cov_last_errno = EINVAL;
        pthread_mutex_unlock(&g_cov_write_mu);
        return -1;
    }
    if (is_final && g_cov_final_flushed) {
        pthread_mutex_unlock(&g_cov_write_mu);
        return 0;
    }

    uint32_t total = g_cov_entry_count;
    gp_cov_row_t *rows = (gp_cov_row_t *)calloc(total ? total : 1u, sizeof(gp_cov_row_t));
    if (!rows) {
        g_cov_last_errno = ENOMEM;
        pthread_mutex_unlock(&g_cov_write_mu);
        return -1;
    }

    uint32_t executed = 0;
    uint64_t total_calls = 0;
    for (uint32_t i = 0; i < total; i++) {
        uint64_t c = __atomic_load_n(&g_cov_entries[i].calls, __ATOMIC_RELAXED);
        if (c > 0) {
            rows[executed].va = g_cov_entries[i].va;
            rows[executed].calls = c;
            executed++;
            total_calls += c;
        }
    }

    qsort(rows, executed, sizeof(gp_cov_row_t), cmp_cov_desc);

    char tmp_path[1120];
    snprintf(tmp_path, sizeof tmp_path, "%s.tmp.%d.%u", g_cov_out_path, (int)getpid(), ++g_cov_tmp_seq);
    errno = 0;
    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) {
        g_cov_last_errno = errno ? errno : EIO;
        fprintf(stderr, "[coverage] ERROR: failed opening %s for write (%s)\n",
                tmp_path, strerror(g_cov_last_errno));
        free(rows);
        pthread_mutex_unlock(&g_cov_write_mu);
        return -1;
    }

    gp_json_writer_t w;
    w.fp = fp;
    w.bytes_written = 0;
    w.failed = 0;
    w.err_code = 0;

    uint64_t unk_hits = __atomic_load_n(&g_cov_unknown_hits, __ATOMIC_RELAXED);

    jw_puts(&w, "{\n  \"schema_version\": 2,\n  \"target\": ");
    jw_json_escaped(&w, g_cov_target);
    jw_puts(&w, ",\n");
    if (g_cov_build_id[0]) {
        jw_puts(&w, "  \"build_id\": ");
        jw_json_escaped(&w, g_cov_build_id);
        jw_puts(&w, ",\n");
    }
    if (g_cov_run_id[0]) {
        jw_puts(&w, "  \"run_id\": ");
        jw_json_escaped(&w, g_cov_run_id);
        jw_puts(&w, ",\n");
    }
    if (g_cov_run_nonce[0]) {
        jw_puts(&w, "  \"run_nonce\": ");
        jw_json_escaped(&w, g_cov_run_nonce);
        jw_puts(&w, ",\n");
    }
    jw_printf(&w, "  \"snapshot_kind\": \"%s\",\n", is_final ? "final" : "checkpoint");
    jw_puts(&w, "  \"call_counts_complete\": true,\n");
    jw_printf(&w, "  \"total_functions\": %u,\n", total);
    jw_printf(&w, "  \"executed_functions\": %u,\n", executed);
    jw_printf(&w, "  \"unknown_entry_hits\": %llu,\n", (unsigned long long)unk_hits);
    jw_puts(&w, "  \"unknown_vas_sample\": [");
    unsigned unk_written = 0;
    for (unsigned i = 0; i < GP_COV_UNKNOWN_SAMPLE_CAP; i++) {
        uint32_t uva = __atomic_load_n(&g_cov_unknown_sample[i], __ATOMIC_RELAXED);
        if (!uva) continue;
        jw_printf(&w, "%s\"0x%08X\"", unk_written ? ", " : "", uva);
        unk_written++;
    }
    jw_puts(&w, "],\n");
    jw_printf(&w, "  \"coverage_pct\": %.2f,\n", total ? (100.0 * (double)executed / (double)total) : 0.0);
    jw_printf(&w, "  \"total_calls\": %llu,\n", (unsigned long long)total_calls);

    uint32_t top_n = executed < 50u ? executed : 50u;
    jw_puts(&w, "  \"top_hot_functions\": [\n");
    for (uint32_t i = 0; i < top_n; i++) {
        double pct = total_calls ? (100.0 * (double)rows[i].calls / (double)total_calls) : 0.0;
        jw_printf(&w,
                  "    {\"va\": \"0x%08X\", \"name\": \"sub_%08X\", \"calls\": %llu, \"pct\": %.4f}%s\n",
                  rows[i].va, rows[i].va, (unsigned long long)rows[i].calls, pct,
                  (i + 1u < top_n) ? "," : "");
    }
    jw_puts(&w, "  ],\n");

    jw_puts(&w, "  \"call_counts\": {\n");
    for (uint32_t i = 0; i < executed; i++) {
        jw_printf(&w, "    \"0x%08X\": %llu%s\n",
                  rows[i].va, (unsigned long long)rows[i].calls,
                  (i + 1u < executed) ? "," : "");
    }
    jw_puts(&w, "  },\n");

    jw_puts(&w, "  \"executed_vas\": [");
    for (uint32_t i = 0; i < executed; i++) {
        jw_printf(&w, "%s\"0x%08X\"", i ? ", " : "", rows[i].va);
    }
    jw_puts(&w, "]\n}\n");

    int io_err = w.failed || ferror(fp);
    int saved_err = w.err_code ? w.err_code : (errno ? errno : EIO);

    if (!io_err) {
        errno = 0;
        if (fflush(fp) != 0 || ferror(fp)) {
            io_err = 1;
            saved_err = errno ? errno : EIO;
        }
    }
    if (!io_err) {
        int fd = fileno(fp);
        if (fd < 0) {
            io_err = 1;
            saved_err = EBADF;
        } else {
            errno = 0;
            if (fsync(fd) != 0) {
                io_err = 1;
                saved_err = errno ? errno : EIO;
            } else {
                struct stat st;
                if (fstat(fd, &st) != 0 || (long)st.st_size != w.bytes_written) {
                    io_err = 1;
                    saved_err = errno ? errno : ENOSPC;
                }
            }
        }
    }

    errno = 0;
    if (fclose(fp) != 0 && !io_err) {
        io_err = 1;
        saved_err = errno ? errno : EIO;
    }

    if (io_err) {
        unlink(tmp_path);
        g_cov_last_errno = saved_err;
        fprintf(stderr, "[coverage] ERROR: failed writing complete snapshot to %s (%s); preserving prior file\n",
                tmp_path, strerror(g_cov_last_errno));
        free(rows);
        pthread_mutex_unlock(&g_cov_write_mu);
        return -1;
    }

    errno = 0;
    if (rename(tmp_path, g_cov_out_path) != 0) {
        g_cov_last_errno = errno ? errno : EIO;
        fprintf(stderr, "[coverage] ERROR: rename(%s -> %s) failed (%s)\n",
                tmp_path, g_cov_out_path, strerror(g_cov_last_errno));
        unlink(tmp_path);
        free(rows);
        pthread_mutex_unlock(&g_cov_write_mu);
        return -1;
    }

    g_cov_last_errno = 0;
    if (is_final) {
        g_cov_final_flushed = 1;
        fprintf(stderr,
                "[coverage] flushed %u/%u functions (%.2f%%, %llu calls, unknown=%llu) -> %s\n",
                executed, total, total ? (100.0 * (double)executed / (double)total) : 0.0,
                (unsigned long long)total_calls, (unsigned long long)unk_hits, g_cov_out_path);
    }
    free(rows);
    pthread_mutex_unlock(&g_cov_write_mu);
    return 0;
}

/* Must be called while holding g_cov_write_mu. Clears ENABLED bit and waits for all
 * active pinned readers in gp_coverage_record() to drain before freeing tables. */
static void gp_coverage_shutdown_locked(void)
{
    uint64_t rem = __atomic_and_fetch(&g_gp_cov_state, ~1ull, __ATOMIC_ACQ_REL);
    while ((rem >> 1) != 0ull) {
        sched_yield();
        rem = __atomic_load_n(&g_gp_cov_state, __ATOMIC_ACQUIRE);
    }
    free(g_cov_entries);
    g_cov_entries = NULL;
    g_cov_entry_count = 0;
    free(g_cov_hash_to_idx1);
    g_cov_hash_to_idx1 = NULL;
    g_cov_hash_mask = 0;
}

void gp_coverage_shutdown(void)
{
    pthread_mutex_lock(&g_cov_write_mu);
    gp_coverage_shutdown_locked();
    pthread_mutex_unlock(&g_cov_write_mu);
}

void gp_coverage_init_with_build_id(const char *target_name, const char *build_id)
{
    const char *out = getenv("GP_COVERAGE_OUT");
    if (!out || !out[0]) return;

    pthread_mutex_lock(&g_cov_write_mu);
    gp_coverage_shutdown_locked();

    if (out[0] == '/') {
        snprintf(g_cov_out_path, sizeof g_cov_out_path, "%s", out);
    } else {
        char cwd[768];
        if (getcwd(cwd, sizeof cwd)) {
            snprintf(g_cov_out_path, sizeof g_cov_out_path, "%s/%s", cwd, out);
        } else {
            snprintf(g_cov_out_path, sizeof g_cov_out_path, "%s", out);
        }
    }
    snprintf(g_cov_target, sizeof g_cov_target, "%s", (target_name && target_name[0]) ? target_name : "unknown");

    const char *eff_bid = (build_id && build_id[0]) ? build_id : getenv("GP_BUILD_ID");
    snprintf(g_cov_build_id, sizeof g_cov_build_id, "%s", (eff_bid && eff_bid[0]) ? eff_bid : "");
    const char *eff_rid = getenv("GP_RUN_ID");
    snprintf(g_cov_run_id, sizeof g_cov_run_id, "%s", (eff_rid && eff_rid[0]) ? eff_rid : "");
    const char *eff_nonce = getenv("GP_RUN_NONCE");
    snprintf(g_cov_run_nonce, sizeof g_cov_run_nonce, "%s", (eff_nonce && eff_nonce[0]) ? eff_nonce : "");

    const char *chk_env = getenv("GP_COVERAGE_CHECKPOINT_EVERY");
    g_cov_checkpoint_every = (chk_env && chk_env[0]) ? (uint64_t)strtoull(chk_env, NULL, 10) : 0u;

    uint32_t raw_total = recomp_dispatch_count;
    uint32_t cap = 64u;
    while (cap < raw_total * 2u + 16u) cap <<= 1u;

    gp_cov_entry_t *entries = (gp_cov_entry_t *)calloc(raw_total ? raw_total : 1u, sizeof(gp_cov_entry_t));
    uint32_t *htab = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (!entries || !htab) {
        free(entries);
        free(htab);
        g_cov_last_errno = ENOMEM;
        pthread_mutex_unlock(&g_cov_write_mu);
        return;
    }

    uint32_t mask = cap - 1u;
    uint32_t unique_n = 0;
    for (uint32_t i = 0; i < raw_total; i++) {
        uint32_t va = recomp_dispatch_table[i].address;
        if (!va) continue;
        uint32_t slot = gp_cov_hash_va(va) & mask;
        int duplicate = 0;
        while (htab[slot] != 0u) {
            uint32_t existing_idx = htab[slot] - 1u;
            if (entries[existing_idx].va == va) {
                duplicate = 1;
                break;
            }
            slot = (slot + 1u) & mask;
        }
        if (!duplicate) {
            entries[unique_n].va = va;
            entries[unique_n].calls = 0u;
            htab[slot] = unique_n + 1u;
            unique_n++;
        }
    }

    g_cov_entries = entries;
    g_cov_entry_count = unique_n;
    g_cov_hash_to_idx1 = htab;
    g_cov_hash_mask = mask;
    g_cov_final_flushed = 0;
    g_cov_last_errno = 0;
    __atomic_store_n(&g_cov_unknown_hits, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&g_cov_total_hits_approx, 0ull, __ATOMIC_RELAXED);
    memset(g_cov_unknown_sample, 0, sizeof g_cov_unknown_sample);
    __atomic_store_n(&g_gp_cov_state, 1ull, __ATOMIC_RELEASE);

#if !defined(_MSC_VER)
    if (hle_on_exit != gp_cov_on_hle_exit) {
        g_prev_hle_on_exit = hle_on_exit;
        hle_on_exit = gp_cov_on_hle_exit;
    }
#endif
    if (!g_cov_atexit_registered) {
        g_cov_atexit_registered = 1;
        atexit(gp_coverage_flush);
    }
    pthread_mutex_unlock(&g_cov_write_mu);
}

void gp_coverage_init(const char *target_name)
{
    gp_coverage_init_with_build_id(target_name, NULL);
}

void gp_coverage_record(uint32_t va)
{
    if (!va) return;

    /* Atomically acquire a reader pin (+2) ONLY if ENABLED bit 0 is set. */
    uint64_t st = __atomic_load_n(&g_gp_cov_state, __ATOMIC_RELAXED);
    for (;;) {
        if ((st & 1ull) == 0ull) return;
        if (__atomic_compare_exchange_n(
                &g_gp_cov_state, &st, st + 2ull, 1, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            break;
        }
    }

    uint32_t *htab = g_cov_hash_to_idx1;
    gp_cov_entry_t *entries = g_cov_entries;
    uint32_t mask = g_cov_hash_mask;
    int do_checkpoint = 0;

    if (htab && entries) {
        uint32_t slot = gp_cov_hash_va(va) & mask;
        int found = 0;
        for (uint32_t step = 0; step <= mask; step++) {
            uint32_t idx1 = htab[slot];
            if (idx1 == 0u) break;
            gp_cov_entry_t *e = &entries[idx1 - 1u];
            if (e->va == va) {
                __atomic_fetch_add(&e->calls, 1ull, __ATOMIC_RELAXED);
                uint64_t chk_every = g_cov_checkpoint_every;
                if (__builtin_expect(chk_every != 0u, 0)) {
                    uint64_t n = __atomic_add_fetch(&g_cov_total_hits_approx, 1ull, __ATOMIC_RELAXED);
                    if (n % chk_every == 0u) {
                        do_checkpoint = 1;
                    }
                }
                found = 1;
                break;
            }
            slot = (slot + 1u) & mask;
        }
        if (!found) {
            __atomic_fetch_add(&g_cov_unknown_hits, 1ull, __ATOMIC_RELAXED);
            for (unsigned i = 0; i < GP_COV_UNKNOWN_SAMPLE_CAP; i++) {
                uint32_t cur = __atomic_load_n(&g_cov_unknown_sample[i], __ATOMIC_RELAXED);
                if (cur == va) break;
                if (cur == 0u) {
                    uint32_t expected = 0u;
                    if (__atomic_compare_exchange_n(
                            &g_cov_unknown_sample[i], &expected, va, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                        break;
                    }
                    if (expected == va) break;
                }
            }
        }
    }

    /* Release reader pin BEFORE taking write mutex if periodic checkpoint triggered. */
    __atomic_sub_fetch(&g_gp_cov_state, 2ull, __ATOMIC_RELEASE);

    if (__builtin_expect(do_checkpoint, 0)) {
        (void)gp_coverage_write_snapshot(0);
    }
}

int gp_coverage_checkpoint(void)
{
    return gp_coverage_write_snapshot(0);
}

int gp_coverage_flush_checked(void)
{
    return gp_coverage_write_snapshot(1);
}

void gp_coverage_flush(void)
{
    (void)gp_coverage_write_snapshot(1);
}

int gp_coverage_last_error(void)
{
    pthread_mutex_lock(&g_cov_write_mu);
    int e = g_cov_last_errno;
    pthread_mutex_unlock(&g_cov_write_mu);
    return e;
}

uint64_t gp_coverage_unknown_hits(void)
{
    return __atomic_load_n(&g_cov_unknown_hits, __ATOMIC_RELAXED);
}

#endif /* GP_COVERAGE_COMPILED_IN */
