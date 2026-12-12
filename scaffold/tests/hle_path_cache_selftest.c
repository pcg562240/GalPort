/*
 * hle_path_cache_selftest.c — v2.0.3 P1-5 functional verification for hle_path.c:
 *   1. Mutable drive external file creation & deletion visibility without manual
 *      hle_path_changed() (reproduces & verifies GALGAME_v2.0.2_reproduce.py probe:
 *      before=0 after_external_create=1 after_invalidate=1, including case-insensitive).
 *   2. Immutable read-only asset root (hle_set_drive_immutable) persistent negative
 *      cache (0 extra opendir syscalls across repeated missing-file probes), while
 *      redirected writable save subdirectories remain mutable.
 *   3. opendir() failure handling (chmod 0111 execute-only directory / EMFILE):
 *      exact-case stat fallback succeeds and opendir failure is NEVER cached as an
 *      empty directory once permissions/fds recover.
 *   4. Memory byte/slot/entry budget enforcement, LRU eviction, and low-memory trim.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = {{0, 0}};
const uint32_t recomp_dispatch_count = 0;

static int g_fails = 0;
#define CHECK(label, cond) do { \
    if (!(cond)) { fprintf(stderr, "[FAIL] %s (line %d)\n", (label), __LINE__); g_fails++; } \
} while (0)

static int write_small_file(const char *path, const char *content) {
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    size_t n = strlen(content);
    int ok = fwrite(content, 1, n, f) == n;
    return fclose(f) == 0 && ok;
}

int main(void) {
    char root_tpl[] = "/tmp/hle-path-v203-XXXXXX";
    char *root = mkdtemp(root_tpl);
    if (!root) {
        perror("mkdtemp");
        return 2;
    }

    char mut_dir[512], rom_dir[512], save_dir[512], perm_dir[512], budget_dir[512];
    snprintf(mut_dir, sizeof mut_dir, "%s/mutable_c", root);
    snprintf(rom_dir, sizeof rom_dir, "%s/readonly_r", root);
    snprintf(save_dir, sizeof save_dir, "%s/userdata_save", root);
    snprintf(perm_dir, sizeof perm_dir, "%s/perm_dir", mut_dir);
    snprintf(budget_dir, sizeof budget_dir, "%s/budget", root);

    if (mkdir(mut_dir, 0700) || mkdir(rom_dir, 0700) || mkdir(save_dir, 0700) ||
        mkdir(perm_dir, 0700) || mkdir(budget_dir, 0700)) {
        perror("mkdir");
        return 2;
    }

    char out[1024], pbuf[1024];

    /* 1. Exact GALGAME_v2.0.2_reproduce.py external creation probe on mutable C: */
    hle_set_drive('C', mut_dir);
    CHECK("C: defaults to mutable", !hle_is_drive_immutable('C'));
    int before = hle_host_path("C:\\new.dat", out, sizeof out);
    snprintf(pbuf, sizeof pbuf, "%s/new.dat", mut_dir);
    CHECK("create external new.dat", write_small_file(pbuf, "hello"));
    int after_ext = hle_host_path("C:\\new.dat", out, sizeof out);
    int after_ext_ci = hle_host_path("C:\\NEW.DAT", out, sizeof out);
    hle_path_changed();
    int after_inv = hle_host_path("C:\\new.dat", out, sizeof out);
    CHECK("mutable before=0", before == 0);
    CHECK("mutable after_external_create=1", after_ext == 1);
    CHECK("mutable case-insensitive after_external_create=1", after_ext_ci == 1);
    CHECK("mutable after_invalidate=1", after_inv == 1);

    /* External unlink on mutable drive must also become immediately visible */
    unlink(pbuf);
    CHECK("mutable external unlink visible without hle_path_changed",
          hle_host_path("C:\\new.dat", out, sizeof out) == 0);

    /* 2. Immutable R: drive keeps persistent negative cache (0 extra opendir syscalls),
     *    while redirected R:\save -> save_dir stays mutable! */
    snprintf(pbuf, sizeof pbuf, "%s/arc0.bin", rom_dir);
    CHECK("seed rom file", write_small_file(pbuf, "rom"));
    hle_set_drive('R', rom_dir);
    hle_set_drive_immutable('R', 1);
    CHECK("R: marked immutable", hle_is_drive_immutable('R') == 1);

    char redir_src[600];
    snprintf(redir_src, sizeof redir_src, "%s/save", rom_dir);
    CHECK("register R:\\save redirect", hle_redirect_path(redir_src, save_dir) == 1);

    CHECK("immutable R: positive lookup works",
          hle_host_path("R:\\ARC0.BIN", out, sizeof out) == 1);
    hle_path_cache_stats_t st0, st1;
    hle_path_get_cache_stats(&st0);
    for (int i = 0; i < 200; i++) {
        CHECK("immutable R: missing probe stays 0",
              hle_host_path("R:\\missing_voice_001.ogg", out, sizeof out) == 0);
    }
    hle_path_get_cache_stats(&st1);
    CHECK("immutable R: 200 negative probes caused 0 extra opendir calls",
          st1.opendir_calls == st0.opendir_calls);

    /* Redirected save directory under immutable R: must still see external save import */
    CHECK("redirected save initially absent",
          hle_host_path("R:\\save\\slot01.sav", out, sizeof out) == 0);
    snprintf(pbuf, sizeof pbuf, "%s/slot01.sav", save_dir);
    CHECK("externally import slot01.sav", write_small_file(pbuf, "save1"));
    CHECK("redirected save sees external creation immediately",
          hle_host_path("R:\\save\\SLOT01.SAV", out, sizeof out) == 1);
    unlink(pbuf);

    /* 3. opendir() failure must NOT cache a bogus empty directory */
    char secret_file[600];
    snprintf(secret_file, sizeof secret_file, "%s/SecretCase.bin", perm_dir);
    CHECK("seed perm_dir/SecretCase.bin", write_small_file(secret_file, "ok"));
    hle_path_changed();
    if (geteuid() != 0 && chmod(perm_dir, 0111) == 0) {
        /* Directory has +x (stat works) but not +r (opendir fails with EACCES). */
        hle_path_get_cache_stats(&st0);
        int exact_ok = hle_host_path("C:\\perm_dir\\SecretCase.bin", out, sizeof out);
        hle_path_get_cache_stats(&st1);
        CHECK("opendir EACCES recorded as error", st1.opendir_errors > st0.opendir_errors);
        CHECK("opendir EACCES falls back to exact-case stat", exact_ok == 1);
        chmod(perm_dir, 0700);
        /* Without calling hle_path_changed(), case-insensitive lookup must now succeed
         * because the failed opendir was NOT cached as an empty directory! */
        CHECK("restored directory immediately resolves case-insensitively",
              hle_host_path("C:\\perm_dir\\secretcase.bin", out, sizeof out) == 1);
    }
    unlink(secret_file);

    /* 4. Cache byte/slot budget & low-memory trim */
    for (int d = 0; d < 12; d++) {
        char sub[600], fpath[640];
        snprintf(sub, sizeof sub, "%s/d%02d", budget_dir, d);
        mkdir(sub, 0700);
        snprintf(fpath, sizeof fpath, "%s/entry_%02d.dat", sub, d);
        write_small_file(fpath, "x");
    }
    hle_path_set_cache_budget(4, 2048, 128);
    hle_set_drive('B', budget_dir);
    hle_set_drive_immutable('B', 1);
    for (int d = 0; d < 12; d++) {
        char gpath[128];
        snprintf(gpath, sizeof gpath, "B:\\d%02d\\ENTRY_%02d.DAT", d, d);
        CHECK("budgeted lookup succeeds", hle_host_path(gpath, out, sizeof out) == 1);
    }
    hle_path_get_cache_stats(&st1);
    CHECK("slots_used respects max_slots=4", st1.slots_used <= 4u);
    CHECK("bytes_used respects max_bytes=2048", st1.bytes_used <= 2048u);
    CHECK("evictions occurred under tight budget", st1.evictions > 0u);

    size_t freed = hle_path_trim_cache(0);
    hle_path_get_cache_stats(&st1);
    CHECK("hle_path_trim_cache(0) frees all cached bytes", freed > 0u && st1.bytes_used == 0u && st1.slots_used == 0u);

    /* Cleanup temp tree */
    for (int d = 0; d < 12; d++) {
        char sub[600], fpath[640];
        snprintf(sub, sizeof sub, "%s/d%02d", budget_dir, d);
        snprintf(fpath, sizeof fpath, "%s/entry_%02d.dat", sub, d);
        unlink(fpath);
        rmdir(sub);
    }
    snprintf(pbuf, sizeof pbuf, "%s/arc0.bin", rom_dir);
    unlink(pbuf);
    rmdir(perm_dir);
    rmdir(budget_dir);
    rmdir(save_dir);
    rmdir(rom_dir);
    rmdir(mut_dir);
    rmdir(root);

    if (g_fails == 0) {
        printf("hle_path_cache_selftest: PASS (before=%d after_external_create=%d after_invalidate=%d)\n",
               before, after_ext, after_inv);
        return 0;
    }
    fprintf(stderr, "hle_path_cache_selftest: %d failure(s)\n", g_fails);
    return 1;
}
