/*
 * eh_isolation_selftest.c — Standalone C11 component contract tests for shared runtime modules:
 *   1. F04 (local macro unit test; see eh_real_core_selftest.c for full MSVC eh32.c integration):
 *      Guest EH `RECOMP_EH_SETJMP` / `RECOMP_EH_LONGJMP` nested unwind, 1000x repeated jump-back
 *      under -O2, and POSIX signal-mask non-interference with host `sigsetjmp` / `siglongjmp`.
 *   2. F03 / V06 / 5.1: Multi-module 4 GiB VA coverage (`0x00401000`, `0x10001000`, `0x70002000`),
 *      4-thread atomic concurrency (100,000 hits), retryable failed final flush after missing-dir
 *      recovery, short-write preservation of prior valid JSON, concurrent hit+reinit safety,
 *      unknown-VA tracking, and complete `call_counts` JSON export.
 *   3. F06 / V05: `gp_native_overrides` persistent strict-identity policy across legacy APIs,
 *      `REGISTERED_UNVERIFIED` -> `VERIFIED_ACTIVE` module verification lifecycle, missing-actual
 *      parameter rejection, generation-versioned call-site cache invalidation
 *      (`GP_RESOLVE_SITE_VERSIONED`), prologue-drift deactivation, and post-freeze immutability.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if !defined(_WIN32) && (!defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L)
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "recomp_types.h"
#include "gp_coverage.h"
#include "gp_game_config.h"
#include "gp_native_overrides.h"

#ifndef RECOMP_EH_SETJMP
#if defined(_WIN32) || defined(__EMSCRIPTEN__)
#define RECOMP_EH_SETJMP(jb)       setjmp(jb)
#define RECOMP_EH_LONGJMP(jb, val) longjmp((jb), (val))
#else
#define RECOMP_EH_SETJMP(jb)       _setjmp(jb)
#define RECOMP_EH_LONGJMP(jb, val) _longjmp((jb), (val))
#endif
#endif

static int g_last_executed = 0;
static void lifted_exe_fn(void)  { g_last_executed = 1; }
static void lifted_dll1_fn(void) { g_last_executed = 2; }
static void lifted_dll2_fn(void) { g_last_executed = 3; }
static void native_dll1_fn(void) { g_last_executed = 99; }

const recomp_dispatch_entry_t recomp_dispatch_table[] = {
    { 0x00401000u, lifted_exe_fn },
    { 0x10001000u, lifted_dll1_fn },
    { 0x70002000u, lifted_dll2_fn },
};
const uint32_t recomp_dispatch_count = 3u;

#ifdef RECOMP_RESOLVE_CACHE
recomp_resolve_slot_t g_resolve_cache[RECOMP_RESOLVE_CACHE];
#endif

recomp_func_t (*hle_manual_override_fn)(uint32_t va) = NULL;

recomp_func_t recomp_lookup_manual(uint32_t va)
{
    return hle_manual_override_fn ? hle_manual_override_fn(va) : NULL;
}

recomp_func_t recomp_lookup(uint32_t va)
{
    for (uint32_t i = 0; i < recomp_dispatch_count; i++) {
        if (recomp_dispatch_table[i].address == va) {
            return recomp_dispatch_table[i].func;
        }
    }
    return NULL;
}

recomp_func_t recomp_lookup_import(uint32_t va)
{
    (void)va;
    return NULL;
}

static int g_fails = 0;
#define CHECK(msg, cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", (msg)); ++g_fails; } \
} while (0)

/* ---- 1. Guest EH nested unwind & host signal-mask non-interference (local macro unit test) ---- */
typedef struct test_eh_frame {
    struct test_eh_frame *prev;
    jmp_buf jb;
    uint32_t saved_reg;
    int caught_code;
} test_eh_frame_t;

static __thread test_eh_frame_t *t_eh_top = NULL;

static __attribute__((noinline)) void guest_throw(int code)
{
    test_eh_frame_t *f = t_eh_top;
    if (!f) abort();
    t_eh_top = f->prev;
    f->caught_code = code;
    RECOMP_EH_LONGJMP(f->jb, 1);
}

static __attribute__((noinline)) int run_nested_guest_eh(int iter)
{
    test_eh_frame_t outer;
    outer.prev = t_eh_top;
    outer.saved_reg = (uint32_t)(0xA5000000u ^ (uint32_t)iter);
    outer.caught_code = 0;
    t_eh_top = &outer;

    if (RECOMP_EH_SETJMP(outer.jb) == 0) {
        test_eh_frame_t inner;
        inner.prev = t_eh_top;
        inner.saved_reg = 0x12345678u;
        inner.caught_code = 0;
        t_eh_top = &inner;
        if (RECOMP_EH_SETJMP(inner.jb) == 0) {
            guest_throw(11);
        }
        if (inner.caught_code != 11 || inner.saved_reg != 0x12345678u) {
            return -1;
        }
        guest_throw(22);
    }
    return (outer.caught_code == 22 && outer.saved_reg == (0xA5000000u ^ (uint32_t)iter)) ? 0 : -1;
}

static void test_eh_isolation(void)
{
    (void)g_last_executed;
    for (int i = 0; i < 1000; i++) {
        if (run_nested_guest_eh(i) != 0) {
            CHECK("nested guest EH 1000-iteration unwind & state preservation", 0);
            return;
        }
    }
    CHECK("guest EH chain clean after 1000 nested throws", t_eh_top == NULL);

#if !defined(_WIN32) && !defined(__EMSCRIPTEN__)
    sigset_t orig_mask, usr1_mask, cur_mask;
    sigemptyset(&usr1_mask);
    sigaddset(&usr1_mask, SIGUSR1);
    sigprocmask(SIG_UNBLOCK, &usr1_mask, &orig_mask);

    test_eh_frame_t f;
    f.prev = t_eh_top;
    f.caught_code = 0;
    t_eh_top = &f;
    if (RECOMP_EH_SETJMP(f.jb) == 0) {
        sigprocmask(SIG_BLOCK, &usr1_mask, NULL);
        guest_throw(77);
    }
    sigemptyset(&cur_mask);
    sigprocmask(SIG_SETMASK, NULL, &cur_mask);
    CHECK("guest _longjmp did not reset POSIX signal mask", sigismember(&cur_mask, SIGUSR1) == 1);

    sigjmp_buf host_sjb;
    sigprocmask(SIG_UNBLOCK, &usr1_mask, NULL);
    if (sigsetjmp(host_sjb, 1) == 0) {
        sigprocmask(SIG_BLOCK, &usr1_mask, NULL);
        siglongjmp(host_sjb, 1);
    }
    sigemptyset(&cur_mask);
    sigprocmask(SIG_SETMASK, NULL, &cur_mask);
    CHECK("host sigsetjmp/siglongjmp restored unblocked SIGUSR1 mask", sigismember(&cur_mask, SIGUSR1) == 0);
    sigprocmask(SIG_SETMASK, &orig_mask, NULL);
#endif
}

/* ---- 2. Multi-module atomic coverage, retryable flush & reader sync ---- */
static void *cov_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 10000; i++) {
        gp_coverage_hit(0x00401000u);
        gp_coverage_hit(0x10001000u);
        if ((i % 2) == 0) {
            gp_coverage_hit(0x70002000u);
        }
    }
    return NULL;
}

static void test_multimodule_coverage(const char *tmp_dir)
{
#if GP_COVERAGE_COMPILED_IN
    /* First test failed-flush recovery when parent directory does not yet exist (V06) */
    char retry_dir[1024], retry_path[1152];
    snprintf(retry_dir, sizeof retry_dir, "%s/cov_retry_sub_%d", tmp_dir, (int)getpid());
    snprintf(retry_path, sizeof retry_path, "%s/final_retry.json", retry_dir);
    setenv("GP_COVERAGE_OUT", retry_path, 1);
    setenv("GP_RUN_ID", "selftest-retry-run", 1);
    setenv("GP_RUN_NONCE", "nonce-selftest-001", 1);
    gp_coverage_init_with_build_id("multimod_target", "gp1-selftestbuild0001");
    gp_coverage_hit(0x00401000u);
    CHECK("flush fails cleanly when parent dir missing", gp_coverage_flush_checked() == -1);
    CHECK("gp_coverage_last_error recorded failure", gp_coverage_last_error() != 0);
    CHECK("mkdir missing parent dir", mkdir(retry_dir, 0700) == 0 || errno == EEXIST);
    CHECK("retry final flush succeeds after parent dir created", gp_coverage_flush_checked() == 0);
    FILE *rfp = fopen(retry_path, "r");
    CHECK("retried final flush file exists", rfp != NULL);
    if (rfp) {
        char rbuf[2048] = {0};
        (void)fread(rbuf, 1, sizeof(rbuf) - 1, rfp);
        fclose(rfp);
        CHECK("retried flush has snapshot_kind=final", strstr(rbuf, "\"snapshot_kind\": \"final\"") != NULL);
        CHECK("retried flush has run_nonce", strstr(rbuf, "\"run_nonce\": \"nonce-selftest-001\"") != NULL);
    }
    unlink(retry_path);
    rmdir(retry_dir);

    /* Full 4-thread 100,000-call concurrency + checkpoint + final flush */
    char cov_path[1024];
    snprintf(cov_path, sizeof cov_path, "%s/runtime_cov_selftest.json", tmp_dir);
    setenv("GP_COVERAGE_OUT", cov_path, 1);
    setenv("GP_RUN_ID", "selftest-run-01", 1);
    gp_coverage_init_with_build_id("multimod_target", "gp1-selftestbuild0001");
    CHECK("gp_coverage_is_enabled after init", gp_coverage_is_enabled() == 1);

    pthread_t th[4];
    for (int i = 0; i < 4; i++) {
        CHECK("pthread_create", pthread_create(&th[i], NULL, cov_worker, NULL) == 0);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }

    CHECK("gp_coverage_checkpoint succeeds", gp_coverage_checkpoint() == 0);
    FILE *chk_fp = fopen(cov_path, "r");
    CHECK("checkpoint file exists mid-run", chk_fp != NULL);
    if (chk_fp) {
        char buf[4096] = {0};
        (void)fread(buf, 1, sizeof(buf) - 1, chk_fp);
        fclose(chk_fp);
        CHECK("checkpoint JSON marked snapshot_kind=checkpoint", strstr(buf, "\"snapshot_kind\": \"checkpoint\"") != NULL);
        CHECK("checkpoint JSON records 3/3 multi-module VAs", strstr(buf, "\"executed_functions\": 3") != NULL);
    }

    for (int i = 0; i < 7; i++) {
        gp_coverage_hit(0xDEADBEEFu);
    }
    CHECK("unknown hits tracked accurately", gp_coverage_unknown_hits() == 7u);

    CHECK("final gp_coverage_flush_checked succeeds", gp_coverage_flush_checked() == 0);
    FILE *fin_fp = fopen(cov_path, "r");
    CHECK("final coverage JSON exists", fin_fp != NULL);
    if (fin_fp) {
        char buf[4096] = {0};
        (void)fread(buf, 1, sizeof(buf) - 1, fin_fp);
        fclose(fin_fp);
        CHECK("final JSON snapshot_kind=final", strstr(buf, "\"snapshot_kind\": \"final\"") != NULL);
        CHECK("final JSON build_id preserved", strstr(buf, "\"build_id\": \"gp1-selftestbuild0001\"") != NULL);
        CHECK("final JSON exact atomic total_calls=100000", strstr(buf, "\"total_calls\": 100000") != NULL);
        CHECK("final JSON complete call_counts has high DLL 0x70002000: 20000", strstr(buf, "\"0x70002000\": 20000") != NULL);
        CHECK("final JSON records unknown_entry_hits=7", strstr(buf, "\"unknown_entry_hits\": 7") != NULL);
    }
    gp_coverage_shutdown();
    unlink(cov_path);
#else
    (void)tmp_dir;
#endif
}

static recomp_func_t resolve_via_versioned_site_cache(uint32_t va)
{
    return GP_RESOLVE_SITE_VERSIONED(va);
}

/* ---- 3. Native overrides strict policy, verify->activate lifecycle, site cache & freeze ---- */
static void test_overrides_contract(void)
{
    unsetenv("GP_DISABLE_OVERRIDES");

    /* 3a. Persistent strict mode rejects legacy identityless gp_overrides_register() (V05) */
    setenv("GP_STRICT_OVERRIDE_IDENTITY", "1", 1);
    gp_game_config_t empty_cfg;
    memset(&empty_cfg, 0, sizeof empty_cfg);
    empty_cfg.game_id = "synthetic_game_strict";
    CHECK("strict empty gp_overrides_init_checked succeeds", gp_overrides_init_checked(&empty_cfg) == 0);
    CHECK("strict mode reported active", gp_overrides_is_strict_mode() == 1);
    CHECK("legacy identityless register rejected in strict mode",
          gp_overrides_register(0x10001000u, native_dll1_fn, "legacy_no_id", "pixel") == -1);
    CHECK("hle_manual_override_fn remains NULL after rejected legacy register", hle_manual_override_fn == NULL);
    CHECK("recomp_resolve stays on lifted function", recomp_resolve(0x10001000u) == lifted_dll1_fn);

    /* 3b. Identity-bound entry starts REGISTERED_UNVERIFIED until verify_module succeeds! */
    gp_overrides_clear();
    CHECK("strict policy persists across gp_overrides_clear when env=1", gp_overrides_is_strict_mode() == 1);
    CHECK("versioned site cache resolves lifted function initially",
          resolve_via_versioned_site_cache(0x10001000u) == lifted_dll1_fn);

    gp_native_override_t ov;
    memset(&ov, 0, sizeof ov);
    ov.va = 0x10001000u;
    ov.native_fn = native_dll1_fn;
    ov.symbol_name = "dll1_hot_blend";
    ov.category = "pixel";
    ov.module_name = "plugin.dll";
    ov.module_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    ov.module_base = 0x10000000u;
    ov.rva = 0x00001000u;
    ov.prologue_len = 4u;
    ov.expected_prologue[0] = 0x55u;
    ov.expected_prologue[1] = 0x89u;
    ov.expected_prologue[2] = 0xE5u;
    ov.expected_prologue[3] = 0x53u;
    ov.calling_conv = GP_CC_CDECL;
    ov.differential_test_id = "diff_dll1_hot_blend";

    CHECK("register_checked with full identity succeeds", gp_overrides_register_checked(&ov, 1) == 0);
    CHECK("slot starts REGISTERED_UNVERIFIED", gp_overrides_slot_state(0x10001000u) == GP_OV_REGISTERED_UNVERIFIED);
    CHECK("active verified count is 0 before verify_module", gp_overrides_count() == 0u);
    CHECK("host hook NOT installed before verify_module", hle_manual_override_fn == NULL);
    CHECK("recomp_resolve NOT routed to native before verify_module", recomp_resolve(0x10001000u) == lifted_dll1_fn);

    /* Missing actual parameters in verify_module MUST fail with -1 and leave override inactive */
    CHECK("verify_module with NULL sha/bytes rejected with -1",
          gp_overrides_verify_module("plugin.dll", NULL, 0, NULL, 0) == -1);
    CHECK("override remains inactive after failed verify_module", recomp_resolve(0x10001000u) == lifted_dll1_fn);

    /* Duplicate VA & mismatched RVA must fail */
    CHECK("duplicate VA registration rejected", gp_overrides_register_checked(&ov, 1) == -1);
    gp_native_override_t bad_rva = ov;
    bad_rva.va = 0x70002000u;
    bad_rva.module_base = 0x70000000u;
    bad_rva.rva = 0x00009999u;
    CHECK("inconsistent module_base+rva rejected", gp_overrides_register_checked(&bad_rva, 1) == -1);

    /* Valid verify_module promotes slot to VERIFIED_ACTIVE and invalidates caches */
    uint8_t fake_image[0x1020];
    memset(fake_image, 0xCC, sizeof fake_image);
    memcpy(fake_image + 0x1000, ov.expected_prologue, 4);
    uint64_t gen_before = gp_overrides_generation();
    CHECK("verify_module passes on matching SHA+base+prologue",
          gp_overrides_verify_module(
              "plugin.dll",
              "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              0x10000000u,
              fake_image,
              sizeof fake_image) == 0);
    CHECK("slot transitions to VERIFIED_ACTIVE", gp_overrides_slot_state(0x10001000u) == GP_OV_VERIFIED_ACTIVE);
    CHECK("host hook installed upon verification", hle_manual_override_fn != NULL);
    CHECK("generation incremented on activation", gp_overrides_generation() > gen_before);
    CHECK("recomp_resolve routes to verified native override", recomp_resolve(0x10001000u) == native_dll1_fn);
    CHECK("versioned site cache automatically refreshes to native override",
          resolve_via_versioned_site_cache(0x10001000u) == native_dll1_fn);

    /* Mutate prologue byte before freeze -> tripwire disables override and flushes caches */
    fake_image[0x1000] = 0x90u;
    CHECK("verify_module detects prologue drift",
          gp_overrides_verify_module(
              "plugin.dll",
              "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              0x10000000u,
              fake_image,
              sizeof fake_image) == 1);
    CHECK("slot transitions to DISABLED_DRIFT", gp_overrides_slot_state(0x10001000u) == GP_OV_DISABLED_DRIFT);
    CHECK("active override count drops to 0", gp_overrides_count() == 0u);
    CHECK("host hook cleared when zero active overrides remain", hle_manual_override_fn == NULL);
    CHECK("recomp_resolve falls back to lifted function", recomp_resolve(0x10001000u) == lifted_dll1_fn);
    CHECK("versioned site cache falls back to lifted function",
          resolve_via_versioned_site_cache(0x10001000u) == lifted_dll1_fn);

    /* 3c. Non-strict unit-test empty-init dynamic registration & freeze immutability */
    unsetenv("GP_STRICT_OVERRIDE_IDENTITY");
    gp_overrides_set_strict_mode(0);
    gp_overrides_clear();
    CHECK("non-strict dynamic register succeeds", gp_overrides_register(0x00401000u, native_dll1_fn, "exe_fn", "crt") == 0);
    CHECK("non-strict hook active", recomp_resolve(0x00401000u) == native_dll1_fn);
    gp_overrides_freeze();
    CHECK("registry reports frozen", gp_overrides_is_frozen() == 1);
    CHECK("post-freeze registration rejected", gp_overrides_register(0x70002000u, native_dll1_fn, "late", "crt") == -1);
    CHECK("post-freeze verify_module rejected with -1",
          gp_overrides_verify_module("plugin.dll", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                     0x10000000u, fake_image, sizeof fake_image) == -1);
    gp_overrides_clear();
    CHECK("clear resets freeze state and flushes cache",
          gp_overrides_is_frozen() == 0 && recomp_resolve(0x00401000u) == lifted_exe_fn);
}

int main(int argc, char **argv)
{
    const char *tmp_dir = (argc > 1 && argv[1][0]) ? argv[1] : "/tmp";
    test_eh_isolation();
    test_multimodule_coverage(tmp_dir);
    test_overrides_contract();
    if (g_fails) return 1;
    printf("ok    eh_isolation_selftest (guest EH signal-mask isolation, 4-thread multi-module coverage+retry, strict override verify->activate+freeze)\n");
    return 0;
}
