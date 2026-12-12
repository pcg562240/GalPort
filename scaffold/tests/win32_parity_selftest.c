/*
 * win32_parity_selftest.c — Reusable Win32 parity & host hardening selftest.
 *
 * Verifies:
 *   1. VirtualAlloc / VirtualFree zero-initialization & release semantics
 *   2. CRITICAL_SECTION recursive re-entry & TryEnterCriticalSection
 *   3. Named CreateEventA / SetEvent / ResetEvent / WaitForSingleObject
 *   4. GetFullPathNameA virtual drive R:\ mapping & buffer sizing contract
 *   5. gp_game_config + gp_native_overrides dispatch precedence
 *   6. gp_crash_journal async-signal-safe unimplemented-trap journal output
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "win32hle.h"
#include "gp_game_config.h"
#include "gp_native_overrides.h"
#include "gp_crash_journal.h"

extern recomp_func_t (*hle_manual_override_fn)(uint32_t va);

static recomp_func_t parity_site_cache_probe(uint32_t va)
{
    return GP_RESOLVE_SITE_VERSIONED(va);
}

static void dummy_lifted_fn(void)
{
    g_eax = 0x11111111u;
    g_esp += 4u;
}

static void dummy_override_fn(void)
{
    g_eax = 0x22222222u;
    g_esp += 4u;
}

const recomp_dispatch_entry_t recomp_dispatch_table[] = {
    { 0x00401234u, dummy_lifted_fn },
};
const uint32_t recomp_dispatch_count = 1;

static int fails;
#define CHECK(label, cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", (label)); ++fails; } \
} while (0)

static uint32_t call_shim(const char *name, const uint32_t *args, int nargs)
{
    uint32_t va = hle_resolve(name);
    CHECK("import registered", va != 0);
    recomp_func_t fn = recomp_lookup_import(va);
    CHECK("import resolved", fn != NULL);
    uint32_t saved_esp = g_esp;
    g_esp -= (uint32_t)(nargs + 1) * 4u;
    MEM32(g_esp) = 0xDEAD0000u;
    for (int i = 0; i < nargs; i++) {
        MEM32(g_esp + (uint32_t)(i + 1) * 4u) = args[i];
    }
    fn();
    g_esp = saved_esp;
    return g_eax;
}

int main(void)
{
    hle_mem_init();
    win32hle_register(win32hle_kernel32);
    win32hle_register(win32hle_kernel32_ext);
    g_esp = hle_va(hle_alloc(0x10000u)) + 0xF000u;

    /* 1. VirtualAlloc zero-init & VirtualFree release */
    uint32_t va_args[4] = { 0u, 8192u, 0x3000u, 0x04u };
    uint32_t blk = call_shim("VirtualAlloc", va_args, 4);
    CHECK("VirtualAlloc non-null", blk != 0);
    int all_zero = 1;
    uint8_t *host_blk = (uint8_t *)hle_ptr(blk);
    for (int i = 0; i < 8192; i++) {
        if (host_blk[i] != 0) { all_zero = 0; break; }
    }
    CHECK("VirtualAlloc zero-initialized", all_zero);
    uint32_t vf_args[3] = { blk, 0u, 0x8000u };
    CHECK("VirtualFree returns TRUE", call_shim("VirtualFree", vf_args, 3) != 0);

    /* 2. CRITICAL_SECTION recursive enter + TryEnterCriticalSection */
    uint32_t cs = hle_va(hle_alloc(64u));
    uint32_t cs_arg[1] = { cs };
    call_shim("InitializeCriticalSection", cs_arg, 1);
    call_shim("EnterCriticalSection", cs_arg, 1);
    CHECK("TryEnterCriticalSection recursive", call_shim("TryEnterCriticalSection", cs_arg, 1) != 0);
    call_shim("LeaveCriticalSection", cs_arg, 1);
    call_shim("LeaveCriticalSection", cs_arg, 1);
    call_shim("DeleteCriticalSection", cs_arg, 1);

    /* 3. Named CreateEventA / SetEvent / ResetEvent / WaitForSingleObject */
    uint32_t ev_name = hle_va(hle_alloc(64u));
    strcpy((char *)hle_ptr(ev_name), "GPParityTestEvent");
    uint32_t ce_args[4] = { 0u, 1u, 0u, ev_name };
    uint32_t h_ev = call_shim("CreateEventA", ce_args, 4);
    CHECK("CreateEventA non-null", h_ev != 0);
    uint32_t wait0[2] = { h_ev, 0u };
    CHECK("WaitForSingleObject unsignaled -> WAIT_TIMEOUT", call_shim("WaitForSingleObject", wait0, 2) == 0x102u);
    uint32_t ev1[1] = { h_ev };
    CHECK("SetEvent TRUE", call_shim("SetEvent", ev1, 1) != 0);
    CHECK("WaitForSingleObject signaled -> WAIT_OBJECT_0", call_shim("WaitForSingleObject", wait0, 2) == 0u);
    CHECK("Manual-reset stays signaled", call_shim("WaitForSingleObject", wait0, 2) == 0u);
    CHECK("ResetEvent TRUE", call_shim("ResetEvent", ev1, 1) != 0);
    CHECK("WaitForSingleObject after reset -> WAIT_TIMEOUT", call_shim("WaitForSingleObject", wait0, 2) == 0x102u);
    call_shim("CloseHandle", ev1, 1);

    /* 4. GetFullPathNameA virtual drive R:\ mapping & sizing */
    char tmp_dir[] = "/tmp/gp-parity-XXXXXX";
    CHECK("mkdtemp", mkdtemp(tmp_dir) != NULL);
    hle_set_drive('R', tmp_dir);
    CHECK("chdir tmp_dir", chdir(tmp_dir) == 0);
    uint32_t rel_va = hle_va(hle_alloc(64u));
    uint32_t out_va = hle_va(hle_alloc(512u));
    uint32_t part_va = hle_va(hle_alloc(8u));
    strcpy((char *)hle_ptr(rel_va), "media\\opening.bin");
    uint32_t gfp_small[4] = { rel_va, 4u, out_va, part_va };
    uint32_t req = call_shim("GetFullPathNameA", gfp_small, 4);
    CHECK("GetFullPathNameA small-buf returns len+1", req > 12u);
    uint32_t gfp_ok[4] = { rel_va, 512u, out_va, part_va };
    uint32_t got = call_shim("GetFullPathNameA", gfp_ok, 4);
    const char *full = (const char *)hle_ptr(out_va);
    CHECK("GetFullPathNameA len == req-1", got + 1u == req);
    CHECK("GetFullPathNameA starts with R:\\", strncmp(full, "R:\\", 3) == 0);
    CHECK("GetFullPathNameA filePart exact", strcmp((const char *)hle_ptr(MEM32(part_va)), "opening.bin") == 0);

    /* 5. gp_game_config + gp_native_overrides strict v2.0.1 dispatch precedence & lifecycle */
    setenv("GP_STRICT_OVERRIDE_IDENTITY", "1", 1);
    const gp_game_config_t *cfg = gp_active_game_config();
    CHECK("active game config present", cfg && cfg->game_id && cfg->display_title && cfg->logic_width > 0);
    CHECK("active game config masks 3DNow!", (cfg->cpuid_edx_ext_mask & (3u << 30)) == 0u);
    CHECK("gp_overrides_init_checked succeeds", gp_overrides_init_checked(cfg) == 0);
    CHECK("strict mode enabled via GP_STRICT_OVERRIDE_IDENTITY=1", gp_overrides_is_strict_mode() == 1);
    CHECK("non-overridden VA hits lifted dispatch", recomp_resolve(0x00401234u) == dummy_lifted_fn);
    CHECK("site cache primed to lifted dispatch", parity_site_cache_probe(0x00401234u) == dummy_lifted_fn);
    CHECK("strict mode rejects legacy identityless register",
          gp_overrides_register(0x00401234u, dummy_override_fn, "legacy_ov", "unit") == -1);

    const char *mod_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    gp_native_override_t ov_entry;
    memset(&ov_entry, 0, sizeof(ov_entry));
    ov_entry.va = 0x00401234u;
    ov_entry.native_fn = dummy_override_fn;
    ov_entry.symbol_name = "test_ov";
    ov_entry.category = "unit";
    ov_entry.module_name = "parity_test.exe";
    ov_entry.module_sha256 = mod_sha;
    ov_entry.module_base = 0x00400000u;
    ov_entry.rva = 0x00001234u;
    ov_entry.prologue_len = 4u;
    ov_entry.expected_prologue[0] = 0x55u;
    ov_entry.expected_prologue[1] = 0x8Bu;
    ov_entry.expected_prologue[2] = 0xECu;
    ov_entry.expected_prologue[3] = 0x83u;
    ov_entry.calling_conv = GP_CC_CDECL;
    ov_entry.differential_test_id = "parity_selftest_00401234";

    CHECK("register identity-bound override", gp_overrides_register_checked(&ov_entry, 1) == 0);
    CHECK("unverified override keeps lifted dispatch before verify_module",
          recomp_resolve(0x00401234u) == dummy_lifted_fn);
    CHECK("duplicate override VA rejected", gp_overrides_register_checked(&ov_entry, 1) == -1);

    uint8_t *fake_img = (uint8_t *)calloc(1, 0x2000u);
    CHECK("alloc fake PE image", fake_img != NULL);
    if (fake_img) {
        memcpy(fake_img + 0x1234u, ov_entry.expected_prologue, 4u);
        CHECK("verify_module activates override",
              gp_overrides_verify_module("parity_test.exe", mod_sha, 0x00400000u, fake_img, 0x2000u) == 0);
        free(fake_img);
    }
    CHECK("host manual override hook installed", hle_manual_override_fn != NULL);
    CHECK("override preempts lifted dispatch through real recomp_resolve", recomp_resolve(0x00401234u) == dummy_override_fn);
    CHECK("site cache invalidated on verify_module", parity_site_cache_probe(0x00401234u) == dummy_override_fn);
    gp_overrides_freeze();
    gp_native_override_t late_entry = ov_entry;
    late_entry.va = 0x00401300u;
    late_entry.rva = 0x00001300u;
    CHECK("frozen registry rejects late registration", gp_overrides_register_checked(&late_entry, 1) == -1);
    gp_overrides_clear();
    CHECK("clear flushes resolve cache back to lifted dispatch", recomp_resolve(0x00401234u) == dummy_lifted_fn);
    CHECK("clear invalidates site cache back to lifted dispatch", parity_site_cache_probe(0x00401234u) == dummy_lifted_fn);

    /* 6. gp_crash_journal deterministic log output */
    gp_crash_journal_init(tmp_dir, cfg->game_id);
    g_cur_func = 0x004C883Cu;
    g_eax = 0xCAFEBABEu;
    gp_crash_journal_record_unimpl(0x004C883Cu, "femms");
    FILE *fp = fopen(gp_crash_journal_path(), "r");
    CHECK("crash journal created", fp != NULL);
    if (fp) {
        char buf[1024] = {0};
        size_t nr = fread(buf, 1, sizeof(buf) - 1, fp);
        (void)nr;
        fclose(fp);
        CHECK("journal has kind=unimpl_trap", strstr(buf, "kind=unimpl_trap") != NULL);
        CHECK("journal has trap_va=0x004C883C", strstr(buf, "trap_va=0x004C883C") != NULL);
        CHECK("journal has insn=femms", strstr(buf, "insn=femms") != NULL);
        CHECK("journal has eax=0xCAFEBABE", strstr(buf, "eax=0xCAFEBABE") != NULL);
    }
    unlink(gp_crash_journal_path());
    rmdir(tmp_dir);

    if (fails) return 1;
    printf("ok    win32_parity_selftest (VirtualAlloc, CriticalSection, NamedEvent, GetFullPathNameA, GameConfig/Overrides, CrashJournal)\n");
    return 0;
}
