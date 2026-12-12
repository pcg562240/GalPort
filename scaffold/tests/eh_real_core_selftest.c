/*
 * eh_real_core_selftest.c — Production core integration test for `scaffold/runtime/eh_portable.c`
 * compiled directly against real `tools/pcrecomp/runtime/native32/eh32.c` +
 * `tools/pcrecomp/runtime/recomp32/recomp_types.h` + `scaffold/runtime/wincompat.h` (v2.0.1 / 5.3).
 *
 * Unlike eh_isolation_selftest.c (which unit-tests macro signal-mask isolation without eh32.c),
 * this test constructs real 32-bit x86 MSVC C++ EH metadata in guest memory (`fs:[0]` registration
 * chain, `mov eax, FuncInfo; jmp __CxxFrameHandler` handler stubs, `FuncInfo` magic `0x19930522`,
 * `UnwindMap`, `TryBlockMap`, `HandlerType`, `ThrowInfo`, `CatchableTypeArray`, `CatchableType`,
 * `TypeDescriptor`) and executes lifted guest frames using the real `RECOMP_EH_FRAME` macro:
 *   1. Positive typed C++ catch + by-value payload copy + continuation resume via `recomp_eh_resume`
 *   2. Wrong-type inner catch rejection + inner `UnwindMap` destructor funclet execution + outer catch
 *   3. Nested catch + bare `throw;` (`recomp_eh_dispatch(0, 0)`) rethrow to outer handler
 *   4. Uncaught exception clean return (`recomp_eh_dispatch(...) == 1`)
 *   5. Host POSIX `sigsetjmp`/`siglongjmp` & signal-mask coexistence across real `eh32.c` unwinds
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if !defined(_WIN32) && (!defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L)
#define _POSIX_C_SOURCE 200809L
#endif

#define RECOMP_NO_RING_TRACE
#define RECOMP_NO_ICALL_TRACE
#define RECOMP_UNALIGNED_SAFE

#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "recomp_types.h"

/* Exposed by eh_portable.c -> eh32.c (#ifdef RECOMP_EH_PORTABLE) */
int recomp_eh_dispatch(uint32_t obj, uint32_t info);
recomp_ehframe_t *recomp_eh_frames_head(void);
void recomp_eh_portable_init(void);

#define GUEST_WIN_SIZE 0x00500000u
static uint8_t *g_guest = NULL;

uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp;
double   g_st[8];
int      g_fp_top = 0;
uint16_t g_fpu_cw = 0x037Fu;
uint16_t g_seg_cs, g_seg_ds, g_seg_es, g_seg_fs, g_seg_gs, g_seg_ss;
uint32_t g_fs_base = 0x00002000u, g_gs_base = 0u, g_cur_func = 0u;
uint64_t g_mm[8];
xmm_t    g_xmm[8];
uint32_t g_mxcsr = 0x1F80u;
uint32_t g_icall_thiscall = 0u;
ptrdiff_t g_mem_base = 0;

void recomp_dump_trace(const char *why) { (void)why; }
void recomp_ring_dump(const char *tag) { (void)tag; }
recomp_func_t recomp_lookup_manual(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup_import(uint32_t va) { (void)va; return NULL; }

static int g_fails = 0;
#define CHECK(msg, cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", (msg)); ++g_fails; } \
} while (0)

/* Guest metadata VA layout (>= 0x10000 as required by eh32.c:funcinfo()) */
#define VA_TD_RECOV        0x00020000u
#define VA_TD_OTHER        0x00020100u
#define VA_TD_UNHANDLED    0x00020200u

#define VA_CT_RECOV        0x00021000u
#define VA_CTA_RECOV       0x00021040u
#define VA_TI_RECOV        0x00021080u

#define VA_CT_UNHANDLED    0x00021100u
#define VA_CTA_UNHANDLED   0x00021140u
#define VA_TI_UNHANDLED    0x00021180u

/* Outer frame FuncInfo: catches RecoverableError, resume VA 0x00401080 */
#define VA_STUB_OUTER      0x00030000u
#define VA_FI_OUTER        0x00030100u
#define VA_UW_OUTER        0x00030140u
#define VA_TB_OUTER        0x00030180u
#define VA_HT_OUTER        0x000301C0u

/* Inner frame A FuncInfo: catches OtherType ONLY, has destructor unwind funclet 0x00403100 */
#define VA_STUB_INNER_WRONG 0x00031000u
#define VA_FI_INNER_WRONG   0x00031100u
#define VA_UW_INNER_WRONG   0x00031140u
#define VA_TB_INNER_WRONG   0x00031180u
#define VA_HT_INNER_WRONG   0x000311C0u

/* Inner frame B FuncInfo: catches RecoverableError, then rethrows (`throw;`) */
#define VA_STUB_INNER_RETHROW 0x00032000u
#define VA_FI_INNER_RETHROW   0x00032100u
#define VA_UW_INNER_RETHROW   0x00032140u
#define VA_TB_INNER_RETHROW   0x00032180u
#define VA_HT_INNER_RETHROW   0x000321C0u

#define VA_THROWN_OBJ      0x00040000u

/* Lifted function & funclet VAs */
#define VA_FN_OUTER_CATCH_FUNCLET   0x00401050u
#define VA_FN_OUTER_RESUME          0x00401080u
#define VA_FN_DTOR_UNWIND_FUNCLET   0x00403100u
#define VA_FN_INNER_RETHROW_FUNCLET 0x00404050u
#define VA_FN_INNER_RETHROW_RESUME  0x00404080u

static int g_dtor_unwind_runs = 0;
static int g_outer_funclet_runs = 0;
static int g_inner_rethrow_funclet_runs = 0;
static uint32_t g_outer_caught_payload = 0;
static uint32_t g_inner_caught_payload = 0;

static void wr_str(uint32_t va, const char *s)
{
    memcpy((void *)ADDR(va), s, strlen(s) + 1u);
}

static void write_handler_stub(uint32_t stub_va, uint32_t funcinfo_va)
{
    /* `mov eax, FuncInfo; jmp rel32` (B8 <imm32> E9 00 00 00 00) recognized by eh32.c:funcinfo() */
    MEM8(stub_va + 0u) = 0xB8u;
    MEM32(stub_va + 1u) = funcinfo_va;
    MEM8(stub_va + 5u) = 0xE9u;
    MEM32(stub_va + 6u) = 0u;
}

static void build_msvc_eh_tables(void)
{
    /* TypeDescriptors: +0 vftable, +4 spare, +8 mangled name */
    wr_str(VA_TD_RECOV + 8u, ".?AURecoverableError@@");
    wr_str(VA_TD_OTHER + 8u, ".?AUOtherError@@");
    wr_str(VA_TD_UNHANDLED + 8u, ".?AUFatalUnhandled@@");

    /* CatchableType & ThrowInfo for RecoverableError (4-byte POD struct, bit 0 = simple copy) */
    MEM32(VA_CT_RECOV + 0u) = 1u;            /* properties: bit 0 = isSimpleType (memcpy) */
    MEM32(VA_CT_RECOV + 4u) = VA_TD_RECOV;   /* pType */
    MEM32(VA_CT_RECOV + 8u) = 0u;            /* thisDisplacement.mdisp */
    MEM32(VA_CT_RECOV + 20u) = 4u;           /* sizeOrOffset = 4 bytes */
    MEM32(VA_CT_RECOV + 24u) = 0u;           /* copyFunction = NULL */

    MEM32(VA_CTA_RECOV + 0u) = 1u;           /* nCatchableTypes = 1 */
    MEM32(VA_CTA_RECOV + 4u) = VA_CT_RECOV;

    MEM32(VA_TI_RECOV + 0u) = 0u;
    MEM32(VA_TI_RECOV + 12u) = VA_CTA_RECOV;

    /* CatchableType & ThrowInfo for FatalUnhandled */
    MEM32(VA_CT_UNHANDLED + 0u) = 1u;
    MEM32(VA_CT_UNHANDLED + 4u) = VA_TD_UNHANDLED;
    MEM32(VA_CT_UNHANDLED + 8u) = 0u;
    MEM32(VA_CT_UNHANDLED + 20u) = 4u;
    MEM32(VA_CTA_UNHANDLED + 0u) = 1u;
    MEM32(VA_CTA_UNHANDLED + 4u) = VA_CT_UNHANDLED;
    MEM32(VA_TI_UNHANDLED + 12u) = VA_CTA_UNHANDLED;

    /* 1. Outer frame FuncInfo: catches RecoverableError into [ebp - 0x18] (disp = -0x18) */
    write_handler_stub(VA_STUB_OUTER, VA_FI_OUTER);
    MEM32(VA_UW_OUTER + 0u) = 0xFFFFFFFFu;   /* state 0 -> -1, no dtor */
    MEM32(VA_UW_OUTER + 4u) = 0u;

    MEM32(VA_HT_OUTER + 0u) = 0u;            /* adjectives: by value */
    MEM32(VA_HT_OUTER + 4u) = VA_TD_RECOV;
    MEM32(VA_HT_OUTER + 8u) = (uint32_t)(-0x18); /* dispCatchObj = -0x18 */
    MEM32(VA_HT_OUTER + 12u) = VA_FN_OUTER_CATCH_FUNCLET;

    MEM32(VA_TB_OUTER + 0u) = 0u;            /* tryLow = 0 */
    MEM32(VA_TB_OUTER + 4u) = 0u;            /* tryHigh = 0 */
    MEM32(VA_TB_OUTER + 8u) = 1u;            /* catchHigh = 1 */
    MEM32(VA_TB_OUTER + 12u) = 1u;           /* nCatches = 1 */
    MEM32(VA_TB_OUTER + 16u) = VA_HT_OUTER;

    MEM32(VA_FI_OUTER + 0u) = 0x19930522u;   /* EH_MAGIC_VC8 */
    MEM32(VA_FI_OUTER + 4u) = 1u;            /* maxState */
    MEM32(VA_FI_OUTER + 8u) = VA_UW_OUTER;
    MEM32(VA_FI_OUTER + 12u) = 1u;           /* nTryBlocks */
    MEM32(VA_FI_OUTER + 16u) = VA_TB_OUTER;

    /* 2. Inner wrong-type frame FuncInfo: catches OtherError only, unwinds state 0 -> -1 via dtor */
    write_handler_stub(VA_STUB_INNER_WRONG, VA_FI_INNER_WRONG);
    MEM32(VA_UW_INNER_WRONG + 0u) = 0xFFFFFFFFu;
    MEM32(VA_UW_INNER_WRONG + 4u) = VA_FN_DTOR_UNWIND_FUNCLET;

    MEM32(VA_HT_INNER_WRONG + 0u) = 0u;
    MEM32(VA_HT_INNER_WRONG + 4u) = VA_TD_OTHER;
    MEM32(VA_HT_INNER_WRONG + 8u) = (uint32_t)(-0x18);
    MEM32(VA_HT_INNER_WRONG + 12u) = VA_FN_OUTER_CATCH_FUNCLET;

    MEM32(VA_TB_INNER_WRONG + 0u) = 0u;
    MEM32(VA_TB_INNER_WRONG + 4u) = 0u;
    MEM32(VA_TB_INNER_WRONG + 8u) = 1u;
    MEM32(VA_TB_INNER_WRONG + 12u) = 1u;
    MEM32(VA_TB_INNER_WRONG + 16u) = VA_HT_INNER_WRONG;

    MEM32(VA_FI_INNER_WRONG + 0u) = 0x19930522u;
    MEM32(VA_FI_INNER_WRONG + 4u) = 1u;
    MEM32(VA_FI_INNER_WRONG + 8u) = VA_UW_INNER_WRONG;
    MEM32(VA_FI_INNER_WRONG + 12u) = 1u;
    MEM32(VA_FI_INNER_WRONG + 16u) = VA_TB_INNER_WRONG;

    /* 3. Inner rethrow frame FuncInfo: catches RecoverableError into [ebp - 0x18], funclet rethrows */
    write_handler_stub(VA_STUB_INNER_RETHROW, VA_FI_INNER_RETHROW);
    MEM32(VA_UW_INNER_RETHROW + 0u) = 0xFFFFFFFFu;
    MEM32(VA_UW_INNER_RETHROW + 4u) = 0u;

    MEM32(VA_HT_INNER_RETHROW + 0u) = 0u;
    MEM32(VA_HT_INNER_RETHROW + 4u) = VA_TD_RECOV;
    MEM32(VA_HT_INNER_RETHROW + 8u) = (uint32_t)(-0x18);
    MEM32(VA_HT_INNER_RETHROW + 12u) = VA_FN_INNER_RETHROW_FUNCLET;

    MEM32(VA_TB_INNER_RETHROW + 0u) = 0u;
    MEM32(VA_TB_INNER_RETHROW + 4u) = 0u;
    MEM32(VA_TB_INNER_RETHROW + 8u) = 1u;
    MEM32(VA_TB_INNER_RETHROW + 12u) = 1u;
    MEM32(VA_TB_INNER_RETHROW + 16u) = VA_HT_INNER_RETHROW;

    MEM32(VA_FI_INNER_RETHROW + 0u) = 0x19930522u;
    MEM32(VA_FI_INNER_RETHROW + 4u) = 1u;
    MEM32(VA_FI_INNER_RETHROW + 8u) = VA_UW_INNER_RETHROW;
    MEM32(VA_FI_INNER_RETHROW + 12u) = 1u;
    MEM32(VA_FI_INNER_RETHROW + 16u) = VA_TB_INNER_RETHROW;
}

static void funclet_dtor_unwind(void)
{
    g_dtor_unwind_runs++;
    g_esp += 4u; /* ret */
}

static void funclet_outer_catch(void)
{
    g_outer_funclet_runs++;
    g_outer_caught_payload = MEM32(g_ebp - 0x18u);
    g_eax = VA_FN_OUTER_RESUME;
    g_esp += 4u; /* ret */
}

static void funclet_inner_rethrow(void)
{
    g_inner_rethrow_funclet_runs++;
    g_inner_caught_payload = MEM32(g_ebp - 0x18u);
    /* Mutate copied catch payload not to affect original thrown object, then bare `throw;`! */
    (void)recomp_eh_dispatch(0u, 0u);
    g_eax = VA_FN_INNER_RETHROW_RESUME;
    g_esp += 4u;
}

const recomp_dispatch_entry_t recomp_dispatch_table[] = {
    { VA_FN_OUTER_CATCH_FUNCLET,   funclet_outer_catch },
    { VA_FN_DTOR_UNWIND_FUNCLET,   funclet_dtor_unwind },
    { VA_FN_INNER_RETHROW_FUNCLET, funclet_inner_rethrow },
};
const uint32_t recomp_dispatch_count = 3u;

recomp_func_t recomp_lookup(uint32_t va)
{
    for (uint32_t i = 0; i < recomp_dispatch_count; i++) {
        if (recomp_dispatch_table[i].address == va) return recomp_dispatch_table[i].func;
    }
    return NULL;
}

/* Helper to push a guest MSVC EH frame `[ebp-0x10]=saved_esp, [ebp-0x0C]=next, [ebp-0x08]=handler, [ebp-0x04]=state` */
static uint32_t install_guest_seh_record(uint32_t handler_stub_va, uint32_t state)
{
    /* At function entry, g_esp points at return address (`entry_esp`).
     * Standard MSVC __EH_prolog sets `ebp = entry_esp - 4`, frame record at `rec = ebp - 12` (`rec + 12 == ebp`). */
    uint32_t ebp = g_esp - 4u;
    uint32_t rec = ebp - 12u;
    uint32_t work_esp = ebp - 0x30u;
    MEM32(ebp) = g_ebp;
    MEM32(ebp - 0x10u) = work_esp; /* saved esp restored on catch continuation */
    MEM32(ebp - 0x18u) = 0u;       /* catch variable slot */
    MEM32(rec + 0u) = MEM32(g_fs_base);
    MEM32(rec + 4u) = handler_stub_va;
    MEM32(rec + 8u) = state;
    MEM32(g_fs_base) = rec;
    g_ebp = ebp;
    g_esp = work_esp;
    return rec;
}

static __attribute__((noinline)) void guest_inner_wrong_type_and_throw(uint32_t payload)
{
    uint32_t _flag_k = FK_NONE;
    uint32_t _itail_tgt = 0;
    (void)_flag_k;
    (void)_itail_tgt;
    static const uint32_t _eh_at[] = { 0x00403080u, 0 };
    g_cur_func = 0x00403000u;
    RECOMP_EH_FRAME(4u, _eh_at);

    (void)install_guest_seh_record(VA_STUB_INNER_WRONG, 0u);
    MEM32(VA_THROWN_OBJ) = payload;
    (void)recomp_eh_dispatch(VA_THROWN_OBJ, VA_TI_RECOV);
    /* Should NEVER reach here: inner catch rejects RecoverableError, unwinds past this frame to outer! */
    CHECK("inner wrong-type frame must be unwound past", 0);
    RECOMP_EH_LEAVE();
    return;

_ljump:
    CHECK("inner wrong-type landing pad should not be entered", 0);
    RECOMP_EH_LEAVE();
}

static __attribute__((noinline)) void guest_inner_catch_and_rethrow(uint32_t payload)
{
    uint32_t _flag_k = FK_NONE;
    uint32_t _itail_tgt = 0;
    (void)_flag_k;
    static const uint32_t _eh_at[] = { VA_FN_INNER_RETHROW_RESUME, 0 };
    g_cur_func = 0x00404000u;
    RECOMP_EH_FRAME(4u, _eh_at);

    (void)install_guest_seh_record(VA_STUB_INNER_RETHROW, 0u);
    MEM32(VA_THROWN_OBJ) = payload;
    (void)recomp_eh_dispatch(VA_THROWN_OBJ, VA_TI_RECOV);
    CHECK("inner rethrow must unwind to outer frame", 0);
    RECOMP_EH_LEAVE();
    return;

_ljump:
    (void)_itail_tgt;
    CHECK("inner rethrow landing pad should not be entered because catch funclet rethrew", 0);
    RECOMP_EH_LEAVE();
}

/* mode 0 = direct throw, mode 1 = inner wrong-type + dtor unwind, mode 2 = inner catch + bare rethrow */
static __attribute__((noinline)) int run_outer_catching_frame(int mode, uint32_t payload)
{
    uint32_t _flag_k = FK_NONE;
    uint32_t _itail_tgt = 0;
    (void)_flag_k;
    static const uint32_t _eh_at[] = { VA_FN_OUTER_RESUME, 0 };

    volatile uint32_t saved_chain = MEM32(g_fs_base);
    volatile uint32_t caller_ebp = g_ebp;
    volatile uint32_t entry_esp = g_esp;
    volatile uint32_t rec = 0u;
    volatile uint32_t expected_work_esp = 0u;

    g_cur_func = 0x00401000u;
    RECOMP_EH_FRAME(4u, _eh_at);

    rec = install_guest_seh_record(VA_STUB_OUTER, 0u);
    expected_work_esp = g_esp;

    if (mode == 0) {
        MEM32(VA_THROWN_OBJ) = payload;
        (void)recomp_eh_dispatch(VA_THROWN_OBJ, VA_TI_RECOV);
        RECOMP_EH_LEAVE();
        return -10;
    } else if (mode == 1) {
        g_esp -= 4u;
        MEM32(g_esp) = 0x00401030u; /* call return address */
        guest_inner_wrong_type_and_throw(payload);
        RECOMP_EH_LEAVE();
        return -11;
    } else {
        g_esp -= 4u;
        MEM32(g_esp) = 0x00401040u;
        guest_inner_catch_and_rethrow(payload);
        RECOMP_EH_LEAVE();
        return -12;
    }

_ljump:
    if (_itail_tgt != VA_FN_OUTER_RESUME) {
        RECOMP_EH_LEAVE();
        return -20;
    }
    /* Verify eh32.c restored fs:[0] to outer record, restored frame esp/ebp, and bound payload! */
    int ok = (MEM32(g_fs_base) == rec) &&
             (g_ebp == entry_esp - 4u) &&
             (g_esp == expected_work_esp) &&
             (MEM32(g_ebp - 0x18u) == payload);

    MEM32(g_fs_base) = saved_chain;
    g_ebp = caller_ebp;
    g_esp = entry_esp;
    RECOMP_EH_LEAVE();
    return ok ? 0 : -30;
}

int main(void)
{
    g_guest = (uint8_t *)calloc(1u, GUEST_WIN_SIZE);
    if (!g_guest) return 90;
    g_mem_base = (ptrdiff_t)(uintptr_t)g_guest;

    recomp_eh_portable_init();
    build_msvc_eh_tables();

    /* Initialize TEB fs:[0] = 0xFFFFFFFF (end of SEH chain) and guest stack */
    MEM32(g_fs_base) = 0xFFFFFFFFu;
    g_esp = 0x00180000u;
    g_ebp = 0x00180100u;
    g_ebx = 0xBEEF1234u;
    g_esi = 0xCAFE5678u;
    g_edi = 0x13572468u;

    /* 1. Positive C++ typed catch + value copy + continuation resume */
    CHECK("positive C++ catch resumes at L_00401080", run_outer_catching_frame(0, 0x12345678u) == 0);
    CHECK("outer catch funclet ran once and bound 0x12345678",
          g_outer_funclet_runs == 1 && g_outer_caught_payload == 0x12345678u);
    CHECK("ehframe stack clean after catch", recomp_eh_frames_head() == NULL);
    CHECK("TEB fs:[0] restored to sentinel", MEM32(g_fs_base) == 0xFFFFFFFFu);

    /* 2. Wrong-type inner catch skipped -> inner UnwindMap dtor funclet runs -> outer catches */
    CHECK("wrong-type inner unwind + outer catch succeeds", run_outer_catching_frame(1, 0xAABBCCDDu) == 0);
    CHECK("inner UnwindMap destructor funclet executed exactly once", g_dtor_unwind_runs == 1);
    CHECK("outer catch received 0xAABBCCDD across unwound inner frame",
          g_outer_funclet_runs == 2 && g_outer_caught_payload == 0xAABBCCDDu);
    CHECK("callee-saved registers preserved across cross-frame unwind",
          g_ebx == 0xBEEF1234u && g_esi == 0xCAFE5678u && g_edi == 0x13572468u);
    CHECK("ehframe stack clean after cross-frame unwind (dropped inner frame)", recomp_eh_frames_head() == NULL);

    /* 3. Nested catch + bare `throw;` rethrow (`recomp_eh_dispatch(0, 0)`) */
    CHECK("nested inner catch + bare rethrow caught by outer frame", run_outer_catching_frame(2, 0xCAFEBABEu) == 0);
    CHECK("inner rethrow funclet ran and saw 0xCAFEBABE",
          g_inner_rethrow_funclet_runs == 1 && g_inner_caught_payload == 0xCAFEBABEu);
    CHECK("outer catch received rethrown 0xCAFEBABE",
          g_outer_funclet_runs == 3 && g_outer_caught_payload == 0xCAFEBABEu);
    CHECK("ehframe stack clean after rethrow", recomp_eh_frames_head() == NULL);

    /* 4. Uncaught exception returns 1 cleanly in portable mode */
    MEM32(VA_THROWN_OBJ) = 0xdead0001u;
    CHECK("uncaught C++ exception returns 1 cleanly",
          recomp_eh_dispatch(VA_THROWN_OBJ, VA_TI_UNHANDLED) == 1);

    /* 5. POSIX signal-mask coexistence with real eh32.c unwind */
#if !defined(_WIN32) && !defined(__EMSCRIPTEN__)
    sigset_t orig_mask, usr1_mask, cur_mask;
    sigemptyset(&usr1_mask);
    sigaddset(&usr1_mask, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr1_mask, &orig_mask);
    CHECK("real eh32.c catch under blocked SIGUSR1 succeeds", run_outer_catching_frame(1, 0x77889900u) == 0);
    sigemptyset(&cur_mask);
    sigprocmask(SIG_SETMASK, NULL, &cur_mask);
    CHECK("real eh32.c unwind preserved POSIX SIGUSR1 mask", sigismember(&cur_mask, SIGUSR1) == 1);
    sigprocmask(SIG_SETMASK, &orig_mask, NULL);
#endif

    free(g_guest);
    if (g_fails) return 1;
    printf("ok    eh_real_core_selftest (real eh32.c + RECOMP_EH_FRAME: typed catch, wrong-type+dtor unwind, bare rethrow, uncaught=1, signal-mask coexistence)\n");
    return 0;
}
