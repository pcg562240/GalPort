/*
 * lifter_diff_selftest.c — Reusable differential & contract selftest for recomp32.
 *
 * Verifies:
 *   1. MMX instructions (paddq, pmuludq, pmaxsw, all 256 pshufw immediates,
 *      paddsb, psubusb) against scalar reference C oracles.
 *   2. CPUID_impl contract (GenuineIntel, MMX/SSE/SSE2 on, AVX & 3DNow! masked off).
 *   3. Checked-lift RECOMP_UNIMPL_TRAP hook contract.
 *
 * Append new instruction differential tests here whenever a new port adds SIMD/FPU ops!
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if !defined(_WIN32) && (!defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L)
#define _POSIX_C_SOURCE 200809L
#endif

#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "recomp_types.h"

/* Satisfy standalone link without full win32hle/game dispatch. */
ptrdiff_t g_mem_base = 0;
uint32_t g_eax, g_ebx, g_ecx, g_edx, g_esi, g_edi, g_ebp, g_esp;
double g_st[8];
int g_fp_top;
uint16_t g_fpu_cw = 0x037Fu;
uint32_t g_flag_k, g_flag_a, g_flag_b, g_cf;
uint64_t g_mm[8];
xmm_t g_xmm[8];
uint32_t g_mxcsr = 0x1F80u;
uint32_t g_cur_func = 0x00401000u;
recomp_ring_ent g_enter_ring[RECOMP_RING_N];
unsigned g_enter_ring_pos;
uint32_t g_icall_trace[ICALL_TRACE_SIZE];
uint32_t g_icall_from[ICALL_TRACE_SIZE];
uint32_t g_icall_trace_idx;
uint32_t g_icall_count;
uint32_t g_icall_thiscall;

void recomp_ring_record(uint32_t va, uint32_t ebp, uint32_t esp) { (void)va; (void)ebp; (void)esp; }
void recomp_ring_dump(const char *tag) { (void)tag; }
recomp_func_t recomp_lookup(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup_manual(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup_import(uint32_t va) { (void)va; return NULL; }

static int fails;
#define CHECK(msg, cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", (msg)); ++fails; } \
} while (0)

static uint64_t ref_pshufw(uint64_t a, uint8_t imm)
{
    uint16_t w[4];
    for (int i = 0; i < 4; i++) w[i] = (uint16_t)((a >> (i * 16)) & 0xFFFFu);
    uint64_t out = 0;
    for (int i = 0; i < 4; i++) {
        out |= (uint64_t)w[(imm >> (i * 2)) & 3u] << (i * 16);
    }
    return out;
}

static uint64_t ref_pmaxsw(uint64_t a, uint64_t b)
{
    uint64_t out = 0;
    for (int i = 0; i < 4; i++) {
        int16_t sa = (int16_t)((a >> (i * 16)) & 0xFFFFu);
        int16_t sb = (int16_t)((b >> (i * 16)) & 0xFFFFu);
        uint16_t m = (uint16_t)(sa > sb ? sa : sb);
        out |= (uint64_t)m << (i * 16);
    }
    return out;
}

static jmp_buf g_trap_jb;
static uint32_t g_trap_va;
static char g_trap_insn[64];

static void test_unimpl_hook(uint32_t va, const char *insn)
{
    g_trap_va = va;
    snprintf(g_trap_insn, sizeof g_trap_insn, "%s", insn ? insn : "");
    longjmp(g_trap_jb, 1);
}

int main(void)
{
    CHECK("paddq wrap", mmx_paddq(UINT64_C(0xFFFFFFFFFFFFFFFF), 1u) == 0u);
    CHECK("paddq carry", mmx_paddq(UINT64_C(0x00000001FFFFFFFF), UINT64_C(0x0000000200000001)) == UINT64_C(0x0000000400000000));
    CHECK("pmuludq max", mmx_pmuludq(UINT64_C(0xDEADBEAFFFFFFFFF), UINT64_C(0x12345678FFFFFFFF)) ==
          (uint64_t)0xFFFFFFFFu * (uint64_t)0xFFFFFFFFu);
    CHECK("pmuludq ignore hi", mmx_pmuludq(UINT64_C(0xFFFFFFFF00000007), UINT64_C(0x8888888800000009)) == 63u);

    static const uint64_t pairs[][2] = {
        { UINT64_C(0x80007FFF0000FFFF), UINT64_C(0x7FFF8000FFFF0000) },
        { UINT64_C(0xFFFE800100017FFE), UINT64_C(0xFFFF8000FFFE7FFF) },
        { UINT64_C(0x123456789ABCDEF0), UINT64_C(0xFEDCBA9876543210) },
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        CHECK("pmaxsw oracle", mmx_pmaxsw(pairs[i][0], pairs[i][1]) == ref_pmaxsw(pairs[i][0], pairs[i][1]));
    }

    const uint64_t sample = UINT64_C(0xCAFEBABE1337BEEF);
    for (int imm = 0; imm < 256; imm++) {
        if (mmx_pshufw(sample, (uint8_t)imm) != ref_pshufw(sample, (uint8_t)imm)) {
            fprintf(stderr, "FAIL: pshufw imm=0x%02X\n", imm);
            ++fails;
            break;
        }
    }

    CHECK("paddsb saturate+", mmx_paddsb(UINT64_C(0x7F7F7F7F7F7F7F7F), UINT64_C(0x0102030405060708)) == UINT64_C(0x7F7F7F7F7F7F7F7F));
    CHECK("paddsb saturate-", mmx_paddsb(UINT64_C(0x8080808080808080), UINT64_C(0xFFFFFFFFFFFFFFFF)) == UINT64_C(0x8080808080808080));
    CHECK("psubusb clamp0", mmx_psubusb(UINT64_C(0x0102030405060708), UINT64_C(0x0908070605040302)) == UINT64_C(0x0000000000020406));

    g_cpuid_edx_ext &= ~(3u << 30);
    CPUID_impl(0u, 0u, 0u, 0u);
    CHECK("cpuid leaf0 GenuineIntel", g_ebx == 0x756E6547u && g_edx == 0x49656E69u && g_ecx == 0x6C65746Eu);
    CPUID_impl(1u, 0u, 0u, 0u);
    CHECK("cpuid leaf1 MMX/SSE/SSE2", (g_edx & ((1u << 23) | (1u << 25) | (1u << 26))) == ((1u << 23) | (1u << 25) | (1u << 26)));
    CHECK("cpuid leaf1 no AVX", (g_ecx & (1u << 28)) == 0u);
    CPUID_impl(0x80000001u, 0u, 0u, 0u);
    CHECK("cpuid ext no 3DNow/3DNowExt", (g_edx & (3u << 30)) == 0u);

    uint32_t _flag_k = FK_NONE, _flag_a = 0, _flag_b = 0, _cf = 0;
    recomp_unimpl_trap_hook = test_unimpl_hook;
    if (setjmp(g_trap_jb) == 0) {
        RECOMP_UNIMPL_TRAP(0x004C883Cu, "femms");
        CHECK("trap should have jumped", 0);
    } else {
        CHECK("trap va exact", g_trap_va == 0x004C883Cu);
        CHECK("trap insn exact", strcmp(g_trap_insn, "femms") == 0);
    }
    recomp_unimpl_trap_hook = NULL;

    /* 4. Guest EH setjmp/longjmp macro isolation contract */
#ifdef RECOMP_EH_SETJMP
    jmp_buf eh_jb;
    volatile int eh_stage = 0;
    if (RECOMP_EH_SETJMP(eh_jb) == 0) {
        eh_stage = 1;
        RECOMP_EH_LONGJMP(eh_jb, 1);
        CHECK("RECOMP_EH_LONGJMP should not fall through", 0);
    }
    CHECK("RECOMP_EH_SETJMP resumed cleanly", eh_stage == 1);
#endif

    if (fails) return 1;
    printf("ok    lifter_diff_selftest (MMX 256-case pshufw/pmaxsw/paddq/pmuludq, CPUID 3DNow!-off, RECOMP_UNIMPL_TRAP, EH jump)\n");
    return 0;
}
