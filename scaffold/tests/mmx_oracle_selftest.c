/*
 * mmx_oracle_selftest.c — Exhaustive 48-helper 64-bit MMX semantic & boundary verification
 * across:
 *   1. Independent x86_64 hardware/Rosetta SIMD Oracle (-arch x86_64 -mssse3 -DGP_X86_HW_ORACLE)
 *   2. ARM64 NEON 1:1 hardware mapping (-arch arm64, default recomp_types.h)
 *   3. Portable C11 scalar fallback (-DRECOMP_FORCE_SCALAR_MMX)
 *
 * Covers random vectors, signed/unsigned saturation, pmaddwd 0x8000*0x8000*2 wrap,
 * pmaddubsw saturation, multiply overflow, 64-bit shift count truncation boundaries
 * (including high-dword non-zero 0x0000000100000001ULL), all 256 pshufw imm8 encodings,
 * and pack/unpack/compare/average/minmax under ASan + UBSan (v2.0.3 / P1-3).
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(GP_X86_HW_ORACLE)
#include <emmintrin.h>
#include <tmmintrin.h>

static inline __m128i x_lo64(uint64_t v) { return _mm_cvtsi64_si128((long long)v); }
static inline uint64_t x_ret64(__m128i v) { return (uint64_t)_mm_cvtsi128_si64(v); }

static inline uint64_t op_paddb(uint64_t a, uint64_t b)   { return x_ret64(_mm_add_epi8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_psubb(uint64_t a, uint64_t b)   { return x_ret64(_mm_sub_epi8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_paddw(uint64_t a, uint64_t b)   { return x_ret64(_mm_add_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_psubw(uint64_t a, uint64_t b)   { return x_ret64(_mm_sub_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_paddd(uint64_t a, uint64_t b)   { return x_ret64(_mm_add_epi32(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_psubd(uint64_t a, uint64_t b)   { return x_ret64(_mm_sub_epi32(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_paddq(uint64_t a, uint64_t b)   { return x_ret64(_mm_add_epi64(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_psubq(uint64_t a, uint64_t b)   { return x_ret64(_mm_sub_epi64(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_paddsb(uint64_t a, uint64_t b)  { return x_ret64(_mm_adds_epi8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_psubsb(uint64_t a, uint64_t b)  { return x_ret64(_mm_subs_epi8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_paddsw(uint64_t a, uint64_t b)  { return x_ret64(_mm_adds_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_psubsw(uint64_t a, uint64_t b)  { return x_ret64(_mm_subs_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_paddusb(uint64_t a, uint64_t b) { return x_ret64(_mm_adds_epu8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_psubusb(uint64_t a, uint64_t b) { return x_ret64(_mm_subs_epu8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_paddusw(uint64_t a, uint64_t b) { return x_ret64(_mm_adds_epu16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_psubusw(uint64_t a, uint64_t b) { return x_ret64(_mm_subs_epu16(x_lo64(a), x_lo64(b))); }

static inline uint64_t op_pmullw(uint64_t a, uint64_t b)  { return x_ret64(_mm_mullo_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pmulhw(uint64_t a, uint64_t b)  { return x_ret64(_mm_mulhi_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pmulhuw(uint64_t a, uint64_t b) { return x_ret64(_mm_mulhi_epu16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pmuludq(uint64_t a, uint64_t b) { return x_ret64(_mm_mul_epu32(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pmaddwd(uint64_t a, uint64_t b) { return x_ret64(_mm_madd_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pmaddubsw(uint64_t a, uint64_t b) { return x_ret64(_mm_maddubs_epi16(x_lo64(a), x_lo64(b))); }

static inline uint64_t op_punpcklbw(uint64_t a, uint64_t b) { return x_ret64(_mm_unpacklo_epi8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_punpckhbw(uint64_t a, uint64_t b) { return x_ret64(_mm_unpacklo_epi8(_mm_srli_si128(x_lo64(a), 4), _mm_srli_si128(x_lo64(b), 4))); }
static inline uint64_t op_punpcklwd(uint64_t a, uint64_t b) { return x_ret64(_mm_unpacklo_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_punpckhwd(uint64_t a, uint64_t b) { return x_ret64(_mm_unpacklo_epi16(_mm_srli_si128(x_lo64(a), 4), _mm_srli_si128(x_lo64(b), 4))); }
static inline uint64_t op_punpckldq(uint64_t a, uint64_t b) { return x_ret64(_mm_unpacklo_epi32(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_punpckhdq(uint64_t a, uint64_t b) { return x_ret64(_mm_unpacklo_epi32(_mm_srli_si128(x_lo64(a), 4), _mm_srli_si128(x_lo64(b), 4))); }

static inline uint64_t op_packsswb(uint64_t a, uint64_t b) { return x_ret64(_mm_packs_epi16(_mm_unpacklo_epi64(x_lo64(a), x_lo64(b)), _mm_setzero_si128())); }
static inline uint64_t op_packuswb(uint64_t a, uint64_t b) { return x_ret64(_mm_packus_epi16(_mm_unpacklo_epi64(x_lo64(a), x_lo64(b)), _mm_setzero_si128())); }
static inline uint64_t op_packssdw(uint64_t a, uint64_t b) { return x_ret64(_mm_packs_epi32(_mm_unpacklo_epi64(x_lo64(a), x_lo64(b)), _mm_setzero_si128())); }

static inline uint64_t op_pcmpeqb(uint64_t a, uint64_t b) { return x_ret64(_mm_cmpeq_epi8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pcmpgtb(uint64_t a, uint64_t b) { return x_ret64(_mm_cmpgt_epi8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pcmpeqw(uint64_t a, uint64_t b) { return x_ret64(_mm_cmpeq_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pcmpgtw(uint64_t a, uint64_t b) { return x_ret64(_mm_cmpgt_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pcmpeqd(uint64_t a, uint64_t b) { return x_ret64(_mm_cmpeq_epi32(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pcmpgtd(uint64_t a, uint64_t b) { return x_ret64(_mm_cmpgt_epi32(x_lo64(a), x_lo64(b))); }

static inline uint64_t op_pmaxub(uint64_t a, uint64_t b)  { return x_ret64(_mm_max_epu8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pminub(uint64_t a, uint64_t b)  { return x_ret64(_mm_min_epu8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pmaxsw(uint64_t a, uint64_t b)  { return x_ret64(_mm_max_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pminsw(uint64_t a, uint64_t b)  { return x_ret64(_mm_min_epi16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pavgb(uint64_t a, uint64_t b)   { return x_ret64(_mm_avg_epu8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pavgw(uint64_t a, uint64_t b)   { return x_ret64(_mm_avg_epu16(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pand(uint64_t a, uint64_t b)    { return x_ret64(_mm_and_si128(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pandn(uint64_t a, uint64_t b)   { return x_ret64(_mm_andnot_si128(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_por(uint64_t a, uint64_t b)     { return x_ret64(_mm_or_si128(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pxor(uint64_t a, uint64_t b)    { return x_ret64(_mm_xor_si128(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_psadbw(uint64_t a, uint64_t b)  { return x_ret64(_mm_sad_epu8(x_lo64(a), x_lo64(b))); }
static inline uint64_t op_pmovmskb(uint64_t a)            { return (uint64_t)((uint32_t)_mm_movemask_epi8(x_lo64(a)) & 0xFFu); }

static inline uint64_t op_psllw(uint64_t a, uint64_t c)   { return x_ret64(_mm_sll_epi16(x_lo64(a), x_lo64(c))); }
static inline uint64_t op_psrlw(uint64_t a, uint64_t c)   { return x_ret64(_mm_srl_epi16(x_lo64(a), x_lo64(c))); }
static inline uint64_t op_psraw(uint64_t a, uint64_t c)   { return x_ret64(_mm_sra_epi16(x_lo64(a), x_lo64(c))); }
static inline uint64_t op_pslld(uint64_t a, uint64_t c)   { return x_ret64(_mm_sll_epi32(x_lo64(a), x_lo64(c))); }
static inline uint64_t op_psrld(uint64_t a, uint64_t c)   { return x_ret64(_mm_srl_epi32(x_lo64(a), x_lo64(c))); }
static inline uint64_t op_psrad(uint64_t a, uint64_t c)   { return x_ret64(_mm_sra_epi32(x_lo64(a), x_lo64(c))); }
static inline uint64_t op_psllq(uint64_t a, uint64_t c)   { return x_ret64(_mm_sll_epi64(x_lo64(a), x_lo64(c))); }
static inline uint64_t op_psrlq(uint64_t a, uint64_t c)   { return x_ret64(_mm_srl_epi64(x_lo64(a), x_lo64(c))); }

static uint64_t op_pshufw_dispatch(uint64_t a, uint8_t imm) {
    __m128i v = x_lo64(a);
    /* Expand all 256 immediate constants onto hardware pshuflw via switch table */
#define CASE4(b) \
    case (b)+0: return x_ret64(_mm_shufflelo_epi16(v, (b)+0)); \
    case (b)+1: return x_ret64(_mm_shufflelo_epi16(v, (b)+1)); \
    case (b)+2: return x_ret64(_mm_shufflelo_epi16(v, (b)+2)); \
    case (b)+3: return x_ret64(_mm_shufflelo_epi16(v, (b)+3))
#define CASE16(b) CASE4((b)+0); CASE4((b)+4); CASE4((b)+8); CASE4((b)+12)
#define CASE64(b) CASE16((b)+0); CASE16((b)+16); CASE16((b)+32); CASE16((b)+48)
    switch (imm) {
        CASE64(0); CASE64(64); CASE64(128); CASE64(192);
        default: return 0;
    }
#undef CASE64
#undef CASE16
#undef CASE4
}
#define BUILD_TAG "x86_64_hw_simd_oracle"

#else /* recomp_types.h under test (ARM64 NEON or -DRECOMP_FORCE_SCALAR_MMX) */

#define RECOMP_UNALIGNED_SAFE 1
#include "recomp_types.h"

uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp;
double g_st[8];
int g_fp_top;
uint16_t g_fpu_cw = 0x037F;
uint16_t g_seg_cs, g_seg_ds, g_seg_es, g_seg_fs, g_seg_gs, g_seg_ss;
uint64_t g_mm[8];
xmm_t g_xmm[8];
uint32_t g_mxcsr = 0x1F80;
uint32_t g_fs_base, g_gs_base;
ptrdiff_t g_mem_base = 0;
uint32_t g_cur_func = 0;
uint32_t g_flag_k, g_flag_a, g_flag_b, g_flag_cf, g_flag_df = 1;
recomp_ring_ent g_ring[RECOMP_RING_N];
uint32_t g_ring_i;
uint32_t g_icall_trace[ICALL_TRACE_SIZE], g_icall_from[ICALL_TRACE_SIZE];
uint32_t g_icall_trace_idx, g_icall_count;
const recomp_dispatch_entry_t recomp_dispatch_table[] = {{0, NULL}};
const uint32_t recomp_dispatch_count = 0;
recomp_func_t recomp_lookup(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup_manual(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup_import(uint32_t va) { (void)va; return NULL; }

#define op_paddb      mmx_paddb
#define op_psubb      mmx_psubb
#define op_paddw      mmx_paddw
#define op_psubw      mmx_psubw
#define op_paddd      mmx_paddd
#define op_psubd      mmx_psubd
#define op_paddq      mmx_paddq
#define op_psubq      mmx_psubq
#define op_paddsb     mmx_paddsb
#define op_psubsb     mmx_psubsb
#define op_paddsw     mmx_paddsw
#define op_psubsw     mmx_psubsw
#define op_paddusb    mmx_paddusb
#define op_psubusb    mmx_psubusb
#define op_paddusw    mmx_paddusw
#define op_psubusw    mmx_psubusw
#define op_pmullw     mmx_pmullw
#define op_pmulhw     mmx_pmulhw
#define op_pmulhuw    mmx_pmulhuw
#define op_pmuludq    mmx_pmuludq
#define op_pmaddwd    mmx_pmaddwd
#define op_pmaddubsw  mmx_pmaddubsw
#define op_punpcklbw  mmx_punpcklbw
#define op_punpckhbw  mmx_punpckhbw
#define op_punpcklwd  mmx_punpcklwd
#define op_punpckhwd  mmx_punpckhwd
#define op_punpckldq  mmx_punpckldq
#define op_punpckhdq  mmx_punpckhdq
#define op_packsswb   mmx_packsswb
#define op_packuswb   mmx_packuswb
#define op_packssdw   mmx_packssdw
#define op_pcmpeqb    mmx_pcmpeqb
#define op_pcmpgtb    mmx_pcmpgtb
#define op_pcmpeqw    mmx_pcmpeqw
#define op_pcmpgtw    mmx_pcmpgtw
#define op_pcmpeqd    mmx_pcmpeqd
#define op_pcmpgtd    mmx_pcmpgtd
#define op_pmaxub     mmx_pmaxub
#define op_pminub     mmx_pminub
#define op_pmaxsw     mmx_pmaxsw
#define op_pminsw     mmx_pminsw
#define op_pavgb      mmx_pavgb
#define op_pavgw      mmx_pavgw
#define op_psllw      mmx_psllw
#define op_psrlw      mmx_psrlw
#define op_psraw      mmx_psraw
#define op_pslld      mmx_pslld
#define op_psrld      mmx_psrld
#define op_psrad      mmx_psrad
#define op_psllq      mmx_psllq
#define op_psrlq      mmx_psrlq
#define op_pshufw_dispatch mmx_pshufw

static inline uint64_t op_pand(uint64_t a, uint64_t b)  { return a & b; }
static inline uint64_t op_pandn(uint64_t a, uint64_t b) { return (~a) & b; }
static inline uint64_t op_por(uint64_t a, uint64_t b)   { return a | b; }
static inline uint64_t op_pxor(uint64_t a, uint64_t b)  { return a ^ b; }
#define op_psadbw     mmx_psadbw
static inline uint64_t op_pmovmskb(uint64_t a)          { return (uint64_t)mmx_pmovmskb(a); }

#if (defined(__aarch64__) || defined(_M_ARM64)) && !defined(RECOMP_FORCE_SCALAR_MMX)
#define BUILD_TAG "arm64_neon_mmx"
#else
#define BUILD_TAG "portable_scalar_mmx"
#endif

#endif /* GP_X86_HW_ORACLE */

static uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

typedef struct {
    FILE *fp;
    int verify_mode;
    uint64_t count;
    uint64_t fnv_hash;
    int fails;
} vec_stream_t;

static void record_u64(vec_stream_t *s, const char *op_name, uint64_t a, uint64_t b, uint64_t got) {
    s->count++;
    s->fnv_hash ^= got;
    s->fnv_hash *= 1099511628211ULL;
    if (!s->fp) return;
    if (!s->verify_mode) {
        if (fwrite(&got, sizeof got, 1, s->fp) != 1) {
            fprintf(stderr, "FAIL: fwrite failed on %s\n", op_name);
            s->fails++;
        }
    } else {
        uint64_t want = 0;
        if (fread(&want, sizeof want, 1, s->fp) != 1) {
            fprintf(stderr, "FAIL: short vector file at #%llu (%s)\n", (unsigned long long)s->count, op_name);
            s->fails++;
            return;
        }
        if (got != want) {
            if (s->fails < 12) {
                fprintf(stderr,
                        "MISMATCH [%s] #%llu: op=%s a=0x%016llX b=0x%016llX got=0x%016llX != oracle=0x%016llX\n",
                        BUILD_TAG, (unsigned long long)s->count, op_name,
                        (unsigned long long)a, (unsigned long long)b,
                        (unsigned long long)got, (unsigned long long)want);
            }
            s->fails++;
        }
    }
}

int main(int argc, char **argv) {
    const char *mode = (argc >= 3) ? argv[1] : NULL;
    const char *path = (argc >= 3) ? argv[2] : NULL;

    vec_stream_t st;
    memset(&st, 0, sizeof st);
    st.fnv_hash = 14695981039346656037ULL;

    if (mode && strcmp(mode, "--emit") == 0) {
        st.fp = fopen(path, "wb");
        if (!st.fp) { perror("fopen --emit"); return 2; }
    } else if (mode && strcmp(mode, "--verify") == 0) {
        st.fp = fopen(path, "rb");
        if (!st.fp) { perror("fopen --verify"); return 2; }
        st.verify_mode = 1;
    }

    /* Boundary corpus covering signed/unsigned saturation, 0x8000*0x8000*2 wrap, 0/1/-1/MIN/MAX lanes */
    static const uint64_t corners[] = {
        0x0000000000000000ULL,
        0xFFFFFFFFFFFFFFFFULL,
        0x8080808080808080ULL,
        0x7F7F7F7F7F7F7F7FULL,
        0x0101010101010101ULL,
        0xFEFEFEFEFEFEFEFEULL,
        0x8000800080008000ULL,
        0x7FFF7FFF7FFF7FFFULL,
        0x00017FFF8000FFFFULL,
        0x800000007FFFFFFFULL,
        0x7FFFFFFF80000000ULL,
        0x00FF0100FF008001ULL,
        0x123456789ABCDEF0ULL,
        0xFEDCBA9876543210ULL,
    };
    const size_t n_corners = sizeof(corners) / sizeof(corners[0]);

    uint64_t inputs_a[512];
    uint64_t inputs_b[512];
    size_t n_pairs = 0;
    for (size_t i = 0; i < n_corners; i++) {
        for (size_t j = 0; j < n_corners; j++) {
            inputs_a[n_pairs] = corners[i];
            inputs_b[n_pairs] = corners[j];
            n_pairs++;
        }
    }
    uint64_t seed = 0x2026120956323033ULL;
    while (n_pairs < 512) {
        inputs_a[n_pairs] = splitmix64(&seed);
        inputs_b[n_pairs] = splitmix64(&seed);
        n_pairs++;
    }

    /* 1. Binary packed arithmetic, saturation, multiply, unpack, pack, compare, logical, avg, sad (40 ops) */
    for (size_t i = 0; i < n_pairs; i++) {
        uint64_t a = inputs_a[i], b = inputs_b[i];
        record_u64(&st, "paddb",     a, b, op_paddb(a, b));
        record_u64(&st, "psubb",     a, b, op_psubb(a, b));
        record_u64(&st, "paddw",     a, b, op_paddw(a, b));
        record_u64(&st, "psubw",     a, b, op_psubw(a, b));
        record_u64(&st, "paddd",     a, b, op_paddd(a, b));
        record_u64(&st, "psubd",     a, b, op_psubd(a, b));
        record_u64(&st, "paddq",     a, b, op_paddq(a, b));
        record_u64(&st, "psubq",     a, b, op_psubq(a, b));
        record_u64(&st, "paddsb",    a, b, op_paddsb(a, b));
        record_u64(&st, "psubsb",    a, b, op_psubsb(a, b));
        record_u64(&st, "paddsw",    a, b, op_paddsw(a, b));
        record_u64(&st, "psubsw",    a, b, op_psubsw(a, b));
        record_u64(&st, "paddusb",   a, b, op_paddusb(a, b));
        record_u64(&st, "psubusb",   a, b, op_psubusb(a, b));
        record_u64(&st, "paddusw",   a, b, op_paddusw(a, b));
        record_u64(&st, "psubusw",   a, b, op_psubusw(a, b));
        record_u64(&st, "pmullw",    a, b, op_pmullw(a, b));
        record_u64(&st, "pmulhw",    a, b, op_pmulhw(a, b));
        record_u64(&st, "pmulhuw",   a, b, op_pmulhuw(a, b));
        record_u64(&st, "pmuludq",   a, b, op_pmuludq(a, b));
        record_u64(&st, "pmaddwd",   a, b, op_pmaddwd(a, b));
        record_u64(&st, "pmaddubsw", a, b, op_pmaddubsw(a, b));
        record_u64(&st, "punpcklbw", a, b, op_punpcklbw(a, b));
        record_u64(&st, "punpckhbw", a, b, op_punpckhbw(a, b));
        record_u64(&st, "punpcklwd", a, b, op_punpcklwd(a, b));
        record_u64(&st, "punpckhwd", a, b, op_punpckhwd(a, b));
        record_u64(&st, "punpckldq", a, b, op_punpckldq(a, b));
        record_u64(&st, "punpckhdq", a, b, op_punpckhdq(a, b));
        record_u64(&st, "packsswb",  a, b, op_packsswb(a, b));
        record_u64(&st, "packuswb",  a, b, op_packuswb(a, b));
        record_u64(&st, "packssdw",  a, b, op_packssdw(a, b));
        record_u64(&st, "pcmpeqb",   a, b, op_pcmpeqb(a, b));
        record_u64(&st, "pcmpgtb",   a, b, op_pcmpgtb(a, b));
        record_u64(&st, "pcmpeqw",   a, b, op_pcmpeqw(a, b));
        record_u64(&st, "pcmpgtw",   a, b, op_pcmpgtw(a, b));
        record_u64(&st, "pcmpeqd",   a, b, op_pcmpeqd(a, b));
        record_u64(&st, "pcmpgtd",   a, b, op_pcmpgtd(a, b));
        record_u64(&st, "pmaxub",    a, b, op_pmaxub(a, b));
        record_u64(&st, "pminub",    a, b, op_pminub(a, b));
        record_u64(&st, "pmaxsw",    a, b, op_pmaxsw(a, b));
        record_u64(&st, "pminsw",    a, b, op_pminsw(a, b));
        record_u64(&st, "pavgb",     a, b, op_pavgb(a, b));
        record_u64(&st, "pavgw",     a, b, op_pavgw(a, b));
        record_u64(&st, "pand",      a, b, op_pand(a, b));
        record_u64(&st, "pandn",     a, b, op_pandn(a, b));
        record_u64(&st, "por",       a, b, op_por(a, b));
        record_u64(&st, "pxor",      a, b, op_pxor(a, b));
        record_u64(&st, "psadbw",    a, b, op_psadbw(a, b));
        record_u64(&st, "pmovmskb",  a, 0, op_pmovmskb(a));
    }

    /* 2. Shifts (8 ops) across exact 64-bit boundary counts including 0x0000000100000001ULL */
    static const uint64_t shift_counts[] = {
        0ULL, 1ULL, 7ULL, 8ULL, 14ULL, 15ULL, 16ULL, 17ULL,
        30ULL, 31ULL, 32ULL, 33ULL, 62ULL, 63ULL, 64ULL, 127ULL,
        255ULL, 0x0000000100000000ULL, 0x0000000100000001ULL, 0xFFFFFFFF00000002ULL
    };
    const size_t n_shifts = sizeof(shift_counts) / sizeof(shift_counts[0]);
    for (size_t i = 0; i < 64; i++) {
        uint64_t a = inputs_a[i];
        for (size_t k = 0; k < n_shifts; k++) {
            uint64_t c = shift_counts[k];
            record_u64(&st, "psllw", a, c, op_psllw(a, c));
            record_u64(&st, "psrlw", a, c, op_psrlw(a, c));
            record_u64(&st, "psraw", a, c, op_psraw(a, c));
            record_u64(&st, "pslld", a, c, op_pslld(a, c));
            record_u64(&st, "psrld", a, c, op_psrld(a, c));
            record_u64(&st, "psrad", a, c, op_psrad(a, c));
            record_u64(&st, "psllq", a, c, op_psllq(a, c));
            record_u64(&st, "psrlq", a, c, op_psrlq(a, c));
        }
    }

    /* 3. Exhaustive 256-imm8 pshufw across 32 diverse 64-bit vectors */
    for (size_t i = 0; i < 32; i++) {
        uint64_t a = inputs_a[i];
        for (int imm = 0; imm < 256; imm++) {
            record_u64(&st, "pshufw", a, (uint64_t)imm, op_pshufw_dispatch(a, (uint8_t)imm));
        }
    }

    /* Self-assertion on the infamous pmaddwd (-32768 * -32768 + -32768 * -32768) wrap corner */
    if (op_pmaddwd(0x8000800080008000ULL, 0x8000800080008000ULL) != 0x8000000080000000ULL) {
        fprintf(stderr, "FAIL [%s]: pmaddwd(0x8000..., 0x8000...) did not wrap to 0x8000000080000000\n", BUILD_TAG);
        st.fails++;
    }
    /* Self-assertion on 64-bit shift count high-dword non-zero semantics */
    if (op_psllw(0x123456789ABCDEF0ULL, 0x0000000100000001ULL) != 0ULL ||
        op_psraw(0x80017FFF80000001ULL, 0x0000000100000001ULL) != 0xFFFF0000FFFF0000ULL) {
        fprintf(stderr, "FAIL [%s]: 64-bit shift count high-dword truncation bug detected\n", BUILD_TAG);
        st.fails++;
    }

    if (st.fp) fclose(st.fp);
    if (st.fails > 0) {
        fprintf(stderr, "FAIL [%s]: %d mismatch(es) across %llu MMX vector evaluations\n",
                BUILD_TAG, st.fails, (unsigned long long)st.count);
        return 1;
    }
    printf("ok    mmx_oracle_selftest[%s]: %llu evaluations across 58 MMX/SIMD ops (digest=0x%016llX, fails=0)\n",
           BUILD_TAG, (unsigned long long)st.count, (unsigned long long)st.fnv_hash);
    return 0;
}
