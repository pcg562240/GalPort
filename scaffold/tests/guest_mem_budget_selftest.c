/*
 * guest_mem_budget_selftest.c — v2.0.3 P1-5 functional verification for guest_mem.c:
 *   1. Tracks reserved_bytes, active_large_bytes, large_cache_bytes, hits, misses,
 *      evictions, and trims accurately.
 *   2. Verifies configurable cache policies: disabled (0 slots / 0 bytes), low-RAM
 *      small budget (2 slots / 2 MiB), and reference desktop budget.
 *   3. Verifies low-memory / background trim (hle_mem_trim_cache) releases VM ranges.
 *   4. Verifies repeated scene-switch churn (150 cycles) keeps reserved memory bounded
 *      and strictly honours zero=1 clean zero-fill on dirty reused best-fit blocks
 *      and in-place hle_heap_realloc(..., zero=1) growth.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "win32hle.h"

const recomp_dispatch_entry_t recomp_dispatch_table[] = {{0, 0}};
const uint32_t recomp_dispatch_count = 0;

static int g_fails = 0;
#define CHECK(label, cond) do { \
    if (!(cond)) { fprintf(stderr, "[FAIL] %s (line %d)\n", (label), __LINE__); g_fails++; } \
} while (0)

static int all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (p[i] != 0u) return 0;
    }
    return 1;
}

int main(void) {
    hle_mem_init();

    /* 1. Low-memory small cache policy (2 slots, 2 MiB total, 2 MiB max block) */
    hle_mem_set_cache_policy(2, 2u * 1024u * 1024u, 2u * 1024u * 1024u);
    hle_mem_stats_t st0, st1;
    hle_mem_get_stats(&st0);

    uint8_t *b1 = (uint8_t *)hle_heap_alloc(768u * 1024u, 0);
    uint8_t *b2 = (uint8_t *)hle_heap_alloc(1024u * 1024u, 0);
    uint8_t *b3 = (uint8_t *)hle_heap_alloc(1024u * 1024u, 0);
    CHECK("initial large allocations succeed", b1 && b2 && b3);
    memset(b1, 0xA5, 768u * 1024u);
    memset(b2, 0x5A, 1024u * 1024u);
    memset(b3, 0xCC, 1024u * 1024u);

    hle_heap_free(b1);
    hle_heap_free(b2);
    hle_heap_free(b3); /* exceeds 2 MiB total budget -> must evict oldest */
    hle_mem_get_stats(&st1);
    CHECK("large_cache_entries <= 2 under low-RAM policy", st1.large_cache_entries <= 2u);
    CHECK("large_cache_bytes <= 2 MiB under low-RAM policy", st1.large_cache_bytes <= 2u * 1024u * 1024u);
    CHECK("active_large_bytes returns to baseline after free", st1.active_large_bytes == st0.active_large_bytes);
    CHECK("budget eviction recorded", st1.cache_evictions > st0.cache_evictions);

    /* 2. Dirty best-fit reuse MUST strictly zero-fill when zero=1 and on realloc growth */
    uint32_t sub_sz = 768u * 1024u; /* rsize=832 KiB -> fits inside cached 1088 KiB block within 1.5x max_fit */
    uint64_t hits_before = st1.cache_hits;
    uint8_t *reused = (uint8_t *)hle_heap_alloc(sub_sz, 1);
    hle_mem_get_stats(&st1);
    CHECK("best-fit reused cached block", reused != NULL && st1.cache_hits == hits_before + 1u);
    CHECK("zero=1 completely wiped dirty 0x5A/0xCC payload", all_zero(reused, sub_sz));

    uint32_t grown_sz = 960u * 1024u;
    uint8_t *grown = (uint8_t *)hle_heap_realloc(reused, grown_sz, 1);
    CHECK("in-place realloc within cached block capacity", grown == reused);
    CHECK("in-place realloc(zero=1) zeroed newly exposed tail bytes",
          all_zero(grown + sub_sz, grown_sz - sub_sz));
    hle_heap_free(grown);

    /* 3. Simulated low-memory / background trim */
    hle_mem_get_stats(&st0);
    CHECK("cache holds bytes prior to trim", st0.large_cache_bytes > 0u);
    uint32_t trimmed = hle_mem_trim_cache(0u);
    hle_mem_get_stats(&st1);
    CHECK("hle_mem_trim_cache(0) releases all cached VM reservations",
          trimmed == st0.large_cache_bytes && st1.large_cache_bytes == 0u &&
          st1.large_cache_entries == 0u && st1.reserved_bytes + trimmed == st0.reserved_bytes);

    /* 4. Scene-switch CG churn (150 cycles): bounded reserved bytes + cache off mode */
    hle_mem_set_cache_policy(4, 8u * 1024u * 1024u, 4u * 1024u * 1024u);
    hle_mem_get_stats(&st0);
    for (int i = 0; i < 150; i++) {
        uint32_t sz = (i % 3 == 0) ? (1280u * 720u * 4u) : ((i % 3 == 1) ? (1024u * 576u * 4u) : (512u * 1024u));
        uint8_t *cg = (uint8_t *)hle_heap_alloc(sz, (i & 1));
        if (!cg) { CHECK("churn alloc non-null", 0); break; }
        cg[0] = (uint8_t)i;
        cg[sz - 1] = (uint8_t)(i ^ 0xFF);
        hle_heap_free(cg);
    }
    hle_mem_get_stats(&st1);
    CHECK("150 CG churn cycles hit cache heavily", st1.cache_hits >= st0.cache_hits + 140u);
    CHECK("reserved bytes bounded by 8 MiB cache ceiling",
          st1.reserved_bytes <= st0.reserved_bytes + 8u * 1024u * 1024u);

    /* Turning cache completely off (0, 0, 0) flushes cache and leaves 0 cached bytes after free */
    hle_mem_set_cache_policy(0, 0, 0);
    hle_mem_get_stats(&st0);
    CHECK("disabling cache immediately flushes cached blocks", st0.large_cache_bytes == 0u);
    uint8_t *uncached = (uint8_t *)hle_heap_alloc(512u * 1024u, 1);
    CHECK("uncached alloc succeeds and is zeroed", uncached && all_zero(uncached, 512u * 1024u));
    hle_heap_free(uncached);
    hle_mem_get_stats(&st1);
    CHECK("disabled cache retains 0 bytes on free",
          st1.large_cache_bytes == 0u && st1.reserved_bytes == st0.reserved_bytes);

    /* 5. Default 64 MiB policy enables 2-slot 64 MiB oversize buffer recycle pool */
    hle_mem_set_cache_policy(64, 64u * 1024u * 1024u, 16u * 1024u * 1024u);
    hle_mem_get_stats(&st0);
    uint32_t first_64m_va = 0u;
    for (int i = 0; i < 32; i++) {
        uint8_t *ov = (uint8_t *)hle_heap_alloc(0x04000000u, 0);
        if (!ov) { CHECK("64 MiB oversize alloc non-null", 0); break; }
        uint32_t va = hle_va(ov);
        if (i == 0) first_64m_va = va;
        else CHECK("64 MiB oversize block reused in place without VMA churn", va == first_64m_va);
        ov[0] = (uint8_t)i;
        ov[0x03FFFFFCu] = (uint8_t)(i ^ 0x5Au);
        hle_heap_free(ov);
    }
    hle_mem_get_stats(&st1);
    CHECK("32x 64 MiB churn recorded 31 oversize cache hits", st1.cache_hits >= st0.cache_hits + 31u);
    uint32_t ov_trimmed = hle_mem_trim_cache(0u);
    hle_mem_get_stats(&st1);
    CHECK("hle_mem_trim_cache(0) releases cached 64 MiB oversize slot",
          ov_trimmed >= 0x04000000u && st1.large_cache_bytes == 0u && st1.large_cache_entries == 0u);

    if (g_fails == 0) {
        printf("guest_mem_budget_selftest: PASS (hits=%llu evictions=%llu trims=%llu)\n",
               (unsigned long long)st1.cache_hits,
               (unsigned long long)st1.cache_evictions,
               (unsigned long long)st1.cache_trims);
        return 0;
    }
    fprintf(stderr, "guest_mem_budget_selftest: %d failure(s)\n", g_fails);
    return 1;
}
