/*
 * guest_mem.c - the memory a guest can see: page reservations (VirtualAlloc,
 * the PE images, thread stacks), the heap (HeapAlloc, Local/Global, COM
 * objects, surfaces) and per-thread scratch. See win32hle.h.
 *
 * Flat (HLE_FLAT: any 32-bit host): a VA is a host address, so pages
 * are mmaps where the guest asks for them and the heap is malloc.
 *
 * Based (a 64-bit host): the guest's 4 GB is one mapping at g_mem_base, and
 * nothing outside it has a VA. Pages are ranges of that mapping, tracked here
 * and left inaccessible until reserved, as on Windows; the heap is size
 * classes carved from reservations. Host pages may be larger than the guest's
 * 4 KB (16 KB on Apple silicon), so reservations go in 64 KB units, the
 * Windows allocation granularity.
 */
#define _GNU_SOURCE   /* MAP_ANONYMOUS */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/mman.h>
#include "win32hle.h"
void hle_alloc_note(uint32_t n, void *p);
int hle_alloc_ring_i2(void);
void hle_alloc_ring_dump(void (*)(const char *));
#define ALLOC_RING_N 32
static struct { uint32_t size; uint32_t va; } g_alloc_ring[ALLOC_RING_N];
static uint32_t g_alloc_ring_i;
void hle_alloc_note(uint32_t size, void *p) {
    uint32_t idx = __atomic_fetch_add(&g_alloc_ring_i, 1u, __ATOMIC_RELAXED) & (ALLOC_RING_N - 1u);
    __atomic_store_n(&g_alloc_ring[idx].size, size, __ATOMIC_RELAXED);
    __atomic_store_n(&g_alloc_ring[idx].va, p ? (uint32_t)(uintptr_t)p : 0u, __ATOMIC_RELAXED);
}
uint32_t hle_alloc_ring_i(void) { return __atomic_load_n(&g_alloc_ring_i, __ATOMIC_RELAXED); }

void hle_alloc_ring_dump(void (*emit)(const char *)) {
    char b[64];
    int n = (int)__atomic_load_n(&g_alloc_ring_i, __ATOMIC_RELAXED);
    for (int k = 16; k > 0; k--) {
        if (n - k < 0) continue;
        uint32_t idx = (uint32_t)(n - k) & (ALLOC_RING_N - 1u);
        uint32_t sz = __atomic_load_n(&g_alloc_ring[idx].size, __ATOMIC_RELAXED);
        snprintf(b, sizeof b, "sz=%u", sz);
        emit(b);
    }
}
int hle_alloc_ring_i2(void) { return (int)__atomic_load_n(&g_alloc_ring_i, __ATOMIC_RELAXED); }



#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef MAP_NORESERVE
#define MAP_NORESERVE 0
#endif

#define HDR   16u            /* [size][magic][class][-] before every heap block */
#define MAGIC 0x48454150u    /* 'HEAP' */
#define GRAN  0x10000u       /* the reservation unit */

/* out of guest memory: a host's log may want to know (flat: the 32-bit space
 * is small; based: the guest's 4 GB) */
void (*hle_on_alloc_fail)(const char *what, uint32_t n);

#ifdef HLE_FLAT
/* ================================================================ flat */

#ifdef __EMSCRIPTEN__
/* WebAssembly: one linear memory, and a guest VA is an address in it. There
 * is no mmap at a fixed address and no protection, so a fixed reservation
 * (the PE image at its base) is simply a range below HLE_FIXED_END, where
 * the toolchain puts nothing (the program is linked with GLOBAL_BASE there;
 * everything of its own, data, stack and heap, is above), tracked here so
 * two cannot overlap; a reservation anywhere is a 64 KB-aligned block from
 * malloc. Both are zeroed. */
#ifndef HLE_FIXED_END
#define HLE_FIXED_END 0x01000000u
#endif
#define WASM_GRAN 0x10000u
#define WASM_MAX_RES 1024
static pthread_mutex_t g_res_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { uint32_t lo, hi; int fixed; } g_res[WASM_MAX_RES];
static int g_nres;

void hle_mem_init(void) {}

uint32_t hle_vm_reserve(uint32_t va, uint32_t size) {
    if (!size) return 0;
    uint32_t r = 0;
    pthread_mutex_lock(&g_res_lock);
    if (g_nres >= WASM_MAX_RES) { pthread_mutex_unlock(&g_res_lock); return 0; }
    if (va) {
        uint64_t lo = va & ~(uint64_t)(WASM_GRAN - 1), hi = ((uint64_t)va + size + WASM_GRAN - 1) & ~(uint64_t)(WASM_GRAN - 1);
        int ok = lo >= WASM_GRAN && hi <= HLE_FIXED_END;
        for (int i = 0; ok && i < g_nres; i++) if (lo < g_res[i].hi && hi > g_res[i].lo) ok = 0;
        if (ok) {
            memset((void *)(uintptr_t)lo, 0, (size_t)(hi - lo));
            g_res[g_nres].lo = (uint32_t)lo, g_res[g_nres].hi = (uint32_t)hi, g_res[g_nres].fixed = 1, g_nres++;
            r = (uint32_t)lo;
        }
    } else {
        size_t n = ((size_t)size + WASM_GRAN - 1) & ~(size_t)(WASM_GRAN - 1);
        void *p = NULL;
        if (posix_memalign(&p, WASM_GRAN, n) == 0 && p) {
            memset(p, 0, n);
            g_res[g_nres].lo = (uint32_t)(uintptr_t)p, g_res[g_nres].hi = (uint32_t)((uintptr_t)p + n), g_res[g_nres].fixed = 0, g_nres++;
            r = (uint32_t)(uintptr_t)p;
        }
    }
    pthread_mutex_unlock(&g_res_lock);
    return r;
}
void hle_vm_release(uint32_t va, uint32_t size) {
    (void)size;
    pthread_mutex_lock(&g_res_lock);
    for (int i = 0; i < g_nres; i++) {
        if (g_res[i].lo != va) continue;
        if (g_res[i].fixed) memset((void *)(uintptr_t)va, 0, g_res[i].hi - g_res[i].lo);
        else free((void *)(uintptr_t)va);
        g_res[i] = g_res[--g_nres];
        break;
    }
    pthread_mutex_unlock(&g_res_lock);
}
void hle_vm_zero(uint32_t va, uint32_t size) { memset((void *)(uintptr_t)va, 0, size); }

#else
void hle_mem_init(void) {}

uint32_t hle_vm_reserve(uint32_t va, uint32_t size) {
    void *p = mmap(va ? (void *)(uintptr_t)(va & ~0xFFFFu) : NULL, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | (va ? MAP_FIXED_NOREPLACE : 0), -1, 0);
    if (p == MAP_FAILED) { if (hle_on_alloc_fail && !va) hle_on_alloc_fail("pages", size); return 0; }
    if (va && (uint32_t)(uintptr_t)p != (va & ~0xFFFFu)) { munmap(p, size); return 0; }
    return (uint32_t)(uintptr_t)p;
}
void hle_vm_release(uint32_t va, uint32_t size) { munmap((void *)(uintptr_t)va, size); }
void hle_vm_zero(uint32_t va, uint32_t size)    { madvise((void *)(uintptr_t)va, size, MADV_DONTNEED); }
#endif /* !__EMSCRIPTEN__ */

void *hle_heap_alloc(uint32_t n, int zero) {
    hle_alloc_note(n, 0);
    uint8_t *p = (uint8_t *)(zero ? calloc(1, (size_t)n + HDR) : malloc((size_t)n + HDR));
    if (!p) { if (hle_on_alloc_fail) hle_on_alloc_fail("heap", n); return NULL; }
    ((uint32_t *)p)[0] = n, ((uint32_t *)p)[1] = MAGIC;
    return p + HDR;
}

#define ALLOC_RING_N 32
/* --- alloc ring for crash-time diagnosis (krkrz port) --- */
#define ALLOC_RING_N 32

void hle_heap_free(void *u) {
    if (!u) return;
    if (!hle_heap_ok(u)) { fprintf(stderr, "[win32hle] free of a block this heap did not hand out: %p\n", u); return; }
    ((uint32_t *)((uint8_t *)u - HDR))[1] = 0;
    free((uint8_t *)u - HDR);
}
void *hle_heap_realloc(void *u, uint32_t n, int zero) {
    if (!u) return hle_heap_alloc(n, zero);
    uint32_t old = hle_heap_size(u);
    uint8_t *p = (uint8_t *)realloc((uint8_t *)u - HDR, (size_t)n + HDR);
    if (!p) { if (hle_on_alloc_fail) hle_on_alloc_fail("heap grow", n); return NULL; }
    ((uint32_t *)p)[0] = n;
    if (zero && n > old) memset(p + HDR + old, 0, n - old);
    return p + HDR;
}
void     hle_mem_set_cache_policy(int s, uint32_t tb, uint32_t bb) { (void)s; (void)tb; (void)bb; }
uint32_t hle_mem_trim_cache(uint32_t target_bytes) { (void)target_bytes; return 0; }
void     hle_mem_get_stats(hle_mem_stats_t *out) { if (out) memset(out, 0, sizeof *out); }
uint32_t hle_vm_range_count(void) { return 0; }

#else
/* =============================================================== based */

#define SPAN      0x100000000ull       /* the guest's whole 32-bit space */
#define ANY_LO    0x10000000u          /* "anywhere" starts above the images */
#define ANY_HI    hle_vm_any_hi        /* under GetSystemInfo's highest application address */
#define SHIM_LO   0x7F000000u          /* host_lite.c's synthetic import VAs: never mapped */
#define SHIM_HI   0x80000000u
#define MAX_RANGES 32768

static pthread_mutex_t g_mem_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { uint64_t lo, hi; } g_rng[MAX_RANGES];   /* reserved, sorted by lo */
static int g_nrng;
static size_t g_host_page;
static uint64_t g_reserved_bytes;
static uint64_t g_active_large_bytes;
static uint64_t g_small_carve_bytes;
static uint64_t g_cache_hits, g_cache_misses, g_cache_evictions, g_cache_trims;

uint32_t hle_va_bad(const void *p) {
    hle_fatal("host pointer %p handed to the guest (not in guest memory at %p)", p, (void *)g_mem_base);
    return 0;
}

static void mem_init_once(void) {
    g_host_page = (size_t)getpagesize();
    /* Nothing is accessible until reserved, page zero included: a guest NULL
     * (or a VA nobody handed out) faults, as it would on Windows. */
#ifdef RECOMP_MEM_BASE
    /* The lift adds RECOMP_MEM_BASE as a constant (recomp_types.h): the block
     * goes there or nowhere. Asked for, not forced, so nothing the host has
     * mapped is replaced (Linux says so with NOREPLACE; macOS honours a free
     * hint). */
    void *want = (void *)(uintptr_t)(RECOMP_MEM_BASE);
    void *p = mmap(want, SPAN, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE
#ifdef __linux__
                   | MAP_FIXED_NOREPLACE
#endif
                   , -1, 0);
    if (p != want) hle_fatal("cannot reserve the guest's 4 GB at %p (RECOMP_MEM_BASE): range in use or outside VA limit (hint: omit -DRECOMP_MEM_BASE for dynamic base, or try 0x2000000000ull on 39-bit ARM64)", want);
#else
    void *p = mmap(NULL, SPAN, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) {
        /* 36-bit iOS fallback: non-LAA 32-bit Windows guests only address < 2 GiB (hle_vm_any_hi = 0x7F000000). */
        p = mmap(NULL, 0x80000000ull, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    }
    if (p == MAP_FAILED) hle_fatal("cannot reserve the guest's VA space");
#endif
    g_mem_base = (ptrdiff_t)p;
}
void hle_mem_init(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, mem_init_once);
}

static uint8_t *host(uint32_t va) { return (uint8_t *)g_mem_base + va; }

/* Fresh zero pages over [va, va+size), host-page aligned, with prot. */
static int remap(uint32_t va, uint64_t size, int prot) {
    void *p = mmap(host(va), (size_t)size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | (prot ? 0 : MAP_NORESERVE), -1, 0);
    return p == (void *)host(va) ? 0 : -1;
}

static int overlaps(uint64_t lo, uint64_t hi) {
    for (int i = 0; i < g_nrng; i++)
        if (lo < g_rng[i].hi && hi > g_rng[i].lo) return 1;
    return 0;
}
static void add_range(uint64_t lo, uint64_t hi) {
    int i = g_nrng;
    while (i > 0 && g_rng[i - 1].lo > lo) { g_rng[i] = g_rng[i - 1]; i--; }
    g_rng[i].lo = lo, g_rng[i].hi = hi;
    g_nrng++;
}

/* Where "anywhere" reservations stop: under 2 GB, as for a Windows program
 * that is not large-address-aware. A host may raise it (up to 0xFFF00000:
 * the 4 GB a large-address-aware program gets on a 64-bit Windows). */
uint32_t hle_vm_any_hi = 0x7F000000u;
/* First fit above ANY_LO, past the shim range. */
static uint32_t find_gap(uint32_t size) {
    uint64_t at = ANY_LO;
    for (int i = 0; i <= g_nrng; i++) {
        uint64_t next = i < g_nrng ? g_rng[i].lo : ANY_HI;
        if (at < SHIM_HI && at + size > SHIM_LO) at = SHIM_HI;
        if (next > at && next - at >= size && at + size <= ANY_HI && !(at < SHIM_HI && at + size > SHIM_LO))
            return (uint32_t)at;
        if (i < g_nrng && g_rng[i].hi > at) at = g_rng[i].hi;
    }
    return 0;
}

static void large_cache_flush_locked(void);

static uint32_t vm_reserve_locked(uint32_t va, uint32_t size) {
    if (!size) return 0;
    uint64_t lo = va & ~(uint64_t)(GRAN - 1);
    uint64_t hi = ((uint64_t)(va ? va : 0) + size + GRAN - 1) & ~(uint64_t)(GRAN - 1);
    if (!va) {
        uint64_t n = ((uint64_t)size + GRAN - 1) & ~(uint64_t)(GRAN - 1);
        if (n >= SPAN) return 0;
        lo = find_gap((uint32_t)n);
        if (!lo) {
            /* Reclaim any cached large/oversize blocks under 32-bit guest VA pressure */
            large_cache_flush_locked();
            lo = find_gap((uint32_t)n);
        }
        if (!lo) return 0;
        hi = lo + n;
    } else if (lo < GRAN || hi > SPAN || overlaps(lo, hi)) {
        return 0;                                         /* page zero stays unmapped */
    }
    if (g_nrng >= MAX_RANGES || remap((uint32_t)lo, hi - lo, PROT_READ | PROT_WRITE)) return 0;
    add_range(lo, hi);
    g_reserved_bytes += (hi - lo);
    return (uint32_t)lo;
}

uint32_t hle_vm_reserve(uint32_t va, uint32_t size) {
    hle_mem_init();
    pthread_mutex_lock(&g_mem_lock);
    uint32_t r = vm_reserve_locked(va, size);
    pthread_mutex_unlock(&g_mem_lock);
    return r;
}

/* Release the reservation that starts at va (size is the caller's note of
 * it; the table knows). Its pages go back to inaccessible and zero. */
static void vm_release_locked(uint32_t va) {
    for (int i = 0; i < g_nrng; i++) {
        if (g_rng[i].lo != va) continue;
        uint64_t span = g_rng[i].hi - g_rng[i].lo;
        if (g_reserved_bytes >= span) g_reserved_bytes -= span;
        else g_reserved_bytes = 0;
        remap((uint32_t)g_rng[i].lo, span, PROT_NONE);
        memmove(&g_rng[i], &g_rng[i + 1], sizeof g_rng[0] * (size_t)(g_nrng - i - 1));
        g_nrng--;
        return;
    }
}
void hle_vm_release(uint32_t va, uint32_t size) {
    (void)size;
    pthread_mutex_lock(&g_mem_lock);
    vm_release_locked(va);
    pthread_mutex_unlock(&g_mem_lock);
}

/* Decommit: the range reads as zero when touched again. Whole host pages are
 * replaced (dropping their memory); the partial ones at either end cleared. */
void hle_vm_zero(uint32_t va, uint32_t size) {
    uint64_t lo = va, hi = (uint64_t)va + size;
    uint64_t plo = (lo + g_host_page - 1) & ~(uint64_t)(g_host_page - 1), phi = hi & ~(uint64_t)(g_host_page - 1);
    if (plo >= phi) { memset(host(va), 0, size); return; }
    memset(host((uint32_t)lo), 0, (size_t)(plo - lo));
    remap((uint32_t)plo, phi - plo, PROT_READ | PROT_WRITE);
    memset(host((uint32_t)phi), 0, (size_t)(hi - phi));
}

/* ---- the heap ----
 * Small blocks (header included, up to 32 KB) in size classes, four to each
 * power of two, carved from 1 MB reservations and kept on a free list per
 * class once freed. Large ones are reservations of their own, returned on
 * free. A free small block's first word links the list (a VA). */
#define SMALL_MAX  0x8000u
#define CARVE      0x100000u
#define NCLASS     64
#define LARGE      0xFFu
#define LARGE_CACHE_SLOTS     64
#define LARGE_CACHE_BLK_MAX   (16u * 1024u * 1024u)
#define LARGE_CACHE_TOTAL_MAX (64u * 1024u * 1024u)
/* Dedicated 2-slot oversize buffer recycle pool for temporary 16-64 MiB archive/save
 * scratch buffers (e.g. BGI/Ethornell 0x04000000 = 64 MiB allocations): eliminates
 * >1,600 x 64 MiB mmap/PROT_NONE VMA split/merge & 8-core ARM64 TLB shootdown storms
 * while trimming physical RSS above OVERSIZE_HOT_KEEP via madvise(MADV_DONTNEED). */
#define OVERSIZE_CACHE_SLOTS  2
#define OVERSIZE_BLK_MAX      (68u * 1024u * 1024u)
#define OVERSIZE_HOT_KEEP     (4u * 1024u * 1024u)

typedef struct { uint32_t va; uint32_t rsize; } large_cache_entry_t;
static large_cache_entry_t g_large_cache[LARGE_CACHE_SLOTS];
static int g_large_cache_n;
static uint32_t g_large_cache_bytes;
static large_cache_entry_t g_oversize_cache[OVERSIZE_CACHE_SLOTS];
static int g_oversize_cache_n;
static uint32_t g_oversize_cache_bytes;
static int g_large_policy_inited;
static int g_large_max_slots = LARGE_CACHE_SLOTS;
static uint32_t g_large_max_total = LARGE_CACHE_TOTAL_MAX;
static uint32_t g_large_max_blk = LARGE_CACHE_BLK_MAX;

static uint32_t g_free[NCLASS];
static uint32_t g_carve, g_carve_end;

static void oversize_cache_flush_locked(void) {
    for (int i = 0; i < g_oversize_cache_n; i++) {
        vm_release_locked(g_oversize_cache[i].va);
        g_cache_evictions++;
    }
    g_oversize_cache_n = 0;
    g_oversize_cache_bytes = 0;
}

static void large_policy_init_locked(void) {
    if (g_large_policy_inited) return;
    g_large_policy_inited = 1;
    const char *env_mb = getenv("HLE_LARGE_CACHE_MB");
    if (env_mb && *env_mb) {
        long mb = atol(env_mb);
        if (mb <= 0) {
            g_large_max_slots = 0;
            g_large_max_total = 0;
            g_large_max_blk = 0;
        } else {
            uint64_t bytes = (uint64_t)mb * 1024ull * 1024ull;
            g_large_max_total = bytes > 0x7FFFFFFFull ? 0x7FFFFFFFu : (uint32_t)bytes;
            if (g_large_max_blk > g_large_max_total) g_large_max_blk = g_large_max_total;
        }
    }
    const char *env_slots = getenv("HLE_LARGE_CACHE_SLOTS");
    if (env_slots && *env_slots) {
        int s = atoi(env_slots);
        if (s <= 0) { g_large_max_slots = 0; g_large_max_total = 0; }
        else if (s <= LARGE_CACHE_SLOTS) g_large_max_slots = s;
    }
}

static uint32_t large_cache_trim_locked(uint32_t target_bytes) {
    uint32_t before = g_large_cache_bytes + g_oversize_cache_bytes;
    if (g_oversize_cache_n > 0 && (target_bytes == 0u || g_large_cache_bytes + g_oversize_cache_bytes > target_bytes)) {
        oversize_cache_flush_locked();
    }
    while (g_large_cache_n > 0 && g_large_cache_bytes > target_bytes) {
        vm_release_locked(g_large_cache[0].va);
        g_large_cache_bytes -= g_large_cache[0].rsize;
        memmove(&g_large_cache[0], &g_large_cache[1],
                sizeof g_large_cache[0] * (size_t)(g_large_cache_n - 1));
        g_large_cache_n--;
        g_cache_evictions++;
    }
    uint32_t after = g_large_cache_bytes + g_oversize_cache_bytes;
    return before >= after ? (before - after) : 0u;
}

static void large_cache_flush_locked(void) {
    (void)large_cache_trim_locked(0u);
}

void hle_mem_set_cache_policy(int max_slots, uint32_t max_total_bytes, uint32_t max_block_bytes) {
    hle_mem_init();
    pthread_mutex_lock(&g_mem_lock);
    g_large_policy_inited = 1;
    if (max_slots <= 0 || max_total_bytes == 0 || max_block_bytes == 0) {
        g_large_max_slots = 0;
        g_large_max_total = 0;
        g_large_max_blk = 0;
    } else {
        g_large_max_slots = max_slots > LARGE_CACHE_SLOTS ? LARGE_CACHE_SLOTS : max_slots;
        g_large_max_total = max_total_bytes;
        g_large_max_blk = max_block_bytes > max_total_bytes ? max_total_bytes : max_block_bytes;
    }
    if (g_large_max_total < LARGE_CACHE_TOTAL_MAX || g_large_max_slots <= 0) {
        oversize_cache_flush_locked();
    }
    while (g_large_cache_n > 0 &&
           (g_large_cache_n > g_large_max_slots || g_large_cache_bytes > g_large_max_total)) {
        vm_release_locked(g_large_cache[0].va);
        g_large_cache_bytes -= g_large_cache[0].rsize;
        memmove(&g_large_cache[0], &g_large_cache[1],
                sizeof g_large_cache[0] * (size_t)(g_large_cache_n - 1));
        g_large_cache_n--;
        g_cache_evictions++;
    }
    pthread_mutex_unlock(&g_mem_lock);
}

uint32_t hle_mem_trim_cache(uint32_t target_bytes) {
    hle_mem_init();
    pthread_mutex_lock(&g_mem_lock);
    large_policy_init_locked();
    uint32_t freed = large_cache_trim_locked(target_bytes);
    if (freed > 0u) g_cache_trims++;
    pthread_mutex_unlock(&g_mem_lock);
    return freed;
}

void hle_mem_get_stats(hle_mem_stats_t *out) {
    if (!out) return;
    hle_mem_init();
    pthread_mutex_lock(&g_mem_lock);
    large_policy_init_locked();
    out->reserved_bytes = g_reserved_bytes;
    out->active_large_bytes = g_active_large_bytes;
    out->small_carve_bytes = g_small_carve_bytes;
    out->large_cache_bytes = g_large_cache_bytes + g_oversize_cache_bytes;
    out->large_cache_entries = (uint32_t)(g_large_cache_n + g_oversize_cache_n);
    out->max_cache_slots = (uint32_t)g_large_max_slots;
    out->max_cache_total_bytes = g_large_max_total;
    out->max_cache_block_bytes = g_large_max_blk;
    out->cache_hits = g_cache_hits;
    out->cache_misses = g_cache_misses;
    out->cache_evictions = g_cache_evictions;
    out->cache_trims = g_cache_trims;
    pthread_mutex_unlock(&g_mem_lock);
}

uint32_t hle_vm_range_count(void) {
    hle_mem_init();
    pthread_mutex_lock(&g_mem_lock);
    uint32_t n = (uint32_t)g_nrng;
    pthread_mutex_unlock(&g_mem_lock);
    return n;
}

static uint32_t large_alloc_locked(uint32_t total, uint32_t *out_rsize, int *out_is_fresh) {
    large_policy_init_locked();
    uint64_t r64 = ((uint64_t)total + GRAN - 1u) & ~(uint64_t)(GRAN - 1u);
    if (r64 >= SPAN) return 0;
    uint32_t rsize = (uint32_t)r64;
    if (rsize > LARGE_CACHE_BLK_MAX && rsize <= OVERSIZE_BLK_MAX &&
        g_large_max_slots > 0 && g_large_max_total >= LARGE_CACHE_TOTAL_MAX) {
        for (int i = g_oversize_cache_n - 1; i >= 0; i--) {
            if (g_oversize_cache[i].rsize == rsize) {
                uint32_t va = g_oversize_cache[i].va;
                g_oversize_cache_bytes -= rsize;
                memmove(&g_oversize_cache[i], &g_oversize_cache[i + 1],
                        sizeof g_oversize_cache[0] * (size_t)(g_oversize_cache_n - i - 1));
                g_oversize_cache_n--;
                g_cache_hits++;
                g_active_large_bytes += rsize;
                *out_rsize = rsize;
                *out_is_fresh = 0;
                return va;
            }
        }
    }
    /* Search MRU-first: exact match wins immediately; otherwise accept best-fit up to 2x (or +256 KiB) */
    int best = -1;
    uint32_t best_sz = 0xFFFFFFFFu;
    uint32_t max_fit = (rsize <= (256u * 1024u)) ? (rsize + 256u * 1024u) : (rsize + (rsize >> 1));
    if (max_fit < rsize) max_fit = 0xFFFFFFFFu;
    for (int i = g_large_cache_n - 1; i >= 0; i--) {
        uint32_t esz = g_large_cache[i].rsize;
        if (esz == rsize) { best = i; best_sz = esz; break; }
        if (esz > rsize && esz <= max_fit && esz < best_sz) {
            best = i;
            best_sz = esz;
        }
    }
    if (best >= 0) {
        uint32_t va = g_large_cache[best].va;
        g_large_cache_bytes -= best_sz;
        memmove(&g_large_cache[best], &g_large_cache[best + 1],
                sizeof g_large_cache[0] * (size_t)(g_large_cache_n - best - 1));
        g_large_cache_n--;
        g_cache_hits++;
        g_active_large_bytes += best_sz;
        *out_rsize = best_sz;
        *out_is_fresh = 0;
        return va;
    }
    g_cache_misses++;
    uint32_t va = vm_reserve_locked(0, rsize);
    if (!va && g_large_cache_n > 0) {
        large_cache_flush_locked();
        va = vm_reserve_locked(0, rsize);
    }
    if (va) g_active_large_bytes += rsize;
    *out_rsize = rsize;
    *out_is_fresh = 1;
    return va;
}

static void large_free_locked(uint32_t va, uint32_t rsize) {
    large_policy_init_locked();
    if (g_active_large_bytes >= rsize) g_active_large_bytes -= rsize;
    else g_active_large_bytes = 0;
    if (rsize > LARGE_CACHE_BLK_MAX && rsize <= OVERSIZE_BLK_MAX &&
        g_large_max_slots > 0 && g_large_max_total >= LARGE_CACHE_TOTAL_MAX) {
#ifdef MADV_DONTNEED
        if (rsize > OVERSIZE_HOT_KEEP) {
            /* Release physical RSS pages above the hot 4 MiB prefix without VMA unmap/split */
            (void)madvise(host(va + OVERSIZE_HOT_KEEP), (size_t)(rsize - OVERSIZE_HOT_KEEP), MADV_DONTNEED);
        }
#endif
        if (g_oversize_cache_n >= OVERSIZE_CACHE_SLOTS) {
            vm_release_locked(g_oversize_cache[0].va);
            g_oversize_cache_bytes -= g_oversize_cache[0].rsize;
            memmove(&g_oversize_cache[0], &g_oversize_cache[1],
                    sizeof g_oversize_cache[0] * (size_t)(OVERSIZE_CACHE_SLOTS - 1));
            g_oversize_cache_n = OVERSIZE_CACHE_SLOTS - 1;
            g_cache_evictions++;
        }
        g_oversize_cache[g_oversize_cache_n].va = va;
        g_oversize_cache[g_oversize_cache_n].rsize = rsize;
        g_oversize_cache_n++;
        g_oversize_cache_bytes += rsize;
        return;
    }
    if (rsize > 0u && g_large_max_slots > 0 && rsize <= g_large_max_blk && rsize <= g_large_max_total) {
        /* Evict oldest (LRU at index 0) entries until this hot block fits in the cache */
        while (g_large_cache_n > 0 &&
               (g_large_cache_n >= g_large_max_slots ||
                g_large_cache_bytes + rsize > g_large_max_total)) {
            vm_release_locked(g_large_cache[0].va);
            g_large_cache_bytes -= g_large_cache[0].rsize;
            memmove(&g_large_cache[0], &g_large_cache[1],
                    sizeof g_large_cache[0] * (size_t)(g_large_cache_n - 1));
            g_large_cache_n--;
            g_cache_evictions++;
        }
        if (g_large_cache_n < g_large_max_slots &&
            g_large_cache_bytes + rsize <= g_large_max_total) {
            g_large_cache[g_large_cache_n].va = va;
            g_large_cache[g_large_cache_n].rsize = rsize;
            g_large_cache_n++;
            g_large_cache_bytes += rsize;
            return;
        }
    }
    vm_release_locked(va);
}

static uint32_t class_size(int c) {       /* c 0..: 32, 48, 64, 80, 96, 112, 128, 160, 192, ... */
    if (c < 7) return 32u + 16u * (uint32_t)c;
    int k = c - 7;                         /* 128 * 2^(k/4) * (1 + (k%4+1)/4) */
    uint32_t p = 128u << (k / 4);
    return p + p / 4u * (uint32_t)(k % 4 + 1);
}
static int class_of(uint32_t total) {
    if (total <= 32u) return 0;
    if (total <= 128u) return (int)((total - 17u) >> 4);
    if (total > SMALL_MAX) return -1;
    uint32_t t = total - 1u;
    int b = 31 - __builtin_clz(t);
    int c = 7 + (b - 7) * 4 + (int)((t >> (b - 2)) & 3u);
    return c < NCLASS ? c : -1;
}

static uint32_t small_alloc(int c) {
    uint32_t va = g_free[c];
    if (va) { g_free[c] = *(uint32_t *)host(va + HDR); return va; }
    uint32_t sz = class_size(c);
    if (g_carve + sz > g_carve_end || !g_carve) {
        uint32_t r = vm_reserve_locked(0, CARVE);
        if (!r) return 0;
        g_small_carve_bytes += CARVE;
        g_carve = r, g_carve_end = r + CARVE;
    }
    va = g_carve;
    g_carve += sz;
    return va;
}

/* Guarantee >= 64 readable mapped bytes after (u + n) on every small and large
 * guest heap allocation so SIMD/bitstream/Huffman tail lookaheads never step
 * onto an adjacent evicted PROT_NONE page, while preserving h[0] == n for HeapSize(). */
#define TAIL_GUARD 64u

void *hle_heap_alloc(uint32_t n, int zero) {
    hle_alloc_note(n, 0);
    hle_mem_init();
    if (n > 0xFFFFFFFFu - GRAN - HDR - TAIL_GUARD) return NULL;
    uint32_t total = n + HDR + TAIL_GUARD, va, rsize = 0;
    int is_fresh = 0;
    int c = total <= SMALL_MAX ? class_of(total) : -1;
    pthread_mutex_lock(&g_mem_lock);
    va = c >= 0 ? small_alloc(c) : large_alloc_locked(total, &rsize, &is_fresh);
    pthread_mutex_unlock(&g_mem_lock);
    if (!va) { if (hle_on_alloc_fail) hle_on_alloc_fail("heap", n); return NULL; }
    uint32_t *h = (uint32_t *)host(va);
    h[0] = n, h[1] = MAGIC, h[2] = c >= 0 ? (uint32_t)c : LARGE, h[3] = rsize;
    if (zero && !is_fresh) memset(h + 4, 0, n);
    return h + 4;
}

static uint32_t capacity(const uint32_t *h) {
    if (h[2] == LARGE) {
        uint32_t rsize = h[3] >= GRAN ? h[3] : ((h[0] + HDR + TAIL_GUARD + GRAN - 1u) & ~(GRAN - 1u));
        return rsize - HDR - TAIL_GUARD;
    }
    return class_size((int)h[2]) - HDR - TAIL_GUARD;
}

void hle_heap_free(void *u) {
    if (!u) return;
    if (!hle_heap_ok(u)) { fprintf(stderr, "[win32hle] free of a block this heap did not hand out: %p\n", u); return; }
    uint32_t *h = (uint32_t *)u - 4;
    uint32_t va = hle_va(h);
    uint32_t orig_n = h[0];
    uint32_t cls = h[2];
    uint32_t rsize = h[3];
    h[1] = 0;
    pthread_mutex_lock(&g_mem_lock);
    if (cls == LARGE) {
        if (rsize < GRAN) {
            uint64_t r64 = ((uint64_t)orig_n + HDR + TAIL_GUARD + GRAN - 1u) & ~(uint64_t)(GRAN - 1u);
            rsize = (r64 < SPAN) ? (uint32_t)r64 : 0u;
        }
        large_free_locked(va, rsize);
    } else { *(uint32_t *)u = g_free[cls]; g_free[cls] = va; }
    pthread_mutex_unlock(&g_mem_lock);
}

void *hle_heap_realloc(void *u, uint32_t n, int zero) {
    if (!u) return hle_heap_alloc(n, zero);
    if (!hle_heap_ok(u)) return NULL;
    uint32_t *h = (uint32_t *)u - 4, old = h[0];
    if (n <= capacity(h)) {                /* in place (a large block's capacity shrinks with it: harmless) */
        if (zero && n > old) memset((uint8_t *)u + old, 0, n - old);
        h[0] = n;
        return u;
    }
    void *p = hle_heap_alloc(n, zero);
    if (!p) return NULL;
    memcpy(p, u, old < n ? old : n);
    hle_heap_free(u);
    return p;
}
#endif

/* ================================================================ both */

int hle_heap_ok(const void *u) {
    return u && ((const uint32_t *)((const uint8_t *)u - HDR))[1] == MAGIC;
}
uint32_t hle_heap_size(const void *u) {
    return hle_heap_ok(u) ? ((const uint32_t *)((const uint8_t *)u - HDR))[0] : 0;
}
void hle_heap_resize(void *u, uint32_t n) {
    if (hle_heap_ok(u) && n <= hle_heap_size(u)) ((uint32_t *)((uint8_t *)u - HDR))[0] = n;
}

void *hle_alloc(uint32_t n) { return hle_heap_alloc(n, 1); }
void  hle_free(void *p)     { hle_heap_free(p); }

uint32_t hle_guest_strdup(const char *s) {
    if (!s) return 0;
    size_t n = strlen(s) + 1;
    char *p = (char *)hle_heap_alloc((uint32_t)n, 0);
    if (!p) return 0;
    memcpy(p, s, n);
    return hle_va(p);
}

/* ---- scratch ----
 * 256 KB a thread, reserved on its first use and kept. */
#define SCRATCH 0x40000u
static __thread uint32_t g_scr_lo, g_scr_top;
static pthread_key_t g_scratch_key;
static pthread_once_t g_scratch_once=PTHREAD_ONCE_INIT;
/* Never touch __thread g_scr_lo here: dynamic TLS may already be freed when
 * pthread_key_t destructors run during _pthread_exit. */
static void scratch_destructor(void *p) {
    uint32_t lo = (uint32_t)(uintptr_t)p;
    if (lo) hle_free(hle_ptr(lo));
}
static void scratch_key_init(void) {
    if (pthread_key_create(&g_scratch_key,scratch_destructor)) hle_fatal("no TLS key for guest scratch");
}
void hle_scratch_thread_release(void) {
    if (!g_scr_lo) return;
    pthread_setspecific(g_scratch_key,NULL);
    hle_free(hle_ptr(g_scr_lo));
    g_scr_lo=g_scr_top=0;
}

uint32_t hle_scratch_mark(void) { return g_scr_top; }
uint32_t hle_scratch(uint32_t n) {
    if (!g_scr_lo) {
        void *p = hle_heap_alloc(SCRATCH, 1);
        if (!p) hle_fatal("no guest memory for scratch");
        g_scr_lo = g_scr_top = hle_va(p);
        pthread_once(&g_scratch_once,scratch_key_init);
        if (pthread_setspecific(g_scratch_key,(void *)(uintptr_t)g_scr_lo)) hle_fatal("cannot register guest scratch destructor");
    }
    uint32_t va = (g_scr_top + 15u) & ~15u;
    if (va + n > g_scr_lo + SCRATCH) hle_fatal("guest scratch exhausted (%u bytes)", n);
    g_scr_top = va + n;
    memset(hle_ptr(va), 0, n);
    return va;
}
uint32_t hle_scratch_copy(const void *src, uint32_t n) {
    uint32_t va = hle_scratch(n);
    memcpy(hle_ptr(va), src, n);
    return va;
}
void hle_scratch_release(uint32_t mark) { if (g_scr_lo) g_scr_top = mark ? mark : g_scr_lo; }

/* ---- printf with the guest's arguments ----
 * wsprintfA and a game's own debug printf hand over a format and their
 * arguments on the guest stack. A va_list cannot be made from guest memory
 * off i386, and a %s there is a VA, so each conversion is read from args and
 * formatted on its own. Returns the length written (out is always ended). */
int hle_guest_format(char *out, size_t n, const char *fmt, uint32_t args) {
    size_t k = 0;
    if (!n) return 0;
    out[0] = 0;
    while (fmt && *fmt && k + 1 < n) {
        if (*fmt != '%') { out[k++] = *fmt++; continue; }
        if (fmt[1] == '%') { out[k++] = '%'; fmt += 2; continue; }
        char spec[32];
        size_t s = 0;
        spec[s++] = *fmt++;
        while (*fmt && strchr("-+ #0", *fmt) && s < 20) spec[s++] = *fmt++;
        for (int part = 0; part < 2; part++) {              /* width, then .precision */
            if (part) { if (*fmt != '.') break; spec[s++] = *fmt++; }
            if (*fmt == '*') {                               /* the number, cut at 28 like the digits: ll, the letter and the end must fit */
                s += (size_t)snprintf(spec + s, sizeof spec - s, "%d", (int32_t)MEM32(args)), args += 4, fmt++;
                if (s > 28) s = 28;
            }
            else while (*fmt >= '0' && *fmt <= '9' && s < 28) spec[s++] = *fmt++;
            if (s >= 28) break;
        }
        int wide = 0;                                        /* 64-bit: ll, I64 */
        for (;;) {
            if (*fmt == 'h' || *fmt == 'l' || *fmt == 'L') { if (fmt[0] == 'l' && fmt[1] == 'l') wide = 1, fmt++; fmt++; }
            else if (fmt[0] == 'I' && fmt[1] == '6' && fmt[2] == '4') wide = 1, fmt += 3;
            else if (fmt[0] == 'I' && fmt[1] == '3' && fmt[2] == '2') fmt += 3;
            else break;
        }
        char c = *fmt ? *fmt++ : 0, piece[512];
        int r = 0;
        if (!c) break;
        switch (c) {
        case 'd': case 'i': case 'u': case 'x': case 'X': case 'o': case 'c':
            if (wide) {
                uint64_t v = (uint64_t)MEM32(args) | (uint64_t)MEM32(args + 4) << 32;
                args += 8;
                spec[s++] = 'l', spec[s++] = 'l', spec[s++] = c, spec[s] = 0;
                r = c == 'd' || c == 'i' ? snprintf(piece, sizeof piece, spec, (long long)v) : snprintf(piece, sizeof piece, spec, (unsigned long long)v);
            } else {
                uint32_t v = MEM32(args);
                args += 4;
                spec[s++] = c, spec[s] = 0;
                r = c == 'd' || c == 'i' ? snprintf(piece, sizeof piece, spec, (int)(int32_t)v) : snprintf(piece, sizeof piece, spec, (unsigned)v);
            }
            break;
        case 'e': case 'E': case 'f': case 'F': case 'g': case 'G': {
            uint64_t bits = (uint64_t)MEM32(args) | (uint64_t)MEM32(args + 4) << 32;
            double d;
            memcpy(&d, &bits, 8);
            args += 8;
            spec[s++] = c, spec[s] = 0;
            r = snprintf(piece, sizeof piece, spec, d);
            break;
        }
        case 's': case 'S': {
            const char *str = (const char *)hle_ptr(MEM32(args));
            args += 4;
            spec[s++] = 's', spec[s] = 0;
            r = snprintf(piece, sizeof piece, spec, str ? str : "(null)");
            break;
        }
        case 'p':
            r = snprintf(piece, sizeof piece, "%08X", MEM32(args));
            args += 4;
            break;
        default:                                             /* not a conversion: as written */
            spec[s++] = c, spec[s] = 0;
            r = snprintf(piece, sizeof piece, "%s", spec);
            break;
        }
        if (r < 0) r = 0;
        if ((size_t)r >= sizeof piece) r = (int)sizeof piece - 1;
        for (int i = 0; i < r && k + 1 < n; i++) out[k++] = piece[i];
    }
    out[k] = 0;
    return (int)k;
}

uint32_t hle_guest_str_or_atom(const char *s) {
    if ((uintptr_t)s < 0x10000u) return (uint32_t)(uintptr_t)s;
#ifndef HLE_FLAT
    uintptr_t off = (uintptr_t)s - (uintptr_t)g_mem_base;
    if ((uint64_t)off >> 32) return hle_scratch_copy(s, (uint32_t)strlen(s) + 1);
#endif
    return hle_va(s);
}
