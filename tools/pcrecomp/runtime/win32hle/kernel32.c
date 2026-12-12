/*
 * kernel32.c - win32hle KERNEL32 core on libc / POSIX: process, heap and
 * virtual memory, time, errors, lstr*, synchronisation (critical sections,
 * events, mutexes, waits, Interlocked*), thread-local storage, and the
 * console/serial/process calls a game links but has no use for on a host.
 * See win32hle.h for the shim ABI (A32/APTR/ASTR in, RET/RETP/RETV out).
 *
 * Guest threads run one at a time (the machine lock), so the guest-side state
 * here (a CRITICAL_SECTION's fields, an event's flag) needs no lock of its own:
 * a wait gives the machine up (hle_block_begin/end) and looks again.
 */
#define _GNU_SOURCE   /* clock_gettime, usleep, MAP_ANONYMOUS */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <sys/stat.h>
#include "win32hle.h"
#ifdef __APPLE__
#include <mach-o/dyld.h>   /* _NSGetExecutablePath */
#endif

#define HEAP_ZERO_MEMORY            0x00000008u
#define HEAP_REALLOC_IN_PLACE_ONLY  0x00000010u
#define ERROR_INVALID_HANDLE        6u
#define ERROR_NOT_ENOUGH_MEMORY     8u
#define ERROR_INVALID_PARAMETER    87u
#define ERROR_CALL_NOT_IMPLEMENTED 120u
#define ERROR_ALREADY_EXISTS      183u
#define WAIT_OBJECT_0               0u
#define WAIT_TIMEOUT              258u
#define WAIT_FAILED       0xFFFFFFFFu
#define INFINITE          0xFFFFFFFFu

/* --- error --- */
static __thread uint32_t g_last_error;
void hle_set_last_error(uint32_t code) { g_last_error = code; }
uint32_t hle_get_last_error(void) { return g_last_error; }
static void k_GetLastError(void)      { RET(g_last_error, 0); }
static void k_SetLastError(void)      { g_last_error = A32(0); RETV(1); }
static void k_OutputDebugStringA(void){ fprintf(stderr, "[guest] %s", ASTR(0) ? ASTR(0) : ""); RETV(1); }

/* --- process --- */
int hle_exe_path(char *out, size_t n) {
#ifdef __EMSCRIPTEN__
    /* no program file: a name in the browser's saved folder (src/web/web.c),
     * so a host keeps its settings beside it as it would beside the program */
    struct stat st;
    if (n < 16) return 0;
    strcpy(out, stat("/opfs/save", &st) == 0 ? "/opfs/save/ra2" : "/save/ra2");
    return 1;
#elif defined(__APPLE__)
    char raw[4096], real[4096];
    uint32_t len = sizeof raw;
    if (!n || _NSGetExecutablePath(raw, &len) != 0 || !realpath(raw, real) || strlen(real) >= n) return 0;
    memcpy(out, real, strlen(real) + 1);
    return 1;
#else
    ssize_t len = n ? readlink("/proc/self/exe", out, n - 1) : -1;
    if (len <= 0) return 0;
    out[len] = 0;
    return 1;
#endif
}
static const char g_default_cmdline[] = "game.exe";
static const char *g_cmdline = g_default_cmdline;
void hle_set_command_line(const char *cmdline) { g_cmdline = cmdline; }

/* A host may want to close a recording or a window before the process goes. */
void (*hle_on_exit)(int code);
#ifdef __EMSCRIPTEN__
/* From the game's thread (a pthread) only exit() reaches the page: _exit
 * asks the page's thread to quit while it still holds the runtime alive for
 * this one, so nothing happens. */
#define HLE_LEAVE(code) exit(code)
#else
#define HLE_LEAVE(code) _exit(code)
#endif
void hle_exit(int code) {
    static volatile int once;
    if (__sync_lock_test_and_set(&once, 1)) HLE_LEAVE(code);
    if (hle_on_exit) hle_on_exit(code);
    fflush(stdout);
    fflush(stderr);
    HLE_LEAVE(code);
}

static void k_GetProcessHeap(void)      { RET(0x00000001u, 0); }        /* every heap is the one heap */
/* The guest keeps the pointer, so it gets a copy in its own memory, made once
 * per command line. */
static void k_GetCommandLineA(void) {
    static const char *copied_from;
    static uint32_t va;
    if (copied_from != g_cmdline) va = hle_guest_strdup(g_cmdline), copied_from = g_cmdline;
    RET(va, 0);
}
static void k_GetCurrentProcess(void)   { RET(0xFFFFFFFFu, 0); }        /* pseudo-handle */
static void k_GetCurrentProcessId(void) { RET((uint32_t)getpid(), 0); }
extern uint32_t g_cur_func;
static void k_ExitProcess(void)         { fprintf(stderr, "[win32hle] ExitProcess(%u) 来自 guest 0x%08X\n", A32(0), g_cur_func); hle_exit((int)A32(0)); }
static void k_TerminateProcess(void) {
    if (A32(0) == 0xFFFFFFFFu) { fprintf(stderr, "[win32hle] TerminateProcess(self, %u) 来自 guest 0x%08X\n", A32(1), g_cur_func); hle_exit((int)A32(1)); }
    g_last_error = ERROR_INVALID_HANDLE;
    RET(0, 2);
}
static void k_FatalAppExitA(void) { fprintf(stderr, "[win32hle] FatalAppExitA: %s\n", ASTR(1) ? ASTR(1) : ""); hle_exit(1); }
static void k_CreateProcessA(void) {
    fprintf(stderr, "[win32hle] CreateProcessA(%s, %s): not on this host\n", ASTR(0) ? ASTR(0) : "", ASTR(1) ? ASTR(1) : "");
    g_last_error = 2;
    RET(0, 10);
}
static void k_MulDiv(void) {                            /* (a, b, c): a*b/c rounded, -1 on c == 0 */
    int64_t a = (int32_t)A32(0), b = (int32_t)A32(1), c = (int32_t)A32(2);
    if (!c) RET(0xFFFFFFFFu, 3);
    int64_t p = a * b, q = (p >= 0) == (c >= 0) ? (p + (c >= 0 ? c : -c) / 2) / c : (p - (c >= 0 ? c : -c) / 2) / c;
    RET((uint32_t)(int32_t)q, 3);
}
/* FormatMessageA: a message for an error number, which is all a game asks. */
static void k_FormatMessageA(void) {                     /* (flags, source, id, lang, buf, size, args) */
    char text[64];
    snprintf(text, sizeof text, "Error %u.\r\n", A32(2));
    uint32_t n = (uint32_t)strlen(text);
    if (A32(0) & 0x100u) {                               /* FORMAT_MESSAGE_ALLOCATE_BUFFER */
        char *p = (char *)hle_alloc(n + 1);
        memcpy(p, text, n + 1);
        if (A32(4)) MEM32(A32(4)) = hle_va(p);
        RET(n, 7);
    }
    if (!A32(4) || A32(5) <= n) RET(0, 7);
    memcpy(APTR(4), text, n + 1);
    RET(n, 7);
}
static void k_GetExitCodeProcess(void) { if (A32(1)) MEM32(A32(1)) = 0; RET(1, 2); }

/* Thread ids: small and stable per host thread (pthread_self is a pointer). */
static __thread uint32_t g_tid;
static volatile uint32_t g_next_tid = 0x100;
uint32_t hle_thread_id_new(void) { return __sync_add_and_fetch(&g_next_tid, 4); }
void hle_thread_id_adopt(uint32_t tid) { g_tid = tid; }
uint32_t hle_thread_id(void) {
    if (!g_tid) g_tid = hle_thread_id_new();
    return g_tid;
}
static void k_GetCurrentThreadId(void) { RET(hle_thread_id(), 0); }

/* GetVersion: Windows XP (5.1, build 2600, NT). LOWORD = major|minor<<8,
 * HIWORD = build (NT clears the top bit). */
static void k_GetVersion(void) { RET(5u | (1u << 8) | (2600u << 16), 0); }
static void k_GetVersionExA(void) {                      /* OSVERSIONINFOA: size, major, minor, build, platform, csd[128] */
    uint32_t v = A32(0);
    if (!v) RET(0, 1);
    MEM32(v + 4) = 5, MEM32(v + 8) = 1, MEM32(v + 12) = 2600, MEM32(v + 16) = 2;
    snprintf((char *)hle_ptr(v + 20), 128, "Service Pack 3");
    RET(1, 1);
}

/* --- heap ---
 * One heap (guest_mem.c). Each block carries its size in front (HeapSize and
 * _msize answer from it, and a Local/Global block is the same kind of block). */
#define blk_alloc   hle_heap_alloc
#define blk_free    hle_heap_free
#define blk_realloc hle_heap_realloc
#define blk_ok      hle_heap_ok
#define blk_size    hle_heap_size

static void k_HeapCreate(void)  { RET(0x00000001u, 3); }
static void k_HeapDestroy(void) { RET(1, 1); }
static void k_HeapAlloc(void) {                          /* (hHeap, flags, size) */
    void *p = blk_alloc(A32(2), (A32(1) & HEAP_ZERO_MEMORY) != 0);
    { static int tr = -1; if (tr < 0) tr = getenv("AP_HEAPTRACE") != NULL;
      if (tr) fprintf(stderr, "[heap] alloc(%u) = %p -> 客户机 0x%08X\n", A32(2), p, p ? hle_va(p) : 0); }
    if (!p) g_last_error = ERROR_NOT_ENOUGH_MEMORY;
    RETP(p, 3);
}
static void k_HeapFree(void) {
#ifdef HEAPFREETRACE
    { static int g_heapfree_dbg = 0; static int ft = -1; if (ft < 0) ft = getenv("HEAPFREETRACE") != NULL;
      if (ft || g_heapfree_dbg < 3) { fprintf(stderr, "[free] p=%08X\n", A32(2)); if (!ft) g_heapfree_dbg++; } }
#endif
    blk_free(APTR(2)); RET(1, 3); }
   /* (hHeap, flags, ptr) */
static void k_HeapReAlloc(void) {                        /* (hHeap, flags, ptr, size) */
    uint32_t fl = A32(1), n = A32(3);
    void *u = APTR(2);
    if (fl & HEAP_REALLOC_IN_PLACE_ONLY) {
        if (!blk_ok(u) || n > blk_size(u)) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; RET(0, 4); }
        hle_heap_resize(u, n);
        RETP(u, 4);
    }
    RETP(blk_realloc(u, n, (fl & HEAP_ZERO_MEMORY) != 0), 4);
}
static void k_HeapSize(void)   { void *u = APTR(2); RET(blk_ok(u) ? blk_size(u) : 0xFFFFFFFFu, 3); }
static void k_HeapValidate(void) { RET(1, 3); }
static void k_LocalAlloc(void) { RETP(blk_alloc(A32(1), (A32(0) & 0x40u) != 0), 2); }
static void k_LocalFree(void)  { blk_free(APTR(0)); RET(0, 1); }
static void k_LocalReAlloc(void) { RETP(blk_realloc(APTR(0), A32(1), (A32(2) & 0x40u) != 0), 3); }
static void k_LocalLock(void)  { RETP(APTR(0), 1); }
static void k_LocalUnlock(void){ RET(1, 1); }
static void k_LocalSize(void)  { RET(blk_size(APTR(0)), 1); }
static void k_GlobalAlloc(void) { RETP(blk_alloc(A32(1), (A32(0) & 0x40u) != 0), 2); }
static void k_GlobalFree(void)  { blk_free(APTR(0)); RET(0, 1); }
static void k_GlobalReAlloc(void){ RETP(blk_realloc(APTR(0), A32(1), (A32(2) & 0x40u) != 0), 3); }
static void k_GlobalLock(void)  { RETP(APTR(0), 1); }        /* GMEM_FIXED: the handle is the pointer */
static void k_GlobalUnlock(void){ RET(1, 1); }
static void k_GlobalSize(void)  { RET(blk_size(APTR(0)), 1); }
static void k_GlobalHandle(void){ RET(A32(0), 1); }

/* --- virtual memory ---
 * A reservation is an mmap of the whole range, read-write (pages cost nothing
 * until touched); commit within it hands back the address; decommit drops the
 * pages (they read as zero when committed again); release unmaps the
 * reservation, whose size is remembered here. */
#define MEM_COMMIT   0x1000u
#define MEM_RESERVE  0x2000u
#define MEM_DECOMMIT 0x4000u
#define MEM_RELEASE  0x8000u
#define MAX_REGIONS  32768
#define VALLOC_TAIL_GUARD 64u
static struct { uint32_t base, size, res_size; } g_region[MAX_REGIONS];
static int g_region_hwm;

static int region_of(uint32_t a) {
    for (int i = 0; i < g_region_hwm; i++)
        if (g_region[i].size && a >= g_region[i].base && a - g_region[i].base < g_region[i].size) return i;
    return -1;
}

static void k_VirtualAlloc(void) {                       /* (addr, size, type, protect) */
    uint32_t addr = A32(0), size = (A32(1) + 0xFFFu) & ~0xFFFu, type = A32(2);
    if (addr && region_of(addr) >= 0) {                  /* commit inside a reservation */
        RET(addr & ~0xFFFu, 4);
    }
    if (!size) { g_last_error = ERROR_INVALID_PARAMETER; RET(0, 4); }
    int slot = -1;
    for (int i = 0; i < MAX_REGIONS; i++)
        if (!g_region[i].size) { slot = i; break; }
    if (slot < 0) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; RET(0, 4); }
    uint32_t res_size = (!addr && size <= 0xFFFFFFFFu - VALLOC_TAIL_GUARD) ? (size + VALLOC_TAIL_GUARD) : size;
    uint32_t p = hle_vm_reserve(addr, res_size);
    if (!p) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; RET(0, 4); }
    g_region[slot].base = p;
    g_region[slot].size = size;
    g_region[slot].res_size = res_size;
    if (slot >= g_region_hwm) g_region_hwm = slot + 1;
    (void)type;
    RET(p, 4);
}
static void k_VirtualFree(void) {                        /* (addr, size, type) */
    uint32_t addr = A32(0), size = A32(1), type = A32(2);
    int i = region_of(addr);
    if (i < 0) { g_last_error = ERROR_INVALID_PARAMETER; RET(0, 3); }
    if (type & MEM_RELEASE) {
        /* as Windows: only a whole reservation, by its base and size 0. A
         * release of a block inside one (a game freeing a chunk it
         * committed in its own pool) fails there and must fail here, or
         * the whole pool goes with it. */
        if (addr != g_region[i].base || size) { g_last_error = ERROR_INVALID_PARAMETER; RET(0, 3); }
        hle_vm_release(g_region[i].base, g_region[i].res_size);
        g_region[i].size = 0;
        g_region[i].res_size = 0;
        while (g_region_hwm > 0 && !g_region[g_region_hwm - 1].size) g_region_hwm--;
    } else if (type & MEM_DECOMMIT) {
        uint32_t a = addr & ~0xFFFu, end = size ? (addr + size + 0xFFFu) & ~0xFFFu : g_region[i].base + g_region[i].size;
        hle_vm_zero(a, end - a);
    }
    RET(1, 3);
}
static void k_VirtualProtect(void) { if (A32(3)) MEM32(A32(3)) = 0x04u; RET(1, 4); }   /* PAGE_READWRITE before */
static void k_VirtualQuery(void) {                       /* (addr, &MEMORY_BASIC_INFORMATION, len) */
    uint32_t a = A32(0), m = A32(1);
    int i = region_of(a);
    if (!m || A32(2) < 28) RET(0, 3);
    MEM32(m) = a & ~0xFFFu;
    MEM32(m + 4) = i >= 0 ? g_region[i].base : a & ~0xFFFFu;
    MEM32(m + 8) = 0x04u;
    MEM32(m + 12) = i >= 0 ? g_region[i].base + g_region[i].size - (a & ~0xFFFu) : 0x1000u;
    MEM32(m + 16) = MEM_COMMIT, MEM32(m + 20) = 0x04u, MEM32(m + 24) = 0x20000u;
    RET(28, 3);
}
/* Bad pointers: nothing below 64 KB is mapped on either OS; above it the
 * host would have to probe, and a game asks only to be careful. */
static void k_IsBadReadPtr(void)  { RET(A32(0) < 0x10000u && A32(1) ? 1u : 0u, 2); }
static void k_IsBadWritePtr(void) { RET(A32(0) < 0x10000u && A32(1) ? 1u : 0u, 2); }
static void k_IsBadCodePtr(void)  { RET(A32(0) < 0x10000u ? 1u : 0u, 1); }
static void k_FlushInstructionCache(void) { RET(1, 3); }
/* The CRT asks which instruction sets it may use; the lifted code is the
 * same either way, so the oldest paths. */
static void k_IsProcessorFeaturePresent(void) { RET(0, 1); }

/* --- time --- */
static uint32_t ticks_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u);
}
uint32_t hle_ticks_ms(void) { return ticks_ms(); }
static void k_GetTickCount(void) { RET(ticks_ms(), 0); }
static void k_QueryPerformanceFrequency(void) { if (A32(0)) MEM32(A32(0)) = 1000000u, MEM32(A32(0) + 4) = 0; RET(1, 1); }
static void k_QueryPerformanceCounter(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t us = (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
    if (A32(0)) MEM32(A32(0)) = (uint32_t)us, MEM32(A32(0) + 4) = (uint32_t)(us >> 32);
    RET(1, 1);
}
/* Sleep gives the machine up for the wait, so another guest thread (a mixer,
 * a timer callback) runs meanwhile. Sleep(0) is a yield. A thread that does
 * nothing but poll with it (Theme Park World's pointer thread: read the
 * mouse, Sleep(0), again) ran flat out, as it did on Windows, where it took
 * every idle cycle, and it wanted the machine back at once, so the game's own
 * thread kept handing it over. From the fourth Sleep(0) in a row, each less
 * than 2 ms after the last, it sleeps a millisecond instead: a thousand polls
 * a second. HLE_SLEEP0=yield keeps every Sleep(0) a yield. */
void (*hle_on_cs_released_hook)(void);
int  (*hle_on_sleep_pace_hook)(uint32_t ms);

static void guest_sleep(uint32_t ms) {
    static int yield_only = -1;
    static __thread uint64_t last_us;
    static __thread unsigned run;
    if (ms <= 1u && hle_on_sleep_pace_hook && hle_on_sleep_pace_hook(ms)) {
        hle_yield();
        return;
    }
    uint32_t sleep_us = 0;
    if (!ms) {
        if (yield_only < 0) { const char *e = getenv("HLE_SLEEP0"); yield_only = e && !strcmp(e, "yield"); }
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now = (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
        run = now - last_us < 2000 ? run + 1 : 0;
        last_us = now;
        if (run >= 64 && !yield_only) sleep_us = 250u;
    } else if (ms == 1u) {
#if defined(__APPLE__)
        /* macOS timer slack pushes usleep(1000) to ~1.5-2.5ms; 450us keeps Sleep(1) ~0.7-1.0ms */
        sleep_us = 450u;
#else
        /* Linux/Android hrtimers wake accurately; 900us avoids 2000 Hz wake churn */
        sleep_us = 900u;
#endif
    } else {
        sleep_us = ms * 1000u;
    }
    hle_block_begin();
    if (sleep_us) usleep(sleep_us); else sched_yield();
    hle_block_end();
}
static void k_Sleep(void) { guest_sleep(A32(0)); RETV(1); }
static void k_SleepEx(void) { guest_sleep(A32(0)); RET(0, 2); }

/* --- strings (KERNEL32's lstr*; the CRT has the rest) --- */
static void k_lstrlenA(void) { char *s = ASTR(0); RET(s ? (uint32_t)strlen(s) : 0u, 1); }
static void k_lstrlenW(void) { const uint16_t *s = (const uint16_t *)APTR(0); uint32_t n = 0; if (s) while (s[n]) n++; RET(n, 1); }
static void k_lstrcpyA(void) { char *d = ASTR(0), *s = ASTR(1); if (d && s) memmove(d, s, strlen(s) + 1); RETP(d, 2); }
static void k_lstrcpynA(void) { char *d = ASTR(0), *s = ASTR(1); int n = (int)A32(2); if (d && s && n > 0) { strncpy(d, s, (size_t)n - 1); d[n - 1] = 0; } RETP(d, 3); }
static void k_lstrcatA(void) { char *d = ASTR(0), *s = ASTR(1); if (d && s) { size_t dl = strlen(d); memmove(d + dl, s, strlen(s) + 1); } RETP(d, 2); }
static void k_lstrcmpA(void) { RET((uint32_t)strcmp(ASTR(0) ? ASTR(0) : "", ASTR(1) ? ASTR(1) : ""), 2); }
static void k_lstrcmpiA(void) {
    const unsigned char *a = (const unsigned char *)ASTR(0);
    const unsigned char *b = (const unsigned char *)ASTR(1);
    if (!a) a = (const unsigned char *)"";
    if (!b) b = (const unsigned char *)"";
    for (;;) {
        unsigned char ca = *a++, cb = *b++;
        if (ca != cb) {
            if ((unsigned)(ca - 'A') < 26u) ca = (unsigned char)(ca + 32u);
            if ((unsigned)(cb - 'A') < 26u) cb = (unsigned char)(cb + 32u);
            if (ca != cb) RET((uint32_t)((int)ca - (int)cb), 2);
        }
        if (!ca) RET(0u, 2);
    }
}

/* STARTUPINFOA is 68 bytes; the CRT reads it early. */
static void k_GetStartupInfoA(void) { uint32_t si = A32(0); if (si) { memset(hle_ptr(si), 0, 68); MEM32(si) = 68; } RETV(1); }

/* --- critical sections ---
 * CRITICAL_SECTION: DebugInfo, LockCount, RecursionCount, OwningThread,
 * LockSemaphore, SpinCount. The guest's own struct holds the state. */
#define CS_REC(cs)   MEM32((cs) + 8)
#define CS_OWNER(cs) MEM32((cs) + 12)
static pthread_mutex_t g_cs_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cs_cv  = PTHREAD_COND_INITIALIZER;
static volatile uint32_t g_cs_waiters;
static volatile uint32_t g_cs_seq;
static __thread int g_cs_held;
int hle_cs_held_count(void) { return g_cs_held; }
static void k_InitializeCriticalSection(void) { uint32_t cs = A32(0); if (cs) memset(hle_ptr(cs), 0, 24), MEM32(cs + 4) = 0xFFFFFFFFu; RETV(1); }
static void k_DeleteCriticalSection(void) { RETV(1); }
void hle_enter_cs(uint32_t cs) {
    uint32_t me = hle_thread_id();
    while (CS_OWNER(cs) && CS_OWNER(cs) != me) {
        uint32_t seq = __atomic_load_n(&g_cs_seq, __ATOMIC_ACQUIRE);
        __atomic_fetch_add(&g_cs_waiters, 1u, __ATOMIC_SEQ_CST);
        hle_block_begin();
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        uint64_t nsec = (uint64_t)ts.tv_nsec + 50000000ull; /* 50ms safety fallback */
        ts.tv_sec += (time_t)(nsec / 1000000000ull);
        ts.tv_nsec = (long)(nsec % 1000000000ull);
        pthread_mutex_lock(&g_cs_mtx);
        if (__atomic_load_n(&g_cs_seq, __ATOMIC_ACQUIRE) == seq)
            pthread_cond_timedwait(&g_cs_cv, &g_cs_mtx, &ts);
        pthread_mutex_unlock(&g_cs_mtx);
        __atomic_fetch_sub(&g_cs_waiters, 1u, __ATOMIC_SEQ_CST);
        hle_block_end();
    }
    CS_OWNER(cs) = me;
    CS_REC(cs)++;
    MEM32(cs + 4)++;
    g_cs_held++;
}
void hle_leave_cs(uint32_t cs) {
    if (CS_OWNER(cs) != hle_thread_id() || !CS_REC(cs)) return;
    MEM32(cs + 4)--;
    if (g_cs_held > 0) g_cs_held--;
    if (--CS_REC(cs) == 0) {
        CS_OWNER(cs) = 0;
        if (__atomic_load_n(&g_cs_waiters, __ATOMIC_SEQ_CST) > 0) {
            pthread_mutex_lock(&g_cs_mtx);
            __atomic_fetch_add(&g_cs_seq, 1u, __ATOMIC_SEQ_CST);
            pthread_cond_broadcast(&g_cs_cv);
            pthread_mutex_unlock(&g_cs_mtx);
        }
    }
    if (g_cs_held == 0 && hle_on_cs_released_hook)
        hle_on_cs_released_hook();
}
static void k_EnterCriticalSection(void) { hle_enter_cs(A32(0)); RETV(1); }
static void k_LeaveCriticalSection(void) { hle_leave_cs(A32(0)); RETV(1); }
static void k_TryEnterCriticalSection(void) {
    uint32_t cs = A32(0), me = hle_thread_id();
    if (CS_OWNER(cs) && CS_OWNER(cs) != me) RET(0, 1);
    CS_OWNER(cs) = me, CS_REC(cs)++, MEM32(cs + 4)++;
    g_cs_held++;
    RET(1, 1);
}

/* --- Interlocked (on guest memory) --- */
static void k_InterlockedIncrement(void) { RET(__sync_add_and_fetch((volatile uint32_t *)APTR(0), 1u), 1); }
static void k_InterlockedDecrement(void) { RET(__sync_sub_and_fetch((volatile uint32_t *)APTR(0), 1u), 1); }
static void k_InterlockedExchange(void)  { RET(__sync_lock_test_and_set((volatile uint32_t *)APTR(0), A32(1)), 2); }
static void k_InterlockedExchangeAdd(void) { RET(__sync_fetch_and_add((volatile uint32_t *)APTR(0), A32(1)), 2); }
static void k_InterlockedCompareExchange(void) { RET(__sync_val_compare_and_swap((volatile uint32_t *)APTR(0), A32(2), A32(1)), 3); }

/* --- events, mutexes, semaphores, waits --- */
typedef struct hle_waiter {
    pthread_mutex_t mtx;
    pthread_cond_t  cv;
    int             inited;
    int             notified;
} hle_waiter_t;

typedef struct hevent hevent;
typedef struct event_wait_link {
    hevent                 *ev;
    hle_waiter_t           *waiter;
    struct event_wait_link *prev, *next;
} event_wait_link_t;

struct hevent {
    int                manual, signaled;
    uint32_t           pulse_seq, pulse_one;
    int                waiters;
    event_wait_link_t *whead;
};
typedef struct { uint32_t owner, count; } hmutex;
typedef struct { int32_t count, max; } hsem;
typedef struct { char *name; int type; void *obj; } named_t;
static named_t g_named[64];

static __thread hle_waiter_t *g_tl_waiter;
static pthread_key_t          g_waiter_key;
static pthread_once_t         g_waiter_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t        g_evq_mtx = PTHREAD_MUTEX_INITIALIZER;
static volatile uint32_t      g_global_waiters;

/* Heap-allocated waiter token so pthread_key_t teardown never touches a freed
 * __thread TLS block during _pthread_exit (dyld tlv_finalize / Bionic dynamic TLS). */
static void waiter_destroy(void *p) {
    hle_waiter_t *w = (hle_waiter_t *)p;
    if (!w) return;
    if (w->inited) {
        pthread_cond_destroy(&w->cv);
        pthread_mutex_destroy(&w->mtx);
        w->inited = 0;
    }
    free(w);
}
static void waiter_thread_release(void) {
    hle_waiter_t *w = g_tl_waiter;
    if (!w) return;
    g_tl_waiter = NULL;
    pthread_setspecific(g_waiter_key, NULL);
    waiter_destroy(w);
}
static void waiter_key_init(void) {
    pthread_key_create(&g_waiter_key, waiter_destroy);
    hle_set_thread_waiter_cleanup(waiter_thread_release);
}
static hle_waiter_t *waiter_self(void) {
    hle_waiter_t *w = g_tl_waiter;
    if (!w) {
        w = (hle_waiter_t *)calloc(1, sizeof *w);
        if (!w) hle_fatal("no host memory for thread waiter");
        pthread_mutex_init(&w->mtx, NULL);
        pthread_cond_init(&w->cv, NULL);
        w->inited = 1;
        w->notified = 0;
        pthread_once(&g_waiter_once, waiter_key_init);
        pthread_setspecific(g_waiter_key, w);
        g_tl_waiter = w;
    }
    return w;
}

static void evq_wake_event(hevent *e) {
    if (!__atomic_load_n(&e->waiters, __ATOMIC_SEQ_CST)) return;
    pthread_mutex_lock(&g_evq_mtx);
    for (event_wait_link_t *l = e->whead; l; l = l->next) {
        hle_waiter_t *w = l->waiter;
        pthread_mutex_lock(&w->mtx);
        w->notified = 1;
        pthread_cond_signal(&w->cv);
        pthread_mutex_unlock(&w->mtx);
    }
    pthread_mutex_unlock(&g_evq_mtx);
}

static uint32_t named_open(const char *name,int type,int *exists) {
    *exists=0;
    if (!name || !*name) return 0;
    for (int i=0;i<64;i++) if (g_named[i].name && !strcmp(g_named[i].name,name)) {
        *exists=1;
        if (g_named[i].type!=type) { g_last_error=ERROR_INVALID_HANDLE; return 0; }
        uint32_t h=hle_handle_alloc(type,g_named[i].obj);
        g_last_error=h ? ERROR_ALREADY_EXISTS : 8u;
        return h;
    }
    return 0;
}
static int named_add(const char *name,int type,void *obj) {
    if (!name || !*name) return 1;
    for (int i=0;i<64;i++) if (!g_named[i].name) {
        char *copy=strdup(name); if (!copy) return 0;
        g_named[i]=(named_t){copy,type,obj}; return 1;
    }
    return 0;
}
static void free_obj(void *o) {
    for (int i=0;i<64;i++) if (g_named[i].obj==o) {
        free(g_named[i].name); memset(&g_named[i],0,sizeof g_named[i]);
    }
    free(o);
}
static void free_event_obj(void *o) {
    hevent *e = (hevent *)o;
    pthread_mutex_lock(&g_evq_mtx);
    event_wait_link_t *l = e->whead;
    e->whead = NULL;
    while (l) {
        event_wait_link_t *next = l->next;
        l->ev = NULL;
        l->prev = l->next = NULL;
        hle_waiter_t *w = l->waiter;
        pthread_mutex_lock(&w->mtx);
        w->notified = 1;
        pthread_cond_signal(&w->cv);
        pthread_mutex_unlock(&w->mtx);
        l = next;
    }
    pthread_mutex_unlock(&g_evq_mtx);
    free_obj(o);
}

static pthread_mutex_t g_wait_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_wait_cv  = PTHREAD_COND_INITIALIZER;
static volatile uint32_t g_wait_seq;

void hle_wait_notify(void) {
    pthread_mutex_lock(&g_wait_mtx);
    __atomic_fetch_add(&g_wait_seq, 1u, __ATOMIC_SEQ_CST);
    pthread_cond_broadcast(&g_wait_cv);
    pthread_mutex_unlock(&g_wait_mtx);
}

static void k_CreateEventA(void) {                       /* (sa, manual, initial, name) */
    static int closer;
    if (!closer) hle_handle_set_closer(HLE_H_EVENT, free_event_obj), closer = 1;
    int exists=0; uint32_t h=named_open(ASTR(3),HLE_H_EVENT,&exists);
    if (exists) RET(h,4);
    hevent *e = (hevent *)calloc(1, sizeof *e);
    if (!e) { g_last_error=8; RET(0,4); }
    e->manual = A32(1) != 0, e->signaled = A32(2) != 0;
    h = hle_handle_alloc(HLE_H_EVENT, e);
    if (!h || !named_add(ASTR(3),HLE_H_EVENT,e)) {
        if (h) hle_handle_close(h); else free(e);
        g_last_error=8; RET(0,4);
    }
    g_last_error = 0;
    RET(h, 4);
}
static void event_signal_visit(void *obj) {
    hevent *e=obj;
    __atomic_store_n(&e->signaled,1,__ATOMIC_SEQ_CST);
    evq_wake_event(e);
}
void hle_set_event(uint32_t h) {
    if(hle_handle_visit(h,HLE_H_EVENT,event_signal_visit) &&
       __atomic_load_n(&g_global_waiters, __ATOMIC_ACQUIRE) > 0)
        hle_wait_notify();
}
void hle_set_event_token(uint64_t token) {
    if((token>>32) && hle_handle_visit(token,HLE_H_EVENT,event_signal_visit) &&
       __atomic_load_n(&g_global_waiters, __ATOMIC_ACQUIRE) > 0)
        hle_wait_notify();
}
static void k_OpenEventA(void) { int exists; uint32_t h=named_open(ASTR(2),HLE_H_EVENT,&exists); if (!exists) g_last_error=2; else if(h) g_last_error=0; RET(h,3); }
static void k_SetEvent(void) {
    hevent *e = (hevent *)hle_handle_obj(A32(0), HLE_H_EVENT);
    if (e) {
        __atomic_store_n(&e->signaled, 1, __ATOMIC_SEQ_CST);
        evq_wake_event(e);
        if (__atomic_load_n(&g_global_waiters, __ATOMIC_ACQUIRE) > 0) hle_wait_notify();
    }
    RET(e ? 1u : 0u, 1);
}
static void k_ResetEvent(void) { hevent *e = (hevent *)hle_handle_obj(A32(0), HLE_H_EVENT); if (e) __atomic_store_n(&e->signaled, 0, __ATOMIC_SEQ_CST); RET(e ? 1u : 0u, 1); }
static void k_PulseEvent(void) {
    hevent *e = (hevent *)hle_handle_obj(A32(0), HLE_H_EVENT);
    if (e) {
        __atomic_store_n(&e->signaled, 0, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&e->waiters, __ATOMIC_SEQ_CST) > 0) {
            uint32_t next = __atomic_add_fetch(&e->pulse_seq, 1u, __ATOMIC_SEQ_CST);
            if (!e->manual) __atomic_store_n(&e->pulse_one, next, __ATOMIC_SEQ_CST);
            evq_wake_event(e);
            if (__atomic_load_n(&g_global_waiters, __ATOMIC_ACQUIRE) > 0) hle_wait_notify();
            hle_block_begin();
            sched_yield();
            hle_block_end();
        }
    }
    RET(e ? 1u : 0u, 1);
}

static void k_CreateMutexA(void) {                       /* (sa, initialOwner, name) */
    static int closer;
    if (!closer) hle_handle_set_closer(HLE_H_MUTEX, free_obj), closer = 1;
    int exists=0; uint32_t h=named_open(ASTR(2),HLE_H_MUTEX,&exists);
    if (exists) RET(h,3);
    hmutex *m = (hmutex *)calloc(1, sizeof *m);
    if (!m) { g_last_error=8; RET(0,3); }
    if (A32(1)) m->owner = hle_thread_id(), m->count = 1;
    h = hle_handle_alloc(HLE_H_MUTEX, m);
    if (!h || !named_add(ASTR(2),HLE_H_MUTEX,m)) {
        if(h) hle_handle_close(h); else free(m);
        g_last_error=8; RET(0,3);
    }
    g_last_error = 0;
    RET(h, 3);
}
static void k_OpenMutexA(void) {                         /* (access, inherit, name) */
    int exists; uint32_t h=named_open(ASTR(2),HLE_H_MUTEX,&exists);
    if (!exists) g_last_error=2; else if(h) g_last_error=0;
    RET(h, 3);
}
static void k_ReleaseMutex(void) {
    hmutex *m = (hmutex *)hle_handle_obj(A32(0), HLE_H_MUTEX);
    if (!m || m->owner != hle_thread_id()) { g_last_error = 288u; RET(0, 1); }   /* ERROR_NOT_OWNER */
    if (--m->count == 0) { m->owner = 0; hle_wait_notify(); }
    RET(1, 1);
}
static void k_CreateSemaphoreA(void) {                   /* (sa, initial, max, name) */
    static int closer;
    if (!closer) hle_handle_set_closer(HLE_H_SEMAPHORE, free_obj), closer = 1;
    int exists=0; uint32_t h=named_open(ASTR(3),HLE_H_SEMAPHORE,&exists);
    if(exists) RET(h,4);
    if ((int32_t)A32(2)<=0 || (int32_t)A32(1)<0 || A32(1)>A32(2)) { g_last_error=87; RET(0,4); }
    hsem *s = (hsem *)calloc(1, sizeof *s);
    if(!s) { g_last_error=8; RET(0,4); }
    s->count = (int32_t)A32(1), s->max = (int32_t)A32(2);
    h=hle_handle_alloc(HLE_H_SEMAPHORE,s);
    if(!h || !named_add(ASTR(3),HLE_H_SEMAPHORE,s)) {
        if(h) hle_handle_close(h); else free(s);
        g_last_error=8; RET(0,4);
    }
    g_last_error=0; RET(h,4);
}
static void k_ReleaseSemaphore(void) {
    hsem *s = (hsem *)hle_handle_obj(A32(0), HLE_H_SEMAPHORE);
    if (!s) RET(0, 3);
    if (A32(2)) MEM32(A32(2)) = (uint32_t)s->count;
    int32_t rel = (int32_t)A32(1);
    s->count += rel;
    if (s->count > s->max) s->count = s->max;
    if (rel > 0) hle_wait_notify();
    RET(1, 3);
}

/* Try to take one object: 1 if it is signalled (and consumed, as its type
 * says), 0 if not, -1 if it is not a waitable handle. */
int (*hle_wait_hook)(uint32_t h);        /* a host's own objects (threads, sockets) */
static int try_take(uint32_t h) {
    if (hle_wait_hook) { int r = hle_wait_hook(h); if (r >= 0) return r; }
    switch (hle_handle_type(h)) {
    case HLE_H_EVENT: {
        hevent *e = (hevent *)hle_handle_obj(h, HLE_H_EVENT);
        if (!__atomic_load_n(&e->signaled, __ATOMIC_SEQ_CST)) return 0;
        if (!e->manual) __atomic_store_n(&e->signaled, 0, __ATOMIC_SEQ_CST);
        return 1;
    }
    case HLE_H_MUTEX: {
        hmutex *m = (hmutex *)hle_handle_obj(h, HLE_H_MUTEX);
        if (m->owner && m->owner != hle_thread_id()) return 0;
        m->owner = hle_thread_id(), m->count++;
        return 1;
    }
    case HLE_H_SEMAPHORE: {
        hsem *s = (hsem *)hle_handle_obj(h, HLE_H_SEMAPHORE);
        if (s->count <= 0) return 0;
        s->count--;
        return 1;
    }
    case HLE_H_THREAD:
        return hle_thread_done(h);                       /* kernel32_crt.c */
    default:
        return h == 0xFFFFFFFFu || h == 0xFFFFFFFEu ? 0 : -1;   /* this process/thread: never */
    }
}

/* A handle closed while a thread waits on it (a game that signals its
 * worker's event, then closes it and frees the worker's object, as at exit):
 * on Windows the wait holds the object and wakes signalled; here the closed
 * handle is seen on a later poll, so it counts as signalled then. Invalid on
 * the first poll is invalid. */
static int can_take(uint32_t h) {
    if (hle_wait_hook) { int r = hle_wait_hook(h); if (r >= 0) return r; }
    switch (hle_handle_type(h)) {
    case HLE_H_EVENT:
        return __atomic_load_n(&((hevent *)hle_handle_obj(h, HLE_H_EVENT))->signaled, __ATOMIC_SEQ_CST) != 0;
    case HLE_H_MUTEX: {
        hmutex *m = (hmutex *)hle_handle_obj(h, HLE_H_MUTEX);
        return !m->owner || m->owner == hle_thread_id();
    }
    case HLE_H_SEMAPHORE:
        return ((hsem *)hle_handle_obj(h, HLE_H_SEMAPHORE))->count > 0;
    case HLE_H_THREAD:
        return hle_thread_done(h);
    default:
        return h == 0xFFFFFFFFu || h == 0xFFFFFFFEu ? 0 : -1;
    }
}

static void wait_reg_events(int n, const uint32_t *h, uint32_t *pseq, int delta) {
    for (int i = 0; i < n; i++) {
        if (hle_handle_type(h[i]) != HLE_H_EVENT) continue;
        hevent *e = (hevent *)hle_handle_obj(h[i], HLE_H_EVENT);
        if (!e) continue;
        if (delta > 0) {
            pseq[i] = __atomic_load_n(&e->pulse_seq, __ATOMIC_SEQ_CST);
            __atomic_add_fetch(&e->waiters, 1, __ATOMIC_SEQ_CST);
        } else {
            __atomic_sub_fetch(&e->waiters, 1, __ATOMIC_SEQ_CST);
        }
    }
}

static int event_pulsed_check(uint32_t h, uint32_t seen_seq, int consume) {
    if (hle_handle_type(h) != HLE_H_EVENT) return 0;
    hevent *e = (hevent *)hle_handle_obj(h, HLE_H_EVENT);
    if (!e) return 0;
    uint32_t cur = __atomic_load_n(&e->pulse_seq, __ATOMIC_SEQ_CST);
    if (cur == seen_seq) return 0;
    if (e->manual) return 1;
    uint32_t one = __atomic_load_n(&e->pulse_one, __ATOMIC_SEQ_CST);
    if (one == 0) return 0;
    if (!consume) return 1;
    return __atomic_compare_exchange_n(&e->pulse_one, &one, 0u, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

static __thread uint32_t tl_ev_seen_seq;
static __thread int tl_ev_ready;
static void event_peek_visit(void *obj) {
    hevent *e = (hevent *)obj;
    tl_ev_ready = (__atomic_load_n(&e->signaled, __ATOMIC_ACQUIRE) != 0) ||
                  (__atomic_load_n(&e->pulse_seq, __ATOMIC_ACQUIRE) != tl_ev_seen_seq);
}
static int event_may_wake(uint32_t h, uint32_t seen_seq) {
    tl_ev_seen_seq = seen_seq;
    tl_ev_ready = 0;
    if (!hle_handle_visit(h, HLE_H_EVENT, event_peek_visit)) return 1; /* closed or changed type */
    return tl_ev_ready;
}

uint32_t hle_wait(int n, const uint32_t *h, int all, uint32_t timeout) {
    uint32_t start = ticks_ms();
    if (n <= 0) return WAIT_FAILED;
    if (all) {
        int ready = 1;
        for (int i = 0; i < n; i++) {
            int r = can_take(h[i]);
            if (r < 0) { g_last_error = ERROR_INVALID_HANDLE; return WAIT_FAILED; }
            if (!r) { ready = 0; break; }
        }
        if (ready) {
            for (int i = 0; i < n; i++)
                if (can_take(h[i]) > 0) (void)try_take(h[i]);
            return WAIT_OBJECT_0;
        }
    } else {
        for (int i = 0; i < n; i++) {
            int r = try_take(h[i]);
            if (r < 0) { g_last_error = ERROR_INVALID_HANDLE; return WAIT_FAILED; }
            if (r) return WAIT_OBJECT_0 + (uint32_t)i;
        }
    }
    if (timeout == 0) return WAIT_TIMEOUT;

    int events_only = !hle_wait_hook;
    if (events_only) {
        for (int i = 0; i < n; i++) {
            if (hle_handle_type(h[i]) != HLE_H_EVENT) { events_only = 0; break; }
        }
    }

    uint32_t pseq_stack[64];
    uint32_t *pseq = (n <= 64) ? pseq_stack : (uint32_t *)malloc((size_t)n * sizeof(uint32_t));
    if (!pseq) return WAIT_FAILED;
    event_wait_link_t links_stack[64];
    event_wait_link_t *links = NULL;
    hle_waiter_t *waiter = NULL;

    if (events_only) {
        links = (n <= 64) ? links_stack : (event_wait_link_t *)calloc((size_t)n, sizeof(*links));
        if (!links) { if (pseq != pseq_stack) free(pseq); return WAIT_FAILED; }
        waiter = waiter_self();
        pthread_mutex_lock(&g_evq_mtx);
        for (int i = 0; i < n; i++) {
            links[i].ev = NULL;
            links[i].waiter = waiter;
            links[i].prev = links[i].next = NULL;
            hevent *e = (hevent *)hle_handle_obj(h[i], HLE_H_EVENT);
            if (!e) continue;
            pseq[i] = __atomic_load_n(&e->pulse_seq, __ATOMIC_SEQ_CST);
            __atomic_add_fetch(&e->waiters, 1, __ATOMIC_SEQ_CST);
            links[i].ev = e;
            links[i].next = e->whead;
            if (e->whead) e->whead->prev = &links[i];
            e->whead = &links[i];
        }
        pthread_mutex_unlock(&g_evq_mtx);
    } else {
        __atomic_fetch_add(&g_global_waiters, 1u, __ATOMIC_SEQ_CST);
        wait_reg_events(n, h, pseq, +1);
    }

    uint32_t ret = WAIT_FAILED;
    for (;;) {
        uint32_t seq = 0;
        if (events_only) {
            pthread_mutex_lock(&waiter->mtx);
            waiter->notified = 0;
            pthread_mutex_unlock(&waiter->mtx);
        } else {
            seq = __atomic_load_n(&g_wait_seq, __ATOMIC_SEQ_CST);
        }
        if (all) {
            int ready = 1;
            for (int i = 0; i < n; i++) {
                int r = can_take(h[i]);
                if (r < 0) continue;
                if (!r && !event_pulsed_check(h[i], pseq[i], 0)) { ready = 0; break; }
            }
            if (ready) {
                for (int i = 0; i < n; i++) {
                    if (can_take(h[i]) > 0) (void)try_take(h[i]);
                    else (void)event_pulsed_check(h[i], pseq[i], 1);
                }
                ret = WAIT_OBJECT_0;
                break;
            }
        } else {
            int found = 0;
            for (int i = 0; i < n; i++) {
                int r = try_take(h[i]);
                if (r > 0) { ret = WAIT_OBJECT_0 + (uint32_t)i; found = 1; break; }
                if (r == 0 && event_pulsed_check(h[i], pseq[i], 1)) {
                    ret = WAIT_OBJECT_0 + (uint32_t)i; found = 1; break;
                }
            }
            if (found) break;
        }
        uint32_t now = ticks_ms();
        if (timeout != INFINITE && now - start >= timeout) {
            ret = WAIT_TIMEOUT;
            break;
        }
        hle_block_begin();
        if (events_only) {
            for (;;) {
                if (timeout == INFINITE) {
                    pthread_mutex_lock(&waiter->mtx);
                    while (!waiter->notified)
                        pthread_cond_wait(&waiter->cv, &waiter->mtx);
                    waiter->notified = 0;
                    pthread_mutex_unlock(&waiter->mtx);
                } else {
                    uint32_t cur_now = ticks_ms();
                    if (cur_now - start >= timeout) break;
                    uint32_t wait_ms = timeout - (cur_now - start);
                    struct timespec ts;
                    clock_gettime(CLOCK_REALTIME, &ts);
                    uint64_t nsec = (uint64_t)ts.tv_nsec + (uint64_t)wait_ms * 1000000ull;
                    ts.tv_sec += (time_t)(nsec / 1000000000ull);
                    ts.tv_nsec = (long)(nsec % 1000000000ull);
                    pthread_mutex_lock(&waiter->mtx);
                    int timedout = 0;
                    while (!waiter->notified) {
                        if (pthread_cond_timedwait(&waiter->cv, &waiter->mtx, &ts) != 0) {
                            timedout = 1;
                            break;
                        }
                    }
                    waiter->notified = 0;
                    pthread_mutex_unlock(&waiter->mtx);
                    if (timedout) break;
                }
                if (!all) break;
                if (timeout != INFINITE && ticks_ms() - start >= timeout) break;
                int may_wake = 1;
                for (int i = 0; i < n; i++) {
                    if (!event_may_wake(h[i], pseq[i])) { may_wake = 0; break; }
                }
                if (may_wake) break;
            }
        } else {
            if (__atomic_load_n(&g_wait_seq, __ATOMIC_ACQUIRE) == seq) {
                uint32_t cur_now = ticks_ms();
                if (timeout == INFINITE || cur_now - start < timeout) {
                    uint32_t wait_ms = (timeout == INFINITE) ? 250u : (timeout - (cur_now - start));
                    if (wait_ms > 250u) wait_ms = 250u;
                    struct timespec ts;
                    clock_gettime(CLOCK_REALTIME, &ts);
                    uint64_t nsec = (uint64_t)ts.tv_nsec + (uint64_t)wait_ms * 1000000ull;
                    ts.tv_sec += (time_t)(nsec / 1000000000ull);
                    ts.tv_nsec = (long)(nsec % 1000000000ull);
                    pthread_mutex_lock(&g_wait_mtx);
                    if (__atomic_load_n(&g_wait_seq, __ATOMIC_ACQUIRE) == seq)
                        pthread_cond_timedwait(&g_wait_cv, &g_wait_mtx, &ts);
                    pthread_mutex_unlock(&g_wait_mtx);
                }
            }
        }
        hle_block_end();
    }

    if (events_only) {
        pthread_mutex_lock(&g_evq_mtx);
        for (int i = 0; i < n; i++) {
            hevent *e = links[i].ev;
            if (!e) continue;
            if (links[i].prev) links[i].prev->next = links[i].next;
            else e->whead = links[i].next;
            if (links[i].next) links[i].next->prev = links[i].prev;
            links[i].ev = NULL;
            __atomic_sub_fetch(&e->waiters, 1, __ATOMIC_SEQ_CST);
        }
        pthread_mutex_unlock(&g_evq_mtx);
        if (links != links_stack) free(links);
    } else {
        wait_reg_events(n, h, pseq, -1);
        __atomic_fetch_sub(&g_global_waiters, 1u, __ATOMIC_SEQ_CST);
    }
    if (pseq != pseq_stack) free(pseq);
    return ret;
}
static void k_WaitForSingleObject(void) { uint32_t h = A32(0); RET(hle_wait(1, &h, 0, A32(1)), 2); }
static void k_WaitForSingleObjectEx(void) { uint32_t h = A32(0); RET(hle_wait(1, &h, 0, A32(1)), 3); }
static void k_WaitForMultipleObjects(void) {             /* (n, handles, all, timeout) */
    uint32_t n = A32(0), hs[64];
    if (n > 64) n = 64;
    for (uint32_t i = 0; i < n; i++) hs[i] = MEM32(A32(1) + 4 * i);
    RET(hle_wait((int)n, hs, A32(2) != 0, A32(3)), 4);
}

/* --- thread-local storage: per host thread --- */
#define TLS_SLOTS 64
static __thread uint32_t g_tls[TLS_SLOTS];
static uint8_t g_tls_used[TLS_SLOTS];
static void k_TlsAlloc(void) {
    for (int i = 0; i < TLS_SLOTS; i++) if (!g_tls_used[i]) { g_tls_used[i] = 1; RET((uint32_t)i, 0); }
    RET(0xFFFFFFFFu, 0);
}
static void k_TlsFree(void) { uint32_t i = A32(0); if (i < TLS_SLOTS) g_tls_used[i] = 0; RET(1, 1); }
static void k_TlsGetValue(void) { uint32_t i = A32(0); g_last_error = 0; RET(i < TLS_SLOTS ? g_tls[i] : 0u, 1); }
static void k_TlsSetValue(void) { uint32_t i = A32(0); if (i < TLS_SLOTS) g_tls[i] = A32(1); RET(i < TLS_SLOTS ? 1u : 0u, 2); }

/* --- the console, serial ports, devices: a game links them, a host has none --- */
static void k_ret1_0(void) { RET(1, 0); }
static void k_ret1_1(void) { RET(1, 1); }
static void k_ret1_2(void) { RET(1, 2); }
static void k_fail_1(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 1); }
static void k_fail_2(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 2); }
static void k_fail_3(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 3); }
static void k_fail_4(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 4); }
static void k_fail_8(void) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 8); }
static void k_GetConsoleMode(void) { if (A32(1)) MEM32(A32(1)) = 0; RET(0, 2); }
static void k_GetNumberOfConsoleInputEvents(void) { if (A32(1)) MEM32(A32(1)) = 0; RET(0, 2); }
static void k_WriteConsoleA(void) {                      /* (h, buf, n, &written, reserved) */
    fwrite(APTR(1), 1, A32(2), stderr);
    if (A32(3)) MEM32(A32(3)) = A32(2);
    RET(1, 5);
}

/* Atoms: MFC interns its window-class names as global atoms very early in
 * startup. A small intern table numbered from 0xC000 (the Win32 app-atom
 * range); global and local atoms share it, which is all a single guest sees. */
#define ATOM_BASE 0xC000u
static struct { char *s; } g_atoms[1024];
static int g_atom_n;
static uint32_t atom_intern(const char *s) {
    if (!s) return 0;
    for (int i = 0; i < g_atom_n; i++) if (!strcmp(g_atoms[i].s, s)) return ATOM_BASE + (uint32_t)i;
    if (g_atom_n >= 1024) return 0;
    g_atoms[g_atom_n].s = strdup(s);
    return ATOM_BASE + (uint32_t)g_atom_n++;
}
static const char *atom_name(uint32_t a) {
    uint32_t i = a - ATOM_BASE;
    return (a >= ATOM_BASE && (int)i < g_atom_n) ? g_atoms[i].s : NULL;
}
static void k_GlobalAddAtomA(void)  { RET(atom_intern(ASTR(0)), 1); }
static void k_GlobalFindAtomA(void) {
    const char *s = ASTR(0);
    if (s) for (int i = 0; i < g_atom_n; i++) if (!strcmp(g_atoms[i].s, s)) RET(ATOM_BASE + (uint32_t)i, 1);
    RET(0, 1);
}
static void k_GlobalDeleteAtom(void) { RET(0, 1); }   /* kept interned; refcount ignored */
static void k_GlobalGetAtomNameA(void) {              /* (atom, buf, size) */
    const char *n = atom_name(A32(0)); char *buf = ASTR(1); uint32_t sz = A32(2);
    if (buf && sz) { if (n) { strncpy(buf, n, sz - 1); buf[sz - 1] = 0; } else buf[0] = 0; }
    RET(n && buf ? (uint32_t)strlen(buf) : 0u, 3);
}

/* What a statically linked MFC asks on its way up, answered as Windows does
 * for a single process with nothing to share: the version the process was
 * built for (4.0, which keeps MFC on its Windows 95 paths), no flags on a
 * global block, duplicated handles sharing the underlying object (so closing
 * a duplicate never closes the source while references remain), and file locks
 * that always succeed. */
static void k_GetProcessVersion(void) { RET(0x00040000u, 1); }
static void k_GlobalFlags(void)       { RET(0, 1); }
static void k_DuplicateHandle(void) {        /* (srcProc, src, dstProc, &dst, access, inherit, options) */
    uint32_t src = A32(1), dstp = A32(3), opt = A32(6);
    if (src == 0xFFFFFFFFu || src == 0xFFFFFFFEu || (src >= 0x11u && src <= 0x13u)) {
        if (dstp) MEM32(dstp) = src;
        g_last_error = 0;
        RET(1, 7);
    }
    if (!hle_handle_type(src)) { g_last_error = ERROR_INVALID_HANDLE; RET(0, 7); }
    uint32_t dup = dstp ? hle_handle_dup(src) : src;
    if (!dup) { g_last_error = ERROR_NOT_ENOUGH_MEMORY; RET(0, 7); }
    if (dstp) MEM32(dstp) = dup;
    if (opt & 1u) hle_handle_close(src);     /* DUPLICATE_CLOSE_SOURCE */
    g_last_error = 0;
    RET(1, 7);
}
static void k_LockFile(void)          { RET(1, 5); }

const win32hle_shim win32hle_kernel32[] = {
    { "GetProcessVersion",  k_GetProcessVersion },
    { "GlobalFlags",        k_GlobalFlags },
    { "DuplicateHandle",    k_DuplicateHandle },
    { "LockFile",           k_LockFile },
    { "UnlockFile",         k_LockFile },
    { "GlobalAddAtomA",     k_GlobalAddAtomA },
    { "GlobalFindAtomA",    k_GlobalFindAtomA },
    { "GlobalDeleteAtom",   k_GlobalDeleteAtom },
    { "GlobalGetAtomNameA", k_GlobalGetAtomNameA },
    { "GetProcessHeap",     k_GetProcessHeap },
    { "GetCommandLineA",    k_GetCommandLineA },
    { "GetCurrentProcess",  k_GetCurrentProcess },
    { "GetCurrentProcessId",k_GetCurrentProcessId },
    { "GetCurrentThreadId", k_GetCurrentThreadId },
    { "ExitProcess",        k_ExitProcess },
    { "TerminateProcess",   k_TerminateProcess },
    { "FatalAppExitA",      k_FatalAppExitA },
    { "CreateProcessA",     k_CreateProcessA },
    { "GetExitCodeProcess", k_GetExitCodeProcess },
    { "MulDiv",             k_MulDiv },
    { "FormatMessageA",     k_FormatMessageA },
    { "OpenEventA",         k_OpenEventA },
    { "GetVersion",         k_GetVersion },
    { "GetVersionExA",      k_GetVersionExA },
    { "HeapCreate",         k_HeapCreate },
    { "HeapDestroy",        k_HeapDestroy },
    { "HeapAlloc",          k_HeapAlloc },
    { "HeapFree",           k_HeapFree },
    { "HeapReAlloc",        k_HeapReAlloc },
    { "HeapSize",           k_HeapSize },
    { "HeapValidate",       k_HeapValidate },
    { "LocalAlloc",         k_LocalAlloc },
    { "LocalFree",          k_LocalFree },
    { "LocalReAlloc",       k_LocalReAlloc },
    { "LocalLock",          k_LocalLock },
    { "LocalUnlock",        k_LocalUnlock },
    { "LocalSize",          k_LocalSize },
    { "GlobalAlloc",        k_GlobalAlloc },
    { "GlobalFree",         k_GlobalFree },
    { "GlobalReAlloc",      k_GlobalReAlloc },
    { "GlobalLock",         k_GlobalLock },
    { "GlobalUnlock",       k_GlobalUnlock },
    { "GlobalSize",         k_GlobalSize },
    { "GlobalHandle",       k_GlobalHandle },
    { "VirtualAlloc",       k_VirtualAlloc },
    { "VirtualFree",        k_VirtualFree },
    { "VirtualProtect",     k_VirtualProtect },
    { "VirtualQuery",       k_VirtualQuery },
    { "IsBadReadPtr",       k_IsBadReadPtr },
    { "IsBadWritePtr",      k_IsBadWritePtr },
    { "IsBadCodePtr",       k_IsBadCodePtr },
    { "FlushInstructionCache", k_FlushInstructionCache },
    { "IsProcessorFeaturePresent", k_IsProcessorFeaturePresent },
    { "GetTickCount",       k_GetTickCount },
    { "QueryPerformanceFrequency", k_QueryPerformanceFrequency },
    { "QueryPerformanceCounter",   k_QueryPerformanceCounter },
    { "Sleep",              k_Sleep },
    { "SleepEx",            k_SleepEx },
    { "GetLastError",       k_GetLastError },
    { "SetLastError",       k_SetLastError },
    { "OutputDebugStringA", k_OutputDebugStringA },
    { "lstrlenA",           k_lstrlenA },
    { "lstrlenW",           k_lstrlenW },
    { "lstrcpyA",           k_lstrcpyA },
    { "lstrcpynA",          k_lstrcpynA },
    { "lstrcatA",           k_lstrcatA },
    { "lstrcmpA",           k_lstrcmpA },
    { "lstrcmpiA",          k_lstrcmpiA },
    { "GetStartupInfoA",    k_GetStartupInfoA },
    { "InitializeCriticalSection", k_InitializeCriticalSection },
    { "DeleteCriticalSection",     k_DeleteCriticalSection },
    { "EnterCriticalSection",      k_EnterCriticalSection },
    { "LeaveCriticalSection",      k_LeaveCriticalSection },
    { "TryEnterCriticalSection",   k_TryEnterCriticalSection },
    { "InterlockedIncrement",      k_InterlockedIncrement },
    { "InterlockedDecrement",      k_InterlockedDecrement },
    { "InterlockedExchange",       k_InterlockedExchange },
    { "InterlockedExchangeAdd",    k_InterlockedExchangeAdd },
    { "InterlockedCompareExchange",k_InterlockedCompareExchange },
    { "CreateEventA",       k_CreateEventA },
    { "SetEvent",           k_SetEvent },
    { "ResetEvent",         k_ResetEvent },
    { "PulseEvent",         k_PulseEvent },
    { "CreateMutexA",       k_CreateMutexA },
    { "OpenMutexA",         k_OpenMutexA },
    { "ReleaseMutex",       k_ReleaseMutex },
    { "CreateSemaphoreA",   k_CreateSemaphoreA },
    { "ReleaseSemaphore",   k_ReleaseSemaphore },
    { "WaitForSingleObject",   k_WaitForSingleObject },
    { "WaitForSingleObjectEx", k_WaitForSingleObjectEx },
    { "WaitForMultipleObjects", k_WaitForMultipleObjects },
    { "TlsAlloc",           k_TlsAlloc },
    { "TlsFree",            k_TlsFree },
    { "TlsGetValue",        k_TlsGetValue },
    { "TlsSetValue",        k_TlsSetValue },
    { "AllocConsole",       k_ret1_0 },
    { "FreeConsole",        k_ret1_0 },
    { "GetConsoleMode",     k_GetConsoleMode },
    { "SetConsoleMode",     k_ret1_2 },
    { "SetConsoleCtrlHandler", k_ret1_2 },
    { "GetNumberOfConsoleInputEvents", k_GetNumberOfConsoleInputEvents },
    { "PeekConsoleInputA",  k_fail_4 },
    { "ReadConsoleInputA",  k_fail_4 },
    { "WriteConsoleA",      k_WriteConsoleA },
    { "SetupComm",          k_fail_3 },
    { "PurgeComm",          k_fail_2 },
    { "ClearCommBreak",     k_fail_1 },
    { "SetCommBreak",       k_fail_1 },
    { "ClearCommError",     k_fail_3 },
    { "EscapeCommFunction", k_fail_2 },
    { "GetCommMask",        k_fail_2 },
    { "GetCommModemStatus", k_fail_2 },
    { "GetCommState",       k_fail_2 },
    { "SetCommState",       k_fail_2 },
    { "SetCommTimeouts",    k_fail_2 },
    { "DeviceIoControl",    k_fail_8 },
    { "GetOverlappedResult",k_fail_4 },
    { "SetPriorityClass",   k_ret1_2 },
    { "SetErrorMode",       k_ret1_1 },
    { 0, 0 }
};
