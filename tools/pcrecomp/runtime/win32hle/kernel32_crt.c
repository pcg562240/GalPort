/*
 * kernel32_crt.c - the KERNEL32 imports an MSVC C runtime calls on its way from
 * the PE entry point to WinMain and in its locale functions: std handles, the
 * ANSI codepage and locale queries, the environment block, MultiByte/WideChar
 * conversion, the SEH hooks, and threads. Surfaced by running real titles
 * under the permissive host (Fury³ first, then Tiberian Sun).
 *
 * The wide-character locale calls (LCMapStringW, GetStringTypeW, ...) fail
 * with ERROR_CALL_NOT_IMPLEMENTED, as on Windows 95: an MSVC CRT then takes
 * its ANSI paths, which are implemented here for codepage 1252.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#ifdef __ANDROID__
#include <sys/resource.h>
#if !defined(__APPLE__)
#include <sys/syscall.h>
#endif
extern void ap_android_on_worker_thread(int worker_tid) __attribute__((weak));
extern void ap_android_on_worker_thread_exit(int worker_tid) __attribute__((weak));
extern int  ap_android_on_worker_prespawn(uint64_t *out_session_epoch) __attribute__((weak));
extern void ap_android_on_worker_prespawn_abort(uint64_t session_epoch) __attribute__((weak));
extern int  ap_android_on_worker_session_enter(int worker_tid, uint64_t session_epoch, int had_prespawn) __attribute__((weak));
extern void ap_android_on_worker_session_exit(int worker_tid, uint64_t session_epoch, int had_prespawn, int entered) __attribute__((weak));
extern int  ap_android_is_session_stopping(uint64_t session_epoch) __attribute__((weak));
#endif
#include "win32hle.h"
#include <iconv.h>
#include <errno.h>

#define ERROR_INSUFFICIENT_BUFFER  122u
#define ERROR_CALL_NOT_IMPLEMENTED 120u
#define ERROR_INVALID_PARAMETER     87u
#define ERROR_NO_UNICODE_TRANSLATION 1113u
#undef LCMAP_LOWERCASE
#undef LCMAP_UPPERCASE
#undef LCMAP_SORTKEY
#define LCMAP_LOWERCASE 0x00000100u
#define LCMAP_UPPERCASE 0x00000200u
#define LCMAP_SORTKEY   0x00000400u

/* --- threads ---
 * A guest thread runs lifted code, so it enters through hle_call_guest, which
 * takes the machine and gives the thread its own guest stack + TIB. The lifted
 * start routine is stdcall with one argument (lpParameter). */
/* A thread's handle object: how many ResumeThreads it still waits for
 * (CREATE_SUSPENDED), and once it has ended, its exit code, so a wait on the
 * handle returns. Never freed: CloseHandle can come while it still runs. */
struct thread_arg {
    uint32_t start, param, tid;
    int suspend, term, done, refs;
    uint32_t code;
    uint64_t session_epoch;
    int prespawn_tracked;
    int worker_entered;
    int worker_cleaned;
    int worker_os_tid;
};
#ifdef __ANDROID__
static inline int gp_crt_worker_os_tid(void) {
#if defined(__APPLE__)
    uintptr_t p = (uintptr_t)pthread_self();
    int tid = (int)((p >> 4) & 0x7fffffffU);
    return tid > 0 ? tid : 1;
#elif defined(__BIONIC__)
    return (int)gettid();
#else
    return (int)syscall(__NR_gettid);
#endif
}
#endif
static __thread struct thread_arg *t_self;
static void thread_unref(void *p) {
    struct thread_arg *a=p;
    if (__atomic_sub_fetch(&a->refs,1,__ATOMIC_ACQ_REL)==0) free(a);
}
static inline int gp_crt_should_abort_suspend(struct thread_arg *a) {
#ifdef __ANDROID__
    if (a && (a->prespawn_tracked || a->session_epoch != 0) &&
        ap_android_is_session_stopping && ap_android_is_session_stopping(a->session_epoch)) {
        __atomic_store_n(&a->term, 1, __ATOMIC_RELEASE);
        return 1;
    }
#else
    (void)a;
#endif
    return 0;
}
static void thread_finish(void *p) {
    struct thread_arg *a = (struct thread_arg *)p;
    hle_thread_context_release();
    t_self = NULL;
    __atomic_store_n(&a->done, 1, __ATOMIC_RELEASE);
    hle_wait_notify();
#ifdef __ANDROID__
    /* Release session safety credential ONLY AFTER final context/waiter cleanup completes (v2.1.4 / T01.5) */
    if (__atomic_exchange_n(&a->worker_cleaned, 1, __ATOMIC_ACQ_REL) == 0) {
        int os_tid = a->worker_os_tid ? a->worker_os_tid : gp_crt_worker_os_tid();
        int entered = __atomic_load_n(&a->worker_entered, __ATOMIC_ACQUIRE);
        if (ap_android_on_worker_session_exit) {
            if (a->prespawn_tracked || entered != 0) {
                ap_android_on_worker_session_exit(os_tid, a->session_epoch, a->prespawn_tracked, entered);
            }
        } else if (entered > 0 && ap_android_on_worker_thread_exit) {
            ap_android_on_worker_thread_exit(os_tid);
        }
    }
#endif
    thread_unref(a);
}
void hle_thread_wait_suspended(void) {
    struct thread_arg *a = t_self;
    if (!a) return;
    while (__atomic_load_n(&a->suspend, __ATOMIC_ACQUIRE) > 0 &&
           !__atomic_load_n(&a->term, __ATOMIC_ACQUIRE)) {
        if (gp_crt_should_abort_suspend(a)) break;
        usleep(1000);
    }
}
void hle_thread_exit_if_terminated(void) {
    struct thread_arg *a = t_self;
    if (a && __atomic_load_n(&a->term, __ATOMIC_ACQUIRE)) {
        hle_thread_context_release();
        pthread_exit(NULL);
    }
}
static void *thread_trampoline(void *p) {
    struct thread_arg *a = (struct thread_arg *)p;
    int was_initially_suspended = (__atomic_load_n(&a->suspend, __ATOMIC_ACQUIRE) > 0);
    (void)was_initially_suspended;
    pthread_cleanup_push(thread_finish,a);
#ifdef __ANDROID__
    (void)setpriority(PRIO_PROCESS, 0, -6);
    {
        int os_tid = gp_crt_worker_os_tid();
        a->worker_os_tid = os_tid;
        if (ap_android_on_worker_session_enter) {
            if (ap_android_on_worker_session_enter(os_tid, a->session_epoch, a->prespawn_tracked)) {
                __atomic_store_n(&a->worker_entered, 1, __ATOMIC_RELEASE);
            } else {
                __atomic_store_n(&a->worker_entered, -1, __ATOMIC_RELEASE);
                __atomic_store_n(&a->term, 1, __ATOMIC_RELEASE);
            }
        } else if (ap_android_on_worker_thread) {
            ap_android_on_worker_thread(os_tid);
            __atomic_store_n(&a->worker_entered, 1, __ATOMIC_RELEASE);
        }
    }
#endif
    hle_thread_id_adopt(a->tid);                     /* the id CreateThread gave out (PostThreadMessageA) */
    t_self = a;
    while (__atomic_load_n(&a->suspend,__ATOMIC_ACQUIRE) > 0 &&
           !__atomic_load_n(&a->term,__ATOMIC_ACQUIRE)) {
        if (gp_crt_should_abort_suspend(a)) break;
        usleep(1000);
    }
#ifdef __ANDROID__
    if ((a->prespawn_tracked || a->session_epoch != 0) && was_initially_suspended &&
        ap_android_is_session_stopping && ap_android_is_session_stopping(a->session_epoch)) {
        __atomic_store_n(&a->term, 1, __ATOMIC_RELEASE);
    }
#endif
    if (!__atomic_load_n(&a->term,__ATOMIC_ACQUIRE)) {
        uint32_t args[1] = { a->param };
        a->code = hle_call_guest(a->start, 1, args);
    }
    pthread_cleanup_pop(1);
    return NULL;
}
static void k_CreateThread(void) {             /* (sa, stack, start, param, flags, &tid) */
    hle_handle_set_closer(HLE_H_THREAD,thread_unref);
    struct thread_arg *a = (struct thread_arg *)calloc(1, sizeof *a);
    if (!a) RET(0,6);
    a->refs=1; /* running native thread; shared handle object adds another */
    a->start = A32(2); a->param = A32(3); a->suspend = (A32(4) & 4) != 0;   /* CREATE_SUSPENDED */
#ifdef __ANDROID__
    if (ap_android_on_worker_prespawn) {
        if (!ap_android_on_worker_prespawn(&a->session_epoch)) {
            thread_unref(a);
            RET(0, 6);
        }
        a->prespawn_tracked = 1;
    }
#endif
    a->tid = hle_thread_id_new();
    uint32_t h = hle_handle_alloc(HLE_H_THREAD, a);
    if (h) __atomic_add_fetch(&a->refs,1,__ATOMIC_RELAXED);
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    (void)pthread_attr_setstacksize(&attr, 8u * 1024u * 1024u); /* Android Bionic default is only 1 MiB */
    int rc = h ? pthread_create(&t, &attr, thread_trampoline, a) : -1;
    pthread_attr_destroy(&attr);
    if (!h || rc != 0) {
#ifdef __ANDROID__
        if (a->prespawn_tracked && ap_android_on_worker_prespawn_abort) {
            ap_android_on_worker_prespawn_abort(a->session_epoch);
            a->prespawn_tracked = 0;
        }
#endif
        if (h) hle_handle_close(h);
        thread_unref(a);
        RET(0, 6);
    }
    pthread_detach(t);
    uint32_t ptid = A32(5); if (ptid) MEM32(ptid) = a->tid;
    RET(h, 6);
}
static void k_SuspendThread(void) {
    struct thread_arg *a = (struct thread_arg *)hle_handle_obj(A32(0), HLE_H_THREAD);
    if (!a) RET(0xFFFFFFFFu, 1);
    int prev = __atomic_fetch_add(&a->suspend, 1, __ATOMIC_ACQ_REL);
    RET((uint32_t)prev, 1);
}
static void k_ResumeThread(void) {
    struct thread_arg *a = (struct thread_arg *)hle_handle_obj(A32(0), HLE_H_THREAD);
    if (!a) RET(0xFFFFFFFFu, 1);
    int prev = __atomic_load_n(&a->suspend,__ATOMIC_ACQUIRE);
    if (prev > 0) __atomic_sub_fetch(&a->suspend,1,__ATOMIC_RELEASE);
    RET((uint32_t)prev, 1);
}
static void k_TerminateThread(void) {          /* (hThread, dwExitCode) */
    struct thread_arg *a = (struct thread_arg *)hle_handle_obj(A32(0), HLE_H_THREAD);
    uint32_t code = A32(1);
    if (!a) RET(0, 2);
    if (a == t_self) {
        a->code = code;
        hle_thread_context_release();
        pthread_exit(NULL);
    }
    __atomic_add_fetch(&a->refs, 1, __ATOMIC_RELAXED);
    a->code = code;
    __atomic_store_n(&a->term, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&a->suspend, 0, __ATOMIC_RELEASE);
    hle_wait_notify();
    if (!__atomic_load_n(&a->done, __ATOMIC_ACQUIRE)) {
        hle_block_begin();
        for (int i = 0; i < 400 && !__atomic_load_n(&a->done, __ATOMIC_ACQUIRE); i++) {
            hle_wait_notify();
            usleep(500);
        }
        hle_block_end();
    }
    thread_unref(a);
    RET(1, 2);
}
/* ExitThread from lifted code: the machine is given up first (the thread
 * will never hand it back), then the thread ends where it stands. */
static void k_ExitThread(void) {
    if (t_self) t_self->code = A32(0);
    hle_thread_context_release();
    pthread_exit(NULL);
}
static void k_GetExitCodeThread(void) {        /* (h, &code) */
    struct thread_arg *a = (struct thread_arg *)hle_handle_obj(A32(0), HLE_H_THREAD);
    if (A32(1)) MEM32(A32(1)) = a && __atomic_load_n(&a->done, __ATOMIC_ACQUIRE) ? a->code : 259u;   /* STILL_ACTIVE */
    RET(a != NULL, 2);
}
int hle_thread_done(uint32_t h) {
    struct thread_arg *a = (struct thread_arg *)hle_handle_obj(h, HLE_H_THREAD);
    return a && __atomic_load_n(&a->done, __ATOMIC_ACQUIRE);
}
static void k_SetThreadPriority(void) { RET(1, 2); }
static void k_GetThreadPriority(void) { RET(0, 1); }
static void k_GetCurrentThread(void)  { RET(0xFFFFFFFEu, 0); }

/* --- standard handles --- */
static void k_GetStdHandle(void) {                 /* (nStdHandle) -10..-12 */
    uint32_t n = A32(0);
    RET(n == 0xFFFFFFF6u ? 0x11u : n == 0xFFFFFFF5u ? 0x12u : 0x13u, 1); /* IN/OUT/ERR */
}
static void k_SetStdHandle(void) { RET(1, 2); }
static void k_SetHandleCount(void){ RET(A32(0), 1); }

/* --- codepages --- */
static void k_GetACP(void)  { RET(936u, 0); }     /* 简体中文（汉化版） */
static void k_GetOEMCP(void){ RET(936u, 0); }
static void k_IsValidCodePage(void) { uint32_t cp = A32(0); RET(cp == 1252u || cp == 437u || cp == 0u || cp == 1u || cp == 932u || cp == 936u, 1); }
static void k_GetCPInfo(void) {                    /* (cp, &CPINFO) */
    uint32_t cp = A32(0);
    uint8_t *ci = (uint8_t *)APTR(1);
    if (!ci) { hle_set_last_error(ERROR_INVALID_PARAMETER); RET(0, 2); }
    memset(ci, 0, 20);
    ci[4] = (uint8_t)'?';
    if (cp == 0u || cp == 1u || cp == 936u || cp == 54936u) {
        *(uint32_t *)ci = 2u;
        ci[6] = 0x81u; ci[7] = 0xFEu;
    } else if (cp == 932u) {
        *(uint32_t *)ci = 2u;
        ci[6] = 0x81u; ci[7] = 0x9Fu;
        ci[8] = 0xE0u; ci[9] = 0xFCu;
    } else {
        *(uint32_t *)ci = 1u;
    }
    RET(1, 2);
}

/* Character types of Windows-1252 (CT_CTYPE1). */
#define C1_UPPER 0x01u
#define C1_LOWER 0x02u
#define C1_DIGIT 0x04u
#define C1_SPACE 0x08u
#define C1_PUNCT 0x10u
#define C1_CNTRL 0x20u
#define C1_BLANK 0x40u
#define C1_XDIGIT 0x80u
#define C1_ALPHA 0x100u
static uint16_t ctype1(uint8_t c) {
    uint16_t t = 0;
    if (c < 0x20 || c == 0x7F) t |= C1_CNTRL;
    if (c == ' ' || c == '\t') t |= C1_BLANK;
    if ((c >= 9 && c <= 13) || c == ' ') t |= C1_SPACE;
    if (c >= '0' && c <= '9') t |= C1_DIGIT | C1_XDIGIT;
    if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) t |= C1_XDIGIT;
    if ((c >= 'A' && c <= 'Z') || (c >= 0xC0 && c <= 0xDE && c != 0xD7) || c == 0x8A || c == 0x8C || c == 0x8E || c == 0x9F)
        t |= C1_UPPER | C1_ALPHA;
    else if ((c >= 'a' && c <= 'z') || (c >= 0xDF && c != 0xF7) || c == 0x9A || c == 0x9C || c == 0x9E || c == 0x83 || c == 0xAA || c == 0xB5 || c == 0xBA)
        t |= C1_LOWER | C1_ALPHA;
    else if (c > 0x20 && c != 0x7F && !(t & C1_DIGIT) && c != 0x81 && c != 0x8D && c != 0x8F && c != 0x90 && c != 0x9D)
        t |= C1_PUNCT;
    if (c == 0xA0) t = C1_SPACE | C1_BLANK;
    return t;
}
static uint8_t lower1252(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return (uint8_t)(c + 32);
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return (uint8_t)(c + 32);
    if (c == 0x8A || c == 0x8C || c == 0x8E) return (uint8_t)(c + 16);
    if (c == 0x9F) return 0xFF;
    return c;
}
static uint8_t upper1252(uint8_t c) {
    if (c >= 'a' && c <= 'z') return (uint8_t)(c - 32);
    if (c >= 0xE0 && c <= 0xFE && c != 0xF7) return (uint8_t)(c - 32);
    if (c == 0x9A || c == 0x9C || c == 0x9E) return (uint8_t)(c - 16);
    if (c == 0xFF) return 0x9F;
    return c;
}

/* GetStringTypeA(lcid, type, src, n, out) */
static void k_GetStringTypeA(void) {
    uint32_t type = A32(1);
    const uint8_t *src = (const uint8_t *)APTR(2);
    int n = (int)A32(3);
    uint16_t *out = (uint16_t *)APTR(4);
    if (!src || !out) { hle_set_last_error(ERROR_INVALID_PARAMETER); RET(0, 5); }
    if (n < 0) n = (int)strlen((const char *)src) + 1;
    for (int i = 0; i < n; i++) out[i] = type == 1 ? ctype1(src[i]) : 0;
    RET(1, 5);
}
static void k_GetStringTypeExA(void) {             /* (lcid, type, src, n, out): same as A */
    uint32_t type = A32(1);
    const uint8_t *src = (const uint8_t *)APTR(2);
    int n = (int)A32(3);
    uint16_t *out = (uint16_t *)APTR(4);
    if (n < 0) n = (int)strlen((const char *)src) + 1;
    for (int i = 0; i < n; i++) out[i] = type == 1 ? ctype1(src[i]) : 0;
    RET(1, 5);
}

#include <wchar.h>
static uint32_t u16_len(const uint16_t *s) {
    uint32_t n = 0;
    while (s[n]) n++;
    return n;
}
static void k_GetStringTypeW_krkrz(void) {
    /* BOOL WINAPI GetStringTypeW(DWORD dwInfoType, LPCWSTR lpSrcStr, int cchSrc, LPWORD lpCharType) */
    uint32_t type = A32(0), src = A32(1);
    int32_t n_in = (int32_t)A32(2);
    uint32_t out = A32(3);
    if (src < 0x10000u || out < 0x10000u || n_in == 0) {
        hle_set_last_error(ERROR_INVALID_PARAMETER);
        RET(0, 4);
    }
    const uint16_t *s = (const uint16_t *)hle_ptr(src);
    uint16_t *o = (uint16_t *)hle_ptr(out);
    uint32_t n = (n_in < 0) ? (u16_len(s) + 1u) : (uint32_t)n_in;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = s[i];
        uint16_t t = 0;
        if (type == 1u) { /* CT_CTYPE1 */
            if (c < 0x20u || c == 0x7Fu) t |= C1_CNTRL;
            if (c == ' ' || c == '\t' || c == 0x3000u) t |= C1_BLANK;
            if ((c >= 9u && c <= 13u) || c == ' ' || c == 0x3000u) t |= C1_SPACE;
            if (c >= '0' && c <= '9') t |= C1_DIGIT | C1_XDIGIT;
            if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) t |= C1_XDIGIT;
            if (c >= 'A' && c <= 'Z') t |= C1_UPPER | C1_ALPHA;
            else if (c >= 'a' && c <= 'z') t |= C1_LOWER | C1_ALPHA;
            else if (c < 0x80u && c > 0x20u && c != 0x7Fu && !(t & C1_DIGIT)) t |= C1_PUNCT;
            else if (c >= 0x80u && !(t & C1_SPACE)) t |= C1_ALPHA;
        }
        o[i] = t;
    }
    RET(1, 4);
}
static void k_LCMapStringW_krkrz(void) {
    /* int WINAPI LCMapStringW(LCID Locale, DWORD dwMapFlags, LPCWSTR lpSrcStr, int cchSrc, LPWSTR lpDestStr, int cchDest) */
    uint32_t flags = A32(1), src = A32(2);
    int32_t slen = (int32_t)A32(3);
    uint32_t dst = A32(4);
    int32_t dcap = (int32_t)A32(5);
    if (src < 0x10000u || slen == 0 || dcap < 0) {
        hle_set_last_error(ERROR_INVALID_PARAMETER);
        RET(0, 6);
    }
    const uint16_t *sp = (const uint16_t *)hle_ptr(src);
    uint32_t n = (slen < 0) ? (u16_len(sp) + 1u) : (uint32_t)slen;
    if (dcap == 0) RET(n, 6);
    if (dst < 0x10000u || (uint32_t)dcap < n) {
        hle_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        RET(0, 6);
    }
    uint16_t *dp = (uint16_t *)hle_ptr(dst);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = sp[i];
        if (flags & LCMAP_LOWERCASE) {
            if (c >= 'A' && c <= 'Z') c += 32u;
        } else if (flags & (LCMAP_UPPERCASE | LCMAP_SORTKEY)) {
            if (c >= 'a' && c <= 'z') c -= 32u;
        }
        dp[i] = (uint16_t)c;
    }
    RET(n, 6);
}
static void k_CompareStringW_krkrz(void) {
    uint32_t fl = A32(1), a = A32(2);
    int32_t an_in = (int32_t)A32(3);
    uint32_t b = A32(4);
    int32_t bn_in = (int32_t)A32(5);
    if (a < 0x10000u || b < 0x10000u) { hle_set_last_error(ERROR_INVALID_PARAMETER); RET(0, 6); }
    const uint16_t *pa = (const uint16_t *)hle_ptr(a), *pb = (const uint16_t *)hle_ptr(b);
    uint32_t na = (an_in < 0) ? u16_len(pa) : (uint32_t)an_in;
    uint32_t nb = (bn_in < 0) ? u16_len(pb) : (uint32_t)bn_in;
    uint32_t m = na < nb ? na : nb;
    for (uint32_t i = 0; i < m; i++) {
        uint32_t ca = pa[i], cb = pb[i];
        if (fl & 1u) { /* NORM_IGNORECASE */
            if (ca >= 'A' && ca <= 'Z') ca += 32u;
            if (cb >= 'A' && cb <= 'Z') cb += 32u;
        }
        if (ca != cb) RET(ca < cb ? 1u : 3u, 6);
    }
    RET(na < nb ? 1u : na > nb ? 3u : 2u, 6);   /* CSTR_LESS_THAN=1, CSTR_EQUAL=2, CSTR_GREATER_THAN=3 */
}

__attribute__((unused)) static void k_not_implemented_4(void) { hle_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); RET(0, 4); }
__attribute__((unused)) static void k_not_implemented_6(void) { hle_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); RET(0, 6); }

/* LCMapStringA(lcid, flags, src, srcN, dst, dstN): case mapping; a sort key
 * (LCMAP_SORTKEY) is the upper-cased string, which orders the same for
 * ASCII. */
static void k_LCMapStringA(void) {
    uint32_t fl = A32(1);
    const uint8_t *src = (const uint8_t *)APTR(2);
    int n = (int)A32(3), dn = (int)A32(5);
    uint8_t *dst = (uint8_t *)APTR(4);
    if (!src) { hle_set_last_error(ERROR_INVALID_PARAMETER); RET(0, 6); }
    if (n < 0) n = (int)strlen((const char *)src) + 1;
    if (!dn) RET((uint32_t)n, 6);
    if (dn < n) { hle_set_last_error(ERROR_INSUFFICIENT_BUFFER); RET(0, 6); }
    for (int i = 0; i < n; i++)
        dst[i] = fl & 0x100u ? lower1252(src[i]) : (fl & 0x600u) ? upper1252(src[i]) : src[i];
    RET((uint32_t)n, 6);
}
/* CompareStringA(lcid, flags, a, an, b, bn) -> 1 less, 2 equal, 3 greater */
static void k_CompareStringA(void) {
    uint32_t fl = A32(1);
    const uint8_t *a = (const uint8_t *)APTR(2), *b = (const uint8_t *)APTR(4);
    int an = (int)A32(3), bn = (int)A32(5);
    if (an < 0) an = (int)strlen((const char *)a);
    if (bn < 0) bn = (int)strlen((const char *)b);
    int i = 0;
    for (; i < an && i < bn; i++) {
        int x = fl & 1u ? lower1252(a[i]) : a[i], y = fl & 1u ? lower1252(b[i]) : b[i];
        if (x != y) RET(x < y ? 1u : 3u, 6);
    }
    RET(an < bn ? 1u : an > bn ? 3u : 2u, 6);
}

/* --- locale: English (United States) --- */
static const char *const g_day[] = { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" };
static const char *const g_mon[] = { "January", "February", "March", "April", "May", "June", "July", "August",
                                     "September", "October", "November", "December" };
static const char *locale_info(uint32_t t, char *tmp) {
    t &= 0x0FFFFFFFu;                                   /* NOUSEROVERRIDE, RETURN_NUMBER */
    if (t >= 0x2A && t <= 0x30) return g_day[t - 0x2A];
    if (t >= 0x31 && t <= 0x37) { snprintf(tmp, 8, "%.3s", g_day[t - 0x31]); return tmp; }
    if (t >= 0x38 && t <= 0x43) return g_mon[t - 0x38];
    if (t >= 0x44 && t <= 0x4F) { snprintf(tmp, 8, "%.3s", g_mon[t - 0x44]); return tmp; }
    switch (t) {
    case 0x01: return "0409";                 /* ILANGUAGE */
    case 0x02: return "English";              /* SLANGUAGE */
    case 0x03: return "ENU";                  /* SABBREVLANGNAME */
    case 0x04: return "English";              /* SNATIVELANGNAME */
    case 0x05: return "1";                    /* ICOUNTRY */
    case 0x06: return "United States";        /* SCOUNTRY */
    case 0x07: return "USA";                  /* SABBREVCTRYNAME */
    case 0x08: return "United States";        /* SNATIVECTRYNAME */
    case 0x09: return "0409";                 /* IDEFAULTLANGUAGE */
    case 0x0A: return "1";                    /* IDEFAULTCOUNTRY */
    case 0x0B: return "437";                  /* IDEFAULTCODEPAGE */
    case 0x0C: return ",";                    /* SLIST */
    case 0x0D: return "1";                    /* IMEASURE */
    case 0x0E: return ".";                    /* SDECIMAL */
    case 0x0F: return ",";                    /* STHOUSAND */
    case 0x10: return "3;0";                  /* SGROUPING */
    case 0x11: return "2";                    /* IDIGITS */
    case 0x12: return "1";                    /* ILZERO */
    case 0x14: return "$";                    /* SCURRENCY */
    case 0x15: return "USD";                  /* SINTLSYMBOL */
    case 0x16: return ".";                    /* SMONDECIMALSEP */
    case 0x17: return ",";                    /* SMONTHOUSANDSEP */
    case 0x18: return "3;0";                  /* SMONGROUPING */
    case 0x19: return "2";                    /* ICURRDIGITS */
    case 0x1A: return "2";                    /* IINTLCURRDIGITS */
    case 0x1B: return "0";                    /* ICURRENCY */
    case 0x1C: return "0";                    /* INEGCURR */
    case 0x1D: return "/";                    /* SDATE */
    case 0x1E: return ":";                    /* STIME */
    case 0x1F: return "M/d/yyyy";             /* SSHORTDATE */
    case 0x20: return "dddd, MMMM dd, yyyy";  /* SLONGDATE */
    case 0x21: return "0";                    /* IDATE */
    case 0x22: return "0";                    /* ILDATE */
    case 0x23: return "0";                    /* ITIME: 12-hour */
    case 0x24: return "0";                    /* ICENTURY */
    case 0x25: return "0";                    /* ITLZERO */
    case 0x26: return "0";                    /* IDAYLZERO */
    case 0x27: return "0";                    /* IMONLZERO */
    case 0x28: return "AM";                   /* S1159 */
    case 0x29: return "PM";                   /* S2359 */
    case 0x50: return "";                     /* SPOSITIVESIGN */
    case 0x51: return "-";                    /* SNEGATIVESIGN */
    case 0x1001: return "English";            /* SENGLANGUAGE */
    case 0x1002: return "United States";      /* SENGCOUNTRY */
    case 0x1003: return "h:mm:ss tt";         /* STIMEFORMAT */
    case 0x1004: return "1252";               /* IDEFAULTANSICODEPAGE */
    case 0x1009: return "1";                  /* IDEFAULTEBCDICCODEPAGE.. near enough */
    case 0x100C: return "0";                  /* IFIRSTDAYOFWEEK */
    case 0x59: return "en";                   /* SISO639LANGNAME */
    case 0x5A: return "US";                   /* SISO3166CTRYNAME */
    default: return NULL;
    }
}
static void k_GetLocaleInfoA(void) {               /* (lcid, type, buf, n) */
    char tmp[16];
    const char *v = locale_info(A32(1), tmp);
    char *buf = ASTR(2);
    int n = (int)A32(3), len;
    if (!v) { hle_set_last_error(ERROR_INVALID_PARAMETER); RET(0, 4); }
    len = (int)strlen(v) + 1;
    if (A32(1) & 0x20000000u) {                    /* LOCALE_RETURN_NUMBER: a DWORD */
        if (n < 4) RET(2, 4);
        MEM32(A32(2)) = (uint32_t)strtoul(v, NULL, 10);
        RET(2, 4);
    }
    if (!n) RET((uint32_t)len, 4);
    if (n < len) { hle_set_last_error(ERROR_INSUFFICIENT_BUFFER); RET(0, 4); }
    memcpy(buf, v, (size_t)len);
    RET((uint32_t)len, 4);
}
static void k_GetUserDefaultLCID(void)   { RET(0x0409u, 0); }
static void k_GetSystemDefaultLCID(void) { RET(0x0409u, 0); }
static void k_GetUserDefaultLangID(void) { RET(0x0409u, 0); }
static void k_GetThreadLocale(void)      { RET(0x0409u, 0); }
static void k_IsValidLocale(void)        { RET(A32(0) == 0x0409u || A32(0) == 0x0400u || A32(0) == 0x0800u ? 1u : 0u, 2); }
/* EnumSystemLocalesA(proc, flags): the one locale, to the guest's callback. */
static void k_EnumSystemLocalesA(void) {
    static uint32_t loc;
    if (!loc) loc = hle_guest_strdup("00000409");
    uint32_t a[1] = { loc };
    if (A32(0)) hle_call_guest(A32(0), 1, a);
    RET(1, 2);
}

/* GetDateFormatA / GetTimeFormatA (lcid, flags, &SYSTEMTIME or NULL, fmt, buf, n):
 * the picture strings a game passes (or the locale's default). */
static int fmt_picture(const char *f, const uint16_t *st, char *out, int cap) {
    int k = 0;
    while (*f && k < cap - 1) {
        char c = *f;
        int run = 1;
        while (f[run] == c) run++;
        char tmp[64] = "";
        if (c == '\'') {                                /* quoted literal */
            const char *e = strchr(f + 1, '\'');
            int l = e ? (int)(e - f - 1) : (int)strlen(f + 1);
            snprintf(tmp, sizeof tmp, "%.*s", l, f + 1);
            run = l + (e ? 2 : 1);
        } else if (c == 'y') snprintf(tmp, sizeof tmp, run >= 3 ? "%04u" : "%02u", run >= 3 ? st[0] : st[0] % 100);
        else if (c == 'M') {
            if (run >= 4) snprintf(tmp, sizeof tmp, "%s", g_mon[(st[1] + 11) % 12]);
            else if (run == 3) snprintf(tmp, sizeof tmp, "%.3s", g_mon[(st[1] + 11) % 12]);
            else snprintf(tmp, sizeof tmp, run == 2 ? "%02u" : "%u", st[1]);
        } else if (c == 'd') {
            if (run >= 4) snprintf(tmp, sizeof tmp, "%s", g_day[(st[2] + 6) % 7]);
            else if (run == 3) snprintf(tmp, sizeof tmp, "%.3s", g_day[(st[2] + 6) % 7]);
            else snprintf(tmp, sizeof tmp, run == 2 ? "%02u" : "%u", st[3]);
        } else if (c == 'h') snprintf(tmp, sizeof tmp, run == 2 ? "%02u" : "%u", st[4] % 12 ? st[4] % 12 : 12);
        else if (c == 'H') snprintf(tmp, sizeof tmp, run == 2 ? "%02u" : "%u", st[4]);
        else if (c == 'm') snprintf(tmp, sizeof tmp, run == 2 ? "%02u" : "%u", st[5]);
        else if (c == 's') snprintf(tmp, sizeof tmp, run == 2 ? "%02u" : "%u", st[6]);
        else if (c == 't') snprintf(tmp, sizeof tmp, "%.*s", run == 1 ? 1 : 2, st[4] < 12 ? "AM" : "PM");
        else snprintf(tmp, sizeof tmp, "%.*s", run, f);
        for (const char *t = tmp; *t && k < cap - 1; t++) out[k++] = *t;
        f += run;
    }
    out[k] = 0;
    return k + 1;
}
static void now_systemtime(uint16_t *st) {
    time_t s = time(NULL);
    struct tm t;
    localtime_r(&s, &t);
    st[0] = (uint16_t)(t.tm_year + 1900), st[1] = (uint16_t)(t.tm_mon + 1), st[2] = (uint16_t)t.tm_wday;
    st[3] = (uint16_t)t.tm_mday, st[4] = (uint16_t)t.tm_hour, st[5] = (uint16_t)t.tm_min, st[6] = (uint16_t)t.tm_sec, st[7] = 0;
}
static void date_or_time(int is_time) {
    uint16_t now[8];
    const uint16_t *st = (const uint16_t *)APTR(2);
    if (!st) now_systemtime(now), st = now;
    const char *fmt = ASTR(3);
    if (!fmt) fmt = is_time ? "h:mm:ss tt" : (A32(1) & 2u) ? "dddd, MMMM dd, yyyy" : "M/d/yyyy";
    char out[256];
    int len = fmt_picture(fmt, st, out, sizeof out);
    int n = (int)A32(5);
    if (!n) RET((uint32_t)len, 6);
    if (n < len) { hle_set_last_error(ERROR_INSUFFICIENT_BUFFER); RET(0, 6); }
    memcpy(ASTR(4), out, (size_t)len);
    RET((uint32_t)len, 6);
}
static void k_GetDateFormatA(void) { date_or_time(0); }
static void k_GetTimeFormatA(void) { date_or_time(1); }

/* --- environment: the host's, filtered to nothing a game would misread --- */
/* The block the guest is handed (GetEnvironmentStrings), so in its memory. */
#define ENV_SIZE 4096u
static char *env_block(void) {
    static char *env;
    static const char init[] = "PATH=C:\\WINDOWS\\SYSTEM32;C:\\WINDOWS\0WINDIR=C:\\WINDOWS\0\0";
    if (!env) env = (char *)hle_alloc(ENV_SIZE), memcpy(env, init, sizeof init);
    return env;
}
#define g_env (env_block())
static size_t env_len(void) { size_t k = 0; while (g_env[k]) k += strlen(g_env + k) + 1; return k + 1; }
static void k_GetEnvironmentStrings(void)   { RETP(g_env, 0); }
/* 宽字符环境块：CRT 的 _setenvp 需要它，返回 0 会导致 R6009。
 * 从 ANSI 版（g_env）逐字节扩宽，只需要 ASCII 部分。 */
static uint32_t g_env_w_va;
static void k_GetEnvironmentStringsW(void)
{
    if (!g_env_w_va) {
        const char *a = g_env;
        g_env_w_va = hle_vm_reserve(0, 8192);
        if (!g_env_w_va) { RET(0, 0); }
        uint16_t *w = (uint16_t *)hle_ptr(g_env_w_va);
        uint32_t o = 0;
        if (a && a[0]) {
            for (uint32_t i = 0; i < 4000 && o < 4000; ) {
                if (a[i] == 0) {
                    w[o++] = 0;
                    if (a[i + 1] == 0) { w[o++] = 0; break; }
                    i++;
                } else {
                    w[o++] = (uint16_t)(unsigned char)a[i++];
                }
            }
            w[o] = 0;
        } else {
            w[0] = 0; w[1] = 0;
        }
    }
    RET(g_env_w_va, 0);
}
static void k_FreeEnvironmentStringsA(void) { RET(1, 1); }
static void k_FreeEnvironmentStringsW(void) { RET(1, 1); }
static void k_GetEnvironmentVariableA(void) {      /* (name, buf, n) */
    const char *name = ASTR(0);
    size_t nl = name ? strlen(name) : 0;
    for (size_t k = 0; name && g_env[k]; k += strlen(g_env + k) + 1)
        if (!strncasecmp(g_env + k, name, nl) && g_env[k + nl] == '=') {
            const char *v = g_env + k + nl + 1;
            uint32_t len = (uint32_t)strlen(v);
            if (len + 1 > A32(2)) RET(len + 1, 3);
            memcpy(ASTR(1), v, len + 1);
            RET(len, 3);
        }
    hle_set_last_error(203u);                       /* ERROR_ENVVAR_NOT_FOUND */
    RET(0, 3);
}
static void k_SetEnvironmentVariableA(void) {      /* (name, value or NULL) */
    const char *name = ASTR(0), *val = ASTR(1);
    char rebuilt[ENV_SIZE];
    size_t o = 0, nl = name ? strlen(name) : 0;
    for (size_t k = 0; g_env[k]; k += strlen(g_env + k) + 1)
        if (!(name && !strncasecmp(g_env + k, name, nl) && g_env[k + nl] == '=')) {
            size_t l = strlen(g_env + k) + 1;
            memcpy(rebuilt + o, g_env + k, l), o += l;
        }
    if (name && val && o + nl + strlen(val) + 3 < sizeof rebuilt)
        o += (size_t)sprintf(rebuilt + o, "%s=%s", name, val) + 1;
    rebuilt[o] = 0;
    memcpy(g_env, rebuilt, o + 1);
    (void)env_len;
    RET(1, 2);
}

/* --- unicode conversion: Windows-1252 is Latin-1 plus 0x80..0x9F --- */
static const uint16_t g_cp1252_hi[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178 };
static uint16_t to_wide(uint8_t c) { return c >= 0x80 && c < 0xA0 ? g_cp1252_hi[c - 0x80] : c; }
static int to_narrow(uint16_t w) {
    if (w < 0x80 || (w >= 0xA0 && w < 0x100)) return w;
    for (int i = 0; i < 32; i++) if (g_cp1252_hi[i] == w) return 0x80 + i;
    return -1;
}
static void k_MultiByteToWideChar(void)          /* (cp,fl,src,srcN,dst,dstN) */
{
    const uint8_t *src = (const uint8_t *)APTR(2);
    uint32_t flags = A32(1);
    int srcN = (int)A32(3), dstN = (int)A32(5);
    uint16_t *dst = (uint16_t *)APTR(4);
    int cp = (int)A32(0);
    if (!src || srcN == 0 || dstN < 0) { hle_set_last_error(ERROR_INVALID_PARAMETER); RET(0, 6); }
    int n = srcN < 0 ? (int)strlen((const char *)src) + 1 : srcN;

    /* CP_ACP(0)/CP_OEMCP(1) 与 932/936/54936/65001 走 iconv；其余保持原来的 1252 逐字节路径 */
    if (cp == 0 || cp == 1 || cp == 932 || cp == 936 || cp == 54936 || cp == 65001) {
        const char *enc = (cp == 65001) ? "UTF-8" : (cp == 932) ? "CP932" : "GBK";
        iconv_t cd = iconv_open("UTF-16LE", enc);
        if (cd != (iconv_t)-1) {
            if (!dstN) {
                size_t total_w = 0;
                char *in = (char *)src;
                size_t inb = (size_t)n;
                uint16_t tmp[256];
                int failed = 0;
                while (inb > 0) {
                    char *out = (char *)tmp;
                    size_t outb = sizeof tmp;
                    size_t r = iconv(cd, &in, &inb, &out, &outb);
                    total_w += (sizeof tmp - outb) / 2;
                    if (r != (size_t)-1) break;
                    if (errno == E2BIG) continue;
                    if (flags & 8u) { failed = 1; break; } /* MB_ERR_INVALID_CHARS */
                    total_w += 1;
                    in += 1;
                    inb -= 1;
                }
                iconv_close(cd);
                if (failed) { hle_set_last_error(ERROR_NO_UNICODE_TRANSLATION); RET(0, 6); }
                RET((uint32_t)total_w, 6);
            } else if (dst) {
                char *in = (char *)src, *out = (char *)dst;
                size_t inb = (size_t)n, outb = (size_t)dstN * 2;
                int err_code = 0;
                while (inb > 0) {
                    size_t r = iconv(cd, &in, &inb, &out, &outb);
                    if (r != (size_t)-1) break;
                    if (errno == E2BIG) { err_code = ERROR_INSUFFICIENT_BUFFER; break; }
                    if (flags & 8u) { err_code = ERROR_NO_UNICODE_TRANSLATION; break; }
                    if (outb < 2) { err_code = ERROR_INSUFFICIENT_BUFFER; break; }
                    out[0] = '?'; out[1] = 0;
                    out += 2; outb -= 2;
                    in += 1; inb -= 1;
                }
                iconv_close(cd);
                if (err_code) { hle_set_last_error((uint32_t)err_code); RET(0, 6); }
                uint32_t wrote = (uint32_t)(((size_t)dstN * 2 - outb) / 2);
                RET(wrote, 6);
            } else {
                iconv_close(cd);
                hle_set_last_error(ERROR_INVALID_PARAMETER);
                RET(0, 6);
            }
        }
    }
    if (!dstN) RET((uint32_t)n, 6);
    if (dstN < n || !dst) { hle_set_last_error(ERROR_INSUFFICIENT_BUFFER); RET(0, 6); }
    for (int i = 0; i < n; i++) dst[i] = to_wide(src[i]);
    RET((uint32_t)n, 6);
}
static void k_WideCharToMultiByte(void)          /* (cp,fl,src,srcN,dst,dstN,def,used) */
{
    const uint16_t *src = (const uint16_t *)APTR(2);
    int srcN = (int)A32(3), dstN = (int)A32(5);
    char *dst = (char *)APTR(4);
    const char *def = (const char *)APTR(6);
    int cp = (int)A32(0);
    if (!src || srcN == 0 || dstN < 0) { hle_set_last_error(ERROR_INVALID_PARAMETER); RET(0, 8); }
    int n = srcN < 0 ? (int)u16_len(src) + 1 : srcN;
    if (A32(7)) MEM32(A32(7)) = 0;

    if (cp == 0 || cp == 1 || cp == 932 || cp == 936 || cp == 54936 || cp == 65001) {
        const char *enc = (cp == 65001) ? "UTF-8" : (cp == 932) ? "CP932" : "GBK";
        iconv_t cd = iconv_open(enc, "UTF-16LE");
        if (cd != (iconv_t)-1) {
            char def_ch = (def && *def) ? *def : '?';
            uint32_t used_def = 0;
            if (!dstN) {
                size_t total_b = 0;
                char *in = (char *)src;
                size_t inb = (size_t)n * 2;
                char tmp[512];
                while (inb > 0) {
                    char *out = tmp;
                    size_t outb = sizeof tmp;
                    size_t r = iconv(cd, &in, &inb, &out, &outb);
                    total_b += sizeof tmp - outb;
                    if (r != (size_t)-1) break;
                    if (errno == E2BIG) continue;
                    total_b += 1;
                    used_def = 1;
                    in += 2;
                    inb -= 2;
                }
                iconv_close(cd);
                if (A32(7)) MEM32(A32(7)) = used_def;
                RET((uint32_t)total_b, 8);
            } else if (dst) {
                char *in = (char *)src, *out = dst;
                size_t inb = (size_t)n * 2, outb = (size_t)dstN;
                int err_code = 0;
                while (inb > 0) {
                    size_t r = iconv(cd, &in, &inb, &out, &outb);
                    if (r != (size_t)-1) break;
                    if (errno == E2BIG) { err_code = ERROR_INSUFFICIENT_BUFFER; break; }
                    if (outb < 1) { err_code = ERROR_INSUFFICIENT_BUFFER; break; }
                    *out++ = def_ch;
                    outb -= 1;
                    used_def = 1;
                    in += 2;
                    inb -= 2;
                }
                iconv_close(cd);
                if (A32(7)) MEM32(A32(7)) = used_def;
                if (err_code) { hle_set_last_error((uint32_t)err_code); RET(0, 8); }
                uint32_t wrote = (uint32_t)((size_t)dstN - outb);
                RET(wrote, 8);
            } else {
                iconv_close(cd);
                hle_set_last_error(ERROR_INVALID_PARAMETER);
                RET(0, 8);
            }
        }
    }
    if (!dstN) RET((uint32_t)n, 8);
    if (dstN < n || !dst) { hle_set_last_error(ERROR_INSUFFICIENT_BUFFER); RET(0, 8); }
    for (int i = 0; i < n; i++) { int c = to_narrow(src[i]); if (c < 0 && A32(7)) MEM32(A32(7)) = 1; dst[i] = (char)(c < 0 ? (def && *def ? *def : '?') : c); }
    RET((uint32_t)n, 8);
}

/* --- system info --- */
static void k_GlobalMemoryStatus(void) {           /* (&MEMORYSTATUS) 32 bytes */
    uint8_t *m = (uint8_t *)APTR(0);
    if (m) { memset(m, 0, 32); *(uint32_t *)m = 32; m[4] = 50;          /* dwLength, dwMemoryLoad */
             *(uint32_t *)(m + 8)  = 0x40000000u;                       /* dwTotalPhys = 1 GB */
             *(uint32_t *)(m + 12) = 0x20000000u;                       /* dwAvailPhys = 512 MB */
             *(uint32_t *)(m + 16) = 0x40000000u;                       /* page file */
             *(uint32_t *)(m + 20) = 0x20000000u;
             *(uint32_t *)(m + 24) = 0x7FFE0000u;                       /* user address space */
             *(uint32_t *)(m + 28) = 0x60000000u; }
    RETV(1);
}
static void k_GetSystemInfo(void) {                /* SYSTEM_INFO, 36 bytes */
    uint32_t s = A32(0);
    if (s) {
        memset(hle_ptr(s), 0, 36);
        MEM32(s + 4) = 0x1000u, MEM32(s + 8) = 0x10000u, MEM32(s + 12) = 0x7FFEFFFFu;
        MEM32(s + 16) = 1, MEM32(s + 20) = 1, MEM32(s + 24) = 586, MEM32(s + 28) = 0x10000u;
        MEM16(s + 32) = 6;
    }
    RETV(1);
}
static void k_GetLogicalDriveStringsA(void) {          /* (n, buf): "C:\" "Z:\" */
    static const char s[] = "C:\\\0Z:\\\0";
    if (A32(0) < sizeof s) RET((uint32_t)sizeof s, 2);
    memcpy(APTR(1), s, sizeof s);
    RET((uint32_t)sizeof s - 1, 2);
}
static void k_GetTempFileNameA(void) {                   /* (dir, prefix, unique, out) */
    static unsigned n;
    unsigned u = A32(2) ? A32(2) : (++n & 0xFFFF);
    snprintf(ASTR(3), 260, "%s\\%.3s%04X.TMP", ASTR(0) ? ASTR(0) : ".", ASTR(1) ? ASTR(1) : "", u);
    RET(u, 4);
}
static void k_GetLogicalDrives(void){ RET(0x4u | (1u << 25), 0); } /* C: and Z: */
static void k_GetWindowsDirectoryA(void) { snprintf(ASTR(0), A32(1), "C:\\WINDOWS"); RET(10, 2); }
static void k_GetSystemDirectoryA(void)  { snprintf(ASTR(0), A32(1), "C:\\WINDOWS\\SYSTEM32"); RET(19, 2); }
static void k_GetTempPathA(void) { snprintf(ASTR(1), A32(0), "C:\\WINDOWS\\TEMP\\"); RET(16, 2); }
static void k_GetComputerNameA(void) { if (A32(1) && MEM32(A32(1)) > 5) { strcpy(ASTR(0), "HLEPC"); MEM32(A32(1)) = 5; RET(1, 2); } RET(0, 2); }

/* --- SEH / error hooks: the startup installs these --- */
static void k_SetUnhandledExceptionFilter(void) { RET(0, 1); }
static void k_UnhandledExceptionFilter(void)    { RET(0, 1); }  /* EXCEPTION_CONTINUE_SEARCH */
static void k_RtlUnwind(void)      { RETV(4); }                 /* no guest SEH unwinding yet */
/* 真实游戏 C++ 异常入口：RaiseException(code, flags, nargs, pArgs)
   MSVC C++ 异常 code = 0xE06D7363，pArgs = {magic, pExceptionObject, pThrowInfo} */
extern int recomp_eh_dispatch(uint32_t obj, uint32_t info);
static void k_RaiseException(void) {
    uint32_t code = A32(0);
    uint32_t nargs = A32(2), pargs = A32(3);
    if (code == 0xE06D7363u && nargs >= 3 && pargs) {
        uint32_t obj  = MEM32(pargs + 4);      /* pExceptionObject（guest32） */
        uint32_t info = MEM32(pargs + 8);      /* pThrowInfo      （guest32） */
        int r = recomp_eh_dispatch(obj, info);
        /* dispatch 成功时经 longjmp 恢复，不会返回；返回即表示未捕获 */
        fprintf(stderr, "[eh] UNCAUGHT：dispatch 返回 %d (obj=0x%08X info=0x%08X from=0x%08X)\n",
                r, obj, info, g_cur_func);
        hle_exit(86);
    }
    fprintf(stderr, "[win32hle] RaiseException(0x%08X) 非 C++ 异常，未处理\n", code);
    hle_exit(3);
}
static void k_LoadModule(void)    { RET(2u, 2); }               /* file not found */

const win32hle_shim win32hle_kernel32_crt[] = {
    { "GetStdHandle",                 k_GetStdHandle },
    { "SetStdHandle",                 k_SetStdHandle },
    { "SetHandleCount",               k_SetHandleCount },
    { "GetACP",                       k_GetACP },
    { "GetOEMCP",                     k_GetOEMCP },
    { "IsValidCodePage",              k_IsValidCodePage },
    { "GetCPInfo",                    k_GetCPInfo },
    { "GetStringTypeA",               k_GetStringTypeA },
    { "GetStringTypeExA",             k_GetStringTypeExA },
    { "GetStringTypeW",               k_GetStringTypeW_krkrz },
    { "LCMapStringA",                 k_LCMapStringA },
    { "LCMapStringW",                 k_LCMapStringW_krkrz },
    { "CompareStringA",               k_CompareStringA },
    { "CompareStringW",               k_CompareStringW_krkrz },
    { "GetLocaleInfoA",               k_GetLocaleInfoA },
    { "GetLocaleInfoW",               k_not_implemented_4 },
    { "GetUserDefaultLCID",           k_GetUserDefaultLCID },
    { "GetSystemDefaultLCID",         k_GetSystemDefaultLCID },
    { "GetUserDefaultLangID",         k_GetUserDefaultLangID },
    { "GetThreadLocale",              k_GetThreadLocale },
    { "IsValidLocale",                k_IsValidLocale },
    { "EnumSystemLocalesA",           k_EnumSystemLocalesA },
    { "GetDateFormatA",               k_GetDateFormatA },
    { "GetTimeFormatA",               k_GetTimeFormatA },
    { "GetEnvironmentStrings",        k_GetEnvironmentStrings },
    { "GetEnvironmentStringsA",       k_GetEnvironmentStrings },
    { "GetEnvironmentStringsW",       k_GetEnvironmentStringsW },
    { "FreeEnvironmentStringsA",      k_FreeEnvironmentStringsA },
    { "FreeEnvironmentStringsW",      k_FreeEnvironmentStringsW },
    { "GetEnvironmentVariableA",      k_GetEnvironmentVariableA },
    { "SetEnvironmentVariableA",      k_SetEnvironmentVariableA },
    { "MultiByteToWideChar",          k_MultiByteToWideChar },
    { "WideCharToMultiByte",          k_WideCharToMultiByte },
    { "GlobalMemoryStatus",           k_GlobalMemoryStatus },
    { "GetSystemInfo",                k_GetSystemInfo },
    { "GetLogicalDrives",             k_GetLogicalDrives },
    { "GetLogicalDriveStringsA",      k_GetLogicalDriveStringsA },
    { "GetTempFileNameA",             k_GetTempFileNameA },
    { "GetWindowsDirectoryA",         k_GetWindowsDirectoryA },
    { "GetSystemDirectoryA",          k_GetSystemDirectoryA },
    { "GetTempPathA",                 k_GetTempPathA },
    { "GetComputerNameA",             k_GetComputerNameA },
    { "SetUnhandledExceptionFilter",  k_SetUnhandledExceptionFilter },
    { "UnhandledExceptionFilter",     k_UnhandledExceptionFilter },
    { "RtlUnwind",                    k_RtlUnwind },
    { "RaiseException",               k_RaiseException },
    { "LoadModule",                   k_LoadModule },
    { "CreateThread",                 k_CreateThread },
    { "SuspendThread",                k_SuspendThread },
    { "ResumeThread",                 k_ResumeThread },
    { "TerminateThread",              k_TerminateThread },
    { "ExitThread",                   k_ExitThread },
    { "GetExitCodeThread",            k_GetExitCodeThread },
    { "SetThreadPriority",            k_SetThreadPriority },
    { "GetThreadPriority",            k_GetThreadPriority },
    { "GetCurrentThread",             k_GetCurrentThread },
    { 0, 0 }
};
