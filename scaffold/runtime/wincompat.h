/* wincompat.h —— 让 runtime/native32/eh32.c 能在 macOS 上编译
 *
 * eh32.c 的核心（读 guest 内存 + setjmp/longjmp）与 Windows 无关，
 * 它只需要几个类型和 IsBadReadPtr。
 *
 * guest 内存模型：win32hle 把整个 4GB 地址空间预留并映射在 RECOMP_MEM_BASE，
 * 所以任何 [0, 4GB) 内的 guest VA 都可读。IsBadReadPtr 因此返回 0。
 * 超出范围的真越界由宿主 SIGSEGV 暴露，不会被静默吞掉。
 */
#ifndef RECOMP_EPROBE_WINCOMPAT_H
#define RECOMP_EPROBE_WINCOMPAT_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

/* eh32.c 用到的 Win32 类型 */
typedef uint32_t DWORD;
typedef int      BOOL;
typedef void    *PVOID;
typedef void    *LPVOID;
typedef uint32_t ULONG_PTR;

#ifndef TRUE
#define TRUE  1
#define FALSE 0
#endif

/* x86 的 __declspec(thread) → POSIX 线程局部 */
#ifndef __declspec
# if defined(__GNUC__) || defined(__clang__)
#  define __declspec(x) __attribute__((x))
# endif
#endif
#define thread __thread

/* EH 运行时专用编译单元绝不能带 RECOMP_GENERATED_CODE：
 * 它会把 eax/esp/ebp 等替换成 g_eax/g_esp/g_ebp，
 * 使 call_funclet 里的局部变量自我初始化并遮蔽全局。 */
#ifdef RECOMP_GENERATED_CODE
#error "EH runtime must NOT be compiled with RECOMP_GENERATED_CODE"
#endif
#define RECOMP_EPROBE_NO_GENERATED_MACRO 1

#define RECOMP_EPROBE_GUEST_SPAN 0x100000000ull
#ifdef RECOMP_MEM_BASE
#define RECOMP_EPROBE_MEM_BASE   ((uintptr_t)(RECOMP_MEM_BASE))
#else
#include <stddef.h>
extern ptrdiff_t g_mem_base;
#define RECOMP_EPROBE_MEM_BASE   ((uintptr_t)g_mem_base)
#endif

/* guest VA 是否落在已映射的客户机区间内 */
static inline int recomp_probe_guest_ok(uint32_t va, uint32_t n)
{
    return (uint64_t)va + n <= RECOMP_EPROBE_GUEST_SPAN;
}

/* eh32.c 用它判断 handler / FuncInfo 指针是否可读 */
static inline int IsBadReadPtr(const void *p, size_t n)
{
    uintptr_t va = (uintptr_t)p;
    if (!va) return 1;
    /* 本运行时所有调用点都应传 guest VA；宿主指针视为非法并判为不可读 */
    if (va < RECOMP_EPROBE_MEM_BASE || va >= RECOMP_EPROBE_MEM_BASE + RECOMP_EPROBE_GUEST_SPAN)
        return 1;
    va -= RECOMP_EPROBE_MEM_BASE;
    return !recomp_probe_guest_ok((uint32_t)va, (uint32_t)n);
}

#endif /* RECOMP_EPROBE_WINCOMPAT_H */
