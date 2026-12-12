#include "win32_compat.h"
#include <pthread.h>
#include <unistd.h>
#include <sys/time.h>
static inline unsigned long xcompat_now_ms(void) { struct timeval tv; gettimeofday(&tv, 0); return (unsigned long)(tv.tv_sec * 1000u + tv.tv_usec / 1000u); }
static inline unsigned long GetCurrentThreadId(void) { return (unsigned long)pthread_mach_thread_np(pthread_self()); }
static inline void Sleep(unsigned ms) { usleep(ms * 1000u); }
static inline unsigned long GetTickCount(void) { return xcompat_now_ms(); }
