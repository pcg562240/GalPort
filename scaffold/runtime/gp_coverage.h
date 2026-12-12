/*
 * gp_coverage.h — Multi-module, lock-free atomic function-entry coverage & hotspot profiler (v2.0.1).
 *
 * Addresses F03 / V06 / 5.1 / PIT-033 / PIT-044:
 *   1. Strict value check `#if defined(GP_ENABLE_COVERAGE) && ((GP_ENABLE_COVERAGE + 0) != 0)`
 *      so `-DGP_ENABLE_COVERAGE=0` truly compiles out all state and logic while keeping
 *      the full zero-overhead inline API callable.
 *   2. Zero static 32 MiB VA-window array. At runtime (only when `GP_COVERAGE_OUT` is set),
 *      `gp_coverage_init*` builds a compact `function_index` table + open-addressed lookup
 *      directly from `recomp_dispatch_table[]` across the entire 4 GiB guest VA space.
 *   3. Single-word atomic reader pin + enabled flag (`g_gp_cov_state`) so concurrent
 *      `gp_coverage_hit` readers and `gp_coverage_shutdown` / `reinit` synchronize cleanly
 *      with zero heap-use-after-free under AddressSanitizer.
 *   4. Fail-closed snapshot persistence: checks every write, `ferror`, `fflush`, `fsync`,
 *      exact byte length, `fclose`, and `rename` before committing; preserves any previous
 *      valid snapshot on error and leaves final-flush retryable until a commit succeeds.
 */
#ifndef GP_COVERAGE_H
#define GP_COVERAGE_H

#include <stdint.h>

#if defined(GP_ENABLE_COVERAGE) && ((GP_ENABLE_COVERAGE + 0) != 0)

#define GP_COVERAGE_COMPILED_IN 1

/* Bit 0: ENABLED (1 = active, 0 = disabled/shutting down).
 * Bits 1..63: active reader reference count (incremented by +2 per pinned reader). */
extern uint64_t g_gp_cov_state;

void gp_coverage_init(const char *target_name);
void gp_coverage_init_with_build_id(const char *target_name, const char *build_id);
void gp_coverage_record(uint32_t va);
int  gp_coverage_checkpoint(void);
int  gp_coverage_flush_checked(void);
void gp_coverage_flush(void);
int  gp_coverage_last_error(void);
void gp_coverage_shutdown(void);
uint64_t gp_coverage_unknown_hits(void);

static inline int gp_coverage_is_enabled(void)
{
    return (int)(__atomic_load_n(&g_gp_cov_state, __ATOMIC_RELAXED) & 1ull);
}

static inline void gp_coverage_hit(uint32_t va)
{
    if (__builtin_expect((__atomic_load_n(&g_gp_cov_state, __ATOMIC_RELAXED) & 1ull) != 0ull, 0)) {
        gp_coverage_record(va);
    }
}

#else

#define GP_COVERAGE_COMPILED_IN 0

static inline void gp_coverage_init(const char *target_name) { (void)target_name; }
static inline void gp_coverage_init_with_build_id(const char *target_name, const char *build_id)
{
    (void)target_name;
    (void)build_id;
}
static inline void gp_coverage_record(uint32_t va) { (void)va; }
static inline void gp_coverage_hit(uint32_t va) { (void)va; }
static inline int  gp_coverage_checkpoint(void) { return 0; }
static inline int  gp_coverage_flush_checked(void) { return 0; }
static inline void gp_coverage_flush(void) {}
static inline int  gp_coverage_last_error(void) { return 0; }
static inline void gp_coverage_shutdown(void) {}
static inline int  gp_coverage_is_enabled(void) { return 0; }
static inline uint64_t gp_coverage_unknown_hits(void) { return 0u; }

#endif /* GP_ENABLE_COVERAGE */

#endif /* GP_COVERAGE_H */
