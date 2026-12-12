/*
 * gp_native_overrides.h — Identity-bound native-C replacement registry for lifted
 * guest functions with strict verification lifecycle, host-hook visibility, and
 * generation-versioned call-site cache invalidation (v2.0.1 / V05).
 *
 * Host initialization order contract:
 *   1. gp_overrides_init_checked(cfg)        -> registers entries as REGISTERED_UNVERIFIED
 *   2. Load PE module(s) into guest memory
 *   3. gp_overrides_verify_module(...)       -> validates actual SHA-256, mapped_base, and
 *                                               prologue bytes; promotes matching entries to
 *                                               VERIFIED_ACTIVE and publishes hle_manual_override_fn
 *   4. gp_overrides_freeze()                 -> locks registry immutable BEFORE guest starts
 *                                               (ensuring static RECOMP_ICALL_SITE_CACHE never
 *                                               caches unverified or drifted targets)
 *   5. Enter lifted guest code
 */
#ifndef GP_NATIVE_OVERRIDES_H
#define GP_NATIVE_OVERRIDES_H

#include <stddef.h>
#include <stdint.h>

#include "gp_game_config.h"

typedef enum {
    GP_OV_EMPTY                 = 0,
    GP_OV_REGISTERED_UNVERIFIED = 1,
    GP_OV_VERIFIED_ACTIVE       = 2,
    GP_OV_DISABLED_DRIFT        = 3
} gp_override_state_t;

/* Monotonic generation counter (incremented on every state change / cache flush).
 * Exposed for generation-aware indirect call-site caches (GP_RESOLVE_SITE_VERSIONED). */
extern uint64_t g_gp_override_generation;

/* Initialize registry from cfg. Persists GP_STRICT_OVERRIDE_IDENTITY policy across all APIs. */
void gp_overrides_init(const gp_game_config_t *cfg);
int  gp_overrides_init_checked(const gp_game_config_t *cfg);

/* Explicitly set or query persistent strict-identity policy. When strict mode is enabled,
 * ALL registration functions (including legacy gp_overrides_register) require full module
 * SHA-256 + prologue + differential_test_id metadata and start REGISTERED_UNVERIFIED. */
void gp_overrides_set_strict_mode(int strict_enabled);
int  gp_overrides_is_strict_mode(void);

/* Register a single entry. Rejects duplicate VAs, invalid prologues/RVAs, all-zero SHA-256,
 * capacity overflow, missing identity when strict, or mutations after gp_overrides_freeze().
 * Entries with identity constraints (or any entry in strict mode) remain REGISTERED_UNVERIFIED
 * and invisible to gp_overrides_lookup() until gp_overrides_verify_module() succeeds. */
int  gp_overrides_register(uint32_t va, gp_guest_fn_t fn, const char *name, const char *category);
int  gp_overrides_register_checked(const gp_native_override_t *entry, int require_identity);

/* Freeze registry immutable before entering lifted guest execution. Any unverified entries
 * remaining at freeze time are permanently disabled (GP_OV_DISABLED_DRIFT). Post-freeze
 * registrations or verify_module mutations are rejected with -1. */
void gp_overrides_freeze(void);
int  gp_overrides_is_frozen(void);

/* Verify registered entries for a loaded PE module against its non-empty actual SHA-256,
 * non-zero mapped_base, and non-NULL mapped_bytes[0..mapped_size).
 * Rejects missing actual arguments or frozen registry with -1.
 * Promotes matching entries to GP_OV_VERIFIED_ACTIVE, disables drifted entries, updates
 * hle_manual_override_fn, bumps generation, flushes g_resolve_cache, and returns mismatch
 * count (0 = all matching entries verified and activated; < 0 = invalid call/state). */
int  gp_overrides_verify_module(
    const char *module_name,
    const char *actual_sha256,
    uint32_t mapped_base,
    const uint8_t *mapped_bytes,
    size_t mapped_size
);

/* Verify prologues via a guest VA->host pointer resolver (only for non-strict / pre-verified slots
 * when full module SHA-256 was already verified or not required). Rejects frozen registry or NULL fn. */
int  gp_overrides_verify_mapped_prologues(const void *(*guest_ptr_fn)(uint32_t va));

void gp_overrides_clear(void);
gp_guest_fn_t gp_overrides_lookup(uint32_t va);
gp_override_state_t gp_overrides_slot_state(uint32_t va);
size_t gp_overrides_count(void);            /* Count of VERIFIED_ACTIVE overrides */
size_t gp_overrides_registered_count(void); /* Total registered slots (all non-empty states) */
size_t gp_overrides_error_count(void);
uint64_t gp_overrides_generation(void);
int  gp_overrides_are_disabled(void);
void gp_overrides_dump_stats(void);

/* Generation-aware indirect call-site cache helper compatible with recomp_resolve():
 * automatically invalidates per-call-site cached pointers whenever g_gp_override_generation changes. */
#define GP_RESOLVE_SITE_VERSIONED(va_) __extension__ ({ \
    static uint32_t _gp_site_va = 0u; \
    static uint64_t _gp_site_gen = 0ull; \
    static recomp_func_t _gp_site_fn = NULL; \
    uint32_t _qva = (uint32_t)(va_); \
    uint64_t _cur_gen = __atomic_load_n(&g_gp_override_generation, __ATOMIC_ACQUIRE); \
    if (_gp_site_gen != _cur_gen || _gp_site_va != _qva || !_gp_site_fn) { \
        _gp_site_fn = recomp_resolve(_qva); \
        _gp_site_va = _qva; \
        _gp_site_gen = _cur_gen; \
    } \
    _gp_site_fn; \
})

#endif /* GP_NATIVE_OVERRIDES_H */
