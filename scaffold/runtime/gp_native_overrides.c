/*
 * gp_native_overrides.c — Identity-bound native replacement registry (v2.0.1 / F06 / V05).
 *
 * Connects to win32hle/host_lite.c:hle_manual_override_fn so hot vtable/callback
 * functions can be replaced natively without regenerating lifted C shards.
 *
 * Lifecycle & safety guarantees:
 *   - Persistent strict policy (`GP_STRICT_OVERRIDE_IDENTITY=1` or `gp_overrides_set_strict_mode(1)`)
 *     constrains ALL registration APIs, including legacy `gp_overrides_register()`.
 *   - Any entry carrying module/prologue identity (and every entry in strict mode) starts in
 *     `GP_OV_REGISTERED_UNVERIFIED` and is NOT callable until `gp_overrides_verify_module()`
 *     succeeds with real `actual_sha256`, `mapped_base`, and `mapped_bytes`.
 *   - `gp_overrides_freeze()` disables any remaining unverified slots and makes the registry
 *     strictly immutable before guest execution begins.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if !defined(_WIN32) && (!defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L)
#define _POSIX_C_SOURCE 200809L
#endif

#include "gp_native_overrides.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "recomp_types.h"

#define GP_MAX_OVERRIDES 256

typedef struct {
    gp_native_override_t spec;
    gp_override_state_t state;
    uint64_t dispatch_lookups;
} gp_override_slot_t;

static gp_override_slot_t g_slots[GP_MAX_OVERRIDES];
static size_t g_slot_count = 0;
static size_t g_error_count = 0;
static int g_overrides_disabled = 0;
static int g_overrides_frozen = 0;
static int g_strict_identity_mode = 0;
uint64_t g_gp_override_generation = 1ull;

/* Consumed by win32hle/host_lite.c:recomp_lookup_manual(). */
extern recomp_func_t (*hle_manual_override_fn)(uint32_t va);

static recomp_func_t lookup_bridge(uint32_t va)
{
    return (recomp_func_t)gp_overrides_lookup(va);
}

static void bump_generation_and_flush_cache(void)
{
    __atomic_add_fetch(&g_gp_override_generation, 1ull, __ATOMIC_ACQ_REL);
#ifdef RECOMP_RESOLVE_CACHE
    memset(g_resolve_cache, 0, sizeof g_resolve_cache);
#endif
}

static void sync_host_hook(void)
{
    if (g_overrides_disabled || gp_overrides_count() == 0u) {
        hle_manual_override_fn = NULL;
    } else {
        hle_manual_override_fn = lookup_bridge;
    }
}

static int is_valid_non_zero_hex64(const char *s)
{
    if (!s) return 0;
    int non_zero = 0;
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return 0;
        if (c != '0') non_zero = 1;
    }
    return s[64] == '\0' && non_zero;
}

static int ascii_strcasecmp(const char *a, const char *b)
{
    if (!a || !b) return a != b;
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return (int)ca - (int)cb;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static void refresh_strict_policy_from_env(void)
{
    const char *strict_env = getenv("GP_STRICT_OVERRIDE_IDENTITY");
    if (strict_env && strict_env[0]) {
        g_strict_identity_mode = (strict_env[0] != '0') ? 1 : 0;
    }
}

void gp_overrides_set_strict_mode(int strict_enabled)
{
    g_strict_identity_mode = strict_enabled ? 1 : 0;
}

int gp_overrides_is_strict_mode(void)
{
    return g_strict_identity_mode;
}

void gp_overrides_clear(void)
{
    g_slot_count = 0;
    g_error_count = 0;
    g_overrides_frozen = 0;
    memset(g_slots, 0, sizeof g_slots);
    refresh_strict_policy_from_env();
    hle_manual_override_fn = NULL;
    bump_generation_and_flush_cache();
}

void gp_overrides_freeze(void)
{
    int deactivated = 0;
    for (size_t i = 0; i < g_slot_count; i++) {
        if (g_slots[i].state == GP_OV_REGISTERED_UNVERIFIED) {
            fprintf(stderr,
                    "[overrides] WARNING: freezing unverified override 0x%08X (%s) -> permanently disabled\n",
                    g_slots[i].spec.va,
                    g_slots[i].spec.symbol_name);
            g_slots[i].state = GP_OV_DISABLED_DRIFT;
            deactivated++;
        }
    }
    g_overrides_frozen = 1;
    if (deactivated > 0) {
        sync_host_hook();
        bump_generation_and_flush_cache();
    }
}

int gp_overrides_is_frozen(void)
{
    return g_overrides_frozen;
}

static int entry_has_identity_constraints(const gp_native_override_t *e)
{
    return (e->module_name && e->module_name[0]) ||
           (e->module_sha256 && e->module_sha256[0]) ||
           (e->module_base != 0u) ||
           (e->rva != 0u) ||
           (e->prologue_len > 0u);
}

int gp_overrides_register_checked(const gp_native_override_t *entry, int require_identity)
{
    refresh_strict_policy_from_env();
    int must_have_identity = (require_identity != 0) || (g_strict_identity_mode != 0);

    if (g_overrides_frozen) {
        fprintf(stderr, "[overrides] ERROR: cannot register override while registry is frozen\n");
        g_error_count++;
        return -1;
    }
    if (!entry || !entry->va || !entry->native_fn) {
        g_error_count++;
        return -1;
    }
    if (entry->prologue_len > sizeof(entry->expected_prologue)) {
        g_error_count++;
        return -1;
    }
    if ((entry->module_base != 0u || entry->rva != 0u) &&
        (entry->module_base + entry->rva != entry->va)) {
        fprintf(stderr,
                "[overrides] ERROR: module_base(0x%08X) + rva(0x%08X) != va(0x%08X)\n",
                entry->module_base, entry->rva, entry->va);
        g_error_count++;
        return -1;
    }
    if (entry->module_sha256 && !is_valid_non_zero_hex64(entry->module_sha256)) {
        fprintf(stderr, "[overrides] ERROR: invalid or all-zero 64-hex module_sha256 for 0x%08X\n", entry->va);
        g_error_count++;
        return -1;
    }
    if (must_have_identity) {
        if (!entry->module_name || !entry->module_name[0] ||
            !is_valid_non_zero_hex64(entry->module_sha256) ||
            entry->prologue_len == 0u ||
            !entry->differential_test_id || !entry->differential_test_id[0]) {
            fprintf(stderr,
                    "[overrides] ERROR: strict identity contract missing module_name/module_sha256/prologue/test_id at 0x%08X\n",
                    entry->va);
            g_error_count++;
            return -1;
        }
    }

    for (size_t i = 0; i < g_slot_count; i++) {
        if (g_slots[i].spec.va == entry->va) {
            fprintf(stderr, "[overrides] ERROR: duplicate override registration for VA 0x%08X\n", entry->va);
            g_error_count++;
            return -1;
        }
    }
    if (g_slot_count >= GP_MAX_OVERRIDES) {
        fprintf(stderr, "[overrides] ERROR: registry capacity (%d) exceeded\n", GP_MAX_OVERRIDES);
        g_error_count++;
        return -1;
    }

    gp_override_slot_t *s = &g_slots[g_slot_count++];
    s->spec = *entry;
    if (!s->spec.symbol_name) s->spec.symbol_name = "unnamed";
    if (!s->spec.category) s->spec.category = "custom";
    s->dispatch_lookups = 0u;

    /* Identity-constrained entries (and all entries in strict mode) MUST pass
     * gp_overrides_verify_module() before becoming VERIFIED_ACTIVE. */
    if (must_have_identity || entry_has_identity_constraints(entry)) {
        s->state = GP_OV_REGISTERED_UNVERIFIED;
    } else {
        s->state = GP_OV_VERIFIED_ACTIVE;
    }

    sync_host_hook();
    bump_generation_and_flush_cache();
    return 0;
}

int gp_overrides_register(uint32_t va, gp_guest_fn_t fn, const char *name, const char *category)
{
    gp_native_override_t e;
    memset(&e, 0, sizeof e);
    e.va = va;
    e.native_fn = fn;
    e.symbol_name = name;
    e.category = category;
    return gp_overrides_register_checked(&e, g_strict_identity_mode);
}

int gp_overrides_init_checked(const gp_game_config_t *cfg)
{
    g_strict_identity_mode = 0;
    const char *strict_env = getenv("GP_STRICT_OVERRIDE_IDENTITY");
    if (strict_env && strict_env[0] && strict_env[0] != '0') {
        g_strict_identity_mode = 1;
    }
    gp_overrides_clear();

    const char *dis = getenv("GP_DISABLE_OVERRIDES");
    g_overrides_disabled = (dis && dis[0] && dis[0] != '0') ? 1 : 0;
    if (g_overrides_disabled) {
        fprintf(stderr, "[overrides] disabled via GP_DISABLE_OVERRIDES=1\n");
        hle_manual_override_fn = NULL;
        return 0;
    }

    int rc = 0;
    if (cfg && cfg->overrides && cfg->override_count > 0) {
        for (size_t i = 0; i < cfg->override_count; i++) {
            if (gp_overrides_register_checked(&cfg->overrides[i], g_strict_identity_mode) != 0) {
                rc = -1;
            }
        }
    }
    sync_host_hook();
    if (g_slot_count > 0u) {
        fprintf(stderr,
                "[overrides] registered %zu native replacement(s) (%zu verified_active) for %s (gen=%llu)\n",
                g_slot_count,
                gp_overrides_count(),
                cfg && cfg->game_id ? cfg->game_id : "unknown",
                (unsigned long long)gp_overrides_generation());
    }
    return rc;
}

void gp_overrides_init(const gp_game_config_t *cfg)
{
    (void)gp_overrides_init_checked(cfg);
}

int gp_overrides_verify_module(
    const char *module_name,
    const char *actual_sha256,
    uint32_t mapped_base,
    const uint8_t *mapped_bytes,
    size_t mapped_size
)
{
    if (g_overrides_frozen) {
        fprintf(stderr,
                "[overrides] ERROR: cannot verify/mutate module '%s' after gp_overrides_freeze()\n",
                module_name ? module_name : "(null)");
        g_error_count++;
        return -1;
    }
    if (!module_name || !module_name[0] ||
        !is_valid_non_zero_hex64(actual_sha256) ||
        mapped_base == 0u ||
        !mapped_bytes ||
        mapped_size == 0u) {
        fprintf(stderr,
                "[overrides] ERROR: verify_module requires non-empty module_name, valid 64-hex actual_sha256, non-zero mapped_base, and mapped_bytes\n");
        g_error_count++;
        return -1;
    }

    int mismatches = 0;
    int state_changes = 0;
    for (size_t i = 0; i < g_slot_count; i++) {
        gp_override_slot_t *s = &g_slots[i];
        if (s->state == GP_OV_EMPTY || s->state == GP_OV_DISABLED_DRIFT) continue;
        if (!s->spec.module_name || ascii_strcasecmp(s->spec.module_name, module_name) != 0) {
            continue;
        }

        if (s->spec.module_sha256 && ascii_strcasecmp(s->spec.module_sha256, actual_sha256) != 0) {
            fprintf(stderr,
                    "[overrides] WARNING: module SHA-256 mismatch for 0x%08X (%s) -> disabling override\n",
                    s->spec.va, s->spec.symbol_name);
            s->state = GP_OV_DISABLED_DRIFT;
            mismatches++;
            state_changes++;
            continue;
        }
        if (s->spec.module_base != 0u && s->spec.module_base != mapped_base) {
            fprintf(stderr,
                    "[overrides] WARNING: mapped base mismatch for 0x%08X (%s): 0x%08X != 0x%08X -> disabling\n",
                    s->spec.va, s->spec.symbol_name, mapped_base, s->spec.module_base);
            s->state = GP_OV_DISABLED_DRIFT;
            mismatches++;
            state_changes++;
            continue;
        }
        if (s->spec.va < mapped_base) {
            fprintf(stderr,
                    "[overrides] WARNING: override VA 0x%08X precedes mapped_base 0x%08X -> disabling\n",
                    s->spec.va, mapped_base);
            s->state = GP_OV_DISABLED_DRIFT;
            mismatches++;
            state_changes++;
            continue;
        }
        if (s->spec.prologue_len > 0u) {
            size_t off = (size_t)(s->spec.va - mapped_base);
            if (off + s->spec.prologue_len > mapped_size ||
                memcmp(mapped_bytes + off, s->spec.expected_prologue, s->spec.prologue_len) != 0) {
                fprintf(stderr,
                        "[overrides] WARNING: prologue bytes mismatch at 0x%08X (%s) -> disabling override\n",
                        s->spec.va, s->spec.symbol_name);
                s->state = GP_OV_DISABLED_DRIFT;
                mismatches++;
                state_changes++;
                continue;
            }
        }

        if (s->state != GP_OV_VERIFIED_ACTIVE) {
            s->state = GP_OV_VERIFIED_ACTIVE;
            state_changes++;
        }
    }
    if (state_changes > 0) {
        sync_host_hook();
        bump_generation_and_flush_cache();
    }
    return mismatches;
}

int gp_overrides_verify_mapped_prologues(const void *(*guest_ptr_fn)(uint32_t va))
{
    if (g_overrides_frozen || !guest_ptr_fn) {
        g_error_count++;
        return -1;
    }
    int mismatches = 0;
    int state_changes = 0;
    for (size_t i = 0; i < g_slot_count; i++) {
        gp_override_slot_t *s = &g_slots[i];
        if (s->state != GP_OV_VERIFIED_ACTIVE || s->spec.prologue_len == 0u) continue;
        const uint8_t *actual = (const uint8_t *)guest_ptr_fn(s->spec.va);
        if (!actual || memcmp(actual, s->spec.expected_prologue, s->spec.prologue_len) != 0) {
            fprintf(stderr,
                    "[overrides] WARNING: mapped prologue mismatch at 0x%08X (%s) -> disabling override\n",
                    s->spec.va, s->spec.symbol_name);
            s->state = GP_OV_DISABLED_DRIFT;
            mismatches++;
            state_changes++;
        }
    }
    if (state_changes > 0) {
        sync_host_hook();
        bump_generation_and_flush_cache();
    }
    return mismatches;
}

gp_guest_fn_t gp_overrides_lookup(uint32_t va)
{
    if (g_overrides_disabled || g_slot_count == 0u) return NULL;
    for (size_t i = 0; i < g_slot_count; i++) {
        if (g_slots[i].spec.va == va && g_slots[i].state == GP_OV_VERIFIED_ACTIVE) {
            __atomic_fetch_add(&g_slots[i].dispatch_lookups, 1ull, __ATOMIC_RELAXED);
            return g_slots[i].spec.native_fn;
        }
    }
    return NULL;
}

gp_override_state_t gp_overrides_slot_state(uint32_t va)
{
    for (size_t i = 0; i < g_slot_count; i++) {
        if (g_slots[i].spec.va == va) {
            return g_slots[i].state;
        }
    }
    return GP_OV_EMPTY;
}

size_t gp_overrides_count(void)
{
    size_t active = 0;
    for (size_t i = 0; i < g_slot_count; i++) {
        if (g_slots[i].state == GP_OV_VERIFIED_ACTIVE) active++;
    }
    return active;
}

size_t gp_overrides_registered_count(void)
{
    return g_slot_count;
}

size_t gp_overrides_error_count(void)
{
    return g_error_count;
}

uint64_t gp_overrides_generation(void)
{
    return __atomic_load_n(&g_gp_override_generation, __ATOMIC_ACQUIRE);
}

int gp_overrides_are_disabled(void)
{
    return g_overrides_disabled;
}

void gp_overrides_dump_stats(void)
{
    if (g_slot_count == 0u) return;
    for (size_t i = 0; i < g_slot_count; i++) {
        uint64_t h = __atomic_load_n(&g_slots[i].dispatch_lookups, __ATOMIC_RELAXED);
        if (h > 0u) {
            fprintf(stderr,
                    "[overrides] 0x%08X %-24s (%s, state=%d): %llu dispatch_lookups\n",
                    g_slots[i].spec.va,
                    g_slots[i].spec.symbol_name,
                    g_slots[i].spec.category,
                    (int)g_slots[i].state,
                    (unsigned long long)h);
        }
    }
}
