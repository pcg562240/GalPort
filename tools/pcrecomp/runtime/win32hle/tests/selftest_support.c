/* Test glue only: build_selftests.sh links this, the game never does.
 * HLE-only tests do not have a translated game's ENTER diagnostics or C++ EH.
 * A test may override the weak dispatcher (sf036 does). This is NOT an EH test. */
#include <stdint.h>
#include "recomp_types.h"
recomp_ring_ent g_enter_ring[RECOMP_RING_N];
unsigned g_enter_ring_pos;
void recomp_ring_record(uint32_t va, uint32_t bp, uint32_t sp) {
    unsigned i = g_enter_ring_pos++ & (RECOMP_RING_N - 1u);
    g_enter_ring[i] = (recomp_ring_ent){va, bp, sp};
}
void recomp_ring_dump(const char *tag) { (void)tag; }
__attribute__((weak)) int recomp_eh_dispatch(uint32_t obj, uint32_t info) {
    (void)obj; (void)info; return 0;
}
