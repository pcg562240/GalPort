#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"

/* ---- harness glue ----
 * The shared layer references runtime symbols the game build supplies from
 * host.c / ehrt. UNRELATED to SystemFunction036; defined only so this single
 * test binary links. Not a substitute for anything under test. */
int g_b9arm, g_b9tok, g_btoken, g_bcall;
int recomp_dispatch_probe, recomp_dispatch_probe2, recomp_shim_probe;
uint32_t g_shadow_esp;
int g_shadow_depth;
uint32_t g_shadow_stack[512];
int recomp_eh_dispatch(uint32_t obj, uint32_t info) { (void)obj; (void)info; return 0; }
void recomp_shadow_check(const char *w) { (void)w; }

const recomp_dispatch_entry_t recomp_dispatch_table[1];
const uint32_t recomp_dispatch_count = 0;

static int fails;
static void ok(const char *what, int cond)
{
    if (cond) printf("ok   %s\n", what);
    else { printf("FAIL %s\n", what); fails++; }
}

#define SENT 0xA5
#define AREA 128
#define BLEN 32

int main(void)
{
    recomp_host_init();

    uint32_t va = hle_resolve("SystemFunction036");
    ok("resolve SystemFunction036 -> guest shim VA", va != 0);
    if (!va) return 1;

    /* guest memory must come from hle_vm_reserve, never the host stack */
    uint32_t gbuf0 = hle_vm_reserve(0, AREA);
    ok("guest buffer reserved", gbuf0 != 0);
    if (!gbuf0) return 1;
    uint8_t *area = (uint8_t *)hle_ptr(gbuf0);
    uint8_t *buf = area + 8;
    uint32_t gbuf = gbuf0 + 8;
    memset(area, SENT, AREA);

    uint32_t args[2];
    args[0] = gbuf;
    args[1] = BLEN;
    uint32_t r = hle_call_guest(va, 2, args);
    ok("returns TRUE", r == 1);
    /* hle_call_guest saves/restores the register file, so it is not a stack-balance
     * probe; the authoritative balance check is the direct push/call test below.
     * Here: two identical calls must leave the machine in the same state. */
    uint32_t esp_after_1 = g_esp;
    uint32_t r2 = hle_call_guest(va, 2, args);
    ok("second call also TRUE", r2 == 1);
    ok("repeated calls leave identical esp (harness idempotent)", g_esp == esp_after_1);

    /* The region was pre-filled with SENT (0xA5), so "non-zero" proves nothing.
     * Real evidence of writing: at least one byte changed away from SENT. */
    int changed = 0;
    for (int i = 0; i < BLEN; i++) if (buf[i] != SENT) changed = 1;
    ok("API actually wrote into the buffer", changed);
    int allsame = 1;
    for (int i = 1; i < BLEN; i++) if (buf[i] != buf[0]) allsame = 0;
    ok("bytes are not all identical (non-degenerate)", !allsame);
    int s0 = 1, s1 = 1;
    for (int i = 0; i < 8; i++) { if (area[i] != SENT) s0 = 0; if (area[8 + BLEN + i] != SENT) s1 = 0; }
    ok("head sentinel intact", s0);
    ok("tail sentinel intact", s1);

    /* direct ABI balance: push 2 args + dummy return, the shim must pop all 3 */
    uint32_t esp_before = g_esp;
    PUSH32(g_esp, 8);
    PUSH32(g_esp, gbuf0 + 40);
    PUSH32(g_esp, 0xDEAD0000u);
    {
        recomp_func_t f = recomp_lookup_import(va);
        ok("shim is dispatchable from its guest VA", f != 0);
        if (f) f();
    }
    ok("shim popped exactly retaddr + 2 args", g_esp == esp_before);

    args[0] = 0; args[1] = 16;
    ok("NULL buffer -> FALSE", hle_call_guest(va, 2, args) == 0);
    args[0] = gbuf; args[1] = 0;
    ok("zero length -> FALSE", hle_call_guest(va, 2, args) == 0);
    args[0] = 0xFFFFFFF0u; args[1] = 32;
    ok("wrap-around range -> FALSE", hle_call_guest(va, 2, args) == 0);

    printf(fails ? "RESULT: FAIL (%d)\n" : "RESULT: PASS\n", fails);
    return fails ? 1 : 0;
}
