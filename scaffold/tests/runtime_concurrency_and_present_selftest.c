/*
 * runtime_concurrency_and_present_selftest.c — v2.0.3 P1-6 functional & TSan/ASan
 * verification for user32.c, host_lite.c (+ eh_portable.c), present.c, and dsound.c:
 *
 *   1. user32.c g_keys lock-domain & atomic race test: concurrent input thread
 *      (hle_input_key / hle_input_mouse / hle_input_focus) vs guest thread
 *      (TranslateMessage / GetKeyboardState / GetKeyState / GetAsyncKeyState).
 *   2. host_lite.c nested mach_enter/mach_leave, nested hle_block_begin/end,
 *      hle_mach_reset() from depth=3 (verifying single unlock, zero UB),
 *      hle_thread_context_release() on worker exit, and guest EH longjmp
 *      unwinding across nested hle_call_guest() (verifying mach_depth restoration).
 *   3. (When GP_WITH_SDL_PRESENT=1) present.c configurable timing parameters,
 *      exhaustive non-multiple-of-64 dirty-strip coverage + dropped-frame mask
 *      unioning, and dsound.c hle_dsound_get_stats() verification.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "win32hle.h"
#include "touch_gesture.h"

static int g_fails = 0;
#define CHECK(label, cond) do { \
    if (!(cond)) { fprintf(stderr, "[FAIL] %s (line %d)\n", (label), __LINE__); g_fails++; } \
} while (0)

/* ---- Synthetic lifted guest functions for nested hle_call_guest + EH unwind test ---- */
#define VA_OUTER_EH  0x00402000u
#define VA_INNER_THROW 0x00402100u

static int g_eh_caught = 0;
static int g_depth_inside_inner = 0;
static int g_depth_after_catch = 0;

static void lifted_inner_throw(void) {
    /* Runs inside nested hle_call_guest -> mach_depth must be 2 */
    g_depth_inside_inner = hle_mach_depth();
    recomp_ehframe_t *owner = recomp_eh_owner(g_esp);
    if (!owner) abort();
    /* Unwind straight past hle_call_guest back into lifted_outer_eh! */
    recomp_eh_resume(owner, 0x00402080u);
}

static void lifted_outer_eh(void) {
    uint32_t saved_ret = MEM32(g_esp);
    g_cur_func = VA_OUTER_EH;
    recomp_ehframe_t _ehf;
    _ehf.entry_esp = g_esp + 16u; /* above inner call's g_esp */
    _ehf.func = VA_OUTER_EH;
    _ehf.off = 4u;
    _ehf.resume_at = NULL;
    recomp_eh_push(&_ehf);
    if (_setjmp(_ehf.jb) == 0) {
        /* Nested native->guest call increments mach_depth from 1 to 2 */
        (void)hle_call_guest(VA_INNER_THROW, 0, NULL);
    } else {
        g_eh_caught = 1;
        g_depth_after_catch = hle_mach_depth();
    }
    recomp_eh_pop(&_ehf);
    /* Stdcall 0-arg return */
    MEM32(g_esp) = saved_ret;
    g_esp += 4u;
    g_eax = 0xCAFEu;
}

const recomp_dispatch_entry_t recomp_dispatch_table[] = {
    { VA_OUTER_EH, lifted_outer_eh },
    { VA_INNER_THROW, lifted_inner_throw },
};
const uint32_t recomp_dispatch_count = 2u;

static uint32_t call_shim(const char *name, int nargs, const uint32_t *args) {
    uint32_t va = hle_resolve(name);
    if (!va) { fprintf(stderr, "missing shim %s\n", name); abort(); }
    return hle_call_guest(va, nargs, args);
}

/* ---- Concurrent user32 g_keys writer thread ---- */
static atomic_int g_stop_input = 0;

static void *input_writer_thread(void *arg) {
    (void)arg;
    for (int i = 0; !atomic_load(&g_stop_input); i++) {
        hle_input_key(1, 0x10u /* VK_SHIFT */, 0x2Au);
        hle_input_key(1, 0x11u /* VK_CONTROL */, 0x1Du);
        hle_input_key(1, 'A' + (uint32_t)(i % 26), 0x1Eu);
        hle_input_mouse(0x0201u /* WM_LBUTTONDOWN */, 100 + (i & 31), 120 + (i & 31));
        hle_input_mouse(0x0202u /* WM_LBUTTONUP */, 100 + (i & 31), 120 + (i & 31));
        hle_input_key(0, 'A' + (uint32_t)(i % 26), 0x1Eu);
        hle_input_key(0, 0x11u, 0x1Du);
        hle_input_key(0, 0x10u, 0x2Au);
        if ((i & 7) == 7) sched_yield();
        if ((i & 63) == 63) {
            hle_input_focus(0);
            hle_input_focus(1);
        }
    }
    return NULL;
}

static void *lock_probe_worker(void *arg) {
    int *acquired = (int *)arg;
    mach_enter();
    *acquired = (hle_mach_depth() == 1);
    hle_block_begin();
    usleep(500);
    hle_block_end();
    mach_leave();
    hle_thread_context_release();
    return NULL;
}

static int g_urgent_save_flushes = 0;
static int g_hook_last_action = 0;
static int g_custom_skip_state = 0;
static int g_custom_skip_off_calls = 0;
static int g_guest_thread_hook_events = 0;
static void test_urgent_save_hook(int urgent) {
    if (urgent) g_urgent_save_flushes++;
}
static int test_custom_qa_hook(int action) {
    if (action == HLE_QA_QUIT_GAME) {
        g_hook_last_action = action;
        return 1; /* Intercept quit so headless selftest doesn't close SDL */
    }
    return 0;
}
static int test_custom_skip_hook(int action) {
    if (action == HLE_QA_SKIP_TOGGLE) {
        g_custom_skip_state = !g_custom_skip_state;
        return g_custom_skip_state ? HLE_QA_HOOK_HANDLED_ON : HLE_QA_HOOK_HANDLED_OFF;
    }
    if (action == HLE_QA_SKIP_OFF) {
        g_custom_skip_off_calls++;
        g_custom_skip_state = 0;
        return HLE_QA_HOOK_HANDLED_ON;
    }
    return HLE_QA_HOOK_NOT_HANDLED;
}
static void test_guest_thread_hook(int alive) {
    g_guest_thread_hook_events += alive ? 10 : 1;
}

static void test_touch_gestures_pure(void) {
    HleTouch ts;
    HleTouchResult r;

    /* 1. Single-finger tap -> TG_LEFT (Mouse Left Button) */
    memset(&ts, 0, sizeof ts);
    r = hle_touch(&ts, TG_DOWN, 1, 0.50f, 0.50f, 100u, 1);
    CHECK("single tap down emits TG_NONE", r.action == TG_NONE);
    r = hle_touch(&ts, TG_UP, 1, 0.505f, 0.502f, 180u, 1);
    CHECK("single-finger tap emits TG_LEFT (LMB)", r.action == TG_LEFT);

    /* 2. Two-finger tap -> TG_RIGHT (Mouse Right Button) */
    memset(&ts, 0, sizeof ts);
    (void)hle_touch(&ts, TG_DOWN, 1, 0.40f, 0.50f, 200u, 1);
    (void)hle_touch(&ts, TG_DOWN, 2, 0.60f, 0.50f, 220u, 1);
    r = hle_touch(&ts, TG_UP, 2, 0.60f, 0.50f, 290u, 1);
    CHECK("first finger up of 2-finger tap waits", r.action == TG_NONE);
    r = hle_touch(&ts, TG_UP, 1, 0.40f, 0.50f, 310u, 1);
    CHECK("two-finger tap emits TG_RIGHT (RMB)", r.action == TG_RIGHT);

    /* 3. Vertical drag -> TG_WHEEL (Mouse Middle Wheel Scroll) */
    memset(&ts, 0, sizeof ts);
    (void)hle_touch(&ts, TG_DOWN, 1, 0.50f, 0.60f, 400u, 1);
    r = hle_touch(&ts, TG_MOVE, 1, 0.50f, 0.52f, 440u, 1);
    CHECK("vertical drag up emits TG_WHEEL (+1)", r.action == TG_WHEEL && r.wheel > 0);
    r = hle_touch(&ts, TG_MOVE, 1, 0.50f, 0.32f, 490u, 1);
    CHECK("continued vertical drag emits accumulated TG_WHEEL steps", r.action == TG_WHEEL && r.wheel >= 2);
    r = hle_touch(&ts, TG_UP, 1, 0.50f, 0.32f, 520u, 1);
    CHECK("vertical drag release does not misfire TG_LEFT", r.action == TG_NONE);

    /* 4. Horizontal swipe left -> TG_SWIPE_LEFT (default Save) */
    memset(&ts, 0, sizeof ts);
    (void)hle_touch(&ts, TG_DOWN, 1, 0.70f, 0.50f, 600u, 1);
    (void)hle_touch(&ts, TG_MOVE, 1, 0.58f, 0.50f, 650u, 1);
    r = hle_touch(&ts, TG_UP, 1, 0.45f, 0.51f, 720u, 1);
    CHECK("left swipe emits TG_SWIPE_LEFT (Save)", r.action == TG_SWIPE_LEFT);

    /* 5. Horizontal swipe right -> TG_SWIPE_RIGHT (default Load) */
    memset(&ts, 0, sizeof ts);
    (void)hle_touch(&ts, TG_DOWN, 1, 0.30f, 0.50f, 800u, 1);
    (void)hle_touch(&ts, TG_MOVE, 1, 0.44f, 0.50f, 850u, 1);
    r = hle_touch(&ts, TG_UP, 1, 0.56f, 0.51f, 920u, 1);
    CHECK("right swipe emits TG_SWIPE_RIGHT (Load)", r.action == TG_SWIPE_RIGHT);
}

#ifdef GP_WITH_SDL_PRESENT
static void test_quick_actions_and_swipes(void) {
    int sl = 0, sr = 0;
    hle_present_get_swipe_actions(&sl, &sr);
    CHECK("default left swipe action is Save", sl == HLE_QA_SAVE);
    CHECK("default right swipe action is Load", sr == HLE_QA_LOAD);

    hle_present_set_swipe_actions(HLE_QA_AUTO, HLE_QA_CONTEXT_MENU);
    hle_present_get_swipe_actions(&sl, &sr);
    CHECK("custom swipe actions round-trip", sl == HLE_QA_AUTO && sr == HLE_QA_CONTEXT_MENU);
    hle_present_set_swipe_actions(HLE_QA_SAVE, HLE_QA_LOAD);

    CHECK("scancode lookup parses key names",
          hle_present_scancode_from_name("A") > 0 &&
          hle_present_scancode_from_name("Left Ctrl") > 0 &&
          hle_present_scancode_from_name("Return") > 0 &&
          hle_present_scancode_from_name("F6") > 0);

    /* 1. Auto (default 'A') */
    CHECK("trigger HLE_QA_AUTO succeeds", hle_present_trigger_quick_action(HLE_QA_AUTO) == 1);
    CHECK("VK 'A' held during pulse", (hle_input_vk('A') & 0x80u) != 0u);
    hle_present_service_quick_actions(1);
    CHECK("VK 'A' released after pulse service", (hle_input_vk('A') & 0x80u) == 0u);

    /* 2. Skip toggle (default Left Ctrl -> VK_LCONTROL 0xA2 / VK_CONTROL 0x11) */
    CHECK("skip initially inactive", hle_present_is_skip_active() == 0);
    CHECK("skip toggle ON returns 1", hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) == 1);
    CHECK("skip state active & VK_CONTROL held",
          hle_present_is_skip_active() == 1 && ((hle_input_vk(0xA2u) | hle_input_vk(0x11u)) & 0x80u) != 0u);
    CHECK("skip toggle OFF returns 0", hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) == 0);
    CHECK("skip state inactive & VK_CONTROL released",
          hle_present_is_skip_active() == 0 && ((hle_input_vk(0xA2u) | hle_input_vk(0x11u)) & 0x80u) == 0u);

    /* 3. Confirm (Enter 0x0D), Save ('S'), Load ('L'), Settings ('O'), Return Title ('T') */
    CHECK("trigger HLE_QA_CONFIRM", hle_present_trigger_quick_action(HLE_QA_CONFIRM) == 1 && (hle_input_vk(0x0Du) & 0x80u));
    hle_present_service_quick_actions(1);
    CHECK("trigger HLE_QA_SAVE", hle_present_trigger_quick_action(HLE_QA_SAVE) == 1 && (hle_input_vk('S') & 0x80u));
    hle_present_service_quick_actions(1);
    CHECK("trigger HLE_QA_LOAD", hle_present_trigger_quick_action(HLE_QA_LOAD) == 1 && (hle_input_vk('L') & 0x80u));
    hle_present_service_quick_actions(1);
    (void)hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE);
    CHECK("trigger HLE_QA_SETTINGS cancels skip & presses 'O'",
          hle_present_trigger_quick_action(HLE_QA_SETTINGS) == 1 &&
          hle_present_is_skip_active() == 0 &&
          (hle_input_vk('O') & 0x80u));
    hle_present_service_quick_actions(1);
    CHECK("trigger HLE_QA_RETURN_TITLE", hle_present_trigger_quick_action(HLE_QA_RETURN_TITLE) == 1 && (hle_input_vk('T') & 0x80u));
    hle_present_service_quick_actions(1);

    /* 3b. T03 custom SKIP_TOGGLE + SKIP_OFF hook contract & unsupported action contract */
    g_custom_skip_state = 0;
    g_custom_skip_off_calls = 0;
    hle_quick_action_hook = test_custom_skip_hook;
    CHECK("custom skip toggle ON syncs runtime skip state",
          hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) == 1 &&
          g_custom_skip_state == 1 &&
          hle_present_is_skip_active() == 1);
    (void)hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
    CHECK("HLE_QA_SKIP_OFF notifies custom hook & clears authoritative skip state",
          g_custom_skip_state == 0 &&
          g_custom_skip_off_calls == 1 &&
          hle_present_is_skip_active() == 0);
    /* Menu action while custom skip active also forces SKIP_OFF */
    (void)hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE);
    CHECK("opening HLE_QA_SETTINGS while custom skip ON notifies SKIP_OFF",
          hle_present_trigger_quick_action(HLE_QA_SETTINGS) == 1 &&
          g_custom_skip_state == 0 &&
          hle_present_is_skip_active() == 0);
    hle_present_service_quick_actions(1);
    hle_quick_action_hook = NULL;

    hle_present_set_action_supported(HLE_QA_SETTINGS, 0);
    CHECK("disabled action returns HLE_QA_RES_UNSUPPORTED",
          hle_present_is_action_supported(HLE_QA_SETTINGS) == 0 &&
          hle_present_trigger_quick_action(HLE_QA_SETTINGS) == HLE_QA_RES_UNSUPPORTED);
    hle_present_set_action_supported(HLE_QA_SETTINGS, 1);

    /* 3c. T06.4 honest dialogue font scaling contract */
    CHECK("dialogue scale disabled by default on unadapted runtime",
          hle_is_dialogue_scale_supported() == 0 &&
          hle_apply_dialogue_size_pct(115) == HLE_QA_RES_UNSUPPORTED);
    hle_gdi_enable_dialogue_scale(1, 16, 42);
    CHECK("opt-in GDI dialogue scale applies 115%",
          hle_is_dialogue_scale_supported() == 1 &&
          hle_apply_dialogue_size_pct(115) == 1 &&
          hle_get_dialogue_size_pct() == 115);
    hle_gdi_enable_dialogue_scale(0, 16, 42);

    /* 4. Context Menu (RMB -> VK_RBUTTON 0x02) also auto-cancels held Skip */
    (void)hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE);
    CHECK("trigger HLE_QA_CONTEXT_MENU", hle_present_trigger_quick_action(HLE_QA_CONTEXT_MENU) == 1);
    CHECK("context menu cancelled held skip & pressed VK_RBUTTON",
          hle_present_is_skip_active() == 0 && (hle_input_vk(0x02u) & 0x80u) != 0u);
    hle_present_service_quick_actions(1);
    CHECK("VK_RBUTTON released cleanly", (hle_input_vk(0x02u) & 0x80u) == 0u);

    /* 5. Quit Game flushes urgent saves, cancels skip, and calls hook */
    g_urgent_save_flushes = 0;
    g_hook_last_action = 0;
    hle_lifecycle_save_hook = test_urgent_save_hook;
    hle_quick_action_hook = test_custom_qa_hook;
    (void)hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE);
    CHECK("trigger HLE_QA_QUIT_GAME", hle_present_trigger_quick_action(HLE_QA_QUIT_GAME) == 1);
    CHECK("quit game flushed urgent saves & cancelled skip",
          g_urgent_save_flushes == 1 && g_hook_last_action == HLE_QA_QUIT_GAME && hle_present_is_skip_active() == 0);
    hle_quick_action_hook = NULL;
    hle_lifecycle_save_hook = NULL;
}

static void test_dirty_strips_and_timing(void) {
    /* 1. Configurable timing round-trip */
    hle_present_timing_config_t def_cfg, custom_cfg, read_cfg;
    hle_present_get_timing_config(&def_cfg);
    CHECK("default pace_lead_ns is 1.5ms", def_cfg.pace_lead_ns == 1500000ull);
    CHECK("default margin_30fps is 7.5ms", def_cfg.vsync_margin_30fps_ns == 7500000ull);
    CHECK("default margin_60fps is 6.5ms", def_cfg.vsync_margin_60fps_ns == 6500000ull);

    custom_cfg.pace_lead_ns = 2200000ull;
    custom_cfg.vsync_margin_30fps_ns = 5000000ull;
    custom_cfg.vsync_margin_60fps_ns = 4000000ull;
    custom_cfg.max_sleep_chunk_ns = 1200000ull;
    custom_cfg.display_hz_hint = 90u;
    hle_present_set_timing_config(&custom_cfg);
    hle_present_get_timing_config(&read_cfg);
    CHECK("custom timing config round-trips cleanly",
          read_cfg.pace_lead_ns == 2200000ull &&
          read_cfg.vsync_margin_30fps_ns == 5000000ull &&
          read_cfg.vsync_margin_60fps_ns == 4000000ull &&
          read_cfg.max_sleep_chunk_ns == 1200000ull &&
          read_cfg.display_hz_hint == 90u);
    hle_present_set_timing_config(&def_cfg);

    /* 2. Exhaustive dirty-strip coverage across non-multiples of 64 & dropped-frame unions */
    static const int heights[] = { 1, 17, 31, 63, 64, 65, 480, 540, 600, 720, 768, 904, 1080, 1081, 1440, 2161 };
    uint8_t *covered = (uint8_t *)malloc(4096);
    for (size_t hi = 0; hi < sizeof(heights) / sizeof(heights[0]); hi++) {
        int h = heights[hi];
        int bands[][2] = {
            { 0, h },
            { 0, 1 },
            { h - 1, h },
            { h / 3, (h * 2) / 3 + 1 },
            { (h > 5 ? h - 5 : 0), h },
        };
        for (size_t bi = 0; bi < sizeof(bands) / sizeof(bands[0]); bi++) {
            int y0 = bands[bi][0], y1 = bands[bi][1];
            if (y0 < 0) y0 = 0;
            if (y1 > h) y1 = h;
            if (y0 >= y1) continue;
            uint64_t m = hle_present_dirty_mask_for_band(y0, y1, h);
            memset(covered, 0, (size_t)h);
            int bit = 0, uy0 = 0, uy1 = 0;
            while (hle_present_dirty_strip_range(m, h, bit, &uy0, &uy1, &bit)) {
                if (uy0 < 0 || uy1 > h || uy0 >= uy1) {
                    CHECK("strip range strictly within [0, height)", 0);
                    break;
                }
                for (int y = uy0; y < uy1; y++) covered[y] = 1u;
            }
            for (int y = y0; y < y1; y++) {
                if (!covered[y]) {
                    fprintf(stderr, "uncovered row y=%d for h=%d band=[%d,%d)\n", y, h, y0, y1);
                    CHECK("every dirty row covered on non-multiple-of-64 height", 0);
                    break;
                }
            }
        }
        /* Dropped-frame union test: Frame 1 top strip + Frame 2 bottom strip */
        if (h >= 10) {
            uint64_t m_drop = hle_present_dirty_mask_for_band(1, 3, h);
            uint64_t m_next = hle_present_dirty_mask_for_band(h - 3, h - 1, h);
            uint64_t m_union = m_drop | m_next;
            memset(covered, 0, (size_t)h);
            int bit = 0, uy0 = 0, uy1 = 0;
            while (hle_present_dirty_strip_range(m_union, h, bit, &uy0, &uy1, &bit)) {
                for (int y = uy0; y < uy1; y++) covered[y] = 1u;
            }
            CHECK("dropped-frame dirty mask union covers both bands",
                  covered[1] && covered[2] && covered[h - 3] && covered[h - 2]);
        }
    }
    free(covered);

    /* 3. Audio stream & dsound stats under SDL_AUDIODRIVER=dummy */
    int sid = hle_audio_stream_open(44100, 2);
    if (sid >= 0) {
        int16_t pcm[512];
        memset(pcm, 0, sizeof pcm);
        hle_audio_stream_push(sid, pcm, 256);
        hle_audio_stats_t ast;
        hle_dsound_get_stats(&ast);
        CHECK("dsound stats report valid positive sample rate", ast.out_rate > 0 && ast.buffer_samples > 0);
        hle_audio_stream_close(sid);
    }

    /* 4. Unified 8-action quick-bar & configurable swipe actions */
    test_quick_actions_and_swipes();
}
#endif

int main(void) {
    hle_mem_init();
    win32hle_register(win32hle_kernel32);
    win32hle_register(win32hle_kernel32_ext);
    win32hle_register(win32hle_gdi32);
    win32hle_register(win32hle_user32);

    test_touch_gestures_pure();

    /* 1. host_lite.c nesting, nested block, hle_mach_reset(depth=3), and worker context release */
    g_guest_thread_hook_events = 0;
    hle_persistent_guest_thread_hook = test_guest_thread_hook;
    hle_mark_main_thread();
    hle_mark_main_thread(); /* idempotent on same thread */
    CHECK("persistent guest thread hook fires once on hle_mark_main_thread", g_guest_thread_hook_events == 10);
    hle_thread_context_release();
    CHECK("persistent guest thread hook fires unregister on hle_thread_context_release", g_guest_thread_hook_events == 11);
    hle_persistent_guest_thread_hook = NULL;

    CHECK("initial mach_depth == 0", hle_mach_depth() == 0);
    mach_enter();
    mach_enter();
    mach_enter();
    CHECK("nested mach_depth == 3", hle_mach_depth() == 3);
    hle_block_begin();
    hle_block_begin();
    CHECK("nested block_depth == 2", hle_mach_block_depth() == 2);
    hle_block_end();
    CHECK("outer block still active at depth 1", hle_mach_block_depth() == 1);
    hle_block_end();
    CHECK("block_depth back to 0", hle_mach_block_depth() == 0);

    /* hle_mach_reset from depth=3 MUST unlock g_mach exactly once (no double/triple unlock UB!) */
    hle_mach_reset();
    CHECK("hle_mach_reset sets mach_depth == 0", hle_mach_depth() == 0);

    int worker_ok = 0;
    pthread_t wt;
    pthread_create(&wt, NULL, lock_probe_worker, &worker_ok);
    pthread_join(wt, NULL);
    CHECK("worker thread cleanly acquired & released g_mach after hle_mach_reset", worker_ok == 1);

    /* 2. Guest EH longjmp unwind across nested hle_call_guest */
    uint32_t ret = hle_call_guest(VA_OUTER_EH, 0, NULL);
    CHECK("EH caught unwind across nested hle_call_guest", ret == 0xCAFEu && g_eh_caught == 1);
    CHECK("inner call saw mach_depth == 2", g_depth_inside_inner == 2);
    CHECK("recomp_eh_resume restored mach_depth back to 1", g_depth_after_catch == 1);
    CHECK("outer return unlocked g_mach cleanly (mach_depth == 0)", hle_mach_depth() == 0);

    worker_ok = 0;
    pthread_create(&wt, NULL, lock_probe_worker, &worker_ok);
    pthread_join(wt, NULL);
    CHECK("g_mach not leaked after EH unwind across nested hle_call_guest", worker_ok == 1);

    /* 3. Concurrent user32.c g_keys TSan stress */
    uint32_t msg_va = hle_va(hle_alloc(32u));
    uint32_t kbd_va = hle_va(hle_alloc(256u));
    uint32_t va_trans = hle_resolve("TranslateMessage");
    uint32_t va_kbd   = hle_resolve("GetKeyboardState");
    uint32_t va_ks    = hle_resolve("GetKeyState");
    uint32_t va_aks   = hle_resolve("GetAsyncKeyState");
    atomic_store(&g_stop_input, 0);
    pthread_t it;
    pthread_create(&it, NULL, input_writer_thread, NULL);

    for (int i = 0; i < 400; i++) {
        MEM32(msg_va + 0) = 0u;
        MEM32(msg_va + 4) = 0x0100u; /* WM_KEYDOWN */
        MEM32(msg_va + 8) = 'A' + (uint32_t)(i % 26);
        MEM32(msg_va + 12) = 0x001E0001u;
        uint32_t ta[1] = { msg_va };
        (void)hle_call_guest(va_trans, 1, ta);
        uint32_t ka[1] = { kbd_va };
        (void)hle_call_guest(va_kbd, 1, ka);
        uint32_t vk_a[1] = { 0x10u };
        (void)hle_call_guest(va_ks, 1, vk_a);
        (void)hle_call_guest(va_aks, 1, vk_a);
        (void)hle_input_vk('A');
    }
    atomic_store(&g_stop_input, 1);
    pthread_join(it, NULL);
    hle_free(hle_ptr(kbd_va));
    hle_free(hle_ptr(msg_va));

#ifdef GP_WITH_SDL_PRESENT
    test_dirty_strips_and_timing();
#endif

    if (g_fails == 0) {
        printf("runtime_concurrency_and_present_selftest: PASS\n");
        return 0;
    }
    fprintf(stderr, "runtime_concurrency_and_present_selftest: %d failure(s)\n", g_fails);
    return 1;
}
