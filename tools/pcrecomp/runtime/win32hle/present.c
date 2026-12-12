/*
 * present.c - SDL2 present/input layer (R73: main-thread ownership + pooled frames,
 * full FILLING drain before free, verified main_blit, direct-mode close, cancel fallback)
 *
 * macOS/AppKit requires all video work on the PROCESS MAIN THREAD. The guest
 * runs on a worker thread, so this file keeps:
 *
 *   - a state machine: STOPPED -> RUNNING -> CLOSING -> STOPPED
 *   - a bounded pool of frame buffers with explicit ownership, so the consumer
 *     never reads memory the producer may write, and teardown never frees memory
 *     a FILLING producer is still writing
 *   - a main loop that keeps pumping SDL events even when no frame arrives
 *
 * Ownership per buffer: FREE -> FILLING (guest) -> READY -> READING (main) -> FREE.
 * Only the guest writes FILLING; only the main thread reads READING.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <pthread.h>
#include <sched.h>
#include <SDL2/SDL.h>
#if defined(__ANDROID__) && (defined(__aarch64__) || defined(__ARM_NEON))
#include <arm_neon.h>
#endif
#if defined(__APPLE__) && !defined(AP_IOS) && defined(__aarch64__)
#include <dlfcn.h>
#include <SDL2/SDL_syswm.h>
#endif
#include "win32hle.h"
#include "sdl_keymap.h"

/* SDL entry thread is registered before the guest is started. On macOS,
 * AppKit additionally requires that this is the process main thread. */
static pthread_t g_video_owner;
static void present_ensure_cv(void);
__attribute__((constructor)) static void present_owner_init(void) { g_video_owner=pthread_self(); present_ensure_cv(); }
static int present_owner_thread(void) {
#if defined(__APPLE__)
    return pthread_main_np()!=0;
#else
    return pthread_equal(pthread_self(),g_video_owner)!=0;
#endif
}

#define WM_CLOSE        0x0010u
#define WM_QUIT         0x0012u
#define WM_KEYDOWN      0x0100u
#define WM_KEYUP        0x0101u
#define WM_MOUSEMOVE    0x0200u
#define WM_LBUTTONDOWN  0x0201u
#define WM_LBUTTONUP    0x0202u
#define WM_RBUTTONDOWN  0x0204u
#define WM_RBUTTONUP    0x0205u
#define WM_MBUTTONDOWN  0x0207u
#define WM_MBUTTONUP    0x0208u

enum { ST_STOPPED = 0, ST_RUNNING = 1, ST_CLOSING = 2 };
enum { BUF_FREE = 0, BUF_FILLING = 1, BUF_READY = 2, BUF_READING = 3 };
#define POOL_N 3
#if defined(AP_IOS)
#define AP_WINDOW_FLAGS (SDL_WINDOW_SHOWN | SDL_WINDOW_BORDERLESS | SDL_WINDOW_RESIZABLE)
extern void ap_ios_show_game_window(SDL_Window *window);
#elif defined(__ANDROID__)
#define AP_WINDOW_FLAGS (SDL_WINDOW_SHOWN | SDL_WINDOW_FULLSCREEN)
extern void ap_android_on_frame_presented(uint64_t draw_work_ns) __attribute__((weak));
#else
#define AP_WINDOW_FLAGS (SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI)
#endif
static uint32_t present_wall_ms(void) { return (uint32_t)(hle_mono_ns()/1000000u); }

#define HLE_DIRTY_ALL (~0ull)

typedef struct { uint32_t *px; int state; uint64_t submit_seq; int is_abgr; uint64_t dirty_mask; } fbuf_t;

static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cv  = PTHREAD_COND_INITIALIZER;
static pthread_once_t  g_cv_once = PTHREAD_ONCE_INIT;
#if !defined(__APPLE__)
static int             g_cv_monotonic;
#endif

static void present_cv_init_once(void)
{
#if !defined(__APPLE__)
    pthread_condattr_t ca;
    if (pthread_condattr_init(&ca) == 0) {
        if (pthread_condattr_setclock(&ca, CLOCK_MONOTONIC) == 0 &&
            pthread_cond_init(&g_cv, &ca) == 0) {
            g_cv_monotonic = 1;
            pthread_condattr_destroy(&ca);
            return;
        }
        pthread_condattr_destroy(&ca);
    }
#endif
    pthread_cond_init(&g_cv, NULL);
}

static void present_ensure_cv(void)
{
    pthread_once(&g_cv_once, present_cv_init_once);
}

static void present_cv_wait_ns_locked(uint64_t wait_ns)
{
    if (!wait_ns) return;
    present_ensure_cv();
#if defined(__APPLE__)
    struct timespec rel = {
        (time_t)(wait_ns / 1000000000ull),
        (long)(wait_ns % 1000000000ull)
    };
    pthread_cond_timedwait_relative_np(&g_cv, &g_mtx, &rel);
#else
    struct timespec ts;
    clock_gettime(g_cv_monotonic ? CLOCK_MONOTONIC : CLOCK_REALTIME, &ts);
    uint64_t nsec = (uint64_t)ts.tv_nsec + (wait_ns % 1000000000ull);
    ts.tv_sec += (time_t)(wait_ns / 1000000000ull) + (time_t)(nsec / 1000000000ull);
    ts.tv_nsec = (long)(nsec % 1000000000ull);
    pthread_cond_timedwait(&g_cv, &g_mtx, &ts);
#endif
}

static int  g_state = ST_STOPPED;
static fbuf_t g_pool[POOL_N];
static uint32_t *g_ext_pool[POOL_N];
static int  g_ext_pool_n, g_ext_w, g_ext_h;
static int  g_pool_external;
static int  g_w, g_h;
static uint64_t g_dropped_mask;

static SDL_Window   *g_win;
static SDL_Renderer *g_ren;
static SDL_Texture  *g_tex;
static SDL_Texture  *g_tex_ring[POOL_N];
static uint64_t      g_tex_dirty_mask[POOL_N];
static int           g_tex_ring_idx;
static int           g_tex_has_frame;
static int           g_tex_is_abgr;
static int           g_tex_is_abgr_ready;
static uint32_t     *g_upload_abgr;
static size_t        g_upload_abgr_cap;
static int           g_is_dummy_video;
static int           g_force_pace = -1;
static int           g_pace_win_open;
static SDL_Surface  *g_wsurf;
static int           g_sdl_event_pending;
static int           g_event_watch_added;
static int           g_fps_limit = -1;
static uint64_t      g_next_pace_ns;
static uint64_t      g_last_swap_done_ns;
static int           g_timing_cfg_inited;
static hle_present_timing_config_t g_timing_cfg = {
    1500000ull, /* pace_lead_ns: 1.5 ms default */
    7500000ull, /* vsync_margin_30fps_ns: 7.5 ms default */
    6500000ull, /* vsync_margin_60fps_ns: 6.5 ms default */
    2000000ull, /* max_sleep_chunk_ns: 2.0 ms default */
    0u          /* display_hz_hint: 0 = auto-query display mode */
};
static uint32_t      g_detected_display_hz;
static pthread_mutex_t g_perf_ev_mtx = PTHREAD_MUTEX_INITIALIZER;
static FILE         *g_perf_ev_fp;
static int           g_perf_ev_checked;
static int           g_perf_ev_manual_win;
static int           g_perf_ev_win_started;
static int           g_perf_ev_static_open;
static int           g_perf_ev_io_emitted;
static int           g_perf_ev_win_end_emitted;
static uint64_t      g_perf_ev_frame_seq;
static uint64_t      g_perf_ev_cf_base_ns;
static uint64_t      g_perf_ev_start_ns;
static uint64_t      g_perf_ev_last_ts;
static char          g_perf_ev_run_id[96];
static char          g_perf_ev_scenario[96];
#ifdef AP_IOS
static int ios_tex_ready, ios_draw_w, ios_draw_h, ios_repaint;
static uint64_t ios_check_until, ios_next_check;
#endif

static int  g_open_req, g_open_done, g_open_ok, g_open_w, g_open_h;
static int  g_title_dirty, g_fullscreen_dirty, g_want_fullscreen;
static char g_open_title[256];

static uint32_t *g_icon_rgba;
static int       g_icon_w, g_icon_h;
static int       g_user_quit_req;
static uint32_t  g_user_quit_ms;
void (*hle_lifecycle_save_hook)(int urgent);

static uint64_t g_frames_in, g_frames_shown, g_frames_dropped;
static uint64_t g_partial_uploads, g_upload_rows_total;
static volatile uint64_t g_upload_seq;
static int g_drop_oldest_on_full;
static int g_profile;
static uint64_t g_producer_wait_ns,g_blit_ns;
static __thread uint64_t g_tl_pace_deadline_ns;
static __thread uint64_t g_tl_pace_done_ns;

static void perf_ev_emit_io_atexit(void);

static void perf_ev_sanitize(const char *src, char *dst, size_t cap, const char *fallback)
{
    if (!cap) return;
    if (!src || !*src) src = fallback ? fallback : "";
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 1 < cap; i++) {
        char c = src[i];
        if (c != '"' && c != '\\' && (unsigned char)c >= 32u) dst[j++] = c;
    }
    dst[j] = '\0';
}

static uint64_t perf_ev_now_locked(void)
{
    uint64_t ts = hle_mono_ns();
    if (ts < g_perf_ev_last_ts) ts = g_perf_ev_last_ts;
    g_perf_ev_last_ts = ts;
    return ts;
}

static uint64_t perf_ev_current_createfile_ns(void)
{
    uint64_t cf_ns = 0;
    int nshims = hle_shim_total();
    for (int i = 0; i < nshims; i++) {
        const char *nm = hle_shim_name_at(i);
        if (nm && (!strcmp(nm, "CreateFileA") || !strcmp(nm, "CreateFileW")))
            cf_ns += hle_shim_ns_main[i];
    }
    return cf_ns;
}

static void perf_ev_open_window_locked(FILE *fp)
{
    if (!fp || g_perf_ev_win_started || g_perf_ev_win_end_emitted) return;
    g_perf_ev_win_started = 1;
    g_perf_ev_cf_base_ns = perf_ev_current_createfile_ns();
    g_perf_ev_start_ns = perf_ev_now_locked();
    fprintf(fp,
            "{\"type\":\"window_start\",\"ts_ns\":%llu,\"run_id\":\"%s\",\"scenario\":\"%s\"}\n",
            (unsigned long long)g_perf_ev_start_ns, g_perf_ev_run_id, g_perf_ev_scenario);
}

static FILE *perf_ev_stream_locked(void)
{
    if (!g_perf_ev_checked) {
        g_perf_ev_checked = 1;
        const char *path = getenv("GP_PERF_EVENTS_JSONL");
        if (path && *path) {
            const char *mw = getenv("GP_PERF_MANUAL_WINDOW");
            g_perf_ev_manual_win = (mw && (*mw == '1' || *mw == 't' || *mw == 'T')) ? 1 : 0;
            perf_ev_sanitize(getenv("GP_PERF_RUN_ID"), g_perf_ev_run_id, sizeof g_perf_ev_run_id, "local");
            perf_ev_sanitize(getenv("GP_PERF_SCENARIO"), g_perf_ev_scenario, sizeof g_perf_ev_scenario, "default");
            g_perf_ev_fp = fopen(path, "a");
            if (g_perf_ev_fp) {
                setvbuf(g_perf_ev_fp, NULL, _IOLBF, 0);
                hle_shim_timing = 1;
                if (!g_perf_ev_manual_win) {
                    perf_ev_open_window_locked(g_perf_ev_fp);
                }
                atexit(perf_ev_emit_io_atexit);
            }
        }
    }
    return g_perf_ev_fp;
}

static void perf_ev_ensure_window_start(void)
{
    if (g_perf_ev_checked) return;
    pthread_mutex_lock(&g_perf_ev_mtx);
    (void)perf_ev_stream_locked();
    pthread_mutex_unlock(&g_perf_ev_mtx);
}

static void perf_ev_manual_window_start(void)
{
    if (g_perf_ev_checked && !g_perf_ev_fp) return;
    pthread_mutex_lock(&g_perf_ev_mtx);
    FILE *fp = perf_ev_stream_locked();
    perf_ev_open_window_locked(fp);
    pthread_mutex_unlock(&g_perf_ev_mtx);
}

static void perf_ev_emit_frame(int is_dynamic)
{
    if (g_perf_ev_checked && !g_perf_ev_fp) return;
    pthread_mutex_lock(&g_perf_ev_mtx);
    FILE *fp = perf_ev_stream_locked();
    if (fp) {
        uint64_t seq = ++g_perf_ev_frame_seq;
        uint64_t ts = perf_ev_now_locked();
        if (is_dynamic) {
            if (g_perf_ev_static_open) {
                g_perf_ev_static_open = 0;
                fprintf(fp, "{\"type\":\"static_wait_end\",\"ts_ns\":%llu,\"run_id\":\"%s\",\"scenario\":\"%s\"}\n",
                        (unsigned long long)ts, g_perf_ev_run_id, g_perf_ev_scenario);
            }
            fprintf(fp, "{\"type\":\"frame\",\"ts_ns\":%llu,\"dynamic\":true,\"frame_seq\":%llu,\"run_id\":\"%s\",\"scenario\":\"%s\"}\n",
                    (unsigned long long)ts, (unsigned long long)seq,
                    g_perf_ev_run_id, g_perf_ev_scenario);
        } else {
            fprintf(fp, "{\"type\":\"frame\",\"ts_ns\":%llu,\"dynamic\":false,\"frame_seq\":%llu,\"run_id\":\"%s\",\"scenario\":\"%s\"}\n",
                    (unsigned long long)ts, (unsigned long long)seq,
                    g_perf_ev_run_id, g_perf_ev_scenario);
            if (g_perf_ev_win_started && !g_perf_ev_win_end_emitted && !g_perf_ev_static_open) {
                g_perf_ev_static_open = 1;
                fprintf(fp, "{\"type\":\"static_wait_start\",\"ts_ns\":%llu,\"run_id\":\"%s\",\"scenario\":\"%s\"}\n",
                        (unsigned long long)ts, g_perf_ev_run_id, g_perf_ev_scenario);
            }
        }
    }
    pthread_mutex_unlock(&g_perf_ev_mtx);
}

static void perf_ev_emit_io_summary(void)
{
    if (g_perf_ev_checked && !g_perf_ev_fp) return;
    uint64_t fin = 0, fshown = 0;
    pthread_mutex_lock(&g_mtx);
    fin = g_frames_in;
    fshown = g_frames_shown;
    pthread_mutex_unlock(&g_mtx);

    pthread_mutex_lock(&g_perf_ev_mtx);
    FILE *fp = perf_ev_stream_locked();
    if (fp && !g_perf_ev_win_started) {
        perf_ev_open_window_locked(fp);
    }
    if (fp && g_perf_ev_static_open) {
        uint64_t ts_close = perf_ev_now_locked();
        g_perf_ev_static_open = 0;
        fprintf(fp, "{\"type\":\"static_wait_end\",\"ts_ns\":%llu,\"run_id\":\"%s\",\"scenario\":\"%s\"}\n",
                (unsigned long long)ts_close, g_perf_ev_run_id, g_perf_ev_scenario);
    }
    if (fp && !g_perf_ev_io_emitted) {
        g_perf_ev_io_emitted = 1;
        uint64_t cf_cur = perf_ev_current_createfile_ns();
        uint64_t cf_ns = (cf_cur >= g_perf_ev_cf_base_ns) ? (cf_cur - g_perf_ev_cf_base_ns) : cf_cur;
        hle_audio_stats_t ast;
        memset(&ast, 0, sizeof ast);
        hle_dsound_get_stats(&ast);
        uint64_t ts = perf_ev_now_locked();
        fprintf(fp, "{\"type\":\"io_stat\",\"ts_ns\":%llu,\"createfile_wall_ms\":%.3f,\"audio_underruns\":%llu,\"run_id\":\"%s\",\"scenario\":\"%s\"}\n",
                (unsigned long long)ts, (double)cf_ns / 1e6, (unsigned long long)ast.stream_underruns,
                g_perf_ev_run_id, g_perf_ev_scenario);
    }
    if (fp && !g_perf_ev_win_end_emitted) {
        g_perf_ev_win_end_emitted = 1;
        uint64_t ts = perf_ev_now_locked();
        double dur_ms = (ts >= g_perf_ev_start_ns) ? ((double)(ts - g_perf_ev_start_ns) / 1e6) : 0.0;
        fprintf(fp, "{\"type\":\"window_end\",\"ts_ns\":%llu,\"window_duration_ms\":%.3f,\"frames_in\":%llu,\"frames_shown\":%llu,\"run_id\":\"%s\",\"scenario\":\"%s\"}\n",
                (unsigned long long)ts, dur_ms, (unsigned long long)fin, (unsigned long long)fshown,
                g_perf_ev_run_id, g_perf_ev_scenario);
        fflush(fp);
    }
    pthread_mutex_unlock(&g_perf_ev_mtx);
}

static void perf_ev_emit_io_atexit(void)
{
    perf_ev_emit_io_summary();
}

void hle_perf_event_log(const char *type, const char *kind, const char *detail)
{
    if (!type || !*type) return;
    if (g_perf_ev_checked && !g_perf_ev_fp) return;
    pthread_mutex_lock(&g_perf_ev_mtx);
    FILE *fp = perf_ev_stream_locked();
    if (fp) {
        uint64_t ts = perf_ev_now_locked();
        char tbuf[48] = {0}, kbuf[96] = {0}, dbuf[160] = {0};
        perf_ev_sanitize(type, tbuf, sizeof tbuf, "event");
        perf_ev_sanitize(kind, kbuf, sizeof kbuf, "");
        perf_ev_sanitize(detail, dbuf, sizeof dbuf, "");
        fprintf(fp, "{\"type\":\"%s\",\"ts_ns\":%llu,\"kind\":\"%s\",\"detail\":\"%s\",\"run_id\":\"%s\",\"scenario\":\"%s\"}\n",
                tbuf, (unsigned long long)ts, kbuf, dbuf, g_perf_ev_run_id, g_perf_ev_scenario);
    }
    pthread_mutex_unlock(&g_perf_ev_mtx);
}

static void present_timing_init_once(void)
{
    if (__atomic_load_n(&g_timing_cfg_inited, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&g_mtx);
    if (!g_timing_cfg_inited) {
        const char *e;
        if ((e = getenv("HLE_PACE_LEAD_US")) && *e && atoll(e) >= 0)
            g_timing_cfg.pace_lead_ns = (uint64_t)atoll(e) * 1000ull;
        if ((e = getenv("HLE_VSYNC_MARGIN30_US")) && *e && atoll(e) >= 0)
            g_timing_cfg.vsync_margin_30fps_ns = (uint64_t)atoll(e) * 1000ull;
        if ((e = getenv("HLE_VSYNC_MARGIN60_US")) && *e && atoll(e) >= 0)
            g_timing_cfg.vsync_margin_60fps_ns = (uint64_t)atoll(e) * 1000ull;
        if ((e = getenv("HLE_MAX_SLEEP_CHUNK_US")) && *e && atoll(e) >= 100)
            g_timing_cfg.max_sleep_chunk_ns = (uint64_t)atoll(e) * 1000ull;
        if ((e = getenv("HLE_DISPLAY_HZ")) && *e && atoi(e) > 0)
            g_timing_cfg.display_hz_hint = (uint32_t)atoi(e);
        __atomic_store_n(&g_timing_cfg_inited, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_mtx);
}

void hle_present_get_timing_config(hle_present_timing_config_t *out)
{
    if (!out) return;
    present_timing_init_once();
    pthread_mutex_lock(&g_mtx);
    *out = g_timing_cfg;
    if (out->display_hz_hint == 0u && g_detected_display_hz > 0u)
        out->display_hz_hint = g_detected_display_hz;
    pthread_mutex_unlock(&g_mtx);
}

void hle_present_set_timing_config(const hle_present_timing_config_t *cfg)
{
    if (!cfg) return;
    present_timing_init_once();
    pthread_mutex_lock(&g_mtx);
    g_timing_cfg.pace_lead_ns = cfg->pace_lead_ns;
    g_timing_cfg.vsync_margin_30fps_ns = cfg->vsync_margin_30fps_ns;
    g_timing_cfg.vsync_margin_60fps_ns = cfg->vsync_margin_60fps_ns;
    g_timing_cfg.max_sleep_chunk_ns = cfg->max_sleep_chunk_ns >= 100000ull ? cfg->max_sleep_chunk_ns : 2000000ull;
    g_timing_cfg.display_hz_hint = cfg->display_hz_hint;
    pthread_mutex_unlock(&g_mtx);
}

static inline int dirty_strip_height(int h)
{
    int sh = (h + 63) >> 6;
    return sh > 0 ? sh : 1;
}

uint64_t hle_present_dirty_mask_for_band(int y0, int y1, int h)
{
    if (h <= 0) return 0ull;
    if (y0 < 0) y0 = 0;
    if (y1 > h) y1 = h;
    if (y0 >= y1) return 0ull;
    if (y0 == 0 && y1 == h) return HLE_DIRTY_ALL;
    int sh = dirty_strip_height(h);
    int b0 = y0 / sh;
    int b1 = (y1 - 1) / sh;
    if (b0 < 0) b0 = 0;
    if (b0 > 63) b0 = 63;
    if (b1 < b0) b1 = b0;
    if (b1 > 63) b1 = 63;
    uint64_t hi = (b1 == 63) ? ~0ull : ((1ull << (b1 + 1)) - 1ull);
    uint64_t lo = (b0 == 0) ? 0ull : ((1ull << b0) - 1ull);
    return hi & ~lo;
}

static inline uint64_t dirty_mask_from_band(int y0, int y1, int h)
{
    return hle_present_dirty_mask_for_band(y0, y1, h);
}

/* Pure contiguous dirty-strip iterator over [start_bit, 64). Returns 1 when a
 * valid clamped row band [out_y0, out_y1) in [0, height) is produced. */
int hle_present_dirty_strip_range(uint64_t dirty_mask, int height, int start_bit,
                                  int *out_y0, int *out_y1, int *out_next_bit)
{
    if (height <= 0 || start_bit < 0 || start_bit >= 64) {
        if (out_next_bit) *out_next_bit = 64;
        return 0;
    }
    int sh = dirty_strip_height(height);
    uint64_t rem = (start_bit == 0) ? dirty_mask : (dirty_mask & (~0ull << start_bit));
    while (rem) {
        int b0 = __builtin_ctzll(rem);
        uint64_t shifted = rem >> b0;
        int run = (shifted == ~0ull) ? (64 - b0) : __builtin_ctzll(~shifted);
        int next_b = (b0 + run >= 64) ? 64 : (b0 + run);
        int uy0 = b0 * sh;
        int uy1 = (b0 + run) * sh;
        if (uy1 > height) uy1 = height;
        rem = (next_b >= 64) ? 0ull : (dirty_mask & (~0ull << next_b));
        if (uy0 < uy1) {
            if (out_y0) *out_y0 = uy0;
            if (out_y1) *out_y1 = uy1;
            if (out_next_bit) *out_next_bit = next_b;
            return 1;
        }
    }
    if (out_next_bit) *out_next_bit = 64;
    return 0;
}

void hle_present_profile_dump(void) {
    pthread_mutex_lock(&g_mtx);
    double avg_rows = g_frames_shown ? ((double)g_upload_rows_total / (double)g_frames_shown) : 0.0;
    fprintf(stderr,"[profile] present submitted=%llu shown=%llu dropped=%llu partial_uploads=%llu avg_upload_rows=%.1f producer_pool_wait_ms=%.3f blit_ms=%.3f\n",
        (unsigned long long)g_frames_in,(unsigned long long)g_frames_shown,
        (unsigned long long)g_frames_dropped,
        (unsigned long long)g_partial_uploads, avg_rows,
        g_producer_wait_ns/1e6,g_blit_ns/1e6);
    pthread_mutex_unlock(&g_mtx);
}

void hle_present_set_drop_oldest(int enable) {
    __atomic_store_n(&g_drop_oldest_on_full, enable != 0, __ATOMIC_RELEASE);
}

void hle_present_set_fps_limit(int fps) {
    int v = (fps <= 0) ? 0 : (fps <= 30 ? 30 : 60);
    __atomic_store_n(&g_fps_limit, v, __ATOMIC_RELEASE);
    __atomic_store_n(&g_next_pace_ns, 0, __ATOMIC_RELEASE);
}

int hle_present_get_fps_limit(void) {
    int fps = __atomic_load_n(&g_fps_limit, __ATOMIC_ACQUIRE);
    if (fps < 0) {
        const char *env = getenv("AP_FPS_LIMIT");
        fps = (env && *env) ? atoi(env) : 60;
        if (fps < 0) fps = 0;
        __atomic_store_n(&g_fps_limit, fps, __ATOMIC_RELEASE);
    }
    return fps;
}

static int present_force_pace_enabled(void) {
    int fp = __atomic_load_n(&g_force_pace, __ATOMIC_ACQUIRE);
    if (fp < 0) {
        const char *e = getenv("AP_FORCE_PACE");
        fp = (e && *e && *e != '0') ? 1 : 0;
        __atomic_store_n(&g_force_pace, fp, __ATOMIC_RELEASE);
    }
    return fp;
}

static int present_effective_fps_limit(void) {
    int fps = hle_present_get_fps_limit();
    /* Boost 30 FPS power-save mode to 60 FPS while holding Ctrl fast-forward. */
    if (fps > 0 && fps < 60 &&
        ((hle_input_vk(0x11) | hle_input_vk(0xA2) | hle_input_vk(0xA3)) & 0x80u))
        fps = 60;
    return fps;
}

int hle_present_is_paced(void) {
    if (__atomic_load_n(&g_is_dummy_video, __ATOMIC_ACQUIRE) && !present_force_pace_enabled())
        return 0;
    if (!__atomic_load_n(&g_pace_win_open, __ATOMIC_ACQUIRE))
        return 0;
    int st = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    if (st != ST_RUNNING && st != ST_STOPPED)
        return 0;
    return hle_present_get_fps_limit() > 0;
}

static void present_sleep_until_ns(uint64_t deadline) {
    uint64_t now = hle_mono_ns();
    if (now >= deadline) return;
    uint64_t wait_ns = deadline - now;
    struct timespec ts;
    ts.tv_sec  = (time_t)(wait_ns / 1000000000ull);
    ts.tv_nsec = (long)(wait_ns % 1000000000ull);
    hle_block_begin();
    nanosleep(&ts, NULL);
    hle_block_end();
}

static void present_flush_pace_if_pending(void) {
    uint64_t deadline = g_tl_pace_deadline_ns;
    if (!deadline) return;
    g_tl_pace_deadline_ns = 0;
    present_sleep_until_ns(deadline);
    g_tl_pace_done_ns = hle_mono_ns();
}

static int present_consume_recent_pace(uint32_t ms) {
    if (ms > 4u) return 0;
    uint64_t done = g_tl_pace_done_ns;
    if (!done) return 0;
    g_tl_pace_done_ns = 0;
    return (hle_mono_ns() - done) < 4000000ull;
}

void hle_present_pace_guest(void) {
    if (!hle_present_is_paced()) {
        g_tl_pace_deadline_ns = 0;
        return;
    }
    int fps = present_effective_fps_limit();
    if (fps <= 0) {
        g_tl_pace_deadline_ns = 0;
        return;
    }

    present_timing_init_once();
    hle_on_sleep_pace_hook = present_consume_recent_pace;
    uint64_t interval_ns = 1000000000ull / (uint64_t)fps;
    uint64_t now = hle_mono_ns();
    uint64_t next = __atomic_load_n(&g_next_pace_ns, __ATOMIC_ACQUIRE);
    uint64_t swap = __atomic_load_n(&g_last_swap_done_ns, __ATOMIC_ACQUIRE);
    uint64_t lead_ns = g_timing_cfg.pace_lead_ns;

    if (!next || now >= next) {
        uint64_t target = (next && (now - next) < interval_ns) ? (next + interval_ns) : (now + interval_ns);
        if (swap && now >= swap && (now - swap) < interval_ns) {
            uint64_t anchored = swap + lead_ns;
            while (anchored <= now + 1000000ull) anchored += interval_ns;
            target = anchored;
        }
        __atomic_store_n(&g_next_pace_ns, target, __ATOMIC_RELEASE);
        g_tl_pace_deadline_ns = 0;
        g_tl_pace_done_ns = now;
        return;
    }

    uint64_t next_target = next + interval_ns;
    if (swap && next > swap && (next - swap) < interval_ns * 2ull) {
        uint64_t ideal = swap + lead_ns;
        while (ideal + (interval_ns / 2ull) < next) ideal += interval_ns;
        int64_t err = (int64_t)ideal - (int64_t)next;
        int64_t nudge = (err > 4000000ll || err < -4000000ll) ? (err / 2) : (err / 4);
        if (nudge > 8000000ll) nudge = 8000000ll;
        if (nudge < -8000000ll) nudge = -8000000ll;
        next_target = (uint64_t)((int64_t)next_target + nudge);
    }
    __atomic_store_n(&g_next_pace_ns, next_target, __ATOMIC_RELEASE);

    /* Never sleep while holding a guest CRITICAL_SECTION: defer until hle_leave_cs drops CS count to 0. */
    if (hle_cs_held_count() > 0) {
        hle_on_cs_released_hook = present_flush_pace_if_pending;
        g_tl_pace_deadline_ns = next;
        return;
    }
    present_sleep_until_ns(next);
    g_tl_pace_done_ns = hle_mono_ns();
}

static int SDLCALL present_sdl_event_watch(void *userdata, SDL_Event *event) {
    (void)userdata;
    (void)event;
    __atomic_store_n(&g_sdl_event_pending, 1, __ATOMIC_RELEASE);
    /* Never lock g_mtx on the video owner thread itself; external threads (e.g. Android
     * UI thread pushing touch/key/lifecycle events) wake SDLThread's condvar directly
     * in <15us without relying on Android's missing SDL_VideoDevice->SendWakeupEvent. */
    if (!present_owner_thread() && __atomic_load_n(&g_state, __ATOMIC_ACQUIRE) == ST_RUNNING) {
        present_ensure_cv();
        pthread_mutex_lock(&g_mtx);
        pthread_cond_broadcast(&g_cv);
        pthread_mutex_unlock(&g_mtx);
    }
    return 1;
}

static void present_wake_main(void) {
    /* SDLThread waits directly on g_cv (which callers already broadcast under g_mtx),
     * avoiding SDL_PushEvent mutex churn and Android's unimplemented SendWakeupEvent. */
}

static uint32_t mouse_lparam(int x, int y) { return ((uint32_t)(y & 0xFFFF) << 16) | ((uint32_t)x & 0xFFFF); }

static int any_in_flight_locked(void)
{
    for (int i = 0; i < POOL_N; i++)
        if (g_pool[i].state == BUF_FILLING || g_pool[i].state == BUF_READING)
            return 1;
    return 0;
}

static void pool_free_all_locked(void)
{
    while (any_in_flight_locked())
        pthread_cond_wait(&g_cv, &g_mtx);
    for (int i = 0; i < POOL_N; i++) {
        if (g_pool[i].px) {
            if (!g_pool_external) free(g_pool[i].px);
            g_pool[i].px = NULL;
        }
        g_pool[i].state = BUF_FREE;
        g_pool[i].submit_seq = 0;
        g_pool[i].is_abgr = 0;
        g_pool[i].dirty_mask = 0ull;
    }
    g_pool_external = 0;
    g_dropped_mask = 0ull;
    __atomic_store_n(&g_tex_is_abgr_ready, 0, __ATOMIC_RELEASE);
}

static int pool_alloc_locked(int w, int h)
{
    pool_free_all_locked();
    if (g_ext_pool_n == POOL_N && g_ext_w == w && g_ext_h == h) {
        size_t bytes = (size_t)w * (size_t)h * 4u;
        for (int i = 0; i < POOL_N; i++) {
            g_pool[i].px = g_ext_pool[i];
            memset(g_pool[i].px, 0, bytes);
            g_pool[i].state = BUF_FREE;
        }
        g_pool_external = 1;
        return 0;
    }
    g_pool_external = 0;
    for (int i = 0; i < POOL_N; i++) {
        g_pool[i].px = (uint32_t *)calloc((size_t)w * (size_t)h, 4);
        if (!g_pool[i].px) {
            pool_free_all_locked();
            return -1;
        }
        g_pool[i].state = BUF_FREE;
    }
    return 0;
}

static void destroy_video_targets(void)
{
#ifdef AP_IOS
    ios_tex_ready=ios_draw_w=ios_draw_h=ios_repaint=0;
    ios_check_until=ios_next_check=0;
#endif
    for (int i = 0; i < POOL_N; i++) {
        if (g_tex_ring[i]) { SDL_DestroyTexture(g_tex_ring[i]); g_tex_ring[i] = NULL; }
        g_tex_dirty_mask[i] = 0ull;
    }
    g_tex = NULL;
    g_tex_ring_idx = 0;
    g_tex_has_frame = 0;
    g_tex_is_abgr = 0;
    __atomic_store_n(&g_tex_is_abgr_ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_pace_win_open, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_last_swap_done_ns, 0, __ATOMIC_RELEASE);
    free(g_upload_abgr);
    g_upload_abgr = NULL;
    g_upload_abgr_cap = 0;
    if (g_ren)  { SDL_DestroyRenderer(g_ren); g_ren = NULL; }
    g_wsurf = NULL;
    if (g_win)  { SDL_DestroyWindow(g_win);   g_win = NULL; }
}

static int init_tex_ring_format(int w, int h, uint32_t fmt)
{
    for (int i = 0; i < POOL_N; i++) {
        g_tex_ring[i] = SDL_CreateTexture(g_ren, fmt, SDL_TEXTUREACCESS_STATIC, w, h);
        if (!g_tex_ring[i])
            g_tex_ring[i] = SDL_CreateTexture(g_ren, fmt, SDL_TEXTUREACCESS_STREAMING, w, h);
        if (!g_tex_ring[i]) {
            for (int j = 0; j < i; j++) { SDL_DestroyTexture(g_tex_ring[j]); g_tex_ring[j] = NULL; }
            return 0;
        }
        SDL_SetTextureScaleMode(g_tex_ring[i], SDL_ScaleModeLinear);
        g_tex_dirty_mask[i] = HLE_DIRTY_ALL;
    }
    return 1;
}

static int init_video_targets(int w, int h)
{
    const char *drv = SDL_GetCurrentVideoDriver();
    int is_dummy = (drv && strcmp(drv, "dummy") == 0);
    __atomic_store_n(&g_is_dummy_video, is_dummy, __ATOMIC_RELEASE);
    if (!g_event_watch_added) {
        SDL_AddEventWatch(present_sdl_event_watch, NULL);
        g_event_watch_added = 1;
    }
    uint32_t rflags = is_dummy ? SDL_RENDERER_ACCELERATED : (SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
    g_ren = SDL_CreateRenderer(g_win, -1, rflags);
    if (!g_ren && !is_dummy) g_ren = SDL_CreateRenderer(g_win, -1, SDL_RENDERER_ACCELERATED);
    if (!g_ren) g_ren = SDL_CreateRenderer(g_win, -1, 0);
    if (g_ren) {
        int ring_ok = 0;
        g_tex_is_abgr = 0;
#if defined(__ANDROID__)
        /* Maleoon 910 / GLES2 native GL_RGBA (ABGR8888) avoids slow driver BGRA swizzle */
        if (!is_dummy && init_tex_ring_format(w, h, SDL_PIXELFORMAT_ABGR8888)) {
            ring_ok = 1;
            g_tex_is_abgr = 1;
        }
#endif
        if (!ring_ok && init_tex_ring_format(w, h, SDL_PIXELFORMAT_ARGB8888)) {
            ring_ok = 1;
            g_tex_is_abgr = 0;
        }
        if (ring_ok) {
            g_tex = g_tex_ring[0];
            g_tex_ring_idx = 0;
            g_tex_has_frame = 0;
            SDL_SetRenderDrawColor(g_ren, 0, 0, 0, 255);
            __atomic_store_n(&g_pace_win_open, g_win != NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&g_last_swap_done_ns, 0, __ATOMIC_RELEASE);
#if defined(AP_IOS)
            ap_ios_show_game_window(g_win);
#endif
            return 0;
        }
        SDL_DestroyRenderer(g_ren);
        g_ren = NULL;
    }
    g_wsurf = SDL_GetWindowSurface(g_win);
    if (!g_wsurf) {
        fprintf(stderr, "[present] GetWindowSurface: %s\n", SDL_GetError());
        return -1;
    }
    __atomic_store_n(&g_pace_win_open, g_win != NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_last_swap_done_ns, 0, __ATOMIC_RELEASE);
#if defined(AP_IOS)
    ap_ios_show_game_window(g_win);
#endif
    return 0;
}

static void apply_window_icon(SDL_Window *win)
{
    if (!win) return;
    pthread_mutex_lock(&g_mtx);
    int w = g_icon_w, h = g_icon_h;
    uint32_t *tmp = NULL;
    if (g_icon_rgba && w > 0 && h > 0) {
        size_t bytes = (size_t)w * (size_t)h * 4u;
        tmp = (uint32_t *)malloc(bytes);
        if (tmp) memcpy(tmp, g_icon_rgba, bytes);
    }
    pthread_mutex_unlock(&g_mtx);
    if (!tmp) return;
    SDL_Surface *surf = SDL_CreateRGBSurfaceWithFormatFrom(
        tmp, w, h, 32, w * 4, SDL_PIXELFORMAT_ARGB8888);
    if (surf) {
        SDL_SetWindowIcon(win, surf);
        SDL_FreeSurface(surf);
    }
    free(tmp);
}

void hle_present_set_icon_rgba(const uint32_t *argb, int w, int h)
{
    uint32_t *copy = NULL;
    if (argb && w > 0 && h > 0 && w <= 1024 && h <= 1024) {
        size_t bytes = (size_t)w * (size_t)h * 4u;
        copy = (uint32_t *)malloc(bytes);
        if (copy) memcpy(copy, argb, bytes);
    }
    pthread_mutex_lock(&g_mtx);
    free(g_icon_rgba);
    g_icon_rgba = copy;
    g_icon_w = copy ? w : 0;
    g_icon_h = copy ? h : 0;
    SDL_Window *win = g_win;
    pthread_mutex_unlock(&g_mtx);
    if (copy && win && present_owner_thread())
        apply_window_icon(win);
}

void hle_present_set_title(const char *title)
{
    if (!title) return;
    pthread_mutex_lock(&g_mtx);
    snprintf(g_open_title, sizeof g_open_title, "%s", title);
    int st = g_state;
    if (st == ST_RUNNING) {
        g_title_dirty = 1;
        pthread_cond_broadcast(&g_cv);
    }
    SDL_Window *win = g_win;
    pthread_mutex_unlock(&g_mtx);
    if (st == ST_RUNNING) present_wake_main();
    if (st == ST_STOPPED && win && present_owner_thread())
        SDL_SetWindowTitle(win, title);
}

void hle_present_set_fullscreen(int fullscreen)
{
    int want = fullscreen ? 1 : 0;
    pthread_mutex_lock(&g_mtx);
    g_want_fullscreen = want;
    int st = g_state;
    if (st == ST_RUNNING) {
        g_fullscreen_dirty = 1;
        pthread_cond_broadcast(&g_cv);
    }
    SDL_Window *win = g_win;
    int w = g_w, h = g_h;
    pthread_mutex_unlock(&g_mtx);
    if (st == ST_RUNNING) present_wake_main();
    if (st == ST_STOPPED && win && present_owner_thread()) {
        SDL_SetWindowFullscreen(win, want ? SDL_WINDOW_FULLSCREEN_DESKTOP : 0);
        if (!want && w > 0 && h > 0) SDL_SetWindowSize(win, w, h);
    }
}

int hle_present_user_quit_requested(void)
{
    pthread_mutex_lock(&g_mtx);
    int r = g_user_quit_req;
    pthread_mutex_unlock(&g_mtx);
    return r;
}

/* ---- main thread: all SDL video calls live here ---- */
static void main_open_window(void)
{
    pthread_mutex_lock(&g_mtx);
    int w = g_open_w, h = g_open_h;
    int want_fs = g_want_fullscreen;
    char title[256];
    memcpy(title, g_open_title, sizeof title);
    g_title_dirty = 0;
    g_fullscreen_dirty = 0;
    while (any_in_flight_locked())
        pthread_cond_wait(&g_cv, &g_mtx);
    pthread_mutex_unlock(&g_mtx);

    SDL_SetHint(SDL_HINT_NO_SIGNAL_HANDLERS, "1");
    SDL_SetHint(SDL_HINT_RENDER_SCALE_QUALITY, "linear");
    if (!SDL_WasInit(SDL_INIT_VIDEO)) {
        if (SDL_Init(SDL_INIT_VIDEO) != 0) {
            fprintf(stderr, "[present] SDL_Init: %s\n", SDL_GetError());
            pthread_mutex_lock(&g_mtx); g_open_ok = 0; g_open_done = 1; pthread_cond_broadcast(&g_cv); pthread_mutex_unlock(&g_mtx);
            return;
        }
    }
    destroy_video_targets();
    int win_w = w, win_h = h;
#if !defined(__ANDROID__) && !defined(AP_IOS)
    {
        SDL_Rect ub;
        if (SDL_GetDisplayUsableBounds(0, &ub) == 0 && ub.w > 0 && ub.h > 0) {
            int max_w = ub.w;
            int max_h = ub.h > 48 ? (ub.h - 36) : ub.h;
            if (win_w > max_w || win_h > max_h) {
                double sx = (double)max_w / (double)win_w;
                double sy = (double)max_h / (double)win_h;
                double sc = sx < sy ? sx : sy;
                win_w = (int)(win_w * sc) & ~1;
                win_h = (int)(win_h * sc) & ~1;
                if (win_w < 320) win_w = 320;
                if (win_h < 200) win_h = 200;
            }
        }
    }
#endif
    g_win = SDL_CreateWindow(title[0] ? title : "win32hle",
                             SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
                             win_w, win_h, AP_WINDOW_FLAGS);
    if (!g_win) {
        fprintf(stderr, "[present] CreateWindow: %s\n", SDL_GetError());
        pthread_mutex_lock(&g_mtx); g_open_ok = 0; g_open_done = 1; pthread_cond_broadcast(&g_cv); pthread_mutex_unlock(&g_mtx);
        return;
    }
    if (want_fs) SDL_SetWindowFullscreen(g_win, SDL_WINDOW_FULLSCREEN_DESKTOP);
    {
        SDL_DisplayMode dm;
        int d_idx = SDL_GetWindowDisplayIndex(g_win);
        if (d_idx >= 0 && SDL_GetCurrentDisplayMode(d_idx, &dm) == 0 && dm.refresh_rate > 0)
            g_detected_display_hz = (uint32_t)dm.refresh_rate;
    }
    apply_window_icon(g_win);
    if (init_video_targets(w, h) != 0) {
        destroy_video_targets();
        pthread_mutex_lock(&g_mtx); g_open_ok = 0; g_open_done = 1; pthread_cond_broadcast(&g_cv); pthread_mutex_unlock(&g_mtx);
        return;
    }

    pthread_mutex_lock(&g_mtx);
    if (pool_alloc_locked(w, h) != 0) {
        pthread_mutex_unlock(&g_mtx);
        destroy_video_targets();
        pthread_mutex_lock(&g_mtx); g_open_ok = 0; g_open_done = 1; pthread_cond_broadcast(&g_cv); pthread_mutex_unlock(&g_mtx);
        return;
    }
    g_w = w; g_h = h;
    g_dropped_mask = 0ull;
    g_frames_in = g_frames_shown = g_frames_dropped = 0;
    g_partial_uploads = g_upload_rows_total = 0;
    __atomic_store_n(&g_tex_is_abgr_ready, (g_ren && g_tex && g_tex_is_abgr && g_pool_external) ? 1 : 0, __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_upload_seq, 1u, __ATOMIC_RELEASE);
    g_producer_wait_ns=g_blit_ns=0;
    fprintf(stderr, "[present] window %dx%d on main thread (video_owner=%d, hw=%d, fmt=%s)\n",
            g_w, g_h, (int)present_owner_thread(), g_ren && g_tex ? 1 : 0,
            g_tex_is_abgr ? "ABGR8888" : "ARGB8888");
    g_open_ok = 1; g_open_done = 1;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mtx);
}

/* Use the same fitted canvas for draw coordinates and input, without SDL
 * logical-size auto-remapping. Dimensions are in renderer/window units. */
static SDL_Rect fitted_canvas(int w, int h)
{
    SDL_Rect r={0,0,w,h};
    if(w<=0||h<=0||g_w<=0||g_h<=0)return r;
    if((int64_t)w*g_h >= (int64_t)h*g_w) {
        r.w=(int)((int64_t)h*g_w/g_h);r.x=(w-r.w)/2;
    } else {
        r.h=(int)((int64_t)w*g_h/g_w);r.y=(h-r.h)/2;
    }
    return r;
}

#if defined(__ANDROID__) || defined(AP_IOS) || defined(AP_MOBILE_TOUCH_SIM)
#define AP_MOBILE_TOUCH 1
#endif
#if defined(AP_MOBILE_TOUCH)
#include "touch_gesture.h"
void (*hle_touch_menu_request)(int action);
#endif

static void request_close(uint32_t hwnd, int post_quit_if_no_hwnd);

/* ---- Unified Quick-Action & Horizontal Swipe Dispatcher ---- */
int (*hle_quick_action_hook)(int action);
static pthread_mutex_t g_qa_mtx = PTHREAD_MUTEX_INITIALIZER;
static int      g_qa_inited;
static int      g_qa_scancodes[HLE_QA_COUNT];
static int      g_qa_supported[HLE_QA_COUNT];
static int      g_swipe_left_action  = HLE_QA_SAVE;
static int      g_swipe_right_action = HLE_QA_LOAD;
static int      g_qa_skip_active;
static int      g_qa_skip_custom;
static int    (*g_qa_skip_owner_hook)(int action);
static uint32_t g_qa_skip_vk, g_qa_skip_scan;
static uint32_t g_qa_pulse_vk, g_qa_pulse_scan;
static uint64_t g_qa_pulse_deadline_ns;
static int      g_qa_rmb_x, g_qa_rmb_y;
static uint64_t g_qa_rmb_deadline_ns;
#if defined(AP_MOBILE_TOUCH)
#define QA_MENU_Q_CAP 8
static int      g_qa_menu_q[QA_MENU_Q_CAP];
static int      g_qa_menu_q_n;
#endif

int hle_present_scancode_from_name(const char *name)
{
    if (!name || !*name) return 0;
    char *endp = NULL;
    long num = strtol(name, &endp, 10);
    if (endp && *endp == '\0' && num > 0 && num < SDL_NUM_SCANCODES)
        return (int)num;
    if (!SDL_strcasecmp(name, "Ctrl") || !SDL_strcasecmp(name, "LCtrl") || !SDL_strcasecmp(name, "LCTRL"))
        return (int)SDL_SCANCODE_LCTRL;
    if (!SDL_strcasecmp(name, "Enter") || !SDL_strcasecmp(name, "Return"))
        return (int)SDL_SCANCODE_RETURN;
    if (!SDL_strcasecmp(name, "Esc") || !SDL_strcasecmp(name, "Escape"))
        return (int)SDL_SCANCODE_ESCAPE;
    SDL_Scancode sc = SDL_GetScancodeFromName(name);
    return (sc != SDL_SCANCODE_UNKNOWN) ? (int)sc : 0;
}

static int qa_action_from_env(const char *val, int fallback)
{
    if (!val || !*val) return fallback;
    char *endp = NULL;
    long num = strtol(val, &endp, 10);
    if (endp && *endp == '\0' && num >= HLE_QA_NONE && num < HLE_QA_COUNT)
        return (int)num;
    if (!SDL_strcasecmp(val, "none")) return HLE_QA_NONE;
    if (!SDL_strcasecmp(val, "auto")) return HLE_QA_AUTO;
    if (!SDL_strcasecmp(val, "skip")) return HLE_QA_SKIP_TOGGLE;
    if (!SDL_strcasecmp(val, "confirm")) return HLE_QA_CONFIRM;
    if (!SDL_strcasecmp(val, "context_menu") || !SDL_strcasecmp(val, "menu") || !SDL_strcasecmp(val, "rmb"))
        return HLE_QA_CONTEXT_MENU;
    if (!SDL_strcasecmp(val, "save")) return HLE_QA_SAVE;
    if (!SDL_strcasecmp(val, "load")) return HLE_QA_LOAD;
    if (!SDL_strcasecmp(val, "settings") || !SDL_strcasecmp(val, "options") || !SDL_strcasecmp(val, "config"))
        return HLE_QA_SETTINGS;
    if (!SDL_strcasecmp(val, "return_title") || !SDL_strcasecmp(val, "title"))
        return HLE_QA_RETURN_TITLE;
    if (!SDL_strcasecmp(val, "quit") || !SDL_strcasecmp(val, "quit_game"))
        return HLE_QA_QUIT_GAME;
    return fallback;
}

static void qa_init_locked(void)
{
    if (g_qa_inited) return;
    for (int i = 1; i < HLE_QA_COUNT; i++) g_qa_supported[i] = 1;
    g_qa_scancodes[HLE_QA_AUTO]         = (int)SDL_SCANCODE_A;
    g_qa_scancodes[HLE_QA_SKIP_TOGGLE]  = (int)SDL_SCANCODE_LCTRL;
    g_qa_scancodes[HLE_QA_CONFIRM]      = (int)SDL_SCANCODE_RETURN;
    g_qa_scancodes[HLE_QA_SAVE]         = (int)SDL_SCANCODE_S;
    g_qa_scancodes[HLE_QA_LOAD]         = (int)SDL_SCANCODE_L;
    g_qa_scancodes[HLE_QA_SETTINGS]     = (int)SDL_SCANCODE_O;
    g_qa_scancodes[HLE_QA_RETURN_TITLE] = (int)SDL_SCANCODE_T;
    g_swipe_left_action  = HLE_QA_SAVE;
    g_swipe_right_action = HLE_QA_LOAD;

    const char *e;
    int sc;
    if ((e = getenv("GP_QA_AUTO_KEY")) && (sc = hle_present_scancode_from_name(e)) > 0)
        g_qa_scancodes[HLE_QA_AUTO] = sc;
    if ((e = getenv("GP_QA_SKIP_KEY")) && (sc = hle_present_scancode_from_name(e)) > 0)
        g_qa_scancodes[HLE_QA_SKIP_TOGGLE] = sc;
    if ((e = getenv("GP_QA_CONFIRM_KEY")) && (sc = hle_present_scancode_from_name(e)) > 0)
        g_qa_scancodes[HLE_QA_CONFIRM] = sc;
    if ((e = getenv("GP_QA_SAVE_KEY")) && (sc = hle_present_scancode_from_name(e)) > 0)
        g_qa_scancodes[HLE_QA_SAVE] = sc;
    if ((e = getenv("GP_QA_LOAD_KEY")) && (sc = hle_present_scancode_from_name(e)) > 0)
        g_qa_scancodes[HLE_QA_LOAD] = sc;
    if ((e = getenv("GP_QA_SETTINGS_KEY")) && (sc = hle_present_scancode_from_name(e)) > 0)
        g_qa_scancodes[HLE_QA_SETTINGS] = sc;
    if ((e = getenv("GP_QA_TITLE_KEY")) && (sc = hle_present_scancode_from_name(e)) > 0)
        g_qa_scancodes[HLE_QA_RETURN_TITLE] = sc;
    if ((e = getenv("GP_SWIPE_LEFT_ACTION")) && *e)
        g_swipe_left_action = qa_action_from_env(e, HLE_QA_SAVE);
    if ((e = getenv("GP_SWIPE_RIGHT_ACTION")) && *e)
        g_swipe_right_action = qa_action_from_env(e, HLE_QA_LOAD);

    g_qa_inited = 1;
}

static void qa_wake_present_if_running(void)
{
    if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) == ST_RUNNING && !present_owner_thread()) {
        present_ensure_cv();
        pthread_mutex_lock(&g_mtx);
        pthread_cond_broadcast(&g_cv);
        pthread_mutex_unlock(&g_mtx);
    }
}

static int present_has_pending_quick_deadline(void)
{
    pthread_mutex_lock(&g_qa_mtx);
    int pending = (g_qa_pulse_deadline_ns != 0ull) || (g_qa_rmb_deadline_ns != 0ull);
#if defined(AP_MOBILE_TOUCH)
    if (g_qa_menu_q_n > 0) pending = 1;
#endif
    pthread_mutex_unlock(&g_qa_mtx);
    return pending;
}

void hle_present_set_action_supported(int action, int supported)
{
    if (action <= HLE_QA_NONE || action >= HLE_QA_COUNT) return;
    pthread_mutex_lock(&g_qa_mtx);
    qa_init_locked();
    g_qa_supported[action] = (action == HLE_QA_SKIP_OFF) ? 1 : (supported ? 1 : 0);
    pthread_mutex_unlock(&g_qa_mtx);
}

int hle_present_is_action_supported(int action)
{
    if (action <= HLE_QA_NONE || action >= HLE_QA_COUNT) return 0;
    if (action == HLE_QA_SKIP_OFF) return 1;
    pthread_mutex_lock(&g_qa_mtx);
    qa_init_locked();
    int sup = g_qa_supported[action];
    pthread_mutex_unlock(&g_qa_mtx);
    return sup;
}

void hle_present_set_quick_scancode(int action, int sdl_scancode)
{
    if (action <= HLE_QA_NONE || action >= HLE_QA_COUNT) return;
    if (sdl_scancode < 0 || sdl_scancode >= SDL_NUM_SCANCODES) return;
    pthread_mutex_lock(&g_qa_mtx);
    qa_init_locked();
    g_qa_scancodes[action] = sdl_scancode;
    pthread_mutex_unlock(&g_qa_mtx);
}

int hle_present_get_quick_scancode(int action)
{
    if (action <= HLE_QA_NONE || action >= HLE_QA_COUNT) return 0;
    pthread_mutex_lock(&g_qa_mtx);
    qa_init_locked();
    int sc = g_qa_scancodes[action];
    pthread_mutex_unlock(&g_qa_mtx);
    return sc;
}

void hle_present_set_swipe_actions(int swipe_left_action, int swipe_right_action)
{
    pthread_mutex_lock(&g_qa_mtx);
    qa_init_locked();
    if (swipe_left_action >= HLE_QA_NONE && swipe_left_action < HLE_QA_COUNT)
        g_swipe_left_action = swipe_left_action;
    if (swipe_right_action >= HLE_QA_NONE && swipe_right_action < HLE_QA_COUNT)
        g_swipe_right_action = swipe_right_action;
    pthread_mutex_unlock(&g_qa_mtx);
}

void hle_present_get_swipe_actions(int *out_swipe_left_action, int *out_swipe_right_action)
{
    pthread_mutex_lock(&g_qa_mtx);
    qa_init_locked();
    if (out_swipe_left_action) *out_swipe_left_action = g_swipe_left_action;
    if (out_swipe_right_action) *out_swipe_right_action = g_swipe_right_action;
    pthread_mutex_unlock(&g_qa_mtx);
}

int hle_present_is_skip_active(void)
{
    pthread_mutex_lock(&g_qa_mtx);
    int active = g_qa_skip_active;
    pthread_mutex_unlock(&g_qa_mtx);
    return active;
}

static void qa_wake_present_if_running(void);

/* Shared lock-protected skip cleanup across SKIP_OFF, toggle OFF, unsupported (-2), and focus loss (T04 / T05).
 * Always releases any physically held fallback key AND notifies any prior custom skip owner outside g_qa_mtx once. */
static void qa_stop_skip_all_paths(int notify_hook)
{
    uint32_t vk = 0, scan = 0;
    int had_active_or_custom = 0;
    int (*owner_to_notify)(int) = NULL;
    pthread_mutex_lock(&g_qa_mtx);
    qa_init_locked();
    had_active_or_custom = (g_qa_skip_active != 0) || (g_qa_skip_custom != 0) || (g_qa_skip_owner_hook != NULL);
    if (notify_hook && (g_qa_skip_custom != 0 || g_qa_skip_owner_hook != NULL)) {
        owner_to_notify = g_qa_skip_owner_hook ? g_qa_skip_owner_hook : hle_quick_action_hook;
    }
    g_qa_skip_active = 0;
    g_qa_skip_custom = 0;
    g_qa_skip_owner_hook = NULL;
    if (g_qa_skip_vk != 0) {
        vk = g_qa_skip_vk;
        scan = g_qa_skip_scan;
        g_qa_skip_vk = 0;
        g_qa_skip_scan = 0;
    }
    pthread_mutex_unlock(&g_qa_mtx);

    if (vk) {
        hle_input_key(0, vk, scan);
        if (!hle_first_hwnd()) hle_post_message(0, WM_KEYUP, vk, 0);
    }
    if (owner_to_notify) {
        (void)owner_to_notify(HLE_QA_SKIP_OFF);
    }
    if (vk || had_active_or_custom) qa_wake_present_if_running();
}

void hle_present_service_quick_actions(int force_release)
{
    if (force_release) {
        qa_stop_skip_all_paths(1);
    }
    uint64_t now = hle_mono_ns();
    uint32_t rel_vk = 0, rel_scan = 0;
    int do_rmb_up = 0, rx = 0, ry = 0;
#if defined(AP_MOBILE_TOUCH)
    int menu_batch[QA_MENU_Q_CAP];
    int menu_batch_n = 0;
#endif

    pthread_mutex_lock(&g_qa_mtx);
    if (g_qa_pulse_deadline_ns && (force_release || now >= g_qa_pulse_deadline_ns)) {
        rel_vk = g_qa_pulse_vk;
        rel_scan = g_qa_pulse_scan;
        g_qa_pulse_vk = 0;
        g_qa_pulse_scan = 0;
        g_qa_pulse_deadline_ns = 0;
    }
    if (g_qa_rmb_deadline_ns && (force_release || now >= g_qa_rmb_deadline_ns)) {
        do_rmb_up = 1;
        rx = g_qa_rmb_x;
        ry = g_qa_rmb_y;
        g_qa_rmb_deadline_ns = 0;
    }
#if defined(AP_MOBILE_TOUCH)
    if (g_qa_menu_q_n > 0) {
        if (force_release) {
            g_qa_menu_q_n = 0;
        } else if (present_owner_thread()) {
            menu_batch_n = g_qa_menu_q_n;
            for (int i = 0; i < menu_batch_n; i++) menu_batch[i] = g_qa_menu_q[i];
            g_qa_menu_q_n = 0;
        }
    }
#endif
    pthread_mutex_unlock(&g_qa_mtx);

    if (rel_vk) {
        hle_input_key(0, rel_vk, rel_scan);
        if (!hle_first_hwnd()) hle_post_message(0, WM_KEYUP, rel_vk, 0);
    }
    if (do_rmb_up) {
        hle_input_mouse(WM_RBUTTONUP, rx, ry);
        if (!hle_present_hwnd() && !hle_first_hwnd())
            hle_post_message(0, WM_RBUTTONUP, 0, mouse_lparam(rx, ry));
    }
#if defined(AP_MOBILE_TOUCH)
    if (menu_batch_n > 0 && hle_touch_menu_request) {
        for (int i = 0; i < menu_batch_n; i++)
            hle_touch_menu_request(menu_batch[i]);
    }
#endif
}

#if defined(AP_MOBILE_TOUCH)
static void dispatch_touch_menu_request(int tg_action)
{
    if (!hle_touch_menu_request) return;
    if (present_owner_thread()) {
        hle_touch_menu_request(tg_action);
        return;
    }
    pthread_mutex_lock(&g_qa_mtx);
    if (g_qa_menu_q_n < QA_MENU_Q_CAP)
        g_qa_menu_q[g_qa_menu_q_n++] = tg_action;
    pthread_mutex_unlock(&g_qa_mtx);
    qa_wake_present_if_running();
}
#endif

int hle_present_trigger_quick_action(int action)
{
    if (action <= HLE_QA_NONE || action >= HLE_QA_COUNT) return 0;

    if (action == HLE_QA_SKIP_OFF) {
        qa_stop_skip_all_paths(1);
        return 0;
    }

    if (!hle_present_is_action_supported(action)) {
        if (action == HLE_QA_SKIP_TOGGLE) {
            qa_stop_skip_all_paths(1);
        }
        return HLE_QA_RES_UNSUPPORTED;
    }

    if (action == HLE_QA_SKIP_TOGGLE) {
        int (*cur_hook)(int) = hle_quick_action_hook;
        if (cur_hook) {
            int hr = cur_hook(HLE_QA_SKIP_TOGGLE);
            if (hr == HLE_QA_RES_UNSUPPORTED) {
                /* Release any held fallback key AND stop any prior custom skip owner before returning -2 (T04/T05). */
                qa_stop_skip_all_paths(1);
                return HLE_QA_RES_UNSUPPORTED;
            }
            if (hr != HLE_QA_HOOK_NOT_HANDLED) {
                int active = (hr > 0) ? 1 : 0;
                uint32_t rel_vk = 0, rel_scan = 0;
                int (*prev_owner_to_stop)(int) = NULL;
                pthread_mutex_lock(&g_qa_mtx);
                qa_init_locked();
                rel_vk = g_qa_skip_vk;
                rel_scan = g_qa_skip_scan;
                g_qa_skip_vk = 0;
                g_qa_skip_scan = 0;
                if (g_qa_skip_owner_hook && g_qa_skip_owner_hook != cur_hook) {
                    prev_owner_to_stop = g_qa_skip_owner_hook;
                }
                g_qa_skip_active = active;
                g_qa_skip_custom = active;
                g_qa_skip_owner_hook = active ? cur_hook : NULL;
                pthread_mutex_unlock(&g_qa_mtx);
                if (rel_vk) {
                    hle_input_key(0, rel_vk, rel_scan);
                    if (!hle_first_hwnd()) hle_post_message(0, WM_KEYUP, rel_vk, 0);
                }
                if (prev_owner_to_stop) {
                    (void)prev_owner_to_stop(HLE_QA_SKIP_OFF);
                }
                qa_wake_present_if_running();
                return active;
            }
        }
        uint32_t vk = 0, scan = 0;
        int new_state = 0;
        pthread_mutex_lock(&g_qa_mtx);
        qa_init_locked();
        new_state = !g_qa_skip_active;
        if (new_state) {
            g_qa_skip_custom = 0;
            g_qa_skip_owner_hook = NULL;
            SDL_Scancode sc = (SDL_Scancode)g_qa_scancodes[HLE_QA_SKIP_TOGGLE];
            int mapped = hle_sdl_vk_of(sc);
            if (mapped > 0) {
                g_qa_skip_active = 1;
                vk = (uint32_t)mapped;
                scan = hle_sdl_scan_of(sc);
                g_qa_skip_vk = vk;
                g_qa_skip_scan = scan;
            } else {
                new_state = 0;
            }
        } else {
            /* Keep g_qa_skip_custom / g_qa_skip_owner_hook intact so qa_stop_skip_all_paths(1) notifies the old owner once! */
            pthread_mutex_unlock(&g_qa_mtx);
            qa_stop_skip_all_paths(1);
            return 0;
        }
        pthread_mutex_unlock(&g_qa_mtx);
        if (vk) {
            hle_input_key(1, vk, scan);
            if (!hle_first_hwnd()) hle_post_message(0, WM_KEYDOWN, vk, 0);
            qa_wake_present_if_running();
        }
        return new_state;
    }

    if (action == HLE_QA_CONTEXT_MENU) {
        (void)hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
        if (hle_quick_action_hook) {
            int hr = hle_quick_action_hook(HLE_QA_CONTEXT_MENU);
            if (hr == HLE_QA_RES_UNSUPPORTED) return HLE_QA_RES_UNSUPPORTED;
            if (hr != HLE_QA_HOOK_NOT_HANDLED) return 1;
        }
        int mx = 0, my = 0, prev_rmb = 0, prx = 0, pry = 0;
        hle_input_position(&mx, &my);
        if (mx == 0 && my == 0 && g_w > 0 && g_h > 0) {
            int ox = 0, oy = 0;
            uint32_t phwnd = hle_present_hwnd();
            if (phwnd) hle_window_origin(phwnd, &ox, &oy);
            mx = ox + g_w / 2;
            my = oy + g_h / 2;
        }
        pthread_mutex_lock(&g_qa_mtx);
        qa_init_locked();
        if (g_qa_rmb_deadline_ns) {
            prev_rmb = 1;
            prx = g_qa_rmb_x;
            pry = g_qa_rmb_y;
        }
        g_qa_rmb_x = mx;
        g_qa_rmb_y = my;
        g_qa_rmb_deadline_ns = hle_mono_ns() + 50000000ull;
        pthread_mutex_unlock(&g_qa_mtx);
        if (prev_rmb) hle_input_mouse(WM_RBUTTONUP, prx, pry);
        hle_input_mouse(WM_RBUTTONDOWN, mx, my);
        if (!hle_present_hwnd() && !hle_first_hwnd())
            hle_post_message(0, WM_RBUTTONDOWN, 2u /* MK_RBUTTON */, mouse_lparam(mx, my));
        qa_wake_present_if_running();
        return 1;
    }

    if (action == HLE_QA_QUIT_GAME) {
        (void)hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
        hle_present_service_quick_actions(1);
        if (hle_lifecycle_save_hook) hle_lifecycle_save_hook(1);
        if (hle_quick_action_hook) {
            int hr = hle_quick_action_hook(HLE_QA_QUIT_GAME);
            if (hr == HLE_QA_RES_UNSUPPORTED) return HLE_QA_RES_UNSUPPORTED;
            if (hr != HLE_QA_HOOK_NOT_HANDLED) return 1;
        }
        if (SDL_WasInit(SDL_INIT_VIDEO)) {
            SDL_Event ev;
            SDL_zero(ev);
            ev.type = SDL_QUIT;
            SDL_PushEvent(&ev);
        }
        request_close(hle_first_hwnd(), 1);
        qa_wake_present_if_running();
        return 1;
    }

    /* Key-pulsed actions: HLE_QA_AUTO, HLE_QA_CONFIRM, HLE_QA_SAVE, HLE_QA_LOAD,
     * HLE_QA_SETTINGS, HLE_QA_RETURN_TITLE */
    if (action == HLE_QA_SAVE || action == HLE_QA_LOAD ||
        action == HLE_QA_SETTINGS || action == HLE_QA_RETURN_TITLE)
        (void)hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
    if (hle_quick_action_hook) {
        int hr = hle_quick_action_hook(action);
        if (hr == HLE_QA_RES_UNSUPPORTED) return HLE_QA_RES_UNSUPPORTED;
        if (hr != HLE_QA_HOOK_NOT_HANDLED) return 1;
    }
#if defined(AP_MOBILE_TOUCH)
    if ((action == HLE_QA_SAVE || action == HLE_QA_LOAD) && hle_touch_menu_request) {
        dispatch_touch_menu_request(action == HLE_QA_SAVE ? TG_SAVE_MENU : TG_LOAD_MENU);
        return 1;
    }
#endif

    uint32_t prev_vk = 0, prev_scan = 0, vk = 0, scan = 0;
    pthread_mutex_lock(&g_qa_mtx);
    qa_init_locked();
    SDL_Scancode sc = (SDL_Scancode)g_qa_scancodes[action];
    int mapped = (sc > 0 && sc < SDL_NUM_SCANCODES) ? hle_sdl_vk_of(sc) : 0;
    if (mapped > 0) {
        if (g_qa_pulse_deadline_ns && g_qa_pulse_vk) {
            prev_vk = g_qa_pulse_vk;
            prev_scan = g_qa_pulse_scan;
        }
        vk = (uint32_t)mapped;
        scan = hle_sdl_scan_of(sc);
        g_qa_pulse_vk = vk;
        g_qa_pulse_scan = scan;
        g_qa_pulse_deadline_ns = hle_mono_ns() + 55000000ull;
    }
    pthread_mutex_unlock(&g_qa_mtx);

    if (prev_vk) {
        hle_input_key(0, prev_vk, prev_scan);
        if (!hle_first_hwnd()) hle_post_message(0, WM_KEYUP, prev_vk, 0);
    }
    if (!vk) return HLE_QA_RES_UNSUPPORTED;
    hle_input_key(1, vk, scan);
    if (!hle_first_hwnd()) hle_post_message(0, WM_KEYDOWN, vk, 0);
    qa_wake_present_if_running();
    return 1;
}

#if defined(AP_MOBILE_TOUCH)
static HleTouch gesture;
static int touch_x, touch_y, menu_x, menu_y;
static int hover_x = -1, hover_y = -1;
static uint64_t hover_frame, hover_ns;
static int pending_btn; /* 0=none, 1=left, 2=right */
static int pending_x, pending_y;
static uint64_t pending_ready_frame, pending_max_ns;
static uint64_t touch_down_frame, menu_down_frame;
static uint32_t gesture_vk, gesture_scan;
static uint64_t touch_deadline, menu_deadline, gesture_key_deadline;

static int mobile_canvas_size(int *w, int *h)
{
    *w = *h = 0;
    if (g_ren && SDL_GetRendererOutputSize(g_ren, w, h) == 0 && *w > 0 && *h > 0) return 1;
    if (g_win) SDL_GetWindowSize(g_win, w, h);
    return *w > 0 && *h > 0;
}

static void mobile_update_hover(int gx, int gy, uint64_t fin_now, uint64_t now)
{
    int moved_far = (hover_x < 0) || abs(gx - hover_x) > 12 || abs(gy - hover_y) > 12;
    hle_input_mouse(WM_MOUSEMOVE, gx, gy);
    if (moved_far) {
        hover_x = gx;
        hover_y = gy;
        hover_frame = fin_now;
        hover_ns = now;
    }
}

static void fire_mobile_press_now(int btn, int gx, int gy, uint64_t fin_now, uint64_t now)
{
    hle_input_mouse(WM_MOUSEMOVE, gx, gy);
    if (btn == 1) {
        if (touch_deadline) hle_input_mouse(WM_LBUTTONUP, touch_x, touch_y);
        touch_x = gx; touch_y = gy;
        hle_input_mouse(WM_LBUTTONDOWN, gx, gy);
        touch_down_frame = fin_now;
        touch_deadline = now + 22000000ull;
    } else if (btn == 2 && !menu_deadline) {
        menu_x = gx; menu_y = gy;
        hle_input_mouse(WM_RBUTTONDOWN, gx, gy);
        menu_down_frame = fin_now;
        menu_deadline = now + 22000000ull;
    }
}

/* TG_DOWN already sent WM_MOUSEMOVE when the finger touched the screen.
 * If >=14ms of hover elapsed (or >=1 frame + 8ms), fire WM_LBUTTONDOWN
 * immediately on TG_UP; otherwise wait at most 1 frame or 18ms so idle
 * dialogue / 30 FPS mode never suffers 100-155ms tap lag. */
static void schedule_mobile_click(int btn, int gx, int gy, uint64_t fin_now, uint64_t now)
{
    if (pending_btn) {
        int prev_btn = pending_btn;
        pending_btn = 0;
        fire_mobile_press_now(prev_btn, pending_x, pending_y, fin_now, now);
    }
    mobile_update_hover(gx, gy, fin_now, now);
    if (now >= hover_ns + 14000000ull ||
        (fin_now >= hover_frame + 1 && now >= hover_ns + 8000000ull)) {
        fire_mobile_press_now(btn, gx, gy, fin_now, now);
    } else {
        pending_btn = btn;
        pending_x = gx;
        pending_y = gy;
        pending_ready_frame = hover_frame + 1;
        pending_max_ns = now + 18000000ull;
    }
}

static void release_android_buttons(int force)
{
    uint64_t now = hle_mono_ns();
    pthread_mutex_lock(&g_mtx);
    uint64_t fin_now = g_frames_in;
    pthread_mutex_unlock(&g_mtx);

    if (force) {
        pending_btn = 0;
    } else if (pending_btn) {
        int frames_ok = (fin_now >= pending_ready_frame) && (now >= hover_ns + 8000000ull);
        int timeout_ok = (now >= pending_max_ns);
        if (frames_ok || timeout_ok) {
            int btn = pending_btn;
            pending_btn = 0;
            fire_mobile_press_now(btn, pending_x, pending_y, fin_now, now);
        }
    }
    if (touch_deadline && (force || (now >= touch_deadline && (fin_now >= touch_down_frame + 1 || now >= touch_deadline + 16000000ull)))) {
        hle_input_mouse(WM_LBUTTONUP, touch_x, touch_y);
        touch_deadline = 0;
    }
    if (menu_deadline && (force || (now >= menu_deadline && (fin_now >= menu_down_frame + 1 || now >= menu_deadline + 16000000ull)))) {
        hle_input_mouse(WM_RBUTTONUP, menu_x, menu_y);
        menu_deadline = 0;
    }
    if (gesture_key_deadline && (force || now >= gesture_key_deadline)) {
        if (gesture_vk) hle_input_key(0, gesture_vk, gesture_scan);
        gesture_vk = 0; gesture_scan = 0; gesture_key_deadline = 0;
    }
}
static __attribute__((unused)) void press_mobile_gesture_key(SDL_Scancode sc, uint64_t now)
{
    int vk = hle_sdl_vk_of(sc);
    if (!vk) return;
    if (gesture_key_deadline && gesture_vk)
        hle_input_key(0, gesture_vk, gesture_scan);
    gesture_vk = (uint32_t)vk;
    gesture_scan = hle_sdl_scan_of(sc);
    hle_input_key(1, gesture_vk, gesture_scan);
    gesture_key_deadline = now + 50000000u;
}
static void reset_mobile_input(void)
{
    release_android_buttons(1);
    hle_present_service_quick_actions(1);
    (void)hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
    hover_x = hover_y = -1;
    gesture = (HleTouch){0};
    if (hle_touch_menu_request) dispatch_touch_menu_request(TG_NONE);
}
#if defined(AP_IOS)
static int ios_draw_size(int *w, int *h)
{
    *w=*h=0;
    if (g_ren && SDL_GetRendererOutputSize(g_ren,w,h)==0 && *w>0 && *h>0) return 1;
    SDL_GetWindowSize(g_win,w,h);
    return *w>0 && *h>0;
}

static int ios_render_texture(int w,int h)
{
    SDL_Rect draw=fitted_canvas(w,h);
    if (draw.w<=0 || draw.h<=0) return 0;
    if (SDL_RenderSetViewport(g_ren,NULL)!=0) return 0;
    if ((draw.w!=w || draw.h!=h) && SDL_RenderClear(g_ren)!=0) return 0;
    if (SDL_RenderCopy(g_ren,g_tex,NULL,&draw)!=0) return 0;
    SDL_RenderPresent(g_ren);
    ios_draw_w=w;ios_draw_h=h;ios_repaint=0;
    return 1;
}

static void ios_invalidate_drawable(void)
{
    ios_repaint=1;
    ios_check_until=hle_mono_ns()+500000000u;
    ios_next_check=0;
}

static void ios_redraw_if_needed(void)
{
    if (!g_win || !ios_tex_ready || !ios_check_until) return;
    uint64_t now=hle_mono_ns();
    if (now>ios_check_until) { ios_check_until=0; return; }
    if (now<ios_next_check) return;
    ios_next_check=now+16000000u;
    // The guest may be idle on the title/menu and never submit another frame.
    // Reuse its existing texture; the drawable can finish resizing after the event.
    int w=0,h=0;
    if (SDL_GetRendererOutputSize(g_ren,&w,&h)==0 && w>0 && h>0 &&
        (ios_repaint || w!=ios_draw_w || h!=ios_draw_h))
        ios_render_texture(w,h);
}
#endif
#endif

#if defined(__ANDROID__)
static void present_bgra_to_rgba(uint32_t *dst, const uint32_t *src, size_t n)
{
    size_t i = 0;
#if defined(__aarch64__) || defined(__ARM_NEON)
    const uint8_t *s = (const uint8_t *)src;
    uint8_t *d = (uint8_t *)dst;
    for (; i + 16u <= n; i += 16u) {
        uint8x16x4_t v = vld4q_u8(s);
        uint8x16_t tmp = v.val[0];
        v.val[0] = v.val[2];
        v.val[2] = tmp;
        vst4q_u8(d, v);
        s += 64;
        d += 64;
    }
#endif
    for (; i < n; i++) {
        uint32_t px = src[i];
        dst[i] = (px & 0xFF00FF00u) | ((px & 0x00FF0000u) >> 16) | ((px & 0x000000FFu) << 16);
    }
}
#endif

static void main_handle_event(const SDL_Event *e);

static void present_wait_for_vsync_bucket(void)
{
    if (__atomic_load_n(&g_is_dummy_video, __ATOMIC_ACQUIRE)) return;
    present_timing_init_once();
    int fps = present_effective_fps_limit();
    if (fps <= 0) return;
    uint64_t interval_ns = 1000000000ull / (uint64_t)fps;
    if (interval_ns <= 10000000ull) return;
    uint64_t prev_swap = __atomic_load_n(&g_last_swap_done_ns, __ATOMIC_ACQUIRE);
    if (!prev_swap) return;
    uint32_t hz = g_timing_cfg.display_hz_hint ? g_timing_cfg.display_hz_hint : g_detected_display_hz;
    /* On a native 60Hz panel running at 60FPS target, there is no early 120Hz/90Hz sub-VSync edge to skip. */
    if (hz > 0u && hz <= 62u && fps >= 60 && g_timing_cfg.display_hz_hint == 0u) return;
    uint64_t margin_ns = (interval_ns > 25000000ull)
                       ? g_timing_cfg.vsync_margin_30fps_ns
                       : g_timing_cfg.vsync_margin_60fps_ns;
    if (margin_ns >= interval_ns) return;
    uint64_t max_chunk_ns = g_timing_cfg.max_sleep_chunk_ns ? g_timing_cfg.max_sleep_chunk_ns : 2000000ull;
    uint64_t earliest = prev_swap + interval_ns - margin_ns;
    for (;;) {
        if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) == ST_CLOSING) break;
        uint64_t now = hle_mono_ns();
        if (now >= earliest || (earliest - now) >= interval_ns) break;
        uint64_t rem = earliest - now;
        uint64_t chunk = (rem > 1000000ull) ? (rem / 2ull) : rem;
        if (chunk > max_chunk_ns) chunk = max_chunk_ns;
        struct timespec ts = { (time_t)(chunk / 1000000000ull), (long)(chunk % 1000000000ull) };
        nanosleep(&ts, NULL);
#if defined(AP_MOBILE_TOUCH)
        release_android_buttons(0);
#endif
        hle_present_service_quick_actions(0);
        if (SDL_WasInit(SDL_INIT_VIDEO)) {
            SDL_Event ev;
            while (SDL_PollEvent(&ev)) main_handle_event(&ev);
        }
    }
}

static void present_redraw_last(void)
{
    if (!g_win || !g_ren || !g_tex || !g_tex_has_frame) return;
#if !defined(AP_IOS)
    int rw = 0, rh = 0;
    if (SDL_GetRendererOutputSize(g_ren, &rw, &rh) == 0 && rw > 0 && rh > 0) {
        SDL_Rect draw = fitted_canvas(rw, rh);
        if ((draw.w != rw || draw.h != rh) && SDL_RenderClear(g_ren) != 0) return;
        if (SDL_RenderCopy(g_ren, g_tex, NULL, &draw) != 0) return;
    } else {
        if (SDL_RenderCopy(g_ren, g_tex, NULL, NULL) != 0) return;
    }
    SDL_RenderPresent(g_ren);
    __atomic_store_n(&g_last_swap_done_ns, hle_mono_ns(), __ATOMIC_RELEASE);
#endif
}

static int main_blit_mask(const uint32_t *fb, int is_abgr, uint64_t fmask)
{
    if (!g_win || !fb || g_w <= 0 || g_h <= 0) return 0;
    if (g_ren && g_tex) {
#if defined(__ANDROID__)
        uint64_t draw_t0 = hle_mono_ns();
#endif
        if (fmask) {
            for (int k = 0; k < POOL_N; k++)
                g_tex_dirty_mask[k] |= fmask;
        }
        int ridx = g_tex_ring_idx;
        SDL_Texture *utex = g_tex_ring[ridx] ? g_tex_ring[ridx] : g_tex;
        g_tex_ring_idx = (ridx + 1) % POOL_N;

        uint64_t umask = g_tex_ring[ridx] ? g_tex_dirty_mask[ridx] : HLE_DIRTY_ALL;
        if (!g_tex_has_frame && !umask) umask = HLE_DIRTY_ALL;

        if (umask) {
            int next_bit = 0, uy0 = 0, uy1 = 0;
            while (hle_present_dirty_strip_range(umask, g_h, next_bit, &uy0, &uy1, &next_bit)) {
                const uint32_t *src_band = fb + (size_t)uy0 * (size_t)g_w;
                const void *upload_src = src_band;
#if defined(__ANDROID__)
                if (g_tex_is_abgr && !is_abgr) {
                    size_t npix = (size_t)(uy1 - uy0) * (size_t)g_w;
                    if (npix > g_upload_abgr_cap) {
                        uint32_t *nb = (uint32_t *)realloc(g_upload_abgr, npix * 4u);
                        if (nb) { g_upload_abgr = nb; g_upload_abgr_cap = npix; }
                    }
                    if (g_upload_abgr && g_upload_abgr_cap >= npix) {
                        present_bgra_to_rgba(g_upload_abgr, src_band, npix);
                        upload_src = g_upload_abgr;
                    }
                }
#else
                (void)is_abgr;
#endif
                SDL_Rect urect = { 0, uy0, g_w, uy1 - uy0 };
                const SDL_Rect *prect = (uy0 == 0 && uy1 == g_h) ? NULL : &urect;
                if (SDL_UpdateTexture(utex, prect, upload_src, g_w * 4) != 0) {
                    fprintf(stderr, "[present] UpdateTexture: %s\n", SDL_GetError());
                    if (g_tex_ring[ridx]) g_tex_dirty_mask[ridx] = HLE_DIRTY_ALL;
                    return 0;
                }
                if (prect != NULL) g_partial_uploads++;
                g_upload_rows_total += (uint64_t)(uy1 - uy0);
            }
            if (g_tex_ring[ridx]) g_tex_dirty_mask[ridx] = 0ull;
        }
        g_tex = utex;
        g_tex_has_frame = 1;
#if defined(AP_IOS)
        int w=0,h=0;
        ios_tex_ready=1;
        if(SDL_GetRendererOutputSize(g_ren,&w,&h)!=0 || w<=0 || h<=0) return 0;
        present_wait_for_vsync_bucket();
        int ok = ios_render_texture(w,h);
        if (ok) __atomic_store_n(&g_last_swap_done_ns, hle_mono_ns(), __ATOMIC_RELEASE);
        return ok;
#else
        int rw=0,rh=0;
        if(SDL_GetRendererOutputSize(g_ren,&rw,&rh) == 0 && rw>0 && rh>0) {
            SDL_Rect draw=fitted_canvas(rw,rh);
            if((draw.w!=rw||draw.h!=rh) && SDL_RenderClear(g_ren)!=0) return 0;
            if(SDL_RenderCopy(g_ren,g_tex,NULL,&draw)!=0) return 0;
        } else {
            if(SDL_RenderCopy(g_ren, g_tex, NULL, NULL)!=0) return 0;
        }
#endif
#if !defined(AP_IOS)
#if defined(__ANDROID__)
        uint64_t draw_ns = hle_mono_ns() - draw_t0;
#endif
        present_wait_for_vsync_bucket();
        SDL_RenderPresent(g_ren);
        __atomic_store_n(&g_last_swap_done_ns, hle_mono_ns(), __ATOMIC_RELEASE);
#if defined(__ANDROID__)
        if (ap_android_on_frame_presented) ap_android_on_frame_presented(draw_ns);
#endif
        return 1;
#endif
    }
    if (!g_wsurf) g_wsurf = SDL_GetWindowSurface(g_win);
    if (!g_wsurf) {
        fprintf(stderr, "[present] GetWindowSurface: %s\n", SDL_GetError());
        return 0;
    }
    SDL_Surface *src = SDL_CreateRGBSurfaceWithFormatFrom((void *)fb, g_w, g_h, 32, g_w * 4,
                                                          SDL_PIXELFORMAT_ARGB8888);
    if (!src) {
        fprintf(stderr, "[present] CreateRGBSurface: %s\n", SDL_GetError());
        return 0;
    }
    SDL_Rect draw=fitted_canvas(g_wsurf->w,g_wsurf->h);
    if(draw.w!=g_wsurf->w || draw.h!=g_wsurf->h) SDL_FillRect(g_wsurf,NULL,0);
    int brc=SDL_BlitScaled(src,NULL,g_wsurf,&draw);
    SDL_FreeSurface(src);
    if (brc != 0) {
        fprintf(stderr, "[present] BlitScaled: %s\n", SDL_GetError());
        return 0;
    }
    if (SDL_UpdateWindowSurface(g_win) != 0) {
        fprintf(stderr, "[present] UpdateWindowSurface: %s\n", SDL_GetError());
        return 0;
    }
    return 1;
}

#if defined(__APPLE__) && !defined(AP_IOS) && defined(__aarch64__)
/* SDL 3.4's Cocoa mouseMoved: computes (globalMouse - cachedWindowPos) instead
 * of using [NSEvent locationInWindow], which drifts vertically whenever AppKit
 * constrains/repositions NSWindow without an unmasked windowDidMove: update.
 * Query NSWindow's contentView pointer position directly in AppKit space. */
typedef struct { double x, y; } ap_cgpoint_t;
typedef struct { ap_cgpoint_t origin; struct { double width, height; } size; } ap_cgrect_t;

static int cocoa_content_mouse_pos(SDL_Window *win, double *out_x, double *out_y,
                                   double *out_w, double *out_h)
{
    if (!win) return 0;
    SDL_SysWMinfo info;
    SDL_VERSION(&info.version);
    if (!SDL_GetWindowWMInfo(win, &info) || info.subsystem != SDL_SYSWM_COCOA)
        return 0;
    void *nswin = info.info.cocoa.window;
    if (!nswin) return 0;

    static void *s_msgSend = NULL;
    static void *(*s_selReg)(const char *) = NULL;
    static void *s_sel_contentView = NULL;
    static void *s_sel_mouseLoc = NULL;
    static void *s_sel_convPt = NULL;
    static void *s_sel_bounds = NULL;
    static void *s_sel_isFlipped = NULL;
    static int s_init = 0;
    if (!s_init) {
        s_msgSend = dlsym(RTLD_DEFAULT, "objc_msgSend");
        s_selReg  = (void *(*)(const char *))dlsym(RTLD_DEFAULT, "sel_registerName");
        if (s_msgSend && s_selReg) {
            s_sel_contentView = s_selReg("contentView");
            s_sel_mouseLoc    = s_selReg("mouseLocationOutsideOfEventStream");
            s_sel_convPt      = s_selReg("convertPoint:fromView:");
            s_sel_bounds      = s_selReg("bounds");
            s_sel_isFlipped   = s_selReg("isFlipped");
        }
        s_init = 1;
    }
    if (!s_msgSend || !s_sel_contentView || !s_sel_mouseLoc ||
        !s_sel_convPt || !s_sel_bounds || !s_sel_isFlipped)
        return 0;

    void *(*msg_id)(void *, void *) = (void *(*)(void *, void *))s_msgSend;
    ap_cgpoint_t (*msg_pt)(void *, void *) = (ap_cgpoint_t (*)(void *, void *))s_msgSend;
    ap_cgpoint_t (*msg_conv)(void *, void *, ap_cgpoint_t, void *) =
        (ap_cgpoint_t (*)(void *, void *, ap_cgpoint_t, void *))s_msgSend;
    ap_cgrect_t (*msg_rect)(void *, void *) = (ap_cgrect_t (*)(void *, void *))s_msgSend;
    signed char (*msg_bool)(void *, void *) = (signed char (*)(void *, void *))s_msgSend;

    void *cv = msg_id(nswin, s_sel_contentView);
    if (!cv) return 0;
    ap_cgpoint_t wpt = msg_pt(nswin, s_sel_mouseLoc);
    ap_cgpoint_t cpt = msg_conv(cv, s_sel_convPt, wpt, NULL);
    ap_cgrect_t b = msg_rect(cv, s_sel_bounds);
    if (!(b.size.width > 0.0 && b.size.height > 0.0)) return 0;
    signed char flipped = msg_bool(cv, s_sel_isFlipped);

    *out_x = cpt.x - b.origin.x;
    *out_y = flipped ? (cpt.y - b.origin.y) : (b.size.height - (cpt.y - b.origin.y));
    *out_w = b.size.width;
    *out_h = b.size.height;
    return 1;
}
#endif

static int win_to_guest_xy_f(double wx, double wy, double ww, double wh, int *gx, int *gy)
{
    int inside = 1;
    int target_w = g_w, target_h = g_h;
    uint32_t hwnd = hle_present_hwnd();
    int wl = 0, wt = 0, wr = 0, wb = 0;
    if (hwnd && hle_window_screen_rect(hwnd, &wl, &wt, &wr, &wb) && (wr - wl) >= 320 && (wb - wt) >= 200) {
        target_w = wr - wl;
        target_h = wb - wt;
    }
    int ix = (int)wx, iy = (int)wy;
    if (ww > 0.0 && wh > 0.0 && target_w > 0 && target_h > 0) {
        double rx = 0.0, ry = 0.0, rw = ww, rh = wh;
        if (g_w > 0 && g_h > 0) {
            if (ww * (double)g_h >= wh * (double)g_w) {
                rw = wh * (double)g_w / (double)g_h;
                rx = (ww - rw) * 0.5;
            } else {
                rh = ww * (double)g_h / (double)g_w;
                ry = (wh - rh) * 0.5;
            }
        }
        if (rw > 0.0 && rh > 0.0) {
            inside = (wx >= rx && wx < rx + rw && wy >= ry && wy < ry + rh);
            ix = (int)floor((wx - rx) * (double)target_w / rw);
            iy = (int)floor((wy - ry) * (double)target_h / rh);
        }
    }
    if (target_w > 0) { if (ix < 0) ix = 0; else if (ix >= target_w) ix = target_w - 1; }
    if (target_h > 0) { if (iy < 0) iy = 0; else if (iy >= target_h) iy = target_h - 1; }
    *gx = ix; *gy = iy;
    return inside;
}

static int win_to_guest_xy(int wx, int wy, int *gx, int *gy)
{
    int ww = 0, wh = 0;
    if (g_win) SDL_GetWindowSize(g_win, &ww, &wh);
    return win_to_guest_xy_f((double)wx, (double)wy, (double)ww, (double)wh, gx, gy);
}

static void maybe_push_script_input(uint64_t frame)
{
    static pthread_mutex_t s_mtx = PTHREAD_MUTEX_INITIALIZER;
    static const char *s_cur = NULL;
    static int s_init = 0;
    static uint32_t s_last_ms = 0;

    pthread_mutex_lock(&s_mtx);
    if (!s_init) {
        const char *env = getenv("AP_INPUT_SCRIPT");
        s_cur = (env && *env) ? env : NULL;
        s_init = 1;
    }
    while (s_cur && *s_cur) {
        int is_rel = (*s_cur == '+');
        const char *scan = is_rel ? (s_cur + 1) : s_cur;
        char kind[16] = {0};
        unsigned long long target = 0;
        int a = 0, b = 0;
        if (sscanf(scan, "%llu:%15[^:]:%d:%d", &target, kind, &a, &b) < 3) break;
        uint32_t now = present_wall_ms();
        int ready = is_rel ? (s_last_ms != 0 && (uint32_t)(now - s_last_ms) >= (uint32_t)target)
                           : (frame >= (uint64_t)target);
        if (!ready) break;
        int sx = a, sy = b;
        if (g_win && g_w > 0 && g_h > 0) {
            int ww = 0, wh = 0;
            SDL_GetWindowSize(g_win, &ww, &wh);
            if (ww > 0 && wh > 0 && (ww != g_w || wh != g_h)) {
                SDL_Rect r = fitted_canvas(ww, wh);
                if (r.w > 0 && r.h > 0) {
                    sx = r.x + (int)(((int64_t)a * r.w + r.w / 2) / g_w);
                    sy = r.y + (int)(((int64_t)b * r.h + r.h / 2) / g_h);
                }
            }
        }
        SDL_Event ev; SDL_zero(ev);
        if (!strcmp(kind, "move")) {
            ev.type = SDL_MOUSEMOTION; ev.motion.x = sx; ev.motion.y = sy; SDL_PushEvent(&ev);
        } else if (!strcmp(kind, "ldown") || !strcmp(kind, "lup") || !strcmp(kind, "rdown") || !strcmp(kind, "rup")) {
            ev.type = (kind[1] == 'd') ? SDL_MOUSEBUTTONDOWN : SDL_MOUSEBUTTONUP;
            ev.button.button = (kind[0] == 'r') ? SDL_BUTTON_RIGHT : SDL_BUTTON_LEFT;
            ev.button.x = sx; ev.button.y = sy; SDL_PushEvent(&ev);
        } else if (!strcmp(kind, "fdown") || !strcmp(kind, "fmove") || !strcmp(kind, "fup") ||
                   !strcmp(kind, "fdown2") || !strcmp(kind, "fup2")) {
            ev.type = (!strncmp(kind, "fdown", 5)) ? SDL_FINGERDOWN
                    : (!strncmp(kind, "fup", 3))   ? SDL_FINGERUP : SDL_FINGERMOTION;
            ev.tfinger.touchId = 1;
            ev.tfinger.fingerId = (kind[strlen(kind) - 1] == '2') ? 2 : 1;
            ev.tfinger.x = (g_w > 1) ? (float)a / (float)(g_w - 1) : 0.5f;
            ev.tfinger.y = (g_h > 1) ? (float)b / (float)(g_h - 1) : 0.5f;
            ev.tfinger.pressure = (ev.type == SDL_FINGERUP) ? 0.0f : 1.0f;
            ev.tfinger.timestamp = SDL_GetTicks();
            if (g_win) ev.tfinger.windowID = SDL_GetWindowID(g_win);
            SDL_PushEvent(&ev);
        } else if (!strcmp(kind, "key")) {
            ev.type = b ? SDL_KEYDOWN : SDL_KEYUP;
            ev.key.keysym.scancode = (SDL_Scancode)a;
            ev.key.keysym.sym = SDL_GetKeyFromScancode((SDL_Scancode)a);
            SDL_PushEvent(&ev);
        } else if (!strcmp(kind, "bg")) {
            ev.type = SDL_APP_WILLENTERBACKGROUND;
            SDL_PushEvent(&ev);
        } else if (!strcmp(kind, "wstart")) {
            perf_ev_manual_window_start();
        } else if (!strcmp(kind, "wend")) {
            perf_ev_emit_io_summary();
        } else if (!strcmp(kind, "quit")) {
            ev.type = SDL_QUIT;
            SDL_PushEvent(&ev);
        }
        fprintf(stderr, "[input-script] frame=%llu %s:%s:%d:%d\n",
                (unsigned long long)frame, is_rel ? "+ms" : "f", kind, a, b);
        s_last_ms = now ? now : 1u;
        const char *comma = strchr(s_cur, ',');
        s_cur = comma ? (comma + 1) : NULL;
    }
    pthread_mutex_unlock(&s_mtx);
}

static void request_close(uint32_t hwnd, int post_quit_if_no_hwnd)
{
    if (!hwnd) {
        if (post_quit_if_no_hwnd) hle_post_message(0, WM_QUIT, 0, 0);
        hle_present_close();
        return;
    }
    uint32_t now = present_wall_ms();
    int first = 0, force_now = 0;
    pthread_mutex_lock(&g_mtx);
    if (!g_user_quit_req) {
        g_user_quit_req = 1;
        g_user_quit_ms = now;
        first = 1;
    } else if ((uint32_t)(now - g_user_quit_ms) >= 250u) {
        /* Second deliberate close click/Cmd+Q forces immediate close; ignore paired SDL_WINDOWEVENT_CLOSE + SDL_QUIT */
        force_now = 1;
    }
    pthread_mutex_unlock(&g_mtx);
    if (first) {
        hle_post_message(hwnd, WM_CLOSE, 0, 0);
    } else if (force_now) {
        hle_present_close();
    }
}

static void main_handle_event(const SDL_Event *e)
{
    uint32_t hwnd = hle_first_hwnd();
#if defined(AP_IOS) && defined(AP_IOS_QA)
    if (e->type==SDL_MOUSEBUTTONDOWN || e->type==SDL_MOUSEBUTTONUP)
        fprintf(stderr,"[ios-touch] mouse %u which=%u xy=%d,%d\n",e->type,e->button.which,e->button.x,e->button.y);
#endif
    switch (e->type) {
    case SDL_QUIT:
        request_close(hwnd, 1);
        break;
    case SDL_WINDOWEVENT:
#if defined(AP_IOS)
        if (!g_win || e->window.windowID != SDL_GetWindowID(g_win)) break;
        if (e->window.event == SDL_WINDOWEVENT_SIZE_CHANGED) {
            reset_mobile_input();
            ios_invalidate_drawable();
            if (!g_ren) g_wsurf=NULL; // Surface dimensions are tied to the old window size.
            break;
        }
        if (e->window.event == SDL_WINDOWEVENT_EXPOSED) ios_invalidate_drawable();
#else
        if (e->window.event == SDL_WINDOWEVENT_SIZE_CHANGED) {
#if defined(AP_MOBILE_TOUCH)
            reset_mobile_input();
#endif
            if (!g_ren) g_wsurf = NULL;
            present_redraw_last();
        } else if (e->window.event == SDL_WINDOWEVENT_EXPOSED) {
            present_redraw_last();
        }
#endif
        if (e->window.event == SDL_WINDOWEVENT_CLOSE)
            request_close(hwnd, 0);
        else if (e->window.event == SDL_WINDOWEVENT_FOCUS_LOST) {
#if defined(AP_MOBILE_TOUCH)
            reset_mobile_input();
#else
            hle_present_service_quick_actions(1);
            (void)hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
#endif
            hle_input_focus(0);
            if (hle_lifecycle_save_hook) hle_lifecycle_save_hook(0);
        }
        else if (e->window.event == SDL_WINDOWEVENT_FOCUS_GAINED) {
            hle_input_focus(1);
#if !defined(AP_IOS)
            present_redraw_last();
#endif
        }
        break;
    case SDL_APP_LOWMEMORY:
        (void)hle_mem_trim_cache(0u);
        (void)hle_path_trim_cache(0u);
        break;
    case SDL_APP_WILLENTERBACKGROUND:
#if defined(AP_MOBILE_TOUCH)
        reset_mobile_input();
#else
        hle_present_service_quick_actions(1);
        (void)hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
#endif
        hle_input_focus(0);
        if (hle_lifecycle_save_hook) hle_lifecycle_save_hook(1);
        (void)hle_mem_trim_cache(0u);
        (void)hle_path_trim_cache(0u);
        break;
#if defined(__ANDROID__)
    case SDL_APP_DIDENTERFOREGROUND:
        if (g_win) {
            reset_mobile_input();
            hle_input_focus(1);
            present_redraw_last();
        }
        break;
#elif defined(AP_IOS)
    case SDL_APP_DIDENTERFOREGROUND:
        if (g_win) {
            reset_mobile_input();
            hle_input_focus(1);
            ios_invalidate_drawable();
        }
        break;
    case SDL_DISPLAYEVENT:
        if (g_win && e->display.event==SDL_DISPLAYEVENT_ORIENTATION) {
            reset_mobile_input();
            ios_invalidate_drawable();
        }
        break;
#endif
    case SDL_KEYDOWN:
    case SDL_KEYUP: {
        int down = e->type == SDL_KEYDOWN;
        SDL_Scancode sc = e->key.keysym.scancode;
#if defined(AP_MOBILE_TOUCH)
        if(sc==SDL_SCANCODE_AC_BACK) {
            if(down && !e->key.repeat && hwnd && !menu_deadline) {
                hle_input_position(&menu_x,&menu_y);
                hle_input_mouse(WM_RBUTTONDOWN,menu_x,menu_y);
                menu_deadline=hle_mono_ns()+50000000u;
            }
            break;
        }
#endif
        if (sc != 0) {
            int vk = hle_sdl_vk_of(sc);
            uint32_t scan = hle_sdl_scan_of(sc);
            if (vk) {
                hle_input_key(down, (uint32_t)vk, scan);
                if (!hle_first_hwnd()) hle_post_message(0, down ? WM_KEYDOWN : WM_KEYUP, (uint32_t)vk, 0);
            }
        } else {
            /* Headless test events (e.g. present_selftest, r73_host_selftest) populate sym only */
            SDL_Keycode sym = e->key.keysym.sym;
            SDL_Scancode mapped = SDL_GetScancodeFromKey(sym);
            int vk = mapped ? hle_sdl_vk_of(mapped) : (int)sym;
            if (vk) hle_input_key_state((uint32_t)vk, down);
            hle_post_message(hwnd, down ? WM_KEYDOWN : WM_KEYUP, (uint32_t)sym, 0);
        }
        break; }
    case SDL_MOUSEMOTION: {
#if defined(AP_MOBILE_TOUCH)
        if (e->motion.which == SDL_TOUCH_MOUSEID) break;
#endif
        int gx, gy, ox = 0, oy = 0;
        uint32_t phwnd = hle_present_hwnd();
#if defined(__APPLE__) && !defined(AP_IOS) && defined(__aarch64__)
        double cx = 0.0, cy = 0.0, cw = 0.0, ch = 0.0;
        if (g_win && e->motion.windowID != 0 && e->motion.windowID == SDL_GetWindowID(g_win) &&
            cocoa_content_mouse_pos(g_win, &cx, &cy, &cw, &ch)) {
            win_to_guest_xy_f(cx, cy, cw, ch, &gx, &gy);
        } else
#endif
        {
            win_to_guest_xy(e->motion.x, e->motion.y, &gx, &gy);
        }
        if (phwnd) hle_window_origin(phwnd, &ox, &oy);
        hle_input_mouse(WM_MOUSEMOVE, ox + gx, oy + gy);
        if (!phwnd) hle_post_message(0, WM_MOUSEMOVE, 0, mouse_lparam(gx, gy));
        break; }
    case SDL_MOUSEBUTTONDOWN:
    case SDL_MOUSEBUTTONUP: {
        int down = e->type == SDL_MOUSEBUTTONDOWN;
        uint32_t msg = e->button.button == SDL_BUTTON_RIGHT  ? (down ? WM_RBUTTONDOWN : WM_RBUTTONUP)
                     : e->button.button == SDL_BUTTON_MIDDLE ? (down ? WM_MBUTTONDOWN : WM_MBUTTONUP)
                     : (down ? WM_LBUTTONDOWN : WM_LBUTTONUP);
        int gx, gy, ox = 0, oy = 0, inside = 1;
        uint32_t phwnd = hle_present_hwnd();
#if defined(__APPLE__) && !defined(AP_IOS) && defined(__aarch64__)
        double cx = 0.0, cy = 0.0, cw = 0.0, ch = 0.0;
        if (g_win && e->button.windowID != 0 && e->button.windowID == SDL_GetWindowID(g_win) &&
            cocoa_content_mouse_pos(g_win, &cx, &cy, &cw, &ch)) {
            inside = win_to_guest_xy_f(cx, cy, cw, ch, &gx, &gy);
        } else
#endif
        {
            inside = win_to_guest_xy(e->button.x, e->button.y, &gx, &gy);
        }
        if (phwnd) hle_window_origin(phwnd, &ox, &oy);
#if defined(AP_MOBILE_TOUCH)
        if(e->button.which==SDL_TOUCH_MOUSEID || (down && !inside))break;
#else
        (void)inside;
#endif
        hle_input_mouse(msg, ox + gx, oy + gy);
        if (!phwnd) hle_post_message(0, msg, 0, mouse_lparam(gx, gy));
        break; }
#if defined(AP_MOBILE_TOUCH)
    case SDL_FINGERDOWN:
    case SDL_FINGERMOTION:
    case SDL_FINGERUP: {
        uint32_t phwnd = hle_present_hwnd();
        if (!phwnd) phwnd = hwnd;
        if (!g_win || !phwnd || g_w <= 0 || g_h <= 0) break;
        int w, h, gx, gy, ox = 0, oy = 0;
#if defined(AP_IOS)
        if (e->tfinger.windowID && e->tfinger.windowID != SDL_GetWindowID(g_win)) break;
#endif
        if (!mobile_canvas_size(&w, &h)) { reset_mobile_input(); break; }
        SDL_Rect rdraw = fitted_canvas(w, h);
        if (rdraw.w <= 0 || rdraw.h <= 0) { reset_mobile_input(); break; }
        float fx = (e->tfinger.x * w - rdraw.x) / (float)rdraw.w;
        float fy = (e->tfinger.y * h - rdraw.y) / (float)rdraw.h;
        int inside = fx >= 0.0f && fx < 1.0f && fy >= 0.0f && fy < 1.0f;
        if (!isfinite(fx) || !isfinite(fy)) { reset_mobile_input(); break; }
        int target_w = g_w, target_h = g_h;
        int wl = 0, wt = 0, wr = 0, wb = 0;
        if (hle_window_screen_rect(phwnd, &wl, &wt, &wr, &wb) && (wr - wl) >= 320 && (wb - wt) >= 200) {
            target_w = wr - wl;
            target_h = wb - wt;
        }
        gx = (int)(SDL_clamp(fx, 0.0f, 1.0f) * (target_w - 1) + 0.5f);
        gy = (int)(SDL_clamp(fy, 0.0f, 1.0f) * (target_h - 1) + 0.5f);

        int phase = e->type == SDL_FINGERDOWN ? TG_DOWN : e->type == SDL_FINGERUP ? TG_UP : TG_MOVE;
        uint64_t now = hle_mono_ns();
        pthread_mutex_lock(&g_mtx);
        uint64_t fin_now = g_frames_in;
        pthread_mutex_unlock(&g_mtx);

        if (phase == TG_DOWN && !gesture.n && hle_touch_menu_request)
            dispatch_touch_menu_request(TG_NONE);
        HleTouchResult r = hle_touch(&gesture, phase, e->tfinger.fingerId,
                                     (float)gx / (float)target_w, (float)gy / (float)target_h,
                                     e->tfinger.timestamp, inside);
        hle_window_origin(phwnd, &ox, &oy);
        gx += ox; gy += oy;

        /* Move cursor immediately when 1st finger touches or tracks inside canvas
         * so Majiro's per-frame UI hit-test highlights the button under the finger
         * BEFORE finger-up triggers the click. */
        if (inside && gesture.peak == 1 && !gesture.blocked &&
            (phase == TG_DOWN || (phase == TG_MOVE && gesture.axis == TG_AXIS_NONE))) {
            if (pending_btn) {
                if (abs(gx - pending_x) > 24 || abs(gy - pending_y) > 24) {
                    int prev_btn = pending_btn;
                    pending_btn = 0;
                    fire_mobile_press_now(prev_btn, pending_x, pending_y, fin_now, now);
                    mobile_update_hover(gx, gy, fin_now, now);
                }
            } else {
                mobile_update_hover(gx, gy, fin_now, now);
            }
        }

        if (r.action == TG_LEFT) {
            schedule_mobile_click(1, gx, gy, fin_now, now);
        } else if (r.action == TG_RIGHT) {
            schedule_mobile_click(2, gx, gy, fin_now, now);
        } else if (r.action == TG_WHEEL) {
            mobile_update_hover(gx, gy, fin_now, now);
            hle_input_wheel(120 * r.wheel);
        } else if (r.action == TG_LOAD_MENU) {
            int sr = HLE_QA_LOAD;
            hle_present_get_swipe_actions(NULL, &sr);
            if (sr != HLE_QA_NONE) (void)hle_present_trigger_quick_action(sr);
        } else if (r.action == TG_SAVE_MENU) {
            int sl = HLE_QA_SAVE;
            hle_present_get_swipe_actions(&sl, NULL);
            if (sl != HLE_QA_NONE) (void)hle_present_trigger_quick_action(sl);
        }
        break; }
#endif
    case SDL_MOUSEWHEEL: {
        int y = e->wheel.direction == SDL_MOUSEWHEEL_FLIPPED ? -e->wheel.y : e->wheel.y;
        if (y) hle_input_wheel(y * 120);
        break; }
    default: break;
    }
}

/* g_mtx held. Slot index is storage, not chronological order. */
static int present_take_ready_ex_locked(int *out_abgr, uint64_t *out_mask)
{
    int idx = -1;
    for (int i = 0; i < POOL_N; i++)
        if (g_pool[i].state == BUF_READY &&
            (idx < 0 || g_pool[i].submit_seq < g_pool[idx].submit_seq)) idx = i;
    if (idx >= 0) {
        g_pool[idx].state = BUF_READING;
        uint64_t fmask = g_pool[idx].dirty_mask | g_dropped_mask;
        g_dropped_mask = 0ull;
        if (out_abgr) *out_abgr = g_pool[idx].is_abgr;
        if (out_mask) *out_mask = fmask;
    }
    return idx;
}

static __attribute__((unused)) int present_take_ready_locked(void)
{
    return present_take_ready_ex_locked(NULL, NULL);
}

/* Process main thread: waits for the state machine to become RUNNING. */
void hle_present_main_loop(void)
{
    present_ensure_cv();
    pthread_mutex_lock(&g_mtx);
    { static int hb = -1; if (hb < 0) hb = getenv("PRESENT_HB") != NULL; if (hb) fprintf(stderr, "[present] wait RUNNING\n"); }
    while (g_state != ST_RUNNING && g_state != ST_CLOSING) { pthread_cond_wait(&g_cv, &g_mtx); { static int hc = -1; if (hc < 0) hc = getenv("PRESENT_HB") != NULL; if (hc > 0 && ++hc % 600 == 0) fprintf(stderr, "[present] still waiting\n"); } } /* present heartbeat */
    pthread_mutex_unlock(&g_mtx);

    for (;;) {
        { static int lhb=-1,lc=0; if(lhb<0)lhb=getenv("PRESENT_HB")!=NULL; if(lhb&&++lc%300==0)fprintf(stderr,"[present] loop tick st=%d open=%d\n",g_state,g_open_req); } /* loop tick */
        /* 1. a window-open request or queued frame? */
        pthread_mutex_lock(&g_mtx);
        int closing = (g_state == ST_CLOSING);
        int do_open = 0, do_title = 0, do_fs = 0, want_fs = 0;
        int restore_w = g_w, restore_h = g_h;
        char new_title[256];
        if (g_title_dirty) {
            memcpy(new_title, g_open_title, sizeof new_title);
            g_title_dirty = 0;
            do_title = 1;
        }
        if (g_fullscreen_dirty) {
            want_fs = g_want_fullscreen;
            g_fullscreen_dirty = 0;
            do_fs = 1;
        }
        if (g_open_req) {
            g_open_req = 0;
            if (closing) {
                g_open_ok = 0;
                g_open_done = 1;
                pthread_cond_broadcast(&g_cv);
            } else {
                do_open = 1;
            }
        }
        int idx = -1;
        int slot_abgr = 0;
        uint64_t slot_mask = 0ull;
        /* Opening waits for every reader to drain. Do not reserve a reader
         * here and then ask this same thread to wait for itself. */
        if (!do_open) idx = present_take_ready_ex_locked(&slot_abgr, &slot_mask);
        pthread_mutex_unlock(&g_mtx);

        if (do_open) {
            main_open_window();
        } else {
            if (do_title && g_win) SDL_SetWindowTitle(g_win, new_title);
            if (do_fs && g_win) {
                SDL_SetWindowFullscreen(g_win, want_fs ? SDL_WINDOW_FULLSCREEN_DESKTOP : 0);
                if (!want_fs && restore_w > 0 && restore_h > 0)
                    SDL_SetWindowSize(g_win, restore_w, restore_h);
            }
        }

        if (idx >= 0) {
            uint64_t blit_start=g_profile ? hle_mono_ns() : 0;
            int blit_ok = main_blit_mask(g_pool[idx].px, slot_abgr, slot_mask);
            pthread_mutex_lock(&g_mtx);
            if(g_profile)g_blit_ns+=hle_mono_ns()-blit_start;
            g_pool[idx].state = BUF_FREE;
            uint64_t shown_seq = 0;
            if (blit_ok) {
                shown_seq = ++g_frames_shown;
                if (g_frames_shown <= 3 || (g_frames_shown % 600) == 0)
                    fprintf(stderr, "[present] frame #%llu shown on main thread (in=%llu, video_owner=%d)\n",
                            (unsigned long long)g_frames_shown, (unsigned long long)g_frames_in,
                            (int)present_owner_thread());
            } else {
                /* Preserve dirty strips across transient blit failures / minimized window states. */
                g_dropped_mask |= slot_mask;
            }
            pthread_cond_broadcast(&g_cv);
            pthread_mutex_unlock(&g_mtx);
            if (shown_seq) perf_ev_emit_frame(1);
        }

        /* 2. always pump events when video is initialized, then sleep on g_cv (never
         *    SDL_WaitEventTimeout, whose Android backend lacks WaitEventTimeout and
         *    degrades to an uninterruptible SDL_Delay(1) 1ms polling loop!) */
#if defined(AP_MOBILE_TOUCH)
        release_android_buttons(0);
#endif
        hle_present_service_quick_actions(0);
        int video_init = SDL_WasInit(SDL_INIT_VIDEO) != 0;
        if (video_init) {
            pthread_mutex_lock(&g_mtx);
            uint64_t fin_now = g_frames_in;
            pthread_mutex_unlock(&g_mtx);
            maybe_push_script_input(fin_now);
            __atomic_store_n(&g_sdl_event_pending, 0, __ATOMIC_RELEASE);
            SDL_Event e;
            while (SDL_PollEvent(&e)) main_handle_event(&e);
            if (idx >= 0) {
                { static int fhb=-1,fhc=0; if(fhb<0)fhb=getenv("PRESENT_HB")!=NULL; if(fhb&&++fhc%300==0)fprintf(stderr,"[present] frame %d\n",fhc); }
            }
        }

        if (idx < 0) {
            int wait_ms = 16;
            if (present_has_pending_quick_deadline() && wait_ms > 4) wait_ms = 4;
#if defined(AP_MOBILE_TOUCH)
            if ((pending_btn || touch_deadline || menu_deadline || gesture_key_deadline) && wait_ms > 4) wait_ms = 4;
#endif
#if defined(AP_IOS)
            if (ios_check_until && wait_ms > 8) wait_ms = 8;
#endif
            pthread_mutex_lock(&g_mtx);
            int has_more = (g_state == ST_CLOSING) || g_open_req || g_title_dirty || g_fullscreen_dirty ||
                           __atomic_load_n(&g_sdl_event_pending, __ATOMIC_ACQUIRE);
            if (!has_more) {
                for (int i = 0; i < POOL_N; i++)
                    if (g_pool[i].state == BUF_READY) { has_more = 1; break; }
            }
            if (!has_more) {
                if (g_user_quit_req && wait_ms > 4) wait_ms = 4;
                present_cv_wait_ns_locked((uint64_t)wait_ms * 1000000ull);
            }
            pthread_mutex_unlock(&g_mtx);

            if (video_init && __atomic_exchange_n(&g_sdl_event_pending, 0, __ATOMIC_ACQ_REL)) {
                SDL_Event e;
                int got = 0;
                while (SDL_PollEvent(&e)) { got = 1; main_handle_event(&e); }
                if (!got) {
                    sched_yield();
                    while (SDL_PollEvent(&e)) main_handle_event(&e);
                }
            }
        }
#if defined(AP_IOS)
        if (video_init) ios_redraw_if_needed();
#endif

        pthread_mutex_lock(&g_mtx);
        int uq = g_user_quit_req;
        uint32_t uq_ms = g_user_quit_ms;
        closing = (g_state == ST_CLOSING);
        pthread_mutex_unlock(&g_mtx);
        if (uq && !closing && (uint32_t)(present_wall_ms() - uq_ms) >= 800u) {
            hle_present_close();
            pthread_mutex_lock(&g_mtx);
            closing = (g_state == ST_CLOSING);
            pthread_mutex_unlock(&g_mtx);
        }
        pthread_mutex_lock(&g_mtx);
        closing = (g_state == ST_CLOSING);
        if (closing) {
            /* R73: wait for ALL FILLING, READY, and READING buffers before teardown */
            int pending = g_open_req;
            for (int i = 0; i < POOL_N; i++)
                if (g_pool[i].state == BUF_FILLING ||
                    g_pool[i].state == BUF_READY   ||
                    g_pool[i].state == BUF_READING)
                    pending++;
            if (!pending) {
                pthread_mutex_unlock(&g_mtx);
                break;
            }
        }
        pthread_mutex_unlock(&g_mtx);
    }

    /* teardown on the main thread: pool_free_all_locked waits for any in-flight FILLING */
    hle_present_service_quick_actions(1);
    (void)hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
    pthread_mutex_lock(&g_mtx);
    pool_free_all_locked();
    uint64_t fin = g_frames_in, fshown = g_frames_shown;
    g_w = g_h = 0;
    pthread_mutex_unlock(&g_mtx);

    destroy_video_targets();
    if (g_event_watch_added) { SDL_DelEventWatch(present_sdl_event_watch, NULL); g_event_watch_added = 0; }
    if (SDL_WasInit(SDL_INIT_VIDEO)) SDL_QuitSubSystem(SDL_INIT_VIDEO);
    SDL_Quit();

    pthread_mutex_lock(&g_mtx);
    __atomic_store_n(&g_state, ST_STOPPED, __ATOMIC_RELEASE);
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mtx);
    fprintf(stderr, "[present] main loop stopped (frames in=%llu shown=%llu)\n",
            (unsigned long long)fin, (unsigned long long)fshown);
}

int hle_present_main_init(void)
{
    present_ensure_cv();
    perf_ev_ensure_window_start();
    g_video_owner=pthread_self();
    g_profile=getenv("AP_PROFILE")!=NULL;
    pthread_mutex_lock(&g_mtx);
    if (g_state != ST_STOPPED) { pthread_mutex_unlock(&g_mtx); return -1; }
    __atomic_store_n(&g_state, ST_RUNNING, __ATOMIC_RELEASE);
    g_open_req = g_open_done = g_open_ok = 0;
    g_title_dirty = g_fullscreen_dirty = g_want_fullscreen = 0;
    g_user_quit_req = 0;
    g_user_quit_ms = 0;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mtx);
    return 0;
}

/* R73: ONLY for pthread_create failure fallback when no worker thread exists */
void hle_present_main_cancel(void)
{
    pthread_mutex_lock(&g_mtx);
    if (g_state == ST_RUNNING && !g_open_req && !any_in_flight_locked()) {
        __atomic_store_n(&g_state, ST_STOPPED, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&g_cv);
    }
    pthread_mutex_unlock(&g_mtx);
}

uint64_t hle_present_frames_shown(void)
{
    pthread_mutex_lock(&g_mtx);
    uint64_t n = g_frames_shown;
    pthread_mutex_unlock(&g_mtx);
    return n;
}

/* ---- worker (guest) thread or direct main thread ---- */
int hle_present_open(const char *title, int w, int h)
{
    if (w <= 0 || h <= 0) return -1;
    perf_ev_ensure_window_start();
    pthread_mutex_lock(&g_mtx);

    if (g_state == ST_RUNNING) {
        /* a main loop owns SDL; request open/re-open on the main thread */
        while (g_open_req && g_state == ST_RUNNING)
            pthread_cond_wait(&g_cv, &g_mtx);
        if (g_state != ST_RUNNING) { pthread_mutex_unlock(&g_mtx); return -1; }
        snprintf(g_open_title, sizeof g_open_title, "%s", title ? title : "win32hle");
        g_open_w = w; g_open_h = h;
        g_open_done = 0; g_open_ok = 0; g_open_req = 1;
        pthread_cond_broadcast(&g_cv);
        present_wake_main();
        while (!g_open_done && g_state == ST_RUNNING)
            pthread_cond_wait(&g_cv, &g_mtx);
        int ok = g_open_done ? g_open_ok : 0;
        pthread_mutex_unlock(&g_mtx);
        return ok ? 0 : -1;
    }
    if (g_state == ST_CLOSING) {
        pthread_mutex_unlock(&g_mtx);
        return -1;
    }
    pthread_mutex_unlock(&g_mtx);

    /* ST_STOPPED: only the process main thread may drive SDL (headless direct mode) */
    if (!present_owner_thread()) {
        fprintf(stderr, "[present] open refused: no main loop and caller is not the main thread\n");
        return -1;
    }
    SDL_SetHint(SDL_HINT_NO_SIGNAL_HANDLERS, "1");
    if (!SDL_WasInit(SDL_INIT_VIDEO) && SDL_Init(SDL_INIT_VIDEO) != 0) return -1;
    destroy_video_targets();
    g_win = SDL_CreateWindow(title ? title : "win32hle", SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
                             w, h, AP_WINDOW_FLAGS);
    if (!g_win) return -1;
    apply_window_icon(g_win);
    if (init_video_targets(w, h) != 0) { destroy_video_targets(); return -1; }
    pthread_mutex_lock(&g_mtx);
    g_w = w; g_h = h;
    g_frames_in = g_frames_shown = 0;
    pthread_mutex_unlock(&g_mtx);
    return 0;
}

void hle_present_set_pool(uint32_t **bufs, int count, int w, int h)
{
    pthread_mutex_lock(&g_mtx);
    if (bufs && count >= POOL_N && w > 0 && h > 0) {
        int ok = 1;
        for (int i = 0; i < POOL_N; i++) {
            if (!bufs[i]) { ok = 0; break; }
            g_ext_pool[i] = bufs[i];
        }
        g_ext_pool_n = ok ? POOL_N : 0;
        g_ext_w = ok ? w : 0;
        g_ext_h = ok ? h : 0;
    } else {
        for (int i = 0; i < POOL_N; i++) g_ext_pool[i] = NULL;
        g_ext_pool_n = 0;
        g_ext_w = g_ext_h = 0;
    }
    pthread_mutex_unlock(&g_mtx);
}

static int present_wait_free_slot_locked(void)
{
    int idx = -1;
    for (;;) {
        if (g_state != ST_RUNNING) return -1;
        for (int i = 0; i < POOL_N; i++)
            if (g_pool[i].state == BUF_FREE && g_pool[i].px) { idx = i; break; }
        if (idx >= 0) return idx;
        /* Never drop rendered animation frames when host frame pacing is active:
         * only drop oldest READY frames in uncapped / dummy benchmark mode. */
        if (__atomic_load_n(&g_drop_oldest_on_full, __ATOMIC_ACQUIRE) && !hle_present_is_paced()) {
            int drop = -1;
            for (int i = 0; i < POOL_N; i++)
                if (g_pool[i].state == BUF_READY && g_pool[i].px &&
                    (drop < 0 || g_pool[i].submit_seq < g_pool[drop].submit_seq))
                    drop = i;
            if (drop >= 0) {
                g_dropped_mask |= g_pool[drop].dirty_mask;
                g_pool[drop].state = BUF_FREE;
                g_frames_dropped++;
                return drop;
            }
        }
        /* If pool not yet allocated (no open window), do not block forever */
        int any_alloc = 0;
        for (int i = 0; i < POOL_N; i++) if (g_pool[i].px) any_alloc = 1;
        if (!any_alloc) return -1;
        pthread_mutex_unlock(&g_mtx);
        hle_block_begin();
        pthread_mutex_lock(&g_mtx);
        if (g_state == ST_RUNNING) {
            int still_full = 1;
            for (int i = 0; i < POOL_N; i++)
                if (g_pool[i].state == BUF_FREE && g_pool[i].px) { still_full = 0; break; }
            if (still_full) pthread_cond_wait(&g_cv, &g_mtx);
        }
        pthread_mutex_unlock(&g_mtx);
        hle_block_end();
        pthread_mutex_lock(&g_mtx);
    }
}

static void present_submit_common(uint32_t **io_fb, int allow_swap, int is_abgr, uint64_t dirty_mask)
{
    if (!io_fb || !*io_fb) return;
    pthread_mutex_lock(&g_mtx);

    if (!dirty_mask) dirty_mask = HLE_DIRTY_ALL;

    if (g_state == ST_STOPPED) {           /* headless direct path (main thread only) */
        const uint32_t *fb = *io_fb;
        uint64_t dmask = dirty_mask;
        pthread_mutex_unlock(&g_mtx);
        if (present_owner_thread()) {
            int ok = main_blit_mask(fb, is_abgr, dmask);
            __atomic_fetch_add(&g_upload_seq, 1u, __ATOMIC_RELEASE);
            uint64_t shown_seq = 0;
            pthread_mutex_lock(&g_mtx);
            g_frames_in++;
            if (ok) shown_seq = ++g_frames_shown;
            else g_dropped_mask |= dmask;
            pthread_mutex_unlock(&g_mtx);
            if (shown_seq) perf_ev_emit_frame(1);
        }
        return;
    }
    if (g_state != ST_RUNNING) {
        pthread_mutex_unlock(&g_mtx);
        return;
    }

    uint64_t wait_start=g_profile ? hle_mono_ns() : 0;
    int idx = present_wait_free_slot_locked();
    if(g_profile)g_producer_wait_ns+=hle_mono_ns()-wait_start;
    if (idx < 0) {
        pthread_mutex_unlock(&g_mtx);
        return;
    }

    if (allow_swap && g_pool_external) {
        uint32_t *submitted = *io_fb;
        *io_fb = g_pool[idx].px;
        g_pool[idx].px = submitted;
        g_pool[idx].is_abgr = is_abgr;
        g_pool[idx].dirty_mask = dirty_mask;
        g_pool[idx].state = BUF_READY;
        g_pool[idx].submit_seq = ++g_frames_in;
        __atomic_fetch_add(&g_upload_seq, 1u, __ATOMIC_RELEASE);
        uint64_t fin = g_frames_in;
        pthread_cond_broadcast(&g_cv);
        pthread_mutex_unlock(&g_mtx);
        present_wake_main();
        maybe_push_script_input(fin);
        return;
    }

    g_pool[idx].state = BUF_FILLING;
    uint32_t *dst = g_pool[idx].px;
    const uint32_t *src = *io_fb;
    int w = g_w, h = g_h;
    pthread_mutex_unlock(&g_mtx);

    hle_block_begin();
    memcpy(dst, src, (size_t)w * (size_t)h * 4);   /* exclusive ownership while BUF_FILLING */
    hle_block_end();

    pthread_mutex_lock(&g_mtx);
    int made_ready = (g_state == ST_RUNNING);
    g_pool[idx].is_abgr = is_abgr;
    g_pool[idx].dirty_mask = dirty_mask;
    g_pool[idx].state = made_ready ? BUF_READY : BUF_FREE;
    if (made_ready) {
        g_pool[idx].submit_seq = ++g_frames_in;
        __atomic_fetch_add(&g_upload_seq, 1u, __ATOMIC_RELEASE);
    }
    uint64_t fin = g_frames_in;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mtx);
    if (made_ready) present_wake_main();
    maybe_push_script_input(fin);
}

uint64_t hle_present_upload_seq(void)
{
    return __atomic_load_n(&g_upload_seq, __ATOMIC_ACQUIRE);
}

int hle_present_wants_abgr(void)
{
    return __atomic_load_n(&g_tex_is_abgr_ready, __ATOMIC_ACQUIRE);
}

void hle_present_note_idle_frame(void)
{
    pthread_mutex_lock(&g_mtx);
    uint64_t fin = ++g_frames_in;
    pthread_mutex_unlock(&g_mtx);
    perf_ev_emit_frame(0);
    maybe_push_script_input(fin);
}

void hle_present_frame(const uint32_t *fb)
{
    uint32_t *tmp = (uint32_t *)(uintptr_t)fb;
    present_submit_common(&tmp, 0, 0, HLE_DIRTY_ALL);
}

void hle_present_frame_swap(uint32_t **io_fb)
{
    present_submit_common(io_fb, 1, 0, HLE_DIRTY_ALL);
}

void hle_present_frame_swap_ex(uint32_t **io_fb, int is_abgr, int dirty_y0, int dirty_y1)
{
    int h = __atomic_load_n(&g_h, __ATOMIC_RELAXED);
    uint64_t mask = (dirty_y0 < 0 || dirty_y1 <= dirty_y0 || dirty_y1 > h)
                  ? HLE_DIRTY_ALL : dirty_mask_from_band(dirty_y0, dirty_y1, h);
    present_submit_common(io_fb, 1, is_abgr, mask);
}

void hle_present_frame_swap_mask(uint32_t **io_fb, int is_abgr, uint64_t dirty_mask)
{
    present_submit_common(io_fb, 1, is_abgr, dirty_mask ? dirty_mask : HLE_DIRTY_ALL);
}

void hle_present_pump(void)
{
    /* Fast lock-free check: worker threads never pump SDL directly when main loop owns video. */
    if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) != ST_STOPPED) return;
    if (!present_owner_thread()) return;
    if (!SDL_WasInit(SDL_INIT_VIDEO)) return;
    SDL_Event e;
    while (SDL_PollEvent(&e)) main_handle_event(&e);
#if defined(AP_IOS)
    ios_redraw_if_needed();
#endif
#if defined(AP_MOBILE_TOUCH)
    release_android_buttons(0);
#endif
    hle_present_service_quick_actions(0);
}

void hle_present_step(void) { hle_present_pump(); }
void hle_present_enable(void) { hle_set_pump_hook(hle_present_step); }

void hle_present_close(void)
{
    hle_present_service_quick_actions(1);
    (void)hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
    perf_ev_emit_io_summary();
    pthread_mutex_lock(&g_mtx);
    if (g_state == ST_RUNNING) {
        __atomic_store_n(&g_state, ST_CLOSING, __ATOMIC_RELEASE);
        if (g_open_req && !g_open_done) {
            g_open_req = 0;
            g_open_ok = 0;
            g_open_done = 1;
        }
        pthread_cond_broadcast(&g_cv);
        pthread_mutex_unlock(&g_mtx);
        present_wake_main();
        return;
    }
    if (g_state == ST_STOPPED && present_owner_thread()) {
        pool_free_all_locked();
        g_w = g_h = 0;
        pthread_mutex_unlock(&g_mtx);
        destroy_video_targets();
        if (g_event_watch_added) { SDL_DelEventWatch(present_sdl_event_watch, NULL); g_event_watch_added = 0; }
        if (SDL_WasInit(SDL_INIT_VIDEO)) SDL_QuitSubSystem(SDL_INIT_VIDEO);
        SDL_Quit();
        return;
    }
    pthread_mutex_unlock(&g_mtx);
}

int hle_present_is_main_thread(void) { return present_owner_thread() != 0; }

int hle_present_is_quiescent(void)
{
    pthread_mutex_lock(&g_mtx);
    int q = (g_state == ST_STOPPED && !g_open_req && !any_in_flight_locked());
    pthread_mutex_unlock(&g_mtx);
    return q;
}
