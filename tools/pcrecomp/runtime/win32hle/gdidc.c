/*
 * gdidc.c - GDI device contexts, fonts and text, on SDL2_ttf.
 *
 * A DC is a small state record (font, colours, background mode, alignment,
 * origins) that may be bound to pixels: a DirectDraw surface's, through its
 * GetDC (ddraw.c calls hle_gdi_surface_dc). TextOutA renders into those
 * pixels; on a DC with none (a window's: nothing here draws windows) it
 * draws nothing, and the measuring calls answer either way.
 *
 * Fonts are CreateFont's requests matched to TrueType files the way a
 * desktop's font substitution would: Arial and MS Sans Serif to Liberation
 * Sans (Arial's metrics), Times to Liberation Serif, Courier to Liberation
 * Mono, else DejaVu, found by fontconfig (fc-match) or in the usual places.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#endif
#if defined(__ANDROID__)
#include <dlfcn.h>
#endif
#if defined(AP_IOS)
#include <CoreFoundation/CoreFoundation.h>
#include <CoreText/CoreText.h>
#include <CoreGraphics/CoreGraphics.h>
#include <math.h>
#endif
#include <SDL2/SDL.h>
#include <SDL2/SDL_ttf.h>
#include "win32hle.h"

#define TRANSPARENT 1
#define OPAQUE      2

typedef struct {
    int used;
    uint8_t *px; int w, h, pitch, bpp;
    uint32_t font, text, bk, brush, pen, pal;
    int bkmode, align, wox, woy, vox, voy, cpx, cpy;
    int win, is555;                                      /* draws into the window surface; 16bpp is 5-5-5 */
    const uint32_t *ctab;                                /* an 8bpp DIB's colour table, 0x00RRGGBB */
    uint32_t bmp;                                        /* the bitmap selected into it */
    int clip, cl, ct, cr, cb;                            /* SelectClipRgn's rectangle, in pixels */
} dc_t;
#define MAX_DC 4096                      /* Civilization III's jgl keeps one per surface */
static dc_t g_dc[MAX_DC], g_saved[MAX_DC];
static int g_dc_limit; /* One past highest live slot. Avoid full scans for each pen/brush delete. */
#define DC_BASE 0x0DC10000u

typedef struct {
    int used; int height, width, weight, italic, quality; char face[32];
    TTF_Font *ttf;
    int crisp, synth_bold, underline, outline_cell;
    int em_px, upem, ttf_ave_w;
    unsigned scale_gen;
#if defined(AP_IOS)
    CTFontRef ct_font;
    double ct_pt_size;
    int ct_cell_h, ct_ascent, ct_descent, ct_ave_x, ct_max_w;
#endif
} font_t;
/* Opt-in GDI dialogue font scaling (disabled by default until adapter enables it). */
int (*hle_dialogue_scale_hook)(int pct);
static int g_dialogue_scale_enabled = 0;
static int g_dialogue_scale_pct = 100;
static int g_dialogue_min_h = 16;
static int g_dialogue_max_h = 42;
static volatile unsigned g_dialogue_scale_gen = 1u;

void hle_gdi_enable_dialogue_scale(int enable, int min_height_px, int max_height_px) {
    int min_h = min_height_px > 0 ? min_height_px : 16;
    int max_h = max_height_px >= min_h ? max_height_px : 42;
    __atomic_store_n(&g_dialogue_min_h, min_h, __ATOMIC_RELEASE);
    __atomic_store_n(&g_dialogue_max_h, max_h, __ATOMIC_RELEASE);
    __atomic_store_n(&g_dialogue_scale_enabled, enable ? 1 : 0, __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_dialogue_scale_gen, 1u, __ATOMIC_ACQ_REL);
}
int hle_gdi_is_dialogue_scale_enabled(void) {
    return __atomic_load_n(&g_dialogue_scale_enabled, __ATOMIC_ACQUIRE);
}
int hle_is_dialogue_scale_supported(void) {
    return (hle_dialogue_scale_hook != NULL) || __atomic_load_n(&g_dialogue_scale_enabled, __ATOMIC_ACQUIRE);
}
int hle_get_dialogue_size_pct(void) {
    return __atomic_load_n(&g_dialogue_scale_pct, __ATOMIC_ACQUIRE);
}
int hle_apply_dialogue_size_pct(int pct) {
    int clamped = pct <= 0 ? 100 : (pct < 85 ? 85 : (pct > 135 ? 135 : pct));
    if (hle_dialogue_scale_hook) {
        int hr = hle_dialogue_scale_hook(clamped);
        if (hr < 0) return HLE_QA_RES_UNSUPPORTED;
        if (hr > 0) {
            __atomic_store_n(&g_dialogue_scale_pct, clamped, __ATOMIC_RELEASE);
            __atomic_fetch_add(&g_dialogue_scale_gen, 1u, __ATOMIC_ACQ_REL);
            return 1;
        }
    }
    if (__atomic_load_n(&g_dialogue_scale_enabled, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&g_dialogue_scale_pct, clamped, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_dialogue_scale_gen, 1u, __ATOMIC_ACQ_REL);
        return 1;
    }
    return HLE_QA_RES_UNSUPPORTED;
}
static int dialogue_scaled_height(const font_t *f) {
    int h = f->height;
    if (!__atomic_load_n(&g_dialogue_scale_enabled, __ATOMIC_ACQUIRE)) return h;
    int pct = __atomic_load_n(&g_dialogue_scale_pct, __ATOMIC_ACQUIRE);
    if (pct == 100 || pct <= 0) return h;
    if (!strcasecmp(f->face, "Small Fonts") || !strcasecmp(f->face, "Terminal") || !strcasecmp(f->face, "Fixedsys"))
        return h;
    int ah = h < 0 ? -h : h;
    int min_h = __atomic_load_n(&g_dialogue_min_h, __ATOMIC_ACQUIRE);
    int max_h = __atomic_load_n(&g_dialogue_max_h, __ATOMIC_ACQUIRE);
    if (ah < min_h || ah > max_h) return h;
    int sh = (ah * pct + 50) / 100;
    if (sh < 8) sh = 8;
    return h < 0 ? -sh : sh;
}
/* Optional title-specific constraint, consumed by the next indirect font.
 * It changes glyph bitmaps, not GDI text layout or unrelated font handles. */
static _Thread_local unsigned g_next_outline_cell;
void hle_gdi_fit_next_outline_font(unsigned cell) {
    g_next_outline_cell = cell >= 8 && cell <= 64 ? cell : 0;
}
#define MAX_FONTS 1024                    /* Civilization III: 37 sizes in each of 8 styles */
static font_t g_font[MAX_FONTS];
#define FONT_BASE 0x0DF10000u
#define SYSTEM_FONT (FONT_BASE + MAX_FONTS)              /* the stock font: 13 px MS Sans Serif */

static dc_t *DC(uint32_t h) {
    uint32_t i = h - DC_BASE;
    return h >= DC_BASE && i < MAX_DC && g_dc[i].used ? &g_dc[i] : NULL;
}
static uint32_t new_dc(void) {
    for (int i = 0; i < MAX_DC; i++)
        if (!g_dc[i].used) {
            memset(&g_dc[i], 0, sizeof g_dc[i]);
            if (i >= g_dc_limit) g_dc_limit = i + 1;
            g_dc[i].used = 1, g_dc[i].font = SYSTEM_FONT, g_dc[i].bk = 0xFFFFFFu, g_dc[i].bkmode = OPAQUE;
            return DC_BASE + (uint32_t)i;
        }
    return 0;
}
uint32_t hle_gdi_surface_dc(uint8_t *px, int w, int h, int pitch, int bpp) {
    uint32_t d = new_dc();
    dc_t *x = DC(d);
    if (x) x->px = px, x->w = w, x->h = h, x->pitch = pitch, x->bpp = bpp;
    return d;
}
void hle_gdi_release_dc(uint32_t h) {
    dc_t *d = DC(h);
    if (!d) return;
    d->used = 0;
    /* RestoreDC must never resurrect the context previously occupying this slot. */
    g_saved[d - g_dc].used = 0;
    while (g_dc_limit && !g_dc[g_dc_limit - 1].used) --g_dc_limit;
}

/* The window surface: the pixels a GDI game's window DCs (GetDC, BeginPaint)
 * draw into, set by the host at the display mode's size. There is one, for
 * every window: a game that draws its whole screen into one top-level window
 * is what it serves. Off (no surface), a window DC is state only. */
static uint8_t *g_win_px;
static int g_win_w, g_win_h, g_win_pitch, g_win_bpp;
static volatile unsigned g_win_seq;
void hle_gdi_window_surface(uint8_t *px, int w, int h, int pitch, int bpp) {
    g_win_px = px, g_win_w = w, g_win_h = h, g_win_pitch = pitch, g_win_bpp = bpp;
    g_win_seq++;
    /* A window DC the game keeps (Civilization III's jgl holds its own)
     * follows a mode change: it had been drawing into the old pixels. */
    for (int i = 0; i < MAX_DC; i++)
        if (g_dc[i].used && g_dc[i].win) g_dc[i].px = px, g_dc[i].w = w, g_dc[i].h = h, g_dc[i].pitch = pitch, g_dc[i].bpp = bpp;
}
uint32_t hle_gdi_window_dc(void) {
    uint32_t d = new_dc();
    dc_t *x = DC(d);
    if (x) {
        x->win = 1;
        if (g_win_px) x->px = g_win_px, x->w = g_win_w, x->h = g_win_h, x->pitch = g_win_pitch, x->bpp = g_win_bpp;
    }
    return d;
}
void (*hle_gdi_window_hook)(void);                     /* the presenter: a blit reached the window */
void hle_gdi_window_touched(void) { g_win_seq++; if (hle_gdi_window_hook) hle_gdi_window_hook(); }   /* a host drew into it directly */
int hle_gdi_window_frame(const uint8_t **px, int *w, int *h, int *pitch, int *bpp, unsigned *seq) {
    if (!g_win_px) return 0;
    *px = g_win_px, *w = g_win_w, *h = g_win_h, *pitch = g_win_pitch, *bpp = g_win_bpp;
    if (seq) *seq = g_win_seq;
    return 1;
}

/* ---- fonts ---- */
/* A font file through our own read, not SDL's: a 32-bit SDL's stat fails
 * with EOVERFLOW on a disk with 64-bit inode numbers (XFS, Btrfs, WSL's
 * /mnt), and calls the game's own font "not a regular file". Each file is
 * read once and kept: an open font reads from it. */
static struct { char path[512]; void *data; long n; } g_font_files[32];
static int font_data(const char *path) {                 /* its slot, read on first use; -1 if not */
    int i = 0;
    while (i < 32 && g_font_files[i].data && strcmp(g_font_files[i].path, path)) i++;
    if (i == 32) return -1;
    if (!g_font_files[i].data) {
        void *data = NULL;
        long n = 0;
#if !defined(_WIN32)
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size <= 0x7FFFFFFFL) {
                void *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
                if (m != MAP_FAILED) {
                    data = m;
                    n = (long)st.st_size;
                }
            }
            close(fd);
        }
#endif
        if (!data) {
            FILE *f = fopen(path, "rb");
            if (!f) return -1;
            fseek(f, 0, SEEK_END);
            n = ftell(f);
            data = n > 0 ? malloc((size_t)n) : NULL;
            rewind(f);
            if (!data || fread(data, 1, (size_t)n, f) != (size_t)n) { fclose(f); free(data); return -1; }
            fclose(f);
        }
        snprintf(g_font_files[i].path, sizeof g_font_files[i].path, "%s", path);
        g_font_files[i].data = data, g_font_files[i].n = n;
    }
    return i;
}
static struct { signed char best_idx[2]; } g_ttc_best[32];
static TTF_Font *open_font_styled(const char *path, int size, int bold) {
    int slot = font_data(path);
    const char *ext = strrchr(path, '.');
    int is_ttc = ext && !strcasecmp(ext, ".ttc");
    if (is_ttc) {
        int bi = bold ? 1 : 0;
        long best_idx = 0;
        if (slot >= 0 && g_ttc_best[slot].best_idx[bi] > 0) {
            best_idx = g_ttc_best[slot].best_idx[bi] - 1;
        } else {
            int best_score = -1000;
            for (long idx = 0; idx < 36; idx++) {
                TTF_Font *probe = (slot >= 0)
                    ? TTF_OpenFontIndexRW(SDL_RWFromConstMem(g_font_files[slot].data, (int)g_font_files[slot].n), 1, size, idx)
                    : TTF_OpenFontIndex(path, size, idx);
                if (!probe) break;
                const char *fam = TTF_FontFaceFamilyName(probe);
                const char *sty = TTF_FontFaceStyleName(probe);
                int h = TTF_FontHeight(probe);
                TTF_CloseFont(probe);
                int score = 0;
                if (sty) {
                    if (bold && (strcasestr(sty, "Bold") || strcasestr(sty, "Semibold")) && !strcasestr(sty, "Italic")) score += 40;
                    else if (!bold && (!strcasecmp(sty, "Regular") || !strcasecmp(sty, "Medium") || !strcasecmp(sty, "Roman"))) score += 40;
                    else if (!bold && strcasestr(sty, "Black")) score -= 30;
                }
                if (fam) {
                    if (strstr(fam, "SC") || strstr(fam, "CN") || strcasestr(fam, "Simp") ||
                        strcasestr(fam, "Hans") || strstr(fam, "简") || strstr(fam, "簡")) {
                        score += 35;
                    } else if (strstr(fam, "TC") || strstr(fam, "HK") || strstr(fam, "MO") ||
                               strstr(fam, "TW") || strstr(fam, "JP") || strstr(fam, "KR") ||
                               strcasestr(fam, "Watch")) {
                        score -= 25;
                    } else {
                        score += 10;
                    }
                }
                if (h > 0 && h <= size * 115 / 100) score += 25;
                if (score > best_score) { best_score = score; best_idx = idx; }
            }
            if (slot >= 0) g_ttc_best[slot].best_idx[bi] = (signed char)(best_idx + 1);
        }
        return (slot >= 0)
            ? TTF_OpenFontIndexRW(SDL_RWFromConstMem(g_font_files[slot].data, (int)g_font_files[slot].n), 1, size, best_idx)
            : TTF_OpenFontIndex(path, size, best_idx);
    }
    if (slot < 0) return TTF_OpenFont(path, size);
    return TTF_OpenFontRW(SDL_RWFromConstMem(g_font_files[slot].data, (int)g_font_files[slot].n), 1, size);
}
static TTF_Font *open_font(const char *path, int size) {
    return open_font_styled(path, size, 0);
}
/* Whether Windows smooths this face at this size: its 'gasp' table says,
 * range by range (GASP_DOGRAY); with none, it does. Civilization III's
 * Lucida Sans says no from 9 to 22 px, and its menus are drawn crisp. */
static int gasp_gray(const char *path, int ppem) {
    int i = font_data(path);
    if (i < 0) return 1;
    const uint8_t *p = (const uint8_t *)g_font_files[i].data;
    long n = g_font_files[i].n;
#define BE16(o) ((uint32_t)p[o] << 8 | p[(o) + 1])
#define BE32(o) (BE16(o) << 16 | BE16((o) + 2))
    if (n < 12) return 1;
    for (uint32_t t = 0, nt = BE16(4); t < nt && 12 + 16 * (long)t + 16 <= n; t++) {
        uint32_t e = 12 + 16 * t;
        if (memcmp(p + e, "gasp", 4)) continue;
        uint32_t o = BE32(e + 8);
        if ((long)o + 4 > n) return 1;
        for (uint32_t r = 0, nr = BE16(o + 2); r < nr && (long)(o + 4 + 4 * r + 4) <= n; r++)
            if ((uint32_t)ppem <= BE16(o + 4 + 4 * r)) return (BE16(o + 6 + 4 * r) & 2) != 0;
        return 1;
    }
    return 1;
#undef BE16
#undef BE32
}

/* Parse core TrueType/OpenType metrics (head, OS/2, post) directly from raw
 * font bytes so macOS/Android (SDL_ttf) and iOS (CoreText) match Windows GDI
 * positive-lfHeight scaling, OS/2.xAvgCharWidth horizontal scaling, and pitch. */
typedef struct {
    int valid;
    int upem;
    int x_avg_char_width;
    int win_asc, win_desc;
    int is_fixed_pitch;
    uint8_t panose_prop;
} ttf_metrics_t;

static uint32_t ttf_be16(const uint8_t *p, long o) { return ((uint32_t)p[o] << 8) | p[o + 1]; }
static uint32_t ttf_be32(const uint8_t *p, long o) { return (ttf_be16(p, o) << 16) | ttf_be16(p, o + 2); }

static long ttf_sfnt_offset(const uint8_t *p, long n, int face_idx) {
    if (!p || n < 12) return -1;
    if (memcmp(p, "ttcf", 4) == 0) {
        if (n < 16) return -1;
        uint32_t nf = ttf_be32(p, 8);
        if (nf == 0) return -1;
        if (face_idx < 0 || (uint32_t)face_idx >= nf) face_idx = 0;
        if (12 + 4 * (long)face_idx + 4 > n) return -1;
        long off = (long)ttf_be32(p, 12 + 4 * (long)face_idx);
        return (off >= 0 && off + 12 <= n) ? off : -1;
    }
    return 0;
}

static int ttf_read_metrics_buf(const uint8_t *p, long n, int face_idx, ttf_metrics_t *out) {
    memset(out, 0, sizeof *out);
    long base = ttf_sfnt_offset(p, n, face_idx);
    if (base < 0) return 0;
    uint32_t nt = ttf_be16(p, base + 4);
    for (uint32_t t = 0; t < nt && base + 12 + 16 * (long)t + 16 <= n; t++) {
        long e = base + 12 + 16 * (long)t;
        uint32_t off = ttf_be32(p, e + 8);
        uint32_t len = ttf_be32(p, e + 12);
        if ((long)off + (long)len > n) continue;
        if (memcmp(p + e, "head", 4) == 0 && len >= 54u) {
            out->upem = (int)ttf_be16(p, (long)off + 18);
            out->valid = out->upem > 0;
        } else if (memcmp(p + e, "OS/2", 4) == 0 && len >= 78u) {
            out->x_avg_char_width = (int)(int16_t)ttf_be16(p, (long)off + 2);
            out->panose_prop = p[(long)off + 35];
            out->win_asc = (int)ttf_be16(p, (long)off + 74);
            out->win_desc = (int)ttf_be16(p, (long)off + 76);
        } else if (memcmp(p + e, "post", 4) == 0 && len >= 16u) {
            out->is_fixed_pitch = ttf_be32(p, (long)off + 12) != 0;
        }
    }
    return out->valid;
}

static int ttf_read_metrics(const char *path, int face_idx, ttf_metrics_t *out) {
    memset(out, 0, sizeof *out);
    if (!path || !*path) return 0;
    int i = font_data(path);
    if (i < 0) return 0;
    return ttf_read_metrics_buf((const uint8_t *)g_font_files[i].data, g_font_files[i].n, face_idx, out);
}

/* Fonts the guest added from its own files (AddFontResourceA, through a .fot
 * CreateScalableFontResourceA made, or AddFontMemResourceEx): face names
 * (including localized UTF-8 family names from the TrueType 'name' table, such
 * as localized GBK family name alongside ASCII family name) and file/tag. */
#define MAX_ADDED 64
static struct { char family[96], path[512]; } g_added[MAX_ADDED];
static int g_nadded;
static struct { char fot[260], ttf[512]; } g_fot[MAX_ADDED];
static int g_nfot;

static void added_push_family(const char *family_u8, const char *path) {
    if (!family_u8 || !*family_u8 || !path || !*path || g_nadded >= MAX_ADDED) return;
    for (int i = 0; i < g_nadded; i++)
        if (!strcasecmp(g_added[i].family, family_u8)) return;
    snprintf(g_added[g_nadded].family, sizeof g_added[0].family, "%s", family_u8);
    snprintf(g_added[g_nadded].path, sizeof g_added[0].path, "%s", path);
    g_nadded++;
}

/* Extract all Font Family names (nameID == 1, Windows UTF-16BE + Mac ASCII)
 * from a TrueType 'name' table and register them as UTF-8 aliases for path. */
static void ttf_register_family_names(const uint8_t *p, long n, const char *path) {
    long base = ttf_sfnt_offset(p, n, 0);
    if (base < 0) return;
    uint32_t nt = ttf_be16(p, base + 4);
    for (uint32_t t = 0; t < nt && base + 12 + 16 * (long)t + 16 <= n; t++) {
        long e = base + 12 + 16 * (long)t;
        if (memcmp(p + e, "name", 4) != 0) continue;
        long off = (long)ttf_be32(p, e + 8);
        long len = (long)ttf_be32(p, e + 12);
        if (off + 6 > n || off + len > n) return;
        uint32_t count = ttf_be16(p, off + 2);
        long str_off = off + (long)ttf_be16(p, off + 4);
        for (uint32_t r = 0; r < count && off + 6 + 12 * (long)r + 12 <= off + len; r++) {
            long rec = off + 6 + 12 * (long)r;
            uint32_t pid = ttf_be16(p, rec + 0);
            uint32_t eid = ttf_be16(p, rec + 2);
            uint32_t nid = ttf_be16(p, rec + 6);
            uint32_t slen = ttf_be16(p, rec + 8);
            uint32_t soff = ttf_be16(p, rec + 10);
            if (nid != 1u || slen == 0u || str_off + (long)soff + (long)slen > n) continue;
            char fam[96];
            size_t o = 0;
            if ((pid == 3u && (eid == 1u || eid == 10u)) || pid == 0u) {
                for (uint32_t k = 0; k + 1u < slen && o + 4 < sizeof fam; k += 2u) {
                    uint32_t cp = ttf_be16(p, str_off + (long)soff + (long)k);
                    if (cp == 0u) break;
                    if (cp < 0x80u) fam[o++] = (char)cp;
                    else if (cp < 0x800u) {
                        fam[o++] = (char)(0xC0u | (cp >> 6));
                        fam[o++] = (char)(0x80u | (cp & 0x3Fu));
                    } else {
                        fam[o++] = (char)(0xE0u | (cp >> 12));
                        fam[o++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                        fam[o++] = (char)(0x80u | (cp & 0x3Fu));
                    }
                }
                fam[o] = 0;
                added_push_family(fam, path);
            } else if (pid == 1u && eid == 0u) {
                int ascii = 1;
                for (uint32_t k = 0; k < slen && o + 1 < sizeof fam; k++) {
                    uint8_t c = p[str_off + (long)soff + (long)k];
                    if (c < 0x20u || c >= 0x7Fu) { ascii = 0; break; }
                    fam[o++] = (char)c;
                }
                fam[o] = 0;
                if (ascii && o > 0) added_push_family(fam, path);
            }
        }
        return;
    }
}

static const char *added_font_path(const char *face) {
    if (!face || !*face) return NULL;
    char u8[128] = {0};
    hle_guest_to_utf8(face, u8, sizeof u8);
    for (int i = 0; i < g_nadded; i++) {
        if (!strcasecmp(g_added[i].family, face) ||
            (u8[0] && !strcasecmp(g_added[i].family, u8)))
            return g_added[i].path;
    }
    return NULL;
}
static void g_CreateScalableFontResourceA(void) {        /* (hidden, fot, ttf, path) */
    const char *fot = ASTR(1), *ttf = ASTR(2), *dir = ASTR(3);
    char guest[600];
    if (win32hle_trace) fprintf(stderr, "[gdi] CreateScalableFontResourceA(%u, \"%s\", \"%s\", \"%s\")\n", A32(0), fot ? fot : "", ttf ? ttf : "", dir ? dir : "");
    if (!fot || !ttf) RET(0, 4);
    for (int i = 0; i < g_nfot; i++)                     /* made already: Windows says the file exists */
        if (!strcasecmp(g_fot[i].fot, fot)) { hle_set_last_error(80); RET(0, 4); }   /* ERROR_FILE_EXISTS */
    if (g_nfot >= MAX_ADDED) RET(0, 4);
    int in_dir = dir && *dir && !strchr(ttf, '\\');        /* a bare file name is in path */
    snprintf(guest, sizeof guest, "%s%s%s", in_dir ? dir : "", in_dir ? "\\" : "", ttf);
    if (!hle_host_path(guest, g_fot[g_nfot].ttf, sizeof g_fot[g_nfot].ttf) &&
        !hle_host_path(ttf, g_fot[g_nfot].ttf, sizeof g_fot[g_nfot].ttf)) {
        fprintf(stderr, "[gdi] CreateScalableFontResourceA(\"%s\", \"%s\", \"%s\"): no such file\n", fot, ttf, dir ? dir : "");
        RET(0, 4);
    }
    snprintf(g_fot[g_nfot++].fot, sizeof g_fot[0].fot, "%s", fot);
    RET(1, 4);
}
static void g_AddFontResourceA(void) {
    const char *name = ASTR(0), *path = NULL;
    char host[512];
    if (!name) RET(0, 1);
    for (int i = 0; i < g_nfot; i++) if (!strcasecmp(g_fot[i].fot, name)) path = g_fot[i].ttf;
    if (!path && hle_host_path(name, host, sizeof host)) path = host;
    for (int i = 0; path && i < g_nadded; i++) if (!strcmp(g_added[i].path, path)) RET(1, 1);   /* added already */
    if (!path || (!TTF_WasInit() && TTF_Init() != 0)) {
        fprintf(stderr, "[gdi] AddFontResourceA(\"%s\"): no such file\n", name);
        RET(0, 1);
    }
    TTF_Font *f = open_font(path, 12);
    const char *family = f ? TTF_FontFaceFamilyName(f) : NULL;
    if (family) {
        added_push_family(family, path);
        int fslot = font_data(path);
        if (fslot >= 0) ttf_register_family_names((const uint8_t *)g_font_files[fslot].data, g_font_files[fslot].n, path);
        fprintf(stderr, "[gdi] font \"%s\" from %s\n", family, path);
    }
    if (f) TTF_CloseFont(f);
    if (!family) fprintf(stderr, "[gdi] AddFontResourceA(\"%s\"): no font in %s (%s)\n", name, path, TTF_GetError());
    RET(family ? 1u : 0u, 1);
}
static void g_RemoveFontResourceA(void) { RET(1, 1); }

/* In-memory TrueType/OpenType fonts registered via AddFontMemResourceEx
 * (used by engines registering memory TTF/OTF fonts via AddFontMemResourceEx). */
static uint32_t g_mem_font_next_handle = 0x0DF90001u;
static void g_AddFontMemResourceEx(void) {               /* (pbFont, cbFont, pdv, pcFonts) */
    uint32_t pb_va = A32(0), cb = A32(1), pc_va = A32(3);
    if (!pb_va || cb < 12u || cb > 64u * 1024u * 1024u) {
        if (pc_va) MEM32(pc_va) = 0;
        RET(0, 4);
    }
    int slot = 0;
    while (slot < 32 && g_font_files[slot].data) slot++;
    if (slot >= 32) {
        if (pc_va) MEM32(pc_va) = 0;
        RET(0, 4);
    }
    void *copy = malloc((size_t)cb);
    if (!copy) {
        if (pc_va) MEM32(pc_va) = 0;
        RET(0, 4);
    }
    memcpy(copy, hle_ptr(pb_va), (size_t)cb);
    char tag[64];
    snprintf(tag, sizeof tag, "@mem:%d", slot);
    snprintf(g_font_files[slot].path, sizeof g_font_files[slot].path, "%s", tag);
    g_font_files[slot].data = copy;
    g_font_files[slot].n = (long)cb;

    char family[64] = {0};
#if defined(AP_IOS)
    CGDataProviderRef dp = CGDataProviderCreateWithData(NULL, copy, (size_t)cb, NULL);
    if (dp) {
        CGFontRef cgfont = CGFontCreateWithDataProvider(dp);
        if (cgfont) {
            CTFontRef ct = CTFontCreateWithGraphicsFont(cgfont, 16.0, NULL, NULL);
            if (ct) {
                CFStringRef cf_fam = CTFontCopyFamilyName(ct);
                if (cf_fam) {
                    CFStringGetCString(cf_fam, family, (CFIndex)sizeof family, kCFStringEncodingUTF8);
                    CFRelease(cf_fam);
                }
                CFRelease(ct);
            }
            CGFontRelease(cgfont);
        }
        CGDataProviderRelease(dp);
    }
#else
    if (TTF_WasInit() || TTF_Init() == 0) {
        TTF_Font *f = TTF_OpenFontRW(SDL_RWFromConstMem(copy, (int)cb), 1, 16);
        if (f) {
            const char *fam = TTF_FontFaceFamilyName(f);
            if (fam && *fam) snprintf(family, sizeof family, "%s", fam);
            TTF_CloseFont(f);
        }
    }
#endif
    if (!family[0]) snprintf(family, sizeof family, "MemFont_%d", slot);
    int prev_nadded = g_nadded;
    added_push_family(family, tag);
    ttf_register_family_names((const uint8_t *)copy, (long)cb, tag);
    fprintf(stderr, "[gdi] AddFontMemResourceEx: registered \"%s\" (%u bytes) as %s", family, cb, tag);
    if (g_nadded > prev_nadded + 1) {
        fprintf(stderr, " (aliases:");
        for (int i = prev_nadded + 1; i < g_nadded; i++) fprintf(stderr, " \"%s\"", g_added[i].family);
        fprintf(stderr, ")");
    }
    fprintf(stderr, "\n");
    if (pc_va) MEM32(pc_va) = 1u;
    RET(g_mem_font_next_handle++, 4);
}
static void g_RemoveFontMemResourceEx(void) { RET(1, 1); }

const char *hle_font_file(const char *face, int bold, int italic) {
    static char path[512];
    const char *added = added_font_path(face);
    if (added) return added;   /* ponytail: one file per face, its style whatever bold asks */
    static const char *const local_fonts[] = { "default.ttf", "font.ttf", "SimHeiEx.ttf" };
    for (size_t i = 0; i < sizeof local_fonts / sizeof *local_fonts; i++)
        if (access(local_fonts[i], R_OK) == 0) return local_fonts[i];
#if defined(AP_IOS)
    {
        static char ios_cjk_cache[2][512];
        static int ios_probed[2];
        int bi = bold ? 1 : 0;
        if (!ios_probed[bi]) {
            ios_probed[bi] = 1;
            CFStringRef names[3] = {
                bi ? CFSTR("PingFangSC-Semibold") : CFSTR("PingFangSC-Regular"),
                CFSTR("PingFangSC-Regular"),
                CFSTR("HiraginoSans-W3")
            };
            for (int k = 0; k < 3 && !ios_cjk_cache[bi][0]; k++) {
                CTFontRef ct = CTFontCreateWithName(names[k], 16.0, NULL);
                if (ct) {
                    CFURLRef url = (CFURLRef)CTFontCopyAttribute(ct, kCTFontURLAttribute);
                    if (url) {
                        char buf[512] = {0};
                        if (CFURLGetFileSystemRepresentation(url, true, (UInt8 *)buf, sizeof(buf) - 1) &&
                            buf[0] && access(buf, R_OK) == 0) {
                            snprintf(ios_cjk_cache[bi], sizeof ios_cjk_cache[bi], "%s", buf);
                        }
                        CFRelease(url);
                    }
                    CFRelease(ct);
                }
            }
        }
        if (ios_cjk_cache[bi][0]) return ios_cjk_cache[bi];
        static const char *const ios_cjk[] = {
            "/System/Library/Fonts/LanguageSupport/PingFang.ttc",
            "/System/Library/Fonts/CoreUI/PingFangUI.ttc",
            "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc",
            "/System/Library/Fonts/Core/AvenirNext.ttc",
            "/System/Library/Fonts/Core/Helvetica.ttc"
        };
        for (size_t i = 0; i < sizeof ios_cjk / sizeof *ios_cjk; i++)
            if (access(ios_cjk[i], R_OK) == 0) return ios_cjk[i];
    }
#elif defined(__APPLE__)
    {
        char u8[128] = {0};
        if (face && *face) hle_guest_to_utf8(face, u8, sizeof u8);
        int want_serif = (strstr(u8, "宋") != NULL || strcasestr(u8, "song") != NULL || strcasestr(u8, "mincho") != NULL);
        if (want_serif && access("/System/Library/Fonts/Supplemental/Songti.ttc", R_OK) == 0)
            return "/System/Library/Fonts/Supplemental/Songti.ttc";
        static const char *const mac_cjk[] = {
            "/System/Library/Fonts/STHeiti Medium.ttc",
            "/System/Library/Fonts/Supplemental/Songti.ttc",
            "/System/Library/Fonts/Hiragino Sans GB.ttc",
            "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
            "/System/Library/Fonts/STHeiti Light.ttc"
        };
        for (size_t i = 0; i < sizeof mac_cjk / sizeof *mac_cjk; i++)
            if (access(mac_cjk[i], R_OK) == 0) return mac_cjk[i];
    }
#elif defined(__ANDROID__)
    {
        char u8[128] = {0};
        if (face && *face) hle_guest_to_utf8(face, u8, sizeof u8);
        int want_serif = (strstr(u8, "宋") != NULL || strcasestr(u8, "song") != NULL || strcasestr(u8, "mincho") != NULL);
        static char and_cjk_cache[4][512];
        static int and_probed[4];
        int slot = (want_serif ? 2 : 0) | (bold ? 1 : 0);
        if (!and_probed[slot]) {
            and_probed[slot] = 1;
            typedef void *(*fn_mc)(void);
            typedef void  (*fn_mf)(void *);
            typedef void  (*fn_ml)(void *, const char *);
            typedef void  (*fn_ms)(void *, uint16_t, _Bool);
            typedef void *(*fn_mm)(const void *, const char *, const uint16_t *, uint32_t, uint32_t *);
            typedef const char *(*fn_fp)(const void *);
            typedef void  (*fn_fc)(void *);
            fn_mc mc = (fn_mc)dlsym(RTLD_DEFAULT, "AFontMatcher_create");
            fn_mf mf = (fn_mf)dlsym(RTLD_DEFAULT, "AFontMatcher_destroy");
            fn_ml ml = (fn_ml)dlsym(RTLD_DEFAULT, "AFontMatcher_setLocales");
            fn_ms ms = (fn_ms)dlsym(RTLD_DEFAULT, "AFontMatcher_setStyle");
            fn_mm mm = (fn_mm)dlsym(RTLD_DEFAULT, "AFontMatcher_match");
            fn_fp fp = (fn_fp)dlsym(RTLD_DEFAULT, "AFont_getFontFilePath");
            fn_fc fc = (fn_fc)dlsym(RTLD_DEFAULT, "AFont_close");
            if (mc && mf && ml && ms && mm && fp && fc) {
                void *m = mc();
                if (m) {
                    ml(m, "zh-Hans,zh-CN");
                    ms(m, bold ? 700 : 400, italic != 0);
                    uint16_t han = 0x6C49u; /* '汉' */
                    void *af = mm(m, want_serif ? "serif" : "sans-serif", &han, 1u, NULL);
                    if (af) {
                        const char *p = fp(af);
                        if (p && *p && access(p, R_OK) == 0)
                            snprintf(and_cjk_cache[slot], sizeof and_cjk_cache[slot], "%s", p);
                        fc(af);
                    }
                    mf(m);
                }
            }
        }
        if (and_cjk_cache[slot][0]) return and_cjk_cache[slot];
        if (want_serif && access("/system/fonts/NotoSerifCJK-Regular.ttc", R_OK) == 0)
            return "/system/fonts/NotoSerifCJK-Regular.ttc";
        static const char *const and_cjk[] = {
            "/system/fonts/NotoSansCJK-Regular.ttc",
            "/system/fonts/NotoSerifCJK-Regular.ttc",
            "/system/fonts/NotoSansSC-Regular.otf",
            "/system/fonts/MiSansVF.ttf",
            "/system/fonts/HarmonyOS_Sans_SC_Regular.ttf",
            "/system/fonts/SysSans-En-Regular.ttf",
            "/system/fonts/DroidSansFallback.ttf",
            "/system/fonts/Roboto-Regular.ttf"
        };
        for (size_t i = 0; i < sizeof and_cjk / sizeof *and_cjk; i++)
            if (access(and_cjk[i], R_OK) == 0) return and_cjk[i];
    }
#endif
    const char *family = "Liberation Sans", *style = bold && italic ? "Bold Italic" : bold ? "Bold" : italic ? "Italic" : "Regular";
    if (!strncasecmp(face, "Times", 5) || !strcasecmp(face, "MS Serif") || !strcasecmp(face, "Georgia")) family = "Liberation Serif";
    else if (!strncasecmp(face, "Courier", 7) || !strcasecmp(face, "Fixedsys") || !strcasecmp(face, "Terminal")) family = "Liberation Mono";
#if !defined(__APPLE__) && !defined(__ANDROID__)
    char cmd[256];
    snprintf(cmd, sizeof cmd, "fc-match -f '%%{file}' '%s:style=%s' 2>/dev/null", family, style);
    FILE *p = popen(cmd, "r");
    if (p) {
        size_t n = fread(path, 1, sizeof path - 1, p);
        pclose(p);
        path[n] = 0;
        if (n && access(path, R_OK) == 0) return path;
    }
#else
    (void)style;
#endif
    static const char *const dirs[] = { "/usr/share/fonts/truetype/liberation/", "/usr/share/fonts/truetype/liberation2/",
                                        "/usr/share/fonts/liberation/", "/usr/share/fonts/liberation-sans/",
                                        "/usr/share/fonts/TTF/", "/usr/share/fonts/truetype/dejavu/" };
    char file[64];
    snprintf(file, sizeof file, "%s-%s.ttf", strstr(family, "Serif") ? "LiberationSerif" : strstr(family, "Mono") ? "LiberationMono" : "LiberationSans",
             bold && italic ? "BoldItalic" : bold ? "Bold" : italic ? "Italic" : "Regular");
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        snprintf(path, sizeof path, "%s%s", dirs[i], file);
        if (access(path, R_OK) == 0) return path;
    }
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        snprintf(path, sizeof path, "%s%s", dirs[i], bold ? "DejaVuSans-Bold.ttf" : "DejaVuSans.ttf");
        if (access(path, R_OK) == 0) return path;
    }
    /* macOS: prefer CJK-capable system fonts first so GBK/Shift-JIS glyphs render */
    static const char *const mac_cjk[] = {
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        "/System/Library/Fonts/STHeiti Medium.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/System/Library/Fonts/Supplemental/Songti.ttc"
    };
    for (size_t i = 0; i < sizeof mac_cjk / sizeof *mac_cjk; i++)
        if (access(mac_cjk[i], R_OK) == 0) return mac_cjk[i];
    /* macOS has the faces Liberation stands in for */
    const char *mac = strstr(family, "Serif") ? "Times New Roman" : strstr(family, "Mono") ? "Courier New" : "Arial";
    snprintf(path, sizeof path, "/System/Library/Fonts/Supplemental/%s%s.ttf", mac,
             bold && italic ? " Bold Italic" : bold ? " Bold" : italic ? " Italic" : "");
    if (access(path, R_OK) == 0) return path;
    return NULL;
}
static font_t *FONT(uint32_t h) {
    if (h == SYSTEM_FONT || h < FONT_BASE || h - FONT_BASE >= MAX_FONTS || !g_font[h - FONT_BASE].used) {
        static font_t sys = { .used = 1, .height = -11, .weight = 400, .face = "MS Sans Serif" };   /* 8 pt at 96 dpi: 11 px em, 13 px cell */
        return &sys;
    }
    return &g_font[h - FONT_BASE];
}
#if defined(AP_IOS)
static int ios_ct_measure_utf8(font_t *f, const char *u8, int *out_w, int *out_h);

static CTFontRef ios_ensure_ct(font_t *f) {
    if (!f) return NULL;
    unsigned cur_gen = __atomic_load_n(&g_dialogue_scale_gen, __ATOMIC_ACQUIRE);
    if (f->ct_font && f->scale_gen != cur_gen) {
        CFRelease(f->ct_font);
        f->ct_font = NULL;
    }
    if (f->ct_font) return f->ct_font;

    int eff_h = dialogue_scaled_height(f);
    int bold = f->weight >= 600;
    /* Check if guest supplied its own local .ttf/.otf or in-memory font first */
    CTFontRef ct = NULL;
    const char *custom_path = added_font_path(f->face);
    static const char *const local_fonts[] = { "default.ttf", "font.ttf", "SimHeiEx.ttf" };
    for (size_t i = 0; !custom_path && i < sizeof local_fonts / sizeof *local_fonts; i++) {
        if (access(local_fonts[i], R_OK) == 0) custom_path = local_fonts[i];
    }

    ttf_metrics_t tm;
    memset(&tm, 0, sizeof tm);
    if (custom_path) ttf_read_metrics(custom_path, 0, &tm);
    int win_sum = tm.valid ? (tm.win_asc + tm.win_desc) : 0;
    int sane_win = tm.valid && win_sum >= tm.upem && win_sum <= tm.upem * 130 / 100;

    double pt_size = 12.0;
    if (eff_h < 0) pt_size = (double)(-eff_h);
    else if (eff_h > 0) pt_size = sane_win ? ((double)eff_h * (double)tm.upem / (double)win_sum)
                                           : ((double)eff_h * 0.90);
    if (pt_size < 6.0) pt_size = 6.0;
    int cell_h = eff_h > 0 ? eff_h : (int)ceil(pt_size * 1.16);
    if (cell_h < 8) cell_h = 8;

    if (custom_path) {
        CGDataProviderRef dp = NULL;
        if (strncmp(custom_path, "@mem:", 5) == 0) {
            int slot = font_data(custom_path);
            if (slot >= 0 && g_font_files[slot].data && g_font_files[slot].n > 0)
                dp = CGDataProviderCreateWithData(NULL, g_font_files[slot].data, (size_t)g_font_files[slot].n, NULL);
        } else {
            dp = CGDataProviderCreateWithFilename(custom_path);
        }
        if (dp) {
            CGFontRef cgfont = CGFontCreateWithDataProvider(dp);
            if (cgfont) {
                ct = CTFontCreateWithGraphicsFont(cgfont, (CGFloat)pt_size, NULL, NULL);
                CGFontRelease(cgfont);
            }
            CGDataProviderRelease(dp);
        }
    }
    if (!ct) {
        CFStringRef name = bold ? CFSTR("PingFangSC-Semibold") : CFSTR("PingFangSC-Medium");
        ct = CTFontCreateWithName(name, (CGFloat)pt_size, NULL);
        if (!ct) ct = CTFontCreateWithName(CFSTR("PingFangSC-Regular"), (CGFloat)pt_size, NULL);
    }
    if (!ct) return NULL;

    int raster = !strcasecmp(f->face, "Small Fonts") || !strcasecmp(f->face, "Terminal") || !strcasecmp(f->face, "Fixedsys");
    f->crisp = raster || f->quality == 3;
    f->synth_bold = (custom_path != NULL) && bold;
    f->ct_font = ct;
    f->scale_gen = cur_gen;
    f->ct_pt_size = pt_size;
    f->ct_cell_h = cell_h;
    f->em_px = (int)round(pt_size);
    f->upem = tm.upem;
    f->ct_ascent = (sane_win && tm.win_asc > 0)
        ? (int)round((double)cell_h * (double)tm.win_asc / (double)win_sum)
        : (int)round(cell_h * 0.78);
    if (f->ct_ascent < 1) f->ct_ascent = 1;
    f->ct_descent = cell_h - f->ct_ascent;
    if (f->ct_descent < 1) f->ct_descent = 1;

    int xw = 0, xh = 0, ww = 0, wh = 0;
    ios_ct_measure_utf8(f, "x", &xw, &xh);
    ios_ct_measure_utf8(f, "W", &ww, &wh);
    f->ct_ave_x = xw > 0 ? xw : (int)round(pt_size * 0.5);
    f->ttf_ave_w = (tm.valid && tm.x_avg_char_width > 0 && tm.x_avg_char_width <= tm.upem * 75 / 100)
        ? (int)round(pt_size * (double)tm.x_avg_char_width / (double)tm.upem)
        : f->ct_ave_x;
    if (f->ttf_ave_w < 1) f->ttf_ave_w = f->ct_ave_x;
    f->ct_max_w = ww > f->ct_ave_x ? ww : (int)round(pt_size);
    return f->ct_font;
}

static CFStringRef ios_cfstr_from_utf8(const char *u8) {
    if (!u8 || !*u8) return NULL;
    CFStringRef s = CFStringCreateWithCString(NULL, u8, kCFStringEncodingUTF8);
    if (!s) s = CFStringCreateWithCString(NULL, u8, kCFStringEncodingISOLatin1);
    return s;
}

static int ios_ct_measure_utf8(font_t *f, const char *u8, int *out_w, int *out_h) {
    if (!f || !ios_ensure_ct(f)) return -1;
    *out_h = f->ct_cell_h;
    if (!u8 || !*u8) { *out_w = 0; return 0; }
    CFStringRef cfs = ios_cfstr_from_utf8(u8);
    if (!cfs) { *out_w = 0; return -1; }
    const void *keys[] = { kCTFontAttributeName };
    const void *vals[] = { f->ct_font };
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFAttributedStringRef as = CFAttributedStringCreate(NULL, cfs, attrs);
    CTLineRef line = CTLineCreateWithAttributedString(as);
    double adv = CTLineGetTypographicBounds(line, NULL, NULL, NULL);
    int w = adv > 0.0 ? (int)ceil(adv - 1e-4) : 0;
    if (w < 0) w = 0;
    *out_w = w;
    CFRelease(line);
    CFRelease(as);
    CFRelease(attrs);
    CFRelease(cfs);
    return 0;
}

static uint8_t *ios_ct_render_utf8(font_t *f, const char *u8, int n_bytes, int *iw, int *ih) {
    if (!f || !ios_ensure_ct(f) || !u8 || !*u8) return NULL;
    CFStringRef cfs = ios_cfstr_from_utf8(u8);
    if (!cfs) return NULL;
    const void *keys[] = { kCTFontAttributeName };
    const void *vals[] = { f->ct_font };
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFAttributedStringRef as = CFAttributedStringCreate(NULL, cfs, attrs);
    CTLineRef line = CTLineCreateWithAttributedString(as);
    double adv = CTLineGetTypographicBounds(line, NULL, NULL, NULL);
    int w = (adv > 0.0 ? (int)ceil(adv - 1e-4) : 1) + (f->synth_bold ? n_bytes + 1 : 0);
    if (w < 1) w = 1;
    int h = f->ct_cell_h > 0 ? f->ct_cell_h : 16;
    *iw = w;
    *ih = h;

    uint8_t *ink = (uint8_t *)calloc((size_t)w * (size_t)h + 1u, 1u);
    if (ink) {
        CGContextRef cg = CGBitmapContextCreate(ink, (size_t)w, (size_t)h, 8, (size_t)w, NULL, kCGImageAlphaOnly);
        if (cg) {
            CGContextSetAllowsAntialiasing(cg, !f->crisp);
            CGContextSetShouldAntialias(cg, !f->crisp);
            CGContextSetShouldSmoothFonts(cg, false);
            if (f->italic) {
                CGContextSetTextMatrix(cg, CGAffineTransformMake(1.0, 0.0, 0.20, 1.0, 0.0, 0.0));
            }
            /* Align CJK baseline with Windows GDI cell ascent (~0.78 * cell_h from top) */
            double y_base = (double)h - (double)f->ct_ascent;
            CGContextSetTextPosition(cg, 0.0, y_base);
            CTLineDraw(line, cg);
            if (f->synth_bold) {
                CGContextSetTextPosition(cg, 1.0, y_base);
                CTLineDraw(line, cg);
            }
            CGContextRelease(cg);
        }
        if (f->crisp) {
            size_t total = (size_t)w * (size_t)h;
            for (size_t k = 0; k < total; k++) ink[k] = ink[k] >= 112u ? 255u : 0u;
        }
        if (f->underline) {
            int uy = h - (h >= 24 ? h / 12 : 1);
            int thick = h >= 48 ? (h / 24) : 1;
            for (int t = 0; t < thick && uy - t >= 0; t++) {
                memset(ink + (size_t)(uy - t) * (size_t)w, 255, (size_t)w);
            }
        }
    }
    CFRelease(line);
    CFRelease(as);
    CFRelease(attrs);
    CFRelease(cfs);
    return ink;
}
#endif

static TTF_Font *ttf_of(font_t *f) {
#if defined(AP_IOS)
    (void)f;
    return NULL;
#else
    unsigned cur_gen = __atomic_load_n(&g_dialogue_scale_gen, __ATOMIC_ACQUIRE);
    if (f->ttf && f->scale_gen != cur_gen) {
        TTF_CloseFont(f->ttf);
        f->ttf = NULL;
    }
    if (f->ttf) return f->ttf;
    if (!TTF_WasInit() && TTF_Init() != 0) return NULL;
    const char *file = hle_font_file(f->face, f->weight >= 600, f->italic);
    if (!file) { fprintf(stderr, "[gdi] no TrueType font for \"%s\": text is not drawn\n", f->face); return NULL; }
    ttf_metrics_t tm;
    ttf_read_metrics(file, 0, &tm);
    /* A negative height is the em in pixels; a positive one is the Windows cell
     * height (usWinAscent + usWinDescent). Use the font's real OS/2 winSum when
     * sane (1.00..1.30 em), else fall back to 0.87 em for oversized host CJK fonts. */
    int eff_h = dialogue_scaled_height(f);
    int em = 11;
    if (eff_h < 0) {
        em = -eff_h;
    } else if (eff_h > 0) {
        int win_sum = tm.valid ? (tm.win_asc + tm.win_desc) : 0;
        if (tm.valid && win_sum >= tm.upem && win_sum <= tm.upem * 130 / 100)
            em = (eff_h * tm.upem + win_sum / 2) / win_sum;
        else
            em = eff_h * 87 / 100;
    }
    if (em < 1) em = 1;
    f->ttf = open_font_styled(file, em, f->weight >= 600);
    f->scale_gen = cur_gen;
    /* Windows never smooths a raster font, and these three are only ever
     * raster: a program that reads its label pixels back (eJay 2's sample
     * blocks, in Small Fonts) expects exactly the text colour or not. */
    int raster = !strcasecmp(f->face, "Small Fonts") || !strcasecmp(f->face, "Terminal") || !strcasecmp(f->face, "Fixedsys");
    f->crisp = raster || f->quality == 3 || (f->quality != 4 && f->quality != 5 && !gasp_gray(file, em));   /* not ANTIALIASED, CLEARTYPE */
    if (!f->ttf) return NULL;
    /* Crisp text is hinted fully, as GDI hints it, advances included: what
     * FreeType does only for monochrome. */
    TTF_SetFontHinting(f->ttf, f->crisp ? TTF_HINTING_MONO : TTF_HINTING_NORMAL);
    TTF_SetFontKerning(f->ttf, 0);                       /* GDI's TextOut does not kern */
    int one_face = 0;                                    /* a game's own font, one file for every style */
    for (int i = 0; i < g_nadded; i++) one_face |= file == g_added[i].path;
    f->synth_bold = one_face && f->weight >= 600;        /* bold and italic as Windows makes them */
    TTF_SetFontStyle(f->ttf, (one_face && f->italic ? TTF_STYLE_ITALIC : 0) | (f->underline ? TTF_STYLE_UNDERLINE : 0));
    {
        int fslot = font_data(file);
        int bi = f->weight >= 600 ? 1 : 0;
        if (fslot >= 0 && g_ttc_best[fslot].best_idx[bi] > 1)
            ttf_read_metrics(file, g_ttc_best[fslot].best_idx[bi] - 1, &tm);
    }
    f->em_px = em;
    f->upem = tm.upem;
    if (tm.valid && tm.x_avg_char_width > 0 && tm.x_avg_char_width <= tm.upem * 75 / 100) {
        f->ttf_ave_w = (em * tm.x_avg_char_width + tm.upem / 2) / tm.upem;
    }
    if (f->ttf_ave_w <= 0) {
        int ave_x = 0, hh = 0;
        if (TTF_SizeText(f->ttf, "x", &ave_x, &hh) == 0 && ave_x > 0) f->ttf_ave_w = ave_x;
    }
    if (win32hle_trace) {
        int ave_x = 0, hh = 0;
        TTF_SizeText(f->ttf, "x", &ave_x, &hh);
        fprintf(stderr, "[gdi] ttf_of(\"%s\", h=%d, w=%d, wt=%d) -> file=\"%s\" em=%d ttf_ave_w=%d ave_x=%d\n",
                f->face, f->height, f->width, f->weight, file, em, f->ttf_ave_w, ave_x);
    }
    return f->ttf;
#endif
}

static void g_CreateFontA(void) {                        /* (h, w, esc, orient, weight, italic, underline, strike, charset, out, clip, quality, pitch, face) */
    for (int i = 0; i < MAX_FONTS; i++)
        if (!g_font[i].used) {
            font_t *f = &g_font[i];
            memset(f, 0, sizeof *f);
            f->used = 1, f->height = (int)A32(0), f->weight = (int)A32(4), f->italic = A32(5) != 0, f->quality = (int)A32(11);
            f->width = (int)A32(1);                       /* as LOGFONT's lfWidth (#160) */
            f->underline = A32(6) != 0;
            snprintf(f->face, sizeof f->face, "%s", ASTR(13) ? ASTR(13) : "Arial");
            if (win32hle_trace) fprintf(stderr, "[gdi] CreateFontA(\"%s\", height=%d, width=%d, weight=%d, italic=%d, charset=0x%X, quality=%d, pitch=0x%X)\n",
                                        f->face, f->height, f->width, f->weight, f->italic, A32(8), f->quality, A32(12));
            RET(FONT_BASE + (uint32_t)i, 14);
        }
    RET(SYSTEM_FONT, 14);
}
static void g_CreateFontIndirectA(void) {                /* LOGFONTA: height, width, esc, orient, weight, italic(byte)..., face at +28 */
    uint32_t lf = A32(0);
    unsigned outline_cell = g_next_outline_cell;
    g_next_outline_cell = 0;
    for (int i = 0; i < MAX_FONTS; i++)
        if (!g_font[i].used) {
            font_t *f = &g_font[i];
            memset(f, 0, sizeof *f);
            f->used = 1, f->height = (int)MEM32(lf), f->weight = (int)MEM32(lf + 16), f->italic = MEM8(lf + 20) != 0, f->quality = MEM8(lf + 26);
            f->width = (int)MEM32(lf + 4);
            f->outline_cell = (int)outline_cell;
            f->underline = MEM8(lf + 21) != 0;
            snprintf(f->face, sizeof f->face, "%s", (const char *)hle_ptr(lf + 28));
            if (win32hle_trace) fprintf(stderr, "[gdi] CreateFontIndirectA(\"%s\", height %d, width %d, weight %d, italic %d, underline %d, quality %d)\n",
                                        f->face, f->height, (int)MEM32(lf + 4), f->weight, f->italic, MEM8(lf + 21), f->quality);
            RET(FONT_BASE + (uint32_t)i, 1);
        }
    RET(SYSTEM_FONT, 1);
}

/* ---- GDI objects: brushes, pens, bitmaps ----
 * One handle space (0x0DB1....). A brush/pen carry a COLORREF; a bitmap carries
 * its own pixels so it can be selected into a memory DC and blitted. */
enum { GO_BRUSH = 1, GO_PEN, GO_BITMAP, GO_PALETTE, GO_REGION };
#define PS_NULL 5
#define HS_HOLLOW 5
typedef struct {
    int used, type;
    uint32_t color; int style, width;
    uint8_t *px; int w, h, pitch, bpp, owns;             /* bitmap */
    uint32_t *pal; int paln;                             /* palette: paln COLORREFs; a DIB's colour table, 0x00RRGGBB */
    int is555;                                           /* a 16bpp DIB in 5-5-5 (BI_RGB) */
} gobj_t;
#define MAX_GOBJ 8192
static gobj_t g_obj[MAX_GOBJ];
#define GOBJ_BASE 0x0DB10000u
static gobj_t *GOBJ(uint32_t h) { uint32_t i = h - GOBJ_BASE; return h >= GOBJ_BASE && i < MAX_GOBJ && g_obj[i].used ? &g_obj[i] : NULL; }
static uint32_t new_obj(int type) {
    for (int i = 0; i < MAX_GOBJ; i++) if (!g_obj[i].used) {
        memset(&g_obj[i], 0, sizeof g_obj[i]); g_obj[i].used = 1; g_obj[i].type = type;
        return GOBJ_BASE + (uint32_t)i;
    }
    return 0;
}
static uint32_t make_brush(uint32_t color, int hatch) { uint32_t h = new_obj(GO_BRUSH); gobj_t *o = GOBJ(h); if (o) o->color = color, o->style = hatch; return h; }
static uint32_t make_pen(int style, int width, uint32_t color) { uint32_t h = new_obj(GO_PEN); gobj_t *o = GOBJ(h); if (o) o->color = color, o->style = style, o->width = width; return h; }

static uint32_t g_stock[20];
static uint32_t stock(int i) {
    if (i == 13 || i == 17 || i == 12 || i == 10) return SYSTEM_FONT;       /* font stocks: one font */
    if (i < 0 || i >= 20) return 0;
    if (!g_stock[i]) switch (i) {
        case 0: g_stock[i] = make_brush(0xFFFFFF, 0); break;               /* WHITE_BRUSH */
        case 1: g_stock[i] = make_brush(0xC0C0C0, 0); break;               /* LTGRAY_BRUSH */
        case 2: g_stock[i] = make_brush(0x808080, 0); break;               /* GRAY_BRUSH */
        case 3: g_stock[i] = make_brush(0x404040, 0); break;               /* DKGRAY_BRUSH */
        case 4: g_stock[i] = make_brush(0x000000, 0); break;               /* BLACK_BRUSH */
        case 5: g_stock[i] = make_brush(0, HS_HOLLOW); break;              /* NULL_BRUSH (hollow) */
        case 6: g_stock[i] = make_pen(0, 1, 0xFFFFFF); break;              /* WHITE_PEN */
        case 7: g_stock[i] = make_pen(0, 1, 0x000000); break;              /* BLACK_PEN */
        case 8: g_stock[i] = make_pen(PS_NULL, 1, 0); break;               /* NULL_PEN */
        default: g_stock[i] = make_brush(0xC0C0C0, 0); break;              /* DC_BRUSH etc.: a plausible one */
    }
    return g_stock[i];
}
/* The COLORREF a DC fills/strokes with (default: white brush, black pen). */
static uint32_t brush_color(const dc_t *d, int *hollow) {
    gobj_t *o = GOBJ(d->brush); if (hollow) *hollow = o ? o->style == HS_HOLLOW : 0;
    return o ? o->color : 0xFFFFFF;
}
static uint32_t pen_color(const dc_t *d, int *null) {
    gobj_t *o = GOBJ(d->pen); if (null) *null = o ? o->style == PS_NULL : 0;
    return o ? o->color : 0x000000;
}

static void g_CreateSolidBrush(void)    { RET(make_brush(A32(0), 0), 1); }
/* GetSysColorBrush: a brush of GetSysColor's colour, one per index and kept,
 * as Windows keeps its system brushes (a caller must not delete them). */
static void g_GetSysColorBrush(void) {
    static uint32_t made[32];
    uint32_t i = A32(0) & 31;
    if (!made[i]) made[i] = make_brush(hle_call_guest(hle_resolve("GetSysColor"), 1, &i), 0);
    RET(made[i], 1);
}
static void g_CreateHatchBrush(void)    { RET(make_brush(A32(1), 0), 2); }     /* hatch drawn as solid */
static void g_CreatePen(void)           { RET(make_pen((int)A32(0), (int)A32(1), A32(2)), 3); }
static void g_CreateBrushIndirect(void) { uint32_t lb = A32(0); RET(make_brush(lb ? MEM32(lb + 4) : 0, lb && MEM32(lb) == 1 ? HS_HOLLOW : 0), 1); } /* LOGBRUSH: style, color */
static void g_CreatePenIndirect(void)   { uint32_t lp = A32(0); RET(make_pen(lp ? (int)MEM32(lp) : 0, lp ? (int)MEM32(lp + 4) : 1, lp ? MEM32(lp + 8) : 0), 1); }

/* ---- palettes ----
 * A palette is up to 256 COLORREFs. SimCity 2000 builds one from its master
 * palette bitmap and animates it; with a 32bpp device we don't drive real
 * hardware, but an 8bpp DIB blits through the DC's selected palette (see the
 * blit path), and AnimatePalette changing an entry recolours the next blit. */
static void g_CreatePalette(void) {                      /* LOGPALETTE: version, count, PALETTEENTRY[] */
    uint32_t lp = A32(0);
    int n = lp ? (int)MEM16(lp + 2) : 0;
    if (n > 256) n = 256;
    if (n < 0) n = 0;
    uint32_t h = new_obj(GO_PALETTE); gobj_t *o = GOBJ(h);
    if (o) {
        o->pal = (uint32_t *)calloc(256, 4); o->paln = n;
        for (int i = 0; i < n; i++) { uint32_t e = lp + 4 + 4u * (uint32_t)i; o->pal[i] = MEM8(e) | (MEM8(e + 1) << 8) | (MEM8(e + 2) << 16); }
    }
    RET(h, 1);
}
static void g_GetPaletteEntries(void) {                  /* (hpal, start, count, lpentries) */
    gobj_t *o = GOBJ(A32(0)); uint32_t start = A32(1), count = A32(2), lp = A32(3), got = 0;
    if (!o || !o->pal) RET(0, 4);
    for (uint32_t i = 0; i < count && start + i < 256; i++, got++) {
        uint32_t c = o->pal[start + i];
        if (lp) { MEM8(lp + 4 * i) = c & 0xFF; MEM8(lp + 4 * i + 1) = (c >> 8) & 0xFF; MEM8(lp + 4 * i + 2) = (c >> 16) & 0xFF; MEM8(lp + 4 * i + 3) = 0; }
    }
    RET(got, 4);
}
static void g_SetPaletteEntries(void) {                  /* (hpal, start, count, lpentries) */
    gobj_t *o = GOBJ(A32(0)); uint32_t start = A32(1), count = A32(2), lp = A32(3), set = 0;
    if (!o || !o->pal) RET(0, 4);
    for (uint32_t i = 0; i < count && start + i < 256; i++, set++)
        if (lp) o->pal[start + i] = MEM8(lp + 4 * i) | (MEM8(lp + 4 * i + 1) << 8) | (MEM8(lp + 4 * i + 2) << 16);
    if ((int)(start + count) > o->paln) o->paln = (start + count) > 256 ? 256 : (int)(start + count);
    RET(set, 4);
}
static void g_AnimatePalette(void) { g_SetPaletteEntries(); }    /* same store; the next blit recolours */
static void g_GetNearestPaletteIndex(void) {             /* (hpal, color) */
    gobj_t *o = GOBJ(A32(0)); uint32_t c = A32(1); int best = 0; long bd = -1;
    int r = c & 0xFF, g = (c >> 8) & 0xFF, b = (c >> 16) & 0xFF;
    if (o && o->pal) for (int i = 0; i < o->paln; i++) {
        uint32_t p = o->pal[i]; int dr = r - (int)(p & 0xFF), dg = g - (int)((p >> 8) & 0xFF), db = b - (int)((p >> 16) & 0xFF);
        long d = (long)dr * dr + dg * dg + db * db;
        if (bd < 0 || d < bd) bd = d, best = i;
    }
    RET((uint32_t)best, 2);
}
static void g_SelectPalette(void) { dc_t *d = DC(A32(0)); uint32_t old = d ? d->pal : 0; if (d) d->pal = A32(1); RET(old, 3); }
static void g_RealizePalette(void) { dc_t *d = DC(A32(0)); gobj_t *o = d ? GOBJ(d->pal) : NULL; RET(o ? (uint32_t)o->paln : 0u, 1); }
static void g_ResizePalette(void) { gobj_t *o = GOBJ(A32(0)); if (o) o->paln = (int)A32(1) > 256 ? 256 : (int)A32(1); RET(1, 2); }
static void g_GetSystemPaletteEntries(void) { RET(0, 4); }       /* truecolour device: no system palette */
static void g_SetSystemPaletteUse(void) { RET(1, 2); }           /* SYSPAL_STATIC */
static void g_GetSystemPaletteUse(void) { RET(1, 1); }
static void g_UpdateColors(void) { RET(1, 1); }

#define GLYPH_CACHE_N 4096
typedef struct {
    const font_t *f;
    TTF_Font *ttf;
    uint32_t bytes;
    uint8_t len;
    int ext_w, ext_h;
    int ink_w, ink_h;
    uint8_t *ink;
} glyph_cache_ent_t;
static glyph_cache_ent_t g_glyph_cache[GLYPH_CACHE_N];

static void glyph_cache_drop_font(const font_t *f) {
    for (int i = 0; i < GLYPH_CACHE_N; i++) {
        if (g_glyph_cache[i].f == f) {
            free(g_glyph_cache[i].ink);
            memset(&g_glyph_cache[i], 0, sizeof g_glyph_cache[i]);
        }
    }
}

static void ggo_cache_drop_font(const font_t *f);

static void dc_scrub_deleted_selection(dc_t *d, uint32_t h) {
    if (!d->used) return;
    if (d->brush == h) d->brush = 0;
    if (d->pen == h) d->pen = 0;
    if (d->pal == h) d->pal = 0;
    if (d->bmp == h) {
        d->bmp = 0;
        if (!d->win) {
            d->px = NULL;
            d->ctab = NULL;
            d->w = 0;
            d->h = 0;
            d->pitch = 0;
        }
    }
}

static void dc_scrub_deleted_obj(uint32_t h, int is_font) {
    if (!h) return;
    for (int i = 0; i < g_dc_limit; i++) {
        if (is_font) {
            if (g_dc[i].used && g_dc[i].font == h) g_dc[i].font = SYSTEM_FONT;
            if (g_saved[i].used && g_saved[i].font == h) g_saved[i].font = SYSTEM_FONT;
        } else {
            dc_scrub_deleted_selection(&g_dc[i], h);
            dc_scrub_deleted_selection(&g_saved[i], h);
        }
    }
}

/* ---- objects ---- */
int hle_gdi_dib_delete(uint32_t h);                      /* gdi32.c */
static void g_DeleteObject(void) {
    uint32_t h = A32(0);
    if (h >= FONT_BASE && h - FONT_BASE < MAX_FONTS && g_font[h - FONT_BASE].used) {
        font_t *f = &g_font[h - FONT_BASE];
        dc_scrub_deleted_obj(h, 1);
        glyph_cache_drop_font(f);
        ggo_cache_drop_font(f);
#if defined(AP_IOS)
        if (f->ct_font) { CFRelease(f->ct_font); f->ct_font = NULL; }
#endif
        if (f->ttf) TTF_CloseFont(f->ttf);
        f->used = 0, f->ttf = NULL;
        RET(1, 1);
    }
    gobj_t *o = GOBJ(h);
    if (o) {
        /* These object types share one reusable handle range. Scrub before reuse. */
        if (o->type != GO_REGION) dc_scrub_deleted_obj(h, 0);
        if (o->owns) free(o->px); else hle_gdi_dib_delete(h);
        free(o->pal);
        o->used = 0;
        RET(1, 1);
    }
    dc_scrub_deleted_obj(h, 0);
    RET(hle_gdi_dib_delete(h) || 1, 1);
}
static void g_GetStockObject(void) { RET(stock((int)A32(0)), 1); }
static void g_SelectObject(void) {                       /* (hdc, obj) -> the previous of its kind */
    dc_t *d = DC(A32(0));
    uint32_t o = A32(1), old;
    if (o >= FONT_BASE && o <= SYSTEM_FONT) {
        if (!d) RET(SYSTEM_FONT, 2);
        old = d->font, d->font = o; RET(old, 2);
    }
    gobj_t *g = GOBJ(o);
    if (d && g && g->type == GO_BRUSH) { old = d->brush ? d->brush : stock(0); d->brush = o; RET(old, 2); }
    if (d && g && g->type == GO_PEN)   { old = d->pen ? d->pen : stock(7);   d->pen = o;   RET(old, 2); }
    if (d && g && g->type == GO_BITMAP) {                /* select a bitmap into a memory DC */
        old = d->bmp ? d->bmp : stock(0);
        d->px = g->px, d->w = g->w, d->h = g->h, d->pitch = g->pitch, d->bpp = g->bpp;
        d->is555 = g->is555, d->ctab = g->pal, d->bmp = o, d->win = 0;
        RET(old, 2);
    }
    RET(stock(0), 2);
}

/* make a selectable bitmap object with its own pixels (CreateCompatibleBitmap
 * / CreateBitmap). gdi32.c's CreateDIBSection registers its DIB this way too. */
uint32_t hle_gdi_make_bitmap(int w, int h, int bpp, uint8_t *px, int owns) {
    uint32_t handle = new_obj(GO_BITMAP); gobj_t *o = GOBJ(handle);
    if (o) { o->w = w, o->h = h, o->bpp = bpp, o->pitch = w * (bpp / 8); o->px = px; o->owns = owns; }
    return handle;
}
/* A DIB section's bitmap object: rows DWORD-aligned, a bottom-up one with
 * its last row first and a negative pitch, so a DC reads it top-down. */
uint32_t hle_gdi_make_dib(int w, int h, int bpp, uint8_t *bits, int topdown, const uint32_t *ctab, int ncolors, int is555) {
    uint32_t handle = new_obj(GO_BITMAP); gobj_t *o = GOBJ(handle);
    if (!o) return 0;
    int pitch = (w * bpp + 31) / 32 * 4;
    o->w = w, o->h = h, o->bpp = bpp, o->is555 = bpp == 16 && is555;
    o->px = topdown ? bits : bits + (size_t)(h - 1) * pitch, o->pitch = topdown ? pitch : -pitch;
    if (bpp <= 8) {
        o->pal = (uint32_t *)calloc(256, 4), o->paln = 256;
        if (ctab) memcpy(o->pal, ctab, (size_t)(ncolors > 256 ? 256 : ncolors) * 4);
    }
    return handle;
}
/* GetObjectA(h, size, buf): what an object is, in the caller's buffer.
 * A bitmap is a BITMAP (24 bytes), or a DIBSECTION (84) when asked for that
 * much - bmBits is the pixels' address for a DIB section, NULL for a bitmap
 * this layer owns. Pens are a LOGPEN, brushes a LOGBRUSH, fonts a LOGFONTA,
 * palettes their entry count. A NULL buffer asks for the size. */
static void put32(uint8_t *b, int off, uint32_t v) { memcpy(b + off, &v, 4); }
static void put16(uint8_t *b, int off, uint32_t v) { uint16_t w = (uint16_t)v; memcpy(b + off, &w, 2); }
static void g_GetObjectA(void) {
    uint32_t h = A32(0), n = A32(1), out = A32(2);
    uint8_t tmp[84];
    uint32_t len = 0;
    memset(tmp, 0, sizeof tmp);
    gobj_t *o = GOBJ(h);
    if (o && o->type == GO_BITMAP) {
        int pitch = o->pitch < 0 ? -o->pitch : o->pitch;
        uint8_t *first = o->pitch < 0 ? o->px + (ptrdiff_t)(o->h - 1) * o->pitch : o->px;
        put32(tmp, 4, o->w), put32(tmp, 8, o->h), put32(tmp, 12, pitch), put16(tmp, 16, 1), put16(tmp, 18, o->bpp);
        if (!o->owns) put32(tmp, 20, hle_va(first));
        len = 24;
        if (!o->owns && n >= 84) {                       /* DIBSECTION: + BITMAPINFOHEADER, masks, section */
            put32(tmp, 24, 40), put32(tmp, 28, o->w), put32(tmp, 32, o->pitch < 0 ? o->h : -o->h), put16(tmp, 36, 1), put16(tmp, 38, o->bpp);
            put32(tmp, 40, o->bpp == 16 && !o->is555 ? 3 : 0), put32(tmp, 44, pitch * o->h);
            if (o->bpp == 16) put32(tmp, 64, o->is555 ? 0x7C00 : 0xF800), put32(tmp, 68, o->is555 ? 0x03E0 : 0x07E0), put32(tmp, 72, 0x001F);
            len = 84;
        }
    } else if (o && o->type == GO_PEN) {
        put32(tmp, 0, o->style), put32(tmp, 4, o->width), put32(tmp, 12, o->color), len = 16;
    } else if (o && o->type == GO_BRUSH) {
        put32(tmp, 0, o->style == HS_HOLLOW ? 1 : 0), put32(tmp, 4, o->color), len = 12;
    } else if (o && o->type == GO_PALETTE) {
        put16(tmp, 0, o->paln), len = 2;
    } else if (h >= FONT_BASE && h <= SYSTEM_FONT) {
        font_t *f = FONT(h);                             /* LOGFONTA */
        put32(tmp, 0, f ? -f->height : -13), put32(tmp, 16, f ? f->weight : 400), tmp[20] = (uint8_t)(f && f->italic);
        snprintf((char *)tmp + 28, 32, "%s", f ? f->face : "MS Sans Serif");
        len = 60;
    }
    if (!len) RET(0, 3);
    if (!out) RET(len, 3);
    if (n < len) len = n;
    memcpy(hle_ptr(out), tmp, len);
    RET(len, 3);
}
/* Regions are rectangles, which is what a game clipping its blits makes:
 * left, top in style and width, right, bottom in w and h. */
static uint32_t make_region(int l, int t, int r, int b) {
    uint32_t h = new_obj(GO_REGION); gobj_t *o = GOBJ(h);
    if (o) o->style = l, o->width = t, o->w = r, o->h = b;
    return h;
}
static void g_CreateRectRgn(void) { RET(make_region((int)A32(0), (int)A32(1), (int)A32(2), (int)A32(3)), 4); }
static void g_CreateRectRgnIndirect(void) {
    uint32_t rc = A32(0);
    RET(rc ? make_region((int)MEM32(rc), (int)MEM32(rc + 4), (int)MEM32(rc + 8), (int)MEM32(rc + 12)) : 0, 1);
}
static void g_SelectClipRgn(void) {                      /* (hdc, hrgn): NULL takes the clip away */
    dc_t *d = DC(A32(0)); gobj_t *g = GOBJ(A32(1));
    if (!d) RET(0, 2);                                   /* ERROR */
    d->clip = g && g->type == GO_REGION;
    if (d->clip) d->cl = g->style, d->ct = g->width, d->cr = g->w, d->cb = g->h;
    RET(d->clip && (d->cl >= d->cr || d->ct >= d->cb) ? 1u : 2u, 2);   /* NULLREGION, SIMPLEREGION */
}
/* SetDIBColorTable(hdc, start, n, RGBQUAD[]): the selected 8bpp DIB's colours. */
static void g_SetDIBColorTable(void) {
    dc_t *d = DC(A32(0));
    gobj_t *g = d ? GOBJ(d->bmp) : NULL;
    uint32_t start = A32(1), n = A32(2), q = A32(3);
    if (!g || !g->pal || start >= 256) RET(0, 4);
    if (start + n > 256) n = 256 - start;
    for (uint32_t i = 0; i < n; i++) g->pal[start + i] = MEM32(q + 4 * i) & 0xFFFFFFu;
    RET(n, 4);
}
static void g_CreateCompatibleBitmap(void) {             /* (hdc, w, h) -> 32bpp bitmap */
    int w = (int)A32(1), h = (int)A32(2); if (w < 1) w = 1; if (h < 1) h = 1;
    RET(hle_gdi_make_bitmap(w, h, 32, (uint8_t *)calloc((size_t)w * h, 4), 1), 3);
}
static void g_CreateBitmap(void) {                       /* (w, h, planes, bpp, bits) */
    int w = (int)A32(0), h = (int)A32(1), bpp = (int)A32(3); if (bpp < 8) bpp = 8;
    RET(hle_gdi_make_bitmap(w, h, bpp == 24 ? 32 : bpp, (uint8_t *)calloc((size_t)w * h, bpp / 8 ? bpp / 8 : 1), 1), 5);
}

/* ---- DCs ---- */
static void g_GetDC(void)     { RET(hle_gdi_window_dc(), 1); }   /* a window's: the window surface, if the host set one */
static void g_ReleaseDC(void) { hle_gdi_release_dc(A32(1)); RET(1, 2); }
static void g_SaveDC(void)    { dc_t *d = DC(A32(0)); if (d) g_saved[d - g_dc] = *d; RET(d ? 1u : 0u, 1); }
static void g_RestoreDC(void) { dc_t *d = DC(A32(0)); if (d && g_saved[d - g_dc].used) *d = g_saved[d - g_dc]; RET(d ? 1u : 0u, 2); }
#define SETTER(name, field, def, argc) \
    static void g_##name(void) { dc_t *d = DC(A32(0)); uint32_t old = d ? (uint32_t)d->field : def; if (d) d->field = A32(1); RET(old, argc); }
#define GETTER(name, field, def) \
    static void g_##name(void) { dc_t *d = DC(A32(0)); RET(d ? (uint32_t)d->field : def, 1); }
SETTER(SetTextColor, text, 0u, 2)
SETTER(SetBkColor, bk, 0xFFFFFFu, 2)
SETTER(SetBkMode, bkmode, OPAQUE, 2)
SETTER(SetTextAlign, align, 0u, 2)
GETTER(GetTextColor, text, 0u)
GETTER(GetBkColor, bk, 0xFFFFFFu)
GETTER(GetBkMode, bkmode, OPAQUE)
static void g_SetViewportOrgEx(void) {                   /* (hdc, x, y, &old) */
    dc_t *d = DC(A32(0));
    if (A32(3)) MEM32(A32(3)) = d ? (uint32_t)d->vox : 0, MEM32(A32(3) + 4) = d ? (uint32_t)d->voy : 0;
    if (d) d->vox = (int)A32(1), d->voy = (int)A32(2);
    RET(1, 4);
}
static void g_SetWindowOrgEx(void) {
    dc_t *d = DC(A32(0));
    if (A32(3)) MEM32(A32(3)) = d ? (uint32_t)d->wox : 0, MEM32(A32(3) + 4) = d ? (uint32_t)d->woy : 0;
    if (d) d->wox = (int)A32(1), d->woy = (int)A32(2);
    RET(1, 4);
}
static void g_DPtoLP(void) {                             /* (hdc, pts, n) */
    dc_t *d = DC(A32(0));
    for (uint32_t i = 0; d && i < A32(2); i++)
        MEM32(A32(1) + 8 * i) += (uint32_t)(d->wox - d->vox), MEM32(A32(1) + 8 * i + 4) += (uint32_t)(d->woy - d->voy);
    RET(1, 3);
}
static void g_SetGraphicsMode(void) { RET(1u, 2); }
static void g_ModifyWorldTransform(void) { RET(1, 3); }

/* ---- text ---- */
/* LOGFONT's lfWidth: a font asked for at an average character width of its
 * own is the TrueType face stretched or squeezed across, so that its average
 * width (Windows tmAveCharWidth from OS/2.xAvgCharWidth, else 'x') is that.
 * 1.0 when the width is 0, the face's own. */
static float hscale(font_t *f, TTF_Font *t) {
#if defined(AP_IOS)
    (void)t;
    if (!f || f->width <= 0 || !ios_ensure_ct(f)) return 1.0f;
    int ave = f->ttf_ave_w > 0 ? f->ttf_ave_w : f->ct_ave_x;
    if (ave <= 0) return 1.0f;
    return (float)f->width / (float)ave;
#else
    if (!f || f->width <= 0 || !t) return 1.0f;
    int ave = f->ttf_ave_w, h = 0;
    if (ave <= 0 && (TTF_SizeText(t, "x", &ave, &h) != 0 || ave <= 0)) return 1.0f;
    return (float)f->width / (float)ave;
#endif
}
static int scaled(int w, float sx) { return sx == 1.0f ? w : (int)((float)w * sx + 0.5f); }

static glyph_cache_ent_t *glyph_cache_lookup(font_t *f, TTF_Font *t, const char *s, int n) {
#if defined(AP_IOS)
    t = (TTF_Font *)ios_ensure_ct(f);
#endif
    if (!f || !t || n <= 0 || n > 4) return NULL;
    uint32_t key = 0;
    memcpy(&key, s, (size_t)n);
    uint32_t h = (uint32_t)((uintptr_t)t >> 4) * 2654435761u ^ (key * 2246822519u) ^ ((uint32_t)n << 24);
    glyph_cache_ent_t *e = &g_glyph_cache[h & (GLYPH_CACHE_N - 1)];
    if (e->f == f && e->ttf == t && e->len == (uint8_t)n && e->bytes == key)
        return e;
    free(e->ink);
    memset(e, 0, sizeof *e);
    char buf[8] = {0}, u8[32] = {0};
    memcpy(buf, s, (size_t)n);
    hle_guest_to_utf8(buf, u8, sizeof u8);
    int w = 6 * n, hh = 13;
#if defined(AP_IOS)
    ios_ct_measure_utf8(f, u8, &w, &hh);
#else
    if (TTF_SizeUTF8(t, u8, &w, &hh) != 0) TTF_SizeText(t, buf, &w, &hh);
#endif
    e->f = f;
    e->ttf = t;
    e->bytes = key;
    e->len = (uint8_t)n;
    e->ext_w = scaled(w, hscale(f, t)) + (f->synth_bold ? n : 0);
    e->ext_h = hh;
    return e;
}

static void g_GetTextExtentPoint32A(void) {              /* (hdc, text, n, &SIZE) */
    dc_t *d = DC(A32(0));
    font_t *f = FONT(d ? d->font : SYSTEM_FONT);
#if defined(AP_IOS)
    TTF_Font *t = (TTF_Font *)ios_ensure_ct(f);
#else
    TTF_Font *t = ttf_of(f);
#endif
    int n = (int)A32(2), w = 6 * n, h = 13;
    if (t && n > 0 && n <= 4) {
        glyph_cache_ent_t *ce = glyph_cache_lookup(f, t, (const char *)APTR(1), n);
        if (ce) { w = ce->ext_w; h = ce->ext_h; }
    } else if (t && n > 0) {
        char buf[1024], u8[2048];
        if (n >= (int)sizeof buf) n = sizeof buf - 1;
        memcpy(buf, APTR(1), (size_t)n), buf[n] = 0;
        hle_guest_to_utf8(buf, u8, sizeof u8);
#if defined(AP_IOS)
        ios_ct_measure_utf8(f, u8, &w, &h);
#else
        if (TTF_SizeUTF8(t, u8, &w, &h) != 0) TTF_SizeText(t, buf, &w, &h);
#endif
        w = scaled(w, hscale(f, t));
        if (f->synth_bold) w += n;                       /* a pixel more per character */
    } else if (t) {
#if defined(AP_IOS)
        w = 0, h = f->ct_cell_h;
#else
        w = 0, h = TTF_FontHeight(t);
#endif
    }
    if (A32(3)) MEM32(A32(3)) = (uint32_t)w, MEM32(A32(3) + 4) = (uint32_t)h;
    RET(1, 4);
}
#if !defined(AP_IOS)
/* Normalize Win32 positive-lfHeight baseline across host CJK fonts.
 * Fonts such as Android NotoSansCJK and macOS Songti carry oversized usWinAscent
 * (~1.16 em vs Windows SimHei/MS Gothic ~0.76-0.80 cell), which adds 5-7 px of
 * empty leading at the top of SDL_ttf's full-cell surface and pushes NeXAS
 * dialogue glyphs down onto MessageLine.png. */
static int gdi_target_ascent(const font_t *f, TTF_Font *t) {
    int asc = t ? TTF_FontAscent(t) : 10;
    if (f && f->height > 0) {
        int win_asc = (f->height * 76 + 50) / 100;
        if (win_asc < 1) win_asc = 1;
        if (asc > win_asc) asc = win_asc;
    }
    return asc;
}
#endif

static void g_GetTextMetricsA(void) {                    /* TEXTMETRICA */
    dc_t *d = DC(A32(0));
    font_t *f = FONT(d ? d->font : SYSTEM_FONT);
    uint32_t m = A32(1);
    if (!m) RET(0, 2);
    memset(hle_ptr(m), 0, 56);
#if defined(AP_IOS)
    TTF_Font *t = (TTF_Font *)ios_ensure_ct(f);
    int asc = t ? f->ct_ascent : 10, desc = t ? f->ct_descent : 3;
    int ave = t ? (f->ttf_ave_w > 0 ? f->ttf_ave_w : f->ct_ave_x) : 6, max = t ? f->ct_max_w : 12;
#else
    TTF_Font *t = ttf_of(f);
    int asc = gdi_target_ascent(f, t), desc = t ? -TTF_FontDescent(t) : 3, ave = 6, max = 12;
    if (f->height > 0 && asc + desc > f->height) {
        desc = f->height - asc;
        if (desc < 1) desc = 1;
    }
    if (t) {
        int w;
        TTF_SizeText(t, "x", &ave, &w);
        TTF_SizeText(t, "W", &max, &w);
        if (f->ttf_ave_w > 0) ave = f->ttf_ave_w;
    }
#endif
    if (f->width > 0) max = scaled(max, hscale(f, t)), ave = f->width;
    int em = f->em_px > 0 ? f->em_px : (f->height < 0 ? -f->height : f->height > 0 ? f->height * 87 / 100 : 11), bold = f->synth_bold;
    MEM32(m) = (uint32_t)(asc + desc), MEM32(m + 4) = (uint32_t)asc, MEM32(m + 8) = (uint32_t)desc;
    MEM32(m + 12) = (uint32_t)(asc + desc > em ? asc + desc - em : 0);   /* tmInternalLeading: the cell above the em */
    MEM32(m + 20) = (uint32_t)(ave + bold), MEM32(m + 24) = (uint32_t)(max + bold);
    MEM32(m + 28) = (uint32_t)(f->weight ? f->weight : 400), MEM32(m + 32) = (uint32_t)bold;   /* tmWeight, tmOverhang */
    MEM32(m + 36) = 96, MEM32(m + 40) = 96;              /* tmDigitizedAspectX, Y */
    MEM8(m + 44) = 0x20, MEM8(m + 45) = 0xFF, MEM8(m + 46) = 0x1F, MEM8(m + 47) = 0x20;   /* first, last, default, break */
    MEM8(m + 48) = (uint8_t)(f->italic != 0), MEM8(m + 49) = (uint8_t)(f->underline != 0);   /* tmItalic, tmUnderlined */
    MEM8(m + 51) = 0x27;                                 /* FF_SWISS | TRUETYPE | VECTOR | TMPF_FIXED_PITCH, which means variable pitch */
    RET(1, 2);
}

static void g_GetOutlineTextMetricsA(void) {             /* (hdc, cbData, lpotm) */
    dc_t *d = DC(A32(0));
    uint32_t cb = A32(1), out = A32(2);
    font_t *f = FONT(d ? d->font : SYSTEM_FONT);
    const uint32_t kSize = 212u;                         /* sizeof(OUTLINETEXTMETRICA) on Win32 x86 */
    const char *fam = f->face[0] ? f->face : "Arial";
    const char *style = (f->weight >= 600 && f->italic) ? "Bold Italic"
                      : (f->weight >= 600) ? "Bold"
                      : f->italic ? "Italic" : "Regular";
    uint32_t fam_len = (uint32_t)strlen(fam) + 1u;
    uint32_t style_len = (uint32_t)strlen(style) + 1u;
    uint32_t fam_off = kSize;
    uint32_t style_off = fam_off + fam_len;
    uint32_t total = style_off + style_len;
    if (!out || cb == 0) RET(total, 3);
    if (cb < 60u) RET(0, 3);
    uint8_t buf[212];
    memset(buf, 0, sizeof buf);
    *(uint32_t *)(buf + 0) = (cb >= total) ? total : (cb < kSize ? cb : kSize);
#if defined(AP_IOS)
    TTF_Font *t = (TTF_Font *)ios_ensure_ct(f);
    int asc = t ? f->ct_ascent : 10, desc = t ? f->ct_descent : 3;
    int ave = t ? (f->ttf_ave_w > 0 ? f->ttf_ave_w : f->ct_ave_x) : 6, maxw = t ? f->ct_max_w : 12;
#else
    TTF_Font *t = ttf_of(f);
    int asc = gdi_target_ascent(f, t), desc = t ? -TTF_FontDescent(t) : 3, ave = 6, maxw = 12;
    if (f->height > 0 && asc + desc > f->height) {
        desc = f->height - asc;
        if (desc < 1) desc = 1;
    }
    if (t) {
        int w;
        TTF_SizeText(t, "x", &ave, &w);
        TTF_SizeText(t, "W", &maxw, &w);
        if (f->ttf_ave_w > 0) ave = f->ttf_ave_w;
    }
#endif
    if (f->width > 0) maxw = scaled(maxw, hscale(f, t)), ave = f->width;
    int em = f->em_px > 0 ? f->em_px : (f->height < 0 ? -f->height : f->height > 0 ? f->height * 87 / 100 : 11), bold = f->synth_bold;
    uint8_t *tm = buf + 4;                               /* otmTextMetrics (56 bytes at +4) */
    *(uint32_t *)(tm + 0)  = (uint32_t)(asc + desc);
    *(uint32_t *)(tm + 4)  = (uint32_t)asc;
    *(uint32_t *)(tm + 8)  = (uint32_t)desc;
    *(uint32_t *)(tm + 12) = (uint32_t)(asc + desc > em ? asc + desc - em : 0);
    *(uint32_t *)(tm + 20) = (uint32_t)(ave + bold);
    *(uint32_t *)(tm + 24) = (uint32_t)(maxw + bold);
    *(uint32_t *)(tm + 28) = (uint32_t)(f->weight ? f->weight : 400);
    *(uint32_t *)(tm + 32) = (uint32_t)bold;
    *(uint32_t *)(tm + 36) = 96;
    *(uint32_t *)(tm + 40) = 96;
    tm[44] = 0x20; tm[45] = 0xFF; tm[46] = 0x1F; tm[47] = 0x20;
    tm[48] = (uint8_t)(f->italic != 0);
    tm[49] = (uint8_t)(f->underline != 0);
    tm[51] = 0x27;
    /* otmEMSquare (+92), otmAscent (+96), otmDescent (+100), otmLineGap (+104) */
    *(uint32_t *)(buf + 92)  = (uint32_t)(f->upem > 0 ? f->upem : (em > 0 ? em : 16));
    *(int32_t  *)(buf + 96)  = asc;
    *(int32_t  *)(buf + 100) = -desc;
    *(int32_t  *)(buf + 104) = 0;
    if (cb >= total) {
        /* Win32 OUTLINETEXTMETRICA string fields are byte offsets from struct start:
         * otmpFamilyName (+0xC4), otmpFaceName (+0xC8), otmpStyleName (+0xCC), otmpFullName (+0xD0). */
        *(uint32_t *)(buf + 0xC4) = fam_off;
        *(uint32_t *)(buf + 0xC8) = fam_off;
        *(uint32_t *)(buf + 0xCC) = style_off;
        *(uint32_t *)(buf + 0xD0) = fam_off;
    }
    uint32_t copy_hdr = cb < kSize ? cb : kSize;
    uint8_t *dst = (uint8_t *)hle_ptr(out);
    memcpy(dst, buf, copy_hdr);
    uint32_t written = copy_hdr;
    if (cb >= total) {
        memcpy(dst + fam_off, fam, fam_len);
        memcpy(dst + style_off, style, style_len);
        written = total;
    }
    if (win32hle_trace) fprintf(stderr, "[gdi] GetOutlineTextMetricsA(face=\"%s\", cb=%u) -> %u (otmpFamilyName=%u)\n",
                                f->face, cb, written, cb >= total ? fam_off : 0u);
    RET(written, 3);
}

static void g_EnumFontFamiliesExA(void) {               /* (hdc, lpLogfont, lpProc, lParam, dwFlags) */
    uint32_t lf_va = A32(1), proc = A32(2), lparam = A32(3);
    if (!proc) RET(0, 5);
    char want_face[32] = {0}, want_u8[128] = {0};
    uint8_t want_cs = 1;                                 /* DEFAULT_CHARSET */
    if (lf_va) {
        const uint8_t *lf = (const uint8_t *)hle_ptr(lf_va);
        want_cs = lf[23];
        memcpy(want_face, lf + 28, 31);
        want_face[31] = 0;
        if (want_face[0]) hle_guest_to_utf8(want_face, want_u8, sizeof want_u8);
    }
    if (win32hle_trace) fprintf(stderr, "[gdi] EnumFontFamiliesExA(face=\"%s\" u8=\"%s\", charset=0x%X)\n",
                                want_face, want_u8, want_cs);
    char names_guest[64][32];
    const char *paths[64];
    int n = 0;
    for (int i = 0; i < g_nadded && n < 56; i++) {
        char gname[64] = {0};
        hle_utf8_to_guest(g_added[i].family, gname, sizeof gname);
        if (!gname[0]) snprintf(gname, sizeof gname, "%s", g_added[i].family);
        int dup = 0;
        for (int j = 0; j < n; j++) if (!strcasecmp(names_guest[j], gname)) { dup = 1; break; }
        if (dup) continue;
        snprintf(names_guest[n], sizeof names_guest[0], "%s", gname);
        paths[n] = g_added[i].path;
        n++;
    }
    static const char *const defaults[] = { "SimHei", "SimSun", "MS Gothic", "Arial" };
    for (size_t i = 0; i < sizeof defaults / sizeof *defaults && n < 64; i++) {
        int dup = 0;
        for (int j = 0; j < n; j++) if (!strcasecmp(names_guest[j], defaults[i])) { dup = 1; break; }
        if (dup) continue;
        snprintf(names_guest[n], sizeof names_guest[0], "%s", defaults[i]);
        paths[n] = NULL;
        n++;
    }
    uint32_t res = 1;
    for (int i = 0; i < n; i++) {
        if (want_face[0]) {
            char cand_u8[128] = {0};
            hle_guest_to_utf8(names_guest[i], cand_u8, sizeof cand_u8);
            if (strcasecmp(want_face, names_guest[i]) != 0 &&
                !(want_u8[0] && cand_u8[0] && strcasecmp(want_u8, cand_u8) == 0))
                continue;
        }
        ttf_metrics_t tm;
        memset(&tm, 0, sizeof tm);
        if (paths[i]) ttf_read_metrics(paths[i], 0, &tm);
        int is_fixed = tm.valid ? (tm.is_fixed_pitch || tm.panose_prop == 9u) : 0;
        uint32_t mark = hle_scratch_mark();
        uint8_t elfex[188];
        uint8_t ntm[76];
        memset(elfex, 0, sizeof elfex);
        memset(ntm, 0, sizeof ntm);
        elfex[23] = want_cs == 1 ? 0x86u : want_cs;      /* lfCharSet */
        elfex[27] = (uint8_t)(is_fixed ? 1u : 2u);       /* lfPitchAndFamily: FIXED_PITCH (1) or VARIABLE_PITCH (2) */
        const char *emit_name = want_face[0] ? want_face : names_guest[i];
        snprintf((char *)(elfex + 28), 32, "%s", emit_name);
        snprintf((char *)(elfex + 60), 64, "%s", emit_name);
        *(uint32_t *)(ntm + 0) = 16;
        *(uint32_t *)(ntm + 4) = 13;
        *(uint32_t *)(ntm + 8) = 3;
        *(uint32_t *)(ntm + 20) = 8;
        *(uint32_t *)(ntm + 24) = 16;
        *(uint32_t *)(ntm + 28) = 400;
        ntm[51] = (uint8_t)(is_fixed ? 0x26u : 0x27u);   /* TMPF_FIXED_PITCH bit is 0 for fixed pitch, 1 for variable pitch */
        uint32_t a[4] = {
            hle_scratch_copy(elfex, sizeof elfex),
            hle_scratch_copy(ntm, sizeof ntm),
            4u, /* TRUETYPE_FONTTYPE */
            lparam
        };
        res = hle_call_guest(proc, 4, a);
        hle_scratch_release(mark);
        if (!res) break;
    }
    RET(res, 5);
}

static uint32_t pack(const dc_t *d, uint32_t cr) {       /* COLORREF 0x00BBGGRR -> the surface's pixel */
    uint32_t r = cr & 0xFF, g = (cr >> 8) & 0xFF, b = (cr >> 16) & 0xFF;
    if (d->bpp == 8) {
        if (d->ctab) {
            uint32_t target = (r << 16) | (g << 8) | b;
            if ((d->ctab[0] & 0xFFFFFFu) == target) return 0;
            if ((d->ctab[255] & 0xFFFFFFu) == target) return 255;
            int best = 0; long bd = -1;
            for (int i = 0; i < 256; i++) {
                uint32_t p = d->ctab[i];
                int dr = (int)r - (int)((p >> 16) & 0xFF), dg = (int)g - (int)((p >> 8) & 0xFF), db = (int)b - (int)(p & 0xFF);
                long dist = (long)dr * dr + (long)dg * dg + (long)db * db;
                if (bd < 0 || dist < bd) { bd = dist; best = i; if (!dist) break; }
            }
            return (uint32_t)best;
        }
        return (r * 77 + g * 151 + b * 28) >> 8;
    }
    if (d->bpp == 16) return d->is555 ? (r >> 3) << 10 | (g >> 3) << 5 | (b >> 3) : (r >> 3) << 11 | (g >> 2) << 5 | (b >> 3);
    return r << 16 | g << 8 | b;
}
static void put(dc_t *d, int x, int y, uint32_t v) {
    if (d->clip && (x < d->cl || x >= d->cr || y < d->ct || y >= d->cb)) return;
    uint8_t *p = d->px + (ptrdiff_t)y * d->pitch + (size_t)x * (size_t)(d->bpp / 8);
    if (d->bpp == 16) *(uint16_t *)p = (uint16_t)v;
    else if (d->bpp == 32) *(uint32_t *)p = v;
    else if (d->bpp == 24) { p[0] = (uint8_t)(v & 0xFF); p[1] = (uint8_t)((v >> 8) & 0xFF); p[2] = (uint8_t)((v >> 16) & 0xFF); }
    else if (d->bpp == 8) *p = (uint8_t)v;
}
static uint32_t get(dc_t *d, int x, int y) {
    const uint8_t *p = d->px + (ptrdiff_t)y * d->pitch + (size_t)x * (size_t)(d->bpp / 8);
    if (d->bpp == 16) return *(const uint16_t *)p;
    if (d->bpp == 8) return *p;
    if (d->bpp == 24) return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
    return *(const uint32_t *)p;
}
/* A pixel as 0x00RRGGBB, and back: what a blit between depths goes through. */
static uint32_t to_rgb(const dc_t *d, uint32_t v) {
    if (d->bpp == 8) return d->ctab ? d->ctab[v & 0xFF] : v * 0x010101u;
    if (d->bpp == 16) {
        uint32_t r = d->is555 ? v >> 10 & 31 : v >> 11, g = d->is555 ? (v >> 5 & 31) << 1 | (v >> 9 & 1) : v >> 5 & 63, b = v & 31;
        return (r << 3 | r >> 2) << 16 | (g << 2 | g >> 4) << 8 | (b << 3 | b >> 2);
    }
    return v & 0xFFFFFFu;
}
static uint32_t from_rgb(const dc_t *d, uint32_t c) {
    uint32_t r = c >> 16 & 0xFF, g = c >> 8 & 0xFF, b = c & 0xFF;
    if (d->bpp == 16) return d->is555 ? (r >> 3) << 10 | (g >> 3) << 5 | (b >> 3) : (r >> 3) << 11 | (g >> 2) << 5 | (b >> 3);
    if (d->bpp == 8) return (r * 77 + g * 151 + b * 28) >> 8;      /* ponytail: grey; nothing blits into an 8bpp DIB yet */
    return c;
}
static uint32_t mix(const dc_t *d, uint32_t under, uint32_t over, int a) {
    if (a >= 255) return over;
    if (d->bpp == 8) {
        return (uint32_t)(((int)(under & 0xFF) * (255 - a) + (int)(over & 0xFF) * a + 127) / 255);
    }
    if (d->bpp == 16) {
        int r = ((under >> 11) * (255 - a) + (over >> 11) * a) / 255;
        int g = (((under >> 5) & 63) * (255 - a) + ((over >> 5) & 63) * a) / 255;
        int b = ((under & 31) * (255 - a) + (over & 31) * a) / 255;
        return (uint32_t)(r << 11 | g << 5 | b);
    }
    uint32_t out = 0;
    for (int s = 0; s < 24; s += 8)
        out |= (uint32_t)((((under >> s) & 255) * (255 - a) + ((over >> s) & 255) * a) / 255) << s;
    return out;
}

/* The text's coverage, 0..255 a pixel, the width GetTextExtentPoint32
 * gives it. Crisp text is FreeType's monochrome rendering. Synthetic bold
 * (a face with no bold file) is Windows': every glyph drawn twice, a pixel
 * apart, and every advance a pixel wider. */
static void ink_from(uint8_t *ink, int iw, int ih, int x0, SDL_Surface *s) {
    SDL_LockSurface(s);
    for (int j = 0; j < s->h && j < ih; j++)
        for (int i = 0; i < s->w; i++) {
            int x = x0 + i, a;
            if (x < 0 || x >= iw) continue;
            if (s->format->BytesPerPixel == 1) a = ((const uint8_t *)s->pixels)[j * s->pitch + i] ? 255 : 0;
            else a = (int)(((const uint32_t *)((const uint8_t *)s->pixels + j * s->pitch))[i] >> 24);
            if (a > ink[j * iw + x]) ink[j * iw + x] = (uint8_t)a;
        }
    SDL_UnlockSurface(s);
}
static __attribute__((unused)) SDL_Surface *render(const font_t *f, TTF_Font *t, const char *s) {
    SDL_Color white = { 255, 255, 255, 255 };
    char u8[2048];
    hle_guest_to_utf8(s, u8, sizeof u8);
    return f->crisp ? TTF_RenderUTF8_Solid(t, u8, white) : TTF_RenderUTF8_Blended(t, u8, white);
}
/* The ink stretched or squeezed across to a width of nw, each new column
 * the average of the old ones it covers. */
static uint8_t *ink_scale(uint8_t *ink, int iw, int ih, int nw) {
    if (nw < 1) nw = 1;
    uint8_t *out = (uint8_t *)calloc((size_t)nw * (size_t)ih + 1, 1);
    for (int x = 0; x < nw; x++) {
        int a = x * iw / nw, b = (x + 1) * iw / nw;
        if (b <= a) b = a + 1;
        if (b > iw) b = iw;
        for (int y = 0; y < ih; y++) {
            int sum = 0;
            for (int k = a; k < b; k++) sum += ink[y * iw + k];
            out[y * nw + x] = (uint8_t)(b > a ? sum / (b - a) : 0);
        }
    }
    free(ink);
    return out;
}
static uint8_t *text_ink_utf8(font_t *f, TTF_Font *t, const char *u8, int n, int *iw, int *ih) {
#if defined(AP_IOS)
    (void)t;
    return ios_ct_render_utf8(f, u8, n, iw, ih);
#else
    (void)n;
    int w, h;
    if (TTF_SizeUTF8(t, u8, &w, &h) != 0) return NULL;
    *iw = w + (f->synth_bold ? 1 : 0), *ih = h;
    uint8_t *ink = (uint8_t *)calloc((size_t)(*iw > 0 ? *iw : 1) * (size_t)(*ih > 0 ? *ih : 1) + 1u, 1u);
    if (!ink) return NULL;
    SDL_Color white = { 255, 255, 255, 255 };
    SDL_Surface *s = f->crisp ? TTF_RenderUTF8_Solid(t, u8, white) : TTF_RenderUTF8_Blended(t, u8, white);
    if (s) {
        ink_from(ink, *iw, *ih, 0, s);
        if (f->synth_bold) ink_from(ink, *iw, *ih, 1, s);
        SDL_FreeSurface(s);
    }
    return ink;
#endif
}
static uint8_t *text_ink(font_t *f, TTF_Font *t, const char *buf, int n, int *iw, int *ih) {
    char u8[2048];
    hle_guest_to_utf8(buf, u8, sizeof u8);
    return text_ink_utf8(f, t, u8, n, iw, ih);
}

/* Map leftover CP932 2-byte punctuation & fullwidth ASCII in Chinese NeXAS/Majiro UI & scripts to Unicode
 * (Note: GB2312 Hanzi strictly occupy 0xB0A1..0xF7FE, so 0x81xx/0x824F..0x829A never collide with GB2312 Hanzi). */
static uint16_t sjis_punct_override(uint32_t uChar) {
    if (uChar >= 0x824Fu && uChar <= 0x8258u) return (uint16_t)(0xFF10u + (uChar - 0x824Fu)); /* ０..９ */
    if (uChar >= 0x8260u && uChar <= 0x8279u) return (uint16_t)(0xFF21u + (uChar - 0x8260u)); /* Ａ..Ｚ */
    if (uChar >= 0x8281u && uChar <= 0x829Au) return (uint16_t)(0xFF41u + (uChar - 0x8281u)); /* ａ..ｚ */
    if (uChar >= 0x829Fu && uChar <= 0x82F1u) return (uint16_t)(0x3041u + (uChar - 0x829Fu)); /* ぁ..ん (CP932 Hiragana) */
    if (uChar >= 0x8340u && uChar <= 0x8396u && uChar != 0x837Fu) {                           /* ァ..ヶ (CP932 Katakana) */
        uint32_t idx = (uChar < 0x837Fu) ? (uChar - 0x8340u) : (uChar - 0x8341u);
        return (uint16_t)(0x30A1u + idx);
    }
    switch (uChar) {
    case 0x8140u: return 0x3000u; /* 　 */
    case 0x8141u: return 0x3001u; /* 、 */
    case 0x8142u: return 0x3002u; /* 。 */
    case 0x8145u: return 0x30FBu; /* ・ */
    case 0x8146u: return 0xFF1Au; /* ： */
    case 0x8147u: return 0xFF1Bu; /* ； */
    case 0x8148u: return 0xFF1Fu; /* ？ */
    case 0x8149u: return 0xFF01u; /* ！ */
    case 0x815Bu: return 0x30FCu; /* ー */
    case 0x815Cu: return 0x2015u; /* ― */
    case 0x815Eu: return 0xFF0Fu; /* ／ */
    case 0x8160u: return 0xFF5Eu; /* ～ */
    case 0x8163u: return 0x2026u; /* … */
    case 0x8169u: return 0xFF08u; /* （ */
    case 0x816Au: return 0xFF09u; /* ） */
    case 0x8175u: return 0x300Cu; /* 「 */
    case 0x8176u: return 0x300Du; /* 」 */
    case 0x8177u: return 0x300Eu; /* 『 */
    case 0x8178u: return 0x300Fu; /* 』 */
    case 0x8179u: return 0x3010u; /* 【 */
    case 0x817Au: return 0x3011u; /* 】 */
    case 0x817Bu: return 0xFF0Bu; /* ＋ */
    case 0x817Cu: return 0xFF0Du; /* － */
    case 0x8183u: return 0xFF1Cu; /* ＜ */
    case 0x8184u: return 0xFF1Eu; /* ＞ */
    case 0x8193u: return 0xFF05u; /* ％ */
    case 0x8195u: return 0xFF06u; /* ＆ */
    case 0x8197u: return 0xFF20u; /* ＠ */
    case 0x8199u: return 0x2606u; /* ☆ */
    case 0x819Au: return 0x2605u; /* ★ */
    case 0x81A0u: return 0x25A1u; /* □ */
    case 0x81A1u: return 0x25A0u; /* ■ */
    case 0x81A6u: return 0x203Bu; /* ※ */
    case 0x81F4u: return 0x266Au; /* ♪ */
    default: return 0;
    }
}

#define GGO_CACHE_SLOTS 4096u
typedef struct {
    const font_t *font;
    int height;
    int width;
    int weight;
    int italic;
    int synth_bold;
    int outline_cell;
    char face[32];
    uint32_t uChar;
    uint32_t uFormat;
    uint32_t req;
    int bw, bh, origin_y, advance;
    uint8_t *bitmap;
} ggo_cache_ent_t;
static ggo_cache_ent_t g_ggo_cache[GGO_CACHE_SLOTS];

static void ggo_cache_drop_font(const font_t *f) {
    for (int i = 0; i < GGO_CACHE_SLOTS; i++) {
        if (g_ggo_cache[i].font == f) {
            free(g_ggo_cache[i].bitmap);
            memset(&g_ggo_cache[i], 0, sizeof g_ggo_cache[i]);
        }
    }
}

/* GetGlyphOutlineA(hdc, uChar, uFormat, lpgm, cbBuffer, lpvBuffer, lpmat2) */
static void g_GetGlyphOutlineA(void) {
    dc_t *d = DC(A32(0));
    uint32_t uChar = A32(1), uFormat = A32(2), lpgm = A32(3), cbBuffer = A32(4), lpvBuffer = A32(5);
    font_t *f = FONT(d ? d->font : SYSTEM_FONT);
    if (!f) RET(0xFFFFFFFFu, 7);

    uint32_t hkey = ((uint32_t)(uintptr_t)f >> 4) ^ (uChar * 2654435761u) ^ (uFormat * 40503u) ^ (uint32_t)f->height ^ ((uint32_t)f->width << 8) ^ (uint32_t)f->weight;
    ggo_cache_ent_t *ce = &g_ggo_cache[hkey & (GGO_CACHE_SLOTS - 1u)];
    if (ce->font == f && ce->height == f->height && ce->width == f->width && ce->weight == f->weight &&
        ce->italic == f->italic && ce->synth_bold == f->synth_bold &&
        ce->outline_cell == f->outline_cell && strcmp(ce->face, f->face) == 0 &&
        ce->uChar == uChar && ce->uFormat == uFormat && ce->bitmap) {
        if (lpgm && lpgm >= 0x10000u && lpgm < 0xFFFF0000u) {
            MEM32(lpgm + 0)  = (uint32_t)ce->bw;
            MEM32(lpgm + 4)  = (uint32_t)ce->bh;
            MEM32(lpgm + 8)  = 0;
            MEM32(lpgm + 12) = (uint32_t)ce->origin_y;
            MEM16(lpgm + 16) = (uint16_t)(int16_t)ce->advance;
            MEM16(lpgm + 18) = 0;
        }
        if (cbBuffer > 0 && lpvBuffer && lpvBuffer >= 0x10000u && lpvBuffer < 0xFFFF0000u && cbBuffer >= ce->req) {
            memcpy(hle_ptr(lpvBuffer), ce->bitmap, ce->req);
        }
        RET(ce->req, 7);
    }

#if defined(AP_IOS)
    if (!ios_ensure_ct(f)) RET(0xFFFFFFFFu, 7);
    char u8[16] = {0};
    uint16_t ov_wc = sjis_punct_override(uChar);
    if (ov_wc) {
        u8[0] = (char)(0xE0u | (ov_wc >> 12));
        u8[1] = (char)(0x80u | ((ov_wc >> 6) & 0x3Fu));
        u8[2] = (char)(0x80u | (ov_wc & 0x3Fu));
    } else if (uChar < 0x100u) {
        u8[0] = (char)uChar;
    } else {
        char mb[3] = { (char)((uChar >> 8) & 0xFFu), (char)(uChar & 0xFFu), 0 };
        hle_guest_to_utf8(mb, u8, sizeof u8);
    }
    int advance = 0, dummy_h = 0;
    ios_ct_measure_utf8(f, u8, &advance, &dummy_h);
    if (advance <= 0) advance = (uChar >= 0x100u) ? f->ct_cell_h : (f->ct_cell_h / 2);
    int is_space = (uChar == 0x20u || (u8[0] == (char)0xE3 && u8[1] == (char)0x80 && u8[2] == (char)0x80));
    int sw = 1, sh = 1;
    uint8_t *gink = is_space ? NULL : ios_ct_render_utf8(f, u8, (uChar >= 0x100u ? 2 : 1), &sw, &sh);
    int source_width = gink && sw > 0 ? sw : 1;
    int bw = source_width;
    /* Honor Win32 lfWidth horizontal condensation (e.g. NeXAS CreateFontA(30, 11) -> 22/30 aspect) */
    int abs_fh = f->height < 0 ? -f->height : f->height;
    if (f->width > 0 && abs_fh > 0 && f->width * 2 < abs_fh && source_width > 1) {
        int half_w = (uChar < 0x100u);
        int cell_w = half_w ? f->width : (f->width * 2);
        int scaled = (source_width * (f->width * 2) + abs_fh / 2) / abs_fh;
        if (cell_w > 3 && scaled > cell_w - 2) scaled = cell_w - 2;
        if (scaled < 1) scaled = 1;
        if (scaled < bw) bw = scaled;
        advance = (advance * (f->width * 2) + abs_fh / 2) / abs_fh;
        if (advance > cell_w) advance = cell_w;
        if (advance < 1) advance = 1;
    }
    if (f->outline_cell) {
        int half = uChar < 0x100u || (uChar >= 0xA6C1u && uChar <= 0xA6D8u) ||
            (uChar >= 0xA2DCu && uChar <= 0xA2E2u) || uChar == 0xA2C5u;
        int cell = half ? f->outline_cell / 2 : f->outline_cell;
        if (bw > cell - 2) bw = cell - 2;
        if (advance > cell) advance = cell;
    }
    int ink_top = 0, ink_bot = -1;
    if (gink && sw > 0 && sh > 0) {
        for (int y = 0; y < sh; y++) {
            const uint8_t *row = gink + (size_t)y * (size_t)sw;
            int has_ink = 0;
            for (int x = 0; x < sw; x++) { if (row[x]) { has_ink = 1; break; } }
            if (has_ink) {
                if (ink_bot < 0) ink_top = y;
                ink_bot = y;
            }
        }
    }
    int bh = (ink_bot >= ink_top) ? (ink_bot - ink_top + 1) : 1;
    int origin_y = (ink_bot >= ink_top) ? (f->ct_ascent - ink_top) : f->ct_ascent;
    int stride = (bw + 3) & ~3;
    uint32_t req = (uint32_t)(stride * bh);
    uint8_t *cached_bmp = (uint8_t *)calloc(req ? req : 1u, 1u);
    if (cached_bmp && gink && ink_bot >= ink_top) {
        int max_lvl = (uFormat == 4) ? 4 : (uFormat == 5) ? 16 : 64;
        for (int y = 0; y < bh; y++) {
            const uint8_t *src_row = gink + (size_t)(ink_top + y) * (size_t)sw;
            uint8_t *dst_row = cached_bmp + y * stride;
            for (int x = 0; x < sw && x < bw; x++) {
                uint32_t a255;
                if (bw == source_width || bw <= 1 || source_width <= 1) a255 = src_row[x];
                else {
                    unsigned u = (unsigned)x * (unsigned)(source_width - 1) * 256u / (unsigned)(bw - 1);
                    unsigned left = u >> 8, frac = u & 255u;
                    unsigned right = left + (left + 1u < (unsigned)source_width);
                    a255 = ((uint32_t)src_row[left] * (256u - frac) + (uint32_t)src_row[right] * frac + 128u) >> 8;
                }
                dst_row[x] = (uint8_t)((a255 * (uint32_t)max_lvl + 127u) / 255u);
            }
        }
    }
    free(gink);
    if (lpgm && lpgm >= 0x10000u && lpgm < 0xFFFF0000u) {
        MEM32(lpgm + 0)  = (uint32_t)bw;
        MEM32(lpgm + 4)  = (uint32_t)bh;
        MEM32(lpgm + 8)  = 0;
        MEM32(lpgm + 12) = (uint32_t)origin_y;
        MEM16(lpgm + 16) = (uint16_t)(int16_t)advance;
        MEM16(lpgm + 18) = 0;
    }
    if (cbBuffer > 0 && lpvBuffer && lpvBuffer >= 0x10000u && lpvBuffer < 0xFFFF0000u && cbBuffer >= req && cached_bmp) {
        memcpy(hle_ptr(lpvBuffer), cached_bmp, req);
    }
    if (cached_bmp) {
        free(ce->bitmap);
        ce->font = f; ce->height = f->height; ce->width = f->width; ce->weight = f->weight;
        ce->italic = f->italic; ce->synth_bold = f->synth_bold; ce->outline_cell = f->outline_cell;
        memcpy(ce->face, f->face, sizeof ce->face);
        ce->uChar = uChar; ce->uFormat = uFormat; ce->req = req;
        ce->bw = bw; ce->bh = bh; ce->origin_y = origin_y; ce->advance = advance;
        ce->bitmap = cached_bmp;
    }
    RET(req, 7);
#else
    TTF_Font *t = ttf_of(f);
    if (!t) RET(0xFFFFFFFFu, 7);

    /* Convert 1-byte ASCII or 2-byte big-endian GBK (lead<<8 | trail) to UTF-16 */
    uint16_t wc = sjis_punct_override(uChar);
    if (!wc) {
        wc = 0x20;
        if (uChar < 0x100u) {
            wc = (uint16_t)uChar;
        } else {
            char mb[3] = { (char)((uChar >> 8) & 0xFFu), (char)(uChar & 0xFFu), 0 };
            char u8[16];
            hle_guest_to_utf8(mb, u8, sizeof u8);
            const uint8_t *p = (const uint8_t *)u8;
            if (p[0] < 0x80) wc = p[0];
            else if ((p[0] & 0xE0) == 0xC0 && p[1]) wc = (uint16_t)(((p[0] & 0x1F) << 6) | (p[1] & 0x3F));
            else if ((p[0] & 0xF0) == 0xE0 && p[1] && p[2]) wc = (uint16_t)(((p[0] & 0x0F) << 12) | ((p[1] & 0x3F) << 6) | (p[2] & 0x3F));
        }
    }

    int minx = 0, maxx = 0, miny = 0, maxy = 0, advance = 0;
    if (TTF_GlyphMetrics(t, wc, &minx, &maxx, &miny, &maxy, &advance) != 0) {
        int h = TTF_FontHeight(t);
        advance = (uChar >= 0x100u) ? h : h / 2;
    }

    SDL_Color white = { 255, 255, 255, 255 };
    SDL_Surface *s = (wc == 0x20 || wc == 0x3000) ? NULL : TTF_RenderGlyph_Blended(t, wc, white);
    int source_width = s && s->w > 0 ? s->w : 1;
    int bw = source_width;
    /* Honor Win32 lfWidth horizontal condensation (e.g. NeXAS CreateFontA(30, 11) -> 22/30 aspect) */
    int abs_fh = f->height < 0 ? -f->height : f->height;
    if (f->width > 0 && abs_fh > 0 && f->width * 2 < abs_fh && source_width > 1) {
        int half_w = (uChar < 0x100u);
        int cell_w = half_w ? f->width : (f->width * 2);
        int scaled = (source_width * (f->width * 2) + abs_fh / 2) / abs_fh;
        if (cell_w > 3 && scaled > cell_w - 2) scaled = cell_w - 2;
        if (scaled < 1) scaled = 1;
        if (scaled < bw) bw = scaled;
        advance = (advance * (f->width * 2) + abs_fh / 2) / abs_fh;
        if (advance > cell_w) advance = cell_w;
        if (advance < 1) advance = 1;
    }
    if (f->outline_cell) {
        int half = uChar < 0x100u || (uChar >= 0xA6C1u && uChar <= 0xA6D8u) ||
            (uChar >= 0xA2DCu && uChar <= 0xA2E2u) || uChar == 0xA2C5u;
        int cell = half ? f->outline_cell / 2 : f->outline_cell;
        if (bw > cell - 2) bw = cell - 2;
        if (advance > cell) advance = cell;
    }
    int ttf_asc = TTF_FontAscent(t);
    int ink_top = 0, ink_bot = -1;
    if (s && s->w > 0 && s->h > 0) {
        SDL_LockSurface(s);
        for (int y = 0; y < s->h; y++) {
            const uint32_t *src_row = (const uint32_t *)((const uint8_t *)s->pixels + y * s->pitch);
            int has_ink = 0;
            for (int x = 0; x < s->w; x++) {
                if ((src_row[x] >> 24) != 0u) { has_ink = 1; break; }
            }
            if (has_ink) {
                if (ink_bot < 0) ink_top = y;
                ink_bot = y;
            }
        }
        SDL_UnlockSurface(s);
    }
    int bh = (ink_bot >= ink_top) ? (ink_bot - ink_top + 1) : 1;
    int stride = (bw + 3) & ~3;
    uint32_t req = (uint32_t)(stride * bh);
    int origin_y = (ink_bot >= ink_top) ? (ttf_asc - ink_top) : gdi_target_ascent(f, t);

    uint8_t *cached_bmp = (uint8_t *)calloc(req ? req : 1u, 1u);
    if (cached_bmp && s && ink_bot >= ink_top) {
        int max_lvl = (uFormat == 4) ? 4 : (uFormat == 5) ? 16 : 64; /* GGO_GRAY2/4/8_BITMAP */
        SDL_LockSurface(s);
        for (int y = 0; y < bh; y++) {
            const uint32_t *src_row = (const uint32_t *)((const uint8_t *)s->pixels + (ink_top + y) * s->pitch);
            uint8_t *dst_row = cached_bmp + y * stride;
            for (int x = 0; x < s->w && x < bw; x++) {
                uint32_t a255;
                if (bw == source_width || bw <= 1 || source_width <= 1) a255 = src_row[x] >> 24;
                else {
                    unsigned u = (unsigned)x * (unsigned)(source_width - 1) * 256u /
                        (unsigned)(bw - 1);
                    unsigned left = u >> 8, frac = u & 255u;
                    unsigned right = left + (left + 1u < (unsigned)source_width);
                    a255 = ((src_row[left] >> 24) * (256u - frac) +
                            (src_row[right] >> 24) * frac + 128u) >> 8;
                }
                dst_row[x] = (uint8_t)((a255 * (uint32_t)max_lvl + 127u) / 255u);
            }
        }
        SDL_UnlockSurface(s);
    }
    if (s) SDL_FreeSurface(s);

    if (lpgm && lpgm >= 0x10000u && lpgm < 0xFFFF0000u) {
        MEM32(lpgm + 0)  = (uint32_t)bw;                   /* gmBlackBoxX */
        MEM32(lpgm + 4)  = (uint32_t)bh;                   /* gmBlackBoxY */
        MEM32(lpgm + 8)  = 0;                              /* gmptGlyphOrigin.x */
        MEM32(lpgm + 12) = (uint32_t)origin_y;             /* gmptGlyphOrigin.y */
        MEM16(lpgm + 16) = (uint16_t)(int16_t)advance;     /* gmCellIncX */
        MEM16(lpgm + 18) = 0;                              /* gmCellIncY */
    }
    if (cbBuffer > 0 && lpvBuffer && lpvBuffer >= 0x10000u && lpvBuffer < 0xFFFF0000u && cbBuffer >= req && cached_bmp) {
        memcpy(hle_ptr(lpvBuffer), cached_bmp, req);
    }
    if (cached_bmp) {
        free(ce->bitmap);
        ce->font = f; ce->height = f->height; ce->width = f->width; ce->weight = f->weight;
        ce->italic = f->italic; ce->synth_bold = f->synth_bold; ce->outline_cell = f->outline_cell;
        memcpy(ce->face, f->face, sizeof ce->face);
        ce->uChar = uChar; ce->uFormat = uFormat; ce->req = req;
        ce->bw = bw; ce->bh = bh; ce->origin_y = origin_y; ce->advance = advance;
        ce->bitmap = cached_bmp;
    }
    RET(req, 7);
#endif
}

static inline uint32_t gdi_div255(uint32_t t) {
    uint32_t u = t + 128u;
    return (u + (u >> 8)) >> 8;
}

static void g_TextOutA(void) {                           /* (hdc, x, y, text, n) */
    dc_t *d = DC(A32(0));
    int n = (int)A32(4);
    if (!d || !d->px || n <= 0 || (d->bpp != 8 && d->bpp != 16 && d->bpp != 24 && d->bpp != 32)) RET(1, 5);
    font_t *f = FONT(d->font);
#if defined(AP_IOS)
    TTF_Font *t = (TTF_Font *)ios_ensure_ct(f);
#else
    TTF_Font *t = ttf_of(f);
#endif
    if (!t) RET(1, 5);
    int iw = 0, ih = 0, owns_ink = 0;
    const uint8_t *ink = NULL;
    if (n <= 4) {
        glyph_cache_ent_t *ce = glyph_cache_lookup(f, t, (const char *)APTR(3), n);
        if (ce) {
            if (!ce->ink) {
                char sbuf[8] = {0};
                memcpy(sbuf, APTR(3), (size_t)n);
                int rw = 0, rh = 0;
                uint8_t *rink = text_ink(f, t, sbuf, n, &rw, &rh);
                if (rink) {
                    float sx = hscale(f, t);
                    if (sx != 1.0f) {
                        int nw = scaled(rw, sx);
                        rink = ink_scale(rink, rw, rh, nw), rw = nw < 1 ? 1 : nw;
                    }
                    ce->ink = rink;
                    ce->ink_w = rw;
                    ce->ink_h = rh;
                }
            }
            ink = ce->ink;
            iw  = ce->ink_w;
            ih  = ce->ink_h;
        }
    } else {
        char buf[1024];
        if (n >= (int)sizeof buf) n = sizeof buf - 1;
        memcpy(buf, APTR(3), (size_t)n), buf[n] = 0;
        uint8_t *rink = text_ink(f, t, buf, n, &iw, &ih);
        if (rink) {
            float sx = hscale(f, t);
            if (sx != 1.0f) {
                int nw = scaled(iw, sx);
                rink = ink_scale(rink, iw, ih, nw), iw = nw < 1 ? 1 : nw;
            }
            ink = rink;
            owns_ink = 1;
        }
    }
    if (!ink) RET(1, 5);
    int x = (int)A32(1) - d->wox + d->vox, y = (int)A32(2) - d->woy + d->voy;
    if ((d->align & 6) == 6) x -= iw / 2;                /* TA_CENTER */
    else if (d->align & 2) x -= iw;                      /* TA_RIGHT */
#if defined(AP_IOS)
    if ((d->align & 24) == 24) y -= f->ct_ascent;        /* TA_BASELINE */
    else if (d->align & 8) y -= ih;                      /* TA_BOTTOM */
#else
    if ((d->align & 24) == 24) y -= TTF_FontAscent(t);   /* TA_BASELINE */
    else if (d->align & 8) y -= ih;                      /* TA_BOTTOM */
    else {
        int em = f->height < 0 ? -f->height : f->height;
        int asc = TTF_FontAscent(t);
        if (em > 0 && ih > d->h && asc > em * 90 / 100)
            y -= (asc - em * 88 / 100);
    }
#endif
    uint32_t fg = pack(d, d->text), bg = pack(d, d->bk);
    if (!d->clip && (d->bpp == 32 || d->bpp == 8)) {
        int i0 = x < 0 ? -x : 0;
        int i1 = (x + iw > d->w) ? (d->w - x) : iw;
        int j0 = y < 0 ? -y : 0;
        int j1 = (y + ih > d->h) ? (d->h - y) : ih;
        if (i0 < i1 && j0 < j1) {
            if (d->bpp == 32) {
                uint32_t fr = (fg >> 16) & 0xFFu, fg_g = (fg >> 8) & 0xFFu, fb = fg & 0xFFu;
                uint32_t br = (bg >> 16) & 0xFFu, bg_g = (bg >> 8) & 0xFFu, bb = bg & 0xFFu;
                for (int j = j0; j < j1; j++) {
                    uint32_t *drow = (uint32_t *)(d->px + (ptrdiff_t)(y + j) * d->pitch);
                    const uint8_t *irow = ink + j * iw;
                    if (d->bkmode == OPAQUE) {
                        for (int i = i0; i < i1; i++) {
                            uint32_t a = irow[i];
                            if (a == 0u) drow[x + i] = bg;
                            else if (a == 255u) drow[x + i] = fg;
                            else {
                                uint32_t inv = 255u - a;
                                drow[x + i] = (gdi_div255(br * inv + fr * a) << 16) |
                                              (gdi_div255(bg_g * inv + fg_g * a) << 8) |
                                               gdi_div255(bb * inv + fb * a);
                            }
                        }
                    } else {
                        for (int i = i0; i < i1; i++) {
                            uint32_t a = irow[i];
                            if (!a) continue;
                            if (a == 255u) drow[x + i] = fg;
                            else {
                                uint32_t u = drow[x + i], inv = 255u - a;
                                drow[x + i] = (gdi_div255(((u >> 16) & 0xFFu) * inv + fr * a) << 16) |
                                              (gdi_div255(((u >> 8)  & 0xFFu) * inv + fg_g * a) << 8) |
                                               gdi_div255(( u        & 0xFFu) * inv + fb * a);
                            }
                        }
                    }
                }
            } else { /* d->bpp == 8 */
                uint32_t f8 = fg & 0xFFu, b8 = bg & 0xFFu;
                for (int j = j0; j < j1; j++) {
                    uint8_t *drow = d->px + (ptrdiff_t)(y + j) * d->pitch;
                    const uint8_t *irow = ink + j * iw;
                    if (d->bkmode == OPAQUE) {
                        for (int i = i0; i < i1; i++) {
                            uint32_t a = irow[i];
                            drow[x + i] = (uint8_t)gdi_div255(b8 * (255u - a) + f8 * a);
                        }
                    } else {
                        for (int i = i0; i < i1; i++) {
                            uint32_t a = irow[i];
                            if (!a) continue;
                            drow[x + i] = (a == 255u) ? (uint8_t)f8
                                        : (uint8_t)gdi_div255((uint32_t)drow[x + i] * (255u - a) + f8 * a);
                        }
                    }
                }
            }
        }
    } else {
        for (int j = 0; j < ih; j++) {
            int py = y + j;
            if (py < 0 || py >= d->h) continue;
            for (int i = 0; i < iw; i++) {
                int px = x + i, a = ink[j * iw + i];
                if (px < 0 || px >= d->w) continue;
                if (d->bkmode == OPAQUE) put(d, px, py, mix(d, bg, fg, a));
                else if (a) put(d, px, py, mix(d, get(d, px, py), fg, a));
            }
        }
    }
    if (owns_ink) free((void *)ink);
    RET(1, 5);
}

static void g_TextOutW(void) {                           /* (hdc, x, y, wtext, n) */
    dc_t *d = DC(A32(0));
    int n = (int)A32(4);
    if (!d || !d->px || n <= 0 || !A32(3) || (d->bpp != 8 && d->bpp != 16 && d->bpp != 24 && d->bpp != 32)) RET(1, 5);
    font_t *f = FONT(d->font);
#if defined(AP_IOS)
    TTF_Font *t = (TTF_Font *)ios_ensure_ct(f);
#else
    TTF_Font *t = ttf_of(f);
#endif
    if (!t) RET(1, 5);
    const uint16_t *wstr = (const uint16_t *)APTR(3);
    char u8[2048];
    size_t o = 0;
    for (int i = 0; i < n && o + 4 < sizeof u8; i++) {
        uint32_t c = wstr[i];
        if (c < 0x80u) u8[o++] = (char)c;
        else if (c < 0x800u) { u8[o++] = (char)(0xC0u | (c >> 6)); u8[o++] = (char)(0x80u | (c & 0x3Fu)); }
        else { u8[o++] = (char)(0xE0u | (c >> 12)); u8[o++] = (char)(0x80u | ((c >> 6) & 0x3Fu)); u8[o++] = (char)(0x80u | (c & 0x3Fu)); }
    }
    u8[o] = 0;
    int iw = 0, ih = 0;
    uint8_t *ink = text_ink_utf8(f, t, u8, n, &iw, &ih);
    if (!ink) RET(1, 5);
    float sx = hscale(f, t);
    if (sx != 1.0f) {
        int nw = scaled(iw, sx);
        ink = ink_scale(ink, iw, ih, nw), iw = nw < 1 ? 1 : nw;
    }
    int x = (int)A32(1) - d->wox + d->vox, y = (int)A32(2) - d->woy + d->voy;
    if ((d->align & 6) == 6) x -= iw / 2;
    else if (d->align & 2) x -= iw;
#if defined(AP_IOS)
    if ((d->align & 24) == 24) y -= f->ct_ascent;
    else if (d->align & 8) y -= ih;
#else
    if ((d->align & 24) == 24) y -= TTF_FontAscent(t);
    else if (d->align & 8) y -= ih;
    else {
        int em = f->height < 0 ? -f->height : f->height;
        int asc = TTF_FontAscent(t);
        if (em > 0 && ih > d->h && asc > em * 90 / 100) y -= (asc - em * 88 / 100);
    }
#endif
    uint32_t fg = pack(d, d->text), bg = pack(d, d->bk);
    for (int j = 0; j < ih; j++) {
        int py = y + j;
        if (py < 0 || py >= d->h) continue;
        for (int i = 0; i < iw; i++) {
            int px = x + i, a = ink[j * iw + i];
            if (px < 0 || px >= d->w) continue;
            if (d->bkmode == OPAQUE) put(d, px, py, mix(d, bg, fg, a));
            else if (a) put(d, px, py, mix(d, get(d, px, py), fg, a));
        }
    }
    free(ink);
    RET(1, 5);
}

static void g_SetBrushOrgEx(void) {
    uint32_t prev = A32(3);
    if (prev) { MEM32(prev) = 0; MEM32(prev + 4) = 0; }
    RET(1, 4);
}
static void g_SetStretchBltMode(void) { RET(3, 2); }

/* ---- drawing ---- */
static void rectfill(dc_t *d, int l, int t, int r, int b, uint32_t cr) {
    if (!d || !d->px) return;
    int ox = d->wox - d->vox, oy = d->woy - d->voy;
    l -= ox; r -= ox; t -= oy; b -= oy;
    if (l > r) { int x = l; l = r; r = x; }
    if (t > b) { int y = t; t = b; b = y; }
    if (l < 0) l = 0;
    if (t < 0) t = 0;
    if (r > d->w) r = d->w;
    if (b > d->h) b = d->h;
    uint32_t v = pack(d, cr);
    for (int y = t; y < b; y++) for (int x = l; x < r; x++) put(d, x, y, v);
    if (d->win) g_win_seq++;
}
static void g_FillRect(void) {                           /* (hdc, &RECT, hbrush) */
    dc_t *d = DC(A32(0)); uint32_t rc = A32(1); gobj_t *b = GOBJ(A32(2));
    if (d && rc && b && b->style != HS_HOLLOW)
        rectfill(d, (int)MEM32(rc), (int)MEM32(rc + 4), (int)MEM32(rc + 8), (int)MEM32(rc + 12), b->color);
    RET(1, 3);
}
static void g_FrameRect(void) {                          /* (hdc, &RECT, hbrush): 1px border */
    dc_t *d = DC(A32(0)); uint32_t rc = A32(1); gobj_t *b = GOBJ(A32(2));
    if (d && rc && b) {
        int l = (int)MEM32(rc), t = (int)MEM32(rc + 4), r = (int)MEM32(rc + 8), bo = (int)MEM32(rc + 12);
        rectfill(d, l, t, r, t + 1, b->color); rectfill(d, l, bo - 1, r, bo, b->color);
        rectfill(d, l, t, l + 1, bo, b->color); rectfill(d, r - 1, t, r, bo, b->color);
    }
    RET(1, 3);
}
static void g_Rectangle(void) {                          /* (hdc, l, t, r, b): brush fill + pen frame */
    dc_t *d = DC(A32(0)); if (!d) RET(1, 5);
    int l = (int)A32(1), t = (int)A32(2), r = (int)A32(3), b = (int)A32(4), hollow = 0, pnull = 0;
    uint32_t bc = brush_color(d, &hollow), pc = pen_color(d, &pnull);
    if (!hollow) rectfill(d, l + 1, t + 1, r - 1, b - 1, bc);
    if (!pnull) { rectfill(d, l, t, r, t + 1, pc); rectfill(d, l, b - 1, r, b, pc); rectfill(d, l, t, l + 1, b, pc); rectfill(d, r - 1, t, r, b, pc); }
    RET(1, 5);
}
static void g_PatBlt(void) {                             /* (hdc,x,y,w,h,rop): BLACKNESS/WHITENESS/PATCOPY */
    dc_t *d = DC(A32(0)); int x = (int)A32(1), y = (int)A32(2), w = (int)A32(3), h = (int)A32(4); uint32_t rop = A32(5), hollow = 0;
    uint32_t cr = rop == 0x42u ? 0x000000u : rop == 0x00FF0062u ? 0xFFFFFFu : brush_color(d, (int *)&hollow);
    if (d) rectfill(d, x, y, x + w, y + h, cr);
    RET(1, 6);
}
static void g_SetPixel(void) { dc_t *d = DC(A32(0)); if (d && d->px) { int x = (int)A32(1) - d->wox + d->vox, y = (int)A32(2) - d->woy + d->voy; if (x >= 0 && y >= 0 && x < d->w && y < d->h) put(d, x, y, pack(d, A32(3))); } RET(A32(3), 4); }
static void g_GetPixel(void) { dc_t *d = DC(A32(0)); int x = (int)A32(1), y = (int)A32(2); RET(d && d->px && x >= 0 && y >= 0 && x < d->w && y < d->h ? get(d, x, y) : 0xFFFFFFFFu, 3); }
static void g_MoveToEx(void) { dc_t *d = DC(A32(0)); if (A32(3) && d) { MEM32(A32(3)) = (uint32_t)d->cpx; MEM32(A32(3) + 4) = (uint32_t)d->cpy; } if (d) { d->cpx = (int)A32(1); d->cpy = (int)A32(2); } RET(1, 4); }
static void g_LineTo(void) {                             /* Bresenham cp -> (x,y) in pen colour */
    dc_t *d = DC(A32(0)); int x1 = (int)A32(1), y1 = (int)A32(2);
    if (d && d->px) {
        int pn = 0; uint32_t v = pack(d, pen_color(d, &pn)); int x0 = d->cpx, y0 = d->cpy;
        if (!pn) {
            int dx = abs(x1 - x0), dy = -abs(y1 - y0), sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1, e = dx + dy;
            for (;;) {
                int px = x0 - d->wox + d->vox, py = y0 - d->woy + d->voy;
                if (px >= 0 && py >= 0 && px < d->w && py < d->h) put(d, px, py, v);
                if (x0 == x1 && y0 == y1) break;
                int e2 = 2 * e;
                if (e2 >= dy) { e += dy; x0 += sx; }
                if (e2 <= dx) { e += dx; y0 += sy; }
            }
        }
    }
    if (d) { d->cpx = x1; d->cpy = y1; } RET(1, 3);
}
/* ---- blits (DC -> DC); like-for-like bpp, which is what a game's own
 * back-buffer-to-window blit is ---- */
static void blt(dc_t *dst, int dx, int dy, int w, int h, dc_t *src, int sx, int sy, int sw, int sh) {
    if (!dst || !dst->px || !src || !src->px || w <= 0 || h <= 0) return;
    int same = src->bpp == dst->bpp && src->is555 == dst->is555 && src->bpp != 8;
    if (dst->win) g_win_seq++;
    if (same && sw == w && sh == h && (dst->bpp == 16 || dst->bpp == 24 || dst->bpp == 32)) {
        int x0 = 0, y0 = 0, x1 = w, y1 = h;
        int dminx = dst->clip ? (dst->cl > 0 ? dst->cl : 0) : 0;
        int dmaxx = dst->clip ? (dst->cr < dst->w ? dst->cr : dst->w) : dst->w;
        int dminy = dst->clip ? (dst->ct > 0 ? dst->ct : 0) : 0;
        int dmaxy = dst->clip ? (dst->cb < dst->h ? dst->cb : dst->h) : dst->h;
        if (dx + x0 < dminx) x0 = dminx - dx;
        if (sx + x0 < 0)     x0 = -sx;
        if (dx + x1 > dmaxx) x1 = dmaxx - dx;
        if (sx + x1 > src->w) x1 = src->w - sx;
        if (dy + y0 < dminy) y0 = dminy - dy;
        if (sy + y0 < 0)     y0 = -sy;
        if (dy + y1 > dmaxy) y1 = dmaxy - dy;
        if (sy + y1 > src->h) y1 = src->h - sy;
        if (x1 > x0 && y1 > y0) {
            size_t bpp_bytes = (size_t)(dst->bpp / 8);
            size_t row_bytes = (size_t)(x1 - x0) * bpp_bytes;
            int rev = (dst->px == src->px && dy > sy);
            for (int k = 0; k < y1 - y0; k++) {
                int j = rev ? (y1 - 1 - k) : (y0 + k);
                uint8_t *dp = dst->px + (ptrdiff_t)(dy + j) * dst->pitch + (size_t)(dx + x0) * bpp_bytes;
                const uint8_t *sp = src->px + (ptrdiff_t)(sy + j) * src->pitch + (size_t)(sx + x0) * bpp_bytes;
                if (dst->px == src->px) memmove(dp, sp, row_bytes);
                else memcpy(dp, sp, row_bytes);
            }
        }
        if (dst->win && hle_gdi_window_hook) hle_gdi_window_hook();
        return;
    }
    for (int j = 0; j < h; j++) {
        int py = dy + j; if (py < 0 || py >= dst->h) continue;
        int sj = sy + (sh == h ? j : j * sh / h); if (sj < 0 || sj >= src->h) continue;
        for (int i = 0; i < w; i++) {
            int px = dx + i; if (px < 0 || px >= dst->w) continue;
            int si = sx + (sw == w ? i : i * sw / w); if (si < 0 || si >= src->w) continue;
            uint32_t v = get(src, si, sj);
            put(dst, px, py, same ? v : from_rgb(dst, to_rgb(src, v)));
        }
    }
    if (dst->win && hle_gdi_window_hook) hle_gdi_window_hook();
}
static void g_BitBlt(void)     { dc_t *d = DC(A32(0)), *s = DC(A32(5)); blt(d,(int)A32(1),(int)A32(2),(int)A32(3),(int)A32(4),s,(int)A32(6),(int)A32(7),(int)A32(3),(int)A32(4)); RET(1, 9); }
static void g_StretchBlt(void) { dc_t *d = DC(A32(0)), *s = DC(A32(5)); blt(d,(int)A32(1),(int)A32(2),(int)A32(3),(int)A32(4),s,(int)A32(6),(int)A32(7),(int)A32(8),(int)A32(9)); RET(1, 11); }
static void g_CreateCompatibleDC(void) { RET(new_dc(), 1); }   /* a memory DC; a bitmap is selected into it */
static void g_DeleteDC(void) { hle_gdi_release_dc(A32(0)); RET(1, 1); }

const win32hle_shim win32hle_gdidc[] = {
    { "GetSysColorBrush", g_GetSysColorBrush },
    { "GetObjectA", g_GetObjectA },
    { "CreateSolidBrush", g_CreateSolidBrush }, { "CreateHatchBrush", g_CreateHatchBrush },
    { "CreateBrushIndirect", g_CreateBrushIndirect }, { "CreatePen", g_CreatePen }, { "CreatePenIndirect", g_CreatePenIndirect },
    { "CreateCompatibleBitmap", g_CreateCompatibleBitmap }, { "CreateBitmap", g_CreateBitmap },
    { "CreateCompatibleDC", g_CreateCompatibleDC }, { "DeleteDC", g_DeleteDC },
    { "CreatePalette", g_CreatePalette }, { "GetPaletteEntries", g_GetPaletteEntries },
    { "SetPaletteEntries", g_SetPaletteEntries }, { "AnimatePalette", g_AnimatePalette },
    { "GetNearestPaletteIndex", g_GetNearestPaletteIndex }, { "SelectPalette", g_SelectPalette },
    { "RealizePalette", g_RealizePalette }, { "ResizePalette", g_ResizePalette },
    { "GetSystemPaletteEntries", g_GetSystemPaletteEntries }, { "SetSystemPaletteUse", g_SetSystemPaletteUse },
    { "GetSystemPaletteUse", g_GetSystemPaletteUse }, { "UpdateColors", g_UpdateColors },
    { "FillRect", g_FillRect }, { "FrameRect", g_FrameRect }, { "Rectangle", g_Rectangle }, { "PatBlt", g_PatBlt },
    { "SetPixel", g_SetPixel }, { "SetPixelV", g_SetPixel }, { "GetPixel", g_GetPixel },
    { "MoveToEx", g_MoveToEx }, { "LineTo", g_LineTo }, { "BitBlt", g_BitBlt }, { "StretchBlt", g_StretchBlt },
    { "CreateFontA", g_CreateFontA }, { "CreateFontIndirectA", g_CreateFontIndirectA },
    { "DeleteObject", g_DeleteObject }, { "GetStockObject", g_GetStockObject }, { "SelectObject", g_SelectObject },
    { "SetDIBColorTable", g_SetDIBColorTable },
    { "CreateScalableFontResourceA", g_CreateScalableFontResourceA }, { "AddFontResourceA", g_AddFontResourceA },
    { "RemoveFontResourceA", g_RemoveFontResourceA },
    { "AddFontMemResourceEx", g_AddFontMemResourceEx }, { "RemoveFontMemResourceEx", g_RemoveFontMemResourceEx },
    { "EnumFontFamiliesExA", g_EnumFontFamiliesExA },
    { "SetBrushOrgEx", g_SetBrushOrgEx }, { "SetStretchBltMode", g_SetStretchBltMode },
    { "CreateRectRgn", g_CreateRectRgn }, { "CreateRectRgnIndirect", g_CreateRectRgnIndirect },
    { "SelectClipRgn", g_SelectClipRgn },
    { "GetDC", g_GetDC }, { "ReleaseDC", g_ReleaseDC }, { "SaveDC", g_SaveDC }, { "RestoreDC", g_RestoreDC },
    { "SetTextColor", g_SetTextColor }, { "SetBkColor", g_SetBkColor }, { "SetBkMode", g_SetBkMode },
    { "SetTextAlign", g_SetTextAlign }, { "GetTextColor", g_GetTextColor }, { "GetBkColor", g_GetBkColor },
    { "GetBkMode", g_GetBkMode }, { "SetViewportOrgEx", g_SetViewportOrgEx }, { "SetWindowOrgEx", g_SetWindowOrgEx },
    { "DPtoLP", g_DPtoLP }, { "SetGraphicsMode", g_SetGraphicsMode }, { "ModifyWorldTransform", g_ModifyWorldTransform },
    { "GetTextExtentPoint32A", g_GetTextExtentPoint32A }, { "GetTextExtentPointA", g_GetTextExtentPoint32A },
    { "GetTextMetricsA", g_GetTextMetricsA }, { "GetOutlineTextMetricsA", g_GetOutlineTextMetricsA },
    { "TextOutA", g_TextOutA }, { "TextOutW", g_TextOutW },
    { "GetGlyphOutlineA", g_GetGlyphOutlineA },
    { 0, 0 }
};
