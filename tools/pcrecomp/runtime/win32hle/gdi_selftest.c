/*
 * gdi_selftest.c - a GDI game's drawing path and a RIFF read, through the
 * shims as a guest calls them (hle_call_guest on their import VAs):
 *
 *   - a 16-bit 5-5-5 bottom-up DIB section, selected into a memory DC and
 *     BitBlt to a window DC, lands in the window surface the right way up
 *     and converted to 32-bit, and a clip region keeps a column out;
 *   - mmioDescend finds a RIFF form and a chunk in it, mmioRead reads it;
 *   - CreateFontA's width stretches its text as CreateFontIndirectA's lfWidth
 *     does (where a TrueType font is installed to measure).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"

static int fails;
static void ok(const char *what, int cond) { if (!cond) { printf("FAIL %s\n", what); fails++; } }
static uint32_t call(const char *name, int n, const uint32_t *a) { return hle_call_guest(hle_resolve(name), n, a); }
extern void hle_gdi_fit_next_outline_font(unsigned cell);
#define A(p) hle_va(p)                               /* what the guest is handed lives in guest memory */

const recomp_dispatch_entry_t recomp_dispatch_table[1];
const uint32_t recomp_dispatch_count = 0;

int main(void) {
    recomp_host_init();

    /* the screen: 4x2, 32-bit */
    static uint32_t screen[4 * 2];
    hle_gdi_window_surface((uint8_t *)screen, 4, 2, 16, 32);

    /* a 2x2 BI_RGB 16bpp DIB: bottom-up, so its first row in memory is the bottom one */
    uint8_t *bmi = (uint8_t *)hle_alloc(40);
    bmi[0] = 40, bmi[4] = 2, bmi[8] = 2, bmi[12] = 1, bmi[14] = 16;
    uint32_t *bits = (uint32_t *)hle_alloc(4);
    uint32_t a1[6] = { 0, A(bmi), 0, A(bits), 0, 0 };
    uint32_t dib = call("CreateDIBSection", 6, a1);
    ok("CreateDIBSection", dib && *bits);
    uint16_t *px = (uint16_t *)hle_ptr(*bits);         /* rows are 4 bytes: 2 pixels */
    px[0] = 0x7C00, px[1] = 0x03E0;                       /* bottom row: red, green */
    px[2] = 0x001F, px[3] = 0x7FFF;                       /* top row: blue, white */

    uint32_t z = 0;
    uint32_t mem = call("CreateCompatibleDC", 1, &z);
    uint32_t a2[2] = { mem, dib };
    call("SelectObject", 2, a2);
    uint32_t win = call("GetDC", 1, &z);
    uint32_t a3[9] = { win, 1, 0, 2, 2, mem, 0, 0, 0x00CC0020u };   /* SRCCOPY to (1,0) */
    call("BitBlt", 9, a3);
    ok("top row blue", screen[1] == 0x0000FF);
    ok("top row white", screen[2] == 0xFFFFFF);
    ok("bottom row red", screen[4 + 1] == 0xFF0000);
    ok("bottom row green", screen[4 + 2] == 0x00FF00);
    ok("left of the blit untouched", screen[0] == 0 && screen[4] == 0);

    /* clip to x < 2: the second column stays */
    memset(screen, 0, sizeof screen);
    uint32_t *rc = (uint32_t *)hle_alloc(16);
    rc[2] = rc[3] = 2;
    uint32_t rgn = call("CreateRectRgnIndirect", 1, (uint32_t[]){ A(rc) });
    call("SelectClipRgn", 2, (uint32_t[]){ win, rgn });
    call("BitBlt", 9, a3);
    ok("clipped: inside", screen[1] == 0x0000FF);
    ok("clipped: outside", screen[2] == 0);

    /* RIFF: "RIFF" n "WAVE" "fmt " 4 [1 2 3 4] "data" 2 [9 9] */
    static const uint8_t riff[] = { 'R','I','F','F', 26,0,0,0, 'W','A','V','E', 'f','m','t',' ', 4,0,0,0, 1,2,3,4,
                                    'd','a','t','a', 2,0,0,0, 9,9 };
    FILE *f = fopen("/tmp/hle_selftest.wav", "wb");
    fwrite(riff, 1, sizeof riff, f);
    fclose(f);
    hle_set_drive('Z', "/");
    uint32_t h = call("mmioOpenA", 3, (uint32_t[]){ hle_scratch_copy("Z:\\tmp\\hle_selftest.wav", 25), 0, 0 });
    ok("mmioOpenA", h != 0);
    uint32_t *form = (uint32_t *)hle_alloc(20), *ck = (uint32_t *)hle_alloc(20);
    form[2] = 0x45564157u;                               /* 'WAVE' */
    ok("descend RIFF WAVE", call("mmioDescend", 4, (uint32_t[]){ h, A(form), 0, 0x20 }) == 0);
    ck[0] = 0x61746164u;                                 /* 'data': past 'fmt ' */
    ok("find data", call("mmioDescend", 4, (uint32_t[]){ h, A(ck), A(form), 0x10 }) == 0 && ck[1] == 2);
    uint8_t *got = (uint8_t *)hle_alloc(4);
    ok("read data", call("mmioRead", 3, (uint32_t[]){ h, A(got), 4 }) == 2 && got[0] == 9 && got[1] == 9);
    call("mmioClose", 2, (uint32_t[]){ h, 0 });

    /* a font's width: CreateFontA's as LOGFONT's lfWidth */
    {
        uint32_t dc = call("CreateCompatibleDC", 1, (uint32_t[]){ 0 });
        const char *face = "Arial";
        uint32_t fa = hle_scratch_copy(face, (uint32_t)strlen(face) + 1);
        uint32_t *sz = (uint32_t *)hle_alloc(8);
        uint32_t text = hle_scratch_copy("MMMM", 5);
        int cx[3];
        for (int i = 0; i < 3; i++) {
            uint32_t f;
            if (i < 2) {
                uint32_t a[14] = { (uint32_t)-20, i ? 20u : 0u, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, fa };
                f = call("CreateFontA", 14, a);
            } else {                                     /* LOGFONTA: height, width, ..., face at +28 */
                uint8_t *lf = (uint8_t *)hle_alloc(60);
                memset(lf, 0, 60);
                ((int32_t *)lf)[0] = -20, ((int32_t *)lf)[1] = 20, ((int32_t *)lf)[4] = 400;
                memcpy(lf + 28, face, strlen(face) + 1);
                f = call("CreateFontIndirectA", 1, (uint32_t[]){ A(lf) });
            }
            call("SelectObject", 2, (uint32_t[]){ dc, f });
            sz[0] = sz[1] = 0;
            call("GetTextExtentPoint32A", 4, (uint32_t[]){ dc, text, 4, A(sz) });
            cx[i] = (int)sz[0];
        }
        if (cx[0] > 0) {
            ok("CreateFontA's width widens its text", cx[1] > cx[0]);
            ok("...as CreateFontIndirectA's lfWidth does", cx[1] == cx[2]);
        } else {
            printf("(no TrueType font to measure: CreateFontA's width not checked)\n");
        }
    }

    {
        uint32_t dc = call("CreateCompatibleDC", 1, (uint32_t[]){ 0 });
        uint8_t *lf = (uint8_t *)hle_alloc(60);
        uint32_t *gm = (uint32_t *)hle_alloc(20);
        uint8_t *pixels = (uint8_t *)hle_alloc(4096);
        memset(lf, 0, 60);
        ((int32_t *)lf)[0] = -36;
        ((int32_t *)lf)[4] = 400;
        memcpy(lf + 28, "Arial", 6);
        uint32_t fonts[3], widths[3], heights[3];
        for (int i = 0; i < 3; i++) {
            if (i == 1) hle_gdi_fit_next_outline_font(28);
            fonts[i] = call("CreateFontIndirectA", 1, (uint32_t[]){ A(lf) });
            call("SelectObject", 2, (uint32_t[]){ dc, fonts[i] });
            gm[0] = gm[1] = 0;
            uint32_t args[] = { dc, 'W', 6, A(gm), 0, 0, 0 };
            uint32_t size = call("GetGlyphOutlineA", 7, args);
            widths[i] = gm[0]; heights[i] = gm[1];
            if (i == 1 && size && size < 4096) {
                memset(pixels, 0xA5, 4096);
                args[4] = size; args[5] = A(pixels);
                ok("fitted glyph query and write agree", size == call("GetGlyphOutlineA", 7, args));
                int ink = 0;
                for (uint32_t k = 0; k < size; k++) ink |= pixels[k];
                ok("fitted glyph has ink and respects buffer size", ink && pixels[size] == 0xA5);
            }
        }
        if (widths[0] > 12) {
            ok("larger glyph fits a half-width cell without shrinking its height",
                widths[1] == 12 && heights[1] == heights[0]);
            ok("fit limit does not leak into unrelated fonts",
                widths[2] == widths[0] && heights[2] == heights[0]);
        } else printf("(no suitable TrueType glyph to check outline fit)\n");
        call("DeleteDC", 1, &dc);
        for (int i = 0; i < 3; i++) call("DeleteObject", 1, &fonts[i]);
    }

    /* DeleteObject on a still-selected DIB bitmap or font must scrub active & SaveDC DCs */
    {
        uint32_t dc = call("CreateCompatibleDC", 1, (uint32_t[]){ 0 });
        uint8_t *bmi2 = (uint8_t *)hle_alloc(40);
        memset(bmi2, 0, 40);
        ((uint32_t *)bmi2)[0] = 40;
        ((int32_t *)bmi2)[1] = 8;
        ((int32_t *)bmi2)[2] = -8;
        ((uint16_t *)bmi2)[6] = 1;
        ((uint16_t *)bmi2)[7] = 32;
        uint32_t *bits2 = (uint32_t *)hle_alloc(4);
        uint32_t hbmp = call("CreateDIBSection", 6, (uint32_t[]){ dc, A(bmi2), 0, A(bits2), 0, 0 });
        ok("CreateDIBSection for DeleteObject scrub", hbmp && *bits2);
        call("SelectObject", 2, (uint32_t[]){ dc, hbmp });
        uint8_t *lf2 = (uint8_t *)hle_alloc(60);
        memset(lf2, 0, 60);
        ((int32_t *)lf2)[0] = -18;
        ((int32_t *)lf2)[4] = 400;
        memcpy(lf2 + 28, "Arial", 6);
        uint32_t hfont = call("CreateFontIndirectA", 1, (uint32_t[]){ A(lf2) });
        call("SelectObject", 2, (uint32_t[]){ dc, hfont });
        uint32_t sv = call("SaveDC", 1, &dc);
        call("DeleteObject", 1, &hbmp);
        call("DeleteObject", 1, &hfont);
        /* Drawing into active and restored DC after DeleteObject must not UAF freed DIB/TTF */
        uint32_t txt = hle_guest_strdup("Test");
        ok("PatBlt safe after deleting selected DIB", call("PatBlt", 6, (uint32_t[]){ dc, 0, 0, 8, 8, 0x00000042u }) == 1u);
        ok("TextOutA safe after deleting selected font", call("TextOutA", 5, (uint32_t[]){ dc, 0, 0, txt, 4 }) == 1u);
        if (sv) {
            call("RestoreDC", 2, (uint32_t[]){ dc, sv });
            ok("PatBlt safe after RestoreDC of deleted DIB", call("PatBlt", 6, (uint32_t[]){ dc, 0, 0, 8, 8, 0x00000042u }) == 1u);
            ok("TextOutA safe after RestoreDC of deleted font", call("TextOutA", 5, (uint32_t[]){ dc, 0, 0, txt, 4 }) == 1u);
        }
        call("DeleteDC", 1, &dc);
    }

    printf("%s: %d failure(s)\n", fails ? "FAIL" : "ok", fails);
    return fails != 0;
}
