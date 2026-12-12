"""Host-side behavior probes for the isolated v2.1.6 changes. No candidate code is executed."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HUB = Path(__file__).resolve().parents[2]


def section(source, start, end):
    pos = source.index(start)
    return source[pos:source.index(end, pos)]


class ReviewedFixes(unittest.TestCase):
    def test_gdi_saved_selections(self):
        # Extract the live definitions, allocator and deletion path. Stub only unrelated font/DIB dependencies.
        src = (HUB / "tools/pcrecomp/runtime/win32hle/gdidc.c").read_text(encoding="utf-8")
        unit = """
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
""" + section(src, "typedef struct {\n    int used;\n    uint8_t *px;", "#define DC_BASE") + section(
            src, "enum { GO_BRUSH =", "static uint32_t make_brush") + """
#define FONT_BASE 0xF010000u
#define SYSTEM_FONT (FONT_BASE+1)
#define MAX_FONTS 1
typedef struct { int used; void *ttf; } font_t;
static font_t g_font[MAX_FONTS];
#define glyph_cache_drop_font(f) ((void)(f))
#define ggo_cache_drop_font(f) ((void)(f))
#define TTF_CloseFont(p) ((void)(p))
int hle_gdi_dib_delete(uint32_t h) { (void)h; return 0; }
static uint32_t arg;
#define A32(x) arg
#define RET(v,n) do { (void)(v); return; } while (0)
#define DC_BASE 0x0DC10000u
#define OPAQUE 2
""" + section(src, "static dc_t *DC(", "/* The window surface:") + section(src, "static void dc_scrub_deleted", "static void g_GetStockObject") + """
int main(void) {
    uint8_t pixel = 0;
    uint32_t colour = 7;
    uint32_t brush = new_obj(GO_BRUSH), pen = new_obj(GO_PEN), pal = new_obj(GO_PALETTE);
    uint32_t bmp = new_obj(GO_BITMAP);
    assert(new_dc() == DC_BASE && new_dc() == DC_BASE+1);
    g_dc[0] = (dc_t){ .used=1, .brush=brush, .pen=pen, .pal=pal, .bmp=bmp,
                      .px=&pixel, .ctab=&colour, .w=1, .h=1, .pitch=1, .font=FONT_BASE };
    g_saved[0] = g_dc[0];
    g_dc[1] = (dc_t){ .used=1, .brush=new_obj(GO_BRUSH) };
    uint32_t other = g_dc[1].brush;
    arg=brush; g_DeleteObject();
    assert(!g_dc[0].brush && !g_saved[0].brush && g_dc[1].brush == other);
    assert(g_dc[0].pen == pen && g_saved[0].pal == pal && g_saved[0].px == &pixel);
    assert(new_obj(GO_PEN) == brush); /* slot recycled for a different kind */
    arg=pen; g_DeleteObject();
    assert(!g_dc[0].pen && !g_saved[0].pen && g_saved[0].pal == pal);
    arg=pal; g_DeleteObject();
    assert(!g_dc[0].pal && !g_saved[0].pal && g_dc[0].bmp == bmp);
    g_dc[0] = g_saved[0];
    assert(!g_dc[0].brush && !g_dc[0].pen && !g_dc[0].pal);
    arg=bmp; g_DeleteObject();
    assert(!g_dc[0].px && !g_saved[0].ctab && !g_saved[0].bmp && !g_dc[0].w);
    g_font[0].used=1; arg=FONT_BASE; g_DeleteObject();
    assert(g_dc[0].font == SYSTEM_FONT && g_saved[0].font == SYSTEM_FONT);
    hle_gdi_release_dc(DC_BASE);
    assert(new_dc() == DC_BASE && !g_saved[0].used);
    arg=other; g_DeleteObject();
    assert(!g_dc[1].brush);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "dc.c").write_text(unit, encoding="utf-8")
            subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                            "dc.c", "-o", "probe"], cwd=td, check=True)
            subprocess.run(["./probe"], cwd=td, check=True)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "NOT_RUN: no host JDK")
    def test_parent_specific_quickbar(self):
        # Compile the actual layout block with strict host doubles, not Android runtime evidence.
        src = (HUB / "scaffold/mobile/android/java/GameActivity.java.template").read_text(encoding="utf-8")
        body = section(src, "int baseMargin = LauncherTheme.dp(this, 10);", "syncSkipFromRuntime();")
        java = """
class LayoutCheck {
    static class Gravity { static int TOP=1, RIGHT=2, END=4; }
    static class Build { static class VERSION { static int SDK_INT=30; } }
    static class LauncherTheme { static int dp(LayoutCheck a,int n) { return n; } }
    static class Insets { int top=3, right=7; }
    static class WindowInsets {
        static class Type { static int displayCutout(){return 1;} static int systemBars(){return 2;} }
        Insets getInsets(int mask){ if (mask!=3) throw new Error(); return new Insets(); }
    }
    interface Listener { WindowInsets apply(View v, WindowInsets i); }
    static class View {
        ViewGroup.LayoutParams params;
        Listener listener;
        void setLayoutParams(ViewGroup.LayoutParams p){params=p;}
        ViewGroup.LayoutParams getLayoutParams(){return params;}
        void setOnApplyWindowInsetsListener(Listener l){listener=l;}
        void bringToFront(){}
    }
    static class ViewGroup extends View {
        static class LayoutParams { static int WRAP_CONTENT=-2; }
        static class MarginLayoutParams extends LayoutParams {
            int leftMargin,topMargin,rightMargin,bottomMargin;
            void setMargins(int l,int t,int r,int b){leftMargin=l;topMargin=t;rightMargin=r;bottomMargin=b;}
        }
        void addView(View v, LayoutParams p) {
            if (this instanceof RelativeLayout && !(p instanceof RelativeLayout.LayoutParams))
                throw new AssertionError("RelativeLayout parent given incompatible params");
            if (this instanceof FrameLayout && !(p instanceof FrameLayout.LayoutParams))
                throw new AssertionError("FrameLayout parent given incompatible params");
            v.setLayoutParams(p);
        }
    }
    static class RelativeLayout extends ViewGroup {
        static int ALIGN_PARENT_TOP=1, ALIGN_PARENT_RIGHT=2;
        static class LayoutParams extends ViewGroup.MarginLayoutParams {
            int rules;
            LayoutParams(int w,int h){}
            void addRule(int rule){rules |= rule;}
        }
    }
    static class FrameLayout extends ViewGroup {
        static class LayoutParams extends ViewGroup.MarginLayoutParams {
            int gravity;
            LayoutParams(int w,int h,int g){gravity=g;}
        }
    }
    void verify(ViewGroup mLayout) {
        View container=new View();
""" + body.replace("android.graphics.Insets", "Insets") + """
        ViewGroup.MarginLayoutParams lp=(ViewGroup.MarginLayoutParams)container.getLayoutParams();
        if (lp.topMargin!=10 || lp.rightMargin!=10) throw new AssertionError("initial margins");
        if (mLayout instanceof RelativeLayout) {
            if (((RelativeLayout.LayoutParams)lp).rules!=3) throw new AssertionError("anchor");
        } else if (((FrameLayout.LayoutParams)lp).gravity!=3) throw new AssertionError("gravity");
        for (int sdk : new int[]{30,30,28}) {
            Build.VERSION.SDK_INT=sdk;
            container.listener.apply(container,new WindowInsets());
            if (container.params!=lp || lp.topMargin!=(sdk>=30?13:10) || lp.rightMargin!=(sdk>=30?17:10))
                throw new AssertionError("wrong or accumulating insets");
        }
    }
    public static void main(String[] args) {
        LayoutCheck c=new LayoutCheck();
        c.verify(new RelativeLayout()); c.verify(new FrameLayout());
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "LayoutCheck.java").write_text(java, encoding="utf-8")
            subprocess.run(["javac", "-Werror", "LayoutCheck.java"], cwd=td, check=True)
            subprocess.run(["java", "-cp", td, "LayoutCheck"], cwd=td, check=True)


if __name__ == "__main__":
    unittest.main()
