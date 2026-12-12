/*
 * kernel32_ext_selftest.c - drives the file-I/O, Global*, and .ini shims from a
 * synthetic lifted guest: write a file and read it back, round-trip a Global
 * block, and write then read an .ini key. Headless, no game.
 */
#define RECOMP_GENERATED_CODE
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include "win32hle.h"

#define ENTRY_VA 0x00401000u
#define GENERIC_WRITE 0x40000000u
#define GENERIC_READ  0x80000000u
#define CREATE_ALWAYS 2u
#define OPEN_EXISTING 3u

static int fails;
static void ok(const char *w, int c) { if (!c) { printf("FAIL %s\n", w); fails++; } }
#define GUEST_PROLOGUE(va) \
    uint32_t _cf = 0; uint32_t _flag_k = FK_NONE; uint32_t _flag_a = 0, _flag_b = 0; RECOMP_ENTER(va)

static uint32_t V_Create, V_Read, V_Write, V_Close, V_Seek, V_Dup, V_Proc,
                V_GAlloc, V_GLock, V_GFree, V_WriteIni, V_GetIni;

/* scratch guest memory (VAs, made in main) */
static const char g_ini_host[] = "/tmp/win32hle_k32ext.ini";
static uint32_t g_path, g_ini, g_sec, g_key, g_val, g_payload, g_readbuf, g_inibuf;
static uint32_t g_io, g_dup_out; /* out-params */

static int mem_eq, dup_ok;
static uint32_t g_global_ptr;
static int ini_ok;

static void guest(void) {
    GUEST_PROLOGUE(ENTRY_VA);

    /* h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0) */
    PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, CREATE_ALWAYS); PUSH32(esp, 0);
    PUSH32(esp, 0); PUSH32(esp, GENERIC_WRITE); PUSH32(esp, g_path);
    RECOMP_ICALL(V_Create);
    uint32_t h = eax;
    /* WriteFile(h, payload, 16, &io, 0) */
    PUSH32(esp, 0); PUSH32(esp, g_io); PUSH32(esp, 16);
    PUSH32(esp, g_payload); PUSH32(esp, h);
    RECOMP_ICALL(V_Write);
    PUSH32(esp, h); RECOMP_ICALL(V_Close);

    /* h = CreateFileA(path, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0); ReadFile */
    PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, OPEN_EXISTING); PUSH32(esp, 0);
    PUSH32(esp, 0); PUSH32(esp, GENERIC_READ); PUSH32(esp, g_path);
    RECOMP_ICALL(V_Create);
    h = eax;
    PUSH32(esp, 0); PUSH32(esp, g_io); PUSH32(esp, 16);
    PUSH32(esp, g_readbuf); PUSH32(esp, h);
    RECOMP_ICALL(V_Read);
    PUSH32(esp, h); RECOMP_ICALL(V_Close);
    mem_eq = (MEM32(g_io) == 16) && memcmp(hle_ptr(g_payload), hle_ptr(g_readbuf), 16) == 0;

    /* DuplicateHandle refcount: closing duplicate keeps original open; DUPLICATE_CLOSE_SOURCE closes original only */
    PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, OPEN_EXISTING); PUSH32(esp, 0);
    PUSH32(esp, 0); PUSH32(esp, GENERIC_READ); PUSH32(esp, g_path);
    RECOMP_ICALL(V_Create);
    uint32_t h1 = eax;
    RECOMP_ICALL(V_Proc);
    uint32_t proc = eax;
    MEM32(g_dup_out) = 0;
    PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, g_dup_out);
    PUSH32(esp, proc); PUSH32(esp, h1); PUSH32(esp, proc);
    RECOMP_ICALL(V_Dup);
    uint32_t h2 = MEM32(g_dup_out);
    int d1 = eax && h2 && h2 != h1;
    PUSH32(esp, h2); RECOMP_ICALL(V_Close);
    memset(hle_ptr(g_readbuf), 0, 16);
    MEM32(g_io) = 0;
    PUSH32(esp, 0); PUSH32(esp, g_io); PUSH32(esp, 16); PUSH32(esp, g_readbuf); PUSH32(esp, h1);
    RECOMP_ICALL(V_Read);
    int d2 = eax && MEM32(g_io) == 16 && memcmp(hle_ptr(g_payload), hle_ptr(g_readbuf), 16) == 0;
    PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, h1);
    RECOMP_ICALL(V_Seek);
    MEM32(g_dup_out) = 0;
    PUSH32(esp, 1 /*DUPLICATE_CLOSE_SOURCE*/); PUSH32(esp, 0); PUSH32(esp, 0); PUSH32(esp, g_dup_out);
    PUSH32(esp, proc); PUSH32(esp, h1); PUSH32(esp, proc);
    RECOMP_ICALL(V_Dup);
    uint32_t h3 = MEM32(g_dup_out);
    int d3 = eax && h3 && h3 != h1;
    PUSH32(esp, 0); PUSH32(esp, g_io); PUSH32(esp, 16); PUSH32(esp, g_readbuf); PUSH32(esp, h1);
    RECOMP_ICALL(V_Read);
    int d4 = (eax == 0);
    memset(hle_ptr(g_readbuf), 0, 16);
    MEM32(g_io) = 0;
    PUSH32(esp, 0); PUSH32(esp, g_io); PUSH32(esp, 16); PUSH32(esp, g_readbuf); PUSH32(esp, h3);
    RECOMP_ICALL(V_Read);
    int d5 = eax && MEM32(g_io) == 16 && memcmp(hle_ptr(g_payload), hle_ptr(g_readbuf), 16) == 0;
    PUSH32(esp, h3); RECOMP_ICALL(V_Close);
    dup_ok = d1 && d2 && d3 && d4 && d5;

    /* p = GlobalAlloc(GMEM_ZEROINIT, 32); GlobalLock(p); write; GlobalFree */
    PUSH32(esp, 32); PUSH32(esp, 0x40); RECOMP_ICALL(V_GAlloc);
    uint32_t p = eax;
    PUSH32(esp, p); RECOMP_ICALL(V_GLock);
    uint32_t locked = eax;
    MEM32(locked) = 0xABCD1234u;
    g_global_ptr = (p && locked == p && MEM32(p) == 0xABCD1234u);
    PUSH32(esp, p); RECOMP_ICALL(V_GFree);

    /* WritePrivateProfileStringA(sec,key,val,ini); GetPrivateProfileStringA back */
    PUSH32(esp, g_ini); PUSH32(esp, g_val);
    PUSH32(esp, g_key); PUSH32(esp, g_sec);
    RECOMP_ICALL(V_WriteIni);
    PUSH32(esp, g_ini); PUSH32(esp, 64);
    PUSH32(esp, g_inibuf); PUSH32(esp, 0 /*default*/);
    PUSH32(esp, g_key); PUSH32(esp, g_sec);
    RECOMP_ICALL(V_GetIni);
    ini_ok = strcmp((const char *)hle_ptr(g_inibuf), "1024") == 0;

    eax = 0;
}

const recomp_dispatch_entry_t recomp_dispatch_table[] = { { ENTRY_VA, guest } };
const uint32_t recomp_dispatch_count = 1;

int main(void) {
    remove(g_ini_host);   /* the append-writer starts clean */
    static const uint8_t payload[16] = { 1,2,3,4,5,6,7,8, 9,10,11,12,13,14,15,16 };
    g_path = hle_guest_strdup("/tmp/win32hle_k32ext.dat"), g_ini = hle_guest_strdup(g_ini_host);
    g_sec = hle_guest_strdup("video"), g_key = hle_guest_strdup("width"), g_val = hle_guest_strdup("1024");
    g_payload = hle_va(hle_alloc(16)), memcpy(hle_ptr(g_payload), payload, 16);
    g_readbuf = hle_va(hle_alloc(16)), g_inibuf = hle_va(hle_alloc(64)), g_io = hle_va(hle_alloc(4)), g_dup_out = hle_va(hle_alloc(4));
    win32hle_register(win32hle_kernel32);
    win32hle_register(win32hle_kernel32_ext);
    V_Create   = hle_resolve("CreateFileA");
    V_Read     = hle_resolve("ReadFile");
    V_Write    = hle_resolve("WriteFile");
    V_Close    = hle_resolve("CloseHandle");
    V_Seek     = hle_resolve("SetFilePointer");
    V_Dup      = hle_resolve("DuplicateHandle");
    V_Proc     = hle_resolve("GetCurrentProcess");
    V_GAlloc   = hle_resolve("GlobalAlloc");
    V_GLock    = hle_resolve("GlobalLock");
    V_GFree    = hle_resolve("GlobalFree");
    V_WriteIni = hle_resolve("WritePrivateProfileStringA");
    V_GetIni   = hle_resolve("GetPrivateProfileStringA");
    ok("all kernel32_ext shims resolve",
       V_Create && V_Read && V_Write && V_Close && V_Seek && V_Dup && V_Proc && V_GAlloc && V_GLock && V_GFree && V_WriteIni && V_GetIni);

    mach_enter();
    guest();
    mach_leave();

    ok("file write then read round-trips", mem_eq);
    ok("DuplicateHandle refcounts distinct handle slots", dup_ok);
    ok("GlobalAlloc/Lock write-through",    g_global_ptr);
    ok(".ini write then read round-trips",  ini_ok);

    /* A mod's overlay: its file read instead of the game's, the game's where
     * it has none, writes into the overlay (the game's file copied first when
     * kept), and the game's files untouched. */
    {
        char p[1024], q[1024];
        FILE *f;
        system("rm -rf /tmp/hleov && mkdir -p /tmp/hleov/game/maps /tmp/hleov/mod");
        /* Paths come back resolved (macOS's /tmp is /private/tmp), and a
         * case-insensitive disk (APFS) finds a file by the spelling asked. */
        char root[4096], want[4200];                      /* realpath's buffer is PATH_MAX (fortified glibc checks) */
        if (!realpath("/tmp/hleov", root)) snprintf(root, sizeof root, "/tmp/hleov");
        f = fopen("/tmp/hleov/game/rules.ini", "w"); fputs("base", f); fclose(f);
        f = fopen("/tmp/hleov/game/maps/a.map", "w"); fputs("map", f); fclose(f);
        f = fopen("/tmp/hleov/mod/RULES.INI", "w"); fputs("mod", f); fclose(f);
        hle_set_drive('C', "/tmp/hleov/game");
        hle_set_overlay("/tmp/hleov/game", "/tmp/hleov/mod");
        ok("overlay: the mod's file is read", hle_host_path("C:\\rules.ini", p, sizeof p) && strcasestr(p, "/mod/RULES.INI"));
        ok("overlay: the game's where the mod has none", hle_host_path("C:\\maps\\a.map", p, sizeof p) && strstr(p, "/game/maps/a.map"));
        hle_host_path_for_write("C:\\saves\\one.sav", p, sizeof p, 0);
        snprintf(want, sizeof want, "%s/mod/saves/one.sav", root);
        ok("overlay: a new file goes to the mod, its directory made", !strcmp(p, want) &&
           access("/tmp/hleov/mod/saves", F_OK) == 0);
        hle_host_path_for_write("C:\\maps\\a.map", p, sizeof p, 1);
        f = fopen(p, "r");
        ok("overlay: a kept file is copied into the mod first", f && fgets(q, sizeof q, f) && !strcmp(q, "map") &&
           strstr(p, "/mod/maps/a.map"));
        if (f) fclose(f);
        ok("overlay: the game's files untouched", access("/tmp/hleov/game/saves", F_OK) != 0);
        snprintf(want, sizeof want, "%s/game", root);
        ok("overlay: a directory stays the game's (the cwd)", hle_host_path("C:\\", p, sizeof p) && !strcmp(p, want));
        chdir("/tmp/hleov/game");
        ok("overlay: a name relative to the game's folder", hle_host_path("rules.ini", p, sizeof p) && strcasestr(p, "/mod/RULES.INI"));
        hle_set_overlay(NULL, NULL);
        ok("overlay off: the game's file again", hle_host_path("C:\\rules.ini", p, sizeof p) && strstr(p, "/game/rules.ini"));
    }

    /* The guest's printf: arguments read from guest memory, and a spec of 19
     * flags, a 10-digit * width and ll stays inside its buffer (under ASan
     * this overflowed it). */
    {
        char out[64];
        uint32_t a = hle_va(hle_alloc(16));
        MEM32(a) = 42, MEM32(a + 4) = hle_guest_strdup("ok");
        hle_guest_format(out, sizeof out, "%04d %s", a);
        ok("guest format: %04d %s", !strcmp(out, "0042 ok"));
        MEM32(a) = (uint32_t)-100000000, MEM32(a + 4) = 7, MEM32(a + 8) = 0;
        hle_guest_format(out, sizeof out, "%-------------------*lld", a);
        ok("guest format: a long spec stays in its buffer", out[0] == '7');
    }

    /* Buffered 4-byte writes (>32KB) + 2KB chunked reads + SetFilePointer inside/across 64KB */
    {
        const char *bf_host = "/tmp/win32hle_k32ext_buf.dat";
        remove(bf_host);
        uint32_t bf_path = hle_guest_strdup("Z:\\tmp\\win32hle_k32ext_buf.dat");
        uint32_t cell = hle_va(hle_alloc(4));
        uint32_t chunk = hle_va(hle_alloc(2048));
        uint32_t io = hle_va(hle_alloc(4));
        const uint32_t count = 20000u; /* 80 KB total (> 64 KB read window & > 32 KB write window) */
        mach_enter();
        uint32_t wh = hle_call_guest(V_Create, 7, (uint32_t[]){ bf_path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0 });
        int w_ok = (wh != 0xFFFFFFFFu);
        for (uint32_t i = 0; i < count && w_ok; i++) {
            MEM32(cell) = i ^ 0xA5A55A5Au;
            w_ok = hle_call_guest(V_Write, 5, (uint32_t[]){ wh, cell, 4, io, 0 }) && MEM32(io) == 4;
        }
        uint32_t V_Size = hle_resolve("GetFileSize");
        uint32_t fsz = hle_call_guest(V_Size, 2, (uint32_t[]){ wh, 0 });
        hle_call_guest(V_Close, 1, (uint32_t[]){ wh });

        uint32_t rh = hle_call_guest(V_Create, 7, (uint32_t[]){ bf_path, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0 });
        int r_ok = (rh != 0xFFFFFFFFu) && (fsz == count * 4u);
        for (uint32_t off = 0; off < count * 4u && r_ok; off += 2048u) {
            uint32_t want = (count * 4u - off) < 2048u ? (count * 4u - off) : 2048u;
            if (!hle_call_guest(V_Read, 5, (uint32_t[]){ rh, chunk, want, io, 0 }) || MEM32(io) != want) { r_ok = 0; break; }
            for (uint32_t k = 0; k < want / 4u; k++) {
                uint32_t idx = off / 4u + k;
                if (MEM32(chunk + k * 4u) != (idx ^ 0xA5A55A5Au)) { r_ok = 0; break; }
            }
        }
        uint32_t p1 = hle_call_guest(V_Seek, 4, (uint32_t[]){ rh, 1234u * 4u, 0, 0 });
        int s_ok = (p1 == 1234u * 4u) &&
                   hle_call_guest(V_Read, 5, (uint32_t[]){ rh, cell, 4, io, 0 }) &&
                   MEM32(cell) == (1234u ^ 0xA5A55A5Au);
        hle_call_guest(V_Close, 1, (uint32_t[]){ rh });
        mach_leave();
        remove(bf_host);
        ok("buffered 4B writes + 2KB reads + seek coherence", w_ok && r_ok && s_ok);
    }

    /* PIT-002: GetFullPathNameA virtual drive R:\ mapping, len+1 sizing, and filePart */
    {
        char tmp_dir[] = "/tmp/hle_gfp_XXXXXX";
        int mk_ok = (mkdtemp(tmp_dir) != NULL);
        if (mk_ok) {
            hle_set_drive('R', tmp_dir);
            int ch_ok = (chdir(tmp_dir) == 0);
            uint32_t V_GFP = hle_resolve("GetFullPathNameA");
            uint32_t rel = hle_guest_strdup("media\\opening.bin");
            uint32_t out = hle_va(hle_alloc(256));
            uint32_t fpart = hle_va(hle_alloc(4));
            mach_enter();
            uint32_t req = hle_call_guest(V_GFP, 4, (uint32_t[]){ rel, 4u, out, fpart });
            uint32_t got = hle_call_guest(V_GFP, 4, (uint32_t[]){ rel, 256u, out, fpart });
            mach_leave();
            const char *full = (const char *)hle_ptr(out);
            const char *fp = MEM32(fpart) ? (const char *)hle_ptr(MEM32(fpart)) : "";
            ok("GetFullPathNameA R:\\ guest view, len+1 sizing, filePart",
               ch_ok && V_GFP && req > 12u && got + 1u == req &&
               strcmp(full, "R:\\media\\opening.bin") == 0 &&
               strcmp(fp, "opening.bin") == 0);
            hle_set_drive('R', NULL);
            rmdir(tmp_dir);
        } else {
            ok("GetFullPathNameA tmp dir created", 0);
        }
    }

    if (fails == 0) printf("kernel32_ext_selftest: all checks passed\n");
    return fails != 0;
}
