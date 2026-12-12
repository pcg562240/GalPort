/*
 * gp_crash_journal.c — Async-signal-safe crash & unimplemented-trap journal.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if !defined(_WIN32) && (!defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L)
#define _POSIX_C_SOURCE 200809L
#endif

#include "gp_crash_journal.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <android/log.h>
#endif

#include "recomp_types.h"

static char g_journal_path[1024];
static char g_journal_game_id[64] = "unknown";

static void write_str(int fd, const char *s)
{
    if (fd < 0 || !s) return;
    size_t len = 0;
    while (s[len]) len++;
    if (len > 0) {
        ssize_t ignored = write(fd, s, len);
        (void)ignored;
    }
}

static void write_hex64(int fd, uint64_t v, int width)
{
    static const char hex[] = "0123456789ABCDEF";
    char buf[18];
    if (width > 16) width = 16;
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < width; i++) {
        buf[2 + width - 1 - i] = hex[(v >> (i * 4)) & 0xFu];
    }
    ssize_t ignored = write(fd, buf, (size_t)(width + 2));
    (void)ignored;
}

static void write_int(int fd, int v)
{
    char buf[16];
    int pos = 0;
    unsigned u;
    if (v < 0) {
        buf[pos++] = '-';
        u = (unsigned)(-(v + 1)) + 1u;
    } else {
        u = (unsigned)v;
    }
    char rev[16];
    int r = 0;
    do {
        rev[r++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u > 0);
    while (r > 0) buf[pos++] = rev[--r];
    ssize_t ignored = write(fd, buf, (size_t)pos);
    (void)ignored;
}

static void write_guest_state(int fd)
{
    write_str(fd, "game_id=");
    write_str(fd, g_journal_game_id);
    write_str(fd, "\nguest_cur_func=");
    write_hex64(fd, g_cur_func, 8);
    write_str(fd, "\neax="); write_hex64(fd, g_eax, 8);
    write_str(fd, " ebx="); write_hex64(fd, g_ebx, 8);
    write_str(fd, " ecx="); write_hex64(fd, g_ecx, 8);
    write_str(fd, " edx="); write_hex64(fd, g_edx, 8);
    write_str(fd, "\nesi="); write_hex64(fd, g_esi, 8);
    write_str(fd, " edi="); write_hex64(fd, g_edi, 8);
    write_str(fd, " ebp="); write_hex64(fd, g_ebp, 8);
    write_str(fd, " esp="); write_hex64(fd, g_esp, 8);
    write_str(fd, "\nrecent_entries:\n");
    unsigned pos = g_enter_ring_pos;
    unsigned n = pos < RECOMP_RING_N ? pos : RECOMP_RING_N;
    for (unsigned i = 0; i < n; i++) {
        unsigned idx = (pos - 1u - i) & (RECOMP_RING_N - 1u);
        write_str(fd, "  #");
        write_int(fd, (int)i);
        write_str(fd, " va=");
        write_hex64(fd, g_enter_ring[idx].va, 8);
        write_str(fd, " ebp=");
        write_hex64(fd, g_enter_ring[idx].ebp, 8);
        write_str(fd, " esp=");
        write_hex64(fd, g_enter_ring[idx].esp, 8);
        write_str(fd, "\n");
    }
}

#ifdef __ANDROID__
typedef struct {
    char buf[960];
    size_t len;
} crash_sbuf_t;

static void sb_str(crash_sbuf_t *sb, const char *s) {
    if (!s) return;
    while (*s && sb->len + 1 < sizeof(sb->buf)) sb->buf[sb->len++] = *s++;
    sb->buf[sb->len] = '\0';
}

static void sb_hex(crash_sbuf_t *sb, uint64_t v, int width) {
    static const char hex[] = "0123456789ABCDEF";
    if (width > 16) width = 16;
    sb_str(sb, "0x");
    for (int i = width - 1; i >= 0 && sb->len + 1 < sizeof(sb->buf); i--)
        sb->buf[sb->len++] = hex[(v >> (i * 4)) & 0xFu];
    sb->buf[sb->len] = '\0';
}

static void sb_int(crash_sbuf_t *sb, int v) {
    char rev[16];
    int r = 0;
    unsigned u;
    if (v < 0) {
        if (sb->len + 1 < sizeof(sb->buf)) sb->buf[sb->len++] = '-';
        u = (unsigned)(-(v + 1)) + 1u;
    } else {
        u = (unsigned)v;
    }
    do { rev[r++] = (char)('0' + (u % 10u)); u /= 10u; } while (u > 0);
    while (r > 0 && sb->len + 1 < sizeof(sb->buf)) sb->buf[sb->len++] = rev[--r];
    sb->buf[sb->len] = '\0';
}

static void logcat_crash_summary(const char *kind, int sig, uintptr_t fault_addr, uintptr_t host_pc, uint32_t trap_va, const char *insn) {
    crash_sbuf_t sb;
    sb.len = 0;
    sb.buf[0] = '\0';
    sb_str(&sb, "game="); sb_str(&sb, g_journal_game_id);
    sb_str(&sb, " kind="); sb_str(&sb, kind);
    if (sig) { sb_str(&sb, " sig="); sb_int(&sb, sig); }
    if (fault_addr || sig) { sb_str(&sb, " fault="); sb_hex(&sb, (uint64_t)fault_addr, 16); }
    if (host_pc) { sb_str(&sb, " pc="); sb_hex(&sb, (uint64_t)host_pc, 16); }
    if (trap_va) { sb_str(&sb, " trap_va="); sb_hex(&sb, trap_va, 8); }
    if (insn) { sb_str(&sb, " insn="); sb_str(&sb, insn); }
    sb_str(&sb, " cur_fn="); sb_hex(&sb, g_cur_func, 8);
    sb_str(&sb, " eax="); sb_hex(&sb, g_eax, 8);
    sb_str(&sb, " ecx="); sb_hex(&sb, g_ecx, 8);
    sb_str(&sb, " edx="); sb_hex(&sb, g_edx, 8);
    sb_str(&sb, " ebx="); sb_hex(&sb, g_ebx, 8);
    sb_str(&sb, " esp="); sb_hex(&sb, g_esp, 8);
    sb_str(&sb, " ebp="); sb_hex(&sb, g_ebp, 8);
    sb_str(&sb, " esi="); sb_hex(&sb, g_esi, 8);
    sb_str(&sb, " edi="); sb_hex(&sb, g_edi, 8);
    unsigned pos = g_enter_ring_pos;
    unsigned n = pos < 6u ? pos : 6u;
    if (n > 0) {
        sb_str(&sb, " ring=[");
        for (unsigned i = 0; i < n; i++) {
            unsigned idx = (pos - 1u - i) & (RECOMP_RING_N - 1u);
            if (i > 0) sb_str(&sb, ",");
            sb_hex(&sb, g_enter_ring[idx].va, 8);
        }
        sb_str(&sb, "]");
    }
    __android_log_write(ANDROID_LOG_FATAL, "GPCrashJournal", sb.buf);
}
#endif

void gp_crash_journal_record_fault(int sig, uintptr_t fault_addr, uintptr_t host_pc)
{
#ifdef __ANDROID__
    logcat_crash_summary("signal", sig, fault_addr, host_pc, 0, NULL);
#endif
    if (!g_journal_path[0]) return;
    int fd = open(g_journal_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    write_str(fd, "=== Galgame Port Crash Journal ===\nkind=signal\nsignal=");
    write_int(fd, sig);
    write_str(fd, "\nfault_addr=");
    write_hex64(fd, (uint64_t)fault_addr, 16);
    write_str(fd, "\nhost_pc=");
    write_hex64(fd, (uint64_t)host_pc, 16);
    write_str(fd, "\n");
    write_guest_state(fd);
    fsync(fd);
    close(fd);
}

void gp_crash_journal_record_unimpl(uint32_t va, const char *insn)
{
#ifdef __ANDROID__
    logcat_crash_summary("unimpl_trap", 0, 0, 0, va, insn);
#endif
    if (!g_journal_path[0]) return;
    int fd = open(g_journal_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    write_str(fd, "=== Galgame Port Crash Journal ===\nkind=unimpl_trap\ntrap_va=");
    write_hex64(fd, va, 8);
    write_str(fd, "\ninsn=");
    write_str(fd, insn ? insn : "?");
    write_str(fd, "\n");
    write_guest_state(fd);
    fsync(fd);
    close(fd);
}

void gp_crash_journal_init(const char *user_dir, const char *game_id)
{
    if (game_id && game_id[0]) {
        snprintf(g_journal_game_id, sizeof g_journal_game_id, "%s", game_id);
    }
    if (user_dir && user_dir[0]) {
        snprintf(g_journal_path, sizeof g_journal_path, "%s/gp_crash.log", user_dir);
    } else {
        g_journal_path[0] = '\0';
    }
    recomp_unimpl_trap_hook = gp_crash_journal_record_unimpl;
}

const char *gp_crash_journal_path(void)
{
    return g_journal_path;
}
