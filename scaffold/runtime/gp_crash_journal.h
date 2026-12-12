/*
 * gp_crash_journal.h — Async-signal-safe crash & unimplemented-trap journal.
 *
 * Writes deterministic diagnostics to <user>/gp_crash.log containing game ID,
 * guest_cur_func, all GPRs, and the 64-entry function call ring.
 *
 * IMPORTANT (Android ART): Never install a custom SIGSEGV handler in Android
 * processes (ART relies on SIGSEGV for implicit null checks). Call
 * gp_crash_journal_init() on all platforms to wire recomp_unimpl_trap_hook, and
 * install POSIX signal handlers only on desktop builds.
 */
#ifndef GP_CRASH_JOURNAL_H
#define GP_CRASH_JOURNAL_H

#include <stdint.h>

void gp_crash_journal_init(const char *user_dir, const char *game_id);
const char *gp_crash_journal_path(void);
void gp_crash_journal_record_fault(int sig, uintptr_t fault_addr, uintptr_t host_pc);
void gp_crash_journal_record_unimpl(uint32_t va, const char *insn);

#endif /* GP_CRASH_JOURNAL_H */
