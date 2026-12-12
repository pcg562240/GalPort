/*
 * eh_portable.c — Portable (POSIX/win32hle) guest C++ EH runtime wrapper.
 *
 * Security & ABI isolation contract (F04 / PIT-014 / Patch 7):
 *   - NEVER defines or exports global `setjmp` / `longjmp` / `_setjmp` / `_longjmp`
 *     symbols. Process-wide setjmp/longjmp in SDL2, FFmpeg, libpng, and system
 *     frameworks remain 100% untouched.
 *   - Guest MSVC EH landing pads (`RECOMP_EH_FRAME`) and unwind resumes
 *     (`recomp_eh_resume`) use `RECOMP_EH_SETJMP` / `RECOMP_EH_LONGJMP`, mapped
 *     directly in-place (never via a returning C wrapper!) to no-signal-mask
 *     `_setjmp` / `_longjmp` on Darwin & Android/POSIX so compiler `returns_twice`
 *     semantics and caller stack frames remain strictly valid.
 */
#ifdef RECOMP_GENERATED_CODE
#error "EH runtime must NOT be compiled with -DRECOMP_GENERATED_CODE"
#endif

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if !defined(_WIN32) && (!defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L)
#define _POSIX_C_SOURCE 200809L
#endif

#include <setjmp.h>
#include "recomp_types.h"

#ifndef RECOMP_EH_SETJMP
#if defined(_WIN32) || defined(__EMSCRIPTEN__)
#define RECOMP_EH_SETJMP(jb)       setjmp(jb)
#define RECOMP_EH_LONGJMP(jb, val) longjmp((jb), (val))
#else
#define RECOMP_EH_SETJMP(jb)       _setjmp(jb)
#define RECOMP_EH_LONGJMP(jb, val) _longjmp((jb), (val))
#endif
#endif

#define RECOMP_EH_PORTABLE 1
#include "eh32.c"
