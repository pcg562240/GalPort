#!/usr/bin/env python3
"""In-repo regression suite for GALGAME v2.1.4 remediation tasks T01..T06 (R213-01..R213-06).

Runs portable product-behavior checks across macOS and Linux hosts, recording explicit NOT_RUN or
HOST_FS_COALESCED statuses whenever an OS toolchain or filesystem capability is absent on the host.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
import platform
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HUB_ROOT = Path(__file__).resolve().parents[2]


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def _init_cmd(dest: Path, slug: str = "v214slug", game_id: str = "v214_game", app_id: str = "com.galport.app") -> list[str]:
    return [
        sys.executable,
        str(HUB_ROOT / "tools/init_port_project.py"),
        "--dest",
        str(dest),
        "--project-slug",
        slug,
        "--game-id",
        game_id,
        "--app-id",
        app_id,
        "--display-title",
        "V214 Title",
        "--exe-name",
        "Game.exe",
    ]


def _check_t01_worker_leases_and_cleanup(tmp: Path, cc: str) -> dict:
    proj = tmp / "t01_proj"
    subprocess.run(_init_cmd(proj, app_id="com.galport.app"), check=True, capture_output=True)

    ae_lines = [
        ln
        for ln in (proj / "ports/android/android_entry.c").read_text(encoding="utf-8").splitlines()
        if not ln.strip().startswith("#include")
    ]
    ae_body = "\n".join(ae_lines).replace("realloc(", "fault_inject_realloc(")

    kcrt = (HUB_ROOT / "tools/pcrecomp/runtime/win32hle/kernel32_crt.c").read_text(encoding="utf-8")
    d0 = kcrt.index("extern void ap_android_on_worker_thread(")
    d1 = kcrt.index("#endif", d0)
    w_decls = kcrt[d0:d1]
    s0 = kcrt.index("struct thread_arg {")
    s1 = kcrt.index("/* --- standard handles --- */")
    crt_threads = kcrt[s0:s1].replace("pthread_create(", "fault_inject_pthread_create(")

    c_src = tmp / "t01_lifetime.c"
    c_src.write_text(
        f"""
#define _GNU_SOURCE 1
#define __ANDROID__ 1
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#if !defined(__APPLE__)
#include <sys/syscall.h>
#endif
#include <time.h>
#include <unistd.h>

static int g_fail_realloc_at = -1;
static int g_realloc_calls = 0;
static void *fault_inject_realloc(void *ptr, size_t sz) {{
    int n = __atomic_add_fetch(&g_realloc_calls, 1, __ATOMIC_ACQ_REL);
    if (g_fail_realloc_at > 0 && n >= g_fail_realloc_at) {{
        errno = ENOMEM;
        return NULL;
    }}
    return realloc(ptr, sz);
}}

static int g_fail_pthread_create = 0;
static pthread_t g_last_spawned_pt;
static int fault_inject_pthread_create(pthread_t *t, const pthread_attr_t *attr, void *(*fn)(void *), void *arg) {{
    if (__atomic_load_n(&g_fail_pthread_create, __ATOMIC_ACQUIRE)) {{
        return EAGAIN;
    }}
    int rc = pthread_create(t, attr, fn, arg);
    if (rc == 0 && t) g_last_spawned_pt = *t;
    return rc;
}}

typedef void* jobject; typedef void* jclass; typedef void* jstring; typedef void* jintArray; typedef void* jmethodID;
typedef int jint; typedef long long jlong;
typedef struct JNINativeInterface *JNIEnv; typedef const struct JNIInvokeInterface *JavaVM;
#define JNI_OK 0
#define JNI_VERSION_1_6 0x00010006
#define JNIEXPORT
#define JNICALL
#define ANDROID_LOG_INFO 4
int __android_log_print(int p, const char *t, const char *f, ...) {{ (void)p;(void)t;(void)f; return 0; }}
struct JNINativeInterface {{
    int (*GetJavaVM)(JNIEnv*, JavaVM**);
    jobject (*NewGlobalRef)(JNIEnv*, jobject);
    void (*DeleteGlobalRef)(JNIEnv*, jobject);
    jobject (*NewLocalRef)(JNIEnv*, jobject);
    void (*DeleteLocalRef)(JNIEnv*, jobject);
    jclass (*GetObjectClass)(JNIEnv*, jobject);
    jmethodID (*GetMethodID)(JNIEnv*, jclass, const char*, const char*);
    int (*ExceptionCheck)(JNIEnv*);
    void (*ExceptionClear)(JNIEnv*);
    jintArray (*NewIntArray)(JNIEnv*, int);
    void (*SetIntArrayRegion)(JNIEnv*, jintArray, int, int, const int*);
    void (*CallVoidMethod)(JNIEnv*, jobject, jmethodID, ...);
    const char* (*GetStringUTFChars)(JNIEnv*, jstring, void*);
    void (*ReleaseStringUTFChars)(JNIEnv*, jstring, const char*);
}};
struct JNIInvokeInterface {{ int (*GetEnv)(JavaVM*, void**, int); }};

#define WIN32HLE_H 1
enum {{
    HLE_QA_NONE=0, HLE_QA_AUTO=1, HLE_QA_SKIP_TOGGLE=2, HLE_QA_CONFIRM=3, HLE_QA_CONTEXT_MENU=4,
    HLE_QA_SAVE=5, HLE_QA_LOAD=6, HLE_QA_RETURN_TITLE=7, HLE_QA_QUIT_GAME=8, HLE_QA_SKIP_OFF=9,
    HLE_QA_SETTINGS=10, HLE_QA_COUNT=11
}};
uint64_t hle_mono_ns(void) {{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}}
void (*hle_lifecycle_save_hook)(int u) = NULL;
void (*hle_persistent_guest_thread_hook)(int a) = NULL;
void hle_present_set_fps_limit(int f) {{ (void)f; }}
void hle_mem_set_cache_policy(int a, uint32_t b, uint32_t c) {{ (void)a;(void)b;(void)c; }}
void hle_present_set_swipe_actions(int l, int r) {{ (void)l;(void)r; }}
int hle_present_scancode_from_name(const char *n) {{ return n ? 1 : 0; }}
void hle_present_set_quick_scancode(int a, int s) {{ (void)a;(void)s; }}
void hle_present_set_action_supported(int a, int s) {{ (void)a;(void)s; }}
int hle_present_is_action_supported(int a) {{ (void)a; return 1; }}
int hle_present_is_skip_active(void) {{ return 0; }}
int hle_present_is_quiescent(void) {{ return 1; }}
void hle_present_close(void) {{}}
int hle_present_trigger_quick_action(int a) {{ (void)a; return 0; }}
void hle_gdi_enable_dialogue_scale(int e, int mn, int mx) {{ (void)e;(void)mn;(void)mx; }}
int hle_is_dialogue_scale_supported(void) {{ return 0; }}
int hle_apply_dialogue_size_pct(int p) {{ (void)p; return -2; }}
uint32_t hle_mem_trim_cache(uint32_t t) {{ (void)t; return 0; }}
size_t hle_path_trim_cache(size_t t) {{ (void)t; return 0; }}
#include "generated_ux_config.h"

{ae_body}

#define HLE_H_THREAD 7
static __thread uint32_t g_args[8];
static __thread uint32_t g_eax;
static uint32_t g_fake_mem[1024];
#define A32(i) (g_args[(i)])
#define MEM32(off) (g_fake_mem[(off) / 4])
#define RET(val, n) do {{ g_eax = (uint32_t)(val); return; }} while (0)

static int g_fail_handle_alloc = 0;
static void (*g_closer)(void *) = NULL;
static void *g_handles[256];
static uint32_t g_next_h = 1;
static uint32_t g_next_tid = 1000;
static void hle_handle_set_closer(int kind, void (*fn)(void *)) {{ (void)kind; g_closer = fn; }}
static uint32_t hle_thread_id_new(void) {{ return __atomic_add_fetch(&g_next_tid, 1, __ATOMIC_RELAXED); }}
static void hle_thread_id_adopt(uint32_t id) {{ (void)id; }}
static uint32_t hle_handle_alloc(int kind, void *obj) {{
    (void)kind;
    if (__atomic_load_n(&g_fail_handle_alloc, __ATOMIC_ACQUIRE)) return 0;
    uint32_t h = __atomic_fetch_add(&g_next_h, 1, __ATOMIC_RELAXED);
    if (h >= 256) return 0;
    g_handles[h] = obj;
    return h;
}}
static void *hle_handle_obj(uint32_t h, int kind) {{ (void)kind; return (h > 0 && h < 256) ? g_handles[h] : NULL; }}
static void hle_handle_close(uint32_t h) {{
    if (h > 0 && h < 256 && g_handles[h]) {{
        void *o = g_handles[h];
        g_handles[h] = NULL;
        if (g_closer) g_closer(o);
    }}
}}
static void hle_block_begin(void) {{}}
static void hle_block_end(void) {{}}
static void hle_wait_notify(void) {{}}

static volatile int g_hold_guest[64];
static volatile int g_guest_entered[64];
static volatile int g_guest_active[64];
static volatile int g_guest_mode[64]; /* 0=normal, 1=ExitThread, 2=self-Terminate, 3=coop-term-poll, 4=cancel-wait */
static volatile uint32_t g_self_handle_for_slot[64];
static volatile int g_hold_ctx_release = 0;
static volatile int g_in_ctx_release = 0;

static void hle_thread_context_release(void) {{
    __atomic_store_n(&g_in_ctx_release, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&g_hold_ctx_release, __ATOMIC_ACQUIRE)) usleep(1000);
    __atomic_store_n(&g_in_ctx_release, 0, __ATOMIC_RELEASE);
}}

{w_decls}
static void k_ExitThread(void);
static void k_TerminateThread(void);
void hle_thread_exit_if_terminated(void);

static uint32_t hle_call_guest(uint32_t start, int n, uint32_t *args) {{
    (void)start; (void)n;
    uint32_t slot = args[0] & 63u;
    int mode = __atomic_load_n(&g_guest_mode[slot], __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_guest_entered[slot], 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_guest_active[slot], 1, __ATOMIC_RELEASE);
    if (mode == 1) {{
        while (__atomic_load_n(&g_hold_guest[slot], __ATOMIC_ACQUIRE)) usleep(1000);
        __atomic_store_n(&g_guest_active[slot], 0, __ATOMIC_RELEASE);
        g_args[0] = 77u;
        k_ExitThread();
    }} else if (mode == 2) {{
        while (__atomic_load_n(&g_hold_guest[slot], __ATOMIC_ACQUIRE)) usleep(1000);
        __atomic_store_n(&g_guest_active[slot], 0, __ATOMIC_RELEASE);
        g_args[0] = __atomic_load_n(&g_self_handle_for_slot[slot], __ATOMIC_ACQUIRE);
        g_args[1] = 88u;
        k_TerminateThread();
    }} else if (mode == 3) {{
        for (;;) {{
            hle_thread_exit_if_terminated();
            usleep(1000);
        }}
    }} else if (mode == 4) {{
        pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
        pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, NULL);
        for (;;) {{
            pthread_testcancel();
            usleep(1000);
        }}
    }}
    while (__atomic_load_n(&g_hold_guest[slot], __ATOMIC_ACQUIRE)) usleep(1000);
    __atomic_store_n(&g_guest_active[slot], 0, __ATOMIC_RELEASE);
    return 0;
}}

{crt_threads}

static uint32_t spawn_slot(uint32_t slot, uint32_t flags) {{
    g_args[0] = 0; g_args[1] = 0; g_args[2] = 0x401000u; g_args[3] = slot; g_args[4] = flags; g_args[5] = 0;
    g_eax = 0;
    k_CreateThread();
    return g_eax;
}}

static void advance_clean_session(void) {{
    Java_com_galport_app_GameActivity_nativeIsDialogueScaleSupported(NULL, NULL);
}}

int main(void) {{
    /* A. First-alloc ENOMEM: active worker MUST stay non-quiescent */
    g_fail_realloc_at = 1;
    g_hold_guest[0] = 1;
    uint32_t h0 = spawn_slot(0, 0);
    if (!h0) return 10;
    for (int i = 0; i < 300 && !__atomic_load_n(&g_guest_active[0], __ATOMIC_ACQUIRE); i++) usleep(1000);
    if (!__atomic_load_n(&g_guest_active[0], __ATOMIC_ACQUIRE)) return 11;
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 0) return 12;
    if (Java_com_galport_app_GameActivity_nativeAwaitEngineQuiescent(NULL, NULL, 20) != 0) return 13;
    __atomic_store_n(&g_hold_guest[0], 0, __ATOMIC_RELEASE);
    for (int i = 0; i < 300 && !hle_thread_done(h0); i++) usleep(1000);
    hle_handle_close(h0);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 14;
    advance_clean_session();

    /* B. 17th-entry grow (16 -> 32) ENOMEM + 9-worker check */
    g_realloc_calls = 0;
    g_fail_realloc_at = 2;
    uint32_t hs[17];
    for (int i = 0; i < 17; i++) {{
        g_hold_guest[1 + i] = 1;
        hs[i] = spawn_slot((uint32_t)(1 + i), 0);
        if (!hs[i]) return 20;
    }}
    for (int i = 0; i < 17; i++) {{
        for (int k = 0; k < 300 && !__atomic_load_n(&g_guest_active[1 + i], __ATOMIC_ACQUIRE); k++) usleep(1000);
    }}
    /* Duplicate exit callback for an unspawned/exited tid MUST NOT steal live leases */
    ap_android_on_worker_thread_exit(999999);
    ap_android_on_worker_thread_exit(999999);
    for (int i = 0; i < 16; i++) __atomic_store_n(&g_hold_guest[1 + i], 0, __ATOMIC_RELEASE);
    for (int i = 0; i < 16; i++) {{
        for (int k = 0; k < 300 && !hle_thread_done(hs[i]); k++) usleep(1000);
        hle_handle_close(hs[i]);
    }}
    /* 17th OOM worker is STILL alive: must NOT be quiescent! */
    if (!__atomic_load_n(&g_guest_active[17], __ATOMIC_ACQUIRE)) return 21;
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 0) return 22;
    __atomic_store_n(&g_hold_guest[17], 0, __ATOMIC_RELEASE);
    for (int k = 0; k < 300 && !hle_thread_done(hs[16]); k++) usleep(1000);
    hle_handle_close(hs[16]);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 23;
    g_fail_realloc_at = -1;

    /* C. Handle alloc fail & pthread_create EAGAIN: zero leaked count, zero guest execution */
    __atomic_store_n(&g_fail_handle_alloc, 1, __ATOMIC_RELEASE);
    if (spawn_slot(20, 0) != 0) return 30;
    __atomic_store_n(&g_fail_handle_alloc, 0, __ATOMIC_RELEASE);
    if (__atomic_load_n(&g_guest_entered[20], __ATOMIC_ACQUIRE) != 0) return 31;
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 32;

    __atomic_store_n(&g_fail_pthread_create, 1, __ATOMIC_RELEASE);
    if (spawn_slot(21, 0) != 0) return 33;
    __atomic_store_n(&g_fail_pthread_create, 0, __ATOMIC_RELEASE);
    if (__atomic_load_n(&g_guest_entered[21], __ATOMIC_ACQUIRE) != 0) return 34;
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 35;

    /* D. ExitThread, self-TerminateThread, external cooperative TerminateThread, and pthread_cancel */
    g_guest_mode[22] = 1; g_hold_guest[22] = 1;
    uint32_t h_exit = spawn_slot(22, 0);
    for (int i = 0; i < 300 && !__atomic_load_n(&g_guest_active[22], __ATOMIC_ACQUIRE); i++) usleep(1000);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 0) return 40;
    __atomic_store_n(&g_hold_guest[22], 0, __ATOMIC_RELEASE);
    for (int i = 0; i < 300 && !hle_thread_done(h_exit); i++) usleep(1000);
    hle_handle_close(h_exit);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 41;

    g_guest_mode[23] = 2; g_hold_guest[23] = 1;
    uint32_t h_sterm = spawn_slot(23, 0);
    __atomic_store_n(&g_self_handle_for_slot[23], h_sterm, __ATOMIC_RELEASE);
    for (int i = 0; i < 300 && !__atomic_load_n(&g_guest_active[23], __ATOMIC_ACQUIRE); i++) usleep(1000);
    __atomic_store_n(&g_hold_guest[23], 0, __ATOMIC_RELEASE);
    for (int i = 0; i < 300 && !hle_thread_done(h_sterm); i++) usleep(1000);
    hle_handle_close(h_sterm);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 42;

    g_guest_mode[24] = 3;
    uint32_t h_eterm = spawn_slot(24, 0);
    for (int i = 0; i < 300 && !__atomic_load_n(&g_guest_active[24], __ATOMIC_ACQUIRE); i++) usleep(1000);
    g_args[0] = h_eterm; g_args[1] = 99u;
    k_TerminateThread();
    for (int i = 0; i < 300 && !hle_thread_done(h_eterm); i++) usleep(1000);
    hle_handle_close(h_eterm);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 43;

    g_guest_mode[25] = 4;
    uint32_t h_can = spawn_slot(25, 0);
    pthread_t pt_can = g_last_spawned_pt;
    for (int i = 0; i < 300 && !__atomic_load_n(&g_guest_active[25], __ATOMIC_ACQUIRE); i++) usleep(1000);
    pthread_cancel(pt_can);
    for (int i = 0; i < 300 && !hle_thread_done(h_can); i++) usleep(1000);
    hle_handle_close(h_can);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 44;

    /* E. Blocked hle_thread_context_release() MUST remain non-quiescent until cleanup finishes */
    __atomic_store_n(&g_hold_ctx_release, 1, __ATOMIC_RELEASE);
    g_guest_mode[26] = 0; g_hold_guest[26] = 0;
    uint32_t h_ctx = spawn_slot(26, 0);
    for (int i = 0; i < 300 && !__atomic_load_n(&g_in_ctx_release, __ATOMIC_ACQUIRE); i++) usleep(1000);
    if (!__atomic_load_n(&g_in_ctx_release, __ATOMIC_ACQUIRE)) return 50;
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 0) return 51;
    __atomic_store_n(&g_hold_ctx_release, 0, __ATOMIC_RELEASE);
    for (int i = 0; i < 300 && !hle_thread_done(h_ctx); i++) usleep(1000);
    hle_handle_close(h_ctx);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 52;

    /* F. CREATE_SUSPENDED during stopping exits boundedly without ResumeThread & never enters guest; data tasks gated */
    uint64_t dt_ep = 0;
    if (!gp_android_begin_data_task(&dt_ep) || !dt_ep) return 60;
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 0) return 61;
    gp_android_end_data_task(dt_ep);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 62;

    uint32_t h_susp = spawn_slot(27, 4u); /* CREATE_SUSPENDED */
    if (!h_susp) return 63;
    usleep(15000);
    if (Java_com_galport_app_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 0) return 64;
    if (Java_com_galport_app_GameActivity_nativeAwaitEngineQuiescent(NULL, NULL, 150) != 1) return 65;
    if (__atomic_load_n(&g_guest_entered[27], __ATOMIC_ACQUIRE) != 0) return 66;
    if (spawn_slot(28, 0) != 0) return 67; /* Stopping rejects new worker creation */
    if (gp_android_begin_data_task(&dt_ep) != 0) return 68; /* Stopping rejects new data task */
    hle_handle_close(h_susp);
    advance_clean_session();
    if (!gp_android_begin_data_task(&dt_ep)) return 69;
    gp_android_end_data_task(dt_ep);

    printf("T01_OK\\n");
    return 0;
}}
""",
        encoding="utf-8",
    )
    bin_p = tmp / "t01_lifetime"
    subprocess.run(
        [cc, "-O2", "-pthread", f"-I{proj / 'config'}", str(c_src), "-o", str(bin_p)],
        check=True,
    )
    proc = subprocess.run([str(bin_p)], check=True, capture_output=True, text=True)
    assert "T01_OK" in proc.stdout
    return {
        "status": "PASS",
        "oom_first_and_17th_grow_stay_non_quiescent": True,
        "handle_and_pthread_create_failures_leak_free": True,
        "exit_terminate_cancel_and_dup_callbacks_exact_once": True,
        "context_cleanup_blocked_stays_non_quiescent": True,
        "create_suspended_bounded_stop_without_guest_entry": True,
    }


def _check_t02_mid_window_frame_gap_and_transitions(tmp: Path) -> dict:
    cpe = _load_mod("cpe_v214", HUB_ROOT / "tools/perf/collect_perf_evidence.py")
    cpb = _load_mod("cpb_v214", HUB_ROOT / "tools/audit/check_perf_baseline.py")
    policy = HUB_ROOT / "scaffold/templates/perf_policy.template.toml"

    pdir = tmp / "t02_perf"
    pdir.mkdir()
    art_bin = pdir / "fixture.bin"
    art_bin.write_bytes(b"PERF_V214")
    traces: dict[str, Path] = {}
    for idx, sname in enumerate(("dialogue_steady", "fast_forward_transitions"), 1):
        tp = pdir / f"{sname}.sample.txt"
        tp.write_text(
            f"Analysis of sampling fixture (pid {800 + idx}) every 1 millisecond\n"
            f"Call graph:\n    19000 Thread_{idx}: Main\n    + 19000 render_frame\n",
            encoding="utf-8",
        )
        traces[sname] = tp

    dt60 = 16_666_667
    gap9s = 19_000_000_000 - 599 * dt60
    mid_frames = []
    t = 0
    for i in range(601):
        mid_frames.append(t)
        if i == 299:
            t += gap9s
        elif i < 600:
            t += dt60

    def run_case(cname: str, dlg_mode: str, tr_mode: str, *, fps: int = 60, dur_decl: float | None = None):
        cdir = pdir / cname
        cdir.mkdir()
        ev_paths = {}
        for sname, mode in (("dialogue_steady", dlg_mode), ("fast_forward_transitions", tr_mode)):
            base = 1_000_000_000 if sname == "dialogue_steady" else 50_000_000_000
            rows = [{"type": "window_start", "ts_ns": base, "run_id": "rv214", "scenario": sname}]
            if mode in ("mid_9s_no_hb", "mid_9s_hb", "mid_9s_8_transitions", "mid_9s_paired_static"):
                for ft in mid_frames:
                    rows.append({"type": "frame", "ts_ns": base + ft, "dynamic": True, "run_id": "rv214", "scenario": sname})
                for fi in (20, 80, 400, 500):
                    rows.append({"type": "scene_event", "ts_ns": base + mid_frames[fi], "kind": "dialogue", "run_id": "rv214", "scenario": sname})
                g0, g1 = mid_frames[299], mid_frames[300]
                if mode == "mid_9s_hb":
                    for sec in range(1, 10):
                        if g0 + sec * 1_000_000_000 < g1:
                            rows.append({"type": "heartbeat", "ts_ns": base + g0 + sec * 1_000_000_000, "run_id": "rv214", "scenario": sname})
                elif mode == "mid_9s_8_transitions":
                    for k in range(1, 9):
                        rows.append({"type": "scene_event", "ts_ns": base + g0 + k * 1_000_000_000, "kind": "transition", "run_id": "rv214", "scenario": sname})
                elif mode == "mid_9s_paired_static":
                    rows.append({"type": "static_wait_start", "ts_ns": base + g0 + dt60, "run_id": "rv214", "scenario": sname})
                    rows.append({"type": "static_wait_end", "ts_ns": base + g1, "run_id": "rv214", "scenario": sname})
                    if sname == "fast_forward_transitions":
                        for fi in (30, 90, 420):
                            rows.append({"type": "scene_event", "ts_ns": base + mid_frames[fi], "kind": "transition", "run_id": "rv214", "scenario": sname})
                end_ts = base + mid_frames[-1]
            elif mode == "collapsed_8_transitions_one_frame":
                for j in range(601):
                    rows.append({"type": "frame", "ts_ns": base + j * dt60, "dynamic": True, "run_id": "rv214", "scenario": sname})
                for fi in (20, 80, 200, 400):
                    rows.append({"type": "scene_event", "ts_ns": base + fi * dt60, "kind": "dialogue", "run_id": "rv214", "scenario": sname})
                # All 8 transitions squeezed into single interval (frame[100], frame[101]) -> only 1 distinct post-event frame!
                for k in range(1, 9):
                    rows.append({"type": "scene_event", "ts_ns": base + 100 * dt60 + k * 1_000_000, "kind": "transition", "run_id": "rv214", "scenario": sname})
                end_ts = base + 600 * dt60
            elif mode == "short_static_partial_stalls":
                cur = base
                for j in range(601):
                    if j:
                        prev = cur
                        cur += dt60
                        if j in (50, 100, 150, 200, 250, 300, 350, 400):
                            cur += 1_000_000_000
                            rows.append({"type": "static_wait_start", "ts_ns": prev + 1_000_000, "run_id": "rv214", "scenario": sname})
                            rows.append({"type": "static_wait_end", "ts_ns": prev + 11_000_000, "run_id": "rv214", "scenario": sname})
                    rows.append({"type": "frame", "ts_ns": cur, "dynamic": True, "run_id": "rv214", "scenario": sname})
                    if j in (60, 120, 240, 480):
                        rows.append({"type": "scene_event", "ts_ns": cur, "kind": "transition" if sname == "fast_forward_transitions" else "dialogue", "run_id": "rv214", "scenario": sname})
                end_ts = cur
            else:
                step = 33_333_333 if fps == 30 else dt60
                nf = 301 if fps == 30 else 601
                for j in range(nf):
                    ts = base + j * step
                    rows.append({"type": "frame", "ts_ns": ts, "dynamic": True, "run_id": "rv214", "scenario": sname})
                    if j and j % 50 == 0 and j < nf - 1:
                        rows.append({"type": "scene_event", "ts_ns": ts, "kind": "transition" if sname == "fast_forward_transitions" else "dialogue", "run_id": "rv214", "scenario": sname})
                end_ts = base + (nf - 1) * step
            cf_ms = 1350.0 if mode == "io_1350" else 8.0
            rows.append({"type": "io_stat", "ts_ns": end_ts, "createfile_wall_ms": cf_ms, "audio_underruns": 0, "run_id": "rv214", "scenario": sname})
            rows.append({"type": "window_end", "ts_ns": end_ts, "run_id": "rv214", "scenario": sname})
            order_map = {"window_start": 0, "window_end": 2}
            rows.sort(key=lambda r: (r["ts_ns"], order_map.get(r["type"], 1)))
            ep = cdir / f"{sname}.jsonl"
            ep.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            ev_paths[sname] = ep

        out_p = cdir / "perf_dual_profile.json"
        cpe.assemble_dual_profile_json(
            out_json=out_p,
            build_inputs_id="gp1-v214-perf",
            run_id="rv214",
            run_nonce="nv214",
            artifact_path=art_bin,
            module_sha256_map={"Game.exe": "a" * 64},
            dialogue_trace=traces["dialogue_steady"],
            dialogue_events=ev_paths["dialogue_steady"],
            dialogue_duration_sec=dur_decl,
            transitions_trace=traces["fast_forward_transitions"],
            transitions_events=ev_paths["fast_forward_transitions"],
            transitions_duration_sec=dur_decl,
            target_fps=fps,
        )
        return out_p

    ok_hb, rep_hb = cpb.verify_dual_profile(run_case("mid_hb", "mid_9s_hb", "mid_9s_paired_static"), policy_toml=policy)
    assert not ok_hb
    assert rep_hb["recomputed_scenarios"]["dialogue_steady"]["frame_coverage_status"] == "INVALID_MID_WINDOW_FRAME_GAP"

    ok_nohb, _ = cpb.verify_dual_profile(run_case("mid_nohb", "mid_9s_no_hb", "mid_9s_paired_static"), policy_toml=policy)
    assert not ok_nohb

    ok_tr, rep_tr = cpb.verify_dual_profile(run_case("mid_8tr", "mid_9s_paired_static", "mid_9s_8_transitions"), policy_toml=policy)
    assert not ok_tr
    assert rep_tr["recomputed_scenarios"]["fast_forward_transitions"]["presented_transition_events_count"] == 0

    ok_col, rep_col = cpb.verify_dual_profile(run_case("col_8tr", "clean", "collapsed_8_transitions_one_frame"), policy_toml=policy)
    assert not ok_col
    assert rep_col["recomputed_scenarios"]["fast_forward_transitions"]["presented_transition_events_count"] == 1

    ok_st, rep_st = cpb.verify_dual_profile(run_case("mid_static_ok", "mid_9s_paired_static", "mid_9s_paired_static"), policy_toml=policy)
    assert ok_st and rep_st["recomputed_scenarios"]["dialogue_steady"]["frame_coverage_status"] == "COMPLETE"

    ok_part, _ = cpb.verify_dual_profile(run_case("partial_static", "short_static_partial_stalls", "clean"), policy_toml=policy)
    assert not ok_part

    ok_60, _ = cpb.verify_dual_profile(run_case("clean_60", "clean", "clean", fps=60), policy_toml=policy)
    assert ok_60
    p_30 = run_case("clean_30", "clean", "clean", fps=30)
    ok_30, _ = cpb.verify_dual_profile(p_30, policy_toml=policy)
    ok_30_strict60, _ = cpb.verify_dual_profile(p_30, policy_toml=policy, require_60fps_tier=True)
    assert ok_30 and not ok_30_strict60

    for decl in (10.0, 12.0):
        ok_io, rep_io = cpb.verify_dual_profile(run_case(f"io_{int(decl)}", "io_1350", "clean", dur_decl=decl), policy_toml=policy)
        assert not ok_io
        assert abs(rep_io["recomputed_scenarios"]["dialogue_steady"]["createfile_ms_per_sec"] - 135.0) < 0.2

    return {
        "status": "PASS",
        "mid_9s_heartbeat_rejected": True,
        "mid_9s_8_transitions_presented_count": 0,
        "collapsed_8_transitions_single_frame_presented_count": 1,
        "paired_static_wait_9s_accepted": True,
        "fps_30_and_60_tiers_separated": True,
        "io_rate_measured_denominator_rejected": True,
    }


def _check_t03_backup_entities_and_manifest_contract(tmp: Path, javac_bin: str, java_bin: str, cc: str | None) -> dict:
    v213_mod = _load_mod("v213_stubs_for_v214", HUB_ROOT / "tools/audit/verify_v213_counterexamples.py")
    j_src = tmp / "t03_java_src"
    j_cls = tmp / "t03_java_cls"
    j_cls.mkdir(parents=True)
    v213_mod._write_minimal_java_stubs(j_src)
    (j_src / "org/galport/v213/V213JavaHarness.java").unlink(missing_ok=True)
    pkg_dir = j_src / "org/galport/v214"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    for j_name in ("DataProfile", "SaveBackup", "GameDataStore", "ImportProgress", "AppSession"):
        tpl = (HUB_ROOT / f"scaffold/mobile/android/java/{j_name}.java.template").read_text(encoding="utf-8")
        rendered = tpl.replace("__ANDROID_PACKAGE__", "org.galport.v214").replace("__GAME_ID_RAW__", "g")
        (pkg_dir / f"{j_name}.java").write_text(rendered, encoding="utf-8")

    (pkg_dir / "V214SaveHarness.java").write_text(
        r"""
package org.galport.v214;
import android.content.Context;
import android.net.Uri;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.Normalizer;
import java.util.*;
import java.util.zip.*;

public final class V214SaveHarness {
    private static File writeAssets(File base, String saveRootsJson) throws Exception {
        File assets = new File(base, "assets");
        File profDir = new File(assets, "profiles");
        profDir.mkdirs();
        String json = "{\"schema_version\":1,\"profile_id\":\"g\",\"entry_exe\":\"game.exe\","
            + "\"save_subpath\":\"Save\",\"save_roots\":" + saveRootsJson + ","
            + "\"files\":[{\"name\":\"game.exe\",\"bytes\":4,\"sha256\":\"" + "a".repeat(64) + "\",\"required\":true}]}";
        Files.write(new File(profDir, "g.json").toPath(), json.getBytes(StandardCharsets.UTF_8));
        return assets;
    }

    public static void main(String[] args) throws Exception {
        File base = new File(args[0]);

        // 1. Single NFC file round-trip
        File dSingle = new File(base, "single_nfc");
        File aSingle = writeAssets(dSingle, "[\"Save\"]");
        File sSingle = new File(dSingle, "c/files/userdata/g/Save");
        sSingle.mkdirs();
        Files.write(new File(sSingle, "\u00e9.dat").toPath(), "SINGLE_NFC_OK".getBytes(StandardCharsets.UTF_8));
        Context cSingle = new Context(new File(dSingle, "c"), aSingle, "g", "Save");
        File zSingle = new File(dSingle, "single.zip");
        if (SaveBackup.write(cSingle, new DataProfile(cSingle), Uri.fromFile(zSingle)) != 1) throw new AssertionError("single nfc export");
        File rSingleDir = new File(dSingle, "r");
        Context rSingle = new Context(rSingleDir, aSingle, "g", "Save");
        SaveBackup.restore(rSingle, new DataProfile(rSingle), Uri.fromFile(zSingle), true);
        if (!"SINGLE_NFC_OK".equals(Files.readString(new File(rSingleDir, "files/userdata/g/Save/\u00e9.dat").toPath())))
            throw new AssertionError("single nfc restore");

        // 2. Overlapping saveRoots ("Save" and "Save/sub") enumerating the exact same physical file -> deduplicate!
        File dOv = new File(base, "overlap");
        File aOv = writeAssets(dOv, "[\"Save\",\"Save/sub\"]");
        File sOv = new File(dOv, "c/files/userdata/g/Save/sub");
        sOv.mkdirs();
        Files.write(new File(sOv, "slot1.dat").toPath(), "SAME_INODE".getBytes(StandardCharsets.UTF_8));
        Context cOv = new Context(new File(dOv, "c"), aOv, "g", "Save");
        File zOv = new File(dOv, "ov.zip");
        if (SaveBackup.write(cOv, new DataProfile(cOv), Uri.fromFile(zOv)) != 1)
            throw new AssertionError("overlapping saveRoots must deduplicate same physical file");

        // 3. Direct collector entity-collision unit checks using two real distinct on-disk files (works on ALL host filesystems)
        File entA = new File(base, "ent_a.bin");
        File entB = new File(base, "ent_b.bin");
        Files.write(entA.toPath(), "A".getBytes(StandardCharsets.UTF_8));
        Files.write(entB.toPath(), "B".getBytes(StandardCharsets.UTF_8));
        List<File> outF = new ArrayList<>();
        List<String> outR = new ArrayList<>();
        Map<String, File> seen = new LinkedHashMap<>();
        String nfdRel = "Save/" + Normalizer.normalize("e\u0301.dat", Normalizer.Form.NFC);
        String nfcRel = "Save/" + Normalizer.normalize("\u00e9.dat", Normalizer.Form.NFC);
        SaveBackup.registerExportSaveCandidate(entA, nfdRel, outF, outR, seen);
        SaveBackup.registerExportSaveCandidate(entA, nfcRel, outF, outR, seen); // same physical file -> dedup
        if (outF.size() != 1) throw new AssertionError("same entity dedup failed");
        boolean nfcCollisionRejected = false;
        try {
            SaveBackup.registerExportSaveCandidate(entB, nfcRel, outF, outR, seen); // distinct physical file -> FAIL
        } catch (IOException expected) {
            nfcCollisionRejected = true;
        }
        if (!nfcCollisionRejected) throw new AssertionError("distinct NFC entities were not rejected");

        boolean caseCollisionRejected = false;
        SaveBackup.registerExportSaveCandidate(entA, "Save/SlotCase.dat", outF, outR, seen);
        try {
            SaveBackup.registerExportSaveCandidate(entB, "Save/slotcase.dat", outF, outR, seen);
        } catch (IOException expected) {
            caseCollisionRejected = true;
        }
        if (!caseCollisionRejected) throw new AssertionError("distinct case entities were not rejected");

        // 4. Real host filesystem probe for dual NFC and dual case siblings (honestly records host VFS capability!)
        File dFsNfc = new File(base, "fs_nfc");
        File aFsNfc = writeAssets(dFsNfc, "[\"Save\"]");
        File sFsNfc = new File(dFsNfc, "c/files/userdata/g/Save");
        sFsNfc.mkdirs();
        File f1 = new File(sFsNfc, "e\u0301.dat");
        File f2 = new File(sFsNfc, "\u00e9.dat");
        Files.write(f1.toPath(), "SRC_1".getBytes(StandardCharsets.UTF_8));
        Files.write(f2.toPath(), "SRC_2".getBytes(StandardCharsets.UTF_8));
        boolean hostSupportsDistinctNfc = !Files.isSameFile(f1.toPath(), f2.toPath());
        String hostNfcE2E = "HOST_FS_COALESCED_TO_SINGLE_INODE";
        if (hostSupportsDistinctNfc) {
            File zOld = new File(dFsNfc, "target.zip");
            Files.write(zOld.toPath(), "OLD_VALID_BACKUP".getBytes(StandardCharsets.UTF_8));
            Context cFs = new Context(new File(dFsNfc, "c"), aFsNfc, "g", "Save");
            try {
                SaveBackup.write(cFs, new DataProfile(cFs), Uri.fromFile(zOld));
                throw new AssertionError("host distinct NFC files must fail export");
            } catch (IOException expected) {
                if (!"OLD_VALID_BACKUP".equals(Files.readString(zOld.toPath()))) throw new AssertionError("old backup clobbered");
                if (!"SRC_1".equals(Files.readString(f1.toPath())) || !"SRC_2".equals(Files.readString(f2.toPath())))
                    throw new AssertionError("source files altered");
                hostNfcE2E = "END_TO_END_REJECTED_PRESERVING_BACKUP_AND_SOURCES";
            }
        }

        File dFsCase = new File(base, "fs_case");
        File aFsCase = writeAssets(dFsCase, "[\"Save\"]");
        File sFsCase = new File(dFsCase, "c/files/userdata/g/Save");
        sFsCase.mkdirs();
        File fc1 = new File(sFsCase, "SlotA.dat");
        File fc2 = new File(sFsCase, "slota.dat");
        Files.write(fc1.toPath(), "CASE_1".getBytes(StandardCharsets.UTF_8));
        Files.write(fc2.toPath(), "CASE_2".getBytes(StandardCharsets.UTF_8));
        boolean hostSupportsDistinctCase = !Files.isSameFile(fc1.toPath(), fc2.toPath());
        String hostCaseE2E = "HOST_FS_COALESCED_TO_SINGLE_INODE";
        if (hostSupportsDistinctCase) {
            File zOld = new File(dFsCase, "target.zip");
            Files.write(zOld.toPath(), "OLD_VALID_BACKUP".getBytes(StandardCharsets.UTF_8));
            Context cFs = new Context(new File(dFsCase, "c"), aFsCase, "g", "Save");
            try {
                SaveBackup.write(cFs, new DataProfile(cFs), Uri.fromFile(zOld));
                throw new AssertionError("host distinct case files must fail export");
            } catch (IOException expected) {
                if (!"OLD_VALID_BACKUP".equals(Files.readString(zOld.toPath()))) throw new AssertionError("old backup clobbered");
                hostCaseE2E = "END_TO_END_REJECTED_PRESERVING_BACKUP_AND_SOURCES";
            }
        }

        // 5. 32-segment pass & 33-segment rejection
        File dSeg32 = new File(base, "seg32");
        File aSeg32 = writeAssets(dSeg32, "[\"Save\"]");
        StringBuilder sb30 = new StringBuilder("Save");
        for (int i = 0; i < 30; i++) sb30.append("/d").append(i);
        File dir32 = new File(dSeg32, "c/files/userdata/g/" + sb30);
        dir32.mkdirs();
        Files.write(new File(dir32, "ok32.dat").toPath(), "SEG32_OK".getBytes(StandardCharsets.UTF_8));
        Context cSeg32 = new Context(new File(dSeg32, "c"), aSeg32, "g", "Save");
        File zSeg32 = new File(dSeg32, "seg32.zip");
        if (SaveBackup.write(cSeg32, new DataProfile(cSeg32), Uri.fromFile(zSeg32)) != 1) throw new AssertionError("32-seg export");
        Context rSeg32 = new Context(new File(dSeg32, "r"), aSeg32, "g", "Save");
        SaveBackup.restore(rSeg32, new DataProfile(rSeg32), Uri.fromFile(zSeg32), true);

        File dir33 = new File(dir32, "d30");
        dir33.mkdirs();
        Files.write(new File(dir33, "bad33.dat").toPath(), "SEG33_BAD".getBytes(StandardCharsets.UTF_8));
        byte[] beforeSeg32Zip = Files.readAllBytes(zSeg32.toPath());
        boolean seg33Rejected = false;
        try {
            SaveBackup.write(cSeg32, new DataProfile(cSeg32), Uri.fromFile(zSeg32));
        } catch (IOException expected) {
            seg33Rejected = true;
        }
        if (!seg33Rejected || !Arrays.equals(beforeSeg32Zip, Files.readAllBytes(zSeg32.toPath())))
            throw new AssertionError("33-segment save must fail preflight without clobbering existing backup");

        // 6. Manifest UTF-8 size contract: 100-file control, 1100-file (>1 MiB v2.1.3 counterexample), and >4 MiB preflight rejection
        String seg185 = "L".repeat(185);
        String seg55 = "s".repeat(55);
        String deepSub = seg185 + "/" + seg185 + "/" + seg185 + "/" + seg185 + "/" + seg55 + "/" + seg55 + "/g8";

        File d100 = new File(base, "m100");
        File a100 = writeAssets(d100, "[\"Save\"]");
        File s100 = new File(d100, "c/files/userdata/g/Save/" + deepSub);
        s100.mkdirs();
        for (int i = 0; i < 100; i++)
            Files.write(new File(s100, String.format("s_%04d.dat", i)).toPath(), "V".getBytes(StandardCharsets.UTF_8));
        Context c100 = new Context(new File(d100, "c"), a100, "g", "Save");
        File z100 = new File(d100, "b100.zip");
        SaveBackup.write(c100, new DataProfile(c100), Uri.fromFile(z100));
        Context r100 = new Context(new File(d100, "r"), a100, "g", "Save");
        SaveBackup.restore(r100, new DataProfile(r100), Uri.fromFile(z100), true);

        File d1100 = new File(base, "m1100");
        File a1100 = writeAssets(d1100, "[\"Save\"]");
        File s1100 = new File(d1100, "c/files/userdata/g/Save/" + deepSub);
        s1100.mkdirs();
        for (int i = 0; i < 1100; i++)
            Files.write(new File(s1100, String.format("s_%04d.dat", i)).toPath(), "V".getBytes(StandardCharsets.UTF_8));
        Context c1100 = new Context(new File(d1100, "c"), a1100, "g", "Save");
        File z1100 = new File(args[1]);
        SaveBackup.write(c1100, new DataProfile(c1100), Uri.fromFile(z1100));
        long m1100Bytes;
        try (ZipFile zf = new ZipFile(z1100)) {
            m1100Bytes = zf.getEntry("gp-save-manifest.json").getSize();
        }
        if (m1100Bytes <= 1048576L || m1100Bytes > SaveBackup.MAX_MANIFEST_UTF8_BYTES)
            throw new AssertionError("unexpected m1100 size: " + m1100Bytes);
        Context r1100 = new Context(new File(d1100, "r"), a1100, "g", "Save");
        SaveBackup.restore(r1100, new DataProfile(r1100), Uri.fromFile(z1100), true);

        // > 4 MiB manifest export preflight rejection (4090 files x ~940B rel path => > 4,194,304 B, <= 4094 entry cap)
        String seg225 = "M".repeat(225);
        String deepOver = seg225 + "/" + seg225 + "/" + seg225 + "/" + seg225 + "/k5/k6/k7";
        File dOver = new File(base, "mover");
        File aOver = writeAssets(dOver, "[\"Save\"]");
        File sOver = new File(dOver, "c/files/userdata/g/Save/" + deepOver);
        sOver.mkdirs();
        for (int i = 0; i < 4090; i++)
            Files.write(new File(sOver, String.format("f_%04d.dat", i)).toPath(), "X".getBytes(StandardCharsets.UTF_8));
        Context cOver = new Context(new File(dOver, "c"), aOver, "g", "Save");
        File zKeep = new File(dOver, "existing.zip");
        byte[] oldSentinel = "KEEP_EXISTING_BACKUP_INTACT".getBytes(StandardCharsets.UTF_8);
        Files.write(zKeep.toPath(), oldSentinel);
        boolean over4mExportRejected = false;
        try {
            SaveBackup.write(cOver, new DataProfile(cOver), Uri.fromFile(zKeep));
        } catch (IOException expected) {
            over4mExportRejected = true;
        }
        if (!over4mExportRejected || !Arrays.equals(oldSentinel, Files.readAllBytes(zKeep.toPath())))
            throw new AssertionError(">4 MiB manifest export must fail preflight preserving existing backup");

        System.out.println("{\"host_supports_distinct_nfc\":" + hostSupportsDistinctNfc
            + ",\"host_nfc_e2e\":\"" + hostNfcE2E + "\""
            + ",\"host_supports_distinct_case\":" + hostSupportsDistinctCase
            + ",\"host_case_e2e\":\"" + hostCaseE2E + "\""
            + ",\"collector_dual_entity_nfc_and_case_rejected\":true"
            + ",\"manifest_over_1mib_bytes\":" + m1100Bytes
            + ",\"manifest_over_4mib_export_preflight_rejected\":true}");
    }
}
""",
        encoding="utf-8",
    )
    subprocess.run(
        [javac_bin, "-Xlint:all", "-Werror", "-d", str(j_cls), *[str(p) for p in sorted(j_src.rglob("*.java"))]],
        check=True,
    )
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="gp4_") as short_td:
        short_p = Path(short_td)
        z1100_path = short_p / "z1100.zip"
        proc = subprocess.run(
            [java_bin, "-cp", str(j_cls), "org.galport.v214.V214SaveHarness", str(short_p / "j"), str(z1100_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        j_rep = json.loads(proc.stdout.strip())

        ios_xplat_status = "NOT_RUN"
        if platform.system() == "Darwin" and cc:
            proj = tmp / "t03_ios_proj"
            subprocess.run(_init_cmd(proj, game_id="g"), check=True, capture_output=True)
            ios_m = short_p / "ios_t03.m"
            ios_m.write_text(
                f"""
#import <Foundation/Foundation.h>
#include <sys/stat.h>
#import "Archive.h"

extern BOOL GPSaveRegisterExportCandidate(NSURL *item, const struct stat *cst, NSString *normRel,
                                          NSMutableArray<NSURL *> *urls, NSMutableArray<NSString *> *rels,
                                          NSMutableDictionary<NSString *, NSString *> *seenByAlias, NSError **error);

int main(void) {{
    @autoreleasepool {{
        NSFileManager *fm = NSFileManager.defaultManager;
        /* 1. Direct Foundation dual-entity NFC & case collision checks */
        NSURL *fA = [NSURL fileURLWithPath:@"{(short_p / 'fa.bin').as_posix()}"];
        NSURL *fB = [NSURL fileURLWithPath:@"{(short_p / 'fb.bin').as_posix()}"];
        [[@"A" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:fA atomically:YES];
        [[@"B" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:fB atomically:YES];
        struct stat stA, stB;
        if (lstat(fA.fileSystemRepresentation, &stA) != 0 || lstat(fB.fileSystemRepresentation, &stB) != 0) return 10;
        NSMutableArray<NSURL *> *urls = [NSMutableArray array];
        NSMutableArray<NSString *> *rels = [NSMutableArray array];
        NSMutableDictionary<NSString *, NSString *> *seen = [NSMutableDictionary dictionary];
        NSError *err = nil;
        NSString *nfcRel = [@"Save/e\\u0301.dat" precomposedStringWithCanonicalMapping];
        if (!GPSaveRegisterExportCandidate(fA, &stA, nfcRel, urls, rels, seen, &err)) return 11;
        if (!GPSaveRegisterExportCandidate(fA, &stA, @"Save/\\u00e9.dat", urls, rels, seen, &err)) return 12; /* same inode dedup */
        if (urls.count != 1) return 13;
        if (GPSaveRegisterExportCandidate(fB, &stB, @"Save/\\u00e9.dat", urls, rels, seen, &err)) return 14; /* distinct inode must fail */
        if (!GPSaveRegisterExportCandidate(fA, &stA, @"Save/SlotX.dat", urls, rels, seen, &err)) return 15;
        if (GPSaveRegisterExportCandidate(fB, &stB, @"Save/slotx.dat", urls, rels, seen, &err)) return 16;

        /* 2. Restore Android-exported >1 MiB (1100-file) manifest backup on iOS, then re-export from iOS! */
        NSURL *iosRoot = [NSURL fileURLWithPath:@"{(short_p / 'ios_r').as_posix()}"];
        [fm createDirectoryAtURL:iosRoot withIntermediateDirectories:YES attributes:nil error:NULL];
        NSString *msg = [GPSaveBackup importFrom:[NSURL fileURLWithPath:@"{z1100_path.as_posix()}"]
                                            into:iosRoot
                                       profileId:@"g"
                                     saveSubpath:@"Save"
                                       saveRoots:@[@"Save"]
                                   saveRootFiles:[NSSet set]
                                       overwrite:YES
                                           error:&err];
        if (!msg) return 20;
        NSURL *iosOutZip = [NSURL fileURLWithPath:@"{(short_p / 'ios_1100.zip').as_posix()}"];
        NSNumber *cnt = [GPSaveBackup exportFrom:iosRoot
                                       profileId:@"g"
                                     saveSubpath:@"Save"
                                       saveRoots:@[@"Save", @"Save"]
                                   saveRootFiles:[NSSet set]
                                              to:iosOutZip
                                           error:&err];
        if (!cnt || cnt.intValue != 1100) return 21;
        return 0;
    }}
}}
""",
                encoding="utf-8",
            )
            ios_bin = short_p / "ios_t03"
            subprocess.run(
                [
                    cc,
                    "-fobjc-arc",
                    f"-I{proj / 'ports/ios'}",
                    str(proj / "ports/ios/Archive.m"),
                    str(ios_m),
                    "-framework",
                    "Foundation",
                    "-lz",
                    "-o",
                    str(ios_bin),
                ],
                check=True,
            )
            subprocess.run([str(ios_bin)], check=True)
            ios_xplat_status = "HOST_PROBE_VERIFIED"

    j_rep["ios_foundation_and_bidirectional_1100_roundtrip"] = ios_xplat_status
    return j_rep


def _build_synthetic_ios_macho_with_cd(code_byte: int, cstr: bytes, data_val: int, sig_mode: str) -> bytes:
    page = 0x4000
    text_code = bytes([code_byte]) * 64
    cstr_padded = cstr + b"\x00" * ((16 - (len(cstr) % 16)) % 16 or 16)
    data_bytes = struct.pack("<Q", data_val) + b"\x00" * 24

    text_off = 0x0400
    cstr_off = text_off + len(text_code)
    data_off = page
    linkedit_off = page * 2
    pre_linkedit = b"SYMTAB00" * 4

    def pack_sect(sectname: bytes, segname: bytes, addr: int, size: int, offset: int, flags: int) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII",
            sectname.ljust(16, b"\x00"),
            segname.ljust(16, b"\x00"),
            addr,
            size,
            offset,
            4,
            0,
            0,
            flags,
            0,
            0,
            0,
        )

    def pack_seg(segname: bytes, vmaddr: int, vmsize: int, fileoff: int, filesize: int, maxp: int, initp: int, sects: list[bytes]) -> bytes:
        cmdsize = 72 + 80 * len(sects)
        hdr = struct.pack(
            "<II16sQQQQiiII",
            0x19,
            cmdsize,
            segname.ljust(16, b"\x00"),
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            maxp,
            initp,
            len(sects),
            0,
        )
        return hdr + b"".join(sects)

    s_text = pack_sect(b"__text", b"__TEXT", 0x100000000 + text_off, len(text_code), text_off, 0x80000400)
    s_cstr = pack_sect(b"__cstring", b"__TEXT", 0x100000000 + cstr_off, len(cstr_padded), cstr_off, 0x2)
    cmd_text = pack_seg(b"__TEXT", 0x100000000, page, 0, page, 5, 5, [s_text, s_cstr])
    s_data = pack_sect(b"__data", b"__DATA", 0x100000000 + data_off, len(data_bytes), data_off, 0x0)
    cmd_data = pack_seg(b"__DATA", 0x100000000 + data_off, page, data_off, page, 3, 3, [s_data])
    cmd_bv = struct.pack("<IIIIII", 0x32, 24, 2, 0x000F0000, 0x000F0000, 0)

    cs_off = linkedit_off + len(pre_linkedit)
    if sig_mode == "none":
        sig_blob = b""
    elif sig_mode == "placeholder":
        sig_blob = b"SYNTHETIC-NOT-A-CODESIGN-SIGNATURE\x00\x00"
    else:
        # Build a structurally valid CS_SuperBlob + CS_CodeDirectory (3 pages of 0x4000 covering 0..cs_off)
        ident = b"org.galport.synth\x00"
        ncode = (cs_off + page - 1) // page
        cd_hdr_len = 44 + len(ident)
        cd_len = cd_hdr_len + ncode * 32
        sb_len = 12 + 8 + cd_len
        sig_blob = b"\x00" * sb_len

    has_sig = len(sig_blob) > 0
    cs_sz = len(sig_blob)
    linkedit_filesz = len(pre_linkedit) + cs_sz
    linkedit_vmsz = ((linkedit_filesz + page - 1) // page) * page
    cmd_link = pack_seg(b"__LINKEDIT", 0x100000000 + linkedit_off, linkedit_vmsz, linkedit_off, linkedit_filesz, 1, 1, [])
    cmds = [cmd_text, cmd_data, cmd_link, cmd_bv]
    if has_sig:
        cmds.append(struct.pack("<IIII", 0x1D, 16, cs_off, cs_sz))
    cmds_blob = b"".join(cmds)
    mach_hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, len(cmds), len(cmds_blob), 0x00200085, 0)

    buf = bytearray(linkedit_off + linkedit_filesz)
    buf[0 : len(mach_hdr)] = mach_hdr
    buf[len(mach_hdr) : len(mach_hdr) + len(cmds_blob)] = cmds_blob
    buf[text_off : text_off + len(text_code)] = text_code
    buf[cstr_off : cstr_off + len(cstr_padded)] = cstr_padded
    buf[data_off : data_off + len(data_bytes)] = data_bytes
    buf[linkedit_off : linkedit_off + len(pre_linkedit)] = pre_linkedit

    if sig_mode in ("valid_cd", "corrupt_cd"):
        ident = b"org.galport.synth\x00"
        ncode = (cs_off + page - 1) // page
        hoff = 44 + len(ident)
        cd_len = hoff + ncode * 32
        sb_len = 20 + cd_len
        hashes = bytearray()
        for pidx in range(ncode):
            p0 = pidx * page
            p1 = min(p0 + page, cs_off)
            dg = bytearray(hashlib.sha256(bytes(buf[p0:p1])).digest())
            if sig_mode == "corrupt_cd" and pidx == 0:
                dg[0] ^= 0xFF
            hashes.extend(dg)
        cd = (
            struct.pack(">IIIIIIIIIBBBBI", 0xFADE0C02, cd_len, 0x20400, 0, hoff, 44, 0, ncode, cs_off, 32, 2, 0, 14, 0)
            + ident
            + bytes(hashes)
        )
        sb = struct.pack(">IIIII", 0xFADE0CC0, sb_len, 1, 0, 20) + cd
        buf[cs_off : cs_off + cs_sz] = sb
    elif has_sig:
        buf[cs_off : cs_off + cs_sz] = sig_blob

    return bytes(buf)


def _check_t04_ios_full_unsigned_invariant_lineage(tmp: Path, cc: str | None) -> dict:
    bid = _load_mod("bid_v214", HUB_ROOT / "tools/audit/build_identity.py")
    cpb = _load_mod("cpb_v214_t04", HUB_ROOT / "tools/audit/check_perf_baseline.py")
    proj = tmp / "t04_proj"
    subprocess.run(_init_cmd(proj), check=True, capture_output=True)
    snap = cpb._compute_mobile_identity_snapshot(proj)
    req_gates = (
        bid.MANDATORY_UNIVERSAL_GATES
        | bid.MANDATORY_PCRECOMP_GATES
        | {"L0.3_media", "L0.5_mobile_ux_contract", "device_install", "device_runtime", "device_lifecycle"}
    )

    ref_unsig = tmp / "Ref_unsig"
    ref_unsig.write_bytes(_build_synthetic_ios_macho_with_cd(0xC0, b"HELLO_100", 100, "none"))
    ref_insp = bid.inspect_target_binary_artifact(ref_unsig, "ios-arm64")
    ref_sha = sha256_file(ref_unsig)

    ev_dir = tmp / "ev_t04_struct"
    ev_dir.mkdir()
    (ev_dir / "mobile_ux_contract.json").write_text(
        json.dumps(
            {
                "mobile_ux": {
                    "build_inputs_id": snap["build_inputs_id"],
                    "verification_tiers": {
                        "ios_target_build": {
                            "status": "COMPILE_LINK_VERIFIED",
                            "link_scope": "full_engine_target",
                            "artifact_sha256": ref_sha,
                            "macho_text_section_sha256": ref_insp["macho_text_section_sha256"],
                            "macho_unsigned_invariant_sha256": ref_insp["macho_unsigned_invariant_sha256"],
                        }
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    plist_bytes = plistlib.dumps({"CFBundleSupportedPlatforms": ["iPhoneOS"], "UIDeviceFamily": [1, 2], "CFBundleExecutable": "Game"})

    def eval_ipa(tag: str, mach_bytes: bytes, ev_base: Path, u_sha: str, u_insp: dict) -> tuple[bool, list[str], dict]:
        bp = tmp / f"b_{tag}"
        bp.write_bytes(mach_bytes)
        ip = tmp / f"{tag}.ipa"
        with zipfile.ZipFile(ip, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("Payload/Game.app/Info.plist", plist_bytes)
            zf.write(bp, "Payload/Game.app/Game")
        ip_sha = sha256_file(ip)
        rdoc = {
            "schema_version": 2,
            "build_id": snap["build_inputs_id"],
            "build_inputs_id": snap["build_inputs_id"],
            "test_kind": "device",
            "gate_mode": "release",
            "platform": "ios-arm64",
            "artifact_sha256": ip_sha,
            "signing_lineage": {
                "unsigned_executable_sha256": u_sha,
                "signed_executable_sha256": sha256_file(bp),
                "macho_text_section_sha256": u_insp["macho_text_section_sha256"],
                "macho_unsigned_invariant_sha256": u_insp["macho_unsigned_invariant_sha256"],
            },
            "run_id": f"r-{tag}",
            "run_nonce": f"n-{tag}",
            "release_ready": True,
            "gates": [{"id": g, "status": "PASS", "reason": "ok", "command": ["chk"], "exit_code": 0, "evidence_files": []} for g in sorted(req_gates)],
        }
        errs = bid.validate_gate_result_dict(
            rdoc,
            require_release_ready=True,
            base_dir=ev_base,
            expected_build_id=snap["build_inputs_id"],
            expected_platform="ios-arm64",
            expected_artifact_sha256=ip_sha,
            game_toml_path=proj / "game.toml",
            artifact_path=ip,
        )
        return len(errs) == 0, errs, bid.inspect_target_binary_artifact(ip, "ios-arm64")

    # Portable structural matrix (note: on Darwin, /usr/bin/codesign --verify also checks ad-hoc CMS/SpecialSlots, so test both structural & real codesign)
    ok_exact, _, insp_exact = eval_ipa("s_exact", _build_synthetic_ios_macho_with_cd(0xC0, b"HELLO_100", 100, "none"), ev_dir, ref_sha, ref_insp)
    assert ok_exact and insp_exact["signature_verification_status"] == "UNSIGNED"

    ok_ph, _, insp_ph = eval_ipa("s_ph", _build_synthetic_ios_macho_with_cd(0xC0, b"HELLO_100", 100, "placeholder"), ev_dir, ref_sha, ref_insp)
    assert (not ok_ph) and insp_ph["signature_verification_status"] == "INVALID_SIGNATURE_STRUCTURE"

    ok_cor, _, insp_cor = eval_ipa("s_cor", _build_synthetic_ios_macho_with_cd(0xC0, b"HELLO_100", 100, "corrupt_cd"), ev_dir, ref_sha, ref_insp)
    assert (not ok_cor) and insp_cor["signature_verification_status"] == "INVALID_CODEDIRECTORY_HASH"

    ok_mut_both, _, _ = eval_ipa("s_mut_both", _build_synthetic_ios_macho_with_cd(0xC0, b"TAMPER_99", 999, "valid_cd"), ev_dir, ref_sha, ref_insp)
    assert not ok_mut_both

    ok_mut_cstr, _, _ = eval_ipa("s_mut_cstr", _build_synthetic_ios_macho_with_cd(0xC0, b"TAMPER_99", 100, "valid_cd"), ev_dir, ref_sha, ref_insp)
    assert not ok_mut_cstr

    ok_mut_data, _, _ = eval_ipa("s_mut_data", _build_synthetic_ios_macho_with_cd(0xC0, b"HELLO_100", 999, "valid_cd"), ev_dir, ref_sha, ref_insp)
    assert not ok_mut_data

    ok_mut_code, _, _ = eval_ipa("s_mut_code", _build_synthetic_ios_macho_with_cd(0xD4, b"HELLO_100", 100, "valid_cd"), ev_dir, ref_sha, ref_insp)
    assert not ok_mut_code

    apple_codesign_matrix = "NOT_RUN"
    vtool_bin = shutil.which("vtool")
    codesign_bin = shutil.which("codesign")
    if platform.system() == "Darwin" and cc and vtool_bin and codesign_bin:
        srcs = {
            "orig": 'const char *g_s = "HELLO_100"; int g_v = 100; int main(void) { return g_v + g_s[0]; }\n',
            "cstr_only": 'const char *g_s = "OTHER_100"; int g_v = 100; int main(void) { return g_v + g_s[0]; }\n',
            "data_only": 'const char *g_s = "HELLO_100"; int g_v = 999; int main(void) { return g_v + g_s[0]; }\n',
            "code_only": 'const char *g_s = "HELLO_100"; int g_v = 100; int main(void) { return g_v * 5 + g_s[0]; }\n',
        }
        built: dict[str, tuple[Path, Path]] = {}
        for k, code in srcs.items():
            cf = tmp / f"real_{k}.c"
            cf.write_text(code, encoding="utf-8")
            u = tmp / f"real_{k}_unsig"
            s = tmp / f"real_{k}_sig"
            subprocess.run([cc, "-arch", "arm64", "-O1", str(cf), "-o", str(u)], check=True)
            subprocess.run([vtool_bin, "-set-build-version", "ios", "15.0", "15.0", "-replace", "-output", str(u), str(u)], check=True)
            subprocess.run([codesign_bin, "--remove-signature", str(u)], check=True, capture_output=True)
            shutil.copy2(u, s)
            subprocess.run([codesign_bin, "-f", "-s", "-", str(s)], check=True, capture_output=True)
            built[k] = (u, s)

        u_orig, s_orig = built["orig"]
        u_orig_insp = bid.inspect_target_binary_artifact(u_orig, "ios-arm64")
        u_orig_sha = sha256_file(u_orig)
        ev_real = tmp / "ev_t04_real"
        ev_real.mkdir()
        (ev_real / "mobile_ux_contract.json").write_text(
            json.dumps(
                {
                    "mobile_ux": {
                        "build_inputs_id": snap["build_inputs_id"],
                        "verification_tiers": {
                            "ios_target_build": {
                                "status": "COMPILE_LINK_VERIFIED",
                                "link_scope": "full_engine_target",
                                "artifact_sha256": u_orig_sha,
                                "macho_text_section_sha256": u_orig_insp["macho_text_section_sha256"],
                                "macho_unsigned_invariant_sha256": u_orig_insp["macho_unsigned_invariant_sha256"],
                            }
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        ok_r_pos, errs_r_pos, insp_r_pos = eval_ipa("real_pos", s_orig.read_bytes(), ev_real, u_orig_sha, u_orig_insp)
        assert ok_r_pos and insp_r_pos["signature_verification_status"] == "CODESIGN_TOOL_VERIFIED", errs_r_pos

        for neg_k in ("cstr_only", "data_only", "code_only"):
            _, s_neg = built[neg_k]
            ok_neg, _, _ = eval_ipa(f"real_{neg_k}", s_neg.read_bytes(), ev_real, u_orig_sha, u_orig_insp)
            assert not ok_neg, f"Expected real codesigned {neg_k} mutation to be rejected!"
        apple_codesign_matrix = "FORMAT_FIXTURE_AND_CODESIGN_VERIFIED (vtool platform-tag fixture + real /usr/bin/codesign; not an iOS UIKit SDK target compile)"

    return {
        "structural_lineage_matrix": "PASS",
        "apple_codesign_lineage_matrix": apple_codesign_matrix,
    }


def _check_t05_checklist_exact_template_protection(tmp: Path) -> dict:
    # Test clean manifest, poisoned legacy manifest, same-line [x] + note, body edit without extra lines,
    # 3 consecutive --force rounds, dry-run zero writes, migrate-identity conflict zero writes,
    # --overwrite-modified reset, and untouched legacy 8-item checklist upgrade!
    for mode in ("clean_manifest", "poisoned_legacy_manifest", "body_word_edit_poisoned"):
        pdir = tmp / f"t05_{mode}"
        subprocess.run(_init_cmd(pdir, slug="t05s", game_id="t05_g", app_id="org.example.t05"), check=True, capture_output=True)
        cl = pdir / "docs/PORTING_CHECKLIST.md"
        ga = pdir / "ports/android/app/src/main/java/org/example/t05/GameActivity.java"
        unmanaged = pdir / "ports/android/app/src/main/java/org/example/t05/CustomHelper.java"
        unmanaged.write_text("package org.example.t05;\npublic final class CustomHelper {}\n", encoding="utf-8")
        ga.write_text(ga.read_text(encoding="utf-8") + "\n// T05_CUSTOM_GA\n", encoding="utf-8")

        orig_cl = cl.read_text(encoding="utf-8")
        orig_line_cnt = orig_cl.count("\n")
        if mode == "body_word_edit_poisoned":
            edited_cl = orig_cl.replace("首次提升", "首次提升（已完成本地核验）", 1)
        else:
            edited_cl = orig_cl.replace("- [ ] **Step 0**", "- [x] **Step 0** [LOCAL_AUDIT_DONE]", 1)
        assert edited_cl != orig_cl and edited_cl.count("\n") == orig_line_cnt
        cl.write_text(edited_cl, encoding="utf-8")

        if "poisoned" in mode:
            sm_p = pdir / "config/scaffold_manifest.json"
            sm = json.loads(sm_p.read_text(encoding="utf-8"))
            sm["scaffold_version"] = "2.1.2"
            sm.pop("digest_semantics", None)
            for ent in sm["managed_files"]:
                ent.pop("template_sha256", None)
                fp = pdir / ent["path"]
                if fp.is_file():
                    ent["sha256"] = sha256_file(fp)
            sm_p.write_text(json.dumps(sm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        snap_before_dry = {p.relative_to(pdir).as_posix(): sha256_file(p) for p in pdir.rglob("*") if p.is_file()}
        dry = subprocess.run(
            [*_init_cmd(pdir, slug="t05s", game_id="t05_g", app_id="org.example.t05"), "--force", "--dry-run", "--diff"],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "PRESERVE_USER_FILE       docs/PORTING_CHECKLIST.md" in dry.stdout
        snap_after_dry = {p.relative_to(pdir).as_posix(): sha256_file(p) for p in pdir.rglob("*") if p.is_file()}
        assert snap_before_dry == snap_after_dry, "--dry-run wrote to disk!"

        for _ in range(3):
            subprocess.run([*_init_cmd(pdir, slug="t05s", game_id="t05_g", app_id="org.example.t05"), "--force"], check=True, capture_output=True)
        assert cl.read_text(encoding="utf-8") == edited_cl
        assert "// T05_CUSTOM_GA" in ga.read_text(encoding="utf-8")
        assert unmanaged.is_file()

        snap_before_mig = {p.relative_to(pdir).as_posix(): sha256_file(p) for p in pdir.rglob("*") if p.is_file()}
        mig = subprocess.run(
            [*_init_cmd(pdir, slug="t05s2", game_id="t05_g2", app_id="org.example.t05b"), "--force", "--migrate-identity"],
            capture_output=True,
            text=True,
        )
        assert mig.returncode != 0
        snap_after_mig = {p.relative_to(pdir).as_posix(): sha256_file(p) for p in pdir.rglob("*") if p.is_file()}
        assert snap_before_mig == snap_after_mig, "Failed --migrate-identity conflict mutated files!"

        # Explicit --overwrite-modified resets checklist to clean template
        subprocess.run(
            [*_init_cmd(pdir, slug="t05s", game_id="t05_g", app_id="org.example.t05"), "--force", "--overwrite-modified"],
            check=True,
            capture_output=True,
        )
        assert cl.read_text(encoding="utf-8") != edited_cl and "- [ ] **Step 0**" in cl.read_text(encoding="utf-8")

    # Untouched historical v2.1.2 blank checklist (8 quick-bar items + legacy manifest) MUST upgrade cleanly!
    ipp_mod = _load_mod("ipp_v214_t05", HUB_ROOT / "tools/init_port_project.py")
    cur_sv = ipp_mod.SCAFFOLD_VERSION
    cur_rv = ipp_mod.SHARED_RUNTIME_VERSION
    p_blank = tmp / "t05_untouched_legacy"
    subprocess.run(_init_cmd(p_blank, slug="t05u", game_id="t05_u", app_id="org.example.t05u"), check=True, capture_output=True)
    cl_u = p_blank / "docs/PORTING_CHECKLIST.md"
    legacy_blank = (
        cl_u.read_text(encoding="utf-8")
        .replace(f"脚手架版本 `{cur_sv}`，共享运行时 `{cur_rv}`", "脚手架版本 `2.1.2`，共享运行时 `2.1.2`")
        .replace("右上角 9 项快捷栏", "右上角 8 项快捷栏")
        .replace(str(HUB_ROOT), "/tmp/historical_galport_hub")
    )
    cl_u.write_text(legacy_blank, encoding="utf-8")
    sm_u_p = p_blank / "config/scaffold_manifest.json"
    sm_u = json.loads(sm_u_p.read_text(encoding="utf-8"))
    sm_u["scaffold_version"] = "2.1.2"
    sm_u.pop("digest_semantics", None)
    for ent in sm_u["managed_files"]:
        ent.pop("template_sha256", None)
        fp = p_blank / ent["path"]
        if fp.is_file():
            ent["sha256"] = sha256_file(fp)
    sm_u_p.write_text(json.dumps(sm_u, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    subprocess.run([*_init_cmd(p_blank, slug="t05u", game_id="t05_u", app_id="org.example.t05u"), "--force"], check=True, capture_output=True)
    upgraded_txt = cl_u.read_text(encoding="utf-8")
    assert f"脚手架版本 `{cur_sv}`" in upgraded_txt and "右上角 9 项快捷栏" in upgraded_txt

    return {
        "status": "PASS",
        "clean_and_poisoned_same_line_edit_preserved_3_rounds": True,
        "body_edit_same_line_count_preserved": True,
        "dry_run_and_migration_conflict_zero_writes": True,
        "explicit_overwrite_modified_resets": True,
        "untouched_legacy_v212_checklist_upgraded": True,
    }


def _check_t06_linux_header_and_template_propagation(tmp: Path) -> dict:
    v213_txt = (HUB_ROOT / "tools/audit/verify_v213_counterexamples.py").read_text(encoding="utf-8")
    idx = v213_txt.index('t04_c = tmp / "t04_workers.c"')
    hdr_block = v213_txt[idx : idx + 500]
    assert "#if !defined(__APPLE__)\n#include <sys/syscall.h>\n#endif" in hdr_block

    bid = _load_mod("bid_v214_t06", HUB_ROOT / "tools/audit/build_identity.py")
    p_fresh = tmp / "t06_fresh"
    subprocess.run(_init_cmd(p_fresh, slug="t06f", game_id="t06_f", app_id="org.example.t06f"), check=True, capture_output=True)
    assert "GP_STATIC_WORKER_LEASE_SLOTS" in (p_fresh / "ports/android/android_entry.c").read_text(encoding="utf-8")
    assert "MAX_MANIFEST_UTF8_BYTES" in (p_fresh / "ports/android/app/src/main/java/org/example/t06f/SaveBackup.java").read_text(encoding="utf-8")
    assert "kMaxSaveManifestBytes" in (p_fresh / "ports/ios/Archive.m").read_text(encoding="utf-8")
    assert "max_dialogue_active_frame_gap_ms" in (p_fresh / "config/perf_policy.toml").read_text(encoding="utf-8")
    assert "macho_unsigned_invariant_sha256" in (p_fresh / "tools/audit/build_identity.py").read_text(encoding="utf-8")

    bid_before = bid.compute_build_id(game_toml=p_fresh / "game.toml", project_root=p_fresh)["build_inputs_id"]
    ae_p = p_fresh / "ports/android/android_entry.c"
    ae_p.write_text(ae_p.read_text(encoding="utf-8") + "\n/* local bridge tweak */\n", encoding="utf-8")
    bid_after = bid.compute_build_id(game_toml=p_fresh / "game.toml", project_root=p_fresh)["build_inputs_id"]
    assert bid_before != bid_after, "Mutating execution input must invalidate old build_inputs_id"

    return {
        "status": "PASS",
        "v213_t04_fixture_has_non_apple_sys_syscall_h": True,
        "v214_templates_propagated_to_generated_project": True,
        "source_change_invalidates_old_build_inputs_id": True,
    }


def run_all_checks() -> dict:
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang")
    javac_bin = shutil.which("javac")
    java_bin = shutil.which("java")
    if not cc or not javac_bin or not java_bin:
        raise RuntimeError("cc/clang and javac/java are required for verify_v214_counterexamples.py")

    with tempfile.TemporaryDirectory(prefix="gp-v214-verify-") as td:
        tmp = Path(td)
        results = {
            "T01_decoupled_worker_leases_and_cleanup_order": _check_t01_worker_leases_and_cleanup(tmp, cc),
            "T02_mid_window_active_frame_gap_and_transitions": _check_t02_mid_window_frame_gap_and_transitions(tmp),
            "T03_save_entity_mapping_and_manifest_contract": _check_t03_backup_entities_and_manifest_contract(tmp, javac_bin, java_bin, cc),
            "T04_ios_unsigned_invariant_and_signature_tiers": _check_t04_ios_full_unsigned_invariant_lineage(tmp, cc),
            "T05_exact_porting_checklist_template_protection": _check_t05_checklist_exact_template_protection(tmp),
            "T06_portable_headers_and_template_propagation": _check_t06_linux_header_and_template_propagation(tmp),
        }
    return {
        "schema_version": 1,
        "suite": "verify_v214_counterexamples",
        "version": "2.1.4",
        "host_platform": f"{platform.system().lower()}-{platform.machine().lower()}",
        "results": results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json-out", type=Path, help="Optional JSON summary output path")
    args = ap.parse_args()
    rep = run_all_checks()
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"ok    verify_v214_counterexamples: all T01-T06 checks verified ({list(rep['results'].keys())})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
