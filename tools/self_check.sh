#!/usr/bin/env bash
# Self-verification & negative-regression test suite for GalPort (v2.1.7).
# Run this after every tool, runtime, or scaffold update to verify fail-closed contracts.
set -euo pipefail
unset PYTHONOPTIMIZE
export PYTHONDONTWRITEBYTECODE=1

HUB="$(cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/gp-hub-selfcheck.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

HOST_PLATFORM="$(python3 -c 'import platform; print(f"{platform.system().lower()}-{platform.machine().lower()}")')"
HOST_SUMMARY="$(uname -s)-$(uname -m)"
UNICORN_STATUS="$(python3 -c 'import importlib.util; print("AVAILABLE" if importlib.util.find_spec("unicorn") else "NOT_INSTALLED")')"

expect_fail() {
    local desc="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        echo "FAIL: expected non-zero exit for: $desc" >&2
        exit 1
    fi
}

echo "=== [1/9] Python AST & shell syntax checks ==="
python3 -B -c '
import ast, pathlib, sys
for p in sys.argv[1:]:
    ast.parse(pathlib.Path(p).read_text(encoding="utf-8"), filename=p)
' \
    "$HUB/tools/retro.py" \
    "$HUB/tools/audit/test_reviewed_fixes.py" \
    "$HUB/tools/audit/test_launcher_modes.py" \
    "$HUB/tools/audit/test_hub_workflow.py" \
    "$HUB/tools/init_port_project.py" \
    "$HUB/tools/audit/audit_traps.py" \
    "$HUB/tools/audit/audit_discovery.py" \
    "$HUB/tools/audit/coverage_report.py" \
    "$HUB/tools/audit/analyze_liveness.py" \
    "$HUB/tools/audit/check_host_generic.py" \
    "$HUB/tools/audit/check_perf_baseline.py" \
    "$HUB/tools/audit/build_identity.py" \
    "$HUB/tools/audit/verify_lifted_fixture.py" \
    "$HUB/tools/audit/verify_v212_counterexamples.py" \
    "$HUB/tools/audit/verify_v213_counterexamples.py" \
    "$HUB/tools/audit/verify_v214_counterexamples.py" \
    "$HUB/tools/audit/verify_v215_counterexamples.py" \
    "$HUB/tools/audit/verify_readonly_engine_targets.py" \
    "$HUB/tools/audit/check_backflow_status.py" \
    "$HUB/tools/perf/collect_perf_evidence.py" \
    "$HUB/tools/distribution/baseline_guard.py" \
    "$HUB/tools/distribution/build_offline_pack.py" \
    "$HUB/tools/mobile/verify_engine_apk.py" \
    "$HUB/tools/mobile/prepare_launcher_assets.py" \
    "$HUB/tools/mobile/sync_mobile_config.py"
sh -n "$HUB/tools/mobile/package_ios_ipa.sh"
bash -n "$HUB/scaffold/templates/test_runtime.template.sh"
bash -n "$HUB/scaffold/templates/test_engine_gates.template.sh"
echo "ok    all Python & shell scripts parsed cleanly"

echo "=== [2/9] Initializer multi-context escaping, identity consistency (V10) & managed upgrade protection ==="
DEMO="$TMP/demo_port"
TRICKY_EXE='Game$((1+2))`uname`'"'"'测试.exe'
TRICKY_TITLE='测试 "Galgame" $HOME \path'
python3 "$HUB/tools/init_port_project.py" \
    --dest "$DEMO" --with-pcrecomp \
    --project-slug "demo" \
    --game-id "demo_vn" \
    --display-title "$TRICKY_TITLE" \
    --exe-name "$TRICKY_EXE" \
    --save-subpath 'Brand\Sub/Save' \
    --width 1280 --height 720

python3 "$DEMO/tools/audit/check_host_generic.py" \
    --config "$DEMO/config/host_generic_rules.json" \
    --root "$DEMO"

# Verify TOML & JSON preserve exact literal characters
python3 -B - "$DEMO" "$TRICKY_EXE" "$TRICKY_TITLE" <<'PY'
import json, pathlib, sys, tomllib
demo, want_exe, want_title = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
gt = tomllib.loads((demo / "game.toml").read_text(encoding="utf-8"))
pj = json.loads((demo / "config/project.json").read_text(encoding="utf-8"))
assert gt["entry"]["exe_name"] == want_exe, gt["entry"]["exe_name"]
assert gt["display_title"] == want_title, gt["display_title"]
assert gt["save_subpath"] == "Brand/Sub/Save", gt["save_subpath"]
assert gt["capabilities"]["has_audio_video"] is True
assert gt["capabilities"]["has_mobile_launcher"] is True
assert gt["capabilities"]["dialogue_font_scale"] is False
assert gt["launcher"]["style"] == "cute_scrapbook" and gt["launcher"]["show_hd_hero"] is True
assert gt["touch"]["single_tap"] == "lmb" and gt["touch"]["two_finger_tap"] == "rmb"
assert gt["touch"]["vertical_drag"] == "mouse_wheel"
assert gt["touch"]["swipe_left_action"] == "save" and gt["touch"]["swipe_right_action"] == "load"
assert gt["quick_bar"]["actions"] == ["auto", "skip", "confirm", "context_menu", "save", "load", "settings", "return_title", "quit_game"]
assert pj["exe_name"] == want_exe and pj["display_title"] == want_title
PY

# Verify mobile Cute Launcher XML escaping, HD Hero v2 manifest gate, UX contract (UX01-UX09 + host probes), javac/NDK/iOS syntax, transactional save restore & Shift_JIS/0x7075 parity
python3 -B - "$HUB" "$DEMO" "$TMP" <<'PY'
import hashlib, json, pathlib, shutil, struct, subprocess, sys, xml.etree.ElementTree as ET, zipfile, zlib

hub, demo, tmp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])

# 1. Android XML validity under tricky title characters, generated UX config & JNI _1 mangling
ET.fromstring((demo / "ports/android/app/src/main/res/values/strings.xml").read_text(encoding="utf-8"))
ET.fromstring((demo / "ports/android/app/src/main/res/values/gp_ux_generated.xml").read_text(encoding="utf-8"))
ET.fromstring((demo / "ports/android/app/src/main/AndroidManifest.xml").read_text(encoding="utf-8"))
assert (demo / "config/generated_ux_config.h").is_file(), "Missing generated_ux_config.h"
ae_txt = (demo / "ports/android/android_entry.c").read_text(encoding="utf-8")
assert "Java_org_galport_demo_1vn_GameActivity_" in ae_txt, "JNI underscore _1 mangling missing"

# 2. HD Hero extractor: reject blurry 320x180 thumbnail, accept 1280x720 HD key visual, single packaging path + v2 SHA-256 manifest
def make_png(w, h):
    raw = b"".join(b"\x00" + (b"\xff\xe5\xec\xff" * w) for _ in range(h))
    def ck(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + ck(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)) + ck(b"IDAT", zlib.compress(raw, 1)) + ck(b"IEND", b"")

low_img = tmp / "low_thumb.png"; low_img.write_bytes(make_png(320, 180))
hd_bytes = make_png(1280, 720)
hd_img = tmp / "hd_hero.png"; hd_img.write_bytes(hd_bytes)
r_low = subprocess.run([sys.executable, str(demo / "tools/mobile/prepare_launcher_assets.py"),
                        "--project-root", str(demo), "--source-image", str(low_img)], capture_output=True)
assert r_low.returncode != 0, "Blurry <800x450 thumbnail must be rejected by default"
subprocess.run([sys.executable, str(demo / "tools/mobile/prepare_launcher_assets.py"),
                "--project-root", str(demo), "--source-image", str(hd_img)], check=True)
assert (demo / "ports/android/app/src/main/assets/launcher_hero.png").is_file()
assert not (demo / "ports/android/app/src/main/res/drawable-nodpi/launcher_hero.png").exists(), "Redundant drawable-nodpi copy must not be packaged"
assert (demo / "ports/ios/Resources/launcher_hero@3x.png").is_file()
art_man = json.loads((demo / "config/launcher_art_manifest.json").read_text(encoding="utf-8"))
assert art_man["schema_version"] == 2 and art_man["sha256"] == hashlib.sha256(hd_bytes).hexdigest(), art_man

# 3. Mobile UX contract positive (--compile-mobile-probes) + negative checks (missing '设置' & config drift)
ux_json = tmp / "ux_rep.json"
subprocess.run([sys.executable, str(demo / "tools/audit/check_perf_baseline.py"),
                "--check-mobile-ux", str(demo), "--compile-mobile-probes", "--json-out", str(ux_json)],
               check=True)
ux_rep = json.loads(ux_json.read_text(encoding="utf-8"))["mobile_ux"]
assert ux_rep["verification_tiers"]["host_probes"] == "HOST_PROBE_VERIFIED", ux_rep
assert ux_rep["verification_tiers"]["android_target_build"]["status"] != "COMPILE_LINK_VERIFIED", ux_rep
assert ux_rep["verification_tiers"]["ios_target_build"]["status"] != "COMPILE_LINK_VERIFIED", ux_rep
assert ux_rep["verification_tiers"]["device_functional"] == "NOT_RUN", ux_rep

ga_file = demo / "ports/android/app/src/main/java/org/galport/demo_vn/GameActivity.java"
orig_ga = ga_file.read_text(encoding="utf-8")
ga_file.write_text(orig_ga.replace('"设置"', '"缺失设置"'), encoding="utf-8")
r_ux_bad = subprocess.run([sys.executable, str(demo / "tools/audit/check_perf_baseline.py"),
                           "--check-mobile-ux", str(demo)], capture_output=True)
assert r_ux_bad.returncode != 0, "Missing '设置' among the 9 quick-bar actions must fail --check-mobile-ux"
ga_file.write_text(orig_ga, encoding="utf-8")

for ux_file, token, gate in (
    (ga_file.with_name("MainActivity.java"), "profile.originalJaExe : profile.entryExe", "UX08"),
    (demo / "ports/ios/Launcher.m", "action:@selector(wakeQuickBar)", "UX09"),
):
    previous = ux_file.read_text(encoding="utf-8")
    assert token in previous
    ux_file.write_text(previous.replace(token, "missing"), encoding="utf-8")
    broken = subprocess.run([sys.executable, str(demo / "tools/audit/check_perf_baseline.py"),
                             "--check-mobile-ux", str(demo)], capture_output=True, text=True)
    assert broken.returncode != 0 and gate in broken.stdout + broken.stderr, gate
    ux_file.write_text(previous, encoding="utf-8")

gen_hdr = demo / "config/generated_ux_config.h"
orig_hdr = gen_hdr.read_text(encoding="utf-8")
gen_hdr.write_text(orig_hdr + "\n/* unsynced manual drift */\n", encoding="utf-8")
r_drift = subprocess.run([sys.executable, str(demo / "tools/audit/check_perf_baseline.py"),
                          "--check-mobile-ux", str(demo)], capture_output=True)
assert r_drift.returncode != 0, "Unsynced generated_ux_config.h drift must fail UX01"
gen_hdr.write_text(orig_hdr, encoding="utf-8")

# 4. Real javac -Werror, Android NDK -Werror, iOS SDK clang -Werror (when SDKs exist on host)
sdk_platforms = pathlib.Path.home() / "Library/Android/sdk/platforms"
android_jars = sorted(sdk_platforms.glob("android-*/android.jar")) if sdk_platforms.is_dir() else []
if shutil.which("javac") and android_jars:
    sdl_stub = tmp / "sdl_java/org/libsdl/app/SDLActivity.java"
    sdl_stub.parent.mkdir(parents=True, exist_ok=True)
    sdl_stub.write_text(
        "package org.libsdl.app;\nimport android.app.Activity;\nimport android.view.View;\nimport android.view.ViewGroup;\n"
        "public class SDLActivity extends Activity { protected static View mSurface; protected static ViewGroup mLayout;"
        " protected static boolean mBrokenLibraries; protected void loadLibraries() {}"
        " protected String[] getArguments(){ return new String[0]; } }\n", encoding="utf-8")
    j_files = [str(sdl_stub)] + [str(p) for p in sorted((demo / "ports/android/app/src/main/java").rglob("*.java"))]
    cls_out = tmp / "java_cls"; cls_out.mkdir(exist_ok=True)
    subprocess.run(["javac", "-Xlint:all,-deprecation,-options", "-Werror", "-cp", str(android_jars[-1]), "-d", str(cls_out), *j_files], check=True)

ndk_root = pathlib.Path.home() / "Library/Android/sdk/ndk"
ndk_clangs = sorted(ndk_root.glob("*/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android28-clang")) if ndk_root.is_dir() else []
if ndk_clangs:
    sdl_c = tmp / "sdl_c_inc/SDL2"; sdl_c.mkdir(parents=True, exist_ok=True)
    (sdl_c / "SDL.h").write_text("#pragma once\n", encoding="utf-8")
    subprocess.run([str(ndk_clangs[-1]), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    f"-I{sdl_c.parent}", f"-I{demo / 'config'}",
                    f"-I{hub / 'tools/pcrecomp/runtime/win32hle'}", f"-I{hub / 'tools/pcrecomp/runtime/recomp32'}",
                    "-c", str(demo / "ports/android/android_entry.c"), "-o", str(tmp / "ae.o")], check=True)

if shutil.which("xcrun"):
    r_ios = subprocess.run(["xcrun", "--sdk", "iphonesimulator", "--show-sdk-path"], capture_output=True, text=True)
    if r_ios.returncode == 0 and r_ios.stdout.strip():
        ios_sdk = r_ios.stdout.strip()
        ios_sdl = tmp / "ios_sdl/SDL2"; ios_sdl.mkdir(parents=True, exist_ok=True)
        (ios_sdl / "SDL.h").write_text(
            '#pragma once\ntypedef int SDL_bool;\n#define SDL_TRUE 1\n#define SDL_FALSE 0\ntypedef struct SDL_Window SDL_Window;\n'
            '#define SDL_HINT_ORIENTATIONS "1"\n#define SDL_HINT_RENDER_DRIVER "2"\n#define SDL_HINT_RENDER_VSYNC "3"\n'
            '#define SDL_HINT_TOUCH_MOUSE_EVENTS "4"\n#define SDL_HINT_MOUSE_TOUCH_EVENTS "5"\n#define SDL_HINT_IOS_HIDE_HOME_INDICATOR "6"\n'
            'int SDL_SetHint(const char *n, const char *v);\n', encoding="utf-8")
        (ios_sdl / "SDL_main.h").write_text('#pragma once\nint SDL_UIKitRunApp(int c, char *v[], int (*f)(int, char **));\n', encoding="utf-8")
        (ios_sdl / "SDL_syswm.h").write_text(
            '#pragma once\n#import <UIKit/UIKit.h>\ntypedef struct { int major, minor, patch; } SDL_version;\n'
            '#define SDL_VERSION(x) do { (x)->major = 2; } while (0)\n#define SDL_SYSWM_UIKIT 5\n'
            'typedef struct { SDL_version version; int subsystem; struct { struct { UIWindow *window; } uikit; } info; } SDL_SysWMinfo;\n'
            'SDL_bool SDL_GetWindowWMInfo(SDL_Window *w, SDL_SysWMinfo *i);\n', encoding="utf-8")
        for m_name in ("Archive.m", "GameData.m", "Launcher.m"):
            subprocess.run(["xcrun", "--sdk", "iphonesimulator", "clang", "-fsyntax-only", "-fobjc-arc",
                            "-Wall", "-Wextra", "-Werror", "-target", "arm64-apple-ios16.0-simulator", "-isysroot", ios_sdk,
                            f"-I{demo / 'ports/ios'}", f"-I{demo / 'config'}", f"-I{ios_sdl.parent}",
                            f"-I{hub / 'tools/pcrecomp/runtime/win32hle'}", f"-I{hub / 'tools/pcrecomp/runtime/recomp32'}",
                            str(demo / "ports/ios" / m_name)], check=True)

# 5. Cross-language Python build_offline_pack.py -> Java AES/CTR/NoPadding .pak decryption parity
if shutil.which("javac") and shutil.which("java"):
    pak_src_dir = tmp / "pak_parity_game"; pak_src_dir.mkdir(exist_ok=True)
    payload = b"CuteScrapbookLauncherEncryptedPakParityPayload!" * 64
    (pak_src_dir / "Game.exe").write_bytes(payload)
    prof_path = tmp / "pak_parity_prof.json"
    prof_path.write_text(
        '{"schema_version":1,"profile_id":"demo_vn","title":"T","entry_exe":"Game.exe","files":['
        f'{{"name":"Game.exe","bytes":{len(payload)},"sha256":"{hashlib.sha256(payload).hexdigest()}","required":true}}'
        ']}', encoding="utf-8")
    pak_out = tmp / "demo_vn.pak"
    subprocess.run([sys.executable, str(hub / "tools/distribution/build_offline_pack.py"),
                    "--game-dir", str(pak_src_dir), "--profile", str(prof_path),
                    "--key-material", "gp-offline-pack-v1:demo_vn", "--pak-only", str(pak_out)], check=True)
    j_probe = tmp / "PakVerifyProbe.java"
    j_probe.write_text("""
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.zip.*;
import javax.crypto.*;
import javax.crypto.spec.*;
public class PakVerifyProbe {
    public static void main(String[] args) throws Exception {
        byte[] raw = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(args[0]));
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] key32 = sha.digest("gp-offline-pack-v1:demo_vn".getBytes(StandardCharsets.UTF_8));
        sha.reset();
        sha.update(key32);
        sha.update("gp-pak-tag-v1:".getBytes(StandardCharsets.UTF_8));
        sha.update(raw, 0, 12);
        byte[] tag = sha.digest();
        for (int i = 0; i < 12; i++) if (raw[12 + i] != tag[i]) throw new RuntimeException("tag mismatch");
        byte[] iv16 = new byte[16];
        System.arraycopy(raw, 0, iv16, 0, 12);
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new IvParameterSpec(iv16));
        try (ZipInputStream z = new ZipInputStream(new CipherInputStream(new ByteArrayInputStream(raw, 24, raw.length - 24), c))) {
            ZipEntry e;
            while ((e = z.getNextEntry()) != null) {
                if (e.getName().endsWith("Game.exe")) {
                    byte[] got = z.readAllBytes();
                    MessageDigest s2 = MessageDigest.getInstance("SHA-256");
                    byte[] dg = s2.digest(got);
                    StringBuilder sb = new StringBuilder();
                    for (byte b : dg) sb.append(String.format("%02x", b));
                    if (!sb.toString().equals(args[1])) throw new RuntimeException("sha256 mismatch");
                    return;
                }
            }
        }
        throw new RuntimeException("Game.exe not found in decrypted .pak");
    }
}
""", encoding="utf-8")
    subprocess.run(["javac", str(j_probe)], check=True)
    subprocess.run(["java", "-cp", str(tmp), "PakVerifyProbe", str(pak_out), hashlib.sha256(payload).hexdigest()], check=True)
PY

# Verify rendered C config compiles under -Wall -Wextra -Werror and preserves exact bytes
cat > "$TMP/c_escape_check.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include "gp_game_config.h"
int main(int argc, char **argv) {
    const gp_game_config_t *c = gp_active_game_config();
    if (argc != 3) return 2;
    if (strcmp(c->default_exe, argv[1]) != 0) {
        fprintf(stderr, "C exe mismatch: %s != %s\n", c->default_exe, argv[1]);
        return 1;
    }
    if (strcmp(c->display_title, argv[2]) != 0) {
        fprintf(stderr, "C title mismatch: %s != %s\n", c->display_title, argv[2]);
        return 1;
    }
    return 0;
}
EOF
mkdir -p "$TMP/min_rt_inc"
cat > "$TMP/min_rt_inc/recomp_types.h" <<'EOF'
#include <stdint.h>
__attribute__((unused)) static uint32_t g_eax, g_flag_k, g_flag_a, g_flag_b, g_flag_cf, g_esp;
#define FK_TEST 1u
EOF
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
    -I"$TMP/min_rt_inc" -I"$DEMO/src/demo_runtime" -I"$DEMO/config" \
    "$DEMO/src/demo_runtime/games/gp_game_config.c" "$TMP/c_escape_check.c" \
    -o "$TMP/c_escape_check"
"$TMP/c_escape_check" "$TRICKY_EXE" "$TRICKY_TITLE"

# Must-fail initializer inputs
expect_fail "path traversal exe-name" python3 "$HUB/tools/init_port_project.py" \
    --dest "$TMP/bad1" --project-slug demo --game-id demo --display-title T --exe-name "../Game.exe"
expect_fail "path traversal save-subpath" python3 "$HUB/tools/init_port_project.py" \
    --dest "$TMP/bad2" --project-slug demo --game-id demo --display-title T --exe-name "Game.exe" --save-subpath "../Save"
expect_fail "invalid resolution" python3 "$HUB/tools/init_port_project.py" \
    --dest "$TMP/bad3" --project-slug demo --game-id demo --display-title T --exe-name "Game.exe" --width 0

# V10: alpha project upgraded with beta identity under plain --force MUST fail upfront with ZERO partial writes
ID_MIG="$TMP/id_mig_port"
python3 "$HUB/tools/init_port_project.py" --dest "$ID_MIG" --project-slug demo \
    --game-id alpha --display-title "Alpha" --exe-name "Alpha.exe" >/dev/null
python3 -B - "$HUB/tools/init_port_project.py" "$ID_MIG" <<'PY'
import hashlib, json, pathlib, subprocess, sys
tool, dest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
snap_before = {p.relative_to(dest).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob("*") if p.is_file()}
r = subprocess.run([sys.executable, str(tool), "--dest", str(dest), "--project-slug", "demo",
                    "--game-id", "beta", "--display-title", "Beta", "--exe-name", "Beta.exe", "--force"],
                   capture_output=True, text=True)
assert r.returncode != 0, "Expected mixed-identity --force rejection"
snap_after = {p.relative_to(dest).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob("*") if p.is_file()}
assert snap_before == snap_after, "Rejected mixed-identity --force mutated files!"
r2 = subprocess.run([sys.executable, str(tool), "--dest", str(dest), "--project-slug", "demo",
                     "--game-id", "beta", "--display-title", "Beta", "--exe-name", "Beta.exe", "--force", "--migrate-identity"],
                    capture_output=True, text=True, check=True)
pj = json.loads((dest / "config/project.json").read_text(encoding="utf-8"))
sm = json.loads((dest / "config/scaffold_manifest.json").read_text(encoding="utf-8"))
sh_txt = (dest / "scripts/test_runtime.sh").read_text(encoding="utf-8")
assert pj["game_id"] == "beta" and sm["game_id"] == "beta" and "GAME_ID='beta'" in sh_txt and "DEFAULT_EXE_NAME='Beta.exe'" in sh_txt

# T10: Java keyword bijective package mapping (class -> kw_class, kw_class -> kw__class, gp_class -> gp_class) & migration safety
kw_dir = dest.parent / "kw_mig_probe"
subprocess.run([sys.executable, str(tool), "--dest", str(kw_dir), "--project-slug", "demo",
                "--game-id", "class", "--display-title", "K1", "--exe-name", "A.exe"],
               check=True, capture_output=True)
assert json.loads((kw_dir / "config/project.json").read_text(encoding="utf-8"))["app_id"] == "org.galport.kw_class"
subprocess.run([sys.executable, str(tool), "--dest", str(kw_dir), "--project-slug", "demo",
                "--game-id", "gp_class", "--display-title", "K2", "--exe-name", "A.exe", "--force", "--migrate-identity"],
               check=True, capture_output=True)
assert json.loads((kw_dir / "config/project.json").read_text(encoding="utf-8"))["app_id"] == "org.galport.gp_class"
assert len(list((kw_dir / "ports/android/app/src/main/java").rglob("*.java"))) == 11
PY

# Managed-file protection: preserve user-customized gp_game_config.c & reject clobbering edited shared tool
printf '\n/* user local note */\n' >> "$DEMO/src/demo_runtime/games/gp_game_config.c"
python3 "$HUB/tools/init_port_project.py" --dest "$DEMO" --project-slug demo --game-id demo_vn \
    --display-title "$TRICKY_TITLE" --exe-name "$TRICKY_EXE" --force >/dev/null
grep -q "user local note" "$DEMO/src/demo_runtime/games/gp_game_config.c"

printf '\n# local edit to shared tool\n' >> "$DEMO/tools/audit/audit_traps.py"
expect_fail "refuse clobbering locally modified shared tool without --overwrite-modified" \
    python3 "$HUB/tools/init_port_project.py" --dest "$DEMO" --project-slug demo --game-id demo_vn \
    --display-title "$TRICKY_TITLE" --exe-name "$TRICKY_EXE" --force
python3 "$HUB/tools/init_port_project.py" --dest "$DEMO" --project-slug demo --game-id demo_vn \
    --display-title "$TRICKY_TITLE" --exe-name "$TRICKY_EXE" --force --overwrite-modified >/dev/null

# Verify golden performance runtime source signatures, #if 0 / comment spoof rejection, LTPO check, and v2 raw-trace dual-profile contracts
python3 -B - "$HUB" "$TMP" <<'PY'
import copy, hashlib, importlib.util, json, pathlib, shutil, sys

hub, tmp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])

def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

cpb = load_mod("cpb", hub / "tools/audit/check_perf_baseline.py")
cpe = load_mod("cpe", hub / "tools/perf/collect_perf_evidence.py")

# 1. Positive source signature check on HUB -> SOURCE_SIGNATURE_PRESENT (never claims functional verification without probes)
ok, rep = cpb.check_runtime_source_signatures(hub)
assert ok and rep["verification_kind"] == "SOURCE_SIGNATURE_PRESENT", rep

# 2. Seed lightweight mock tree via symlinks + test comment spoof, #if 0 preprocessor wrap, and Android LTPO 30Hz FIXED_SOURCE
seed = tmp / "perf_sig_probe"
(seed / "tools/pcrecomp/runtime/win32hle").mkdir(parents=True)
(seed / "tools/pcrecomp/runtime/recomp32").mkdir(parents=True)
for fn in ("hle_path.c", "kernel32_ext.c", "guest_mem.c", "present.c", "user32.c", "wsock32.c", "dsound.c", "host_lite.c", "win32hle.h"):
    shutil.copy2(hub / "tools/pcrecomp/runtime/win32hle" / fn, seed / "tools/pcrecomp/runtime/win32hle" / fn)
shutil.copy2(hub / "tools/pcrecomp/runtime/recomp32/recomp_types.h", seed / "tools/pcrecomp/runtime/recomp32/recomp_types.h")
assert cpb.check_runtime_source_signatures(seed)[0]

hp = seed / "tools/pcrecomp/runtime/win32hle/hle_path.c"
orig_hp = hp.read_text(encoding="utf-8")
hp.write_text(orig_hp.replace("#define DIR_CACHE 256", "#define DIR_CACHE 16 /* #define DIR_CACHE 256 */"), encoding="utf-8")
assert not cpb.check_runtime_source_signatures(seed)[0], "Comment spoof must fail"
hp.write_text("#if 0\n" + orig_hp + "\n#endif\n", encoding="utf-8")
assert not cpb.check_runtime_source_signatures(seed)[0], "#if 0 wrapped file must fail"
hp.write_text(orig_hp, encoding="utf-8")

assert not cpb.check_runtime_source_signatures(seed, require_android=True)[0], "Missing ports/android must fail under --require-android"
(seed / "ports/android").mkdir(parents=True)
jav = seed / "ports/android/Activity.java"
jav.write_text("class A { void f(android.view.Surface s){ s.setFrameRate(30.0f, android.view.Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE); } }\n", encoding="utf-8")
assert not cpb.check_runtime_source_signatures(seed, require_android=True)[0], "LTPO 30Hz FIXED_SOURCE must fail"
jav.write_text("class A { void f(android.view.Surface s, android.os.PerformanceHintManager m){ s.setFrameRate(60.0f, android.view.Surface.FRAME_RATE_COMPATIBILITY_DEFAULT); } }\n", encoding="utf-8")
assert cpb.check_runtime_source_signatures(seed, require_android=True)[0]

# 3. Assemble valid schema_version=3 raw-trace-bound perf_dual_profile.json via real collector (with monotonic window + explicit static wait)
pdir = tmp / "perf_v3"
pdir.mkdir(parents=True)
art_bin = pdir / "game_bin"; art_bin.write_bytes(b"\xCF\xFA\xED\xFEperf-bin")
art_sha = cpb.sha256_file(art_bin)
mod_sha = "a" * 64

def write_v3_events(ev_path, *, idx, sname, dur_sec, extra_stall_ms=0, add_static_wait=True):
    rows = []
    t0 = 1_000_000_000 * idx
    t_ns = t0
    rows.append(json.dumps({"type": "window_start", "ts_ns": t_ns, "run_id": "run-perf-1", "scenario": sname}))
    for f_i in range(60):
        dt_ns = 16_600_000 + (extra_stall_ms * 1_000_000 if (1 <= f_i <= 8) else 0)
        t_ns += dt_ns
        rows.append(json.dumps({"type": "frame", "ts_ns": t_ns, "dynamic": True, "run_id": "run-perf-1", "scenario": sname}))
        if f_i in (5, 14, 23, 32, 41, 50):
            rows.append(json.dumps({"type": "scene_event", "ts_ns": t_ns, "kind": "transition" if sname == "fast_forward_transitions" else "dialogue", "run_id": "run-perf-1", "scenario": sname}))
    target_end = t0 + int(round(dur_sec * 1_000_000_000))
    if add_static_wait and target_end > t_ns:
        rows.append(json.dumps({"type": "static_wait_start", "ts_ns": t_ns, "run_id": "run-perf-1", "scenario": sname}))
        t_ns = target_end
        rows.append(json.dumps({"type": "static_wait_end", "ts_ns": t_ns, "run_id": "run-perf-1", "scenario": sname}))
        rows.append(json.dumps({"type": "frame", "ts_ns": t_ns, "dynamic": True, "run_id": "run-perf-1", "scenario": sname}))
    rows.append(json.dumps({"type": "io_stat", "ts_ns": t_ns, "createfile_wall_ms": 18.5 + idx, "run_id": "run-perf-1", "scenario": sname}))
    rows.append(json.dumps({"type": "window_end", "ts_ns": t_ns, "run_id": "run-perf-1", "scenario": sname}))
    ev_path.write_text("\n".join(rows) + "\n", encoding="utf-8")

for idx, sname in enumerate(("dialogue_steady", "fast_forward_transitions"), 1):
    tr_txt = (
        f"Analysis of sampling game_bin (pid {1000+idx}) every 1 millisecond\n"
        f"Call graph:\n"
        f"    12000 Thread_{2000+idx}: Main Thread\n"
        f"    + 12000 guest_thread_main  (in game_bin)\n"
        f"    +   11800 recomp_host_run  (in game_bin)\n"
        f"    +   120 __psynch_mutexwait  (in libsystem_kernel.dylib)\n"
    )
    (pdir / f"{sname}.sample.txt").write_text(tr_txt, encoding="utf-8")
    write_v3_events(pdir / f"{sname}.events.jsonl", idx=idx, sname=sname, dur_sec=(12.0 if idx == 1 else 14.0))

sh_log = pdir / "shadow.log"; sh_log.write_text("shadow verify ok\n", encoding="utf-8")
nk = {
    "registered_count": 1,
    "production_trace_excludes_dual_run": True,
    "shadow_verify_artifact_sha256": art_sha,
    "shadow_verify_log_path": "shadow.log",
    "shadow_verify_log_sha256": cpb.sha256_file(sh_log),
    "kernels": [{
        "symbol": "accel_blend", "rva": "0x00401000", "module_sha256": mod_sha,
        "status": "VERIFIED_HIT", "reference_calls": 64, "optimized_calls": 64,
        "boundary_corpus_cases": 64, "verify_fail_count": 0,
        "input_digest_sha256": "b" * 64, "output_digest_sha256": "c" * 64,
    }],
}
prof_ok = pdir / "perf_dual_profile.json"
cpe.assemble_dual_profile_json(
    out_json=prof_ok, build_inputs_id="gp1-perf", run_id="run-perf-1", run_nonce="nonce-123",
    artifact_path=art_bin, module_sha256_map={"Game.exe": mod_sha},
    dialogue_trace=pdir / "dialogue_steady.sample.txt", dialogue_events=pdir / "dialogue_steady.events.jsonl", dialogue_duration_sec=12.0,
    transitions_trace=pdir / "fast_forward_transitions.sample.txt", transitions_events=pdir / "fast_forward_transitions.events.jsonl", transitions_duration_sec=14.0,
    native_kernels=nk,
)
ok_v3, rep_v3 = cpb.verify_dual_profile(
    prof_ok, expected_build_id="gp1-perf", expected_run_id="run-perf-1",
    expected_nonce="nonce-123", expected_artifact_sha256=art_sha,
)
assert ok_v3 and rep_v3["schema_version"] == 3, rep_v3

# T04 Negative checks: schema_version<=2 rejected; +200ms/+1000ms/+3000ms stalls NEVER dropped; short 0.98s span claiming 12s rejected!
for stall_ms, add_wait in ((200, True), (1000, True), (3000, False), (0, False)):
    bad_ev = pdir / f"bad_ev_{stall_ms}_{int(add_wait)}.jsonl"
    write_v3_events(bad_ev, idx=1, sname="dialogue_steady", dur_sec=12.0, extra_stall_ms=stall_ms, add_static_wait=add_wait)
    bad_prof = pdir / f"bad_prof_{stall_ms}_{int(add_wait)}.json"
    cpe.assemble_dual_profile_json(
        out_json=bad_prof, build_inputs_id="gp1-perf", run_id="run-perf-1", run_nonce="nonce-123",
        artifact_path=art_bin, module_sha256_map={"Game.exe": mod_sha},
        dialogue_trace=pdir / "dialogue_steady.sample.txt", dialogue_events=bad_ev, dialogue_duration_sec=12.0,
        transitions_trace=pdir / "fast_forward_transitions.sample.txt", transitions_events=pdir / "fast_forward_transitions.events.jsonl", transitions_duration_sec=14.0,
        native_kernels=nk,
    )
    assert not cpb.verify_dual_profile(bad_prof, expected_build_id="gp1-perf", expected_run_id="run-perf-1", expected_nonce="nonce-123")[0], (
        f"Expected T04 failure for stall_ms={stall_ms}, add_wait={add_wait}"
    )

# 4. P0-2 Negative matrix: v1/v2 rejected, NaN/Inf/bool/dup-key, copied trace SHA, FUSE storm, registered overrides skipped, verify_fail!=0
v1_old = pdir / "v1_old.json"; v1_old.write_text(json.dumps({"schema_version": 1, "build_inputs_id": "gp1-perf"}), encoding="utf-8")
assert not cpb.verify_dual_profile(v1_old)[0], "v1 summary-only profile must fail"
v2_old = copy.deepcopy(json.loads(prof_ok.read_text(encoding="utf-8"))); v2_old["schema_version"] = 2
v2_p = pdir / "v2_old.json"; v2_p.write_text(json.dumps(v2_old), encoding="utf-8")
assert not cpb.verify_dual_profile(v2_p)[0], "v2 profile must fail without v3 monotonic window re-sampling"

nan_p = pdir / "nan.json"; nan_p.write_text('{"schema_version": 3, "x": NaN}', encoding="utf-8")
assert not cpb.verify_dual_profile(nan_p)[0], "NaN must fail strict JSON"
dup_p = pdir / "dup.json"; dup_p.write_text('{"schema_version": 3, "run_id": "a", "run_id": "b"}', encoding="utf-8")
assert not cpb.verify_dual_profile(dup_p)[0], "Duplicate JSON keys must fail"

base_doc = json.loads(prof_ok.read_text(encoding="utf-8"))
for tag, mut_fn in [
    ("missing_trans", lambda d: d["scenarios"].pop("fast_forward_transitions")),
    ("copied_trace", lambda d: d["scenarios"]["fast_forward_transitions"]["profiler"].update(d["scenarios"]["dialogue_steady"]["profiler"])),
    ("bool_frames", lambda d: d["scenarios"]["dialogue_steady"]["frame_and_progression"].__setitem__("frames_shown", True)),
    ("fuse_storm", lambda d: d["scenarios"]["fast_forward_transitions"].__setitem__("createfile_wall_ms", 4500.0)),
    ("verify_fail", lambda d: d["native_kernels"]["kernels"][0].__setitem__("verify_fail_count", 1)),
    ("zero_hits", lambda d: d["native_kernels"]["kernels"][0].update({"status": "UNHIT", "reason": "none"})),
]:
    bad_d = copy.deepcopy(base_doc)
    mut_fn(bad_d)
    bp = pdir / f"bad_{tag}.json"
    bp.write_text(json.dumps(bad_d), encoding="utf-8")
    assert not cpb.verify_dual_profile(bp)[0], f"Expected failure for {tag}"

# Project with overrides_manifest.json > 0 MUST reject registered_count=0
(seed / "config").mkdir(parents=True, exist_ok=True)
(seed / "config/overrides_manifest.json").write_text(json.dumps({"overrides": [{"symbol": "k1", "rva": "0x1000"}]}), encoding="utf-8")
skip_nk = copy.deepcopy(base_doc)
skip_nk["native_kernels"] = {"registered_count": 0}
skip_p = pdir / "bad_skip_nk.json"; skip_p.write_text(json.dumps(skip_nk), encoding="utf-8")
assert not cpb.verify_dual_profile(skip_p, project_root=seed)[0], "registered_count=0 must fail when project registers overrides"
PY

echo "ok    initializer multi-context escaping, V10 identity protection, managed upgrade & check_perf_baseline verified"
python3 "$HUB/tools/audit/verify_v212_counterexamples.py" --json-out "$TMP/v212_counterexamples_report.json"
python3 "$HUB/tools/audit/verify_v213_counterexamples.py" --json-out "$TMP/v213_counterexamples_report.json"
python3 "$HUB/tools/audit/verify_v214_counterexamples.py" --json-out "$TMP/v214_counterexamples_report.json"
python3 "$HUB/tools/audit/verify_v215_counterexamples.py" --json-out "$TMP/v215_counterexamples_report.json"

echo "=== [3/9] F01 / V01 / V02 Strict runtime gate (stale evidence, nonce, mandatory PASS, capability N/A, artifact_sha256) ==="
# 1. Default strict mode on empty project MUST fail with rc=2 (never exit 0!)
set +e
TRACE_OUT="$(bash -x "$DEMO/scripts/test_runtime.sh" --run-id strict-empty 2>&1)"
STRICT_EMPTY_RC=$?
set -e
if [ "$STRICT_EMPTY_RC" -ne 2 ]; then
    echo "FAIL: empty project strict gate expected rc=2, got rc=$STRICT_EMPTY_RC" >&2
    exit 1
fi
if printf '%s\n' "$TRACE_OUT" | grep -q 'Game3'; then
    echo "FAIL: shell arithmetic expansion corrupted literal filename in test_runtime.sh" >&2
    exit 1
fi
python3 "$HUB/tools/audit/build_identity.py" validate-result \
    "$DEMO/re_out/demo_vn/evidence/strict-empty/result.json"

# 2. Bootstrap mode MUST exit 3 (NOT_RUN, release_ready=false)
set +e
bash "$DEMO/scripts/test_runtime.sh" --bootstrap --run-id boot-check >/dev/null 2>&1
BOOT_RC=$?
set -e
if [ "$BOOT_RC" -ne 3 ]; then
    echo "FAIL: bootstrap gate expected rc=3, got rc=$BOOT_RC" >&2
    exit 1
fi
python3 -B - "$DEMO/re_out/demo_vn/evidence/boot-check/result.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert d["test_kind"] == "bootstrap" and d["release_ready"] is False, d
statuses = {g["id"]: g["status"] for g in d["gates"]}
assert statuses["L0.5_host_generic_purity"] == "PASS", statuses
assert statuses["L1_L5_engine_gates"] == "NOT_RUN", statuses
PY

# 3. Build a complete synthetic project fixture to test empty-hook rejection, 3-tier modes (--bootstrap/--functional/--release), AND synthetic pass
SYN="$TMP/syn_port"
python3 "$HUB/tools/init_port_project.py" \
    --dest "$SYN" --project-slug "syn" --game-id "syn_vn" \
    --display-title "Synthetic Gate Fixture" --exe-name "SynGame.exe" >/dev/null
mkdir -p "$SYN/syn_vn" "$SYN/re_out/syn_vn/gen2" "$SYN/tools/pcrecomp/runtime/win32hle" "$SYN/tools/pcrecomp/runtime/recomp32"
ln -sf "$HUB/tools/pcrecomp/runtime/recomp32/recomp_types.h" "$SYN/tools/pcrecomp/runtime/recomp32/recomp_types.h"
ln -sf "$HUB/tools/pcrecomp/runtime/native32" "$SYN/tools/pcrecomp/runtime/native32"
ln -sf "$HUB/tools/pcrecomp/runtime/win32hle/win32hle.h" "$SYN/tools/pcrecomp/runtime/win32hle/win32hle.h"
for hle_c in hle_path.c kernel32_ext.c guest_mem.c present.c user32.c wsock32.c dsound.c host_lite.c; do
    ln -sf "$HUB/tools/pcrecomp/runtime/win32hle/$hle_c" "$SYN/tools/pcrecomp/runtime/win32hle/$hle_c"
done
python3 -B - "$SYN/syn_vn/SynGame.exe" <<'PY'
import pathlib, struct, sys
pe = bytearray(0x600)
pe[0:2] = b"MZ"
struct.pack_into("<I", pe, 0x3C, 0x80)
pe[0x80:0x84] = b"PE\x00\x00"
struct.pack_into("<HHIIIHH", pe, 0x84, 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
struct.pack_into("<H", pe, 0x98, 0x010B)
struct.pack_into("<I", pe, 0x98 + 16, 0x1000)
struct.pack_into("<I", pe, 0x98 + 28, 0x00400000)
struct.pack_into("<I", pe, 0x98 + 56, 0x2000)
sec = 0x98 + 0xE0
pe[sec:sec+8] = b".text\x00\x00\x00"
struct.pack_into("<IIIIIIHHI", pe, sec + 8, 0x20, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
pe[0x200:0x210] = b"\x55\x89\xE5\xB8\x01\x00\x00\x00\x5D\xC3" + b"\xCC" * 6
pathlib.Path(sys.argv[1]).write_bytes(bytes(pe))
PY
python3 "$SYN/tools/distribution/baseline_guard.py" create "$SYN/syn_vn" \
    --out "$SYN/re_out/syn_vn/baseline_manifest.json" >/dev/null
cat > "$SYN/re_out/syn_vn/functions.json" <<'EOF'
[{"address": "0x00401000", "size": 10, "num_instructions": 5, "is_thunk": false}]
EOF
cat > "$SYN/re_out/syn_vn/gen2/recomp_0000.c" <<'EOF'
void sub_00401000(void) {
    /* 0x00401000: push ebp */
    /* 0x00401009: ret */
}
EOF
cat > "$SYN/re_out/syn_vn/gen2/recomp_dispatch.c" <<'EOF'
{ 0x00401000u, sub_00401000 },
EOF
cat > "$SYN/tools/pcrecomp/runtime/win32hle/build_selftests.sh" <<EOF
#!/bin/sh
set -eu
OUT_D="\$(mktemp -d "\${TMPDIR:-/tmp}/hle-selftests.XXXXXX")"
CACHE_D="$TMP/syn_hle_cache"
echo "Selftest outputs: \$OUT_D"
if [ -f "\$CACHE_D/core.a" ] && [ -f "\$CACHE_D/selftest_support.o" ]; then
    cp "\$CACHE_D/core.a" "\$OUT_D/core.a"
    cp "\$CACHE_D/selftest_support.o" "\$OUT_D/selftest_support.o"
    exit 0
fi
mkdir -p "\$CACHE_D"
cat > "\$OUT_D/core.c" <<'CEOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define RECOMP_RESOLVE_CACHE 64
#include "recomp_types.h"
ptrdiff_t g_mem_base = 0;
uint32_t g_eax, g_ebx, g_ecx, g_edx, g_esi, g_edi, g_ebp, g_esp;
double g_st[8]; int g_fp_top; uint16_t g_fpu_cw;
uint32_t g_cf, g_cur_func;
recomp_ring_ent g_enter_ring[RECOMP_RING_N]; unsigned g_enter_ring_pos;
uint32_t g_icall_trace[ICALL_TRACE_SIZE], g_icall_from[ICALL_TRACE_SIZE];
uint32_t g_icall_trace_idx, g_icall_count, g_icall_thiscall;
recomp_func_t (*hle_manual_override_fn)(uint32_t va) = NULL;
int win32hle_kernel32 = 1, win32hle_kernel32_ext = 2;
static uint8_t g_arena[0x100000];
static uint32_t g_bump = 0x10000u;
static int g_ev_sig = 0;
static char g_r_drive[512];
void *hle_ptr(uint32_t va) { return va ? (void *)(g_arena + va) : NULL; }
uint32_t hle_va(const void *p) { return p ? (uint32_t)((const uint8_t *)p - g_arena) : 0u; }
uint32_t hle_va_bad(const void *p) { (void)p; return 0u; }
void hle_mem_init(void) { g_mem_base = (ptrdiff_t)(uintptr_t)g_arena; memset(g_arena, 0, sizeof g_arena); }
void *hle_alloc(uint32_t n) { uint32_t o = g_bump; g_bump += (n + 15u) & ~15u; memset(g_arena + o, 0, n); return g_arena + o; }
void win32hle_register(int *m) { (void)m; }
void hle_set_drive(char c, const char *p) { (void)c; snprintf(g_r_drive, sizeof g_r_drive, "%s", p); }
recomp_func_t recomp_lookup_manual(uint32_t va) { return hle_manual_override_fn ? hle_manual_override_fn(va) : NULL; }
recomp_func_t recomp_lookup(uint32_t va) {
    for (uint32_t i = 0; i < recomp_dispatch_count; i++)
        if (recomp_dispatch_table[i].address == va) return recomp_dispatch_table[i].func;
    return NULL;
}
#define SYN_MEM32(va) (*(uint32_t *)hle_ptr((uint32_t)(va)))
static uint32_t g_cur_shim = 0;
static void run_shim(void) {
    uint32_t a0 = SYN_MEM32(g_esp + 4u), a1 = SYN_MEM32(g_esp + 8u), a2 = SYN_MEM32(g_esp + 12u), a3 = SYN_MEM32(g_esp + 16u);
    if (g_cur_shim == 1) { g_eax = hle_va(hle_alloc(a1)); g_esp += 20u; }
    else if (g_cur_shim == 2) { g_eax = 1u; g_esp += 16u; }
    else if (g_cur_shim >= 3 && g_cur_shim <= 6) { g_eax = 1u; g_esp += 8u; }
    else if (g_cur_shim == 7) { g_ev_sig = (int)a2; g_eax = 0x104u; g_esp += 20u; }
    else if (g_cur_shim == 8) { g_eax = g_ev_sig ? 0u : 0x102u; g_esp += 12u; }
    else if (g_cur_shim == 9) { g_ev_sig = 1; g_eax = 1u; g_esp += 8u; }
    else if (g_cur_shim == 10) { g_ev_sig = 0; g_eax = 1u; g_esp += 8u; }
    else if (g_cur_shim == 11) { g_eax = 1u; g_esp += 8u; }
    else if (g_cur_shim == 12) {
        const char *rel = (const char *)hle_ptr(a0);
        char tmp[256]; snprintf(tmp, sizeof tmp, "R:\\\\%s", rel);
        uint32_t len = (uint32_t)strlen(tmp);
        if (a1 <= len) { g_eax = len + 1u; }
        else {
            char *dst = (char *)hle_ptr(a2); strcpy(dst, tmp);
            const char *slash = strrchr(dst, '\\\\');
            if (a3) SYN_MEM32(a3) = hle_va(slash ? slash + 1 : dst);
            g_eax = len;
        }
        g_esp += 20u;
    }
}
uint32_t hle_resolve(const char *name) {
    static const char *names[] = {"", "VirtualAlloc", "VirtualFree", "InitializeCriticalSection",
        "EnterCriticalSection", "LeaveCriticalSection", "TryEnterCriticalSection", "CreateEventA",
        "WaitForSingleObject", "SetEvent", "ResetEvent", "CloseHandle", "GetFullPathNameA", "DeleteCriticalSection"};
    for (uint32_t i = 1; i < sizeof(names)/sizeof(names[0]); i++)
        if (strcmp(names[i], name) == 0) return 0x7F000000u + (i == 13 ? 3u : i) * 16u;
    return 0u;
}
recomp_func_t recomp_lookup_import(uint32_t va) {
    if (va < 0x7F000010u) return NULL;
    g_cur_shim = (va - 0x7F000000u) / 16u;
    return run_shim;
}
CEOF
cat > "\$OUT_D/sup.c" <<'CEOF'
int gp_synthetic_selftest_support = 1;
CEOF
"\${CC:-cc}" -std=c11 -O1 -I"\$(dirname "\$0")/../recomp32" -c "\$OUT_D/core.c" -o "\$OUT_D/core.o"
"\${CC:-cc}" -std=c11 -O1 -c "\$OUT_D/sup.c" -o "\$OUT_D/selftest_support.o"
ar rcs "\$OUT_D/core.a" "\$OUT_D/core.o"
cp "\$OUT_D/core.a" "\$CACHE_D/core.a"
cp "\$OUT_D/selftest_support.o" "\$CACHE_D/selftest_support.o"
EOF
chmod +x "$SYN/tools/pcrecomp/runtime/win32hle/build_selftests.sh"

# Must-fail: default unimplemented engine hook (rc=2) — runs full uncached C selftest compilation on first run
expect_fail "unimplemented engine hook rejected" bash "$SYN/scripts/test_runtime.sh" --run-id unimpl-hook

# Local content-addressed CC cache for repeated identical synthetic gate runs in Stage 3 (cuts 28 redundant identical compiles)
mkdir -p "$TMP/cc_wrap" "$TMP/cc_store"
REAL_CC_BIN="$(command -v "${CC:-cc}")"
cat > "$TMP/cc_wrap/cc_cached" <<EOF
#!/usr/bin/env python3
import hashlib, os, shutil, subprocess, sys
real_cc = "$REAL_CC_BIN"
store = "$TMP/cc_store"
args = sys.argv[1:]
if "-o" in args and "-c" not in args:
    oi = args.index("-o")
    out_p = args[oi + 1]
    h = hashlib.sha256()
    for i, a in enumerate(args):
        if i in (oi, oi + 1):
            continue
        h.update(a.encode() + b"\0")
        if a.endswith((".c", ".o", ".a")) and os.path.isfile(a):
            with open(a, "rb") as fp:
                h.update(fp.read())
    c_bin = os.path.join(store, h.hexdigest())
    if os.path.isfile(c_bin):
        shutil.copy2(c_bin, out_p)
        os.chmod(out_p, 0o755)
        sys.exit(0)
    rc = subprocess.call([real_cc] + args)
    if rc == 0 and os.path.isfile(out_p):
        shutil.copy2(out_p, c_bin)
    sys.exit(rc)
sys.exit(subprocess.call([real_cc] + args))
EOF
chmod +x "$TMP/cc_wrap/cc_cached"
STAGE3_ORIG_CC="${CC:-}"
export CC="$TMP/cc_wrap/cc_cached"

# Must-fail: fake empty `exit 0` engine hook
cat > "$SYN/scripts/test_engine_gates.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$SYN/scripts/test_engine_gates.sh"
expect_fail "empty exit-0 engine hook rejected" bash "$SYN/scripts/test_runtime.sh" --run-id fake-zero-hook

# Wire a valid structured synthetic engine hook producing fresh run-bound evidence + coverage.json + v2 perf_dual_profile.json
cat > "$SYN/scripts/test_engine_gates.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
EV="$1"; BID="${3:-${GP_BUILD_ID:-gp1-syn}}"; RID="${4:-${GP_RUN_ID:-run-syn}}"; NONCE="${5:-${GP_RUN_NONCE:-nonce-syn}}"
PLAT="$(python3 -c 'import platform; print(f"{platform.system().lower()}-{platform.machine().lower()}")')"
printf 'storage isolation ok\n' > "$EV/storage.log"
printf 'media probe ok\n' > "$EV/media.log"
printf 'resource digest ok\n' > "$EV/resources.log"
printf 'e2e save/load ok\n' > "$EV/e2e.log"
cat > "$EV/coverage.json" <<JSON
{
  "schema_version": 2,
  "target": "syn_vn",
  "build_id": "$BID",
  "run_id": "$RID",
  "run_nonce": "$NONCE",
  "total_functions": 1,
  "executed_functions": 1,
  "unknown_entry_hits": 0,
  "call_counts": {"0x00401000": 42},
  "executed_vas": ["0x00401000"]
}
JSON
if [ "${GP_REQUIRE_PERF_PROFILE:-1}" = "1" ]; then
python3 - "$ROOT" "$EV" "$BID" "$RID" "$NONCE" <<'PY'
import hashlib, json, pathlib, sys
root, ev, bid, rid, nonce = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
sys.path.insert(0, str(root / "tools/perf"))
import collect_perf_evidence as cpe
exe_p = root / "syn_vn/SynGame.exe"
mod_sha = hashlib.sha256(exe_p.read_bytes()).hexdigest()
for idx, sname in enumerate(("dialogue_steady", "fast_forward_transitions"), 1):
    (ev / f"{sname}.sample.txt").write_text(
        f"Analysis of sampling SynGame (pid {100+idx}) every 1 millisecond\nCall graph:\n    500 Thread_{200+idx}\n    + 500 sub_00401000\n",
        encoding="utf-8",
    )
    t0 = 1_000_000_000 * idx
    rows = [json.dumps({"type": "window_start", "ts_ns": t0, "run_id": rid, "scenario": sname})]
    t_cur = t0
    for i in range(25):
        t_cur += 16_600_000
        rows.append(json.dumps({"type": "frame", "ts_ns": t_cur, "dynamic": True, "run_id": rid, "scenario": sname}))
        if i in (3, 7, 11, 15, 19):
            rows.append(json.dumps({"type": "scene_event", "ts_ns": t_cur, "kind": "transition" if sname == "fast_forward_transitions" else "dialogue", "run_id": rid, "scenario": sname}))
    rows.append(json.dumps({"type": "static_wait_start", "ts_ns": t_cur, "run_id": rid, "scenario": sname}))
    t_end = t0 + 2_000_000_000
    rows.append(json.dumps({"type": "static_wait_end", "ts_ns": t_end, "run_id": rid, "scenario": sname}))
    rows.append(json.dumps({"type": "frame", "ts_ns": t_end, "dynamic": True, "run_id": rid, "scenario": sname}))
    rows.append(json.dumps({"type": "io_stat", "ts_ns": t_end, "createfile_wall_ms": 2.5 + idx, "run_id": rid, "scenario": sname}))
    rows.append(json.dumps({"type": "window_end", "ts_ns": t_end, "run_id": rid, "scenario": sname}))
    (ev / f"{sname}.events.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")
cpe.assemble_dual_profile_json(
    out_json=ev / "perf_dual_profile.json", build_inputs_id=bid, run_id=rid, run_nonce=nonce,
    artifact_path=exe_p, module_sha256_map={"SynGame.exe": mod_sha},
    dialogue_trace=ev / "dialogue_steady.sample.txt", dialogue_events=ev / "dialogue_steady.events.jsonl", dialogue_duration_sec=2.0,
    transitions_trace=ev / "fast_forward_transitions.sample.txt", transitions_events=ev / "fast_forward_transitions.events.jsonl", transitions_duration_sec=2.0,
    profiler_tool="synthetic_gate_fixture_profiler",
)
PY
fi
cat > "$EV/engine_gates_result.json" <<JSON
{
  "schema_version": 2,
  "test_kind": "synthetic",
  "build_id": "$BID",
  "run_id": "$RID",
  "run_nonce": "$NONCE",
  "platform": "$PLAT",
  "coverage_files": ["coverage.json"],
  "gates": [
    {"id": "L0.2_storage", "status": "PASS", "reason": "ok", "command": ["selftest", "storage"], "exit_code": 0, "evidence_files": ["storage.log"]},
    {"id": "L0.3_media", "status": "PASS", "reason": "ok", "command": ["selftest", "media"], "exit_code": 0, "evidence_files": ["media.log"]},
    {"id": "L0.4_resources", "status": "PASS", "reason": "ok", "command": ["selftest", "resources"], "exit_code": 0, "evidence_files": ["resources.log"]},
    {"id": "L1_L5_e2e_saveload", "status": "PASS", "reason": "ok", "command": ["selftest", "e2e"], "exit_code": 0, "evidence_files": ["e2e.log", "coverage.json"]}
  ],
  "release_ready": false
}
JSON
echo "ok    synthetic engine gates (L0.2-L0.4, L1-L5) completed"
EOF

# P0-1: GP_REQUIRE_PERF_PROFILE=0 MUST fail closed in release mode (rc=64)
expect_fail "GP_REQUIRE_PERF_PROFILE=0 rejected in release mode" \
    env GP_REQUIRE_PERF_PROFILE=0 bash "$SYN/scripts/test_runtime.sh" --allow-synthetic --run-id syn-env-bypass

# P0-1: --functional mode defers L5.6_perf_dual_profile as NOT_RUN and forces release_ready=false
bash "$SYN/scripts/test_runtime.sh" --functional --allow-synthetic --run-id syn-functional >/dev/null
python3 -B - "$SYN/re_out/syn_vn/evidence/syn-functional/result.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert d["gate_mode"] == "functional" and d["release_ready"] is False, d
st = {g["id"]: g["status"] for g in d["gates"]}
assert st["L5.6_perf_dual_profile"] == "NOT_RUN" and st["L0.5_perf_runtime_baseline"] == "PASS", st
PY

# Without --allow-synthetic, strict release gate MUST reject test_kind="synthetic"
expect_fail "synthetic test_kind rejected in strict release mode without --allow-synthetic" \
    bash "$SYN/scripts/test_runtime.sh" --run-id syn-strict-reject

# With --allow-synthetic, synthetic gate passes all 21 gates (including L0.5_mobile_ux_contract) while result.json honestly keeps release_ready=false
bash "$SYN/scripts/test_runtime.sh" --allow-synthetic --run-id syn-allowed >/dev/null
python3 -B - "$SYN/re_out/syn_vn/evidence/syn-allowed/result.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert d["test_kind"] == "synthetic" and d["release_ready"] is False, d
st = {g["id"]: g["status"] for g in d["gates"]}
assert st.get("L0.5_mobile_ux_contract") == "PASS", st
assert len(d["gates"]) == 21 and all(g["status"] == "PASS" for g in d["gates"]), d["gates"]
PY

# V01a: Completed evidence directory must NEVER be silently overwritten; --retry-of preserves history & creates new run
expect_fail "completed evidence directory overwrite rejected" \
    bash "$SYN/scripts/test_runtime.sh" --allow-synthetic --run-id syn-allowed
bash "$SYN/scripts/test_runtime.sh" --allow-synthetic --retry-of syn-allowed --run-id syn-retry-01 >/dev/null
test -f "$SYN/re_out/syn_vn/evidence/syn-allowed/result.json"
test -f "$SYN/re_out/syn_vn/evidence/syn-retry-01/result.json"

# V01b: Same --evidence-dir + new run-id + log-only exit-0 hook producing no new JSON -> MUST FAIL
cp "$SYN/scripts/test_engine_gates.sh" "$TMP/saved_syn_hook.sh"
cat > "$SYN/scripts/test_engine_gates.sh" <<'EOF'
#!/usr/bin/env bash
echo "progress line only; no new JSON emitted"
exit 0
EOF
chmod +x "$SYN/scripts/test_engine_gates.sh"
expect_fail "log-only hook reusing populated --evidence-dir rejected" \
    bash "$SYN/scripts/test_runtime.sh" --allow-synthetic --run-id log-only-reuse \
    --evidence-dir "$SYN/re_out/syn_vn/evidence/syn-allowed"

# V01c: Mixed stale engine JSON + new coverage (or new engine JSON + stale coverage) -> MUST FAIL
STALE_COV_PATH="$SYN/re_out/syn_vn/evidence/syn-retry-01/coverage.json"
cat > "$SYN/scripts/test_engine_gates.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
EV="\$1"; BID="\${3:-gp1}"; RID="\${4:-run}"; NONCE="\${5:-nonce}"
PLAT="\$(python3 -c 'import platform; print(f"{platform.system().lower()}-{platform.machine().lower()}")')"
printf 'ok\n' > "\$EV/s.log"
cat > "\$EV/engine_gates_result.json" <<JSON
{
  "schema_version": 2,
  "test_kind": "synthetic",
  "build_id": "\$BID",
  "run_id": "\$RID",
  "run_nonce": "\$NONCE",
  "platform": "\$PLAT",
  "coverage_files": ["$STALE_COV_PATH"],
  "gates": [
    {"id": "L0.2_storage", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["s.log"]},
    {"id": "L0.3_media", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["s.log"]},
    {"id": "L0.4_resources", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["s.log"]},
    {"id": "L1_L5_e2e_saveload", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["s.log"]}
  ],
  "release_ready": false
}
JSON
EOF
chmod +x "$SYN/scripts/test_engine_gates.sh"
expect_fail "new engine JSON referencing stale prior-run coverage.json rejected" \
    bash "$SYN/scripts/test_runtime.sh" --allow-synthetic --run-id mixed-stale-cov
cp "$TMP/saved_syn_hook.sh" "$SYN/scripts/test_engine_gates.sh"

# V01d & V02: Expected identity mismatches, mandatory E2E=NOT_APPLICABLE rejection, capability-derived media N/A, & artifact_sha256 binding
GOOD_RES="$SYN/re_out/syn_vn/evidence/syn-retry-01/result.json"
expect_fail "mismatched expected_build_id rejected" \
    python3 "$HUB/tools/audit/build_identity.py" validate-result "$GOOD_RES" --strict --allow-synthetic --expected-build-id "gp1-wrong"
expect_fail "mismatched expected_run_id rejected" \
    python3 "$HUB/tools/audit/build_identity.py" validate-result "$GOOD_RES" --strict --allow-synthetic --expected-run-id "wrong-run"
expect_fail "mismatched expected_nonce rejected" \
    python3 "$HUB/tools/audit/build_identity.py" validate-result "$GOOD_RES" --strict --allow-synthetic --expected-nonce "wrong-nonce"
expect_fail "mismatched expected_platform rejected" \
    python3 "$HUB/tools/audit/build_identity.py" validate-result "$GOOD_RES" --strict --allow-synthetic --expected-platform "plan9-mips"

python3 -B - "$HUB/tools/audit/build_identity.py" "$TMP" "$HOST_PLATFORM" <<'PY'
import hashlib, json, pathlib, subprocess, sys
tool, tmp, plat = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
ev = tmp / "v02_probe"; ev.mkdir(parents=True, exist_ok=True)
(ev / "ev.log").write_text("ok\n", encoding="utf-8")
(ev / "cov.json").write_text(json.dumps({
    "schema_version": 2, "target": "syn_vn", "build_id": "gp1-b1", "run_id": "r1", "run_nonce": "n1",
    "total_functions": 1, "executed_functions": 1, "call_counts": {"0x00401000": 1}, "executed_vas": ["0x00401000"]
}), encoding="utf-8")
art = ev / "GameBin"
art.write_bytes(b"\xCF\xFA\xED\xFEreal-built-binary-v1")
art_sha = hashlib.sha256(art.read_bytes()).hexdigest()

# 1. Mandatory L1_L5_e2e_saveload = NOT_APPLICABLE MUST fail
bad_na = {
    "schema_version": 2, "test_kind": "game", "build_id": "gp1-b1", "run_id": "r1", "run_nonce": "n1",
    "platform": plat, "artifact_sha256": art_sha, "coverage_files": ["cov.json"], "release_ready": True,
    "gates": [
        {"id": "L0.2_storage", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["ev.log"]},
        {"id": "L0.3_media", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["ev.log"]},
        {"id": "L0.4_resources", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["ev.log"]},
        {"id": "L1_L5_e2e_saveload", "status": "NOT_APPLICABLE", "reason": "skipped", "command": [], "exit_code": None, "evidence_files": []},
    ],
}
p_bad = ev / "bad_na.json"; p_bad.write_text(json.dumps(bad_na), encoding="utf-8")
assert subprocess.run([sys.executable, str(tool), "validate-result", str(p_bad), "--engine-hook", "--strict", "--base-dir", str(ev)]).returncode != 0

# 2. release_ready=true WITHOUT artifact_sha256 MUST fail
no_art = dict(bad_na, artifact_sha256=None)
no_art["gates"] = [dict(g, status="PASS", reason="ok", command=["t"], exit_code=0, evidence_files=["ev.log"]) for g in bad_na["gates"]]
p_noart = ev / "no_art.json"; p_noart.write_text(json.dumps(no_art), encoding="utf-8")
assert subprocess.run([sys.executable, str(tool), "validate-result", str(p_noart), "--engine-hook", "--strict", "--base-dir", str(ev)]).returncode != 0

# 3. Conditional L0.3_media = NOT_APPLICABLE allowed ONLY when game.toml explicitly declares has_audio_video = false + matching sha256
gt_no_av = ev / "game_no_av.toml"
gt_no_av.write_text('schema_version = 1\n[capabilities]\nhas_audio_video = false\n[media]\nrequired_ffmpeg_decoders = []\n', encoding="utf-8")
gt_sha = hashlib.sha256(gt_no_av.read_bytes()).hexdigest()
ok_cond = dict(no_art, artifact_sha256=art_sha, capability_manifest_sha256=gt_sha)
ok_cond["gates"] = [
    {"id": "L0.2_storage", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["ev.log"]},
    {"id": "L0.3_media", "status": "NOT_APPLICABLE", "reason": "game.toml capabilities.has_audio_video=false", "command": [], "exit_code": None, "evidence_files": []},
    {"id": "L0.4_resources", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["ev.log"]},
    {"id": "L1_L5_e2e_saveload", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["ev.log"]},
]
p_cond = ev / "ok_cond.json"; p_cond.write_text(json.dumps(ok_cond), encoding="utf-8")
assert subprocess.run([sys.executable, str(tool), "validate-result", str(p_cond), "--engine-hook", "--strict",
                       "--base-dir", str(ev), "--game-toml", str(gt_no_av), "--expected-artifact-sha256", art_sha],
                      capture_output=True).returncode == 0

# 4. Mutating binary on disk without updating evidence MUST fail --expected-artifact-sha256
art.write_bytes(b"\xCF\xFA\xED\xFEreplaced-binary-v2")
new_art_sha = hashlib.sha256(art.read_bytes()).hexdigest()
assert subprocess.run([sys.executable, str(tool), "validate-result", str(p_cond), "--engine-hook", "--strict",
                       "--base-dir", str(ev), "--game-toml", str(gt_no_av), "--expected-artifact-sha256", new_art_sha],
                      capture_output=True).returncode != 0

# 5. P0-1: 1-gate spoofed final result.json (only L0.0_evidence_dir_freshness + release_ready=true) MUST be rejected!
one_gate = {
    "schema_version": 2, "test_kind": "game", "build_inputs_id": "gp1-b1", "build_id": "gp1-b1",
    "run_id": "r1", "run_nonce": "n1", "platform": plat, "artifact_sha256": art_sha, "release_ready": True,
    "gates": [{"id": "L0.0_evidence_dir_freshness", "status": "PASS", "reason": "ok", "command": ["t"], "exit_code": 0, "evidence_files": ["ev.log"]}],
}
p_one = ev / "one_gate.json"; p_one.write_text(json.dumps(one_gate), encoding="utf-8")
assert subprocess.run([sys.executable, str(tool), "validate-result", str(p_one), "--strict", "--base-dir", str(ev)], capture_output=True).returncode != 0
assert subprocess.run([sys.executable, str(tool), "approve-release", str(p_one), "--artifact", str(art)], capture_output=True).returncode != 0
PY
echo "ok    F01/V01/V02 strict run/nonce/artifact binding, mandatory PASS & capability N/A verified"
if [ -n "$STAGE3_ORIG_CC" ]; then export CC="$STAGE3_ORIG_CC"; else unset CC; fi

echo "=== [4/9] F02, F08 & V03 Build-inputs sensitivity, liveness heuristics & strict waiver contracts ==="
GEN="$TMP/synthetic_vn/gen2"
mkdir -p "$GEN"
cat > "$GEN/recomp_0000.c" <<'EOF'
void sub_00401000(void) {
    RECOMP_CALL(sub_00401020);
    RECOMP_FLAGS_IN();
    _flag_a = 1;
    RECOMP_FLAGS_OUT();
    RECOMP_CALL(sub_00401020);
    RECOMP_FLAGS_IN();
    _flag_a = _flag_a + 1;
    fp_push(2.0);
}
void sub_00401020(void) {
    fp_push(1.0);
    fp_pop();
    RECOMP_UNIMPL_TRAP(0x00401028u, "femms");
}
EOF
cat > "$TMP/synthetic_vn/functions.json" <<'EOF'
[
  {"address": "0x00401000", "address_int": 4198400, "size": 32, "num_instructions": 8, "is_thunk": false},
  {"address": "0x00401020", "address_int": 4198432, "size": 16, "num_instructions": 4, "is_thunk": false}
]
EOF
cat > "$TMP/synthetic_vn/cov.json" <<'EOF'
{
  "schema_version": 2,
  "target": "synthetic_vn",
  "build_id": "gp1-synbuild01",
  "run_id": "run-syn01",
  "total_functions": 2,
  "executed_functions": 1,
  "call_counts": {"0x00401000": 1234},
  "top_hot_functions": [{"va": "0x00401000", "calls": 1234}],
  "executed_vas": ["0x00401000"]
}
EOF

python3 "$HUB/tools/audit/audit_traps.py" "$GEN" --fail-on-non-3dnow --fail-on-silent-noop --json-out "$TMP/traps.json"
python3 "$HUB/tools/audit/analyze_liveness.py" "$GEN" --json-out "$TMP/live.json"
python3 -B - "$TMP/live.json" <<'PY'
import json, pathlib, sys
rep = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))[0]
assert "flags_in_provably_dead" not in rep, "provably_dead field must be retired (F08)"
assert rep["proven_safe"] is False
assert rep["flags_in_total"] == 2 and rep["flags_in_dead_candidates"] == 1, rep
assert rep["x87_functions"] == 2 and rep["x87_leaf_balanced_candidates"] == 1
assert rep["global_recomp_x87_local_safe_candidate"] is False
PY

python3 "$HUB/tools/audit/coverage_report.py" \
    --name "synthetic_vn" \
    --funcs "$TMP/synthetic_vn/functions.json" \
    --cov "$TMP/synthetic_vn/cov.json" \
    --traps "$TMP/traps.json" \
    --build-id "gp1-synbuild01" --require-build-id \
    --run-id "run-syn01" --require-run-id \
    --require-complete-counts \
    --json-out "$TMP/cov_report.json"

# V03a: Execution-input sensitivity check across host, game config, HLE, lifter, generated shards, scripts & CFLAGS
python3 -B - "$HUB" "$TMP" <<'PY'
import os, pathlib, subprocess, sys
hub, tmp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
proj = tmp / "v03_id_proj"
subprocess.run([sys.executable, str(hub / "tools/init_port_project.py"), "--dest", str(proj),
                "--project-slug", "probe", "--game-id", "probe", "--display-title", "Probe", "--exe-name", "Probe.exe"],
               check=True, capture_output=True)
exec_files = [
    "src/probe_runtime/games/gp_game_config.c",
    "src/host.c",
    "ports/android/app/src/main/java/org/galport/probe/GameActivity.java",
    "ports/android/android_entry.c",
    "ports/ios/Launcher.m",
    "config/generated_ux_config.h",
    "tools/mobile/sync_mobile_config.py",
    "tools/pcrecomp/runtime/recomp32/recomp_types.h",
    "tools/pcrecomp/runtime/win32hle/kernel32.c",
    "tools/pcrecomp/lifter.py",
    "re_out/probe/gen2/recomp_0000.c",
    "scripts/build_macos.sh",
    "scripts/test_engine_gates.sh",
]
for rel in exec_files + ["bin/Probe"]:
    p = proj / rel
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("/* baseline */\n", encoding="utf-8")
cat = tmp / "synthetic_vn/functions.json"

def calc_id(extra_env=None):
    import contextlib, io, importlib.util
    if not hasattr(calc_id, "mod"):
        spec = importlib.util.spec_from_file_location("bid_mod", hub / "tools/audit/build_identity.py")
        m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        calc_id.mod = m
    old_env = os.environ.copy()
    try:
        if extra_env:
            os.environ.update(extra_env)
        lk = proj / "lock.json"
        old_argv = sys.argv[:]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            sys.argv = ["build_identity.py", "lock", "--project-root", str(proj), "--out", str(lk)]
            assert calc_id.mod.main() == 0
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            sys.argv = ["build_identity.py", "build-id", "--game-toml", str(proj / "game.toml"),
                        "--toolchain-lock", str(lk), "--functions-json", str(cat), "--print-only"]
            assert calc_id.mod.main() == 0
        sys.argv = old_argv
        return buf2.getvalue().strip()
    finally:
        os.environ.clear()
        os.environ.update(old_env)

base_id = calc_id()
assert calc_id() == base_id, "build_inputs_id must be deterministic across repeated runs"
for rel in exec_files:
    p = proj / rel
    orig = p.read_bytes()
    p.write_bytes(orig + b"\n/* local patch */\n")
    mut_id = calc_id()
    p.write_bytes(orig)
    assert mut_id != base_id, f"build_inputs_id failed to change when execution input {rel} was modified!"
assert calc_id({"CFLAGS": "-O3 -march=native"}) != base_id, "build_inputs_id must track CFLAGS changes"
# Output binary under bin/ must NOT circularly alter build_inputs_id
(proj / "bin/Probe").write_bytes(b"new built output bytes")
assert calc_id() == base_id, "Output binary bin/Probe must be tracked via artifact_sha256, not circularly in build_inputs_id"
PY

# F02 & V03b negative coverage & waiver matrix
printf '{}' > "$TMP/cov_empty.json"
expect_fail "empty coverage JSON" python3 "$HUB/tools/audit/coverage_report.py" \
    --name synthetic_vn --funcs "$TMP/synthetic_vn/functions.json" --cov "$TMP/cov_empty.json" --traps "$TMP/traps.json"

cat > "$TMP/cov_no_bid.json" <<'EOF'
{"target": "synthetic_vn", "total_functions": 2, "executed_functions": 1, "executed_vas": ["0x00401000"]}
EOF
expect_fail "missing build_id rejected when --build-id expected (no backfill)" python3 "$HUB/tools/audit/coverage_report.py" \
    --name synthetic_vn --funcs "$TMP/synthetic_vn/functions.json" --cov "$TMP/cov_no_bid.json" --build-id "gp1-synbuild01"
expect_fail "missing call_counts rejected under --require-complete-counts" python3 "$HUB/tools/audit/coverage_report.py" \
    --name synthetic_vn --funcs "$TMP/synthetic_vn/functions.json" --cov "$TMP/cov_no_bid.json" --allow-legacy-import --require-complete-counts

cat > "$TMP/cov_wrong_target.json" <<'EOF'
{"target": "other_game", "total_functions": 2, "executed_functions": 1, "executed_vas": ["0x00401000"]}
EOF
expect_fail "coverage wrong target" python3 "$HUB/tools/audit/coverage_report.py" \
    --name synthetic_vn --funcs "$TMP/synthetic_vn/functions.json" --cov "$TMP/cov_wrong_target.json"

cat > "$TMP/cov_unknown_va.json" <<'EOF'
{"target": "synthetic_vn", "total_functions": 2, "executed_functions": 1, "executed_vas": ["0xDEADBEEF"]}
EOF
expect_fail "coverage unknown VA" python3 "$HUB/tools/audit/coverage_report.py" \
    --name synthetic_vn --funcs "$TMP/synthetic_vn/functions.json" --cov "$TMP/cov_unknown_va.json"

cat > "$TMP/cov_over100.json" <<'EOF'
{"target": "synthetic_vn", "total_functions": 2, "executed_functions": 3, "executed_vas": ["0x00401000", "0x00401020", "0xDEADBEEF"]}
EOF
expect_fail "coverage >100%" python3 "$HUB/tools/audit/coverage_report.py" \
    --name synthetic_vn --funcs "$TMP/synthetic_vn/functions.json" --cov "$TMP/cov_over100.json"

cat > "$TMP/dup_traps.json" <<'EOF'
[{"target": "synthetic_vn", "affected_functions": ["sub_00401000"]}, {"target": "synthetic_vn", "affected_functions": []}]
EOF
expect_fail "duplicate trap report targets" python3 "$HUB/tools/audit/coverage_report.py" \
    --name synthetic_vn --funcs "$TMP/synthetic_vn/functions.json" --cov "$TMP/synthetic_vn/cov.json" --traps "$TMP/dup_traps.json"

cat > "$TMP/cov_unk_hits.json" <<'EOF'
{"target": "synthetic_vn", "total_functions": 2, "executed_functions": 1, "unknown_entry_hits": 2, "executed_vas": ["0x00401000"]}
EOF
expect_fail "runtime unknown_entry_hits > 0" python3 "$HUB/tools/audit/coverage_report.py" \
    --name synthetic_vn --funcs "$TMP/synthetic_vn/functions.json" --cov "$TMP/cov_unk_hits.json"

cat > "$TMP/cov_trap_hit.json" <<'EOF'
{"target": "synthetic_vn", "total_functions": 2, "executed_functions": 1, "trap_site_hits": ["0x00401028"], "executed_vas": ["0x00401000"]}
EOF
expect_fail "runtime trap_site_hits non-empty" python3 "$HUB/tools/audit/coverage_report.py" \
    --name synthetic_vn --funcs "$TMP/synthetic_vn/functions.json" --cov "$TMP/cov_trap_hit.json" --traps "$TMP/traps.json"

# Multi-module AVX classification + modules.json-verified site waivers & V03 waiver negative checks
GEN_AVX="$TMP/avx_vn/gen"
mkdir -p "$GEN_AVX"
cat > "$GEN_AVX/recomp_m01_000.c" <<'EOF'
void sub_10001000(void) {
    /* 0x10001000: push ebp */
    RECOMP_UNIMPL_TRAP(0x10001008u, "vpcmpeqb ymm0, ymm1, ymm2");
}
void sub_10001020(void) {
    /* 0x10001020: mov eax, 1 */
    /* 0x10001025: ret */
}
EOF
expect_fail "AVX rejected without --allow-avx-cpuid-gated" \
    python3 "$HUB/tools/audit/audit_traps.py" "$GEN_AVX" --glob 'recomp_m*.c' --fail-on-non-3dnow
python3 "$HUB/tools/audit/audit_traps.py" "$GEN_AVX" --glob 'recomp_m*.c' \
    --fail-on-non-3dnow --allow-avx-cpuid-gated --fail-on-silent-noop --json-out "$TMP/avx_traps.json"

cat > "$TMP/avx_vn/catalog.json" <<'EOF'
{"schema_version": 2, "build_id": "gp1-avxbuild123", "module": "test.dll", "functions": [{"va": "0x10001000", "size": 32}, {"va": "0x10001020", "size": 16}]}
EOF
cat > "$TMP/avx_vn/cov1.json" <<'EOF'
{"schema_version": 2, "build_id": "gp1-avxbuild123", "run_id": "avx-run-1", "target": "avx_vn", "total_functions": 2, "executed_functions": 2, "call_counts": {"0x10001000": 3, "0x10001020": 500}, "executed_vas": ["0x10001000", "0x10001020"]}
EOF

# Build real synthetic PE32 test.dll + modules.json first so waivers verify against real module_sha256!
DLL_SHA="$(python3 -B - "$HUB/tools/audit/audit_discovery.py" "$HUB/tools/audit/build_identity.py" "$TMP/avx_vn" <<'PY'
import hashlib, pathlib, struct, subprocess, sys
disc_tool, id_tool, root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
pe = bytearray(0x600)
pe[0:2] = b"MZ"
struct.pack_into("<I", pe, 0x3C, 0x80)
pe[0x80:0x84] = b"PE\x00\x00"
struct.pack_into("<HHIIIHH", pe, 0x84, 0x014C, 1, 0, 0, 0, 0xE0, 0x2102)
struct.pack_into("<H", pe, 0x98, 0x010B)
struct.pack_into("<I", pe, 0x98 + 16, 0x1000)
struct.pack_into("<I", pe, 0x98 + 28, 0x10000000)
struct.pack_into("<I", pe, 0x98 + 56, 0x2000)
sec = 0x98 + 0xE0
pe[sec:sec+8] = b".text\x00\x00\x00"
struct.pack_into("<IIIIIIHHI", pe, sec + 8, 0x40, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
pe[0x200:0x226] = b"\x55\x89\xE5\x90" * 8 + b"\xB8\x01\x00\x00\x00\xC3"
pe_path = root / "test.dll"
pe_path.write_bytes(bytes(pe))
disp = root / "dispatch.c"
disp.write_text("{ 0x10001000u, sub_10001000 },\n{ 0x10001020u, sub_10001020 },\n", encoding="utf-8")
subprocess.run([sys.executable, str(disc_tool), "--name", "test.dll", "--exe", str(pe_path),
                "--functions", str(root / "catalog.json"), "--dispatch", str(disp),
                "--gen-dir", str(root / "gen"), "--shard-glob", "recomp_m*.c", "--fail-on-missing-vtable"],
               check=True, capture_output=True)
subprocess.run([sys.executable, str(id_tool), "modules", str(pe_path),
                "--functions", str(root / "catalog.json"), "--out", str(root / "modules.json")],
               check=True, capture_output=True)
print(hashlib.sha256(pe_path.read_bytes()).hexdigest())
PY
)"

cat > "$TMP/avx_vn/waivers_legacy_fn.json" <<'EOF'
{"schema_version": 2, "target": "avx_vn", "build_id": "gp1-avxbuild123", "audited_functions": {"0x10001000": {"reason": "legacy broad waiver"}}}
EOF
expect_fail "legacy audited_functions waiver rejected in strict mode" \
    python3 "$HUB/tools/audit/coverage_report.py" --name "avx_vn" --build-id "gp1-avxbuild123" \
    --funcs "$TMP/avx_vn/catalog.json" --cov "$TMP/avx_vn/cov1.json" --traps "$TMP/avx_traps.json" \
    --waivers "$TMP/avx_vn/waivers_legacy_fn.json"

cat > "$TMP/avx_vn/waivers_bad_rva.json" <<EOF
{"schema_version": 2, "target": "avx_vn", "build_id": "gp1-avxbuild123", "audited_unreachable_sites": [
  {"function_va": "0x10001000", "site_va": "0x10001008", "site_rva": "not-an-rva", "module_sha256": "$DLL_SHA", "control_flow_basis": "bad rva"}
]}
EOF
expect_fail "invalid site_rva rejected" \
    python3 "$HUB/tools/audit/coverage_report.py" --name "avx_vn" --build-id "gp1-avxbuild123" \
    --modules-json "$TMP/avx_vn/modules.json" --strict-waivers \
    --funcs "$TMP/avx_vn/catalog.json" --cov "$TMP/avx_vn/cov1.json" --traps "$TMP/avx_traps.json" \
    --waivers "$TMP/avx_vn/waivers_bad_rva.json"

cat > "$TMP/avx_vn/waivers_zero_sha.json" <<'EOF'
{"schema_version": 2, "target": "avx_vn", "build_id": "gp1-avxbuild123", "audited_unreachable_sites": [
  {"function_va": "0x10001000", "site_va": "0x10001008", "site_rva": "0x00001008", "module_sha256": "0000000000000000000000000000000000000000000000000000000000000000", "control_flow_basis": "zero sha"}
]}
EOF
expect_fail "all-zero module_sha256 waiver rejected" \
    python3 "$HUB/tools/audit/coverage_report.py" --name "avx_vn" --build-id "gp1-avxbuild123" \
    --funcs "$TMP/avx_vn/catalog.json" --cov "$TMP/avx_vn/cov1.json" --traps "$TMP/avx_traps.json" \
    --waivers "$TMP/avx_vn/waivers_zero_sha.json"

cat > "$TMP/avx_vn/waivers_wrong_sha.json" <<'EOF'
{"schema_version": 2, "target": "avx_vn", "build_id": "gp1-avxbuild123", "audited_unreachable_sites": [
  {"function_va": "0x10001000", "site_va": "0x10001008", "site_rva": "0x00001008", "module_sha256": "1111111111111111111111111111111111111111111111111111111111111111", "control_flow_basis": "wrong module sha"}
]}
EOF
expect_fail "unmatched module_sha256 against modules.json rejected" \
    python3 "$HUB/tools/audit/coverage_report.py" --name "avx_vn" --build-id "gp1-avxbuild123" \
    --modules-json "$TMP/avx_vn/modules.json" --strict-waivers \
    --funcs "$TMP/avx_vn/catalog.json" --cov "$TMP/avx_vn/cov1.json" --traps "$TMP/avx_traps.json" \
    --waivers "$TMP/avx_vn/waivers_wrong_sha.json"

cat > "$TMP/avx_vn/waivers_site_valid.json" <<EOF
{
  "schema_version": 2,
  "target": "avx_vn",
  "build_id": "gp1-avxbuild123",
  "audited_unreachable_sites": [
    {
      "function_va": "0x10001000",
      "site_va": "0x10001008",
      "site_rva": "0x00001008",
      "module_sha256": "$DLL_SHA",
      "control_flow_basis": "Dominated by __isa_available >= 5 check while CPUID ECX.AVX is masked to 0"
    }
  ]
}
EOF
expect_fail "mismatched build_id rejected" \
    python3 "$HUB/tools/audit/coverage_report.py" --name "avx_vn" --build-id "gp1-wrongbuild" \
    --modules-json "$TMP/avx_vn/modules.json" --strict-waivers \
    --funcs "$TMP/avx_vn/catalog.json" --cov "$TMP/avx_vn/cov1.json" --traps "$TMP/avx_traps.json" \
    --waivers "$TMP/avx_vn/waivers_site_valid.json"
python3 "$HUB/tools/audit/coverage_report.py" --name "avx_vn" --build-id "gp1-avxbuild123" \
    --require-build-id --run-id "avx-run-1" --require-run-id --require-v2-schema --require-complete-counts \
    --modules-json "$TMP/avx_vn/modules.json" --strict-waivers \
    --funcs "$TMP/avx_vn/catalog.json" --cov "$TMP/avx_vn/cov1.json" --traps "$TMP/avx_traps.json" \
    --waivers "$TMP/avx_vn/waivers_site_valid.json"
echo "ok    F02/F08/V03 execution-input build_id, coverage contracts & strict module-bound waivers verified"

echo "=== [5/9] F05 Baseline guard contracts (no-overwrite, mandatory sha256, strict-origin vs content-only) ==="
GDIR="$TMP/orig_game"
mkdir -p "$GDIR/data"
printf 'hello-visual-novel' > "$GDIR/data/script.bin"
printf 'MZ\x90\x00dummy-pe' > "$GDIR/DemoVN.exe"
printf 'finder-noise' > "$GDIR/.DS_Store"
python3 "$HUB/tools/distribution/baseline_guard.py" create "$GDIR" --out "$TMP/baseline.json"
python3 "$HUB/tools/distribution/baseline_guard.py" verify "$GDIR" --baseline "$TMP/baseline.json" --strict-release

expect_fail "overwrite existing baseline without --replace" \
    python3 "$HUB/tools/distribution/baseline_guard.py" create "$GDIR" --out "$TMP/baseline.json"
expect_fail "overwrite existing baseline without --reason" \
    python3 "$HUB/tools/distribution/baseline_guard.py" create "$GDIR" --out "$TMP/baseline.json" --replace

python3 -B - "$TMP/baseline.json" "$TMP/weak_baseline.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for e in d["files"]:
    e.pop("sha256", None)
    e.pop("mtime_ns", None)
pathlib.Path(sys.argv[2]).write_text(json.dumps(d), encoding="utf-8")
PY
expect_fail "weak manifest missing sha256/mtime rejected" \
    python3 "$HUB/tools/distribution/baseline_guard.py" verify "$GDIR" --baseline "$TMP/weak_baseline.json"

COPY_PARENT="$TMP/copied_holder/orig_game"
mkdir -p "$COPY_PARENT/data"
cp "$GDIR/data/script.bin" "$COPY_PARENT/data/script.bin"
cp "$GDIR/DemoVN.exe" "$COPY_PARENT/DemoVN.exe"
touch -t 202501010101 "$COPY_PARENT/data/script.bin"
expect_fail "strict-origin detects mtime change on copy" \
    python3 "$HUB/tools/distribution/baseline_guard.py" verify "$COPY_PARENT" --baseline "$TMP/baseline.json" --mode strict-origin
python3 "$HUB/tools/distribution/baseline_guard.py" verify "$COPY_PARENT" --baseline "$TMP/baseline.json" --mode content-only

expect_fail "--strict-release rejects --fast" \
    python3 "$HUB/tools/distribution/baseline_guard.py" verify "$GDIR" --baseline "$TMP/baseline.json" --strict-release --fast
expect_fail "--strict-release rejects extra --exclude" \
    python3 "$HUB/tools/distribution/baseline_guard.py" verify "$GDIR" --baseline "$TMP/baseline.json" --strict-release --exclude thumb.db

printf 'HELLO-VISUAL-NOVEL' > "$GDIR/data/script.bin"
expect_fail "same-size byte mutation rejected" \
    python3 "$HUB/tools/distribution/baseline_guard.py" verify "$GDIR" --baseline "$TMP/baseline.json"
printf 'hello-visual-novel' > "$GDIR/data/script.bin"
python3 "$HUB/tools/distribution/baseline_guard.py" create "$GDIR" --out "$TMP/baseline.json" \
    --replace --reason "restore clean fixture after tamper test" >/dev/null
echo "ok    F05 baseline_guard strict contracts verified"

echo "=== [6/9] F03, F04, F06, V05, V06, 5.1 & 5.3 Shared C runtime, short-write recovery & real eh32.c core tests ==="
mkdir -p "$TMP/c_rt_test"

# 1. Compile eh_portable.c against REAL tools/pcrecomp/runtime/native32/eh32.c + recomp_types.h + wincompat.h!
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
    -I"$HUB/tools/pcrecomp/runtime/recomp32" \
    -I"$HUB/tools/pcrecomp/runtime/native32" \
    -I"$HUB/scaffold/runtime" \
    -c "$HUB/scaffold/runtime/eh_portable.c" -o "$TMP/c_rt_test/eh_portable.o"

if nm -g "$TMP/c_rt_test/eh_portable.o" | awk '$2 ~ /^[TD]$/ {print $3}' | grep -Eq '^_?(setjmp|longjmp)$'; then
    echo "FAIL: eh_portable.o still defines global setjmp/longjmp symbols!" >&2
    nm -g "$TMP/c_rt_test/eh_portable.o" >&2
    exit 1
fi

"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
    -I"$HUB/tools/pcrecomp/runtime/recomp32" \
    -I"$HUB/tools/pcrecomp/runtime/native32" \
    -I"$HUB/scaffold/runtime" \
    "$TMP/c_rt_test/eh_portable.o" \
    "$HUB/scaffold/tests/eh_real_core_selftest.c" \
    -o "$TMP/c_rt_test/eh_real_core_selftest"
"$TMP/c_rt_test/eh_real_core_selftest"

# 2. Run lifter_diff_selftest.c against REAL tools/pcrecomp/runtime/recomp32/recomp_types.h
"${CC:-cc}" -std=c11 -O2 -DRECOMP_UNALIGNED_SAFE -Wall -Wextra -Werror \
    -I"$HUB/tools/pcrecomp/runtime/recomp32" \
    "$HUB/scaffold/tests/lifter_diff_selftest.c" \
    -lm -o "$TMP/c_rt_test/lifter_diff_selftest"
"$TMP/c_rt_test/lifter_diff_selftest"

# 3. Verify -DGP_ENABLE_COVERAGE=0 compiles out coverage completely while keeping inline API callable
cat > "$TMP/c_rt_test/cov_zero_check.c" <<'EOF'
#include "gp_coverage.h"
#if GP_COVERAGE_COMPILED_IN != 0
#error "GP_ENABLE_COVERAGE=0 must set GP_COVERAGE_COMPILED_IN to 0"
#endif
int main(void) {
    gp_coverage_init("disabled");
    gp_coverage_hit(0x00401000u);
    if (gp_coverage_is_enabled() != 0) return 1;
    if (gp_coverage_checkpoint() != 0) return 1;
    if (gp_coverage_flush_checked() != 0) return 1;
    gp_coverage_flush();
    return 0;
}
EOF
"${CC:-cc}" -std=c11 -O2 -DGP_ENABLE_COVERAGE=0 -Wall -Wextra -Werror \
    -I"$HUB/tools/pcrecomp/runtime/recomp32" -I"$HUB/scaffold/runtime" \
    "$HUB/scaffold/runtime/gp_coverage.c" "$TMP/c_rt_test/cov_zero_check.c" \
    -o "$TMP/c_rt_test/cov_zero_check"
"$TMP/c_rt_test/cov_zero_check"

# 4. Component isolation selftest (strict override verify->activate+freeze, failed flush retry, 4-thread concurrency)
"${CC:-cc}" -std=c11 -O2 -DGP_ENABLE_COVERAGE=1 -DRECOMP_RESOLVE_CACHE=64 -Wall -Wextra -Werror \
    -I"$SYN/tools/pcrecomp/runtime/recomp32" -I"$HUB/scaffold/runtime" \
    "$HUB/scaffold/tests/eh_isolation_selftest.c" \
    "$HUB/scaffold/runtime/gp_coverage.c" \
    "$HUB/scaffold/runtime/gp_native_overrides.c" \
    -lpthread -o "$TMP/c_rt_test/eh_isolation_selftest"
"$TMP/c_rt_test/eh_isolation_selftest" "$TMP/c_rt_test"

# 5. V06 & 5.1: RLIMIT_FSIZE short-write preserves existing valid snapshot + concurrent reinit stress
cat > "$TMP/c_rt_test/cov_shortwrite_and_race.c" <<'EOF'
#define _DEFAULT_SOURCE 1
#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#include "recomp_types.h"
#include "gp_coverage.h"

static void dummy_fn(void) {}
const recomp_dispatch_entry_t recomp_dispatch_table[] = {
    {0x00401000u, dummy_fn}, {0x10001000u, dummy_fn}, {0x70002000u, dummy_fn}
};
const uint32_t recomp_dispatch_count = 3u;

static int g_stop = 0;
static void *hit_worker(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&g_stop, __ATOMIC_RELAXED)) {
        gp_coverage_hit(0x10001000u);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    setenv("GP_COVERAGE_OUT", argv[2], 1);
    gp_coverage_init_with_build_id("shortwrite_target", "gp1-sw");
    gp_coverage_hit(0x00401000u);
    gp_coverage_hit(0x10001000u);
    gp_coverage_hit(0x70002000u);
    if (strcmp(argv[1], "race") == 0) {
        pthread_t th[4];
        for (int i = 0; i < 4; i++) if (pthread_create(&th[i], NULL, hit_worker, NULL) != 0) return 3;
        for (int i = 0; i < 15000; i++) gp_coverage_init_with_build_id("shortwrite_target", "gp1-sw");
        __atomic_store_n(&g_stop, 1, __ATOMIC_RELAXED);
        for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
        gp_coverage_shutdown();
        return 0;
    }
    /* First write a valid checkpoint (>400 bytes), then restrict RLIMIT_FSIZE=200 and verify failure preserves old JSON! */
    if (gp_coverage_checkpoint() != 0) return 4;
    struct rlimit lim = {200, 200};
    signal(SIGXFSZ, SIG_IGN);
    if (setrlimit(RLIMIT_FSIZE, &lim) != 0) return 5;
    if (gp_coverage_flush_checked() == 0) return 6; /* MUST return -1 on short write! */
    gp_coverage_shutdown();
    return 0;
}
EOF
COV_RACE_CFLAGS=(-std=c11 -O1 -g -DGP_ENABLE_COVERAGE=1 -Wall -Wextra -Werror)
if "${CC:-cc}" -fsanitize=address -fno-omit-frame-pointer -x c - -o "$TMP/c_rt_test/asan_probe" </dev/null >/dev/null 2>&1 <<< 'int main(void){return 0;}'; then
    COV_RACE_CFLAGS+=(-fsanitize=address -fno-omit-frame-pointer)
fi
"${CC:-cc}" "${COV_RACE_CFLAGS[@]}" \
    -I"$HUB/tools/pcrecomp/runtime/recomp32" -I"$HUB/scaffold/runtime" \
    "$TMP/c_rt_test/cov_shortwrite_and_race.c" "$HUB/scaffold/runtime/gp_coverage.c" \
    -lpthread -o "$TMP/c_rt_test/cov_shortwrite_and_race"
"$TMP/c_rt_test/cov_shortwrite_and_race" shortwrite "$TMP/c_rt_test/preserved.json"
python3 -c 'import json,sys; d=json.loads(open(sys.argv[1]).read()); assert d["executed_functions"]==3 and d["snapshot_kind"]=="checkpoint"' \
    "$TMP/c_rt_test/preserved.json"
"$TMP/c_rt_test/cov_shortwrite_and_race" race "$TMP/c_rt_test/race.json"

# 6. P1-3 & P1-4..P1-6: 3-way MMX NEON/Scalar parity selftest + path cache, guest_mem budget, lockless I/O concurrency selftests
"${CC:-cc}" -std=c11 -O1 -DRECOMP_UNALIGNED_SAFE -I"$HUB/tools/pcrecomp/runtime/recomp32" \
    "$HUB/scaffold/tests/mmx_oracle_selftest.c" -o "$TMP/c_rt_test/mmx_neon" &
"${CC:-cc}" -std=c11 -O1 -DRECOMP_UNALIGNED_SAFE -DRECOMP_FORCE_SCALAR_MMX -I"$HUB/tools/pcrecomp/runtime/recomp32" \
    "$HUB/scaffold/tests/mmx_oracle_selftest.c" -o "$TMP/c_rt_test/mmx_scalar" &
wait
"$TMP/c_rt_test/mmx_neon" --emit "$TMP/c_rt_test/mmx_vec.bin"
"$TMP/c_rt_test/mmx_scalar" --verify "$TMP/c_rt_test/mmx_vec.bin"

ICONV_LIB=()
if [ "$(uname -s)" = Darwin ]; then ICONV_LIB=(-liconv); fi
mkdir -p "$TMP/c_rt_test/hle_objs"
for hsrc in guest_mem.c host_lite.c kernel32.c kernel32_crt.c kernel32_ext.c hle_path.c tests/selftest_support.c; do
    "${CC:-cc}" -std=c11 -O1 -DRECOMP_UNALIGNED_SAFE -Wno-deprecated-declarations \
        -I"$HUB/tools/pcrecomp/runtime/win32hle" -I"$HUB/tools/pcrecomp/runtime/recomp32" \
        -c "$HUB/tools/pcrecomp/runtime/win32hle/$hsrc" \
        -o "$TMP/c_rt_test/hle_objs/$(basename "$hsrc" .c).o" &
done
wait
ar rcs "$TMP/c_rt_test/headless_hle.a" "$TMP/c_rt_test/hle_objs"/*.o

"${CC:-cc}" -std=c11 -O1 -DRECOMP_UNALIGNED_SAFE \
    -I"$HUB/tools/pcrecomp/runtime/win32hle" -I"$HUB/tools/pcrecomp/runtime/recomp32" \
    "$HUB/scaffold/tests/hle_path_cache_selftest.c" "$TMP/c_rt_test/hle_objs/hle_path.o" \
    "${ICONV_LIB[@]}" -lpthread -o "$TMP/c_rt_test/hle_path_cache_selftest" &
"${CC:-cc}" -std=c11 -O1 -DRECOMP_UNALIGNED_SAFE -Wno-deprecated-declarations \
    -I"$HUB/tools/pcrecomp/runtime/win32hle" -I"$HUB/tools/pcrecomp/runtime/recomp32" \
    "$HUB/scaffold/tests/guest_mem_budget_selftest.c" "$TMP/c_rt_test/headless_hle.a" \
    "${ICONV_LIB[@]}" -lpthread -o "$TMP/c_rt_test/guest_mem_budget_selftest" &
"${CC:-cc}" -std=c11 -O1 -DRECOMP_UNALIGNED_SAFE -Wno-deprecated-declarations \
    -I"$HUB/tools/pcrecomp/runtime/win32hle" -I"$HUB/tools/pcrecomp/runtime/recomp32" \
    "$HUB/scaffold/tests/hle_io_concurrency_selftest.c" "$TMP/c_rt_test/headless_hle.a" \
    "${ICONV_LIB[@]}" -lpthread -o "$TMP/c_rt_test/hle_io_concurrency_selftest" &
wait
"$TMP/c_rt_test/hle_path_cache_selftest"
"$TMP/c_rt_test/guest_mem_budget_selftest"
"$TMP/c_rt_test/hle_io_concurrency_selftest"

if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists sdl2 SDL2_ttf; then
    SDL_CF=($(pkg-config --cflags sdl2 SDL2_ttf))
    SDL_LF=($(pkg-config --libs sdl2 SDL2_ttf))
    HLE_SRCS=()
    for f in "$HUB"/tools/pcrecomp/runtime/win32hle/*.c; do
        case "$f" in *_selftest.c) continue ;; esac
        HLE_SRCS+=("$f")
    done
    "${CC:-cc}" -std=c11 -O1 -fno-strict-aliasing -DRECOMP_UNALIGNED_SAFE -Wno-deprecated-declarations \
        "${SDL_CF[@]}" \
        -I"$HUB/tools/pcrecomp/runtime/win32hle" -I"$HUB/tools/pcrecomp/runtime/recomp32" \
        -I"$HUB/tools/pcrecomp/runtime/native32" -I"$HUB/scaffold/runtime" \
        "$HUB/scaffold/tests/runtime_concurrency_and_present_selftest.c" \
        "$HUB/scaffold/runtime/eh_portable.c" \
        "${HLE_SRCS[@]}" \
        "$HUB/tools/pcrecomp/runtime/win32hle/tests/selftest_support.c" \
        "${SDL_LF[@]}" "${ICONV_LIB[@]}" -lpthread -lm \
        -o "$TMP/c_rt_test/runtime_concurrency_and_present_selftest"
    "$TMP/c_rt_test/runtime_concurrency_and_present_selftest"
fi

echo "ok    F03/F04/F06/V05/V06/P1-3..P1-6 real eh32.c core, MMX NEON/Scalar parity, path/mem/IO concurrency & override lifecycle passed"

echo "=== [7/9] F07 / V04 Production pcrecomp raw-x86 -> C11 differential harness & negative counterexamples ==="
python3 "$HUB/tools/audit/verify_lifted_fixture.py" \
    "$HUB/scaffold/tests/fixtures/x86_regression_fixtures.json" \
    --require-real-lifter \
    --json-out "$TMP/x86_prod_diff_report.json"

# P1-3: --require-oracle MUST pass if unicorn is installed, or fail-closed (exit 2 BLOCKED) when unicorn is absent
python3 -c 'import json,sys; d=json.loads(open(sys.argv[1]).read()); open(sys.argv[2],"w").write(json.dumps({"fixtures": d["fixtures"][:1]}))' \
    "$HUB/scaffold/tests/fixtures/x86_regression_fixtures.json" "$TMP/one_fx_oracle.json"
set +e
python3 "$HUB/tools/audit/verify_lifted_fixture.py" \
    "$TMP/one_fx_oracle.json" \
    --require-real-lifter --require-oracle >/dev/null 2>&1
REQ_ORACLE_RC=$?
set -e
if [ "$UNICORN_STATUS" = "AVAILABLE" ] && [ "$REQ_ORACLE_RC" -ne 0 ]; then
    echo "FAIL: --require-oracle failed unexpectedly when unicorn is AVAILABLE (rc=$REQ_ORACLE_RC)" >&2
    exit 1
elif [ "$UNICORN_STATUS" != "AVAILABLE" ] && [ "$REQ_ORACLE_RC" -eq 0 ]; then
    echo "FAIL: --require-oracle silently passed without unicorn installed!" >&2
    exit 1
fi

python3 "$HUB/tools/audit/verify_lifted_fixture.py" \
    "$HUB/scaffold/tests/fixtures/harness_selftest_fixtures.json" \
    --json-out "$TMP/x86_harness_selftest_report.json"

# V04 negative counterexample matrix
python3 -B - "$HUB/tools/audit/verify_lifted_fixture.py" "$HUB/scaffold/tests/fixtures/x86_regression_fixtures.json" "$TMP" <<'PY'
import copy, importlib.util, json, pathlib, subprocess, sys

tool, fx_path, tmp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
prod_rep = json.loads((tmp / "x86_prod_diff_report.json").read_text(encoding="utf-8"))
harn_rep = json.loads((tmp / "x86_harness_selftest_report.json").read_text(encoding="utf-8"))
assert prod_rep["production_lifter_verified"] is True and prod_rep["verification_scope"] == "production_pcrecomp_lifter"
assert harn_rep["production_lifter_verified"] is False and harn_rep["verification_scope"] == "harness_selftest_only"

fixtures = json.loads(fx_path.read_text(encoding="utf-8"))["fixtures"]

def run_fx(name, doc, extra_args=()):
    p = tmp / f"v04_{name}.json"
    out = tmp / f"v04_{name}_out.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    r = subprocess.run([sys.executable, str(tool), str(p), "--json-out", str(out), *extra_args],
                       capture_output=True, text=True)
    rep = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else None
    return r.returncode, rep

# 1. Hand-written lifted_c rejected under --require-real-lifter
hw = copy.deepcopy(fixtures[0]); hw["lifted_c"] = "void sub_00401000(void) {}"
rc, _ = run_fx("handwritten_forbidden", {"fixtures": [hw]}, ("--require-real-lifter",))
assert rc != 0, "Expected --require-real-lifter to reject hand-written lifted_c"

# 2. Negative fixture with invalid C syntax MUST fail with COMPILE_ERROR (never PASS!)
bad_c = copy.deepcopy(fixtures[0])
bad_c["expect_differential_failure"] = True
bad_c["fixture_mode"] = "harness_selftest_only"
bad_c["entry_symbol"] = "broken_fn"
bad_c["lifted_c"] = "this is invalid C syntax;"
rc, rep = run_fx("neg_compile_err", {"fixtures": [bad_c]})
assert rc == 1 and rep["results"][0]["failure_class"] == "COMPILE_ERROR", rep

# 3. Negative fixture with execution timeout MUST fail with EXEC_ERROR (never PASS!)
hang_c = copy.deepcopy(fixtures[0])
hang_c["expect_differential_failure"] = True
hang_c["fixture_mode"] = "harness_selftest_only"
hang_c["exec_timeout_sec"] = 0.25
hang_c["entry_symbol"] = "hang_fn"
hang_c["lifted_c"] = "void hang_fn(void) { for (;;) {} }"
rc, rep = run_fx("neg_timeout_err", {"fixtures": [hang_c]})
assert rc == 1 and rep["results"][0]["failure_class"] == "EXEC_ERROR", rep

# 4. Raw x86 immediate change (0x7FFFFFFF -> 0x00000000) re-lifts live and FAILS even without Unicorn!
imm_mut = copy.deepcopy(fixtures[0])
imm_mut["raw_x86_hex"] = "B8 00000000 83C001 C1E002 C3"
rc, rep = run_fx("raw_imm_changed", {"fixtures": [imm_mut]}, ("--require-real-lifter",))
assert rc == 1 and rep["results"][0]["failure_class"] == "SEMANTIC_MISMATCH", rep

# 5. x87 call landing mid-instruction MUST fail with DECODE_ERROR (even if expect_differential_failure=true!)
mid_call = {
    "id": "x87_mid_insn_call",
    "expect_differential_failure": True,
    "entry_va": "0x00404000",
    "raw_x86_hex": "D90500500000 E807000000 D8C1 D91D04500000 C3",
    "initial_state": {"gprs": {"esp": "0x00018000"}},
    "expected_state": {"gprs": {"esp": "0x00018000"}},
}
rc, rep = run_fx("mid_insn_call", {"fixtures": [mid_call]}, ("--require-real-lifter",))
assert rc == 1 and rep["results"][0]["failure_class"] == "DECODE_ERROR", rep

# 6. Undeclared EBX or MEM[0x4000] corruption MUST fail positive fixture
clobber = copy.deepcopy(fixtures[0])
clobber["fixture_mode"] = "harness_selftest_only"
clobber["entry_symbol"] = "clobber_fn"
clobber["lifted_c"] = "void clobber_fn(void) { g_eax = 0u; g_eflags = 0x44u; g_ebx = 0xDEADBEEFu; WMEM32(0x4000u, 0xBADF00Du); (void)POP32(g_esp); }"
rc, rep = run_fx("unobserved_clobber", {"fixtures": [clobber]})
assert rc == 1 and set(rep["results"][0]["mismatch_fields"]) >= {"ebx", "memory"}, rep

# 7. Direct unit checks: Oracle memory=50 (0x32) vs C memory=51 (0x33) -> FAIL; partial Oracle -> INCOMPLETE
spec = importlib.util.spec_from_file_location("vf_mod", tool)
vf_mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(vf_mod)
mem_case = copy.deepcopy(fixtures[1])
mem_case["expected_state"]["memory_u32"][0]["value"] = "0x00000033"
fake_lifted = {
    "eax": "0x00000032", "ecx": "0x00004000", "edx": "0x0", "ebx": "0x55667788",
    "esp": "0x00018000", "ebp": "0x0", "esi": "0x0", "edi": "0x0", "eflags": "0x00000012",
    "mem_0x00004008": "0x00000033", "mem_writes": {0x4008: 0x33},
}
fake_oracle = {
    "gprs": {"eax": 0x32, "ecx": 0x4000, "edx": 0, "ebx": 0x55667788, "esp": 0x18000, "ebp": 0, "esi": 0, "edi": 0},
    "eflags": 0x12,
    "memory_u32": {"0x00004008": 0x32},
    "mem_writes": {0x4008: 0x32},
}
diffs = vf_mod.compare_state(mem_case, fake_lifted, fake_oracle)
assert any("Oracle" in d and "0x00004008" in d for d in diffs), f"Oracle mem=50 vs C mem=51 missed: {diffs}"

st_partial, sum_partial = vf_mod.summarize_oracle([
    {"expect_differential_failure": False, "unicorn_oracle": "PASS"},
    {"expect_differential_failure": False, "unicorn_oracle": "SKIPPED_X87_STATE_INJECTION"},
])
assert st_partial == "INCOMPLETE" and sum_partial["passed"] == 1 and sum_partial["skipped"] == 1, (st_partial, sum_partial)
PY
echo "ok    F07/V04 production pcrecomp lifter differential suite & all 7 negative counterexamples verified"

echo "=== [8/9] Mobile APK/IPA gates (V07 IOSSIMULATOR, V08 decoder probe, libc++, 16 KiB) & PAK gate (V09 duplicates) ==="
python3 -B - "$HUB/tools/mobile/verify_engine_apk.py" "$HUB/tools/distribution/build_offline_pack.py" "$HUB/tools/mobile/package_ios_ipa.sh" "$TMP" <<'PY'
import hashlib, importlib.util, json, os, pathlib, plistlib, subprocess, sys, warnings, zipfile

def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

apk_mod = load_mod("verify_apk", pathlib.Path(sys.argv[1]))
pak_mod = load_mod("offline_pack", pathlib.Path(sys.argv[2]))
ios_sh = pathlib.Path(sys.argv[3])
tmp = pathlib.Path(sys.argv[4])

assert "libc++_shared.so" not in apk_mod.DEFAULT_SYSTEM_LIBS

b_old = apk_mod.parse_aapt2_badging("package: name='org.galport.demo' versionCode='1'\nsdkVersion:'28'\nnative-code: 'arm64-v8a'\n")
b_new = apk_mod.parse_aapt2_badging("package: name='org.galport.demo' versionCode='2'\nminSdkVersion:'28'\napplication-debuggable\nnative-code: 'arm64-v8a'\n")
assert b_old["app_id"] == "org.galport.demo" and b_old["min_sdk"] == 28 and not b_old["debuggable"]
assert b_new["app_id"] == "org.galport.demo" and b_new["min_sdk"] == 28 and b_new["debuggable"]

good_elf = "  LOAD           0x004000 0x0000000000014000 0x0000000000014000 0x002000 0x002000 R E 0x4000\n"
bad_congruence = "  LOAD           0x001000 0x0000000000002000 0x0000000000002000 0x002000 0x002000 R E 0x4000\n"
assert len(apk_mod.check_elf_load_segments_16k(good_elf, "libmain.so")) == 1
try:
    apk_mod.check_elf_load_segments_16k(bad_congruence, "libmain.so")
    raise AssertionError("Expected p_vaddr/p_offset incongruence rejection")
except ValueError:
    pass

# V08: required_ffmpeg_decoders=['vp8'] without provider or probe MUST fail; SHA-256-bound runtime probe MUST pass
fake_apk = tmp / "v08_probe.apk"
lib_bytes = b"SYNTHETIC_ARM64_LIBMAIN"
with zipfile.ZipFile(fake_apk, "w") as zf:
    zf.writestr("lib/arm64-v8a/libmain.so", lib_bytes)
def fake_run(*cmd):
    exe = pathlib.Path(str(cmd[0])).name
    if exe == "apksigner": return "Verified using v2 scheme (APK Signature Scheme v2): true\n"
    if exe == "zipalign": return "Verification successful\n"
    if exe == "aapt2" and "badging" in [str(x) for x in cmd]:
        return "package: name='org.galport.demo' versionCode='1'\nminSdkVersion:'28'\nnative-code: 'arm64-v8a'\n"
    if exe == "aapt2": return "package: org.galport.demo\n"
    if exe == "readelf":
        return "Machine: AArch64\nType: DYN\n 0x0000000e (SONAME) Library soname: [libmain.so]\n LOAD 0x000000 0x0000000000000000 0x0000000000000000 0x002000 0x002000 R E 0x4000\n"
    raise AssertionError(cmd)
apk_mod.run = fake_run
try:
    apk_mod.verify(fake_apk, pathlib.Path("/bt"), pathlib.Path("/readelf"),
                   {"app_id": "org.galport.demo", "expected_assets": [], "required_ffmpeg_decoders": ["vp8"]},
                   {"libs": ["libmain.so"]}, require_release=True)
    raise AssertionError("Expected V08 unverified vp8 rejection")
except ValueError:
    pass
probe_ok = {
    "provider_lib": "libmain.so",
    "provider_sha256": hashlib.sha256(lib_bytes).hexdigest(),
    "discovery_api": "avcodec_find_decoder_by_name",
    "decoders": {"vp8": {"registered": True, "sample_decode": "PASS"}},
}
rep_apk = apk_mod.verify(fake_apk, pathlib.Path("/bt"), pathlib.Path("/readelf"),
                         {"app_id": "org.galport.demo", "expected_assets": [], "required_ffmpeg_decoders": ["vp8"]},
                         {"libs": ["libmain.so"]}, require_release=True, decoder_probe=probe_ok)
assert rep_apk["verified_ffmpeg_decoders"] == ["vp8"] and rep_apk["distribution_stage"] == "internal_test_candidate"
assert rep_apk["release_ready"] is False and rep_apk["release_approved"] is False
rules_p = tmp / "apk_rules.json"
rules_p.write_text(json.dumps({"libs": ["libmain.so"], "flavors": {"prod": {"app_id": "org.galport.demo", "expected_assets": []}}}), encoding="utf-8")
assert subprocess.run([sys.executable, sys.argv[1], str(fake_apk), "--rules", str(rules_p), "--flavor", "prod",
                       "--build-tools", "/bt", "--readelf", "/readelf", "--approve-release"],
                      capture_output=True).returncode != 0

# V07: IOS executable + IOSSIMULATOR framework MUST be rejected; --approve-release without release result MUST be rejected
ftools = tmp / "v07_tools"; ftools.mkdir(exist_ok=True)
xc = ftools / "xcrun"
xc.write_text('#!/bin/sh\ncase "$*" in\n *Frameworks*) printf "    platform IOSSIMULATOR\\n" ;;\n *) printf "    platform IOS\\n" ;;\nesac\n')
xc.chmod(0o755)
app = tmp / "V07.app"; fw = app / "Frameworks/V07.framework"; fw.mkdir(parents=True)
(app / "V07").write_bytes(b"bin"); (app / "V07").chmod(0o755)
(fw / "V07").write_bytes(b"fw"); (fw / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "V07"}))
ic = {"CFBundlePrimaryIcon": {"CFBundleIconName": "AppIcon", "CFBundleIconFiles": []}}
(app / "Info.plist").write_bytes(plistlib.dumps({
    "CFBundleSupportedPlatforms": ["iPhoneOS"], "UIDeviceFamily": [1, 2],
    "CFBundleExecutable": "V07", "APGameIconOrigin": "original",
    "CFBundleIcons": ic, "CFBundleIcons~ipad": ic,
}))
env_ios = dict(os.environ, PATH=str(ftools) + os.pathsep + os.environ["PATH"], GP_ALLOWED_FRAMEWORKS="V07.framework")
assert subprocess.run(["sh", str(ios_sh), "V07", str(app), str(tmp / "V07_bad.ipa")],
                      capture_output=True, env=env_ios).returncode != 0
xc.write_text('#!/bin/sh\nprintf "V07 (architecture arm64):\\n    platform IOS\\n"\n')
# T08: Missing gp_profile.json MUST be rejected even when Mach-O slice is valid IOS!
assert subprocess.run(["sh", str(ios_sh), "V07", str(app), str(tmp / "V07_noprof.ipa")],
                      capture_output=True, env=env_ios).returncode != 0, "Missing gp_profile.json must be rejected"
(app / "gp_profile.json").write_text(json.dumps({"schema_version": 1, "profile_id": "v07", "files": []}), encoding="utf-8")
assert subprocess.run(["sh", str(ios_sh), "V07", str(app), str(tmp / "V07_ok.ipa")],
                      capture_output=True, env=env_ios).returncode == 0
# T07 & T08: package_ios_ipa.sh enforces launcher_art_manifest.json v2 SHA-256, rejects unlisted hero, and rejects missing declared hero
hero_payload = b"\x89PNG\r\n\x1a\nHERO_IPA_TEST_BYTES"
(app / "launcher_hero@3x.png").write_bytes(hero_payload)
assert subprocess.run(["sh", str(ios_sh), "V07", str(app), str(tmp / "V07_unlisted_hero.ipa")],
                      capture_output=True, env=env_ios).returncode != 0, "Unlisted hero without manifest must be rejected"
art_m = tmp / "launcher_art_manifest.json"
art_m.write_text(json.dumps({
    "schema_version": 2,
    "has_hero": True,
    "art_origin": "original",
    "format": "png",
    "sha256": hashlib.sha256(hero_payload).hexdigest(),
    "android_asset": "assets/launcher_hero.png",
    "ios_bundle_resource": "launcher_hero@3x.png",
}), encoding="utf-8")
assert subprocess.run(["sh", str(ios_sh), "--art-manifest", str(art_m), "V07", str(app), str(tmp / "V07_hero_ok.ipa")],
                      capture_output=True, env=env_ios).returncode == 0
(app / "launcher_hero@3x.png").write_bytes(hero_payload + b"TAMPER")
assert subprocess.run(["sh", str(ios_sh), "--art-manifest", str(art_m), "V07", str(app), str(tmp / "V07_hero_tamper.ipa")],
                      capture_output=True, env=env_ios).returncode != 0, "Tampered hero SHA-256 in .app must be rejected"
(app / "launcher_hero@3x.png").unlink()
assert subprocess.run(["sh", str(ios_sh), "--art-manifest", str(art_m), "V07", str(app), str(tmp / "V07_hero_missing.ipa")],
                      capture_output=True, env=env_ios).returncode != 0, "Missing declared hero in .app must be rejected"
assert subprocess.run(["sh", str(ios_sh), "--approve-release", "V07", str(app), str(tmp / "V07_nores.ipa")],
                      capture_output=True, env=env_ios).returncode != 0

# V09: Duplicate game/data.bin ZIP member (first corrupt, second valid) MUST be rejected
good_b, bad_b = b"valid-data-payload", b"corrupt-payload!!!"
row = {"name": "data.bin", "bytes": len(good_b), "sha256": hashlib.sha256(good_b).hexdigest(), "required": True}
prof = {"schema_version": 1, "profile_id": "v09-dup", "files": [row]}
dup_zip = tmp / "v09_dup.zip"
with warnings.catch_warnings():
    warnings.simplefilter("ignore", UserWarning)
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("manifest.json", json.dumps({"schema_version": 1, "profile_id": "v09-dup", "files": [row]}))
        zf.writestr("game/data.bin", bad_b)
        zf.writestr("game/data.bin", good_b)
prof_p = tmp / "v09_prof.json"; prof_p.write_text(json.dumps(prof), encoding="utf-8")
dup_pak = tmp / "v09_dup.pak"
pak_mod.encrypt_zip_to_pak(dup_zip, dup_pak, pak_mod.derive_key32("v09-key"), pak_mod.DEFAULT_TAG_DOMAIN)
assert subprocess.run([sys.executable, sys.argv[2], "--verify-pak", str(dup_pak), "--release-gate",
                       "--profile", str(prof_p), "--key-material", "v09-key"], capture_output=True).returncode != 0
assert subprocess.run([sys.executable, sys.argv[2], "--encrypt-zip", str(dup_zip), str(tmp / "v09_imp.pak"),
                       "--key-material", "v09-key"], capture_output=True).returncode != 0

with pak_mod.open_aes_ctr(b"\x11" * 32, b"\x22" * 12, force_portable=True) as p_ctr:
    ct_p = p_ctr.xor_at(123, b"GalgamePortableCtrCrossCheck!" * 5)
with pak_mod.open_aes_ctr(b"\x11" * 32, b"\x22" * 12, force_portable=False) as n_ctr:
    ct_n = n_ctr.xor_at(123, b"GalgamePortableCtrCrossCheck!" * 5)
assert ct_p == ct_n, "Native and portable AES-256-CTR outputs diverged!"
PY

SHA1="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$GDIR/data/script.bin")"
SZ1="$(stat -f%z "$GDIR/data/script.bin" 2>/dev/null || stat -c%s "$GDIR/data/script.bin")"
cat > "$TMP/profile.json" <<EOF
{
  "schema_version": 1,
  "profile_id": "demo-vn-v1",
  "files": [
    {"name": "data/script.bin", "bytes": $SZ1, "sha256": "$SHA1", "required": true}
  ]
}
EOF
python3 "$HUB/tools/distribution/build_offline_pack.py" \
    --game-dir "$GDIR" \
    --profile "$TMP/profile.json" \
    --key-material "demo-offline-pack-v1:selfcheck" \
    --pak-only "$TMP/demo.pak"

expect_fail "--verify-pak --release-gate requires --profile" \
    python3 "$HUB/tools/distribution/build_offline_pack.py" \
    --key-material "demo-offline-pack-v1:selfcheck" \
    --release-gate \
    --verify-pak "$TMP/demo.pak"

python3 "$HUB/tools/distribution/build_offline_pack.py" \
    --key-material "demo-offline-pack-v1:selfcheck" \
    --profile "$TMP/profile.json" \
    --release-gate \
    --verify-pak "$TMP/demo.pak" >/dev/null

cp "$TMP/demo.pak" "$TMP/tampered_eocd.pak"
cp "$TMP/demo.pak" "$TMP/tampered_body.pak"
python3 -B -c '
from pathlib import Path
for path, idx in [(Path("'"$TMP/tampered_eocd.pak"'"), -6), (Path("'"$TMP/tampered_body.pak"'"), -80)]:
    b = bytearray(path.read_bytes())
    b[idx] ^= 0xFF
    path.write_bytes(bytes(b))
'
for bad_pak in "$TMP/tampered_eocd.pak" "$TMP/tampered_body.pak"; do
    expect_fail "pak tamper detection $bad_pak" \
        python3 "$HUB/tools/distribution/build_offline_pack.py" \
        --key-material "demo-offline-pack-v1:selfcheck" \
        --profile "$TMP/profile.json" \
        --release-gate \
        --verify-pak "$bad_pak"
done
echo "ok    V07/V08/V09 mobile APK/IPA & offline .pak release-gate checks verified"

echo "=== [9/9] Backflow status source/evidence freshness (5.2) & required hub docs ==="
python3 -B "$HUB/tools/retro.py" check
python3 -B "$HUB/tools/audit/test_hub_workflow.py"
python3 -B "$HUB/tools/audit/test_reviewed_fixes.py" -v
python3 -B "$HUB/tools/audit/test_launcher_modes.py" -v
python3 "$HUB/tools/audit/check_backflow_status.py"

# 5.2 negative check: stale source digest MUST be rejected by check_backflow_status.py
python3 -B - "$HUB/docs/backflow_status.json" "$TMP/stale_backflow.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
first_sha_map = d["items"][0]["hub_files_sha256"]
first_key = next(iter(first_sha_map))
first_sha_map[first_key] = "f" * 64
pathlib.Path(sys.argv[2]).write_text(json.dumps(d), encoding="utf-8")
PY
expect_fail "stale hub_files_sha256 rejected by check_backflow_status.py" \
    python3 "$HUB/tools/audit/check_backflow_status.py" --status-file "$TMP/stale_backflow.json" --hub-root "$HUB"

for doc in README.md CHANGELOG.md docs/PLAYBOOK.md docs/AI_AGENT_BOOTSTRAP.md \
           docs/RETRO_GROWTH_PROTOCOL.md docs/PITFALLS_KB.md \
           docs/ENGINE_AND_TOOLS_CATALOG.md docs/PCRECOMP_PATCH_GUIDE.md \
           docs/backflow_status.json \
           cases/_TEMPLATE.md cases/001-bootstrap.md cases/002-saves.md cases/003-frame-time.md; do
    test -s "$HUB/$doc"
done
(cd "$HUB" && python3 -B -m unittest query.tests.test_catalog query.tests.test_query -v)
python3 -B "$HUB/scripts/verify_public.py"
echo "ok    all hub documents & evidence-bound backflow status tracker verified"
echo "=== ALL HUB SELF-CHECKS PASSED (host=$HOST_SUMMARY, platform=$HOST_PLATFORM, real_pcrecomp=PASS, unicorn_oracle=$UNICORN_STATUS, mobile_device_runtime=NOT_RUN) ==="
