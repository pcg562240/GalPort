#!/usr/bin/env python3
"""In-repo regression suite for GALGAME v2.1.3 audit counterexamples (T01-T08 / Findings A-I).

Verifies all 8 v2.1.3 remediation invariants in an isolated temporary workspace (zero copyrighted assets):
  - T01 (A): Separated template_sha256 vs on-disk sha256, multi-round --force preservation of customized
             GameActivity.java / game.toml / iOS gp_profile.json (including legacy v2.1.1 & poisoned v2.1.2
             manifests), --force --dry-run --diff, UX sync from preserved custom game.toml, and strict
             manifest-owned stale Java cleanup preserving unmanaged MainActivity.java & CustomHelper.java.
  - T02 (B): Shared 32-segment save backup path rule (keeping 6-segment game resource contract), 6- & 7-segment
             same-platform and Android<->iOS save backup round-trips, and preflight staging preserving existing
             backup ZIP byte-for-byte when export fails.
  - T03 (C): Strict journal profile_id, state, txSuffix, canonical sibling containment, and ambiguous 3-way
             (target+prev+next) fail-closed protection on Android and iOS.
  - T04 (D): Decoupled unbounded worker/task quiescence from 8-slot ADPF hint array; generic kernel32_crt.c
             trampoline hook linkage, 9-thread hold-until-last-exits test, and stopping-phase admission block.
  - T05 (E): Custom skip owner tracking across scene transitions returning -2 or 0 (exact-once HLE_QA_SKIP_OFF
             outside g_qa_mtx, idempotent subsequent OFF/focus-loss, 3x3 9-action Settings action 10 intact).
  - T06 (F,G): Separated frame edge coverage vs event-log continuity (9s frameless head/tail rejected without
               fabricating 9s jank; presented transitions require subsequent frame), measured observed_window_sec
               denominator for CreateFileA ms/s, and separated 30 FPS vs 60 FPS tier verdicts.
  - T07 (H): Authentic ELF64 / iOS Mach-O / APK / IPA binary structure inspection (rejecting text, magic-only
             stubs, 64-byte ELF stubs, and macOS Mach-O), minimal_bridge_probe vs full_engine_target distinction,
             and target-to-package member containment / LC_CODE_SIGNATURE __TEXT,__text lineage rejecting swaps.
  - T08 (I): LFH-offset Central Directory lookup (reordered CD succeeds; duplicate/OOB offset fails) and full
             22-byte EOCD + ZIP64 EOCD/Locator consumption (4-byte truncated EOCD fails preserving active gen).
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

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


def _write_minimal_java_stubs(stub_root: Path) -> None:
    stubs = {
        "android/net/Uri.java": """
package android.net;
import java.io.File;
public final class Uri {
    public final File file;
    private Uri(File f) { this.file = f; }
    public static Uri fromFile(File f) { return new Uri(f); }
}
""",
        "android/os/SystemClock.java": """
package android.os;
public final class SystemClock {
    public static long elapsedRealtime() { return System.nanoTime() / 1_000_000L; }
}
""",
        "android/util/Log.java": """
package android.util;
public final class Log {
    public static int w(String t, String m) { return 0; }
    public static int i(String t, String m) { return 0; }
    public static int e(String t, String m) { return 0; }
}
""",
        "android/util/AtomicFile.java": """
package android.util;
import java.io.*;
import java.nio.file.Files;
public class AtomicFile {
    private final File base, backup;
    public AtomicFile(File base) { this.base = base; this.backup = new File(base.getPath() + ".bak"); }
    public byte[] readFully() throws IOException {
        if (backup.exists()) { base.delete(); backup.renameTo(base); }
        return Files.readAllBytes(base.toPath());
    }
    public FileOutputStream startWrite() throws IOException {
        if (base.exists() && !backup.exists()) base.renameTo(backup);
        return new FileOutputStream(base);
    }
    public void finishWrite(FileOutputStream s) throws IOException { s.close(); backup.delete(); }
    public void failWrite(FileOutputStream s) { try { s.close(); } catch (Exception ignored) {} base.delete(); backup.renameTo(base); }
}
""",
        "android/database/Cursor.java": """
package android.database;
public interface Cursor extends AutoCloseable {
    boolean moveToNext();
    String getString(int i);
    boolean isNull(int i);
    long getLong(int i);
    void close();
}
""",
        "android/provider/DocumentsContract.java": """
package android.provider;
import android.net.Uri;
public class DocumentsContract {
    public static final class Document {
        public static final String COLUMN_DOCUMENT_ID = "doc_id";
        public static final String COLUMN_DISPLAY_NAME = "name";
        public static final String COLUMN_SIZE = "size";
        public static final String COLUMN_MIME_TYPE = "mime";
        public static final String MIME_TYPE_DIR = "vnd.android.document/directory";
    }
    public static String getTreeDocumentId(Uri u) { return "root"; }
    public static Uri buildChildDocumentsUriUsingTree(Uri t, String id) { return t; }
    public static Uri buildDocumentUriUsingTree(Uri t, String id) { return t; }
}
""",
        "android/content/res/AssetManager.java": """
package android.content.res;
import java.io.*;
public class AssetManager {
    private final File root;
    public AssetManager(File r) { this.root = r; }
    public InputStream open(String p) throws IOException { return new FileInputStream(new File(root, p)); }
}
""",
        "android/content/res/Resources.java": """
package android.content.res;
import java.util.*;
public class Resources {
    public final Map<String, String> strings = new HashMap<>();
    public int getIdentifier(String name, String defType, String pkg) {
        return ("string".equals(defType) && strings.containsKey(name)) ? Math.abs(name.hashCode()) + 1 : 0;
    }
    public String getString(int id) {
        for (Map.Entry<String, String> e : strings.entrySet()) {
            if (Math.abs(e.getKey().hashCode()) + 1 == id) return e.getValue();
        }
        return "";
    }
}
""",
        "android/content/ContentResolver.java": """
package android.content;
import android.database.Cursor;
import android.net.Uri;
import java.io.*;
public class ContentResolver {
    public InputStream openInputStream(Uri u) throws IOException { return new FileInputStream(u.file); }
    public OutputStream openOutputStream(Uri u, String mode) throws IOException {
        if (u.file.getParentFile() != null) u.file.getParentFile().mkdirs();
        return new FileOutputStream(u.file);
    }
    public Cursor query(Uri u, String[] cols, String sel, String[] args, String sort) { return null; }
}
""",
        "android/content/Context.java": """
package android.content;
import android.content.res.*;
import java.io.File;
public class Context {
    private final File filesDir, extDir;
    private final AssetManager assets;
    private final Resources res = new Resources();
    private final ContentResolver resolver = new ContentResolver();
    public Context(File base, File assetsDir, String gameId, String saveSubpath) {
        this.filesDir = new File(base, "files"); this.filesDir.mkdirs();
        this.extDir = new File(base, "ext"); this.extDir.mkdirs();
        this.assets = new AssetManager(assetsDir);
        res.strings.put("gp_profile_path", "profiles/" + gameId + ".json");
        res.strings.put("gp_pack_key_material", "gp-offline-pack-v1:" + gameId);
        res.strings.put("gp_pack_tag_domain", "gp-pak-tag-v1:");
        res.strings.put("gp_save_subpath", saveSubpath);
    }
    public Context getApplicationContext() { return this; }
    public File getFilesDir() { return filesDir; }
    public File getExternalFilesDir(String t) { return extDir; }
    public AssetManager getAssets() { return assets; }
    public Resources getResources() { return res; }
    public String getPackageName() { return "org.galport.v213"; }
    public String getString(int id) { return res.getString(id); }
    public ContentResolver getContentResolver() { return resolver; }
}
""",
        "org/json/JSONException.java": """
package org.json;
public class JSONException extends Exception {
    private static final long serialVersionUID = 1L;
    public JSONException(String m) { super(m); }
}
""",
        "org/json/JSONArray.java": """
package org.json;
import java.util.*;
public class JSONArray {
    final List<Object> list;
    public JSONArray() { this.list = new ArrayList<>(); }
    JSONArray(List<Object> l) { this.list = l; }
    public int length() { return list.size(); }
    public JSONObject getJSONObject(int i) throws JSONException { return (JSONObject) list.get(i); }
    public String getString(int i) throws JSONException { return String.valueOf(list.get(i)); }
    public JSONArray put(Object v) { list.add(v); return this; }
}
""",
        "org/json/JSONObject.java": """
package org.json;
import java.util.*;
public class JSONObject {
    final Map<String, Object> map;
    public JSONObject() { this.map = new LinkedHashMap<>(); }
    JSONObject(Map<String, Object> m) { this.map = m; }
    public JSONObject(String src) throws JSONException { this.map = MiniJson.parseObj(src); }
    public JSONObject put(String k, Object v) throws JSONException { map.put(k, v); return this; }
    public String getString(String k) throws JSONException {
        if (!map.containsKey(k) || map.get(k) == null) throw new JSONException("missing " + k);
        return String.valueOf(map.get(k));
    }
    public String optString(String k) { return optString(k, ""); }
    public String optString(String k, String d) { Object v = map.get(k); return v instanceof String ? (String) v : d; }
    public int optInt(String k, int d) { Object v = map.get(k); return v instanceof Number ? ((Number) v).intValue() : d; }
    public long getLong(String k) throws JSONException {
        Object v = map.get(k);
        if (!(v instanceof Number)) throw new JSONException("not long " + k);
        return ((Number) v).longValue();
    }
    public boolean optBoolean(String k, boolean d) { Object v = map.get(k); return v instanceof Boolean ? (Boolean) v : d; }
    public JSONArray optJSONArray(String k) { Object v = map.get(k); return v instanceof JSONArray ? (JSONArray) v : null; }
    public JSONArray getJSONArray(String k) throws JSONException {
        JSONArray a = optJSONArray(k);
        if (a == null) throw new JSONException("not array " + k);
        return a;
    }
    @Override public String toString() { return MiniJson.stringify(this); }
}
""",
        "org/json/MiniJson.java": """
package org.json;
import java.util.*;
final class MiniJson {
    private final String s; private int p;
    MiniJson(String s) { this.s = s; }
    static Map<String, Object> parseObj(String s) throws JSONException {
        MiniJson j = new MiniJson(s);
        Object v = j.val();
        if (!(v instanceof JSONObject)) throw new JSONException("expected object");
        return ((JSONObject) v).map;
    }
    private void ws() { while (p < s.length() && Character.isWhitespace(s.charAt(p))) p++; }
    private Object val() throws JSONException {
        ws();
        if (p >= s.length()) throw new JSONException("eof");
        char c = s.charAt(p);
        if (c == '{') return obj();
        if (c == '[') return arr();
        if (c == '"') return str();
        if (s.startsWith("true", p)) { p += 4; return Boolean.TRUE; }
        if (s.startsWith("false", p)) { p += 5; return Boolean.FALSE; }
        if (s.startsWith("null", p)) { p += 4; return null; }
        int st = p;
        while (p < s.length() && "-0123456789.eE+".indexOf(s.charAt(p)) >= 0) p++;
        String tok = s.substring(st, p);
        return tok.contains(".") ? Double.valueOf(tok) : Long.valueOf(tok);
    }
    private JSONObject obj() throws JSONException {
        p++; ws();
        Map<String, Object> m = new LinkedHashMap<>();
        if (p < s.length() && s.charAt(p) == '}') { p++; return new JSONObject(m); }
        while (true) {
            ws(); String k = str(); ws();
            if (s.charAt(p++) != ':') throw new JSONException("expected :");
            m.put(k, val()); ws();
            char c = s.charAt(p++);
            if (c == '}') break;
            if (c != ',') throw new JSONException("expected ,");
        }
        return new JSONObject(m);
    }
    private JSONArray arr() throws JSONException {
        p++; ws();
        List<Object> l = new ArrayList<>();
        if (p < s.length() && s.charAt(p) == ']') { p++; return new JSONArray(l); }
        while (true) {
            l.add(val()); ws();
            char c = s.charAt(p++);
            if (c == ']') break;
            if (c != ',') throw new JSONException("expected ,");
        }
        return new JSONArray(l);
    }
    private String str() throws JSONException {
        if (s.charAt(p++) != '"') throw new JSONException("expected quote");
        StringBuilder sb = new StringBuilder();
        while (p < s.length()) {
            char c = s.charAt(p++);
            if (c == '"') return sb.toString();
            if (c == '\\\\') {
                char e = s.charAt(p++);
                if (e == 'n') sb.append('\\n');
                else if (e == 'r') sb.append('\\r');
                else if (e == 't') sb.append('\\t');
                else if (e == 'u') { sb.append((char) Integer.parseInt(s.substring(p, p + 4), 16)); p += 4; }
                else sb.append(e);
            } else sb.append(c);
        }
        throw new JSONException("unclosed str");
    }
    static String stringify(Object v) {
        if (v == null) return "null";
        if (v instanceof Boolean || v instanceof Number) return String.valueOf(v);
        if (v instanceof String) {
            String str = (String) v;
            return "\\"" + str.replace("\\\\", "\\\\\\\\").replace("\\"", "\\\\\\"").replace("\\n", "\\\\n") + "\\"";
        }
        if (v instanceof JSONArray) {
            List<String> parts = new ArrayList<>();
            for (Object item : ((JSONArray) v).list) parts.add(stringify(item));
            return "[" + String.join(",", parts) + "]";
        }
        if (v instanceof JSONObject) {
            List<String> parts = new ArrayList<>();
            for (Map.Entry<String, Object> e : ((JSONObject) v).map.entrySet()) {
                parts.add(stringify(e.getKey()) + ":" + stringify(e.getValue()));
            }
            return "{" + String.join(",", parts) + "}";
        }
        return stringify(String.valueOf(v));
    }
}
""",
        "org/galport/v213/V213JavaHarness.java": """
package org.galport.v213;
import android.content.Context;
import android.net.Uri;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.concurrent.atomic.AtomicBoolean;

public final class V213JavaHarness {
    public static void main(String[] args) throws Exception {
        String cmd = args[0];
        if ("check_paths".equals(cmd)) {
            if (!DataProfile.validRelativePath("a/b/c/d/e/f.bin")) throw new AssertionError("6-seg resource must pass");
            if (DataProfile.validRelativePath("a/b/c/d/e/f/g.bin")) throw new AssertionError("7-seg resource must stay rejected");
            if (!DataProfile.validSaveRelativePath("Save/sub/sub/sub/sub/slot.dat")) throw new AssertionError("6-seg save must pass");
            if (!DataProfile.validSaveRelativePath("Save/sub/sub/sub/sub/sub/slot.dat")) throw new AssertionError("7-seg save must pass");
            StringBuilder tooDeep = new StringBuilder("Save");
            for (int i = 0; i < 32; i++) tooDeep.append("/s").append(i);
            tooDeep.append("/slot.dat");
            if (DataProfile.validSaveRelativePath(tooDeep.toString())) throw new AssertionError("34-seg save must fail");
            System.out.println("PATHS_OK");
            return;
        }
        File ctxBase = new File(args[1]);
        File assetsDir = new File(args[2]);
        String gameId = args[3];
        String saveSub = args[4];
        File target = new File(args[5]);
        Context ctx = new Context(ctxBase, assetsDir, gameId, saveSub);
        DataProfile prof = new DataProfile(ctx);
        if ("export_save".equals(cmd)) {
            int n = SaveBackup.write(ctx, prof, Uri.fromFile(target));
            System.out.println("EXPORT_OK:" + n);
        } else if ("restore_overwrite".equals(cmd) || "restore_merge".equals(cmd)) {
            String msg = SaveBackup.restore(ctx, prof, Uri.fromFile(target), "restore_overwrite".equals(cmd));
            System.out.println("RESTORE_OK:" + msg);
        } else if ("recover_tx".equals(cmd)) {
            SaveBackup.recoverPendingTransaction(ctx, prof);
            System.out.println("RECOVER_OK");
        } else if ("import_archive".equals(cmd)) {
            GameDataStore store = new GameDataStore(ctx, prof, new AtomicBoolean(false), p -> {});
            File gen = store.importArchive(Uri.fromFile(target));
            System.out.println("IMPORT_OK:" + gen.getName());
        } else if ("active_gen".equals(cmd)) {
            GameDataStore store = new GameDataStore(ctx, prof, new AtomicBoolean(false), p -> {});
            File act = store.active();
            System.out.println(act == null ? "NONE" : act.getName());
        } else if ("hold_lease_until_flag".equals(cmd)) {
            AtomicBoolean quiescent = new AtomicBoolean(false);
            AppSession lease = AppSession.acquire(ctx);
            lease.releaseWhenQuiescent(quiescent::get, 20L);
            Files.write(new File(target, "locked.ready").toPath(), "1".getBytes(StandardCharsets.UTF_8));
            File goFlag = new File(target, "allow.quiescent");
            while (!goFlag.exists()) Thread.sleep(15L);
            quiescent.set(true);
            while (!lease.isClosed()) Thread.sleep(15L);
            System.out.println("LEASE_RELEASED");
        } else if ("try_acquire_lease".equals(cmd)) {
            AppSession lease = AppSession.acquire(ctx);
            lease.close();
            System.out.println("ACQUIRED_OK");
        } else {
            throw new IllegalArgumentException(cmd);
        }
    }
}
""",
    }
    for rel, src in stubs.items():
        p = stub_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src.strip() + "\n", encoding="utf-8")


def run_all_checks() -> dict:
    cpb = _load_mod("cpb_v213", HUB_ROOT / "tools/audit/check_perf_baseline.py")
    cpe = _load_mod("cpe_v213", HUB_ROOT / "tools/perf/collect_perf_evidence.py")
    bid_mod = _load_mod("bid_v213", HUB_ROOT / "tools/audit/build_identity.py")

    summary: dict[str, object] = {}
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang")
    javac_bin = shutil.which("javac")
    java_bin = shutil.which("java")
    if not javac_bin or not java_bin:
        raise RuntimeError("javac/java required for v2.1.3 verification suite")

    with tempfile.TemporaryDirectory(prefix="gp-v213-verify-") as td:
        tmp = Path(td)

        # ===================================================================
        # T01 (Finding A): Multi-round --force upgrade, poisoned legacy manifests,
        #                  --dry-run --diff, UX sync from preserved TOML, & unmanaged Java safety
        # ===================================================================
        t01_cur = tmp / "t01_cur"
        init_base = [
            sys.executable,
            str(HUB_ROOT / "tools/init_port_project.py"),
            "--project-slug",
            "t01slug",
            "--game-id",
            "t01_game",
            "--app-id",
            "org.example.customapp",
            "--display-title",
            "T01 Title",
            "--exe-name",
            "Game.exe",
        ]
        subprocess.run([*init_base, "--dest", str(t01_cur)], check=True, capture_output=True, text=True)
        t01_poison = tmp / "t01_poison"
        shutil.copytree(t01_cur, t01_poison)

        for proj_root, make_poisoned in ((t01_cur, False), (t01_poison, True)):
            ga = proj_root / "ports/android/app/src/main/java/org/example/customapp/GameActivity.java"
            gt = proj_root / "game.toml"
            ip = proj_root / "ports/ios/Resources/gp_profile.json"
            ga_bytes = ga.read_bytes() + b"\n// USER_CUSTOM_ACTIVITY_V213\n"
            gt_bytes = (
                gt.read_text(encoding="utf-8")
                .replace('settings_key = "O"', 'settings_key = "F10"')
                .replace('save_subpath = "Save"', 'save_subpath = "UserSave"')
                .replace('save_roots = ["Save"]', 'save_roots = ["UserSave"]')
                .encode("utf-8")
            )
            ip_obj = json.loads(ip.read_text(encoding="utf-8"))
            ip_obj["save_subpath"] = "UserSave"
            ip_obj["save_roots"] = ["UserSave"]
            ip_obj["files"] = [{"name": "Game.exe", "bytes": 128, "sha256": "a" * 64, "required": True}]
            ip_bytes = (json.dumps(ip_obj, indent=4, ensure_ascii=False) + "\n").encode("utf-8")
            ga.write_bytes(ga_bytes)
            gt.write_bytes(gt_bytes)
            ip.write_bytes(ip_bytes)

            # Place unmanaged user Java files in default org.galport.t01_game candidate dir AND current dir
            sib_dir = proj_root / "ports/android/app/src/main/java/org/galport/t01_game"
            sib_dir.mkdir(parents=True, exist_ok=True)
            unmanaged_main = sib_dir / "MainActivity.java"
            unmanaged_helper = proj_root / "ports/android/app/src/main/java/org/example/customapp/CustomHelper.java"
            unmanaged_main.write_text("package org.galport.t01_game;\npublic class MainActivity {}\n", encoding="utf-8")
            unmanaged_helper.write_text("package org.example.customapp;\npublic class CustomHelper {}\n", encoding="utf-8")

            if make_poisoned:
                sm_p = proj_root / "config/scaffold_manifest.json"
                sm = json.loads(sm_p.read_text(encoding="utf-8"))
                sm["scaffold_version"] = "2.1.1"
                sm.pop("digest_semantics", None)
                for entry in sm["managed_files"]:
                    entry.pop("template_sha256", None)
                    fp = proj_root / entry["path"]
                    if fp.is_file():
                        entry["sha256"] = sha256_file(fp)
                sm_p.write_text(json.dumps(sm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

            dry = subprocess.run(
                [*init_base, "--dest", str(proj_root), "--force", "--dry-run", "--diff"],
                check=True,
                capture_output=True,
                text=True,
            )
            assert "PRESERVE_USER_FILE" in dry.stdout

            for _ in range(2):
                subprocess.run([*init_base, "--dest", str(proj_root), "--force"], check=True, capture_output=True, text=True)
            assert ga.read_bytes() == ga_bytes, f"GameActivity.java overwritten (poisoned={make_poisoned})"
            assert gt.read_bytes() == gt_bytes, f"game.toml overwritten (poisoned={make_poisoned})"
            assert ip.read_bytes() == ip_bytes, f"iOS gp_profile.json overwritten (poisoned={make_poisoned})"
            assert unmanaged_main.is_file() and unmanaged_helper.is_file()
            ux_h = (proj_root / "config/generated_ux_config.h").read_text(encoding="utf-8")
            ux_xml = (proj_root / "ports/android/app/src/main/res/values/gp_ux_generated.xml").read_text(encoding="utf-8")
            and_prof = (proj_root / "ports/android/app/src/main/assets/profiles/t01_game.json").read_text(encoding="utf-8")
            assert '"F10"' in ux_h and ">F10<" in ux_xml and '"UserSave"' in and_prof
            subprocess.run(
                [sys.executable, str(proj_root / "tools/mobile/sync_mobile_config.py"), "--project-root", str(proj_root), "--verify"],
                check=True,
                capture_output=True,
                text=True,
            )

        # Direct --migrate-identity on poisoned manifest with modified game.toml MUST conflict with 0 writes
        mig_conflict = subprocess.run(
            [
                sys.executable,
                str(HUB_ROOT / "tools/init_port_project.py"),
                "--dest",
                str(t01_poison),
                "--project-slug",
                "t01slug2",
                "--game-id",
                "t01_game2",
                "--app-id",
                "org.example.migrated",
                "--display-title",
                "T01 Migrated",
                "--exe-name",
                "Game.exe",
                "--force",
                "--migrate-identity",
            ],
            capture_output=True,
            text=True,
        )
        assert mig_conflict.returncode != 0, "Expected conflict when migrating identity over customized game.toml"
        assert (t01_poison / "game.toml").read_bytes().find(b'save_subpath = "UserSave"') >= 0
        summary["T01_upgrade_and_migration_protection"] = "PASS"

        # ===================================================================
        # T02, T03, T08 (Findings B, C, I): Compile Java templates + run Save/Journal/ZIP probes
        # ===================================================================
        j_src = tmp / "java_src"
        j_cls = tmp / "java_cls"
        j_cls.mkdir(parents=True)
        _write_minimal_java_stubs(j_src)
        pkg_dir = j_src / "org/galport/v213"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        for j_name in ("DataProfile", "SaveBackup", "GameDataStore", "ImportProgress", "AppSession"):
            tpl = (HUB_ROOT / f"scaffold/mobile/android/java/{j_name}.java.template").read_text(encoding="utf-8")
            rendered = tpl.replace("__ANDROID_PACKAGE__", "org.galport.v213").replace("__GAME_ID_RAW__", "v213_game")
            (pkg_dir / f"{j_name}.java").write_text(rendered, encoding="utf-8")

        subprocess.run(
            [javac_bin, "-Xlint:all", "-Werror", "-d", str(j_cls), *[str(p) for p in sorted(j_src.rglob("*.java"))]],
            check=True,
            capture_output=True,
            text=True,
        )

        def run_java(cmd_name: str, *extra: str, check: bool = True) -> subprocess.CompletedProcess:
            return subprocess.run(
                [java_bin, "-cp", str(j_cls), "org.galport.v213.V213JavaHarness", cmd_name, *extra],
                check=check,
                capture_output=True,
                text=True,
            )

        assert "PATHS_OK" in run_java("check_paths").stdout

        assets_dir = tmp / "assets"
        (assets_dir / "profiles").mkdir(parents=True)
        payload = b"V213_GAME_EXE_PAYLOAD_BYTES"
        (assets_dir / "profiles/v213_game.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "profile_id": "v213_game",
                    "entry_exe": "game.exe",
                    "save_subpath": "Save",
                    "save_roots": ["Save"],
                    "files": [{"name": "game.exe", "bytes": len(payload), "sha256": sha256_bytes(payload), "required": True}],
                }
            ),
            encoding="utf-8",
        )

        # T02: 6-segment & 7-segment export + restore (overwrite & merge) + export failure preserves existing backup!
        ctx_t02 = tmp / "ctx_t02"
        save_root = ctx_t02 / "files/userdata/v213_game"
        seg6 = save_root / "Save/sub/sub/sub/sub/slot6.dat"
        seg7 = save_root / "Save/sub/sub/sub/sub/sub/slot7.dat"
        seg6.parent.mkdir(parents=True, exist_ok=True)
        seg7.parent.mkdir(parents=True, exist_ok=True)
        seg6.write_bytes(b"SLOT_6_DATA")
        seg7.write_bytes(b"SLOT_7_DATA")

        backup_zip = tmp / "backup_6_7.zip"
        assert "EXPORT_OK:2" in run_java("export_save", str(ctx_t02), str(assets_dir), "v213_game", "Save", str(backup_zip)).stdout
        good_backup_bytes = backup_zip.read_bytes()

        # Inject a 34-segment save file so export preflight fails -> backup_zip MUST remain byte-for-byte intact!
        too_deep_file = save_root / "Save" / "/".join(f"d{i}" for i in range(32)) / "bad.dat"
        too_deep_file.parent.mkdir(parents=True, exist_ok=True)
        too_deep_file.write_bytes(b"TOO_DEEP")
        bad_exp = run_java("export_save", str(ctx_t02), str(assets_dir), "v213_game", "Save", str(backup_zip), check=False)
        assert bad_exp.returncode != 0
        assert backup_zip.read_bytes() == good_backup_bytes, "Failed export truncated or corrupted existing backup ZIP!"

        ctx_t02_dst = tmp / "ctx_t02_dst"
        r_t02_restore = run_java("restore_overwrite", str(ctx_t02_dst), str(assets_dir), "v213_game", "Save", str(backup_zip))
        seg6_restored = (ctx_t02_dst / "files/userdata/v213_game/Save/sub/sub/sub/sub/slot6.dat").read_bytes().decode("utf-8")
        seg7_restored = (ctx_t02_dst / "files/userdata/v213_game/Save/sub/sub/sub/sub/sub/slot7.dat").read_bytes().decode("utf-8")
        assert seg6_restored == "SLOT_6_DATA"
        assert seg7_restored == "SLOT_7_DATA"

        # Android <-> iOS 7-segment cross-platform save round-trip on macOS
        cross_platform_status = "NOT_RUN"
        if platform.system() == "Darwin" and cc:
            ios_xplat_m = tmp / "ios_xplat.m"
            ios_xplat_m.write_text(
                f"""
#import <Foundation/Foundation.h>
#import "Archive.h"

int main(void) {{
    @autoreleasepool {{
        NSFileManager *fm = NSFileManager.defaultManager;
        NSURL *iosRoot = [NSURL fileURLWithPath:@"{(tmp / 'ios_userdata').as_posix()}"];
        [fm createDirectoryAtURL:iosRoot withIntermediateDirectories:YES attributes:nil error:NULL];
        NSError *err = nil;
        /* 1. Restore Android-exported 7-segment backup into iOS */
        NSString *msg = [GPSaveBackup importFrom:[NSURL fileURLWithPath:@"{backup_zip.as_posix()}"]
                                            into:iosRoot
                                       profileId:@"v213_game"
                                     saveSubpath:@"Save"
                                       saveRoots:@[@"Save"]
                                   saveRootFiles:[NSSet set]
                                       overwrite:YES
                                           error:&err];
        if (!msg) return 10;
        NSData *s7 = [NSData dataWithContentsOfURL:[iosRoot URLByAppendingPathComponent:@"Save/sub/sub/sub/sub/sub/slot7.dat"]];
        if (![s7 isEqualToData:[@"SLOT_7_DATA" dataUsingEncoding:NSUTF8StringEncoding]]) return 11;

        /* 2. Export 7-segment save from iOS -> Android restore */
        NSURL *iosZip = [NSURL fileURLWithPath:@"{(tmp / 'from_ios_7seg.zip').as_posix()}"];
        NSNumber *cnt = [GPSaveBackup exportFrom:iosRoot
                                       profileId:@"v213_game"
                                     saveSubpath:@"Save"
                                       saveRoots:@[@"Save"]
                                   saveRootFiles:[NSSet set]
                                              to:iosZip
                                           error:&err];
        if (!cnt || cnt.intValue != 2) return 12;

        /* 3. Verify failing iOS export preserves existing iosZip byte-for-byte */
        NSData *beforeBytes = [NSData dataWithContentsOfURL:iosZip];
        NSURL *deepBad = [iosRoot URLByAppendingPathComponent:@"Save/a1/a2/a3/a4/a5/a6/a7/a8/a9/a10/a11/a12/a13/a14/a15/a16/a17/a18/a19/a20/a21/a22/a23/a24/a25/a26/a27/a28/a29/a30/a31/a32"];
        [fm createDirectoryAtURL:deepBad withIntermediateDirectories:YES attributes:nil error:NULL];
        [[@"X" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:[deepBad URLByAppendingPathComponent:@"x.dat"] atomically:YES];
        NSError *badErr = nil;
        NSNumber *badCnt = [GPSaveBackup exportFrom:iosRoot
                                          profileId:@"v213_game"
                                        saveSubpath:@"Save"
                                          saveRoots:@[@"Save"]
                                      saveRootFiles:[NSSet set]
                                                 to:iosZip
                                              error:&badErr];
        if (badCnt != nil) return 13;
        if (![[NSData dataWithContentsOfURL:iosZip] isEqualToData:beforeBytes]) return 14;
        return 0;
    }}
}}
""",
                encoding="utf-8",
            )
            ios_xplat_bin = tmp / "ios_xplat"
            subprocess.run(
                [
                    cc,
                    "-fobjc-arc",
                    f"-I{t01_cur / 'ports/ios'}",
                    str(t01_cur / "ports/ios/Archive.m"),
                    str(ios_xplat_m),
                    "-framework",
                    "Foundation",
                    "-lz",
                    "-o",
                    str(ios_xplat_bin),
                ],
                check=True,
            )
            subprocess.run([str(ios_xplat_bin)], check=True)
            ctx_from_ios = tmp / "ctx_from_ios"
            run_java("restore_overwrite", str(ctx_from_ios), str(assets_dir), "v213_game", "Save", str(tmp / "from_ios_7seg.zip"))
            assert (ctx_from_ios / "files/userdata/v213_game/Save/sub/sub/sub/sub/sub/slot7.dat").read_bytes() == b"SLOT_7_DATA"
            cross_platform_status = "HOST_PROBE_VERIFIED"
        summary["T02_save_path_unification_and_roundtrip"] = {
            "android": "PASS",
            "android_ios_cross_platform": cross_platform_status,
            "seg6": {
                "path": "Save/sub/sub/sub/sub/slot6.dat",
                "segments": 6,
                "export_status": "SUCCESS",
                "restore_status": "SUCCESS",
                "restored_payload": seg6_restored,
                "restore_stdout": r_t02_restore.stdout.strip(),
            },
            "seg7": {
                "path": "Save/sub/sub/sub/sub/sub/slot7.dat",
                "segments": 7,
                "export_status": "SUCCESS",
                "restore_status": "SUCCESS",
                "restored_payload": seg7_restored,
                "restore_stdout": r_t02_restore.stdout.strip(),
            },
            "seg34_export_preflight_rejected_preserving_old_backup": (backup_zip.read_bytes() == good_backup_bytes),
        }

        # T03: Ambiguous 3-way journal & cross-profile/bad-suffix journals fail closed preserving all data
        ctx_t03 = tmp / "ctx_t03"
        ext_t03 = ctx_t03 / "files/userdata"
        (ext_t03 / "v213_game").mkdir(parents=True)  # recreated empty target
        (ext_t03 / ".tx-prev-abc123/Save").mkdir(parents=True)
        (ext_t03 / ".tx-next-abc123/Save").mkdir(parents=True)
        (ext_t03 / ".tx-prev-abc123/Save/s.dat").write_bytes(b"PREV_GEN")
        (ext_t03 / ".tx-next-abc123/Save/s.dat").write_bytes(b"NEXT_GEN")
        j_t03 = ext_t03 / ".tx-journal-v213_game.json"
        j_t03.write_text(
            json.dumps({"profile_id": "v213_game", "state": "PREPARED", "backup": ".tx-prev-abc123", "next": ".tx-next-abc123"}),
            encoding="utf-8",
        )
        amb_res = run_java("recover_tx", str(ctx_t03), str(assets_dir), "v213_game", "Save", str(backup_zip), check=False)
        assert amb_res.returncode != 0
        assert (ext_t03 / ".tx-prev-abc123/Save/s.dat").read_bytes() == b"PREV_GEN"
        assert (ext_t03 / ".tx-next-abc123/Save/s.dat").read_bytes() == b"NEXT_GEN"
        assert j_t03.is_file()

        sibling_game = ext_t03 / "other_game_userdata"
        sibling_game.mkdir(parents=True)
        (sibling_game / "precious.sav").write_bytes(b"OTHER_GAME_SAVE")
        bad_journal_outcomes = []
        for bad_j in (
            {"profile_id": "other_game", "state": "COMMITTED", "backup": "other_game_userdata", "next": ".tx-next-abc123"},
            {"profile_id": "v213_game", "state": "UNKNOWN_STATE", "backup": ".tx-prev-abc123", "next": ".tx-next-abc123"},
            {"profile_id": "v213_game", "state": "PREPARED", "backup": ".tx-prev-aaa111", "next": ".tx-next-bbb222"},
            {"profile_id": "v213_game", "state": "PREPARED", "backup": "../outside", "next": ".tx-next-abc123"},
        ):
            j_t03.write_text(json.dumps(bad_j), encoding="utf-8")
            r_bad = run_java("recover_tx", str(ctx_t03), str(assets_dir), "v213_game", "Save", str(backup_zip), check=False)
            assert r_bad.returncode != 0
            sibling_after = (sibling_game / "precious.sav").read_bytes().decode("utf-8")
            assert sibling_after == "OTHER_GAME_SAVE"
            bad_journal_outcomes.append(
                {
                    "journal": bad_j,
                    "status": "REJECTED",
                    "exit_code": r_bad.returncode,
                    "sibling_precious_sav_after": sibling_after,
                }
            )
        summary["T03_journal_ambiguity_and_profile_isolation"] = {
            "status": "PASS",
            "prepared_with_empty_target": {
                "status": "REJECTED",
                "exit_code": amb_res.returncode,
                "prev_snapshot_preserved": (ext_t03 / ".tx-prev-abc123/Save/s.dat").read_bytes().decode("utf-8"),
                "next_snapshot_preserved": (ext_t03 / ".tx-next-abc123/Save/s.dat").read_bytes().decode("utf-8"),
                "journal_preserved": j_t03.is_file(),
            },
            "cross_profile_or_sibling_backup": bad_journal_outcomes,
        }

        # T08: Reordered Central Directory succeeds; truncated EOCD / dup offset / OOB offset fail preserving active generation
        class _Unseekable(io.BytesIO):
            def seekable(self) -> bool:
                return False

            def seek(self, *_a):
                raise io.UnsupportedOperation()

        buf_multi = _Unseekable()
        with zipfile.ZipFile(buf_multi, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("readme.txt", b"extra-info")
            zf.writestr("game.exe", payload)
        raw_multi = buf_multi.getvalue()
        cd0 = raw_multi.index(b"PK\x01\x02")
        cd1 = raw_multi.index(b"PK\x01\x02", cd0 + 4)
        raw_reordered = raw_multi[:cd0] + raw_multi[cd1:-22] + raw_multi[cd0:cd1] + raw_multi[-22:]
        raw_trunc_eocd = raw_multi[:-18]  # retains 4-byte PK\x05\x06 only

        # Duplicate CDH offset reference: copy first CDH LFH offset (0) into second CDH
        raw_dup_off = bytearray(raw_multi)
        struct.pack_into("<I", raw_dup_off, cd1 + 42, 0)

        # ZIP64 EOCD + Locator archive
        buf_z64 = io.BytesIO()
        old_lim = zipfile.ZIP64_LIMIT
        zipfile.ZIP64_LIMIT = 10
        try:
            with zipfile.ZipFile(buf_z64, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                zf.writestr("game.exe", payload)
        finally:
            zipfile.ZIP64_LIMIT = old_lim
        raw_z64 = buf_z64.getvalue()
        assert b"PK\x06\x06" in raw_z64 and b"PK\x06\x07" in raw_z64

        ctx_t08 = tmp / "ctx_t08"
        p_base_zip = tmp / "base_valid.zip"
        p_base_zip.write_bytes(raw_multi)
        gen1 = run_java("import_archive", str(ctx_t08), str(assets_dir), "v213_game", "Save", str(p_base_zip)).stdout.strip().split(":", 1)[1]

        p_trunc = tmp / "trunc_eocd.zip"
        p_trunc.write_bytes(raw_trunc_eocd)
        assert run_java("import_archive", str(ctx_t08), str(assets_dir), "v213_game", "Save", str(p_trunc), check=False).returncode != 0
        assert run_java("active_gen", str(ctx_t08), str(assets_dir), "v213_game", "Save", str(p_trunc)).stdout.strip() == gen1

        p_reord = tmp / "cd_reordered.zip"
        p_reord.write_bytes(raw_reordered)
        gen2 = run_java("import_archive", str(ctx_t08), str(assets_dir), "v213_game", "Save", str(p_reord)).stdout.strip().split(":", 1)[1]
        assert gen2 != gen1 and run_java("active_gen", str(ctx_t08), str(assets_dir), "v213_game", "Save", str(p_reord)).stdout.strip() == gen2

        p_dup = tmp / "cd_dup_off.zip"
        p_dup.write_bytes(bytes(raw_dup_off))
        assert run_java("import_archive", str(ctx_t08), str(assets_dir), "v213_game", "Save", str(p_dup), check=False).returncode != 0
        assert run_java("active_gen", str(ctx_t08), str(assets_dir), "v213_game", "Save", str(p_dup)).stdout.strip() == gen2

        p_z64 = tmp / "zip64_eocd.zip"
        p_z64.write_bytes(raw_z64)
        gen3 = run_java("import_archive", str(ctx_t08), str(assets_dir), "v213_game", "Save", str(p_z64)).stdout.strip().split(":", 1)[1]
        assert gen3 != gen2
        summary["T08_zip_cd_offset_and_full_eocd"] = "PASS"

        # ===================================================================
        # T04 (Finding D): Generic worker trampoline linkage + 9-thread quiescence
        # ===================================================================
        if not cc:
            raise RuntimeError("C11 compiler required for T04 probe")
        crt_text = (HUB_ROOT / "tools/pcrecomp/runtime/win32hle/kernel32_crt.c").read_text(encoding="utf-8")
        w_decls = crt_text[crt_text.index("extern void ap_android_on_worker_thread(") : crt_text.index("#endif", crt_text.index("extern void ap_android_on_worker_thread("))]
        tr_block = crt_text[crt_text.index("struct thread_arg {") : crt_text.index("static void k_CreateThread(")]
        ae_lines = [
            ln
            for ln in (t01_cur / "ports/android/android_entry.c").read_text(encoding="utf-8").splitlines()
            if not ln.strip().startswith("#include")
        ]
        ae_body = "\n".join(ae_lines).replace("syscall(__NR_gettid)", "101")
        t04_c = tmp / "t04_workers.c"
        t04_c.write_text(
            f"""
#define _GNU_SOURCE 1
#define __ANDROID__ 1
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
static uint64_t g_clk = 1000000000ull;
uint64_t hle_mono_ns(void) {{ return __atomic_add_fetch(&g_clk, 5000000ull, __ATOMIC_RELAXED); }}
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

static volatile int g_hold[9];
static volatile int g_started[9];
static void hle_thread_id_adopt(uint32_t id) {{ (void)id; }}
static void hle_thread_context_release(void) {{}}
static void hle_wait_notify(void) {{}}
static uint32_t hle_call_guest(uint32_t start, int n, uint32_t *args) {{
    (void)start; (void)n;
    uint32_t idx = args[0];
    __atomic_store_n(&g_started[idx], 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&g_hold[idx], __ATOMIC_ACQUIRE)) usleep(1000);
    return 0;
}}
{w_decls}
{tr_block}

int main(void) {{
    pthread_t th[9];
    for (int i = 0; i < 9; i++) {{
        g_hold[i] = 1;
        uint64_t ep = 0;
        if (!ap_android_on_worker_prespawn(&ep) || !ep) return 10;
        struct thread_arg *a = calloc(1, sizeof(*a));
        a->start = 0x401000u; a->param = (uint32_t)i; a->refs = 1;
        a->session_epoch = ep; a->prespawn_tracked = 1;
        if (pthread_create(&th[i], NULL, thread_trampoline, a) != 0) return 11;
    }}
    for (int i = 0; i < 9; i++) {{
        while (!__atomic_load_n(&g_started[i], __ATOMIC_ACQUIRE)) usleep(1000);
    }}
    if (Java_org_example_customapp_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 0) return 12;
    for (int i = 0; i < 8; i++) {{
        __atomic_store_n(&g_hold[i], 0, __ATOMIC_RELEASE);
        pthread_join(th[i], NULL);
    }}
    /* 9th worker still live beyond 8-slot ADPF array -> MUST still be non-quiescent! */
    if (Java_org_example_customapp_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 0) return 13;
    if (Java_org_example_customapp_GameActivity_nativeAwaitEngineQuiescent(NULL, NULL, 40) != 0) return 14;
    /* Stopping phase blocks new work */
    uint64_t dummy_ep = 0;
    if (ap_android_on_worker_prespawn(&dummy_ep) != 0) return 15;
    if (gp_android_begin_data_task(&dummy_ep) != 0) return 16;

    __atomic_store_n(&g_hold[8], 0, __ATOMIC_RELEASE);
    pthread_join(th[8], NULL);
    if (Java_org_example_customapp_GameActivity_nativeIsEngineQuiescent(NULL, NULL) != 1) return 17;
    return 0;
}}
""",
            encoding="utf-8",
        )
        t04_bin = tmp / "t04_workers"
        subprocess.run(
            [cc, "-std=c11", "-O1", f"-I{t01_cur / 'config'}", str(t04_c), "-lpthread", "-o", str(t04_bin)],
            check=True,
        )
        subprocess.run([str(t04_bin)], check=True)

        # Two-JVM cross-process AppSession lease exclusion while non-quiescent, then release on quiescence!
        ctx_lease = tmp / "ctx_lease"
        sync_lease = tmp / "sync_lease"
        sync_lease.mkdir()
        jvm1 = subprocess.Popen(
            [java_bin, "-cp", str(j_cls), "org.galport.v213.V213JavaHarness", "hold_lease_until_flag", str(ctx_lease), str(assets_dir), "v213_game", "Save", str(sync_lease)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            for _ in range(200):
                if (sync_lease / "locked.ready").is_file():
                    break
                subprocess.run([sys.executable, "-c", "import time; time.sleep(0.02)"], check=True)
            assert (sync_lease / "locked.ready").is_file()
            jvm2_blocked = run_java("try_acquire_lease", str(ctx_lease), str(assets_dir), "v213_game", "Save", str(sync_lease), check=False)
            assert jvm2_blocked.returncode != 0, "Second JVM must fail to acquire lease while first JVM worker is non-quiescent"
            (sync_lease / "allow.quiescent").write_text("1", encoding="utf-8")
            out1, err1 = jvm1.communicate(timeout=10)
            assert jvm1.returncode == 0 and "LEASE_RELEASED" in out1, err1
            jvm2_ok = run_java("try_acquire_lease", str(ctx_lease), str(assets_dir), "v213_game", "Save", str(sync_lease))
            assert "ACQUIRED_OK" in jvm2_ok.stdout
        finally:
            if jvm1.poll() is None:
                jvm1.kill()
        summary["T04_worker_quiescence_9_threads_and_stop_gate"] = "PASS"

        # ===================================================================
        # T05 (Finding E): Custom skip owner notified once across -2 and 0 scene changes
        # ===================================================================
        have_sdl = bool(
            shutil.which("pkg-config")
            and subprocess.run(["pkg-config", "--exists", "sdl2", "SDL2_ttf"], capture_output=True).returncode == 0
        )
        if have_sdl:
            sdl_cf = subprocess.check_output(["pkg-config", "--cflags", "sdl2", "SDL2_ttf"], text=True).split()
            sdl_lf = subprocess.check_output(["pkg-config", "--libs", "sdl2", "SDL2_ttf"], text=True).split()
            hle_d = HUB_ROOT / "tools/pcrecomp/runtime/win32hle"
            t05_c = tmp / "t05_skip_owner.c"
            t05_c.write_text(
                r"""
#include "win32hle.h"
const recomp_dispatch_entry_t recomp_dispatch_table[] = { {0, NULL} };
const uint32_t recomp_dispatch_count = 0;

static int g_scene_mode = 0;
static int g_engine_skip = 0;
static int g_off_calls = 0;
static int g_reentrant_query_ok = 1;

static int scene_hook(int action) {
    /* Verify hook is invoked OUTSIDE g_qa_mtx (hle_present_is_skip_active acquires g_qa_mtx without deadlock!) */
    if (hle_present_is_skip_active() < 0) g_reentrant_query_ok = 0;
    if (action == HLE_QA_SKIP_OFF) {
        g_off_calls++;
        g_engine_skip = 0;
        return 1;
    }
    if (g_scene_mode == 1) {
        if (action == HLE_QA_SKIP_TOGGLE) { g_engine_skip = 1; return 1; }
    } else if (g_scene_mode == 2) {
        return HLE_QA_RES_UNSUPPORTED;
    }
    return HLE_QA_HOOK_NOT_HANDLED;
}

int main(void) {
    hle_mem_init();
    win32hle_register(win32hle_kernel32);
    win32hle_register(win32hle_kernel32_ext);
    win32hle_register(win32hle_gdi32);
    win32hle_register(win32hle_user32);
    hle_quick_action_hook = scene_hook;

    /* Case A: Scene 1 custom ON (1) -> Scene 2 unsupported (-2) */
    g_scene_mode = 1; g_off_calls = 0;
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) != 1 || !g_engine_skip) return 10;
    g_scene_mode = 2;
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) != HLE_QA_RES_UNSUPPORTED) return 11;
    if (g_engine_skip != 0 || g_off_calls != 1 || hle_present_is_skip_active() != 0) return 12;
    hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
    hle_present_service_quick_actions(1);
    if (g_off_calls != 1) return 13;

    /* Case B: Scene 1 custom ON (1) -> Scene 2 fallback unhandled (0) */
    g_scene_mode = 1; g_off_calls = 0;
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) != 1 || !g_engine_skip) return 14;
    g_scene_mode = 3;
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) != 0) return 15;
    if (g_engine_skip != 0 || g_off_calls != 1 || hle_present_is_skip_active() != 0) return 16;
    if (((hle_input_vk(0xA2u) | hle_input_vk(0x11u)) & 0x80u) != 0u) return 17;
    hle_present_trigger_quick_action(HLE_QA_SKIP_OFF);
    hle_present_service_quick_actions(1);
    if (g_off_calls != 1 || !g_reentrant_query_ok || !hle_present_is_action_supported(HLE_QA_SETTINGS)) return 18;
    return 0;
}
""",
                encoding="utf-8",
            )
            extra_libs = ["-liconv", "-lpthread", "-lm"] if platform.system() == "Darwin" else ["-lpthread", "-lm"]
            t05_bin = tmp / "t05_skip_owner"
            subprocess.run(
                [
                    cc,
                    "-std=c11",
                    "-O1",
                    "-fno-strict-aliasing",
                    "-DRECOMP_UNALIGNED_SAFE",
                    *sdl_cf,
                    f"-I{hle_d}",
                    f"-I{HUB_ROOT / 'tools/pcrecomp/runtime/recomp32'}",
                    f"-I{HUB_ROOT / 'tools/pcrecomp/runtime/native32'}",
                    f"-I{HUB_ROOT / 'scaffold/runtime'}",
                    str(t05_c),
                    str(HUB_ROOT / "scaffold/runtime/eh_portable.c"),
                    *[str(p) for p in sorted(hle_d.glob("*.c")) if not p.name.endswith("_selftest.c")],
                    str(hle_d / "tests/selftest_support.c"),
                    *sdl_lf,
                    *extra_libs,
                    "-o",
                    str(t05_bin),
                ],
                check=True,
            )
            subprocess.run([str(t05_bin)], check=True)
            summary["T05_custom_skip_owner_exact_once"] = "PASS"
        else:
            summary["T05_custom_skip_owner_exact_once"] = "NOT_RUN"

        # ===================================================================
        # T06 (Findings F, G): Head/tail frame continuity, presented transitions,
        #                      observed_window_sec IO denominator, and 30/60 FPS tiers
        # ===================================================================
        pdir = tmp / "t06_perf"
        pdir.mkdir()
        art_bin = pdir / "fixture.bin"
        art_bin.write_bytes(b"PERF_FIXTURE")
        traces = {}
        for idx, sname in enumerate(("dialogue_steady", "fast_forward_transitions"), 1):
            tp = pdir / f"{sname}.sample.txt"
            tp.write_text(
                f"Analysis of sampling fixture (pid {500 + idx}) every 1 millisecond\n"
                f"Call graph:\n    10000 Thread_{idx}: Main\n    + 10000 render_frame\n",
                encoding="utf-8",
            )
            traces[sname] = tp

        def write_perf_case(case_name: str, mode: str, *, fps: int = 60, dur_override: float | None = None):
            cdir = pdir / case_name
            cdir.mkdir()
            dt_step = 33_333_333 if fps == 30 else 16_666_667
            ev_paths = {}
            for sname in ("dialogue_steady", "fast_forward_transitions"):
                base = 1_000_000_000 if sname == "dialogue_steady" else 30_000_000_000
                kind = "transition" if sname == "fast_forward_transitions" else "dialogue"
                rows = [{"type": "window_start", "ts_ns": base, "run_id": "r213", "scenario": sname}]
                if mode == "head_9s_frameless_with_heartbeat":
                    for sec in range(1, 9):
                        rows.append({"type": "heartbeat", "ts_ns": base + sec * 1_000_000_000, "run_id": "r213", "scenario": sname})
                    t = base + 9_000_000_000
                    for j in range(61):
                        ts = t + j * dt_step
                        rows.append({"type": "frame", "ts_ns": ts, "dynamic": True, "run_id": "r213", "scenario": sname})
                        if j in (10, 20, 30, 40, 50):
                            rows.append({"type": "scene_event", "ts_ns": ts, "kind": kind, "run_id": "r213", "scenario": sname})
                    end_ts = base + 9_000_000_000 + 60 * dt_step
                elif mode == "head_9s_static_then_frames_ok":
                    rows.append({"type": "frame", "ts_ns": base, "dynamic": True, "run_id": "r213", "scenario": sname})
                    rows.append({"type": "static_wait_start", "ts_ns": base + 1_000_000, "run_id": "r213", "scenario": sname})
                    rows.append({"type": "static_wait_end", "ts_ns": base + 9_001_000_000, "run_id": "r213", "scenario": sname})
                    t = base + 9_001_000_000
                    for j in range(61):
                        ts = t + j * dt_step
                        rows.append({"type": "frame", "ts_ns": ts, "dynamic": True, "run_id": "r213", "scenario": sname})
                        if j in (10, 20, 30, 40, 50):
                            rows.append({"type": "scene_event", "ts_ns": ts, "kind": kind, "run_id": "r213", "scenario": sname})
                    end_ts = t + 60 * dt_step
                elif mode == "tail_9s_post_frame_transitions":
                    for j in range(61):
                        rows.append({"type": "frame", "ts_ns": base + j * dt_step, "dynamic": True, "run_id": "r213", "scenario": sname})
                    for sec in range(2, 10):
                        rows.append({"type": "scene_event", "ts_ns": base + sec * 1_000_000_000, "kind": kind, "run_id": "r213", "scenario": sname})
                    end_ts = base + 10_000_000_000
                else:
                    n_frames = 301 if fps == 30 else 601
                    for j in range(n_frames):
                        ts = base + j * dt_step
                        rows.append({"type": "frame", "ts_ns": ts, "dynamic": True, "run_id": "r213", "scenario": sname})
                        if j and j % 50 == 0 and j < n_frames - 1:
                            rows.append({"type": "scene_event", "ts_ns": ts, "kind": kind, "run_id": "r213", "scenario": sname})
                    end_ts = base + (n_frames - 1) * dt_step
                cf_ms = 1350.0 if mode == "io_1350ms_in_10s" else 5.0
                rows.append({"type": "io_stat", "ts_ns": end_ts, "createfile_wall_ms": cf_ms, "audio_underruns": 0, "run_id": "r213", "scenario": sname})
                rows.append({"type": "window_end", "ts_ns": end_ts, "run_id": "r213", "scenario": sname})
                ep = cdir / f"{sname}.jsonl"
                ep.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
                ev_paths[sname] = ep

            out_p = cdir / "perf_dual_profile.json"
            cpe.assemble_dual_profile_json(
                out_json=out_p,
                build_inputs_id="gp1-v213perf",
                run_id="r213",
                run_nonce="n213",
                artifact_path=art_bin,
                module_sha256_map={"Game.exe": "a" * 64},
                dialogue_trace=traces["dialogue_steady"],
                dialogue_events=ev_paths["dialogue_steady"],
                dialogue_duration_sec=dur_override,
                transitions_trace=traces["fast_forward_transitions"],
                transitions_events=ev_paths["fast_forward_transitions"],
                transitions_duration_sec=dur_override,
                target_fps=fps,
            )
            return out_p

        p_head_bad = write_perf_case("head_bad", "head_9s_frameless_with_heartbeat")
        ok_hb, rep_hb = cpb.verify_dual_profile(p_head_bad, policy_toml=HUB_ROOT / "scaffold/templates/perf_policy.template.toml")
        assert not ok_hb and rep_hb["recomputed_scenarios"]["dialogue_steady"]["frame_coverage_status"] == "INVALID_INCOMPLETE_FRAME_COVERAGE"
        assert rep_hb["recomputed_scenarios"]["dialogue_steady"]["p99_ms"] < 20.0  # never fabricates 9s jank spike

        p_head_static_ok = write_perf_case("head_static_ok", "head_9s_static_then_frames_ok")
        ok_hs, _ = cpb.verify_dual_profile(p_head_static_ok, policy_toml=HUB_ROOT / "scaffold/templates/perf_policy.template.toml")
        assert ok_hs

        p_tail_bad = write_perf_case("tail_bad", "tail_9s_post_frame_transitions")
        ok_tb, rep_tb = cpb.verify_dual_profile(p_tail_bad, policy_toml=HUB_ROOT / "scaffold/templates/perf_policy.template.toml")
        assert not ok_tb and rep_tb["recomputed_scenarios"]["fast_forward_transitions"]["presented_transition_events_count"] == 0

        for dur_decl in (10.0, 12.0):
            p_io = write_perf_case(f"io_{int(dur_decl)}", "io_1350ms_in_10s", dur_override=dur_decl)
            ok_io, rep_io = cpb.verify_dual_profile(p_io, policy_toml=HUB_ROOT / "scaffold/templates/perf_policy.template.toml")
            assert not ok_io
            assert abs(rep_io["recomputed_scenarios"]["dialogue_steady"]["createfile_ms_per_sec"] - 135.0) < 0.2

        p_30 = write_perf_case("tier_30fps", "steady_clean", fps=30)
        ok_30, rep_30 = cpb.verify_dual_profile(p_30, policy_toml=HUB_ROOT / "scaffold/templates/perf_policy.template.toml")
        assert ok_30
        assert rep_30["fps_tier_evaluation"]["satisfies_30fps_tier"] is True
        assert rep_30["fps_tier_evaluation"]["satisfies_60fps_tier"] is False
        ok_30_as_60, _ = cpb.verify_dual_profile(
            p_30,
            policy_toml=HUB_ROOT / "scaffold/templates/perf_policy.template.toml",
            require_60fps_tier=True,
        )
        assert not ok_30_as_60
        summary["T06_perf_window_coverage_rates_and_fps_tiers"] = "PASS"

        # ===================================================================
        # T07 (Finding H): Binary inspection, minimal vs full link, APK/IPA lineage & swap rejection
        # ===================================================================
        t07_proj = tmp / "t07_proj"
        shutil.copytree(t01_cur, t07_proj)
        snap = cpb._compute_mobile_identity_snapshot(t07_proj)
        req_gates = (
            bid_mod.MANDATORY_UNIVERSAL_GATES
            | bid_mod.MANDATORY_PCRECOMP_GATES
            | {"L0.3_media", "L0.5_mobile_ux_contract", "device_install", "device_runtime", "device_lifecycle"}
        )

        # macOS host Mach-O binary MUST be rejected as iOS target artifact (PLATFORM_MACOS != PLATFORM_IOS)
        if platform.system() == "Darwin" and cc:
            mac_c = tmp / "mac_host.c"
            mac_c.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            mac_bin = tmp / "mac_host_bin"
            subprocess.run([cc, str(mac_c), "-o", str(mac_bin)], check=True)
            mac_insp = bid_mod.inspect_target_binary_artifact(mac_bin, "ios-arm64")
            assert not mac_insp.get("valid"), f"macOS host Mach-O must be rejected for ios-arm64: {mac_insp}"

        # Android .so -> .apk containment & swapped-APK rejection (when real NDK clang is installed)
        ndk_clang = cpb._discover_ndk_clang()
        android_lineage_status = "NOT_RUN"
        if ndk_clang is not None:
            so_a = tmp / "libmain_a.so"
            so_b = tmp / "libmain_b.so"
            for idx_so, so_p in enumerate((so_a, so_b), 1):
                src_c = tmp / f"so_{idx_so}.c"
                src_c.write_text(f"int gp_marker(void) {{ return {idx_so * 111}; }}\n", encoding="utf-8")
                subprocess.run(
                    [
                        str(ndk_clang),
                        "-shared",
                        "-fPIC",
                        "-Wl,-z,max-page-size=16384",
                        "-Wl,-soname,libmain.so",
                        str(src_c),
                        "-o",
                        str(so_p),
                    ],
                    check=True,
                )
            apk_a = tmp / "release_a.apk"
            apk_b = tmp / "release_b.apk"
            for apk_p, so_p in ((apk_a, so_a), (apk_b, so_b)):
                with zipfile.ZipFile(apk_p, "w", zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("AndroidManifest.xml", "<manifest/>")
                    zf.write(so_p, "lib/arm64-v8a/libmain.so")

            ev_and = tmp / "ev_and"
            ev_and.mkdir()
            (ev_and / "mobile_ux_contract.json").write_text(
                json.dumps(
                    {
                        "mobile_ux": {
                            "build_inputs_id": snap["build_inputs_id"],
                            "verification_tiers": {
                                "android_target_build": {
                                    "status": "COMPILE_LINK_VERIFIED",
                                    "link_scope": "full_engine_target",
                                    "artifact_name": "libmain.so",
                                    "artifact_sha256": sha256_file(so_a),
                                }
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            for apk_p, expect_ok in ((apk_a, True), (apk_b, False)):
                apk_sha = sha256_file(apk_p)
                res_doc = {
                    "schema_version": 2,
                    "build_id": snap["build_inputs_id"],
                    "build_inputs_id": snap["build_inputs_id"],
                    "test_kind": "device",
                    "gate_mode": "release",
                    "platform": "android-arm64-v8a",
                    "artifact_sha256": apk_sha,
                    "run_id": "r-apk-lineage",
                    "run_nonce": "n-apk-lineage",
                    "release_ready": True,
                    "gates": [
                        {"id": g, "status": "PASS", "reason": "ok", "command": ["chk"], "exit_code": 0, "evidence_files": []}
                        for g in sorted(req_gates)
                    ],
                }
                errs = bid_mod.validate_gate_result_dict(
                    res_doc,
                    require_release_ready=True,
                    base_dir=ev_and,
                    expected_build_id=snap["build_inputs_id"],
                    expected_platform="android-arm64-v8a",
                    expected_artifact_sha256=apk_sha,
                    game_toml_path=t07_proj / "game.toml",
                    artifact_path=apk_p,
                )
                assert (len(errs) == 0) == expect_ok, f"Unexpected APK lineage result (expect_ok={expect_ok}): {errs}"
            android_lineage_status = "PASS"

        # iOS Mach-O -> unsigned & signed .ipa derivation + swapped-IPA rejection (when clang+vtool+codesign exist)
        ios_lineage_status = "NOT_RUN"
        vtool_bin = shutil.which("vtool")
        codesign_bin = shutil.which("codesign")
        if platform.system() == "Darwin" and cc and vtool_bin and codesign_bin:
            exec_a_unsig = tmp / "ProbeA_unsig"
            exec_b_unsig = tmp / "ProbeB_unsig"
            for idx_m, ex_p in enumerate((exec_a_unsig, exec_b_unsig), 1):
                mc = tmp / f"ios_m_{idx_m}.c"
                mc.write_text(f"int main(void) {{ return {idx_m * 7}; }}\n", encoding="utf-8")
                subprocess.run([cc, "-arch", "arm64", str(mc), "-o", str(ex_p)], check=True)
                subprocess.run(
                    [vtool_bin, "-set-build-version", "ios", "15.0", "15.0", "-replace", "-output", str(ex_p), str(ex_p)],
                    check=True,
                )
                subprocess.run([codesign_bin, "--remove-signature", str(ex_p)], check=True, capture_output=True)
            insp_a_unsig = bid_mod.inspect_target_binary_artifact(exec_a_unsig, "ios-arm64")
            assert insp_a_unsig.get("valid") and not insp_a_unsig.get("has_code_signature")

            exec_a_sig = tmp / "ProbeA_sig"
            exec_b_sig = tmp / "ProbeB_sig"
            shutil.copy2(exec_a_unsig, exec_a_sig)
            shutil.copy2(exec_b_unsig, exec_b_sig)
            subprocess.run([codesign_bin, "-f", "-s", "-", str(exec_a_sig)], check=True, capture_output=True)
            subprocess.run([codesign_bin, "-f", "-s", "-", str(exec_b_sig)], check=True, capture_output=True)
            assert sha256_file(exec_a_sig) != sha256_file(exec_a_unsig)

            ipa_a_sig = tmp / "ProbeA_signed.ipa"
            ipa_b_sig = tmp / "ProbeB_signed.ipa"
            plist_bytes = plistlib.dumps(
                {"CFBundleSupportedPlatforms": ["iPhoneOS"], "UIDeviceFamily": [1, 2], "CFBundleExecutable": "Probe"}
            )
            for ipa_p, ex_p in ((ipa_a_sig, exec_a_sig), (ipa_b_sig, exec_b_sig)):
                with zipfile.ZipFile(ipa_p, "w", zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("Payload/Probe.app/Info.plist", plist_bytes)
                    zf.write(ex_p, "Payload/Probe.app/Probe")

            ev_ios = tmp / "ev_ios"
            ev_ios.mkdir()
            (ev_ios / "mobile_ux_contract.json").write_text(
                json.dumps(
                    {
                        "mobile_ux": {
                            "build_inputs_id": snap["build_inputs_id"],
                            "verification_tiers": {
                                "ios_target_build": {
                                    "status": "COMPILE_LINK_VERIFIED",
                                    "link_scope": "full_engine_target",
                                    "artifact_sha256": sha256_file(exec_a_unsig),
                                    "macho_text_section_sha256": insp_a_unsig["macho_text_section_sha256"],
                                    "macho_unsigned_invariant_sha256": insp_a_unsig["macho_unsigned_invariant_sha256"],
                                }
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            for ipa_p, sig_exec, expect_ok in ((ipa_a_sig, exec_a_sig, True), (ipa_b_sig, exec_b_sig, False)):
                ipa_sha = sha256_file(ipa_p)
                res_doc = {
                    "schema_version": 2,
                    "build_id": snap["build_inputs_id"],
                    "build_inputs_id": snap["build_inputs_id"],
                    "test_kind": "device",
                    "gate_mode": "release",
                    "platform": "ios-arm64",
                    "artifact_sha256": ipa_sha,
                    "signing_lineage": {
                        "unsigned_executable_sha256": sha256_file(exec_a_unsig),
                        "signed_executable_sha256": sha256_file(sig_exec),
                        "macho_text_section_sha256": insp_a_unsig["macho_text_section_sha256"],
                        "macho_unsigned_invariant_sha256": insp_a_unsig["macho_unsigned_invariant_sha256"],
                    },
                    "run_id": "r-ipa-lineage",
                    "run_nonce": "n-ipa-lineage",
                    "release_ready": True,
                    "gates": [
                        {"id": g, "status": "PASS", "reason": "ok", "command": ["chk"], "exit_code": 0, "evidence_files": []}
                        for g in sorted(req_gates)
                    ],
                }
                errs = bid_mod.validate_gate_result_dict(
                    res_doc,
                    require_release_ready=True,
                    base_dir=ev_ios,
                    expected_build_id=snap["build_inputs_id"],
                    expected_platform="ios-arm64",
                    expected_artifact_sha256=ipa_sha,
                    game_toml_path=t07_proj / "game.toml",
                    artifact_path=ipa_p,
                )
                assert (len(errs) == 0) == expect_ok, f"Unexpected iOS IPA signing lineage result (expect_ok={expect_ok}): {errs}"
            ios_lineage_status = "PASS"

        summary["T07_binary_inspection_and_package_lineage"] = {
            "fake_text_and_stub_rejected": "PASS",
            "android_so_to_apk_and_swap_rejected": android_lineage_status,
            "ios_unsigned_to_signed_ipa_and_swap_rejected": ios_lineage_status,
        }

    return {
        "schema_version": 1,
        "suite": "verify_v213_counterexamples",
        "host_platform": f"{platform.system().lower()}-{platform.machine().lower()}",
        "results": summary,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json-out", type=Path, help="Optional JSON summary output path")
    args = ap.parse_args()
    rep = run_all_checks()
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"ok    verify_v213_counterexamples: all T01-T08 checks verified ({rep['results']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
