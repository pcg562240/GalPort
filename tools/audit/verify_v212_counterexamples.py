#!/usr/bin/env python3
"""Comprehensive in-repo verification suite for GALGAME v2.1.2 remediations (T01..T08 / R01..R09).

Runs deterministic positive and negative behavioral probes against real generated C11, Java,
Objective-C (on Darwin), Python, and Shell artifacts inside an isolated temporary workspace.
Never touches original game directories or user saves.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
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
import tomllib
import zipfile
import zlib

HUB_ROOT = Path(__file__).resolve().parents[2]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        while chunk := fp.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class NonSeekableBuffer:
    """Non-seekable writer forcing Python zipfile to emit GPBF bit 3 streaming Data Descriptors."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def write(self, data: bytes | bytearray | memoryview) -> int:
        b = bytes(data)
        self._buf.extend(b)
        return len(b)

    def flush(self) -> None:
        pass

    def getvalue(self) -> bytes:
        return bytes(self._buf)


def build_v2_save_zip(zip_path: Path, profile_id: str, save_subpath: str, entries: list[tuple[str, bytes]]) -> None:
    files_meta = [
        {"path": rel, "bytes": len(data), "sha256": sha256_bytes(data)}
        for rel, data in entries
    ]
    manifest = {
        "schema_version": 2,
        "format": "galport-save-backup",
        "profile_id": profile_id,
        "save_subpath": save_subpath,
        "files": files_meta,
    }
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gp-save-manifest.json", json.dumps(manifest).encode("utf-8"))
        zf.writestr("gp-save-backup.txt", (profile_id + "\n").encode("utf-8"))
        for rel, data in entries:
            zf.writestr(rel, data)


def build_raw_streaming_zip(entries: list[tuple[bytes, bytes]], *, with_dd_sig: bool = True, zip64_dd: bool = False) -> bytes:
    """Construct a valid GPBF bit 3 Deflate ZIP with explicit 32-bit or ZIP64 Data Descriptors."""
    out = bytearray()
    cd = bytearray()
    for raw_name, payload in entries:
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        comp_obj = zlib.compressobj(6, zlib.DEFLATED, -15)
        comp_data = comp_obj.compress(payload) + comp_obj.flush()
        flags = 0x0008 | 0x0800  # bit 3 (Data Descriptor) + bit 11 (UTF-8)
        ver = 45 if zip64_dd else 20
        lfh_off = len(out)
        extra = b""
        if zip64_dd:
            # 0x0001 ZIP64 extra with zero placeholders in LFH when bit 3 is set
            extra = struct.pack("<HHQQ", 0x0001, 16, 0, 0)
            lfh_csize = 0xFFFFFFFF
            lfh_usize = 0xFFFFFFFF
        else:
            lfh_csize = 0
            lfh_usize = 0

        out.extend(
            struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                ver,
                flags,
                8,
                0,
                0,
                0,
                lfh_csize,
                lfh_usize,
                len(raw_name),
                len(extra),
            )
        )
        out.extend(raw_name)
        out.extend(extra)
        out.extend(comp_data)
        if with_dd_sig:
            out.extend(struct.pack("<I", 0x08074B50))
        if zip64_dd:
            out.extend(struct.pack("<IQQ", crc, len(comp_data), len(payload)))
        else:
            out.extend(struct.pack("<III", crc, len(comp_data), len(payload)))

        cd_extra = b""
        if zip64_dd:
            cd_extra = struct.pack("<HHQQ", 0x0001, 16, len(payload), len(comp_data))
            cd_csize = 0xFFFFFFFF
            cd_usize = 0xFFFFFFFF
        else:
            cd_csize = len(comp_data)
            cd_usize = len(payload)
        cd.extend(
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                ver,
                ver,
                flags,
                8,
                0,
                0,
                crc,
                cd_csize,
                cd_usize,
                len(raw_name),
                len(cd_extra),
                0,
                0,
                0,
                0,
                lfh_off,
            )
        )
        cd.extend(raw_name)
        cd.extend(cd_extra)

    cd_off = len(out)
    out.extend(cd)
    out.extend(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(cd), cd_off, 0))
    return bytes(out)


def write_java_test_shims(shim_dir: Path) -> list[str]:
    shims = {
        "android/net/Uri.java": """
package android.net;
import java.io.File;
public class Uri {
    public final File file;
    public Uri(File f) { this.file = f; }
    public static Uri fromFile(File f) { return new Uri(f); }
}
""",
        "android/os/SystemClock.java": """
package android.os;
public class SystemClock {
    public static long elapsedRealtime() { return System.nanoTime() / 1_000_000L; }
}
""",
        "android/util/Log.java": """
package android.util;
public class Log {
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
    private final File assetsRoot;
    public AssetManager(File r) { this.assetsRoot = r; }
    public InputStream open(String p) throws IOException { return new FileInputStream(new File(assetsRoot, p)); }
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
    public Context(File base, File assetsDir, String gameId, String saveSubpath, String archiveEnc) {
        this.filesDir = new File(base, "files"); this.filesDir.mkdirs();
        this.extDir = new File(base, "ext"); this.extDir.mkdirs();
        this.assets = new AssetManager(assetsDir);
        res.strings.put("gp_profile_path", "profiles/" + gameId + ".json");
        res.strings.put("gp_pack_key_material", "gp-offline-pack-v1:" + gameId);
        res.strings.put("gp_pack_tag_domain", "gp-pak-tag-v1:");
        res.strings.put("gp_save_subpath", saveSubpath);
        if (archiveEnc != null) res.strings.put("gp_archive_encoding", archiveEnc);
    }
    public Context getApplicationContext() { return this; }
    public File getFilesDir() { return filesDir; }
    public File getExternalFilesDir(String t) { return extDir; }
    public AssetManager getAssets() { return assets; }
    public Resources getResources() { return res; }
    public String getPackageName() { return "org.galport.demo_vn"; }
    public String getString(int id) { return res.getString(id); }
    public ContentResolver getContentResolver() { return resolver; }
}
""",
        "org/json/JSONException.java": """
package org.json;
public class JSONException extends Exception { public JSONException(String m) { super(m); } }
""",
        "org/json/JSONArray.java": """
package org.json;
import java.util.*;
public class JSONArray {
    final List<Object> list;
    public JSONArray() { this.list = new ArrayList<>(); }
    public JSONArray(List<Object> l) { this.list = l; }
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
    public JSONObject(String src) throws JSONException { this.map = SimpleJson.parseObj(src); }
    public JSONObject put(String k, Object v) throws JSONException { map.put(k, v); return this; }
    public boolean has(String k) { return map.containsKey(k); }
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
    @Override public String toString() { return SimpleJson.stringify(this); }
}
""",
        "org/json/SimpleJson.java": """
package org.json;
import java.util.*;
final class SimpleJson {
    private final String s; private int p;
    SimpleJson(String s) { this.s = s; }
    static Map<String, Object> parseObj(String s) throws JSONException {
        SimpleJson j = new SimpleJson(s);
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
        return tok.contains(".") ? Double.parseDouble(tok) : Long.parseLong(tok);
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
        "org/galport/demo_vn/V212ProbeRunner.java": """
package org.galport.demo_vn;
import android.content.Context;
import android.net.Uri;
import java.io.File;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

public class V212ProbeRunner {
    public static void main(String[] args) throws Exception {
        String mode = args[0];
        File ctxBase = new File(args[1]);
        File assetsDir = new File(args[2]);
        String gameId = args[3];
        String saveSub = args[4];
        File target = new File(args[5]);
        String enc = args.length > 6 ? args[6] : null;
        Context ctx = new Context(ctxBase, assetsDir, gameId, saveSub, enc);
        DataProfile prof = new DataProfile(ctx);
        if ("restore_overwrite".equals(mode) || "restore_merge".equals(mode)) {
            String msg = SaveBackup.restore(ctx, prof, Uri.fromFile(target), "restore_overwrite".equals(mode));
            System.out.println("OK:" + msg);
        } else if ("recover_tx".equals(mode)) {
            SaveBackup.recoverPendingTransaction(ctx, prof);
            System.out.println("RECOVER_OK");
        } else if ("import_archive".equals(mode)) {
            GameDataStore store = new GameDataStore(ctx, prof, new AtomicBoolean(false), p -> {});
            File dir = store.importArchive(Uri.fromFile(target));
            System.out.println("OK:" + dir.getAbsolutePath());
        } else if ("query_active".equals(mode)) {
            GameDataStore store = new GameDataStore(ctx, prof, new AtomicBoolean(false), p -> {});
            File act = store.active();
            System.out.println(act != null ? act.getAbsolutePath() : "NONE");
        } else if ("session_reaper_test".equals(mode)) {
            /* T03: Verify lease stays locked while probe returns false, then releases asynchronously on true! */
            AtomicBoolean engineQuiescent = new AtomicBoolean(false);
            AppSession lease = AppSession.acquire(ctx);
            lease.releaseWhenQuiescent(engineQuiescent::get, 25L);
            if (lease.isClosed() || !lease.isStopping() || !AppSession.isStoppingSession() || !AppSession.isLocked(ctx)) {
                throw new AssertionError("Lease prematurely closed while engine non-quiescent");
            }
            boolean blockedConcurrent = false;
            try {
                AppSession.acquire(ctx);
            } catch (IOException expected) {
                blockedConcurrent = expected.getMessage() != null && expected.getMessage().contains("后台完成退出");
            }
            if (!blockedConcurrent) throw new AssertionError("Concurrent acquire must fail while stopping");
            engineQuiescent.set(true);
            long deadline = System.currentTimeMillis() + 2000L;
            while (!lease.isClosed() && System.currentTimeMillis() < deadline) {
                Thread.sleep(20L);
            }
            if (!lease.isClosed() || lease.isStopping() || AppSession.isStoppingSession() || AppSession.isLocked(ctx)) {
                throw new AssertionError("Reaper failed to release lease once engine became quiescent");
            }
            /* Idempotent double close + fresh acquire must succeed */
            lease.close();
            try (AppSession next = AppSession.acquire(ctx)) {
                if (next == null) throw new AssertionError("Fresh acquire after reaper release failed");
            }
            System.out.println("SESSION_REAPER_OK");
        }
    }
}
""",
    }
    out = []
    for rel, code in shims.items():
        fp = shim_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(code.strip() + "\n", encoding="utf-8")
        out.append(str(fp))
    return out


def independent_hand_oracle(intervals_ms: list[float], budget_ms: float) -> dict:
    """Independent reference oracle for T05 frame interval statistics (written without calling collector/verifier)."""
    ordered = sorted(intervals_ms)
    n = len(ordered)
    assert n > 0

    def lin_pct(p: float) -> float:
        r = (p / 100.0) * (n - 1)
        lo = int(math.floor(r))
        hi = int(math.ceil(r))
        return round(ordered[lo] * (1.0 - (r - lo)) + ordered[hi] * (r - lo), 3)

    misses = sum(1 for v in intervals_ms if v > budget_ms * 1.5)
    jank = sum(1 for v in intervals_ms if v > budget_ms * 3.0)
    return {
        "count": n,
        "p50_ms": lin_pct(50.0),
        "p95_ms": lin_pct(95.0),
        "p99_ms": lin_pct(99.0),
        "deadline_miss_pct": round(100.0 * misses / n, 3),
        "severe_jank_count": jank,
    }


def run_all_checks() -> dict:
    summary: dict[str, object] = {}
    cpb = load_mod("cpb", HUB_ROOT / "tools/audit/check_perf_baseline.py")
    cpe = load_mod("cpe", HUB_ROOT / "tools/perf/collect_perf_evidence.py")
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        raise RuntimeError("Missing C11 compiler (cc/clang)")

    with tempfile.TemporaryDirectory(prefix="gp-v212-verify-") as td:
        tmp = Path(td)
        demo = tmp / "demo_port"
        subprocess.run(
            [
                sys.executable,
                str(HUB_ROOT / "tools/init_port_project.py"),
                "--dest",
                str(demo),
                "--project-slug",
                "demo",
                "--game-id",
                "demo_vn",
                "--display-title",
                "Demo VN",
                "--exe-name",
                "Game.exe",
                "--save-subpath",
                "Save",
            ],
            check=True,
            capture_output=True,
        )

        # -------------------------------------------------------------------
        # T01 & T02 & T03 (Java / Android host behavioral checks)
        # -------------------------------------------------------------------
        have_java = bool(shutil.which("javac") and shutil.which("java"))
        if have_java:
            assets_dir = demo / "ports/android/app/src/main/assets"
            shim_dir = tmp / "java_shims"
            cls_dir = tmp / "java_cls"
            cls_dir.mkdir(parents=True, exist_ok=True)
            shim_files = write_java_test_shims(shim_dir)
            pkg_dir = demo / "ports/android/app/src/main/java/org/galport/demo_vn"
            subprocess.run(
                [
                    "javac",
                    "-d",
                    str(cls_dir),
                    *shim_files,
                    str(pkg_dir / "DataProfile.java"),
                    str(pkg_dir / "ImportProgress.java"),
                    str(pkg_dir / "GameDataStore.java"),
                    str(pkg_dir / "SaveBackup.java"),
                    str(pkg_dir / "AppSession.java"),
                ],
                check=True,
            )

            # T01.A: Deep 10-level unrelated userdata preserved across overwrite AND merge
            deep_rel = "outside/a/b/c/d/e/f/g/h/independent.dat"
            deep_bytes = b"DEEP_UNRELATED_USERDATA_MUST_SURVIVE"
            good_save_zip = tmp / "t01_good_save.zip"
            build_v2_save_zip(
                good_save_zip,
                "demo_vn",
                "Save",
                [("Save/slot01.dat", b"NEW_1"), ("Save/slot02.dat", b"NEW_2")],
            )
            for mode in ("restore_overwrite", "restore_merge"):
                cdir = tmp / f"t01_{mode}"
                uroot = cdir / "files/userdata/demo_vn"
                (uroot / "Save").mkdir(parents=True, exist_ok=True)
                (uroot / "Save/slot01.dat").write_bytes(b"OLD_1")
                dp = uroot / deep_rel
                dp.parent.mkdir(parents=True, exist_ok=True)
                dp.write_bytes(deep_bytes)
                subprocess.run(
                    [
                        "java",
                        "-cp",
                        str(cls_dir),
                        "org.galport.demo_vn.V212ProbeRunner",
                        mode,
                        str(cdir),
                        str(assets_dir),
                        "demo_vn",
                        "Save",
                        str(good_save_zip),
                    ],
                    check=True,
                    capture_output=True,
                )
                assert dp.is_file() and dp.read_bytes() == deep_bytes, f"T01 {mode} lost deep unrelated file"
                want_slot1 = b"NEW_1" if mode == "restore_overwrite" else b"OLD_1"
                assert (uroot / "Save/slot01.dat").read_bytes() == want_slot1
                assert (uroot / "Save/slot02.dat").read_bytes() == b"NEW_2"

            # T01.B: Unreadable directory (0000) during snapshot aborts BEFORE touching live userRoot (non-root POSIX)
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                unreadable_ctx = tmp / "t01_unreadable"
                uroot_u = unreadable_ctx / "files/userdata/demo_vn"
                (uroot_u / "Save").mkdir(parents=True, exist_ok=True)
                (uroot_u / "Save/slot01.dat").write_bytes(b"KEEP_OLD_SLOT")
                locked_sub = uroot_u / "outside/locked_sub"
                locked_sub.mkdir(parents=True, exist_ok=True)
                (locked_sub / "secret.dat").write_bytes(b"KEEP_SECRET")
                os.chmod(locked_sub, 0o000)
                try:
                    r_unr = subprocess.run(
                        [
                            "java",
                            "-cp",
                            str(cls_dir),
                            "org.galport.demo_vn.V212ProbeRunner",
                            "restore_overwrite",
                            str(unreadable_ctx),
                            str(assets_dir),
                            "demo_vn",
                            "Save",
                            str(good_save_zip),
                        ],
                        capture_output=True,
                        text=True,
                    )
                finally:
                    os.chmod(locked_sub, 0o755)
                assert r_unr.returncode != 0, "Unreadable directory during snapshot must fail closed"
                assert (uroot_u / "Save/slot01.dat").read_bytes() == b"KEEP_OLD_SLOT"
                assert (locked_sub / "secret.dat").read_bytes() == b"KEEP_SECRET"

                # T01.C / R02: Recovery rename fault preserves prev/next/journal and recovers cleanly after clearing fault
                r02_ctx = tmp / "t01_r02"
                udata_p = r02_ctx / "files/userdata"
                prev_d = udata_p / ".tx-prev-demo_vn-tx1"
                next_d = udata_p / ".tx-next-demo_vn-tx1"
                (prev_d / "Save").mkdir(parents=True, exist_ok=True)
                (next_d / "Save").mkdir(parents=True, exist_ok=True)
                (prev_d / "Save/slot01.dat").write_bytes(b"SURVIVING_PREV")
                (next_d / "Save/slot01.dat").write_bytes(b"CANDIDATE_NEXT")
                jf = udata_p / ".tx-journal-demo_vn.json"
                jf.write_text(
                    json.dumps({"profile_id": "demo_vn", "state": "PREPARED", "backup": prev_d.name, "next": next_d.name}),
                    encoding="utf-8",
                )
                os.chmod(udata_p, 0o555)
                try:
                    r_f1 = subprocess.run(
                        [
                            "java",
                            "-cp",
                            str(cls_dir),
                            "org.galport.demo_vn.V212ProbeRunner",
                            "recover_tx",
                            str(r02_ctx),
                            str(assets_dir),
                            "demo_vn",
                            "Save",
                            str(good_save_zip),
                        ],
                        capture_output=True,
                        text=True,
                    )
                    assert r_f1.returncode != 0, "Failed recovery rename must throw error"
                    assert (prev_d / "Save/slot01.dat").read_bytes() == b"SURVIVING_PREV"
                    assert jf.is_file(), "Journal must remain for retry after failed recovery"
                finally:
                    os.chmod(udata_p, 0o755)
                subprocess.run(
                    [
                        "java",
                        "-cp",
                        str(cls_dir),
                        "org.galport.demo_vn.V212ProbeRunner",
                        "recover_tx",
                        str(r02_ctx),
                        str(assets_dir),
                        "demo_vn",
                        "Save",
                        str(good_save_zip),
                    ],
                    check=True,
                    capture_output=True,
                )
                assert (udata_p / "demo_vn/Save/slot01.dat").read_bytes() == b"SURVIVING_PREV"
                assert not jf.exists()

            # T02 / R03: Streaming Deflate ZIP (stdlib non-seekable, raw no-sig DD, ZIP64 DD, & corrupt DD rejection)
            t02_assets = tmp / "t02_assets"
            (t02_assets / "profiles").mkdir(parents=True, exist_ok=True)
            f1 = b"MZ_GAME_EXE_STREAMING_PAYLOAD_" * 150
            f2 = b"ARCHIVE_SECOND_ENTRY_PAYLOAD_" * 120
            (t02_assets / "profiles/demo_vn.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "profile_id": "demo_vn",
                        "title": "Demo",
                        "entry_exe": "Game.exe",
                        "files": [
                            {"name": "Game.exe", "bytes": len(f1), "sha256": sha256_bytes(f1), "required": True},
                            {"name": "data/arc.bin", "bytes": len(f2), "sha256": sha256_bytes(f2), "required": True},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            ns = NonSeekableBuffer()
            with zipfile.ZipFile(ns, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("Game.exe", f1)
                zf.writestr("data/arc.bin", f2)
            std_stream_zip = tmp / "t02_std_stream.zip"
            std_stream_zip.write_bytes(ns.getvalue())
            assert (struct.unpack_from("<H", std_stream_zip.read_bytes(), 6)[0] & 0x0008) != 0

            nosig_zip = tmp / "t02_nosig_dd.zip"
            nosig_zip.write_bytes(build_raw_streaming_zip([(b"Game.exe", f1), (b"data/arc.bin", f2)], with_dd_sig=False, zip64_dd=False))

            z64_dd_zip = tmp / "t02_zip64_dd.zip"
            z64_dd_zip.write_bytes(build_raw_streaming_zip([(b"Game.exe", f1), (b"data/arc.bin", f2)], with_dd_sig=True, zip64_dd=True))

            for tag, zpath, enc_arg in (
                ("stdlib_auto", std_stream_zip, []),
                ("stdlib_utf8", std_stream_zip, ["UTF-8"]),
                ("nosig_dd_auto", nosig_zip, []),
                ("zip64_dd_auto", z64_dd_zip, []),
            ):
                subprocess.run(
                    [
                        "java",
                        "-cp",
                        str(cls_dir),
                        "org.galport.demo_vn.V212ProbeRunner",
                        "import_archive",
                        str(tmp / f"t02_{tag}"),
                        str(t02_assets),
                        "demo_vn",
                        "Save",
                        str(zpath),
                        *enc_arg,
                    ],
                    check=True,
                    capture_output=True,
                )

            # Corrupt Data Descriptor CRC -> must reject and preserve active generation!
            t02_keep_ctx = tmp / "t02_stdlib_auto"
            active_ptr_before = subprocess.check_output(
                [
                    "java",
                    "-cp",
                    str(cls_dir),
                    "org.galport.demo_vn.V212ProbeRunner",
                    "query_active",
                    str(t02_keep_ctx),
                    str(t02_assets),
                    "demo_vn",
                    "Save",
                    str(std_stream_zip),
                ],
                text=True,
            ).strip()
            assert active_ptr_before != "NONE" and Path(active_ptr_before).is_dir()
            bad_dd_bytes = bytearray(nosig_zip.read_bytes())
            first_crc = struct.pack("<I", zlib.crc32(f1) & 0xFFFFFFFF)
            crc_idx = bad_dd_bytes.find(first_crc)
            assert crc_idx > 0
            bad_dd_bytes[crc_idx] ^= 0xFF
            bad_dd_zip = tmp / "t02_bad_dd_crc.zip"
            bad_dd_zip.write_bytes(bytes(bad_dd_bytes))
            r_bad_dd = subprocess.run(
                [
                    "java",
                    "-cp",
                    str(cls_dir),
                    "org.galport.demo_vn.V212ProbeRunner",
                    "import_archive",
                    str(t02_keep_ctx),
                    str(t02_assets),
                    "demo_vn",
                    "Save",
                    str(bad_dd_zip),
                ],
                capture_output=True,
                text=True,
            )
            assert r_bad_dd.returncode != 0, "Corrupted Data Descriptor CRC must be rejected"
            active_ptr_after = subprocess.check_output(
                [
                    "java",
                    "-cp",
                    str(cls_dir),
                    "org.galport.demo_vn.V212ProbeRunner",
                    "query_active",
                    str(t02_keep_ctx),
                    str(t02_assets),
                    "demo_vn",
                    "Save",
                    str(std_stream_zip),
                ],
                text=True,
            ).strip()
            assert active_ptr_after == active_ptr_before and (Path(active_ptr_after) / "Game.exe").read_bytes() == f1

            # T03.A: AppSession asynchronous quiescence reaper test
            subprocess.run(
                [
                    "java",
                    "-cp",
                    str(cls_dir),
                    "org.galport.demo_vn.V212ProbeRunner",
                    "session_reaper_test",
                    str(tmp / "t03_session"),
                    str(assets_dir),
                    "demo_vn",
                    "Save",
                    str(good_save_zip),
                ],
                check=True,
                capture_output=True,
            )

            # T03.B: Real GameActivity.java ADPF queued update -> onDestroy() -> drain queue runtime test
            android_jar = cpb._discover_android_jar()
            if android_jar is not None:
                adpf_cls = tmp / "adpf_cls"
                adpf_rt_src = tmp / "adpf_rt_src"
                adpf_rt_cls = tmp / "adpf_rt_cls"
                adpf_cls.mkdir(parents=True, exist_ok=True)
                adpf_rt_cls.mkdir(parents=True, exist_ok=True)

                # Step 1: Compile production GameActivity.java (+ siblings) against genuine Android SDK android.jar
                sdl_compile_stub = tmp / "adpf_sdl_stub/org/libsdl/app/SDLActivity.java"
                sdl_compile_stub.parent.mkdir(parents=True, exist_ok=True)
                sdl_compile_stub.write_text(
                    "package org.libsdl.app;\n"
                    "import android.app.Activity;\n"
                    "import android.view.View;\n"
                    "import android.view.ViewGroup;\n"
                    "public class SDLActivity extends Activity {\n"
                    "    protected static View mSurface;\n"
                    "    protected static ViewGroup mLayout;\n"
                    "    protected static boolean mBrokenLibraries;\n"
                    "    protected void loadLibraries() {}\n"
                    "    protected String[] getArguments() { return new String[0]; }\n"
                    "}\n",
                    encoding="utf-8",
                )
                all_proj_java = [str(sdl_compile_stub)] + [str(p) for p in sorted(pkg_dir.glob("*.java"))]
                subprocess.run(
                    ["javac", "-cp", str(android_jar), "-d", str(adpf_cls), *all_proj_java],
                    check=True,
                )

                # Step 2: Compile lightweight JVM runtime substitutes for android.jar "Stub!" classes
                rt_shims = {
                    "android/os/Build.java": """
package android.os;
public class Build {
    public static class VERSION { public static int SDK_INT = 33; }
}
""",
                    "android/os/Bundle.java": """
package android.os;
public class Bundle {}
""",
                    "android/os/PerformanceHintManager.java": """
package android.os;
public class PerformanceHintManager {
    public static int createCalls = 0;
    public static int closeCalls = 0;
    public static class Session implements AutoCloseable {
        public boolean closed = false;
        public void reportActualWorkDuration(long ns) {}
        @Override public void close() { closed = true; closeCalls++; }
    }
    public Session createHintSession(int[] tids, long targetWorkDurationNanos) {
        createCalls++;
        return new Session();
    }
}
""",
                    "android/util/Log.java": """
package android.util;
public class Log {
    public static int w(String t, String m) { return 0; }
    public static int i(String t, String m) { return 0; }
    public static int e(String t, String m) { return 0; }
}
""",
                    "android/content/Context.java": """
package android.content;
import android.os.PerformanceHintManager;
public class Context {
    public static final PerformanceHintManager PHM = new PerformanceHintManager();
    @SuppressWarnings("unchecked")
    public final <T> T getSystemService(Class<T> serviceClass) {
        if (serviceClass == PerformanceHintManager.class) return (T) PHM;
        return null;
    }
}
""",
                    "android/view/ContextThemeWrapper.java": """
package android.view;
import android.content.Context;
public class ContextThemeWrapper extends Context {}
""",
                    "android/app/Activity.java": """
package android.app;
import android.os.Bundle;
import android.view.ContextThemeWrapper;
import java.util.ArrayDeque;
import java.util.Queue;

public class Activity extends ContextThemeWrapper {
    public static final Queue<Runnable> UI_QUEUE = new ArrayDeque<>();
    private boolean finishing = false;
    private boolean destroyed = false;
    protected void onCreate(Bundle b) {}
    protected void onResume() {}
    protected void onPause() {}
    protected void onDestroy() { destroyed = true; }
    public void onWindowFocusChanged(boolean hasFocus) {}
    public void onTrimMemory(int level) {}
    public void onLowMemory() {}
    public boolean isFinishing() { return finishing; }
    public boolean isDestroyed() { return destroyed; }
    public void finish() { finishing = true; }
    public final void runOnUiThread(Runnable action) { UI_QUEUE.add(action); }
}
""",
                    "org/libsdl/app/SDLActivity.java": """
package org.libsdl.app;
import android.app.Activity;
public class SDLActivity extends Activity {
    protected static Object mSurface;
    protected static Object mLayout;
    protected static boolean mBrokenLibraries;
    protected void loadLibraries() {}
    protected String[] getArguments() { return new String[0]; }
}
""",
                    "org/galport/demo_vn/AdpfDestroyRaceProbe.java": """
package org.galport.demo_vn;
import android.app.Activity;
import android.os.PerformanceHintManager;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

public class AdpfDestroyRaceProbe {
    public static void main(String[] args) throws Exception {
        Activity.UI_QUEUE.clear();
        PerformanceHintManager.createCalls = 0;
        PerformanceHintManager.closeCalls = 0;

        Class<?> gaCls = Class.forName("org.galport.demo_vn.GameActivity");
        Object act = gaCls.getDeclaredConstructor().newInstance();
        Field fAcq = gaCls.getDeclaredField("sessionAcquired");
        fAcq.setAccessible(true);
        fAcq.setBoolean(act, true);
        Field fSess = gaCls.getDeclaredField("hintSession");
        fSess.setAccessible(true);
        Method mFrame = gaCls.getMethod("onNativeFramePresented", long.class, int[].class);
        Method mDestroy = gaCls.getDeclaredMethod("onDestroy");
        mDestroy.setAccessible(true);

        /* 1. Initial frame queues & installs active ADPF session */
        mFrame.invoke(act, 4_000_000L, new int[] { 101, 102 });
        while (!Activity.UI_QUEUE.isEmpty()) Activity.UI_QUEUE.poll().run();
        if (PerformanceHintManager.createCalls != 1 || fSess.get(act) == null) {
            throw new AssertionError("Initial ADPF session was not established");
        }

        /* 2. Native frame queues a new TID topology update BEFORE onDestroy() runs */
        mFrame.invoke(act, 5_000_000L, new int[] { 101, 102, 205 });
        if (Activity.UI_QUEUE.size() != 1) {
            throw new AssertionError("Expected 1 queued ADPF UI task before onDestroy");
        }

        /* 3. onDestroy() tears down active session and bumps adpfGeneration */
        mDestroy.invoke(act);
        if (PerformanceHintManager.closeCalls != 1 || fSess.get(act) != null) {
            throw new AssertionError("onDestroy did not close existing ADPF session");
        }

        /* 4. Drain queued UI tasks AFTER onDestroy(): stale ADPF installer MUST NOT recreate hintSession! */
        while (!Activity.UI_QUEUE.isEmpty()) Activity.UI_QUEUE.poll().run();
        if (PerformanceHintManager.createCalls != 1 || fSess.get(act) != null) {
            throw new AssertionError("Stale queued ADPF task recreated hintSession after onDestroy!");
        }
        /* Double onDestroy() remains idempotent */
        mDestroy.invoke(act);
        System.out.println("ADPF_DESTROY_RACE_OK");
    }
}
""",
                }
                rt_java_list = []
                for rel, src in rt_shims.items():
                    p = adpf_rt_src / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(src.strip() + "\n", encoding="utf-8")
                    rt_java_list.append(str(p))
                subprocess.run(["javac", "-d", str(adpf_rt_cls), *rt_java_list], check=True)
                cp_sep = ";" if os.name == "nt" else ":"
                subprocess.run(
                    [
                        "java",
                        "-cp",
                        f"{adpf_rt_cls}{cp_sep}{adpf_cls}{cp_sep}{android_jar}",
                        "org.galport.demo_vn.AdpfDestroyRaceProbe",
                    ],
                    check=True,
                    capture_output=True,
                )

            summary["T01_T02_T03_java_probes"] = "PASS"
        else:
            summary["T01_T02_T03_java_probes"] = "NOT_RUN"

        # -------------------------------------------------------------------
        # T01 iOS Foundation deep-userdata & recovery rename fault check (Darwin)
        # -------------------------------------------------------------------
        if platform.system() == "Darwin" and hasattr(os, "geteuid") and os.geteuid() != 0:
            ios_zip = tmp / "ios_t01.zip"
            build_v2_save_zip(ios_zip, "demo_vn", "Save", [("Save/slot01.dat", b"IOS_NEW_1")])
            ios_m = tmp / "ios_t01_fault.m"
            ios_m.write_text(
                f"""
#import <Foundation/Foundation.h>
#import "Archive.h"
#include <sys/stat.h>

int main(void) {{
    @autoreleasepool {{
        NSFileManager *fm = NSFileManager.defaultManager;
        NSURL *parent = [NSURL fileURLWithPath:@"{(tmp / 'ios_fault_parent').as_posix()}" isDirectory:YES];
        NSURL *uroot = [parent URLByAppendingPathComponent:@"userdata" isDirectory:YES];
        NSURL *prev = [parent URLByAppendingPathComponent:@".tx-prev-demo_vn-f1" isDirectory:YES];
        NSURL *next = [parent URLByAppendingPathComponent:@".tx-next-demo_vn-f1" isDirectory:YES];
        [fm createDirectoryAtURL:[prev URLByAppendingPathComponent:@"Save"] withIntermediateDirectories:YES attributes:nil error:NULL];
        [fm createDirectoryAtURL:[next URLByAppendingPathComponent:@"Save"] withIntermediateDirectories:YES attributes:nil error:NULL];
        NSData *surv = [@"IOS_SURVIVING_PREV" dataUsingEncoding:NSUTF8StringEncoding];
        [surv writeToURL:[prev URLByAppendingPathComponent:@"Save/slot01.dat"] atomically:YES];
        [[@"IOS_NEXT" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:[next URLByAppendingPathComponent:@"Save/slot01.dat"] atomically:YES];
        NSDictionary *jdoc = @{{@"profile_id": @"demo_vn", @"state": @"PREPARED", @"backup": prev.lastPathComponent, @"next": next.lastPathComponent}};
        NSURL *jf = [parent URLByAppendingPathComponent:@".tx-journal-demo_vn.json"];
        [[NSJSONSerialization dataWithJSONObject:jdoc options:0 error:NULL] writeToURL:jf atomically:YES];

        chmod(parent.fileSystemRepresentation, 0555);
        NSError *err1 = nil;
        BOOL ok1 = [GPSaveBackup recoverPendingTransactionAtRoot:uroot profileId:@"demo_vn" error:&err1];
        BOOL prevSurvived = [[NSData dataWithContentsOfURL:[prev URLByAppendingPathComponent:@"Save/slot01.dat"]] isEqualToData:surv];
        BOOL jfKept = [fm fileExistsAtPath:jf.path];
        chmod(parent.fileSystemRepresentation, 0755);
        if (ok1 || !err1 || !prevSurvived || !jfKept) return 21;

        NSError *err2 = nil;
        BOOL ok2 = [GPSaveBackup recoverPendingTransactionAtRoot:uroot profileId:@"demo_vn" error:&err2];
        NSData *rec = [NSData dataWithContentsOfURL:[uroot URLByAppendingPathComponent:@"Save/slot01.dat"]];
        if (!ok2 || ![rec isEqualToData:surv] || [fm fileExistsAtPath:jf.path]) return 22;
        return 0;
    }}
}}
""",
                encoding="utf-8",
            )
            ios_bin = tmp / "ios_t01_fault"
            subprocess.run(
                [
                    cc,
                    "-fobjc-arc",
                    f"-I{demo / 'ports/ios'}",
                    str(demo / "ports/ios/Archive.m"),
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
            summary["T01_ios_foundation_fault_recovery"] = "HOST_PROBE_VERIFIED"
        else:
            summary["T01_ios_foundation_fault_recovery"] = "NOT_RUN"

        # -------------------------------------------------------------------
        # T04: Unified skip release across unsupported (-2), SKIP_OFF, and background
        # -------------------------------------------------------------------
        have_sdl = bool(
            shutil.which("pkg-config")
            and subprocess.run(["pkg-config", "--exists", "sdl2", "SDL2_ttf"], capture_output=True).returncode == 0
        )
        if have_sdl:
            sdl_cf = subprocess.check_output(["pkg-config", "--cflags", "sdl2", "SDL2_ttf"], text=True).split()
            sdl_lf = subprocess.check_output(["pkg-config", "--libs", "sdl2", "SDL2_ttf"], text=True).split()
            hle_d = HUB_ROOT / "tools/pcrecomp/runtime/win32hle"
            c_t04 = tmp / "t04_skip.c"
            c_t04.write_text(
                r"""
#include <stdio.h>
#include "win32hle.h"
const recomp_dispatch_entry_t recomp_dispatch_table[] = { {0, NULL} };
const uint32_t recomp_dispatch_count = 0;

static int g_mode = 0; /* 0 = fallback LCTRL, 1 = unsupported (-2), 2 = custom handled */
static int g_custom_off_calls = 0;
static int same_hook(int action) {
    if (g_mode == 1) return HLE_QA_RES_UNSUPPORTED;
    if (g_mode == 2) {
        if (action == HLE_QA_SKIP_OFF) g_custom_off_calls++;
        return 1;
    }
    return HLE_QA_HOOK_NOT_HANDLED;
}

static int ctrl_held(void) {
    return ((hle_input_vk(0xA2u) | hle_input_vk(0x11u)) & 0x80u) != 0u;
}

int main(void) {
    hle_mem_init();
    win32hle_register(win32hle_kernel32);
    win32hle_register(win32hle_kernel32_ext);
    win32hle_register(win32hle_gdi32);
    win32hle_register(win32hle_user32);
    hle_quick_action_hook = same_hook;

    /* 1. Scene 1: hook returns 0 -> default LCTRL fallback turns skip ON */
    g_mode = 0;
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) != 1) return 10;
    if (!hle_present_is_skip_active() || !ctrl_held()) return 11;

    /* 2. Scene 2 (same hook pointer!): hook returns -2 -> immediately releases LCTRL and clears active */
    g_mode = 1;
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) != HLE_QA_RES_UNSUPPORTED) return 12;
    if (hle_present_is_skip_active() != 0 || ctrl_held() != 0) return 13;

    /* 3. Subsequent SKIP_OFF and background force_release leave zero stuck keys & zero duplicate actions */
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_OFF) != 0) return 14;
    hle_present_service_quick_actions(1);
    if (hle_present_is_skip_active() != 0 || ctrl_held() != 0) return 15;

    /* 4. Custom skip ON -> custom SKIP_OFF notifies hook once; repeated SKIP_OFF does not spam hook; SETTINGS (10) works */
    g_mode = 2;
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_TOGGLE) != 1) return 16;
    if (!hle_present_is_skip_active()) return 17;
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_OFF) != 0) return 18;
    if (hle_present_trigger_quick_action(HLE_QA_SKIP_OFF) != 0) return 18;
    if (hle_present_is_skip_active() != 0 || g_custom_off_calls != 1) return 19;
    if (!hle_present_is_action_supported(HLE_QA_SETTINGS)) return 20;
    return 0;
}
""",
                encoding="utf-8",
            )
            extra_libs = ["-liconv", "-lpthread", "-lm"] if platform.system() == "Darwin" else ["-lpthread", "-lm"]
            bin_t04 = tmp / "t04_skip"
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
                    str(c_t04),
                    str(HUB_ROOT / "scaffold/runtime/eh_portable.c"),
                    *[str(p) for p in sorted(hle_d.glob("*.c")) if not p.name.endswith("_selftest.c")],
                    str(hle_d / "tests/selftest_support.c"),
                    *sdl_lf,
                    *extra_libs,
                    "-o",
                    str(bin_t04),
                ],
                check=True,
            )
            subprocess.run([str(bin_t04)], check=True)
            summary["T04_skip_release_all_paths"] = "PASS"
        else:
            summary["T04_skip_release_all_paths"] = "NOT_RUN"

        # -------------------------------------------------------------------
        # T05: Independent hand-calculated oracle + short static overlap + out-of-window + malformed edges
        # -------------------------------------------------------------------
        pdir = tmp / "t05_perf"
        pdir.mkdir(parents=True, exist_ok=True)
        art_bin = pdir / "game_bin"
        art_bin.write_bytes(b"\xCF\xFA\xED\xFEperf")
        for idx, sc in enumerate(("dialogue_steady", "fast_forward_transitions"), 1):
            (pdir / f"{sc}.sample.txt").write_text(
                f"Analysis of sampling game_bin (pid {100 + idx}) every 1 millisecond\n"
                f"Call graph:\n    12000 Thread_1: Main\n    + 12000 guest_main  (in game_bin)\n",
                encoding="utf-8",
            )

        # Build 601-frame short-static-hides-stall JSONL AND cross-check against independent_hand_oracle!
        expected_active_ms: list[float] = []
        stall_ev = pdir / "oracle_stall.jsonl"
        rows = []
        t_ns = 1_000_000_000
        rows.append(json.dumps({"type": "window_start", "ts_ns": t_ns, "run_id": "r-oracle", "scenario": "dialogue_steady"}))
        rows.append(json.dumps({"type": "frame", "ts_ns": t_ns, "dynamic": True, "run_id": "r-oracle", "scenario": "dialogue_steady"}))
        for fi in range(1, 601):
            if 1 <= fi <= 8:
                rows.append(json.dumps({"type": "static_wait_start", "ts_ns": t_ns + 2_000_000, "run_id": "r-oracle", "scenario": "dialogue_steady"}))
                rows.append(json.dumps({"type": "static_wait_end", "ts_ns": t_ns + 12_000_000, "run_id": "r-oracle", "scenario": "dialogue_steady"}))
                t_ns += 1_016_666_667
                expected_active_ms.append((1_016_666_667 - 10_000_000) / 1_000_000.0)
            else:
                t_ns += 16_666_667
                expected_active_ms.append(16_666_667 / 1_000_000.0)
            rows.append(json.dumps({"type": "frame", "ts_ns": t_ns, "dynamic": True, "run_id": "r-oracle", "scenario": "dialogue_steady"}))
        for _ in range(4):
            rows.append(json.dumps({"type": "scene_event", "ts_ns": t_ns, "kind": "dialogue", "run_id": "r-oracle", "scenario": "dialogue_steady"}))
        rows.append(json.dumps({"type": "window_end", "ts_ns": t_ns, "run_id": "r-oracle", "scenario": "dialogue_steady"}))
        stall_ev.write_text("\n".join(rows) + "\n", encoding="utf-8")

        oracle_res = independent_hand_oracle(expected_active_ms, 16.667)
        col_res = cpe.compute_events_summary(stall_ev, 60, expected_run_id="r-oracle", expected_scenario="dialogue_steady")
        ver_errs, ver_res = cpb._parse_raw_frame_events(stall_ev, 16.667, expected_run_id="r-oracle", expected_scenario="dialogue_steady")
        assert not ver_errs, ver_errs
        for k in ("p50_ms", "p95_ms", "p99_ms", "deadline_miss_pct", "severe_jank_count"):
            assert col_res[k] == oracle_res[k] == ver_res[k], f"Oracle mismatch on {k}: oracle={oracle_res[k]}, col={col_res[k]}, ver={ver_res[k]}"
        assert oracle_res["severe_jank_count"] == 8 and oracle_res["p99_ms"] > 1000.0

        # Genuine 9.5s long static dialogue wait with prompt 16.67ms resume -> PASS!
        for sc in ("dialogue_steady", "fast_forward_transitions"):
            g_rows = []
            gt = 2_000_000_000
            g_rows.append(json.dumps({"type": "window_start", "ts_ns": gt, "run_id": "r-good-static", "scenario": sc}))
            g_rows.append(json.dumps({"type": "frame", "ts_ns": gt, "dynamic": True, "run_id": "r-good-static", "scenario": sc}))
            for fi in range(1, 91):
                if fi == 30:
                    # 9.5 seconds of genuine user reading static dialogue, then 16.4 ms active render on click!
                    g_rows.append(json.dumps({"type": "static_wait_start", "ts_ns": gt + 200_000, "run_id": "r-good-static", "scenario": sc}))
                    g_rows.append(json.dumps({"type": "static_wait_end", "ts_ns": gt + 9_500_200_000, "run_id": "r-good-static", "scenario": sc}))
                    gt += 9_516_600_000
                else:
                    gt += 16_600_000
                g_rows.append(json.dumps({"type": "frame", "ts_ns": gt, "dynamic": True, "run_id": "r-good-static", "scenario": sc}))
                if fi in (10, 25, 45, 65, 80):
                    g_rows.append(json.dumps({"type": "scene_event", "ts_ns": gt, "kind": "transition" if sc == "fast_forward_transitions" else "dialogue", "run_id": "r-good-static", "scenario": sc}))
            g_rows.append(json.dumps({"type": "io_stat", "ts_ns": gt, "createfile_wall_ms": 4.0, "run_id": "r-good-static", "scenario": sc}))
            g_rows.append(json.dumps({"type": "window_end", "ts_ns": gt, "run_id": "r-good-static", "scenario": sc}))
            (pdir / f"good_static_{sc}.jsonl").write_text("\n".join(g_rows) + "\n", encoding="utf-8")

        good_static_prof = pdir / "good_static_prof.json"
        cpe.assemble_dual_profile_json(
            out_json=good_static_prof,
            build_inputs_id="gp1-static-ok",
            run_id="r-good-static",
            run_nonce="n-ok",
            artifact_path=art_bin,
            module_sha256_map={"Game.exe": "a" * 64},
            dialogue_trace=pdir / "dialogue_steady.sample.txt",
            dialogue_events=pdir / "good_static_dialogue_steady.jsonl",
            transitions_trace=pdir / "fast_forward_transitions.sample.txt",
            transitions_events=pdir / "good_static_fast_forward_transitions.jsonl",
        )
        ok_gs, rep_gs = cpb.verify_dual_profile(
            good_static_prof,
            expected_build_id="gp1-static-ok",
            expected_run_id="r-good-static",
            expected_nonce="n-ok",
        )
        assert ok_gs, rep_gs

        # Malformed window/identity/pairing edge cases MUST fail _parse_raw_frame_events
        for bad_tag, bad_lines in (
            (
                "dup_window_end",
                [
                    {"type": "window_start", "ts_ns": 100, "run_id": "r1", "scenario": "dialogue_steady"},
                    {"type": "window_end", "ts_ns": 200, "run_id": "r1", "scenario": "dialogue_steady"},
                    {"type": "window_end", "ts_ns": 300, "run_id": "r1", "scenario": "dialogue_steady"},
                ],
            ),
            (
                "missing_identity_on_frame",
                [
                    {"type": "window_start", "ts_ns": 100, "run_id": "r1", "scenario": "dialogue_steady"},
                    {"type": "frame", "ts_ns": 120, "dynamic": True},
                    {"type": "window_end", "ts_ns": 200, "run_id": "r1", "scenario": "dialogue_steady"},
                ],
            ),
            (
                "unpaired_static_wait",
                [
                    {"type": "window_start", "ts_ns": 100, "run_id": "r1", "scenario": "dialogue_steady"},
                    {"type": "static_wait_start", "ts_ns": 120, "run_id": "r1", "scenario": "dialogue_steady"},
                    {"type": "window_end", "ts_ns": 200, "run_id": "r1", "scenario": "dialogue_steady"},
                ],
            ),
            (
                "non_monotonic_ts",
                [
                    {"type": "window_start", "ts_ns": 200, "run_id": "r1", "scenario": "dialogue_steady"},
                    {"type": "frame", "ts_ns": 150, "dynamic": True, "run_id": "r1", "scenario": "dialogue_steady"},
                    {"type": "window_end", "ts_ns": 300, "run_id": "r1", "scenario": "dialogue_steady"},
                ],
            ),
        ):
            bp = pdir / f"edge_{bad_tag}.jsonl"
            bp.write_text("\n".join(json.dumps(x) for x in bad_lines) + "\n", encoding="utf-8")
            e_list, _ = cpb._parse_raw_frame_events(bp, 16.667, expected_run_id="r1", expected_scenario="dialogue_steady")
            assert e_list, f"Expected failure on {bad_tag}"

        summary["T05_perf_oracle_and_window_bounds"] = "PASS"

        # -------------------------------------------------------------------
        # T06: Platform-scoped verification tiers, SDK/no-SDK, real NDK link, & stale build record invalidation
        # -------------------------------------------------------------------
        t06_proj = tmp / "t06_proj"
        shutil.copytree(demo, t06_proj)
        ok_clean, rep_clean = cpb.check_mobile_launcher_ux_contract(t06_proj, compile_probes=True)
        assert ok_clean, rep_clean
        assert rep_clean["verification_tiers"]["host_probes"] == "HOST_PROBE_VERIFIED"
        assert rep_clean["verification_tiers"]["android_target_build"]["status"] != "COMPILE_LINK_VERIFIED"
        assert rep_clean["verification_tiers"]["ios_target_build"]["status"] != "COMPILE_LINK_VERIFIED"

        # Requiring formal mobile target build when only host probes ran MUST fail closed
        ok_req_and, _ = cpb.check_mobile_launcher_ux_contract(t06_proj, compile_probes=True, require_target_build="android")
        ok_req_ios, _ = cpb.check_mobile_launcher_ux_contract(t06_proj, compile_probes=True, require_target_build="ios")
        assert not ok_req_and and not ok_req_ios

        # Broken GameActivity.java: FAIL when SDK present; NOT_RUN (never PASS/COMPILE_LINK_VERIFIED) when SDK absent
        ga_p = t06_proj / "ports/android/app/src/main/java/org/galport/demo_vn/GameActivity.java"
        orig_ga = ga_p.read_text(encoding="utf-8")
        ga_p.write_text(orig_ga + "\nBROKEN_JAVA_SYNTAX @@@;\n", encoding="utf-8")
        if cpb._discover_android_jar() is not None and shutil.which("javac"):
            ok_bj, rep_bj = cpb.check_mobile_launcher_ux_contract(t06_proj, compile_probes=True)
            assert not ok_bj and rep_bj["verification_tiers"]["android_target_build"]["java_compile"] == "FAIL"
        old_dis = os.environ.get("GP_DISABLE_ANDROID_SDK_DISCOVERY")
        os.environ["GP_DISABLE_ANDROID_SDK_DISCOVERY"] = "1"
        try:
            _, rep_nosdk = cpb.check_mobile_launcher_ux_contract(t06_proj, compile_probes=True)
            assert rep_nosdk["verification_tiers"]["android_target_build"]["java_compile"] == "NOT_RUN"
            assert rep_nosdk["verification_tiers"]["android_target_build"]["status"] == "NOT_RUN"
        finally:
            if old_dis is None:
                os.environ.pop("GP_DISABLE_ANDROID_SDK_DISCOVERY", None)
            else:
                os.environ["GP_DISABLE_ANDROID_SDK_DISCOVERY"] = old_dis
        ga_p.write_text(orig_ga, encoding="utf-8")

        # Real NDK link failure on missing symbols + build_record invalidation on source edit
        if cpb._discover_ndk_clang() is not None:
            ok_missing_sym, rep_ms = cpb.check_mobile_launcher_ux_contract(
                t06_proj, compile_probes=True, attempt_android_ndk_link=True
            )
            assert not ok_missing_sym
            assert rep_ms["verification_tiers"]["android_target_build"]["ndk_compile"] == "PASS"
            assert rep_ms["verification_tiers"]["android_target_build"]["ndk_link"] == "FAIL"

        # Negative controls: plain text, magic-only prefix, and 64-byte handcrafted ELF header stub MUST ALL FAIL (v2.1.3 / T07)!
        out_dir = t06_proj / "output"
        out_dir.mkdir(parents=True, exist_ok=True)
        snap0 = cpb._compute_mobile_identity_snapshot(t06_proj)
        rec_p = t06_proj / "ports/android/build_record.json"
        stub_elf64 = struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
            3,
            183,
            1,
            0,
            64,
            0,
            0,
            64,
            56,
            0,
            0,
            0,
            0,
        )
        for neg_name, neg_bytes in (
            ("not-a-binary.txt", b"ordinary text, no executable or archive here\n"),
            ("magic_prefix_only.so", b"\x7fELF_LINKED_TARGET_ARTIFACT"),
            ("stub_header_64b.so", stub_elf64),
        ):
            neg_p = out_dir / neg_name
            neg_p.write_bytes(neg_bytes)
            rec_p.write_text(
                json.dumps(
                    {
                        "target_platform": "android-arm64-v8a",
                        "build_inputs_id": snap0["build_inputs_id"],
                        "mobile_inputs_sha256": snap0["mobile_inputs_sha256"],
                        "link_verified": True,
                        "artifact_path": f"output/{neg_name}",
                        "artifact_sha256": sha256_file(neg_p),
                    }
                ),
                encoding="utf-8",
            )
            neg_ok, neg_sha, _neg_msg = cpb._verify_target_build_record(
                rec_p,
                expected_platform_prefix="android-",
                identity=snap0,
                project_root=t06_proj,
            )
            assert not neg_ok and neg_sha is None, f"Fake artifact {neg_name} must be rejected by _verify_target_build_record"
        rec_p.unlink()

        # Real toolchain link test ONLY when authentic Android NDK + SDK are present; otherwise remain honest NOT_RUN
        ndk_bin = cpb._discover_ndk_clang()
        if ndk_bin is not None:
            hle_stub_c = tmp / "ndk_bridge_min_stub.c"
            hle_stub_c.write_text(
                "#include <stddef.h>\n#include <stdint.h>\n"
                "void (*hle_lifecycle_save_hook)(int urgent) = NULL;\n"
                "void (*hle_persistent_guest_thread_hook)(int alive) = NULL;\n"
                "uint64_t hle_mono_ns(void) { return 1000ull; }\n"
                "void hle_present_set_fps_limit(int f) { (void)f; }\n"
                "void hle_mem_set_cache_policy(int a, uint32_t b, uint32_t c) { (void)a;(void)b;(void)c; }\n"
                "void hle_present_set_swipe_actions(int l, int r) { (void)l;(void)r; }\n"
                "int hle_present_scancode_from_name(const char *n) { return n ? 1 : 0; }\n"
                "void hle_present_set_quick_scancode(int a, int s) { (void)a;(void)s; }\n"
                "void hle_present_set_action_supported(int a, int s) { (void)a;(void)s; }\n"
                "int hle_present_is_action_supported(int a) { (void)a; return 1; }\n"
                "int hle_present_is_skip_active(void) { return 0; }\n"
                "int hle_present_is_quiescent(void) { return 1; }\n"
                "void hle_present_close(void) {}\n"
                "int hle_present_trigger_quick_action(int a) { (void)a; return 0; }\n"
                "void hle_gdi_enable_dialogue_scale(int en, int mn, int mx) { (void)en;(void)mn;(void)mx; }\n"
                "int hle_is_dialogue_scale_supported(void) { return 0; }\n"
                "int hle_apply_dialogue_size_pct(int p) { (void)p; return -2; }\n"
                "uint32_t hle_mem_trim_cache(uint32_t t) { (void)t; return 0; }\n"
                "size_t hle_path_trim_cache(size_t t) { (void)t; return 0; }\n",
                encoding="utf-8",
            )
            sdl_inc = tmp / "t06_sdl/SDL2"
            sdl_inc.mkdir(parents=True, exist_ok=True)
            (sdl_inc / "SDL.h").write_text("#pragma once\n", encoding="utf-8")
            real_so = out_dir / "libmain.so"
            subprocess.run(
                [
                    str(ndk_bin),
                    "-std=c11",
                    "-O2",
                    "-fPIC",
                    "-shared",
                    "-Wl,--no-undefined",
                    "-Wl,-z,max-page-size=16384",
                    "-Wl,-z,common-page-size=16384",
                    "-Wl,-soname,libmain.so",
                    f"-I{sdl_inc.parent}",
                    f"-I{t06_proj / 'config'}",
                    f"-I{HUB_ROOT / 'tools/pcrecomp/runtime/win32hle'}",
                    f"-I{HUB_ROOT / 'tools/pcrecomp/runtime/recomp32'}",
                    str(t06_proj / "ports/android/android_entry.c"),
                    str(hle_stub_c),
                    "-llog",
                    "-landroid",
                    "-lm",
                    "-ldl",
                    "-o",
                    str(real_so),
                ],
                check=True,
            )
            # 1. minimal_bridge_probe scope -> MINIMAL_COMPILE_LINK_VERIFIED (rejected by --require-target-build android)
            rec_p.write_text(
                json.dumps(
                    {
                        "target_platform": "android-arm64-v8a",
                        "build_inputs_id": snap0["build_inputs_id"],
                        "mobile_inputs_sha256": snap0["mobile_inputs_sha256"],
                        "link_verified": True,
                        "link_scope": "minimal_bridge_probe",
                        "artifact_path": "output/libmain.so",
                        "artifact_sha256": sha256_file(real_so),
                    }
                ),
                encoding="utf-8",
            )
            if cpb._discover_android_jar() is not None and shutil.which("javac"):
                ok_min_req, rep_min = cpb.check_mobile_launcher_ux_contract(
                    t06_proj, compile_probes=True, require_target_build="android"
                )
                assert not ok_min_req
                assert rep_min["verification_tiers"]["android_target_build"]["status"] == "MINIMAL_COMPILE_LINK_VERIFIED"

                # 2. full_engine_target scope -> COMPILE_LINK_VERIFIED, invalidated immediately on 1-line source edit
                rec_p.write_text(
                    json.dumps(
                        {
                            "target_platform": "android-arm64-v8a",
                            "build_inputs_id": snap0["build_inputs_id"],
                            "mobile_inputs_sha256": snap0["mobile_inputs_sha256"],
                            "link_verified": True,
                            "link_scope": "full_engine_target",
                            "artifact_path": "output/libmain.so",
                            "artifact_sha256": sha256_file(real_so),
                        }
                    ),
                    encoding="utf-8",
                )
                ok_ver, rep_ver = cpb.check_mobile_launcher_ux_contract(
                    t06_proj, compile_probes=True, require_target_build="android"
                )
                assert ok_ver and rep_ver["verification_tiers"]["android_target_build"]["status"] == "COMPILE_LINK_VERIFIED"
                ga_p.write_text(orig_ga + "\n/* mobile source edit invalidates prior build record */\n", encoding="utf-8")
                ok_stale, rep_stale = cpb.check_mobile_launcher_ux_contract(t06_proj, compile_probes=True)
                assert not ok_stale and rep_stale["verification_tiers"]["android_target_build"]["ndk_link"] == "FAIL"

        summary["T06_scoped_build_tiers_and_invalidation"] = "PASS"

        # -------------------------------------------------------------------
        # T07: 5-way Java package migration safety + unmanaged file preservation + --dry-run
        # -------------------------------------------------------------------
        mig_dir = tmp / "t07_mig"

        def run_init(*extra_cli: str, check: bool = True) -> subprocess.CompletedProcess:
            return subprocess.run(
                [sys.executable, str(HUB_ROOT / "tools/init_port_project.py"), "--dest", str(mig_dir), *extra_cli],
                check=check,
                capture_output=True,
                text=True,
            )

        def assert_consistent_pkg(want_gid: str, want_pkg: str, expected_managed_java: int = 11) -> None:
            pj = json.loads((mig_dir / "config/project.json").read_text(encoding="utf-8"))
            sm = json.loads((mig_dir / "config/scaffold_manifest.json").read_text(encoding="utf-8"))
            gt = tomllib.loads((mig_dir / "game.toml").read_text(encoding="utf-8"))
            grd = (mig_dir / "ports/android/app/build.gradle.kts").read_text(encoding="utf-8")
            ae = (mig_dir / "ports/android/android_entry.c").read_text(encoding="utf-8")
            want_jni = "_".join(part.replace("_", "_1") for part in want_pkg.split("."))
            assert pj["game_id"] == want_gid and pj["app_id"] == want_pkg
            assert sm["game_id"] == want_gid and sm["app_id"] == want_pkg
            assert gt["game_id"] == want_gid and gt["app_id"] == want_pkg
            assert f'namespace = "{want_pkg}"' in grd and f'applicationId = "{want_pkg}"' in grd
            assert f"Java_{want_jni}_GameActivity_" in ae
            pkg_p = mig_dir / "ports/android/app/src/main/java" / want_pkg.replace(".", "/")
            j_files = sorted(pkg_p.glob("*.java"))
            assert len(j_files) == expected_managed_java, f"Expected {expected_managed_java} Java files in {pkg_p}, got {len(j_files)}"
            for jf in j_files:
                assert f"package {want_pkg};" in jf.read_text(encoding="utf-8")

        # 1. Init org.example.alpha -> 2. Nested descendant org.example.alpha.child
        run_init("--project-slug", "demo", "--game-id", "alpha", "--app-id", "org.example.alpha", "--display-title", "A", "--exe-name", "A.exe")
        assert_consistent_pkg("alpha", "org.example.alpha")
        run_init("--project-slug", "demo", "--game-id", "alpha", "--app-id", "org.example.alpha.child", "--display-title", "A", "--exe-name", "A.exe", "--force", "--migrate-identity")
        assert_consistent_pkg("alpha", "org.example.alpha.child")
        assert len(list((mig_dir / "ports/android/app/src/main/java/org/example/alpha").glob("*.java"))) == 0

        # 3. Descendant org.example.alpha.child -> ancestor org.example.alpha (prunes empty child/)
        run_init("--project-slug", "demo", "--game-id", "alpha", "--app-id", "org.example.alpha", "--display-title", "A", "--exe-name", "A.exe", "--force", "--migrate-identity")
        assert_consistent_pkg("alpha", "org.example.alpha")
        assert not (mig_dir / "ports/android/app/src/main/java/org/example/alpha/child").exists()

        # 4. Add unmanaged CustomHelper.java in org.example.alpha, check --dry-run, then migrate to sibling org.example.beta
        custom_java = mig_dir / "ports/android/app/src/main/java/org/example/alpha/CustomHelper.java"
        custom_java.write_text("package org.example.alpha;\npublic final class CustomHelper {}\n", encoding="utf-8")
        dr = run_init("--project-slug", "demo", "--game-id", "beta", "--app-id", "org.example.beta", "--display-title", "B", "--exe-name", "B.exe", "--force", "--migrate-identity", "--dry-run")
        assert "REMOVE_STALE_MANAGED" in dr.stdout and "PRESERVE_UNMANAGED" in dr.stdout
        run_init("--project-slug", "demo", "--game-id", "beta", "--app-id", "org.example.beta", "--display-title", "B", "--exe-name", "B.exe", "--force", "--migrate-identity")
        assert_consistent_pkg("beta", "org.example.beta")
        assert custom_java.is_file(), "Unmanaged user file CustomHelper.java must not be deleted during migration"

        # 5. Same-package --force upgrade preserves all 11 Java classes
        run_init("--project-slug", "demo", "--game-id", "beta", "--app-id", "org.example.beta", "--display-title", "B", "--exe-name", "B.exe", "--force")
        assert_consistent_pkg("beta", "org.example.beta")

        summary["T07_package_migration_matrix"] = "PASS"

        # -------------------------------------------------------------------
        # T08: iOS bundle resource CMake contract + package_ios_ipa.sh required set
        # -------------------------------------------------------------------
        ftools = tmp / "t08_tools"
        ftools.mkdir(exist_ok=True)
        xc = ftools / "xcrun"
        xc.write_text('#!/bin/sh\nprintf "App (architecture arm64):\\n    platform IOS\\n"\n', encoding="utf-8")
        xc.chmod(0o755)
        env_ios = dict(os.environ, PATH=str(ftools) + os.pathsep + os.environ["PATH"])
        ipa_sh = HUB_ROOT / "tools/mobile/package_ios_ipa.sh"

        app = tmp / "T08.app"
        app.mkdir(parents=True, exist_ok=True)
        (app / "T08").write_bytes(b"bin")
        (app / "T08").chmod(0o755)
        shutil.copy2(demo / "ports/ios/Info.plist", app / "Info.plist")
        plist_d = plistlib.loads((app / "Info.plist").read_bytes())
        plist_d["CFBundleExecutable"] = "T08"
        (app / "Info.plist").write_bytes(plistlib.dumps(plist_d))

        # 1. Missing gp_profile.json -> MUST reject
        assert subprocess.run(["sh", str(ipa_sh), "T08", str(app), str(tmp / "t08_noprof.ipa")], capture_output=True, env=env_ios).returncode != 0

        # 2. Malformed gp_profile.json -> MUST reject
        (app / "gp_profile.json").write_text("{broken json", encoding="utf-8")
        assert subprocess.run(["sh", str(ipa_sh), "T08", str(app), str(tmp / "t08_badprof.ipa")], capture_output=True, env=env_ios).returncode != 0

        # 3. Valid gp_profile.json, but missing required AppIcon PNGs declared in Info.plist -> MUST reject
        shutil.copy2(demo / "ports/ios/Resources/gp_profile.json", app / "gp_profile.json")
        assert subprocess.run(["sh", str(ipa_sh), "T08", str(app), str(tmp / "t08_noicon.ipa")], capture_output=True, env=env_ios).returncode != 0

        # 4. Copy generated AppIcon PNGs -> PASS when no hero enabled; FAIL when hero declared in manifest but missing in .app!
        for ic_p in (demo / "ports/ios/Resources").glob("AppIcon*.png"):
            shutil.copy2(ic_p, app / ic_p.name)
        disabled_art = tmp / "art_disabled.json"
        disabled_art.write_text(json.dumps({"schema_version": 2, "has_hero": False, "art_origin": "procedural_fallback"}), encoding="utf-8")
        assert subprocess.run(["sh", str(ipa_sh), "--art-manifest", str(disabled_art), "T08", str(app), str(tmp / "t08_nohero_ok.ipa")], capture_output=True, env=env_ios).returncode == 0

        hero_bytes = (demo / "ports/ios/Resources/AppIcon60x60@3x.png").read_bytes()
        enabled_art = tmp / "art_enabled.json"
        enabled_art.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "has_hero": True,
                    "art_origin": "original",
                    "format": "png",
                    "sha256": sha256_bytes(hero_bytes),
                    "android_asset": "assets/launcher_hero.png",
                    "ios_bundle_resource": "launcher_hero@3x.png",
                }
            ),
            encoding="utf-8",
        )
        assert subprocess.run(["sh", str(ipa_sh), "--art-manifest", str(enabled_art), "T08", str(app), str(tmp / "t08_missing_hero.ipa")], capture_output=True, env=env_ios).returncode != 0
        (app / "launcher_hero@3x.png").write_bytes(hero_bytes)
        assert subprocess.run(["sh", str(ipa_sh), "--art-manifest", str(enabled_art), "T08", str(app), str(tmp / "t08_hero_ok.ipa")], capture_output=True, env=env_ios).returncode == 0

        summary["T08_ios_resources_and_ipa_gate"] = "PASS"

    return {
        "schema_version": 1,
        "suite": "verify_v212_counterexamples",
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
    print(f"ok    verify_v212_counterexamples: all T01-T08 checks verified ({rep['results']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
