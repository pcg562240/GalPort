#!/usr/bin/env python3
"""Initialize or safely upgrade a Galgame cross-platform static recompilation project
from the central reusable toolkit & scaffold (GalPort v2.1.7).

Key guarantees:
  - Separate, context-accurate serializers for C11 string literals, JSON objects,
    TOML descriptors, and POSIX/Bash single-quoted literals (never reuses JSON
    escaping for Shell scripts; filenames like `Game$((1+2)).exe` stay 100% literal).
  - Generates machine-readable `game.toml` (with `[capabilities]`), `config/project.json`,
    `config/toolchain.lock.json`, and `config/scaffold_manifest.json`.
  - Safe `--force` upgrade & identity consistency protection (V10):
      * By default, `--force` anchors to the existing project's identity (`project_slug`,
        `game_id`, `exe_name`, `display_title`). If CLI identity arguments disagree with
        an existing workspace, fails upfront BEFORE modifying any file on disk.
      * Explicit `--migrate-identity` atomically synchronizes all authoritative descriptors
        and generated scripts (`game.toml`, `config/project.json`, `config/scaffold_manifest.json`,
        `scripts/test_runtime.sh`, `config/host_generic_rules.json`, `config/apk_verify_rules.json`,
        and `gp_game_config.c`) in one pass so split-brain `alpha`/`beta` states cannot occur.
  - Tracks managed files by SHA-256, preserves project-customized files, and detects local
    edits to shared tools/runtime without clobbering them unless `--overwrite-modified` is passed.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import struct
import sys
import tomllib
import zlib

HUB_ROOT = Path(__file__).resolve().parents[1]
for _p in (HUB_ROOT / "tools/audit", HUB_ROOT / "tools/mobile"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
import build_identity  # type: ignore
from check_backflow_status import source_files
import sync_mobile_config  # type: ignore

SCAFFOLD_VERSION = "2.1.7"
SHARED_RUNTIME_VERSION = "2.1.7"

# Trusted SHA-256 digests of raw scaffold templates across v2.1.0–v2.1.4 (supplements live docs/evidence/*.json)
_FALLBACK_HISTORICAL_TEMPLATE_DIGESTS: frozenset[str] = frozenset({
    "074a20e395396ce2af13f288511cba37381d219803fe23f1da1afca1b16c3616",
    "0b5e619edac7d057e46415fcaf1e5b51412163e7a70e723ee8a3f93d03731d63",
    "14ff3574bf64649fbc0ab5353127870ad8e719fefa60ec68c8846329c10e0d13",
    "169e6fc88bf741ad721b3de5c26a6e556e4c23e2b76f4a73cb67bf04ddbd235a",
    "1d67b98ae4b4b6ad3773e72229a44058cbe9924a86ff4588e4b1d9c86b04b725",
    "1e06cc774ec12c715ab8e072884266e86885e8198a21cf7d3e66d5850ebe3d51",
    "1e626a811536a926f91fb29b8a93ec428546c18cf239fe595ff08fd2561a6978",
    "1f3647b2c9d90c3665dd34edfa6ed27bac18ff224de16c19ccce6a178f8b836e",
    "215e6d61e1e7a915a1f932be48cf936e4a0febaa085d2b6b10d63340d13517d6",
    "2276af4e492e6e56cddd4d95011fd45f18966b702a2756f43f9037e3302786b0",
    "2a31d40c24aac5146362fc913f508b2603d9a7ae01a28d6d0e83ea1ecc992047",
    "2be5e8182280a92887aac946d161e648b630b3e6f1aad326a32b5dbb5c46932f",
    "2ea1e15a05066f742090bbcf769d0542a6d1bdb975edb94f4581a4218ffec2fc",
    "323fc12e8b4748d87e615453960a877c6e92eabafac4da70d52eb2df748829f8",
    "330a5244923e7d68b42b63e231ccec2f06c0f3b1f995a7e39e61f2c6e951f981",
    "3473022e10f35f97a114749a0cdd366fd90cc35f93752b1e245c2ff6c1f6ba00",
    "3f5ae3404748ed7bf6e1156ed62e2c4af6b94cbd2ec04b91006ee46a2ea9d721",
    "3f5fa0580f42abaabf331dcc73f6cc98f5d4b2a691299299c9496ef5f66436da",
    "44fd4cc8ebaa0fab1787d56989eec585518b7a8d18d4cc2cc4332843eb9c3a01",
    "49e24e08e8026755190ca8b722c9370f0b2b612d802ebc45084b08347179a7bd",
    "4d502097e7f3614aeaf0834935132c00cb659f1509801729800a26bdb351b650",
    "5220cccfe229a2d2477a4c4cdedd30f941d7fa8637c80e218b9e13f0f6d5a681",
    "539fbf14929f71b4485b3d54b8892875f782839064893d70279aa5f71f69ae8e",
    "5e79574ad0572dac3e7d11ac36b5f4fc46a99b01b5d1b2041ed47304122191fe",
    "649fe095baf1d7563ee5910258b7372a8012147d7c5c59266addb99f686861b3",
    "651670144a19c5919c62078baacb380e9493851f33ca306229a11781a59f9d46",
    "679607b5b5f16aeb2872de5e115c25ba2e70a46992a1982bb3d1d8060e6f6598",
    "685b3057fa91d5424f22601ae697686bc3f7e78343296fa2c55a76782f277840",
    "6c6684d9b17f17d8e4fc3b3ab09044d9131f0aeb785eb58a53ca625fc80f8c81",
    "73d23e8a117a7f994a3d42cce445346fe5fc629a06e89d31b95731e7178d2366",
    "769fff7c1c80cf7146c77470b2bae3af36b649c9e9cb62fb783cd0588ab14bf6",
    "795bd543c7350de0ee3b9f2a6cba0a7398402b07e7e2200deae9e88f7848d885",
    "7a3895878bf84c3b2d6c0134a9a9e4eb1aa6f94728b39b395206004acc4100b4",
    "7f559c05adf0990a0b051d5cf157719d3d6d7092579e4e3757d028bcbba33a98",
    "80f8a397741acd49aa6c4e41adc125239a5ad05323c7cb0c85a7a2920ba4276f",
    "8381ec1178a92bf3df46e49d83de868d813b10a5e3d7a3823f75eafd76fb2ead",
    "842479eed8e03cd8479a6c0fad45152e6923a4fd8cb096c60a9e2e7b71bb02b6",
    "8b29856e8771835f78b26e0630e3789fd94ccf7a4325524010442915d468f217",
    "8b5d340ad20032569ae8c5576ee24ca442dfaccffde7bdb1162627db6c0afe33",
    "8e6fe5ae6c246a73f9e9335b0895d9699d746465b7980260fa1fe4d839650205",
    "90601f517f22482f4a4c0b190b7756451c7a9eb274bad172e7e648c9d720c6c2",
    "914de0586b6f4950e64ace581cf362e0fd697693cace339ef47a6ecaca62456c",
    "965a89c1e1b7162dd5935d21cc34808a22015222cbeb405cac3937501e45b682",
    "9c76b7d054b9b50aebd7fd13f648eac3adf877f76750343892f662ad17dd1c9a",
    "9f36eb61c887e48c075ff3c6eeba07aeeefcec288f75ca26ce0a93cc16a4181c",
    "a152b0b0e5cad579ff78d4893fc21fc2b104043ea6a7fdec894d0bfd71c3afb6",
    "a2d05358696f4731057e8b1295fc20ce607d3650a3dde86433625d45c6be55f5",
    "a45984cdd673277945910c9e751ad16c9201d0e6a9cb0ef02a68a0838d8d5ac4",
    "aa8dd6f9782e590e13db7709bfb9ed48bca9f1c89081745cfb500ead97008096",
    "ac33ec52c23d05466b059b84a72bf7db6f28aa0eeca16f0644f8883d2a6a5cfd",
    "ac4f0bf85772a7e688ad5d4b5ed2084b129fadc565b1bd5ea2e2e57be2a0248d",
    "b77dd2764d0dcd472a38e755fc25f578a42d0135f45aa67ce736c69273cc874a",
    "bc76348a59986fd8b8a8636a1cf7c570be6a74bafa8de61712889fac514bdd44",
    "c584cd5994adb8bf808d9b5758fe018ad2359906925a4658ec4bd91c1ea89ef6",
    "cb36f74cb72caf1acf17a37b64af340c756730ebf9184228763b045435af1e13",
    "de812d2a91d7177128a91c780c5e700c1b8fd2ba3e4fe1cfe093feb3e1806154",
    "e14d14e92ffd32de3bf4f5df09dd326b836e0156d0f55264fddf7f0355f08a91",
    "e2f712844fe0c3ef73ef4d905f8496f672934d87959103b85bfe6d52504eb454",
    "e99c619a4b1b157f35ab102ac625a5411333125b0f7b357aa4558dd034cf48f4",
    "ed9e6bd3693d640ed160bb3beb2a2696d21ea020296559d0f086031d976ea206",
    "eda65ae0cecbb5c17b7fe31123d07de9b21bf272db3d939e9b481e39c40d11dd",
    "ef3e9a4f624228934e98ea6bb9e9ee049031006fb009f4a93a2a00fb76bf3e8f",
    "f15609f5411e11205d8f88658949165eed1767d803d26530b7372f083db01a4a",
    "f1ee47d1a5b0e6d01f637ae08822ba68ea9c5be482b566fb12dc995a96b354b0",
    "f40ea24d5afa9a39f684c14265570bc6ecb36c07f77a0c5bcc3a26c230a3c140",
    "fbe2f1224c797e22ac7ee4122b600b1ea1447d7d075fb140f02d024a73443ae3",
})


def _render_porting_checklist_template(
    *,
    display_title: str,
    game_id: str,
    project_slug: str,
    exe_name: str,
    width: str | int,
    height: str | int,
    hub_root_str: str,
    scaffold_ver: str,
    runtime_ver: str,
    quick_bar_items: int = 9,
    legacy: bool = False,
) -> str:
    # Reproduce the old wording only to recognize an unedited legacy checklist.
    baseline = "开工前已通过" if legacy else "开工前须通过"
    finish = ("仅在本地保存原始证据。按 CONTRIBUTING.md 提交脱敏、可公开的最小复现；"
              "不得直接修改通用库，不提交游戏文件、个人信息或设备日志。")
    boundary = "" if legacy else "  4. 只参考通用库与本作，不依赖其他游戏工程、未审核候选或历史绝对路径。\n"
    return f"""# {display_title} (`{game_id}`) 跨平台移植追踪手册

- **来源通用流程库**：`{hub_root_str}`（脚手架版本 `{scaffold_ver}`，共享运行时 `{runtime_ver}`）
- **引擎代号**：`{project_slug}`
- **入口 PE**：`{exe_name}`（逻辑分辨率 `{width}x{height}`）
- **核心红线**：
  1. 原版游戏目录{baseline} `tools/distribution/baseline_guard.py create` 锁定只读基线，全程严禁写入；
  2. 移动端 APK / IPA 零原版版权资产，须通过 `tools/mobile/verify_engine_apk.py` 与 `tools/mobile/package_ios_ipa.sh` 校验；
  3. `scripts/test_runtime.sh` 默认严格 fail-closed，每次运行分配全新证据目录与 `run_nonce`，缺证据或旧证据复用即失败；初始化结构自检使用 `bash scripts/test_runtime.sh --bootstrap`（返回 `3` 且标注 `NOT_RUN`）。
{boundary}
## 7 步 SOP 推进表
- [ ] **Step 0**：执行 `baseline_guard.py create` 锁定原版只读基线，并用 `build_identity.py modules` 固化 `modules.json`
- [ ] **Step 1**：接入 `pcrecomp`（按 `PCRECOMP_PATCH_GUIDE.md` 启用 `trap_unimpl=True`）并完成首次提升
- [ ] **Step 2**：跑通 `audit_traps.py --fail-on-non-3dnow --fail-on-silent-noop`、`audit_discovery.py`、`analyze_liveness.py`、`verify_lifted_fixture.py --require-real-lifter`
- [ ] **Step 3**：打通冷启 → 新游戏 → 存档 → 冷重启读档闭环，并采集 `-DGP_ENABLE_COVERAGE=1` 完整 `call_counts` 覆盖率
- [ ] **Step 4**：通过 `check_host_generic.py` 锁死通用底座纯净度；原生替换按 加载模块 → `gp_overrides_verify_module` → `gp_overrides_freeze` → 启动客体 顺序激活
- [ ] **Step 4.5（发版前强制性能与功能校验门禁）**：① 运行 `python3 tools/audit/check_perf_baseline.py --check-runtime . --run-functional-probes`（区分 `SOURCE_SIGNATURE_PRESENT` 与真实 C 功能/并发/MMX 探针）；② 依据 `config/perf_policy.toml`，使用 `python3 tools/perf/collect_perf_evidence.py` 对正式优化构建采集**常规对白 (`dialogue_steady`) + 连续快进多轮转场 (`fast_forward_transitions`)** 真实采样原始 trace 与帧推进日志，另跑独立影子校验构建（`*_VERIFY=1`，不混入生产性能样本），通过 `check_perf_baseline.py --verify-dual-profile` 原始重算校验
- [ ] **Step 5**：实现 `scripts/test_engine_gates.sh`（产出本轮新鲜 `engine_gates_result.json`、`coverage.json`、`perf_dual_profile.json` 及真实二进制 `artifact_sha256`），内部联调用 `--functional`（绝不 `release_ready`），正式验收跑通 `--release`（全部预期门禁 `PASS`）
- [ ] **双入口与快捷栏**：识别同目录默认与原版日文 EXE。仅在原生适配及存档兼容时，将两者写入双端资源清单并配置 `[launcher].original_ja_exe`，同步校验；实测两种语言及缺失/损坏入口不误启。验证快捷栏常显、空闲 5 秒全隐后点右上角唤回、始终隐藏与旧偏好。
- [ ] **Step 6**：完成 macOS (`@rpath` + `codesign`)、Android (`16 KiB` + GNU `libiconv` + 解码器探针 + 可爱手账风启动器 HD 主视图 `prepare_launcher_assets.py` + 60/30帧旧机型优化 + 右上角 {quick_bar_items} 项快捷栏 + 真机 `adb`)、iOS (精确 `IOS` 切片 + 可爱启动器/加密 `.PAK`/快捷栏 + 真机) 构建与验收（`check_perf_baseline.py --check-mobile-ux .`，未测真机诚实标为 `NOT_RUN`）
- [ ] **Step 7（经验回流）**：按 `{hub_root_str}/docs/RETRO_GROWTH_PROTOCOL.md` {finish}
"""


def _collect_trusted_raw_template_digests() -> set[str]:
    digests = set(_FALLBACK_HISTORICAL_TEMPLATE_DIGESTS)
    ev_dir = HUB_ROOT / "docs/evidence"
    if ev_dir.is_dir():
        for ev_p in sorted(ev_dir.glob("self_check_*.json")):
            try:
                doc = json.loads(ev_p.read_text(encoding="utf-8"))
                for k, v in (doc.get("verified_hub_digests") or {}).items():
                    if isinstance(k, str) and k.startswith("scaffold/") and isinstance(v, str):
                        digests.add(v)
            except (OSError, json.JSONDecodeError):
                pass
    scaf_dir = HUB_ROOT / "scaffold"
    if scaf_dir.is_dir():
        for fp in scaf_dir.rglob("*"):
            if fp.is_file() and not fp.name.startswith("."):
                digests.add(hashlib.sha256(fp.read_bytes()).hexdigest())
    return digests


def _validate_manifest_rel_within_dest(dest: Path, rel: str) -> Path:
    """Reject absolute, traversal, out-of-dest, or symlink-parent paths from scaffold_manifest.json (T01.2)."""
    p = Path(rel)
    if not rel or p.is_absolute() or ".." in p.parts or "." in p.parts or "\\" in rel:
        raise SystemExit(f"ERROR: invalid managed path in scaffold manifest: {rel!r}")
    dest_res = dest.resolve()
    cur = dest
    for part in p.parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise SystemExit(f"ERROR: symlink parent directory along managed path in scaffold manifest: {rel!r}")
    full = dest / rel
    if dest_res not in full.resolve().parents:
        raise SystemExit(f"ERROR: out-of-bounds managed path in scaffold manifest: {rel!r}")
    return full

_JAVA_KEYWORDS = frozenset({
    "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class",
    "const", "continue", "default", "do", "double", "else", "enum", "extends", "final",
    "finally", "float", "for", "goto", "if", "implements", "import", "instanceof", "int",
    "interface", "long", "native", "new", "package", "private", "protected", "public",
    "return", "short", "static", "strictfp", "super", "switch", "synchronized", "this",
    "throw", "throws", "transient", "try", "void", "volatile", "while", "true", "false", "null",
})


def validate_explicit_app_id(app_id: str) -> str:
    val = app_id.strip()
    parts = val.split(".")
    if len(parts) < 2:
        raise SystemExit(f"ERROR: --app-id must have at least two dot-separated segments, got: {app_id!r}")
    for seg in parts:
        if not re.fullmatch(r"[a-z][a-z0-9_]*", seg):
            raise SystemExit(f"ERROR: --app-id segment {seg!r} must match [a-z][a-z0-9_]* in {app_id!r}")
        if seg in _JAVA_KEYWORDS:
            raise SystemExit(f"ERROR: --app-id segment {seg!r} is a reserved Java keyword in {app_id!r}")
    return val


def android_package_for_game(game_id: str, explicit_app_id: str | None = None) -> tuple[str, str, str]:
    """Return collision-free (java_package, rel_dir, jni_prefix) with JNI `_1` mangling (T10).

    Bijective mapping over valid `game_id` (`[a-z][a-z0-9_]*`):
      - Java keyword `k`      -> `org.galport.kw_<k>`   (e.g. `class`    -> `org.galport.kw_class`)
      - Prefix `kw_<rest>`    -> `org.galport.kw__<rest>` (e.g. `kw_class` -> `org.galport.kw__class`)
      - Any other `<id>`      -> `org.galport.<id>`     (e.g. `gp_class` -> `org.galport.gp_class`)
    All three image sets are pairwise disjoint, guaranteeing zero package/directory collisions.
    """
    if explicit_app_id:
        pkg = validate_explicit_app_id(explicit_app_id)
    else:
        if game_id in _JAVA_KEYWORDS:
            seg = f"kw_{game_id}"
        elif game_id.startswith("kw_"):
            seg = f"kw__{game_id[3:]}"
        else:
            seg = game_id
        pkg = f"org.galport.{seg}"
    rel_dir = pkg.replace(".", "/")
    jni_prefix = "_".join(part.replace("_", "_1") for part in pkg.split("."))
    return pkg, rel_dir, jni_prefix


def esc_android_xml_string(s: str) -> str:
    """Escape UTF-8 text for placement inside Android `res/values/strings.xml` `<string>` elements."""
    out: list[str] = []
    for idx, ch in enumerate(s):
        if idx == 0 and ch in ("@", "?"):
            out.append("\\" + ch)
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "'":
            out.append("\\'")
        elif ch == '"':
            out.append('\\"')
        elif ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(ch)
    return "".join(out)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_craft_icon_png(size: int) -> bytes:
    """Generate a deterministic, timestamp-free original craft-paper AppIcon PNG (T08)."""
    border = max(2, size // 16)
    inset = max(4, size // 6)
    cream = b"\xfb\xf3\xdf\xff"
    cocoa = b"\x6d\x53\x44\xff"
    sakura = b"\xf7\xc8\xd0\xff"
    rows: list[bytes] = []
    for y in range(size):
        row = bytearray([0])  # filter type 0 (None)
        for x in range(size):
            if x < border or x >= size - border or y < border or y >= size - border:
                row.extend(cocoa)
            elif inset <= x < size - inset and inset <= y < size - inset:
                row.extend(sakura)
            else:
                row.extend(cream)
        rows.append(bytes(row))
    raw = b"".join(rows)

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw, 9)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def esc_c_str_inner(s: str) -> str:
    """Escape UTF-8 text for placement inside a C11 double-quoted string literal."""
    out: list[str] = []
    for ch in s:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 32 or code == 127:
            out.append(f"\\{code:03o}")
        else:
            out.append(ch)
    return "".join(out)


def esc_shell_single(s: str) -> str:
    """Return a POSIX shell single-quoted literal immune to $, `, \\, and arithmetic expansion."""
    return "'" + s.replace("'", "'\"'\"'") + "'"


def esc_toml_basic_str(s: str) -> str:
    """Return a quoted TOML v1.0 basic string literal."""
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        elif code < 32 or code == 127:
            out.append(f"\\u{code:04X}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def render_tokens(text: str, mapping: dict[str, str]) -> str:
    if not mapping:
        return text
    pattern = re.compile("|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True)))
    return pattern.sub(lambda m: mapping[m.group(0)], text)


def normalize_save_subpath(raw_subpath: str) -> str:
    raw_save = raw_subpath.replace("\\", "/").strip("/")
    if not raw_save or ":" in raw_save or any(ord(c) < 32 or ord(c) == 127 for c in raw_save):
        raise SystemExit(f"ERROR: invalid --save-subpath: {raw_subpath!r}")
    segs = raw_save.split("/")
    if any(not s or s in (".", "..") for s in segs):
        raise SystemExit(f"ERROR: --save-subpath must not contain '.' or '..' segments: {raw_subpath!r}")
    return "/".join(segs)


def validate_inputs(args: argparse.Namespace) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9_]*", args.project_slug):
        raise SystemExit(f"ERROR: --project-slug must match [a-z][a-z0-9_]*, got: {args.project_slug!r}")
    if not re.fullmatch(r"[a-z][a-z0-9_]*", args.game_id):
        raise SystemExit(f"ERROR: --game-id must match [a-z][a-z0-9_]*, got: {args.game_id!r}")
    if getattr(args, "app_id", None):
        validate_explicit_app_id(args.app_id)

    if not args.display_title or not args.display_title.strip():
        raise SystemExit("ERROR: --display-title must be non-empty")
    if any(ord(c) < 32 or ord(c) == 127 for c in args.display_title):
        raise SystemExit("ERROR: --display-title must not contain control characters")

    exe = args.exe_name
    if not exe or "/" in exe or "\\" in exe or exe in (".", ".."):
        raise SystemExit(f"ERROR: --exe-name must be a bare Win32 filename (no path separators), got: {exe!r}")
    if any(ord(c) < 32 or ord(c) == 127 for c in exe):
        raise SystemExit("ERROR: --exe-name must not contain control characters")
    if not exe.lower().endswith(".exe") or len(exe) <= 4:
        raise SystemExit(f"ERROR: --exe-name must end with '.exe', got: {exe!r}")

    if not (64 <= args.width <= 16384) or not (64 <= args.height <= 16384):
        raise SystemExit(
            f"ERROR: --width/--height must be within [64, 16384], got: {args.width}x{args.height}"
        )

    return normalize_save_subpath(args.save_subpath)


def load_existing_project_identity(dest: Path) -> dict | None:
    pj_path = dest / "config/project.json"
    gt_path = dest / "game.toml"
    sm_path = dest / "config/scaffold_manifest.json"
    if not pj_path.is_file() and not gt_path.is_file() and not sm_path.is_file():
        return None

    pj = json.loads(pj_path.read_text(encoding="utf-8")) if pj_path.is_file() else {}
    gt = tomllib.loads(gt_path.read_text(encoding="utf-8")) if gt_path.is_file() else {}
    sm = json.loads(sm_path.read_text(encoding="utf-8")) if sm_path.is_file() else {}

    # Detect pre-existing split-brain across project.json, game.toml, and scaffold_manifest.json
    slugs = {x for x in (pj.get("project_slug"), gt.get("project_slug"), sm.get("project_slug")) if x}
    gids = {x for x in (pj.get("game_id"), gt.get("game_id"), sm.get("game_id")) if x}
    exes = {x for x in (pj.get("exe_name"), gt.get("entry", {}).get("exe_name")) if x}
    if len(slugs) > 1 or len(gids) > 1 or len(exes) > 1:
        raise SystemExit(
            f"ERROR: existing workspace at {dest} already has inconsistent descriptors "
            f"(slugs={sorted(slugs)}, game_ids={sorted(gids)}, exes={sorted(exes)}); "
            f"re-run with --force --migrate-identity to repair atomically"
        )

    return {
        "project_slug": pj.get("project_slug") or gt.get("project_slug") or sm.get("project_slug"),
        "game_id": pj.get("game_id") or gt.get("game_id") or sm.get("game_id"),
        "app_id": pj.get("app_id") or gt.get("app_id") or sm.get("app_id"),
        "display_title": pj.get("display_title") or gt.get("display_title"),
        "exe_name": pj.get("exe_name") or gt.get("entry", {}).get("exe_name"),
        "save_subpath": pj.get("save_subpath") or gt.get("save_subpath") or "Save",
        "logic_width": pj.get("logic_width") or gt.get("entry", {}).get("logic_width") or 1280,
        "logic_height": pj.get("logic_height") or gt.get("entry", {}).get("logic_height") or 720,
    }


def build_game_toml(args: argparse.Namespace, norm_save_subpath: str, android_pkg: str) -> str:
    has_mob = "false" if args.no_mobile_scaffold else "true"
    platforms_toml = '["macos-arm64"]' if args.no_mobile_scaffold else '["macos-arm64", "android-arm64-v8a", "ios-arm64"]'
    toml_text = f"""# Machine-readable Galgame porting descriptor (schema v1).
schema_version = 1
project_slug = {esc_toml_basic_str(args.project_slug)}
game_id = {esc_toml_basic_str(args.game_id)}
app_id = {esc_toml_basic_str(android_pkg)}
display_title = {esc_toml_basic_str(args.display_title)}
pref_dir_name = {esc_toml_basic_str(f"{args.project_slug}_{args.game_id}")}
save_subpath = {esc_toml_basic_str(norm_save_subpath)}

[entry]
exe_name = {esc_toml_basic_str(args.exe_name)}
logic_width = {args.width}
logic_height = {args.height}
text_encoding = "unknown"
engine_family = {esc_toml_basic_str(args.project_slug)}
route = "checked_static_recomp"

[engine]
route = "pcrecomp"
family = {esc_toml_basic_str(args.project_slug)}

[capabilities]
has_audio_video = true
has_voice = true
has_save_system = true
has_mobile_launcher = {has_mob}
dialogue_font_scale = false
gdi_dialogue_scale = false
urgent_save_flush = false
qa_auto = true
qa_skip = true
qa_confirm = true
qa_context_menu = true
qa_save = true
qa_load = true
qa_settings = true
qa_return_title = true
qa_quit_game = true

[media]
required_ffmpeg_decoders = []
archive_formats = []

[targets]
platforms = {platforms_toml}
android_page_size_bytes = 16384

[launcher]
style = "cute_scrapbook"
show_hd_hero = true
dialogue_size_choices = [100, 115, 130]
fps_modes = [60, 30]
low_end_device_optimizations = true
show_quick_bar_default = true
# Same imported folder; opt in only after validating both native entry paths and save compatibility.
# Add both EXEs (name, bytes, sha256) to both mobile profiles before syncing.
original_ja_exe = ""
pack_key_material = {esc_toml_basic_str(f"gp-offline-pack-v1:{args.game_id}")}
pack_tag_domain = "gp-pak-tag-v1:"
features = ["import_folder", "import_encrypted_pak", "export_save_zip", "restore_save_zip"]

[save_backup]
save_roots = [{esc_toml_basic_str(norm_save_subpath)}]
save_root_files = []
archive_encoding = "auto"

[touch]
single_tap = "lmb"
two_finger_tap = "rmb"
vertical_drag = "mouse_wheel"
swipe_left_action = "save"
swipe_right_action = "load"

[quick_bar]
collapsible_top_right = true
launcher_visibility_toggle = true
actions = ["auto", "skip", "confirm", "context_menu", "save", "load", "settings", "return_title", "quit_game"]
auto_key = "A"
skip_key = "Left Ctrl"
confirm_key = "Return"
save_key = "S"
load_key = "L"
settings_key = "O"
return_title_key = "T"
"""
    parsed = tomllib.loads(toml_text)
    assert parsed["entry"]["exe_name"] == args.exe_name
    assert parsed["display_title"] == args.display_title
    assert parsed["save_subpath"] == norm_save_subpath
    return toml_text


def _flag_explicitly_passed(raw_argv: list[str], flag_name: str) -> bool:
    return any(tok == flag_name or tok.startswith(flag_name + "=") for tok in raw_argv)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dest", type=Path, required=True, help="Target project root directory")
    ap.add_argument("--original-dir", type=Path, help="Read-only source directory; reject overlapping project paths")
    ap.add_argument("--project-slug", required=True, help="Short engine/project slug (e.g. nexas, kirikiri, n2)")
    ap.add_argument("--game-id", required=True, help="Primary game identifier (e.g. demo_vn)")
    ap.add_argument("--display-title", required=True, help="Human-readable UTF-8 game title")
    ap.add_argument("--exe-name", required=True, help="Primary Win32 entry EXE filename (e.g. Game.exe)")
    ap.add_argument("--width", type=int, default=1280, help="Logical width (default: 1280)")
    ap.add_argument("--height", type=int, default=720, help="Logical height (default: 720)")
    ap.add_argument("--save-subpath", default="Save", help="Relative save subpath under U:\\ (default: Save)")
    ap.add_argument(
        "--app-id",
        default=None,
        help="Optional explicit Android applicationId / iOS bundle prefix (decoupled from --game-id)",
    )
    ap.add_argument(
        "--force",
        action="store_true",
        help="Safely upgrade an existing project directory with matching identity (preserves user-customized files)",
    )
    ap.add_argument(
        "--migrate-identity",
        action="store_true",
        help="With --force, explicitly migrate/rename project identity across ALL authoritative descriptors and scripts",
    )
    ap.add_argument(
        "--overwrite-modified",
        action="store_true",
        help="With --force, explicitly overwrite locally modified managed files",
    )
    ap.add_argument(
        "--with-pcrecomp",
        action="store_true",
        help="Also copy the hub's golden performance-patched tools/pcrecomp (lifter + Mate-60-tuned win32hle/MMX-NEON runtime) into <dest>/tools/pcrecomp",
    )
    ap.add_argument(
        "--no-mobile-scaffold",
        action="store_true",
        help="Skip generating ports/android and ports/ios cute scrapbook launcher & 8-action quick-bar templates",
    )
    ap.add_argument("--dry-run", action="store_true", help="Plan file operations without writing to disk")
    ap.add_argument("--diff", action="store_true", help="Print unified diffs for modified or conflicting files")
    raw_argv = sys.argv[1:]
    args = ap.parse_args(raw_argv)

    if args.migrate_identity and not args.force and not args.dry_run:
        raise SystemExit("ERROR: --migrate-identity requires --force (or --dry-run)")

    norm_save_subpath = validate_inputs(args)
    dest = args.dest.resolve()
    if dest.is_relative_to(HUB_ROOT) or HUB_ROOT.is_relative_to(dest):
        raise SystemExit("ERROR: --dest must be separate from the shared hub")
    if args.original_dir is not None:
        origin = args.original_dir.resolve()
        if not origin.is_dir() or dest.is_relative_to(origin) or origin.is_relative_to(dest):
            raise SystemExit("ERROR: --original-dir must exist and be separate from --dest")
    dest_nonempty = dest.exists() and any(dest.iterdir())
    if dest_nonempty and not args.force and not args.dry_run:
        raise SystemExit(f"ERROR: {dest} already exists and is not empty (pass --force to safely upgrade, or --dry-run)")

    # Load previous scaffold_manifest.json & existing project identity BEFORE planning any writes (T01)
    manifest_rel = "config/scaffold_manifest.json"
    prev_manifest_path = dest / manifest_rel
    prev_manifest_obj: dict = {}
    prev_manifest_is_v1 = False
    prev_manifest_paths: set[str] = set()
    prev_template_digests: dict[str, str] = {}
    prev_disk_digests: dict[str, str] = {}
    prev_roles: dict[str, str] = {}
    if prev_manifest_path.is_file():
        try:
            pm = json.loads(prev_manifest_path.read_text(encoding="utf-8"))
            if isinstance(pm, dict):
                prev_manifest_obj = pm
                prev_manifest_is_v1 = pm.get("digest_semantics") == "rendered-and-effective-v1"
                for row in pm.get("managed_files", []):
                    if isinstance(row, dict) and isinstance(row.get("path"), str) and isinstance(row.get("sha256"), str):
                        r_path = row["path"]
                        _validate_manifest_rel_within_dest(dest, r_path)
                        prev_manifest_paths.add(r_path)
                        prev_disk_digests[r_path] = str(row["sha256"])
                        if isinstance(row.get("role"), str):
                            prev_roles[r_path] = str(row["role"])
                        if prev_manifest_is_v1 and isinstance(row.get("template_sha256"), str):
                            prev_template_digests[r_path] = str(row["template_sha256"])
        except (json.JSONDecodeError, OSError):
            prev_manifest_obj = {}
            prev_manifest_is_v1 = False
            prev_manifest_paths = set()
            prev_template_digests = {}
            prev_disk_digests = {}
            prev_roles = {}

    existing_id = load_existing_project_identity(dest) if dest.exists() else None
    old_slug_for_cleanup: str | None = None
    old_game_id_for_cleanup: str | None = None
    old_app_id_for_cleanup: str | None = None
    if existing_id is not None:
        mismatches: list[str] = []
        for key, cli_val in (
            ("project_slug", args.project_slug),
            ("game_id", args.game_id),
            ("exe_name", args.exe_name),
            ("display_title", args.display_title),
        ):
            ex_val = existing_id.get(key)
            if ex_val is not None and ex_val != cli_val:
                mismatches.append(f"{key}: existing={ex_val!r} != cli={cli_val!r}")

        if _flag_explicitly_passed(raw_argv, "--app-id"):
            if existing_id.get("app_id") and existing_id["app_id"] != args.app_id:
                mismatches.append(f"app_id: existing={existing_id['app_id']!r} != cli={args.app_id!r}")
        elif not args.migrate_identity and existing_id.get("app_id"):
            args.app_id = str(existing_id["app_id"])

        if _flag_explicitly_passed(raw_argv, "--save-subpath"):
            if existing_id.get("save_subpath") and existing_id["save_subpath"] != norm_save_subpath:
                mismatches.append(f"save_subpath: existing={existing_id['save_subpath']!r} != cli={norm_save_subpath!r}")
        elif not args.migrate_identity and existing_id.get("save_subpath"):
            norm_save_subpath = normalize_save_subpath(str(existing_id["save_subpath"]))

        if _flag_explicitly_passed(raw_argv, "--width"):
            if existing_id.get("logic_width") and int(existing_id["logic_width"]) != args.width:
                mismatches.append(f"width: existing={existing_id['logic_width']!r} != cli={args.width!r}")
        elif not args.migrate_identity and existing_id.get("logic_width"):
            args.width = int(existing_id["logic_width"])

        if _flag_explicitly_passed(raw_argv, "--height"):
            if existing_id.get("logic_height") and int(existing_id["logic_height"]) != args.height:
                mismatches.append(f"height: existing={existing_id['logic_height']!r} != cli={args.height!r}")
        elif not args.migrate_identity and existing_id.get("logic_height"):
            args.height = int(existing_id["logic_height"])

        if mismatches and not args.migrate_identity:
            raise SystemExit(
                f"ERROR: refusing mixed-identity --force upgrade at {dest}: {'; '.join(mismatches)}. "
                f"Ordinary --force upgrades preserve existing project identity; pass --force --migrate-identity "
                f"to atomically migrate all authoritative descriptors and scripts."
            )
        if args.migrate_identity and existing_id.get("project_slug") and existing_id["project_slug"] != args.project_slug:
            old_slug_for_cleanup = str(existing_id["project_slug"])
        if args.migrate_identity:
            if existing_id.get("game_id") and existing_id["game_id"] != args.game_id:
                old_game_id_for_cleanup = str(existing_id["game_id"])
            if existing_id.get("app_id"):
                old_app_id_for_cleanup = str(existing_id["app_id"])

    trusted_raw_tpl_digests = _collect_trusted_raw_template_digests()

    def _build_reference_digests_for_existing_identity() -> tuple[dict[str, str], dict[str, str]]:
        """Render current procedural/template outputs under the project's OLD identity + old version metadata
        so untouched v2.1.x files can be cryptographically distinguished from poisoned user-modified hashes."""
        if existing_id is None:
            return {}, {}
        o_slug = str(existing_id.get("project_slug") or args.project_slug)
        o_gid = str(existing_id.get("game_id") or args.game_id)
        o_title = str(existing_id.get("display_title") or args.display_title)
        o_exe = str(existing_id.get("exe_name") or args.exe_name)
        o_save = normalize_save_subpath(str(existing_id.get("save_subpath") or norm_save_subpath))
        o_w = int(existing_id.get("logic_width") or args.width)
        o_h = int(existing_id.get("logic_height") or args.height)
        o_pkg, o_pkg_dir, o_jni_pfx = android_package_for_game(
            o_gid,
            str(existing_id["app_id"]) if existing_id.get("app_id") else None,
        )
        o_scaf_ver = str(prev_manifest_obj.get("scaffold_version") or SCAFFOLD_VERSION)
        o_rt_ver = str(prev_manifest_obj.get("shared_runtime_version") or SHARED_RUNTIME_VERSION)
        o_rt_rel = f"src/{o_slug}_runtime"

        ref: dict[str, str] = {}
        o_ns = argparse.Namespace(
            project_slug=o_slug,
            game_id=o_gid,
            display_title=o_title,
            exe_name=o_exe,
            width=o_w,
            height=o_h,
            no_mobile_scaffold=args.no_mobile_scaffold,
        )
        o_gt_txt = build_game_toml(o_ns, o_save, o_pkg)
        ref["game.toml"] = sha256_bytes(o_gt_txt.encode("utf-8"))
        o_ux = sync_mobile_config.parse_ux_model(tomllib.loads(o_gt_txt), dest)
        o_ux["has_mobile_launcher"] = not args.no_mobile_scaffold
        ref["config/generated_ux_config.h"] = sha256_bytes(
            sync_mobile_config.render_generated_ux_header(o_ux).encode("utf-8")
        )
        ref["ports/android/app/src/main/res/values/gp_ux_generated.xml"] = sha256_bytes(
            sync_mobile_config.render_generated_android_xml(o_ux).encode("utf-8")
        )
        o_proj_cfg = {
            "schema_version": 1,
            "scaffold_version": o_scaf_ver,
            "shared_runtime_version": o_rt_ver,
            "project_slug": o_slug,
            "game_id": o_gid,
            "app_id": o_pkg,
            "display_title": o_title,
            "pref_dir_name": f"{o_slug}_{o_gid}",
            "save_subpath": o_save,
            "exe_name": o_exe,
            "logic_width": o_w,
            "logic_height": o_h,
        }
        ref["config/project.json"] = sha256_bytes(
            (json.dumps(o_proj_cfg, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        )
        o_host_rules = {
            "files": [
                f"{o_rt_rel}/gp_coverage.c",
                f"{o_rt_rel}/gp_native_overrides.c",
                f"{o_rt_rel}/gp_crash_journal.c",
            ],
            "forbidden_patterns": [
                {"label": "hardcoded title/exe literal", "regex": re.escape(o_exe) + "|" + re.escape(o_title)},
                {"label": "title-specific conditional macro", "regex": r"\bTARGET_FD\b|\bGAME_IS_FD\b"},
            ],
        }
        ref["config/host_generic_rules.json"] = sha256_bytes(
            (json.dumps(o_host_rules, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        )
        o_apk_rules = {
            "min_sdk": 28,
            "abi": "arm64-v8a",
            "allow_permissions": False,
            "require_release": True,
            "entry_lib": "libmain.so",
            "require_entry_links_all": True,
            "required_ffmpeg_decoders": [],
            "libs": [
                "libmain.so", "libSDL2.so", "libSDL2_ttf.so", "libavformat.so",
                "libavcodec.so", "libavutil.so", "libswscale.so", "libswresample.so", "libiconv.so",
            ],
            "flavors": {
                o_gid: {
                    "app_id": o_pkg,
                    "expected_assets": [f"assets/profiles/{o_gid}.json"],
                }
            },
        }
        ref["config/apk_verify_rules.json"] = sha256_bytes(
            (json.dumps(o_apk_rules, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        )
        o_prof = (
            json.dumps(
                {
                    "schema_version": 1,
                    "profile_id": o_gid,
                    "title": o_title,
                    "entry_exe": o_exe,
                    "save_subpath": o_save,
                    "save_roots": [o_save],
                    "save_root_files": [],
                    "files": [],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
        ref[f"ports/android/app/src/main/assets/profiles/{o_gid}.json"] = sha256_bytes(o_prof.encode("utf-8"))
        ref["ports/ios/Resources/gp_profile.json"] = sha256_bytes(o_prof.encode("utf-8"))
        for ic_rel, ic_px in (
            ("ports/ios/Resources/AppIcon60x60@2x.png", 120),
            ("ports/ios/Resources/AppIcon60x60@3x.png", 180),
            ("ports/ios/Resources/AppIcon76x76@2x~ipad.png", 152),
            ("ports/ios/Resources/AppIcon83.5x83.5@2x~ipad.png", 167),
        ):
            ref[ic_rel] = sha256_bytes(make_craft_icon_png(ic_px))
        o_c_map = {
            "__PROJECT_SLUG__": o_slug,
            "__GAME_ID__": esc_c_str_inner(o_gid),
            "__DISPLAY_TITLE__": esc_c_str_inner(o_title),
            "__PREF_DIR_NAME__": esc_c_str_inner(f"{o_slug}_{o_gid}"),
            "__SAVE_SUBPATH__": esc_c_str_inner(o_save),
            "__EXE_NAME__": esc_c_str_inner(o_exe),
            "__LOGIC_WIDTH__": str(o_w),
            "__LOGIC_HEIGHT__": str(o_h),
        }
        if (HUB_ROOT / "scaffold/runtime/gp_game_config.example.c").is_file():
            ref[f"{o_rt_rel}/games/gp_game_config.c"] = sha256_bytes(
                render_tokens((HUB_ROOT / "scaffold/runtime/gp_game_config.example.c").read_text(encoding="utf-8"), o_c_map).encode("utf-8")
            )
        meta = {
            "slug": o_slug,
            "gid": o_gid,
            "pkg": o_pkg,
            "pkg_dir": o_pkg_dir,
            "jni_pfx": o_jni_pfx,
            "title": o_title,
            "exe": o_exe,
            "save": o_save,
            "w": str(o_w),
            "h": str(o_h),
        }
        return ref, meta

    old_ref_digests, old_id_meta = _build_reference_digests_for_existing_identity()

    def _matches_historical_scaffold_template(rel: str, disk_bytes: bytes) -> bool:
        """Context-anchored reverse token check against trusted historical scaffold template digests."""
        if sha256_bytes(disk_bytes) in trusted_raw_tpl_digests:
            return True
        if not old_id_meta:
            return False
        try:
            txt = disk_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return False
        o_pkg = old_id_meta["pkg"]
        o_gid = old_id_meta["gid"]
        o_slug = old_id_meta["slug"]
        o_jni = old_id_meta["jni_pfx"]
        cand = txt
        if rel.startswith("ports/android/app/src/main/java/") and rel.endswith(".java"):
            cand = re.sub(r"^package\s+" + re.escape(o_pkg) + r";", "package __ANDROID_PACKAGE__;", cand, count=1)
            if rel.endswith("/DataProfile.java"):
                cand = cand.replace(f'"profiles/{o_gid}.json"', '"profiles/__GAME_ID_RAW__.json"')
                cand = cand.replace(f'"gp-offline-pack-v1:{o_gid}"', '"gp-offline-pack-v1:__GAME_ID_RAW__"')
        elif rel == "ports/android/android_entry.c":
            cand = cand.replace(f'#define GP_LOG_TAG "{o_slug}-android"', '#define GP_LOG_TAG "__PROJECT_SLUG__-android"')
            cand = cand.replace(f"Java_{o_jni}_GameActivity_", "Java___ANDROID_JNI_PREFIX___GameActivity_")
        elif rel == "ports/android/settings.gradle.kts":
            cand = cand.replace(f'rootProject.name = "{o_slug}-android"', 'rootProject.name = "__PROJECT_SLUG__-android"')
        elif rel == "ports/android/app/build.gradle.kts":
            cand = cand.replace(f'namespace = "{o_pkg}"', 'namespace = "__ANDROID_PACKAGE__"')
            cand = cand.replace(f'applicationId = "{o_pkg}"', 'applicationId = "__ANDROID_PACKAGE__"')
            cand = cand.replace(f'"-DGP_PROJECT_SLUG={o_slug}"', '"-DGP_PROJECT_SLUG=__PROJECT_SLUG__"')
            cand = cand.replace(f'"-DGP_GAME_ID={o_gid}"', '"-DGP_GAME_ID=__GAME_ID_RAW__"')
        elif rel == "ports/android/app/src/main/cpp/CMakeLists.txt":
            cand = cand.replace(f"{o_slug}_runtime", "__PROJECT_SLUG___runtime")
            cand = cand.replace(f"{o_slug}_android_adapter.c", "__PROJECT_SLUG___android_adapter.c")
        elif rel == "ports/android/app/src/main/res/values/strings.xml":
            cand = cand.replace(f">{esc_android_xml_string(old_id_meta['title'])}<", ">__XML_DISPLAY_TITLE__<")
            cand = cand.replace(f">{esc_android_xml_string(o_slug.upper())}<", ">__XML_PROJECT_SLUG__<")
            cand = cand.replace(f">{esc_android_xml_string(o_gid)}<", ">__XML_GAME_ID__<")
            cand = cand.replace(f">{esc_android_xml_string(old_id_meta['save'])}<", ">__XML_SAVE_SUBPATH__<")
            cand = cand.replace(f"profiles/{o_gid}.json", "profiles/__GAME_ID_RAW__.json")
            cand = cand.replace(f"gp-offline-pack-v1:{o_gid}", "gp-offline-pack-v1:__GAME_ID_RAW__")
        elif rel == "ports/ios/Archive.m":
            cand = cand.replace(f'"gp-offline-pack-v1:{esc_c_str_inner(o_gid)}"', '"gp-offline-pack-v1:__GAME_ID__"')
        elif rel == "ports/ios/Launcher.m":
            cand = cand.replace(f'@"{esc_c_str_inner(o_slug.upper())} Recomp Engine"', '@"__PROJECT_SLUG__ Recomp Engine"')
        elif rel == "ports/ios/GameData.m":
            cand = cand.replace(f'?: @"{esc_c_str_inner(o_gid)}"', '?: @"__GAME_ID__"')
            cand = cand.replace(f'?: @"{esc_c_str_inner(old_id_meta["title"])}"', '?: @"__DISPLAY_TITLE__"')
            cand = cand.replace(f'?: @"{esc_c_str_inner(old_id_meta["exe"])}"', '?: @"__EXE_NAME__"')
            cand = cand.replace(f'?: @"{esc_c_str_inner(old_id_meta["save"])}"', '?: @"__SAVE_SUBPATH__"')
        elif rel == "ports/ios/Info.plist":
            cand = cand.replace(f"<string>{o_pkg.replace('_', '-')}</string>", "<string>__IOS_BUNDLE_ID__</string>")
            cand = cand.replace(f"<string>{esc_android_xml_string(old_id_meta['title'])}</string>", "<string>__XML_DISPLAY_TITLE__</string>")
            cand = cand.replace(f"<string>{o_gid}</string>", "<string>__GAME_ID_RAW__</string>")
        elif rel == "ports/ios/CMakeLists.txt":
            cand = cand.replace(f"project({o_slug}_ios ", "project(__PROJECT_SLUG___ios ")
            cand = cand.replace(f"src/{o_slug}_runtime", "src/__PROJECT_SLUG___runtime")
            cand = cand.replace(f"src/{o_slug}_ios_adapter.c", "src/__PROJECT_SLUG___ios_adapter.c")
            cand = re.sub(r"\b" + re.escape(o_gid) + r"\b", "__GAME_ID_RAW__", cand)
        elif rel == "docs/PORTING_CHECKLIST.md":
            # Exact full-text canonical verification against trusted historical PORTING_CHECKLIST templates (v2.1.4 / T05).
            # Never rely on title + ending + line-count heuristics: any checkbox or same-line note change must preserve user content.
            m_src = re.search(
                r"^- \*\*来源通用流程库\*\*：`([^`\n]+)`（脚手架版本 `([0-9]+\.[0-9]+\.[0-9]+)`，共享运行时 `([0-9]+\.[0-9]+\.[0-9]+)`）$",
                txt,
                flags=re.MULTILINE,
            )
            if not m_src:
                return False
            hist_hub, hist_sver, hist_rver = m_src.group(1), m_src.group(2), m_src.group(3)
            for qb_n, old_wording in ((8, True), (9, True), (8, False), (9, False)):
                expected_cl = _render_porting_checklist_template(
                    display_title=old_id_meta["title"],
                    game_id=o_gid,
                    project_slug=o_slug,
                    exe_name=old_id_meta["exe"],
                    width=old_id_meta["w"],
                    height=old_id_meta["h"],
                    hub_root_str=hist_hub,
                    scaffold_ver=hist_sver,
                    runtime_ver=hist_rver,
                    quick_bar_items=qb_n, legacy=old_wording,
                )
                if txt == expected_cl:
                    return True
            return False
        return sha256_bytes(cand.encode("utf-8")) in trusted_raw_tpl_digests

    def is_untouched_managed_file(rel: str, role: str, disk_bytes: bytes, disk_sha: str) -> bool:
        if rel not in prev_manifest_paths:
            return False
        if prev_manifest_is_v1:
            return prev_template_digests.get(rel) == disk_sha
        # Legacy manifest without rendered-and-effective-v1:
        # Step 1: on-disk hash must at least match recorded manifest sha256
        if prev_disk_digests.get(rel) != disk_sha:
            return False
        # Step 2: shared_tool / shared_runtime were never subject to PRESERVE_USER_FILE hash poisoning
        if role in ("shared_tool", "shared_runtime"):
            return True
        # Step 3: for customizable / descriptor files, require cryptographic proof against current or historical templates
        if old_ref_digests.get(rel) == disk_sha:
            return True
        return _matches_historical_scaffold_template(rel, disk_bytes)

    rt_rel = f"src/{args.project_slug}_runtime"

    # Separate C, Shell, JSON, and TOML representations!
    c_mapping = {
        "__PROJECT_SLUG__": args.project_slug,
        "__GAME_ID__": esc_c_str_inner(args.game_id),
        "__DISPLAY_TITLE__": esc_c_str_inner(args.display_title),
        "__PREF_DIR_NAME__": esc_c_str_inner(f"{args.project_slug}_{args.game_id}"),
        "__SAVE_SUBPATH__": esc_c_str_inner(norm_save_subpath),
        "__EXE_NAME__": esc_c_str_inner(args.exe_name),
        "__LOGIC_WIDTH__": str(args.width),
        "__LOGIC_HEIGHT__": str(args.height),
    }

    shell_mapping = {
        "__SHELL_PROJECT_SLUG__": esc_shell_single(args.project_slug),
        "__SHELL_GAME_ID__": esc_shell_single(args.game_id),
        "__SHELL_EXE_NAME__": esc_shell_single(args.exe_name),
    }

    planned: dict[str, tuple[bytes, bool, str]] = {}

    def plan_copy(hub_rel: str, dst_rel: str, role: str) -> None:
        src = HUB_ROOT / hub_rel
        exec_bit = src.suffix in (".py", ".sh")
        planned[dst_rel] = (src.read_bytes(), exec_bit, role)

    def plan_text(dst_rel: str, content: str, *, executable: bool = False, role: str) -> None:
        planned[dst_rel] = (content.encode("utf-8"), executable, role)

    # Keep source checkouts portable, with no input data or signing files in Git.
    for source_name, dest_name in ((".gitignore", ".gitignore"),
                                   ("LICENSE.md", "docs/GALPORT_LICENSE.md"),
                                   ("THIRD_PARTY_NOTICES.md", "docs/GALPORT_THIRD_PARTY.md")):
        plan_text(dest_name, (HUB_ROOT / source_name).read_text(encoding="utf-8"),
                  role="project_customizable")

    # 1. Generic tools
    for rel in (
        "tools/audit/audit_traps.py",
        "tools/audit/audit_discovery.py",
        "tools/audit/coverage_report.py",
        "tools/audit/function_catalog.py",
        "tools/audit/analyze_liveness.py",
        "tools/audit/check_host_generic.py",
        "tools/audit/check_perf_baseline.py",
        "tools/audit/build_identity.py",
        "tools/distribution/baseline_guard.py",
        "tools/distribution/build_offline_pack.py",
        "tools/mobile/verify_engine_apk.py",
        "tools/mobile/package_ios_ipa.sh",
        "tools/mobile/prepare_launcher_assets.py",
        "tools/mobile/sync_mobile_config.py",
    ):
        plan_copy(rel, rel, "shared_tool")
    if (HUB_ROOT / "tools/audit/verify_lifted_fixture.py").is_file():
        plan_copy("tools/audit/verify_lifted_fixture.py", "tools/audit/verify_lifted_fixture.py", "shared_tool")
    if (HUB_ROOT / "tools/perf/collect_perf_evidence.py").is_file():
        plan_copy("tools/perf/collect_perf_evidence.py", "tools/perf/collect_perf_evidence.py", "shared_tool")

    if args.with_pcrecomp:
        pc_root = HUB_ROOT / "tools/pcrecomp"
        for required in ("LICENSE", "NOTICE", "tools/lift/lift32.py", "tools/lift/generate.py",
                         "runtime/recomp32/recomp_types.h", "runtime/native32/eh32.c",
                         "runtime/win32hle/win32hle.h", "runtime/win32hle/build_selftests.sh"):
            if not (pc_root / required).is_file():
                raise SystemExit(f"ERROR: incomplete --with-pcrecomp source: {required}")
        try:
            for pc_fp in source_files(pc_root):
                rel_pc = pc_fp.relative_to(HUB_ROOT).as_posix()
                plan_copy(rel_pc, rel_pc, "shared_runtime")
        except ValueError as exc:
            raise SystemExit(f"ERROR: {exc}") from exc

    # 2. Shared runtime C modules & selftests
    for fname in (
        "gp_game_config.h",
        "gp_native_overrides.h",
        "gp_native_overrides.c",
        "gp_coverage.h",
        "gp_coverage.c",
        "gp_crash_journal.h",
        "gp_crash_journal.c",
    ):
        plan_copy(f"scaffold/runtime/{fname}", f"{rt_rel}/{fname}", "shared_runtime")

    plan_copy("scaffold/runtime/eh_portable.c", f"{rt_rel}/ehrt/eh_portable.c", "shared_runtime")
    if (HUB_ROOT / "scaffold/runtime/wincompat.h").is_file():
        plan_copy("scaffold/runtime/wincompat.h", f"{rt_rel}/ehrt/wincompat.h", "shared_runtime")

    for tname in (
        "lifter_diff_selftest.c",
        "win32_parity_selftest.c",
        "eh_isolation_selftest.c",
        "eh_real_core_selftest.c",
        "mmx_oracle_selftest.c",
        "hle_path_cache_selftest.c",
        "guest_mem_budget_selftest.c",
        "hle_io_concurrency_selftest.c",
        "runtime_concurrency_and_present_selftest.c",
    ):
        if (HUB_ROOT / "scaffold/tests" / tname).is_file():
            plan_copy(f"scaffold/tests/{tname}", f"{rt_rel}/tests/{tname}", "shared_runtime")
    for fx_name in ("x86_regression_fixtures.json", "harness_selftest_fixtures.json"):
        if (HUB_ROOT / "scaffold/tests/fixtures" / fx_name).is_file():
            plan_copy(
                f"scaffold/tests/fixtures/{fx_name}",
                f"{rt_rel}/tests/fixtures/{fx_name}",
                "shared_runtime",
            )

    plan_copy("scaffold/templates/android_iconv_check.cmake", "config/android_iconv_check.cmake", "shared_runtime")
    if (HUB_ROOT / "scaffold/templates/perf_policy.template.toml").is_file():
        perf_pol_src = (HUB_ROOT / "scaffold/templates/perf_policy.template.toml").read_text(encoding="utf-8")
        perf_pol_rendered = render_tokens(
            perf_pol_src,
            {
                "__GAME_ID__": esc_toml_basic_str(args.game_id),
                "__LOGIC_WIDTH__": str(args.width),
                "__LOGIC_HEIGHT__": str(args.height),
            },
        )
        plan_text("config/perf_policy.toml", perf_pol_rendered, role="project_customizable")

    # 3. Context-safe rendered files
    c_cfg_src = (HUB_ROOT / "scaffold/runtime/gp_game_config.example.c").read_text(encoding="utf-8")
    plan_text(f"{rt_rel}/games/gp_game_config.c", render_tokens(c_cfg_src, c_mapping), role="identity_bound_customizable")

    sh_gate_src = (HUB_ROOT / "scaffold/templates/test_runtime.template.sh").read_text(encoding="utf-8")
    plan_text(
        "scripts/test_runtime.sh",
        render_tokens(sh_gate_src, shell_mapping),
        executable=True,
        role="shared_runtime",
    )

    sh_hook_src = (HUB_ROOT / "scaffold/templates/test_engine_gates.template.sh").read_text(encoding="utf-8")
    plan_text("scripts/test_engine_gates.sh", sh_hook_src, executable=True, role="project_customizable")

    raw_exe_regex = re.escape(args.exe_name) + "|" + re.escape(args.display_title)
    host_rules_obj = {
        "files": [
            f"{rt_rel}/gp_coverage.c",
            f"{rt_rel}/gp_native_overrides.c",
            f"{rt_rel}/gp_crash_journal.c",
        ],
        "forbidden_patterns": [
            {"label": "hardcoded title/exe literal", "regex": raw_exe_regex},
            {"label": "title-specific conditional macro", "regex": r"\bTARGET_FD\b|\bGAME_IS_FD\b"},
        ],
    }
    plan_text(
        "config/host_generic_rules.json",
        json.dumps(host_rules_obj, indent=2, ensure_ascii=False) + "\n",
        role="identity_descriptor",
    )

    android_pkg, android_pkg_dir, android_jni_prefix = android_package_for_game(args.game_id, args.app_id)
    apk_rules_obj = {
        "min_sdk": 28,
        "abi": "arm64-v8a",
        "allow_permissions": False,
        "require_release": True,
        "entry_lib": "libmain.so",
        "require_entry_links_all": True,
        "required_ffmpeg_decoders": [],
        "libs": [
            "libmain.so",
            "libSDL2.so",
            "libSDL2_ttf.so",
            "libavformat.so",
            "libavcodec.so",
            "libavutil.so",
            "libswscale.so",
            "libswresample.so",
            "libiconv.so",
        ],
        "flavors": {
            args.game_id: {
                "app_id": android_pkg,
                "expected_assets": [f"assets/profiles/{args.game_id}.json"],
            }
        },
    }
    plan_text(
        "config/apk_verify_rules.json",
        json.dumps(apk_rules_obj, indent=2, ensure_ascii=False) + "\n",
        role="identity_descriptor",
    )

    project_cfg_obj = {
        "schema_version": 1,
        "scaffold_version": SCAFFOLD_VERSION,
        "shared_runtime_version": SHARED_RUNTIME_VERSION,
        "project_slug": args.project_slug,
        "game_id": args.game_id,
        "app_id": android_pkg,
        "display_title": args.display_title,
        "pref_dir_name": f"{args.project_slug}_{args.game_id}",
        "save_subpath": norm_save_subpath,
        "exe_name": args.exe_name,
        "logic_width": args.width,
        "logic_height": args.height,
    }
    plan_text(
        "config/project.json",
        json.dumps(project_cfg_obj, indent=2, ensure_ascii=False) + "\n",
        role="identity_descriptor",
    )

    game_toml_text = build_game_toml(args, norm_save_subpath, android_pkg)
    plan_text("game.toml", game_toml_text, role="identity_descriptor")
    effective_toml_for_ux = game_toml_text
    existing_gt_fp = dest / "game.toml"
    if (
        existing_gt_fp.is_file()
        and not args.migrate_identity
        and not args.overwrite_modified
    ):
        ex_gt_bytes = existing_gt_fp.read_bytes()
        ex_gt_sha = sha256_bytes(ex_gt_bytes)
        if ex_gt_sha != sha256_bytes(game_toml_text.encode("utf-8")) and not is_untouched_managed_file(
            "game.toml", "identity_descriptor", ex_gt_bytes, ex_gt_sha
        ):
            # Ordinary --force will preserve customized game.toml; derive UX headers from the preserved TOML (T01.3)
            effective_toml_for_ux = ex_gt_bytes.decode("utf-8")
    ux_model = sync_mobile_config.parse_ux_model(
        tomllib.loads(effective_toml_for_ux),
        dest,
    )
    ux_model["has_mobile_launcher"] = not args.no_mobile_scaffold
    plan_text(
        "config/generated_ux_config.h",
        sync_mobile_config.render_generated_ux_header(ux_model),
        role="ux_generated",
    )

    # 4. Mobile Cute Scrapbook Launcher, Encrypted .PAK Importer, Save Backup & 9-Action Quick-Bar
    if not args.no_mobile_scaffold and (HUB_ROOT / "scaffold/mobile").is_dir():
        mob_and = HUB_ROOT / "scaffold/mobile/android"
        mob_ios = HUB_ROOT / "scaffold/mobile/ios"
        java_mapping = {
            "__ANDROID_PACKAGE__": android_pkg,
            "__ANDROID_JNI_PREFIX__": android_jni_prefix,
            "__PROJECT_SLUG__": args.project_slug,
            "__GAME_ID_RAW__": args.game_id,
        }
        xml_mapping = {
            "__XML_DISPLAY_TITLE__": esc_android_xml_string(args.display_title),
            "__XML_PROJECT_SLUG__": esc_android_xml_string(args.project_slug.upper()),
            "__XML_GAME_ID__": esc_android_xml_string(args.game_id),
            "__XML_SAVE_SUBPATH__": esc_android_xml_string(norm_save_subpath),
            "__GAME_ID_RAW__": args.game_id,
            "__IOS_BUNDLE_ID__": android_pkg.replace("_", "-"),
            "__PROJECT_SLUG__": args.project_slug,
        }
        objc_mapping = {
            "__PROJECT_SLUG__": esc_c_str_inner(args.project_slug.upper()),
            "__GAME_ID__": esc_c_str_inner(args.game_id),
            "__DISPLAY_TITLE__": esc_c_str_inner(args.display_title),
            "__EXE_NAME__": esc_c_str_inner(args.exe_name),
            "__SAVE_SUBPATH__": esc_c_str_inner(norm_save_subpath),
        }

        if (mob_and / "android_entry.c.template").is_file():
            ae_src = (mob_and / "android_entry.c.template").read_text(encoding="utf-8")
            plan_text(
                "ports/android/android_entry.c",
                render_tokens(ae_src, java_mapping),
                role="identity_bound_customizable",
            )
        for gradle_rel in (
            "settings.gradle.kts",
            "build.gradle.kts",
            "app/build.gradle.kts",
            "app/src/main/cpp/CMakeLists.txt",
        ):
            tpl_p = mob_and / f"{gradle_rel}.template"
            if tpl_p.is_file():
                plan_text(
                    f"ports/android/{gradle_rel}",
                    render_tokens(tpl_p.read_text(encoding="utf-8"), java_mapping),
                    role="identity_bound_customizable",
                )
        if (mob_and / "AndroidManifest.xml.template").is_file():
            am_src = (mob_and / "AndroidManifest.xml.template").read_text(encoding="utf-8")
            plan_text("ports/android/app/src/main/AndroidManifest.xml", am_src, role="project_customizable")
        if (mob_and / "res/values/strings.xml.template").is_file():
            st_src = (mob_and / "res/values/strings.xml.template").read_text(encoding="utf-8")
            plan_text(
                "ports/android/app/src/main/res/values/strings.xml",
                render_tokens(st_src, xml_mapping),
                role="identity_bound_customizable",
            )
        plan_text(
            "ports/android/app/src/main/res/values/gp_ux_generated.xml",
            sync_mobile_config.render_generated_android_xml(ux_model),
            role="ux_generated",
        )
        if (mob_and / "res/layout/import_progress.xml").is_file():
            plan_copy(
                "scaffold/mobile/android/res/layout/import_progress.xml",
                "ports/android/app/src/main/res/layout/import_progress.xml",
                "shared_runtime",
            )
        for j_tpl in sorted((mob_and / "java").glob("*.java.template")):
            j_name = j_tpl.name[: -len(".template")]
            j_src = j_tpl.read_text(encoding="utf-8")
            plan_text(
                f"ports/android/app/src/main/java/{android_pkg_dir}/{j_name}",
                render_tokens(j_src, java_mapping),
                role="identity_bound_customizable",
            )

        profile_skeleton = (
            json.dumps(
                {
                    "schema_version": 1,
                    "profile_id": args.game_id,
                    "title": args.display_title,
                    "entry_exe": args.exe_name,
                    "save_subpath": norm_save_subpath,
                    "save_roots": [norm_save_subpath],
                    "save_root_files": [],
                    "files": [],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
        plan_text(
            f"ports/android/app/src/main/assets/profiles/{args.game_id}.json",
            profile_skeleton,
            role="identity_bound_customizable",
        )

        for ios_hdr in ("Archive.h", "GameData.h", "gp_minizip_shim.h"):
            if (mob_ios / ios_hdr).is_file():
                plan_copy(f"scaffold/mobile/ios/{ios_hdr}", f"ports/ios/{ios_hdr}", "shared_runtime")
        for ios_tpl in ("Archive.m.template", "GameData.m.template", "Launcher.m.template"):
            if (mob_ios / ios_tpl).is_file():
                m_name = ios_tpl[: -len(".template")]
                m_src = (mob_ios / ios_tpl).read_text(encoding="utf-8")
                plan_text(
                    f"ports/ios/{m_name}",
                    render_tokens(m_src, objc_mapping),
                    role="identity_bound_customizable",
                )
        for ios_build_tpl in ("Info.plist", "CMakeLists.txt"):
            tpl_p = mob_ios / f"{ios_build_tpl}.template"
            if tpl_p.is_file():
                plan_text(
                    f"ports/ios/{ios_build_tpl}",
                    render_tokens(tpl_p.read_text(encoding="utf-8"), xml_mapping),
                    role="identity_bound_customizable",
                )
        plan_text("ports/ios/Resources/gp_profile.json", profile_skeleton, role="identity_bound_customizable")
        for icon_rel, icon_px in (
            ("ports/ios/Resources/AppIcon60x60@2x.png", 120),
            ("ports/ios/Resources/AppIcon60x60@3x.png", 180),
            ("ports/ios/Resources/AppIcon76x76@2x~ipad.png", 152),
            ("ports/ios/Resources/AppIcon83.5x83.5@2x~ipad.png", 167),
        ):
            planned[icon_rel] = (make_craft_icon_png(icon_px), False, "project_customizable")

    lock_obj = build_identity.build_toolchain_lock(HUB_ROOT, HUB_ROOT)
    plan_text(
        "config/toolchain.lock.json",
        json.dumps(lock_obj, indent=2, ensure_ascii=False) + "\n",
        role="shared_runtime",
    )

    checklist = _render_porting_checklist_template(
        display_title=args.display_title,
        game_id=args.game_id,
        project_slug=args.project_slug,
        exe_name=args.exe_name,
        width=args.width,
        height=args.height,
        hub_root_str="$GALPORT_ROOT",
        scaffold_ver=SCAFFOLD_VERSION,
        runtime_ver=SHARED_RUNTIME_VERSION,
        quick_bar_items=9,
    )
    plan_text("docs/PORTING_CHECKLIST.md", checklist, role="identity_bound_customizable")

    # Plan manifest-guided file-level stale cleanup BEFORE any disk write (T07 / R08 & v2.1.3 T01.2).
    # NEVER use shutil.rmtree on old package/runtime directories, and NEVER delete a file merely because
    # its filename resembles a scaffold class if it was not explicitly registered in prev_manifest_paths!
    planned_rels = set(planned.keys())
    if args.original_dir is not None:
        for rel in sorted(planned_rels | {manifest_rel}):
            fp = _validate_manifest_rel_within_dest(dest, rel)
            if fp.is_symlink() or (fp.is_file() and fp.stat().st_nlink > 1):
                raise SystemExit(f"ERROR: linked output in original-dir guarded mode: {rel}")
    planned_abs = {(dest / rel).resolve() for rel in planned_rels}

    candidate_stale_rels: set[str] = set()
    candidate_old_scan_dirs: set[Path] = set()
    if args.migrate_identity:
        allowed_stale_prefixes = [
            "ports/android/app/src/main/java/",
            "ports/android/app/src/main/assets/profiles/",
        ]
        if old_slug_for_cleanup:
            allowed_stale_prefixes.append(f"src/{old_slug_for_cleanup}_runtime/")

        for old_rel in sorted(prev_manifest_paths):
            old_fp = _validate_manifest_rel_within_dest(dest, old_rel)
            if old_rel in planned_rels or old_fp.resolve() in planned_abs:
                continue
            if any(old_rel.startswith(pfx) for pfx in allowed_stale_prefixes):
                candidate_stale_rels.add(old_rel)

        if old_slug_for_cleanup:
            old_rt_cand = dest / f"src/{old_slug_for_cleanup}_runtime"
            if old_rt_cand.is_dir() and not old_rt_cand.is_symlink():
                candidate_old_scan_dirs.add(old_rt_cand)

        old_gid = old_game_id_for_cleanup or args.game_id
        candidate_old_pkg_dirs: set[str] = set()
        if old_app_id_for_cleanup:
            candidate_old_pkg_dirs.add(old_app_id_for_cleanup.replace(".", "/"))
        _, bij_old_dir, _ = android_package_for_game(old_gid, None)
        candidate_old_pkg_dirs.add(bij_old_dir)
        if old_gid in _JAVA_KEYWORDS:
            candidate_old_pkg_dirs.add(f"org/galport/gp_{old_gid}")

        for cand_dir in sorted(candidate_old_pkg_dirs):
            old_jdir = dest / f"ports/android/app/src/main/java/{cand_dir}"
            if old_jdir.is_dir() and not old_jdir.is_symlink():
                candidate_old_scan_dirs.add(old_jdir)

    actions: list[tuple[str, str, bytes, bool, str]] = []
    stale_actions: list[tuple[str, str]] = []
    stale_removals: list[str] = []
    preserved_unmanaged: list[str] = []
    conflicts: list[str] = []
    final_managed_records: list[dict[str, str]] = []

    for stale_rel in sorted(candidate_stale_rels):
        if stale_rel not in prev_manifest_paths:
            continue
        stale_fp = _validate_manifest_rel_within_dest(dest, stale_rel)
        if not stale_fp.exists():
            continue
        if stale_fp.is_symlink() or not stale_fp.is_file():
            raise SystemExit(f"ERROR: refusing to remove non-regular or symlink stale path: {stale_rel!r}")
        if stale_fp.resolve() in planned_abs:
            continue
        stale_bytes = stale_fp.read_bytes()
        cur_sha = sha256_bytes(stale_bytes)
        stale_role = prev_roles.get(stale_rel, "identity_bound_customizable")
        if not is_untouched_managed_file(stale_rel, stale_role, stale_bytes, cur_sha) and not args.overwrite_modified:
            conflicts.append(stale_rel)
            stale_actions.append(("CONFLICT_STALE_MODIFIED", stale_rel))
        else:
            stale_removals.append(stale_rel)
            stale_actions.append(("REMOVE_STALE_MANAGED", stale_rel))
        if args.diff:
            old_lines = stale_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
            diff_txt = "".join(
                difflib.unified_diff(old_lines, [], fromfile=f"a/{stale_rel}", tofile="/dev/null")
            )
            if diff_txt:
                sys.stdout.write(diff_txt)

    stale_removal_abs = {(dest / r).resolve() for r in stale_removals}
    conflict_abs = {(dest / r).resolve() for r in conflicts}
    for scan_dir in sorted(candidate_old_scan_dirs):
        for entry in sorted(scan_dir.iterdir()):
            if not entry.is_file() and not entry.is_symlink():
                continue
            eres = entry.resolve()
            if eres in planned_abs or eres in stale_removal_abs or eres in conflict_abs:
                continue
            preserved_unmanaged.append(entry.relative_to(dest).as_posix())

    for rel in sorted(planned):
        new_bytes, is_exec, role = planned[rel]
        new_sha = sha256_bytes(new_bytes)
        dst_file = _validate_manifest_rel_within_dest(dest, rel) if dest.exists() else (dest / rel)

        if not dst_file.exists():
            action = "CREATE"
            effective_sha = new_sha
        else:
            if dst_file.is_symlink() or not dst_file.is_file():
                raise SystemExit(f"ERROR: refusing to overwrite symlink or non-regular file: {dst_file}")
            old_bytes = dst_file.read_bytes()
            old_sha = sha256_bytes(old_bytes)
            untouched_tpl = is_untouched_managed_file(rel, role, old_bytes, old_sha)
            if old_sha == new_sha:
                action = "UNCHANGED"
                effective_sha = old_sha
            elif role == "ux_generated":
                # Auto-generated from effective game.toml; always keep synchronized with game.toml
                action = "MIGRATE_IDENTITY" if args.migrate_identity else "UPGRADE"
                effective_sha = new_sha
            elif args.migrate_identity and role in ("identity_descriptor", "identity_bound_customizable", "project_customizable"):
                if not untouched_tpl and not args.overwrite_modified:
                    if role == "project_customizable":
                        action = "PRESERVE_USER_FILE"
                        effective_sha = old_sha
                    else:
                        action = "CONFLICT"
                        effective_sha = old_sha
                        conflicts.append(rel)
                else:
                    action = "MIGRATE_IDENTITY"
                    effective_sha = new_sha
            elif role in ("project_customizable", "identity_descriptor", "identity_bound_customizable") and not args.overwrite_modified:
                if untouched_tpl:
                    action = "UPGRADE"
                    effective_sha = new_sha
                else:
                    action = "PRESERVE_USER_FILE"
                    effective_sha = old_sha
            elif untouched_tpl:
                action = "UPGRADE"
                effective_sha = new_sha
            elif args.overwrite_modified:
                action = "OVERWRITE_MODIFIED"
                effective_sha = new_sha
            else:
                action = "CONFLICT"
                effective_sha = old_sha
                conflicts.append(rel)

            if args.diff and action in ("UPGRADE", "MIGRATE_IDENTITY", "OVERWRITE_MODIFIED", "CONFLICT"):
                old_lines = old_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
                new_lines = new_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
                diff_txt = "".join(
                    difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{rel}", tofile=f"b/{rel}")
                )
                if diff_txt:
                    sys.stdout.write(diff_txt)

        actions.append((action, rel, new_bytes, is_exec, role))
        final_managed_records.append({
            "path": rel,
            "role": role,
            "sha256": effective_sha,
            "template_sha256": new_sha,
        })

    if args.dry_run:
        for action, rel, _, _, role in actions:
            print(f"dry-run  {action:<24} {rel} ({role})")
        for s_act, s_rel in stale_actions:
            print(f"dry-run  {s_act:<24} {s_rel} (stale_managed)")
        for u_rel in preserved_unmanaged:
            print(f"dry-run  {'PRESERVE_UNMANAGED':<24} {u_rel} (unmanaged_user_file)")
        if conflicts:
            print(
                f"ERROR: {len(conflicts)} locally modified managed file(s) would conflict: {conflicts} "
                f"(pass --overwrite-modified to replace)",
                file=sys.stderr,
            )
            return 1
        return 0

    if conflicts:
        for rel in conflicts:
            print(f"CONFLICT: locally modified managed file: {dest / rel}", file=sys.stderr)
        raise SystemExit(
            f"ERROR: refusing to clobber {len(conflicts)} locally modified managed file(s) "
            f"(re-run with --diff to inspect or --overwrite-modified to replace)"
        )

    rt_dir = dest / rt_rel
    for sub in (
        rt_dir / "games",
        rt_dir / "ehrt",
        rt_dir / "tests" / "fixtures",
        dest / "tools" / "audit",
        dest / "tools" / "distribution",
        dest / "tools" / "mobile",
        dest / "tools" / "perf",
        dest / "config",
        dest / "scripts",
        dest / "docs",
        dest / "re_out" / args.game_id,
        dest / "output",
    ):
        sub.mkdir(parents=True, exist_ok=True)

    for action, rel, new_bytes, is_exec, _ in actions:
        if action in ("CREATE", "UPGRADE", "MIGRATE_IDENTITY", "OVERWRITE_MODIFIED"):
            dst_file = dest / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            dst_file.write_bytes(new_bytes)
            if is_exec:
                dst_file.chmod(dst_file.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    # Remove ONLY verified stale scaffold-managed files (never planned outputs or unmanaged user files),
    # then prune empty directories bottom-up via atomic os.rmdir().
    prune_stop_roots = {
        dest.resolve(),
        (dest / "src").resolve(),
        (dest / "ports").resolve(),
        (dest / "ports/android").resolve(),
        (dest / "ports/android/app").resolve(),
        (dest / "ports/android/app/src").resolve(),
        (dest / "ports/android/app/src/main").resolve(),
        (dest / "ports/android/app/src/main/java").resolve(),
        (dest / "ports/android/app/src/main/assets").resolve(),
        (dest / "ports/android/app/src/main/assets/profiles").resolve(),
    }
    planned_ancestor_dirs: set[Path] = set()
    for p_abs in planned_abs:
        cur_p = p_abs.parent
        while cur_p != cur_p.parent:
            planned_ancestor_dirs.add(cur_p)
            if cur_p == dest.resolve():
                break
            cur_p = cur_p.parent

    candidate_prune_dirs: set[Path] = set()
    for stale_rel in stale_removals:
        stale_fp = dest / stale_rel
        stale_res = stale_fp.resolve()
        if stale_res in planned_abs:
            raise AssertionError(f"internal invariant violation: planned file {stale_rel} reached stale removal")
        if stale_fp.is_file() and not stale_fp.is_symlink():
            stale_fp.unlink()
            cur_d = stale_res.parent
            while cur_d not in prune_stop_roots and dest.resolve() in cur_d.parents:
                candidate_prune_dirs.add(cur_d)
                cur_d = cur_d.parent

    for empty_cand in sorted(candidate_prune_dirs, key=lambda p: len(p.parts), reverse=True):
        if empty_cand in planned_ancestor_dirs or empty_cand in prune_stop_roots:
            continue
        if empty_cand.is_dir() and not empty_cand.is_symlink():
            try:
                if not any(empty_cand.iterdir()):
                    os.rmdir(empty_cand)
            except OSError:
                pass

    if old_game_id_for_cleanup and old_game_id_for_cleanup != args.game_id:
        old_re_out = dest / "re_out" / old_game_id_for_cleanup
        if old_re_out.is_dir() and not old_re_out.is_symlink():
            try:
                if not any(old_re_out.iterdir()):
                    os.rmdir(old_re_out)
            except OSError:
                pass

    # Run UX config sync + --verify against the actual on-disk game.toml (even when customized & preserved, T01.3)
    if (dest / "game.toml").is_file():
        ok_sync, sync_errs = sync_mobile_config.sync_project(dest, verify_only=False)
        if not ok_sync:
            raise SystemExit(f"ERROR: sync_mobile_config failed after scaffold write: {sync_errs}")
        ok_ver, ver_errs = sync_mobile_config.sync_project(dest, verify_only=True)
        if not ok_ver:
            raise SystemExit(f"ERROR: sync_mobile_config --verify failed after scaffold write: {ver_errs}")
        for rec in final_managed_records:
            fp_rec = dest / rec["path"]
            if fp_rec.is_file():
                rec["sha256"] = sha256_bytes(fp_rec.read_bytes())

    for u_rel in preserved_unmanaged:
        print(f"note  preserved unmanaged file during identity migration: {u_rel}")

    manifest_obj = {
        "schema_version": 2,
        "digest_semantics": "rendered-and-effective-v1",
        "scaffold_version": SCAFFOLD_VERSION,
        "shared_runtime_version": SHARED_RUNTIME_VERSION,
        "project_slug": args.project_slug,
        "game_id": args.game_id,
        "app_id": android_pkg,
        "exe_name": args.exe_name,
        "managed_files": final_managed_records,
    }
    (dest / manifest_rel).write_text(
        json.dumps(manifest_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    print(f"ok    initialized Galgame port scaffold (v{SCAFFOLD_VERSION}) at {dest}")
    print(f"      runtime dir : {rt_dir}")
    print(
        f"      next step   : python3 {shlex.quote(str(dest / 'tools/distribution/baseline_guard.py'))} "
        f"create <GAME_DIR> --out {shlex.quote(str(dest / 're_out' / args.game_id / 'baseline_manifest.json'))}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
