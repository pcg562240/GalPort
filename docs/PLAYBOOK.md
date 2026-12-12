# A port from start to evidence / 移植执行手册

## 0 · Decide whether the input fits

Identify the exact edition, executable architecture, engine, language patch,
fonts, codecs, plug-ins, timing and save location. Prefer a native engine
proven against **this edition**. Prove a small path before committing to it.
If the supported x86 PE32 route fits, use the matching bundled core. Otherwise
record the missing authorized input or engine support. Do not treat every PE,
a demo build, or a title screen as evidence of compatibility.

## 1 · Create a separate project

Run this in the GalPort checkout. Set the two paths to separate, non-nested
directories; use a **new** destination. Substitute your own identifiers,
dimensions and executable name. Do not commit originals or real saves.

```bash
(
  set -eu
  export GALPORT_ROOT="$PWD"
  GAME="/path/to/read-only-input"
  PORT="/path/to/new-project"
  python3 -B tools/init_port_project.py --original-dir "$GAME" --dest "$PORT" \
    --project-slug demo_engine --game-id demo_vn --display-title "My project" \
    --exe-name Game.exe --width 1280 --height 720 --with-pcrecomp
  cd "$PORT"
  BASE="$PORT/re_out/demo_vn/baseline_manifest.json"
  python3 -B tools/distribution/baseline_guard.py create "$GAME" --out "$BASE"
  python3 -B tools/distribution/baseline_guard.py verify "$GAME" --baseline "$BASE" --strict-release
  rc=0
  bash scripts/test_runtime.sh --bootstrap "$GAME" "$BASE" || rc=$?
  test "$rc" -eq 3 || { echo "Unexpected bootstrap result: $rc"; exit 1; }
)
```

The baseline detects change; it is not a write blocker. Redirect all runtime
writes to isolated project data. Never renew the baseline to mask change.
Use copies for save tests. Set GALPORT_ROOT, GAME, PORT and BASE in each
new shell; the above subshell does not export them to its caller.

## 2 · Bring up one real path

- Native route: declare `engine_native` and its capability manifest. Explain
  each genuinely inapplicable check. Never invent translated code or coverage.
- Static route: enable unimplemented-instruction traps explicitly. Check
  x86/x87/MMX/SSE semantics and Win32 behavior, module identity, exception
  handling, thread-local state, graphics, fonts, storage, input and media.
  Use [the runtime guide](PCRECOMP_PATCH_GUIDE.md). Keep per-title behavior
  in the project's adapter or configuration.
- Implement the project's `scripts/test_engine_gates.sh`. Exercise cold boot,
  a new session, dialogue, choice, video, save, close, relaunch and load;
  repeat with a failed import and interrupted write. Capture failures, actual
  coverage and untested branches. A zero-exit stub does not count.

## 3 · Mobile controls and persistence

Use `game.toml` as configuration source. From the generated project, run
`python3 -B tools/mobile/sync_mobile_config.py --project-root .` after changes.
Test folder and offline import, save export, empty-slot merge, confirmed
replacement, interrupted recovery and a cold read on the receiving device.
Use default artwork unless you have distribution rights. Verify 30/60 FPS,
text scaling, phone/tablet layouts, rotation and memory pressure. Disable
unsupported controls honestly.

**One import, two entry points.** Keep `[entry].exe_name` as the default.
If the folder also contains the original Japanese executable, confirm which
file actually launches each language. Validate the native adapter for both:
the selected EXE is passed as an argument, not executed by Windows. Different
binaries may require separate translated code. Check that the original does
not apply the translation patch. The save root is shared; test with copies,
and isolate incompatible saves in the project before enabling this feature.

Pin both names, byte counts and SHA-256 digests in the `files` list of both
`ports/android/app/src/main/assets/profiles/<game_id>.json` and
`ports/ios/Resources/gp_profile.json`. Keep the default required and mark
the Japanese entry `"required": false` if it may be absent. Set
`original_ja_exe = "GameJP.exe"` in the existing `[launcher]` table (use
the actual root filename). Sync and run the same command with `--verify`.
Leave it empty for an unsupported game. Reimport the complete directory or
pack once if the old import omitted this file. Test missing, changed and
same-size wrong files: no silent fallback. Verify both languages in dialogue
and test cold save/load on each device.

The top-right menu has three persistent modes: always shown, hide on idle,
or gestures only. In idle mode five seconds without **menu** activity hides
both the grid and button. The first tap at the top right should only reveal
the button; the next opens the grid. Check touch-through, rotation, long
presses, skip status, background/resume and preserved settings on upgrade.
Gestures-only mode does not reserve a wake target.

| Auto | Fast-forward | Confirm |
| --- | --- | --- |
| Context menu | Save | Load |
| Settings | Return to title | Quit |

Test touch equivalents, release fast-forward on background or hide, confirm
destructive actions, and make sure saves finish before shutdown.

## 4 · Measure, build, then qualify each target

A functional check is for internal builds. Run the [performance pass](PERFORMANCE.md)
before release qualification. After implementing the project gates, run in
the project with the same external input and baseline:

```bash
bash scripts/test_runtime.sh --functional "$GAME" "$BASE"
# Set PLATFORM to the exact platform identifier of the selected build.
bash scripts/test_runtime.sh --release --platform "$PLATFORM" "$GAME" "$BASE"
```

Check `re_out/<game_id>/evidence/<run_id>/result.json`, build identity,
artifact checksum and run identity. Verify the macOS app on a separate machine;
test Android native dependencies, page alignment and signed installation;
distinguish a simulator, device build and unsigned candidate on iOS. For mobile
use the final artifact's actual installation, runtime and lifecycle evidence
and verify `release_approved` separately. Never publish automatically.

Report host tests, target compile/link, internal package, device functionality,
device performance and formal approval separately. Use PASS / FAIL / NOT_RUN /
NOT_APPLICABLE with scope and reasons. BLOCKED describes a task, not a test.
Record versions, scripts, observed limitations, rollback, remaining actions
and [a minimal reproducible report](RETRO_GROWTH_PROTOCOL.md).

中文速查：先选路、独立建工程和只读基线，接通冷启到冷重启读档，再验移动交互与存档事务。
最后按设备复测性能、打包并核对同一构建的证据。初始化返回 3 表示尚未运行游戏，不是正式验收。
