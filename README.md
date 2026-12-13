# GalPort

**AI-Assisted Native GALGAME Porting Toolkit** · [简体中文](README.zh-CN.md)

GalPort helps you port a Windows visual novel you are authorized to work on.
Start with a compatible native engine, or evaluate static translation of
supported x86 PE32 code to C with a Win32 compatibility layer. The target
is a native application for **macOS arm64, Android arm64-v8a or iOS arm64**.
An AI coding assistant is optional.

| In the box | You supply |
| --- | --- |
| Project generator, runtime sources, mobile shells and test harnesses | Your own permitted inputs, engine bindings, build configuration, fixtures and device access |
| Import, save recovery, touch and performance contracts | A working game integration, measurements and release approval |

**[v0.2.0](https://github.com/pcg562240/GalPort/releases/tag/v0.2.0)** ·
[MIT](LICENSE.md) for original GalPort code, templates and documentation
(© 2026 pcg). Keep the notices when copying code into generated projects.
[Third-party components](THIRD_PARTY_NOTICES.md) retain their own licenses.

This is a toolkit, not a playable game or a one-click converter. It contains
no game files, player data or SDKs. Its mobile templates include an optional
Japanese-original launch entry alongside the default entry from a single
import, and a quick bar that can disappear after five seconds of inactivity.
See [mobile setup](docs/PLAYBOOK.md) for compatibility and save checks.

## Try it without a game

With Git and Python 3.11 or later:

```bash
git clone --depth 1 --branch v0.2.0 https://github.com/pcg562240/GalPort.git
cd GalPort
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -B scripts/doctor.py
python -B scripts/verify_public.py
python -B examples/smoke.py
```

The demo creates a disposable port from a marker file, checks the generated
project and verifies that its input was unchanged. It does not run a Windows
program. For the native host checks see [Setup](docs/SETUP.md).

## Read-only queries

Try the [four CLI and optional MCP queries](docs/QUERY.md) against synthetic reports.
Look up a symptom, read the source paragraph or page through failing checks.
Query tools 2.2.0 run separately from the 2.1.7 runtime and scaffold.

## Start a port

1. Pick an [engine route](docs/ROUTES.md). Keep the original and all real
   saves outside this checkout and outside the generated project.
2. Follow the [porting guide](docs/PLAYBOOK.md) or give your assistant
   [the project brief](docs/AI_AGENT_BOOTSTRAP.md).
3. Verify on each target; a successful bootstrap does **not** qualify a build
   for release. Read the [host evidence](docs/evidence/public_host.json) and
   [compatibility matrix](docs/ENGINE_AND_TOOLS_CATALOG.md) before making claims.

## Reference

[Performance](docs/PERFORMANCE.md) · [Troubleshooting](docs/PITFALLS_KB.md) ·
[Runtime changes](docs/PCRECOMP_PATCH_GUIDE.md) · [Changelog](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md)

For local, authorized inputs only. Use a standard, accessible executable or an
authorized engine/data interface. Do not include commercial resources in
issues, builds or example projects.

## Friendly Links

[LINUX DO](https://linux.do/)
