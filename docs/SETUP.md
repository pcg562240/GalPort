# Host setup / 环境说明

The reference host is Apple Silicon macOS. Use a path outside your game and
a Python 3.11+ virtual environment. From the checkout root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -B scripts/doctor.py --strict
```

For full host tests install a C11 compiler and command-line build tools,
Bash, pkg-config, SDL2, SDL2_ttf and a JDK with both `java` and `javac`.
For example, on macOS with Homebrew, `brew install pkgconf sdl2 sdl2_ttf`
covers the SDL prerequisites. Use a configured JDK 17+ and the platform
compiler. Doctor checks visibility, not SDK compatibility. Unicorn and LIEF
are optional independent checks. Omitted checks are not passes.

```bash
python3 -B scripts/verify_public.py
python3 -B tools/retro.py check
python3 -B tools/audit/check_backflow_status.py
python3 -B examples/smoke.py --bootstrap
bash tools/self_check.sh
```

The smoke harness treats the inner bootstrap exit **3** as expected and
returns 0 only when the evidence states `release_ready=false`. The full suite
compiles native tests. Run in a clean checkout; avoid using game data.
Generated build files and virtual environments are not part of the snapshot.

Android needs the SDK/NDK, Gradle toolchain and the engine's target libraries.
iOS needs Xcode and a device SDK. Both require a working adapter, target
linking and real hardware for final acceptance. A macOS host result does not
verify Linux, Windows or any target device. The optional CI workflow is a
configuration, not a record of a cloud run.

中文：最短体验只需 Python 环境和列出的依赖；完整宿主回归另需 C 编译器、JDK、Bash、pkg-config、SDL2 和 SDL2_ttf。手机端需要各自 SDK、链接依赖、适配代码与设备。缺项单独记录，不改测试结果。
