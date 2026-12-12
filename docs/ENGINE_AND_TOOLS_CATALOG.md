# Compatibility matrix / 能力矩阵

The table describes available mechanisms, not a list of verified games.

| Layer | Supplied | Port-specific work | First check |
| --- | --- | --- | --- |
| Native engine | Route and capability checks | Provide and configure the native engine | compare dialogue, timing, media and cold saves |
| Static x86 PE32 | Selected pcrecomp sources and Win32 HLE | Supply legal, accessible input and complete the adapters | static diagnostics and translation fixtures |
| macOS arm64 | Host tools and runtime sources | Build the application, resolve all libraries and verify signing | separate-machine cold launch |
| Android arm64-v8a | Gradle/CMake shell, Java UI and JNI integration points | Native libraries, engine adapter, device and signing | install, input, import and resume |
| iOS arm64 | CMake/Objective-C shell, import and save support | Apple SDK, engine adapter, device and signing | distinguish simulator, device and install |
| Cross-device UX | Touch, backup and quick-action contracts | Bind real actions and compare actual saved data | relaunch on a second target |

Graphics-heavy engines need pixel and readback comparisons. Script plug-in
engines need per-thread initialization tests. Engines rendering text as
sprites may need a separate text-size adapter. Check details in
[the issue index](PITFALLS_KB.md). The [local evidence](evidence/public_host.json)
describes only a host run. No title compatibility or device pass is implied.
