# Third-party components

## Distributed source

The `tools/pcrecomp/` tree is a **modified subset** of
[sp00nznet/pcrecomp](https://github.com/sp00nznet/pcrecomp).
Copyright (c) 2026 sp00nz. Its MIT license, NOTICE, LICENSES and CONTRIBUTORS.md
are included verbatim. Keep them with copies, including generated projects.
Those four notice files match the
[upstream reference revision](https://github.com/sp00nznet/pcrecomp/tree/91998d6d1be9482946a23b7f441062e27d88a152)
byte for byte. This comparison identifies the notices, not the exact base
of the imported working copy. Use the per-file hashes in the GalPort
release manifest to identify this modified subset. The PE debug-symbol
helper also credits [xboxrecomp](https://github.com/sp00nznet/xboxrecomp)
by the same copyright holder under MIT.

The integrated tree contains changes to runtime compatibility, portable
execution, media, timing, drawing, resource handling and diagnostics. It is
not an upstream release. The GalPort edition selects the core tools, drops
optional symbol-reference and protection-specific helpers, and uses standard
PE32 mapping. The upstream NOTICE refers to a blast/zlib-based asset tool
that is not in this subset. Its historical notice and license text remain in
place for traceability; their inclusion does not indicate the tool is shipped.

## Dependencies provided separately

| Use | Examples | Distribution boundary |
| --- | --- | --- |
| Host translation and checks | Python, Capstone, JDK, C compiler, pkg-config, SDL2, SDL2_ttf | Installed by the developer. No binary SDK or wheels bundled. |
| Optional local queries | Python MCP SDK and its dependencies, Codex CLI, DeepSeek Harness | Install separately under their own terms. No clients, SDKs or wheels are bundled. |
| Optional checks | Unicorn, LIEF, pefile | Some tools or checks use these; record skipped checks. |
| Target integration | Android SDK/NDK, Xcode, SDL2, SDL2_ttf, iconv, minizip, codecs | Supplied and configured by each port. Check exact versions, build options, notices and distribution terms before shipping. |

A game, third-party engine, font or decoder is not licensed by GalPort. Audit
the contents of each final application independently of this source inventory.
