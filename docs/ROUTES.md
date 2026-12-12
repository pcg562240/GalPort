# Choose a route / 选择路线

| Observation | Next step |
| --- | --- |
| A maintained native engine accepts this edition | Verify a small path including media and a cold load. Use the native route only when behavior matches. |
| An ordinary x86 PE32 executable is supported, but no equivalent engine is available | Use the [static route](PLAYBOOK.md) with the matching Win32 layer and project-specific adapters. |
| Inputs are inaccessible or unsupported | Identify the missing authorized input, SDK or compatibility work; do not claim success. |
| Upgrading an existing project | [Preview the upgrade](PCRECOMP_PATCH_GUIDE.md) before changing files. |

## Independent examples

- [001 · A portable bootstrap](../cases/001-bootstrap.md)
- [002 · A failed save import](../cases/002-saves.md)
- [003 · A slow transition](../cases/003-frame-time.md)

These are synthetic exercises, not claims of support for commercial titles.
Also see [diagnostic checks](PITFALLS_KB.md) and [the matrix](ENGINE_AND_TOOLS_CATALOG.md).
