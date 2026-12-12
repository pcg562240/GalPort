# Troubleshooting / 问题索引

Synthetic, reusable checks. Numbers below are scoped to this edition.

| ID | Symptom |
| --- | --- |
| [PIT-001](#pit-001) | Title works, a later route fails |
| [PIT-002](#pit-002) | A plug-in works only on one thread |
| [PIT-003](#pit-003) | A handle changes meaning |
| [PIT-004](#pit-004) | Fast-forward stays on |
| [PIT-005](#pit-005) | The quick menu moves after rotation |
| [PIT-006](#pit-006) | The text control moves only menus |
| [PIT-007](#pit-007) | A translucent edge turns dark |
| [PIT-008](#pit-008) | A transition stutters |
| [PIT-009](#pit-009) | Headless results regress |
| [PIT-010](#pit-010) | Short voices crackle |
| [PIT-011](#pit-011) | Global progress disappears |
| [PIT-012](#pit-012) | A merge overwrites existing data |
| [PIT-013](#pit-013) | Import failed halfway |
| [PIT-014](#pit-014) | A package works only on its build host |
| [PIT-015](#pit-015) | A mobile shell compiles but cannot run |
| [PIT-016](#pit-016) | A faster build changes behavior |

### <a id="pit-001"></a>PIT-001：Title works, a later route fails

Function entry is not full coverage. Record the earliest missing path and check calls, branches and input state independently.

### <a id="pit-002"></a>PIT-002：A plug-in works only on one thread

Check initialization and cleanup on each worker as well as the main thread. Reopen the same scene after a shutdown.

### <a id="pit-003"></a>PIT-003：A handle changes meaning

Test live and saved drawing contexts after deleting and reusing an object slot. Confirm unrelated contexts are unchanged.

### <a id="pit-004"></a>PIT-004：Fast-forward stays on

Check both key-down and release. Background, hide and cancel while skipping; verify the next session starts in normal mode.

### <a id="pit-005"></a>PIT-005：The quick menu moves after rotation

Match layout parameters to the actual parent. Repeat safe-area callbacks and compare final margins with a single callback.

### <a id="pit-006"></a>PIT-006：The text control moves only menus

Establish whether dialogue uses fonts, sprites or cached textures. Switch language and font, then invalidate the correct cache.

### <a id="pit-007"></a>PIT-007：A translucent edge turns dark

Establish straight versus premultiplied alpha at each boundary. Compare transparent, opaque and intermediate pixels to software output.

### <a id="pit-008"></a>PIT-008：A transition stutters

Keep the full dynamic frame window. Separate decoder cost, upload time and lock wait before changing the rendering path.

### <a id="pit-009"></a>PIT-009：Headless results regress

Record actual window and framebuffer sizes. A headless host can add scaling; compare identical dimensions before blaming the GPU.

### <a id="pit-010"></a>PIT-010：Short voices crackle

Trace queue underruns, sample conversion and shutdown ordering using short consecutive clips, not only long music tracks.

### <a id="pit-011"></a>PIT-011：Global progress disappears

Save a setting, background and end a disposable session. Inspect the next cold start, not just the in-memory value.

### <a id="pit-012"></a>PIT-012：A merge overwrites existing data

Distinguish unused slots from empty files. Test conflicting slot names and global state with copies before accepting a restore.

### <a id="pit-013"></a>PIT-013：Import failed halfway

Keep incoming, staged and active data separate. Test interrupted writes, full storage and recovery without deleting the last good snapshot.

### <a id="pit-014"></a>PIT-014：A package works only on its build host

Check runtime-loaded and transitive dependencies. Launch on a separate host without the developer package manager.

### <a id="pit-015"></a>PIT-015：A mobile shell compiles but cannot run

Record resource checks, object compilation, actual target linking and installation as separate evidence. A stub is not a shipped dependency.

### <a id="pit-016"></a>PIT-016：A faster build changes behavior

Compare a fixed scene, independent reference and hit counts before accepting a native replacement. Keep the previous path available for rollback.
