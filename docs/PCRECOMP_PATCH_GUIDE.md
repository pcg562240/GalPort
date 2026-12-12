# Runtime and upgrade guide / 底座升级

Use the code and scaffold from the **same** GalPort snapshot. This edition
was assembled from core 2.1.7. Its selected [pcrecomp sources](../tools/pcrecomp/README.md)
differ from upstream. Do not reapply an old patch just because a symptom
sounds similar.

## New integration

1. Record module identity and supported features before substituting behavior.
   Enable `Lifter(trap_unimpl=True)` explicitly in the project integration.
2. Compare instruction results, flags, memory writes, calling conventions,
   exception handling and termination behavior to an independent reference.
   Function-entry coverage is not branch or instruction coverage.
3. Test the software implementation against native acceleration before
   enabling it. Keep a fallback and retest an unaccelerated run after changes.
4. Run the supplied host checks and application tests. Host regressions include
   stale GDI selections, Android quick-bar parent layout, dual-entry file
   checks, persisted visibility preferences and idle timers. They do not prove
   a particular game's screen or input path.

## Existing port

Back up the project and saves separately. Rerun the original initializer
arguments with `--force --dry-run --diff` first. Check identity, edited UI and
engine hooks, generated metadata, new and obsolete files. Merge only reviewed
changes. A customized activity may not receive a new default. Do not replace
player data or use a blanket overwrite.

The generated checklist uses `$GALPORT_ROOT` as a portable reference to the
toolkit root. Never store a workstation path as a project dependency.
Recheck portable paths, clean builds, saves and [target evidence](PLAYBOOK.md).
