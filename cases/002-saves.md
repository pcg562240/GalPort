# 002 · A failed save import

Synthetic test design, not a device result. In an isolated profile, let A
contain slots 1 and 2, and B contain slots 2 and 3. Record small distinct
markers for every slot. Export B; merge into A. Slot 2 must remain A's while
slot 3 appears. Load the merged slots after a cold restart.

Repeat from a fresh copy with a deliberately incomplete backup. Check that
all original markers remain loadable, including global progress. Test explicit
replacement separately; do not infer it from a successful merge. See
[the persistence checklist](../docs/PLAYBOOK.md).
