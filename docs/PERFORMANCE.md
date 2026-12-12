# Performance pass / 老机型专项

Reaching the title screen is not the end of a port. Establish a correct
baseline first. Measure a production build and keep verification overhead out
of the timings.

| Window | What to capture |
| --- | --- |
| `dialogue_steady` | Text advance, voice clips, blinking sprites, animated layers, idle behavior |
| `fast_forward_transitions` | Sustained skip across multiple changes, wipes, masks, resource reads, blending and decode |

1. On a lower-end Android device and an older iPhone, compare before and
   after on **the same device** with identical input, resolution, renderer,
   frame cap, warm-up and thermal conditions. Report missing devices.
2. Record P50/P95/P99, longest dynamic gap, frame count, lock and I/O waits,
   memory peak, audio discontinuities, heat and power if measurable. Separate
   work from waiting. Do not trim a real long frame as an idle interval.
3. Profile first. Check redundant uploads, file probes, repeated resampling,
   busy waits and cache growth. Keep a reference kernel for C/NEON or GPU
   replacements. For each acceleration record the verification coverage,
   inputs and mismatches in a separate run. Zero calls are not a pass.
4. Use the project's `config/perf_policy.toml` and `tools/perf/collect_perf_evidence.py`.
   Run `python3 -B tools/audit/check_perf_baseline.py --verify-dual-profile "$PROFILE" --project-root . --policy-toml config/perf_policy.toml`
   on the resulting dual profile. Verify the final build separately.

Keep both raw windows locally. Report regressions as well as improvements.
Do not change animation speed, drop necessary features or widen thresholds
to obtain a pass. See the [transition example](../cases/003-frame-time.md).
