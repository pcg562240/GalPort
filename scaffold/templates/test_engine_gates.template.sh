#!/usr/bin/env bash
# Project-specific engine runtime gate hook (L0.2-L0.4, L1-L5, and L7 persistence).
#
# Invoked by scripts/test_runtime.sh as:
#   bash scripts/test_engine_gates.sh <EVIDENCE_DIR> <GAME_DIR> <BUILD_ID> <RUN_ID> <RUN_NONCE>
#
# FAIL-CLOSED CONTRACT (v2.0.1):
#   1. Do NOT replace this script with an empty `exit 0` or log-only stub.
#   2. Execute real project tests against the built artifact binary:
#      - L0.2_storage       : mandatory PASS — read-only R:\ isolation, overlay/, Save/ non-clobber & single-instance lock
#      - L0.3_media         : PASS (or NOT_APPLICABLE only when game.toml [capabilities].has_audio_video = false
#                             with matching capability_manifest_sha256)
#      - L0.4_resources     : mandatory PASS — archive magic, localization assets & required codec verification
#      - L1_L5_e2e_saveload : mandatory PASS — cold boot -> new game -> save -> cold restart load -> clean exit
#      - L7_sigkill_persist : (recommended) SIGKILL after global progress commit -> verify zero data/temp corruption
#   3. Write fresh `$EVIDENCE_DIR/coverage.json` (with `GP_BUILD_ID=$BUILD_ID`, `GP_RUN_ID=$RUN_ID`,
#      `GP_RUN_NONCE=$RUN_NONCE`) and emit fresh `$EVIDENCE_DIR/engine_gates_result.json` carrying
#      matching `build_id`, `run_id`, `run_nonce`, `platform`, and real 64-hex `artifact_sha256`
#      (plus `artifact_path`).
set -euo pipefail

EVIDENCE_DIR="${1:?usage: test_engine_gates.sh <EVIDENCE_DIR> <GAME_DIR> <BUILD_ID> <RUN_ID> [RUN_NONCE]}"
GAME_DIR="${2:?missing GAME_DIR}"
BUILD_ID="${3:-${GP_BUILD_ID:-}}"
RUN_ID="${4:-${GP_RUN_ID:-}}"
RUN_NONCE="${5:-${GP_RUN_NONCE:-}}"

cat >&2 <<EOF
NOT_RUN: Project-specific engine gates have not been implemented yet in:
  $0

To pass strict verification, implement mandatory gates L0.2_storage, L0.4_resources,
and L1_L5_e2e_saveload (plus L0.3_media) against '$GAME_DIR', write fresh
'$EVIDENCE_DIR/coverage.json' (bound to build_id='$BUILD_ID', run_id='$RUN_ID',
run_nonce='$RUN_NONCE'), and emit '$EVIDENCE_DIR/engine_gates_result.json' with
the built binary's 64-hex 'artifact_sha256'.
For initial scaffold structure checks only, run:
  bash scripts/test_runtime.sh --bootstrap
EOF
exit 2
