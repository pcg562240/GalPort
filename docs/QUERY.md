# Read-only queries · 2.2.0

[简体中文](QUERY.zh-CN.md) · [Public issue index](PITFALLS_KB.md)

The **GalPort 0.2.0** source distribution pairs query tools **2.2.0** with
runtime and scaffold **2.1.7**. The CLI works without an AI client or SDK.
Neither interface can start a build, run a game, install anything or approve a release.

## Four calls with synthetic data

From the checkout root on a POSIX host with Python 3.11+ (tested on macOS arm64).
Use real absolute directories, not symbolic links. Preparation writes a new
folder outside the repository; the four calls only read existing inputs.

```bash
ROOT=$(pwd -P)
OUT=$(mktemp -d)
OUT=$(cd "$OUT" && pwd -P)
P="$OUT/demo"
python3 -B -m query.tests.prepare_sample "$P"
python3 -B -m query.cli "$P" project_get >"$OUT/index.json"
cat "$OUT/index.json"
SNAP=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["scope"]["snapshot"])' "$OUT/index.json")
RID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["reports"][0]["object_id"])' "$OUT/index.json")
python3 -B -m query.cli "$P" evidence_get "{\"object_id\":\"$RID\",\"limit\":2}" --snapshot "$SNAP"
python3 -B -m query.cli "$P" kb_search '{"query":"transition","limit":3}' --snapshot "$SNAP" >"$OUT/hits.json"
cat "$OUT/hits.json"
KID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["page"]["items"][0]["object_id"])' "$OUT/hits.json")
python3 -B -m query.cli "$P" kb_get "{\"object_id\":\"$KID\"}" --snapshot "$SNAP"
```

The first synthetic report deliberately includes **two failures and three unrun
checks**. Reading it successfully is not a pass. Summary lists items needing
attention; `"view":"fold"` lists all rows and `"view":"full"` includes all
permitted fields. Full does not expose arbitrary logs, commands or report paths.
Pass `page.next_cursor` as `cursor` with the same query, object and view; the
page size is 1–24. Omitted ranges are zero-based, end-exclusive.

## Register existing reports

Copy only reviewed data to a dedicated directory outside the checkout.
Use the example `manifest.json` as a template: `schema_version: 1`,
`edition: "public"`, `project_id`, `engine`, `baseline_sha256` and `reports`.
Replace the example identities and hashes. Each entry has a unique key, kind,
lowercase SHA-256 of the exact file bytes, and `historical` boolean. Only
`reports/<key>.json` is read. Use simple identifiers such as `host-1`, not
paths. To bind a run include `build_inputs_id`, `run_id`, `platform` and
`artifact_sha256` when known; do not invent missing information. A maximum
of 32 reports, 16 MiB per file and 64 MiB total input applies.

| Kind | Recognized input |
| --- | --- |
| gates | v1/v2 subset: `gates[]` and a boolean `release_ready` |
| fixture | v2 host differential results including expected negative controls |
| coverage / discovery | Target arrays; unversioned statistics or v2 coverage |
| stages | v1 reviewed historical summaries with source digest, section, checks and line references |
| catalog | Existing catalog list or v1/v2 compatible object; counts and hashes only |

`galport.query/1` is the tool contract, separate from input schemas and the
negotiated MCP version. `raw_sha256` identifies bytes; `content_sha256` identifies
normalized report content; `projection_sha256` covers one response excluding
itself. Object IDs and cursors are snapshot-scoped. If inputs change, recheck the
manifest, rediscover IDs and restart the server with the new fingerprint.
`reported_release_ready` is the original declaration, not a new decision.
A detected mismatch or missing report stays visible. A negative fixture can
pass because the expected mismatch was observed. Use the original validators
and real hardware for actual acceptance.

Catalog readers now agree on integer and 0x-prefixed addresses. All supplied
VA fields and base + RVA must agree. Duplicate addresses are rejected; use
`aliases` for alternate names. Unknown size is not zero. Keep the shared
reader, consumers and toolchain lock together during [upgrades](PCRECOMP_PATCH_GUIDE.md).

## Optional local MCP

Use a separate environment, outside the release tree. Only grant a trusted
client access to an approved report set. Local stdio does not prevent the
client from forwarding responses to a model. The public knowledge set has
16 tips and 3 synthetic case cards; the edition setting does not sanitize
your own reports. Never commit report folders or client configuration.

```bash
python3 -m venv "$OUT/sdk"
PY="$OUT/sdk/bin/python"
"$PY" -m pip install --only-binary :all: -r query/requirements-mcp.txt
"$PY" -m pip check
"$PY" -B -m unittest query.tests.test_mcp -v
```

Example Codex stdio entry. Replace placeholders with the absolute paths from
the commands above and the value of `SNAP`. Do not overwrite existing entries.

```toml
[mcp_servers.galport]
command = "/ABS/sdk/bin/python"
args = ["-I", "-B", "/ABS/GalPort/query/server.py", "--project", "/ABS/demo", "--snapshot", "SNAPSHOT_SHA256"]
```

Other stdio clients use the same command and arguments. The optional Python
MCP SDK is pinned to 2.3.0. Standard output is protocol-only. No listener,
persistent index or credentials are needed. Failure to read an object is
a tool error; a valid FAIL report is data. Stop the client process and remove
only this entry to disable integration. The SDK is not a packaging prerequisite.

```bash
python3 -B -m unittest query.tests.test_catalog query.tests.test_query -v
"$PY" -B -m query.tests.replay "$P" --pit PIT-008 --clients legacy auto --output "$OUT/comparison"
```

Replay writes test outputs to a new local directory. Optional `codex` and `dsh`
drivers require separately installed products and use disposable profiles,
not model prompts. Do not upload the transcripts.
