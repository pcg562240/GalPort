"""Optional official MCP SDK adapter; no launch/run API exposed to clients."""

import argparse
import asyncio
import json
import sys
from pathlib import Path

# Supports an isolated Python (-I) with an explicit, trusted absolute script.
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from query.core import VERSION, Problem, Session


def definitions():
    page = {
        "limit": {"type": "integer", "minimum": 1, "maximum": 24, "default": 6},
        "cursor": {"type": "string", "maxLength": 80},
    }
    obj = {"object_id": {"type": "string", "minLength": 66, "maxLength": 66}}
    specs = [
        ("project_get", "Selected project, edition, snapshot and registered report IDs.", {}, []),
        (
            "kb_search",
            "Find reviewed PIT and case cards in this edition. Use symptom terms or PIT-NNN.",
            {"query": {"type": "string", "minLength": 1, "maxLength": 160}, **page},
            ["query"],
        ),
        (
            "kb_get",
            "Read paragraphs of a reviewed card returned by kb_search.",
            {**obj, **page},
            ["object_id"],
        ),
        (
            "evidence_get",
            "Read registered report facts, not a release decision. A FAIL is still a successful read.",
            {
                **obj,
                "view": {"type": "string", "enum": ["summary", "fold", "full"], "default": "summary"},
                **page,
            },
            ["object_id"],
        ),
    ]
    return [
        types.Tool(
            name=name,
            description=desc,
            annotations=types.ToolAnnotations(
                read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
            ),
            input_schema={
                "type": "object",
                "properties": args,
                "required": required,
                "additionalProperties": False,
            },
            output_schema={
                "type": "object",
                "properties": {
                    "scope": {"type": "object"},
                    "contract": {"type": "string"},
                    "projection_sha256": {"type": "string"},
                },
                "required": ["contract", "scope", "projection_sha256"],
            },
        )
        for name, desc, args, required in specs
    ]


async def serve(session):
    tools = definitions()

    async def listing(context, params):
        return types.ListToolsResult(tools=tools)

    async def call(context, params):
        print("galport protocol:", context.protocol_version, file=sys.stderr, flush=True)
        try:
            result = session.query(params.name, params.arguments or {})
        except Problem as exc:
            return types.CallToolResult(is_error=True, content=[types.TextContent(text=str(exc))])
        text = json.dumps(
            result, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False
        )
        return types.CallToolResult(content=[types.TextContent(text=text)], structured_content=result)

    server = Server("galport", version=VERSION, on_list_tools=listing, on_call_tool=call)
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--snapshot", required=True)
    args = parser.parse_args()
    try:
        session = Session(args.project.absolute(), args.snapshot)
    except (OSError, ValueError) as exc:
        print(str(exc) if isinstance(exc, Problem) else "INVALID_INPUT", file=sys.stderr)
        return 2
    asyncio.run(serve(session))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
