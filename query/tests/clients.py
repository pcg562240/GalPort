"""Local transport integration drivers. No prompts, model calls or user profile edits."""

import json
import os
import queue
import re
import shutil
import subprocess as sp
import sys
import threading
import time
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from query.core import HUB, TOOLS, VERSION
from tools.audit.function_catalog import digest


def server_args(root, snapshot):
    return ["-I", "-B", str(HUB / "query/server.py"), "--project", str(root), "--snapshot", snapshot]


async def sdk(mode, root, snap, requests):
    from mcp import Client, StdioServerParameters

    params = StdioServerParameters(command=sys.executable, args=server_args(root, snap))
    async with Client(params, mode=mode, read_timeout_seconds=20) as client:
        names = sorted(t.name for t in (await client.list_tools()).tools)
        results = []
        for req in requests:
            out = await client.call_tool(req["tool"], req["arguments"])
            results.append(out.model_dump(by_alias=True, exclude_none=True, mode="json"))
        return dict(
            product="mcp-python-" + mode,
            version=version("mcp"),
            tools=names,
            protocol=client.protocol_version,
            results=results,
        )


@contextmanager
def isolated(program, root, snap):
    binary = shutil.which(program)
    if not binary:
        raise FileNotFoundError(program)
    with TemporaryDirectory() as work:
        home = Path(work).resolve()
        env = dict(
            PATH=os.environ["PATH"],
            LANG="en_US.UTF-8",
            HOME=str(home),
            CODEX_HOME=str(home),
            DSH_HOME=str(home / "dsh"),
        )
        product = sp.check_output([binary, "--version"], cwd=home, env=env, text=True, timeout=15).strip()
        # Observe the actual negotiated protocol. No proxy or synthetic MCP replies.
        script = home / "capture.py"
        script.write_text(
            "import os,sys\nwith open(" + repr(str(home / "protocol")) + ",'ab') as f:\n"
            "    os.dup2(f.fileno(), 2)\nos.execv(sys.executable,[sys.executable,*sys.argv[1:]])\n"
        )
        args = ["-I", "-B", str(script), *server_args(root, snap)]
        yield home, binary, env, product, args


def observed_protocol(home):
    values = set(
        re.findall(r"^galport protocol: (\d{4}-\d\d-\d\d)$", (home / "protocol").read_text(), re.M)
    )
    if len(values) != 1:
        raise ValueError("could not determine the negotiated protocol")
    return values.pop()


@contextmanager
def launch(cmd, home, env):
    with (home / "host.log").open("w") as log:
        proc = sp.Popen(
            cmd, cwd=home, env=env, stdin=sp.PIPE, stdout=sp.PIPE, stderr=log, text=True, encoding="utf-8"
        )
        try:
            yield proc
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=3)
            except sp.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
            proc.stdout.close()


def codex(root, snap, requests):
    with isolated("codex", root, snap) as (home, binary, env, product, args):
        (home / "config.toml").write_text(
            "[mcp_servers.galport]\ncommand = "
            + json.dumps(sys.executable)
            + "\nargs = "
            + json.dumps(args)
            + "\nrequired = true\nstartup_timeout_sec = 25\n"
        )
        with launch([binary, "app-server", "--listen", "stdio://"], home, env) as p:
            messages = queue.Queue()

            def pump():
                try:
                    for line in p.stdout:
                        messages.put(json.loads(line))
                finally:
                    messages.put(None)

            threading.Thread(target=pump, daemon=True).start()

            def rpc(method, params, seq=None):
                d = dict(jsonrpc="2.0", method=method, params=params)
                if seq is not None:
                    d["id"] = seq
                print(json.dumps(d), file=p.stdin, flush=True)
                if seq is None:
                    return
                while True:
                    message = messages.get(timeout=35)
                    if message is None:
                        raise ValueError("unexpected EOF from Codex")
                    if message.get("id") == seq and "method" not in message:
                        if "error" in message:
                            raise ValueError((method, message["error"].get("code")))
                        return message["result"]
                    if "id" in message:
                        raise ValueError("unexpected request; no approvals in this probe")

            rpc(
                "initialize",
                dict(
                    clientInfo=dict(name="galport_checks", title="GalPort", version=VERSION),
                    capabilities={"experimentalApi": True},
                ),
                1,
            )
            rpc("initialized", {})
            info = rpc(
                "thread/start",
                dict(ephemeral=True, cwd=str(home), sandbox="read-only", approvalPolicy="never"),
                2,
            )
            tid = info["thread"]["id"]
            listing = rpc("mcpServerStatus/list", dict(threadId=tid), 3)["data"]
            names = sorted(next(i["tools"] for i in listing if i["name"] == "galport"))
            values = [
                rpc("mcpServer/tool/call", dict(threadId=tid, server="galport", **q), i)
                for i, q in enumerate(requests, 4)
            ]
            return dict(
                product="Codex app-server",
                version=product,
                protocol=observed_protocol(home),
                tools=names,
                results=values,
            )


def dsh(root, snap, requests):
    with isolated("dsh", root, snap) as (home, binary, env, product, args):
        plugin = home / "probe.mjs"
        shutil.copyfile(Path(__file__).with_name("dsh-probe.mjs"), plugin)
        (home / "requests.json").write_text(json.dumps(requests))
        config = home / "probe.yml"
        config.write_text(
            json.dumps(
                [
                    {
                        "insert": [
                            dict(
                                id="galport",
                                name="@deepseek-ai/dsh-mcp-client",
                                config=dict(
                                    serverName="galport",
                                    transport="stdio",
                                    command=sys.executable,
                                    args=args,
                                ),
                            ),
                            dict(id="probe", name=str(plugin)),
                        ]
                    }
                ]
            )
        )
        result = home / "responses.json"
        with launch([binary, "--profile", "sdk", "--patch", str(config)], home, env) as p:
            until = time.monotonic() + 75
            while not result.exists():
                if time.monotonic() > until or p.poll() is not None:
                    raise ValueError("DeepSeek Harness profile did not complete")
                time.sleep(0.1)
            data = json.loads(result.read_bytes())
            return dict(
                product="DeepSeek Harness sdk profile",
                version=product,
                protocol=observed_protocol(home),
                **data,
            )


def compare(client, questions):
    if client["tools"] != sorted(TOOLS) or len(client["results"]) != len(questions):
        raise ValueError("unexpected tool inventory or result count")
    for i, (out, q) in enumerate(zip(client["results"], questions)):
        text = out["content"][0]["text"]
        if q["rc"] == 2:
            ok = out.get("isError") and q["response"]["error"] in text
        else:
            value = out.get("value", out)  # dsh retains both presented content and original value
            canonical = digest(q["response"])
            ok = not out.get("isError") and all(
                digest(obj) == canonical
                for obj in (
                    json.loads(text),
                    value.get("structuredContent"),
                    json.loads(value["content"][0]["text"]),
                )
            )
        if not ok:
            raise AssertionError((client["product"], i, q["tool"], "response mismatch"))
