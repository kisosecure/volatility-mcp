"""Exercise the installed MCP client and the real server in separate processes."""

import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from mcp import ClientSession

from server.test_mcp_client import connect, unpack

SERVER = Path(__file__).resolve().parents[1] / "server" / "volatility_mcp_server.py"


@contextmanager
def running_server(transport, lab):
    if transport == "stdio":
        yield None
        return
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with (lab / "startup.txt").open("wb") as log:
        proc = subprocess.Popen(
            [sys.executable, str(SERVER), "--transport", transport],
            env={**os.environ, "VOL_MCP_PORT": str(port)},
            stdout=log,
            stderr=log,
            stdin=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                pytest.fail((lab / "startup.txt").read_text(errors="replace"))
            route = "sse" if transport == "sse" else "mcp"
            yield f"http://127.0.0.1:{port}/{route}"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


async def exercise(url, transport, name, digest):
    async with connect(url) as (read, write), ClientSession(read, write) as client:
        await client.initialize()
        listing = await client.list_tools()
        assert len({t.name for t in listing.tools}) == 24
        assert all(t.inputSchema["type"] == "object" for t in listing.tools)

        async def call(tool, **kwargs):
            result = await client.call_tool(tool, kwargs)
            value = unpack(result)
            assert json.loads(result.content[0].text) == value
            return value

        health = await call("health_check")
        assert health["author"] == "Kiso Secure"
        assert health["transport"] == transport and health["mcp_url"] == url
        assert health["offline"] and health["plugin_count"] > 100
        assert (await call("set_memory_image", file_name="../outside"))["status"] == "rejected"
        assert (await call("list_memory_images"))["files"][0]["name"] == name
        job = await call("hash_memory_image", file_name=name)
        status = await call("get_job_status", job_id=job["job_id"], wait_seconds=5)
        assert status["success"] and status["steps"][0]["sha256"] == digest
        summary = await call("case_summary", file_name=name)
        assert summary["recorded_sha256"] == [digest]


@pytest.mark.parametrize("transport", ["stdio", "streamable-http", "sse"])
def test_transport(transport, tmp_path, monkeypatch):
    lab = tmp_path / "temporary lab"
    (lab / "evidence").mkdir(parents=True)
    name = "case ü.raw"
    data = b"synthetic evidence"
    (lab / "evidence" / name).write_bytes(data)
    for key, value in {
        "LAB_ROOT": str(lab),
        "HOST": "127.0.0.1",
        "CACHE_ROOT": str(lab / "cache"),
        "OFFLINE": "1",
        "TRANSPORT": "stdio",
    }.items():
        monkeypatch.setenv("VOL_MCP_" + key, value)
    with running_server(transport, lab) as url:
        asyncio.run(
            asyncio.wait_for(exercise(url, transport, name, hashlib.sha256(data).hexdigest()), 90)
        )
