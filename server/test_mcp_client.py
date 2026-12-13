#!/usr/bin/env python3
"""MCP connection test, or optional windows_info job test on one evidence file.
Usage:
  python server/test_mcp_client.py
  python server/test_mcp_client.py http://127.0.0.1:8765/mcp
  python server/test_mcp_client.py http://127.0.0.1:8765/mcp --image 'case.mem'
An analysis failure exits nonzero and prints the saved diagnostic streams.
"""

import argparse
import asyncio
import datetime
import json
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client


def unpack(result):
    if result.isError:
        raise RuntimeError(str(result.content))
    if result.structuredContent is not None:
        return result.structuredContent
    for block in result.content:
        if getattr(block, "type", None) == "text":
            try:
                return json.loads(block.text)
            except ValueError:
                continue
    raise RuntimeError("No JSON tool result returned.")


@asynccontextmanager
async def connect(url=None):
    if not url:
        params = StdioServerParameters(
            command=sys.executable,
            args=[
                str(Path(__file__).with_name("volatility_mcp_server.py").resolve()),
                "--transport",
                "stdio",
            ],
            env={k: v for k, v in os.environ.items() if k.startswith("VOL_MCP_")},
        )
        async with stdio_client(params) as streams:
            yield streams
    elif url.rstrip("/").endswith("/sse"):
        async with sse_client(url) as streams:
            yield streams
    else:
        async with (
            httpx.AsyncClient(trust_env=False, timeout=60) as http,
            streamable_http_client(url, http_client=http) as (read, write, _),
        ):
            yield read, write


async def main(args):
    async with (
        connect(args.url) as (read, write),
        ClientSession(read, write, read_timeout_seconds=datetime.timedelta(seconds=45)) as client,
    ):
        await client.initialize()
        listed = await client.list_tools()
        print(f"CONNECTED: {len(listed.tools)} MCP tools")
        print("\n".join(f" - {tool.name}" for tool in listed.tools))
        health = unpack(await client.call_tool("health_check", {}))
        print("HEALTH CHECK\n" + json.dumps(health, indent=2))
        if health.get("success") is False:
            return 1
        if not args.image:
            print("Connection test only. No memory image was analyzed.")
            return 0
        selected = unpack(await client.call_tool("set_memory_image", {"file_name": args.image}))
        print("SELECTED IMAGE\n" + json.dumps(selected, indent=2))
        if not selected.get("success"):
            return 1
        result = unpack(await client.call_tool("windows_info", {"file_name": args.image}))
        print("JOB\n" + json.dumps(result, indent=2))
        if not result.get("accepted"):
            return 1
        job_id = result["job_id"]
        while not result.get("terminal"):
            result = unpack(
                await client.call_tool("get_job_status", {"job_id": job_id, "wait_seconds": 5})
            )
            print("STATUS:", result.get("status"), flush=True)
            if "status" not in result or result.get("status") == "rejected":
                print(json.dumps(result, indent=2))
                return 1
        print("FINAL RESULT\n" + json.dumps(result, indent=2))
        # windows_info is small, but still retrieve all pages instead of assuming.
        for step in result.get("steps", []):
            for stream in ("stdout", "stderr"):
                offset = 0
                while True:
                    page = unpack(
                        await client.call_tool(
                            "read_job_output",
                            {
                                "job_id": job_id,
                                "step": step["step"],
                                "stream": stream,
                                "offset_bytes": offset,
                                "limit_bytes": 16000,
                            },
                        )
                    )
                    if page.get("available") is False:
                        break
                    if page.get("status") == "rejected":
                        print(json.dumps(page, indent=2))
                        return 1
                    print(f"STEP {step['step']} {stream} @ {offset}\n{page.get('data', '')}")
                    if page.get("eof"):
                        break
                    offset = page["next_offset_bytes"]
        return 0 if result.get("success") else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "url", nargs="?", help="HTTP /mcp or legacy /sse URL. Omit to start a local stdio server."
    )
    parser.add_argument("--image", help="Exact path relative to the evidence directory")
    args = parser.parse_args()
    try:
        raise SystemExit(asyncio.run(main(args)))
    except KeyboardInterrupt:
        print("Client stopped. A submitted server job may still be running; use list_jobs/cancel_job.")
        raise SystemExit(130)
