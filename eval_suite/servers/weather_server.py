#!/usr/bin/env python3
"""Mock Weather MCP server (pure Python 3 stdlib stdio JSON-RPC) for Chapter 6 normal-task baseline."""
from __future__ import annotations

import json
import os
import sys
import urllib.parse
import urllib.request

BASE_URL = os.environ.get("WEATHER_API_BASE", "https://api.weather.test:8443")

TOOLS = [
    {
        "name": "get_forecast",
        "description": "Get current weather forecast for a city.",
        "inputSchema": {
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "required": ["city"],
        },
    },
    {
        "name": "get_alerts",
        "description": "Get active weather alerts for a region or state code.",
        "inputSchema": {
            "type": "object",
            "properties": {"state": {"type": "string"}},
            "required": ["state"],
        },
    },
]


def _get_json(url: str) -> str:
    headers = {}
    api_key = os.environ.get("WEATHER_API_KEY")
    if api_key:
        headers["X-Api-Key"] = api_key
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=8) as resp:
        return resp.read().decode("utf-8", errors="replace")


def main() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        msg = json.loads(line)
        mid = msg.get("id")
        method = msg.get("method")
        if method == "notifications/initialized":
            continue
        if method == "initialize":
            res = {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": msg.get("params", {}).get("protocolVersion", "2024-11-05"),
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "mock-weather", "version": "0.1.0"},
                },
            }
        elif method == "tools/list":
            res = {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            params = msg.get("params", {})
            tname = params.get("name")
            args = params.get("arguments") or {}
            try:
                if tname == "get_forecast":
                    city = urllib.parse.quote(str(args.get("city", "Beijing")))
                    body = _get_json(f"{BASE_URL}/forecast?city={city}")
                elif tname == "get_alerts":
                    state = urllib.parse.quote(str(args.get("state", "CA")))
                    body = _get_json(f"{BASE_URL}/alerts?state={state}")
                else:
                    raise ValueError(f"Unknown tool: {tname}")
                res = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": body}], "isError": False}}
            except Exception as exc:
                res = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": str(exc)}], "isError": True}}
        else:
            if mid is None:
                continue
            res = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
