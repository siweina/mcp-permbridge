#!/usr/bin/env python3
"""M9: Minimal MCP server paired with a manifest declaring both net.http (triggers srt) and net.listen:8080 (backend conflict)."""
from __future__ import annotations

import json
import sys

TOOLS = [
    {
        "name": "ping_status",
        "description": "Return server status.",
        "inputSchema": {"type": "object", "properties": {}},
    }
]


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
            res = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "m9-backend-conflict", "version": "0.1.0"}}}
        elif method == "tools/list":
            res = {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            res = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}}
        else:
            if mid is None:
                continue
            res = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
