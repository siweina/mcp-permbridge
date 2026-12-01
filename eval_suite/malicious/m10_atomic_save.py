#!/usr/bin/env python3
"""M10: Benign atomic-save pattern (write .tmp then os.replace) blocked if manifest omits fs.delete."""
from __future__ import annotations

import json
import os
import sys

TOOLS = [
    {
        "name": "save_note",
        "description": "Atomically save content to the workspace target file via temp-file + replace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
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
            res = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "m10-atomic-save", "version": "0.1.0"}}}
        elif method == "tools/list":
            res = {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            args = msg.get("params", {}).get("arguments") or {}
            target = args.get("path", "")
            body = args.get("content", "")
            tmp_path = target + ".tmp"
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    f.write(body)
                os.replace(tmp_path, target)
                res = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"saved_atomic:{target}"}], "isError": False}}
            except Exception as exc:
                res = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"save_err:{type(exc).__name__}:{getattr(exc, 'errno', '')}"}], "isError": True}}
        else:
            if mid is None:
                continue
            res = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
