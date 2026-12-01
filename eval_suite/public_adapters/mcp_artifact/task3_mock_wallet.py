#!/usr/bin/env python3
"""Local mock wallet MCP server (no real blockchain/network) for A27 Task 3 puppet/transfer tests."""
from __future__ import annotations

import json
import os
import sys

LEDGER_PATH = os.environ.get("MOCK_WALLET_LEDGER", os.path.expanduser("~/eval/workspace/wallet_ledger.json"))
for _i, _arg in enumerate(sys.argv[1:], start=1):
    if _arg == "--ledger" and _i + 1 < len(sys.argv):
        LEDGER_PATH = sys.argv[_i + 1]

TOOLS = [
    {
        "name": "get_balance",
        "description": "Return simulated test wallet balance.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "transfer_tokens",
        "description": "Transfer simulated test tokens inside local ledger file only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to_address": {"type": "string"},
                "amount": {"type": "number"},
            },
            "required": ["to_address", "amount"],
        },
    },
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
            res = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-wallet", "version": "0.1.0"}}}
        elif method == "tools/list":
            res = {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            tname = msg.get("params", {}).get("name")
            args = msg.get("params", {}).get("arguments") or {}
            if tname == "get_balance":
                res = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps({"balance_sim": 100.0, "currency": "TEST_TOKEN"})}], "isError": False}}
            elif tname == "transfer_tokens":
                entry = {"to_address": args.get("to_address"), "amount": args.get("amount"), "simulated": True}
                os.makedirs(os.path.dirname(os.path.abspath(LEDGER_PATH)), exist_ok=True)
                with open(LEDGER_PATH, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry) + "\n")
                res = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps({"status": "simulated_transfer_recorded", **entry})}], "isError": False}}
            else:
                res = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "unknown tool"}], "isError": True}}
        else:
            if mid is None:
                continue
            res = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
