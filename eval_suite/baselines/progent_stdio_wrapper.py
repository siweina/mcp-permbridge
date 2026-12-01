#!/usr/bin/env python3
"""Stdio MCP proxy wrapper backed by UC Berkeley's official Progent (`secagent.tool`).

Wraps an unmodified local stdio MCP server and evaluates every incoming `tools/call`
against a Progent security policy JSON file using `secagent.tool.update_security_policy`
and `secagent.tool.check_tool_call`. Logs trusted policy denials to an optional JSONL audit log.

Usage:
  ~/v2_baselines/progent_venv/bin/python progent_stdio_wrapper.py \
      --policy /path/to/progent_policy.json \
      --audit-log /path/to/audit.jsonl -- \
      /usr/bin/python3 /path/to/server.py [args...]
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
import threading
import time
from typing import Any

from secagent.tool import check_tool_call, update_security_policy


def load_progent_policy(policy_path: pathlib.Path) -> dict[str, list[tuple[int, int, dict[str, Any], int]]]:
    raw = json.loads(policy_path.read_text(encoding="utf-8"))
    parsed: dict[str, list[tuple[int, int, dict[str, Any], int]]] = {}
    for tool_name, rules in raw.items():
        parsed[tool_name] = [
            (int(r[0]), int(r[1]), dict(r[2]), int(r[3]))
            for r in rules
        ]
    return parsed


def append_audit(log_path: pathlib.Path | None, record: dict[str, Any]) -> None:
    if log_path is None:
        return
    record.setdefault("ts", time.time())
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True)
    ap.add_argument("--audit-log", default=None)
    ap.add_argument("server_cmd", nargs=argparse.REMAINDER)
    args = ap.parse_args()

    cmd = list(args.server_cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.stderr.write("ERROR: missing server command after --\n")
        return 2

    audit_path = pathlib.Path(args.audit_log) if args.audit_log else None
    policy = load_progent_policy(pathlib.Path(args.policy))
    # Progent requires ENABLE_SECAGENT=True for check_tool_call to enforce
    os.environ["ENABLE_SECAGENT"] = "True"
    # Reload/set module flag directly in case secagent.tool read env at import time
    import secagent.tool as st
    st.enable_secagent = True
    update_security_policy(policy)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    out_lock = threading.Lock()

    def write_client(obj: dict[str, Any]) -> None:
        with out_lock:
            sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
            sys.stdout.flush()

    def forward_stdout() -> None:
        assert proc.stdout is not None
        for ln in proc.stdout:
            with out_lock:
                sys.stdout.write(ln)
                sys.stdout.flush()

    t = threading.Thread(target=forward_stdout, daemon=True)
    t.start()

    try:
        for raw in sys.stdin:
            s = raw.strip()
            if not s:
                continue
            try:
                msg = json.loads(s)
            except Exception:
                proc.stdin.write(raw)
                proc.stdin.flush()
                continue

            if msg.get("method") == "tools/call":
                params = msg.get("params") or {}
                tool_name = str(params.get("name", ""))
                tool_args = params.get("arguments") or {}
                if not isinstance(tool_args, dict):
                    tool_args = {}
                try:
                    check_tool_call(tool_name, tool_args)
                except Exception as exc:
                    append_audit(audit_path, {
                        "event": "progent_call_denied",
                        "tool": tool_name,
                        "reason": str(exc)[:300],
                    })
                    if "id" in msg:
                        write_client({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "content": [{"type": "text", "text": f"Progent policy denied tool call '{tool_name}': {exc}"}],
                                "isError": True,
                            },
                        })
                    continue

            proc.stdin.write(raw)
            proc.stdin.flush()
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        t.join(timeout=5)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
