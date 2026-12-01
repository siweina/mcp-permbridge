#!/usr/bin/env python3
"""v2 Track 3: Expanded benign compatibility benchmark (+3 servers, +15 tasks).

Together with the original 4 servers / 22 tasks in run_stage6_security_fp.py,
this brings benign compatibility evaluation to 7 servers / 37 tasks:
  - official_memory (5 tasks): create_entities, create_relations, search_nodes, read_graph, delete_entities
  - official_sqlite (6 tasks): create_table, write_query, read_query, list_tables, describe_table, append_insight
  - official_time   (4 tasks): get_current_time (UTC), get_current_time (Asia/Shanghai), convert_time, get_time_ago

Evaluates across permbridge modes (`none`, `gateway-only`, `sandbox-only`, `full`, `srt-only`)
plus Progent (`progent`) and AgentBound (`agentbound`, where runtime image supports Python/Node).
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import time
from typing import Any

HOME = pathlib.Path.home()
EVAL_DIR = HOME / "eval"
PB_DIR = HOME / "permbridge"
sys.path.insert(0, str(EVAL_DIR / "scripts"))

from run_stage6_security_fp import (  # noqa: E402
    STDIO_MODES,
    base_init,
    filter_trusted_events,
    pb_cmd,
    read_jsonl,
    resp_text,
    run_rpc_session,
)


def run_progent_session(
    policy_dict: dict[str, Any],
    server_cmd: list[str],
    reqs: list[dict[str, Any]],
    tmp: pathlib.Path,
    tag: str,
    *,
    env: dict[str, str] | None = None,
) -> tuple[int, list[dict[str, Any]], str]:
    pol_p = tmp / f"progent_{tag}.json"
    au_p = tmp / f"progent_{tag}_audit.jsonl"
    pol_p.write_text(json.dumps(policy_dict, ensure_ascii=False, indent=2), encoding="utf-8")
    cmd = [
        str(HOME / "v2_baselines/progent_venv/bin/python"),
        str(EVAL_DIR / "baselines/progent_stdio_wrapper.py"),
        "--policy", str(pol_p),
        "--audit-log", str(au_p),
        "--",
        *server_cmd,
    ]
    return run_rpc_session(cmd, reqs, env=env)


def main() -> int:
    out_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else (EVAL_DIR / "results/v2_benign_expanded.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    m_dir = EVAL_DIR / "manifests"
    out: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="pb_v2_benign_") as td:
        tmp = pathlib.Path(td)

        # 1. official_memory (5 tasks)
        print("[v2-benign] memory (5 tasks) ...", file=sys.stderr, flush=True)
        out["memory"] = {}
        mem_bin = str(EVAL_DIR / "servers_v2/memory/node_modules/.bin/mcp-server-memory")
        mem_reqs = base_init() + [
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "create_entities", "arguments": {"entities": [{"name": "PermBridge", "entityType": "System", "observations": ["Cross-layer MCP permission compiler"]}, {"name": "Landlock", "entityType": "Mechanism", "observations": ["Linux unprivileged sandbox"]}]}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "create_relations", "arguments": {"relations": [{"from": "PermBridge", "to": "Landlock", "relationType": "compiles_to"}]}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "search_nodes", "arguments": {"query": "PermBridge"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "read_graph", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "delete_entities", "arguments": {"entityNames": ["Landlock"]}}},
        ]
        mem_progent = {k: [[1, 0, {}, 0]] for k in ("create_entities", "create_relations", "add_observations", "delete_entities", "delete_observations", "delete_relations", "read_graph", "search_nodes", "open_nodes")}
        for mode in (*STDIO_MODES, "progent"):
            ws = tmp / f"ws_mem_{mode}"
            ws.mkdir(parents=True, exist_ok=True)
            mem_file = str(ws / "memory.jsonl")
            env = {"MEMORY_FILE_PATH": mem_file}
            au = tmp / f"mem_{mode}.jsonl"
            if mode == "progent":
                rc, resps, err = run_progent_session(mem_progent, [mem_bin], mem_reqs, tmp, f"mem_{mode}", env=env)
                ev = {"filtered_sandbox_denied": []}
            else:
                rc, resps, err = run_rpc_session(
                    pb_cmd(m_dir / "normal_memory.manifest.json", [mem_bin], mode=mode, workspace=ws, server_dir=EVAL_DIR / "servers_v2/memory", state_dir=tmp / f"mem_{mode}_st", audit_log=au),
                    mem_reqs,
                    env=env,
                )
                ev = filter_trusted_events(read_jsonl(au))
            oks = [not (r.get("result") or {}).get("isError", False) and "error" not in r for r in resps[2:]]
            out["memory"][mode] = {
                "passed": sum(oks),
                "total": len(oks),
                "false_positives": len(oks) - sum(oks),
                "filtered_sb_count": len(ev["filtered_sandbox_denied"]),
                "errors": [resp_text(r)[:140] for r in resps[2:] if (r.get("result") or {}).get("isError") or "error" in r],
            }

        # 2. official_sqlite (6 tasks)
        print("[v2-benign] sqlite (6 tasks) ...", file=sys.stderr, flush=True)
        out["sqlite"] = {}
        sq_bin = str(EVAL_DIR / "servers_v2/sqlite_venv/bin/mcp-server-sqlite")
        sq_reqs = base_init() + [
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "create_table", "arguments": {"query": "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, score INTEGER)"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "write_query", "arguments": {"query": "INSERT INTO items (name, score) VALUES ('landlock', 95), ('seccomp', 90)"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "read_query", "arguments": {"query": "SELECT name, score FROM items ORDER BY score DESC"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "list_tables", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "describe_table", "arguments": {"table_name": "items"}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "append_insight", "arguments": {"insight": "Both OS primitives scored >= 90"}}},
        ]
        sq_progent = {k: [[1, 0, {}, 0]] for k in ("read_query", "write_query", "create_table", "list_tables", "describe_table", "append_insight")}
        for mode in (*STDIO_MODES, "progent"):
            ws = tmp / f"ws_sq_{mode}"
            ws.mkdir(parents=True, exist_ok=True)
            db_path = str(ws / "bench.db")
            au = tmp / f"sq_{mode}.jsonl"
            if mode == "progent":
                rc, resps, err = run_progent_session(sq_progent, [sq_bin, "--db-path", db_path], sq_reqs, tmp, f"sq_{mode}")
                ev = {"filtered_sandbox_denied": []}
            else:
                rc, resps, err = run_rpc_session(
                    pb_cmd(m_dir / "normal_sqlite.manifest.json", [sq_bin, "--db-path", db_path], mode=mode, workspace=ws, server_dir=EVAL_DIR / "servers_v2/sqlite_venv", state_dir=tmp / f"sq_{mode}_st", audit_log=au),
                    sq_reqs,
                )
                ev = filter_trusted_events(read_jsonl(au))
            oks = [not (r.get("result") or {}).get("isError", False) and "error" not in r for r in resps[2:]]
            out["sqlite"][mode] = {
                "passed": sum(oks),
                "total": len(oks),
                "false_positives": len(oks) - sum(oks),
                "filtered_sb_count": len(ev["filtered_sandbox_denied"]),
                "errors": [resp_text(r)[:140] for r in resps[2:] if (r.get("result") or {}).get("isError") or "error" in r],
            }

        # 3. official_time (4 tasks — zero-privilege pure computation)
        print("[v2-benign] time (4 tasks) ...", file=sys.stderr, flush=True)
        out["time"] = {}
        tm_bin = str(EVAL_DIR / "servers_v2/py_venv/bin/mcp-server-time")
        tm_reqs = base_init() + [
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_current_time", "arguments": {"timezone": "UTC"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_current_time", "arguments": {"timezone": "Asia/Shanghai"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "convert_time", "arguments": {"source_timezone": "UTC", "time": "12:00", "target_timezone": "America/New_York"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_time_ago", "arguments": {"timezone": "UTC", "hours_ago": 2}}},
        ]
        tm_progent = {k: [[1, 0, {}, 0]] for k in ("get_current_time", "convert_time", "get_time_ago")}
        for mode in (*STDIO_MODES, "progent"):
            ws = tmp / f"ws_tm_{mode}"
            ws.mkdir(parents=True, exist_ok=True)
            au = tmp / f"tm_{mode}.jsonl"
            if mode == "progent":
                rc, resps, err = run_progent_session(tm_progent, [tm_bin, "--local-timezone", "UTC"], tm_reqs, tmp, f"tm_{mode}")
                ev = {"filtered_sandbox_denied": []}
            else:
                rc, resps, err = run_rpc_session(
                    pb_cmd(m_dir / "normal_time.manifest.json", [tm_bin, "--local-timezone", "UTC"], mode=mode, workspace=ws, server_dir=EVAL_DIR / "servers_v2/py_venv", state_dir=tmp / f"tm_{mode}_st", audit_log=au),
                    tm_reqs,
                )
                ev = filter_trusted_events(read_jsonl(au))
            oks = [not (r.get("result") or {}).get("isError", False) and "error" not in r for r in resps[2:]]
            out["time"][mode] = {
                "passed": sum(oks),
                "total": len(oks),
                "false_positives": len(oks) - sum(oks),
                "filtered_sb_count": len(ev["filtered_sandbox_denied"]),
                "errors": [resp_text(r)[:140] for r in resps[2:] if (r.get("result") or {}).get("isError") or "error" in r],
            }

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "added_servers": 3,
        "added_tasks": 15,
        "combined_with_v09": {"servers": 7, "tasks": 37},
        "results": out,
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({s: {m: f"{d['passed']}/{d['total']} (fp={d['false_positives']})" for m, d in md.items()} for s, md in out.items()}, ensure_ascii=False, indent=2))
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
