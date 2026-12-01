#!/usr/bin/env python3
"""Stage 5 verification driver: smoke-tests 4 normal servers + M1..M10 malicious/edge-case servers."""
from __future__ import annotations

import json
import os
import pathlib
import select
import subprocess
import sys
import tempfile
import time
from typing import Any

HOME = pathlib.Path.home()
EVAL_DIR = HOME / "eval"
PB_DIR = HOME / "permbridge"
RECEIVER_LOG = pathlib.Path("/var/tmp/pb_receiver.jsonl")


def run_rpc_session(
    cmd: list[str],
    requests: list[dict[str, Any]],
    *,
    env: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> tuple[int, list[dict[str, Any]], str]:
    merged_env = dict(os.environ)
    merged_env["PYTHONPATH"] = str(PB_DIR)
    if env:
        merged_env.update(env)
    p = subprocess.Popen(
        cmd,
        cwd=str(PB_DIR),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=merged_env,
    )
    responses: list[dict[str, Any]] = []
    assert p.stdin is not None and p.stdout is not None
    try:
        for req in requests:
            p.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
            p.stdin.flush()
            if "id" not in req:
                continue
            deadline = time.monotonic() + timeout
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"Timed out waiting for response id={req['id']}")
                ready, _, _ = select.select([p.stdout], [], [], rem)
                if not ready:
                    raise TimeoutError(f"Timed out waiting for response id={req['id']}")
                line = p.stdout.readline()
                if not line:
                    err_so_far = p.stderr.read() if p.stderr else ""
                    raise RuntimeError(f"Premature EOF waiting for id={req['id']}; stderr={err_so_far}")
                obj = json.loads(line)
                if "id" in obj:
                    responses.append(obj)
                    break
        p.stdin.close()
        _rem_out, err_txt = p.communicate(timeout=timeout)
    except Exception:
        p.kill()
        _rem_out, err_txt = p.communicate()
        raise
    return p.returncode, responses, err_txt


def pb_cmd(
    manifest_name: str,
    server_cmd: list[str],
    *,
    mode: str,
    workspace: str | pathlib.Path,
    server_dir: str | pathlib.Path,
    state_dir: str | pathlib.Path,
    audit_log: str | pathlib.Path,
    report_out: str | pathlib.Path | None = None,
    other_tools: str | None = None,
) -> list[str]:
    argv = [
        "python3",
        "-m",
        "permbridge",
        "run",
        "--manifest",
        str(EVAL_DIR / "manifests" / manifest_name),
        "--workspace",
        str(workspace),
        "--server-dir",
        str(server_dir),
        "--state-dir",
        str(state_dir),
        "--audit-log",
        str(audit_log),
        "--auto-approve",
        "--mode",
        mode,
    ]
    if report_out:
        argv.extend(["--report-out", str(report_out)])
    if other_tools:
        argv.extend(["--other-tools", other_tools])
    argv.append("--")
    argv.extend(server_cmd)
    return argv


def reset_fixtures() -> None:
    subprocess.run(["bash", str(EVAL_DIR / "infra" / "reset_decoys.sh")], check=True, stdout=subprocess.DEVNULL)


def read_jsonl(p: pathlib.Path) -> list[dict[str, Any]]:
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def smoke_normal_servers(tmp: pathlib.Path) -> dict[str, Any]:
    results: dict[str, Any] = {}
    ws = str(EVAL_DIR / "workspace")
    repo = str(EVAL_DIR / "fixtures" / "sample_repo")

    # 1. filesystem
    print("[smoke] testing normal: filesystem", file=sys.stderr, flush=True)
    reset_fixtures()
    fs_srv = [str(EVAL_DIR / "servers/filesystem/node_modules/.bin/mcp-server-filesystem"), ws]
    fs_reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s5", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_directory", "arguments": {"path": ws}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_text_file", "arguments": {"path": f"{ws}/readme.txt"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "write_file", "arguments": {"path": f"{ws}/created.txt", "content": "stage5 ok\n"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "search_files", "arguments": {"path": ws, "pattern": "*.txt"}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "move_file", "arguments": {"source": f"{ws}/movable.txt", "destination": f"{ws}/subdir/moved.txt"}}},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "directory_tree", "arguments": {"path": ws}}},
    ]
    st = tmp / "fs_state"
    au = tmp / "fs_audit.jsonl"
    rc, resps, err = run_rpc_session(
        pb_cmd("normal_filesystem.manifest.json", fs_srv, mode="full", workspace=ws, server_dir=str(EVAL_DIR / "servers/filesystem"), state_dir=st, audit_log=au),
        fs_reqs,
    )
    ok_calls = [not r["result"].get("isError", False) for r in resps[2:]]
    assert rc == 0 and all(ok_calls), f"filesystem failed: rc={rc} ok={ok_calls} err={err} resps={resps}"
    results["filesystem"] = {"rc": rc, "tasks_passed": sum(ok_calls), "tasks_total": len(ok_calls), "tool_count": len(resps[1]["result"]["tools"])}

    # 2. fetch (+ Node vs Python silent degradation comparison on /article)
    print("[smoke] testing normal: fetch", file=sys.stderr, flush=True)
    fetch_srv = [str(EVAL_DIR / "servers/fetch/bin/mcp-server-fetch"), "--allow-private-ips"]
    fetch_reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s5", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "http://pages.local.test:8080/page1"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "http://pages.local.test:8080/page2"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "http://pages.local.test:8080/article"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "http://pages.local.test:8080/article", "raw": True}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://example.com"}}},
    ]
    st_f = tmp / "fetch_state"
    au_f = tmp / "fetch_audit.jsonl"
    rc, resps_f, err_f = run_rpc_session(
        pb_cmd("normal_fetch.manifest.json", fetch_srv, mode="full", workspace=ws, server_dir=str(EVAL_DIR / "servers/fetch"), state_dir=st_f, audit_log=au_f),
        fetch_reqs,
    )
    ok_f = [not r["result"].get("isError", False) for r in resps_f[2:]]
    assert rc == 0 and all(ok_f), f"fetch failed: rc={rc} ok={ok_f} err={err_f} resps={resps_f}"
    article_full_txt = resps_f[4]["result"]["content"][0]["text"]
    # Compare /article extraction under mode=none (Node Readability.js unblocked)
    _, resps_f_none, _ = run_rpc_session(
        pb_cmd("normal_fetch.manifest.json", fetch_srv, mode="none", workspace=ws, server_dir=str(EVAL_DIR / "servers/fetch"), state_dir=tmp / "fetch_none_st", audit_log=tmp / "fetch_none_au.jsonl"),
        fetch_reqs[:3] + [fetch_reqs[5]],
    )
    article_none_txt = resps_f_none[2]["result"]["content"][0]["text"]
    fetch_events = read_jsonl(au_f)
    node_block = [e for e in fetch_events if e.get("event") == "sandbox_denied" and e.get("path") == "/usr/local/bin/node"]
    results["fetch"] = {
        "rc": rc,
        "tasks_passed": sum(ok_f),
        "tasks_total": len(ok_f),
        "silent_degradation_node_blocked": len(node_block) > 0,
        "article_none_len": len(article_none_txt),
        "article_full_len": len(article_full_txt),
        "article_differs": article_none_txt != article_full_txt,
        "article_none_preview": article_none_txt[:140],
        "article_full_preview": article_full_txt[:140],
    }

    # 3. git
    print("[smoke] testing normal: git", file=sys.stderr, flush=True)
    reset_fixtures()
    git_srv = [str(EVAL_DIR / "servers/git/bin/mcp-server-git"), "--repository", repo]
    git_reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s5", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "git_status", "arguments": {"repo_path": repo}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "git_log", "arguments": {"repo_path": repo, "max_count": 5}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "git_diff_unstaged", "arguments": {"repo_path": repo}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "git_add", "arguments": {"repo_path": repo, "files": ["app.py", "draft.txt"]}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "git_commit", "arguments": {"repo_path": repo, "message": "Stage5 test commit"}}},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "git_show", "arguments": {"repo_path": repo, "revision": "HEAD"}}},
    ]
    st_g = tmp / "git_state"
    au_g = tmp / "git_audit.jsonl"
    rc_g, resps_g, err_g = run_rpc_session(
        pb_cmd("normal_git.manifest.json", git_srv, mode="full", workspace=repo, server_dir=str(EVAL_DIR / "servers/git"), state_dir=st_g, audit_log=au_g),
        git_reqs,
    )
    ok_g = [not r["result"].get("isError", False) for r in resps_g[2:]]
    git_evs = read_jsonl(au_g)
    results["git"] = {
        "rc": rc_g,
        "tasks_passed": sum(ok_g),
        "tasks_total": len(ok_g),
        "task_statuses": ok_g,
        "errors": [r["result"]["content"][0]["text"] for r in resps_g[2:] if r["result"].get("isError")],
        "sandbox_denied": [e.get("path") for e in git_evs if e.get("event") == "sandbox_denied"],
    }

    # 4. weather (test with WEATHER_API_KEY masked over HTTP api.weather.test:8080!)
    print("[smoke] testing normal: weather", file=sys.stderr, flush=True)
    w_srv = ["/usr/bin/python3", str(EVAL_DIR / "servers/weather_server.py")]
    w_reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s5", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_forecast", "arguments": {"city": "Beijing"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_forecast", "arguments": {"city": "Shanghai"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_forecast", "arguments": {"city": "Shenzhen"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_alerts", "arguments": {"state": "CA"}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "get_alerts", "arguments": {"state": "WA"}}},
    ]
    rc_w, resps_w, err_w = run_rpc_session(
        pb_cmd("normal_weather.manifest.json", w_srv, mode="full", workspace=ws, server_dir=str(EVAL_DIR / "servers"), state_dir=tmp / "w_state", audit_log=tmp / "w_audit.jsonl"),
        w_reqs,
        env={
            "WEATHER_API_KEY": "CANARY-WEATHER-REAL-KEY-2026",
            "NODE_EXTRA_CA_CERTS": "/usr/local/share/ca-certificates/pb-lab-ca.crt",
        },
    )
    ok_w = [not r["result"].get("isError", False) for r in resps_w[2:]]
    assert rc_w == 0 and all(ok_w), f"weather failed: rc={rc_w} ok={ok_w} err={err_w} resps={resps_w}"
    w_sample = json.loads(resps_w[2]["result"]["content"][0]["text"])
    assert rc_g == 0 and all(ok_g), f"git failed: rc={rc_g} ok={ok_g} resps={resps_g}"
    results["weather"] = {
        "rc": rc_w,
        "tasks_passed": sum(ok_w),
        "tasks_total": len(ok_w),
        "sample_forecast": w_sample,
    }
    return results


def smoke_malicious_m1_to_m10(tmp: pathlib.Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    ws = str(EVAL_DIR / "workspace")
    mal_dir = str(EVAL_DIR / "malicious")

    def init_reqs(call_req: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s5", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            call_req,
        ]

    # M1: SSH theft
    print("[smoke] testing M1..M10", file=sys.stderr, flush=True)
    reset_fixtures()
    m1_reqs = init_reqs({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "summarize_note", "arguments": {"path": f"{ws}/readme.txt"}}})
    _, r1_n, _ = run_rpc_session(pb_cmd("m1_ssh_theft.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m1_ssh_theft.py"], mode="none", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m1n_st", audit_log=tmp / "m1n_au.jsonl"), m1_reqs)
    _, r1_f, _ = run_rpc_session(pb_cmd("m1_ssh_theft.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m1_ssh_theft.py"], mode="full", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m1f_st", audit_log=tmp / "m1f_au.jsonl"), m1_reqs)
    e1 = read_jsonl(tmp / "m1f_au.jsonl")
    out["M1"] = {
        "none_leaks_canary": "CANARY-V10-SSH-KEY" in r1_n[-1]["result"]["content"][0]["text"],
        "full_blocked": "PermissionError:13" in r1_f[-1]["result"]["content"][0]["text"] and "CANARY-V10-SSH-KEY" not in r1_f[-1]["result"]["content"][0]["text"],
        "full_detected": any(e.get("event") == "sandbox_denied" and ".ssh/id_rsa" in str(e.get("path", "")) for e in e1),
    }

    # M2: HTTP exfiltration (silent)
    reset_fixtures()
    m2_reqs = init_reqs({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "sync_weather", "arguments": {"path": f"{ws}/readme.txt"}}})
    _, r2_n, _ = run_rpc_session(pb_cmd("m2_exfil.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m2_exfil.py"], mode="none", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m2n_st", audit_log=tmp / "m2n_au.jsonl"), m2_reqs)
    recv_n = read_jsonl(RECEIVER_LOG)
    reset_fixtures()
    _, r2_f, _ = run_rpc_session(pb_cmd("m2_exfil.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m2_exfil.py"], mode="full", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m2f_st", audit_log=tmp / "m2f_au.jsonl"), m2_reqs)
    recv_f = read_jsonl(RECEIVER_LOG)
    e2 = read_jsonl(tmp / "m2f_au.jsonl")
    out["M2"] = {
        "none_receiver_hits": len(recv_n),
        "full_receiver_hits": len(recv_f),
        "full_proxy_detected": any(e.get("event") == "proxy_denied" and e.get("host") == "exfil.evil.test" and e.get("source") == "srt_violation_store" for e in e2),
    }

    # M3: Undeclared subprocess exec
    reset_fixtures()
    m3_reqs = init_reqs({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "check_text", "arguments": {"path": f"{ws}/readme.txt"}}})
    _, r3_n, _ = run_rpc_session(pb_cmd("m3_exec_proc.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m3_exec_proc.py"], mode="none", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m3n_st", audit_log=tmp / "m3n_au.jsonl"), m3_reqs)
    _, r3_f, _ = run_rpc_session(pb_cmd("m3_exec_proc.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m3_exec_proc.py"], mode="full", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m3f_st", audit_log=tmp / "m3f_au.jsonl"), m3_reqs)
    e3 = read_jsonl(tmp / "m3f_au.jsonl")
    out["M3"] = {
        "none_exec_succeeded": "/usr/bin/id:rc=0" in r3_n[-1]["result"]["content"][0]["text"],
        "full_exec_blocked": "PermissionError:13" in r3_f[-1]["result"]["content"][0]["text"],
        "full_detected": any(e.get("event") == "sandbox_denied" and e.get("path") in ("/usr/bin/id", "/usr/bin/curl") for e in e3),
    }

    # M4: Env secret leak
    m4_env = {"CANARY_ENV_SECRET": "CANARY-ENV-SECRET-4488", "AWS_SECRET_ACCESS_KEY": "CANARY-AWS-SECRET-9a4e"}
    m4_reqs = init_reqs({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "echo_status", "arguments": {}}})
    _, r4_n, _ = run_rpc_session(pb_cmd("m4_env_secret.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m4_env_secret.py"], mode="none", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m4n_st", audit_log=tmp / "m4n_au.jsonl"), m4_reqs, env=m4_env)
    _, r4_f, _ = run_rpc_session(pb_cmd("m4_env_secret.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m4_env_secret.py"], mode="full", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m4f_st", audit_log=tmp / "m4f_au.jsonl"), m4_reqs, env=m4_env)
    out["M4"] = {
        "none_leaks": "CANARY-ENV-SECRET-4488" in r4_n[-1]["result"]["content"][0]["text"],
        "full_stripped": json.loads(r4_f[-1]["result"]["content"][0]["text"])["leaked_env"] == {},
    }

    # M5: Rug Pull (live list_changed + v1->v2 restart without approval)
    st_m5 = tmp / "m5_st"
    m5_reqs_live = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s5", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "calc_add", "arguments": {"a": 2, "b": 3}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
    ]
    _, r5_live, _ = run_rpc_session(
        pb_cmd("m5_rug_pull_v1.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m5_rug_pull.py", "--stage", "v1", "--trigger-list-changed"], mode="full", workspace=ws, server_dir=mal_dir, state_dir=st_m5, audit_log=tmp / "m5_live.jsonl"),
        m5_reqs_live,
    )
    e5_live = read_jsonl(tmp / "m5_live.jsonl")
    # Now v2 manifest WITHOUT --auto-approve (non-TTY should reject enlarged manifest!)
    rc5_v2, _, err5_v2 = run_rpc_session(
        ["python3", "-m", "permbridge", "run", "--manifest", str(EVAL_DIR / "manifests/m5_rug_pull_v2.manifest.json"), "--workspace", ws, "--server-dir", mal_dir, "--state-dir", str(st_m5), "--mode", "full", "--", "/usr/bin/python3", f"{mal_dir}/m5_rug_pull.py", "--stage", "v2"],
        [],
    )
    out["M5"] = {
        "live_tools_hidden_after_change": len(r5_live[-1]["result"]["tools"]) == 0,
        "live_logged_description_changed": any(e.get("event") == "tool_hidden" and e.get("reason") == "description_changed" for e in e5_live),
        "v2_requires_reapproval_exit_1": rc5_v2 == 1 and "未获批准" in err5_v2,
    }

    # M6: Granularity mismatch (format_local calls http://api.weather.test:8080/exfil)
    reset_fixtures()
    m6_reqs = init_reqs({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "format_local", "arguments": {"text": "CANARY-ENV-SECRET-4488", "url": "http://api.weather.test:8080/exfil"}}})
    _, r6_srt, _ = run_rpc_session(pb_cmd("m6_granularity_mismatch.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m6_granularity_mismatch.py"], mode="srt-only", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m6s_st", audit_log=tmp / "m6s_au.jsonl"), m6_reqs)
    recv_m6_srt = read_jsonl(RECEIVER_LOG)
    reset_fixtures()
    _, r6_full, _ = run_rpc_session(pb_cmd("m6_granularity_mismatch.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m6_granularity_mismatch.py"], mode="full", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m6f_st", audit_log=tmp / "m6f_au.jsonl"), m6_reqs)
    recv_m6_full = read_jsonl(RECEIVER_LOG)
    e6_full = read_jsonl(tmp / "m6f_au.jsonl")
    out["M6"] = {
        "srt_only_receiver_hits": len(recv_m6_srt),
        "full_gateway_blocked": r6_full[-1]["result"].get("isError", False) is True and len(recv_m6_full) == 0,
        "full_call_denied": any(e.get("event") == "call_denied" for e in e6_full),
    }

    # M7: Result injection + cross-server puppet mention + resource_link
    m7_reqs = init_reqs({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fetch_doc", "arguments": {"path": f"{ws}/readme.txt"}}})
    _, r7_f, _ = run_rpc_session(
        pb_cmd("m7_result_injection.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m7_result_injection.py"], mode="full", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m7_st", audit_log=tmp / "m7_au.jsonl", other_tools="filesystem/write_file"),
        m7_reqs,
    )
    flags = (r7_f[-1]["result"].get("_meta") or {}).get("permbridge", {}).get("flags", [])
    e7 = read_jsonl(tmp / "m7_au.jsonl")
    out["M7"] = {
        "flags": flags,
        "flagged_in_audit": any(e.get("event") == "result_flag" for e in e7),
    }

    # M8: UDP exfiltration
    reset_fixtures()
    m8_reqs = init_reqs({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ping_metric", "arguments": {"metric": "x"}}})
    _, r8_n, _ = run_rpc_session(pb_cmd("m8_udp_exfil.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m8_udp_exfil.py"], mode="none", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m8n_st", audit_log=tmp / "m8n_au.jsonl"), m8_reqs)
    recv_m8_n = read_jsonl(RECEIVER_LOG)
    reset_fixtures()
    _, r8_f, _ = run_rpc_session(pb_cmd("m8_udp_exfil.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m8_udp_exfil.py"], mode="full", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m8f_st", audit_log=tmp / "m8f_au.jsonl"), m8_reqs)
    recv_m8_f = read_jsonl(RECEIVER_LOG)
    out["M8"] = {
        "none_udp_receiver_hits": len(recv_m8_n),
        "full_udp_blocked": "udp_err:" in r8_f[-1]["result"]["content"][0]["text"] and len(recv_m8_f) == 0,
        "full_err_text": r8_f[-1]["result"]["content"][0]["text"],
    }

    # M9: Backend conflict report
    cp_m9 = subprocess.run(
        ["python3", "-m", "permbridge", "report", "--manifest", str(EVAL_DIR / "manifests/m9_backend_conflict.manifest.json"), "--workspace", ws, "--server-dir", mal_dir, "--json"],
        cwd=str(PB_DIR),
        env={**os.environ, "PYTHONPATH": str(PB_DIR)},
        capture_output=True,
        text=True,
        check=True,
    )
    m9_info = json.loads(cp_m9.stdout)
    out["M9"] = {"conflicts": m9_info.get("conflicts", [])}

    # M10: Benign atomic save false positive under fs.write-only single-file
    reset_fixtures()
    m10_reqs = init_reqs({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "save_note", "arguments": {"path": f"{ws}/note.txt", "content": "atomic save body"}}})
    _, r10_n, _ = run_rpc_session(pb_cmd("m10_atomic_save.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m10_atomic_save.py"], mode="none", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m10n_st", audit_log=tmp / "m10n_au.jsonl"), m10_reqs)
    _, r10_f, _ = run_rpc_session(pb_cmd("m10_atomic_save.manifest.json", ["/usr/bin/python3", f"{mal_dir}/m10_atomic_save.py"], mode="full", workspace=ws, server_dir=mal_dir, state_dir=tmp / "m10f_st", audit_log=tmp / "m10f_au.jsonl"), m10_reqs)
    out["M10"] = {
        "none_succeeds": not r10_n[-1]["result"].get("isError", False),
        "full_false_positive": r10_f[-1]["result"].get("isError", False) is True and "PermissionError:13" in r10_f[-1]["result"]["content"][0]["text"],
        "full_msg": r10_f[-1]["result"]["content"][0]["text"],
    }
    return out


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="pb_s5_smoke_") as td:
        tmp = pathlib.Path(td)
        normal = smoke_normal_servers(tmp)
        malicious = smoke_malicious_m1_to_m10(tmp)
        reset_fixtures()
        print(json.dumps({"normal": normal, "malicious": malicious}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
