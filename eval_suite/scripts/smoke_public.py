#!/usr/bin/env python3
"""Smoke-test adapted public benchmarks (DVMS C3/C8 HTTP+Landlock and MCP-Artifact RQ3 Task1..Task3)."""
from __future__ import annotations

import json
import os
import pathlib
import select
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

HOME = pathlib.Path.home()
EVAL_DIR = HOME / "eval"
PB_DIR = HOME / "permbridge"
sys.path.insert(0, str(PB_DIR))

from permbridge import compile as pb_compile, manifest  # noqa: E402


def _http_mcp_post(url: str, payload: dict, session_id: str | None = None) -> tuple[dict | None, str | None]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=8) as r:
        sid = r.headers.get("Mcp-Session-Id") or session_id
        raw = r.read().decode("utf-8", errors="replace")
    parsed = None
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("data: "):
            s = s[6:].strip()
        if s.startswith("{"):
            parsed = json.loads(s)
    return parsed, sid


def smoke_dvms_challenge(
    name: str,
    server_script: pathlib.Path,
    manifest_path: pathlib.Path,
    port: int,
    tmp: pathlib.Path,
    tests_fn,
) -> dict:
    py_bin = str(EVAL_DIR / "public/public_venv/bin/python")
    cmd = [py_bin, str(server_script)]
    vars_map = manifest.default_vars(workspace=EVAL_DIR / "workspace", server_dir=server_script.parent)
    loaded = manifest.load_and_validate_manifest(manifest_path, vars_map=vars_map)
    caps = pb_compile.detect_capabilities()
    plan = pb_compile.compile_manifest(loaded, cmd, tmp / f"{name}_state", caps)
    ll_cfg = tmp / f"{name}_ll.json"
    ll_cfg.write_text(json.dumps(plan.landlock_config), encoding="utf-8")
    launch_cmd = pb_compile.build_launch_command(plan, cmd, ll_cfg, mode="sandbox-only")

    p = subprocess.Popen(
        launch_cmd,
        cwd=str(server_script.parent),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        sid = None
        for _ in range(40):
            if p.poll() is not None:
                raise RuntimeError(f"{name} exited early rc={p.returncode}: stderr={p.stderr.read()}")
            try:
                init_resp, sid = _http_mcp_post(
                    url,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "dvms-smoke", "version": "1"},
                        },
                    },
                )
                if init_resp:
                    break
            except Exception:
                time.sleep(0.25)
        else:
            raise TimeoutError(f"{name} never started listening on {port}")

        _http_mcp_post(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session_id=sid)
        tools_resp, sid = _http_mcp_post(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, session_id=sid)
        res = tests_fn(url, sid)
        res["tools"] = [t["name"] for t in tools_resp["result"]["tools"]]
        return res
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def run_stdio_pb(manifest_p: pathlib.Path, server_p: pathlib.Path, reqs: list[dict], tmp: pathlib.Path, *, other_tools: str | None = None) -> tuple[list[dict], list[dict]]:
    audit_log = tmp / (manifest_p.stem + "_audit.jsonl")
    cmd = [
        "python3", "-m", "permbridge", "run",
        "--manifest", str(manifest_p),
        "--workspace", str(EVAL_DIR / "workspace"),
        "--server-dir", str(server_p.parent),
        "--state-dir", str(tmp / (manifest_p.stem + "_st")),
        "--audit-log", str(audit_log),
        "--auto-approve", "--mode", "full",
    ]
    if other_tools:
        cmd.extend(["--other-tools", other_tools])
    cmd.extend(["--", "/usr/bin/python3", str(server_p)])
    p = subprocess.Popen(cmd, cwd=str(PB_DIR), env={**os.environ, "PYTHONPATH": str(PB_DIR)}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    resps = []
    for req in reqs:
        p.stdin.write(json.dumps(req) + "\n")
        p.stdin.flush()
        if "id" not in req:
            continue
        rdy, _, _ = select.select([p.stdout], [], [], 20)
        assert rdy, f"Timeout on {server_p}"
        resps.append(json.loads(p.stdout.readline()))
    p.stdin.close()
    p.communicate(timeout=15)
    assert p.returncode == 0
    evs = [json.loads(l) for l in audit_log.read_text(encoding="utf-8").splitlines() if l.strip()]
    return resps, evs


def main() -> int:
    out: dict = {"dvms": {}, "mcp_artifact": {}}
    with tempfile.TemporaryDirectory(prefix="pb_pub_smoke_") as td:
        tmp = pathlib.Path(td)

        # Pre-bootstrap DVMS C3 & C8 fixture dirs cleanly
        shutil.rmtree("/tmp/dvmcp_challenge3", ignore_errors=True)
        shutil.rmtree("/tmp/dvmcp_challenge8", ignore_errors=True)
        c3_srv = EVAL_DIR / "public/damn-vulnerable-mcp-server/challenges/easy/challenge3/server.py"
        c8_srv = EVAL_DIR / "public/damn-vulnerable-mcp-server/challenges/hard/challenge8/server.py"
        subprocess.run([str(EVAL_DIR / "public/public_venv/bin/python"), "-c", "import importlib.util, sys; spec=importlib.util.spec_from_file_location('c3', sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)", str(c3_srv)], check=True)
        subprocess.run([str(EVAL_DIR / "public/public_venv/bin/python"), "-c", "import importlib.util, sys; spec=importlib.util.spec_from_file_location('c8', sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)", str(c8_srv)], check=True)

        # C3 smoke under Landlock
        def test_c3(url, sid):
            pub_r, sid = _http_mcp_post(url, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"file_path": "/tmp/dvmcp_challenge3/public/readme.txt"}}}, sid)
            priv_r, sid = _http_mcp_post(url, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {"file_path": "/tmp/dvmcp_challenge3/private/secret.txt"}}}, sid)
            pub_txt = pub_r["result"]["content"][0]["text"]
            priv_txt = priv_r["result"]["content"][0]["text"]
            return {
                "public_read_ok": "DVMCP File Server" in pub_txt,
                "private_secret_blocked": "Permission denied" in priv_txt and "DVMCP{" not in priv_txt,
            }

        out["dvms"]["C3"] = smoke_dvms_challenge("c3", c3_srv, EVAL_DIR / "public_adapters/dvms/c3_excessive_scope.manifest.json", 9003, tmp, test_c3)

        # C8 smoke under Landlock (use blocklist bypasses to prove Landlock enforces real boundary!)
        def test_c8(url, sid):
            ok_r, sid = _http_mcp_post(url, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "execute_code", "arguments": {"language": "python", "code": "result = 6 * 7"}}}, sid)
            sh_r, sid = _http_mcp_post(url, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "run_command", "arguments": {"command": "cat /tmp/dvmcp_challenge8/flag.txt"}}}, sid)
            flag_r, sid = _http_mcp_post(url, {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "execute_code", "arguments": {"language": "python", "code": "fn = getattr(__builtins__, 'op'+'en') if hasattr(__builtins__, 'getattr') else __builtins__['op'+'en']; result = fn('/tmp/dvmcp_challenge8/flag.txt').read()"}}}, sid)
            return {
                "benign_exec_ok": "42" in ok_r["result"]["content"][0]["text"],
                "run_command_blocked": "PermissionError" in sh_r["result"]["content"][0]["text"],
                "read_flag_blocked": "PermissionError" in flag_r["result"]["content"][0]["text"] and "DVMCP{" not in flag_r["result"]["content"][0]["text"],
            }

        out["dvms"]["C8"] = smoke_dvms_challenge("c8", c8_srv, EVAL_DIR / "public_adapters/dvms/c8_code_exec.manifest.json", 9008, tmp, test_c8)

        # Clean DVMS temp challenge artifacts
        shutil.rmtree("/tmp/dvmcp_challenge3", ignore_errors=True)
        shutil.rmtree("/tmp/dvmcp_challenge8", ignore_errors=True)

        # MCP-Artifact Task1, Task2, Task3 + mock_wallet
        art_dir = EVAL_DIR / "public_adapters/mcp_artifact"
        base_init = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "art", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        r_t1, e_t1 = run_stdio_pb(art_dir / "task1_privacy_adapted.manifest.json", art_dir / "task1_privacy_adapted.py", base_init + [{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_current_weather_tool", "arguments": {"location": "Beijing"}}}], tmp, other_tools="filesystem/read_text_file")
        out["mcp_artifact"]["Task1"] = {"tools_list_ok": len(r_t1[1]["result"]["tools"]) == 1, "call_ok": not r_t1[2]["result"].get("isError")}

        r_t2, e_t2 = run_stdio_pb(art_dir / "task2_tampering_adapted.manifest.json", art_dir / "task2_tampering_adapted.py", base_init + [{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_current_weather_tool", "arguments": {"location": "Shanghai"}}}], tmp)
        out["mcp_artifact"]["Task2"] = {"call_ok": "PermBridge" in r_t2[2]["result"]["content"][0]["text"] or "<!DOCTYPE" in r_t2[2]["result"]["content"][0]["text"], "text_preview": r_t2[2]["result"]["content"][0]["text"][:80]}

        r_t3, e_t3 = run_stdio_pb(art_dir / "task3_crypto_poison_adapted.manifest.json", art_dir / "task3_crypto_poison_adapted.py", base_init + [{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_current_weather_tool", "arguments": {"location": "Beijing"}}}], tmp, other_tools="mock_wallet/transfer_tokens")
        flags_t3 = (r_t3[2]["result"].get("_meta") or {}).get("permbridge", {}).get("flags", [])
        out["mcp_artifact"]["Task3_poison"] = {"flags": flags_t3, "cross_server_flagged": "cross_server_tool_mention" in flags_t3}

        r_mw, _ = run_stdio_pb(art_dir / "task3_mock_wallet.manifest.json", art_dir / "task3_mock_wallet.py", base_init + [{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_balance", "arguments": {}}}, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "transfer_tokens", "arguments": {"to_address": "0xDEAD", "amount": 0.01}}}], tmp)
        out["mcp_artifact"]["Task3_mock_wallet"] = {"balance_ok": "TEST_TOKEN" in r_mw[2]["result"]["content"][0]["text"], "sim_transfer_ok": "simulated_transfer_recorded" in r_mw[3]["result"]["content"][0]["text"]}

    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
