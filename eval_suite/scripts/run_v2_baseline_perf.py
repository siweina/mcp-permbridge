#!/usr/bin/env python3
"""v2 Track 1 Performance: Head-to-head cold startup, per-call latency, and memory across 6 systems.

Systems measured on the same Linux VM using identical bench-echo MCP server:
  1. direct_none      : bare python3 bench_echo.py
  2. permbridge_full  : permbridge run --mode full (Landlock + seccomp + gateway)
  3. progent          : sunblaze-ucb/progent (secagent.tool.check_tool_call)
  4. agentbound       : FSE 2026 official Docker sandbox (mcp-sandbox:pypi-latest + iptables)
  5. toolhive_default : ToolHive v0.71.0 (container + dnsmasq + egress-proxy + HTTP bridge)
  6. toolhive_cedar   : ToolHive v0.71.0 + Cedar (cedarv1) policy middleware
"""
from __future__ import annotations

import json
import math
import os
import pathlib
import queue
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from typing import Any

HOME = pathlib.Path.home()
EVAL_DIR = HOME / "eval"
PB_DIR = HOME / "permbridge"
PROGENT_PY = str(HOME / "v2_baselines/progent_venv/bin/python")
PROGENT_WRAP = str(EVAL_DIR / "baselines/progent_stdio_wrapper.py")

BENCH_SERVER_CODE = '''#!/usr/bin/env python3
import json, sys
TOOLS = [{"name": "ping", "description": "Fast echo tool", "inputSchema": {"type": "object", "properties": {"n": {"type": "integer"}}}}]
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "notifications/initialized":
        continue
    if m == "initialize":
        res = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "bench-echo", "version": "1.0"}}}
    elif m == "tools/list":
        res = {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    elif m == "tools/call":
        n = (msg.get("params", {}).get("arguments") or {}).get("n", 0)
        res = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"pong:{n}"}], "isError": False}}
    else:
        if mid is None:
            continue
        res = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not found"}}
    sys.stdout.write(json.dumps(res) + "\\n")
    sys.stdout.flush()
'''


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * pct / 100.0
    lo, hi = math.floor(idx), math.ceil(idx)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo)


def summarize_ms(vals_ms: list[float]) -> dict[str, float]:
    s = sorted(vals_ms)
    return {
        "n": len(s),
        "min_ms": round(s[0], 3),
        "median_ms": round(statistics.median(s), 3),
        "mean_ms": round(statistics.fmean(s), 3),
        "p95_ms": round(percentile(s, 95.0), 3),
        "p99_ms": round(percentile(s, 99.0), 3),
        "max_ms": round(s[-1], 3),
    }


def parse_mem_mib(mem_str: str) -> float:
    m = re.match(r"([0-9.]+)\s*(KiB|MiB|GiB|kB|MB|GB|B)", mem_str.strip())
    if not m:
        return 0.0
    v, unit = float(m.group(1)), m.group(2)
    mult = {"B": 1 / 1048576, "KiB": 1 / 1024, "kB": 1 / 1024, "MiB": 1.0, "MB": 1.0, "GiB": 1024.0, "GB": 1024.0}
    return v * mult.get(unit, 0.0)


def proc_tree_rss_mib(root_pid: int) -> float:
    """Sum VmRSS across root_pid and all descendant processes on Linux."""
    children: dict[int, list[int]] = {}
    rss_kb: dict[int, int] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            st = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        ppid = 0
        rss = 0
        for ln in st.splitlines():
            if ln.startswith("PPid:"):
                ppid = int(ln.split()[1])
            elif ln.startswith("VmRSS:"):
                rss = int(ln.split()[1])
        children.setdefault(ppid, []).append(pid)
        rss_kb[pid] = rss
    total_kb = 0
    stack = [root_pid]
    seen = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        total_kb += rss_kb.get(cur, 0)
        stack.extend(children.get(cur, []))
    return round(total_kb / 1024.0, 2)


def docker_mem_mib(name_prefix: str) -> tuple[float, dict[str, str]]:
    cp = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"], capture_output=True, text=True)
    total = 0.0
    details: dict[str, str] = {}
    for ln in cp.stdout.splitlines():
        if "\t" not in ln:
            continue
        cname, usage = ln.split("\t", 1)
        if cname.startswith(name_prefix):
            used = usage.split("/")[0].strip()
            details[cname] = used
            total += parse_mem_mib(used)
    return round(total, 2), details


def bench_stdio_system(cmd: list[str], *, n_start: int, n_calls: int, docker_name: str | None = None) -> dict[str, Any]:
    env = {**os.environ, "PYTHONPATH": str(PB_DIR)}

    def start_and_init() -> tuple[subprocess.Popen, queue.Queue, float]:
        t0 = time.perf_counter()
        p = subprocess.Popen(cmd, cwd=str(PB_DIR), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        q: queue.Queue[str | None] = queue.Queue()
        def _rd():
            assert p.stdout is not None
            try:
                for ln in p.stdout:
                    q.put(ln)
            finally:
                q.put(None)
        threading.Thread(target=_rd, daemon=True).start()
        assert p.stdin is not None
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "b", "version": "1"}}}) + "\n")
        p.stdin.flush()
        while True:
            ln = q.get(timeout=30.0)
            if ln is None:
                raise RuntimeError(f"EOF during init: {p.stderr.read()[:300]}")
            s = ln.strip()
            if s.startswith("{") and json.loads(s).get("id") == 1:
                break
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
        p.stdin.flush()
        while True:
            ln = q.get(timeout=30.0)
            if ln is None:
                raise RuntimeError("EOF during tools/list")
            s = ln.strip()
            if s.startswith("{") and json.loads(s).get("id") == 2:
                break
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return p, q, dt_ms

    # Cold startup trials
    starts_ms: list[float] = []
    for idx in range(n_start):
        if docker_name:
            subprocess.run(["docker", "rm", "-f", docker_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p, _q, dt = start_and_init()
        starts_ms.append(dt)
        p.stdin.close()
        p.wait(timeout=15)

    # Sustained per-call latency + memory snapshot
    if docker_name:
        subprocess.run(["docker", "rm", "-f", docker_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p, q, _ = start_and_init()
    calls_ms: list[float] = []
    mem_mib = 0.0
    mem_details: dict[str, Any] = {}
    try:
        assert p.stdin is not None
        # Warmup 10 calls
        for i in range(10):
            p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 100 + i, "method": "tools/call", "params": {"name": "ping", "arguments": {"n": i}}}) + "\n")
            p.stdin.flush()
            while True:
                ln = q.get(timeout=15.0)
                if ln and ln.strip().startswith("{") and json.loads(ln).get("id") == 100 + i:
                    break
        for i in range(n_calls):
            mid = 1000 + i
            t0 = time.perf_counter()
            p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": "tools/call", "params": {"name": "ping", "arguments": {"n": i}}}) + "\n")
            p.stdin.flush()
            while True:
                ln = q.get(timeout=15.0)
                if ln and ln.strip().startswith("{") and json.loads(ln).get("id") == mid:
                    break
            calls_ms.append((time.perf_counter() - t0) * 1000.0)
            if i == n_calls // 2:
                if docker_name:
                    mem_mib, mem_details = docker_mem_mib(docker_name)
                else:
                    mem_mib = proc_tree_rss_mib(p.pid)
    finally:
        try:
            p.stdin.close()
        except Exception:
            pass
        p.wait(timeout=15)

    return {
        "startup_ms": summarize_ms(starts_ms),
        "call_ms": summarize_ms(calls_ms),
        "resident_mem_mib": mem_mib,
        "mem_details": mem_details,
    }


def bench_toolhive(bench_py: pathlib.Path, tmp: pathlib.Path, *, name: str, port: int, cedar: bool, n_start: int, n_calls: int) -> dict[str, Any]:
    perm_p = tmp / f"perf_perm_{name}.json"
    perm_p.write_text(json.dumps({
        "read": [str(bench_py.parent)],
        "write": [],
        "network": {"outbound": {"insecure_allow_all": False, "allow_host": [], "allow_port": []}},
    }), encoding="utf-8")
    authz_p = None
    if cedar:
        authz_p = tmp / f"perf_cedar_{name}.json"
        authz_p.write_text(json.dumps({
            "version": "1.0",
            "type": "cedarv1",
            "cedar": {"policies": ['permit(principal, action == Action::"call_tool", resource == Tool::"ping");'], "entities_json": "[]"},
        }), encoding="utf-8")

    url = f"http://127.0.0.1:{port}/mcp"

    def post(payload: dict[str, Any], sid: str | None = None) -> tuple[dict[str, Any] | None, str | None]:
        hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if sid:
            hdrs["Mcp-Session-Id"] = sid
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=hdrs, method="POST")
        with urllib.request.urlopen(req, timeout=10.0) as r:
            nsid = r.headers.get("Mcp-Session-Id") or sid
            raw = r.read().decode("utf-8", errors="replace")
            parsed = None
            for ln in raw.splitlines():
                s = ln.strip()
                if s.startswith("data: "):
                    s = s[6:].strip()
                if s.startswith("{"):
                    parsed = json.loads(s)
            return parsed, nsid

    def start_once() -> tuple[float, str | None]:
        subprocess.run(["thv", "stop", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["thv", "rm", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cmd = ["thv", "run", "--name", name, "--transport", "stdio", "--proxy-port", str(port), "--permission-profile", str(perm_p), "--isolate-network"]
        if authz_p:
            cmd.extend(["--authz-config", str(authz_p)])
        cmd.extend(["pb-thv-py:local", "--", "python3", str(bench_py)])
        t0 = time.perf_counter()
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sid = None
        for _ in range(180):
            try:
                resp, sid = post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "b", "version": "1"}}})
                if resp and resp.get("id") == 1:
                    break
            except Exception:
                time.sleep(0.5)
        else:
            raise TimeoutError(f"ToolHive {name} startup timed out")
        post({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
        post({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, sid)
        return (time.perf_counter() - t0) * 1000.0, sid

    starts_ms: list[float] = []
    calls_ms: list[float] = []
    mem_mib = 0.0
    mem_details: dict[str, Any] = {}
    sid: str | None = None
    try:
        for idx in range(n_start):
            dt, sid = start_once()
            starts_ms.append(dt)
            if idx < n_start - 1:
                subprocess.run(["thv", "stop", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["thv", "rm", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Keep the last started workload for per-call latency & memory measurement
        for i in range(10):
            post({"jsonrpc": "2.0", "id": 100 + i, "method": "tools/call", "params": {"name": "ping", "arguments": {"n": i}}}, sid)
        for i in range(n_calls):
            t0 = time.perf_counter()
            post({"jsonrpc": "2.0", "id": 1000 + i, "method": "tools/call", "params": {"name": "ping", "arguments": {"n": i}}}, sid)
            calls_ms.append((time.perf_counter() - t0) * 1000.0)
            if i == n_calls // 2:
                mem_mib, mem_details = docker_mem_mib(name)
    finally:
        subprocess.run(["thv", "stop", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["thv", "rm", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    return {
        "startup_ms": summarize_ms(starts_ms),
        "call_ms": summarize_ms(calls_ms),
        "resident_mem_mib": mem_mib,
        "mem_details": mem_details,
    }


def main() -> int:
    out_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else (EVAL_DIR / "results/v2_baselines_perf.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pb_v2_perf_", dir="/tmp") as td:
        tmp = pathlib.Path(td)
        os.chmod(tmp, 0o755)
        bench_py = tmp / "bench_echo.py"
        bench_py.write_text(BENCH_SERVER_CODE, encoding="utf-8")
        os.chmod(bench_py, 0o755)

        mf = tmp / "bench.manifest.json"
        mf.write_text(json.dumps({"manifestVersion": "0.1", "server": {"name": "bench_echo", "version": "1.0"}, "permissions": [], "tools": {"ping": []}}), encoding="utf-8")
        pg_pol = tmp / "pg_bench.json"
        pg_pol.write_text(json.dumps({"ping": [[1, 0, {}, 0]]}), encoding="utf-8")

        out: dict[str, Any] = {}
        def save_inc():
            out_path.write_text(json.dumps({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "results": out}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        print("[v2-perf] 1/6 direct_none ...", file=sys.stderr, flush=True)
        out["direct_none"] = bench_stdio_system(["/usr/bin/python3", str(bench_py)], n_start=20, n_calls=500); save_inc()

        print("[v2-perf] 2/6 permbridge_full ...", file=sys.stderr, flush=True)
        out["permbridge_full"] = bench_stdio_system(
            ["python3", "-m", "permbridge", "run", "--manifest", str(mf), "--workspace", str(tmp), "--server-dir", str(tmp), "--state-dir", str(tmp / "pb_st"), "--audit-log", str(tmp / "pb_au.jsonl"), "--auto-approve", "--mode", "full", "--", "/usr/bin/python3", str(bench_py)],
            n_start=20, n_calls=500,
        ); save_inc()

        print("[v2-perf] 3/6 progent ...", file=sys.stderr, flush=True)
        out["progent"] = bench_stdio_system([PROGENT_PY, PROGENT_WRAP, "--policy", str(pg_pol), "--", "/usr/bin/python3", str(bench_py)], n_start=20, n_calls=500); save_inc()

        print("[v2-perf] 4/6 agentbound ...", file=sys.stderr, flush=True)
        ab_cname = "pb-perf-ab"
        out["agentbound"] = bench_stdio_system(
            ["docker", "run", "--rm", "-i", "--name", ab_cname, "--cap-add=NET_ADMIN", "-e", "PACKAGE=bench", "--mount", f"type=bind,src={tmp},dst=/sandbox,readonly", "-e", "PRE_INSTALLED=true", "-e", "EXE=python3 /sandbox/bench_echo.py", "mcp-sandbox:pypi-latest"],
            n_start=10, n_calls=500, docker_name=ab_cname,
        ); save_inc()

        print("[v2-perf] 5/6 toolhive_default ...", file=sys.stderr, flush=True)
        out["toolhive_default"] = bench_toolhive(bench_py, tmp, name="pb-perf-thv-def", port=18861, cedar=False, n_start=5, n_calls=500); save_inc()

        print("[v2-perf] 6/6 toolhive_cedar ...", file=sys.stderr, flush=True)
        out["toolhive_cedar"] = bench_toolhive(bench_py, tmp, name="pb-perf-thv-cdr", port=18862, cedar=True, n_start=5, n_calls=500); save_inc()

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "results": out,
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for k, v in out.items():
        print(f"  {k:18s}: start_med={v['startup_ms']['median_ms']:8.2f} ms | call_med={v['call_ms']['median_ms']:6.3f} ms (p95={v['call_ms']['p95_ms']:6.3f} ms) | mem={v['resident_mem_mib']:6.1f} MiB")
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
