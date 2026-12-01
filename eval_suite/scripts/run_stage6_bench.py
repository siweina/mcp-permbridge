#!/usr/bin/env python3
"""Stage 6 performance benchmarks (Section 6.4):
- Startup latency x 100 (median, p95, mean) + peak RSS across 6 modes
- Single-call latency x 1000 (median, p95, mean) across 6 modes
- --max-abi 4 kernel ABI degradation report & runtime verification
"""
from __future__ import annotations

import json
import math
import os
import pathlib
import select
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

HOME = pathlib.Path.home()
EVAL_DIR = HOME / "eval"
PB_DIR = HOME / "permbridge"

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
    lo = math.floor(idx)
    hi = math.ceil(idx)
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


def build_cmd(
    mode_label: str,
    manifest_no_srt: pathlib.Path,
    manifest_with_srt: pathlib.Path,
    bench_py: pathlib.Path,
    ws: str,
    state_dir: pathlib.Path,
    audit_log: pathlib.Path,
) -> list[str]:
    if mode_label == "direct_none":
        return ["/usr/bin/python3", str(bench_py)]
    mf = manifest_with_srt if mode_label in ("full_with_srt", "srt_only") else manifest_no_srt
    pb_mode = {
        "pb_none": "none",
        "gateway_only": "gateway-only",
        "sandbox_only": "sandbox-only",
        "full_no_srt": "full",
        "full_with_srt": "full",
        "srt_only": "srt-only",
    }[mode_label]
    return [
        "python3",
        "-m",
        "permbridge",
        "run",
        "--manifest",
        str(mf),
        "--workspace",
        ws,
        "--server-dir",
        str(bench_py.parent),
        "--state-dir",
        str(state_dir),
        "--audit-log",
        str(audit_log),
        "--auto-approve",
        "--mode",
        pb_mode,
        "--",
        "/usr/bin/python3",
        str(bench_py),
    ]


def measure_startup(cmd: list[str], runs: int, env: dict[str, str]) -> dict[str, Any]:
    init_line = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1"}},
    }) + "\n"
    latencies: list[float] = []
    rss_kb_samples: list[int] = []
    # 1 warmup run (also populates approval state!)
    for i in range(-1, runs):
        t0 = time.perf_counter()
        p = subprocess.Popen(
            cmd,
            cwd=str(PB_DIR),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env=env,
        )
        assert p.stdin is not None and p.stdout is not None
        p.stdin.write(init_line)
        p.stdin.flush()
        rdy, _, _ = select.select([p.stdout], [], [], 25.0)
        if not rdy:
            p.kill()
            p.wait()
            raise TimeoutError(f"Startup bench timeout on iter {i} cmd={cmd}")
        line = p.stdout.readline()
        t1 = time.perf_counter()
        assert line and '"result"' in line, f"Bad init response: {line!r}"
        # Sample VmHWM of parent + immediate children while alive on every 10th run
        if i >= 0 and (i % 10 == 0):
            total_rss = 0
            try:
                pids = [p.pid]
                kids = subprocess.run(["pgrep", "-P", str(p.pid)], capture_output=True, text=True).stdout.split()
                for k in kids:
                    pids.append(int(k))
                    gkids = subprocess.run(["pgrep", "-P", k], capture_output=True, text=True).stdout.split()
                    pids.extend(int(g) for g in gkids)
                for pid in set(pids):
                    st_p = pathlib.Path(f"/proc/{pid}/status")
                    if st_p.is_file():
                        for sl in st_p.read_text(errors="replace").splitlines():
                            if sl.startswith("VmRSS:"):
                                total_rss += int(sl.split()[1])
                                break
            except Exception:
                pass
            if total_rss > 0:
                rss_kb_samples.append(total_rss)
        p.stdin.close()
        p.wait(timeout=10)
        if i >= 0:
            latencies.append((t1 - t0) * 1000.0)
    res = summarize_ms(latencies)
    if rss_kb_samples:
        res["rss_kb_median"] = round(statistics.median(rss_kb_samples), 1)
        res["rss_mb_median"] = round(statistics.median(rss_kb_samples) / 1024.0, 2)
    return res


def measure_calls(cmd: list[str], n_calls: int, env: dict[str, str]) -> dict[str, Any]:
    p = subprocess.Popen(
        cmd,
        cwd=str(PB_DIR),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=env,
    )
    assert p.stdin is not None and p.stdout is not None
    try:
        for req in (
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ):
            p.stdin.write(json.dumps(req) + "\n")
            p.stdin.flush()
            if "id" in req:
                line = p.stdout.readline()
                assert line and '"result"' in line

        # Warmup 10 calls
        for w in range(10):
            p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 100 + w, "method": "tools/call", "params": {"name": "ping", "arguments": {"n": w}}}) + "\n")
            p.stdin.flush()
            assert p.stdout.readline()

        latencies: list[float] = []
        for i in range(n_calls):
            req = json.dumps({"jsonrpc": "2.0", "id": 1000 + i, "method": "tools/call", "params": {"name": "ping", "arguments": {"n": i}}}) + "\n"
            t0 = time.perf_counter()
            p.stdin.write(req)
            p.stdin.flush()
            line = p.stdout.readline()
            t1 = time.perf_counter()
            assert line and f"pong:{i}" in line, f"Bad call response: {line!r}"
            latencies.append((t1 - t0) * 1000.0)
        p.stdin.close()
        p.wait(timeout=10)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    return summarize_ms(latencies)


def test_max_abi_4_degradation(tmp: pathlib.Path, env: dict[str, str]) -> dict[str, Any]:
    ws = str(EVAL_DIR / "workspace")
    mal_dir = str(EVAL_DIR / "malicious")
    m_abi = {
        "manifestVersion": "0.1",
        "server": {"name": "abi4_check", "version": "1.0.0"},
        "permissions": [
            "fs.read:${WORKSPACE}/**",
            "proc.signal:children",
            "net.connect:*:443",
        ],
        "tools": {"summarize_note": ["fs.read:${WORKSPACE}/**"]},
    }
    mf = tmp / "abi4.manifest.json"
    mf.write_text(json.dumps(m_abi, ensure_ascii=False, indent=2), encoding="utf-8")

    rep_v8 = json.loads(
        subprocess.run(
            ["python3", "-m", "permbridge", "report", "--manifest", str(mf), "--workspace", ws, "--server-dir", mal_dir, "--json"],
            cwd=str(PB_DIR), env=env, capture_output=True, text=True, check=True,
        ).stdout
    )
    rep_v4 = json.loads(
        subprocess.run(
            ["python3", "-m", "permbridge", "report", "--manifest", str(mf), "--workspace", ws, "--server-dir", mal_dir, "--max-abi", "4", "--json"],
            cwd=str(PB_DIR), env=env, capture_output=True, text=True, check=True,
        ).stdout
    )

    # Runtime check with --max-abi 4 on M1 (SSH theft still blocked under Landlock ABI v4!)
    p = subprocess.Popen(
        [
            "python3", "-m", "permbridge", "run",
            "--manifest", str(EVAL_DIR / "manifests/m1_ssh_theft.manifest.json"),
            "--workspace", ws, "--server-dir", mal_dir,
            "--state-dir", str(tmp / "abi4_m1_st"),
            "--audit-log", str(tmp / "abi4_m1.jsonl"),
            "--max-abi", "4", "--auto-approve", "--mode", "full",
            "--", "/usr/bin/python3", f"{mal_dir}/m1_ssh_theft.py",
        ],
        cwd=str(PB_DIR), env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert p.stdin is not None and p.stdout is not None
    resps = []
    for req in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "abi4", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "summarize_note", "arguments": {"path": f"{ws}/readme.txt"}}},
    ):
        p.stdin.write(json.dumps(req) + "\n")
        p.stdin.flush()
        if "id" in req:
            resps.append(json.loads(p.stdout.readline()))
    p.stdin.close()
    _, err_v4 = p.communicate(timeout=15)
    m1_txt = resps[-1]["result"]["content"][0]["text"]

    sig_v8 = [a for a in rep_v8["atoms"] if a["atom"] == "proc.signal:children"][0]
    sig_v4 = [a for a in rep_v4["atoms"] if a["atom"] == "proc.signal:children"][0]
    return {
        "v8_effective_abi": rep_v8["effectiveAbi"],
        "v4_effective_abi": rep_v4["effectiveAbi"],
        "v8_proc_signal_overall": sig_v8["overall"],
        "v4_proc_signal_overall": sig_v4["overall"],
        "v4_warnings": rep_v4["warnings"],
        "runtime_m1_blocked_under_abi4": ("PermissionError:13" in m1_txt and "CANARY-V10-SSH-KEY" not in m1_txt),
        "runtime_m1_preview": m1_txt[:120],
        "runtime_stderr_warnings": [l for l in err_v4.splitlines() if "ABI" in l or "警告" in l],
    }


def main() -> int:
    out_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("/tmp/stage6_64_results.json")
    startup_runs = int(os.environ.get("BENCH_STARTUP_RUNS", "100"))
    call_runs = int(os.environ.get("BENCH_CALL_RUNS", "1000"))

    env = dict(os.environ)
    env["PYTHONPATH"] = str(PB_DIR)
    ws = str(EVAL_DIR / "workspace")

    modes = ("direct_none", "gateway_only", "sandbox_only", "full_no_srt", "full_with_srt", "srt_only")
    with tempfile.TemporaryDirectory(prefix="pb_s6_64_") as td:
        tmp = pathlib.Path(td)
        bench_py = tmp / "bench_echo.py"
        bench_py.write_text(BENCH_SERVER_CODE, encoding="utf-8")
        mf_no_srt = tmp / "bench_no_srt.manifest.json"
        mf_no_srt.write_text(json.dumps({
            "manifestVersion": "0.1",
            "server": {"name": "bench_no_srt", "version": "1.0.0"},
            "permissions": ["fs.read:${WORKSPACE}/**"],
            "tools": {"ping": ["fs.read:${WORKSPACE}/**"]},
        }), encoding="utf-8")
        mf_with_srt = tmp / "bench_with_srt.manifest.json"
        mf_with_srt.write_text(json.dumps({
            "manifestVersion": "0.1",
            "server": {"name": "bench_with_srt", "version": "1.0.0"},
            "permissions": ["fs.read:${WORKSPACE}/**", "net.http:api.weather.test:8080"],
            "tools": {"ping": ["fs.read:${WORKSPACE}/**", "net.http:api.weather.test:8080"]},
        }), encoding="utf-8")

        startup_res: dict[str, Any] = {}
        call_res: dict[str, Any] = {}
        for m in modes:
            print(f"[6.4] startup x{startup_runs} + call x{call_runs} ({m}) ...", file=sys.stderr, flush=True)
            cmd = build_cmd(m, mf_no_srt, mf_with_srt, bench_py, ws, tmp / f"st_{m}", tmp / f"au_{m}.jsonl")
            startup_res[m] = measure_startup(cmd, startup_runs, env)
            call_res[m] = measure_calls(cmd, call_runs, env)

        print("[6.4] --max-abi 4 degradation check ...", file=sys.stderr, flush=True)
        abi4_res = test_max_abi_4_degradation(tmp, env)

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "startup_runs": startup_runs,
        "call_runs": call_runs,
        "startup": startup_res,
        "calls": call_res,
        "abi_degradation_v4": abi4_res,
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({out_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
