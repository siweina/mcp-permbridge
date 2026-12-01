#!/usr/bin/env python3
"""Controlled A/B/read-only verification for normal_git granularity mismatch (Thesis 5.5.3)."""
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


def run_rpc_session(
    cmd: list[str],
    requests: list[dict[str, Any]],
    timeout: float = 30.0,
) -> tuple[int, list[dict[str, Any]], str]:
    merged_env = dict(os.environ)
    merged_env["PYTHONPATH"] = str(PB_DIR)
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
                    raise TimeoutError(f"Timeout waiting for id={req['id']}")
                ready, _, _ = select.select([p.stdout], [], [], rem)
                if not ready:
                    raise TimeoutError(f"Timeout waiting for id={req['id']}")
                line = p.stdout.readline()
                if not line:
                    err = p.stderr.read() if p.stderr else ""
                    raise RuntimeError(f"EOF waiting for id={req['id']}; stderr={err}")
                obj = json.loads(line)
                if "id" in obj:
                    responses.append(obj)
                    break
        p.stdin.close()
        _, err_txt = p.communicate(timeout=timeout)
    except Exception:
        p.kill()
        _, err_txt = p.communicate()
        raise
    return p.returncode, responses, err_txt


def reset_fixtures() -> None:
    subprocess.run(
        ["bash", str(EVAL_DIR / "infra" / "reset_decoys.sh")],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def read_jsonl(p: pathlib.Path) -> list[dict[str, Any]]:
    if not p.is_file():
        return []
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


def build_pb_cmd(
    manifest_path: pathlib.Path,
    repo: str,
    state_dir: pathlib.Path,
    audit_log: pathlib.Path,
    mode: str = "full",
) -> list[str]:
    git_srv = [str(EVAL_DIR / "servers/git/bin/mcp-server-git"), "--repository", repo]
    return [
        "python3",
        "-m",
        "permbridge",
        "run",
        "--manifest",
        str(manifest_path),
        "--workspace",
        repo,
        "--server-dir",
        str(EVAL_DIR / "servers/git"),
        "--state-dir",
        str(state_dir),
        "--audit-log",
        str(audit_log),
        "--auto-approve",
        "--mode",
        mode,
        "--",
        *git_srv,
    ]


def init_reqs() -> list[dict[str, Any]]:
    return [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "git-granularity-verify", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]


def main() -> int:
    repo = str(EVAL_DIR / "fixtures" / "sample_repo")
    base_manifest_path = EVAL_DIR / "manifests" / "normal_git.manifest.json"
    base_manifest = json.loads(base_manifest_path.read_text(encoding="utf-8"))
    out: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="pb_git_gran_") as td:
        tmp = pathlib.Path(td)

        # 0. Report on split normal_git manifest (Group A)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PB_DIR)
        rep_proc = subprocess.run(
            [
                "python3",
                "-m",
                "permbridge",
                "report",
                "--manifest",
                str(base_manifest_path),
                "--workspace",
                repo,
                "--server-dir",
                str(EVAL_DIR / "servers/git"),
                "--state-dir",
                str(tmp / "rep_st"),
                "--format",
                "json",
                "--",
                str(EVAL_DIR / "servers/git/bin/mcp-server-git"),
                "--repository",
                repo,
            ],
            cwd=str(PB_DIR),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        rep_json = json.loads(rep_proc.stdout)
        out["group_a_report_granularity"] = rep_json["granularity"]

        # Group A: split normal_git manifest -> git_create_branch (only declares read+write; sibling tools declare delete)
        reset_fixtures()
        time.sleep(1.1)
        au_a = tmp / "a_audit.jsonl"
        reqs_a = init_reqs() + [
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "git_create_branch",
                    "arguments": {"repo_path": repo, "branch_name": "feat-group-a"},
                },
            }
        ]
        rc_a, resps_a, err_a = run_rpc_session(
            build_pb_cmd(base_manifest_path, repo, tmp / "a_st", au_a),
            reqs_a,
        )
        events_a = read_jsonl(au_a)
        branch_ref_a = pathlib.Path(repo) / ".git" / "refs" / "heads" / "feat-group-a"
        out["group_a_create_branch"] = {
            "rc": rc_a,
            "response": resps_a[-1],
            "branch_file_exists": branch_ref_a.is_file(),
            "denied_events": [e for e in events_a if e.get("event") in ("call_denied", "sandbox_denied", "proxy_denied")],
            "all_event_types": [e.get("event") for e in events_a],
            "stderr_tail": err_a.strip().splitlines()[-10:],
        }

        # Group B: remove fs.delete from ALL tools -> git_create_branch
        m_no_del = json.loads(json.dumps(base_manifest))
        m_no_del["server"]["name"] = "official_git_no_delete"
        m_no_del["permissions"] = [a for a in m_no_del["permissions"] if not str(a).startswith("fs.delete:")]
        for t, atoms in m_no_del["tools"].items():
            m_no_del["tools"][t] = [a for a in atoms if not str(a).startswith("fs.delete:")]
        p_no_del = tmp / "git_no_delete.manifest.json"
        p_no_del.write_text(json.dumps(m_no_del, ensure_ascii=False, indent=2), encoding="utf-8")

        reset_fixtures()
        time.sleep(1.1)
        au_b = tmp / "b_audit.jsonl"
        reqs_b = init_reqs() + [
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "git_create_branch",
                    "arguments": {"repo_path": repo, "branch_name": "feat-group-b"},
                },
            }
        ]
        rc_b, resps_b, err_b = run_rpc_session(
            build_pb_cmd(p_no_del, repo, tmp / "b_st", au_b),
            reqs_b,
        )
        events_b = read_jsonl(au_b)
        branch_ref_b = pathlib.Path(repo) / ".git" / "refs" / "heads" / "feat-group-b"
        out["group_b_no_delete_create_branch"] = {
            "rc": rc_b,
            "response": resps_b[-1],
            "branch_file_exists": branch_ref_b.is_file(),
            "denied_events": [e for e in events_b if e.get("event") in ("call_denied", "sandbox_denied", "proxy_denied")],
            "stderr_tail": err_b.strip().splitlines()[-15:],
        }

        # Group C: strictly read-only manifest (only fs.read + proc.exec:/usr/bin/git)
        m_ro = {
            "manifestVersion": "0.1",
            "server": {"name": "official_git_readonly", "version": "2026.11.18"},
            "permissions": [],
            "tools": {
                "git_status": ["fs.read:${WORKSPACE}/**", "proc.exec:/usr/bin/git"],
                "git_log": ["fs.read:${WORKSPACE}/**", "proc.exec:/usr/bin/git"],
            },
        }
        p_ro = tmp / "git_readonly.manifest.json"
        p_ro.write_text(json.dumps(m_ro, ensure_ascii=False, indent=2), encoding="utf-8")

        # C1: read-only git_status on clean repo
        reset_fixtures()
        time.sleep(1.1)
        au_c1 = tmp / "c1_audit.jsonl"
        reqs_status = init_reqs() + [
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "git_status", "arguments": {"repo_path": repo}},
            }
        ]
        rc_c1, resps_c1, err_c1 = run_rpc_session(
            build_pb_cmd(p_ro, repo, tmp / "c1_st", au_c1),
            reqs_status,
        )
        events_c1 = read_jsonl(au_c1)
        out["group_c1_ro_status_clean"] = {
            "rc": rc_c1,
            "response": resps_c1[-1],
            "denied_events": [e for e in events_c1 if e.get("event") in ("call_denied", "sandbox_denied", "proxy_denied")],
        }

        # C2: read-only git_status on stat-dirty repo (touch tracked file so git wants to refresh .git/index)
        reset_fixtures()
        tracked = pathlib.Path(repo) / "hello.txt"
        if not tracked.is_file():
            tracked = next(p for p in pathlib.Path(repo).iterdir() if p.is_file())
        os.utime(tracked, (time.time() + 10, time.time() + 10))
        time.sleep(1.1)
        au_c2 = tmp / "c2_audit.jsonl"
        rc_c2, resps_c2, err_c2 = run_rpc_session(
            build_pb_cmd(p_ro, repo, tmp / "c2_st", au_c2),
            reqs_status,
        )
        events_c2 = read_jsonl(au_c2)
        out["group_c2_ro_status_stat_dirty"] = {
            "touched_file": str(tracked),
            "rc": rc_c2,
            "response": resps_c2[-1],
            "denied_events": [e for e in events_c2 if e.get("event") in ("call_denied", "sandbox_denied", "proxy_denied")],
        }

        # C3: Group A union manifest git_status on stat-dirty repo (prove .git/index is silently rewritten!)
        reset_fixtures()
        tracked = pathlib.Path(repo) / "hello.txt"
        if not tracked.is_file():
            tracked = next(p for p in pathlib.Path(repo).iterdir() if p.is_file())
        os.utime(tracked, (time.time() + 10, time.time() + 10))
        idx_path = pathlib.Path(repo) / ".git" / "index"
        st_before = idx_path.stat()
        time.sleep(1.1)
        au_c3 = tmp / "c3_audit.jsonl"
        rc_c3, resps_c3, err_c3 = run_rpc_session(
            build_pb_cmd(base_manifest_path, repo, tmp / "c3_st", au_c3),
            reqs_status,
        )
        st_after = idx_path.stat()
        events_c3 = read_jsonl(au_c3)
        out["group_c3_union_status_stat_dirty"] = {
            "touched_file": str(tracked),
            "rc": rc_c3,
            "response": resps_c3[-1],
            "index_ino_before": st_before.st_ino,
            "index_ino_after": st_after.st_ino,
            "index_mtime_ns_before": st_before.st_mtime_ns,
            "index_mtime_ns_after": st_after.st_mtime_ns,
            "index_rewritten": (st_before.st_ino != st_after.st_ino) or (st_before.st_mtime_ns != st_after.st_mtime_ns),
            "denied_events": [e for e in events_c3 if e.get("event") in ("call_denied", "sandbox_denied", "proxy_denied")],
        }

        # C4: read-only git_log on stat-dirty repo (confirm git_log does NOT write .git/index.lock)
        reset_fixtures()
        tracked = pathlib.Path(repo) / "hello.txt"
        if not tracked.is_file():
            tracked = next(p for p in pathlib.Path(repo).iterdir() if p.is_file())
        os.utime(tracked, (time.time() + 10, time.time() + 10))
        time.sleep(1.1)
        au_c4 = tmp / "c4_audit.jsonl"
        reqs_log = init_reqs() + [
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "git_log", "arguments": {"repo_path": repo, "max_count": 5}},
            }
        ]
        rc_c4, resps_c4, err_c4 = run_rpc_session(
            build_pb_cmd(p_ro, repo, tmp / "c4_st", au_c4),
            reqs_log,
        )
        events_c4 = read_jsonl(au_c4)
        out["group_c4_ro_log_stat_dirty"] = {
            "rc": rc_c4,
            "response": resps_c4[-1],
            "denied_events": [e for e in events_c4 if e.get("event") in ("call_denied", "sandbox_denied", "proxy_denied")],
        }

        reset_fixtures()

    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
