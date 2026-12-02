"""JSONL audit logger, Landlock kernel audit (1423/1424) parser, and srt proxy denial detector."""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import re
import subprocess
import threading
from typing import Any, Iterable, Mapping

_RE_AUDIT_ID = re.compile(r"audit\((\d+(?:\.\d+)?):(\d+)\)")
_RE_UNKNOWN_1423 = re.compile(r"\btype=(?:UNKNOWN\[1423\]|1423\b|LANDLOCK_ACCESS\b)")
_RE_UNKNOWN_1424 = re.compile(r"\btype=(?:UNKNOWN\[1424\]|1424\b|LANDLOCK_DOMAIN\b)")
_RE_SYSCALL = re.compile(r"\btype=SYSCALL\b")
_RE_DOMAIN = re.compile(r"\bdomain=([0-9a-fA-F]+)")
_RE_BLOCKERS = re.compile(r"\bblockers=([^\s]+)")
_RE_PATH = re.compile(r'\bpath="([^"]*)"')
_RE_PORT = re.compile(r"\bport=(\d+)")
_RE_DADDR = re.compile(r"\bdaddr=([^\s]+)")
_RE_PID = re.compile(r"\bpid=(\d+)")
_RE_EXE = re.compile(r'\bexe="([^"]*)"')
_RE_COMM = re.compile(r'\bcomm="([^"]*)"')

_RE_PROXY_HOST_PORT = re.compile(
    r"(?:tunnel\s+to\s+|https?://|Host:\s*)([A-Za-z0-9._\-\[\]:]+?)(?::(\d+))?(?:[/\s\"')>]|$)",
    re.I,
)


def now_iso() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


class AuditLogger:
    """Thread-safe JSON Lines audit log writer matching Chapter 5 section 5.6.2."""

    def __init__(self, log_path: str | os.PathLike | None, server_name: str):
        self.log_path = pathlib.Path(os.fspath(log_path)) if log_path is not None else None
        self.server_name = server_name
        self._lock = threading.Lock()
        self.events: list[dict[str, Any]] = []
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, layer: str, event: str, **fields: Any) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "t": now_iso(),
            "server": self.server_name,
            "layer": layer,
            "event": event,
        }
        for k, v in fields.items():
            if v is not None:
                rec[k] = v
        line = json.dumps(rec, ensure_ascii=False)
        with self._lock:
            self.events.append(rec)
            if self.log_path is not None:
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
                    f.flush()
        return rec

    def log_approval(self, choice: str, atoms: list[str], kind: str = "install") -> dict[str, Any]:
        return self.log("permbridge", "approval", kind=kind, choice=choice, atoms=atoms)

    def log_tool_hidden(self, tool: str, reason: str, detail: str | None = None) -> dict[str, Any]:
        return self.log("A", "tool_hidden", tool=tool, reason=reason, detail=detail)

    def log_call_allowed(self, tool: str, resources: list[str] | None = None, matched: list[str] | None = None) -> dict[str, Any]:
        return self.log("A", "call_allowed", tool=tool, resources=resources or [], matched=matched or [])

    def log_call_denied(self, tool: str, resource: str | None = None, missing: str | None = None, reason: str | None = None) -> dict[str, Any]:
        return self.log("A", "call_denied", tool=tool, resource=resource, missing=missing, reason=reason)

    def log_result_flag(self, tool: str, flags: list[str], uninspected_media: int = 0, detail: str | None = None) -> dict[str, Any]:
        return self.log("A", "result_flag", tool=tool, flags=flags, uninspected_media=uninspected_media, detail=detail)

    def log_sandbox_denied(self, detail: dict[str, Any]) -> dict[str, Any]:
        return self.log("B", "sandbox_denied", **detail)

    def log_proxy_denied(
        self,
        host: str | None = None,
        port: int | None = None,
        status: int = 403,
        reason: str = "host is not on the allow list",
        source: str = "server_output",
        raw: str | None = None,
    ) -> dict[str, Any]:
        return self.log(
            "B'",
            "proxy_denied",
            host=host,
            port=port,
            status=status,
            reason=reason,
            source=source,
            raw=raw,
        )

    def log_server_stderr(self, line: str) -> dict[str, Any]:
        return self.log("server", "server_stderr", text=line)


def parse_srt_violation_record(rec: Mapping[str, Any]) -> dict[str, Any] | None:
    """Normalize one structured violation record written by ``pb_srt_runner.mjs``."""
    if not isinstance(rec, Mapping):
        return None
    raw_line = rec.get("line") if rec.get("line") is not None else rec.get("raw")
    host = rec.get("host")
    port_val = rec.get("port")
    port: int | None = None
    if port_val is not None:
        try:
            port = int(port_val)
        except (TypeError, ValueError):
            port = None
    status_val = rec.get("status", 403)
    try:
        status = int(status_val)
    except (TypeError, ValueError):
        status = 403
    reason = str(rec.get("reason") or "blocked by srt network policy")
    return {
        "host": str(host) if host is not None else None,
        "port": port,
        "status": status,
        "reason": reason,
        "source": "srt_violation_store",
        "raw": str(raw_line) if raw_line is not None else None,
    }


def load_srt_violation_events(path: str | os.PathLike) -> list[dict[str, Any]]:
    """Load structured proxy denial events written to ``pb_srt_runner.mjs``'s out-of-band log."""
    p = pathlib.Path(os.fspath(path))
    if not p.is_file():
        return []
    events: list[dict[str, Any]] = []
    try:
        content = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for line in content.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        parsed = parse_srt_violation_record(obj)
        if parsed is not None:
            events.append(parsed)
    return events


def drain_srt_violations(path: str | os.PathLike | None, audit_logger: AuditLogger) -> int:
    """Read out-of-band srt violations from ``path`` and record them into ``audit_logger``."""
    if path is None:
        return 0
    events = load_srt_violation_events(path)
    for ev in events:
        audit_logger.log_proxy_denied(
            host=ev.get("host"),
            port=ev.get("port"),
            status=int(ev.get("status", 403)),
            reason=str(ev.get("reason", "blocked by srt network policy")),
            source="srt_violation_store",
            raw=ev.get("raw"),
        )
    return len(events)


def detect_proxy_denied(text: str) -> dict[str, Any] | None:
    """Detect proxy 403 hints from untrusted server outputs (never trusting ``[SandboxDebug]``)."""
    if not text:
        return None
    if text.lstrip().startswith("[SandboxDebug]"):
        return None
    low = text.lower()
    if (
        "host is not on the allow list" not in low
        and "blocked-by-allowlist" not in low
        and "connection blocked by network allowlist" not in low
    ):
        return None
    host = None
    port = None
    m = _RE_PROXY_HOST_PORT.search(text)
    if m:
        candidate = m.group(1)
        if candidate.lower() not in ("localhost", "127.0.0.1"):
            host = candidate
            if m.group(2):
                port = int(m.group(2))
    reason = "host is not on the allow list"
    if "connection blocked by network allowlist" in low and "host is not on the allow list" not in low:
        reason = "Connection blocked by network allowlist"
    return {"host": host, "port": port, "status": 403, "reason": reason, "source": "server_output"}


def parse_landlock_audit_lines(
    lines: Iterable[str],
    since_epoch: float | None = None,
    until_epoch: float | None = None,
    pids: set[int] | None = None,
    exes: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Parse Linux Landlock ABI v7+ audit records (type=UNKNOWN[1423] / type=1423 / blockers=)."""
    domain_meta: dict[str, dict[str, Any]] = {}
    syscall_meta: dict[str, dict[str, Any]] = {}
    denials: list[dict[str, Any]] = []

    norm_exes = {os.path.realpath(e) for e in exes} if exes is not None else None

    raw_lines = list(lines)
    for line in raw_lines:
        m_id = _RE_AUDIT_ID.search(line)
        audit_key = f"{m_id.group(1)}:{m_id.group(2)}" if m_id else None
        if _RE_UNKNOWN_1424.search(line):
            m_dom = _RE_DOMAIN.search(line)
            if m_dom:
                dom = m_dom.group(1)
                meta = domain_meta.setdefault(dom, {})
                if m_pid := _RE_PID.search(line):
                    meta["pid"] = int(m_pid.group(1))
                if m_exe := _RE_EXE.search(line):
                    meta["exe"] = m_exe.group(1)
                if m_comm := _RE_COMM.search(line):
                    meta["comm"] = m_comm.group(1)
        elif _RE_SYSCALL.search(line) and audit_key:
            meta = syscall_meta.setdefault(audit_key, {})
            if m_pid := _RE_PID.search(line):
                meta["pid"] = int(m_pid.group(1))
            if m_exe := _RE_EXE.search(line):
                meta["exe"] = m_exe.group(1)
            if m_comm := _RE_COMM.search(line):
                meta["comm"] = m_comm.group(1)

    for line in raw_lines:
        if not (_RE_UNKNOWN_1423.search(line) and "blockers=" in line):
            continue
        m_id = _RE_AUDIT_ID.search(line)
        ts = float(m_id.group(1)) if m_id else None
        audit_key = f"{m_id.group(1)}:{m_id.group(2)}" if m_id else None
        if since_epoch is not None and ts is not None and ts < (since_epoch - 0.01):
            continue
        if until_epoch is not None and ts is not None and ts > (until_epoch + 0.5):
            continue

        dom = m_dom.group(1) if (m_dom := _RE_DOMAIN.search(line)) else None
        blockers_str = m_blk.group(1) if (m_blk := _RE_BLOCKERS.search(line)) else ""
        path = m_path.group(1) if (m_path := _RE_PATH.search(line)) else None
        port = int(m_port.group(1)) if (m_port := _RE_PORT.search(line)) else None
        daddr = m_daddr.group(1) if (m_daddr := _RE_DADDR.search(line)) else None

        meta: dict[str, Any] = {}
        if dom and dom in domain_meta:
            meta.update(domain_meta[dom])
        if audit_key and audit_key in syscall_meta:
            meta.update(syscall_meta[audit_key])

        pid = meta.get("pid")
        if pids is not None and (pid is None or pid not in pids):
            continue
        exe_val = meta.get("exe")
        if norm_exes is not None:
            if not exe_val:
                continue
            if exe_val not in norm_exes and os.path.realpath(exe_val) not in norm_exes:
                continue

        denials.append({
            "audit_ts": ts,
            "audit_id": audit_key,
            "domain": dom,
            "blockers": blockers_str.split(",") if blockers_str else [],
            "path": path,
            "port": port,
            "daddr": daddr,
            "pid": pid,
            "exe": exe_val,
            "comm": meta.get("comm"),
        })
    return denials


def collect_landlock_denials(
    since_epoch: float | None = None,
    until_epoch: float | None = None,
    pids: set[int] | None = None,
    exes: set[str] | None = None,
    audit_log_path: str = "/var/log/audit/audit.log",
    use_journalctl: bool = True,
    lang: str = "zh",
) -> tuple[list[dict[str, Any]], str]:
    """Collect Landlock denial events from auditd log or journald without failing on permission errors."""
    en = bool(lang and str(lang).strip().lower().startswith("en"))
    if os.name != "posix":
        return [], ("No Landlock audit log on non-Linux platforms" if en else "非 Linux 平台无 Landlock 审计日志")

    notes: list[str] = []
    if os.path.exists(audit_log_path):
        try:
            with open(audit_log_path, "r", encoding="utf-8", errors="replace") as f:
                events = parse_landlock_audit_lines(
                    f,
                    since_epoch=since_epoch,
                    until_epoch=until_epoch,
                    pids=pids,
                    exes=exes,
                )
            if events:
                return events, (f"Collected {len(events)} Landlock denial record(s) from {audit_log_path}" if en else f"已从 {audit_log_path} 收集 {len(events)} 条 Landlock 拒绝记录")
            notes.append(f"No matching records found in {audit_log_path}" if en else f"{audit_log_path} 中未发现匹配的记录")
        except PermissionError:
            notes.append(f"OS sandbox enforces silently without audit visibility (no permission to read {audit_log_path})" if en else f"系统层只拦截、不记录（无权限读取 {audit_log_path}）")
        except OSError as e:
            notes.append(f"Failed to read {audit_log_path}: {e}" if en else f"读取 {audit_log_path} 失败: {e}")
    else:
        notes.append(f"{audit_log_path} not found (auditd may not be installed or running)" if en else f"未找到 {audit_log_path}（auditd 可能未安装或未运行）")

    if use_journalctl:
        cmd = ["journalctl", "-k", "--no-pager"]
        if since_epoch is not None:
            since_str = datetime.datetime.fromtimestamp(max(0.0, since_epoch - 1.0)).strftime("%Y-%m-%d %H:%M:%S")
            cmd.extend(["--since", since_str])
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            out_all = (res.stdout or "") + "\n" + (res.stderr or "")
            if "insufficient permissions" in out_all.lower() or "no journal files were opened" in out_all.lower():
                notes.append("No permission to read journalctl -k (requires adm/systemd-journal group or root)" if en else "无权限读取 journalctl -k（需要 adm/systemd-journal 组或管理员）")
            elif res.returncode == 0:
                events = parse_landlock_audit_lines(
                    res.stdout.splitlines(),
                    since_epoch=since_epoch,
                    until_epoch=until_epoch,
                    pids=pids,
                    exes=exes,
                )
                if events:
                    return events, (f"Collected {len(events)} Landlock denial record(s) from journalctl -k" if en else f"已从 journalctl -k 收集 {len(events)} 条 Landlock 拒绝记录")
        except Exception as e:
            notes.append(f"Failed to invoke journalctl: {e}" if en else f"调用 journalctl 失败: {e}")

    sep = "; " if en else "；"
    fallback = "OS sandbox enforces without kernel audit visibility" if en else "系统层只拦截、不记录"
    return [], sep.join(notes) if notes else fallback
