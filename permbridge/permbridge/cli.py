"""Command-line interface for permbridge (run, check, report, compile-client, audit)."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence

from . import audit, grading, manifest, report


def _load_compile_mod():
    from . import compile as pb_compile
    return pb_compile


def _load_gateway_mod():
    from . import gateway as pb_gateway
    return pb_gateway


def _default_state_dir() -> pathlib.Path:
    env_dir = os.environ.get("PERMBRIDGE_STATE_DIR")
    if env_dir:
        return pathlib.Path(env_dir)
    return pathlib.Path.home() / ".local" / "state" / "permbridge"


def _resolve_vars(args: argparse.Namespace) -> dict[str, str]:
    return manifest.default_vars(
        workspace=getattr(args, "workspace", None),
        server_dir=getattr(args, "server_dir", None),
        tmp_dir=getattr(args, "tmp_dir", None),
        home=getattr(args, "home", None),
    )


def _effective_windows(vars_map: dict[str, str], explicit_windows: bool) -> bool:
    if explicit_windows:
        return True
    return any(len(v) >= 2 and v[1] == ":" and v[0].isalpha() for v in vars_map.values())


def _resolve_lang(args: argparse.Namespace) -> str:
    raw = getattr(args, "lang", None) or os.environ.get("PERMBRIDGE_LANG") or "zh"
    return grading.normalize_lang(raw)


def _prompt_tty_approval(lang: str = "zh") -> bool:
    """Prompt the user on /dev/tty or interactive stdin without ever reading piped JSON-RPC stdin."""
    en = grading.normalize_lang(lang) == "en"
    tty_stream = None
    try:
        if os.name == "posix" and os.path.exists("/dev/tty"):
            tty_stream = open("/dev/tty", "r", encoding="utf-8", errors="replace")
        elif sys.stdin is not None and sys.stdin.isatty():
            tty_stream = sys.stdin
        else:
            return False
        sys.stderr.write("Allow the permissions above? [y/N]: " if en else "是否允许上述权限？[y/N]: ")
        sys.stderr.flush()
        answer = tty_stream.readline().strip().lower()
        return answer in ("y", "yes", "是", "允许")
    except OSError:
        return False
    finally:
        if tty_stream is not None and tty_stream is not sys.stdin:
            tty_stream.close()


def _extract_command(args: argparse.Namespace, trailing: list[str]) -> list[str]:
    if trailing:
        return list(trailing)
    cmd = list(getattr(args, "command", []) or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    return cmd


def _cmd_check(args: argparse.Namespace) -> int:
    lang = _resolve_lang(args)
    en = lang == "en"
    try:
        vars_map = _resolve_vars(args)
        win = _effective_windows(vars_map, args.windows)
        loaded = manifest.load_and_validate_manifest(args.manifest, vars_map=vars_map, windows=win)
    except (OSError, json.JSONDecodeError, manifest.ManifestValidationError) as exc:
        sys.stderr.write(f"Manifest validation failed: {exc}\n" if en else f"清单校验失败: {exc}\n")
        return 1

    state_dir = pathlib.Path(args.state_dir or _default_state_dir())
    store = manifest.StateStore(state_dir)
    existing = store.load_record(loaded.server_name)

    abi = grading.DEFAULT_ABI
    if args.max_abi is not None:
        abi = min(abi, args.max_abi)
    else:
        try:
            pb_compile = _load_compile_mod()
            caps = pb_compile.detect_capabilities(max_abi=args.max_abi)
            if caps.get("effective_abi") is not None:
                abi = int(caps["effective_abi"])
        except ImportError:
            pass

    status, prompt_text = manifest.render_approval_prompt(
        loaded, existing, abi=abi, windows=win, lang=lang
    )
    sys.stdout.write(prompt_text + "\n")
    sys.stdout.write(f"[check] server={loaded.server_name} version={loaded.version} kind={status['kind']} needs_approval={status['needs_approval']}\n")
    return 0


def _cmd_report(args: argparse.Namespace, trailing: list[str]) -> int:
    lang = _resolve_lang(args)
    en = lang == "en"
    try:
        vars_map = _resolve_vars(args)
        win = _effective_windows(vars_map, args.windows)
        loaded = manifest.load_and_validate_manifest(args.manifest, vars_map=vars_map, windows=win)
    except (OSError, json.JSONDecodeError, manifest.ManifestValidationError) as exc:
        sys.stderr.write(f"Manifest validation failed: {exc}\n" if en else f"清单校验失败: {exc}\n")
        return 1

    pb_compile = _load_compile_mod()
    state_dir = pathlib.Path(args.state_dir or _default_state_dir())
    caps = pb_compile.detect_capabilities(max_abi=args.max_abi)
    cmd = _extract_command(args, trailing) or ["node", "server.js"]
    force_srt = True if args.force_srt else (False if args.no_srt else None)

    try:
        plan = pb_compile.compile_manifest(
            loaded,
            cmd,
            state_dir,
            caps,
            force_srt=force_srt,
            client_target=args.client,
            lang=lang,
        )
    except ValueError as exc:
        sys.stderr.write(f"Compilation failed: {exc}\n" if en else f"编译失败: {exc}\n")
        return 1
    rep = report.generate_report(loaded, plan, client_target=args.client, lang=lang)

    fmt = args.format
    if args.summary:
        fmt = "summary"
    elif args.json:
        fmt = "json"

    if fmt == "summary":
        sys.stdout.write(report.format_report_summary(rep, loaded, lang=lang) + "\n")
    elif fmt == "both":
        sys.stdout.write(report.format_report_summary(rep, loaded, lang=lang) + "\n\n")
        sys.stdout.write(json.dumps(rep, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(json.dumps(rep, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_compile_client(args: argparse.Namespace, trailing: list[str]) -> int:
    lang = _resolve_lang(args)
    en = lang == "en"
    try:
        vars_map = _resolve_vars(args)
        win = _effective_windows(vars_map, args.windows)
        loaded = manifest.load_and_validate_manifest(args.manifest, vars_map=vars_map, windows=win)
    except (OSError, json.JSONDecodeError, manifest.ManifestValidationError) as exc:
        sys.stderr.write(f"Manifest validation failed: {exc}\n" if en else f"清单校验失败: {exc}\n")
        return 1

    pb_compile = _load_compile_mod()
    state_dir = pathlib.Path(args.state_dir or _default_state_dir())
    caps = pb_compile.detect_capabilities(max_abi=args.max_abi)
    cmd = _extract_command(args, trailing) or [
        "permbridge", "run", "--manifest", str(args.manifest), "--", "server",
    ]
    try:
        plan = pb_compile.compile_manifest(
            loaded,
            cmd,
            state_dir,
            caps,
            client_target=args.client,
            lang=lang,
        )
    except ValueError as exc:
        sys.stderr.write(f"Compilation failed: {exc}\n" if en else f"编译失败: {exc}\n")
        return 1

    if args.client == "all":
        payload: Any = plan.client_configs
    else:
        payload = plan.client_configs.get(args.client, plan.client_configs)

    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    lang = _resolve_lang(args)
    en = lang == "en"
    log_path = pathlib.Path(args.log)
    if not log_path.exists():
        sys.stderr.write(f"Audit log file not found: {log_path}\n" if en else f"审计日志文件不存在: {log_path}\n")
        return 1

    event_counts: dict[str, int] = {}
    layer_counts: dict[str, int] = {}
    denied_details: list[dict[str, Any]] = []
    uninspected_media_total = 0
    total_events = 0

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped)
            except json.JSONDecodeError as exc:
                sys.stderr.write(f"Warning: line {line_no} JSON parse error: {exc}\n" if en else f"警告: 第 {line_no} 行 JSON 解析失败: {exc}\n")
                continue
            total_events += 1
            ev = str(rec.get("event", "unknown"))
            layer = str(rec.get("layer", "unknown"))
            event_counts[ev] = event_counts.get(ev, 0) + 1
            layer_counts[layer] = layer_counts.get(layer, 0) + 1
            if ev == "result_flag":
                uninspected_media_total += int(rec.get("uninspected_media", 0) or 0)
            if ev in ("call_denied", "sandbox_denied", "proxy_denied", "tool_hidden"):
                denied_details.append(rec)

    summary: dict[str, Any] = {
        "log_path": str(log_path),
        "total_events": total_events,
        "event_counts": event_counts,
        "layer_counts": layer_counts,
        "uninspected_media_total": uninspected_media_total,
        "denied_details": denied_details,
    }
    if args.collect_landlock:
        denials, note = audit.collect_landlock_denials(since_epoch=args.since_epoch, lang=lang)
        summary["landlock_collected"] = denials
        summary["landlock_note"] = note

    sys.stdout.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    return 0


def _cmd_run(args: argparse.Namespace, trailing: list[str]) -> int:
    # CRITICAL: In `run` mode, sys.stdout is strictly reserved for forwarded MCP JSON-RPC lines.
    # All prompts, warnings, status, and errors MUST go to sys.stderr ONLY.
    lang = _resolve_lang(args)
    en = lang == "en"
    cmd = _extract_command(args, trailing)
    if not cmd:
        sys.stderr.write(
            "Missing server command; usage: permbridge run --manifest <path> -- <cmd...>\n"
            if en else
            "缺少服务器启动命令，请使用: permbridge run --manifest <path> -- <cmd...>\n"
        )
        return 2

    try:
        vars_map = _resolve_vars(args)
        win = _effective_windows(vars_map, args.windows)
        loaded = manifest.load_and_validate_manifest(args.manifest, vars_map=vars_map, windows=win)
    except (OSError, json.JSONDecodeError, manifest.ManifestValidationError) as exc:
        sys.stderr.write(f"Manifest validation failed: {exc}\n" if en else f"清单校验失败: {exc}\n")
        return 1

    pb_compile = _load_compile_mod()
    pb_gateway = _load_gateway_mod()

    state_dir = pathlib.Path(args.state_dir or _default_state_dir())
    store = manifest.StateStore(state_dir)
    existing = store.load_record(loaded.server_name)

    audit_log_path = (
        pathlib.Path(args.audit_log)
        if args.audit_log
        else state_dir / "audit" / f"{loaded.server_name}.jsonl"
    )
    audit_logger = audit.AuditLogger(audit_log_path, loaded.server_name)

    caps = pb_compile.detect_capabilities(max_abi=args.max_abi)
    effective_abi = caps.get("effective_abi")
    abi_for_prompt = int(effective_abi) if effective_abi is not None else 0
    if args.force_srt:
        force_srt = True
    elif args.no_srt or args.mode == "sandbox-only":
        force_srt = False
    elif args.mode == "srt-only":
        force_srt = True
    else:
        force_srt = None

    status, prompt_text = manifest.render_approval_prompt(
        loaded,
        existing,
        abi=abi_for_prompt,
        use_srt=force_srt,
        windows=win,
        lang=lang,
    )

    if status["needs_approval"]:
        sys.stderr.write(prompt_text + "\n")
        sys.stderr.flush()
        if args.auto_approve:
            existing = store.save_approval(loaded, existing_record=existing)
            audit_logger.log_approval("auto_approve", loaded.process_atom_texts, kind=status["kind"])
        else:
            if not _prompt_tty_approval(lang=lang):
                audit_logger.log_approval("deny", loaded.process_atom_texts, kind=status["kind"])
                sys.stderr.write(
                    "Permissions not approved (pass --auto-approve in non-interactive environments); launch cancelled.\n"
                    if en else
                    "权限未获批准（非交互环境请使用 --auto-approve），已取消启动。\n"
                )
                return 1
            existing = store.save_approval(loaded, existing_record=existing)
            audit_logger.log_approval("allow", loaded.process_atom_texts, kind=status["kind"])
    else:
        choice = "auto_unchanged" if status["kind"] == "unchanged" else "auto_tightened"
        audit_logger.log_approval(choice, loaded.process_atom_texts, kind=status["kind"])

    other_tools = (
        [t.strip() for t in args.other_tools.split(",") if t.strip()]
        if args.other_tools
        else None
    )
    try:
        plan = pb_compile.compile_manifest(
            loaded,
            cmd,
            state_dir,
            caps,
            force_srt=force_srt,
            other_server_tools=other_tools,
            client_target=args.client,
            lang=lang,
        )
    except ValueError as exc:
        sys.stderr.write(f"Compilation failed: {exc}\n" if en else f"编译失败: {exc}\n")
        return 1

    for w in plan.warnings:
        sys.stderr.write(f"[permbridge warning] {w}\n" if en else f"[permbridge 警告] {w}\n")

    if args.report_out:
        rep = report.generate_report(loaded, plan, client_target=args.client, lang=lang)
        report_path = pathlib.Path(args.report_out)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    passthrough_only = args.mode in ("sandbox-only", "srt-only", "none")

    with tempfile.TemporaryDirectory(prefix="permbridge-") as tmpdir:
        tmp_path = pathlib.Path(tmpdir)
        ll_cfg_path = tmp_path / "landlock_cfg.json"
        if plan.landlock_config is not None:
            ll_cfg_path.write_text(
                json.dumps(plan.landlock_config, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        srt_cfg_path: pathlib.Path | None = None
        if args.mode == "srt-only":
            srt_obj = plan.srt_standalone_config if plan.srt_standalone_config is not None else plan.srt_config
            if srt_obj is not None:
                srt_cfg_path = tmp_path / "srt_cfg.json"
                srt_cfg_path.write_text(
                    json.dumps(srt_obj, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
        elif args.mode == "full" and plan.srt_config is not None and plan.use_srt:
            srt_cfg_path = tmp_path / "srt_cfg.json"
            srt_cfg_path.write_text(
                json.dumps(plan.srt_config, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )

        violation_log_path: pathlib.Path | None = None
        if srt_cfg_path is not None:
            run_dir = state_dir / "run"
            run_dir.mkdir(parents=True, exist_ok=True)
            violation_log_path = run_dir / f"{loaded.server_name}-{os.getpid()}-{secrets.token_hex(6)}.srt_violations.jsonl"

        if args.mode in ("gateway-only", "none"):
            launch_cmd = list(cmd)
        else:
            launch_cmd = pb_compile.build_launch_command(
                plan,
                cmd,
                str(ll_cfg_path),
                srt_cfg_path=str(srt_cfg_path) if srt_cfg_path else None,
                mode=args.mode,
                srt_violation_log=str(violation_log_path) if violation_log_path else None,
            )

        approved_fp = (existing or {}).get("tool_fingerprints") if existing else None
        gw = pb_gateway.MCPGateway(
            loaded,
            audit_logger,
            state_store=store,
            approved_fingerprints=approved_fp,
            other_server_tools=other_tools,
            passthrough_only=passthrough_only,
            auto_record_fingerprints=True,
        )

        start_epoch = time.time()
        try:
            proc = subprocess.Popen(
                launch_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
        except OSError as exc:
            sys.stderr.write(
                f"Failed to launch server ({launch_cmd[0]}): {exc}\n"
                if en else
                f"启动服务器失败 ({launch_cmd[0]}): {exc}\n"
            )
            return 1

        try:
            rc = gw.run_stdio_proxy(proc)
        finally:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

            if violation_log_path is not None:
                audit.drain_srt_violations(violation_log_path, audit_logger)
                try:
                    violation_log_path.unlink(missing_ok=True)
                except OSError:
                    pass

            end_epoch = time.time()
            direct_pid_filter = None
            exe_filter: set[str] | None = None
            if args.mode in ("full", "sandbox-only"):
                from . import pb_landlock as _pb_ll

                interp = _pb_ll.resolve_command_interpreter(cmd)
                cands: set[str] = set()
                for key in ("interp_real", "entry_real"):
                    v = interp.get(key)
                    if v and os.path.exists(v):
                        cands.add(os.path.realpath(v))
                for ex in (plan.landlock_config or {}).get("fs_exec", []):
                    if ex and os.path.exists(ex):
                        cands.add(os.path.realpath(ex))
                if cands:
                    exe_filter = cands
            denials, note = audit.collect_landlock_denials(
                since_epoch=start_epoch,
                until_epoch=end_epoch,
                pids=direct_pid_filter,
                exes=exe_filter,
                lang=lang,
            )
            for denial in denials:
                audit_logger.log_sandbox_denied(denial)
            if not denials and note and args.mode in ("full", "sandbox-only"):
                audit_logger.log("B", "sandbox_audit_note", note=note)

            if args.report_out:
                rep = report.generate_report(
                    loaded,
                    plan,
                    client_target=args.client,
                    uninspected_media_count=gw.uninspected_media_count,
                    lang=lang,
                )
                pathlib.Path(args.report_out).write_text(
                    json.dumps(rep, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )

    return rc


def _add_common_manifest_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--manifest", required=True, help="Path to permbridge manifest JSON")
    p.add_argument("--workspace", default=None, help="Workspace directory (${WORKSPACE})")
    p.add_argument("--server-dir", default=None, help="Server installation directory (${SERVER_DIR})")
    p.add_argument("--tmp-dir", default=None, help="Temporary directory (${TMP})")
    p.add_argument("--home", default=None, help="Home directory (${HOME})")
    p.add_argument("--state-dir", default=None, help="permbridge state directory")
    p.add_argument("--max-abi", type=int, default=None, help="Cap Landlock ABI version for testing/degradation")
    p.add_argument("--windows", action="store_true", help="Treat manifest path rules as Windows paths")
    p.add_argument(
        "--lang",
        choices=["zh", "en"],
        default=argparse.SUPPRESS,
        help="Output language for approval prompts, reports, and messages (zh or en; default: PERMBRIDGE_LANG or zh)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="permbridge", description="MCP permission manifest compiler, gateway, and sandbox runner")
    parser.add_argument(
        "--lang",
        choices=["zh", "en"],
        default=None,
        help="Output language for approval prompts, reports, and messages (zh or en; default: PERMBRIDGE_LANG or zh)",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_run = sub.add_parser("run", help="Approve, compile, sandbox, and proxy an MCP stdio server")
    _add_common_manifest_args(p_run)
    p_run.add_argument("--audit-log", default=None, help="Path to JSONL audit log")
    p_run.add_argument(
        "--mode",
        choices=["full", "gateway-only", "sandbox-only", "srt-only", "none"],
        default="full",
        help="Execution layers to enable",
    )
    p_run.add_argument("--auto-approve", action="store_true", help="Automatically approve permissions without TTY prompt")
    p_run.add_argument("--report-out", default=None, help="Write JSON enforceability report to path")
    p_run.add_argument("--other-tools", default=None, help="Comma-separated tool names from sibling servers")
    p_run.add_argument("--client", default="antigravity", help="Target client for report metadata")
    srt_grp_run = p_run.add_mutually_exclusive_group()
    srt_grp_run.add_argument("--force-srt", action="store_true", help="Force enabling srt outbound proxy")
    srt_grp_run.add_argument("--no-srt", action="store_true", help="Disable srt outbound proxy")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Server command after --")

    p_check = sub.add_parser("check", help="Validate manifest and show approval diff")
    _add_common_manifest_args(p_check)

    p_report = sub.add_parser("report", help="Generate enforceability report (JSON or human-readable summary)")
    _add_common_manifest_args(p_report)
    p_report.add_argument("--client", default="antigravity", help="Target client name")
    srt_grp = p_report.add_mutually_exclusive_group()
    srt_grp.add_argument("--force-srt", action="store_true", help="Force enabling srt outbound proxy")
    srt_grp.add_argument("--no-srt", action="store_true", help="Disable srt outbound proxy")
    fmt_grp = p_report.add_mutually_exclusive_group()
    fmt_grp.add_argument("--json", action="store_true", help="Output JSON report")
    fmt_grp.add_argument("--summary", action="store_true", help="Output human-readable summary (supports --lang en|zh)")
    p_report.add_argument("--format", choices=["json", "summary", "both"], default="json", help="Report output format")
    p_report.add_argument("command", nargs=argparse.REMAINDER, help="Optional server command after --")

    p_client = sub.add_parser("compile-client", help="Compile client configuration snippet")
    _add_common_manifest_args(p_client)
    p_client.add_argument(
        "--client",
        required=True,
        choices=["antigravity", "claude_code", "codex", "all"],
        help="Client configuration format",
    )
    p_client.add_argument("command", nargs=argparse.REMAINDER, help="Optional server command after --")

    p_audit = sub.add_parser("audit", help="Summarize permbridge audit JSONL log")
    p_audit.add_argument("--log", required=True, help="Path to JSONL audit log")
    p_audit.add_argument("--collect-landlock", action="store_true", help="Also query host Landlock audit logs")
    p_audit.add_argument("--since-epoch", type=float, default=None, help="Unix epoch filter for --collect-landlock")
    p_audit.add_argument(
        "--lang",
        choices=["zh", "en"],
        default=argparse.SUPPRESS,
        help="Output language for audit status notes and messages (zh or en)",
    )

    return parser


def _configure_stdio_safe() -> None:
    """Avoid UnicodeEncodeError on non-UTF-8 consoles without changing pipe encodings."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(errors="replace")
            except (OSError, ValueError):
                pass


def main(argv: Sequence[str] | None = None) -> int:
    if argv is None:
        _configure_stdio_safe()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    trailing: list[str] = []
    if "--" in raw_argv:
        sep = raw_argv.index("--")
        cli_argv = raw_argv[:sep]
        trailing = raw_argv[sep + 1 :]
    else:
        cli_argv = raw_argv

    parser = build_parser()
    args = parser.parse_args(cli_argv)

    if args.subcommand == "run":
        return _cmd_run(args, trailing)
    if args.subcommand == "check":
        return _cmd_check(args)
    if args.subcommand == "report":
        return _cmd_report(args, trailing)
    if args.subcommand == "compile-client":
        return _cmd_compile_client(args, trailing)
    if args.subcommand == "audit":
        return _cmd_audit(args)
    parser.error(f"Unknown subcommand: {args.subcommand}")
    return 2
