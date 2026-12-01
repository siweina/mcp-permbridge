"""Per-layer enforceability matrix report generator (Chapter 5 section 5.5)."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from . import grading, scope
from .manifest import LoadedManifest

if TYPE_CHECKING:
    from .compile import CompiledPlan

SUMMARY_STATES = ("精确", "放宽", "收紧", "不能")


def _is_anyhost(host: tuple) -> bool:
    kind, val = host
    return kind == "any" or (kind in ("net", "ip") and val.prefixlen == 0)


def atom_layer_states(
    atom: tuple,
    use_srt: bool,
    abi: int | None,
    platform_name: str = "linux",
) -> dict[str, str]:
    """Evaluate per-layer execution status for one parsed permission atom.

    Aligns with Table 5-x (5.5.2), dynamic ABI degradation, and grading.enforceability.
    """
    cat, act, s = atom
    abi_eff = abi if abi is not None else 0
    has_landlock = (platform_name.lower() == "linux") and (abi_eff > 0)

    if cat == "fs":
        _, rec = s
        gateway = "放宽"
        proxy = "—"
        client = "不能"
        if not has_landlock:
            sandbox = "不能"
            overall = "不能"
            by = "none"
            note = "无 Landlock 沙箱，无法限制文件系统访问"
        elif rec or act == "read":
            sandbox = "精确"
            overall = "精确"
            by = "sandbox"
            note = ""
        elif act == "delete":
            sandbox = "放宽"
            overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
            by = "sandbox"
        else:
            sandbox = "放宽"
            overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
            by = "sandbox"
        return {
            "gateway": gateway,
            "sandbox": sandbox,
            "proxy": proxy,
            "client": client,
            "overall": overall,
            "by": by,
            "note": note,
        }

    if cat == "net" and act in ("http", "connect"):
        host, _ = s
        kind = host[0]
        is_any = _is_anyhost(host)
        gateway = "放宽"
        client = "不能"
        if not has_landlock or abi_eff < 4:
            sandbox = "不能"
        elif act == "http":
            sandbox = "精确（TCP 80/443）" if is_any else "放宽（TCP 80/443）"
        else:
            if is_any:
                sandbox = "精确（TCP；UDP 由 seccomp 禁止）" if abi_eff < 10 else "精确"
            else:
                sandbox = "放宽（按端口）"

        if not use_srt:
            proxy = "—"
        elif is_any or kind == "net":
            proxy = "收紧"
        elif act == "connect":
            proxy = "TCP 精确，UDP 收紧"
        else:
            proxy = "精确"

        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
        if overall == "不能":
            by = "none"
        elif use_srt:
            by = "proxy"
        else:
            by = "sandbox"
        return {
            "gateway": gateway,
            "sandbox": sandbox,
            "proxy": proxy,
            "client": client,
            "overall": overall,
            "by": by,
            "note": note,
        }

    if cat == "net" and act == "listen":
        h, _ = s
        gateway = "不能"
        client = "不能"
        if not has_landlock or abi_eff < 4:
            sandbox = "不能"
        elif h == "localhost":
            sandbox = "放宽"
        else:
            sandbox = "精确（TCP）" if abi_eff < 10 else "精确"
        proxy = "收紧" if use_srt else "—"
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
        if overall == "不能":
            by = "none"
        elif use_srt:
            by = "proxy"
        else:
            by = "sandbox"
        return {
            "gateway": gateway,
            "sandbox": sandbox,
            "proxy": proxy,
            "client": client,
            "overall": overall,
            "by": by,
            "note": note,
        }

    if cat == "proc" and act == "exec":
        gateway = "不能"
        proxy = "—"
        client = "不能"
        if not has_landlock:
            return {
                "gateway": gateway,
                "sandbox": "不能",
                "proxy": proxy,
                "client": client,
                "overall": "不能",
                "by": "none",
                "note": "无 Landlock 沙箱，无法限制子进程执行",
            }
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
        return {
            "gateway": gateway,
            "sandbox": "放宽",
            "proxy": proxy,
            "client": client,
            "overall": overall,
            "by": "sandbox",
            "note": note,
        }

    if cat == "proc" and act == "signal":
        gateway = "不能"
        proxy = "—"
        client = "不能"
        if not has_landlock:
            return {
                "gateway": gateway,
                "sandbox": "不能",
                "proxy": proxy,
                "client": client,
                "overall": "不能",
                "by": "none",
                "note": "无 Landlock 沙箱，无法隔离信号范围",
            }
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
        sandbox = "精确" if abi_eff >= 6 else "放宽"
        return {
            "gateway": gateway,
            "sandbox": sandbox,
            "proxy": proxy,
            "client": client,
            "overall": overall,
            "by": "sandbox",
            "note": note,
        }

    if cat == "env" and act == "read":
        # Launcher filters env before exec without requiring Landlock kernel support.
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
        return {
            "gateway": "不能",
            "sandbox": "精确",
            "proxy": "—",
            "client": "放宽",
            "overall": overall,
            "by": "sandbox",
            "note": note,
        }

    if cat == "secret" and act == "use":
        _, host = s
        gateway = "不能"
        sandbox = "不能"
        client = "放宽"
        if _is_anyhost(host):
            proxy = "不能" if use_srt else "—"
        elif use_srt:
            proxy = "精确"
        else:
            proxy = "—"
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
        by = "proxy" if overall == "精确" else "none"
        return {
            "gateway": gateway,
            "sandbox": sandbox,
            "proxy": proxy,
            "client": client,
            "overall": overall,
            "by": by,
            "note": note,
        }

    if cat == "tool" and act == "invoke":
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
        return {
            "gateway": "放宽",
            "sandbox": "不能",
            "proxy": "不能" if use_srt else "—",
            "client": "放宽",
            "overall": overall,
            "by": "gateway+client",
            "note": note,
        }

    if cat == "dev":
        gateway = "不能"
        proxy = "—"
        client = "不能"
        if not has_landlock:
            return {
                "gateway": gateway,
                "sandbox": "不能",
                "proxy": proxy,
                "client": client,
                "overall": "不能",
                "by": "none",
                "note": "无 Landlock 沙箱，无法限制外设或会话访问",
            }
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
        sandbox = "精确" if act in ("camera", "microphone") else "放宽"
        return {
            "gateway": gateway,
            "sandbox": sandbox,
            "proxy": proxy,
            "client": client,
            "overall": overall,
            "by": "sandbox",
            "note": note,
        }

    overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff)
    return {
        "gateway": "不能",
        "sandbox": "不能",
        "proxy": "—",
        "client": "不能",
        "overall": overall,
        "by": "none",
        "note": note,
    }


def compute_granularity_mismatch(loaded: LoadedManifest) -> dict[str, list[str]]:
    """Compute per-tool extra permissions inherited in the OS sandbox from sibling tools."""
    extra_by_tool: dict[str, list[str]] = {}
    for tool_name, tool_atoms in loaded.tool_effective_atoms.items():
        missing = scope.set_le(loaded.process_atoms, tool_atoms)
        if not missing:
            continue
        extra_texts = [
            loaded.process_atom_texts[idx]
            for idx, pa in enumerate(loaded.process_atoms)
            if pa in missing
        ]
        if extra_texts:
            extra_by_tool[tool_name] = extra_texts
    return extra_by_tool


def _resolve_atom_scopes(loaded: LoadedManifest) -> list[str]:
    """Resolve one scope label ('server' or 'tool:...') for each process atom."""
    scopes_out: list[str] = []
    for pa in loaded.process_atoms:
        origins: list[str] = []
        for _, origin_pa, origin in loaded.atom_origins:
            if origin_pa == pa and origin not in origins:
                origins.append(origin)
        if not origins:
            scopes_out.append("server")
        elif "server" in origins:
            scopes_out.append("server")
        elif len(origins) == 1:
            scopes_out.append(origins[0])
        else:
            scopes_out.append(",".join(origins))
    return scopes_out


def generate_report(
    loaded: LoadedManifest,
    compiled: CompiledPlan,
    client_target: str = "antigravity",
    uninspected_media_count: int = 0,
) -> dict[str, Any]:
    """Generate the machine-readable enforceability report matching 5.5.5 JSON schema."""
    caps = compiled.capabilities or {}
    platform_name = str(caps.get("platform", "linux"))
    landlock_abi = caps.get("landlock_abi")
    effective_abi = caps.get("effective_abi")
    use_srt = bool(compiled.use_srt)

    atom_scopes = _resolve_atom_scopes(loaded)
    raw_details = getattr(compiled, "atom_compiled_details", None)
    compiled_by_atom: dict[str, Any] = {}
    if isinstance(raw_details, dict):
        compiled_by_atom = raw_details
    elif isinstance(raw_details, list):
        for item in raw_details:
            if isinstance(item, dict) and "atom" in item:
                compiled_by_atom[item["atom"]] = item.get("compiled") if "compiled" in item else item

    atoms_report: list[dict[str, Any]] = []
    summary_counts = {state: 0 for state in SUMMARY_STATES}

    for idx, (txt, pa) in enumerate(zip(loaded.process_atom_texts, loaded.process_atoms)):
        states = atom_layer_states(pa, use_srt=use_srt, abi=effective_abi, platform_name=platform_name)
        entry: dict[str, Any] = {
            "atom": txt,
            "scope": atom_scopes[idx],
            "gateway": states["gateway"],
            "sandbox": states["sandbox"],
            "proxy": states["proxy"],
            "client": states["client"],
            "overall": states["overall"],
            "by": states["by"],
        }
        if states["note"]:
            entry["note"] = states["note"]
        detail = compiled_by_atom.get(txt)
        if detail is None:
            detail = compiled_by_atom.get(repr(pa))
        if detail:
            entry["compiled"] = detail
        if pa[0] == "secret" and states["overall"] == "精确":
            entry["needs"] = ["tlsTerminate"]

        summary_counts[states["overall"]] = summary_counts.get(states["overall"], 0) + 1
        atoms_report.append(entry)

    extra_map = compute_granularity_mismatch(loaded)
    if extra_map:
        gran_note = "系统层只能按进程执行：每个工具在系统层多拿到了其他工具声明的权限，只有网关层能按工具区分"
    elif loaded.has_tools_section:
        gran_note = "各工具的有效权限与进程级并集一致，无跨工具粒度错配"
    else:
        gran_note = "清单未按工具细分权限，不存在工具级粒度错配"

    warnings = list(getattr(compiled, "warnings", []) or [])
    if (effective_abi is None or effective_abi == 0) and not any("Landlock" in w for w in warnings):
        warnings.append("当前运行环境无 Landlock 支持：系统沙箱的文件/进程/网络隔离不可用，已降级为不能。")

    layers = list(getattr(compiled, "layers", []) or [])
    if not layers:
        layers = ["gateway", f"landlock(abi={effective_abi})" if effective_abi else "sandbox:none"]
        if use_srt:
            layers.append("srt(bwrap+proxy)")
        layers.append(f"client:{client_target}")

    return {
        "server": loaded.server_name,
        "version": loaded.version,
        "platform": platform_name,
        "landlockAbi": landlock_abi,
        "effectiveAbi": effective_abi,
        "backend": {
            "srt": use_srt,
            "reason": getattr(compiled, "backend_reason", ""),
        },
        "layers": layers,
        "baseline": dict(getattr(compiled, "baseline_summary", {}) or {}),
        "atoms": atoms_report,
        "granularity": {
            "process_effective_extra": extra_map,
            "note": gran_note,
        },
        "warnings": warnings,
        "conflicts": list(getattr(compiled, "conflicts", []) or []),
        "uninspected_media_count": uninspected_media_count,
        "summary_counts": summary_counts,
    }


def _by_label(by: str) -> str:
    mapping = {
        "sandbox": "由系统沙箱执行",
        "proxy": "由出站代理按域名/主机执行",
        "gateway": "由协议网关执行",
        "gateway+client": "由协议网关与客户端配置共同限制",
        "client": "由客户端配置执行",
        "none": "无法由底层强制执行",
    }
    return mapping.get(by, f"由 {by} 执行")


def format_report_summary(report: dict[str, Any], loaded: LoadedManifest) -> str:
    """Format the human-readable Chinese report summary matching 5.5.5 Part Two."""
    atoms = report.get("atoms", [])
    total = len(atoms)
    if total == 0:
        lines = [f"{loaded.server_name} 未声明任何权限（0 项）。"]
    else:
        parsed_by_text = dict(zip(loaded.process_atom_texts, loaded.process_atoms))
        non_exact = [a for a in atoms if a.get("overall") != "精确"]
        exact = [a for a in atoms if a.get("overall") == "精确"]

        if non_exact:
            lines = [f"{loaded.server_name} 申请 {total} 项权限。有 {len(non_exact)} 项权限不能被完全执行："]
        else:
            lines = [f"{loaded.server_name} 申请 {total} 项权限。全部 {total} 项都能被确定性地执行："]

        for entry in non_exact + exact:
            txt = entry["atom"]
            pa = parsed_by_text.get(txt)
            if pa is None:
                pa = scope.parse_atom(txt, loaded.vars)
            desc = grading.describe(pa, loaded.vars)
            overall = entry.get("overall", "")
            note = entry.get("note", "")
            if overall != "精确":
                tail = f" —— {note}" if note else ""
                lines.append(f"- [{overall}] {desc}（{txt}）{tail}")
            else:
                lines.append(f"- {desc} —— {_by_label(entry.get('by', 'sandbox'))}")

    for w in report.get("warnings", []):
        lines.append(f"⚠ {w}")
    for c in report.get("conflicts", []):
        if isinstance(c, dict):
            msg = c.get("reason") or c.get("message") or str(c)
        else:
            msg = str(c)
        lines.append(f"⚠ 后端冲突：{msg}")

    gran = report.get("granularity", {}) or {}
    extra = gran.get("process_effective_extra") or {}
    if extra:
        details = "；".join(f"{t} 在系统层也能使用 {', '.join(xs)}" for t, xs in extra.items())
        lines.append("")
        lines.append(f"注意：系统沙箱只能按整个服务器放权，因此 {details}；按工具的区分只由网关保证。")
    elif gran.get("note"):
        lines.append("")
        lines.append(f"注意：{gran['note']}。")

    media_cnt = report.get("uninspected_media_count", 0)
    if media_cnt:
        lines.append(f"提示：本次运行共遇到 {media_cnt} 个未检查内容的多媒体返回项（image/audio）。")

    return "\n".join(lines)
