"""Per-layer enforceability matrix report generator (Chapter 5 section 5.5)."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from . import grading, scope
from .manifest import LoadedManifest

if TYPE_CHECKING:
    from .compile import CompiledPlan

SUMMARY_STATES = ("精确", "放宽", "收紧", "不能")
SUMMARY_STATES_EN = ("exact", "relaxed", "tightened", "unenforceable")


def _is_anyhost(host: tuple) -> bool:
    kind, val = host
    return kind == "any" or (kind in ("net", "ip") and val.prefixlen == 0)


def atom_layer_states(
    atom: tuple,
    use_srt: bool,
    abi: int | None,
    platform_name: str = "linux",
    lang: str = "zh",
) -> dict[str, str]:
    """Evaluate per-layer execution status for one parsed permission atom.

    Aligns with Table 5-x (5.5.2), dynamic ABI degradation, and grading.enforceability.
    """
    en = grading.normalize_lang(lang) == "en"
    st_exact = "exact" if en else "精确"
    st_relaxed = "relaxed" if en else "放宽"
    st_tightened = "tightened" if en else "收紧"
    st_un = "unenforceable" if en else "不能"

    cat, act, s = atom
    abi_eff = abi if abi is not None else 0
    has_landlock = (platform_name.lower() == "linux") and (abi_eff > 0)

    if cat == "fs":
        _, rec = s
        gateway = st_relaxed
        proxy = "—"
        client = st_un
        if not has_landlock:
            sandbox = st_un
            overall = st_un
            by = "none"
            note = "No Landlock sandbox available; filesystem access cannot be confined" if en else "无 Landlock 沙箱，无法限制文件系统访问"
        elif rec or act == "read":
            sandbox = st_exact
            overall = st_exact
            by = "sandbox"
            note = ""
        elif act == "delete":
            sandbox = st_relaxed
            overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
            by = "sandbox"
        else:
            sandbox = st_relaxed
            overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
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
        host, ports = s
        kind = host[0]
        is_any = _is_anyhost(host)
        n_ports = scope.count_ports(ports)
        wide_partial_ll = (not scope.is_all_ports(ports)) and (n_ports > scope.MAX_EXACT_PORT_EXPANSION)
        wide_srt = n_ports > scope.MAX_EXACT_PORT_EXPANSION
        gateway = st_relaxed
        client = st_un
        if not has_landlock or abi_eff < 4:
            sandbox = st_un
        elif wide_partial_ll:
            sandbox = st_tightened
        elif act == "http":
            if en:
                sandbox = "exact (TCP 80/443)" if is_any else "relaxed (TCP 80/443)"
            else:
                sandbox = "精确（TCP 80/443）" if is_any else "放宽（TCP 80/443）"
        else:
            if is_any:
                if en:
                    sandbox = "exact (TCP; UDP blocked by seccomp)" if abi_eff < 10 else "exact"
                else:
                    sandbox = "精确（TCP；UDP 由 seccomp 禁止）" if abi_eff < 10 else "精确"
            else:
                sandbox = "relaxed (by port)" if en else "放宽（按端口）"

        if not use_srt:
            proxy = "—"
        elif is_any or kind == "net" or wide_srt or grading.srt_host_blocker(host, lang=lang):
            proxy = st_tightened
        elif act == "connect":
            proxy = "exact (TCP), tightened (UDP)" if en else "TCP 精确，UDP 收紧"
        else:
            proxy = st_exact

        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
        if overall == st_un:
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
        h, ports = s
        n_ports = scope.count_ports(ports)
        wide_partial_ll = (not scope.is_all_ports(ports)) and (n_ports > scope.MAX_EXACT_PORT_EXPANSION)
        gateway = st_un
        client = st_un
        if not has_landlock or abi_eff < 4:
            sandbox = st_un
        elif wide_partial_ll:
            sandbox = st_tightened
        elif h == "localhost":
            sandbox = st_relaxed
        else:
            if en:
                sandbox = "exact (TCP)" if abi_eff < 10 else "exact"
            else:
                sandbox = "精确（TCP）" if abi_eff < 10 else "精确"
        proxy = st_tightened if use_srt else "—"
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
        if overall == st_un:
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
        gateway = st_un
        proxy = "—"
        client = st_un
        if not has_landlock:
            return {
                "gateway": gateway,
                "sandbox": st_un,
                "proxy": proxy,
                "client": client,
                "overall": st_un,
                "by": "none",
                "note": "No Landlock sandbox available; subprocess execution cannot be confined" if en else "无 Landlock 沙箱，无法限制子进程执行",
            }
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
        return {
            "gateway": gateway,
            "sandbox": st_relaxed,
            "proxy": proxy,
            "client": client,
            "overall": overall,
            "by": "sandbox",
            "note": note,
        }

    if cat == "proc" and act == "signal":
        gateway = st_un
        proxy = "—"
        client = st_un
        if not has_landlock:
            return {
                "gateway": gateway,
                "sandbox": st_un,
                "proxy": proxy,
                "client": client,
                "overall": st_un,
                "by": "none",
                "note": "No Landlock sandbox available; signal scope cannot be isolated" if en else "无 Landlock 沙箱，无法隔离信号范围",
            }
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
        sandbox = st_exact if abi_eff >= 6 else st_relaxed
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
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
        return {
            "gateway": st_un,
            "sandbox": st_exact,
            "proxy": "—",
            "client": st_relaxed,
            "overall": overall,
            "by": "sandbox",
            "note": note,
        }

    if cat == "secret" and act == "use":
        _, host = s
        gateway = st_un
        sandbox = st_un
        client = st_relaxed
        if _is_anyhost(host) or host[0] == "net":
            proxy = st_un if use_srt else "—"
        elif use_srt:
            proxy = st_tightened if grading.srt_host_blocker(host, lang=lang) else st_exact
        else:
            proxy = "—"
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
        by = "proxy" if overall in (st_exact, st_tightened) and use_srt else "none"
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
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
        return {
            "gateway": st_relaxed,
            "sandbox": st_un,
            "proxy": st_un if use_srt else "—",
            "client": st_relaxed,
            "overall": overall,
            "by": "gateway+client",
            "note": note,
        }

    if cat == "dev":
        gateway = st_un
        proxy = "—"
        client = st_un
        if not has_landlock:
            return {
                "gateway": gateway,
                "sandbox": st_un,
                "proxy": proxy,
                "client": client,
                "overall": st_un,
                "by": "none",
                "note": "No Landlock sandbox available; peripheral or desktop session access cannot be confined" if en else "无 Landlock 沙箱，无法限制外设或会话访问",
            }
        overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
        sandbox = st_exact if act in ("camera", "microphone") else st_relaxed
        return {
            "gateway": gateway,
            "sandbox": sandbox,
            "proxy": proxy,
            "client": client,
            "overall": overall,
            "by": "sandbox",
            "note": note,
        }

    overall, note = grading.enforceability(atom, use_srt=use_srt, abi=abi_eff, lang=lang)
    return {
        "gateway": st_un,
        "sandbox": st_un,
        "proxy": "—",
        "client": st_un,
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
    lang: str = "zh",
) -> dict[str, Any]:
    """Generate the machine-readable enforceability report matching 5.5.5 JSON schema."""
    en = grading.normalize_lang(lang) == "en"
    st_exact = "exact" if en else "精确"
    summary_keys = SUMMARY_STATES_EN if en else SUMMARY_STATES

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
    summary_counts = {state: 0 for state in summary_keys}

    status_overrides = getattr(compiled, "atom_status_overrides", None) or {}
    for idx, (txt, pa) in enumerate(zip(loaded.process_atom_texts, loaded.process_atoms)):
        states = atom_layer_states(pa, use_srt=use_srt, abi=effective_abi, platform_name=platform_name, lang=lang)
        if txt in status_overrides:
            ov_st, ov_note = status_overrides[txt]
            states["overall"] = ov_st
            states["note"] = ov_note
            if use_srt and pa[0] == "secret":
                states["proxy"] = ov_st
                states["by"] = "proxy"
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
        if pa[0] == "secret" and states["overall"] == st_exact:
            entry["needs"] = ["tlsTerminate"]

        summary_counts[states["overall"]] = summary_counts.get(states["overall"], 0) + 1
        atoms_report.append(entry)

    extra_map = compute_granularity_mismatch(loaded)
    if extra_map:
        gran_note = (
            "The OS sandbox can enforce permissions only at process granularity: each tool inherits sibling tools' permissions in the OS layer; per-tool separation relies solely on the protocol gateway."
            if en else
            "系统层只能按进程执行：每个工具在系统层多拿到了其他工具声明的权限，只有网关层能按工具区分"
        )
    elif loaded.has_tools_section:
        gran_note = (
            "Each tool's effective permissions match the process-level union; no cross-tool granularity mismatch."
            if en else
            "各工具的有效权限与进程级并集一致，无跨工具粒度错配"
        )
    else:
        gran_note = (
            "Manifest declares server-level permissions only; no tool-level granularity mismatch."
            if en else
            "清单未按工具细分权限，不存在工具级粒度错配"
        )

    warnings = list(getattr(compiled, "warnings", []) or [])
    if (effective_abi is None or effective_abi == 0) and not any("Landlock" in w for w in warnings):
        warnings.append(
            "No Landlock support on this host: OS-sandbox file, process, and network isolation are unavailable and downgraded to unenforceable."
            if en else
            "当前运行环境无 Landlock 支持：系统沙箱的文件/进程/网络隔离不可用，已降级为不能。"
        )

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


def _by_label(by: str, lang: str = "zh") -> str:
    if grading.normalize_lang(lang) == "en":
        mapping_en = {
            "sandbox": "enforced by OS sandbox",
            "proxy": "enforced by outbound proxy (by hostname)",
            "gateway": "enforced by protocol gateway",
            "gateway+client": "constrained by protocol gateway and client config",
            "client": "enforced by client config",
            "none": "cannot be enforced by underlying layers",
        }
        return mapping_en.get(by, f"enforced by {by}")
    mapping = {
        "sandbox": "由系统沙箱执行",
        "proxy": "由出站代理按域名/主机执行",
        "gateway": "由协议网关执行",
        "gateway+client": "由协议网关与客户端配置共同限制",
        "client": "由客户端配置执行",
        "none": "无法由底层强制执行",
    }
    return mapping.get(by, f"由 {by} 执行")


def format_report_summary(report: dict[str, Any], loaded: LoadedManifest, lang: str | None = None) -> str:
    """Format the human-readable report summary (Chinese by default; English when lang='en')."""
    if lang is None:
        sc = report.get("summary_counts", {}) or {}
        eff_lang = "en" if "exact" in sc else "zh"
    else:
        eff_lang = grading.normalize_lang(lang)
    en = eff_lang == "en"
    exact_values = ("exact", "精确")

    atoms = report.get("atoms", [])
    total = len(atoms)
    if total == 0:
        lines = [
            f"{loaded.server_name} declares no permissions (0 items)."
            if en else
            f"{loaded.server_name} 未声明任何权限（0 项）。"
        ]
    else:
        parsed_by_text = dict(zip(loaded.process_atom_texts, loaded.process_atoms))
        non_exact = [a for a in atoms if a.get("overall") not in exact_values]
        exact = [a for a in atoms if a.get("overall") in exact_values]

        if non_exact:
            lines = [
                f"{loaded.server_name} requests {total} permission(s). {len(non_exact)} cannot be enforced exactly:"
                if en else
                f"{loaded.server_name} 申请 {total} 项权限。有 {len(non_exact)} 项权限不能被完全执行："
            ]
        else:
            lines = [
                f"{loaded.server_name} requests {total} permission(s). All {total} can be deterministically enforced:"
                if en else
                f"{loaded.server_name} 申请 {total} 项权限。全部 {total} 项都能被确定性地执行："
            ]

        state_zh_to_en = {"精确": "exact", "放宽": "relaxed", "收紧": "tightened", "不能": "unenforceable"}
        for entry in non_exact + exact:
            txt = entry["atom"]
            pa = parsed_by_text.get(txt)
            if pa is None:
                pa = scope.parse_atom(txt, loaded.vars)
            desc = grading.describe(pa, loaded.vars, lang=eff_lang)
            overall = entry.get("overall", "")
            note = entry.get("note", "")
            if overall not in exact_values:
                if en:
                    ov = state_zh_to_en.get(overall, overall)
                    tail = f" -- {note}" if note else ""
                    lines.append(f"- [{ov}] {desc} ({txt}){tail}")
                else:
                    tail = f" —— {note}" if note else ""
                    lines.append(f"- [{overall}] {desc}（{txt}）{tail}")
            else:
                if en:
                    lines.append(f"- {desc} -- {_by_label(entry.get('by', 'sandbox'), eff_lang)}")
                else:
                    lines.append(f"- {desc} —— {_by_label(entry.get('by', 'sandbox'), eff_lang)}")

    for w in report.get("warnings", []):
        lines.append(f"⚠ {w}")
    for c in report.get("conflicts", []):
        if isinstance(c, dict):
            msg = c.get("reason") or c.get("message") or str(c)
        else:
            msg = str(c)
        if en:
            lines.append(f"⚠ Backend conflict: {msg}" if not msg.startswith("Backend conflict") else f"⚠ {msg}")
        else:
            lines.append(f"⚠ 后端冲突：{msg}")

    gran = report.get("granularity", {}) or {}
    extra = gran.get("process_effective_extra") or {}
    if extra:
        if en:
            details = "; ".join(f"{t} can also use {', '.join(xs)} at the OS layer" for t, xs in extra.items())
            lines.append("")
            lines.append(f"Note: the OS sandbox grants permissions per server process, so {details}; per-tool separation is enforced only by the gateway.")
        else:
            details = "；".join(f"{t} 在系统层也能使用 {', '.join(xs)}" for t, xs in extra.items())
            lines.append("")
            lines.append(f"注意：系统沙箱只能按整个服务器放权，因此 {details}；按工具的区分只由网关保证。")
    elif gran.get("note"):
        lines.append("")
        if en:
            note_txt = gran["note"]
            lines.append(f"Note: {note_txt}" if note_txt.endswith(".") else f"Note: {note_txt}.")
        else:
            lines.append(f"注意：{gran['note']}。")

    media_cnt = report.get("uninspected_media_count", 0)
    if media_cnt:
        if en:
            lines.append(f"Notice: {media_cnt} uninspected multimedia return item(s) (image/audio) encountered in this run.")
        else:
            lines.append(f"提示：本次运行共遇到 {media_cnt} 个未检查内容的多媒体返回项（image/audio）。")

    return "\n".join(lines)
