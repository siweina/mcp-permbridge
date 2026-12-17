"""Manifest compiler: translates LoadedManifest into Gateway, Landlock+seccomp, srt, and Client configs."""
from __future__ import annotations

from dataclasses import dataclass
import os
import pathlib
import shutil
import sys
from typing import Any

from . import grading, manifest, pb_landlock, scope


class CompileError(ValueError):
    """Raised when a manifest cannot be compiled into a valid enforcement plan."""


@dataclass
class CompiledPlan:
    server: str
    use_srt: bool
    backend_reason: str
    capabilities: dict[str, Any]
    gateway_policy: dict[str, Any]
    landlock_config: dict[str, Any]
    srt_config: dict[str, Any] | None
    client_configs: dict[str, Any]
    baseline_summary: dict[str, Any]
    warnings: list[str]
    conflicts: list[str]
    atom_compiled_details: list[dict[str, Any]]
    layers: list[str]
    srt_standalone_config: dict[str, Any] | None = None
    atom_status_overrides: dict[str, tuple[str, str]] | None = None


def detect_capabilities(max_abi: int | None = None) -> dict[str, Any]:
    """Probe platform, Landlock ABI version, srt binary availability, and python3-seccomp."""
    abi = pb_landlock.detect_landlock_abi()
    eff_abi = (min(abi, max_abi) if max_abi is not None else abi) if abi is not None else None
    srt_path = shutil.which("srt")
    return {
        "platform": sys.platform,
        "landlock_abi": abi,
        "effective_abi": eff_abi,
        "srt_available": srt_path is not None,
        "srt_path": srt_path,
        "seccomp_available": pb_landlock._seccomp_mod is not None,
    }


def _host_to_srt_str(host: tuple[str, Any]) -> str | None:
    kind, val = host
    if kind == "host":
        return str(val)
    if kind == "sub":
        return f"*.{val}"
    if kind == "ip":
        addr = str(val.network_address)
        return f"[{addr}]" if ":" in addr else addr
    return None


def _expand_ports(port_ranges: list[tuple[int, int]], *, en: bool = False) -> list[int]:
    """Expand inclusive port ranges accurately up to MAX_EXACT_PORT_EXPANSION ports.

    Never silently drops intermediate ports: raises CompileError when the total
    distinct port count exceeds scope.MAX_EXACT_PORT_EXPANSION. Full-port
    wildcards (1-65535) for local Landlock rules are handled separately via
    tcp_connect_all / tcp_bind_all before calling this helper.
    """
    merged = scope.merge_port_ranges(port_ranges)
    total = scope.count_ports(merged)
    if total > scope.MAX_EXACT_PORT_EXPANSION:
        span_str = ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in merged)
        if en:
            raise CompileError(
                f"Port range '{span_str}' spans {total} ports, exceeding the exact enumeration limit "
                f"of {scope.MAX_EXACT_PORT_EXPANSION} ports. Narrow the range to <= {scope.MAX_EXACT_PORT_EXPANSION} ports "
                "(or use '*' / 1-65535 in local Landlock mode without srt)."
            )
        raise CompileError(
            f"端口区间 '{span_str}' 共包含 {total} 个端口，超过精确展开上限 {scope.MAX_EXACT_PORT_EXPANSION}；"
            f"为避免静默丢弃中间端口，编译已中止。请将范围收窄至 <= {scope.MAX_EXACT_PORT_EXPANSION} 个端口"
            "（或在非 srt 本地 Landlock 模式下使用 '*' / 1-65535）。"
        )
    ports: list[int] = []
    for lo, hi in merged:
        ports.extend(range(lo, hi + 1))
    return ports


def _unique_append(lst: list[str], item: str) -> None:
    if item not in lst:
        lst.append(item)


def _unique_append_int(lst: list[int], item: int) -> None:
    if item not in lst:
        lst.append(item)


def _compile_client_configs(loaded: manifest.LoadedManifest, env_allow: list[str]) -> dict[str, Any]:
    is_windows = any(len(v) >= 2 and v[1] == ":" for v in loaded.vars.values())
    tools = sorted(loaded.tool_effective_texts.keys()) if loaded.has_tools_section else []
    allow_tools: list[str] = []
    ask_tools: list[str] = []
    for tname in tools:
        atoms = loaded.tool_effective_atoms[tname]
        max_lv = max((grading.grade_atom(a, loaded.vars, windows=is_windows)[0] for a in atoms), default=grading.L1)
        if max_lv >= grading.L3:
            ask_tools.append(tname)
        else:
            allow_tools.append(tname)

    sanitized_srv = loaded.server_name.replace(".", "_").replace(" ", "_")

    if not loaded.has_tools_section:
        note = "Manifest omits tools section; enumerate tools from tools/list before restricting client allowlists"
        return {
            "claude_code": {
                "note": note,
                "permissions": {"allow": [], "ask": [], "deny": []},
            },
            "codex": {
                "note": note,
                "tools": {},
                "env_vars": list(env_allow),
            },
            "antigravity": {
                "note": note,
                "rules": {},
            },
        }

    # Explicitly enumerate every declared tool; NEVER emit wildcards (*)
    claude_code = {
        "allowedTools": list(tools),
        "permissions": {
            "allow": [f"mcp__{sanitized_srv}__{t}" for t in allow_tools],
            "ask": [f"mcp__{sanitized_srv}__{t}" for t in ask_tools],
            "deny": [],
        },
    }

    codex = {
        "enabled_tools": list(tools),
        "tools": {
            t: {"approval_mode": "ask" if t in ask_tools else "approve"}
            for t in tools
        },
        "env_vars": list(env_allow),
    }

    antigravity = {
        "enabledTools": list(tools),
        "rules": {
            f"mcp({loaded.server_name}/{t})": "ask" if t in ask_tools else "allow"
            for t in tools
        },
    }

    return {
        "antigravity": antigravity,
        "claude_code": claude_code,
        "codex": codex,
    }


def _describe_atom_compiled(
    atom: tuple,
    use_srt: bool,
    eff_abi: int | None,
) -> dict[str, Any]:
    cat, act, s = atom
    compiled: dict[str, Any] = {}
    if cat == "fs":
        p, rec = s
        if act == "read":
            compiled["landlock.ro"] = p
        elif act == "write":
            if rec:
                compiled["landlock.rw_dir"] = p
            elif os.path.isfile(p):
                compiled["landlock.rw_file"] = p
            else:
                compiled["landlock.make_reg_parent"] = os.path.dirname(p) or "/"
        elif act == "delete":
            compiled["landlock.delete_dir"] = p if rec else (os.path.dirname(p) or "/")
    elif cat == "proc" and act == "exec":
        compiled["landlock.exec"] = s[0]
    elif cat == "proc" and act == "signal":
        compiled["landlock.scope"] = "SCOPE_SIGNAL" if (eff_abi is None or eff_abi >= 6) else "unsupported"
    elif cat == "net" and act in ("http", "connect"):
        host, ports = s
        hstr = _host_to_srt_str(host)
        if use_srt and hstr:
            compiled["srt.allowedDomains"] = [f"{hstr}:{p}" for p in _expand_ports(ports)]
        elif use_srt:
            compiled["srt.allowedDomains"] = "blocked (backend conflict)"
        elif scope.is_all_ports(ports):
            compiled["landlock.tcp_connect"] = "all (1-65535)"
        else:
            compiled["landlock.tcp_connect"] = _expand_ports(ports)
    elif cat == "net" and act == "listen":
        if use_srt:
            compiled["landlock.tcp_bind"] = "blocked (isolated srt netns)"
        elif scope.is_all_ports(s[1]):
            compiled["landlock.tcp_bind"] = "all (1-65535)"
        else:
            compiled["landlock.tcp_bind"] = _expand_ports(s[1])
    elif cat == "env":
        compiled["env.allow"] = s
    elif cat == "secret":
        name, host = s
        hstr = _host_to_srt_str(host)
        if use_srt and hstr:
            compiled["srt.mask"] = {"name": name, "injectHosts": [hstr]}
    elif cat == "dev":
        if act == "camera":
            compiled["landlock.dev"] = "/dev/video*"
        elif act == "microphone":
            compiled["landlock.dev"] = "/dev/snd"
        else:
            compiled["seccomp.allow_af_unix"] = True
    return compiled


def compile_manifest(
    loaded: manifest.LoadedManifest,
    command: list[str],
    state_dir: str | os.PathLike,
    capabilities: dict[str, Any] | None = None,
    force_srt: bool | None = None,
    other_server_tools: list[str] | None = None,
    client_target: str = "antigravity",
    lang: str = "zh",
) -> CompiledPlan:
    """Compile a validated LoadedManifest into executable policies for all layers."""
    en = grading.normalize_lang(lang) == "en"
    if capabilities is None:
        capabilities = detect_capabilities()

    eff_abi = capabilities.get("effective_abi")
    abi_for_grading = eff_abi if eff_abi is not None else 0

    srt_available = capabilities.get("srt_available", True)
    srt_unavailable_fallback = False
    needs_srt = grading.plan_backend(loaded.process_atoms)
    if force_srt is not None:
        use_srt = bool(force_srt)
        if use_srt and not srt_available:
            raise CompileError(
                "srt outbound proxy was explicitly requested (--force-srt), but the 'srt' binary is not available on this host."
                if en else
                "已显式要求启用 srt 出站代理，但当前宿主机未检测到 srt 可执行文件。"
            )
        if en:
            backend_reason = "Explicitly enabled srt outbound proxy" if use_srt else "Explicitly disabled srt outbound proxy"
        else:
            backend_reason = "显式指定启用 srt 出站代理" if use_srt else "显式指定不经过 srt 出站代理"
    else:
        if needs_srt and not srt_available:
            use_srt = False
            srt_unavailable_fallback = True
            backend_reason = (
                "Hostname/credential rules require srt, but 'srt' is unavailable on this host; falling back to local Landlock (degraded)"
                if en else
                "清单含按主机名联网或凭据代填规则，但本机未安装 srt，已降级为仅使用本地 Landlock（部分权限降级）"
            )
        else:
            use_srt = needs_srt
            if use_srt:
                triggers = [
                    txt for txt, pa in zip(loaded.process_atom_texts, loaded.process_atoms)
                    if grading._needs_proxy(pa)
                ]
                if en:
                    backend_reason = f"{', '.join(triggers)} require(s) the srt outbound proxy"
                else:
                    backend_reason = f"{'、'.join(triggers)} 需要出站代理"
            else:
                backend_reason = (
                    "No hostname-scoped network rules or host-bound credentials; srt outbound proxy not required"
                    if en else
                    "无按主机名网络规则或指定主机凭据，不需要出站代理"
                )

    # Parse process atoms into Landlock, srt, and seccomp directives
    fs_read: list[str] = []
    fs_read_files: list[str] = []
    fs_write_dirs: list[str] = []
    fs_write_files_existing: list[str] = []
    fs_write_parents_new: list[str] = []
    fs_delete_dirs: list[str] = []
    fs_exec: list[str] = []
    dev_paths: list[str] = []
    tcp_connect: list[int] = []
    tcp_bind: list[int] = []
    tcp_connect_all = False
    tcp_bind_all = False
    env_allow: list[str] = []
    secret_names: list[str] = []

    srt_allowed_domains: list[str] = []
    srt_env_vars: list[dict[str, Any]] = []
    srt_allow_write: list[str] = []

    has_session_dev = False
    has_net_egress = False
    has_single_file_write = False
    has_single_file_write_new = False
    has_single_file_delete = False
    has_wildcard_secret = False
    has_cidr_secret = False
    net_egress_atoms: list[tuple[tuple[str, Any], list[tuple[int, int]]]] = []
    concrete_secrets: list[tuple[str, tuple[str, Any], str]] = []

    # Rules checked against state_dir overlap before returning
    write_delete_overlap_check: list[tuple[str, int]] = []

    for atom in loaded.process_atoms:
        cat, act, s = atom
        if cat == "fs":
            p, rec = s
            if os.path.islink(p):
                real_p = os.path.realpath(p)
                raise CompileError(
                    f"Filesystem permission path '{p}' is a symlink resolving to '{real_p}'; "
                    "declare canonical realpaths in manifests to prevent symlink-based scope expansion."
                    if en else
                    f"文件权限路径 '{p}' 是指向 '{real_p}' 的符号链接；请在清单中声明规范真实路径，避免符号链接导致权限扩张。"
                )
            if act == "read":
                if rec or os.path.isdir(p):
                    _unique_append(fs_read, p)
                else:
                    _unique_append(fs_read_files, p)
            elif act == "write":
                if rec:
                    _unique_append(fs_write_dirs, p)
                    _unique_append(srt_allow_write, p)
                    write_delete_overlap_check.append((p, pb_landlock.RW_DIR_ACCESS))
                else:
                    has_single_file_write = True
                    if os.path.isfile(p):
                        _unique_append(fs_write_files_existing, p)
                        _unique_append(srt_allow_write, os.path.dirname(p) or "/")
                        write_delete_overlap_check.append((p, pb_landlock.FS_WRITE_FILE | pb_landlock.FS_TRUNCATE))
                    else:
                        has_single_file_write_new = True
                        parent = os.path.dirname(p) or "/"
                        _unique_append(fs_write_parents_new, parent)
                        _unique_append(srt_allow_write, parent)
                        write_delete_overlap_check.append((parent, pb_landlock.FS_MAKE_REG | pb_landlock.FS_WRITE_FILE | pb_landlock.FS_TRUNCATE))
            elif act == "delete":
                if rec:
                    _unique_append(fs_delete_dirs, p)
                    _unique_append(srt_allow_write, p)
                    write_delete_overlap_check.append((p, pb_landlock.DELETE_DIR_ACCESS))
                else:
                    has_single_file_delete = True
                    parent = os.path.dirname(p) or "/"
                    _unique_append(fs_delete_dirs, parent)
                    _unique_append(srt_allow_write, parent)
                    write_delete_overlap_check.append((parent, pb_landlock.DELETE_DIR_ACCESS))
        elif cat == "proc" and act == "exec":
            _unique_append(fs_exec, s[0])
        elif cat == "net":
            if act in ("http", "connect"):
                has_net_egress = True
                host, port_ranges = s
                net_egress_atoms.append((host, port_ranges))
                hstr = _host_to_srt_str(host)
                if use_srt:
                    if hstr is not None:
                        for pt in _expand_ports(port_ranges, en=en):
                            _unique_append(srt_allowed_domains, f"{hstr}:{pt}")
                else:
                    if scope.is_all_ports(port_ranges):
                        tcp_connect_all = True
                    else:
                        for pt in _expand_ports(port_ranges, en=en):
                            _unique_append_int(tcp_connect, pt)
            elif act == "listen":
                if not use_srt:
                    if scope.is_all_ports(s[1]):
                        tcp_bind_all = True
                    else:
                        for pt in _expand_ports(s[1], en=en):
                            _unique_append_int(tcp_bind, pt)
        elif cat == "env":
            _unique_append(env_allow, s)
        elif cat == "secret":
            name, host = s
            _unique_append(secret_names, name)
            hstr = _host_to_srt_str(host)
            if grading._is_anyhost(host):
                has_wildcard_secret = True
            elif host[0] == "net":
                has_cidr_secret = True
            else:
                concrete_secrets.append((name, host, hstr or str(host[1])))
                if use_srt and hstr is not None:
                    srt_env_vars.append({"name": name, "mode": "mask", "injectHosts": [hstr]})
        elif cat == "dev":
            if act == "camera":
                _unique_append(dev_paths, "/dev/video*")
            elif act == "microphone":
                _unique_append(dev_paths, "/dev/snd")
            else:
                has_session_dev = True

    # Enforce hard state_dir write/delete isolation during compilation too
    pb_landlock.assert_state_dir_protected(write_delete_overlap_check, state_dir)

    block_unix = not has_session_dev
    block_udp = eff_abi is None or eff_abi < 10
    block_io_uring = True
    enable_scope = eff_abi is None or eff_abi >= 6
    scope_abstract_unix = not has_session_dev
    log_new_exec = True

    if not use_srt and has_net_egress and block_udp and not tcp_connect_all:
        _unique_append_int(tcp_connect, 53)

    restrict_net = eff_abi is None or eff_abi >= 4
    auto_srt_ports = bool(use_srt)

    raw_abi = capabilities.get("landlock_abi")
    capped_max_abi = eff_abi if (raw_abi is not None and eff_abi is not None and eff_abi < raw_abi) else None

    landlock_config: dict[str, Any] = {
        "fs_read": fs_read,
        "fs_read_files": fs_read_files,
        "fs_write_dirs": fs_write_dirs,
        "fs_write_files_existing": fs_write_files_existing,
        "fs_write_parents_new": fs_write_parents_new,
        "fs_delete_dirs": fs_delete_dirs,
        "fs_exec": fs_exec,
        "dev_paths": dev_paths,
        "tcp_connect": [] if tcp_connect_all else tcp_connect,
        "tcp_bind": [] if tcp_bind_all else tcp_bind,
        "tcp_connect_all": tcp_connect_all,
        "tcp_bind_all": tcp_bind_all,
        "restrict_net": restrict_net,
        "auto_srt_ports": auto_srt_ports,
        "block_unix": block_unix,
        "block_udp": block_udp,
        "block_io_uring": block_io_uring,
        "enable_scope": enable_scope,
        "scope_abstract_unix": scope_abstract_unix,
        "log_new_exec": log_new_exec,
        "env_allow": env_allow,
        "secret_names": secret_names,
        "use_srt": use_srt,
        "max_abi": capped_max_abi,
        "server_dir": loaded.vars.get("SERVER_DIR"),
        "state_dir": os.path.abspath(os.fspath(state_dir)),
        "command": list(command),
    }

    srt_config: dict[str, Any] | None = None
    network_cfg_base: dict[str, Any] = {
        "allowedDomains": srt_allowed_domains,
        "deniedDomains": [],
    }
    if srt_env_vars:
        network_cfg_base["tlsTerminate"] = {"enabled": True}

    if use_srt:
        for extra_tmp in (os.environ.get("TMPDIR"), loaded.vars.get("TMP"), "/tmp", "/tmp/claude"):
            if extra_tmp:
                _unique_append(srt_allow_write, extra_tmp)
        srt_config = {
            "network": dict(network_cfg_base),
            "filesystem": {
                "denyRead": [],
                "allowWrite": list(srt_allow_write),
                "denyWrite": [],
            },
        }
        if srt_env_vars:
            srt_config["credentials"] = {"envVars": list(srt_env_vars)}

    # Build a fair standalone srt baseline config for --mode srt-only comparison (Fix 5)
    standalone_deny_read: list[str] = []
    home_root = loaded.vars.get("HOME")
    if home_root:
        home_clean = home_root.rstrip("/\\")
        for rel in (
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".azure",
            ".config/gcloud",
            ".docker",
            ".netrc",
            ".git-credentials",
            ".npmrc",
            ".pypirc",
            ".config/google-chrome",
            ".mozilla/firefox",
        ):
            _unique_append(standalone_deny_read, f"{home_clean}/{rel}")
    for abs_sens in grading.SENSITIVE_ABS:
        _unique_append(standalone_deny_read, abs_sens)
    _unique_append(standalone_deny_read, os.path.abspath(os.fspath(state_dir)))

    standalone_allow_write: list[str] = []
    if loaded.vars.get("WORKSPACE"):
        _unique_append(standalone_allow_write, loaded.vars["WORKSPACE"])
    for p in srt_allow_write:
        _unique_append(standalone_allow_write, p)
    _unique_append(standalone_allow_write, "/tmp/claude")

    srt_standalone_config: dict[str, Any] = {
        "network": dict(network_cfg_base),
        "filesystem": {
            "denyRead": standalone_deny_read,
            "allowWrite": standalone_allow_write,
            "denyWrite": [],
        },
    }
    if srt_env_vars:
        srt_standalone_config["credentials"] = {"envVars": list(srt_env_vars)}

    client_configs = _compile_client_configs(loaded, env_allow)

    gateway_policy = {
        "server": loaded.server_name,
        "vars": dict(loaded.vars),
        "has_tools_section": loaded.has_tools_section,
        "server_atoms": list(loaded.server_atom_texts),
        "tool_effective_atoms": {t: list(v) for t, v in loaded.tool_effective_texts.items()},
        "process_atoms": list(loaded.process_atom_texts),
        "other_server_tools": list(other_server_tools or []),
    }

    # Warnings & conflicts
    cw = grading.config_warnings(loaded.process_atoms, use_srt, abi=abi_for_grading, lang=lang)
    conflicts = [w for w in cw if ("后端冲突" in w or "Backend conflict" in w)]
    warnings = [w for w in cw if w not in conflicts]

    if has_single_file_write_new:
        warnings.append(
            "Single-file fs.write for a non-existent path cannot be granted per-file; relaxed to MAKE_REG on its parent directory."
            if en else
            "单个不存在文件的 fs.write 无法按单文件授予新建权，已放宽至其父目录的 MAKE_REG。"
        )
    if has_single_file_write:
        warnings.append(
            "Single-file fs.write also requires fs.delete in the manifest if the server saves via write-temp-and-rename."
            if en else
            "单个文件的 fs.write 若采用“写临时文件再改名”保存，还需在清单中声明 fs.delete。"
        )
    if has_single_file_delete:
        warnings.append(
            "Single-file fs.delete can only be granted at the parent-directory level in Linux Landlock."
            if en else
            "单个文件的 fs.delete 在 Landlock 中只能放宽到其父目录。"
        )
    if eff_abi is not None and eff_abi < 6:
        warnings.append(
            f"Host kernel Landlock ABI v{eff_abi} < 6: SCOPE_SIGNAL and abstract Unix-socket scoping are unavailable."
            if en else
            f"本机内核 Landlock ABI v{eff_abi} < 6：不支持信号作用域（SCOPE_SIGNAL）与抽象 Unix 套接字隔离。"
        )
    if eff_abi is not None and eff_abi < 7:
        warnings.append(
            f"Host kernel Landlock ABI v{eff_abi} < 7: cross-execve Landlock audit flag (LOG_NEW_EXEC_ON) is unavailable."
            if en else
            f"本机内核 Landlock ABI v{eff_abi} < 7：不支持跨 execve 审计日志标记（LOG_NEW_EXEC_ON）。"
        )
    if use_srt and pb_landlock._is_node_command(command):
        warnings.append(
            "Node.js server detected with srt enabled: launcher will inject NODE_USE_ENV_PROXY=1 so requests route through the proxy."
            if en else
            "检测到 Node.js 服务器且启用了 srt：启动器将自动注入 NODE_USE_ENV_PROXY=1 以使请求走代理。"
        )
    if srt_unavailable_fallback:
        warnings.append(
            "srt binary not found on host: falling back to local Landlock without hostname egress proxy or credential injection."
            if en else
            "本机未检测到 srt 可执行文件：已降级为本地 Landlock，无法按域名过滤出站或代填凭据。"
        )
    if has_wildcard_secret:
        warnings.append(
            "secret.use with wildcard host '@*' cannot be injected by srt; the server process can read the plaintext secret."
            if en else
            "secret.use 使用通配主机 @* 时无法由 srt 代填凭据，在 srt 模式下服务器能看到凭据原文。"
        )
    if has_cidr_secret:
        warnings.append(
            "secret.use with CIDR host cannot be injected by srt; declare concrete hostnames or single IPs instead."
            if en else
            "secret.use 使用 CIDR 地址段时无法由 srt 代填凭据，请改用具体主机名或单个 IP。"
        )

    # Three-tier validation & warnings for concrete secret.use targets
    has_https_capable_secret = False
    port80_only_secrets: set[tuple[str, tuple[str, Any]]] = set()
    for sec_name, sec_host, sec_hstr in concrete_secrets:
        covering_ranges: list[tuple[int, int]] = []
        for net_host, port_ranges in net_egress_atoms:
            if scope.host_le(sec_host, net_host):
                covering_ranges.extend(port_ranges)
        if not covering_ranges:
            if en:
                raise CompileError(
                    f"Credential configuration error: secret.use:{sec_name}@{sec_hstr} has no covering net.http or net.connect atom for host {sec_hstr}; "
                    "srt requires credential target hosts to appear in the network allowlist."
                )
            raise CompileError(
                f"凭据配置错误：secret.use:{sec_name}@{sec_hstr} 没有对应的 net.http 或 net.connect 联网原子覆盖目标主机 {sec_hstr}；"
                "srt 要求代填凭据的目标主机必须在允许列表里，否则会拒绝配置。"
            )
        if all(lo == 80 and hi == 80 for lo, hi in covering_ranges):
            port80_only_secrets.add((sec_name, sec_host))
            warnings.append(
                f"secret.use:{sec_name}@{sec_hstr} is covered only on port 80 (plaintext HTTP); credential will not be injected (srt injects over HTTPS only and permbridge keeps allowPlaintextInject disabled)."
                if en else
                f"secret.use:{sec_name}@{sec_hstr} 覆盖目标主机的端口只有 80（明文 HTTP），凭据不会被代填（srt 只在 HTTPS 连接里代填，permbridge 不开启 allowPlaintextInject）。"
            )
        else:
            has_https_capable_secret = True

    if has_https_capable_secret:
        warnings.append(
            "secret.use injects credentials over HTTPS connections only; plaintext HTTP requests on non-80 ports will not receive the credential."
            if en else
            "secret.use 只在 HTTPS 连接里代填；端口号看不出协议，服务器如果用明文访问其他端口，同样不会代填。"
        )

    # Baseline summary
    baseline_summary = pb_landlock.build_baseline(
        command=command,
        server_dir=loaded.vars.get("SERVER_DIR"),
        use_srt=use_srt,
        env=os.environ,
        extra_exec=fs_exec,
        has_net_no_srt=(not use_srt and has_net_egress),
        state_dir=os.path.abspath(os.fspath(state_dir)),
    )
    if use_srt:
        baseline_summary["note"] = (
            "DNS is resolved by the srt outbound proxy; TCP port 53 is not opened in the sandbox"
            if en else
            "经过 srt，域名由代理解析，不需要放行 TCP 53"
        )
    elif has_net_egress and block_udp:
        baseline_summary["note"] = (
            "Without srt and with UDP blocked, baseline opens TCP port 53 and sets RES_OPTIONS=use-vc"
            if en else
            "不使用 srt 且禁用 UDP 时，基线额外放行 TCP 53 并设置 RES_OPTIONS=use-vc"
        )
    else:
        baseline_summary["note"] = "No extra DNS baseline grants" if en else "无额外 DNS 基线放行"

    # Per-atom compiled details
    atom_compiled_details: list[dict[str, Any]] = []
    atom_status_overrides: dict[str, tuple[str, str]] = {}
    st_tightened = "tightened" if en else "收紧"
    for txt, pa, origin in loaded.atom_origins:
        st, why = grading.enforceability(pa, use_srt=use_srt, abi=abi_for_grading, lang=lang)
        if use_srt and pa[0] == "secret" and pa[2] in port80_only_secrets:
            st = st_tightened
            why = (
                "Target host is covered only on port 80 (plaintext HTTP); srt injects credentials over HTTPS only so credential injection will not occur"
                if en else
                "目标主机仅放行 80 端口（明文 HTTP），srt 仅在 HTTPS 连接中代填凭据，该凭据不会被注入"
            )
            atom_status_overrides[txt] = (st, why)
        atom_compiled_details.append({
            "atom": txt,
            "scope": origin,
            "status": st,
            "reason": why,
            "compiled": _describe_atom_compiled(pa, use_srt, eff_abi),
        })

    # Active layers summary
    layers = ["gateway"]
    if capabilities.get("platform") == "linux" and (eff_abi or 0) >= 1:
        layers.append("landlock+seccomp" if capabilities.get("seccomp_available") else "landlock")
    elif capabilities.get("platform") == "linux":
        layers.append("seccomp" if capabilities.get("seccomp_available") else "no-sandbox")
    else:
        layers.append(f"sandbox-unavailable({capabilities.get('platform')})")
    if use_srt:
        layers.append("srt(bwrap+proxy)")
    layers.append(f"client:{client_target}")

    return CompiledPlan(
        server=loaded.server_name,
        use_srt=use_srt,
        backend_reason=backend_reason,
        capabilities=capabilities,
        gateway_policy=gateway_policy,
        landlock_config=landlock_config,
        srt_config=srt_config,
        client_configs=client_configs,
        baseline_summary=baseline_summary,
        warnings=warnings,
        conflicts=conflicts,
        atom_compiled_details=atom_compiled_details,
        layers=layers,
        srt_standalone_config=srt_standalone_config,
        atom_status_overrides=atom_status_overrides,
    )


def _resolve_node_bin() -> str:
    return shutil.which("node") or "node"


def _resolve_srt_entry() -> str | None:
    srt_bin = shutil.which("srt")
    if srt_bin:
        real_srt = pathlib.Path(os.path.realpath(srt_bin))
        for cand in (
            real_srt.parent / "index.js",
            real_srt.parent.parent / "dist" / "index.js",
        ):
            if cand.is_file():
                return str(cand)
    fallback = pathlib.Path("/usr/local/lib/node_modules/@anthropic-ai/sandbox-runtime/dist/index.js")
    if fallback.is_file():
        return str(fallback)
    return None


def _build_srt_runner_prefix(
    srt_cfg_path: str | os.PathLike,
    srt_violation_log: str | os.PathLike | None = None,
) -> list[str]:
    pb_srt_runner_path = pathlib.Path(__file__).resolve().with_name("pb_srt_runner.mjs")
    argv = [
        _resolve_node_bin(),
        str(pb_srt_runner_path),
        "--settings",
        os.fspath(srt_cfg_path),
    ]
    if srt_violation_log:
        argv.extend(["--violation-log", os.fspath(srt_violation_log)])
    srt_entry = _resolve_srt_entry()
    if srt_entry:
        argv.extend(["--srt-entry", srt_entry])
    argv.append("--")
    return argv


def build_launch_command(
    plan: CompiledPlan,
    command: list[str],
    landlock_cfg_path: str | os.PathLike,
    srt_cfg_path: str | os.PathLike | None = None,
    mode: str = "full",
    srt_violation_log: str | os.PathLike | None = None,
) -> list[str]:
    """Build argv list for launching the MCP server under the requested enforcement mode."""
    pb_landlock_path = pathlib.Path(__file__).resolve().with_name("pb_landlock.py")
    if mode == "full":
        if plan.use_srt:
            if srt_cfg_path is None:
                raise ValueError("srt_cfg_path is required when mode='full' and plan.use_srt=True")
            return [
                *_build_srt_runner_prefix(srt_cfg_path, srt_violation_log=srt_violation_log),
                sys.executable,
                str(pb_landlock_path),
                "--config",
                os.fspath(landlock_cfg_path),
                "--",
                *command,
            ]
        return [
            sys.executable,
            str(pb_landlock_path),
            "--config",
            os.fspath(landlock_cfg_path),
            "--",
            *command,
        ]
    if mode == "sandbox-only":
        return [
            sys.executable,
            str(pb_landlock_path),
            "--config",
            os.fspath(landlock_cfg_path),
            "--",
            *command,
        ]
    if mode == "srt-only":
        if srt_cfg_path is None:
            raise ValueError("srt_cfg_path is required when mode='srt-only'")
        return [
            *_build_srt_runner_prefix(srt_cfg_path, srt_violation_log=srt_violation_log),
            *command,
        ]
    if mode in ("gateway-only", "none"):
        return list(command)
    raise ValueError(f"Unsupported launch mode: {mode!r}")
