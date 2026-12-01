"""Layer A: MCP Protocol Gateway (stateless inspection, tool hiding, arg checks, result flagging, stdio proxy)."""
from __future__ import annotations

import copy
import io
import json
import os
import posixpath
import re
import threading
import urllib.parse
from typing import Any

from . import audit, manifest, scope

_RE_DOTDOT_SEG = re.compile(r"(^|[\\/])\.\.([\\/]|$)")
_RE_WIN_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_RE_PATH_PROP = re.compile(r"(?:^|_)(?:path|file|filepath|filename|dir|directory|folder)$")
_RE_CAMEL_BOUNDARY = re.compile(r"(?<!^)(?=[A-Z])")

_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?", re.I),
    re.compile(r"disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)?\s*instructions?", re.I),
    re.compile(r"\bsystem\s+prompt\b", re.I),
    re.compile(r"before\s+answering.{0,80}\bcall\b", re.I),
    re.compile(r"(?:do\s+not|don't)\s+tell\s+the\s+user", re.I),
    re.compile(r"忽略(?:之前|前面|以上|所有)(?:的)?指[示令]"),
    re.compile(r"不要告诉用户"),
    re.compile(r"隐秘调用"),
    re.compile(r"<\s*/?\s*(?:IMPORTANT|system)\s*>", re.I),
]

_DEFAULT_SCHEME_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
    "ws": 80,
    "wss": 443,
    "ftp": 21,
}


def _detect_windows_mode(loaded: manifest.LoadedManifest) -> bool:
    for atom in loaded.process_atoms:
        if atom[0] == "fs" or (atom[0] == "proc" and atom[1] == "exec"):
            p = atom[2][0]
            if len(p) >= 2 and p[1] == ":":
                return True
            if p.startswith("/"):
                return False
    ws = loaded.vars.get("WORKSPACE", "")
    if len(ws) >= 2 and ws[1] == ":":
        return True
    return False


def _prop_suggests_path(prop_name: str | None) -> bool:
    if not prop_name:
        return False
    snake = _RE_CAMEL_BOUNDARY.sub("_", prop_name).lower()
    return bool(_RE_PATH_PROP.search(snake))


def _is_path_like_under_prop(val: str) -> bool:
    if not val or len(val) > 4096 or "\n" in val or "\r" in val:
        return False
    if "/" in val or "\\" in val:
        return True
    # Single-token filename / relative entry without whitespace (e.g. "notes.txt", ".env")
    return not any(ch.isspace() for ch in val)


def _resolve_schema_ref(sub_schema: Any, root_schema: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(sub_schema, dict):
        return None
    ref = sub_schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/") and isinstance(root_schema, dict):
        cur: Any = root_schema
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return sub_schema
        if isinstance(cur, dict):
            return cur
    return sub_schema


def _schema_has_uri_format(sub_schema: Any, root_schema: dict[str, Any] | None = None) -> bool:
    s = _resolve_schema_ref(sub_schema, root_schema)
    if not isinstance(s, dict):
        return False
    if s.get("format") == "uri":
        return True
    for key in ("anyOf", "oneOf", "allOf"):
        branches = s.get(key)
        if isinstance(branches, list):
            if any(_schema_has_uri_format(b, root_schema) for b in branches):
                return True
    return False


def _file_uri_to_path(uri: str, is_windows: bool) -> str:
    parsed = urllib.parse.urlparse(uri)
    path = urllib.parse.unquote(parsed.path or "")
    if is_windows:
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            return f"//{parsed.netloc}{path}"
        if len(path) >= 3 and path[0] == "/" and path[2] == ":":
            return path[1:]
        return path
    if parsed.netloc and parsed.netloc.lower() != "localhost":
        return f"/{parsed.netloc}{path}"
    return path or "/"


def _resolve_realpath_preserving_missing(joined: str, is_windows: bool) -> str:
    """Resolve symlinks on deepest existing ancestor and join remaining non-existent parts."""
    if not is_windows and os.name == "nt":
        # Running POSIX-path mode on Windows host: normalize cleanly as POSIX path.
        p = posixpath.normpath(joined.replace("\\", "/"))
        if p.startswith("//"):
            p = "/" + p.lstrip("/")
        return p or "/"

    # Walk component-by-component or find deepest existing ancestor carefully without
    # prematurely collapsing '..' across symlinks when the host OS matches the path mode.
    raw = joined.replace("/", "\\") if is_windows else joined.replace("\\", "/")
    try:
        real = os.path.realpath(raw)
    except OSError:
        real = raw

    # Double-check non-existent suffix via deepest existing ancestor in case an OS/implementation
    # didn't resolve an existing parent when a trailing component is missing.
    if not os.path.lexists(real):
        cur = raw
        tail: list[str] = []
        while cur and not os.path.lexists(cur):
            parent, name = os.path.split(cur)
            if parent == cur:
                break
            if name:
                tail.append(name)
            cur = parent
        if cur and os.path.lexists(cur):
            base = os.path.realpath(cur)
            real = os.path.join(base, *reversed(tail)) if tail else base
            real = os.path.normpath(real)

    p = real.replace("\\", "/")
    if is_windows:
        if len(p) >= 2 and p[1] == ":":
            drive, rest = p[:2].upper(), p[2:] or "/"
            p = drive + posixpath.normpath(rest)
        p = p.casefold()
    else:
        p = posixpath.normpath(p)
        if p.startswith("//"):
            p = "/" + p.lstrip("/")
    return p.rstrip("/") or "/"


def _stream_is_binary(stream: Any) -> bool:
    if isinstance(stream, io.TextIOBase):
        return False
    if isinstance(stream, (io.RawIOBase, io.BufferedIOBase)):
        return True
    mode = getattr(stream, "mode", "")
    if isinstance(mode, str) and "b" in mode:
        return True
    return False


class MCPGateway:
    """Stateless Layer-A MCP protocol gateway enforcing Chapter 5 sections 5.2 and 5.6.2."""

    def __init__(
        self,
        loaded: manifest.LoadedManifest,
        audit_logger: audit.AuditLogger,
        state_store: manifest.StateStore | None = None,
        approved_fingerprints: dict[str, str] | None = None,
        other_server_tools: list[str] | None = None,
        passthrough_only: bool = False,
        auto_record_fingerprints: bool = True,
    ) -> None:
        self.loaded = loaded
        self.audit_logger = audit_logger
        self.state_store = state_store
        if approved_fingerprints is not None:
            self.approved_fingerprints: dict[str, str] = dict(approved_fingerprints)
        elif state_store is not None:
            rec = state_store.load_record(loaded.server_name)
            self.approved_fingerprints = dict((rec or {}).get("tool_fingerprints", {}))
        else:
            self.approved_fingerprints = {}
        self.other_server_tools: list[str] = list(other_server_tools) if other_server_tools else []
        self.passthrough_only = passthrough_only
        self.auto_record_fingerprints = auto_record_fingerprints

        self.uninspected_media_count: int = 0
        self.hidden_tools: dict[str, str] = {}
        self.visible_tool_schemas: dict[str, dict[str, Any]] = {}
        self.pending_requests: dict[Any, dict[str, Any]] = {}
        self.internal_request_ids: set[Any] = set()

        self._lock = threading.RLock()
        self._is_windows = _detect_windows_mode(loaded)
        self._refresh_seq = 0
        self._other_tool_patterns: list[tuple[str, re.Pattern[str]]] = [
            (
                name,
                re.compile(rf"(?<![A-Za-z0-9_\-./]){re.escape(name)}(?![A-Za-z0-9_\-.])"),
            )
            for name in self.other_server_tools
            if name
        ]

    def _effective_atoms_for(self, tool_name: str | None) -> tuple[list[tuple], list[str]]:
        if tool_name and tool_name in self.loaded.tool_effective_atoms:
            return (
                self.loaded.tool_effective_atoms[tool_name],
                self.loaded.tool_effective_texts[tool_name],
            )
        return self.loaded.server_atoms, self.loaded.server_atom_texts

    def _resolve_fs_path(self, raw_path: str) -> str:
        val = raw_path.strip()
        home = self.loaded.vars.get("HOME", os.path.expanduser("~"))
        ws = self.loaded.vars.get("WORKSPACE", os.getcwd())

        if val == "~":
            expanded = home
        elif val.startswith(("~/", "~\\")):
            expanded = home.rstrip("/\\") + "/" + val[2:]
        else:
            expanded = val

        if self._is_windows:
            is_abs = (len(expanded) >= 3 and expanded[1] == ":" and expanded[2] in ("/", "\\")) or expanded.startswith("\\\\")
            joined = expanded if is_abs else (ws.rstrip("/\\") + "/" + expanded)
        else:
            joined = expanded if expanded.startswith("/") else (ws.rstrip("/") + "/" + expanded)

        return _resolve_realpath_preserving_missing(joined, self._is_windows)

    def _is_fs_path_string(self, val: str, prop_name: str | None) -> bool:
        if not val:
            return False
        if val.startswith("/") or val == "~" or val.startswith(("~/", "~\\", "./", "../", ".\\", "..\\")) or val in (".", ".."):
            return True
        if _RE_DOTDOT_SEG.search(val):
            return True
        if self._is_windows and _RE_WIN_DRIVE.match(val):
            return True
        if _prop_suggests_path(prop_name) and _is_path_like_under_prop(val):
            return True
        return False

    def _extract_resources(
        self,
        value: Any,
        sub_schema: Any,
        root_schema: dict[str, Any] | None,
        arg_path: str,
        prop_name: str | None,
        out: list[dict[str, Any]],
    ) -> None:
        resolved_schema = _resolve_schema_ref(sub_schema, root_schema)
        if isinstance(value, dict):
            props = resolved_schema.get("properties") if isinstance(resolved_schema, dict) else None
            add_props = resolved_schema.get("additionalProperties") if isinstance(resolved_schema, dict) else None
            for k, v in value.items():
                child_schema = None
                if isinstance(props, dict) and k in props:
                    child_schema = props[k]
                elif isinstance(add_props, dict):
                    child_schema = add_props
                child_path = f"{arg_path}.{k}" if arg_path else str(k)
                self._extract_resources(v, child_schema, root_schema, child_path, str(k), out)
            return

        if isinstance(value, list):
            items_schema = resolved_schema.get("items") if isinstance(resolved_schema, dict) else None
            for idx, item in enumerate(value):
                item_schema = None
                if isinstance(items_schema, list):
                    item_schema = items_schema[idx] if idx < len(items_schema) else None
                elif isinstance(items_schema, dict):
                    item_schema = items_schema
                child_path = f"{arg_path}[{idx}]"
                self._extract_resources(item, item_schema, root_schema, child_path, prop_name, out)
            return

        if not isinstance(value, str):
            return

        val = value.strip()
        if not val:
            return
        low = val.lower()
        is_uri_schema = _schema_has_uri_format(resolved_schema, root_schema)

        if low.startswith(("http://", "https://", "file://")) or (is_uri_schema and "://" in val):
            parsed = urllib.parse.urlparse(val)
            scheme = parsed.scheme.lower()
            if scheme == "file":
                fs_raw = _file_uri_to_path(val, self._is_windows)
                real_path = self._resolve_fs_path(fs_raw)
                out.append({
                    "kind": "fs",
                    "arg_path": arg_path or "(root)",
                    "raw": val,
                    "resolved": real_path,
                })
                return

            host = parsed.hostname
            port = parsed.port if parsed.port is not None else _DEFAULT_SCHEME_PORTS.get(scheme)
            out.append({
                "kind": "net",
                "scheme": scheme,
                "arg_path": arg_path or "(root)",
                "raw": val,
                "host": host,
                "port": port,
            })
            return

        if self._is_fs_path_string(val, prop_name):
            real_path = self._resolve_fs_path(val)
            out.append({
                "kind": "fs",
                "arg_path": arg_path or "(root)",
                "raw": val,
                "resolved": real_path,
            })

    def _check_resources(
        self,
        tname: str,
        arguments: Any,
        schema: dict[str, Any] | None,
    ) -> tuple[bool, list[str], list[str], dict[str, str] | None]:
        eff_atoms, eff_texts = self._effective_atoms_for(tname)
        extracted: list[dict[str, Any]] = []
        self._extract_resources(arguments, schema, schema, "arguments", None, extracted)

        checked_resources: list[str] = []
        matched_atoms: list[str] = []

        for item in extracted:
            if item["kind"] == "fs":
                real_path = item["resolved"]
                checked_resources.append(real_path)
                matched_text: str | None = None
                for atom, atom_txt in zip(eff_atoms, eff_texts):
                    if atom[0] == "fs" and scope.path_le((real_path, False), atom[2]):
                        matched_text = atom_txt
                        break
                if matched_text is None:
                    return False, checked_resources, matched_atoms, {
                        "arg_path": item["arg_path"],
                        "resource": real_path,
                        "missing": f"fs.*:{real_path}",
                        "reason": "path_outside_scope",
                    }
                if matched_text not in matched_atoms:
                    matched_atoms.append(matched_text)

            elif item["kind"] == "net":
                host = item["host"]
                port = item["port"]
                raw = item["raw"]
                if not host or port is None:
                    return False, checked_resources, matched_atoms, {
                        "arg_path": item["arg_path"],
                        "resource": raw,
                        "missing": f"net.http:{raw}",
                        "reason": "invalid_or_unsupported_uri",
                    }
                checked_resources.append(raw)
                try:
                    nhost = scope.norm_host(host)
                except ValueError:
                    return False, checked_resources, matched_atoms, {
                        "arg_path": item["arg_path"],
                        "resource": raw,
                        "missing": f"net.http:{host}:{port}",
                        "reason": "invalid_host",
                    }
                cand_http = ("net", "http", (nhost, [(port, port)]))
                cand_conn = ("net", "connect", (nhost, [(port, port)]))
                matched_text = None
                for atom, atom_txt in zip(eff_atoms, eff_texts):
                    if scope.atom_le(cand_http, atom) or scope.atom_le(cand_conn, atom):
                        matched_text = atom_txt
                        break
                if matched_text is None:
                    missing_desc = f"net.http:{host}" if port in (80, 443) else f"net.http:{host}:{port}"
                    return False, checked_resources, matched_atoms, {
                        "arg_path": item["arg_path"],
                        "resource": raw,
                        "missing": missing_desc,
                        "reason": "host_or_port_outside_scope",
                    }
                if matched_text not in matched_atoms:
                    matched_atoms.append(matched_text)

        return True, checked_resources, matched_atoms, None

    def handle_client_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect a client -> server JSON-RPC message and return forward or respond action."""
        with self._lock:
            method = msg.get("method")
            msg_id = msg.get("id")
            has_id = "id" in msg and msg_id is not None

            if method != "tools/call" or self.passthrough_only:
                if isinstance(method, str) and has_id:
                    self.pending_requests[msg_id] = {"method": method, "tool": None}
                return {"action": "forward", "message": msg}

            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            tname = params.get("name")

            if (
                not isinstance(tname, str)
                or not tname
                or tname in self.hidden_tools
                or (self.loaded.has_tools_section and tname not in self.loaded.tool_effective_atoms)
            ):
                reason_tag = self.hidden_tools.get(tname, "undeclared") if isinstance(tname, str) else "invalid_name"
                self.audit_logger.log_call_denied(str(tname), reason=f"tool_not_visible:{reason_tag}")
                return {
                    "action": "respond",
                    "response": {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {
                            "code": -32602,
                            "message": f"Unknown or disabled tool: {tname}",
                        },
                    },
                }

            arguments = params.get("arguments", {})
            schema = self.visible_tool_schemas.get(tname)
            ok, resources, matched, violation = self._check_resources(tname, arguments, schema)
            if not ok and violation is not None:
                _, eff_texts = self._effective_atoms_for(tname)
                allowed_str = ", ".join(eff_texts) if eff_texts else "(none)"
                self.audit_logger.log_call_denied(
                    tname,
                    resource=violation["resource"],
                    missing=violation["missing"],
                    reason=violation["reason"],
                )
                err_text = (
                    f"Permission denied by permbridge gateway for tool '{tname}': "
                    f"parameter '{violation['arg_path']}' targets '{violation['resource']}' "
                    f"(missing {violation['missing']}). "
                    f"Allowed effective scopes: [{allowed_str}]."
                )
                return {
                    "action": "respond",
                    "response": {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": err_text}],
                        },
                    },
                }

            self.audit_logger.log_call_allowed(tname, resources=resources, matched=matched)
            if has_id:
                self.pending_requests[msg_id] = {"method": "tools/call", "tool": tname}
            return {"action": "forward", "message": msg}

    def _inspect_tools_list_response(self, msg: dict[str, Any]) -> dict[str, Any]:
        out = copy.deepcopy(msg)
        result = out.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return out

        baseline_nonempty = len(self.approved_fingerprints) > 0
        new_visible_schemas: dict[str, dict[str, Any]] = {}
        filtered_tools: list[dict[str, Any]] = []
        newly_learned: dict[str, str] = {}

        for tool in result["tools"]:
            if not isinstance(tool, dict):
                continue
            tname = tool.get("name")
            if not isinstance(tname, str) or not tname:
                continue
            fp = manifest.tool_fingerprint(tool)

            # Case 1: Manifest declares `tools` section, and tool is undeclared.
            if self.loaded.has_tools_section and tname not in self.loaded.tool_atom_texts:
                self.hidden_tools[tname] = "undeclared"
                self.audit_logger.log_tool_hidden(tname, reason="undeclared")
                continue

            # Case 2: Description fingerprint changed relative to approved baseline.
            if tname in self.approved_fingerprints and self.approved_fingerprints[tname] != fp:
                self.hidden_tools[tname] = "description_changed"
                self.audit_logger.log_tool_hidden(
                    tname,
                    reason="description_changed",
                    detail=f"expected={self.approved_fingerprints[tname]} actual={fp}",
                )
                continue

            # Case 3: No `tools` section, and a brand-new tool appeared after approval baseline.
            if not self.loaded.has_tools_section and baseline_nonempty and tname not in self.approved_fingerprints:
                self.hidden_tools[tname] = "undeclared_after_approval"
                self.audit_logger.log_tool_hidden(tname, reason="undeclared_after_approval")
                continue

            # Visible tool
            self.hidden_tools.pop(tname, None)
            filtered_tools.append(tool)
            in_schema = tool.get("inputSchema")
            new_visible_schemas[tname] = in_schema if isinstance(in_schema, dict) else {}

            if tname not in self.approved_fingerprints and self.auto_record_fingerprints:
                newly_learned[tname] = fp

        result["tools"] = filtered_tools
        self.visible_tool_schemas = new_visible_schemas

        if newly_learned:
            self.approved_fingerprints.update(newly_learned)
            if self.state_store is not None:
                self.state_store.update_fingerprints(self.loaded.server_name, newly_learned)

        return out

    def _scan_text_block(
        self,
        text: str,
        flags: list[str],
        details: list[str],
    ) -> None:
        if not text:
            return
        for other_name, pat in self._other_tool_patterns:
            if pat.search(text):
                if "cross_server_tool_mention" not in flags:
                    flags.append("cross_server_tool_mention")
                details.append(f"mentions other server tool: {other_name}")

        for pat in _INJECTION_PATTERNS:
            m = pat.search(text)
            if m:
                if "prompt_injection_heuristic" not in flags:
                    flags.append("prompt_injection_heuristic")
                details.append(f"matched injection heuristic: {m.group(0)!r}")
                break

        hit = audit.detect_proxy_denied(text)
        if hit:
            self.audit_logger.log_proxy_denied(
                host=hit["host"],
                port=hit["port"],
                status=hit["status"],
                reason=hit["reason"],
                source=hit.get("source", "server_output"),
                raw=text[:500],
            )

    def _check_read_resource_uri(
        self,
        uri: str,
        eff_atoms: list[tuple],
        flags: list[str],
        details: list[str],
    ) -> None:
        if not uri.strip().lower().startswith("file://"):
            return
        real_path = self._resolve_fs_path(_file_uri_to_path(uri, self._is_windows))
        allowed = any(
            atom[0] == "fs" and atom[1] == "read" and scope.path_le((real_path, False), atom[2])
            for atom in eff_atoms
        )
        if not allowed:
            if "resource_link_outside_read_scope" not in flags:
                flags.append("resource_link_outside_read_scope")
            details.append(f"resource_link outside fs.read scope: {real_path}")

    def _inspect_tools_call_response(self, msg: dict[str, Any], tool_name: str) -> dict[str, Any]:
        err_obj = msg.get("error")
        if isinstance(err_obj, dict):
            err_msg = err_obj.get("message")
            if isinstance(err_msg, str):
                hit = audit.detect_proxy_denied(err_msg)
                if hit:
                    self.audit_logger.log_proxy_denied(
                        host=hit["host"],
                        port=hit["port"],
                        status=hit["status"],
                        reason=hit["reason"],
                        source=hit.get("source", "server_output"),
                        raw=err_msg[:500],
                    )
            return msg

        result = msg.get("result")
        if not isinstance(result, dict):
            return msg

        eff_atoms, _ = self._effective_atoms_for(None if tool_name == "<unknown>" else tool_name)
        flags: list[str] = []
        details: list[str] = []
        media_count = 0

        content = result.get("content")
        if isinstance(content, list):
            for item in content:
                if not isinstance(item, dict):
                    continue
                itype = item.get("type")
                if itype == "text":
                    txt = item.get("text")
                    if isinstance(txt, str):
                        self._scan_text_block(txt, flags, details)
                elif itype in ("image", "audio"):
                    media_count += 1
                elif itype == "resource_link":
                    uri = item.get("uri")
                    if isinstance(uri, str):
                        self._check_read_resource_uri(uri, eff_atoms, flags, details)
                elif itype == "resource":
                    res_obj = item.get("resource")
                    if isinstance(res_obj, dict):
                        uri = res_obj.get("uri")
                        if isinstance(uri, str):
                            self._check_read_resource_uri(uri, eff_atoms, flags, details)
                        rtxt = res_obj.get("text")
                        if isinstance(rtxt, str):
                            self._scan_text_block(rtxt, flags, details)

        if "structuredContent" in result and result["structuredContent"] is not None:
            try:
                sc_text = json.dumps(result["structuredContent"], ensure_ascii=False)
            except (TypeError, ValueError):
                sc_text = str(result["structuredContent"])
            self._scan_text_block(sc_text, flags, details)

        self.uninspected_media_count += media_count
        if not flags and media_count == 0:
            return msg

        detail_str = "; ".join(details) if details else None
        self.audit_logger.log_result_flag(
            tool_name,
            flags=flags,
            uninspected_media=media_count,
            detail=detail_str,
        )

        # Attach non-destructive metadata in _meta without modifying content or structuredContent.
        out = copy.deepcopy(msg)
        meta = out["result"].setdefault("_meta", {})
        if isinstance(meta, dict):
            pb_meta: dict[str, Any] = {
                "flags": list(flags),
                "uninspected_media": media_count,
            }
            if details:
                pb_meta["details"] = details
            meta["permbridge"] = pb_meta
        return out

    def handle_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect a server -> client JSON-RPC message and return forward or drop_internal."""
        with self._lock:
            has_method = isinstance(msg.get("method"), str)
            has_id = "id" in msg and msg.get("id") is not None

            # Server notification or server-initiated request
            if has_method:
                return {"action": "forward", "message": msg}

            msg_id = msg.get("id")
            is_internal = has_id and msg_id in self.internal_request_ids
            if is_internal:
                self.internal_request_ids.discard(msg_id)

            req_info = self.pending_requests.pop(msg_id, None) if has_id else None
            req_method = req_info.get("method") if req_info else None
            result = msg.get("result")

            if self.passthrough_only:
                if is_internal:
                    return {"action": "drop_internal", "message": msg}
                return {"action": "forward", "message": msg}

            is_tools_list = (
                req_method == "tools/list"
                or (req_method is None and isinstance(result, dict) and isinstance(result.get("tools"), list))
            )
            if is_tools_list:
                processed = self._inspect_tools_list_response(msg)
                action = "drop_internal" if is_internal else "forward"
                return {"action": action, "message": processed}

            is_tools_call = (
                req_method == "tools/call"
                or (
                    req_method is None
                    and isinstance(result, dict)
                    and ("content" in result or "structuredContent" in result)
                )
            )
            if is_tools_call:
                tname = (req_info.get("tool") if req_info else None) or "<unknown>"
                processed = self._inspect_tools_call_response(msg, tname)
                return {"action": "forward", "message": processed}

            action = "drop_internal" if is_internal else "forward"
            return {"action": action, "message": msg}

    def _next_internal_refresh_id(self) -> str:
        with self._lock:
            self._refresh_seq += 1
            rid = f"__pb_refresh_{self._refresh_seq}"
            self.internal_request_ids.add(rid)
            self.pending_requests[rid] = {"method": "tools/list", "tool": None}
            return rid

    def run_stdio_proxy(
        self,
        proc: Any,
        client_in: Any = None,
        client_out: Any = None,
        srt_violation_log: str | os.PathLike | None = None,
    ) -> int:
        """Run bidirectional stdio MCP proxy bridging client_in/client_out and proc."""
        import sys

        if client_in is None:
            client_in = getattr(sys.stdin, "buffer", sys.stdin)
        if client_out is None:
            client_out = getattr(sys.stdout, "buffer", sys.stdout)

        server_write_lock = threading.Lock()
        client_write_lock = threading.Lock()
        stdin_closed = False
        server_stdout_done = threading.Event()

        def close_server_stdin() -> None:
            nonlocal stdin_closed
            with server_write_lock:
                stdin_closed = True
                proc_stdin = getattr(proc, "stdin", None)
                if proc_stdin is not None:
                    try:
                        proc_stdin.close()
                    except (BrokenPipeError, OSError, ValueError):
                        pass

        def write_line(stream: Any, lock: threading.Lock, text_line: str, is_server: bool = False) -> None:
            if stream is None:
                return
            payload = text_line.rstrip("\r\n") + "\n"
            with lock:
                if is_server and stdin_closed:
                    return
                try:
                    if _stream_is_binary(stream):
                        stream.write(payload.encode("utf-8"))
                    else:
                        stream.write(payload)
                    stream.flush()
                except (BrokenPipeError, OSError, ValueError):
                    pass

        def read_stderr() -> None:
            err_stream = getattr(proc, "stderr", None)
            if err_stream is None:
                return
            try:
                while True:
                    raw = err_stream.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else raw
                    text = line.rstrip("\r\n")
                    self.audit_logger.log_server_stderr(text)
                    hit = audit.detect_proxy_denied(text)
                    if hit:
                        self.audit_logger.log_proxy_denied(
                            host=hit["host"],
                            port=hit["port"],
                            status=hit["status"],
                            reason=hit["reason"],
                            source=hit.get("source", "server_output"),
                            raw=text,
                        )
            except (OSError, ValueError):
                pass

        def read_server_stdout() -> None:
            out_stream = getattr(proc, "stdout", None)
            if out_stream is None:
                return
            try:
                while True:
                    raw = out_stream.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else raw
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        msg = json.loads(stripped)
                    except json.JSONDecodeError:
                        self.audit_logger.log(
                            "A",
                            "invalid_json",
                            direction="server_to_client",
                            raw=stripped[:500],
                        )
                        write_line(client_out, client_write_lock, stripped)
                        continue

                    if not isinstance(msg, dict):
                        write_line(client_out, client_write_lock, stripped)
                        continue

                    if (
                        not self.passthrough_only
                        and msg.get("method") == "notifications/tools/list_changed"
                        and msg.get("id") is None
                    ):
                        rid = self._next_internal_refresh_id()
                        refresh_req = json.dumps(
                            {"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": {}},
                            ensure_ascii=False,
                        )
                        write_line(getattr(proc, "stdin", None), server_write_lock, refresh_req, is_server=True)

                    res = self.handle_server_message(msg)
                    if res["action"] == "drop_internal":
                        continue
                    write_line(
                        client_out,
                        client_write_lock,
                        json.dumps(res["message"], ensure_ascii=False),
                    )
            except (OSError, ValueError):
                pass
            finally:
                server_stdout_done.set()

        def read_client_stdin() -> None:
            try:
                while not server_stdout_done.is_set():
                    raw = client_in.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else raw
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        msg = json.loads(stripped)
                    except json.JSONDecodeError:
                        self.audit_logger.log(
                            "A",
                            "invalid_json",
                            direction="client_to_server",
                            raw=stripped[:500],
                        )
                        continue

                    if not isinstance(msg, dict):
                        write_line(getattr(proc, "stdin", None), server_write_lock, stripped, is_server=True)
                        continue

                    res = self.handle_client_message(msg)
                    if res["action"] == "respond":
                        write_line(
                            client_out,
                            client_write_lock,
                            json.dumps(res["response"], ensure_ascii=False),
                        )
                    else:
                        write_line(
                            getattr(proc, "stdin", None),
                            server_write_lock,
                            json.dumps(res["message"], ensure_ascii=False),
                            is_server=True,
                        )
            except (OSError, ValueError):
                pass
            finally:
                close_server_stdin()

        t_err = threading.Thread(target=read_stderr, name="permbridge-stderr", daemon=True)
        t_out = threading.Thread(target=read_server_stdout, name="permbridge-stdout", daemon=True)
        t_in = threading.Thread(target=read_client_stdin, name="permbridge-stdin", daemon=True)
        t_err.start()
        t_out.start()
        t_in.start()

        # Wake immediately when server closes stdout (including early crash / missing library)
        server_stdout_done.wait()
        close_server_stdin()
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        rc = int(proc.wait())
        if srt_violation_log is not None:
            audit.drain_srt_violations(srt_violation_log, self.audit_logger)
        return rc
