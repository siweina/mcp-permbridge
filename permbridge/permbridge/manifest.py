"""Manifest loading, JSON Schema validation (pure stdlib), tool fingerprinting, and approval state store."""
from __future__ import annotations

from dataclasses import dataclass
import datetime
import hashlib
import json
import os
import pathlib
import re
import tempfile
from typing import Any

from . import grading, scope

_TOP_KEYS = {"$schema", "manifestVersion", "server", "permissions", "tools"}
_SERVER_KEYS = {"name", "version", "package", "integrity", "description"}
_RE_SERVER_NAME = re.compile(r"^[A-Za-z0-9_\-.]{1,64}\Z")
_RE_INTEGRITY = re.compile(r"^sha256-[A-Za-z0-9+/=]{43,44}\Z")
_RE_TOOL_NAME = re.compile(r"^[A-Za-z0-9_\-.]{1,128}\Z")
_RE_ATOM = re.compile(
    r"^(?:fs\.(?:read|write|delete):\S+"
    r"|net\.(?:http|connect|listen):\S+"
    r"|proc\.exec:\S+"
    r"|proc\.signal:children"
    r"|env\.read:[A-Za-z_][A-Za-z0-9_]*\*?"
    r"|secret\.use:[A-Za-z_][A-Za-z0-9_\-]*@\S+"
    r"|tool\.invoke:[A-Za-z0-9_\-.]+/(?:[A-Za-z0-9_\-.]+|\*)"
    r"|dev\.(?:camera|microphone|speaker|screen|bluetooth|location|notify|clipboard\.read|clipboard\.write)(?::all)?)\Z"
)

FINGERPRINT_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


class ManifestValidationError(ValueError):
    """Raised when a manifest fails schema or scope validation."""


@dataclass
class LoadedManifest:
    raw: dict[str, Any]
    server_name: str
    version: str
    package: str | None
    integrity: str | None
    description: str | None
    vars: dict[str, str]
    has_tools_section: bool
    server_atom_texts: list[str]
    tool_atom_texts: dict[str, list[str]]
    reasons: dict[str, str]
    server_atoms: list[tuple]
    tool_effective_atoms: dict[str, list[tuple]]
    tool_effective_texts: dict[str, list[str]]
    process_atoms: list[tuple]
    process_atom_texts: list[str]
    atom_origins: list[tuple[str, tuple, str]]

    @property
    def flat_manifest(self) -> dict[str, Any]:
        return {
            "permissions": list(self.server_atom_texts),
            "tools": {t: list(v) for t, v in self.tool_atom_texts.items()},
        }


def default_vars(
    workspace: str | os.PathLike | None = None,
    server_dir: str | os.PathLike | None = None,
    tmp_dir: str | os.PathLike | None = None,
    home: str | os.PathLike | None = None,
    windows: bool = False,
) -> dict[str, str]:
    import posixpath

    def _norm(val: str | os.PathLike | None, fallback: str) -> str:
        raw = os.fspath(val) if val is not None else fallback
        if not windows and raw.startswith("/"):
            return posixpath.normpath(raw)
        return os.path.abspath(raw)

    ws = _norm(workspace, os.getcwd())
    sd = _norm(server_dir, ws)
    hm = _norm(home, os.path.expanduser("~"))
    tp = _norm(tmp_dir, os.environ.get("TMPDIR") or tempfile.gettempdir())
    return {
        "WORKSPACE": ws,
        "SERVER_DIR": sd,
        "TMP": tp,
        "HOME": hm,
    }


def _validate_atom_list(lst: Any, where: str, seen_reasons: dict[str, str]) -> list[str]:
    if not isinstance(lst, list):
        raise ManifestValidationError(f"{where} 必须是数组")
    out: list[str] = []
    seen_atoms: set[str] = set()
    for idx, entry in enumerate(lst):
        loc = f"{where}[{idx}]"
        if isinstance(entry, str):
            atom_text = entry
        elif isinstance(entry, dict):
            keys = set(entry.keys())
            if keys != {"atom", "reason"}:
                raise ManifestValidationError(f"{loc} 对象必须且只能包含 atom 和 reason 字段")
            atom_text = entry["atom"]
            reason = entry["reason"]
            if not isinstance(atom_text, str):
                raise ManifestValidationError(f"{loc}.atom 必须是字符串")
            if not isinstance(reason, str) or not (4 <= len(reason) <= 200):
                raise ManifestValidationError(f"{loc}.reason 长度必须在 4 到 200 个字符之间")
            seen_reasons[atom_text] = reason
        else:
            raise ManifestValidationError(f"{loc} 必须是原子字符串或 {{atom, reason}} 对象")

        if not _RE_ATOM.match(atom_text):
            raise ManifestValidationError(f"{loc} 原子格式不合法: {atom_text}")
        if atom_text in seen_atoms:
            raise ManifestValidationError(f"{where} 中存在重复原子: {atom_text}")
        seen_atoms.add(atom_text)
        out.append(atom_text)
    return out


def validate_manifest_schema(obj: Any) -> tuple[list[str], dict[str, list[str]], dict[str, str], bool]:
    if not isinstance(obj, dict):
        raise ManifestValidationError("清单根节点必须是 JSON 对象")
    extra_top = set(obj.keys()) - _TOP_KEYS
    if extra_top:
        raise ManifestValidationError(f"清单包含未定义字段: {sorted(extra_top)}")
    for req in ("manifestVersion", "server", "permissions"):
        if req not in obj:
            raise ManifestValidationError(f"清单缺少必填字段: {req}")
    if "$schema" in obj and not isinstance(obj["$schema"], str):
        raise ManifestValidationError("$schema 必须是字符串")
    if obj["manifestVersion"] != "0.1":
        raise ManifestValidationError(f"不支持的 manifestVersion: {obj['manifestVersion']!r}")

    srv = obj["server"]
    if not isinstance(srv, dict):
        raise ManifestValidationError("server 必须是对象")
    extra_srv = set(srv.keys()) - _SERVER_KEYS
    if extra_srv:
        raise ManifestValidationError(f"server 包含未定义字段: {sorted(extra_srv)}")
    for req in ("name", "version"):
        if req not in srv:
            raise ManifestValidationError(f"server 缺少必填字段: {req}")
    if not isinstance(srv["name"], str) or not _RE_SERVER_NAME.match(srv["name"]):
        raise ManifestValidationError(f"server.name 格式不合法: {srv.get('name')!r}")
    if not isinstance(srv["version"], str) or len(srv["version"]) < 1:
        raise ManifestValidationError("server.version 必须是非空字符串")
    if "package" in srv and not isinstance(srv["package"], str):
        raise ManifestValidationError("server.package 必须是字符串")
    if "integrity" in srv:
        if not isinstance(srv["integrity"], str) or not _RE_INTEGRITY.match(srv["integrity"]):
            raise ManifestValidationError(f"server.integrity 格式不合法: {srv.get('integrity')!r}")
    if "description" in srv:
        if not isinstance(srv["description"], str) or len(srv["description"]) > 500:
            raise ManifestValidationError("server.description 必须是长度 <= 500 的字符串")

    reasons: dict[str, str] = {}
    server_atom_texts = _validate_atom_list(obj["permissions"], "permissions", reasons)

    has_tools_section = "tools" in obj
    tool_atom_texts: dict[str, list[str]] = {}
    if has_tools_section:
        tools_obj = obj["tools"]
        if not isinstance(tools_obj, dict):
            raise ManifestValidationError("tools 必须是对象")
        for tname, tlist in tools_obj.items():
            if not isinstance(tname, str) or not _RE_TOOL_NAME.match(tname):
                raise ManifestValidationError(f"tools 中的工具名不合法: {tname!r}")
            tool_atom_texts[tname] = _validate_atom_list(tlist, f"tools.{tname}", reasons)

    return server_atom_texts, tool_atom_texts, reasons, has_tools_section


def load_and_validate_manifest(
    path_or_dict: str | os.PathLike | dict[str, Any],
    vars_map: dict[str, str] | None = None,
    windows: bool = False,
) -> LoadedManifest:
    if isinstance(path_or_dict, (str, os.PathLike)):
        with open(path_or_dict, "r", encoding="utf-8") as f:
            raw = json.load(f)
    else:
        raw = path_or_dict

    vars_resolved = dict(vars_map) if vars_map is not None else default_vars()
    server_atom_texts, tool_atom_texts, reasons, has_tools = validate_manifest_schema(raw)

    try:
        server_atoms = [scope.parse_atom(txt, vars_resolved, windows) for txt in server_atom_texts]
    except ValueError as e:
        raise ManifestValidationError(str(e)) from e

    parsed_tools: dict[str, list[tuple]] = {}
    for tname, texts in tool_atom_texts.items():
        try:
            parsed_tools[tname] = [scope.parse_atom(txt, vars_resolved, windows) for txt in texts]
        except ValueError as e:
            raise ManifestValidationError(f"tools.{tname}: {e}") from e

    tool_effective_atoms: dict[str, list[tuple]] = {}
    tool_effective_texts: dict[str, list[str]] = {}
    for tname, tatoms in parsed_tools.items():
        eff_atoms: list[tuple] = []
        eff_texts: list[str] = []
        for txt, pa in list(zip(server_atom_texts, server_atoms)) + list(zip(tool_atom_texts[tname], tatoms)):
            if pa not in eff_atoms:
                eff_atoms.append(pa)
                eff_texts.append(txt)
        tool_effective_atoms[tname] = eff_atoms
        tool_effective_texts[tname] = eff_texts

    process_atoms: list[tuple] = []
    process_atom_texts: list[str] = []
    atom_origins: list[tuple[str, tuple, str]] = []
    for txt, pa in zip(server_atom_texts, server_atoms):
        atom_origins.append((txt, pa, "server"))
        if pa not in process_atoms:
            process_atoms.append(pa)
            process_atom_texts.append(txt)
    for tname, texts in tool_atom_texts.items():
        for txt, pa in zip(texts, parsed_tools[tname]):
            atom_origins.append((txt, pa, f"tool:{tname}"))
            if pa not in process_atoms:
                process_atoms.append(pa)
                process_atom_texts.append(txt)

    srv = raw["server"]
    return LoadedManifest(
        raw=raw,
        server_name=srv["name"],
        version=srv["version"],
        package=srv.get("package"),
        integrity=srv.get("integrity"),
        description=srv.get("description"),
        vars=vars_resolved,
        has_tools_section=has_tools,
        server_atom_texts=server_atom_texts,
        tool_atom_texts=tool_atom_texts,
        reasons=reasons,
        server_atoms=server_atoms,
        tool_effective_atoms=tool_effective_atoms,
        tool_effective_texts=tool_effective_texts,
        process_atoms=process_atoms,
        process_atom_texts=process_atom_texts,
        atom_origins=atom_origins,
    )


def tool_fingerprint(tool_def: dict[str, Any]) -> str:
    """Compute SHA-256 description fingerprint over sorted canonical JSON of the 6 spec fields."""
    payload = {k: tool_def[k] for k in FINGERPRINT_FIELDS if k in tool_def}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def _norm_realpath_if_exists(p: str, windows: bool) -> str | None:
    """Return normalized realpath when p (or a symlink at p) exists on disk, else None."""
    if not (os.path.lexists(p) or os.path.exists(p)):
        return None
    rp = os.path.realpath(p).replace("\\", "/")
    if windows:
        rp = rp.casefold()
    return rp.rstrip("/") or "/"


def _find_symlink_widened_atoms(
    old_atom_texts: list[str],
    new_atom_texts: list[str],
    vars_map: dict[str, str],
    windows: bool = False,
) -> list[str]:
    """Detect fs.*/proc.exec atoms whose realpath escapes the realpaths covered by old_atom_texts."""
    old_parsed = [scope.parse_atom(t, vars_map, windows) for t in old_atom_texts]
    widened: list[str] = []
    for txt in new_atom_texts:
        pa = scope.parse_atom(txt, vars_map, windows)
        cat, act, s = pa
        if cat != "fs" and not (cat == "proc" and act == "exec"):
            continue
        lex_p, rec = s
        real_p = _norm_realpath_if_exists(lex_p, windows)
        if real_p is None or real_p == lex_p:
            continue
        covered = False
        for o_cat, o_act, o_s in old_parsed:
            if (o_cat, o_act) != (cat, act):
                continue
            o_lex, o_rec = o_s
            o_real = _norm_realpath_if_exists(o_lex, windows) or o_lex
            if scope.path_le((real_p, rec), (o_real, o_rec)):
                covered = True
                break
        if not covered and txt not in widened:
            widened.append(txt)
    return widened


def compute_approval_diff(loaded: LoadedManifest, existing_record: dict[str, Any] | None, windows: bool = False) -> dict[str, Any]:
    """Compare a newly loaded manifest against the stored approval record."""
    if existing_record is None:
        return {
            "needs_approval": True,
            "kind": "install",
            "verdict": "首次安装",
            "version_changed": False,
            "integrity_changed": False,
            "diff": None,
        }
    old_manifest = existing_record.get("manifest") or {
        "permissions": existing_record.get("approved_atoms", []),
        "tools": existing_record.get("approved_tools", {}),
    }
    old_flat, _ = grading.load_manifest(old_manifest)
    new_flat, _ = grading.load_manifest(loaded.raw)
    diff = scope.compare_manifests(old_flat, new_flat, loaded.vars, windows=windows)

    # Guard against symlink semantic expansion (e.g., /safe/link -> /etc under old /safe/**)
    old_proc_texts = list(old_flat.get("permissions", [])) + [
        a for lst in (old_flat.get("tools") or {}).values() for a in lst
    ]
    new_proc_texts = list(new_flat.get("permissions", [])) + [
        a for lst in (new_flat.get("tools") or {}).values() for a in lst
    ]
    sym_proc = _find_symlink_widened_atoms(old_proc_texts, new_proc_texts, loaded.vars, windows=windows)
    for txt in sym_proc:
        if txt not in diff["进程级新增"]:
            diff["进程级新增"].append(txt)
    for tname in set(old_flat.get("tools") or {}) & set(new_flat.get("tools") or {}):
        old_t = list(old_flat.get("permissions", [])) + list(old_flat["tools"][tname])
        new_t = list(new_flat.get("permissions", [])) + list(new_flat["tools"][tname])
        sym_t = _find_symlink_widened_atoms(old_t, new_t, loaded.vars, windows=windows)
        if sym_t:
            bucket = diff["工具级新增"].setdefault(tname, [])
            for txt in sym_t:
                if txt not in bucket:
                    bucket.append(txt)
    if sym_proc or any(diff["工具级新增"].values()):
        if not diff["verdict"].startswith("放宽"):
            diff["verdict"] = "放宽：需重新审批（路径含跨边界符号链接）"

    version_changed = existing_record.get("version") != loaded.version
    old_int = existing_record.get("integrity")
    integrity_changed = bool(old_int or loaded.integrity) and (old_int != loaded.integrity)
    verdict = diff["verdict"]
    needs = verdict.startswith("放宽") or integrity_changed
    if integrity_changed and not verdict.startswith("放宽"):
        kind = "integrity_changed"
    elif verdict.startswith("放宽"):
        widened_atoms = list(diff["进程级新增"]) + [a for d in diff["工具级新增"].values() for a in d]
        kind = "new_tools_only" if (diff["新增工具"] and not widened_atoms) else "widened"
    elif verdict.startswith("只收紧"):
        kind = "tightened"
    else:
        kind = "unchanged"
    return {
        "needs_approval": needs,
        "kind": kind,
        "verdict": verdict,
        "version_changed": version_changed,
        "integrity_changed": integrity_changed,
        "diff": diff,
    }


def render_approval_prompt(
    loaded: LoadedManifest,
    existing_record: dict[str, Any] | None,
    abi: int = grading.DEFAULT_ABI,
    use_srt: bool | None = None,
    windows: bool = False,
    lang: str = "zh",
) -> tuple[dict[str, Any], str]:
    en = grading.normalize_lang(lang) == "en"
    status = compute_approval_diff(loaded, existing_record, windows=windows)
    if existing_record is None:
        text = grading.install_text(loaded.raw, loaded.vars, windows=windows, use_srt=use_srt, abi=abi, lang=lang)
        return status, text
    old_manifest = existing_record.get("manifest") or {
        "permissions": existing_record.get("approved_atoms", []),
        "tools": existing_record.get("approved_tools", {}),
    }
    _, text = grading.update_text(
        loaded.server_name, old_manifest, loaded.raw, loaded.vars, windows=windows, abi=abi, use_srt=use_srt, lang=lang
    )
    if status["integrity_changed"]:
        warn = (
            f'⚠ Warning: package integrity digest for "{loaded.server_name}" changed (package contents may have been replaced under the same version).\n'
            if en else
            f"⚠ 警告：服务器「{loaded.server_name}」的包完整性摘要发生变化（同版本号下内容可能被替换）。\n"
        )
        text = warn + text
    return status, text


class StateStore:
    """Persist approved manifests, package digests, and tool fingerprints outside server write scopes."""

    def __init__(self, state_dir: str | os.PathLike):
        self.state_dir = pathlib.Path(os.fspath(state_dir)).resolve()
        self.approved_dir = self.state_dir / "approved"

    def record_path(self, server_name: str) -> pathlib.Path:
        if not _RE_SERVER_NAME.match(server_name) or ".." in server_name:
            raise ValueError(f"非法服务器名称: {server_name!r}")
        return self.approved_dir / f"{server_name}.json"

    def load_record(self, server_name: str) -> dict[str, Any] | None:
        p = self.record_path(server_name)
        if not p.exists():
            return None
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)

    def save_record(self, server_name: str, record: dict[str, Any]) -> pathlib.Path:
        self.approved_dir.mkdir(parents=True, exist_ok=True)
        p = self.record_path(server_name)
        tmp = p.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp, p)
        return p

    def save_approval(
        self,
        loaded: LoadedManifest,
        fingerprints: dict[str, str] | None = None,
        existing_record: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        merged_fp = dict((existing_record or {}).get("tool_fingerprints", {}))
        if fingerprints:
            merged_fp.update(fingerprints)
        now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        record = {
            "server": loaded.server_name,
            "version": loaded.version,
            "package": loaded.package,
            "integrity": loaded.integrity,
            "manifest": loaded.raw,
            "approved_atoms": list(loaded.process_atom_texts),
            "approved_tools": {t: list(v) for t, v in loaded.tool_atom_texts.items()},
            "tool_fingerprints": merged_fp,
            "approved_at": now,
        }
        self.save_record(loaded.server_name, record)
        return record

    def update_fingerprints(self, server_name: str, fingerprints: dict[str, str]) -> dict[str, Any] | None:
        rec = self.load_record(server_name)
        if rec is None:
            return None
        fp = dict(rec.get("tool_fingerprints", {}))
        fp.update(fingerprints)
        rec["tool_fingerprints"] = fp
        rec["fingerprints_updated_at"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        self.save_record(server_name, rec)
        return rec
