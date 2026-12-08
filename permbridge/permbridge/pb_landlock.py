"""permbridge Linux Landlock + seccomp launcher and environment filter.

Pure Python 3 stdlib + optional top-level ``python3-seccomp`` (``seccomp``) module.
Executes inside ``srt`` (when enabled) or directly wraps the target MCP server:
  1. Verify ``state_dir`` does not overlap any writable/deletable rule.
  2. Filter environment variables (preserving srt proxy/CA vars & setting NODE_USE_ENV_PROXY=1 for Node).
  3. Build narrow runtime baseline via ``ldd`` (plus Python ``lib-dynload/*.so``) without exposing ``/usr`` or ``/usr/bin``.
  4. Apply ``PR_SET_NO_NEW_PRIVS``, Landlock ruleset (ABI 1..8+), and seccomp BPF filter.
  5. ``execvpe`` into the target server command.
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import errno
import glob
import json
import os
import pathlib
import platform
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import sysconfig
import urllib.parse
from typing import Any, Iterable, Mapping

# MUST be imported at module top level: apply_seccomp() may run AFTER apply_landlock().
try:
    import seccomp as _seccomp_mod
except ImportError:
    _seccomp_mod = None

# ---------- Landlock ABI constants ----------
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_CREATE_RULESET_ERRATA = 1 << 1

LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2

LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF = 1 << 0
LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON = 1 << 1
LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF = 1 << 2

# Filesystem access rights
FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13       # ABI >= 2
FS_TRUNCATE = 1 << 14    # ABI >= 3
FS_IOCTL_DEV = 1 << 15   # ABI >= 5

FS_DIR_ONLY_FLAGS = (
    FS_READ_DIR
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_CHAR
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_BLOCK
    | FS_MAKE_SYM
    | FS_REFER
)

FS_WRITE_DELETE_FLAGS = (
    FS_WRITE_FILE
    | FS_TRUNCATE
    | FS_MAKE_REG
    | FS_MAKE_DIR
    | FS_MAKE_CHAR
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_BLOCK
    | FS_MAKE_SYM
    | FS_REMOVE_FILE
    | FS_REMOVE_DIR
    | FS_REFER
)

RO_FILE_ACCESS = FS_READ_FILE
RO_DIR_ACCESS = FS_READ_FILE | FS_READ_DIR
RW_DIR_ACCESS = FS_WRITE_FILE | FS_TRUNCATE | FS_MAKE_REG | FS_MAKE_DIR | FS_REFER
RWD_DIR_ACCESS = RO_DIR_ACCESS | RW_DIR_ACCESS | FS_REMOVE_FILE | FS_REMOVE_DIR
DELETE_DIR_ACCESS = FS_REMOVE_FILE | FS_REMOVE_DIR
EXEC_FILE_ACCESS = FS_READ_FILE | FS_EXECUTE
DEV_RW_ACCESS = FS_READ_FILE | FS_WRITE_FILE | FS_IOCTL_DEV

# Network access rights (ABI >= 4)
NET_BIND_TCP = 1 << 0
NET_CONNECT_TCP = 1 << 1

# Scope flags (ABI >= 6)
SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
SCOPE_SIGNAL = 1 << 1

# Syscall numbers across modern Linux architectures (x86_64, aarch64, riscv64, etc.)
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446

PR_SET_NO_NEW_PRIVS = 38
SOCK_TYPE_MASK = 0xF

# ---------- Environment allowlist constants ----------
MINIMAL_RUNTIME_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR")

SRT_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "FTP_PROXY",
    "ftp_proxy",
    "GRPC_PROXY",
    "grpc_proxy",
    "RSYNC_PROXY",
    "rsync_proxy",
    "SANDBOX_RUNTIME",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_PARAMETERS",
    "DOCKER_HTTP_PROXY",
    "DOCKER_HTTPS_PROXY",
    "JAVA_TOOL_OPTIONS",
)

SRT_PROXY_ENV_PREFIXES = ("CLOUDSDK_PROXY_", "CLAUDE_CODE_HOST_")

SRT_CA_ENV_VARS = (
    "AWS_CA_BUNDLE",
    "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE",
    "CURL_CA_BUNDLE",
    "DENO_CERT",
    "GIT_SSL_CAINFO",
    "NIX_SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "PIP_CERT",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
)

_RE_SRT_CA_BUNDLE = re.compile(r"^/tmp/srt-ca-[A-Za-z0-9_-]+/trust-bundle\.crt$")


def is_srt_ca_bundle_path(path: str | None) -> bool:
    """Strictly verify ``path`` is a per-run srt trust-bundle.crt under ``/tmp/srt-ca-*``."""
    if not path:
        return False
    norm = path.strip().replace("\\", "/")
    if not _RE_SRT_CA_BUNDLE.match(norm):
        return False
    if os.path.exists(path):
        real_norm = os.path.realpath(path).replace("\\", "/")
        if not _RE_SRT_CA_BUNDLE.match(real_norm):
            return False
    return True

SRT_PORT_SCAN_VARS = (
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "GRPC_PROXY",
    "grpc_proxy",
    "FTP_PROXY",
    "ftp_proxy",
    "RSYNC_PROXY",
    "rsync_proxy",
)

DYNAMIC_LINKER_CANDIDATES = (
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/ld-linux-aarch64.so.1",
    "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
)


# ---------- ctypes Structures ----------
class LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class LandlockPathBeneathAttr(ctypes.Structure):
    # Explicit _layout_="ms" + _pack_=1 ensures ctypes.sizeof == 12 on Python 3.14+
    _layout_ = "ms"
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class LandlockNetPortAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("port", ctypes.c_uint64),
    ]


def _get_libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def detect_landlock_abi() -> int | None:
    """Query the running kernel's Landlock ABI version, or None if unavailable."""
    if sys.platform != "linux":
        return None
    try:
        libc = _get_libc()
        libc.syscall.restype = ctypes.c_long
        abi = libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.c_void_p(0),
            ctypes.c_size_t(0),
            ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
        )
        if abi >= 0:
            return int(abi)
    except OSError:
        return None
    return None


def handled_fs_for_abi(abi: int) -> int:
    """Return the bitmask of Landlock filesystem access flags supported by ``abi``."""
    if abi < 1:
        return 0
    mask = (1 << 13) - 1  # ABI 1: bits 0..12
    if abi >= 2:
        mask |= FS_REFER
    if abi >= 3:
        mask |= FS_TRUNCATE
    if abi >= 5:
        mask |= FS_IOCTL_DEV
    return mask


def parse_srt_proxy_ports(env: Mapping[str, str]) -> list[int]:
    """Parse local proxy ports from srt proxy environment variables.

    Handles both URL forms (``http://user:pass@localhost:3128``, ``socks5h://localhost:1080``)
    and scheme-less ``host:port`` forms (e.g. ``RSYNC_PROXY=localhost:1080``).
    """
    ports: list[int] = []
    for key in SRT_PORT_SCAN_VARS:
        raw = env.get(key)
        if not raw:
            continue
        val = raw.strip()
        if not val:
            continue
        candidate = val if "://" in val else f"http://{val}"
        try:
            parsed = urllib.parse.urlsplit(candidate)
            port = parsed.port
        except ValueError:
            continue
        if port is not None and 1 <= port <= 65535 and port not in ports:
            ports.append(port)
    return ports


def _is_node_command(
    command: list[str] | tuple[str, ...] | None,
    env: Mapping[str, str] | None = None,
) -> bool:
    if not command:
        return False
    base = os.path.basename(command[0]).lower()
    if base in ("node", "node.exe", "nodejs"):
        return True
    info = resolve_command_interpreter(command, env=env)
    for p in (info.get("interp_path"), info.get("interp_real")):
        if p and os.path.basename(p).lower() in ("node", "node.exe", "nodejs"):
            return True
    return False


def _matches_env_pattern(name: str, pattern: str) -> bool:
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    return name == pattern


def filter_environment(
    base_env: Mapping[str, str],
    env_allow_patterns: Iterable[str],
    use_srt: bool,
    secret_vars: Iterable[str],
    command: list[str] | tuple[str, ...] | None,
    has_net_no_srt: bool,
    block_udp: bool,
    extra_set_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Filter environment variables according to manifest ``env.read`` and backend mode."""
    patterns = list(env_allow_patterns or [])
    secrets = set(secret_vars or [])
    out: dict[str, str] = {}

    # 1. Minimal runtime keys (+ TERM if present)
    for k in (*MINIMAL_RUNTIME_ENV_KEYS, "TERM"):
        if k in base_env:
            out[k] = base_env[k]

    # 2. Manifest env.read patterns
    for k, v in base_env.items():
        if not use_srt and k in secrets:
            continue
        if any(_matches_env_pattern(k, pat) for pat in patterns):
            out[k] = v

    # 3. srt-mode forwarding vs non-srt DNS/secret protection
    if use_srt:
        for k in SRT_PROXY_ENV_KEYS:
            if k in base_env:
                out[k] = base_env[k]
        for k, v in base_env.items():
            if k.startswith(SRT_PROXY_ENV_PREFIXES):
                out[k] = v
        for k in SRT_CA_ENV_VARS:
            if k in base_env and is_srt_ca_bundle_path(base_env[k]):
                out[k] = base_env[k]
        for k in secrets:
            if k in base_env:
                out[k] = base_env[k]
        if _is_node_command(command, base_env):
            out["NODE_USE_ENV_PROXY"] = "1"
    else:
        for k in secrets:
            out.pop(k, None)
        if has_net_no_srt and block_udp:
            existing = out.get("RES_OPTIONS", "").strip()
            if not existing:
                out["RES_OPTIONS"] = "use-vc"
            elif "use-vc" not in existing.split():
                out["RES_OPTIONS"] = f"{existing} use-vc"

    if extra_set_env:
        for k, v in extra_set_env.items():
            out[k] = v

    return out


_SENSITIVE_HOME_REL_DIRS = (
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
    ".mozilla",
)

_BROAD_FORBIDDEN_DIRS = frozenset({
    "/",
    "/etc",
    "/root",
    "/var",
    "/tmp",
    "/home",
    "/proc",
    "/sys",
    "/dev",
})

_SENSITIVE_ABS_PREFIXES = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
)

_LDCONFIG_CACHE: dict[str, list[tuple[str, str]]] | None = None


def _norm_posix_str(path: str) -> str:
    raw = os.fspath(path).replace("\\", "/").strip()
    if len(raw) > 1:
        raw = raw.rstrip("/")
    return raw


def _is_abs_fs_path(path: str | None) -> bool:
    if not path:
        return False
    return path.startswith("/") or os.path.isabs(path)


_SENSITIVE_DIR_BASENAMES = frozenset({
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
})


def _is_sensitive_or_broad_path(
    path: str | None,
    state_dir: str | os.PathLike | None = None,
    home_dir: str | None = None,
) -> bool:
    """Return True if ``path`` (or its realpath) exposes broad OS roots, sensitive creds, or ``state_dir``."""
    if not path:
        return True
    candidates = [_norm_posix_str(path)]
    try:
        if os.path.exists(path):
            candidates.append(_norm_posix_str(os.path.realpath(path)))
    except OSError:
        return True

    home_candidates: list[str] = []
    for h_src in (home_dir, os.environ.get("HOME"), os.path.expanduser("~")):
        if not h_src or h_src == "~":
            continue
        nh = _norm_posix_str(h_src)
        if nh not in home_candidates:
            home_candidates.append(nh)
        try:
            if os.path.exists(h_src):
                rh = _norm_posix_str(os.path.realpath(h_src))
                if rh not in home_candidates:
                    home_candidates.append(rh)
        except OSError:
            pass

    for cand in candidates:
        if not cand or not _is_abs_fs_path(cand):
            return True
        if cand in _BROAD_FORBIDDEN_DIRS:
            return True
        # Reject Windows drive roots such as "C:" or "C:/"
        if len(cand) == 2 and cand[1] == ":":
            return True
        parts = [p for p in cand.split("/") if p]
        if any(p in _SENSITIVE_DIR_BASENAMES for p in parts):
            return True
        for abs_sens in _SENSITIVE_ABS_PREFIXES:
            if cand == abs_sens or cand.startswith(abs_sens + "/"):
                return True
        for h in home_candidates:
            if cand == h:
                return True
            for rel in _SENSITIVE_HOME_REL_DIRS:
                sens = f"{h.rstrip('/')}/{rel}"
                if cand == sens or cand.startswith(sens + "/"):
                    return True
        if state_dir is not None and _paths_overlap(cand, state_dir):
            return True
    return False


def _is_under_any_root(path: str, roots: Iterable[str]) -> bool:
    """Return True if ``path`` (and its realpath when existing) resides inside one of ``roots``."""
    if not path or not roots:
        return False
    p_norm = _norm_posix_str(path)
    p_real = _norm_posix_str(os.path.realpath(path)) if os.path.exists(path) else p_norm
    if sys.platform == "win32":
        p_norm = p_norm.lower()
        p_real = p_real.lower()
    for root in roots:
        if not root:
            continue
        r_norms = {_norm_posix_str(root)}
        try:
            if os.path.exists(root):
                r_norms.add(_norm_posix_str(os.path.realpath(root)))
        except OSError:
            pass
        for r in r_norms:
            if sys.platform == "win32":
                r = r.lower()
            if not r or r == "/" or (len(r) == 2 and r[1] == ":"):
                continue
            prefix = r if r.endswith("/") else r + "/"
            if (p_norm == r or p_norm.startswith(prefix)) and (p_real == r or p_real.startswith(prefix)):
                return True
    return False


def _is_safe_python_baseline_path(
    path: str | None,
    *,
    state_dir: str | os.PathLike | None = None,
    home_dir: str | None = None,
    allowed_roots: Iterable[str] | None = None,
) -> bool:
    if not _is_abs_fs_path(path):
        return False
    if _is_sensitive_or_broad_path(path, state_dir=state_dir, home_dir=home_dir):
        return False
    if allowed_roots is not None:
        return _is_under_any_root(path, allowed_roots)  # type: ignore[arg-type]
    return True


def _parse_elf_dynamic(path: str) -> dict[str, Any] | None:
    """Safely parse ELF PT_INTERP / PT_DYNAMIC (DT_NEEDED, DT_RPATH, DT_RUNPATH) without executing code."""
    try:
        st_size = os.path.getsize(path)
    except OSError:
        return None
    if st_size < 52:
        return None
    try:
        with open(path, "rb") as f:
            ehdr = f.read(64)
            if len(ehdr) < 52 or ehdr[:4] != b"\x7fELF":
                return None
            ei_class = ehdr[4]
            ei_data = ehdr[5]
            if ei_class not in (1, 2) or ei_data not in (1, 2):
                return None
            endian = "<" if ei_data == 1 else ">"
            if ei_class == 2:
                if len(ehdr) < 64:
                    return None
                e_type, e_machine = struct.unpack(endian + "HH", ehdr[16:20])
                e_phoff = struct.unpack(endian + "Q", ehdr[32:40])[0]
                e_phentsize, e_phnum = struct.unpack(endian + "HH", ehdr[54:58])
            else:
                e_type, e_machine = struct.unpack(endian + "HH", ehdr[16:20])
                e_phoff = struct.unpack(endian + "I", ehdr[28:32])[0]
                e_phentsize, e_phnum = struct.unpack(endian + "HH", ehdr[42:46])

            if e_phoff == 0 or e_phnum == 0 or e_phnum > 4096:
                return {"is_elf": True, "e_type": e_type, "ei_class": ei_class, "e_machine": e_machine, "interp": None, "needed": [], "rpath": [], "runpath": []}

            ph_min = 56 if ei_class == 2 else 32
            if e_phentsize < ph_min or e_phoff + e_phentsize * e_phnum > st_size:
                return None

            f.seek(e_phoff)
            ph_blob = f.read(e_phentsize * e_phnum)
            loads: list[tuple[int, int, int]] = []
            interp: str | None = None
            dyn_off: int | None = None
            dyn_sz: int = 0

            for idx in range(e_phnum):
                ent = ph_blob[idx * e_phentsize : (idx + 1) * e_phentsize]
                if ei_class == 2:
                    p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack(
                        endian + "IIQQQQQQ", ent[:56]
                    )
                else:
                    p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_flags, _p_align = struct.unpack(
                        endian + "IIIIIIII", ent[:32]
                    )
                if p_type == 1 and p_filesz > 0:  # PT_LOAD
                    loads.append((p_vaddr, p_offset, p_filesz))
                elif p_type == 3 and p_filesz > 0 and p_offset + p_filesz <= st_size:  # PT_INTERP
                    f.seek(p_offset)
                    raw_i = f.read(min(p_filesz, 4096))
                    interp = raw_i.split(b"\x00", 1)[0].decode("utf-8", errors="replace") or None
                elif p_type == 2 and p_filesz > 0 and p_offset + p_filesz <= st_size:  # PT_DYNAMIC
                    dyn_off = p_offset
                    dyn_sz = p_filesz

            needed: list[str] = []
            rpath: list[str] = []
            runpath: list[str] = []
            if dyn_off is not None and dyn_sz > 0:
                f.seek(dyn_off)
                dyn_blob = f.read(min(dyn_sz, 2 * 1024 * 1024))
                ent_fmt = endian + ("QQ" if ei_class == 2 else "II")
                ent_sz = 16 if ei_class == 2 else 8
                needed_offs: list[int] = []
                rpath_offs: list[int] = []
                runpath_offs: list[int] = []
                strtab_vaddr: int | None = None
                strtab_sz: int = 0

                for pos in range(0, len(dyn_blob) - ent_sz + 1, ent_sz):
                    d_tag, d_val = struct.unpack(ent_fmt, dyn_blob[pos : pos + ent_sz])
                    if d_tag == 0:  # DT_NULL
                        break
                    elif d_tag == 1:  # DT_NEEDED
                        needed_offs.append(d_val)
                    elif d_tag == 5:  # DT_STRTAB
                        strtab_vaddr = d_val
                    elif d_tag == 10:  # DT_STRSZ
                        strtab_sz = d_val
                    elif d_tag == 15:  # DT_RPATH
                        rpath_offs.append(d_val)
                    elif d_tag == 29:  # DT_RUNPATH
                        runpath_offs.append(d_val)

                if strtab_vaddr is not None:
                    str_off: int | None = None
                    for pv, po, psz in loads:
                        if pv <= strtab_vaddr < pv + psz:
                            str_off = po + (strtab_vaddr - pv)
                            break
                    if str_off is None and strtab_vaddr < st_size:
                        str_off = strtab_vaddr
                    if str_off is not None and str_off < st_size:
                        read_len = min(strtab_sz or 262144, st_size - str_off, 4 * 1024 * 1024)
                        f.seek(str_off)
                        strtab = f.read(read_len)

                        def _read_cstr(off: int) -> str:
                            if off < 0 or off >= len(strtab):
                                return ""
                            end = strtab.find(b"\x00", off)
                            if end == -1:
                                end = len(strtab)
                            return strtab[off:end].decode("utf-8", errors="replace")

                        for noff in needed_offs:
                            val = _read_cstr(noff)
                            if val:
                                needed.append(val)
                        for roff in rpath_offs:
                            val = _read_cstr(roff)
                            if val:
                                rpath.extend(part for part in val.split(":") if part)
                        for rpoff in runpath_offs:
                            val = _read_cstr(rpoff)
                            if val:
                                runpath.extend(part for part in val.split(":") if part)

            return {
                "is_elf": True,
                "e_type": e_type,
                "ei_class": ei_class,
                "e_machine": e_machine,
                "interp": interp,
                "needed": needed,
                "rpath": rpath,
                "runpath": runpath,
            }
    except OSError:
        return None


def _is_valid_elf_shared_lib(path: str) -> bool:
    """Confirm ``path`` is an existing regular ELF ET_DYN/ET_EXEC binary, never a text secret."""
    try:
        if not os.path.isfile(path):
            return False
        with open(path, "rb") as f:
            hdr = f.read(20)
        if len(hdr) < 20 or hdr[:4] != b"\x7fELF" or hdr[4] not in (1, 2) or hdr[5] not in (1, 2):
            return False
        endian = "<" if hdr[5] == 1 else ">"
        e_type = struct.unpack(endian + "H", hdr[16:18])[0]
        return e_type in (2, 3)
    except OSError:
        return False


def _load_ldconfig_cache() -> dict[str, list[tuple[str, str]]]:
    """Read ``/etc/ld.so.cache`` via ``ldconfig -p`` (reads cache only; never runs target code)."""
    global _LDCONFIG_CACHE
    if _LDCONFIG_CACHE is not None:
        return _LDCONFIG_CACHE
    if sys.platform != "linux":
        _LDCONFIG_CACHE = {}
        return _LDCONFIG_CACHE
    mapping: dict[str, list[tuple[str, str]]] = {}
    ldconfig_bin = None
    for cand in ("/usr/sbin/ldconfig", "/sbin/ldconfig", shutil.which("ldconfig")):
        if cand and os.path.exists(cand):
            ldconfig_bin = cand
            break
    if ldconfig_bin:
        try:
            res = subprocess.run(
                [ldconfig_bin, "-p"],
                capture_output=True,
                text=True,
                timeout=5,
                env={"PATH": "/usr/sbin:/sbin:/usr/bin:/bin", "LC_ALL": "C"},
            )
            if res.returncode == 0 and res.stdout:
                for line in res.stdout.splitlines():
                    if "=>" not in line:
                        continue
                    lhs, rhs = line.split("=>", 1)
                    lib_path = rhs.strip()
                    if not lib_path.startswith("/"):
                        continue
                    lhs = lhs.strip()
                    flags = ""
                    if "(" in lhs:
                        soname, rest = lhs.split("(", 1)
                        soname = soname.strip()
                        flags = rest.rstrip(")").lower()
                    else:
                        soname = lhs
                    if soname:
                        mapping.setdefault(soname, []).append((flags, lib_path))
        except (OSError, subprocess.SubprocessError):
            pass
    _LDCONFIG_CACHE = mapping
    return mapping


def _pick_ldconfig_match(entries: list[tuple[str, str]], ei_class: int) -> list[str]:
    mach = platform.machine().lower()
    want_arch = "x86-64" if mach in ("x86_64", "amd64") else ("aarch64" if mach in ("aarch64", "arm64") else "")
    scored: list[tuple[int, str]] = []
    for flags, p in entries:
        score = 0
        if want_arch and want_arch in flags:
            score += 2
        if ei_class == 2 and ("x86-64" in flags or "64bit" in flags or "aarch64" in flags):
            score += 1
        scored.append((score, p))
    scored.sort(key=lambda item: item[0], reverse=True)
    return [p for _, p in scored]


def _resolve_elf_libs_static(
    paths: Iterable[str],
    *,
    state_dir: str | os.PathLike | None = None,
    home_dir: str | None = None,
) -> list[str]:
    """Resolve ELF dynamic library transitive closure statically via PT_DYNAMIC + ldconfig -p (zero target execution)."""
    queue: collections.deque[str] = collections.deque()
    visited_real: set[str] = set()
    resolved: list[str] = []
    resolved_set: set[str] = set()

    def _add_lib(lib_path: str) -> None:
        if _is_abs_fs_path(lib_path) and lib_path not in resolved_set:
            resolved_set.add(lib_path)
            resolved.append(lib_path)

    for p in paths:
        if p and os.path.isfile(p):
            rp = os.path.realpath(p)
            if rp not in visited_real:
                visited_real.add(rp)
                queue.append(rp)

    if not queue:
        return []

    cache = _load_ldconfig_cache()
    sys_lib_dirs = (
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib64",
        "/usr/lib64",
        "/lib",
        "/usr/lib",
    )

    while queue:
        cur = queue.popleft()
        info = _parse_elf_dynamic(cur)
        if not info:
            continue
        interp = info.get("interp")
        if (
            interp
            and interp.startswith(("/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/"))
            and os.path.exists(interp)
            and _is_valid_elf_shared_lib(interp)
        ):
            _add_lib(interp)
            interp_rp = os.path.realpath(interp)
            _add_lib(interp_rp)
            if interp_rp not in visited_real:
                visited_real.add(interp_rp)
                queue.append(interp_rp)

        origin = os.path.dirname(cur)

        def _expand_rpath_list(items: list[str]) -> list[str]:
            out_dirs: list[str] = []
            for item in items:
                d = item.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
                if d and d not in out_dirs:
                    out_dirs.append(d)
            return out_dirs

        runpath_dirs = _expand_rpath_list(info.get("runpath") or [])
        rpath_dirs = _expand_rpath_list(info.get("rpath") or [])
        first_dirs = runpath_dirs if runpath_dirs else rpath_dirs

        for soname in info.get("needed") or []:
            cand_paths: list[str] = []
            if "/" in soname:
                p = soname.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
                if not os.path.isabs(p):
                    p = os.path.normpath(os.path.join(origin, p))
                cand_paths.append(p)
            else:
                for d in first_dirs:
                    cand_paths.append(os.path.join(d, soname))
                if soname in cache:
                    cand_paths.extend(_pick_ldconfig_match(cache[soname], int(info.get("ei_class", 2))))
                for d in sys_lib_dirs:
                    cand_paths.append(os.path.join(d, soname))

            for cand in cand_paths:
                if not _is_abs_fs_path(cand):
                    continue
                if not _is_valid_elf_shared_lib(cand):
                    continue
                if _is_sensitive_or_broad_path(cand, state_dir=state_dir, home_dir=home_dir):
                    continue
                _add_lib(cand)
                cand_rp = os.path.realpath(cand)
                if not _is_sensitive_or_broad_path(cand_rp, state_dir=state_dir, home_dir=home_dir):
                    _add_lib(cand_rp)
                    if cand_rp not in visited_real:
                        visited_real.add(cand_rp)
                        queue.append(cand_rp)
                break

    return resolved


def _run_ldd_batch(
    paths: Iterable[str],
    state_dir: str | os.PathLike | None = None,
    home_dir: str | None = None,
) -> list[str]:
    """Resolve ELF shared library dependencies statically without running ``/usr/bin/ldd``."""
    return _resolve_elf_libs_static(paths, state_dir=state_dir, home_dir=home_dir)


def _run_ldd(binary_path: str) -> list[str]:
    """Resolve ELF shared library dependencies statically for a single binary or library."""
    return _run_ldd_batch([binary_path])


def _resolve_command_binary(cmd0: str, env: Mapping[str, str] | None = None) -> str | None:
    if not cmd0:
        return None
    if os.path.isabs(cmd0) or os.sep in cmd0 or (os.altsep and os.altsep in cmd0):
        return os.path.realpath(cmd0) if os.path.exists(cmd0) else cmd0
    path_env = (env or os.environ).get("PATH")
    found = shutil.which(cmd0, path=path_env)
    return os.path.realpath(found) if found else None


def _which_raw(cmd0: str, env: Mapping[str, str] | None = None) -> str | None:
    if not cmd0:
        return None
    if os.path.isabs(cmd0) or os.sep in cmd0 or (os.altsep and os.altsep in cmd0):
        return cmd0
    path_env = (env or os.environ).get("PATH")
    return shutil.which(cmd0, path=path_env)


def resolve_command_interpreter(
    command: list[str] | tuple[str, ...] | None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Inspect ``command[0]`` for a ``#!`` shebang and resolve entry, env helper, and interpreter."""
    result: dict[str, Any] = {
        "entry_path": None,
        "entry_real": None,
        "env_bin": None,
        "interp_path": None,
        "interp_real": None,
        "is_script": False,
    }
    if not command:
        return result
    entry_path = _which_raw(command[0], env)
    if not entry_path:
        return result
    entry_real = os.path.realpath(entry_path) if os.path.exists(entry_path) else entry_path
    result["entry_path"] = entry_path
    result["entry_real"] = entry_real
    result["interp_path"] = entry_path
    result["interp_real"] = entry_real

    if not os.path.isfile(entry_real):
        return result
    try:
        with open(entry_real, "rb") as f:
            head = f.read(256)
    except OSError:
        return result

    if not head.startswith(b"#!"):
        return result
    first_line = head.splitlines()[0][2:].decode("utf-8", errors="replace").strip()
    if not first_line:
        return result
    try:
        tokens = shlex.split(first_line)
    except ValueError:
        tokens = first_line.split()
    if not tokens:
        return result

    result["is_script"] = True
    shebang_cmd = tokens[0]
    if os.path.basename(shebang_cmd) == "env":
        result["env_bin"] = shebang_cmd if os.path.isabs(shebang_cmd) else (_which_raw("env", env) or "/usr/bin/env")
        target = None
        for tok in tokens[1:]:
            if tok.startswith("-") or "=" in tok:
                continue
            target = tok
            break
        if target:
            interp_path = _which_raw(target, env) or target
            interp_real = os.path.realpath(interp_path) if os.path.exists(interp_path) else interp_path
            result["interp_path"] = interp_path
            result["interp_real"] = interp_real
    else:
        interp_real = os.path.realpath(shebang_cmd) if os.path.exists(shebang_cmd) else shebang_cmd
        result["interp_path"] = shebang_cmd
        result["interp_real"] = interp_real

    return result


def _make_probe_sandbox_preexec(
    interp_path: str,
    server_dir: str | None = None,
    state_dir: str | os.PathLike | None = None,
):
    """Build a ``preexec_fn`` that confines the temporary Python probe with silent Landlock + seccomp."""
    if sys.platform != "linux":
        return None
    home_dir = os.environ.get("HOME")
    probe_rules: dict[str, int] = {}

    for d in ("/usr/bin", "/usr/local/bin", "/bin", "/usr/lib", "/usr/local/lib", "/lib", "/lib64", "/opt", "/etc/ssl", "/etc/ld.so.conf.d"):
        if os.path.isdir(d):
            _merge_rule(probe_rules, d, RO_DIR_ACCESS | FS_EXECUTE)
    for f in ("/etc/ld.so.cache", "/etc/ld.so.preload"):
        if os.path.exists(f):
            _merge_rule(probe_rules, f, RO_FILE_ACCESS)
    for dev in ("/dev/null", "/dev/urandom", "/dev/zero"):
        if os.path.exists(dev):
            _merge_rule(probe_rules, dev, FS_READ_FILE | FS_WRITE_FILE)
    if os.path.isdir("/proc/self"):
        _merge_rule(probe_rules, "/proc/self", RO_DIR_ACCESS)

    cand_targets = [interp_path]
    if os.path.exists(interp_path):
        cand_targets.append(os.path.realpath(interp_path))
    for p in cand_targets:
        if not p or not p.startswith("/") or _is_sensitive_or_broad_path(p, state_dir=state_dir, home_dir=home_dir):
            continue
        if os.path.exists(p):
            _merge_rule(probe_rules, p, EXEC_FILE_ACCESS)
        bin_dir = os.path.dirname(p)
        prefix_dir = os.path.dirname(bin_dir) if bin_dir else ""
        for ancestor in (bin_dir, prefix_dir):
            if ancestor and os.path.isdir(ancestor) and not _is_sensitive_or_broad_path(ancestor, state_dir=state_dir, home_dir=home_dir):
                _merge_rule(probe_rules, ancestor, RO_DIR_ACCESS | FS_EXECUTE)

    if server_dir and os.path.isdir(server_dir) and not _is_sensitive_or_broad_path(server_dir, state_dir=state_dir, home_dir=home_dir):
        _merge_rule(probe_rules, server_dir, RO_DIR_ACCESS)

    def _preexec() -> None:
        abi = detect_landlock_abi()
        if abi is not None and abi >= 1:
            apply_landlock(
                fs_rules=probe_rules,
                tcp_connect_ports=[],
                tcp_bind_ports=[],
                restrict_net=True,
                enable_scope=True,
                scope_abstract_unix=True,
                log_new_exec=False,
                silent_audit=True,
                state_dir=state_dir,
            )
        if _seccomp_mod is not None:
            apply_seccomp(block_unix=True, block_udp=True, block_io_uring=True)

    return _preexec


def _read_pth_dirs(
    site_dirs: Iterable[str],
    *,
    allowed_roots: Iterable[str],
    state_dir: str | os.PathLike | None = None,
    home_dir: str | None = None,
) -> list[str]:
    """Read static directory lines from ``*.pth`` as plain text; never execute ``import`` lines."""
    found: list[str] = []
    seen: set[str] = set()
    for sdir in site_dirs:
        if not sdir or not os.path.isdir(sdir):
            continue
        real_sdir = os.path.realpath(sdir)
        for pth_path in sorted(glob.glob(os.path.join(real_sdir, "*.pth"))):
            try:
                if os.path.getsize(pth_path) > 1024 * 1024:
                    continue
                with open(pth_path, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read(1024 * 1024)
            except OSError:
                continue
            for raw_line in content.splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped.startswith(("import ", "import\t")):
                    continue
                joined = stripped if _is_abs_fs_path(stripped) else os.path.join(real_sdir, stripped)
                cand = os.path.normpath(joined).replace("\\", "/")
                if not _is_abs_fs_path(cand) or not os.path.isdir(cand):
                    continue
                if not _is_safe_python_baseline_path(
                    cand, state_dir=state_dir, home_dir=home_dir, allowed_roots=allowed_roots
                ):
                    continue
                for item in (cand, os.path.realpath(cand)):
                    if item not in seen:
                        seen.add(item)
                        found.append(item)
    return found


def _query_python_paths(
    interp_path: str,
    *,
    server_dir: str | None = None,
    state_dir: str | os.PathLike | None = None,
) -> dict[str, Any] | None:
    """Query target Python sysconfig in ``-I -S`` isolated mode inside a temporary read-only/no-net sandbox."""
    if sys.platform != "linux":
        return None
    if not interp_path or not os.path.exists(interp_path):
        return None
    probe = (
        "import json, os, sys, sysconfig; "
        "cands = [os.path.join(sys.prefix, 'pyvenv.cfg'), os.path.join(os.path.dirname(sys.executable), 'pyvenv.cfg')]; "
        "print(json.dumps({"
        "'executable': sys.executable, "
        "'prefix': sys.prefix, "
        "'base_prefix': sys.base_prefix, "
        "'stdlib': sysconfig.get_path('stdlib'), "
        "'platstdlib': sysconfig.get_path('platstdlib'), "
        "'purelib': sysconfig.get_path('purelib'), "
        "'platlib': sysconfig.get_path('platlib'), "
        "'sys_paths': [p for p in sys.path if p and os.path.isdir(p)], "
        "'pyvenv_cfgs': [p for p in cands if os.path.isfile(p)]"
        "}))"
    )
    preexec_fn = _make_probe_sandbox_preexec(interp_path, server_dir=server_dir, state_dir=state_dir)
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": 5,
        "env": {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C"},
    }
    if preexec_fn is not None:
        kwargs["preexec_fn"] = preexec_fn
    try:
        res = subprocess.run([interp_path, "-I", "-S", "-c", probe], **kwargs)
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout.strip().splitlines()[-1])
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None
    return None


def _python_lib_dynload_sos() -> tuple[list[str], list[str]]:
    """Fallback: collect launcher Python stdlib directories and ``lib-dynload/*.so`` paths."""
    stdlib_dirs: list[str] = []
    so_files: list[str] = []
    candidates: list[str] = []

    stdlib = sysconfig.get_path("stdlib")
    if stdlib and os.path.isdir(stdlib):
        candidates.append(stdlib)
    prefix_lib = os.path.join(
        sys.prefix, "lib", f"python{sys.version_info.major}.{sys.version_info.minor}"
    )
    if os.path.isdir(prefix_lib) and prefix_lib not in candidates:
        candidates.append(prefix_lib)
    for d in glob.glob("/usr/lib/python3.*"):
        if os.path.isdir(d) and d not in candidates:
            candidates.append(d)

    for d in candidates:
        real_d = os.path.realpath(d)
        if real_d not in stdlib_dirs:
            stdlib_dirs.append(real_d)
        dynload = os.path.join(real_d, "lib-dynload")
        if os.path.isdir(dynload):
            for so in sorted(glob.glob(os.path.join(dynload, "*.so"))):
                real_so = os.path.realpath(so)
                if real_so not in so_files:
                    so_files.append(real_so)
    return stdlib_dirs, so_files


def _is_srt_dedicated_tmpdir(tmpdir: str | None) -> bool:
    if not tmpdir:
        return False
    norm = os.path.normpath(tmpdir).replace("\\", "/")
    base = posixpath_basename(norm)
    return norm == "/tmp/claude" or base == "claude" or base.startswith("srt")


def posixpath_basename(p: str) -> str:
    return p.rstrip("/").rsplit("/", 1)[-1] if "/" in p else p


def build_baseline(
    command: list[str] | tuple[str, ...] | None,
    server_dir: str | None = None,
    use_srt: bool = False,
    env: Mapping[str, str] | None = None,
    extra_exec: Iterable[str] | None = None,
    has_net_no_srt: bool = False,
    state_dir: str | os.PathLike | None = None,
) -> dict[str, Any]:
    """Build narrow Linux runtime baseline without exposing ``/usr``, ``/usr/bin``, or ``/usr/lib``."""
    cur_env = env if env is not None else os.environ
    home_dir = cur_env.get("HOME") or os.environ.get("HOME")
    ro_files: list[str] = []
    ro_dirs: list[str] = []
    exec_files: list[str] = []
    rw_devices: list[str] = ["/dev/null", "/dev/zero", "/dev/urandom"]
    rwd_dirs: list[str] = []
    net_ports: list[int] = [53] if (has_net_no_srt and not use_srt) else []

    def add_unique(lst: list[str], item: str) -> None:
        if item and item not in lst:
            lst.append(item)

    # Standard minimal /etc, /proc and /usr/share entries (never /usr, /usr/bin, or /usr/lib)
    for f in (
        "/etc/ld.so.cache",
        "/etc/ld.so.preload",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/host.conf",
        "/etc/gai.conf",
        "/etc/nsswitch.conf",
        "/etc/localtime",
        "/etc/ssl/openssl.cnf",
        "/proc/sys/vm/overcommit_memory",
        "/proc/cpuinfo",
        "/proc/meminfo",
    ):
        add_unique(ro_files, f)
    for d in (
        "/usr/share/zoneinfo",
        "/usr/share/ca-certificates",
        "/etc/ssl/certs",
        "/etc/ca-certificates",
        "/usr/lib/locale",
        "/usr/lib/x86_64-linux-gnu/gconv",
        "/sys/devices/system/cpu",
    ):
        add_unique(ro_dirs, d)

    if server_dir:
        add_unique(ro_dirs, os.path.abspath(server_dir))

    # Interpreter / script resolution (handles #! shebangs such as venv/uv & #!/usr/bin/env node)
    interp_info = resolve_command_interpreter(command, cur_env)
    entry_path = interp_info["entry_path"]
    entry_real = interp_info["entry_real"]
    env_bin = interp_info["env_bin"]
    interp_path = interp_info["interp_path"]
    interp_real = interp_info["interp_real"]

    ldd_targets: list[str] = []
    for p in (entry_path, entry_real, env_bin, interp_path, interp_real):
        if p:
            add_unique(exec_files, p)
            rp = os.path.realpath(p) if os.path.exists(p) else p
            if rp not in ldd_targets:
                ldd_targets.append(rp)

    if not ldd_targets:
        resolved_bin = _resolve_command_binary(command[0], cur_env) if command else None
        if resolved_bin:
            add_unique(exec_files, resolved_bin)
            ldd_targets.append(resolved_bin)
            interp_real = resolved_bin
            interp_path = resolved_bin

    for dl in DYNAMIC_LINKER_CANDIDATES:
        if os.path.exists(dl):
            add_unique(exec_files, dl)

    expected_interps: set[str] = set()
    for dl in DYNAMIC_LINKER_CANDIDATES:
        expected_interps.add(dl)
        if os.path.exists(dl):
            expected_interps.add(os.path.realpath(dl))
    for tgt in (entry_real, interp_real):
        if tgt and os.path.isfile(tgt):
            elf_info = _parse_elf_dynamic(tgt)
            pt_interp = elf_info.get("interp") if elf_info else None
            if pt_interp and pt_interp.startswith(("/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/")):
                expected_interps.add(pt_interp)
                if os.path.exists(pt_interp):
                    expected_interps.add(os.path.realpath(pt_interp))

    if extra_exec:
        for ex in extra_exec:
            if not ex:
                continue
            add_unique(exec_files, ex)
            rp = os.path.realpath(ex) if os.path.exists(ex) else ex
            add_unique(exec_files, rp)
            if rp not in ldd_targets:
                ldd_targets.append(rp)
            if os.path.isfile(rp):
                ex_elf = _parse_elf_dynamic(rp)
                pt_interp = ex_elf.get("interp") if ex_elf else None
                if pt_interp and pt_interp.startswith(("/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/")):
                    expected_interps.add(pt_interp)
                    if os.path.exists(pt_interp):
                        expected_interps.add(os.path.realpath(pt_interp))

    # Interpreter-specific narrow module paths
    interp_name = os.path.basename(interp_real or interp_path or "").lower()
    if interp_name.startswith("python"):
        py_info = _query_python_paths(
            interp_path or interp_real or "",
            server_dir=server_dir,
            state_dir=state_dir,
        )
        if py_info:
            for cfg_file in py_info.get("pyvenv_cfgs", []):
                if (
                    cfg_file
                    and os.path.basename(cfg_file) == "pyvenv.cfg"
                    and not _is_sensitive_or_broad_path(cfg_file, state_dir=state_dir, home_dir=home_dir)
                ):
                    add_unique(ro_files, cfg_file)
                    add_unique(ro_files, os.path.realpath(cfg_file))
            py_exe = py_info.get("executable")
            if py_exe and not _is_sensitive_or_broad_path(py_exe, state_dir=state_dir, home_dir=home_dir):
                add_unique(exec_files, py_exe)
                add_unique(exec_files, os.path.realpath(py_exe))
                ldd_targets.append(os.path.realpath(py_exe))
            # Allowed roots strictly derived from interpreter path and system lib prefixes (never untrusted py_info['prefix'])
            py_roots: list[str] = []
            interp_derived_roots: list[str] = []
            for ip in (interp_path, interp_real):
                if not ip or not isinstance(ip, str):
                    continue
                parent = os.path.dirname(ip)
                grand = os.path.dirname(parent) if parent else ""
                base_parent = os.path.basename(parent).lower()
                if base_parent in ("bin", "scripts") and grand:
                    interp_derived_roots.append(grand)
                elif parent:
                    interp_derived_roots.append(parent)
            for root_cand in (
                *interp_derived_roots,
                server_dir,
                "/usr/lib",
                "/usr/local/lib",
                "/opt",
                "/usr/share",
            ):
                if (
                    root_cand
                    and isinstance(root_cand, str)
                    and not _is_sensitive_or_broad_path(root_cand, state_dir=state_dir, home_dir=home_dir)
                ):
                    add_unique(py_roots, root_cand)

            py_search_dirs: list[str] = []
            for key in ("stdlib", "platstdlib", "purelib", "platlib"):
                val = py_info.get(key)
                if val and os.path.isdir(val) and _is_safe_python_baseline_path(
                    val, state_dir=state_dir, home_dir=home_dir, allowed_roots=py_roots
                ):
                    real_dir = os.path.realpath(val)
                    add_unique(ro_dirs, val)
                    add_unique(ro_dirs, real_dir)
                    add_unique(py_search_dirs, real_dir)
            for sp in py_info.get("sys_paths", []):
                if sp and os.path.isdir(sp) and _is_safe_python_baseline_path(
                    sp, state_dir=state_dir, home_dir=home_dir, allowed_roots=py_roots
                ):
                    real_sp = os.path.realpath(sp)
                    add_unique(ro_dirs, sp)
                    add_unique(ro_dirs, real_sp)
                    add_unique(py_search_dirs, real_sp)

            site_cands = [
                d for d in (py_info.get("purelib"), py_info.get("platlib"))
                if d and os.path.isdir(d) and _is_safe_python_baseline_path(
                    d, state_dir=state_dir, home_dir=home_dir, allowed_roots=py_roots
                )
            ]
            pth_dirs = _read_pth_dirs(site_cands, allowed_roots=py_roots, state_dir=state_dir, home_dir=home_dir)
            for pth_d in pth_dirs:
                add_unique(ro_dirs, pth_d)
                add_unique(py_search_dirs, os.path.realpath(pth_d))

            for base_d in py_search_dirs:
                dynload = os.path.join(base_d, "lib-dynload")
                if os.path.isdir(dynload) and not _is_sensitive_or_broad_path(dynload, state_dir=state_dir, home_dir=home_dir):
                    add_unique(ro_dirs, dynload)
                    ldd_targets.extend(sorted(glob.glob(os.path.join(dynload, "*.so"))))
                elif os.path.basename(base_d) == "lib-dynload":
                    ldd_targets.extend(sorted(glob.glob(os.path.join(base_d, "*.so"))))
            so_scan_dirs = list(site_cands) + [d for d in pth_dirs if os.path.isdir(d)]
            for sdir in so_scan_dirs:
                for walk_root, _, files in os.walk(os.path.realpath(sdir)):
                    for fname in files:
                        if fname.endswith(".so") or ".so." in fname:
                            so_path = os.path.join(walk_root, fname)
                            if not _is_sensitive_or_broad_path(so_path, state_dir=state_dir, home_dir=home_dir):
                                ldd_targets.append(so_path)
        else:
            py_dirs, dyn_sos = _python_lib_dynload_sos()
            for pd in py_dirs:
                add_unique(ro_dirs, pd)
            ver_dir = f"python{sys.version_info.major}.{sys.version_info.minor}"
            for pkg_dir in ("/usr/lib/python3/dist-packages", f"/usr/local/lib/{ver_dir}/dist-packages"):
                if os.path.isdir(pkg_dir):
                    add_unique(ro_dirs, os.path.realpath(pkg_dir))
            ldd_targets.extend(dyn_sos)
    elif _is_node_command(command, cur_env):
        node_mods = "/usr/local/lib/node_modules"
        if os.path.isdir(node_mods):
            add_unique(ro_dirs, node_mods)
        if entry_real and os.path.isfile(entry_real):
            script_parent = os.path.dirname(entry_real)
            # If installed under .../node_modules/<pkg>/bin/cli.js, grant pkg dir read-only
            if "/node_modules/" in script_parent:
                add_unique(ro_dirs, os.path.dirname(script_parent))

    for lib in _run_ldd_batch(ldd_targets, state_dir=state_dir, home_dir=home_dir):
        if _is_sensitive_or_broad_path(lib, state_dir=state_dir, home_dir=home_dir):
            continue
        if (
            os.path.basename(lib).startswith("ld-linux")
            and lib.startswith(("/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/"))
            and (lib in expected_interps or os.path.realpath(lib) in expected_interps)
        ):
            add_unique(exec_files, lib)
        else:
            add_unique(ro_files, lib)

    # srt CA certs (ONLY validated /tmp/srt-ca-*/trust-bundle.crt single file, NEVER parent dir!)
    # and dedicated TMPDIR (e.g. /tmp/claude)
    if use_srt:
        for var in SRT_CA_ENV_VARS:
            cert_path = cur_env.get(var)
            if cert_path and is_srt_ca_bundle_path(cert_path):
                add_unique(ro_files, cert_path)
                add_unique(ro_files, os.path.realpath(cert_path) if os.path.exists(cert_path) else cert_path)
        tmpdir = cur_env.get("TMPDIR")
        if _is_srt_dedicated_tmpdir(tmpdir):
            add_unique(rwd_dirs, tmpdir)  # type: ignore[arg-type]

    return {
        "read_files": ro_files,
        "read_dirs": ro_dirs,
        "exec_files": exec_files,
        "rw_devices": rw_devices,
        "rwd_dirs": rwd_dirs,
        "net": net_ports,
    }


def _norm_overlap_path(p: str | os.PathLike) -> str:
    raw = os.fspath(p)
    # Use realpath when possible; normalize separators cleanly across platforms
    resolved = os.path.realpath(raw)
    if os.name == "nt":
        resolved = os.path.normcase(resolved)
    return resolved.rstrip("\\/") or resolved


def _paths_overlap(a: str, b: str) -> bool:
    if a == b:
        return True
    sep = os.sep
    a_pref = a if a.endswith(sep) else a + sep
    b_pref = b if b.endswith(sep) else b + sep
    return b.startswith(a_pref) or a.startswith(b_pref)


def assert_state_dir_protected(
    fs_rules: Mapping[str, int] | Iterable[tuple[str, int]],
    state_dir: str | os.PathLike | None,
) -> None:
    """Verify ``state_dir`` is neither equal to, inside, nor an ancestor of any writable/deletable path."""
    if state_dir is None:
        return
    state_real = _norm_overlap_path(state_dir)
    items = fs_rules.items() if isinstance(fs_rules, Mapping) else fs_rules
    for path, access_mask in items:
        if access_mask & FS_WRITE_DELETE_FLAGS:
            p_real = _norm_overlap_path(path)
            if _paths_overlap(state_real, p_real):
                raise PermissionError(
                    f"安全拒绝：permbridge 状态目录 {state_real!r} 与可写/可删路径 {p_real!r} 重叠"
                )


def _merge_rule(rules: dict[str, int], path: str, mask: int) -> None:
    if not path:
        return
    rules[path] = rules.get(path, 0) | mask


def _expand_dev_paths(dev_paths: Iterable[str]) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for entry in dev_paths:
        if "*" in entry or "?" in entry:
            for matched in sorted(glob.glob(entry)):
                out.append((matched, DEV_RW_ACCESS))
        elif entry == "/dev/snd" or os.path.isdir(entry):
            out.append((entry, RO_DIR_ACCESS | FS_WRITE_FILE | FS_IOCTL_DEV))
        else:
            out.append((entry, DEV_RW_ACCESS))
    return out


def collect_fs_rules_from_config(
    cfg: Mapping[str, Any],
    env: Mapping[str, str] | None = None,
    include_baseline: bool = True,
) -> dict[str, int]:
    """Combine manifest-derived rules in ``cfg`` and narrow runtime baseline into ``{path: mask}``."""
    rules: dict[str, int] = {}
    for p in cfg.get("fs_read", []):
        _merge_rule(rules, p, RO_DIR_ACCESS)
    for p in cfg.get("fs_read_files", []):
        _merge_rule(rules, p, RO_FILE_ACCESS)
    for p in cfg.get("fs_write_dirs", []):
        _merge_rule(rules, p, RW_DIR_ACCESS)
    for p in cfg.get("fs_write_files_existing", []):
        _merge_rule(rules, p, FS_WRITE_FILE | FS_TRUNCATE)
    for p in cfg.get("fs_write_parents_new", []):
        _merge_rule(rules, p, FS_MAKE_REG | FS_WRITE_FILE | FS_TRUNCATE)
    for p in cfg.get("fs_delete_dirs", []):
        _merge_rule(rules, p, DELETE_DIR_ACCESS)
    for p in cfg.get("fs_exec", []):
        _merge_rule(rules, p, EXEC_FILE_ACCESS)
    for p, m in _expand_dev_paths(cfg.get("dev_paths", [])):
        _merge_rule(rules, p, m)

    if include_baseline:
        command = cfg.get("command") or []
        use_srt = bool(cfg.get("use_srt", False))
        has_net_no_srt = bool(not use_srt and (cfg.get("tcp_connect") or cfg.get("tcp_connect_all")))
        base = build_baseline(
            command=command,
            server_dir=cfg.get("server_dir"),
            use_srt=use_srt,
            env=env,
            extra_exec=cfg.get("fs_exec"),
            has_net_no_srt=has_net_no_srt,
            state_dir=cfg.get("state_dir"),
        )
        for p in base["read_files"]:
            _merge_rule(rules, p, RO_FILE_ACCESS)
        for p in base["read_dirs"]:
            _merge_rule(rules, p, RO_DIR_ACCESS)
        for p in base["exec_files"]:
            _merge_rule(rules, p, EXEC_FILE_ACCESS)
        for p in base["rw_devices"]:
            _merge_rule(rules, p, FS_READ_FILE | FS_WRITE_FILE)
        for p in base["rwd_dirs"]:
            _merge_rule(rules, p, RWD_DIR_ACCESS)

    return rules


def apply_landlock(
    fs_rules: Mapping[str, int] | Iterable[tuple[str, int]],
    tcp_connect_ports: Iterable[int] | None = None,
    tcp_bind_ports: Iterable[int] | None = None,
    restrict_net: bool = False,
    tcp_connect_all: bool = False,
    tcp_bind_all: bool = False,
    enable_scope: bool = True,
    scope_abstract_unix: bool = True,
    log_new_exec: bool = True,
    silent_audit: bool = False,
    max_abi: int | None = None,
    state_dir: str | os.PathLike | None = None,
    verbose: bool = False,
) -> dict[str, Any]:
    """Enforce Landlock filesystem, TCP port, and scope rules on the current process."""
    rules_items = list(fs_rules.items() if isinstance(fs_rules, Mapping) else fs_rules)
    assert_state_dir_protected(rules_items, state_dir)

    if sys.platform != "linux":
        raise RuntimeError("Landlock is only supported on Linux")

    abi = detect_landlock_abi()
    if abi is None or abi < 1:
        raise RuntimeError("Landlock is not enabled or supported by this kernel")

    eff_abi = min(abi, max_abi) if max_abi is not None else abi
    handled_fs = handled_fs_for_abi(eff_abi)
    handled_net = 0
    if restrict_net and eff_abi >= 4:
        if not tcp_bind_all:
            handled_net |= NET_BIND_TCP
        if not tcp_connect_all:
            handled_net |= NET_CONNECT_TCP
    scoped = 0
    if enable_scope and eff_abi >= 6:
        scoped = SCOPE_SIGNAL | (SCOPE_ABSTRACT_UNIX_SOCKET if scope_abstract_unix else 0)

    libc = _get_libc()
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), "prctl(PR_SET_NO_NEW_PRIVS)")

    attr = LandlockRulesetAttr(
        handled_access_fs=handled_fs,
        handled_access_net=handled_net,
        scoped=scoped,
    )
    attr_size = 8 if eff_abi < 4 else (16 if eff_abi < 6 else 24)

    libc.syscall.restype = ctypes.c_long
    ruleset_fd = int(
        libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.byref(attr),
            ctypes.c_size_t(attr_size),
            ctypes.c_uint32(0),
        )
    )
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), "landlock_create_ruleset")

    added_fs = 0
    o_path = getattr(os, "O_PATH", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    connect_list = sorted({int(p) for p in (tcp_connect_ports or [])})
    bind_list = sorted({int(p) for p in (tcp_bind_ports or [])})

    try:
        for path, raw_mask in rules_items:
            if not os.path.exists(path):
                if verbose:
                    print(f"[pb_landlock] skip missing path: {path}", file=sys.stderr)
                continue
            try:
                st = os.stat(path)
                fd = os.open(path, o_path | o_cloexec)
            except OSError as exc:
                if verbose:
                    print(f"[pb_landlock] skip open {path}: {exc}", file=sys.stderr)
                continue
            try:
                mask = raw_mask & handled_fs
                if not stat.S_ISDIR(st.st_mode):
                    mask &= ~FS_DIR_ONLY_FLAGS
                if mask == 0:
                    continue
                p_attr = LandlockPathBeneathAttr(allowed_access=mask, parent_fd=fd)
                rc = int(
                    libc.syscall(
                        ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                        ctypes.c_int(ruleset_fd),
                        ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                        ctypes.byref(p_attr),
                        ctypes.c_uint32(0),
                    )
                )
                if rc != 0:
                    err = ctypes.get_errno()
                    raise OSError(err, os.strerror(err), f"landlock_add_rule({path})")
                added_fs += 1
            finally:
                os.close(fd)

        if handled_net & NET_CONNECT_TCP:
            for port in connect_list:
                n_attr = LandlockNetPortAttr(allowed_access=NET_CONNECT_TCP, port=port)
                rc = int(
                    libc.syscall(
                        ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                        ctypes.c_int(ruleset_fd),
                        ctypes.c_int(LANDLOCK_RULE_NET_PORT),
                        ctypes.byref(n_attr),
                        ctypes.c_uint32(0),
                    )
                )
                if rc != 0:
                    err = ctypes.get_errno()
                    raise OSError(err, os.strerror(err), f"landlock_add_rule(connect:{port})")

        if handled_net & NET_BIND_TCP:
            for port in bind_list:
                n_attr = LandlockNetPortAttr(allowed_access=NET_BIND_TCP, port=port)
                rc = int(
                    libc.syscall(
                        ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                        ctypes.c_int(ruleset_fd),
                        ctypes.c_int(LANDLOCK_RULE_NET_PORT),
                        ctypes.byref(n_attr),
                        ctypes.c_uint32(0),
                    )
                )
                if rc != 0:
                    err = ctypes.get_errno()
                    raise OSError(err, os.strerror(err), f"landlock_add_rule(bind:{port})")

        if silent_audit and eff_abi >= 7:
            restrict_flags = LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
        elif log_new_exec and eff_abi >= 7:
            restrict_flags = LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
        else:
            restrict_flags = 0
        rc = int(
            libc.syscall(
                ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF),
                ctypes.c_int(ruleset_fd),
                ctypes.c_uint32(restrict_flags),
            )
        )
        if rc != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), "landlock_restrict_self")
    finally:
        os.close(ruleset_fd)

    info = {
        "abi": abi,
        "eff_abi": eff_abi,
        "fs_rules": added_fs,
        "net": bool(handled_net),
        "connect": connect_list if handled_net else [],
        "bind": bind_list if handled_net else [],
        "scope": scoped,
        "restrict_flags": restrict_flags,
    }
    if verbose:
        print(
            f"[pb_landlock] abi={abi} eff_abi={eff_abi} fs_rules={added_fs} "
            f"net={bool(handled_net)} connect={info['connect']} bind={info['bind']} "
            f"scope={hex(scoped)} restrict_flags={hex(restrict_flags)}",
            file=sys.stderr,
        )
    return info


def apply_seccomp(
    block_unix: bool = True,
    block_udp: bool = True,
    block_io_uring: bool = True,
) -> None:
    """Apply seccomp BPF filter using top-level imported ``seccomp`` (python3-seccomp)."""
    if not (block_unix or block_udp or block_io_uring):
        return
    if _seccomp_mod is None:
        raise RuntimeError("python3-seccomp (module 'seccomp') is not available")

    flt = _seccomp_mod.SyscallFilter(defaction=_seccomp_mod.ALLOW)
    deny_eperm = _seccomp_mod.ERRNO(errno.EPERM)

    if block_unix:
        # Block socket(AF_UNIX, ...) while intentionally keeping socketpair() allowed
        af_unix = getattr(socket, "AF_UNIX", 1)
        flt.add_rule(
            deny_eperm,
            "socket",
            _seccomp_mod.Arg(0, _seccomp_mod.EQ, af_unix),
        )

    if block_udp:
        # Mask low 4 bits (SOCK_TYPE_MASK) so SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK cannot bypass
        flt.add_rule(
            deny_eperm,
            "socket",
            _seccomp_mod.Arg(0, _seccomp_mod.EQ, socket.AF_INET),
            _seccomp_mod.Arg(1, _seccomp_mod.MASKED_EQ, SOCK_TYPE_MASK, socket.SOCK_DGRAM),
        )
        flt.add_rule(
            deny_eperm,
            "socket",
            _seccomp_mod.Arg(0, _seccomp_mod.EQ, socket.AF_INET6),
            _seccomp_mod.Arg(1, _seccomp_mod.MASKED_EQ, SOCK_TYPE_MASK, socket.SOCK_DGRAM),
        )

    if block_io_uring:
        flt.add_rule(deny_eperm, "io_uring_setup")

    flt.load()


def _parse_set_env(items: Iterable[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        if "=" not in item:
            raise ValueError(f"--set-env requires KEY=VALUE format, got: {item!r}")
        k, v = item.split("=", 1)
        out[k] = v
    return out


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pb_landlock",
        description="permbridge Linux Landlock + seccomp sandbox launcher",
    )
    p.add_argument("--config", help="Path to compiled landlock_config JSON file")
    p.add_argument("--ro", action="append", default=[], help="Read-only path")
    p.add_argument("--rw", action="append", default=[], help="Read-write (no delete) directory")
    p.add_argument("--rwd", action="append", default=[], help="Read-write-delete directory")
    p.add_argument("--delete", action="append", default=[], help="Delete-capable directory")
    p.add_argument("--refer", action="append", default=[], help="FS_REFER-capable directory")
    p.add_argument("--exec", dest="exec_paths", action="append", default=[], help="Executable path")
    p.add_argument("--baseline-for", help="Build narrow runtime baseline for interpreter/binary")
    p.add_argument("--tcp-connect", type=int, action="append", default=[], help="Allowed TCP connect port")
    p.add_argument("--tcp-bind", type=int, action="append", default=[], help="Allowed TCP bind port")
    p.add_argument("--restrict-net", action="store_true", help="Enable Landlock TCP ruleset")
    p.add_argument("--auto-srt-ports", action="store_true", help="Auto-detect srt proxy ports from env")
    p.add_argument("--no-scope", action="store_true", help="Disable Landlock ABI 6+ scopes")
    p.add_argument("--no-log-new-exec", action="store_true", help="Disable ABI 7+ LOG_NEW_EXEC_ON flag")
    p.add_argument("--max-abi", type=int, default=None, help="Cap Landlock ABI version (for testing)")
    p.add_argument("--block-unix", action="store_true", help="Block socket(AF_UNIX) via seccomp")
    p.add_argument("--block-udp", action="store_true", help="Block UDP sockets via seccomp")
    p.add_argument("--block-io-uring", action="store_true", help="Block io_uring_setup via seccomp")
    p.add_argument("--state-dir", default=None, help="permbridge state dir (must not be writable)")
    p.add_argument("--set-env", action="append", default=[], help="Extra KEY=VALUE env override")
    p.add_argument("-v", "--verbose", action="store_true", help="Verbose diagnostics to stderr")
    p.add_argument("cmd", nargs=argparse.REMAINDER, help="Command after --")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]

    extra_env = _parse_set_env(args.set_env)

    if args.config:
        with open(args.config, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if not cmd:
            cmd = list(cfg.get("command") or [])
        if not cmd:
            parser.error("No target command provided via -- or config['command']")

        use_srt = bool(cfg.get("use_srt", False))
        auto_srt_ports = bool(cfg.get("auto_srt_ports", use_srt))
        restrict_net = bool(cfg.get("restrict_net", True))
        connect_ports = list(cfg.get("tcp_connect") or [])
        bind_ports = list(cfg.get("tcp_bind") or [])
        tcp_connect_all = bool(cfg.get("tcp_connect_all", False))
        tcp_bind_all = bool(cfg.get("tcp_bind_all", False))
        block_unix = bool(cfg.get("block_unix", False))
        block_udp = bool(cfg.get("block_udp", False))
        block_io_uring = bool(cfg.get("block_io_uring", False))
        enable_scope = bool(cfg.get("enable_scope", True)) and not args.no_scope
        scope_abstract_unix = bool(cfg.get("scope_abstract_unix", block_unix))
        log_new_exec = bool(cfg.get("log_new_exec", True)) and not args.no_log_new_exec
        max_abi = args.max_abi if args.max_abi is not None else cfg.get("max_abi")
        state_dir = args.state_dir or cfg.get("state_dir")

        if auto_srt_ports:
            detected_ports = parse_srt_proxy_ports(os.environ)
            if detected_ports:
                connect_ports = sorted(set(connect_ports) | set(detected_ports))
                if args.verbose:
                    print(f"[pb_landlock] auto-srt-ports detected: {detected_ports}", file=sys.stderr)
            else:
                restrict_net = False
                connect_ports = []
                print(
                    "[pb_landlock] auto-srt-ports: no proxy port in env -> fallback to NO inner TCP rules",
                    file=sys.stderr,
                )

        has_net_no_srt = bool(not use_srt and (connect_ports or tcp_connect_all))
        fs_rules = collect_fs_rules_from_config(cfg, env=os.environ, include_baseline=True)
        child_env = filter_environment(
            base_env=os.environ,
            env_allow_patterns=cfg.get("env_allow", []),
            use_srt=use_srt,
            secret_vars=cfg.get("secret_names", []),
            command=cmd,
            has_net_no_srt=has_net_no_srt,
            block_udp=block_udp,
            extra_set_env=extra_env,
        )
    else:
        if not cmd:
            parser.error("Missing command after --")
        fs_rules = {}
        for p in args.ro:
            _merge_rule(fs_rules, p, RO_DIR_ACCESS if os.path.isdir(p) else RO_FILE_ACCESS)
        for p in args.rw:
            _merge_rule(fs_rules, p, RO_DIR_ACCESS | RW_DIR_ACCESS if os.path.isdir(p) else (FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE))
        for p in args.rwd:
            _merge_rule(fs_rules, p, RWD_DIR_ACCESS)
        for p in args.delete:
            _merge_rule(fs_rules, p, DELETE_DIR_ACCESS)
        for p in args.refer:
            _merge_rule(fs_rules, p, FS_REFER)
        for p in args.exec_paths:
            _merge_rule(fs_rules, p, EXEC_FILE_ACCESS)

        if args.baseline_for:
            base = build_baseline(
                [args.baseline_for],
                use_srt=args.auto_srt_ports,
                env=os.environ,
                has_net_no_srt=bool(not args.auto_srt_ports and args.tcp_connect),
                state_dir=args.state_dir,
            )
            for p in base["read_files"]:
                _merge_rule(fs_rules, p, RO_FILE_ACCESS)
            for p in base["read_dirs"]:
                _merge_rule(fs_rules, p, RO_DIR_ACCESS)
            for p in base["exec_files"]:
                _merge_rule(fs_rules, p, EXEC_FILE_ACCESS)
            for p in base["rw_devices"]:
                _merge_rule(fs_rules, p, FS_READ_FILE | FS_WRITE_FILE)
            for p in base["rwd_dirs"]:
                _merge_rule(fs_rules, p, RWD_DIR_ACCESS)

        connect_ports = list(args.tcp_connect)
        bind_ports = list(args.tcp_bind)
        tcp_connect_all = False
        tcp_bind_all = False
        restrict_net = bool(args.restrict_net or connect_ports or bind_ports or args.auto_srt_ports)
        if args.auto_srt_ports:
            detected_ports = parse_srt_proxy_ports(os.environ)
            if detected_ports:
                connect_ports = sorted(set(connect_ports) | set(detected_ports))
                if args.verbose:
                    print(f"[pb_landlock] auto-srt-ports detected: {detected_ports}", file=sys.stderr)
            else:
                restrict_net = False
                connect_ports = []
                print(
                    "[pb_landlock] auto-srt-ports: no proxy port in env -> fallback to NO inner TCP rules",
                    file=sys.stderr,
                )

        block_unix = bool(args.block_unix)
        block_udp = bool(args.block_udp)
        block_io_uring = bool(args.block_io_uring)
        enable_scope = not args.no_scope
        scope_abstract_unix = True
        log_new_exec = not args.no_log_new_exec
        max_abi = args.max_abi
        state_dir = args.state_dir
        child_env = dict(os.environ)
        child_env.update(extra_env)

    apply_landlock(
        fs_rules=fs_rules,
        tcp_connect_ports=connect_ports,
        tcp_bind_ports=bind_ports,
        restrict_net=restrict_net,
        tcp_connect_all=tcp_connect_all,
        tcp_bind_all=tcp_bind_all,
        enable_scope=enable_scope,
        scope_abstract_unix=scope_abstract_unix,
        log_new_exec=log_new_exec,
        max_abi=max_abi,
        state_dir=state_dir,
        verbose=args.verbose,
    )
    apply_seccomp(
        block_unix=block_unix,
        block_udp=block_udp,
        block_io_uring=block_io_uring,
    )

    os.execvpe(cmd[0], cmd, child_env)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
