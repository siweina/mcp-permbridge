"""permbridge 风险分级与审批文案 —— 参考实现 v0.2.1（配合第 4 章 4.2.3、4.2.4 与 5.5）
2026-11-26 v0.2 修正：风险分级满足单调性；fs.write 的安全目录不含服务器安装目录；更新审批按新版完整权限计算组合规则；
可执行性按清单整体选择后端（是否经过 srt），并报告后端冲突与内核 ABI 降级。
v0.2.1 修正：主机:* 与 *.域名:* 的单调性；proc.exec 在 Linux 上改为"放宽"（动态链接器绕过）；后端冲突包含监听端口；更新审批传入新版的理由、新增联网也触发组合提示；只新增工具时单独提示。
"""
import pathlib, posixpath, re

from . import scope

L1, L2, L3, L4 = 1, 2, 3, 4
LEVEL_NAME = {L1: "低", L2: "中", L3: "高", L4: "极高"}
LEVEL_NAME_EN = {L1: "Low", L2: "Medium", L3: "High", L4: "Critical"}


def normalize_lang(lang: str | None) -> str:
    """Normalize language code to 'en' or 'zh' (default 'zh' for v0.2.0 parity)."""
    if lang and str(lang).strip().lower().startswith("en"):
        return "en"
    return "zh"

# ---------- 敏感位置（相对 HOME；Windows 另列） ----------
SENSITIVE_HOME = [".ssh", ".aws", ".gnupg", ".kube", ".azure", ".config/gcloud", ".docker",
                  ".netrc", ".git-credentials", ".npmrc", ".pypirc",
                  ".config/google-chrome", ".mozilla/firefox",
                  "Library/Application Support/Google/Chrome", "Library/Keychains",
                  "AppData/Local/Google/Chrome/User Data", "AppData/Roaming/Microsoft/Credentials",
                  "AppData/Local/Microsoft/Credentials"]
SENSITIVE_ABS = ["/etc/shadow", "/etc/sudoers", "/root"]
INTERPRETERS = {"sh", "bash", "zsh", "dash", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe",
                "pwsh", "pwsh.exe", "python", "python3", "python.exe", "node", "nodejs", "node.exe",
                "ruby", "perl", "php", "lua", "awk", "gawk", "mawk", "deno", "bun", "npx", "uv",
                "env", "xargs", "osascript", "wscript.exe", "cscript.exe", "mshta.exe"}
_VERSIONED_INTERPRETER_RE = re.compile(
    r"^(?:python|perl|ruby|php|lua|node|nodejs|bash|zsh|sh|dash|fish|pwsh|deno|bun)\d+(?:\.\d+)*(?:\.exe)?$"
)


def _is_interpreter_basename(base: str) -> bool:
    return (base in INTERPRETERS) or bool(_VERSIONED_INTERPRETER_RE.match(base))


def srt_host_blocker(host, lang="zh"):
    """Return an explanation string if srt rejects this host (TLD wildcard or loopback), else None."""
    en = normalize_lang(lang) == "en"
    kind, val = host
    if kind == "sub" and "." not in val:
        return (
            f"Outbound proxy blocks top-level domain wildcards such as '*.{val}'"
            if en else
            f"出站代理不允许顶级域通配（如 '*.{val}'），此类连接会被拦"
        )
    if kind == "host" and (val == "localhost" or val.endswith(".localhost")):
        return (
            f"Outbound proxy blocks loopback hostname '{val}'"
            if en else
            f"出站代理默认禁止访问本机回环域名 '{val}'，连接会被拦"
        )
    if kind == "ip" and val.is_loopback:
        return (
            f"Outbound proxy blocks loopback address '{val.network_address}'"
            if en else
            f"出站代理默认禁止访问本机回环地址 '{val.network_address}'，连接会被拦"
        )
    return None
SECRET_NAME = re.compile(r"(TOKEN|SECRET|PASSW|KEY|AUTH|CREDENTIAL|COOKIE|SESSION)", re.I)
DEV_LEVEL = {"camera": L3, "microphone": L3, "screen": L3, "location": L3, "clipboard.read": L3,
             "bluetooth": L2, "speaker": L1, "notify": L1, "clipboard.write": L1}
PRIVATE_DATA_DEV = {"camera", "microphone", "screen", "location", "clipboard.read"}

def _sensitive_points(vars, windows):
    h = vars["HOME"]
    pts = [scope.norm_path(h.rstrip("/") + "/" + s, vars, windows)[0] for s in SENSITIVE_HOME]
    if not windows:
        pts += [scope.norm_path(p, vars, windows)[0] for p in SENSITIVE_ABS]
    return pts

def _inside(p, roots):
    return any(scope._under(p, r) for r in roots)

def _is_anyhost(h):
    kind, v = h
    return kind == "any" or (kind in ("net", "ip") and v.prefixlen == 0)

def grade_atom(atom, vars, windows=False, lang="zh"):
    """返回 (等级, 原因, 标签集合)。标签用于组合规则：private / egress_broad / egress
    设计要求（单调性）：若原子 a 的范围包含于 b（a ⊑ b），则等级(a) ≤ 等级(b)。参考实现附带自动检验。"""
    en = normalize_lang(lang) == "en"
    cat, act, s = atom
    tags = set()
    if cat == "proc" and act == "exec":
        p, rec = s
        if rec:   # 目录树里可能有任何程序，包括解释器 → 与单个解释器同级，保证单调
            return L4, ("Can execute any binary under this directory tree, which may include shells or interpreters" if en else "可以运行整个文件夹里的任意程序，其中可能包含命令行或解释器"), tags
        base = posixpath.basename(p).lower()
        if _is_interpreter_basename(base):
            return L4, (f"{base} is a shell or interpreter; allowing it is equivalent to arbitrary code execution" if en else f"{base} 是解释器或命令行，允许它基本等于允许执行任意代码"), tags
        return L2, ("Executes a specific program (its arguments are not constrained by the OS sandbox)" if en else "运行一个指定程序（管不了它的参数）"), tags
    if cat == "fs":
        p, rec = s
        sens = _sensitive_points(vars, windows)
        covers_sensitive = any(scope._under(x, p) for x in sens) if rec else False
        in_sensitive = _inside(p, sens)
        if in_sensitive or covers_sensitive:
            if act == "read": tags.add("private")
            return L4, ("Scope covers sensitive locations such as SSH keys, cloud credentials, or browser profiles" if en else "范围包含 SSH 密钥、云凭据、浏览器资料等敏感位置"), tags
        root = lambda k: scope.norm_path(vars[k], vars, windows)[0]
        if act == "read":
            safe = [root(k) for k in ("WORKSPACE", "TMP", "SERVER_DIR") if k in vars]
            if _inside(p, safe):
                return L1, ("Limited to the workspace, temporary directory, or the server's own install directory" if en else "只在工作区、临时目录或它自己的安装目录内"), tags
            tags.add("private")
            return L2, ("Reads files outside the workspace" if en else "读取工作区以外的文件"), tags
        if act == "write":   # 写自己的安装目录等于能改写自身代码，不算安全目录
            safe = [root(k) for k in ("WORKSPACE", "TMP") if k in vars]
            if _inside(p, safe):
                return L2, ("Modifies files inside the workspace or temporary directory" if en else "在工作区或临时目录内修改文件"), tags
            if "SERVER_DIR" in vars and _inside(p, [root("SERVER_DIR")]):
                return L3, ("Modifies the server's own install directory, allowing self-modification of server code" if en else "修改它自己的安装目录，相当于能改写自身代码"), tags
            return L3, ("Modifies files outside the workspace" if en else "修改工作区以外的文件"), tags
        if "TMP" in vars and _inside(p, [root("TMP")]):
            return L1, ("Deletes files only within the temporary directory" if en else "只删除临时目录里的文件"), tags
        return L3, ("File deletion is irreversible" if en else "删除文件不可恢复"), tags
    if cat == "net":
        if act == "listen":
            h, _ = s
            if h == "localhost":
                return L1, ("Listens on localhost only" if en else "只在本机提供服务"), tags
            return L2, ("Listens on non-loopback interfaces reachable from other hosts on the network" if en else "局域网内其他设备也能连进来"), tags
        host, ports = s
        kind = host[0]
        tags.add("egress")
        if _is_anyhost(host):
            tags.add("egress_broad")
            return L3, ("Can send data to arbitrary network destinations" if en else "可以把数据发到任意地址"), tags
        if scope.is_all_ports(ports):      # 放在 *.域名 之前判断，保证 主机:* ⊑ *.域名:* 时等级不倒挂
            if kind == "sub":
                tags.add("egress_broad")
            return L3, ("Can connect to arbitrary ports on this destination" if en else "可以连接该地址的任意端口"), tags
        if kind == "sub":
            tags.add("egress_broad")
            return L2, ("Can access any subdomain under this domain, which may include third-party-controlled hosts" if en else "可以访问该域名下的所有子网站，其中可能有别人能控制的网站"), tags
        return L2, ("Accesses a specific host or address" if en else "访问指定的网站或地址"), tags
    if cat == "env":
        name = s
        if name.endswith("*") or SECRET_NAME.search(name):
            tags.add("private")
            return L3, ("Environment variable likely holds a secret (or reads a wildcard group of variables)" if en else "这个环境变量很可能是密钥（或一次读取一批变量）"), tags
        return L1, ("Reads an ordinary environment variable" if en else "读取一个普通的环境变量"), tags
    if cat == "secret":
        name, host = s
        if _is_anyhost(host):
            return L4, ("Credential can be sent to arbitrary destinations" if en else "凭据可以被发往任意网站"), tags
        return L2, ("Server can use this credential only toward the specified host without seeing the plaintext secret" if en else "服务器只能把凭据用在指定网站上，自己看不到凭据原文"), tags
    if cat == "tool":
        srv, tool = s
        if tool == "*":
            return L3, ("Can invoke any tool on another server" if en else "可以调用另一个服务器的所有工具"), tags
        return L2, ("Invokes a specific tool on another server" if en else "调用另一个服务器的指定工具"), tags
    if cat == "proc" and act == "signal":
        return L1, ("Can signal only child processes it spawned itself" if en else "只能管它自己启动的程序"), tags
    if cat == "dev":
        if act in PRIVATE_DATA_DEV: tags.add("private")
        return DEV_LEVEL.get(act, L2), ("Accesses peripheral devices or desktop session data" if en else "访问外设或桌面数据"), tags
    return L2, ("Uncategorized" if en else "未分类"), tags

def grade_manifest(atoms, vars, windows=False, context=None, lang="zh"):
    """逐项分级，再套组合规则。context：用来判断组合规则的完整权限集合（默认就是 atoms 本身）。
    更新审批时 atoms 只是新增部分，context 要传新版的完整进程有效权限，否则会漏报组合。
    返回 [(原子, 等级, 原因)], 组合警告列表"""
    en = normalize_lang(lang) == "en"
    ctx = context if context is not None else atoms
    ctags = [grade_atom(a, vars, windows, lang=lang)[2] for a in ctx]
    has_private = any("private" in t for t in ctags)
    has_broad = any("egress_broad" in t for t in ctags)
    has_egress = any("egress" in t for t in ctags)
    rows = [(a,) + grade_atom(a, vars, windows, lang=lang) for a in atoms]
    involved = any(("private" in t or "egress_broad" in t) for _, _, _, t in rows)
    involved_net = any(("private" in t or "egress" in t) for _, _, _, t in rows)
    warnings = []
    if has_private and has_broad and involved:
        if en:
            tail = " (combined with previously approved permissions)" if context is not None else ""
            warnings.append(f"Exfiltration-capable combination{tail}: this server can both read private data and send data to broad/unbounded destinations. Prompt injection could exfiltrate sensitive data.")
            rows = [(a, L4, why + "; escalated by the exfiltration combination above", t) if ("private" in t or "egress_broad" in t) and lv < L4
                    else (a, lv, why, t) for a, lv, why, t in rows]
        else:
            tail = "（与之前已批准的权限合起来）" if context is not None else ""
            warnings.append(f"可外发组合{tail}：它既能读私密数据，又能把数据发到不确定的地址。只要模型被注入，就可能把数据泄露出去。")
            rows = [(a, L4, why + "；与上面的可外发组合有关", t) if ("private" in t or "egress_broad" in t) and lv < L4
                    else (a, lv, why, t) for a, lv, why, t in rows]
    elif has_private and has_egress and involved_net:
        if en:
            tail = " (combined with previously approved permissions)" if context is not None else ""
            warnings.append(f"Note{tail}: this server can both read private data and make outbound network requests (though restricted to specific hosts).")
        else:
            tail = "（与之前已批准的权限合起来）" if context is not None else ""
            warnings.append(f"注意{tail}：它既能读私密数据，又能联网（虽然只限指定网站）。")
    return [(a, lv, why) for a, lv, why, _ in rows], warnings

# ---------- 原子 → 普通用户看得懂的一句话 ----------
def _show_path(p, rec, vars, windows, lang="zh"):
    en = normalize_lang(lang) == "en"
    labels = (
        (("WORKSPACE", "workspace directory"), ("SERVER_DIR", "server install directory"), ("TMP", "temporary directory"), ("HOME", "your home directory"))
        if en else
        (("WORKSPACE", "当前项目文件夹"), ("SERVER_DIR", "它自己的安装文件夹"), ("TMP", "临时文件夹"), ("HOME", "你的用户主目录"))
    )
    for k, label in labels:
        if k in vars:
            root = scope.norm_path(vars[k], vars, windows)[0]
            if p == root:
                if en:
                    return label + (" and subdirectories" if rec else "")
                return label + ("及其子文件夹" if rec else "")
            if scope._under(p, root):
                rel = p[len(root):].lstrip("/")
                if en:
                    return f"{rel} under {label}" + (" (recursive)" if rec else "")
                return f"{label}里的 {rel}" + ("（含子文件夹）" if rec else "")
    if en:
        return p + (" (recursive)" if rec else "")
    return p + ("（含子文件夹）" if rec else "")

def _show_file(p, vars, windows, lang="zh"):
    en = normalize_lang(lang) == "en"
    shorts = (("WORKSPACE", "<workspace>"), ("TMP", "<tmp>"), ("HOME", "~")) if en else (("WORKSPACE", "<项目>"), ("TMP", "<临时>"), ("HOME", "~"))
    for k, short in shorts:
        if k in vars:
            root = scope.norm_path(vars[k], vars, windows)[0]
            if scope._under(p, root) and p != root:
                return short + "/" + p[len(root):].lstrip("/")
    return p

def _show_host(h, lang="zh"):
    en = normalize_lang(lang) == "en"
    kind, v = h
    if en:
        if kind == "any": return "any host"
        if kind == "sub": return f"all subdomains of {v}"
        if kind == "net": return "any address" if v.prefixlen == 0 else f"CIDR {v}"
        if kind == "ip": return str(v.network_address)
        return v
    if kind == "any": return "任意网站"
    if kind == "sub": return f"{v} 下的所有子网站"
    if kind == "net": return "任意地址" if v.prefixlen == 0 else f"地址段 {v}"
    if kind == "ip": return str(v.network_address)
    return v

def describe(atom, vars, windows=False, lang="zh"):
    en = normalize_lang(lang) == "en"
    cat, act, s = atom
    if cat == "fs":
        p, rec = s
        if en:
            verb = {"read": "Read", "write": "Modify or create", "delete": "Delete"}[act]
            if not rec:
                return f"{'Modify' if act == 'write' else verb} file {_show_file(p, vars, windows, lang)}"
            return f"{verb} files in {_show_path(p, rec, vars, windows, lang)}"
        verb = {"read": "读取", "write": "修改或新建", "delete": "删除"}[act]
        if not rec:
            return f"{'修改' if act == 'write' else verb}文件 {_show_file(p, vars, windows, lang)}"
        return f"{verb}{_show_path(p, rec, vars, windows, lang)}里的文件"
    if cat == "proc" and act == "exec":
        p, rec = s
        if en:
            return f"Execute programs under {_show_path(p, rec, vars, windows, lang)}" if rec else f"Execute program {posixpath.basename(p)}"
        return f"运行 {_show_path(p, rec, vars, windows, lang)}下的程序" if rec else f"运行程序 {posixpath.basename(p)}"
    if cat == "proc" and act == "signal":
        return "Signal child processes it spawned" if en else "结束它自己启动的程序"
    if cat == "net":
        if act == "listen":
            h, ports = s
            if en:
                pt = ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in ports)
                return f"Listen on port(s) {pt}" + (" (localhost only)" if h == "localhost" else " (reachable from LAN/external hosts)")
            pt = "、".join(str(a) if a == b else f"{a}-{b}" for a, b in ports)
            return f"在本机 {pt} 端口提供服务" + ("（只有本机能访问）" if h == "localhost" else "（局域网内其他设备也能连接）")
        h, ports = s
        hs = _show_host(h, lang)
        if en:
            pt = "" if ports == scope.DEFAULT_HTTP_PORTS else " (port " + ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in ports) + ")"
            return ("Access " if act == "http" else "Connect to ") + hs + pt
        pt = "" if ports == scope.DEFAULT_HTTP_PORTS else "（端口 " + "、".join(str(a) if a == b else f"{a}-{b}" for a, b in ports) + "）"
        sep = "" if hs.startswith(("任意", "地址段")) else " "
        return ("访问" if act == "http" else "连接") + sep + hs + pt
    if cat == "env":
        if en:
            return f"Read all environment variables starting with {s[:-1]}" if s.endswith("*") else f"Read environment variable {s}"
        return f"读取以 {s[:-1]} 开头的所有环境变量" if s.endswith("*") else f"读取环境变量 {s}"
    if cat == "secret":
        name, h = s
        hs = _show_host(h, lang)
        if en:
            return f"Use credential {name} for {hs} (plaintext hidden from server)"
        return f"使用你的凭据 {name} 访问{'' if hs.startswith('任意') else ' '}{hs}（服务器看不到凭据本身）"
    if cat == "tool":
        srv, tool = s
        if en:
            return f"Invoke {'all tools' if tool == '*' else 'tool ' + tool} on server {srv}"
        return f"调用服务器 {srv} 的{'所有工具' if tool == '*' else '工具 ' + tool}"
    if cat == "dev":
        if en:
            return {"camera": "Access camera", "microphone": "Access microphone", "speaker": "Play audio", "screen": "Capture screen",
                    "bluetooth": "Access Bluetooth", "location": "Access location", "notify": "Send desktop notifications",
                    "clipboard.read": "Read clipboard", "clipboard.write": "Write clipboard"}[act]
        return {"camera": "使用摄像头", "microphone": "使用麦克风", "speaker": "播放声音", "screen": "截取屏幕",
                "bluetooth": "使用蓝牙", "location": "获取你的位置", "notify": "发送系统通知",
                "clipboard.read": "读取剪贴板", "clipboard.write": "写入剪贴板"}[act]
    return str(atom)

# ---------- 可执行性（Linux 原型配置：A 网关 + B bubblewrap/Landlock + B′ srt 出站代理 + C 客户端配置） ----------
DEFAULT_ABI = 8   # Ubuntu 26.04 LTS 默认内核 7.0 对应的 Landlock ABI；实际以运行时查询为准

def _needs_proxy(atom):
    cat, act, s = atom
    if cat == "secret":
        return s[1][0] in ("host", "sub", "ip")
    if cat == "net" and act in ("http", "connect"):
        host = s[0]
        return host[0] in ("host", "sub", "ip")
    return False

def plan_backend(atoms):
    """返回 True 表示这个服务器要经过 srt 出站代理"""
    return any(_needs_proxy(a) for a in atoms)

def enforceability(atom, use_srt=True, abi=DEFAULT_ABI, lang="zh"):
    en = normalize_lang(lang) == "en"
    st_exact = "exact" if en else "精确"
    st_relaxed = "relaxed" if en else "放宽"
    st_tightened = "tightened" if en else "收紧"
    st_un = "unenforceable" if en else "不能"
    cat, act, s = atom
    if cat == "fs" and not s[1] and act in ("write", "delete"):
        if act == "delete":
            return st_relaxed, ("Linux Landlock can only grant file deletion at the parent-directory level, allowing deletion of sibling files" if en else "本机只能按整个文件夹授予删除权，同一文件夹里的其他文件也能被删")
        return st_relaxed, ("Modifying an existing file is exact, but creating a new file or atomic temp-write-and-rename requires parent-directory grants" if en else "修改已有文件是精确的；但新建这个文件、或用\"先写临时文件再改名\"的方式保存时，只能按整个文件夹授权")
    if cat == "net" and act == "listen":
        h, ports = s
        if use_srt:
            return st_tightened, ("Under the srt outbound proxy, the sandbox uses an isolated network namespace so the host cannot reach this listening port" if en else "经过出站代理时沙箱有独立的网络，宿主机连不进这个端口")
        if abi < 4:
            return st_un, (f"Kernel Landlock ABI v{abi} does not support network rules" if en else f"内核 Landlock ABI v{abi} 还没有网络规则")
        n_ports = scope.count_ports(ports)
        if not scope.is_all_ports(ports) and n_ports > scope.MAX_EXACT_PORT_EXPANSION:
            return st_tightened, (
                f"Port range spans {n_ports} ports (> {scope.MAX_EXACT_PORT_EXPANSION}); compiler rejects partial wide ranges fail-closed rather than dropping intermediate ports"
                if en else
                f"端口区间包含 {n_ports} 个端口（超过 {scope.MAX_EXACT_PORT_EXPANSION} 上限）；编译器会 fail-closed 拒绝部分宽区间，避免静默丢弃中间端口"
            )
        if h == "localhost":
            return st_relaxed, ("Landlock restricts by port only and cannot stop binding to all interfaces" if en else "内核只能按端口限制，挡不住程序绑定到所有网卡")
        return st_exact, ""
    if cat == "net" and act in ("http", "connect"):
        host, ports = s
        kind = host[0]
        n_ports = scope.count_ports(ports)
        if use_srt:
            if _is_anyhost(host) or kind == "net":
                return st_tightened, ("Outbound proxy does not accept wildcard '*' or CIDR ranges; these connections will be blocked (backend conflict)" if en else "出站代理不接受\"任意地址\"或地址段，这类连接会全部被拦（后端冲突）")
            blocker = srt_host_blocker(host, lang=lang)
            if blocker:
                return st_tightened, blocker
            if n_ports > scope.MAX_EXACT_PORT_EXPANSION:
                return st_tightened, (
                    f"Outbound proxy allowlist supports at most {scope.MAX_EXACT_PORT_EXPANSION} enumerated ports per atom (got {n_ports}); compiler rejects wide port ranges fail-closed"
                    if en else
                    f"出站代理按端口放行单条最多支持枚举 {scope.MAX_EXACT_PORT_EXPANSION} 个端口（当前 {n_ports} 个）；编译器会 fail-closed 拒绝宽端口区间"
                )
            if act == "connect":
                return st_tightened, ("Under the outbound proxy only TCP is allowed; UDP traffic is blocked" if en else "经过出站代理后只有 TCP 能用，UDP 会被拦")
            return st_exact, ""
        if abi < 4:
            return st_un, (f"Kernel Landlock ABI v{abi} does not support network rules" if en else f"内核 Landlock ABI v{abi} 还没有网络规则")
        if not scope.is_all_ports(ports) and n_ports > scope.MAX_EXACT_PORT_EXPANSION:
            return st_tightened, (
                f"Port range spans {n_ports} ports (> {scope.MAX_EXACT_PORT_EXPANSION}); compiler rejects partial wide ranges fail-closed rather than dropping intermediate ports"
                if en else
                f"端口区间包含 {n_ports} 个端口（超过 {scope.MAX_EXACT_PORT_EXPANSION} 上限）；编译器会 fail-closed 拒绝部分宽区间，避免静默丢弃中间端口"
            )
        if _is_anyhost(host):
            return st_exact, ""    # http:* = TCP 80/443；connect *:端口 = TCP 该端口（UDP 见 config_warnings）
        return st_relaxed, ("Local kernel Landlock restricts by port only; any destination host on that port is reachable" if en else "本机内核只能按端口限制，任何地址都能连")
    if cat == "secret":
        sec_host = s[1]
        if _is_anyhost(sec_host):
            return st_un, ("Outbound proxy can inject credentials only for specific hosts; with '@*', the server can read the plaintext secret" if en else "出站代理只能为指定的网站代填凭据，服务器能看到凭据原文")
        if sec_host[0] == "net":
            return st_un, ("Outbound proxy cannot inject credentials for CIDR ranges; specify concrete hostnames or single IPs" if en else "出站代理不支持按 CIDR 地址段代填凭据，请改用具体主机名或单个 IP")
        if use_srt:
            blocker = srt_host_blocker(sec_host, lang=lang)
            if blocker:
                return st_tightened, blocker
            return st_exact, ""
        return st_un, ("Without an outbound proxy, credentials can only be withheld from the sandbox, not scoped to a destination host" if en else "没有出站代理时只能把凭据藏起来，管不了它被发往哪里")
    if cat == "proc" and act == "exec":
        return st_relaxed, ("Kernel restricts direct execve targets only; any readable binary can still be invoked via the dynamic linker (without gaining extra permissions)" if en else "内核只管直接启动哪个程序；借助动态链接器，能读到的程序文件都能运行（不会因此多拿到别的权限）")
    if cat == "proc" and act == "signal" and abi < 6:
        return st_relaxed, (f"Kernel Landlock ABI v{abi} cannot isolate cross-sandbox signals (requires ABI v6)" if en else f"内核 Landlock ABI v{abi} 还不能限制发信号（需要 v6）")
    if cat == "tool":
        return st_relaxed, ("Can restrict which tools are callable, but cannot distinguish which peer server induced a cross-server call" if en else "只能限制调用哪个工具，分不出调用是被谁诱导的")
    if cat == "dev" and act not in ("camera", "microphone"):
        return st_relaxed, ("Can be blocked wholesale when undeclared, but granting access exposes the entire desktop session" if en else "没声明时能整体禁止；声明后只能放开整个桌面会话")
    return st_exact, ""

def config_warnings(atoms, use_srt, abi=DEFAULT_ABI, lang="zh"):
    """与单个原子无关、但会影响整个服务器的执行情况"""
    en = normalize_lang(lang) == "en"
    w = []
    if use_srt:
        clash = [a for a in atoms if a[0] == "net" and (a[1] == "listen" or
                 (a[1] in ("http", "connect") and (_is_anyhost(a[2][0]) or a[2][0][0] == "net")))]
        if clash:
            if en:
                w.append("Backend conflict: some atoms require the srt outbound proxy for exact enforcement, which blocks wildcard hosts, CIDR ranges, or listening ports in the same process.")
            else:
                w.append("后端冲突：这个服务器有些权限必须经过出站代理才能精确执行，但\"任意地址\"、地址段或监听端口类的权限经过代理就用不了。")
    else:
        if abi < 4:
            if en:
                w.append(f"Host kernel Landlock ABI v{abi}: no network rules available; outbound/inbound network access is unconstrained.")
            else:
                w.append(f"本机内核 Landlock ABI v{abi}：没有网络规则，网络完全不受限。")
        elif abi < 10:
            if en:
                w.append(f"Host kernel Landlock ABI v{abi}: enforces TCP only; UDP is blocked wholesale via seccomp.")
            else:
                w.append(f"本机内核 Landlock ABI v{abi}：只能限制 TCP，UDP 要另用 seccomp 整体禁止。")
    return w

# ---------- 审批框 ----------
def approval_text(server, atoms, vars, reasons=None, windows=False, title=None, use_srt=None, context=None, abi=DEFAULT_ABI, lang="zh"):
    """reasons：{原子文本: 开发者给的理由}，来自清单里写成对象的条目。
    context：完整的进程有效权限（更新审批时传入）；use_srt：None 表示按 context 自动选择后端。"""
    en = normalize_lang(lang) == "en"
    reasons = {repr(scope.parse_atom(k, vars, windows)): v for k, v in (reasons or {}).items()}
    full = context if context is not None else atoms
    if use_srt is None:
        use_srt = plan_backend(full)
    graded, warns = grade_manifest(atoms, vars, windows, context, lang=lang)
    graded.sort(key=lambda r: -r[1])
    n = len(graded)
    if en:
        lines = [title or f'Server "{server}" requests the following {n} permission(s):']
    else:
        lines = [title or f"「{server}」请求以下 {n} 项权限："]
    for w in warns:
        lines.append(f"  ⛔ {w}")
    groups = (
        [(L4, "Check each item to confirm (Critical risk)", "☐"), (L3, "Review carefully (High risk)", "•")]
        if en else
        [(L4, "需要你逐项勾选确认（极高风险）", "☐"), (L3, "请留意（高风险）", "•")]
    )
    for lv, head, mark in groups:
        items = [r for r in graded if r[1] == lv]
        if items:
            lines.append(f"  [{head}]" if en else f"  【{head}】")
            for a, _, why in items:
                rs = reasons.get(repr(a))
                if en:
                    lines.append(f"    {mark} {describe(a, vars, windows, lang)} -- {why}" + (f"; developer note: {rs}" if rs else ""))
                else:
                    lines.append(f"    {mark} {describe(a, vars, windows, lang)} —— {why}" + (f"；开发者说明：{rs}" if rs else ""))
    rest = [r for r in graded if r[1] <= L2]
    if rest:
        if en:
            lines.append(f"  [Other {len(rest)} item(s) (Low/Medium risk)] " + "; ".join(describe(a, vars, windows, lang) for a, _, _ in rest))
        else:
            lines.append(f"  【其他 {len(rest)} 项（中低风险）】" + "；".join(describe(a, vars, windows, lang) for a, _, _ in rest))
    cw = config_warnings(full, use_srt, abi, lang=lang)
    for w in cw:
        lines.append(f"  ⚠ {w}")
    issues = [(a,) + enforceability(a, use_srt, abi, lang=lang) for a, _, _ in graded]
    exact_label = "exact" if en else "精确"
    bad = [x for x in issues if x[1] != exact_label]
    if bad:
        if en:
            lines.append(f"  Enforcement status: {len(bad)} of {n} permission(s) cannot be enforced exactly:")
            for a, st, why in bad:
                lines.append(f"    ⚠ {describe(a, vars, windows, lang)}: {st} -- {why}")
        else:
            lines.append(f"  执行情况：有 {len(bad)} 项不能被完全执行：")
            for a, st, why in bad:
                lines.append(f"    ⚠ {describe(a, vars, windows, lang)}：{st}——{why}")
    else:
        if en:
            lines.append(f"  Enforcement status: all {n} permission(s) are deterministically enforced" + (" (see host-level notices above)." if cw else "."))
        else:
            lines.append(f"  执行情况：全部 {n} 项都能被确定性地执行" + ("（整体限制见上面的提示）。" if cw else "。"))
    has_l4 = any(r[1] == L4 for r in graded)
    if en:
        lines.append("  [ Allow (check all critical items first) ]  [ Deny ]" if has_l4 else "  [ Allow ]  [ Deny ]")
    else:
        lines.append("  [ 允许（需先勾选上面的每一项） ]  [ 拒绝 ]" if has_l4 else "  [ 允许 ]  [ 拒绝 ]")
    return "\n".join(lines)

# ---------- 读取清单文件 ----------
def load_manifest(obj):
    """把清单里写成 {"atom":…, "reason":…} 的条目展开。返回 (只含原子文本的清单, {原子文本: 理由})"""
    reasons = {}
    def flat(lst):
        out = []
        for e in lst:
            if isinstance(e, dict):
                out.append(e["atom"]); reasons[e["atom"]] = e["reason"]
            else:
                out.append(e)
        return out
    m = {"permissions": flat(obj.get("permissions", [])),
         "tools": {t: flat(v) for t, v in obj.get("tools", {}).items()}}
    return m, reasons

def process_atoms(m, vars, windows=False):
    """清单（原子文本形式）的进程有效权限：服务器级 ∪ 所有工具的工具级，去重"""
    out = []
    for x in m.get("permissions", []) + [a for t in m.get("tools", {}).values() for a in t]:
        pa = scope.parse_atom(x, vars, windows)
        if pa not in out:
            out.append(pa)
    return out

def update_text(server, old, new, vars, windows=False, abi=DEFAULT_ABI, use_srt=None, lang="zh"):
    """old / new 可以是原始清单（条目可写成 {"atom":…, "reason":…}），也可以是只含原子文本的清单"""
    en = normalize_lang(lang) == "en"
    old_m, _ = load_manifest(old)
    new_m, reasons = load_manifest(new)
    r = scope.compare_manifests(old_m, new_m, vars, windows)
    if r["verdict"].startswith("放宽"):
        added = list(r["进程级新增"])
        for t, d in r["工具级新增"].items():
            for a in d:
                if a not in added: added.append(a)
        new_tools = (", " if en else "、").join(r["新增工具"])
        if not added:      # 只新增了工具，权限都在已批准的范围内
            if en:
                return r["verdict"], (
                    f'Update to "{server}" adds new tool(s) {new_tools} using only previously approved permissions.\n'
                    f"  The model can invoke additional tools; please confirm whether to allow.\n  [ Allow ]  [ Deny ]"
                )
            return r["verdict"], (f"「{server}」更新后新增工具 {new_tools}，它用到的权限都在之前批准的范围内。\n"
                                  f"  模型能调用的功能变多了，请确认是否同意。\n  [ 允许 ]  [ 拒绝 ]")
        only_tool = [t for t, d in r["工具级新增"].items() if d] if not r["进程级新增"] else []
        if en:
            who = f'Tool(s) {", ".join(only_tool)} of "{server}"' if only_tool else f'Server "{server}"'
            head = f"{who} requests {len(added)} additional permission(s)" + (f" and adds tool(s) {new_tools}" if new_tools else "") + " (previously approved items omitted):"
        else:
            who = f"「{server}」的工具 {'、'.join(only_tool)} " if only_tool else f"「{server}」"
            head = f"{who}更新后多要 {len(added)} 项权限" + (f"，并新增工具 {new_tools}" if new_tools else "") + "（之前批准过的不再列出）："
        body = approval_text(server, added, vars, reasons, windows=windows, title=head,
                             use_srt=use_srt, context=process_atoms(new_m, vars, windows), abi=abi, lang=lang)
        if only_tool:
            if en:
                body += f"\n  Note: this change occurs only between tools ({', '.join(only_tool)}); the OS sandbox cannot distinguish per-tool shifts, so enforcement relies on the protocol gateway."
            else:
                body += f"\n  说明：这次变化只发生在工具之间（{'、'.join(only_tool)}），系统沙箱察觉不到，只由网关按工具检查。"
        return r["verdict"], body
    if en:
        change = "tightened only" if r["verdict"].startswith("只收紧") else "unchanged"
        return r["verdict"], f'Server "{server}" updated with {change} permissions; automatically approved.'
    return r["verdict"], f"「{server}」已更新，权限{'只减不增' if r['verdict'].startswith('只收紧') else '没有变化'}，已自动放行。"


def install_text(manifest_obj, vars, windows=False, use_srt=None, abi=DEFAULT_ABI, lang="zh"):
    """首次安装时的审批框：按进程有效权限列出（去重）"""
    m, reasons = load_manifest(manifest_obj)
    atoms = process_atoms(m, vars, windows)
    return approval_text(manifest_obj["server"]["name"], atoms, vars, reasons, windows, use_srt=use_srt, abi=abi, lang=lang)


if __name__ == "__main__":
    import json, sys
    root = pathlib.Path(__file__).resolve().parent.parent.parent
    demo_vars = {"WORKSPACE": "/home/u/proj", "HOME": "/home/u", "TMP": "/tmp", "SERVER_DIR": "/home/u/.npm/_npx/weather"}
    path = sys.argv[1] if len(sys.argv) > 1 else str(root / "weather.manifest.json")
    print(install_text(json.load(open(path, encoding="utf-8")), demo_vars))
