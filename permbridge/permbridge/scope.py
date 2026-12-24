"""permbridge 权限范围子集判断 —— 参考实现 v0.1.1（2026-11-26 修正：单个 IP 与地址段分开标记）（配合《权限范围写法规则_v0.1.md》）
只用字符串和 ipaddress 运算，不需要 Z3。判断是"保守"的：说"包含"一定包含；说"不包含"时可能其实被多条旧原子的并集覆盖（会多触发一次审批，但不会漏报）。
"""
import ipaddress, posixpath

PORT_ALL = (1, 65535)
DEFAULT_HTTP_PORTS = [(80, 80), (443, 443)]
MAX_EXACT_PORT_EXPANSION = 1024


def merge_port_ranges(port_ranges):
    """Merge overlapping or adjacent inclusive port intervals into canonical sorted form."""
    if not port_ranges:
        return []
    ordered = sorted((int(lo), int(hi)) for lo, hi in port_ranges)
    merged = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi + 1:
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


def is_all_ports(port_ranges):
    """Return True iff the merged port intervals cover every TCP/UDP port 1-65535."""
    return merge_port_ranges(port_ranges) == [PORT_ALL]


def count_ports(port_ranges):
    """Return the exact number of distinct ports covered by port_ranges."""
    return sum(hi - lo + 1 for lo, hi in merge_port_ranges(port_ranges))

# ---------- 路径 ----------
def norm_path(p, vars, windows=False):
    if p == "workspace":
        p = "${WORKSPACE}/**"
    for k, v in vars.items():
        p = p.replace("${" + k + "}", v)
    if "${" in p:
        raise ValueError("未知变量: " + p)
    rec = p.endswith("/**")
    if rec:
        p = p[:-3] or "/"
    p = p.replace("\\", "/")
    if "*" in p:
        raise ValueError("路径只允许结尾的 /** 通配: " + p)
    if windows:
        if len(p) < 2 or p[1] != ":":
            raise ValueError("Windows 路径必须带盘符: " + p)
        drive, rest = p[:2].upper(), p[2:] or "/"
        p = drive + posixpath.normpath(rest)
        p = p.casefold()
    else:
        if not p.startswith("/"):
            raise ValueError("必须是绝对路径: " + p)
        p = posixpath.normpath(p)
        if p.startswith("//"):
            p = "/" + p.lstrip("/")
    p = p.rstrip("/") or "/"
    return (p, rec)

def _under(child, parent):
    if parent in ("/",) or (len(parent) == 3 and parent.endswith(":/")):
        return child.startswith(parent.rstrip("/") + "/") or child == parent
    return child == parent or child.startswith(parent + "/")

def path_le(a, b):
    (pa, ra), (pb, rb) = a, b
    if not rb:
        return (not ra) and pa == pb
    return _under(pa, pb)

# ---------- 主机 / 端口 ----------
def norm_host(h):
    h = h.strip().rstrip(".").lower()
    if h == "*":
        return ("any", None)
    if h.startswith("*."):
        return ("sub", h[2:].encode("idna").decode())
    try:                                  # 单个 IP：("ip", /32 或 /128 的网段)，比较时和地址段同样处理
        return ("ip", ipaddress.ip_network(ipaddress.ip_address(h)))
    except ValueError:
        pass
    try:                                  # 地址段（CIDR）；/32 与 /128 单主机 CIDR 规范化为 ip，保持反对称性
        net = ipaddress.ip_network(h, strict=True)
        return ("ip" if net.prefixlen == net.max_prefixlen else "net", net)
    except ValueError:
        pass
    if "*" in h:
        raise ValueError("主机名只允许开头的 *. 通配: " + h)
    return ("host", h.encode("idna").decode())

def host_le(a, b):
    ka, va = a; kb, vb = b
    if kb == "any":
        return True
    if ka == "any":
        return False
    if kb in ("net", "ip"):
        return ka in ("net", "ip") and va.version == vb.version and va.subnet_of(vb)
    if ka in ("net", "ip"):
        return False                      # IP 与主机名不可比较 → 保守判"不包含"
    if kb == "host":
        return ka == "host" and va == vb
    # kb == "sub"：*.D 覆盖 D 的任意层子域名，不含 D 本身
    return va.endswith("." + vb) or (ka == "sub" and va == vb)

def parse_ports(s):
    if s is None:
        return None
    if s == "*":
        return [PORT_ALL]
    out = []
    for part in s.split(","):
        if "-" in part:
            lo, hi = part.split("-"); out.append((int(lo), int(hi)))
        else:
            out.append((int(part), int(part)))
    for lo, hi in out:
        if not (1 <= lo <= hi <= 65535):
            raise ValueError("端口越界: " + s)
    return merge_port_ranges(out)

def ports_le(a, b):
    # 规范化（排序并合并重叠/相邻区间）后，a 的每个区间落在 b 的某个区间内即精确等价于端口集合包含
    ca, cb = merge_port_ranges(a), merge_port_ranges(b)
    return all(any(blo <= lo and hi <= bhi for blo, bhi in cb) for lo, hi in ca)

def split_hostport(s, need_port):
    if s.startswith("["):                     # [IPv6] 或 [IPv6]:port
        if "]" not in s:
            raise ValueError("IPv6 地址缺少闭合方括号: " + s)
        h, _, rest = s[1:].partition("]")
        if rest == "":
            if need_port:
                raise ValueError("net.connect 必须写端口: " + s)
            return h, None
        if not rest.startswith(":") or len(rest) == 1:
            raise ValueError("IPv6 地址方括号后只允许 :端口: " + s)
        return h, rest[1:]
    if s.count(":") == 1:
        h, p = s.split(":")
        return h, p
    if s.count(":") == 0:
        if need_port:
            raise ValueError("net.connect 必须写端口: " + s)
        return s, None
    raise ValueError("IPv6 地址要写成 [地址]:端口: " + s)

# ---------- 原子 ----------
def parse_atom(text, vars, windows=False):
    cat, _, rest = text.partition(".")
    action, _, scope = rest.partition(":")
    scope = scope if scope else None
    if cat == "dev":
        if scope not in (None, "all"):
            raise ValueError("dev.* 只支持 all")
        return (cat, action, "all")
    if scope is None:
        raise ValueError("必须写范围（不需要就不要声明该原子）: " + text)
    if cat in ("fs",) or (cat == "proc" and action == "exec"):
        s = norm_path(scope, vars, windows)
    elif cat == "proc" and action == "signal":
        if scope != "children":
            raise ValueError("proc.signal 只支持 children")
        s = scope
    elif cat == "net" and action == "http":
        h, p = split_hostport(scope, need_port=False)
        s = (norm_host(h), parse_ports(p) or DEFAULT_HTTP_PORTS)
    elif cat == "net" and action == "connect":
        h, p = split_hostport(scope, need_port=True)
        s = (norm_host(h), parse_ports(p))
    elif cat == "net" and action == "listen":
        h, p = (scope.split(":", 1) if ":" in scope else ("*", scope))
        if h not in ("*", "localhost"):
            raise ValueError("net.listen 只支持 端口 或 localhost:端口")
        s = (h, parse_ports(p))
    elif cat == "env":
        name = scope.upper() if windows else scope
        if "*" in name[:-1]:
            raise ValueError("环境变量只允许结尾的 * 通配: " + scope)
        s = name
    elif cat == "secret":
        name, _, host = scope.partition("@")
        if not host or "*" in name:
            raise ValueError("secret.use 要写成 凭据名@主机，凭据名不能通配: " + scope)
        s = (name, norm_host(host))
    elif cat == "tool":
        srv, _, tool = scope.partition("/")
        if not tool or "*" in srv or ("*" in tool and tool != "*"):
            raise ValueError("tool.invoke 要写成 服务器/工具 或 服务器/*: " + scope)
        s = (srv, tool)
    else:
        raise ValueError("未知类别: " + text)
    return (cat, action, s)

def scope_le(cat, action, a, b):
    if cat == "dev" or (cat == "proc" and action == "signal"):
        return a == b
    if cat == "fs" or (cat == "proc" and action == "exec"):
        return path_le(a, b)
    if cat == "net" and action in ("http", "connect"):
        return host_le(a[0], b[0]) and ports_le(a[1], b[1])
    if cat == "net" and action == "listen":
        return (b[0] == "*" or a[0] == b[0]) and ports_le(a[1], b[1])
    if cat == "env":
        if b.endswith("*"):
            return a.rstrip("*").startswith(b[:-1])
        return a == b
    if cat == "secret":
        return a[0] == b[0] and host_le(a[1], b[1])
    if cat == "tool":
        return a[0] == b[0] and (b[1] == "*" or a[1] == b[1])

def atom_le(a, b):
    return a[0] == b[0] and a[1] == b[1] and scope_le(a[0], a[1], a[2], b[2])

def set_le(A, B):
    """返回 A 中没被 B 覆盖的原子；空列表 = A ⊆ B"""
    return [a for a in A if not any(atom_le(a, b) for b in B)]

# ---------- 清单版本比较 ----------
def compare_manifests(old, new, vars, windows=False):
    P = lambda atoms: [parse_atom(x, vars, windows) for x in atoms]
    def eff(m):
        S = P(m.get("permissions", []))
        tools = {t: S + P(a) for t, a in m.get("tools", {}).items()}
        proc = []
        for x in S + [x for t in tools.values() for x in t]:
            if x not in proc:
                proc.append(x)                # 去重，保持顺序
        return proc, tools
    p0, t0 = eff(old); p1, t1 = eff(new)
    widened_proc = set_le(p1, p0)
    widened_tools = {t: set_le(t1[t], t0[t]) for t in t1 if t in t0}
    widened_tools = {t: d for t, d in widened_tools.items() if d}
    added = sorted(set(t1) - set(t0)); removed = sorted(set(t0) - set(t1))
    tightened = bool(set_le(p0, p1)) or bool(removed)
    if widened_proc or widened_tools or added:
        verdict = "放宽：需要重新审批"
    elif tightened:
        verdict = "只收紧：自动放行"
    else:
        verdict = "不变"
    return {"verdict": verdict, "进程级新增": widened_proc, "工具级新增": widened_tools,
            "新增工具": added, "删除工具": removed}
