"""M526：rule_detectors 拆分模块 `java_frameworks`（纯搬迁，判定逻辑未改）。

源区间：原 `core/agents/rule_detectors.py` L3896–L6116。跨模块调用由 facade 统一重绑定 globals，这里只导入**定义期**（装饰器/默认值/基类/类体/模块赋值）真正需要的早期符号。
"""
from __future__ import annotations

import re

from core.text_utils import strip_comments



def _const_cond_truth(cond: str, env: dict[str, bool] | None = None) -> bool | None:
    """只由数字/布尔/算术/比较/位运算符（以及已确认的常量局部变量）组成的条件求值。

    含未确认变量则返回 None。注意**变量替换必须写 `\\b` 边界**：写成
    `expr.replace("true", "")` 会把 `String` 里的 `tru` 一起削掉
    （`String bar` → `S bar`），于是所有含 String 声明的条件都被误判成
    "有变量"。这是踩过的一次。
    """
    expr = cond.strip()
    if not expr:
        return None
    if env:
        for name, val in env.items():
            # 代入**真实数值**而不是占位符：代入 0 会把 `(7*18)+106 > 200`
            # 从真算成假。env 里的值已在 `_numeric_locals` 里核过是纯数字表达式。
            expr = re.sub(rf"\b{re.escape(name)}\b", f"({val})", expr)
    scrubbed = re.sub(r"\b(?:true|false)\b", " ", expr)
    if re.search(r"[A-Za-z_$]", scrubbed):
        return None                      # 有标识符 → 不可常量求值
    # `!` 必须在标识符检查**之后**才换成 `not`，否则 `not` 的字母
    # 会被当成变量，条件永远判不出来。
    py = re.sub(r"\btrue\b", "True", expr)
    py = re.sub(r"\bfalse\b", "False", py)
    py = py.replace("&&", " and ").replace("||", " or ")
    py = re.sub(r"!(?!=)", " not ", py)
    try:
        return bool(eval(py, {"__builtins__": {}}, {}))   # noqa: S307 —— 已白名单化
    except Exception:
        return None


def _assign_kind(line: str) -> str | None:
    """一行赋值右侧是字面量还是有变量。返回 'lit' / 'var' / None。"""
    m = _ASSIGN_RE.match(line)
    if not m:
        return None
    return "lit" if _literal_or_none(m.group("rhs")) is not None else "var"


def _const_branch_overrides(body: str, var: str = "bar") -> str | None:
    """当 `var` 的最后一次赋值落在**恒真分支**上时，返回那一支的值类型。

    返回 'lit'  → 回显的是常量，脏值没进去
    返回 'var'  → 回显的仍是变量（真漏洞维持）
    返回 None   → 判不出来（条件含变量、循环体、结构不认识）

    实现上只处理"最后一次赋值"：它决定了回显时 `var` 里到底是什么。
    往前找最近的一行 `if (cond) ... var = X`，条件是常量就求值。
    """
    lines = body.splitlines()
    env = _numeric_locals(body)
    last_i = -1
    for i, ln in enumerate(lines):
        m = _ASSIGN_RE.match(ln)
        if m and m.group("var") == var:
            last_i = i
    if last_i < 0:
        return None

    # 关键：`_ASSIGN_RE` 是行首锚定的，行内赋值（`if (c) bar = x;`）
    # 单看这一行**匹配不到**，必须回头找它前面最近的 if 行。
    # 反例是 `if (c) bar = "lit"; else bar = param;` —— 看到 else 行
    # 仍要继续往前找 if，不能停在 else 上。
    for i in range(last_i, -1, -1):
        m = _IF_RE.search(lines[i])
        if not m:
            continue
        cond = _balanced_cond(lines[i], m.end())
        if cond is None:
            return None
        truth = _const_cond_truth(cond, env)
        if truth is None or truth is False:
            # None = 条件含变量；False = 恒假（说明还有别的路径给 var 赋值）
            return None
        # 恒真：先看 if 那一行的行内赋值，再看紧跟的块
        blk = "\n".join(lines[i: min(last_i + 2, len(lines))])
        for cand in blk.splitlines():
            am = _ASSIGN_RE.match(cand)
            if am and am.group("var") == var:
                return _assign_kind(cand)
            inline = re.search(rf"\b{re.escape(var)}\s*=(?!=)\s*(.+?);", cand)
            if inline:
                return "lit" if _literal_or_none(inline.group(1)) else "var"
        return None
    return None


def _in_never_run_loop(body: str, var: str = "bar") -> bool:
    """`var` 的回显是否落在 `while(false)` 这类一次都不执行的块里。

    只认条件可常量求值为 False 的 while —— 其它循环语义（break/continue、
    异常退出）规则不碰，返回 False 表示"不介入"。
    """
    lines = body.splitlines()
    for i, ln in enumerate(lines):
        m = _WHILE_RE.search(ln)
        if not m:
            continue
        cond = _balanced_cond(ln, m.end())
        if cond is None or _const_cond_truth(cond, _numeric_locals(body)) is not False:
            continue
        # 从 while 这一行往后数花括号，找块里对 var 的赋值
        depth = 0
        started = False
        for j in range(i, len(lines)):
            if j > i and re.search(rf"\b{re.escape(var)}\b", lines[j]):
                return True
            depth += lines[j].count("{") - lines[j].count("}")
            if "{" in lines[j]:
                started = True
            if started and depth <= 0:
                break
    return False


def has_external_input(source: str) -> bool:
    """入口方法是否存在外部可控输入（形参 / 请求读取 / 跨路由串接）。

    只看**入口方法自己的体**：切片里拼进来的辅助方法与兄弟路由的参数
    不属于当前入口的输入面（同 `entry_body` 的理由）。

    保守方向：拿不准时返回 True（当作有输入），因为 False 会让调用方
    倾向于判"安全"，而漏报比多退回模型更难发现。
    """
    body = entry_body(source)
    if not body:
        return True                    # 截不出入口体，不在此处下结论
    if XSS_PARAM_RE.search(body) or _REQUEST_READ_RE.search(body):
        return True                    # 注解绑定或 request 读取
    if _XSS_FOREIGN_SOURCE_RE.search(body):
        return True                    # 值从别的类的 `xxx(request)` 里取出来
    if _bare_params(_entry_signature(body)):
        return True                    # Spring/JAX-RS 裸形参（框架注入类型已排除）
    if _chain_reader_body(source):
        return True                    # 本方法写的值经介质被另一路由读取
    return False


# ---------------- RuleDiagnostic：半成品事实移交 ----------------
#
# 规则退回 None 的样本仍可能带着**已经核实了一半的事实**：哪几行是外部输入、
# 哪几行是本类目的敏感汇聚点。这些是逐行可核对的静态事实，直接扔掉等于让
# 模型从零开始再扫一遍 —— 而它恰恰最容易扫错行。把事实作为**纯客观注释**
# 注入送审代码段顶部，只做"定位参考"，不替模型下结论：
#   · 不说"这两行之间有污点流"（那是模型的判断）；
#   · 不说"防护有效/无效"（同上）；
#   · 只说"这几行是输入 / 这几行是汇聚点，请独立判断中间流转与防护"。

# 每个类目的敏感汇聚点特征。只收 sink 层调用，不收中间加工 ——
# 列宽了会稀释引用价值，模型反而两头都看。
_DIAG_SINK_RES: dict[str, re.Pattern[str]] = {
    "sqli": re.compile(
        r"prepareStatement\s*\(|createStatement\s*\(|"
        r"create(?:QueryNoFilter|NativeQuery|SQLQuery|CustomQuery|Query)\s*\(|"
        r"executeQuery\s*\(|executeUpdate\s*\(|"
        r"\bexecute\s*\("),
    "cmdi": re.compile(
        r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|"
        r"\bexec\s*\(|ProcessBuilder\s*\("),
    "xss": re.compile(
        r"getWriter\s*\(|println\s*\(|print\s*\(|write\s*\(|"
        r"th:utext|innerHTML", re.I),
    "pathtraver": re.compile(
        r"new\s+File\s*\(|FileInputStream\s*\(|FileOutputStream\s*\(|"
        r"Files\s*\.\s*\w+\s*\(|getPath\s*\(|getCanonicalPath\s*\("),
    "redir": re.compile(
        r"sendRedirect\s*\(|setHeader\s*\(\s*\"Location|addHeader\s*\(\s*\"Location|"
        r"forward\s*\("),
    "ssrf": re.compile(
        r"new\s+URL\s*\(|openConnection\s*\(|openStream\s*\(|HttpClient|RestTemplate"),
    "deserial": re.compile(
        r"ObjectInputStream\s*\(|readObject\s*\(|XMLDecoder\s*\(|"
        r"parseObject\s*\(|YAML\s*\.\s*load\s*\(|fromXML\s*\("),
    "spel": re.compile(
        r"SpelExpressionParser\s*\(|parseExpression\s*\(|"
        r"StandardEvaluationContext\s*\(|evaluateExpression\s*\("),
    "xxe": re.compile(
        r"DocumentBuilder\s*\(|parse\s*\(|newSAXParser\s*\(|XMLReader\s*\("),
    "xpathi": re.compile(
        r"XPath\s*\.\s*compile\s*\(|evaluate\s*\(|newXPath\s*\("),
    "weakrand": re.compile(r"new\s+Random\s*\(|Math\s*\.\s*random\s*\("),
}


def build_solidity_diagnostic(category: str, code: str,
                              *, line_offset: int = 0) -> str:
    """Solidity 退回批的"静态前筛已核实事实"注释头（Module 21）。

    只写**确定性事实**（函数名/合约名关系、签名可见性、modifier 定义体
    是否在切片内），不写倾向性结论 —— 判定仍归模型。特别地，"modifier
    定义体不在切片内"是模型视野的真实边界：不写它，模型会把"名字叫
    onlyOwner"当保护或当缺失，两个方向都在幻想。返回空串表示没有值得
    移交的事实，调用方不拼头。
    """
    func_src, mod_block = _split_sol_modifier_block(code)
    sig = _sol_signature(func_src)
    if not sig:
        return ""
    facts: list[str] = []
    fm = re.search(r"function\s+([A-Za-z_]\w*)", sig)
    cm = re.search(r"contract:\s*(\S+)", code)
    tail = sig[sig.find(")") + 1:] if ")" in sig else sig
    vis = [v for v in ("external", "public", "internal", "private", "view",
                       "pure", "payable", "constant")
           if re.search(rf"\b{v}\b", tail)]
    _VIS_KW = {"external", "public", "internal", "private", "view", "pure",
               "payable", "constant", "returns", "virtual", "override"}
    named = [w for w in re.findall(r"\b([A-Za-z_]\w*)\b", tail) if w not in _VIS_KW]
    mod_missing = bool(named) and not mod_block
    no_vis = not vis
    # 发射纪律：模型自己看得见的事不重复移交。只有"模型看不到或易错"的
    # 事实才值得拼头：① 构造函数关系（0.4.x 语义）；② modifier 体缺失
    # （模型视野的真实边界）；③ 老语法无显式可见性（默认 public 的语义）。
    # 纯 external/public 声明 + 无其它事实 → 空串，不拼无意义头。
    if rel_eq := bool(fm and cm and cm.group(1) != "?"
                      and fm.group(1) == cm.group(1)):
        facts.append("函数名==合约名（0.4.x 构造函数，部署期执行一次，不进运行时字节码）")
    if mod_missing:
        facts.append(f"签名引用 modifier {', '.join(named[:3])} 但定义体不在切片内（无法核验实现）")
    if no_vis:
        facts.append("签名无显式可见性（老语法默认 public，外部可达）")
    if not facts:
        return ""
    return (f"// [静态前筛已核实事实] {' | '.join(facts)}"
            "（注释行不可作为证据引用，请独立判断）")


def _ob_exit_safety(source: str, validated: set[str]) -> str:
    """评估切片里全部 setOrderByClause 实参的"出口安全性"（M64）。

    返回：
      "unsafe"   —— 存在非字面量/非枚举列链/非白名单覆盖的实参（有注入面）
      "safe"     —— 全部实参是字面量 / 枚举列描述链
                    （`Xxx.Column.addTime.desc()`，固定列描述无用户数据）/
                    白名单校验覆盖（`[param-validated]` 标记）/ MBG 管道
                    定义（调用点全字面量）
      "none"     —— 切片里没有任何 setOrderByClause 写入（无可评估事实）
    """
    args = re.findall(r"setOrderByClause\s*\(([^;]*)\)", source)
    if not args:
        return "none"
    for arg in args:
        if re.fullmatch(r'\s*"[^"]*"\s*', arg):
            continue
        if re.fullmatch(r"\s*\w+(?:\.\w+)+\s*\(\s*\)\s*", arg):
            continue          # 枚举列描述链：固定列，无用户数据
        if re.fullmatch(r"\s*orderByClause\s*", arg) and re.search(
                r"public\s+\w+Example\s+orderBy\s*\(\s*String"
                r"\s+orderByClause\s*\)", source):
            ob_calls = re.findall(r"\.orderBy\s*\(([^)]*)\)", source)
            if ob_calls and all(re.fullmatch(r'\s*"[^"]*"\s*', c)
                                for c in ob_calls):
                continue      # MBG 管道定义：全部调用点为字面量
        idents = set(re.findall(r"\b([A-Za-z_]\w*)\b", arg))
        if idents and idents <= validated:
            continue          # 全部白名单校验过（Bean Validation 强制）
        return "unsafe"
    return "safe"


# ---- M67：硬编码密钥与敏感凭证泄露（hardcoded_secret） ----
#
# 真实项目审计里最常见的 P0 之一：JWT 签名密钥 / API Secret / 私钥直接
# 写死在代码里。判据挂"赋值目标 + 赋值来源"的机制：
#   True  —— 密钥型变量名（secret / private_key / signing_key / jwt_secret
#            / access_key_secret 等）被赋**字符串字面量**；JWT/会话签名
#            上下文（单元内出现 jwt.encode/decode、Jwts、Flask SECRET_KEY）
#            无长度门槛（'random' 这种短弱密钥本身就是缺陷——可猜测性
#            才是危害，不是熵）；通用密钥字面量 len ≥ 16；
#   False —— 密钥来自环境/配置读取（os.environ / os.getenv /
#            System.getenv / System.getProperty / @Value("${...}") /
#            .config.get(...)），单元只消费不定义；
#   None  —— 单元里没有密钥型标识符，或只有短通用密钥（交模型）。
#
# 变量名必须**以凭证词结尾**（secret / secret_key / jwtSecret /
# accessKeySecret / privateKey / signingKey ...）。这条锚定是 VAmPI 实测
# 逼出来的：`secret_content="secret for bookTitle"` 是书籍正文字段，不是
# 凭证；早期"标识符里含 secret 即可"的写法会把数据字段判成 P0。
_SECRET_TOKEN = (
    r"(?:jwt[_-]?secret|access[_-]?key[_-]?secret|client[_-]?secret"
    r"|api[_-]?secret|app[_-]?secret|secret[_-]?key|secretkey"
    r"|private[_-]?key|signing[_-]?key|secret)")
SECRET_ASSIGN_RE = re.compile(
    # M97：三条收紧，全部来自 waynboot `WxController.jsSdkInit` 的实测误报：
    #   ① 名字前加 `(?<![\w$])` —— 否则可以从 `appSecret` 中间起配，
    #      把末尾的 `secret` 当成名字；
    #   ② `[:=]` 两侧只允许**行内空白** `[ \t]*` —— `\s*` 会跨行，于是
    #      `appSecret;` 后面下一行的 `resultJsonStr = "https://…"` 被拼成
    #      "secret = …" 的假赋值；
    #   ③ 值不允许跨行 `[^'\"\n]` —— 同理，把下一行的字符串当成密钥值。
    # 收紧后单行写法（`SECRET_KEY = 'random'` / `app.secret_key = "123"`）
    # 一字不受影响，跨语句拼出来的幽灵密钥不再命中。
    r"(?i)(?P<name>(?<![\w$])[\w.$\[\]'\"]*?" + _SECRET_TOKEN + r")"
    r"['\"]?\]?[ \t]*[:=][ \t]*['\"](?P<val>[^'\"\n]{1,})['\"]")
SECRET_ENV_READ_RE = re.compile(
    r"\bos\s*\.\s*environ\b|\bos\s*\.\s*getenv\b|System\s*\.\s*getenv\b"
    r"|System\s*\.\s*getProperty\b|@Value\s*\(\s*\"\$\{"
    r"|\.\s*config\s*\.\s*get\s*\(", re.I)
SECRET_PLACEHOLDER_RE = re.compile(
    r"(?i)your|changeit|changeme|\b123456\b|password|placeholder|dummy|example"
    r"|\bx{3,}\b|\$\{|todo|fixme|insert_|default|已脱敏|\btest\b")
# M471：模板占位符与代码片段不是硬编码凭据。tubecli 的 prompt 模板里
# `"secret": "{{{{totp_secret}}}}"`（f-string 转义后为 `{{totp_secret}}`）
# 是给 LLM 看的变量占位符，值由运行期替换；chat 模板里的
# `?secret='+encodeURIComponent('` 也只是 JS 拼接片段。旧判据只剥 `//`/`/* */`
# 注释、只认少量占位词，于是这两处 len≥16 的"字面量"被当成真实凭据。
_SECRET_TEMPLATE_RE = re.compile(
    r"\{\{|\}\}"                      # Jinja / str.format 双花括号
    r"|\$\{"                          # shell / 模板插值
    r"|\{[A-Za-z_][\w.]*\}"           # 单花括号 {var}
    r"|%[sd]"                         # printf / format 占位符
    r"|<[^<>]{0,40}>"                 # <your_key_here> 这类尖括号占位
    # 代码片段：以「函数名(」结尾（tubecli 的 `+encodeURIComponent(`）。
    # 不能简单排除含括号的值 —— DjanGoat 的 Django 真密钥
    # `+f0x#go-9e-qd(mq0pdn9ma*ls!...` 里就有左括号，会被误伤成占位符。
    r"|[\w.]\($")


def _secret_placeholder(value: str) -> bool:
    """M471：该字面量是否只是占位符 / 模板 / 代码片段（不是真实凭据）。"""
    value = value or ""
    return bool(SECRET_PLACEHOLDER_RE.search(value)
                or _SECRET_TEMPLATE_RE.search(value))
SECRET_JWT_CTX_RE = re.compile(
    r"jwt\s*\.\s*(?:encode|decode)|Jwts\s*\.|create_?token"
    r"|config\s*\[[^\]\n]*SECRET_KEY|app\s*\.\s*secret_key", re.I)

_JWT_REVOKE_DEF_RE = re.compile(
    r"(?i)revok|black\s*list|blacklist|deny\s*list|denylist|invalidat")


def _jwt_py_enclosing_def(source: str, pos: int) -> tuple[str, int, int] | None:
    """M535：返回 (函数名, 起止字符偏移) —— 只按缩进切，不截固定窗口。"""
    lines = source.splitlines(keepends=True)
    line_idx = source.count("\n", 0, pos)
    if line_idx >= len(lines):
        return None
    def_i = -1
    name = ""
    indent = 0
    for i in range(line_idx, -1, -1):
        m = re.match(r"^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(", lines[i])
        if m:
            def_i, name, indent = i, m.group(2), len(m.group(1))
            break
    if def_i < 0:
        return None
    end_i = len(lines)
    for j in range(def_i + 1, len(lines)):
        s = lines[j].strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        ind = len(lines[j]) - len(lines[j].lstrip(" \t"))
        if ind <= indent:
            end_i = j
            break
    return (name, sum(len(x) for x in lines[:def_i]),
            sum(len(x) for x in lines[:end_i]))


def _jwt_revoke_ast_ok(block: str, payload_var: str) -> bool:
    """M535：用 ast 核验整个吊销函数 —— 无 return/raise/yield，且 payload
    只用于取 jti、jti 只用于真值守卫或写进吊销容器（真实语句边界，不靠行首）。"""
    import ast
    import textwrap

    src = "\n".join("" if ln.lstrip().startswith("//") else ln
                    for ln in block.splitlines())
    try:
        mod = ast.parse(textwrap.dedent(src))
    except (SyntaxError, ValueError):
        return False
    funcs = [n for n in mod.body
             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    if len(funcs) != 1:
        return False
    func = funcs[0]
    for node in ast.walk(func):
        if isinstance(node, (ast.Return, ast.Raise, ast.Yield,
                             ast.YieldFrom)):
            return False
    parent: dict = {}
    for node in ast.walk(func):
        for child in ast.iter_child_nodes(node):
            parent[child] = node

    def _jti_read_value(node) -> str:
        """若 node 是 `<payload_var>.get("jti")` / `[..]` 形态，返回 "jti"。"""
        if isinstance(node, ast.Call) and node.args:
            f = node.func
            if (isinstance(f, ast.Attribute) and f.attr == "get"
                    and isinstance(f.value, ast.Name)
                    and f.value.id == payload_var
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value == "jti"):
                return "jti"
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) \
                and node.value.id == payload_var:
            sl = node.slice
            if isinstance(sl, ast.Constant) and sl.value == "jti":
                return "jti"
        return ""

    def _is_jti_read(n: ast.Name) -> bool:
        p = parent.get(n)
        if isinstance(p, ast.Attribute) and p.attr == "get" and p.value is n:
            call = parent.get(p)
            return bool(isinstance(call, ast.Call) and call.func is p
                        and call.args
                        and isinstance(call.args[0], ast.Constant)
                        and call.args[0].value == "jti")
        if isinstance(p, ast.Subscript) and p.value is n:
            sl = p.slice
            return isinstance(sl, ast.Constant) and sl.value == "jti"
        return False

    for node in ast.walk(func):
        if (isinstance(node, ast.Name) and node.id == payload_var
                and isinstance(node.ctx, ast.Load) and not _is_jti_read(node)):
            return False

    jti_names: set[str] = set()
    for node in ast.walk(func):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        value = node.value
        if value is None or not _jti_read_value(value):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for t in targets:
            if isinstance(t, ast.Name):
                jti_names.add(t.id)
    if not jti_names:
        return False

    _HINTS = ("revok", "blacklist", "black_list", "denylist", "deny_list")

    def _revoked_ref(node) -> bool:
        text = ast.unparse(node).lower()
        return any(h in text for h in _HINTS)

    def _uses_jti(node) -> bool:
        return any(isinstance(n, ast.Name) and n.id in jti_names
                   for n in ast.walk(node))

    def _bookkeeping(stmt) -> bool:
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            f = stmt.value.func
            if (isinstance(f, ast.Attribute)
                    and f.attr in {"add", "append", "discard", "update",
                                   "remove", "pop"}
                    and _revoked_ref(f.value)):
                return all(not _uses_jti(a) or isinstance(a, ast.Name)
                           for a in stmt.value.args)
        if isinstance(stmt, (ast.Assign, ast.AugAssign)) and _revoked_ref(stmt):
            return not _uses_jti(stmt.value)
        if isinstance(stmt, ast.If) and not _uses_jti(stmt.test):
            return (all(_bookkeeping(s) for s in stmt.body)
                    and all(_bookkeeping(s) for s in stmt.orelse))
        return False

    def _guard_body_ok(ifnode: ast.If) -> bool:
        return (all(_bookkeeping(s) for s in ifnode.body)
                and all(_bookkeeping(s) for s in ifnode.orelse))

    for node in ast.walk(func):
        if not (isinstance(node, ast.Name) and node.id in jti_names
                and isinstance(node.ctx, ast.Load)):
            continue
        p = parent.get(node)
        if isinstance(p, ast.If) and p.test is node:
            if not _guard_body_ok(p):
                return False
            continue
        if (isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not)
                and p.operand is node):
            gp = parent.get(p)
            if isinstance(gp, ast.If) and gp.test is p and _guard_body_ok(gp):
                continue
            return False
        if (isinstance(p, ast.Call) and isinstance(p.func, ast.Attribute)
                and p.func.attr in {"add", "append", "discard", "update",
                                    "remove", "pop"}
                and node in p.args and _revoked_ref(p.func.value)):
            continue
        return False
    return True


def _jwt_weak_decode_is_jti_only(source: str, m: re.Match,
                                 args: str) -> bool:
    """M535：该次弱 decode 是否只用来取 jti 做令牌吊销（不是验签结论）。

    nginx-server-manager 的 revoke_token() 故意不验签，只为读声明里的 jti
    进吊销表：``unverified_payload = jwt.decode(token, options={"verify_signature":
    False})`` 之后唯一用途是 ``unverified_payload.get("jti")``。只豁免这种
    「左值变量后续只用于读 jti，且上下文有吊销/jti 语义」的形态；helper 里
    真正拿 payload 做身份判断的弱 decode 仍会被 `source` 全量扫到。
    只认「吊销函数体内、无 return/raise、payload 仅用于取 jti、jti 仅用于
    真值守卫或 add/append 吊销表」的窄形态；不做固定窗口，宁可保留 FP。
    """
    fn = _jwt_py_enclosing_def(source, m.start())
    if fn is None:
        return False
    name, start, end = fn
    if not _JWT_REVOKE_DEF_RE.search(name):
        return False
    block = source[start:end]
    line_start = source.rfind("\n", 0, m.start()) + 1
    lhs_text = source[line_start:m.start()]
    if re.search(r"=\s*[A-Za-z_]\w*\s*=\s*$", lhs_text):
        return False                    # 链式别名赋值（claims = payload = ...）交给全量判
    lhs = re.search(r"([A-Za-z_]\w*)\s*=\s*$", lhs_text)
    if not lhs:
        return False
    var = lhs.group(1)
    return _jwt_revoke_ast_ok(block, var)


def jwt_weakness_verdict(source: str) -> bool | None:
    """JWT 验签绕过（M81）：显式关验签/允许 none/未签名解析器 → True。

    Python PyJWT：
      · `jwt.decode(..., options={"verify_signature": False})` → True
      · `jwt.decode(..., verify=False)` → True
      · `jwt.decode(..., algorithms=["none"])` → True
      · 指定 HS256/RS256 且未关验签 → False（安全）
    Java JJWT/Auth0：
      · `.parseClaimsJwt(`（unsecured parser）→ True
      · `Jwts.parser().parse(` 且无 `setSigningKey` → True
      · `.setSigningKey(...).parseClaimsJws(` → False
    无 JWT 解析调用 → None。
    """
    # M535：仍扫全量 source（Hop helper 里的弱验签是常见真洞，不能缩小
    # 扫描面）；只豁免能证明仅用于取 jti 做吊销的 weak decode ——
    # nginx-server-manager 的 logout → ... → revoke_token 正是这种形态。
    weak = False
    seen = False
    for m in re.finditer(r"\bjwt\s*\.\s*decode\s*\(", source):
        args = _balanced_cond(source, m.end())
        if args is None:
            seen = True
            continue
        _is_weak = bool(
                re.search(r"[\"']verify_signature[\"']\s*:\s*False", args) \
                or re.search(r"\bverify\s*=\s*False", args) \
                or re.search(r"[\"']algorithms[\"']\s*:\s*\[[^\]]*"
                             r"[\"']none[\"']", args, re.I) \
                or re.search(r"\balgorithms\s*=\s*\[[^\]]*[\"']none[\"']",
                             args, re.I))
        if not _is_weak:
            seen = True
            continue
        if _jwt_weak_decode_is_jti_only(source, m, args):
            continue                      # 只读 jti 做吊销：不是验签绕过
        weak = True
    if weak:
        return True

    # Java：未签名解析器优先于验签解析器
    if re.search(r"\.parseClaimsJwt\s*\(", source):
        return True
    if re.search(r"\.parseClaimsJws\s*\(", source):
        if re.search(r"setSigningKey|verifyWith", source):
            return False
        return None
    if re.search(r"Jwts\s*\.\s*parser\s*\(|JwtParser", source) \
            and re.search(r"\.parse\s*\(", source):
        if re.search(r"setSigningKey|verifyWith", source):
            return False
        return True
    return False if seen else None


# M469：YAML 注释行不是配置。`# EXAMPLE_SECRET=changeme-please` 这类
# "注释里的示例凭据"曾被当成硬编码凭据上报（v1.5.29 遗留）。只对
# `.yml` / `.yaml` 做整行剥除 —— 其它语言的 `#` 语义各不相同（Python 注释
# 由各自的切片/注释处理负责），不能共用这条规则。
_YAML_SECRET_SUFFIXES = (".yml", ".yaml")


def _strip_yaml_comment_lines(source: str) -> str:
    """删掉 YAML 里以 `#` 开头的**纯注释行**（M469）。"""
    kept = [ln for ln in source.splitlines() if not ln.lstrip().startswith("#")]
    return "\n".join(kept)


def hardcoded_secret_verdict(source: str,
                             filename: str = "") -> bool | None:
    body = source
    if filename and str(filename).lower().endswith(_YAML_SECRET_SUFFIXES):
        body = _strip_yaml_comment_lines(body)
    body = re.sub(r"//[^\n]*", "", body)
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    if not re.search(r"(?i)secret|private_?key|signing_?key", body):
        return None                          # 不归本类目管
    assigns = list(SECRET_ASSIGN_RE.finditer(body))
    has_literal = False
    for m in assigns:
        val = m.group("val")
        if _secret_placeholder(val):
            continue                          # 占位符/模板不算泄露
        # 赋值行右侧是 env/config 读取 → 单元只消费不定义
        line_start = body.rfind("\n", 0, m.start()) + 1
        line_end = body.find("\n", m.start())
        line = body[line_start:line_end if line_end > 0 else len(body)]
        if re.search(r"(?i)[:=]\s*(?:os\.environ|os\.getenv"
                     r"|System\.getenv|System\.getProperty)", line):
            continue
        has_literal = True
        break
    if has_literal:
        # JWT/会话签名上下文无长度门槛；通用密钥 ≥ 16
        if SECRET_JWT_CTX_RE.search(body):
            return True
        if any(len(m.group("val")) >= 16
               and not _secret_placeholder(m.group("val"))
               for m in assigns):
            return True
        return None                           # 只有短通用密钥 → 交模型
    # 无字面量赋值：单元从 env/config 读取密钥 → 确定性 safe
    if SECRET_ENV_READ_RE.search(body):
        return False
    return None


def build_rule_diagnostic(category: str, code: str,
                          *, line_offset: int = 0) -> str:
    """为退回 None 的 (类目, 切片) 生成一行"静态前筛已核实事实"注释头。

    扫描 `code`（含入口体，不含证据段之后的实现体 —— 与 `has_external_input`
    同口径：只报告入口自己那一段的行号），提取：
      · 候选输入行：注解绑定 / request 读取 / 包装对象取值 / 裸形参声明行
      · 候选敏感操作行：该类目的 sink 调用行

    `line_offset`：调用方把注释头拼到代码顶部后，代码整体下移 —— 拼 N 行
    头就传 offset=N，保证注释里的 L 编号与模型实际看到的行号自洽。
    返回空串表示"没有值得移交的事实"（无输入行或无 sink 行），调用方不拼。
    """
    body = entry_body(code)
    if not body:
        return ""
    sink_re = _DIAG_SINK_RES.get(category)
    src_lines: list[str] = []
    sink_lines: list[str] = []
    bare = set(_bare_params(_entry_signature(code)))
    # M65：sink 行相关性 —— 候选输入行的标识符集合（含形参），用于过滤
    # "有 sink 但无外部可控输入流向 sink" 的假候选
    input_ids: set[str] = set(bare)
    for i, ln in enumerate(body.splitlines(), 1):
        tag = f"L{i + line_offset}"
        if XSS_PARAM_RE.search(ln) or _XSS_FOREIGN_SOURCE_RE.search(ln):
            src_lines.append(tag)
            input_ids |= set(re.findall(r"\b([A-Za-z_]\w*)\b", ln))
            continue
        if any(re.search(rf"\b{re.escape(p)}\b", ln) for p in bare):
            src_lines.append(tag)
            input_ids |= set(re.findall(r"\b([A-Za-z_]\w*)\b", ln))
        if sink_re and sink_re.search(ln):
            # M65 相关性双闸门：
            # ① 括号内至少一个**非字面量**标识符 —— 纯常量实参的 sink
            #    （`new File("/var/log/app.log")`）不是候选；
            # ② 实参标识符与候选输入行标识符有**交集** —— 验证码图片流、
            #    内部生成的 URL、支付 SDK 表单这类输出与输入行毫无交集
            #    （RuoYi/My-Blog/litemall/mall 四项目实测 6 条假候选全部
            #    落在 ②上）。
            inner = ln[ln.find("("):ln.rfind(")") + 1] if "(" in ln else ln
            arg_ids = set(re.findall(r"\b([A-Za-z_]\w*)\b", inner))
            arg_ids -= {"new", "null", "true", "false", "this"}
            if not arg_ids:
                continue                      # ① 纯字面量/常量实参
            # 取实参里的标识符及其赋值链（一层）
            linked = bool(arg_ids & input_ids)
            if not linked:
                for v in arg_ids:
                    for am in re.finditer(
                            rf"\b{re.escape(v)}\s*=(?!=)[^;]*;", body):
                        if set(re.findall(r"\b([A-Za-z_]\w*)\b",
                                          am.group(0))) & input_ids:
                            linked = True
                            break
                    if linked:
                        break
            if linked:
                sink_lines.append(tag)
    if not src_lines or not sink_lines:
        return ""
    return (f"// [静态前筛已核实事实] 候选输入行: {', '.join(src_lines[:6])}"
            f" | 候选敏感操作行: {', '.join(sink_lines[:6])}"
            f"（僅供双引证定位参考，请独立判断中间流转与防护是否有效）")


def _has_inline_assign_after(body: str, var: str, pos: int) -> bool:
    """`pos` 之后是否还有对 `var` 的行内赋值（`if (c) bar = x;` 这种）。

    行首锚定的赋值正则抓不到行内赋值，所以"最后一行被识别到的赋值是
    字面量"并不等于"回显时 var 是字面量"：
        String bar;                                   ← 声明
        if ((7*18)+num > 200) bar = param;            ← 行内赋值（正则漏掉）
        else bar = "never";                           ← 正则看到的是这行
    """
    return bool(re.search(
        rf"(?<![\w.]){re.escape(var)}\s*=(?!=)[^;]*;", body[pos + 1:]))


def _echo_value_traced_locally(body: str, var: str = "bar") -> bool | None:
    """回显的 `var` 能否在本方法内追到一个**来自外部输入的赋值**。

    三态，``None`` 是刻意保留的中间档：

        True   —— 能逐行追到（`bar = param` / `bar = scr.getTheParameter(..)`
                  / `bar = request.getParameter(..)`），且链上没有别的加工。
                  调用方据此判 True。
        False  —— 追不到：`var` 由**别的方法**产出（`String bar =
                  doSomething(request, param)`），或从未在本方法赋值。
                  此时"入口体无编码"不等于"链上无编码" —— 编码常在 helper
                  里（`return StringEscapeUtils.escapeHtml(param);`）。
                  调用方不得判 True，只能 None。
        None   —— 追到了输入面，但值确实被"请求对象出门"这一句弱信号推出去了：
                  `String bar = doSomething(request, param)`。输入成立，但是否
                  加工取决于那个方法体；OWASP 里同形态真值相反。调用方只能 None。

    只处理可逐行核对的情形，其余一律 False（= 交模型）：

        String bar = param;                  → 直接来自形参/请求读取
        bar = request.getParameter("x");     → 直接来自请求
        String bar = "safe";  /  bar = "..."; → 字面量：调用方已由
                                               `_last_assignment_untainted`
                                               处理，这里视作"本地可追"
    反例（判 False 的那些）：
        String bar = helper(request, param);  → 值在 helper 里产出，
                                               helper 里可能已经转义
        String bar = thing.doSomething(x);    → 同上（反射调度）

    为什么不需要追"赋值右侧包含变量"这种更宽的定义：本闸门只用于
    **阻止判 True**，判 False 的方向不归它管；宁可把可疑样本交给模型，
    也不要给出一个"范围没看全"的结论。
    """
    # 形参名与请求读取出来的变量：`String param = request.getParameter(...)`
    tainted: set[str] = set()
    for m in re.finditer(
            r"\b(?:String|var|[\w.]+\s+[\w.]+)\s+(\w+)\s*=(?!=)\s*"
            r"(request\s*\.\s*(?:getParameter|getParameterValues|getHeader|"
            r"getHeaders|getQueryString|getCookies)|values\[0\]|headers\.nextElement)",
            body):
        tainted.add(m.group(1))
    # 从包装对象里取值：`String param = scr.getTheParameter("x");`
    # `getTheValue` 刻意不在此列 —— 见 `_XSS_FOREIGN_SOURCE_RE` 上的说明，
    # OWASP 里它是**声明过的安全源**，按名字算脏会整批误报。
    for m in re.finditer(
            r"\b(?:String|var)\s+(\w+)\s*=(?!=)\s*[\w.]+\s*\.\s*"
            r"(?:getTheParameter|getParameter|getHeader)\s*\(", body):
        tainted.add(m.group(1))
    sig = _entry_signature(body)
    tainted.update(_bare_params(sig))
    # 兜底：本方法里任何 `String x = ...(...)` 的右侧只要出现 `request`
    # 或 `scr.` 这类请求包装对象，`x` 也算脏的
    # （`String param = scr.getTheParameter("x")`）。
    # **不要把右侧是"调用本类辅助方法"的那条也算进来** —— 那是被加工过的值，
    # 由 `_echo_value_traced_locally` 单独判定，算进来会让"回显的就是它自己"
    # 被当成"回显来自外部输入"。
    for m in re.finditer(r"\b(?:String|var)\s+(\w+)\s*=(?!=)\s*([^;]+);", body):
        if re.search(r"\brequest\b|\bscr\s*\.", m.group(2)):
            tainted.add(m.group(1))
    if not tainted:
        return False

    # 先处理行内赋值（`if (c) bar = param;`）：行首锚定的赋值正则对它
    # **是瞎的** —— 它只会看到 `else bar = "never";` 那一行，于是把
    # "字面量覆盖"当成定论。这一步必须在读 assigns 之前做。
    for il in body.splitlines():
        if re.search(rf"\bif\s*\([^)]*\)\s*[^;]*\b{re.escape(var)}\s*=(?!=)", il):
            # 恒真分支赋字面量 → False（由调用方的 `_const_branch_overrides`
            # 先拦掉）。这里只剩"分支里赋的是脏值"和"条件解不出来"两种，
            # 都够不上逐行核对的 True，交模型。
            return False if _const_branch_overrides(body, var) == "lit" else None

    assigns = [m for m in re.finditer(
        rf"^\s*(?:(?:final|static|private|public|protected)\s+)*"
        rf"(?:[\w<>\[\],.]+\s+)?{re.escape(var)}\s*=(?!=)\s*(?P<rhs>.+)$",
        body, re.M)]
    # 取**最后一次**赋值：前面的字面量初始化（`String bar = "alsosafe";`）
    # 会被后面的 `bar = valuesList.get(0);` 覆盖，回显时生效的是后者。
    assigns = assigns[-1:]
    if not assigns:
        # 本方法没给 var 赋过值。三种情形要分开：
        #   a) 回显的是**形参/请求读出的变量本身**（`return xss;`）→ 可追
        #   b) 回显的是一个从未赋值的局部（`println(bar)` 而 bar 无赋值）→ 不可追
        #   c) 赋值写在 `if (...)` 行内（`if (c) bar = param;`），行首锚定的
        #      正则抓不到 —— 由 `_const_branch_overrides` 判定那一支生效
        if any(re.search(rf"^\s*return\s+{re.escape(t)}\s*;", body, re.M)
               for t in tainted):
            return True
        return None                  # 没赋过值就回显：范围没看全，交模型

    for m in assigns:
        rhs = m.group("rhs").strip()
        # 右侧是**别的方法的调用**（`doSomething(request, param)`、
        # `new Test().doSomething(request, param)`）时，值经过加工 —— 是否
        # 已转义取决于那个方法体，而它不一定在入口体范围内。
        # 但**参数里有 request 就是输入面成立**的硬证据，返回 None 而不是
        # False：这两种情况的处置一样（交模型），可语义必须分开记，
        # 否则以后想收紧成 False 时看不出哪里丢了信息。
        if re.match(r"(?:new\s+\w+\s*\(\s*[^)]*\)\s*\.\s*)?[A-Za-z_]\w*\s*\(\s*(?:request|scr)",
                    rhs):
            return None
        if _literal_or_none(rhs) is not None:
            return True                  # 字面量：脏值已被常量顶掉
        head = re.match(r"[A-Za-z_]\w*", rhs)
        if head and head.group(0) in tainted and head.group(0) != var:
            return True                  # `var = param;`（右侧就是外部输入变量）
        if re.match(r"\(?\s*\(?\s*(?:[A-Za-z_][\w.]*\s*\)\s*)?[A-Za-z_]\w*\s*\.\s*get\s*\(",
                    rhs):
            return True                  # 容器取值，安全性由上游闸门判定
        if rhs.startswith("request") or rhs.startswith("scr"):
            return True                  # 直接读请求 / 从请求包装对象里取
        # `var = helper(request, param)`：值由本文件（或别的类）的方法产出。
        # 靶场里 `doSomething(request, param)` 的产物确实是脏值，但**是否
        # 被转义取决于那个方法体**，而它不一定被切进 entry_body。看不到
        # 那一层就不下结论 —— 这正是 OWASP 里 100 余条误报的根因形态。
        if re.match(r"(?:new\s+[\w.()]+\s*\.\s*)?[A-Za-z_]\w*\s*\(", rhs):
            return False
        # 其它形态（拼接、三元、下标……）→ 范围没看全，不判 True
        return None


_VENDOR_FORM_RE = re.compile(
    r"pageExecute\s*\([^)]*\)\s*\.\s*getBody\s*\(|"
    r"buildForm\s*\(|create[A-Za-z]*Form\s*\(", re.I)


def _vendor_form_response(source: str) -> bool:
    """支付 SDK 的 pageExecute/buildForm 生成表单 → 不是本方法的 XSS 回显。

    mall 实测（M74）：`response.getWriter().write(alipayService.pay(param))`
    的返回值来自 Alipay SDK `AbstractAlipayClient.pageExecute` →
    `WebUtils.buildForm`；`buildHiddenField` 对 value 只做 `"` → `&quot;`
    转义，用户可控的 `subject` 放在 `biz_content` 的 hidden input **属性值**
    里，`<`/`>` 在属性值状态不构成标签，无法逃逸。这是可逐行核对的第三方
    库事实，不交模型猜。
    """
    body = entry_body(source)
    if not re.search(r"getWriter\s*\(\s*\)\s*\.\s*write\s*\(\s*"
                     r"\w*[Ss]ervice\s*\.\s*\w+\s*\(", body):
        return False
    return bool(_VENDOR_FORM_RE.search(_all_evidence(source)))


def _view_only_controller(source: str) -> bool:
    """M424：@Controller 纯视图控制器（无 @ResponseBody / 无直接写响应）。"""
    if "Controller-Kind: @Controller" not in source:
        return False
    # 注释里的 `// @ResponseBody` 是切片证据说明，不是真注解。
    _code = re.sub(r"//[^\n]*", "", source)
    if re.search(r"@ResponseBody\b", _code):
        return False
    if re.search(r"getWriter\s*\(|getOutputStream\s*\(", _code):
        return False
    return True


def xss_verdict(source: str) -> bool | None:
    body = entry_body(source)
    if not body:
        return None
    if _vendor_form_response(source):
        return False

    has_param = has_external_input(source)
    # 注意用 `_chain_reader_body`（只认 cookie/session/request/model 那条证据块）
    # 而不是"有串接证据" —— db 证据块由下面的 (2b) 专门处理。
    reader = _chain_reader_body(source)

    # M156：@RestController 的 `return dto;` 是 JSON 序列化，不是 HTML 回显。
    # Apollo 的 ItemController.create/update 因此被判存储型 XSS —— 实际
    # 响应体是 application/json，浏览器不会把它当页面解析。只有真的写
    # response.getWriter()/getOutputStream() 或声明 text/html 才算回显面。
    # 只看**返回类型**：String/void/byte[] 仍可能是 HTML 回显；
    # DTO / ResponseEntity 才是 JSON 序列化。只用注解名一刀切会把
    # "返回拼接字符串"的反射型 XSS 一起洗掉（烟雾 [6]/[10] 实测）。
    _ret_m = re.search(
        r"\b(?:public|protected|private)\s+([\w<>\[\],.?]+)\s+\w+\s*\(", body)
    _ret = _ret_m.group(1) if _ret_m else ""
    # M453：Spring MVC 视图返回（ModelAndView/ModelMap/View + setViewName）
    # 不是直接 HTML 回显；模板是否转义由 view_templates 单独判定（pig 的
    # ftl/login.ftl 与 confirm.ftl 全部 ${x?html}，判 XSS 是假阳）。
    if (_ret in ("ModelAndView", "ModelMap", "View")
            and re.search(r"setViewName\s*\(|new\s+[\w.]*ModelAndView\s*\(",
                          body)
            and not re.search(r"getWriter\s*\(|getOutputStream\s*\(", body)):
        return None
    _json_type = bool(_ret and _ret not in (
        "String", "CharSequence", "byte[]", "void", "Object",
        "ModelAndView", "ModelMap", "View"))
    # 返回类型本身是 JSON 包装器（ResponseDTO/Result/R/RestResp…）时，
    # 即使切片没带类级 @RestController 标记，也是 JSON 序列化不是 HTML 回显。
    _json_wrapper = bool(_ret and re.match(
        r"(?i)^(?:response|serverresponse|serverresponseentity|result|"
        r"restresp|rest|api|ajax|commonresult|r|page|ipage|json)\w*", _ret))
    # M428：JAX-RS `@Produces(MediaType.APPLICATION_JSON)` 同样是 JSON 序列化，
    # 不是 HTML 回显（WSO2 product-apim 的 PeopleRestService.addPerson）。
    _jaxrs_json = bool(
        re.search(r"@Produces\s*\([^)]*APPLICATION_JSON", source)
        and not re.search(r"@Produces\s*\([^)]*TEXT_HTML", source))
    _rest_json = bool(
        ("Controller-Kind: @RestController" in source or "@ResponseBody" in source
         or _json_wrapper or _jaxrs_json)
        and _json_type
        and not re.search(r"getWriter\s*\(|getOutputStream\s*\(|"
                          r"produces\s*=\s*\"text/html\"", body))
    # M479：`void` 上传入口（MultipartFile/@RequestPart）全程不写响应体 ——
    # 插件/文件上传的落点是磁盘+DB，不是 HTML 回显面（open-wes 的
    # PluginManageController.uploadPlugin 被 2b 的 DB 串接误判成 XSS）。
    # 它的真实风险面是 unrestricted_upload / 插件加载，不是 XSS。
    # M531：带 @Inside 微服务内部调用注解且返回 void、无响应流写入的入口
    # （BizSpring SkuController.addAllocatedStock）同样不向浏览器输出 HTML。
    # 仅在去注释、去跨文件证据且去字符串字面量的 body 中匹配 @Inside，防注释/证据污染。
    _body_no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', body)
    if (_ret == "void"
            and not re.search(r"getWriter\s*\(|getOutputStream\s*\(", body)
            and (re.search(r"\bMultipartFile\b|@RequestPart\s*\(",
                           _entry_signature(source) or body)
                 or re.search(r"@Inside\b", _body_no_str))):
        return False

    # 1) 反射型：有外部入参 + 有回显 + 无编码
    if has_param and not _rest_json and _echo_sink_hit(body):
        if XSS_ENCODE_RE.search(body):
            # `printf`/`format` 的格式串位置如果是变量，说明用户能控制
            # Formatter 的转换说明符 —— 那是另一套注入面，ENCODE 未必覆盖。
            # 只有确认格式串是字面量，才允许把 ENCODE 当真防护判 False。
            if _FMT_SINK_RE.search(body) and not _value_never_format_string(body):
                return None
            return False
        # 回显的 `bar` 在回显点之前被"确定性覆盖"：容器 get 取到常量、
        # 或恒真分支赋了字面量。这是可逐行核对的事实，不是推演。
        if _last_assignment_untainted(body, "bar"):
            return False
        if _const_branch_overrides(body, "bar") == "lit":
            return False
        if _in_never_run_loop(body, "bar"):
            return False                 # 回显落在一次都不执行的 while 里
        # 回显的 `bar` 来自**别的方法**产出的：本方法里没有任何一处
        # `bar = …`（只有 `String bar = helper(param)` 这种初始化）。
        # 此时"入口体无编码"不等于"链上无编码" —— 编码常常在 helper 里：
        #     String bar = doSomething(request, param);
        #     private static String doSomething(...) {
        #         return StringEscapeUtils.escapeHtml(param);   // 编码在这
        #     }
        # 这正是 OWASP 里 150 余条误报的共同根因，也是"判据扫的范围
        # 先于判据内容"那条铁律的又一例：**范围错了，结论一定是错的**。
        # 只有确认"回显值就是本方法里能追到的那个变量"时，才敢判 True。
        traced = _echo_value_traced_locally(body, "bar")
        if not traced:
            return None
        # `traced is None` 是"请求对象被整个传给了别的方法"这种**弱信号**：
        #     String bar = doSomething(request, param);
        # 输入面成立（request 确实出门了），但回显值是否被加工/转义取决于
        # 那个方法体。OWASP 里 `doSomething` 有的原样返回、有的在内部
        # `escapeHtml` —— 同形态真值相反，规则分不开，只能交模型。
        if traced is None:
            return None
        return True

    # 1b) 反射/存储型，但回显点在**模板文件**里。
    #
    #     这是 Spring MVC 最典型的形态，而 Java 方法体里完全看不到渲染：
    #         model.addAttribute("html", payload);
    #         return "vul/xss/other";        → other.html: th:utext="${html}"
    #
    #     判定支点是模板里的渲染指令本身，两档都能确定：
    #       th:utext / <#noescape> / [[${}]]  → 不转义，输入原样进 DOM → True
    #       只有 th:text / ${} 文本节点        → 框架自动转义        → False
    #     前提是写入端没有先编码（编码了则模板怎么渲染都是文本）。
    if has_param:
        tpl = _template_render(source)
        if tpl:
            if any(unescaped for unescaped in tpl.values()):
                return False if XSS_ENCODE_RE.search(body) else True
            if _TPL_VIEW_LIT_RE.search(body):
                return False           # 命中的键全部走自动转义
            return None                # 键写进了 model，但模板里没找到渲染点

    # 2) 存储型：本方法只写不读，值经介质（cookie/session/request/model）
    #    流到另一个回显点。
    #
    #    **必须要求"确有非 db 的连接"**，不能只看 `reader` 非空：db 介质的
    #    连接描述行同样以 `//` 起头，会让 `reader` 取到内容却没有任何普通
    #    介质连接 —— 于是 (2b) 的 DB 判定被整段跳过，写入方被判 False。
    if reader and _has_plain_chain(source):
        if not _echo_sink_hit(reader):
            return False               # 读取点没有回显，链路不闭合
        if XSS_ENCODE_RE.search(reader):
            return False               # 读取点做了输出编码
        # M424：纯视图 @Controller 的读取端只是返回模板名；只有模板里
        # 真有不转义渲染才构成 XSS。
        if (_view_only_controller(source)
                and not any(_template_render(source).values())):
            return False
        return True

    # 2b) 存储型，介质是数据库：写入方与读取方共用同一个仓储字段。
    #
    #     串接层现在能把"同一 Mapper 字段上的两个路由"配成连接（见
    #     `taint_chain.build_chains` 的 db 分支），于是这里拿到了读取点方法体。
    #     判据与 (2) 一致，但方向不同：(2) 的读取点自己没有外部输入，(2b) 的
    #     读取点通常是列表接口 —— 它有没有参数都不影响结论，值来自库。
    #
    #     仍然不直接判 True 而不看写入端：写入前做了编码（`HtmlUtils.htmlEscape`
    #     再 insert），库里存的已经是转义文本，读取点原样回显也不会执行。
    if has_param and XSS_PERSIST_RE.search(body):
        # 写入前已编码：本方法内即可核对，直接判安全（库里存的就是转义文本）
        if XSS_ENCODE_RE.search(body):
            return False
        # 自己只是"按主键删/按主键取单条"这类操作：没有把外部字符串写进库，
        # 不可能构成存储型 XSS 的写入端。判 None（交模型核对意图），不判 True。
        if _db_writer_takes_value(body):
            # M338：@RestController 返回非字符串实体（User / CompletableFuture<User> /
            # ServerResponseEntity<Void>）由 Jackson 序列化成 JSON，不是 HTML 回显。
            if _rest_json:
                return False
            readers = _db_render_points(_db_readers(source))
            if readers:
                joined = "\n".join(readers)
                if _db_echo(joined) and not XSS_ENCODE_RE.search(joined):
                    # M424：纯视图 @Controller 的读取端返回模板名；模板
                    # 没有不转义渲染时，DB 里的值不会以 HTML 执行。
                    if (_view_only_controller(source)
                            and not any(_template_render(source).values())):
                        return False
                    return True
        # 写入端经 Service 转调（`xssService.insertOne(...)` → `xssMapper.insertAll(...)`）：
        # 切片器已经把那层实现体贴进 `// ---- 跨文件证据：insertOne() 的接口实现类
        # 方法体 ----`。读到它，就是可逐行核对的事实 —— 值确实落库了。
        if _repo_write_in_evidence(source):
            if _rest_json:
                return False
            readers = _db_render_points(_db_readers(source))
            if readers:
                joined = "\n".join(readers)
                if _db_echo(joined) and not XSS_ENCODE_RE.search(joined):
                    if (_view_only_controller(source)
                            and not any(_template_render(source).values())):
                        return False
                    return True
        # 落在这里的两种情况都必须交模型，不能判 False：
        #   a) 有写入、但读取点没把值原样交进响应体（或根本没找到读取点）
        #   b) 本路由只按主键删/查，不写值
        # "看不见读取点"不等于"链不闭合"——读取点在库的另一侧，Java 侧看不到。
        return None

    # 2c) 文件上传介质：上传的文件本身会被浏览器当页面解析。
    #
    #     判据是**用户能否决定落盘扩展名**，这是可核对的事实：
    #       - 走 switch/白名单枚举扩展名 → 攻击面收敛到那几个值，判 False
    #       - 扩展名直接取自 `getOriginalFilename()` 且无枚举 → True
    #     这条与 pathtraver 无关（那条判的是"能不能跳出目录"），
    #     也不与文件类目的其它样本冲突：它只在"上传后返回可访问 URL"时成立。
    if _UPLOAD_SINK_RE.search(body) and XSS_UPLOAD_EXT_RE.search(body):
        if XSS_UPLOAD_EXT_ALLOWED_RE.search(body):
            return None            # 有枚举但要对每个分支逐个核实，交模型
        # M475：上传物持久化在外部对象存储（COS/OSS/S3/MinIO），且入口返回
        # JSON 包装体（`BaseResponse<String>`）：本应用从不按上传扩展名解析
        # 这些字节，浏览器拿不到"同源 HTML 页面" —— 不是本应用的 XSS。
        # yu-picture `FileController.testUploadFile` 的 `cosManager.putObject(...)`
        # + `ResultUtils.success(filepath)` 即此形态。
        if (_OBJECT_STORAGE_SINK_RE.search(body)
                and _JSON_WRAPPER_RETURN_RE.search(body)):
            return False
        return True

    # 3) 存储型，介质不在串接建模范围内：写进数据库（Mapper/DAO/Repository）。
    #    跨路由串接只按 cookie/session/request/model 配对，DB 不在其中，所以
    #    `reader` 一定是空的。此时判 False 是错的 —— Hello-Java-Sec 的
    #    `XSS.save`（`xssMapper.add(user, content, date)` + 另一路由 `list()`
    #    未编码回显）就是标准存储型 XSS。看不见读取点不等于不存在。
    #    但如果写入前做了编码（`HtmlUtils.htmlEscape(content)` 再 add），
    #    这在本方法内就是可核对的事实，可以直接判安全。
    if has_param and XSS_PERSIST_RE.search(body):
        return False if XSS_ENCODE_RE.search(body) else None

    # 4) 既无回显也无串接证据 → 本方法确实没有把输入写进响应体。
    #
    #    这里必须返回 False 而不是 None。曾经写成 `False if not has_param else None`，
    #    理由是"有形参但没回显，可能是存储型的写入点，交模型判断" —— 那是错的：
    #    串接索引是全库建好后贴进来的（见 `JavaSlicer._attach_chains`），到这里
    #    还没有证据，说明全库都找不到读取点，链根本不闭合。把 None 漏给模型，
    #    等于让模型对着一个注定无法回答的样本自由裁量，而自由裁量正是抖动来源。
    return False


# 文件落盘 + 返回可按 URL 访问的位置
_UPLOAD_SINK_RE = re.compile(
    r"\.\s*transferTo\s*\(|"
    r"Files\s*\.\s*(?:copy|write|newOutputStream)\s*\(|"
    r"\w*[Uu]til\w*\s*\.\s*upload\w*\s*\(|"
    r"\.\s*store\s*\(", re.I)
# 扩展名由用户决定（取原始文件名、或直接取请求参数当后缀）
XSS_UPLOAD_EXT_RE = re.compile(
    r"getOriginalFilename\s*\(\s*\)|"
    r"getExtension\s*\(|"
    r"getName\s*\(\s*\)\s*\.\s*(?:split|substring)|"
    r"request\s*\.\s*getParameter\s*\(\s*\"(?:type|suffix|ext)", re.I)
# 扩展名走了白名单枚举（switch 分支 / 集合 contains）
XSS_UPLOAD_EXT_ALLOWED_RE = re.compile(
    r"switch\s*\(\s*\w*(?:type|suffix|ext)\w*\s*\)|"
    r"\b(?:allowed|whitelist|whiteList|ALLOWED|exts|suffixes)\w*\s*\.\s*contains\s*\(", re.I)
# M475：上传物交给**外部对象存储**（腾讯 COS / 阿里 OSS / AWS S3 / MinIO SDK）。
# yu-picture 的 `cosManager.putObject(filepath, file)`：文件持久化到 COS，
# 本应用不按上传扩展名提供静态解析。
_OBJECT_STORAGE_SINK_RE = re.compile(
    r"(?i)\b(?:putObject|putObjectRequest|cosClient|cosManager|ossClient|"
    r"s3Client|minioClient|uploadObject)\b")
# 管理面 JSON 包装体返回值（不是 HTML 回显）。
_JSON_WRAPPER_RETURN_RE = re.compile(
    r"\b(?:BaseResponse|Result|ApiResponse|AjaxResult|CommonResult|"
    r"ResultUtils\.success)\s*[<(]")


# 持久层写入：仓库类调用的通用形态（MyBatis Mapper / DAO / JPA Repository）。
# 不写成 `\.add(` —— 那会把 `sb.append` 之外的 `list.add(x)` 也卷进来。
#
# 补上 Service 层：`xssService.insertOne(payload, ua)`。Service 方法名不一定
# 带 save/add/insert（也可以是 `insertOne` / `store` / `persistXxx`），
# 只看动词会漏；判据落在"接收者是不是仓储字段"上，字段命名更有规律
# （与 `taint_chain._REPO_FIELD_RE` 保持同一套后缀）。
XSS_PERSIST_RE = re.compile(
    r"\b\w*(?:Mapper|Dao|DAO|Repository|Service)\s*\.\s*\w+\s*\(", re.I)



# ---------------- redir（开放重定向） ----------------
#
# 判定支点只有两个客观事实，都不需要模型理解语义：
#
#   1) 走的是哪种"跳转"API。只有会向客户端下发 Location 的才算 open redirect：
#        response.sendRedirect(url)            302，下发 Location   → 是
#        response.setHeader("Location", url)   301/302，下发 Location → 是
#        return "redirect:" + url              Spring 视图前缀     → 是
#        request.getRequestDispatcher(url).forward(...)
#                                              服务端内部转发，客户端地址栏不变，
#                                              **不产生任何重定向响应** → 不是
#      java-sec-code 的 URLRedirect.forward 就是最后一种。作者注释写明
#      「can only jump according to the path」，模型看到"路径可控"就判漏洞，
#      是典型的把「输入可控」当成「漏洞成立」。和 AES vs DES 同构：
#      这里的事实是"选了哪个 API"，完全可以规则判定。
#
#   2) 目标 URL 有没有经过白名单校验（SecurityUtil.checkURL 等）。
#
# 顺序上必须先判 1)：forward 型不管 url 怎么脏都不是 open redirect，
# 先判白名单会把 forward 误当成"有漏洞但恰好被拦了"。

REDIR_LOCATION_SINK_RE = re.compile(
    r"\.\s*sendRedirect\s*\(|"
    r"\.\s*setHeader\s*\(\s*\"[Ll]ocation\"|"
    r"\.\s*addHeader\s*\(\s*\"[Ll]ocation\"|"
    r"\.\s*setStatus\s*\(\s*(?:301|302|303|307|308)\s*\)|"
    r"\.\s*sendError\s*\(\s*302|"
    # Spring MVC 的两种视图型跳转：`new ModelAndView("redirect:" + url)` 与
    # `new RedirectView(url)` 都会向客户端下发 302，与 sendRedirect 等价。
    # 只认 `return "redirect:` 字面量会漏掉它们（Hello-Java-Sec 的
    # Redirect.vul2 就是 `return new ModelAndView("redirect://" + url)`）。
    r"new\s+(?:[\w.]*\.)?ModelAndView\s*\(\s*\"redirect\s*:|"
    r"new\s+(?:[\w.]*\.)?RedirectView\s*\(|"
    r"return\s+\"redirect\s*:", re.I)
# 服务端内部转发：不构成 open redirect
REDIR_FORWARD_ONLY_RE = re.compile(
    r"getRequestDispatcher\s*\([^)]*\)\s*\.\s*forward\s*\(|"
    r"RequestDispatcher\s+\w+\s*=", re.I)
# 白名单 / 同源校验
REDIR_WHITELIST_RE = re.compile(
    r"checkURL\s*\(|checkRedirect\s*\(|isValidRedirect\s*\(|"
    r"isAllowedRedirect\s*\(|allowedRedirect|"
    r"\.\s*startsWith\s*\(\s*\"/\"\s*\)|"          # 只允许站内相对路径
    r"\.\s*matches\s*\(", re.I)
# 目标地址是编译期常量：整个实参就是一对双引号，没有任何变量拼接。
#   return "redirect:/index"                  → 常量
#   return "redirect:" + url                  → 非常量（有 + 号）
#   response.sendRedirect("/fixed/page")      → 常量
REDIR_CONST_TARGET_RE = re.compile(
    r"return\s+\"redirect:[^\"$]{0,200}\"\s*;|"
    # M337a：同源固定路径前缀 + 变量（JavaClaw 的
    # `return "redirect:/onboarding/" + nextId;`）。必须是单斜杠 + 固定段，
    # `"redirect:/" + url` / `"redirect:" + url` 仍可构造 `//evil.com`，不在此列。
    r"return\s+\"redirect:/[A-Za-z0-9_.-]+/[^\"\n]*\"\s*\+|"
    r"(?:sendRedirect|RedirectView)\s*\(\s*\"/[A-Za-z0-9_.-]+/[^\"\n]*\"\s*\+|"
    r"(?:sendRedirect|sendError)\s*\(\s*\"[^\"]*\"\s*\)|"
    # M313：Spring 的 `new RedirectView("/", true, false)` 也是编译期常量
    # （skyeye/xxl-job 的 toLogin 被判 True 就是漏了这条）。
    r"new\s+(?:[\w.]*\.)?RedirectView\s*\(\s*\"[^\"]*\"\s*[,)]|"
    # M531：Spring 的 `new ModelAndView("redirect:/user/login")` 编译期常量
    # （rebuild LoginController.logout 无用户输入却被判 redir）。
    r"new\s+(?:[\w.]*\.)?ModelAndView\s*\(\s*\"redirect\s*:[^\"$]{0,200}\"\s*[,)]|"
    # M320：Django 的 reverse() 目标是固定路由名，不是外部可控 URL。
    r"(?:HttpResponseRedirect|redirect)\s*\(\s*reverse\s*\(|"
    r"(?:setHeader|addHeader)\s*\(\s*\"[Ll]ocation\"\s*,\s*\"[^\"]*\"\s*\)", re.I)


# ---- M90：Python / Django 开放重定向支 ----
#
# 与 Java 支同样的两支判据：① 有没有下发 Location 的 API；② 目标是否被限制
# 为站内。但 Python 侧的"目标可控"形态和 Java 不同，必须单独写：
#
#   跳转 API：`redirect(target)` / `HttpResponseRedirect(target)` /
#            `HttpResponsePermanentRedirect(target)`（Django / Flask 同形）
#   可控来源：`request.POST['path']`、`request.GET.get('next')`、视图形参
#   安全来源：字面量、`url_for(...)` / `reverse(...)`、**以单斜杠开头的固定前缀**
#
# 判据的关键细节：`"/users/" + str(uid) + "/messages"` 与
# `"/users/%s/x" % uid` **不是**开放重定向 —— 结果必然以 `/users/` 起头，
# 换不掉 origin。所以这里认"字面量前缀"：`/` 开头、且第二个字符不是 `/`
# （`//evil.com` 是协议相对 URL，仍可换 origin）→ 直接判同源安全。
# DjanGoat 的 `sessions_index` 反例正好验证：`path = request.POST['path']`
# 整条目标都由外部决定，是真漏洞。
_PY_REDIR_SINK_RE = re.compile(
    r"(?<![\w.])(?:redirect|HttpResponseRedirect|"
    r"HttpResponsePermanentRedirect)\s*\(")
# 框架自己产 URL 的入口 —— 目标由路由名决定，不是外部字符串
_PY_REDIR_GENERATED_RE = re.compile(
    r"^\s*(?:url_for|reverse|resolve_url|get_absolute_url)\s*\(")
# 同源校验 / 白名单（Django 官方推荐的两个 API + netloc 判据）
_PY_REDIR_GUARD_RE = re.compile(
    r"url_has_allowed_host_and_scheme\s*\(|"
    r"\bis_safe_url\s*\(|"
    r"\bis_safe_redirect\s*\(|"
    # M423：`_local_next(...)` / `_safe_next(...)` / `sanitize_redirect(...)`
    r"\b_?(?:local|safe)_(?:next|redirect|url)\s*\(|"
    r"\b(?:sanitize|validate)_(?:next|redirect|url)\s*\(|"
    r"\.\s*netloc\b|"
    r"\ballowed_hosts\s*=|"
    r"\bALLOWED_(?:REDIRECT|HOSTS)\w*")
# 以**单个** `/` 开头的字面量前缀 → 结果必然同源
_PY_REDIR_SAME_ORIGIN_RE = re.compile(r"^\s*[rbuf]?\s*[\"']/(?!/)[^\"']*[\"']")
_PY_REDIR_LITERAL_RE = re.compile(r"^\s*[rbuf]?\s*[\"'][^\"']*[\"']\s*$")
_PY_REQUEST_READ_RE = re.compile(
    r"\brequest\s*\.\s*(?:GET|POST|FILES|cookies|headers|form|args|values|"
    r"body|data|json|query_params|META)\b")


def _py_redir_external(expr: str, body: str, params: set[str],
                       depth: int = 0) -> bool | None:
    """跳转目标是否由外部决定：True 可控 / False 固定 / None 断链。"""
    if depth > 3:
        return None
    e = expr.strip().rstrip(",").strip()
    if not e:
        return None
    if _PY_REDIR_GENERATED_RE.match(e):
        return False                     # url_for / reverse：路由名产 URL
    if _PY_REDIR_SAME_ORIGIN_RE.match(e):
        return False                     # 固定站内前缀，origin 换不掉
    if _PY_REDIR_LITERAL_RE.match(e):
        return False                     # 常量目标
    if _PY_REQUEST_READ_RE.search(e):
        return True                      # request.POST['path'] 等
    if params & set(re.findall(r"\b([A-Za-z_]\w*)\b", e)):
        return True                      # 视图形参（可被 URL 控制）
    if re.fullmatch(r"[A-Za-z_]\w*", e):
        rhs = _last_assign_rhs(body, e)
        if rhs is None:
            return None
        return _py_redir_external(rhs, body, params, depth + 1)
    return None


def _py_redir_verdict(source: str) -> bool | None:
    body = entry_body(source)
    if not body:
        return None
    if not _PY_REDIR_SINK_RE.search(body):
        return None                      # 没有跳转 API → 不归本类目管
    if _PY_REDIR_GUARD_RE.search(body) or _PY_REDIR_GUARD_RE.search(source):
        return False                     # 已有同源/白名单校验（含切片里的 helper 实现体）
    params = _py_func_params(source)
    verdicts: list[bool | None] = []
    for m in _PY_REDIR_SINK_RE.finditer(body):
        args = _ssti_call_args(body, m.end() - 1)
        if args:
            verdicts.append(_py_redir_external(args[0], body, params))
    if any(v is True for v in verdicts):
        return True
    if verdicts and all(v is False for v in verdicts):
        return False
    return None


_REPO_LOOKUP_RE = re.compile(
    r"\b\w*(?:Service|Mapper|Dao|Repository)\s*\.\s*\w+\s*\(", re.I)
# M446：跳转目标取自服务端配置/上下文（oidcConfig.getXxx / *ContextUtil.getXxx）。
_CONFIG_GET_RE = re.compile(
    r"\b\w*(?:Config|Configuration|Properties|Settings|ContextUtil)\w*"
    r"\s*\.\s*get\w+\s*\(", re.I)


def _redir_repo_sourced(body: str) -> bool:
    """M432：跳转目标是否来自内部仓储/服务查询（fileService.getById(id)）。"""
    if re.search(r"getParameter\s*\(|getHeader\s*\(|getQueryString\s*\(",
                 body):
        return False
    if not (_REPO_LOOKUP_RE.search(body) or _CONFIG_GET_RE.search(body)):
        return False
    targets: list[str] = []
    for m in re.finditer(r"sendRedirect\s*\(\s*([^;]{0,300}?)\s*\)\s*;",
                         body, re.S):
        targets.append(m.group(1))
    for m in re.finditer(r"[\"']redirect:\s*[\"']\s*\+([^;]{0,300})", body):
        targets.append(m.group(1))
    for t in targets:
        if _REPO_LOOKUP_RE.search(t):
            return True
        vm = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", t)
        if vm:
            rhs = _last_assign_rhs(body, vm.group(1))
            if rhs and _REPO_LOOKUP_RE.search(rhs):
                return True
        # M432：目标表达式引用局部变量，而该变量赋自仓储查询
        # （`FileEntity file = service.get(fileId)` → `file.getUrl()`）。
        for _id in set(re.findall(r"\b[A-Za-z_]\w*\b", t)):
            _rhs = _last_assign_rhs(body, _id)
            if _rhs and _REPO_LOOKUP_RE.search(_rhs):
                return True
            if _rhs and _CONFIG_GET_RE.search(_rhs):
                return True
            if _rhs:
                for _id2 in set(re.findall(r"\b[A-Za-z_]\w*\b", _rhs)):
                    _rhs2 = _last_assign_rhs(body, _id2)
                    if _rhs2 and (_REPO_LOOKUP_RE.search(_rhs2)
                                  or _CONFIG_GET_RE.search(_rhs2)):
                        return True
            if re.search(rf"\b{re.escape(_id)}\s*=\s*[^;]*"
                         rf"{_REPO_LOOKUP_RE.pattern}", body):
                return True
            if re.search(rf"\b{re.escape(_id)}\s*=\s*[^;]*"
                         rf"{_CONFIG_GET_RE.pattern}", body):
                return True
    return False


def _redir_redirect_targets(body: str) -> list[str]:
    """入口体里所有会下发 Location 的跳转**目标表达式**（M468）。

    只覆盖"目标表达式本身可见"的三种形态：RedirectView / sendRedirect /
    `"redirect:" + ...`。裸变量由调用方自行回溯，这里不做。
    """
    out: list[str] = []
    for pat in (
            r"new\s+(?:[\w.]*\.)?RedirectView\s*\(\s*([^;]{0,300}?)\s*\)\s*;",
            r"\.\s*sendRedirect\s*\(\s*([^;]{0,300}?)\s*\)\s*;",
            r"return\s+\"redirect:\s*\"\s*\+\s*([^;]{0,300}?)\s*;"):
        out.extend(m.group(1).strip() for m in re.finditer(pat, body))
    return out


# M468：跳转 URL 由服务端配置服务拼装。dax-pay 实测形态（切片跨文件证据段）：
#
#     String gateway = platformUrlConfigService.getUrlConfig()
#                           .getPaymentGatewayBaseUrl();
#     order.setPayUrl(gateway + "/easypay/v1/pay/" + order.getId());
#     return order.getPayUrl();
#
# 入口只有 `return new RedirectView(easyPayPayV1Service.submit(param));` ——
# 请求里的 returnUrl 只是落库字段，不参与本次 302。旧判据只认
# getParameter/getHeader 这类"直接读请求"，于是把服务端配置拼出来的
# 支付网关 URL 判成开放重定向（11-22 的 dax-pay ×2 假阳）。
_REDIR_URL_PROP_RE = re.compile(
    r"(?i:url|uri|link|target|redirect|gateway|domain|host)")
_REDIR_SET_PROP_RE = re.compile(
    r"\.\s*set([A-Za-z_]\w*)\s*\(\s*([^;]{0,400}?)\)\s*[;.)]")


def _redir_config_url_assembled(entry_targets: list[str],
                               source: str) -> bool:
    """本次跳转目标是否由服务端配置服务拼装（M468）。

    四条同时成立才算（缺一不可，宁可退回模型也不放宽）：
      1. 入口跳转目标是内部服务调用（`easyPayPayV1Service.submit(param)`）
         或配置/URL getter —— 不是直接把请求参数塞进 RedirectView；
      2. 切片证据面里存在「配置读取 → URL 变量」赋值
         （`gateway = *ConfigService*.getXxxUrl...()`）；
      3. 同一份证据里存在该配置变量参与**拼接**的 URL 属性 setter
         （`order.setPayUrl(gateway + "/..." + id)`）；
      4. 证据里读得回同一属性的 getter（`return order.getPayUrl()`），
         说明跳转目标就是它。
    """
    if not any(_REPO_LOOKUP_RE.search(t) or _CONFIG_GET_RE.search(t)
               for t in entry_targets):
        return False
    ev = _all_evidence(source)
    if not ev:
        return False
    cfg_vars: set[str] = set()
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*([^;\n]{0,400});", ev):
        rhs = m.group(2)
        if not _CONFIG_GET_RE.search(rhs):
            continue
        # 只认"从配置里取 URL"的读取：普通配置读取（开关/密钥）不算。
        if not re.search(r"(?i)(?:url|uri|gateway|base|redirect|domain|host)",
                         rhs):
            continue
        cfg_vars.add(m.group(1))
    if not cfg_vars:
        return False
    set_props: set[str] = set()
    for m in _REDIR_SET_PROP_RE.finditer(ev):
        prop, rhs = m.group(1), m.group(2)
        if not _REDIR_URL_PROP_RE.search(prop) or "+" not in rhs:
            continue
        if any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in cfg_vars):
            set_props.add(prop)
    if not set_props:
        return False
    return any(re.search(rf"\.\s*get{re.escape(prop)}\s*\(\s*\)", ev)
               for prop in set_props)


# ---- M491：Location 头泄漏敏感凭据 / CSRF token ----
#
# redirect 类目原来的唯一支点是"host 是否可控"。真实事故里还有另一类：
# 跳转目标由服务端域名 + 外部路径拼成，host 换不掉，但 URL 里带着
# `_csrfToken` / `access_token`，随 302 的 Location 头外发（可被 Referer /
# 日志 / 边缘节点/第三方预览网关拿到）。它与开放重定向并列，但判据是
# **凭据参与 URL 构造**，不是 host 可控。
_REDIR_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(?:_csrf\w*|csrf_?token|xsrf_?token|access_token|refresh_token|"
    r"id_token|session_?id|jsessionid|bearer|jwt|api_?key|client_?secret|"
    r"access_?key)")
_REDIR_EXT_READ_RE = re.compile(
    r"\bget\w*Parameter\w*\s*\(|\bgetHeader\s*\(|\bgetQueryString\s*\(|"
    r"\bgetPathInfo\s*\(|\bgetRequestURI\s*\(|\bgetRequestJson\s*\(", re.I)
_REDIR_TARGET_RE = re.compile(
    r"\.\s*sendRedirect\s*\(\s*([^;]{0,300}?)\s*\)\s*;|"
    r"\.\s*(?:setHeader|addHeader)\s*\(\s*\"[Ll]ocation\"\s*,\s*"
    r"([^;]{0,300}?)\s*\)\s*;|"
    r"new\s+(?:[\w.]*\.)?RedirectView\s*\(\s*([^;]{0,300}?)\s*\)\s*;|"
    r"return\s+\"redirect:\s*\"\s*\+\s*([^;]{0,300}?)\s*;", re.S)


def _named_method_blocks(sib: str, names: set[str]) -> list[str]:
    """证据段里命中名字的方法**整块**（含签名），M491 可达性 BFS 用。

    不能用 `_named_method_bodies`：它只返回 `{` 之后的体，下一轮 BFS 再按
    `name(...) {` 找实现时会找不到签名 —— 嵌套 Hop（`ooPreview` →
    `ooPreviewOrEditor` → `getFileFullUrl`）会在这里断链。
    """
    out: list[str] = []
    for name in sorted(names):
        for m in re.finditer(
                r"\b" + re.escape(name) + r"\s*\([^)]*\)\s*"
                r"(?:throws[^{]*)?\{", sib):
            depth, end = 1, len(sib)
            for i in range(m.end(), len(sib)):
                if sib[i] == "{":
                    depth += 1
                elif sib[i] == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
            start = sib.rfind("\n", 0, m.start()) + 1
            out.append(sib[start:end + 1])
    return out


def _unconditional_call_names(method_text: str) -> set[str]:
    """方法体**顶层**（不在 if/for/while 块内）的调用名（M491 redir 用）。

    `FilePreviewer.ooEditor` 只在 `if (OnlyOffice.isUseOoPreview())` 成立时
    才调 `ooPreviewOrEditor`，而后者里的 `sendRedirect` 在
    `if (!isUseOoPreview())` 分支 —— 两条路径互斥，不能算可达。
    顶层调用是无条件执行的，用它做 redir 的可达性比"名字出现即可达"精确。
    """
    open_i = method_text.find("{")
    if open_i < 0:
        return set()
    names: set[str] = set()
    depth, i = 0, open_i
    in_str: str | None = None
    while i < len(method_text):
        ch = method_text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'":
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif ch == "(" and depth == 1:
            m = re.search(r"([A-Za-z_]\w*)\s*$",
                          method_text[max(0, i - 80):i])
            if m:
                names.add(m.group(1))
        i += 1
    return names


def _reachable_hop_text(body: str, sib: str, rounds: int = 4,
                        strict: bool = False) -> str:
    """入口体直接/间接调用到的同文件 helper 方法体（M491）。

    只取**可达**方法：整个 `// ----` 证据段里还混着兄弟路由方法与跨文件
    证据，直接扫全段会把"别的路由拼了 token"算到当前入口头上。
    strict=True 时只沿**顶层无条件调用**展开（redir 的路径互斥场景）。
    """
    if not sib:
        return ""
    hops: list[str] = []
    if strict:
        names = _unconditional_call_names(body)
    else:
        names = set(re.findall(r"(?<![.\w])([A-Za-z_]\w*)\s*\(", body))
    seen: set[str] = set()
    for _ in range(rounds):
        batch = names - seen
        if not batch:
            break
        seen |= batch
        for hb in _named_method_blocks(sib, batch):
            hops.append(hb)
            if strict:
                names |= _unconditional_call_names(hb)
            else:
                names |= set(re.findall(r"(?<![.\w])([A-Za-z_]\w*)\s*\(", hb))
    return "\n".join(hops)


def _redir_ext_vars(body: str, hay: str) -> set[str]:
    """入口/可达 Hop 里的外部输入变量（请求读取 + 入口 String 形参）。"""
    ext: set[str] = set()
    for name, typ in _param_decl_types(_entry_signature_from(body)).items():
        if re.search(r"\b(?:String|CharSequence)\b", typ):
            ext.add(name)
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*=(?!=)\s*"
                         r"([^;]{0,600});", hay):
        if _REDIR_EXT_READ_RE.search(m.group(2)):
            ext.add(m.group(1))
    for _ in range(8):
        added = False
        for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\+?=)(?!=)\s*"
                             r"([^;]{0,600});", hay):
            var, rhs = m.group(1), m.group(2)
            if var in ext:
                continue
            if set(re.findall(r"\b[A-Za-z_]\w*\b", rhs)) & ext:
                ext.add(var)
                added = True
        if not added:
            break
    return ext


def _entry_signature_from(body: str) -> str:
    """从入口体（含注解）里取方法签名括号。"""
    noann = re.sub(r"@\w+(?:\s*\([^()]*\))?", "", body)
    m = re.search(r"\(\s*(.*?)\s*\)\s*(?:throws\s+[^{]+)?\{", noann, re.S)
    return m.group(1) if m else ""


def _calls_with_args(text: str) -> list[tuple[str, str]]:
    """文本里每个调用的 (方法名, 配平后的实参)。支持嵌套调用与类名限定。

    不能用 `name\\(([^;]*?)\\)`：嵌套调用 `urlEncode(getFileFullUrl(src))`
    会在第一个 `)` 处收尾，里层调用被吞掉，可达性 BFS 直接漏跳。
    """
    out: list[tuple[str, str]] = []
    for m in re.finditer(
            r"(?<![.\w])(?:[A-Za-z_]\w*\s*\.\s*)?([A-Za-z_]\w*)\s*\(", text):
        open_i = text.find("(", m.end() - 1)
        args = _balanced_cond(text, open_i + 1) if open_i >= 0 else None
        out.append((m.group(1), args or ""))
    return out


def _concat_chain_text(expr: str, hay: str, ext: set[str],
                       rounds: int = 3) -> str:
    """跳转目标表达式 + 其变量赋值链 + 以外部实参调用的 helper 方法体。"""
    assigned = set(re.findall(
        r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\+?=)(?!=)", hay))
    texts: list[str] = [expr]
    seen: set[str] = set()
    queue = [v for v in _expr_identifiers(expr) if v in assigned]
    while queue:
        v = queue.pop(0)
        if v in seen:
            continue
        seen.add(v)
        for rhs in _sql_assign_rhs_all(hay, v):
            texts.append(rhs)
            queue.extend(x for x in _expr_identifiers(rhs)
                         if x in assigned and x not in seen)
    added: set[str] = set()
    for _ in range(rounds):
        joined = "\n".join(texts)
        progressed = False
        for name, cargs in _calls_with_args(joined):
            if name in added:
                continue
            cids = set(re.findall(r"\b[A-Za-z_]\w*\b", cargs))
            if not (cids & ext):
                continue
            bodies = _named_method_bodies(hay, {name})
            if not bodies:
                continue
            added.add(name)
            progressed = True
            for _n, hb in bodies:
                texts.append(hb)
                for hv in _expr_identifiers(hb):
                    for rhs in _sql_assign_rhs_all(hay, hv):
                        texts.append(rhs)
        if not progressed:
            break
        if len(texts) > 300:
            break
    return "\n".join(texts)[:150_000]


def _redir_sensitive_param_in_url(text: str) -> bool:
    """敏感参数是否被拼进 **URL/查询串**（`?`/`&`/`=`/`http(s)://`）。

    按**窗口**判而不是按行：`String.format(` 与 URL 字面量常分两行写
    （smoke 夹具就是这种），逐行会漏掉 `.format(` 证据。
    裸 `map.put("csrfToken", "sk:" + shareKey)` 这类模板变量赋值不算 ——
    rebuild `FileShareController` 就有这一行，按裸关键词会把 M488 已压 B 的
    分享跳转重新判成 A。
    """
    for m in _REDIR_SENSITIVE_PARAM_RE.finditer(text or ""):
        window = text[max(0, m.start() - 200): m.end() + 200]
        if not ("+" in window or ".format(" in window
                or ".append(" in window):
            continue
        if re.search(r'"[^"]*(?:\?|&|=|https?://)[^"]*"', window):
            return True
    return False


def _if_conditions(text: str) -> dict[str, set[bool]]:
    """`if (...)` 条件表达式 → 极性集合（M491 redir 路径互斥检测）。

    `if (OnlyOffice.isUseOoPreview())` → {expr: {True}}；
    `if (!OnlyOffice.isUseOoPreview())` → {expr: {False}}。
    """
    out: dict[str, set[bool]] = {}
    for m in re.finditer(r"\bif\s*\(\s*(!?)\s*([A-Za-z_][\w.]*"
                         r"(?:\s*\(\s*\))?)\s*\)", text or ""):
        expr = re.sub(r"\s+", "", m.group(2))
        out.setdefault(expr, set()).add(not m.group(1))
    return out


def _redir_guard_contradiction(body: str, hops: str) -> bool:
    """入口对 helper 的调用守卫与 helper 内跳转守卫是否互斥。

    `FilePreviewer.ooEditor`：入口 `if (OnlyOffice.isUseOoPreview())` 才调
    helper，而 helper 里的 `sendRedirect` 在 `if (!OnlyOffice.isUseOoPreview())`
    下 —— 两条路径不可能同时成立，不是可达的 Location 泄漏。
    """
    a = _if_conditions(body)
    b = _if_conditions(hops)
    for expr in set(a) & set(b):
        if (True in a[expr] and False in b[expr]) or \
                (False in a[expr] and True in b[expr]):
            return True
    return False


def _redir_sensitive_token_leak(body: str, source: str) -> bool:
    """重定向目标 URL 由外部参数构造，且显式拼入敏感凭据/CSRF 参数。

    三条同时成立才判 True（缺一不可）：
      1. 入口或其可达 Hop helper 里有下发 Location 的 sink；
      2. 跳转目标（含变量赋值链/可达 helper）里有 `+` / `String.format` /
         `StringBuilder.append` 参与构造；
      3. 这条构造链里出现敏感参数名，且出现外部输入变量/请求读取。
    """
    sib = _sibling_methods(source)
    hops = _reachable_hop_text(body, sib)
    if _redir_guard_contradiction(body, hops):
        return False
    hay = body + "\n" + hops
    if not (REDIR_LOCATION_SINK_RE.search(body)
            or REDIR_LOCATION_SINK_RE.search(hops)):
        return False
    ext = _redir_ext_vars(body, hay)
    if not ext:
        return False
    for tm in _REDIR_TARGET_RE.finditer(hay):
        expr = next((g for g in tm.groups() if g), "")
        if not expr.strip():
            continue
        chain = _concat_chain_text(expr.strip(), hay, ext)
        if not _redir_sensitive_param_in_url(chain):
            continue
        if not re.search(r"\"\s*\+|\.\s*format\s*\(|\.\s*append\s*\(|"
                         r"\+\s*\"", chain):
            continue
        if not (set(re.findall(r"\b[A-Za-z_]\w*\b", chain)) & ext
                or _REDIR_EXT_READ_RE.search(chain)):
            continue
        return True
    return False


_REDIR_SAFE_PREFIX_RE = re.compile(r"^/(?!/)[A-Za-z0-9_.-]+/")


def _redir_argument_text(text: str, open_idx: int) -> str | None:
    """M535：从 `(` 处引号/转义/括号感知地取配平实参（字符串内括号不算）。"""
    depth = 0
    quote = ""
    esc = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
    return None


def _redir_split_args(args: str) -> list[str]:
    """M535：按顶层逗号拆实参（字符串内逗号与嵌套括号不算分隔符）。"""
    out: list[str] = []
    buf: list[str] = []
    depth = 0
    quote = ""
    esc = False
    for ch in args:
        if quote:
            buf.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        out.append("".join(buf).strip())
    return out


def _redir_target_is_constant_or_same_origin(expr: str) -> bool:
    """M535：跳转目标是否纯字面量，或 M337a 的同源固定前缀 + 拼接。"""
    e = (expr or "").strip()
    if not e:
        return False
    if re.fullmatch(r'"(?:\\.|[^"\\])*"', e):
        return True
    m = re.match(r'"([^"\n]*)"\s*(?:\+|\.\s*concat\s*\()', e)
    return bool(m and _REDIR_SAFE_PREFIX_RE.match(m.group(1)))


def _redir_dynamic_assigned_target(body: str) -> bool:
    """M535：变量先赋动态 redirect 目标、随后被原样 return 的形态。

    必须绑定左值：`String v = "redirect:" + next; return v;` 才算；
    被无条件常量覆盖、只被 lambda/日志引用、`if (next == "redirect:" + ...)`
    的比较都不算。字符串与字符字面量先等长掩码（`"url = {}"` 不是赋值），
    条件分支里的常量覆盖（`if (safe) v = "/home";`）也不杀死动态路径。
    """
    from core.slicer.ir import _mask_strings
    mask = _mask_strings(body)
    if len(mask) != len(body):
        return False                    # 掩盖必须保长，否则保守不豁免
    depths = [0] * (len(mask) + 1)
    depth = 0
    for i, ch in enumerate(mask):
        depths[i] = depth
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
    depths[len(mask)] = depth
    lambda_spans: list[tuple[int, int]] = []
    for lm in re.finditer(r"->\s*\{", mask):
        begin = lm.end() - 1
        nested = 0
        for j in range(begin, len(mask)):
            if mask[j] == "{":
                nested += 1
            elif mask[j] == "}":
                nested -= 1
                if nested == 0:
                    lambda_spans.append((begin, j))
                    break
    for m in re.finditer(
            r'"redirect:([^"\n]*)"\s*(?:\+|\.\s*concat\s*\()', body):
        if _REDIR_SAFE_PREFIX_RE.match(m.group(1)):
            continue
        before = mask[:m.start()]
        am = re.search(r"(?<![=!<>])=(?!=)\s*$", before)
        if not am:
            continue
        lhs = before[:am.start()]
        vm = re.search(r"([A-Za-z_]\w*)\s*$", lhs)
        if not vm:
            continue
        var = vm.group(1)
        if re.search(r"(?<![=!<>])=(?!=)\s*$", lhs[:vm.start()]):
            continue                    # 链式赋值（a = b = ...）不证明归属
        assign_pos = vm.start()
        dyn_depth = depths[assign_pos]
        for rm in re.finditer(rf"\breturn\s+{re.escape(var)}\s*;", mask):
            if rm.start() <= am.end():
                continue
            if any(lo <= rm.start() <= hi for lo, hi in lambda_spans):
                continue                # lambda 里的 return 不是外层返回
            killed = False
            for a2 in re.finditer(
                    rf"(?<![A-Za-z0-9_]){re.escape(var)}\s*(?<![=!<>])=(?!=)",
                    mask[assign_pos + len(var):rm.start()]):
                pos2 = assign_pos + len(var) + a2.start()
                if depths[pos2] > dyn_depth:
                    continue            # 分支内覆盖：另一条路径仍返回动态值
                # 只看**当前简单语句**的前缀（最近的分号/花括号之后），
                # 同一物理行里更早的 if 不能把无条件覆盖误判成条件覆盖。
                stmt_start = max(
                    mask.rfind(";", 0, pos2),
                    mask.rfind("{", 0, pos2),
                    mask.rfind("}", 0, pos2),
                ) + 1
                prefix = mask[stmt_start:pos2]
                if (depths[pos2] == dyn_depth
                        and re.search(r"\b(?:if|else|for|while|switch|"
                                      r"case|catch)\b", prefix)):
                    continue            # 无花括号的同行条件覆盖
                killed = True
                break
            if not killed:
                return True
    return False


def _has_dynamic_redir_sink(body: str) -> bool:
    """M535：入口体里是否另有非常量的 Location 下发目标。

    只用于常量早退的守卫：同一方法里既有 `return "redirect:/home"` 这样的
    编译期常量、又有 `return "redirect:" + next` 这样的动态分支时，不能因为
    看到一处常量就把整个方法判 False（会掩盖真漏洞）。
    M337a 的「同源固定前缀 + 变量」不算动态；纯字面量也不算。
    """
    # Spring 视图前缀：return "redirect:" + x / ModelAndView("redirect:" + x)
    # 以及等价的 `.concat(x)` 拼接（不能只认加号）。
    for m in re.finditer(
            r'(?:return\s+"redirect:|new\s+(?:[\w.]*\.)?ModelAndView\s*'
            r'\(\s*"redirect:)([^"\n]*)"\s*(?:\+|\.\s*concat\s*\()', body):
        if not _REDIR_SAFE_PREFIX_RE.match(m.group(1)):
            return True
    # 先赋值再 return 的动态视图目标（必须绑定左值且确实被返回）
    if _redir_dynamic_assigned_target(body):
        return True
    # Location 下发 API：sendRedirect / new RedirectView
    for m in re.finditer(r'(?:\.\s*sendRedirect\s*\(|'
                         r'new\s+(?:[\w.]*\.)?RedirectView\s*\()', body):
        args = _redir_argument_text(body, m.end() - 1)
        if args is None:
            continue
        parts = _redir_split_args(args)
        if not parts or not _redir_target_is_constant_or_same_origin(parts[0]):
            return True
    # Location 响应头：setHeader/addHeader("Location", target)
    for m in re.finditer(r"\.\s*(?:setHeader|addHeader)\s*\(", body):
        args = _redir_argument_text(body, m.end() - 1)
        if args is None:
            continue
        parts = _redir_split_args(args)
        if len(parts) < 2 or not re.fullmatch(
                r'\s*"[Ll]ocation"\s*', parts[0]):
            continue
        if not _redir_target_is_constant_or_same_origin(parts[1]):
            return True
    return False


def redir_verdict(source: str) -> bool | None:
    if _looks_python(source):
        return _py_redir_verdict(source)
    body = entry_body(source)
    if not body:
        return None

    # M491：Location 头泄漏敏感凭据/CSRF token（CVE-2026-129873）。
    #
    # rebuild `FilePreviewer.ooPreview` 形态：
    #     previewUrl += CodecUtils.urlEncode(getFileFullUrl(src, user));
    #     response.sendRedirect(previewUrl);
    # 同文件 helper `getFileFullUrl` 里：
    #     String.format("/filex/download/%s?temp=%s&data=%s&_csrfToken=%s", …)
    # sink 与拼接都在 Hop helper 里，入口体只有一行委托 —— 旧判据只看
    # entry_body，连 sendRedirect 都看不到（返回 False）。
    #
    # 这是**独立于 host 可控性**的高信噪比分支：即使前缀/域名由服务端
    # 拼装（OnlyOffice 网关 / OAuth 回调 base），只要重定向 URL 由外部参数
    # 参与构造、且显式拼进了 `_csrfToken` / `access_token` 这类凭据参数，
    # 就是凭据随 Location 外发，判 True。
    # 放在「无 sink 早退」之前：sink 在可达 Hop helper 里时也要能命中。
    if _redir_sensitive_token_leak(body, source):
        return True

    # M383：形参类型底线 —— 全部形参都是 Boolean/数值/响应对象，且方法体
    # 不读 request.getParameter/getHeader/getQueryString 时，外部域名根本
    # 传不进来（paicoding 的 `autoBindZsxqUser(Boolean, HttpServletResponse)`）。
    # 先剥注解再找签名：`@RequestMapping("x")` 的括号会先被非贪婪正则吃掉。
    _body_noann = re.sub(r"@\w+(?:\s*\([^()]*\))?", "", body)
    _sig = re.search(r"\(\s*(.*?)\s*\)\s*(?:throws\s+[^{]+)?\{",
                     _body_noann, re.S)
    if _sig:
        _clean = _sig.group(1)
        _types = [p.strip().split()[0] for p in _clean.split(",") if p.strip()]
        _safe_types = {
            "Boolean", "boolean", "int", "Integer", "long", "Long",
            "short", "Short", "byte", "Byte", "double", "Double",
            "float", "Float", "char", "Character", "BigDecimal",
            "HttpServletResponse", "ServletResponse"}
        if (_types
                and all(t.split("<")[0] in _safe_types for t in _types)
                and not re.search(r"getParameter|getHeader|getQueryString",
                                  body)):
            return False

    has_location = bool(REDIR_LOCATION_SINK_RE.search(body))
    has_forward = bool(REDIR_FORWARD_ONLY_RE.search(body))

    # 只有 forward，没有任何下发 Location 的动作 → 不是开放重定向
    if has_forward and not has_location:
        return False
    if not has_location:
        # 入口体里既没有下发 Location 的 API，也没有任何**名字像跳转**的调用
        # （redirect / location / forward / dispatch 都没出现），
        # 那它就不是本类目的判定对象，判"无此漏洞"。
        #
        # 为什么要额外查名字：跳转可能被封装进 helper（`RedirectUtil.go(url)`），
        # 此时方法体里看不到 sink。只要出现了疑似跳转的标识符，就退回模型 ——
        # 沉默（看不到 sink）不等于确认（没有跳转），这条和框架装配同源。
        if re.search(r"(?:redirect|location|forward|dispatch)", body, re.I):
            return None
        return False

    # 目标地址是编译期常量（`return "redirect:/index"`）→ 没有可控输入，不是漏洞。
    # 这里必须放在拼接判断之前：常量字符串既"命中了 redirect: 前缀"又"没有拼接"，
    # 单看 sink 命中会直接判成为真。
    # M535：只有"没有其它动态目标"时才早退 —— 常量分支 + 动态分支并存时
    # 常量匹配会掩盖真漏洞（`if (...) return "redirect:/home"` + `redirect: + next`）。
    if (REDIR_CONST_TARGET_RE.search(body)
            and not _has_dynamic_redir_sink(body)):
        return False

    # 有 Location 下发，且经过白名单 → 安全
    if REDIR_WHITELIST_RE.search(body):
        return False
    # M432：目标来自内部仓储/服务查询（*Service/*Mapper/*Dao/*Repository），
    # 入口只拿主键标识、不读 request 参数 → 服务端内部资源查找跳转。
    if _redir_repo_sourced(body):
        return False
    # M468：目标委托给内部 service 构造，而切片证据证明该 URL 是
    # 「服务端配置服务取网关 + 订单主键」拼出来的（dax-pay EasyPay submit）。
    if _redir_config_url_assembled(_redir_redirect_targets(body), source):
        return False
    return True


# ---------------- ssrf ----------------
#
# 判定支点：请求由外部 URL 发起时，有没有在 **socket 层**对目标地址做校验。
#
# 为什么不能只看"有没有出现 URL / IP 白名单字面量"：
# SSRF 的绕过面太大（十进制 IP、DNS 重绑定、302 跳转、IPv6 映射、file:// 等），
# 字符串级校验看不出来是否充分。java-sec-code 的写法给出了唯一可靠的判据 ——
# 作者把校验实现在 `SecurityUtil.startSSRFHook()`，它挂的是
# `InetAddress` 层的钩子，所有 HTTP 客户端（URLConnection / HttpClient /
# okhttp / Jsoup / hutool / RestTemplate / ImageIO）都绕不过去。
#
# 实测该项目 16 条 ssrf 样本：hook 字段与真值 15/16 吻合，
# 唯一例外 SSRF.openStream 本身就是靶场标注有争议的一条（方法体无任何校验，
# 路由也不含 vuln/sec，真值来源与其他 15 条不同），且不在可判定样本内。
#
# 因此判据只有两条客观事实，与"用了哪个 HTTP 客户端"无关：
#   1) 本方法是否出现 SSRF hook 的启用
#   2) 是否只允许 http/https 协议（阻断 file:// 这条最常被利用的通道）
#
# 顺序：先看 hook（决定性），再看协议限制（仅当 hook 缺失时作为补充证据）。

SSRF_HOOK_RE = re.compile(
    r"startSSRFHook\s*\(|enableSSRFCheck\s*\(|SSRFProtect\w*\s*\.\s*enable|"
    r"installSSRF\w*\s*\(", re.I)
SSRF_SCHEME_RE = re.compile(
    r"SecurityUtil\s*\.\s*isHttp\s*\(|"
    r"\.\s*startsWith\s*\(\s*\"https?://[^\"]+\"|"      # 限定具体前缀，不能是裸协议名
    r"(?:URI|URL)\s*\.\s*getProtocol\s*\(\s*\)\s*\.\s*equalsIgnoreCase\s*\(", re.I)
# 裸协议前缀 `startsWith("http")` / `startsWith("https://")`：
#   "http" / "https" 只说明协议，`http://127.0.0.1` 照样通过 → 挡不住内网 SSRF
#   但 "https://example.com/" 这种带主机的前缀确实限定了目标 → 算有效防护
# 单独识别"形似校验、实则无效"的写法，避免把它当成安全证据。
SSRF_WEAK_SCHEME_RE = re.compile(
    r"\.\s*startsWith\s*\(\s*\"https?(:?//)?\"", re.I)
# 有外部 URL 参与请求发起 —— 没有这一条就不是本类目的判定对象。
#
# 最后一类是必须的：java-sec-code 的真实请求几乎都封装在
# `HttpUtils.URLConnection(url)` / `httpService.RequestHttp(url, headers)`
# 这样的工具/服务方法里，方法体只有一行转发。只匹配 `openConnection` 这类
# 底层 API 会把 16 条样本里的绝大部分判成"不是本类目对象"。
# 判据退一步用「把 URL 变量作为实参传给一个 Http* / *Service 方法」——
# 这个形态在 ssrf 语境下足够特异（传 URL 给方法，且方法名带 Http 语义）。
SSRF_SINK_RE = re.compile(
    r"\.\s*openConnection\s*\(|new\s+URL\s*\(|"
    r"\.\s*execute\s*\(\s*(?:new\s+)?Http\w*|\.\s*execute\s*\(\s*url|"
    r"HttpUtil\s*\.\s*(?:get|post|createGet|createPost)\s*\(|"
    r"Jsoup\s*\.\s*connect\s*\(|"
    r"restTemplate\s*\.\s*(?:getForObject|getForEntity|exchange|postForObject)\s*\(|"
    r"IOUtils\s*\.\s*(?:toByteArray|copy)\s*\(\s*(?:new\s+)?URL|"
    # 真 HTTP 客户端接收者把 url 变量交给任意方法 —— 强 sink
    # （M63 三分机制：客户端名词是"发请求"的接收者语义；Python
    # `requests.get(url)` 与 Java `httpUtil.get(url)` 都落这里）
    r"\b(?:requests|httpx|urlLib|httpClient|httpUtil|okhttp|webClient"
    r"|restTemplate|httpService)\w*\s*\.\s*\w+\s*\(\s*\w*url\w*")

# ---------------- 弱 sink：同一个方法名在不同上下文里含义相反 ----------------
#
#   ImageIO.read(x)   —— x 是 URL 才是 SSRF；x 是 File / InputStream 就是本地读图
#   .getInputStream() —— 接在 openConnection()/URL 后面才是网络请求；
#                        接在 MultipartFile 后面是读上传的文件
#
# 旧版把这两个直接写进 `SSRF_SINK_RE`（为 java-sec-code 的
# `URL u = new URL(url); ImageIO.read(u);` 加的），于是**任何文件上传接口**
# 都会被判成 SSRF。newbee-mall 实测：`/admin/upload/file` 与 `/admin/upload/files`
# 两条完全本地的图片上传被判 True —— 这是真实项目上才暴露的跨项目误报，
# 靶场永远测不出来（靶场里没人写上传）。
#
# 修法不是删 sink，而是要求"弱 sink 必须带 URL 旁证"：方法体里出现过
# `new URL(` / `openConnection()` / `URL` 变量声明，才认为这个 read 是网络读取。
# 这与记忆里"先看接收者，再看实参"是同一条：`ImageIO.read(...)` 离了 URL
# 什么都不是。
SSRF_WEAK_SINK_RE = re.compile(
    r"ImageIO\s*\.\s*read\s*\(|\.\s*getInputStream\s*\(\s*\)"
    # 对象存储的 openStream(bucketKey) 不是网络 URL 读取（Nubase/ragent 实测）。
    r"|\.\s*openStream\s*\("
    # 非 HTTP 客户端的 *Service/*Utils/*Request 接收者 + url 形参 —— **弱
    # sink**：`StringUtils.hasText(linkUrl)`（空值校验）、
    # `blogService.getBlogDetailBySubUrl(subUrl)`（DB 查询）都命中这个宽
    # 形态（My-Blog 实测两例）。弱 sink 必须带 URL 旁证才成立（铁律 5）。
    # 校验谓词在方法名层面排除（has/is/check/valid 前缀是谓词语义）。
    r"|\b\w*(?:Http|http|Service|Utils|Request)\w*\s*\.\s*"
    r"(?!has[A-Z]|is[A-Z]|check[A-Z]|validat|empty|blank|equals)"
    r"\w+\s*\(\s*\w*url\w*")
SSRF_URL_EVIDENCE_RE = re.compile(
    r"new\s+URL\s*\(|\.\s*openConnection\s*\(\s*\)|"
    r"\b(?:Http)?URLConnection\b|\bURL\s+[A-Za-z_]\w*\s*=")


# M407：Python HTTP 客户端本身就是强 sink —— 不论实参变量名是否含 url。
# 旧规则只认 `requests.get(url)` 这类"实参名带 url"的形态，于是
# `requests.get(f"{base_url}/v1")` 连 sink 都识别不到，规则直接退 None。
SSRF_PY_CLIENT_RE = re.compile(
    r"\b(?:requests|httpx|aiohttp)\s*\.\s*"
    r"(?:get|post|put|delete|head|patch|request|stream)\s*\(")


def _ssrf_sink_hit(body: str) -> bool:
    """本方法体里有没有**够格**的 SSRF sink（弱 sink 需带 URL 旁证）。"""
    if SSRF_SINK_RE.search(body):
        return True
    if SSRF_PY_CLIENT_RE.search(body):
        return True
    return bool(SSRF_WEAK_SINK_RE.search(body)
                and SSRF_URL_EVIDENCE_RE.search(body))


# Apache HttpClient 4.x 的**变量形态**：`HttpGet req = new HttpGet(url); client.execute(req);`
# 上面 `SSRF_SINK_RE` 的 `\.\s*execute\s*\(\s*(?:new\s+)?Http\w*` 只认内联写法
# `client.execute(new HttpGet(url))`。真实代码几乎都先声明变量，实参是小写
# 变量名，一个字符都对不上 —— 整条落到"不是本类目对象 → None"。
# micro_service_seclab 的 `/ssrf/four`（DefaultHttpClient）就是这样。
_HTTPCLIENT_REQ_RE = re.compile(
    r"new\s+Http(?:Get|Post|Put|Delete|Head|Patch|RequestBase)\s*\(\s*([^)]*)\)")


def _httpclient_sink_hit(body: str) -> bool:
    """是否存在「用外部值构造 HttpClient 请求并执行」的形态。

    只认构造实参**不是字面量**的写法：`new HttpGet("http://fixed/")` 目标
    写死在代码里，不是本类目的判定对象。这里不判防护，只判"有没有发起请求"。
    """
    if not re.search(r"\.\s*execute\s*\(", body):
        return False
    for m in _HTTPCLIENT_REQ_RE.finditer(body):
        arg = m.group(1).strip()
        if not arg or arg.startswith('"'):
            continue
        if re.fullmatch(r"[A-Za-z_]\w*", arg):
            return True
        if re.search(r"[A-Za-z_]\w*", _STR_LIT_RE.sub(" ", arg)):
            return True
    return False


# ---------------- M407：配置源 / 固定主机排除 ----------------
# 请求目标来自环境变量或配置（os.getenv / os.environ / settings.* /
# config.* / app.config.*），或主机部分被字面量锁死 —— 都不是 SSRF。
_CONFIG_READER_RE = re.compile(
    r"^(?:os\s*\.\s*getenv|os\s*\.\s*environ\s*\.\s*get|"
    r"os\s*\.\s*environ\s*\[|settings\s*(?:\.|\[)|"
    r"config\s*(?:\.|\[)|app\s*\.\s*config\s*(?:\.|\[))")
# 字面量协议 + 主机 + `/`：主机名后第一个 `/` 之前不含 `{`/变量拼接。
_FIXED_HOST_URL_RE = re.compile(r"^f?[\"']https?://[A-Za-z0-9._-]+/")
_RELATIVE_URL_RE = re.compile(r"^f?[\"']/")
_SSRF_URL_ARG_RES = (
    re.compile(r"(?:requests|httpx|aiohttp)\s*\.\s*"
               r"(?:get|post|put|delete|head|patch|request|stream)\s*"
               r"\(\s*([^,\n)]+)"),
    re.compile(r"urllib\s*\.\s*request\s*\.\s*(?:urlopen|urlretrieve)\s*"
               r"\(\s*([^,\n)]+)"),
    re.compile(r"\b(?:client|session)\s*\.\s*"
               r"(?:get|post|put|delete|head|patch|request)\s*"
               r"\(\s*([^,\n)]+)"),
)


def _config_rhs(rhs: str, source: str, body: str) -> bool:
    """赋值右值是否是环境变量/配置读取，或固定主机字面量。"""
    e = (rhs or "").strip()
    if not e:
        return False
    if _CONFIG_READER_RE.match(e) or _FIXED_HOST_URL_RE.match(e):
        return True
    # 一跳别名：u = base; base = os.getenv(...)
    am = re.fullmatch(r"[A-Za-z_]\w*", e)
    if am:
        rhs2 = _last_assign_rhs(body, am.group(0))
        if rhs2 and (_CONFIG_READER_RE.match(rhs2.strip())
                     or _FIXED_HOST_URL_RE.match(rhs2.strip())):
            return True
    # M428：配置变量 + 字面量路径（`audiourl = siliconflow_api_url + "/x"`）
    # 或 f"{config_var}/..." —— 前缀变量本身是配置即安全。
    _pref = (re.match(r"^([A-Za-z_]\w*)\s*\+", e)
             or re.match(r"^f?[\"']\{([A-Za-z_]\w*)\}", e))
    if _pref and _url_var_is_config(_pref.group(1), source, body, set()):
        return True
    return False


def _url_var_is_config(var: str, source: str, body: str,
                       params: set[str]) -> bool:
    """URL 变量是否由配置/环境变量/固定主机赋值（且不是入口形参）。"""
    if not re.fullmatch(r"[A-Za-z_]\w*", var or ""):
        return False
    if var in params:
        return False
    rhs = _last_assign_rhs(body, var)
    if rhs and _config_rhs(rhs, source, body):
        return True
    # M428：配置命名约定（*_api_url / *_api_base / *_base_url）在切片内
    # 无赋值时视为外部配置常量（dify-for-dsl 的 siliconflow_api_url /
    # video_api_base）；有赋值则仍走 _config_rhs 判定。
    if re.search(r"(?i)(?:api_url|api_base|base_url)$", var):
        if rhs is None and not re.search(
                rf"(?m)^\s*{re.escape(var)}\s*=", source):
            return True
    # M430：裸 `*url` 常量（切片外定义，如 giteeapiforall 的 `audiourl`）——
    # 无赋值、非形参，按配置常量处理。
    if re.search(r"(?i)(?:url|uri)$", var):
        if rhs is None and not re.search(
                rf"(?m)^\s*{re.escape(var)}\s*=", source):
            return True
    # 同文件顶部的全大写常量（M479：允许前导下划线，`_CONFIG_SERVICE_URL`
    # 是模块私有的配置常量，不是请求入参）
    if re.fullmatch(r"_?[A-Z][A-Z0-9_]*", var):
        cm = re.search(rf"(?m)^\s*{re.escape(var)}\s*=\s*([^\n]+)", source)
        if cm:
            return _config_rhs(cm.group(1), source, body)
        # M415：切片里看不到赋值（模块级常量在切片外 / 从其它文件 import，
        # 如 android-agent 的 `OLLAMA_URL = settings.ollama_base_url`）——
        # 全大写约定就是配置常量，按安全处理，避免把 Ollama 固定地址误报 SSRF。
        return True
    return False


def _ssrf_arg_safe(expr: str, source: str, body: str,
                   params: set[str]) -> bool:
    """URL 实参是否指向配置主机/固定主机（安全）；保守返回 False。"""
    e = (expr or "").strip()
    if not e:
        return False
    if _FIXED_HOST_URL_RE.match(e) or _CONFIG_READER_RE.match(e):
        return True
    m = re.match(r"^f?[\"']\{([A-Za-z_]\w*)\}", e)
    if m:
        return _url_var_is_config(m.group(1), source, body, params)
    m = re.match(r"^([A-Za-z_]\w*)\s*(?:\+|%|\.\s*format)", e)
    if m:
        return _url_var_is_config(m.group(1), source, body, params)
    if re.fullmatch(r"[A-Za-z_]\w*", e):
        return _url_var_is_config(e, source, body, params)
    return False


def ssrf_verdict(source: str) -> bool | None:
    body = entry_body(source)
    if not body:
        return None
    if not _ssrf_sink_hit(body) and not _httpclient_sink_hit(body):
        return None

    if SSRF_HOOK_RE.search(body):
        return False                   # socket 层校验已挂上
    if SSRF_SCHEME_RE.search(body):
        return False                   # 限定了具体协议+主机，或调用了专用校验

    # 只写了裸协议名的 startsWith：形似校验但挡不住内网地址，算裸漏洞
    if SSRF_WEAK_SCHEME_RE.search(body) and not SSRF_SCHEME_RE.search(body):
        return True

    # 关键：出现了**我们不认识的**校验调用时，不能直接判漏洞。
    #
    # 早期版本这里直接 return True，在 java-sec-code 上 16/16 全对，
    # 但那是因为这个靶场只用 startSSRFHook 一种写法。真实项目各有各的
    # `UrlValidator` / `checkInternalIp` / 黑白名单，名字我们不可能穷举；
    # 一味判 True 就是"没见过的一律算漏洞"，换项目必然误报爆炸。
    #
    # 判断依据：入口里出现了针对 url 的校验性调用，且我们没识别出它的性质。
    # 这类样本退回 None，交给模型结合跨文件证据判断 —— 但**先自己去看一眼**
    # 实现体在不在切片里（见 `_ssrf_helper_nature`）。
    if _has_unknown_url_guard(body):
        nat = _ssrf_helper_nature(body, _sibling_methods(source))
        if nat is not None:
            return nat
        return None
    # M320/M407：请求目标来自配置/环境变量，或主机部分被固定域名锁死 ——
    # 都不是请求入参可控的 SSRF。
    _params = (_py_func_params(source) if _looks_python(source) else set())
    _url_args = [m.group(1).strip() for _r in _SSRF_URL_ARG_RES
                 for m in _r.finditer(body)]
    if _url_args and all(_ssrf_arg_safe(a, source, body, _params)
                         for a in _url_args):
        return False
    # httpx/requests Client(base_url=配置)：相对路径请求的主机由配置锁死，
    # 入口形参只能改路径/查询串（ai-agent-platform 的 enqueue_message 形态）。
    _cfg_base = False
    _client_names: set[str] = set()
    for _cm in re.finditer(
            r"(?:httpx|requests)\s*\.\s*(?:AsyncClient|Client|Session)\s*\(",
            body):
        _seg = body[_cm.end():_cm.end() + 400]
        _bm = re.search(r"base_url\s*=\s*([^,)\n]+)", _seg)
        if _bm and _config_rhs(_bm.group(1), source, body):
            _cfg_base = True
        _am = re.search(r"\bas\s+([A-Za-z_]\w*)", _seg[:300])
        if _am:
            _client_names.add(_am.group(1))
    if _cfg_base and _client_names:
        _crx = re.compile(
            r"\b(?:" + "|".join(re.escape(n) for n in _client_names)
            + r")\s*\.\s*(?:get|post|put|delete|head|patch|request)\s*"
              r"\(\s*([^,\n)]+)")
        _url_args += [m.group(1).strip() for m in _crx.finditer(body)]
    if (_cfg_base and _url_args
            and all(_RELATIVE_URL_RE.match(a) for a in _url_args)):
        return False
    # Java：URL 变量由配置读取器赋值（SpringUtil.getProperty / Environment /
    # @Value / properties.get*），同样不是请求入参 —— qKnow 的 flow.url 形态。
    _cfg_assign = re.search(
        r"\b(\w+)\s*=\s*(?:SpringUtil\s*\.\s*getProperty|"
        r"environment\s*\.\s*getProperty|properties\s*\.\s*get\w*|"
        r"\w+Properties\s*\.\s*get\w*)\s*\(", body)
    if _cfg_assign and not re.search(
            rf"\b{re.escape(_cfg_assign.group(1))}\s*=\s*[^;]*"
            rf"(?:request|getParameter|@RequestParam)", body):
        return False
    return True


# SSRF 的黑白名单之争，在实现体里有**语法级**的区别，不需要语义推断：
#
#   白名单（值集合）      `url_list.contains(host)` / `WHITE.contains(domain)`
#                        → 把 host 拿去和一组字符串比对，不在集合里就拒
#   黑名单（文本形态）    `Pattern.compile("^(127\\.0\\.0\\.1)|(localhost)|...")`
#                        `matcher.find()` / `matches()`
#                        → 拦的是"像内网地址的字符串"，可被 0x7f.1 / 十进制 IP /
#                          短域名 / DNS 重绑定绕过（Hello-Java-Sec 的
#                          `URLConnection2` 与 `URLConnection3` 就是这对样本）
#
# 判据因此很干脆：读到的实现里**有没有一份字符串集合 + contains/indexOf**。
# 有 → 值级白名单 → safe。只有正则匹配 → 黑名单 → vuln（这条能判 True，
# 与 cmdi/pathtraver 不同：那边"够不够严"是开放问题；这边**正则匹配 IP 段
# 必然可绕**是有确定答案的，靶场也给出了 vul/safe 对照样本）。
_SSRF_HELPER_ALLOW_RE = re.compile(
    r"\b\w*(?:list|set|map|white|allow|permit|domain|hosts?|urls?|trusted)\w*"
    r"\s*\.\s*(?:contains|indexOf)\s*\(\s*\w+\s*\)|"
    r"\.\s*add\s*\(\s*\"[^\"]+\"\s*\)\s*;?", re.I)
_SSRF_HELPER_DENY_RE = re.compile(
    r"Pattern\s*\.\s*compile\s*\(|"
    r"\.\s*matcher\s*\(|"
    r"\.\s*matches\s*\(\s*\"[^\"]*[\\(\[\|]", re.I)


def _ssrf_helper_nature(body: str, sib: str) -> bool | None:
    """入口调了认不出的 URL 校验，去辅助段读实现体判性质。

    返回 False=safe（值级域名白名单）、None=规则不该下结论。

    **不敢返回 True**，和 `_helper_guard_nature()` 同理，虽然理由不同：

    我一度认为"用正则匹配 IP 段拦内网一定可绕"是确定命题，据此判 True。
    Hello-Java-Sec 立刻给出反例 —— 同一个 `Security.isIntranet(ip)`：

        URLConnection2      if (isIntranet(urltoIp(url)))  → 真值 vul（标"绕过"）
        HTTPURLConnection   ip = urltoIp(url); if (isIntranet(ip)) → 真值 safe

    两条调的是同一个函数、同一个参数来源，只是内联还是先赋中间变量，
    作者一处标 vul 一处标 safe。这说明真值口径本身不是"这个校验够不够严"，
    还掺了别的因素（样本想演示的是不同客户端/不同绕过姿势）。

    规则手里能核对的只有"拦的是值集合还是正则"，而这个事实**不足以**
    区分上面两条。那就只能是 None —— 拿到一个不能推出结论的事实，
    不能当成结论用（第 5 条）。

    能确认的只剩白名单：拦截的是 host 字符串集合（`list.contains(host)`），
    不在集合里直接拒 —— 这是"值的集合"，攻击者构造不出集合外的合法 host。
    """
    if not sib:
        return None
    names = {n for n in re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)
             if n not in {"if", "else", "while", "return", "new", "catch"}}
    if not names:
        return None
    hit_allow = False
    for name in names:
        for m in re.finditer(r"\b" + re.escape(name) + r"\s*\([^)]*\)\s*\{", sib):
            depth, end = 1, len(sib)
            for i in range(m.end(), len(sib)):
                if sib[i] == "{":
                    depth += 1
                elif sib[i] == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
            impl = sib[m.end(): end]
            if _SSRF_HELPER_ALLOW_RE.search(impl) and \
                    not _SSRF_HELPER_DENY_RE.search(impl):
                hit_allow = True
    return False if hit_allow else None


# 可能承载"URL 合法性校验"的调用形态。命中即认为存在未识别的防护。
# 判据刻意宽：宁可多退回模型，也不要在不认识的代码上武断判漏洞。
_URL_GUARD_HINT_RE = re.compile(
    r"\b(?:if|while)\s*\([^)]*\b\w*url\w*\b[^)]*\)|"          # if (url ...) / if (!check(url))
    r"\b\w*(?:valid|check|verify|allow|safe|filter|whitelist|blacklist|"
    r"isInternal|isPrivate|isLocal|isHttp|isValid|deny|forbid|restrict)\w*\s*\(",
    re.I)


def _has_unknown_url_guard(body: str) -> bool:
    """入口里出现了针对 url 的校验性调用，且不是我们认识的那几种写法。"""
    for m in _URL_GUARD_HINT_RE.finditer(body):
        seg = m.group(0)
        if SSRF_HOOK_RE.search(seg) or SSRF_SCHEME_RE.search(seg):
            continue
        return True
    return False


# ---------------- cmdi（命令注入） ----------------
#
# 判据只有两个支点，都不需要语义推断：
#   1) 有没有把可控值送进"能执行命令"的 API
#   2) 送进去的值是否被**白名单枚举**限死
#
# 关键区分（这决定规则能不能上真实项目）：
#   `Security.checkOs(cmd)` 返回 `contains("|") || contains(";") || ...` 时，
#   Controller 里写的是 `if (!Security.checkOs(filepath)) { 执行 }`，
#   看起来"不通过就拦住了"，可函数名是 checkXxx、调用形态和真正的白名单
#   一模一样。这类**黑名单**天然可绕（换行、$()、反引号），不是防护。
#   所以判据必须看"拦住的是不是**值的集合**"，而不是"有没有调用校验函数"。
#
# 另有两个"无注入面"的可核对事实：
#   - 实参是纯字符串常量（无变量、无拼接）→ 攻击者影响不到命令
#   - 形参是整型 → 绑定阶段就被解析成数字，字符串拼接无从发生
CMDI_SINK_RE = re.compile(
    r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|"
    r"\bnew\s+(?:ProcessBuilder|Invoker)\s*\(|"
    r"\.\s*command\s*\(|"
    # M156：只认 Runtime/System 的本地库加载。裸 .load( 会把
    # appService.load(appId) 当成 Runtime.load —— Apollo 实测 2 条假阳。
    r"\b(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)|System|Runtime"
    r"|rt|runtime)\s*\.\s*load(?:Library)?\s*\(|"
    r"ProcessImpl\s*\.\s*start\s*\(|"
    r"\bmethod\s*\.\s*invoke\s*\(|"
    r"ProcessUtils|CommandLine\s*\.\s*parse", re.I)
# 形参级白名单：`if (!commands.contains(command)) return/throw;`
# 与 spel 的判据同构 —— 拒绝路径才是防护，允许路径不是。
#
# 正则细节（踩过）：`[\w.]+` 是**贪婪**的，会把 `commands` 整串吃掉，
# 后面的 `(?:white|safe|...|command)` 就无从匹配 —— 变量名本身就带关键字时
# 反而永远匹配不上。必须写成「关键字可出现在标识符任意位置」的形态：
#   标识符 = \w* KEY \w*      且整体不跨 `.`（点号是成员访问，不是名字的一部分）
_IDENT_WITH = r"\b\w*{kw}\w*\b"
_CMDI_WL_KEY = r"(?:white|safe|allow|permit|legal|valid|command|list|set|dic|map|pool|range)"

CMDI_WHITELIST_RE = re.compile(
    # if (!commands.contains(command))
    r"if\s*\(\s*!\s*" + _IDENT_WITH.format(kw=_CMDI_WL_KEY) + r"\s*\.\s*contains\s*\(|"
    # if (commands.contains(command) == false)
    r"if\s*\(\s*" + _IDENT_WITH.format(kw=_CMDI_WL_KEY) + r"\s*\.\s*"
    r"contains\s*\([^)]*\)\s*==\s*false|"
    # if (WHITE_LIST.indexOf(cmd) < 0)  /  if (safeList.indexOf(cmd) == -1)
    r"if\s*\(\s*" + _IDENT_WITH.format(kw=_CMDI_WL_KEY) + r"\s*\.\s*"
    r"indexOf\s*\([^)]*\)\s*(?:<|==)\s*0\s*\)|"
    # cmd.matches("ls|pwd|cat")：正则本身就是全串匹配的全集白名单
    r"\.\s*(?:matches|equalsIgnoreCase)\s*\(\s*\"[\w|\-. ]+\"\s*\)", re.I)
# 值的枚举定义（`commands.add("ls")` / `Arrays.asList("ls","pwd")`）
CMDI_ENUM_RE = re.compile(
    r"\b\w*(?:white|safe|allow|permit|legal|valid|command|list|set)\w*\s*\.\s*"
    r"(?:add|put|of)\s*\(\s*\"|"
    r"\b[A-Za-z_]\w*\s*=\s*\"[\w\-.]+\"\s*;\s*\n\s*[A-Za-z_]\w*\s*\.\s*add\s*\(|"
    r"Arrays\s*\.\s*asList\s*\(\s*\"", re.I)
# 拼接/传参形态：`exec("ls -l " + x)` 或 `exec(x)`
_CONCAT_HINT_RE = re.compile(r"\"[^\"]*\"\s*\+|\+\s*[A-Za-z_]\w*")


def _param_types(sig: str) -> dict[str, str]:
    """从签名里取 {形参名: 类型}，用于判"数字类型无注入面"。"""
    out: dict[str, str] = {}
    sig = re.sub(r"@\w+\s*(?:\([^)]*\))?", " ", sig)
    for typ, name in _PARAM_SEG_RE.findall(sig):
        out[name] = typ
    return out


def _first_arg(call: str) -> str:
    """从 `名字(...)` 里取出第一个实参（括号平衡），取不到就返回空串。

    直接 `call[call.find("(") + 1:]` 会把后面的 `));\\n return;\\n}` 一起带上，
    导致"实参里有没有字母"的判定被返回值/后续语句污染。
    """
    args = _all_args(call)
    return args[0] if args else ""


def _all_args(call: str) -> list[str]:
    """从 `名字(...)` 里取出**全部**顶层实参（括号平衡、逗号分割）。

    为什么不能只用第一个：`method.invoke(null, new String[]{payload}, ...)`、
    `ProcessBuilder(Arrays.asList("sh","-c", cmd))` 这类调用，污点在第 2 个
    实参甚至嵌套数组里。只看第一个会把 `null` 当成"实参是常量"，
    于是反序列化/反射执行这条真漏洞被判成安全（JavaSecLab 的 vul3 实测）。

    起点必须是**最后一个** `名字` 后面的 `(`，因为正则可能从链式调用的
    开头开始匹配：`Runtime.getRuntime().exec("/bin/ping")` 的第一个 `(` 属于
    `getRuntime()`，从那里切会把整个调用当成空实参。
    """
    # 取最后一个 `标识符(` 的位置
    last = None
    for m in re.finditer(r"([A-Za-z_]\w*)\s*\(", call):
        last = m
    i = last.end() - 1 if last else call.find("(")
    if i < 0:
        return []
    out: list[str] = []
    depth, start = 1, i + 1
    for j in range(start, len(call)):
        ch = call[j]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                out.append(call[start:j])
                return [a for a in out if a.strip()]
        elif ch == "," and depth == 1:
            out.append(call[start:j])
            start = j + 1
    out.append(call[start:start + 200])
    return [a for a in out if a.strip()]


def _args_all_numeric(args: str, types: dict[str, str]) -> bool:
    """实参全是整型形参/数字字面量 → 绑定阶段就已定型，不可能拼接出语法。

    必须剥掉「把数字转成字符串」的转换调用再取标识符，否则
    `exec(Integer.toString(n))` 会把 `Integer`/`toString` 当成两个未知变量，
    判成"有注入面"。转换函数本身不引入可控字符，不是污点来源。
    """
    if not args or not args.strip():
        return False
    # 剥掉数字→字符串的转换包装（保留里面的表达式）
    txt = args
    for _ in range(3):  # 允许一层套一层
        new = re.sub(r"\b(?:Integer|Long|Short|Byte|String|Objects)\s*\.\s*"
                     r"(?:toString|valueOf|toHexString)\s*\(([^()]*)\)", r" \1 ", txt)
        if new == txt:
            break
        txt = new
    # 再剥掉 new String(...) / String.format(...) 这类不改字符集的包装
    txt = re.sub(r"\bnew\s+String\s*\(([^()]*)\)", r" \1 ", txt)
    idents = re.findall(r"\b[A-Za-z_]\w*\b", txt)
    if not idents:
        return bool(re.fullmatch(r"[\s\d+\-*/()\.,]+", txt))
    return all(types.get(i) in _NUMERIC_TYPE_SET for i in idents)


_NUMERIC_TYPE_SET = {"int", "Integer", "long", "Long", "short", "Short",
                     "byte", "Byte", "BigInteger", "BigDecimal"}


def cmdi_verdict(source: str) -> bool | None:
    body = entry_body(source)
    if not body:
        return None
    m = CMDI_SINK_RE.search(body)
    if not m:
        return None

    # 1b) M479：无参入口 + 不读请求 + 唯一 sink 是 `method.invoke(...)` ——
    # 这是反射调用（如 open-wes 的字典枚举扫描器），拿不到用户输入，也不
    # 是命令执行。JavaSecLab vul3 的 `method.invoke(null, new String[]{payload},
    # …)` 有形参，仍按命令注入判 True。
    _sink_hits = list(CMDI_SINK_RE.finditer(body))
    _types0 = _param_types(_entry_signature(body))
    if (_sink_hits and not _types0
            and not _REQUEST_READ_RE.search(body)
            and all(re.match(r"method\s*\.\s*invoke\s*\(",
                             body[h.start():h.start() + 60])
                    for h in _sink_hits)):
        return False

    # 1) 数字类型形参：exec(n) / load(id) 都没有注入面
    #    看**全部**实参而不是第一个 —— `method.invoke(null, new String[]{payload})`
    #    的污点在第 2 个实参上，只看第一个会把 `null` 当成"实参是常量"。
    types = _param_types(_entry_signature(body))
    call = body[m.start(): m.start() + 400]
    arg_list = _all_args(call)
    arg_text = ",".join(arg_list)
    if arg_list and all(_args_all_numeric(a, types) for a in arg_list) and \
            not re.search(r"\"[^\"]*\"\s*\+", arg_text):
        return False

    # 2) 实参是纯常量（没有 + 拼接、没有任何变量）→ 命令固定，不是注入
    #    判"有没有变量"必须先剥掉字符串字面量：`"/bin/ping -c1 127.0.0.1"`
    #    里面的 `bin`/`ping`/`c1` 会被 `[A-Za-z_]\w*` 当成三个变量，
    #    于是常量命令判不出安全（实测把冒烟 [19] 的"常量命令"打回 True）。
    def _has_var_arg(a: str) -> bool:
        stripped = _STR_LIT_RE.sub(" ", a)
        for tok in re.findall(r"[A-Za-z_]\w*", stripped):
            if tok in ("null", "true", "false"):
                continue
            return True
        return False

    if arg_list and not any(_has_var_arg(a) for a in arg_list) \
            and not _CONCAT_HINT_RE.search(call) and not re.search(
                r"exec\s*\(\s*[A-Za-z_]\w*\s*\)", body):
        if re.search(r"exec\s*\(\s*\"[^\"]*\"\s*\)|"
                     r"load\s*\(\s*\"[^\"]*\"\s*\)", body):
            return False

    # 3) 值级白名单 + 阻断
    #    枚举定义可能在**跨文件辅助段**里（`SecurityUtil.checkOs` 的
    #    whitelist 定义），所以两处都要看。只看入口体会把真白名单判成"未知防护"。
    sib = _sibling_methods(source)
    if _guard_blocks(body, CMDI_WHITELIST_RE) and \
            (CMDI_ENUM_RE.search(body) or CMDI_ENUM_RE.search(sib)):
        return False
    # 3b) 入口体里没有可识别的白名单形态，但调了一个 checkXxx，
    #     而它的实现体就在辅助段里且是值级白名单 —— 同样构成防护。
    #     （`if (!SecurityUtil.isAllowed(cmd))` 这种名字不带 command/list，
    #      第 3 步的正则匹配不到，只有读到实现体才知道它拦的是值的集合。）
    #     注意：这里**只采纳 False**。读到黑名单不代表一定可绕，见
    #     `_helper_guard_nature()` 的 docstring。
    if sib and _helper_guard_nature(body, sib) is False:
        return False

    # 4) 有校验调用但我们认不出的性质 —— 退回模型（黑名单 vs 白名单分不清）
    if _has_unknown_input_guard(body):
        return None
    if _guard_blocks(body, CMDI_WHITELIST_RE):
        # 白名单形态但没看到枚举定义（可能在跨文件段），仍按防护计
        return False
    return True


# 辅助方法体里出现这些 → 拦截的是"值的集合"，是真白名单
# 注意：`X.contains(s)` 与 `content.contains(s)` 长得一样，区别只在**接收者**
# 是不是一个枚举容器。只看 `.contains(\w+)` 会把
#   for (String s : black_list) { if (content.contains(s)) ...
# 这种黑名单循环判成白名单（实测：checkOs 被误判）。所以：
#   黑名单判据优先（`contains("字面量")` / 遍历黑名单数组）
#   白名单判据要求接收者看起来是容器名（list/set/map/白名单…）或显式枚举
#
# `switch(x)` 曾经也算白名单证据 —— **删掉了**。它只要出现在文件任何地方
# 就命中，而同文件里往往并排放着别的路由方法（`switch(actionCode)` 之类），
# 于是"当前入口调的命令执行"被判成"有白名单"。这类污染产出的是 False，
# 也就是把真漏洞静默放过，比误报危险。要认 switch 就必须确认它包着
# **被校验的那个变量**，而那需要类型推断，规则手里没有。
_HELPER_ALLOW_RE = re.compile(
    r"\b\w*(?:white|allow|permit|legal|valid|safe|list|set|map|pool|range|"
    r"commands?|allowed)\w*\s*\.\s*(?:contains|indexOf)\s*\(\s*\w+\s*\)", re.I)
# **字符集正则也是"值的集合"**，只是写法不同：
#
#     private static final Pattern FILTER_PATTERN =
#             Pattern.compile("^[a-zA-Z0-9_/\\.-]+$");
#     public static String cmdFilter(String input) {
#         if (!FILTER_PATTERN.matcher(input).matches()) return null;
#         return input;
#     }
#
# `Matcher.matches()` 是**全串**匹配（不是 find），配上一个
# `^...+$` 的字符集枚举，等价于"这个串的每个字符都必须在集合里" ——
# 和 `whitelist.contains(cmd)` 拦的是同一件事，只是粒度从"整值"降到"逐字符"。
# 空格、`;`、`|`、`&` 全部拒绝，命令拼接无从下手。
#
# 判据必须同时要求三件事，缺一不可：
#   ① `.matches(` 是**无参**调用（`matcher(x).matches()`），不是
#      `x.matches("regex")` —— 后者是另一种形态，先不管；
#   ② 能找到 `Pattern.compile("…")` 且模式是**锚定**的（`^` 开头或 `$` 结尾）；
#   ③ 模式主体只由字符集/量词构成，**不含 `.` 通配以外的"任意"**，
#      也不能含 `|` —— 有 `|` 就说明是"几个片段之一"，那退化成片段黑名单。
# ①②③ 都满足才认。少一条就不认（返回 None），不猜。
