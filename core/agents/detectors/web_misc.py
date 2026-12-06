"""M526：rule_detectors 拆分模块 `web_misc`（纯搬迁，判定逻辑未改）。

源区间：原 `core/agents/rule_detectors.py` L11418–L13905。跨模块调用由 facade 统一重绑定 globals，这里只导入**定义期**（装饰器/默认值/基类/类体/模块赋值）真正需要的早期符号。
"""
from __future__ import annotations

import re

from core.text_utils import strip_comments

# 条件表达式入口（if / require / assert / while）。
# 抽成顶层正则而不是函数内内联字面量 —— 内联会与顶层同名 pattern 冲突，
# 被正则卫生审计记成"内联遮蔽"（M95 实测）。
_SOL_COND_EXPR_RE = re.compile(r"\b(?:if|require|assert|while)\s*\(")


def _sol_identity_alias_check(func_src: str) -> bool:
    """身份**别名**形态的身份校验（M95）。

    OpenZeppelin Ownable2Step 的标准写法：
        address sender = _msgSender();
        if (pendingOwner() != sender) { revert OwnableUnauthorizedAccount(sender); }
        _transferOwnership(sender);

    身份先落到局部变量上、再参与比较。`_SOLIDITY_MSGSENDER_CHECK_RE` 只认
    `msg.sender` 字面，看不见这条路径 —— 于是把 OZ 的核心安全合约判成
    "缺访问控制"，方向完全反了。

    判据挂机制：局部变量被赋值为**身份来源**，随后该变量出现在 require/
    assert/if 的比较式里，且条件不成立时中止。
    """
    for m in _SOL_IDENTITY_ALIAS_SRC_RE.finditer(func_src):
        var = m.group(1)
        pat = re.compile(rf"\b{re.escape(var)}\b")
        for im in _SOL_COND_EXPR_RE.finditer(func_src):
            close = _sol_match_paren(func_src, im.end() - 1)
            if close < 0:
                continue
            cond = func_src[im.end():close]
            if not pat.search(cond) or not re.search(r"==|!=", cond):
                continue
            tail = func_src[close + 1:]
            stripped = tail.lstrip()
            if stripped[:1] == "{":
                blk = _sol_block_body(stripped, 0)
                if blk and _sol_block_aborts(blk):
                    return True
            elif re.match(r"\s*(?:revert|throw|return)\b", tail):
                return True
        for rm in re.finditer(r"\b(?:require|assert)\s*\(", func_src):
            close = _sol_match_paren(func_src, rm.end() - 1)
            if close < 0:
                continue
            cond = func_src[rm.end():close]
            if pat.search(cond) and re.search(r"==|!=", cond):
                return True
    return False


def _sol_var_inspected_by_helper(body: str, pname: str) -> bool:
    """helper 体里是否**看过**这个 bool（哪怕处理方式不是 revert）。

    SWC-104 的危害是"失败被**静默忽略**"。把一个 bool 送进 if/require/assert
    条件、emit 实参或 return，说明调用方处理了它；只是处理策略不一定是退回。

    实测样本：OpenZeppelin `draft-ERC7579Utils._validateExecutionMode`：
        if (execType == EXECTYPE_DEFAULT) { Address.verifyCallResult(success, ...); }
        else if (execType == EXECTYPE_TRY) { if (!success) emit ERC7579TryExecuteFail(...); }
    TRY 模式的语义就是"失败不 revert、发事件交给上层"（ERC-7579 规范），
    判成"返回值被丢弃"属误报。
    """
    b = _sol_strip_noise(body)
    pat = re.compile(rf"\b{re.escape(pname)}\b")
    for m in _SOL_COND_EXPR_RE.finditer(b):
        close = _sol_match_paren(b, m.end() - 1)
        if close < 0:
            continue
        if pat.search(b[m.end():close]):
            return True
    if re.search(rf"\bemit\s+\w+\s*\([^;]*\b{re.escape(pname)}\b", b):
        return True
    if re.search(rf"\breturn\b[^;]*\b{re.escape(pname)}\b", b):
        return True
    return False


def _sol_handed_to_opaque(func_src: str, evidence: str, var: str) -> bool:
    """返回值变量是否被**交给实现体看不见的函数**（M95：证据不足 ⇒ 不下结论）。

    与 `_sol_value_consumed_by_helper` 的分工要分清：
      · `_sol_value_consumed_by_helper` 要求"**看见** helper 体，且它失败会
        中止（revert/require/assert）"—— 能证明 checked；
      · 本函数只要求"真的把变量递出去了，但看不到对方怎么处理"—— 只能证明
        **没有丢弃**（丢弃才是 SWC-104 的危害），不能证明 checked。

    OpenZeppelin 的 `Address.verifyCallResult(success, returndata)` 是前者，
    但 `Address.sol` 的实现体常常不在切片证据里（跨文件辅助段有预算上限），
    于是两种证明都拿不到。此时唯一诚实的结论是 None。
    """
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", func_src):
        fname = m.group(1)
        if fname in ("if", "for", "while", "require", "assert", "return"):
            continue
        args = _sol_parse_args(func_src, m.end() - 1)
        if not args:
            continue
        if not any(re.fullmatch(r"\s*" + re.escape(var) + r"\s*", a)
                   for a in args):
            continue
        if not _sol_find_func_body(evidence, fname):
            return True
    return False


def _sol_return_yields(text: str, var: str) -> bool:
    """函数是否把 var **作为返回值**交出去（显式 return 或元组元素）。"""
    for m in re.finditer(r"\breturn\b([^;]*);", text):
        expr = m.group(1).strip()
        if expr.startswith("(") and expr.endswith(")"):
            inner = expr[1:-1]
            depth = 0
            ok = True
            for c in inner:
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    depth -= 1
                    if depth < 0:
                        ok = False
                        break
            if ok and depth == 0:
                parts = _sol_split_top_commas(inner)
            else:
                parts = [expr]
        else:
            parts = [expr]
        for p in parts:
            if re.fullmatch(r"\s*" + re.escape(var) + r"\s*", p):
                return True
    return False


def solidity_unchecked_call_verdict(source: str) -> bool | None:
    """Solidity 未检查底层调用返回值（Module 30，smartbugs
    unchecked_low_level_calls 类目）。
    判据挂机制，**按调用点逐个判**（同一函数可能混合 checked/unchecked
    两个调用点——0x5249 的 transfer 正是这样，官方真值只标 unchecked
    那一行；任一调用点未检查即 True，全部检查完才 False）：
      · 内联消费 `if (x.call{...}(...))` / `require(x.send(...))` → checked；
      · 返回值赋给变量且该变量被 require/if/assert 消费 → checked；
      · 返回值**传给辅助函数**且该函数失败即中止 → checked（M54）；
      · 返回值被 **return 上交**给调用方 → checked（M54）；
      · 赋值但从不检查 / 裸调用（fire-and-forget）→ unchecked；
      · 没有底层调用 → None（不归本类目管）。
    """
    func_src, _mod_ev, func_ev = _split_sol_sections(source)
    sites = list(re.finditer(
        r"\.\s*call\s*(?:\{|\.|\()|\.\s*send\s*\(", func_src))
    if not sites:
        return None
    named = _sol_named_returns(func_src)
    any_unchecked = False
    any_opaque = False
    for m in sites:
        stmt_start = max(func_src.rfind(";", 0, m.start()),
                         func_src.rfind("{", 0, m.start()),
                         func_src.rfind("}", 0, m.start())) + 1
        end = func_src.find(";", m.start())
        stmt = func_src[stmt_start: end + 1 if end >= 0 else len(func_src)]
        # 行注释用**等长空白**替换（保偏移量）：语句头可能是注释
        # （TownCrier request 实测），直接 strip 会把 if 头顶进噪声。
        stmt = re.sub(r"//[^\n]*", lambda mm: " " * len(mm.group(0)), stmt)
        # M95：`return addr.call{...}(...)` —— 返回值被**直接上交**给调用方。
        #
        # OpenZeppelin `RelayedCall.relayCall` 就是这一形态：
        #   `return getRelayer(salt).call{value: value}(abi.encodePacked(...));`
        # 结果进的是函数的**命名返回值**，本单元没有任何"丢弃"行为 ——
        # SWC-104 的危害是"失败被静默忽略"，上交显然不是忽略。
        # 此前它落到"没有赋值目标 ⇒ 裸调用"的分支里被判 True。
        if re.match(r"\s*return\b", stmt):
            continue                                    # 上交 → checked
        # 内联消费的语义：调用点位于控制关键字（if/require/...）的**条件
        # 括号平衡区间内**才算被检查。`if (cond) owner.send(...)` 的调用
        # 是 if 的语句体，不在条件里 —— 未检查（finalize 实测判反教训）。
        in_cond = False
        cm2 = re.match(r"\s*(?:if|require|assert|while|for)\s*\(", stmt)
        if cm2:
            depth, j, cond_open = 0, cm2.end() - 1, None
            for j in range(cm2.end() - 1, len(stmt)):
                if stmt[j] == "(":
                    depth += 1
                elif stmt[j] == ")":
                    depth -= 1
                    if depth == 0:
                        cond_open = (cm2.end() - 1, j)
                        break
            if cond_open and cond_open[0] < (m.start() - stmt_start) < cond_open[1]:
                in_cond = True
        if in_cond:
            continue                                    # 条件内消费 → checked
        # 赋值形态 → 变量名被 require/if/assert 消费才算 checked。
        # 两种赋值形态都要认：
        #   `bool success = addr.call{...}("");`      —— 普通声明
        #   `(bool success, ) = addr.call{...}("");`   —— **元组解构**
        #     （OpenZeppelin Address.sendValue 的标准写法，Top200 靶场
        #      102 条误报实测全落在这个形态上）
        # 第三种：**元组赋给已有变量**（`(success, returnData) = call(...)`，
        # 目标是函数的命名返回值）—— 类型从命名返回值反查。
        # 用 search 而非 match：stmt 前面常有注释行（已替换成等长空白）
        # 与空行，match 锚定开头会漏掉整条赋值。
        cands: list[tuple[str, bool]] = []           # (变量名, 是否 bool)
        am = re.search(r"\(?\s*(?:bool|var)\s+(\w+)", stmt)
        if am:
            cands.append((am.group(1), True))
        else:
            tm = re.search(r"\(([^()]*)\)\s*=", stmt)
            if tm:
                for part in _sol_split_top_commas(tm.group(1)):
                    toks = re.findall(r"[A-Za-z_]\w*", part)
                    if not toks:
                        continue
                    last = toks[-1]
                    if len(toks) >= 2 and last not in _SOL_TYPE_WORDS:
                        cands.append((last, "bool" in named.get(last, "")))
                    elif last in named:
                        cands.append((last, "bool" in named.get(last, "")))
            else:
                sm = re.match(r"\s*([A-Za-z_]\w*)\s*=", stmt)
                if sm:
                    cands.append((sm.group(1),
                                  "bool" in named.get(sm.group(1), "")))
        for var, is_bool in cands:
            if not is_bool:
                continue
            if re.search(rf"(?:require|if|assert)\s*\([^;]*\b{var}\b",
                         func_src):
                continue                                # 同函数消费 → checked
            if _sol_value_consumed_by_helper(func_src, func_ev, var):
                continue                                # 跨函数消费 → checked
            if _sol_return_yields(func_src, var):
                continue                                # 上交调用方 → checked
            if var in named and "bool" in named.get(var, ""):
                continue                                # 命名返回值 → 上交
            # M95：把 success **交给实现体看不见的函数** ⇒ 证据不足。
            #
            # OpenZeppelin 的 `Address.verifyCallResult(success, returndata)`
            # 是标准消费点（失败即 revert），但 Address.sol 的**实现体**常常
            # 不在切片证据里（跨文件辅助段有预算）。此前这种情况既拿不到
            # "跨函数消费"的证据，又落进"丢弃"的结论 —— 把 3 个 OZ 核心
            # 合约（Governor.relay / TimelockController._execute /
            # GovernorTimelockAccess._executeOperations）判成漏洞。
            # 正确语义：**看不见证据就不下结论**（None），不硬判 True。
            if _sol_handed_to_opaque(func_src, func_ev, var):
                any_opaque = True
                break
            any_unchecked = True
            break
        else:
            if not cands:
                any_unchecked = True                    # 裸调用 → unchecked
    if any_unchecked:
        return True
    return None if any_opaque else False



# ---------------- M89：服务端模板注入（SSTI，第 24 类） ----------------
#
# 判据内核（挂机制不挂名字）：**模板源本身**是否由外部输入决定。
#
# 这一类最容易做歪的地方是把"模板里渲染了外部数据"当成漏洞 —— 那是所有
# 模板的正常用法。FREE 的两侧在这里分叉：
#
#   数据进模板（safe）：`ctx.put("username", username)` +
#                       `Velocity.evaluate(ctx, out, "t", "Hello, $username")`
#                       `render_template("a.html", name=name)`
#   → 用户输入落在**求值后的字符串值**里，模板语法层没有它。
#
#   模板源被污染（vul）：`"Hello, " + username`（拼进模板文本）
#                       `templateString.replace("<USERNAME>", username)`
#                       `render_template_string(request.args["t"])`
#   → 用户输入落在**模板语法**里，`#set($e=...)` / `${...}` 会被引擎执行。
#
# 只做确定性两档：认出模板源固定 → False；认出模板源含外部输入 → True；
# 其余（模板源来自文件/拼接链里有一条断链）→ None 退回模型。
_SSTI_SKIP_PARAM_TYPES = frozenset({
    "HttpServletRequest", "HttpServletResponse", "ServletRequest",
    "ServletResponse", "Model", "ModelMap", "HttpSession", "MultipartFile",
    "Principal", "BindingResult", "Locale", "UriComponentsBuilder",
})
# 请求读取（Java）—— 与 has_external_input 同口径
_SSTI_JAVA_REQ_RE = re.compile(
    r"request\s*\.\s*(?:getParameter|getHeader|getQueryString|getInputStream|"
    r"getReader|getCookies|getRequestURI)", re.I)
# Velocity：evaluate(ctx, out, tag, templateSource)
_SSTI_VELOCITY_RE = re.compile(r"\bVelocity\s*\.\s*evaluate\s*\(")
# FreeMarker：StringTemplateLoader.putTemplate(name, templateSource)
_SSTI_PUTTPL_RE = re.compile(r"\bputTemplate\s*\(")
# FreeMarker：new Template(name, new StringReader(templateSource), ...)
_SSTI_NEWTPL_RE = re.compile(r"\bnew\s+(?:[A-Za-z_]\w*\s*\.\s*)*Template\s*\(")
# Velocity merge：RuntimeServices.parse(reader, name) —— reader 里装着模板源
_SSTI_RT_PARSE_RE = re.compile(
    r"\b(?:[A-Za-z_]\w*[Rr]untimeServices|[Rr]untimeServices)\s*\.\s*parse\s*\(")
# Python：模板源入口（`render_template` 是固定文件，**不在此列**）
_SSTI_PY_RES: tuple[tuple[re.Pattern[str], bool], ...] = (
    (re.compile(r"\brender_template_string\s*\("), False),
    (re.compile(r"\b(?:jinja2\s*\.\s*)?Template\s*\("), True),
    (re.compile(r"\.\s*from_string\s*\("), True),
)


def _ssti_split_args(s: str) -> list[str]:
    """引号与括号感知的顶层逗号切分（注解里也可能带逗号）。"""
    out: list[str] = []
    buf: list[str] = []
    depth = 0
    quote = ""
    i = 0
    while i < len(s):
        c = s[i]
        if quote:
            buf.append(c)
            if c == "\\" and i + 1 < len(s):
                buf.append(s[i + 1])
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
            buf.append(c)
        elif c in "([{":
            depth += 1
            buf.append(c)
        elif c in ")]}":
            depth -= 1
            buf.append(c)
        elif c == "," and depth == 0:
            out.append("".join(buf))
            buf = []
        else:
            buf.append(c)
        i += 1
    if "".join(buf).strip():
        out.append("".join(buf))
    return [x.strip() for x in out]


def _ssti_call_args(text: str, open_idx: int) -> list[str]:
    """取 `text[open_idx]` 处 `(` 开始的实参列表（引号感知配平）。"""
    depth = 0
    quote = ""
    i = open_idx
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return _ssti_split_args(text[open_idx + 1:i])
        i += 1
    return []


def _ssti_java_params(source: str) -> set[str]:
    """Java 签名里的**字符串形参**（框架注入类型已排除）。

    入参必须是**完整切片源码**：`_entry_signature` 内部先截入口体再找签名，
    重复套用一次就会把签名当成"没有括号"而返回空集（实测症状：模板源
    认出来了但形参集为空，于是 `"Hello, " + username` 追不到外部输入，
    整批退成 None —— 静默漏报，不报错）。
    """
    sig = _entry_signature(source)
    if not sig:
        return set()
    out: set[str] = set()
    for a in _ssti_split_args(sig):
        a = re.sub(r"@\w+\s*(?:\((?:[^()]|\([^()]*\))*\))?", " ", a)
        toks = re.findall(r"[A-Za-z_]\w*", a)
        if len(toks) < 2:
            continue
        typ, name = toks[-2], toks[-1]
        if typ in _SSTI_SKIP_PARAM_TYPES or name in _SSTI_SKIP_PARAM_TYPES:
            continue
        out.add(name)
    return out


_SSTI_LITERAL_RE = re.compile(
    r"(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[A-Z][A-Z0-9_]*|-?\d+)"
    r"(?:\s*\+\s*(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|"
    r"[A-Z][A-Z0-9_]*|-?\d+))*\s*")


def _ssti_origin(expr: str, body: str, params: set[str],
                 depth: int = 0) -> bool | None:
    """模板源表达式的外部可控性：True 可控 / False 固定 / None 断链。"""
    if depth > 3:
        return None
    e = expr.strip().rstrip(";").strip()
    if not e:
        return None
    # 纯字面量/常量拼接 → 模板源固定
    if _SSTI_LITERAL_RE.fullmatch(e):
        return False
    if _SSTI_JAVA_REQ_RE.search(e):
        return True
    if params & set(re.findall(r"\b([A-Za-z_]\w*)\b", e)):
        return True
    var: str | None = None
    if re.fullmatch(r"[A-Za-z_]\w*", e):
        var = e
    else:
        # `x.toString()` / `x.replace(a,b)` / `String.valueOf(x)` /
        # `new StringReader(x)` —— 取被包/被调的那个载体变量
        mm = re.fullmatch(
            r"(?:String\s*\.\s*valueOf|new\s+StringReader|new\s+String|"
            r"StringBuilder)\s*\(\s*([A-Za-z_]\w*)\s*\)", e)
        if mm:
            var = mm.group(1)
        else:
            mm2 = re.match(r"([A-Za-z_]\w*)\s*\.\s*\w+\s*\(", e)
            if mm2:
                var = mm2.group(1)
    if var is None:
        return None
    rhs = _last_assign_rhs(body, var)
    if rhs is None:
        return None
    return _ssti_origin(rhs, body, params, depth + 1)


def _ssti_template_sources(body: str) -> list[str]:
    """全量提取"交给引擎当模板源"的实参表达式（Java 三种机制）。"""
    out: list[str] = []
    for m in _SSTI_VELOCITY_RE.finditer(body):
        args = _ssti_call_args(body, m.end() - 1)
        if len(args) >= 4:
            out.append(args[3])
    for m in _SSTI_PUTTPL_RE.finditer(body):
        args = _ssti_call_args(body, m.end() - 1)
        if len(args) >= 2:
            out.append(args[1])
    for m in _SSTI_NEWTPL_RE.finditer(body):
        for a in _ssti_call_args(body, m.end() - 1):
            if re.search(r"new\s+StringReader\s*\(", a):
                out.append(a)
    for m in _SSTI_RT_PARSE_RE.finditer(body):
        args = _ssti_call_args(body, m.end() - 1)
        if len(args) >= 1:
            out.append(args[0])
    return out


def _java_ssti_verdict(source: str) -> bool | None:
    body = entry_body(source)
    if not body:
        return None
    params = _ssti_java_params(source)
    srcs = _ssti_template_sources(body)
    if srcs:
        verdicts = [_ssti_origin(x, body, params) for x in srcs]
        if any(v is True for v in verdicts):
            return True
        if all(v is False for v in verdicts):
            return False
        return None
    # 没有显式模板引擎 API 时，才看「视图名注入」变体
    return _thymeleaf_viewname_verdict(source, body, params)


# ---- M103：Thymeleaf「视图名注入」变体（Spring MVC 专属机制） ----
#
#   @Controller                                  ← **不是** @RestController
#   public String vul1(@RequestParam String para) {
#       return "vul/ssti/" + para;                // 返回值被当成**视图名**解析
#   }
#
# M89 时期这条判不了：唯一的判别证据是类级注解，而**方法级切片里没有类级注解**
# （实测 HJS + JavaSecLab 共 17 个 SSTI 单元，`@Controller` 命中 0/17）。缺了它
# 就分不开 @Controller 与 @RestController —— HJS 自己摆着只差一个 `@ResponseBody`
# 的成对样本（fragmentVul / fragmentSafe），按"方法无 @ResponseBody"判会把所有
# REST 控制器的字符串拼接判成注入。
#
# M103 把这条证据补上了：切片器在头部写 `// Controller-Kind: @Controller`。
# 现在判据是三件可核对的事实缺一不可：
#   ① 头部写着 `@Controller`（不是 @RestController）；
#   ② 方法自身没有 `@ResponseBody`（有则返回值进响应体，不走视图解析）；
#   ③ `return "<字面量>" + <形参>`，且字面量不是 redirect:/forward:（那归 redir）。
# 误报闸：`if (white_list.contains(para))` 这类包含性白名单必须判 False。
_SSTI_CTRL_KIND_RE = re.compile(r"//\s*Controller-Kind:\s*@(\w+)")
_SSTI_THYMELEAF_RET_RE = re.compile(
    r"\breturn\s+(?:\"([^\"\n]*)\"|([A-Z][A-Z0-9_]*))\s*\+\s*"
    r"([A-Za-z_]\w*)\s*;")
_SSTI_VIEW_LITERAL_SKIP = ("redirect:", "forward:")


def _thymeleaf_viewname_verdict(source: str, body: str,
                                params: set[str]) -> bool | None:
    m = _SSTI_CTRL_KIND_RE.search(source)
    if not m:
        return None                      # 切片没有类级证据 → 不判（M89 的行为）
    if m.group(1) != "Controller":
        return False                     # @RestController：返回值是响应体，不是视图名
    if re.search(r"@ResponseBody\b", body):
        # 方法级 @ResponseBody 同样让返回值直接进响应体（HJS 的 fragmentSafe
        # 与 fragmentVul 只差这一个注解）→ 视图解析不发生 → 确定性 safe。
        return False
    if not re.search(r"\b(?:public|protected)\s+(?:static\s+)?String\s+\w+\s*\(",
                     body):
        return None                      # 返回类型不是 String → 不是视图名
    hits: list[str] = []
    for rm in _SSTI_THYMELEAF_RET_RE.finditer(body):
        lit = rm.group(1)
        var = rm.group(3)
        if lit is not None and lit.strip().lower().startswith(
                _SSTI_VIEW_LITERAL_SKIP):
            continue                     # redirect:/forward: 归 redir 类目
        if var not in params:
            continue
        hits.append(var)
    if not hits:
        # 返回值全是**纯字面量**（`return "vul/ssti/vul";`）→ 视图名固定，
        # 模板源是磁盘上的文件 → 确定性 safe。注意只认"return 里就是字面量"：
        # `String v = "x" + p; return v;` 的 return 是裸变量，这里**不判**
        # （间接可控的视图名看不见，宁可退 None 也不下 False）。
        _rets = re.findall(r"\breturn\s+([^;]+);", body)
        if _rets and all(re.fullmatch(r'\s*"[^"\n]*"\s*', r) for r in _rets):
            return False
        return None
    for var in hits:
        if not re.search(
                rf"if\s*\([^)]*\.\s*contains\s*\(\s*{re.escape(var)}\s*\)", body):
            return True                  # 有视图名拼接且无白名单 → 注入
    return False                         # 全部命中都被白名单挡住


# ---- M103 之后的取舍说明 ----
#
# M89 时这里写着"不判视图名注入"，理由是方法级切片里没有类级 @Controller 证据。
# M103 把这个证据补上了（切片器写 `// Controller-Kind:`），缺口已闭合 ——
# 但**没有证据时仍然不判**：合成夹具/旧切片没有这行头时 `_thymeleaf_viewname_verdict`
# 返回 None，行为与 M89 一致。这条"缺证据不下结论"的口径不能因为补了证据就丢。



def _py_ssti_verdict(source: str) -> bool | None:
    """Python：模板源是否来自外部输入。

    只认三种"把字符串当模板编译"的入口；`render_template("a.html", k=v)`
    是**固定文件 + 数据**，根本不在 sink 列表里（那是正常用法，不是注入）。
    `Template(` 的裸写形态只在源码里出现 `jinja2` 时才收 —— 否则
    `django.template.Template(`、`string.Template(` 之类会被误吞。
    """
    has_jinja = "jinja2" in source
    srcs: list[str] = []
    for rx, needs_jinja in _SSTI_PY_RES:
        if needs_jinja and not has_jinja:
            continue
        for m in rx.finditer(source):
            args = _ssti_call_args(source, m.end() - 1)
            if args:
                srcs.append(args[0])
    if not srcs:
        # 用了模板但**只走固定文件渲染**（`render_template("a.html", k=v)`）：
        # 模板源是磁盘上的文件，用户输入只落在 data 位 → 确定性 safe。
        # 与"根本不用模板"（None）区分开：后者不归本类目管。
        # 复用 xss 支已有的 `_PY_TPL_SAFE_RE`，不再内联同一 pattern
        # （内联会在正则卫生审计里被记成"遮蔽冲突"）。
        return False if _PY_TPL_SAFE_RE.search(source) else None
    verdicts = [_py_value_text_capable(x, source) for x in srcs]
    if any(v is True for v in verdicts):
        return True
    if verdicts and all(v is False for v in verdicts):
        return False
    return None


def ssti_verdict(source: str) -> bool | None:
    """服务端模板注入（M89，第 24 类）。True 有漏洞 / False 安全 / None 断链。"""
    if _looks_python(source):
        return _py_ssti_verdict(source)
    if _looks_solidity(source):
        return None
    return _java_ssti_verdict(source)


# ---------------- M105：HTTP 响应头注入（CWE-113，第 25 类） ----------------
#
# 机制：把外部可控字符串直接放进响应头 value，CR/LF 会被 HTTP 层解释成
# 新的响应头 / 响应体开头（响应拆分）。
#
# 判据只认两件**可逐字核对**的事实：
#   ① 有响应头下发（`response.setHeader` / `addHeader`）；
#   ② 该调用的 value 实参里**直接**出现请求读取或本函数裸形参。
#
# 剥掉"方法调用链"是这一步的关键：`file.getName()`、`data.length`、
# `realFilePath.getFileName().toString()` 这类**服务端对象取值**不含外部输入，
# 但把 `file`/`data` 当标识符会误判成形参。所以先删掉 `x.y(...)` 形态再取标识符。
_HDR_SINK_RE = re.compile(r"\.\s*(?:setHeader|addHeader)\s*\(", re.I)
# 清洗证据：CR/LF 过滤或编码包装。命中即算防护。
_HDR_SANITIZE_RE = re.compile(
    r"URLEncoder\s*\.\s*encode|safeHttpHeader|StringEscapeUtils"
    r"|ESAPI\s*\.\s*encoder|encodeForHeader"
    r"|replaceAll\s*\([^)]*\\[rn]|replace\s*\(\s*['\"]\\[rn]" r"|_\w*encode\w*\s*\(",
    re.I)
_HDR_MEMBER_CALL_RE = re.compile(r"\b[A-Za-z_]\w*\s*\.\s*\w+\s*\([^()]*\)")


def _hdr_value_idents(expr: str) -> set[str]:
    """value 表达式里的**裸标识符**（先把 `x.y(...)` 方法调用整段删掉）。"""
    stripped = expr
    for _ in range(3):                     # 链式 `a.b().c()` 删三轮足够
        new = _HDR_MEMBER_CALL_RE.sub(" ", stripped)
        if new == stripped:
            break
        stripped = new
    return set(re.findall(r"\b([A-Za-z_]\w*)\b", stripped))


def _hdr_guarded(body: str, var: str) -> bool:
    """该变量在 sink 之前是否被**会中止的校验调用**挡过（M105）。

    waynboot 实测形态：
        if (!FileUtils.checkAllowDownload(fileName)) {
            throw new BusinessException("文件名称(...)非法，不允许下载。");
        }
        …
        response.setHeader("Content-Disposition", "attachment;fileName=" + …)

    判据（挂机制）：`if (<否定式校验调用>)` 且条件为真时中止（throw/return/
    revert 或花括号块）。只认"条件里有对**同一变量**的校验调用"，不认可空 if。
    """
    for m in _IF_RE.finditer(body):
        close = _sol_match_paren(body, m.end() - 1)
        if close < 0:
            continue
        cond = body[m.end():close]
        if not re.search(rf"\b{re.escape(var)}\b", cond):
            continue
        if not re.search(r"!\s*[\w.]+\s*\(|\bcheck\w*\s*\(", cond, re.I):
            continue
        tail = body[close + 1:]
        stripped = tail.lstrip()
        if stripped[:1] == "{":
            blk = _sol_block_body(stripped, 0)
            if blk and _sol_block_aborts(blk):
                return True
        elif re.match(r"\s*(?:throw|return|revert)\b", tail):
            return True
    return False


def header_injection_verdict(source: str) -> bool | None:
    """HTTP 响应头注入（M105，第 25 类）。"""
    if _looks_python(source):
        return None                        # Python 侧暂无确定性判据（不硬判）
    if _looks_solidity(source):
        return None
    body = entry_body(source)
    if not body:
        return None
    params = set(_bare_params(_entry_signature(source)))
    seen = False
    for m in _HDR_SINK_RE.finditer(body):
        args = _ssti_call_args(body, m.end() - 1)
        if len(args) < 2:
            continue
        seen = True
        value = args[1]
        idents = _hdr_value_idents(value)
        tainted = bool(_REQUEST_READ_RE.search(value)) or bool(params & idents)
        if not tainted:
            continue
        if _HDR_SANITIZE_RE.search(value):
            continue                       # 已编码/已剥 CR LF → 该处安全
        # 前置守卫：同变量被"会中止的校验调用"挡过 → 该处安全
        if any(_hdr_guarded(body, p) for p in (params & idents)):
            continue
        return True
    return False if seen else None


# ---------------- M123：批量赋值（CWE-915，第 26 类） ----------------
#
# 机制：把**整个**请求体一次性灌进模型，攻击者顺手带上 `is_admin` / `role`
# 就把自己提权了。
#
# 判据三件事实缺一不可：
#   ① 有"整包灌入"的 sink（`Model(**request.json)` / `copyProperties(map, x)`）；
#   ② 灌入的**源**是请求数据（不是服务端常量）；
#   ③ 目标侧**有**权限字段且**没有**白名单/ignoreProperties 挡着。
#
# ③ 的"目标侧"只能从切片里能看到的线索判断：模型类定义（`is_admin = ...`）、
# 变量名（`user` / `admin` / `account`）、或显式出现在实参里的字典键。
# 看不见就退 None —— 不能因为"没看到 is_admin"就判安全。
_MASS_PY_SINK_RE = re.compile(
    r"\b(?:[A-Z]\w*|self\s*\.\s*\w+)\s*\(\s*\*\*\s*"
    r"(?:request\s*\.\s*(?:json|form|data|values|get_json\s*\(\s*\))"
    r"|request\.json|data|payload|params|kwargs)\b")
_MASS_PY_UPDATE_RE = re.compile(
    r"\.\s*__dict__\s*\.\s*update\s*\(\s*"
    r"(?:request\s*\.\s*(?:json|form|data|values)|data|payload|params)\b"
    r"|\.\s*update\s*\(\s*request\s*\.\s*(?:json|form|data|values)")
# M428：Django/SQLAlchemy 风格的 ORM 批量赋值。
_MASS_PY_ORM_RE = re.compile(
    r"\b[A-Z]\w*\s*\.\s*objects\s*\.\s*(?:create|update|get_or_create|"
    r"update_or_create)\s*\(\s*\*\*\s*"
    r"(?:request\s*\.\s*(?:json|form|data|values)|data|payload|params|kwargs)\b")
_MASS_JAVA_SINK_RE = re.compile(
    r"\bBeanUtils\s*\.\s*copyProperties\s*\(\s*([^,]+),\s*([^)]+)\)")
_MASS_PRIV_FIELDS = (
    "is_admin", "isadmin", "is_superuser", "issuperuser", "is_staff",
    "isstaff", "role", "roles", "permission", "permissions", "balance",
    "wallet", "owner_id", "ownerid", "user_id", "userid", "tenant",
)
_MASS_WHITELIST_RE = re.compile(
    r"ignoreProperties\s*\(|ignore_properties|allow_?list|ALLOWED_?\w*"
    r"|whitelist|\bexclude\s*=|\bonly\s*=\s*\(|fields\s*=\s*\[")
_MASS_TARGET_HINT_RE = re.compile(
    r"\b(?:user|account|admin|member|profile|staff|role)\b", re.I)
# 类型名是驼峰（`UserEntity` / `AdminUser` / `AccountDTO`），末尾没有词边界 ——
# 用不带 `\b` 的形态单独判。
_MASS_TYPE_HINT_RE = re.compile(
    r"(?:user|account|admin|member|profile|staff|role)", re.I)


def _entry_region(source: str) -> str:
    """**入口自己的**代码区域（M122/M123：证据归属的统一口径）。

    切片是"入口 + 同文件辅助 + 跨文件/父合约证据"拼起来的，证据段用
    `// ---- xxx ----` 或 `// 来自 Xxx.java:46 [Hop 3]` 这类**注释行**分隔。
    而 `entry_body()` 会剥掉注释 —— 剥完注释，证据段的**代码**就混进 body 了。

    后果：别的方法里的 `Cipher.getInstance("DES/…")` / `BeanUtils.copyProperties`
    会被算到当前入口头上（eladmin 4 条 crypto、jeecg 2 条 mass_assignment
    实测都是这么来的）。

    所以凡是"这个动作是入口自己做的吗"这类判据，都必须先按标记切段，
    再看入口那一段。
    """
    return re.split(r"(?m)^[ \t]*//[ \t]*(?:----|来自)", source)[0]


def _py_var_from_request(body: str, name: str) -> bool:
    """变量是否被赋值为 request 请求数据（M372）。"""
    pat = re.compile(
        rf"(?m)^[ \t]*{re.escape(name)}\s*(?::\s*[^=\n]+)?=\s*(.+)$")
    for m in pat.finditer(body):
        if re.search(r"request\s*\.\s*(?:json|form|data|values|get_json|"
                     r"body|POST|GET|FILES|query_params)", m.group(1)):
            return True
    return False


def _mass_target_has_priv_fields(text: str) -> bool:
    """目标模型/实参里是否出现权限字段。"""
    low = text.lower()
    return any(f in low for f in _MASS_PRIV_FIELDS)


def _is_input_model(cls: str, source: str) -> bool:
    """M428：类名/定义是否输入校验模型（而非 ORM 实体）。"""
    if re.search(r"(?:Input|Schema|DTO|Dto|Request|Query|Payload|Filter|"
                 r"Params|Serializer)$", cls or ""):
        return True
    if re.search(rf"class\s+{re.escape(cls)}\s*\(\s*BaseModel\b", source):
        return True
    if re.search(rf"@dataclass[^\n]*\n\s*class\s+{re.escape(cls)}\b", source):
        return True
    if re.search(rf"class\s+{re.escape(cls)}\s*\([^)]*"
                 r"(?:Schema|Serializer)\b", source):
        return True
    return False


def mass_assignment_verdict(source: str) -> bool | None:
    """批量赋值（M123，第 26 类）。"""
    if _looks_solidity(source):
        return None
    body = entry_body(_entry_region(source))
    if not body:
        return None
    if _looks_python(source):
        m = _MASS_PY_SINK_RE.search(body) or _MASS_PY_UPDATE_RE.search(body)
        # M372：`Model(**payload)` 里的 payload 若是**服务端产物**（数据库
        # 查询结果），不是批量赋值入口。只有来自 request.* 或本身就是
        # 入口形参时才认（MimirQ 的 `TableQueryResponse(**payload)` 实测）。
        if m:
            _vm = re.search(r"\*\*\s*([A-Za-z_]\w*)", m.group(0))
            if _vm and _vm.group(1) in {"data", "payload", "params", "kwargs"}:
                _var = _vm.group(1)
                if (not _py_var_from_request(body, _var)
                        and not _py_is_input_param(source, _var, None)):
                    m = None
        if not m:
            # M428：ORM 批量赋值 `User.objects.create(**request.data)` 不是
            # 输入 DTO，仍判 True。
            if _MASS_PY_ORM_RE.search(body):
                return True
            # 有"从请求数据构造模型"但被字段白名单过滤掉 →
            # `User(**{k: v for k, v in request.json.items() if k in ALLOWED})`
            # 这是**安全写法**，判 False 而不是"不归本类目"。
            if _MASS_WHITELIST_RE.search(body) and re.search(
                    r"\b[A-Z]\w*\s*\(\s*\*\*\s*\{|request\s*\.\s*"
                    r"(?:json|form|data|values)", body):
                return False
            return None
        if _MASS_WHITELIST_RE.search(body):
            return False                   # 显式白名单/字段过滤
        # M428：`Cls(**request.data)` 若 Cls 是输入校验模型（Input/Schema/DTO/
        # Request/Query/Payload/Filter/Params/Serializer，或 BaseModel/@dataclass
        # 定义），是在构造输入 DTO，不是 ORM 批量赋值。
        _cls_m = re.match(r"\s*([A-Z]\w*)\s*\(", m.group(0))
        if _cls_m and _is_input_model(_cls_m.group(1), source):
            return False
        # ③ 目标侧证据：模型类定义（在切片后段的 model/class 里）或变量名
        region = source if len(source) > len(body) else body
        if _mass_target_has_priv_fields(region) \
                or _MASS_TARGET_HINT_RE.search(m.group(0)):
            return True
        return None                        # 看不到目标字段 → 缺证据
    # Java：BeanUtils.copyProperties(src, dst)
    for m in _MASS_JAVA_SINK_RE.finditer(body):
        src_arg, dst_arg = m.group(1), m.group(2)
        if _MASS_WHITELIST_RE.search(body):
            return False
        # 三参以上的重载本身就是**排除列表**：
        #   `BeanUtils.copyProperties(src, dst, "isAdmin", "role")`
        # 第三个实参起是要忽略的字段名 —— 这是 Spring 的确定性 API 语义。
        # 注意 `[^)]+` 会把 `u, "isAdmin", "role"` 整段吃进 dst_arg，
        # 所以按"捕获里有没有逗号"判断，而不是看闭括号之后。
        if "," in dst_arg or re.match(r'\s*,\s*"', body[m.end():]):
            return False
        # **方向**判定（M134 实测）：`copyProperties(实体, VO)` 是服务端 →
        # 展示层的正常拷贝，不是批量赋值。危险方向只有"请求数据 → 实体"。
        # jeecg 的 `copyProperties(sysUser, loginUser)` 是登录成功后把实体转
        # 会话对象，与权限绑定无关；只看"目标是用户类"会把它判成漏洞。
        src_name = src_arg.strip()
        danger_src = bool(
            re.search(rf"@RequestBody\s+[\w<>,\s\[\]]*\b{re.escape(src_name)}\b",
                      body)
            or re.search(rf"\bMap\s*<[^>]*>\s*{re.escape(src_name)}\b", body)
            or re.match(r"(?i)^(?:req|request|param|params|data|payload"
                        r"|form|body|map|m|dto|vo|input)$", src_name))
        if not danger_src:
            continue
        # 目标类型往往只以**声明**出现（`UserEntity u = new UserEntity();`），
        # 实体类体不在切片里 —— 从声明里取类型名判"是不是用户/权限实体"。
        dst_name = dst_arg.strip()
        tm = re.search(rf"\b([A-Z]\w*)\s+{re.escape(dst_name)}\b", body)
        dst_type = tm.group(1) if tm else ""
        if _mass_target_has_priv_fields(body) \
                or _MASS_TYPE_HINT_RE.search(dst_type):
            return True
    if _MASS_JAVA_SINK_RE.search(body):
        return None
    return None


# ---------------- M124：链上伪随机（SWC-120，第 27 类） ----------------
#
# 机制：`block.timestamp` / `blockhash` / `block.difficulty` 全是矿工可见、
# 部分可操纵的公开值，拿它决定"谁中奖 / 谁拿到稀有 NFT"就是可预测随机。
#
# 判据两头卡死：
#   ① 随机源必须是**区块变量**且结果参与**取模/比较/哈希**；
#   ② 结果必须流向**价值转移**（transfer/send/call{value:}/mint）或决定赢家；
#   ③ 时间戳**只做冷却期/截止期比较**（`require(block.timestamp >= x)`
#      而没参与结果计算）→ False；
#   ④ 有 VRF / commit-reveal → False。
_BAD_RAND_BLOCKVAR_RE = re.compile(
    r"\bblock\s*\.\s*(?:timestamp|difficulty|prevrandao|number|coinbase"
    r"|blockhash|gaslimit)\b|\bblockhash\s*\(|\bnow\b(?!\w)")
_BAD_RAND_COMBINE_RE = re.compile(
    r"keccak256\s*\(|sha256\s*\(|abi\s*\.\s*encodePacked\s*\(|%\s*\d+"
    r"|\bmod\s*\d+|\buint\s*\(\s*keccak256")
_BAD_RAND_VALUE_RE = re.compile(
    r"\.\s*transfer\s*\(|\.\s*send\s*\(|call\s*\{\s*value\s*:"
    r"|\b_mint\s*\(|\bsafeMint\s*\(|\bwinner\b|\blucky\b|\breward\b", re.I)
_BAD_RAND_OK_RE = re.compile(
    r"\bfulfillRandomWords\b|\brequestRandomWords\b|\bVRFConsumerBase"
    r"|\bcommit\s*[-_]?\s*reveal\b|\breveal\s*\(", re.I)
_BAD_RAND_COOLDOWN_RE = re.compile(
    r"\brequire\s*\(\s*block\s*\.\s*timestamp\s*[><]=?[^)]*\)"
    r"|\bif\s*\(\s*block\s*\.\s*timestamp\s*[><]=?[^)]*\)")


def bad_randomness_verdict(source: str) -> bool | None:
    """链上伪随机（M124，第 27 类，SWC-120）。"""
    if not _looks_solidity(source):
        return None
    body = entry_body(_entry_region(source))
    if not body:
        return None
    if _BAD_RAND_OK_RE.search(body):
        return False                       # VRF / commit-reveal
    if not _BAD_RAND_BLOCKVAR_RE.search(body):
        return None                        # 没用到区块变量
    combine = _BAD_RAND_COMBINE_RE.search(body)
    result_assign = re.search(
        r"\b(?:winner|win|prize|lucky|reward)\w*\s*=", body, re.I)
    cooldown = _BAD_RAND_COOLDOWN_RE.search(body)
    # 没有"组合成随机数"也没有"结果赋值"，只是拿时间戳做窗口比较 → 冷却期，安全。
    # 这一条必须在价值转移判断**之前**：`require(block.timestamp >= t)` 后面
    # 往往紧跟 `transfer`，先看 transfer 会把冷却期误判成伪随机。
    if not combine and not result_assign:
        if cooldown:
            return False
        return None
    if not _BAD_RAND_VALUE_RE.search(body):
        return None                        # 随机数没流向价值转移/赢家
    return True


def _entry_region(source: str) -> str:
    """入口段的**原始文本**：第一个证据段头之前的全部内容（M135 收口）。

    与 `entry_body()` 的分工是**时序**，不是措辞：

        _entry_region(source)  → 先按 `// ----` / `// 来自` 切段（此时注释还在）
        entry_body(region)     → 再在入口段内部剥注释 + 截方法体

    反过来做（先剥注释再切段）会把 `// ---- [Hop N] ----` 这个**边界**擦掉，
    于是 Hop 3 的辅助代码混进入口体 —— M119 的 eladmin 四条 crypto 误报
    就是这么来的。这个函数把那条修法固化成单一口径，避免每个类目各自
    手抄一遍 `re.split`（两处拼写一旦漂移，边界就又漏了）。
    """
    return re.split(r"(?m)^[ \t]*//[ \t]*(?:----|来自)", source)[0]


# ================= M139–M141：第 28～30 类规则 =================
#
# 三类的共同点：**危险来自"名字/路径/目标由数据决定"**，而不是某个固定 API。
# 因此判据都锚在"数据 → 汇聚点"的可核对事实上，而不是"文件里有没有这个词"。

# ---- 第 28 类：不安全反射（CWE-470）----
_PY_REFLECT_SINKS = (
    r"\bimportlib\s*\.\s*import_module\s*\(\s*([^,)]*)",
    r"\b__import__\s*\(\s*([^,)]*)",
    # M488：`getattr(await db.get(Model, id), "email", None)` —— 第一实参里有
    # 嵌套调用（含逗号）时，旧的 `[^,]+` 会把逗号后的 `current_user_id`
    # 当成"属性名"，把字面量属性误判成动态反射（access ×3 的假阳根因）。
    # 允许一层嵌套括号，再取第二个实参。
    r"\bgetattr\s*\(\s*(?:[^(),]|\([^()]*\))+,\s*([^,)]*)",
    r"\bglobals\s*\(\s*\)\s*\[\s*([^\]]+)\]",
)
_JAVA_REFLECT_SINKS = (
    r"\bClass\s*\.\s*forName\s*\(\s*([^,)]*)",
    r"\.\s*loadClass\s*\(\s*([^,)]*)",
    r"\.\s*get(?:Declared)?Method\s*\(\s*([^,)]*)",
    r"\.\s*get(?:Declared)?Field\s*\(\s*([^,)]*)",
)
_PY_REFLECT_RE = re.compile("|".join(f"(?:{p})" for p in _PY_REFLECT_SINKS))
_JAVA_REFLECT_RE = re.compile("|".join(f"(?:{p})" for p in _JAVA_REFLECT_SINKS))


def _reflect_sink_arg(m: re.Match) -> str:
    """从多分支合并的正则里取出**本次命中**的实参文本。"""
    for g in m.groups():
        if g is not None:
            return g.strip()
    return ""


# 外部请求来源（Python / Java 的同一语义）：反射参数常常不是**裸形参**，
# 而是先从请求里取出来赋给局部变量再传进去。只认形参会把整类漏掉。
_REQUEST_SRC_RE = re.compile(
    r"\brequest\s*\.\s*(?:args|form|values|json|data|files|get_json|GET|POST)"
    r"|\brequest\s*\.\s*getParameter\b|\brequest\s*\.\s*getHeader\b"
    r"|\bself\s*\.\s*request\s*\.\s*(?:args|form|json|GET|POST)"
    r"|\bget_json\s*\(\s*\)", re.I)


def _reflect_dynamic(arg: str, params: set[str], body: str) -> bool | None:
    """实参是否"由外部数据决定"：True / False(常量) / None(缺证据)。

    · 字符串字面量 → False（`Class.forName("com.mysql.cj.jdbc.Driver")`
      是**正确**写法，判 True 就是纯误报）；
    · 裸标识符：属入口形参 → True；否则看它最后一次赋值 —— 字面量 →
      False，请求取值（`request.args.get(...)` / `request.getParameter(...)`）
      → True，含形参 → True，其余退 None；
    · 表达式：含形参/请求取值 → True；纯字面量拼接 → False。
    """
    a = arg.strip()
    if not a:
        return None
    if re.fullmatch(r'"[^"]*"|\'[^\']*\'', a):
        return False
    if re.fullmatch(r"[A-Za-z_]\w*", a):
        if a in params:
            return True
        rhs = _last_assign_rhs(body, a)
        if rhs is not None:
            r = rhs.strip()
            if re.fullmatch(r'"[^"]*"|\'[^\']*\'', r):
                return False
            if _REQUEST_SRC_RE.search(r):
                return True
            if any(re.search(rf"\b{re.escape(p)}\b", r) for p in params):
                return True
            return None
        return None
    if any(re.search(rf"\b{re.escape(p)}\b", a) for p in params):
        return True
    if _REQUEST_SRC_RE.search(a):
        return True
    if re.fullmatch(r'"[^"]*"(?:\s*\+\s*"[^"]*")*', a):
        return False
    return None


def _reflect_whitelisted(prefix: str, var: str) -> bool:
    """调用点**之前**是否已有对该变量的白名单约束（M139 / M479）。

    只认可核对形态：① `X.contains(var)`；② `var in X` / `var not in X`；
    ③ `switch (var) { case "…": }`；④ **字典/映射表查表校验**
    （`mapping.get(var) != expected` 后拒绝 —— stackport 的
    `client.meta.method_to_api_mapping.get(method_name) != operation`）；
    ⑤ 枚举/操作名集合校验（`operation_names` / `api_mapping` 等白名单
    容器在同一条语句里约束了 var）。
    字符过滤（replace/正则）不算 —— 它能改内容但不限定**取值集合**。
    """
    if not var:
        return False
    # M488：枚举成员取值（`getattr(RoleGroupMap, q_args.order_by.value)`）。
    # `.value` 只存在于 Enum 成员上，Pydantic 模型字段的取值集合由类型限定。
    # 必须在"裸标识符"门禁之前 —— 带点的 var 也要认。
    if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w+)*\.value", var):
        return True
    if not re.fullmatch(r"[A-Za-z_]\w*", var):
        return False
    v = re.escape(var)
    if re.search(rf"\b[A-Za-z_]\w*\s*\.\s*contains\s*\(\s*{v}\s*\)", prefix):
        return True
    if re.search(rf"\b{v}\s+(?:not\s+)?in\s+[A-Za-z_\[\({{'\"']", prefix):
        return True
    if re.search(rf"\bswitch\s*\(\s*{v}\s*\)\s*\{{[^}}]*\bcase\b", prefix, re.S):
        return True
    # M479：映射表查表校验（`mapping.get(v) != none` / `== expected`）
    if re.search(rf"\.\s*get\s*\(\s*{v}\s*[,)]\s*[!=]=", prefix):
        return True
    if re.search(rf"\.\s*get\s*\(\s*{v}\s*\)\s*(?:!=|==\s*None|is\s+None)",
                 prefix):
        return True
    # M479：枚举/操作名白名单容器（botocore 的 operation_names /
    # method_to_api_mapping）；要求容器名与 var 出现在同一行。
    if re.search(rf"\b(?:operation_names|api_mapping|method_to_api_mapping|"
                 rf"enum_values|allowed_values|valid_operations)\b"
                 rf"[^\n]{{0,200}}?\b{v}\b", prefix, re.I):
        return True
    # M488：Pydantic 字段白名单 —— `for k in body.model_fields_set:` /
    # `fields_set = body.model_fields_set` 后 `for k in fields_set:` /
    # `if "x" in body.__fields_set__`。字段名由请求体模型决定，不是自由文本。
    if re.search(rf"for\s+{v}\s+in\s+[A-Za-z_]\w*(?:\.[A-Za-z_]\w+)*"
                 rf"\s*\.\s*(?:model_fields_set|__fields_set__)\b", prefix):
        return True
    for _loop in re.finditer(rf"for\s+{v}\s+in\s+([A-Za-z_]\w*)", prefix):
        _src = _loop.group(1)
        if re.search(rf"\b{_src}\s*=\s*[^\n]{{0,120}}?"
                     rf"\.\s*(?:model_fields_set|__fields_set__)", prefix):
            return True
    # M488：字面量元组/列表循环（`for k in ("name", "description")`）。
    if re.search(rf"for\s+{v}\s+in\s*\(\s*[\"']", prefix):
        return True
    return False


def _literal_param_names(source: str) -> set[str]:
    """入口签名里带 `Literal[...]` / `Enum` 注解的形参（M479）。

    这类参数的取值在**类型/框架层**就被限死在一组字面量里，不是任意字符串：
        section: Literal["input", "output", …] | None = None
        mode: SomeEnum = SomeEnum.fast
    反射汇聚点（`getattr(value, section)`）拿到的只能是白名单内的成员。
    """
    sig = _entry_signature(source) or ""
    out: set[str] = set()
    for name in set(re.findall(r"\b([A-Za-z_]\w*)\s*:", sig)):
        if re.search(rf"\b{re.escape(name)}\s*:\s*[^,)=\n]{{0,200}}?"
                     rf"(?:\bLiteral\s*\[|\b\w*Enum\b)", sig):
            out.add(name)
    return out



def unsafe_reflection_verdict(source: str) -> bool | None:
    """不安全反射（CWE-470）：动态类名/模块名/方法名是否被白名单约束。

    语言无关的同一口径：
      · 没有反射汇聚点 → None（不归本类目管）；
      · 汇聚点实参是**字面量** → False（`Class.forName("…Driver")` 是标准写法）；
      · 实参来自入口形参且调用点前有白名单 → False；
      · 实参来自入口形参且无白名单 → True；
      · 实参来源判不出（成员变量/配置读取）→ None。

    **只看入口段**（`_entry_region` + `entry_body`）：Hop 证据段里别的方法
    的反射调用不算到当前入口头上 —— 与 M119 crypto 的证据归属同一条铁律。
    """
    region = _entry_region(source)
    body = entry_body(region)
    if not body:
        return None
    is_py = _looks_python(source)
    pattern = _PY_REFLECT_RE if is_py else _JAVA_REFLECT_RE
    if is_py:
        params = set(_py_func_params(source))
    else:
        params = set(_bare_params(_entry_signature(source) or source))
    hits = list(pattern.finditer(body))
    if not hits:
        return None
    # M479：Literal/Enum 注解形参 = 类型层白名单（agent-foundation 的
    # `section: Literal["input", "output", …]` → `getattr(value, section)`）。
    _literal_params = _literal_param_names(source) if is_py else set()
    saw_unknown = False
    for m in hits:
        arg = _reflect_sink_arg(m)
        if not arg:
            saw_unknown = True
            continue
        dyn = _reflect_dynamic(arg, params, body)
        if dyn is False:
            continue                       # 常量：明确安全
        # M488：白名单先于"来源判不出"—— `for k in ("name", …)` 的循环变量
        # 动态来源判不出，但取值集合已被字面量元组锁死，不该退成 unknown。
        prefix = body[:m.start()]
        if _reflect_whitelisted(prefix, arg):
            continue
        if dyn is None:
            saw_unknown = True
            continue
        if arg in _literal_params:
            continue                       # 类型层已限定取值集合
        return True
    return None if saw_unknown else False


# ---- 第 29 类：压缩包路径穿越（CWE-22）----
_ZIP_ENTRY_TYPE_RE = re.compile(
    r"\b(?:ZipEntry|JarEntry|TarArchiveEntry|ArchiveEntry)\b")
_ZIP_NAME_GET_RE = re.compile(r"\.\s*getName\s*\(\s*\)")
# M153：kkFileView 用 sevenzipjbinding，没有 ZipEntry.getName()，
# 条目名走 ISimpleInArchiveItem.getPath()。不认这两个类型/取值，
# 真实解压落盘代码会整片退 None（矩阵里 zip_slip 永远没有 Java 证据）。
_ZIP_SEVENZIP_TYPE_RE = re.compile(r"\b(?:ISimpleInArchiveItem|IInArchive|SevenZip)\b")
_ZIP_SEVENZIP_NAME_RE = re.compile(r"\.\s*getPath\s*\(\s*\)")
_JAVA_PATH_SINK_RE = re.compile(
    r"new\s+(?:java\.io\.)?File\s*\([^;]*\)"
    r"|Paths?\s*\.\s*(?:get|of)\s*\([^;]*\)"
    r"|new\s+(?:java\.io\.)?File(?:Output|Input)Stream\s*\([^;]*\)"
    r"|Files\s*\.\s*(?:copy|write|newOutputStream)\s*\([^;]*\)", re.S)
# 规范化前缀校验：`getCanonicalPath().startsWith(...)` / `normalize().startsWith(...)`
_ZIP_CANONICAL_GUARD_RE = re.compile(
    r"\.\s*(?:getCanonicalPath|getCanonicalFile|normalize|toRealPath)\s*\(\s*\)"
    r"[\s\S]{0,120}?\.\s*startsWith\s*\("
    r"|\.\s*toRealPath\s*\(\s*\)[\s\S]{0,120}?\.\s*startsWith\s*\(")
_PY_EXTRACT_RE = re.compile(
    r"\.\s*(?:extractall|extract)\s*\(\s*([^)]*)\)")
# M479：`.extract(` 这个名字被 SQL/ORM/正则/DF 大量复用 —— SQLAlchemy 的
# `func.extract("epoch", ...)`、pandas 的 `df.col.str.extract(...)`、
# `re.extract(...)` 都不是归档解包。只有出现压缩包上下文（zipfile/tarfile/
# shutil.unpack_archive/…) 时，`.extract(...)` 才按 Zip Slip 处理；否则把
# 这些"同名非同物"的命中排除掉。OpenSRE 的 get_agent_performance 即
# `func.extract("epoch", AgentRun.completed_at - ...)`。
_PY_ARCHIVE_CTX_RE = re.compile(
    r"\b(?:zipfile|tarfile|shutil\s*\.\s*unpack_archive|py7zr|rarfile|"
    r"ZipFile|TarFile|is_zipfile|is_tarfile|zipfile\s*\.\s*Path|"
    r"gzip|bz2|lzma)\b")
_PY_NONARCHIVE_EXTRACT_RE = re.compile(
    r"\b(?:func|re|df|pd|np|numpy|sqlalchemy|sa|str|series|column|table|"
    r"row|obj|payload|data|expr|raw|text|value|values)\s*\.\s*"
    r"(?:extractall|extract)\s*\(", re.I)

_PY_ZIP_FILTER_RE = re.compile(r"filter\s*=\s*['\"]data['\"]")
_PY_PATH_PREFIX_GUARD_RE = re.compile(
    r"os\s*\.\s*path\s*\.\s*(?:realpath|abspath)\s*\([^)]*\)[\s\S]{0,120}?"
    r"(?:startswith|commonpath|relative_to)"
    r"|Path\s*\([^)]*\)\s*\.\s*resolve\s*\(\s*\)[\s\S]{0,120}?"
    r"(?:startswith|relative_to|is_relative_to)")


def zip_slip_verdict(source: str) -> bool | None:
    """压缩包路径穿越（Zip Slip，CWE-22）。

    Java 侧：只有当 `ZipEntry/JarEntry/TarArchiveEntry` 的 `getName()` **真的
    流进**文件路径/输出流时才成立 —— 一个只解压到内存的 zip 读取器不该被报。
    Python 侧：`extractall/extract` 本身即落盘（PEP 706 的 `filter="data"`
    是官方给出的标准防护）。

    防护口径：`getCanonicalPath()/normalize()/toRealPath()` 后
    `startsWith(...)` 前缀校验，或 Python 的 `filter="data"` /
    `realpath(...).startswith(...)`。**只做 `..` 检查**不够（符号链接、
    编码变体都能绕过），但按本仓的保守口径，它也不构成"确定性"的反证 ——
    缺规范化前缀校验时仍判 True。
    """
    region = _entry_region(source)
    body = entry_body(region)
    if not body:
        return None
    if _looks_python(source):
        hits = list(_PY_EXTRACT_RE.finditer(body))
        if not hits:
            return None
        if not _PY_ARCHIVE_CTX_RE.search(source):
            # 没有压缩包上下文时，只保留"不像 SQL/ORM/DF 同名调用"的命中。
            # func.extract / str.extract / re.extract 这些是取值函数，不是解包。
            hits = [m for m in hits
                    if not _PY_NONARCHIVE_EXTRACT_RE.search(
                        body[max(0, m.start() - 60):m.end()])]
            if not hits:
                return False           # 只有同名声，不是 Zip Slip
        if _PY_ZIP_FILTER_RE.search(body):
            return False
        if _PY_PATH_PREFIX_GUARD_RE.search(source):
            return False
        return True

    seven = _ZIP_SEVENZIP_TYPE_RE.search(source)
    has_entry = bool(_ZIP_ENTRY_TYPE_RE.search(source) or seven)
    name_in_body = bool(_ZIP_NAME_GET_RE.search(body)
                        or (seven and _ZIP_SEVENZIP_NAME_RE.search(body)))
    if not has_entry:
        return None
    # M153：two-step 形态 —— 条目名在 helper 里取，入口只拿 helper 返回的
    # Path 落盘（kkFileView 的 unRar -> getFilePathInsideArchive）。
    # 判据要同时看入口与**切片里的 helper 实现体**，否则只能看到
    # "Path p = helper(item, dir)"，名字流与守卫都不在入口体内。
    if seven and not name_in_body:
        if not _ZIP_SEVENZIP_NAME_RE.search(source):
            return None
        helper_call = re.search(
            r"\b(?:Path|String|File)\s+\w+\s*=\s*\w+\s*\(\s*\w+\s*,", body)
        if not helper_call:
            return None
        if _ZIP_CANONICAL_GUARD_RE.search(source):
            return False
        if _JAVA_PATH_SINK_RE.search(body) or re.search(
                r"Files\s*\.\s*createDirectories", source):
            return True
        return None
    # helper 本身（名字 + resolve + 守卫）也是一个可判单元：它没有写出
    # 动作，但它的**返回值**就是落盘路径，缺守卫时调用方必然穿越。
    if seven and _ZIP_SEVENZIP_NAME_RE.search(body) \
            and re.search(r"\.\s*resolve\s*\(", body):
        if _ZIP_CANONICAL_GUARD_RE.search(source):
            return False
        if re.search(r"Files\s*\.\s*createDirectories|FileOutputStream", source):
            return True
        return None
    if not name_in_body:
        return None
    # 条目名 → 文件路径/输出流：直接内联，或经一个局部变量中转。
    names = set(re.findall(r"\b([A-Za-z_]\w*)\s*=\s*[^;]*?\.\s*getName\s*\(\s*\)",
                           body))
    flow = False
    for sm in _JAVA_PATH_SINK_RE.finditer(body):
        seg = sm.group(0)
        if _ZIP_NAME_GET_RE.search(seg):
            flow = True
            break
        if any(re.search(rf"\b{re.escape(n)}\b", seg) for n in names):
            flow = True
            break
    if not flow:
        return None
    if _ZIP_CANONICAL_GUARD_RE.search(body):
        return False
    return True


# ---- 第 30 类：不受信 delegatecall（SWC-112）----
_SOL_DELEGATECALL_RE = re.compile(
    r"(address\s*\([^)]*\)"                       # address(this) / address(x)
    r"|[A-Za-z_]\w*(?:\s*\[[^\]]*\])?(?:\s*\([^)]*\))?)"  # impl / impls[id] / _implementation()
    r"\s*\.\s*delegatecall")
# 自委托（Multicall 常见写法）：`address(this).delegatecall(...)`
_SOL_SELF_DELEGATE_RE = re.compile(
    r"\b(?:address\s*\(\s*this\s*\)|this)\s*\.\s*delegatecall")
# ERC-1967 实现槽读取：`_implementation()` / `getAddressSlot(...).value`
_SOL_IMPL_SLOT_RE = re.compile(
    r"\b_implementation\s*\(\s*\)|getAddressSlot\s*\(|"
    r"ERC1967Utils\s*\.\s*(?:getImplementation|IMPLEMENTATION_SLOT)")
# 身份**门控占位符**：`if (msg.sender == admin) { _; }`（Aave 的 ifAdmin）。
# 恒等比较出现在条件里，入口体只在相等分支执行 —— 与 require 同义。
_SOL_SENDER_EQ_GATE_RE = re.compile(
    r"\b(?:require|assert|if)\s*\(\s*msg\s*\.\s*sender\s*==")
# 一次性初始化守卫（M143）：`require(_implementation() == address(0))` /
# `initializer` / `reinitializer(n)` / `onlyInitializing`。这类函数的目标
# 地址由**部署时**指定，风险是部署竞态而不是部署后的权限提升 —— 与
# "不受信 delegatecall（部署后目标可控）"不是同一类，按类目边界排除。
_SOL_ONESHOT_INIT_RE = re.compile(
    r"require\s*\(\s*(?:_implementation|implementation|_getImplementation"
    r"|getImplementation)\s*\(\s*\)\s*==\s*address\s*\(\s*0\s*\)"
    r"|require\s*\(\s*address\s*\(\s*this\s*\)\s*\.\s*code\s*\.\s*length"
    r"\s*==\s*0\s*\)")
_SOL_INITIALIZER_MOD_RE = re.compile(
    r"\b(?:initializer|reinitializer|onlyInitializing)\b")


def _sol_unconditional_revert(body: str) -> bool:
    """函数**顶层的最后一条语句**是不是无条件 revert（M141）。

    synthetix 的 `simulateUpgradeTo` 是一次"演练"：它临时改写实现槽、
    delegatecall 到新实现，然后**无条件 revert** —— 整个交易回滚，
    任何被委托代码写的状态都不可能留下来（EVM 的原子性事实）。
    这种形态不是"目标不可信"，而是"根本没落地"。

    判据只看**顶层**（花括号深度 0）的语句：`if (...) { revert; }` 里的
    revert 不算（那是条件分支，函数还有正常出口）。语句按 `;` 切，
    整块 `{...}` 跳过；行注释先剥掉（`// solhint-disable-next-line`
    常紧贴在 `revert();` 上一行）。
    """
    clean = re.sub(r"//[^\n]*", "", body)
    clean = re.sub(r"/\*.*?\*/", "", clean, flags=re.S)
    depth = 0
    stmts: list[str] = []
    start = 0
    for i, ch in enumerate(clean):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                start = i + 1
        elif ch == ";" and depth == 0:
            stmt = clean[start:i].strip()
            if stmt:
                stmts.append(stmt)
            start = i + 1
    return bool(stmts) and bool(re.match(r"^revert\b", stmts[-1]))


def _sol_onlyproxy_guard(mod_block: str) -> bool:
    """`onlyProxy` 型守卫（OZ UUPS）：校验"当前经代理调用 + 实现槽非零"。

    实现体形态（OZ 5.x）：
        modifier onlyProxy() {
            _checkProxy();
            _;
        }
        function _checkProxy() internal view virtual {
            if (address(this) == __self) revert;      // 直调实现合约
            if (_getImplementation() != address(0)) ...
        }
    判据挂机制：modifier（或其调用的辅助函数）里同时出现
    `address(this) == __self` 与实现槽读取 —— 这是框架层的入口约束，
    与身份校验等价（直调实现合约时 msg.sender 是任意人，必须拒绝）。
    """
    if not mod_block:
        return False
    ev = mod_block
    has_self = bool(re.search(r"address\s*\(\s*this\s*\)\s*==\s*__self"
                              r"|__self\s*==\s*address\s*\(\s*this\s*\)"
                              r"|address\s*\(\s*this\s*\)\s*!=\s*__self", ev))
    has_slot = bool(re.search(r"_getImplementation\s*\(\s*\)"
                              r"|__self\s*\.\s*implementation", ev))
    return bool(has_self and has_slot)


def _sol_enclosing_function(text: str, pos: int) -> tuple[str, str]:
    """返回包住 `pos` 的那个函数的 (签名段, 配平函数体)。

    合成夹具/整合约文本里往往一次带好几个函数（`setImpl` + `run`），
    而 `_sol_param_names()` 只认**第一个** `function` —— 直接拿整段做
    "形参是否可控"的判断会张冠李戴（把另一个函数的形参算进来）。
    真实切片里只有入口函数，本函数对它是恒等变换。

    **`fallback` / `receive` / `constructor` 也必须算函数**（M143）：Solidity
    里这三个特殊入口**不写 `function` 关键字**，而代理合约的 `delegatecall`
    恰恰最常写在 `fallback()` 里。只认 `function` 的后果是：作用域定位失败，
    `_sol_signature` 回落到**文件里第一个普通函数**的签名 —— 如果那个函数是
    internal，整个 delegatecall 判定就被"内部不可达"提前判 False（把真问题
    洗成安全）。
    """
    decl = (r"\bfunction\s+[A-Za-z_]\w*\s*\([^)]*\)[^{;]*"
            r"|\b(?:fallback|receive|constructor)\s*\([^)]*\)[^{;]*")
    best: tuple[str, str] = ("", "")
    for m in re.finditer(decl, text):
        brace = text.find("{", m.end() - 1)
        if brace < 0 or brace > pos:
            continue
        body = _sol_block_body(text, brace)
        if not body:
            continue
        if brace + len(body) < pos:
            continue
        best = (text[m.start():brace], body)
    return best


def solidity_delegatecall_verdict(source: str) -> bool | None:
    """不受信 delegatecall（SWC-112）。

    **排除面（判 False）**：
      · `address(this).delegatecall(...)`（Multicall/自委托，目标是本合约）；
      · 目标来自 ERC-1967 实现槽（`_implementation()` / `getAddressSlot`）；
      · 函数受身份校验保护（`onlyOwner`/`auth`/`wards[msg.sender]` 等，
        实现体真的比对了身份）；
      · `onlyProxy` 型入口约束（OZ UUPS：拒绝直调实现合约）；
      · internal/private（外部不可达）；
      · 目标在 require 里与白名单/可信槽位做过比较。

    **成立（True）**：目标来自**入口形参**，或来自本函数里刚从形参写入的
    状态槽，且无上述任何保护。

    其余（目标来源判不出的成员变量）→ None：单函数切片里看不到它是否可被
    外部改写，"可能可写"不是"确定可写"。
    """
    if not _looks_solidity(source):
        return None
    func_src, mod_block, _inh = _split_sol_sections(source)
    if not re.search(r"\bdelegatecall\b", func_src):
        return None
    # 只分析**包住 delegatecall 的那个函数**
    first = _SOL_DELEGATECALL_RE.search(func_src)
    if first is None:
        # `delegatecall` 字面出现在注释/字符串/跨行拼接里，但没有可解析的
        # `目标.delegatecall` 形态 → 缺证据，不硬判。
        return None
    scope_sig, scope_body = _sol_enclosing_function(func_src, first.start())
    sig = scope_sig or _sol_signature(func_src)
    scope = (scope_sig + "{" + scope_body + "}") if scope_body else func_src
    if _sol_is_internal_only(sig):
        return False
    # M143：一次性初始化函数（`initializer` / `require(impl == address(0))`）
    # —— 目标地址由部署时给定，不属于"部署后目标可控"这一类。
    if (_SOL_INITIALIZER_MOD_RE.search(sig)
            or _SOL_ONESHOT_INIT_RE.search(scope)):
        return False
    # M141：演练型函数（顶层最后一句无条件 revert）—— 状态不可能落地。
    # 传的是**不含外层大括号**的函数体：`if (...) { revert; }` 里的 revert
    # 算在深度 1，不当成"无条件"。
    if _sol_unconditional_revert(scope_body or scope):
        return False
    targets = [m.group(1).strip() for m in _SOL_DELEGATECALL_RE.finditer(scope)]
    if not targets:
        return None
    # 自委托：目标就是 address(this)
    if all(re.fullmatch(r"(?:address\s*\(\s*this\s*\)|this)", t) for t in targets):
        return False
    if _SOL_SELF_DELEGATE_RE.search(scope):
        rest = [t for t in targets
                if not re.fullmatch(r"(?:address\s*\(\s*this\s*\)|this)", t)]
        if not rest:
            return False
        targets = rest
    # ERC-1967 实现槽
    if _SOL_IMPL_SLOT_RE.search(scope):
        targets = [t for t in targets if t not in {"_implementation()"}]
        if not targets:
            return False
    # 保护：身份校验 or onlyProxy
    protected = bool(_SOLIDITY_MSGSENDER_CHECK_RE.search(scope)
                     or _SOLIDITY_MSGSENDER_MEMBER_RE.search(scope)
                     or _sol_caller_map_auth(scope)
                     # 门控占位符形态：`if (msg.sender == admin) { _; }`
                     or _SOL_SENDER_EQ_GATE_RE.search(scope)
                     or _sol_identity_call_check(scope)
                     or _sol_predicate_authz_check(source)
                     or _sol_inverted_identity_guard(scope)
                     or _sol_negated_identity_call(scope)
                     or _sol_onlyproxy_guard(mod_block)
                     or _sol_indirect_identity_check(scope, mod_block, _inh))
    if not protected:
        # 只在**签名真的引用了**该 modifier 时才认它的实现体 —— 否则同文件里
        # 一个没被用上的 onlyOwner 会凭空给本函数发保护（负面锚点必须能翻转）。
        _VIS_KW = {"external", "public", "internal", "private", "view", "pure",
                   "payable", "constant", "returns", "virtual", "override"}
        tail = sig[sig.find(")") + 1:] if ")" in sig else ""
        used_mods = {w for w in re.findall(r"\b([A-Za-z_]\w*)\b", tail)
                     if w not in _VIS_KW}
        mod_src = mod_block + "\n" + source
        for mm in re.finditer(
                r"\bmodifier\s+([A-Za-z_]\w*)\s*(?:\([^)]*\))?\s*[^{]*\{",
                mod_src):
            if used_mods and mm.group(1) not in used_mods:
                continue
            body = _sol_block_body(mod_src, mm.end() - 1)
            if not body:
                continue
            if (_SOLIDITY_MSGSENDER_CHECK_RE.search(body)
                    or _SOLIDITY_MSGSENDER_MEMBER_RE.search(body)
                    or _sol_caller_map_auth(body)
                    or _SOL_SENDER_EQ_GATE_RE.search(body)
                    or _sol_onlyproxy_guard(body)):
                protected = True
                break
            # `modifier onlyProxy() { _checkProxy(); _; }` —— 真正的
            # `address(this) == __self` + 实现槽校验在**下一跳**的辅助函数里。
            # 只看 modifier 体本身会漏掉整条 UUPS 入口约束（M143 实测）。
            for _callee in re.findall(r"\b([A-Za-z_]\w*)\s*\(", body):
                if _callee in {"if", "require", "revert", "assert"}:
                    continue
                _cb = _sol_func_body_by_name(mod_src, _callee)
                if _cb and _sol_onlyproxy_guard(_cb):
                    protected = True
                    break
            if protected:
                break
    if protected:
        return False
    params = _sol_param_names(sig)
    # 目标在 require 里与白名单/可信槽位比较过 → 受约束
    for t in targets:
        base = re.sub(r"\s*\(.*$", "", t).strip()
        if not base:
            continue
        if re.search(rf"(?:require|assert)\s*\([^;]{{0,120}}?\b{re.escape(base)}\b"
                     rf"\s*==", scope):
            return False
    for t in targets:
        base = re.sub(r"\s*\(.*$", "", t).strip()
        if base in params:
            return True
        # 状态槽：本函数里刚从形参写入 → 目标可控
        if params and re.search(
                rf"\b{re.escape(base)}\s*=\s*[^;]*\b(?:"
                + "|".join(re.escape(p) for p in params) + r")\b", scope):
            return True
    return None



# ================= M157/M158：第 31、32 类规则 =================
#
# 两类都遵守同一条铁律：判据锚在"数据流到汇聚点"的可核对事实上，
# 而不是"文件里出现了某个词"。名字/注释都不算证据。

# ---- 第 31 类：不受限文件上传（CWE-434）----
_UPLOAD_JAVA_NAME_RE = re.compile(
    r"\bget(?:OriginalFilename|SubmittedFileName)\s*\(\s*\)")
_UPLOAD_JAVA_SINK_RE = re.compile(
    r"\.\s*transferTo\s*\(|new\s+File\s*\(|Paths\s*\.\s*get\s*\("
    r"|new\s+FileOutputStream\s*\(|Files\s*\.\s*(?:copy|write)\s*\(")
_UPLOAD_JAVA_PARAM_RE = re.compile(r"\bMultipartFile\b|\bPart\b")
_UPLOAD_PY_NAME_RE = re.compile(r"\.\s*filename\b")
_UPLOAD_PY_PARAM_RE = re.compile(
    r"\bUploadFile\b|\brequest\s*\.\s*files\b|\bFileStorage\b")
_UPLOAD_PY_SINK_RE = re.compile(
    # M308：`Image.open(...)` / `os.fdopen(...)` 是**读**文件，不是落盘。
    # 旧正则会把它当成上传 sink，send_image 就这样被报成 unrestricted_upload。
    r"(?<![\w.])open\s*\(|\bshutil\s*\.\s*copyfileobj\s*\(|"
    r"\.\s*save\s*\(")

# 白名单/固定后缀的"证据面"：必须同时出现**判定**与**中止**，
# 只写一个 ALLOWED 常量但从不拿它 if，不算防护。
_UPLOAD_WHITELIST_HINT_RE = re.compile(
    # M373：`SUPPORTED_EXTENSIONS` / `ACCEPTED_TYPES` 也是白名单常量名
    # （apowerb 的 upload_csv 就是 `extension not in SUPPORTED_EXTENSIONS`）。
    r"(?i)(?:allowed|permitted|valid|supported|accepted)_?(?:ext|exts|extensions?|suffix|suffixes|filetypes?|types?)"
    r"|\bwhitelist\b|\.\s*endsWith\s*\(|\.\s*endswith\s*\("
    r"|\b(?:in|not\s+in)\s+\w*(?:ALLOWED|SAFE|PERMITTED|VALID|SUPPORTED|ACCEPTED)\w*"
    r"|\.\s*contains\s*\(\s*(?:ext|suffix|fileType)\s*\)"
    # M308：内联后缀字面量集合 —— if ext not in {".png", ".jpg"} / [...]
    r"|(?:in|not\s+in)\s*[\(\[\{][^)\]\}]{0,240}\."
    r"(?:png|jpe?g|gif|webp|bmp|svg|pdf|zip|txt|docx?|xlsx?)")
_UPLOAD_JAVA_GUARD_RE = re.compile(
    # 条件里可能有两层括号（if (...) { ... } 与 contains(...)），
    # 只吃一个右括号会把 ")) {" 判成不匹配 —— 白名单明明写了却判 True。
    r"(?is)if\s*\([^)]{0,400}(?:allowed|safe|permitted|endsWith|contains|"
    r"ALLOWED|valid)[^)]{0,400}\)\s*\)?\s*\{[^}]{0,600}(?:return|throw|continue)")
_UPLOAD_PY_GUARD_RE = re.compile(
    r"(?is)if\s+[^:\n]{0,400}(?:not\s+in|endswith|allowed|safe|permitted)"
    # M308：if 块内允许 1–3 行日志/赋值再中止（之前要求 raise 紧跟下一行）
    r"[^:\n]{0,400}:\s*\n(?:\s*[^\n]{0,200}\n){0,3}\s*"
    r"(?:raise|return|continue|abort)")
_UPLOAD_PY_COERCE_RE = re.compile(
    # M308：白名单不命中就**强制改成固定安全后缀**（ext = ".png"）同样安全。
    r"(?is)if\s+[^:\n]{0,300}(?:not\s+in|endswith)[^:\n]{0,300}:"
    r"\s*\n\s*\w+\s*=\s*[\"']\.(?:png|jpe?g|gif|webp|bmp)[\"']")
# 服务端重命名 + **固定后缀**：UUID 后跟字面量 .png/.jpg 才算；
# UUID + 原始后缀（fileName.substring(...)）仍然可传 .jsp，不算。
_UPLOAD_GENERATED_RE = re.compile(
    r"(?i)\b(?:uuid|uuid4|randomUUID|nanoTime|snowflake)\b[^;\n]{0,160}"
    r"[\"']\.(?:png|jpe?g|gif|pdf|zip|txt|docx?|xlsx?)[\"']")


def _upload_has_guard(body: str, python: bool) -> bool:
    if not _UPLOAD_WHITELIST_HINT_RE.search(body):
        return False
    if python and _UPLOAD_PY_COERCE_RE.search(body):
        return True
    return bool((_UPLOAD_PY_GUARD_RE if python else _UPLOAD_JAVA_GUARD_RE)
                .search(body))


def unrestricted_upload_verdict(source: str) -> bool | None:
    """第 31 类（M157）：原始文件名直接落盘，且无后缀白名单/固定重命名。

    判 False 的两条机制（都可核对）：
      ① 白名单判定 + 中止分支（if/raise/return/throw）；
      ② 服务端生成 UUID + **固定后缀**（不是沿用原始后缀）。
    只有 MIME/Content-Type 校验不算 —— 客户端可控。
    """
    if _looks_solidity(source):
        return None
    body = entry_body(_entry_region(source))
    if not body:
        return None
    if _looks_python(source):
        if not (_UPLOAD_PY_PARAM_RE.search(source)
                or _UPLOAD_PY_PARAM_RE.search(body)):
            return None
        # M308：文件名读取/sink 也可能整体在 Hop 1 的 save_image(...) 里，
        # 检测范围与守卫范围保持一致（入口体 + 可达辅助体）。
        scope = body + "\n" + _py_upload_helper_bodies(source)
        if not _UPLOAD_PY_NAME_RE.search(scope):
            return None
        if not _UPLOAD_PY_SINK_RE.search(scope):
            return None
        # M446：sink 必须真的把上传文件名落盘；仅常量路径 open（日志文件）
        # 不算（movo analyze_template 的 /tmp/askai_backend_error.log）。
        _alias = set(re.findall(r"(\w+)\s*=\s*[^\n;]*\.filename", scope))
        _alias |= set(re.findall(r"(\w+)\.filename", scope))
        for _ in range(2):
            for _var, _rhs in re.findall(r"(\w+)\s*=\s*([^\n;]+)", scope):
                if any(re.search(rf"\b{re.escape(a)}\b", _rhs)
                       for a in _alias):
                    _alias.add(_var)
        _sink_args = " ".join(re.findall(
            r"\b(?:open|save|write_bytes|copyfileobj|copy|write)\s*\(([^)]*)\)",
            scope))
        if _alias and not any(
                re.search(rf"\b{re.escape(a)}\b", _sink_args)
                for a in _alias):
            return None
        if _upload_has_guard(scope, python=True):
            return False
        if _UPLOAD_GENERATED_RE.search(scope):
            return False
        return True
    # Java / Kotlin
    if not (_UPLOAD_JAVA_PARAM_RE.search(source)
            or _UPLOAD_JAVA_PARAM_RE.search(body)):
        return None
    if not _UPLOAD_JAVA_NAME_RE.search(body):
        return None
    if not _UPLOAD_JAVA_SINK_RE.search(body):
        return None
    if _upload_has_guard(body, python=False):
        return False
    if _UPLOAD_GENERATED_RE.search(body):
        return False
    return True


# ---- 第 32 类：签名重放 / 缺失 nonce 消费（SWC-121 / CWE-347）----
_SOL_ECRECOVER_RE = re.compile(r"\becrecover\s*\(")
_SOL_ECRECOVER_ASSIGN_RE = re.compile(
    r"\baddress(?:\s+payable)?\s+(\w+)\s*=\s*ecrecover\s*\(")
_SOL_STATE_CHANGE_RE = re.compile(
    r"\b(?:transfer|transferFrom|safeTransfer|safeTransferFrom|_mint|_burn"
    r"|selfdestruct|delegatecall|call\s*\{)\b"
    r"|\b\w+\s*\[[^\]]*\]\s*[+\-]?=(?!=)|\bdelete\s+\w+|\+\+|--")


def _sol_has_nonce_consumption(body: str) -> bool:
    """一次性 nonce / 签名哈希是否**先判后写**。"""
    guard = re.search(
        r"(?is)(?:require|if)\s*\([^)]{0,300}!\s*\w+\s*\[", body)
    write = re.search(
        r"(?is)\w+\s*\[[^\]]+\]\s*=\s*(?:true|block\.timestamp|block\.number"
        r"|\w+\s*\+\s*1)", body)
    bump = re.search(r"\w+\s*\[[^\]]+\]\s*\+\+", body)
    return bool((guard and write) or bump)


def signature_replay_verdict(source: str) -> bool | None:
    """第 32 类（M158）：状态变更路径上的原生 ecrecover 缺零地址校验/nonce。

    编译器强制的事实优先：view/pure 不写状态、internal/private 外部不可达，
    两者都判 False（验签辅助函数不构成本类漏洞）。
    安全判据要**同时**满足：恢复地址 != address(0)，且 nonce/哈希被消费。
    """
    if not _looks_solidity(source):
        return None
    func_src, _mod_block, _inh = _split_sol_sections(source)
    sig = _sol_signature(func_src)
    if _sol_is_readonly(sig) or _sol_is_internal_only(sig):
        return False
    if not _SOL_ECRECOVER_RE.search(func_src):
        return None
    # 验签结果没进入任何状态变更/价值转移 → 不是"签名重放"能造成损失的路径。
    # 但 "used[hash] = true" 本身就是状态变更，所以这条只在**没有**任何
    # 赋值/转移时才退 None（纯验签工具函数）。
    if not _SOL_STATE_CHANGE_RE.search(func_src):
        return None
    m = _SOL_ECRECOVER_ASSIGN_RE.search(func_src)
    zero_ok = False
    if m:
        var = re.escape(m.group(1))
        zero_ok = bool(re.search(
            rf"\b{var}\s*!=\s*address\s*\(\s*0\s*\)", func_src))
    nonce_ok = _sol_has_nonce_consumption(func_src)
    if zero_ok and nonce_ok:
        return False
    return True



# ================= M171/M172：第 33/34 类规则 =================

# ---- 第 33 类：NoSQL 注入（CWE-943）----
_MONGO_JAVA_PARSE_RE = re.compile(
    r"\b(?:BasicDBObject|Document)\s*\.\s*parse\s*\(\s*([^)]*)")
_MONGO_JAVA_WHERE_RE = re.compile(
    r"new\s+BasicDBObject\s*\(\s*[\"']\$where[\"']\s*,\s*([^)]*)")
_MONGO_PY_SINK_RE = re.compile(
    r"\.\s*(?:find|find_one|find_one_and_\w+|update_one|update_many"
    r"|delete_one|delete_many|aggregate|count_documents)\s*\(")
_MONGO_DOLLAR_GUARD_RE = re.compile(
    r"contains\s*\(\s*[\"']\$[\"']|startsWith\s*\(\s*[\"']\$"
    r"|startswith\s*\(\s*[\"']\$|[\"']\$[\"']\s+in\b"
    r"|startswith\(\s*[\"']\$[\"']\s*\)")
_MONGO_ABORT_RE = re.compile(r"\b(?:throw|raise|return|continue|break)\b")


def nosqli_verdict(source: str) -> bool | None:
    """第 33 类（M171）：外部字符串/字典直接进入 Mongo 查询。

    判 False 的机制：显式拒绝以 $ 开头的键并中止；或值被强类型化且
    键是服务端常量。只转义引号不拦操作符，不算防护。
    """
    body = entry_body(source)
    if not body:
        return None
    if _looks_python(source):
        if not _MONGO_PY_SINK_RE.search(body):
            return None
        # Python 的污点源是 request.get_json()/request.json，落到局部变量
        # 再进 find；只认"该变量确实由请求对象赋值"这一条可核对事实。
        src_var = re.search(
            r"(\w+)\s*=\s*request\s*\.\s*(?:json|get_json|args|form)", body)
        if src_var:
            if not re.search(rf"\.\s*(?:find|find_one|find_one_and_\w+|"
                             rf"update_one|update_many|delete_one|delete_many|"
                             rf"aggregate|count_documents)\s*\([^)]*\b"
                             rf"{re.escape(src_var.group(1))}\b", body):
                return None
        elif not re.search(r"\.\s*(?:find|find_one|find_one_and_\w+|update_one"
                           r"|update_many|delete_one|delete_many|aggregate"
                           r"|count_documents)\s*\(\s*request\s*\.", body):
            return None
        # 纯标量查名不是 Mongo 查询文档：`refmods.find(request.query.get("name"))`
        # 是列表里的等值查找，攻击者控制的是"名字"，不是操作符。
        if re.search(r"\.\s*(?:find|find_one|find_one_and_\w+)\s*\(\s*"
                     r"request\s*\.\s*(?:query|args|form)\s*\.\s*get\s*\(",
                     body):
            return None
        if _MONGO_DOLLAR_GUARD_RE.search(body) and _MONGO_ABORT_RE.search(body):
            return False
        if re.search(r"isinstance\s*\([^)]*,\s*(?:str|int)\s*\)", body):
            return False
        return True
    m = _MONGO_JAVA_PARSE_RE.search(body) or _MONGO_JAVA_WHERE_RE.search(body)
    if not m:
        return None
    arg = (m.group(1) or "").strip()
    if not arg or re.fullmatch(r"\"[^\"]*\"|'[^']*'", arg):
        return False                   # 常量查询串，没有注入面
    if _MONGO_DOLLAR_GUARD_RE.search(body) and _MONGO_ABORT_RE.search(body):
        return False
    return True


# ---- 第 34 类：日志注入（CWE-117）----
_LOG_CALL_RE = re.compile(
    r"\b(?:log|logger|LOG|LOGGER|logging)\s*\.\s*"
    r"(?:info|warn|warning|error|debug|trace)\s*\(([^;]{0,600})\)", re.I)
_LOG_SANITIZE_RE = re.compile(
    r"\.\s*replace\s*\(\s*[\"']\\r|\.\s*replace\s*\([^)]*\\n"
    r"|replaceAll\s*\(\s*[\"']\[?\\r|escapeJava|escapeJson|sanitizeLog"
    r"|stripCRLF|strip_crlf", re.I)


def _log_tainted(call: str, params: set[str]) -> bool:
    """日志实参里是否真的有外部形参（不是字符串字面量里的同名文字）。"""
    # 先保留 f-string 内容，再剥普通字符串字面量。
    keep: list[str] = []

    def _keep_f(m: re.Match) -> str:
        keep.append(m.group(0))
        return f"__F{len(keep) - 1}__"

    tmp = re.sub(r"\bf[\"'][^\"']*\{[^}]*\}[^\"']*[\"']", _keep_f, call)
    tmp = re.sub(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", '""', tmp)
    for i, s in enumerate(keep):
        tmp = tmp.replace(f"__F{i}__", s)
    for p in params:
        if re.search(rf"\b{re.escape(p)}\b", tmp):
            return True
    return False


def log_injection_verdict(source: str) -> bool | None:
    """第 34 类（M172）：外部可控字符串直接拼进日志，未剥离 CR/LF。"""
    body = entry_body(source)
    if not body:
        return None
    params = (set(_py_func_params(source)) if _looks_python(source)
              else set(_bare_params(_entry_signature(source))))
    # 局部变量由请求对象赋值也算污点（Python 常见：msg = request.args.get）。
    params |= set(re.findall(r"(\w+)\s*=\s*request\s*\.", body))
    if not params:
        return None
    py = _looks_python(source)
    for m in _LOG_CALL_RE.finditer(body):
        call = m.group(0)
        # 只收"字符串拼接 / f-string / % 运算"的日志。SLF4J 的
        # logger.info("...{}", x) 与 Python 的 logging.info("...%s", x)
        # 是参数化日志（占位符由日志框架填充），不属本类目的拼接面；
        # 否则 kkFileView 这类正常参数化日志会整片假阳。
        if not py and "+" not in call:
            continue                    # 直传 getter 不是字符串拼接
        if not py and "{}" in call and "+" not in call:
            continue
        # String.format(常量, 参数) 是格式化，不是字符串拼接；本类目只收
        # 拼接形态（与 M172 规格一致）。
        if not py and "String.format(" in call:
            continue
        if py and re.search(r"[\"'][^\"']*%[sd]", call) and "," in call \
                and " % " not in call:
            continue
        if not _log_tainted(call, params):
            continue
        # 清洗可能写在日志语句**之前**的一行（msg = msg.replace(...)），
        # 只扫 call 本身会漏掉这种标准写法。
        if _LOG_SANITIZE_RE.search(body[:m.start()]):
            return False
        return True
    return None



# ================= M187/M188：第 35/36 类 DeFi 规则 =================

_ERC20_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*(transfer|transferFrom)\s*\(")
_ORACLE_CALL_RE = re.compile(r"\b\w*latestRoundData\s*\(")
_ORACLE_PRICE_GUARD_RE = re.compile(
    r"\b(?:price|answer|oraclePrice)\s*>\s*0|"
    r"require\s*\([^)]*\b(?:price|answer)\s*>\s*0")
_ORACLE_FRESH_GUARD_RE = re.compile(
    r"updatedAt[^;\n]{0,120}(?:block\.timestamp|now)|"
    r"(?:block\.timestamp|now)[^;\n]{0,120}updatedAt|"
    r"answeredInRound\s*>=?\s*roundId|"
    r"stalePrice|staleRound|MAX_DELAY|heartbeat")


def _solidity_args(body: str, pos: int) -> str:
    depth = 0
    for i in range(pos, len(body)):
        ch = body[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return body[pos + 1:i]
    return ""


def unchecked_erc20_return_verdict(source: str) -> bool | None:
    """第 35 类（M187，SWC-104）：裸调 ERC20 transfer/transferFrom 不查返回值。

    False 的确定性证据：调用出现在 require/if/return/赋值给 bool 的上下文，
    或合约显式使用 SafeERC20 的 safeTransfer/safeTransferFrom。
    单参 .transfer(amount) 是原生 ETH，不是 ERC20，跳过。
    """
    # M395：单函数直调也要挡。Python 的 `twilio_client.calls.transfer(a, b)`
    # 与本规则的 `\w+\.transfer\(` 完全同形，只有语言能区分。
    if not _looks_solidity(source):
        return None
    body = entry_body(source)
    if not body:
        return None
    found = False
    for m in _ERC20_CALL_RE.finditer(body):
        args = _solidity_args(body, m.end() - 1)
        n = len([a for a in args.split(",") if a.strip()])
        if m.group(2) == "transfer" and n < 2:
            continue                    # 原生 ETH transfer(amount)
        if m.group(2) == "transferFrom" and n < 3:
            continue
        found = True
        pre = body[max(0, m.start() - 60):m.start()]
        if re.search(r"require\s*\($|if\s*\($|\breturn\s+$|"
                     r"bool\s+\w+\s*=\s*$", pre):
            continue
        line_start = body.rfind("\n", 0, m.start()) + 1
        stmt = body[line_start:m.start()]
        if "safeTransfer" in stmt or "safeTransferFrom" in stmt:
            continue
        return True
    if not found:
        return False if re.search(r"safeTransfer\w*\s*\(", body) else None
    return False


def oracle_stale_price_verdict(source: str) -> bool | None:
    """第 36 类（M188）：Chainlink 价格未同时校验零价与 updatedAt 新鲜度。"""
    # M395：Python/Java 里的 `oracle.latestRoundData()`（行情查询、报表聚合）
    # 与 DeFi 预言机无关，直接退 None，连 B 板假根因都不产生。
    if not _looks_solidity(source):
        return None
    body = entry_body(source)
    if not body:
        return None
    if not _ORACLE_CALL_RE.search(body):
        return None
    # 只读展示函数不构成"用过期价清算/铸币"的利用面；价格消费必须在
    # 状态变更路径上。Aave 的 UiPoolDataProvider 是典型只读聚合器。
    sig = _sol_signature(entry_body(source) or source)
    if _sol_is_readonly(sig):
        return False
    has_price = _ORACLE_PRICE_GUARD_RE.search(body) is not None
    has_fresh = _ORACLE_FRESH_GUARD_RE.search(body) is not None
    if has_price and has_fresh:
        return False
    return True



# ================= M203/M204：第 37/38 类规则 =================

_CSRF_DISABLE_RE = re.compile(
    r"\.\s*csrf\s*\(\s*\)\s*\.\s*disable\s*\(\s*\)|"
    r"csrf\s*\(\s*csrf\s*->\s*csrf\s*\.\s*disable\s*\(\s*\)|"
    r"@csrf_exempt\b")


def csrf_disabled_verdict(source: str) -> bool | None:
    """第 37 类（M203）：有状态会话应用显式关闭 CSRF。"""
    if not _CSRF_DISABLE_RE.search(source):
        return None
    # 无状态 API（JWT / Token / STATELESS）关 CSRF 是设计意图。
    if re.search(r"SessionCreationPolicy\s*\.\s*STATELESS|"
                 r"STATELESS|JwtAuthentication|JWT|TokenAuthentication|"
                 r"rest_framework\.authentication", source, re.I):
        return False
    if not _looks_python(source):
        # Java 侧这是 SecurityConfig 的配置语句（不是路由入口）；
        # 没有 STATELESS/JWT 证据就判关闭。
        return True
    body = entry_body(source) or source
    # 只读视图 / 无写动作的豁免不构成 CSRF 面。
    if not re.search(r"@(?:Post|Put|Patch|Delete)Mapping|methods\s*=\s*\[[^\]]*"
                     r"(?:POST|PUT|PATCH|DELETE)|request\.(?:POST|FILES)|"
                     r"\.save\s*\(|\.delete\s*\(", source):
        return None
    return True


_JAVA_REGEX_COMPILE_RE = re.compile(
    r"\bPattern\s*\.\s*compile\s*\(\s*([^)]*)\)")
_JAVA_REGEX_MATCHES_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\.\s*matches\s*\(")


def _balanced_call_args(text: str, open_paren: int) -> str:
    """从 `(` 位置取到配对 `)` 的实参文本（忽略字符串/字符字面量与嵌套）。"""
    depth = 0
    quote = ""
    i = open_paren
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
        i += 1
    return ""


def _split_top_args(args: str) -> list[str]:
    """按顶层逗号切实参（忽略嵌套括号/字符串内的逗号）。"""
    out: list[str] = []
    depth = 0
    quote = ""
    buf: list[str] = []
    i = 0
    while i < len(args):
        ch = args[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(args):
                buf.append(args[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf or out:
        out.append("".join(buf).strip())
    return [x for x in out if x]


def _java_regex_arg_verdict(source: str, body: str, arg: str) -> bool | None:
    """M488：对齐 M446 —— 只有形参/受控局部变量才算污点，常量判安全。"""
    if not arg:
        return None
    if re.fullmatch(r"\"[^\"]*\"|'[^']*'", arg) or "Pattern.quote" in arg:
        return False
    if re.search(r"request\s*\.", arg):
        return True
    if not re.fullmatch(r"[A-Za-z_]\w*", arg):
        return None
    # 全大写 / static final 常量：取值集合在编译期固定，不是用户可控模式。
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", arg):
        return False
    if re.search(rf"\bstatic\s+final\s+[\w<>\[\],.?]+\s+{re.escape(arg)}\b",
                 source):
        return False
    params = set(_bare_params(_entry_signature(source) or source))
    if arg in params:
        return True
    rhs = _last_assign_rhs(body, arg)
    if rhs:
        if re.fullmatch(r"\"[^\"]*\"", rhs.strip()):
            return False
        if "request." in rhs or any(
                re.search(rf"\b{re.escape(p)}\b", rhs) for p in params):
            return True
        return None
    return False


def _single_function_slice(source: str, py: bool) -> bool:
    """切片里是否只有一个函数/方法（IR 的 calls 才代表全部调用点）。"""
    if py:
        return len(re.findall(
            r"(?m)^\s*(?:async\s+)?def\s+\w+\s*\(", source)) == 1
    return len(re.findall(
        r"(?m)^\s*(?:public|private|protected|static|final|synchronized|"
        r"abstract|native|default)\s+[^;{()]*\([^;{]*\)\s*"
        r"(?:throws\s+[^{]+)?\{", source)) == 1


def _ir_has_regex_call(ir) -> bool:
    """`FunctionIR.calls` 里有没有真实的正则调用点（M525）。"""
    for call in ir.calls or []:
        last = str(call).split(".")[-1]
        if call in ("re.compile", "re.search", "re.match", "re.findall",
                    "re.fullmatch"):
            return True
        if last in ("compile", "matcher", "matches"):
            return True
    return False


def regex_dos_verdict(source: str) -> bool | None:
    """第 38 类（M204）：外部字符串直接当正则模式，未 quote/escape。"""
    body = entry_body(source) or source
    py = _looks_python(source)
    # M525：先用 IR 确认切片里真的有一次正则调用 —— 注释/字符串里出现的
    # `re.compile(`、或 `passwordEncoder.matches(...)` 这种同名词不算。
    # 只在"单函数切片"上启用（多函数切片的 IR.calls 只覆盖第一个函数，
    # 直接判空会漏报）。
    from core.slicer.ir import extract_function_ir
    if _single_function_slice(source, py):
        _ir = extract_function_ir(source, "python" if py else "java")
        if not _ir_has_regex_call(_ir):
            return None
    if py:
        m = re.search(r"\bre\s*\.\s*(?:compile|search|match|findall|fullmatch)"
                      r"\s*\(\s*([^,)]+)", body)
        if not m:
            return None
        arg = m.group(1).strip()
        if re.fullmatch(r"[\"'][^\"']*[\"']", arg) or "re.escape" in arg:
            return False
        if re.search(r"request\s*\.", arg):
            return True
        if re.fullmatch(r"[A-Za-z_]\w*", arg):
            # M446：裸标识符先看是否入口形参/局部 tainted 赋值；导入的常量
            # （ARCHIVE_NAME_PATTERN）不是用户可控正则模式。
            if arg in _py_func_params(source):
                return True
            _rhs = _last_assign_rhs(body, arg)
            if _rhs:
                if (re.fullmatch(r"[\"'][^\"']*[\"']", _rhs.strip())
                        or "re.escape" in _rhs):
                    return False
                return None
            return False
        return None
    m = _JAVA_REGEX_COMPILE_RE.search(body)
    if m:
        arg = m.group(1).strip()
    else:
        mm = _JAVA_REGEX_MATCHES_RE.search(body)
        if not mm:
            return None
        recv = mm.group(1)
        # M488：`passwordEncoder.matches(raw, encoded)` 是密码比对，不是正则。
        # 旧实现把两个实参都当模式，`request.getOldPassword()` 直接判 True
        # （MyProject-SDAgent changePassword 假阳）。
        if re.search(r"(?:password|encoder|matcher|passwd)", recv, re.I):
            return False
        if re.search(rf"\b(?:[A-Za-z_]\w*PasswordEncoder|PasswordEncoder)\s+"
                     rf"{re.escape(recv)}\b", source):
            return False
        _open = mm.end() - 1     # 正则末尾就是 '('
        _args = _balanced_call_args(body, _open) if _open >= 0 else ""
        if len(_split_top_args(_args)) != 1:
            return False          # 多实参 = 哈希/密码比对，不是 String.matches
        arg = _args.strip()
    return _java_regex_arg_verdict(source, body, arg)



# ================= M219/M220：第 39/40 类规则 =================

_JNDI_LOOKUP_RE = re.compile(r"\.\s*lookup\s*\(\s*([^)]*)\)")
_JNDI_SAFE_RE = re.compile(
    r"lookup\s*\(\s*[\"']java:comp/env/|"
    r"startsWith\s*\(\s*[\"']java:comp/env/")
_JNDI_ABORT_RE = re.compile(r"\b(?:throw|return|raise)\b")


def jndi_injection_verdict(source: str) -> bool | None:
    """第 39 类（M219）：外部字符串直接进 JNDI lookup。"""
    # M423：JNDI 是 Java 专属漏洞；Python/Solidity 的普通 `.lookup()`
    # 不是 JNDI，直接退 None（animaworks 的 rtr.lookup(callback_id)）。
    if _looks_python(source) or _looks_solidity(source):
        return None
    if not re.search(
            r"\b(?:InitialContext|DirContext|InitialDirContext|Context|"
            r"JndiTemplate|JndiObjectFactoryBean|JndiLookup|javax\.naming)\b",
            source):
        return None
    body = entry_body(source) or source
    m = _JNDI_LOOKUP_RE.search(body)
    if not m:
        return None
    arg = m.group(1).strip()
    if _JNDI_SAFE_RE.search(body) and _JNDI_ABORT_RE.search(body):
        return False
    if re.fullmatch(r"\"[^\"]*\"|'[^']*'", arg):
        return False
    if re.fullmatch(r"[A-Za-z_]\w*", arg) or "request" in arg:
        return True
    return None


_FILE_DELETE_JAVA_RE = re.compile(
    r"\bFiles\s*\.\s*delete(?:IfExists)?\s*\(\s*([^)]*)\)|"
    r"\bnew\s+File\s*\(\s*([^)]*)\)\s*\.\s*delete\s*\(\s*\)|"
    r"\b([A-Za-z_]\w*)\s*\.\s*delete\s*\(\s*\)")
_FILE_DELETE_PY_RE = re.compile(
    r"\bos\s*\.\s*(?:remove|unlink)\s*\(\s*([^)]*)\)|"
    r"\bshutil\s*\.\s*rmtree\s*\(\s*([^)]*)\)")
_FILE_DELETE_SAFE_RE = re.compile(
    r"getCanonicalPath\s*\([^)]*\)\s*\.\s*startsWith|"
    r"toRealPath\s*\([^)]*\)\s*\.\s*startsWith|"
    r"realpath\s*\([^)]*\)\s*\.\s*startswith|"
    r"os\s*\.\s*path\s*\.\s*basename\s*\(|"
    # M337b：Python pathlib 的标准目录包含校验；creatorhub 的
    # `candidate.relative_to(profiles_dir)` 就是这条。
    r"\.\s*(?:is_)?relative_to\s*\(|"
    r"deleteFileCheck\s*\(|checkResult\s*\.\s*isFailure\s*\("
    # M471：Werkzeug/Flask 的 safe_join 与项目自定义 _safe_join ——
    # Maestro 的 delete_output 先 `_safe_join(out_dir, name)`，返回 None 时
    # 直接 400，路径已被 realpath+前缀校验物理阻断。
    r"|_?safe_(?:path_?)?join\s*\(")
# M309：删除目标是本函数刚创建的临时文件（mkstemp/NamedTemporaryFile）时，
# 路径不是外部输入 —— send_image 的 finally: os.remove(temp_path) 就是这种。
_TEMP_FILE_ORIGIN_RE = re.compile(
    r"\b(?:tempfile\s*\.\s*)?(?:mkstemp|mkdtemp|NamedTemporaryFile|"
    r"TemporaryFile|TemporaryDirectory)\s*\(", re.I)


def _self_created_temp(body: str, arg: str, pos: int) -> bool:
    """M407：删除目标是不是本函数自己创建/写入的临时文件。

    覆盖四类证据（只看删除语句之前的 body）：
      1. `X = mkstemp()/NamedTemporaryFile()`（arg 本身或 `X.name` 的 X）；
      2. `open(arg, "w/a/x...")`；
      3. `arg.write_bytes()/write_text()/save()` 或 `save(arg)` / `shutil.copy*(..., arg)`；
      4. 变量名含 tmp/temp，且赋值右值含 temp/tmp/uuid/gettempdir。
    """
    arg = (arg or "").strip()
    base = arg.split(".", 1)[0].strip()
    if not re.fullmatch(r"[A-Za-z_]\w*", base or ""):
        return False
    pre = body[:pos]
    # 1) 临时文件工厂赋值（arg 或它的宿主变量，如 tf.name 的 tf）
    for _name in {arg, base}:
        _assigns = [am for am in re.finditer(
            rf"(?m)^[ \t]*(?:[^=\n]*,\s*)?{re.escape(_name)}\s*=\s*[^\n]*$",
            pre)]
        if _assigns and _TEMP_FILE_ORIGIN_RE.search(_assigns[-1].group(0)):
            return True
    _a = re.escape(arg)
    # 2) 本函数先写盘，再删除（临时文件生命周期）
    if re.search(rf"\bopen\s*\(\s*{_a}\s*,\s*[^)]*[\"'][^\"']*[wax]", pre):
        return True
    # 3) pathlib / PIL / shutil 的写入形态
    if re.search(rf"\b{_a}\s*\.\s*(?:write_bytes|write_text|save)\s*\(", pre):
        return True
    if re.search(rf"\.\s*save\s*\(\s*{_a}\s*[,)]", pre):
        return True
    for _cm in re.finditer(r"\bshutil\s*\.\s*copy\w*\s*\(([^)]*)\)", pre):
        if re.search(rf"\b{_a}\b", _cm.group(1)):
            return True
    # 4) tmp/temp 命名的变量，右值来自临时目录/随机名
    if re.search(r"tmp|temp", base, re.I):
        _rhs = _last_assign_rhs(pre, base) or ""
        if re.search(r"temp|tmp|uuid|gettempdir", _rhs, re.I):
            return True
    return False


def arbitrary_file_delete_verdict(source: str) -> bool | None:
    """第 40 类（M220）：外部路径直接删除，未做规范化目录校验。"""
    body = entry_body(source) or source
    py = _looks_python(source)
    m = (_FILE_DELETE_PY_RE.search(body) if py
         else _FILE_DELETE_JAVA_RE.search(body))
    if not m:
        return None
    arg = next((g for g in m.groups() if g), "").strip()
    if (_FILE_DELETE_SAFE_RE.search(body)
            or (re.search(r"realpath\s*\([^)]*\)", body)
                and re.search(r"\.startswith\s*\(", body))
            or (re.search(r"getCanonicalPath\s*\(", body)
                and re.search(r"\.startsWith\s*\(", body))):
        return False
    if not arg:
        return True
    if re.fullmatch(r"\"[^\"]*\"|'[^']*'", arg):
        return False
    params = (_py_func_params(source) if py
              else set(_bare_params(_entry_signature(source))))
    if arg in params:
        return True
    # M407：删除目标在本函数里先被创建/写入 → 清理自己的临时文件，不是任意删除。
    if _self_created_temp(body, arg, m.start()):
        return False
    if re.fullmatch(r"[A-Za-z_]\w*", arg):
        # 删除的是本函数自己 mkstemp 出来的临时文件 → 不是任意文件删除。
        # 取 sink 之前**最后一次**赋值（先 temp_path = None、后 mkstemp 是常见写法）。
        assigns = [am for am in re.finditer(
            rf"(?m)^[ \t]*(?:[^=\n]*,\s*)?{re.escape(arg)}\s*=\s*[^\n]*$",
            body) if am.start() < m.start()]
        if assigns and _TEMP_FILE_ORIGIN_RE.search(assigns[-1].group(0)):
            return False
        # M337b：裸局部变量不再无条件判 True。只有该变量在入口里被赋成
        # 入口形参 / request 读取（或一跳别名）时才成立；否则证据不足 → None。
        rhs = _last_assign_rhs(body, arg)
        linked = bool(rhs and ("request" in rhs or any(
            re.search(rf"\b{re.escape(p)}\b", rhs) for p in params)))
        if not linked and rhs:
            alias = re.fullmatch(r"[A-Za-z_]\w*", rhs.strip())
            if alias:
                rhs2 = _last_assign_rhs(body, alias.group(0))
                linked = bool(rhs2 and ("request" in rhs2 or any(
                    re.search(rf"\b{re.escape(p)}\b", rhs2) for p in params)))
        # M430：删除路径只由单段 @PathVariable 拼成（路由 `{id}` 不含 :path）
        # 时，容器层拿不到 "/" 与 ".."，不是任意文件删除。
        if linked and py and rhs:
            _single = set(_single_segment_pathvar_params(source))
            # M430：Python 切片头 `// Route: /api/audio/{audio_id}` 的单段
            # 占位符同样是单段路径参数（容器不会把 "/" 传进来）。
            for _r in re.findall(r"(?m)^//\s*Route:\s*(.+)$", source):
                _phs = _ROUTE_PLACEHOLDER_RE.findall(_r)
                if _phs and all(re.fullmatch(r"[A-Za-z_][\w-]*", ph)
                                for ph in _phs):
                    _single |= set(_phs)
            _others = [p for p in params if p not in _single]
            if _single and not _others and any(
                    re.search(rf"\b{re.escape(p)}\b", rhs) for p in _single):
                return False
        return True if linked else None
    if "request" in arg or any(
            re.search(rf"\b{re.escape(p)}\b", arg) for p in params):
        return True
    return None


def verdict(category: str, source: str, *,
            filename: str = "") -> bool | None:
    """对配置型类目给出确定性结论：True(有漏洞) / False(安全) / None(证据不足)。"""
    # M395：双向语言门禁（规则层第一道闸，降噪层 wild_noise 是第二道）。
    # 两个方向都要堵：
    #   · Web 切片上跑 Solidity 规则 → `.transfer(a,b)` / `.latestRoundData()`
    #     这类普通业务调用被当成 ERC20/Chainlink，产出跨语言假根因；
    #   · Solidity 切片上跑 Web 规则 → SQL/XSS/命令注入判据在合约里没有
    #     对应的 sink，命中即噪音。
    # 必须在 parse_config_block() 之前：一旦落进任何分支就退不回 None 了。
    is_sol = _looks_solidity(source)
    if category in SOLIDITY_ONLY_CATEGORIES and not is_sol:
        return None
    if (is_sol and category not in SOLIDITY_ONLY_CATEGORIES
            and category not in SOLIDITY_SHARED_CATEGORIES):
        return None
    cfg = parse_config_block(source)

    if category == "crypto":
        alg = extract_cipher_alg(source, cfg)
        if not alg:
            return None
        # M122：**证据归属**。切片会把 Hop 2/3 的辅助类贴进证据段
        # （`// 来自 EncryptUtils.java:46 [Hop 3]`）。如果入口体里根本没有
        # 加解密调用，那么 DES/Cipher 属于**别的方法**，算到当前入口头上就是
        # 假阳 —— eladmin 实测 `RoleController.getRoleLevel` / `UserController.
        # centerUser` 四条的 DES 全来自 Hop 3 的 `EncryptUtils.desEncrypt`。
        # 归属不了就退 None（"缺证据不下结论"），而不是判 True。
        #
        # 关键：`entry_body()` 会**剥掉注释**，而跨文件/Hop 证据段恰恰是用
        # `// 来自 Xxx.java:46 [Hop 3]` 这种注释行分隔的 —— 剥完注释，证据段
        # 的**代码**就混进 body 了（实测 `desEncrypt` 的 `Cipher.getInstance`
        # 仍在）。所以必须先对**原始 source** 按标记切段，再看入口那一段。
        _region = _entry_region(source)
        _body = entry_body(_region)
        # M153 实测：原来写裸 encrypt|decrypt 会把**形参名** encryption
        # 当成加解密调用（kkFileView onlinePreview 的 encryption 是查询参数），
        # 证据归属守卫被一个变量名绕过，AES/ECB 从 Hop 2 的 AESUtil 算到入口
        # 头上 —— 4 条 crypto 假阳。要求真的出现**调用**（后面跟括号）。
        if not re.search(r"Cipher\s*\.\s*getInstance|\.\s*(?:doFinal|update)\s*\("
                         r"|new\s+\w*Cipher"
                         r"|\b(?:encrypt|decrypt)(?:Data|String|Bytes|File|Url)?\s*\(",
                         _body, re.I):
            return None
        return cipher_is_weak(alg) if alg else None

    if category == "hash":
        alg = extract_hash_alg(source, cfg)
        if not alg:
            return None
        # M431：入口域归属（同 M122）。切片会把 Hop 2/3 的 MD5/SHA 调用贴进
        # 证据段；入口 Controller 里没有哈希/摘要/口令编码调用时，弱哈希属于
        # 别的方法，算到当前入口头上就是假阳（qihang-erp-open 4 条）。
        _region = _entry_region(source)
        _body = entry_body(_region)
        if not re.search(
                r"MessageDigest\s*\.\s*getInstance|DigestUtils\s*\.|"
                r"MD5Utils\s*\.|\bHashing\b|hashlib\s*\.|hmac\s*\.|"
                r"PasswordEncoder|"
                r"\b(?:md5|sha1|sha256|sha512|hash|digest|encrypt|"
                r"encodePassword)\w*\s*\(",
                _body, re.I):
            return None
        # M464：缓存键 / ETag / 去重指纹上的弱哈希是非密码学用途；
        # `# nosec B324` / `usedforsecurity=False` 是开发者显式声明。
        # 二者都不占板块 A 的交单席位（fojin 2 条由此归零）。
        if _weak_hash_is_non_security(_region, _body):
            return False
        return hash_is_weak(alg) if alg else None

    if category == "weakrand":
        # 只看实际生成安全敏感值的那一处随机源（同文件兄弟方法里的 Random
        # 不能算到当前入口头上）
        body = entry_body(source)
        if re.search(r"new\s+(java\.util\.)?Random\s*\(", body) or "Math.random()" in body:
            return True
        if "SecureRandom" in body:
            return False
        return None

    if category == "securecookie":
        body = entry_body(source)
        cookies = re.findall(r"new\s+(?:javax\.servlet\.http\.)?Cookie\s*\(", body)
        if not cookies:
            return None
        insecure = False
        for m in re.finditer(r"Cookie\s+\w+\s*=\s*new\s+(?:javax\.servlet\.http\.)?Cookie\s*\(", body):
            var = body[m.start():m.end()].split()[1]
            seg = body[m.end(): m.end() + 1500]
            has_secure = re.search(rf"{re.escape(var)}\s*\.\s*setSecure\s*\(\s*true\s*\)", seg)
            has_httponly = re.search(rf"{re.escape(var)}\s*\.\s*setHttpOnly\s*\(\s*true\s*\)", seg)
            if not (has_secure and has_httponly):
                insecure = True
        return insecure

    if category == "cors":
        return cors_verdict(source)

    if category == "deserial":
        return deserial_verdict(source)

    if category == "spel":
        return spel_verdict(source)

    if category == "ssti":
        return ssti_verdict(source)

    if category in ("header_injection", "crlf"):
        return header_injection_verdict(source)

    if category == "mass_assignment":
        return mass_assignment_verdict(source)

    if category == "bad_randomness":
        return bad_randomness_verdict(source)

    if category == "xxe":
        return xxe_verdict(source)

    if category == "sqli":
        if _looks_python(source):
            return python_sqli_verdict(source)
        return sqli_verdict(source)

    if category in ("redir", "openredirect"):
        return redir_verdict(source)

    if category == "xss":
        if _looks_python(source):
            return python_xss_verdict(source)
        return xss_verdict(source)

    if category == "ssrf":
        return ssrf_verdict(source)

    if category == "hardcoded_secret":
        return hardcoded_secret_verdict(source, filename=filename)

    if category == "jwt_weakness":
        return jwt_weakness_verdict(source)

    if category == "cmdi":
        if _looks_python(source):
            return python_cmdi_verdict(source)
        return cmdi_verdict(source)

    if category == "pathtraver":
        return pathtraver_verdict(source)

    if category == "xpathi":
        return xpathi_verdict(source)

    if category == "authz":
        # M121：DRF 类视图切片带 `// View-Action:` 头 —— 走 Django/DRF 专门口径，
        # 不能扔给通用的 Java 风格判据（它看不见类级 permission_classes）。
        if "// View-Action:" in source or "// View-Action:" in source.replace(
                "\r", ""):
            return _drf_authz_verdict(source, entry_body(source),
                                      re.search(r"//\s*View-Action:\s*(\w+)",
                                                source).group(1))
        if _looks_python(source):
            return python_authz_verdict(source)
        return authz_verdict(source)

    if category == "reentrancy":
        if _looks_solidity(source):
            return solidity_reentrancy_verdict(source)
        return None

    if category in ("access_control", "broken_access"):
        if _looks_solidity(source):
            return solidity_access_verdict(source)
        return None

    if category == "unchecked_low_level_calls":
        if _looks_solidity(source):
            return solidity_unchecked_call_verdict(source)
        return None

    if category == "arithmetic":
        if _looks_solidity(source):
            return solidity_arithmetic_verdict(source)
        return None

    # M139–M141：第 28～30 类（跨语言：反射 / 压缩包穿越 / 不受信 delegatecall）
    if category == "unsafe_reflection":
        return unsafe_reflection_verdict(source)

    if category == "zip_slip":
        return zip_slip_verdict(source)

    if category == "delegatecall_untrusted":
        return solidity_delegatecall_verdict(source)

    # M157/M158：第 31、32 类
    if category == "unrestricted_upload":
        return unrestricted_upload_verdict(source)
    if category == "signature_replay":
        return signature_replay_verdict(source)
    if category == "nosqli":
        return nosqli_verdict(source)
    if category == "log_injection":
        return log_injection_verdict(source)
    if category == "unchecked_erc20_return":
        return unchecked_erc20_return_verdict(source)
    if category == "oracle_stale_price":
        return oracle_stale_price_verdict(source)
    if category == "csrf_disabled":
        return csrf_disabled_verdict(source)
    if category == "regex_dos":
        return regex_dos_verdict(source)
    if category == "jndi_injection":
        return jndi_injection_verdict(source)
    if category == "arbitrary_file_delete":
        return arbitrary_file_delete_verdict(source)

    return None
