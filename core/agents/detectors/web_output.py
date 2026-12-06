"""M526：rule_detectors 拆分模块 `web_output`（纯搬迁，判定逻辑未改）。

源区间：原 `core/agents/rule_detectors.py` L2290–L3895。跨模块调用由 facade 统一重绑定 globals，这里只导入**定义期**（装饰器/默认值/基类/类体/模块赋值）真正需要的早期符号。
"""
from __future__ import annotations

import re

from core.text_utils import strip_comments



def _split_args_generic_aware(args: str) -> list[str]:
    """按顶层逗号拆形参，**尖括号深度也算层级**。

    `_split_args` 只跟踪 `([{`，遇到 `Map<String, Object> m` 会在泛型里的
    那个逗号处断成两截，于是 `m` 的类型被读成 `Object>` —— 一个本该是
    「不知道」的类型被读成「Object」。这个靶场没踩到，但同一条链上的
    下一个样本会。
    """
    out, depth, cur = [], 0, ""
    for ch in args:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _param_decl_types(sig: str) -> dict[str, str]:
    """形参名 → 声明类型（**含泛型实参**）。`@RequestBody List<Long> x` → {x: List<Long>}。

    不要与后面那个同名的 `_param_types` 混用：它走 `_PARAM_SEG_RE`
    （`([A-Z]\\w*)(?:<[^>]*>)?\\s+(\\w+)`），泛型实参被 `?` 吃掉，
    `List<Long>` 只剩 `List` —— 而本靶场的 in / longin 之辨**全在泛型实参上**，
    丢掉它等于把唯一的事实支点丢了。函数名分开，免得后写的那份把这份覆盖掉
    （同名定义在 Python 里是静默后写胜出，不报错，极难发现）。
    """
    sig = re.sub(r"@\w+\s*(?:\([^()]*(?:\([^()]*\)[^()]*)*\))?", " ", sig)
    out: dict[str, str] = {}
    for seg in _split_args_generic_aware(sig):
        seg = seg.strip()
        if not seg or seg in ("final",):
            continue
        parts = seg.split()
        if len(parts) < 2:
            continue
        name = parts[-1].strip()
        out[name] = " ".join(parts[:-1]).replace(" final ", " ").strip()
    return out


def _segment_param_types(seg: str) -> dict[str, str]:
    """段内**所有**方法签名的形参类型并集（先到先得）。

    同一段里出现同名形参是常态（`id` 在十来个方法里都有），按方法体精确
    归属会让这段代码膨胀一倍。先到先得在本靶场的实测结果与人工核对一致；
    若将来出现"同名不同类型"导致误判，正确做法是**不表态**而不是挑一个，
    所以这里只用来放行 False，不用来判 True。
    """
    out: dict[str, str] = {}
    for m in re.finditer(r"\b(\w+)\s*\(([^()]*)\)\s*(?:throws[^{;]*)?\{", seg):
        for name, typ in _param_decl_types(m.group(2)).items():
            out.setdefault(name, typ)
    return out


def _concat_operand_taint(rhs: str, seg: str,
                          decls: dict[str, str] | None = None) -> bool | None:
    """SQL 拼接右值的**每一个操作数**是否都只能取到无害值。

    True  = 至少一个操作数能携带 `'`（污点成立）
    False = 所有操作数都能被类型/字面量锁定为无害
    None  = 有操作数查不出来

    与 `_operand_vars` 的分工：那个只认**裸变量**（`+ id +`），因此
    `Joiner.on("','").join(name_list)`、`username.get()`、
    `String.valueOf(id)` 三种形态一概看不见 —— micro_service_seclab 的
    `/in` `/longin` `/optinal_like` `/objectint` 四条就全部卡在这里，
    真漏洞和误报陷阱一起退回模型（模型对"拼进 SQL 的是 List"没有类型
    信息，只能猜）。
    """
    if decls is None:
        decls = _segment_param_types(seg)
    seen: list[bool | None] = []
    for part in _STR_LIT_RE.sub('""', rhs).split("+"):
        p = part.strip()
        if not p or p == '""':
            continue                       # 纯字面量
        if re.fullmatch(r"\d+[lLdDfF]?", p):
            continue                       # 数字字面量
        ids = _expr_identifiers(p)
        if not ids:
            # `Integer.valueOf(1)` / `System.currentTimeMillis()` 这类不引用
            # 任何局部变量的调用：结果与外部输入无关。
            seen.append(False)
            continue
        for v in ids:
            ty = decls.get(v)
            if ty:
                seen.append(_type_carries_taint(ty))
                continue
            # 局部变量：`List<Long> list = ...` / `int n = ...`
            m = re.search(
                rf"\b([A-Za-z_][\w.]*(?:\s*<[^<>]*>)?(?:\[\])?)\s+"
                rf"{re.escape(v)}\s*=(?!=)\s*([^;]+);", seg)
            if m:
                seen.append(_type_carries_taint(m.group(1)))
                continue
            seen.append(None)
    if any(s is True for s in seen):
        return True
    if seen and all(s is False for s in seen):
        return False
    return None


def _helper_concat_sql(source: str) -> bool | None:
    """多跳调用链里是否存在「形参拼进 SQL 并执行」。

    只看切片器产出的「跨文件辅助方法实现」段（`[Hop 1..N]`）。两个条件
    缺一不可，少一个就会误报：

      ① 段内有执行方法（execute / query / update / batchUpdate）
      ② 段内有字符串拼接造 SQL，且 `_concat_operand_taint` 判定成立

    返回值是三态，**False 与 None 的区分是这条判据的重点**：

      True  → 有操作数能把 `'` 带进 SQL，判漏洞
      False → **每一个**操作数都被类型或字面量锁死为无害，可以放行 safe
      None  → 有操作数查不出来（`Object`、没见过的工具类），不表态

    第三态曾经写成 `return False`（等同"不成立"，继续往下走到 None），
    于是"我查不出来"和"我确认它安全"混在一起。micro_service_seclab 的
    `/longin` 恰好落在这个缝里：操作数是 `List<Long>`，值域锁死，
    本该判 safe，却因为"不是裸变量"被判成"不成立"，最终交模型抽签。
    """
    i = source.find("跨文件辅助方法实现")
    if i < 0:
        return None
    seg = source[i:]
    if not _SQL_EXEC_RE.search(seg):
        return None
    decls = _segment_param_types(seg)
    seen: list[bool | None] = []
    for rhs in _sql_rhs_iter(seg):
        t = _concat_operand_taint(rhs, seg, decls)
        if t is True:
            return True
        seen.append(t)
    if seen and all(t is False for t in seen):
        return False
    return None



# ---------------- xss ----------------
#
# 判据与其它类不同：xss 问的是"外部可控字符串是否被**原样写进响应体**"。
# 但存储型 XSS 的写入点和回显点必然分居两个方法，单看写入方它是干净的
# （`XSS.store` 只把值放进 Cookie，返回常量）。这类只能靠跨路由串接证据判定。
#
# 证据形态（切片器 `taint_chain.render_chain_block` 产出）：
#     // ---- 跨路由串接证据 ----
#     // Cookie "xss"：XSS.store 写入 → XSS.show 读出
#     // 读取点方法体：
#     //   public String show(@CookieValue("xss") String xss) { return xss; }
#
# 判定顺序（先否定、后肯定，避免把"有防护"判成漏洞）：
#   1) 本方法有外部入参、且把参数值直接写进响应体 → 反射型，真
#   2) 本方法没有回显，但有串接证据 → 看**读取点**是否原样回显：
#        读取点直接 return 参数 / 写进响应体，且没有编码调用 → 存储型，真
#        读取点做了输出编码 → 假
#   3) 本方法无回显、也无串接 → 假（不是本类目的判定对象）

XSS_ECHO_SINK_RE = re.compile(
    # 五个方法全都要认：`printf` / `format` 在 OWASP 里占 sink 的 41%
    # （字面量格式串 55 条 + 用户可控格式串 51 条），只认 print/write/println
    # 会把它们的真阳性整批漏成"无回显"。
    r"\.\s*getWriter\s*\(\s*\)\s*\.\s*(?:print|write|println|printf|format)\s*\(|"
    r"\.\s*getOutputStream\s*\(\s*\)\s*\.\s*(?:write|printf|format)\s*\(|"
    # `return xss;` —— 原样交出变量
    r"return\s+[A-Za-z_]\w*\s*;|"
    # `return encode(xss);` 这类"过了一层函数"的返回同样是回显点。
    # 不能因为中间有调用就当作没有回显：是否安全由 encode 检测另行判定，
    # 两件事必须分开判，否则 `return encode(xss)` 会被漏成"无回显"。
    r"return\s+\w+\s*\([^)]*\)\s*;", re.I)

# `java.io.PrintWriter out = response.getWriter(); out.format(...)` ——
# 回显经过一个中间变量，连写形态 `getWriter().format(` 完全匹配不到。
# OWASP 的 01046/01047/01335/01417/01505/01583/02221 全是这个写法，
# 漏掉的后果不是"少报一个 sink"，而是整条落到"无回显 → False"，
# 也就是**静默放行真漏洞**（比误报危险，方向必须写死）。
_WRITER_VAR_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=(?!=)\s*[^;]*\.\s*getWriter\s*\(\s*\)")


def _echo_sink_hit(body: str) -> bool:
    """方法体里是否存在回显点（含 `PrintWriter` 中间变量形态）。"""
    if XSS_ECHO_SINK_RE.search(body):
        return True
    for m in _WRITER_VAR_RE.finditer(body):
        v = m.group(1)
        if re.search(rf"(?<![\w.]){re.escape(v)}\s*\.\s*"
                     r"(?:print|write|println|printf|format)\s*\(", body):
            return True
    return False

XSS_ENCODE_RE = re.compile(
    # `encode(?!Base64)` 是必须的负向前瞻：OWASP 的传播链模板里
    # `Base64.encodeBase64(...)` 是**数据变换**不是输出编码，
    # 宽写成 `encode\w*\(` 会让 00385 这类真漏洞被判成"已编码"→ 静默放行。
    r"encode(?!Base64)\w*\s*\(|escape\w*\s*\(|HtmlUtils\s*\.\s*htmlEscape|"
    r"StringEscapeUtils|ESAPI\s*\.\s*encoder|encodeForHTML|"
    r"Encode\s*\.\s*forHtml|Jsoup\s*\.\s*clean", re.I)
XSS_PARAM_RE = re.compile(
    r"@RequestParam|@PathVariable|@RequestHeader|@CookieValue|@ModelAttribute|"
    r"request\s*\.\s*getParameter\s*\(|request\s*\.\s*getHeader\s*\(", re.I)
# 输入可能来自**别的类**：入口手里只有一个包装对象。
#
#     SeparateClassRequest scr = new SeparateClassRequest(request);
#     String param = scr.getTheParameter("BenchmarkTest01507");
#
# 这里没有任何 `getParameter(`，但有包装对象上的取值调用。
#
# **`new Xxx(request)` 这一句本身不算判据**（曾用它，被记了一次错）：
# 同一个类里可能既有脏源也有安全源。OWASP 的 `SeparateClassRequest`
# 里 `getTheParameter` 走 `request.getParameter`，而 `getTheValue`
# 写着 `// This method is a 'safe' source.` 且 `return "bar";`。
# "请求对象整个传出去"这件事分不出取回来的是哪一种 ——
# 260 条调 `getTheValue` 的用例里 205 条真值是 safe，按"对象出门"判脏
# 会把 00887/00889/00890/00892/00894 这批**本来判对**的样本一起翻成误报。
#
# 所以判据落回**取值方法名**这个可逐行核对的事实上，且只认公认的脏源；
# `getTheValue` 这类"名字像但不是"的一律不认。认错的方向是把 205 条 safe
# 全判成漏洞，代价不对称。
_XSS_FOREIGN_SOURCE_RE = re.compile(
    r"\.\s*(?:getTheParameter|getParameter|getParameterValues|"
    r"getParameterMap|getHeader|getHeaders|getHeaderNames|getCookieValue|"
    r"getQueryString|getInputStream|getReader|getCookies)\s*\(", re.I)
# Spring MVC / JAX-RS 的**裸形参**同样绑定请求参数：
#     public static String reflect(String xss) { return xss; }
# 没有注解不等于没有外部输入。只有框架注入的几个类型（HttpServletRequest /
# HttpServletResponse / Model / Locale ...）不是用户可控值。
FRAMEWORK_INJECTED_TYPES = {
    "HttpServletRequest", "HttpServletResponse", "HttpSession", "ServletRequest",
    "ServletResponse", "Model", "ModelMap", "Locale", "Principal",
    "BindingResult", "Errors", "UriInfo", "WebRequest",
}
# 裸形参 = 一段「类型 变量名」，类型不是框架注入的那些。
# 逐段切分再判断，比堆正则前瞻可靠：正则在"字符串开头 + 负向断言 + 空白"这个
# 组合上很容易因为回溯把匹配吃掉（`String xss` 就死活匹配不上）。
_PARAM_SEG_RE = re.compile(r"([A-Z]\w*)(?:<[^>]*>)?\s+(\w+)")


def _bare_params(sig: str) -> list[str]:
    """返回签名里的裸形参（形如 ['xss']），用于判断入口是否接收外部输入。"""
    out: list[str] = []
    # 去掉注解与其参数，只留下「类型 变量名」序列
    sig = re.sub(r"@\w+\s*(?:\([^)]*\))?", " ", sig)
    for typ, name in _PARAM_SEG_RE.findall(sig):
        if typ in FRAMEWORK_INJECTED_TYPES:
            continue
        out.append(name)
    return out


_CHAIN_SEP = "// ---- 跨路由串接证据 ----"


def _chain_reader_body(source: str) -> str:
    """取出**非 db 介质**的串接证据里贴出的读取点方法体（去掉 `// ` 前缀）。

    db 介质的证据要排除在外：它的连接描述行以 `// 数据库持久层` 开头，同样
    以 `//` 起头，早期实现会把它一起吞进来，于是调用方误以为"有普通串接
    证据"，走进 (2) 分支判 False —— 而 db 证据本该由 (2b) 处理。
    """
    i = source.find(_CHAIN_SEP)
    if i < 0:
        return ""
    seg = source[i:]
    nxt = _SEP.search(seg[len(_CHAIN_SEP):])
    if nxt:
        seg = seg[: len(_CHAIN_SEP) + nxt.start()]
    j = seg.find("读取点方法体")
    if j < 0:
        return ""
    body_lines = seg[j:].splitlines()[1:]
    # 连接描述行（`// 数据库持久层 "x"：…`）在 "读取点方法体" 之前，不在
    # 这里；这里只看读取点正文。若正文里全是 db 连接留下的痕迹（方法体本身
    # 就是仓储调用），仍要返回空 —— 由 (2b) 处理，不要让 (2) 误判 False。
    out: list[str] = []
    for ln in body_lines:
        s = ln.strip()
        if not s.startswith("//"):
            break
        out.append(s[2:].lstrip())
    joined = "\n".join(out)
    if joined and not _has_plain_chain(source):
        return ""
    return joined


def _has_plain_chain(source: str) -> bool:
    """是否有 cookie/session/request/model 介质的串接连接（不含 db）。"""
    i = source.find(_CHAIN_SEP)
    if i < 0:
        return False
    seg = source[i:]
    nxt = _SEP.search(seg[len(_CHAIN_SEP):])
    if nxt:
        seg = seg[: len(_CHAIN_SEP) + nxt.start()]
    for ln in seg.splitlines():
        s = ln.strip()
        if s.startswith("// ") and not s.startswith("// 数据库持久层") \
                and "写入 →" in s:
            return True
    return False


def _entry_signature(source: str) -> str:
    """取入口方法的签名括号（用于判断有没有裸形参）。

    **不能写 `\\(([^)]*)\\)`**：形参上的注解带括号，且**先于**形参本身的括号闭合 ——

        public String vul2(@ApiParam(name = "payload", required = true)
                           @RequestParam String payload) {

    非贪婪的 `[^)]*` 会在 `@ApiParam(...)` 的 `)` 处停下，于是拿到的签名是
    `@ApiParam(name = "payload", required = true`，`_bare_params` 一个都析不出。
    症状是 `tainted` 为空集 → 回显值"追不到" → 整条样本退回模型，
    而且**不报错**（只是覆盖率悄悄掉了）。
    JavaSecLab 的 ReflectController.vul1/vul2、StoreController.vul 全栽在这里。

    正确做法是按括号深度配平，取到真正配平的那个右括号。
    """
    body = entry_body(source)
    # 跳过注解：注解名前面的 `@` 是唯一可靠的区分标志。
    # 不跳会匹配到 `@ApiOperation(...)` 或 `@GetMapping("/vul2")`。
    m = re.search(r"(?<![@\w])\b\w+\s*\(", body)
    if not m:
        return ""
    open_idx = m.end() - 1
    depth = 0
    for i in range(open_idx, len(body)):
        ch = body[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return body[open_idx + 1: i]
    return ""


# ---------------- 视图模板证据 ----------------
#
# 切片器会把「`model.addAttribute("k", v)` 写入的键，在 `return "view"`
# 指向的模板里被怎么渲染」贴进来（格式见 core/context/view_templates.py）：
#
#     // ---- 关联视图模板（视图名解析到的模板文件，渲染点原文）----
#     // src/main/resources/templates/vul/xss/other.html:118  不转义渲染 键 "html"
#     // >>  118| <p th:utext="${html}"></p>
#
# 这里解析成 {键: 是否不转义}。**只认证据块内部**，不拿整份模板字符串去扫，
# 理由与 `entry_body` 相同：范围内的事实才是事实。

_TEMPLATE_SEP = "// ---- 关联视图模板"
_TPL_HIT_RE = re.compile(r"不转义渲染\s+键\s+\"(?P<key>[^\"]+)\"")
_TPL_SAFE_RE = re.compile(r"转义渲染\s+键\s+\"(?P<key>[^\"]+)\"")


def _template_render(source: str) -> dict[str, bool]:
    """{model 键: 该键在模板里是否被不转义渲染}。"""
    i = source.find(_TEMPLATE_SEP)
    if i < 0:
        return {}
    seg = source[i:]
    out: dict[str, bool] = {}
    for ln in seg.splitlines():
        m = _TPL_HIT_RE.search(ln)
        if m:
            out[m.group("key")] = True      # 不转义一旦成立就锁定
            continue
        m = _TPL_SAFE_RE.search(ln)
        if m:
            out.setdefault(m.group("key"), False)
    return out


# 模板介质本身不构成漏洞时，返回 False 的理由要能站得住：
#   - 模板里只有 `th:text`（自动转义）→ 输入进不去 HTML 解析
#   - 本方法写入前做了编码 → 模板再怎么渲染都是被转义过的文本
# 这两条都是可逐行核对的事实，不需要模型理解模板语义。
_TPL_VIEW_LIT_RE = re.compile(
    r"\breturn\s+\"[A-Za-z0-9_./-]+\"\s*;|"
    r"new\s+ModelAndView\s*\(\s*\"[A-Za-z0-9_./-]+\"")


# ---------------- `printf` / `format` 的格式串位置 ----------------
#
# 同一个回显方法，脏值落在哪个参数位上，结论完全不同：
#
#   printf(java.util.Locale.US, "Formatted like: %1$s and %2$s.", obj)
#       → 格式串是编译期常量，脏值只作为 `%s` 的**实参**
#
#   printf(bar, obj)
#       → `bar` 自己被当成格式串。`%n` 换行、`%x` 宽度这类转换说明符
#         由用户控制，而且格式串里的字面量部分直接进响应体。
#
# 规则不看"转义没转义"（那需要理解 Formatter 语义），只核一件事：
# **格式串那个位置上是字面量还是变量**。这是可逐行核对的事实，与
# `hash` 类目核对算法名同构。
#
# 调用方把这当成"否定证据"使用：只有确认了"脏值不是格式串"，才允许在
# 同时存在编码调用时判 False。否则退回 None，把 Formatter 语义交给模型。
_FMT_SINK_RE = re.compile(
    r"\.\s*get(?:Writer|OutputStream)\s*\(\s*\)\s*\.\s*(?:printf|format)\s*\("
    r"(?P<args>[^;]*)\)\s*;", re.I)
_FMT_LOCALE_PREFIX_RE = re.compile(r"^\s*(?:java\s*\.\s*util\s*\.\s*)?Locale\s*\.\s*\w+\s*,")
_STR_LIT_ONLY_RE = re.compile(r"^\s*\"[^\"]*\"\s*$")


def _value_never_format_string(body: str) -> bool:
    """本方法里所有 `printf`/`format` 的**格式串位置**都是字面量。

    返回 True 的含义很窄：脏值只可能作为转换说明符的实参传进去，
    不存在"用户控制的格式串"。调用方据此才敢把 ENCODE 当作真防护。
    一处都找不到调用时返回 False —— 宁可退回模型，不做无依据的放行。
    """
    hits = list(_FMT_SINK_RE.finditer(body))
    if not hits:
        return False
    for m in hits:
        args = _FMT_LOCALE_PREFIX_RE.sub("", m.group("args").strip())
        first = args.split(",")[0]
        if not _STR_LIT_ONLY_RE.match(first):
            return False               # 格式串位置是变量（或拼接）→ 不由我们放行
    return True


# ---------------- 数据库介质的读取点 ----------------
#
# 串接层现在会为同一仓储字段上两个不同路由产出连接（见
# `taint_chain.build_chains` 的 db 分支）。证据形态：
#
#     // 数据库持久层 "xssMapper"：StoreController.vul 写入 → StoreController.getXssList 读出
#     // 读取点方法体：
#     //   public R getXssList(...) { ... }
#
# 与 cookie/session 的读取点不同，DB 的读取点**结构上**必须自己判一次：
# "从库里取出来的值，有没有原样进响应体"。判据与反射型一致（回显 + 无编码），
# 但这里额外允许一个前提 —— 读取点自己也有外部参数（列表接口常有查询条件），
# 那不改变结论：值来自库，不由该参数决定。

_DB_CHAIN_SEP = "// 数据库持久层"

# 仓储方法读出来的"值"直接当响应体返回。这是 XSS 类目成立的那一半：
#     return xssMapper.list();          → 库里存的原样字符串就是响应内容
#     return JSON.toJSONString(list);   → 序列化后进响应
_DB_DIRECT_ECHO_RE = re.compile(
    r"return\s+[^;]*\b\w*(?:Mapper|Dao|DAO|Repository|Service)\s*\.\s*\w+\s*\(", re.I)
# 从库取值的调用。MyBatis 的方法名由作者自定（`list` / `getStored` /
# `selectAll` / `page`），所以这里不按动词穷举，而是**排除写指令后
# 剩下的仓储调用**就算取值调用 —— 见 `_db_render_points`。
_DB_FETCH_CALL_RE = re.compile(
    r"\.\s*(?!insert|add|save|update|delete|remove|removeById|deleteById|"
    r"batchSave|merge|persist)[A-Za-z_]\w*\s*\(", re.I)
# 读出来的值被塞进**统一响应包装**（R.ok(...) / Result.success(...) /
# ResponseEntity.ok(...)）。项目把数据放进 JSON 字段，响应体本身是固定结构，
# 页面由前端渲染。这类**不构成本类目的证据支点**：
# 值确实进了响应，但"是否原样进 HTML"取决于前端怎么渲染，Java 侧看不到。
# 规则手里没有可核对的事实，按第 5 条只能 None。
# M305：包装类名不穷举。sz-boot-parent 用的是 `ApiResult.success(...)`，
# 旧词表只列了 R/Result/AjaxResult/CommonResult/ResponseEntity/BaseResponse，
# 于是三条 PUT 写接口被当成"库里的值直接进响应体"报成存储型 XSS。
# 按命名机制收口：任意 w*Result / w*Response / w*Resp 的统一 JSON 包装
# 都属于"结构固定、前端渲染"，Java 侧看不到不转义输出 → 退回 None。
_DB_WRAPPED_ECHO_RE = re.compile(
    r"return\s+(?:R|ResponseEntity|ServerResponseEntity|\w*Result|"
    r"\w*Response|\w*Resp)\s*\."
    r"\s*(?:ok|success|error|fail|data|of)\s*\(", re.I)


def _db_writer_takes_value(body: str) -> bool:
    """入口是不是**真的把外部字符串写进库**（而不是只按 id 删除/查询）。

    判据：仓储调用里出现了"值型实参"。只传主键/条件的不算：

        xssMapper.add(user, content, date);      → 有 String 值 → 是写入
        xssMapper.insertAll(content, ua, date);  → 是
        xssService.deleteById(id);               → 只有 int 主键 → 不是

    为什么要这层：`XSS.delete(int id)` 与 `XSS.save` 共用同一个 `xssMapper`
    字段，db 串接是双向的，于是 `delete` 也拿到了"读取点 = getStored 直接
    return list"。不区分"这个路由到底往库里写了什么"，就会把删除接口报成
    存储型 XSS —— 这正是"看见仓储调用就报漏洞"的那种廉价误报。
    """
    for m in re.finditer(
            r"(?P<recv>[A-Za-z_]\w*)\s*\.\s*(?P<verb>[A-Za-z_]\w*)"
            r"\s*\((?P<args>[^)]*)\)", body):
        recv = m.group("recv")
        verb = m.group("verb").lower()
        # 仓储字段（Mapper/Dao/Repository）一律算；Service 层只认
        # insert/add/save/update/persist —— createExportTask / createImportTask
        # 这类是提交异步任务，不是把内容写进库（hrm 4 条假阳的根因）。
        if not re.search(r"(?i)(?:mapper|dao|repository|repo)$", recv):
            if not re.search(r"(?i)service$", recv):
                continue
            if re.match(r"create(?:export|import)task$", verb):
                continue          # 异步任务，不是写内容
        if not re.match(r"(?:insert|add|save|update|create|persist|batch|merge)", verb):
            continue
        args = m.group("args")
        # 以字面量结尾、或含变量引用 → 有值型实参
        if re.search(r"[A-Za-z_]\w*", args):
            return True
    return False


def _repo_write_in_evidence(source: str) -> bool:
    """切片证据里是否能看到"值真的落库"的实现体。

    形态（`JavaImplResolver` 产出的证据块）：

        // ---- 跨文件证据：insertOne() 的接口实现类方法体 @ …/XssServiceImpl.java ----
        public int insertOne(String content, String ua) {
            final int code = xssMapper.insertAll(content, ua, DateUtil.now());
            return code;
        }

    判据是**证据段内出现了带值实参的仓储写调用**。只扫 `// ----` 之后的部分，
    入口体由 `_db_writer_takes_value` 单独处理 —— 两段语义不同，不能混扫。
    """
    i = source.find("// ----")
    if i < 0:
        return False
    seg = source[i:]
    for m in re.finditer(
            r"\b\w*(?:Mapper|Dao|DAO|Repository)\s*\.\s*(?P<verb>[A-Za-z_]\w*)\s*\("
            r"(?P<args>[^)]*)", seg):
        if not re.match(r"(?:insert|add|save|update|create|persist|batch|merge)",
                        m.group("verb"), re.I):
            continue
        if re.search(r"[A-Za-z_]\w*", m.group("args")) and '"' not in m.group("args")[:1]:
            return True
    return False


def _db_echo(readers: str) -> bool:
    """数据库读取点是否**直接把值交进响应体**。

    三档，都要能逐行核对：
      - 仓储方法的读取结果直接 `return …Mapper.list()`  → 真
      - `return R.ok(listPage)` 这类统一包装              → 假（结构固定，前端渲染）
      - 其余（`log.info(list)`、`list.forEach(...)`）     → 假（没进响应体）

    这条区分不是吹毛求疵：`StoreController.getXssList` 返回的是 MyBatis-Plus
    的 `R.ok().setData(listPage)`，真正触发 XSS 的是前端页面循环渲染后的
    innerHTML —— 模板文件里读不到这条链，Java 侧也没有可核对的"不转义输出"。
    判 True 会变成"看见写库就报漏洞"，那是最廉价也最容易被推翻的误报。
    """
    if _DB_WRAPPED_ECHO_RE.search(readers):
        return False
    if _DB_DIRECT_ECHO_RE.search(readers):
        return True
    # 读取点自己写响应体（getWriter().print(...)）也算回显
    return bool(re.search(r"getWriter\s*\(\s*\)\s*\.\s*(?:print|write|println)\s*\(", readers))


def _db_render_points(readers: list[str]) -> list[str]:
    """从 db 读取点里筛出**真正把库里的值交进响应体**的形态。

    db 连接是双向的：`XSS.save` 与 `XSS.delete` 共用 `xssMapper`，于是
    `save` 的读取点里会包含 `delete`；`delete` 的读取点里也会包含 `save`。
    不筛就会把"有连接"误读成"有回显"。

    判据只有一条且可逐行核对：**方法里既有"从库取值"又有"把值交出去"**。
    `delete` / `save` 都是写指令，没有取值；`getStored` 有取值且直接
    `return xssMapper.list()` —— 这一条算回显（库里原样字符串就是响应体）。

    读取点的第一段是它自己的签名 + 方法体，后面才是证据里附带的其它内容；
    **只看第一段**，避免把后面的写入方法当成读取点。
    """
    out: list[str] = []
    for body in readers:
        head = body.strip().split("// ----")[0].split("// 读取点方法体")[0]
        if _DB_WRAPPED_ECHO_RE.search(head):
            continue                     # 统一包装响应，无法判"不转义"
        has_fetch = bool(_DB_FETCH_CALL_RE.search(head))
        has_out = bool(_DB_DIRECT_ECHO_RE.search(head)) or bool(
            re.search(r"getWriter\s*\(\s*\)\s*\.\s*(?:print|write|println)\s*\(", head))
        if has_fetch and has_out:
            out.append(body)
    return out


def _db_readers(source: str) -> list[str]:
    """取出 db 串接证据里贴出的**每一个**读取点方法体（按 `//   ` 空行分段）。

    早先的实现每遇到一条 `数据库持久层 "x"：…` 就整段收一次，结果同一个读取点
    被重复收 6 遍，而最后那个真正回显的读取点反而没被收进来 —— 于是判定层
    看到"读取点都没有回显"，把存储型 XSS 判成安全。分段必须在**证据块内部**
    按分隔空行切，而不是按描述行切。
    """
    i = source.find(_DB_CHAIN_SEP)
    if i < 0:
        return []
    seg = source[i:]
    j = seg.find("读取点方法体")
    if j < 0:
        return []
    texts: list[str] = []
    cur: list[str] = []
    for ln in seg[j:].splitlines()[1:]:
        s = ln.strip()
        if not s.startswith("//"):
            break
        code = s[2:].lstrip()
        if not code:                      # `//   ` 空行 = 两个读取点之间的分隔
            if cur:
                texts.append("\n".join(cur))
                cur = []
            continue
        cur.append(code)
    if cur:
        texts.append("\n".join(cur))
    return texts


# ---------------- 外部输入来源（Source Gate） ----------------
#
# 污点型类目（needs_taint=True）的定义是"外部可控值流到汇聚点"。
# 若一个入口方法**根本没有外部输入**，它在语义上不可能构成污点型漏洞 ——
# 这不是启发式，是定义。
#
# 但这条闸门有个明确的适用边界，踩过才发现：
#   **它只能用来"降低置信度"，不能直接判 False。**
# 因为靶场里存在真值为 vuln、却故意不接收任何外部输入的样本：
#     @GetMapping("/vul")
#     public void vul() {                    // 无参
#         File file = new File(path);        // path 是类常量
#         new XMLDecoder(new BufferedInputStream(
#             new FileInputStream(file))).readObject();
#     }
# 作者标它为 vuln 的语义是"用了不安全的 API"，不是"外部输入可达"。
# Hello-Java-Sec 的 XMLDecoderVul 一对样本正好相反地证明了这一点：
# vul() 与 safe() **都不接收输入、读同一个常量文件**，真值却一个 True 一个
# False —— 差异不在输入侧，而在 `new XMLDecoder` vs `ObjectInputStream`。
# 所以任何"无外部输入 ⇒ 安全"的硬短路都会把这条真漏洞一起判掉。
#
# 因此本函数只暴露事实，由调用方决定怎么用：
#   - `scenario_hit` 层面：无输入 ⇒ 交模型之前先记账（VulnHypothesis 里体现）
#   - `xss_verdict` 这类本来就要求 has_param 的类目：直接用它
# 不要把它当成 verdict() 的全局短路闸门。

# 除形参与注解之外，request 对象本身还有一批读取入口。
# XSS_PARAM_RE 只覆盖了最常用的两个，这里补齐其余通道。
_REQUEST_READ_RE = re.compile(
    # M105：接收者不再写死 `request` —— `req` / `httpServletRequest` / `servletRequest`
    # 都是同一机制的常见命名（`req.getParameter("t")` 与
    # `request.getParameter("t")` 没有任何语义差别）。判据挂的是**方法名语义**
    # （getParameter/getHeader/…），不是变量名。
    r"\b(?:req|request|httpServletRequest|servletRequest)\s*\.\s*"
    r"(?:getParameter|getParameterValues|getParameterMap|"
    r"getHeader|getHeaders|getHeaderNames|getCookies|getInputStream|getReader|"
    r"getQueryString|getPathInfo|getRequestURI|getRemoteUser)\s*\(",
    re.I)


# ---------------- 容器「先放常量再覆盖」 ----------------
#
# OWASP 里有两组写法看起来一模一样、真值却相反，差别全在**覆盖的顺序**：
#
#   List:  bar = "alsosafe";
#          valuesList.add("safe"); add(param); add("moresafe"); remove(0);
#          bar = valuesList.get(1);
#      → remove(0) 之后剩余是 [param, "moresafe"]，下标 1 是常量 → 真值 False
#      → 若写 get(0)，剩余下标 0 就是 param                   → 真值 True
#      （"remove 之后第一个元素是 param" 可以直接从 add 的顺序核对出来，
#        不需要理解 List 的语义）
#
#   Map:   put("keyA", "a_Value"); put("keyB-N", param); put("keyC", "...");
#          bar = map.get("keyB-N");   // 拿到 param
#          bar = map.get("keyA");     // **被常量覆盖**      → 真值 False
#      → 若 get("keyA") 那行不存在，真值就是 True（00153 就是这样）
#
# 判据只有一个：**回显点之前 `bar` 的最后一次赋值上溯到什么**。
# 上溯到常量字面量 → 判 None（看见了覆盖，但 Formatter 语义仍不归规则管）；
# 仍能上溯到外部输入 → 保持 True。
#
# 为什么不直接判 False：`get(1)` 的"常量"依赖"remove 之后顺序如何"这条推演，
# 样本一旦变体（连 remove 两次、add 在 remove 之后）推演就错。规则只做
# "我现在不知道"的诚实表达，不拿推演冒充事实。

_LIST_ADD_RE = re.compile(
    r"(?P<var>[A-Za-z_]\w*)\s*\.\s*(?:add|push|offer|addLast)\s*\(\s*(?P<val>[^)]*)\)")
_LIST_REMOVE_RE = re.compile(
    r"(?P<var>[A-Za-z_]\w*)\s*\.\s*remove\s*\(\s*(?P<idx>\d+)\s*\)")
_MAP_PUT_RE = re.compile(
    r"(?P<var>[A-Za-z_]\w*)\s*\.\s*put\s*\(\s*\"(?P<key>[^\"]+)\"\s*,\s*(?P<val>[^)]*)\)")
_ASSIGN_RE = re.compile(
    r"^\s*(?:[\w<>\[\],.\s]+?\s+)?(?P<var>[A-Za-z_]\w*)\s*=(?!=)\s*(?P<rhs>.+)$")


def _literal_or_none(expr: str) -> str | None:
    """`"abc"` → abc；其他（变量/方法调用）→ None。"""
    m = re.fullmatch(r"\"([^\"]*)\"", expr.strip())
    return m.group(1) if m else None


def _element_is_constant(val: str, body: str, helpers: str = "",
                        params: set[str] | None = None, skip: str = "",
                        p2a: dict[str, str] | None = None) -> bool:
    """容器元素是否常量：先看字面量，再看能否跨方法上溯到常量。

    为什么需要第二步：OWASP 00867 的容器里装的是
    `param = scr.getTheValue(...)`，而 `SeparateClassRequest.getTheValue`
    的实现体是 `return "bar";` —— 逐行可核对的常量。只看字面量会把它当脏值，
    容器推演就白做了。`skip` 防自引用（`valuesList.add(bar)` 里 bar 就是
    当前正在解析的变量）。

    `p2a` 要先查：在 helper 体里 `param` 是形参，单看形参会一律被判成
    tainted；但调用点已经算过"这次传进来的是常量"（02734）。
    """
    if _literal_or_none(val) is not None:
        return True
    if not re.fullmatch(r"[A-Za-z_]\w*", val) or val == skip:
        return False
    if p2a and val in p2a:
        return p2a[val] == "lit"
    if not helpers:
        return False
    return _value_origin(body, val, helpers, params) == "lit"


def _last_assignment_untainted(body: str, var: str, helpers: str = "",
                               params: set[str] | None = None,
                               p2a: dict[str, str] | None = None) -> bool:
    """`var` 的最后一次赋值能否上溯到**常量字面量**。

    形如 `bar = valuesList.get(1)` / `bar = map.get("keyA")` 的赋值会回溯到
    同方法内该容器的 add / put 记录。回溯不到一律 False（= 不做判断，
    交回原逻辑）—— 绝不在"看不见"的时候断言安全。

    `helpers` 给定时，容器元素可以是"能跨方法上溯到常量的局部变量"
    （见 `_element_is_constant`），否则一律只认字面量。
    """
    lines = body.splitlines()
    last_rhs: str | None = None
    last_i = -1
    for i, ln in enumerate(lines):
        m = _ASSIGN_RE.match(ln)
        if m and m.group("var") == var:
            last_rhs, last_i = m.group("rhs"), i
    if last_rhs is None:
        return False

    if _literal_or_none(last_rhs) is not None:
        return True                     # 直接赋字面量

    m = re.search(r"\b(?P<cont>[A-Za-z_]\w*)\s*\.\s*get\s*\(\s*(?P<arg>[^)]*)\)", last_rhs)
    if not m:
        return False
    cont, arg = m.group("cont"), m.group("arg").strip()
    head = "\n".join(lines[: last_i + 1])

    # Map：按键回溯最后一次 put
    key = _literal_or_none(arg)
    if key is not None:
        val = None
        for pm in _MAP_PUT_RE.finditer(head):
            if pm.group("var") == cont and pm.group("key") == key:
                val = pm.group("val")
        return val is not None and _element_is_constant(val, body, helpers, params, var, p2a)

    # List：按 add 顺序 + remove 推演
    if re.fullmatch(r"\d+", arg):
        seq = [am.group("val").strip()
               for am in _LIST_ADD_RE.finditer(head) if am.group("var") == cont]
        for rm in _LIST_REMOVE_RE.finditer(head):
            if rm.group("var") == cont:
                k = int(rm.group("idx"))
                if 0 <= k < len(seq):
                    seq.pop(k)
        idx = int(arg)
        return idx < len(seq) and _element_is_constant(seq[idx], body, helpers, params, var, p2a)

    return False


def _container_proven_lit(body: str, var: str, helpers: str = "",
                          params: set[str] | None = None,
                          p2a: dict[str, str] | None = None) -> bool:
    """互斥控制流下的唯一例外：**所有路径都汇到常量**。

    形态（OWASP 02370/02457 的 helper，xpathi 类目 4 条 FP 里的两条）：

        String bar = "alsosafe";
        if (param != null) {
            valuesList.add("safe"); valuesList.add(param); valuesList.add("moresafe");
            valuesList.remove(0);
            bar = valuesList.get(1);        // [param, "moresafe"][1] = 常量
        }
        return bar;

    `if (param != null)` 不是常量条件，`_ambiguous_control_flow` 会按
    "取哪个都不对"拦下。这个模板里两条路径确实都汇到常量，但**必须同时**
    满足①②才敢判 lit：

      ① 最后一次赋值是 `cont.get(...)` 且 `_last_assignment_untainted`
         推演为真（容器 add/remove 序列回溯出字面量）；
      ② 进入该 if 之前的旧值（倒数第二次赋值）是字面量 ——
         guard 为假时 var 保持旧值。缺②的话 `String bar = param;` +
         容器覆盖会在 guard 为假时泄漏脏值，这条必须有，否则就是
         记忆第 5 条"兜底分支 return True"的变体。
    """
    spans = _assign_spans(body, var)
    if len(spans) < 2:
        return False
    rhs = _last_assign_rhs(body, var)
    if rhs is None or not re.search(r"\b[A-Za-z_]\w*\s*\.\s*get\s*\(",
                                    _strip_cast(rhs)):
        return False
    if not _last_assignment_untainted(body, var, helpers, params, p2a):
        return False
    prev_rhs = _strip_line_comment(spans[-2].group(1)).strip().rstrip(";").strip()
    return _literal_or_none(_strip_cast(prev_rhs)) is not None


def _const_char_value(body: str, var: str) -> str | None:
    """`var` 能否静态求值为**一个字符**（OWASP 的 `guess.charAt(n)` 模板）。

    这是本项目最喜欢的判据形态：不是"猜分支会不会走到"，而是
    `String guess = "ABC"; char switchTarget = guess.charAt(1);` 本身
    在编译期就是 `'B'` —— 可逐行核对的事实，不需要控制流建模。

    只认两种形态，其余返回 None：
      - `char x = 'B';`
      - `char x = <字符串字面量>.charAt(<数字>);`
        （`<字符串字面量>` 可以是直接写字面量，也可以是同方法内的局部变量，
         只要它最后一次赋值是字面量）
    """
    rhs = _last_assign_rhs(body, var)
    if rhs is None:
        return None
    rhs = _strip_cast(_strip_line_comment(rhs)).strip().rstrip(";").strip()

    m = re.fullmatch(r"'(?:\\.|[^'])'", rhs)
    if m:
        return rhs[1:-1]

    m = re.fullmatch(r"(?P<base>[A-Za-z_]\w*)\s*\.\s*charAt\s*\(\s*(?P<idx>\d+)\s*\)", rhs)
    if m:
        s = _literal_or_none(_last_assign_rhs(body, m.group("base")) or "")
        if s is None:
            return None
        idx = int(m.group("idx"))
        return s[idx] if idx < len(s) else None

    m = re.fullmatch(r'"(?P<s>[^"]*)"\s*\.\s*charAt\s*\(\s*(?P<idx>\d+)\s*\)', rhs)
    if m:
        idx = int(m.group("idx"))
        s = m.group("s")
        return s[idx] if idx < len(s) else None

    return None


def _switch_const_branch_rhs(body: str, var: str) -> str | None:
    """switch 的选择子可静态求值时，取**实际会走的那一支**给 `var` 赋的右值。

    为什么值得为它写一整套解析：OWASP 的 sqli/pathtraver 有一整族样本
    （00340 / 00366 / 00934 / 00935 / 01806 / 01808）长得一模一样 ——
    `charAt(1)` = `'B'` → `case 'B': bar = "bob";`，真值 safe。
    而 01803 / 01807 / 01814 用 `charAt(2)` = `'C'` → `bar = param;`，
    走的是脏值分支。**这两族在语法上天差地别只在那个下标**，
    靠"所有分支都赋字面量"是判不出来的（'C' 分支就赋脏值）。

    Fall-through 要处理：`case 'C': case 'D': bar = param; break;`
    命中 'C' 时段内是空的，赋值在下一段里。
    """
    for m in re.finditer(r"\bswitch\s*\(\s*([A-Za-z_]\w*)\s*\)", body):
        sw = m.group(1)
        if not re.search(rf"(?<![\w.]){re.escape(var)}\s*=(?!=)", _brace_block(body, m.end())):
            continue                     # 这个 switch 不动 var，不是我们要的
        val = _const_char_value(body, sw)
        if val is None:
            continue
        block = _brace_block(body, m.end())
        if not block:
            continue

        segs: list[tuple[list[str], str]] = []
        labels: list[str] = []
        pos = 0
        for lm in re.finditer(r"\b(case\s+(?:'(?:\\.|[^'])'|\d+)\s*:|default\s*:)", block):
            segs.append((labels, block[pos:lm.start()]))
            lbl = lm.group(1)
            if lbl.startswith("default"):
                labels = ["__default__"]
            else:
                c = re.search(r"'(?:\\.|[^'])'", lbl)
                labels = [c.group(0)[1:-1]] if c else [lbl]
            pos = lm.end()
        segs.append((labels, block[pos:]))

        hit = next((i for i, (lbs, _) in enumerate(segs) if val in lbs), None)
        if hit is None:
            hit = next((i for i, (lbs, _) in enumerate(segs) if "__default__" in lbs), None)
        if hit is None:
            continue

        for i in range(hit, len(segs)):
            seg = segs[i][1]
            am = re.search(rf"(?<![\w.]){re.escape(var)}\s*=(?!=)\s*([^;]+);", seg)
            if am:
                return _strip_line_comment(am.group(1)).strip()
            if re.search(r"\bbreak\s*;", seg):
                return None          # 该段自己 break 却没赋值：var 保持旧值
    return None


_JAVA_KEYWORDS = frozenset("""
new return if else for while do switch case default break continue throw throws try
catch finally int long short byte char boolean float double void String Object
null true false this super instanceof final static private public protected
""".split())


_QUALIFIED_RE = re.compile(r"\b(?:[A-Za-z_]\w*\s*\.\s*)+[A-Za-z_]\w*")


def _expr_identifiers(expr: str) -> set[str]:
    """表达式里的**裸局部变量名**（排除类名、方法名、字段访问、关键字）。

    这是"值来源"判定的前置过滤：`new String(Base64.decode(param.getBytes()))`
    里只有 `param` 是变量，`String`/`Base64` 是类名、`decode`/`getBytes`
    是方法名、`TESTFILES_DIR` 这类全大写是常量字段。

    点链要先整体处理，否则 `org.apache.commons.codec.binary.Base64` 的
    包名首段 `org` 会被当成变量（00930 就卡在这里：一个 `org` 让整条
    赋值链判不出常量）。判据是链里有没有大写段 —— 有就是全限定类名
    或常量字段链，整条不参与；没有就是 `obj.method` 形态，保留接收者。
    """
    def _chain(m: re.Match) -> str:
        parts = [p.strip() for p in m.group(0).split(".")]
        if any(p[:1].isupper() for p in parts):
            return " "
        # 末尾补一个点：`param.getBytes(` 抹成 ` param .`，否则残留的 `(`
        # 会让 `param` 被当成方法名排除掉（00930 就卡在这一格）。
        return " " + parts[0] + " . "

    cleaned = _QUALIFIED_RE.sub(_chain, expr)
    out: set[str] = set()
    for m in re.finditer(r"(?<![.\w])([A-Za-z_]\w*)", cleaned):
        name = m.group(1)
        if name in _JAVA_KEYWORDS or name[0].isupper():
            continue                      # 关键字 / 类名 / 全大写常量
        tail = cleaned[m.end():].lstrip()
        if tail.startswith("("):
            continue                      # 方法名
        out.add(name)
    return out


def _all_assigns_lit(body: str, var: str, helpers: str = "",
                     params: set[str] | None = None) -> bool:
    """`var` 的**每一处**赋值右式都只由 lit 变量/字面量构成。

    这是互斥控制流里最通用的一条：不需要知道"走哪条分支"，只需要知道
    **每条分支给的都是常量**，那么走哪条都是常量。OWASP 00930 就是这样：

        String bar = "";
        if (param != null) {
            bar = new String(Base64.decodeBase64(Base64.encodeBase64(
                    param.getBytes())));        // param 上溯到 "bar" 字面量
        }

    `bar` 被赋了两次、`if` 条件非恒定，`_ambiguous_control_flow` 会拦下，
    但两条路径的右式都是常量派生。

    方向写死为否定证据：**任一**赋值不可证常量就返回 False（= 不表态）。
    """
    if params is None:
        params = set(_bare_params(_entry_signature(body)))
    spans = _assign_spans(body, var)
    if not spans:
        return False
    for m in spans:
        rhs = _strip_line_comment(m.group(1)).strip().rstrip(";").strip()
        if not rhs:
            return False
        if _literal_or_none(rhs) is not None:
            continue
        ids = _expr_identifiers(rhs)
        if not ids:
            return False                  # 有无法归类的形态（下标/类型转换等）
        for v in ids:
            if v == var:
                return False              # 自引用：不表态，别递归下去
            if _value_origin(body, v, helpers, params) != "lit":
                return False
    return True


# ---------------- 值来源解析：sqli / pathtraver 共用的「常量顶掉脏值」闸门 ----------------
#
# 为什么要有这一层：容器覆盖、恒真分支、helper 返回常量这三种机制，此前只写在
# `xss_verdict` 里，而且只认变量名 `bar`、只扫入口体。OWASP 的 sqli/pathtraver
# 用的是**同一套模板**，但把同样的代码放进了同文件的 `private class Test`：
#
#     String bar = new Test().doSomething(request, param);   ← 入口体只有这一句
#     ...
#     private class Test {
#         public String doSomething(HttpServletRequest request, String param) {
#             if ((7 * 42) - num > 200) bar = "This_should_always_happen"; // 恒真
#             else bar = param;
#             return bar;
#         }
#     }
#
# 于是 sqli/pathtraver 看到"`bar` 拼进 SQL"就判 True —— 真值是 safe。
# 这不是判据写错，是**判据只挂在一个类目上**。
#
# 方向必须写死在这里：本层是**否定证据**，只能把 True 改成 False，
# 永远不反过来。返回 "unknown" 时调用方维持原判或退回模型。

def _split_ternary(rhs: str) -> tuple[str, str, str] | None:
    """把 `cond ? a : b` 拆成三段（按**顶层** `?` / `:` 切，跳过嵌套与括号）。"""
    depth = 0
    q = -1
    for i, ch in enumerate(rhs):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "?" and depth == 0:
            q = i
            break
    if q < 0:
        return None
    depth = 0
    for j in range(q + 1, len(rhs)):
        ch = rhs[j]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            return rhs[:q], rhs[q + 1:j], rhs[j + 1:]
    return None


def _const_branch_rhs(body: str, var: str) -> str | None:
    """`var` 的最后一次赋值落在**恒真分支**上时，返回那一支的右值表达式。

    与 `_const_branch_overrides` 同源，区别是它只回答 lit/var 二分，这里要
    拿到原始表达式 —— 因为右值可能又是一个 helper 调用或三元，需要继续上溯。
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
    for i in range(last_i, -1, -1):
        m = _IF_RE.search(lines[i])
        if not m:
            continue
        cond = _balanced_cond(lines[i], m.end())
        if cond is None or _const_cond_truth(cond, env) is not True:
            return None
        for cand in "\n".join(lines[i: min(last_i + 2, len(lines))]).splitlines():
            am = _ASSIGN_RE.match(cand)
            if am and am.group("var") == var:
                return am.group("rhs").strip().rstrip(";").strip()
            inline = re.search(rf"\b{re.escape(var)}\s*=(?!=)\s*(.+?);", cand)
            if inline:
                return inline.group(1).strip()
        return None
    return None


def _strip_line_comment(s: str) -> str:
    """去掉行尾 `//` 注释，但**跳过字符串字面量里的 `//`**。

    为什么必须做：`entry_body()` 会剥注释，但 `_sibling_methods()` 里的
    helper 实现体是原样的切片文本，注释还在：

        String bar = thing.doSomething(g90580); // reflection

    不剥的话右值变成 `thing.doSomething(g90580); // reflection`，
    既去不掉分号也匹配不上调用形态 —— 02183 就卡在这一行。
    注意不能直接 `split("//")`：`"http://x"` 会被切坏。
    """
    in_str = False
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == '"' and (i == 0 or s[i - 1] != "\\"):
            in_str = not in_str
        elif not in_str and s[i:i + 2] == "//":
            return s[:i].rstrip()
        i += 1
    return s


def _assign_spans(body: str, var: str) -> list[re.Match]:
    """**所有**对 `var` 的赋值（含行内 `if (c) x = y;`）。

    `_ASSIGN_RE` 是行首锚定的，对 `if (values != null) param = values[0];`
    完全瞎 —— 于是"最后一次赋值"退回到开头的 `String param = "";`，
    常量判定把**外部输入判成字面量**。OWASP 02272 就是这么变成漏报的：
    真值 vul，规则因为拿到 `""` 判了 safe。
    这是记忆第 30 条那类错误的又一形态：**扫的范围不对，正则再准也白搭**。
    """
    return list(re.finditer(
        rf"(?<![\w.]){re.escape(var)}\s*=(?!=)\s*([^;]+)", body))


def _last_assign_rhs(body: str, var: str) -> str | None:
    """`var` 最后一次赋值的右值（行内赋值也算）。

    必须去掉结尾分号与行尾注释：`(?P<rhs>.+)$` 会把 `;` 和 `// xxx` 一起吃进来，
    于是 `new Test().doSomething(request, param);` 用 `\\)\\s*$` 收尾的调用
    正则匹配不上，规则把它当成"来源不明"，一路退成 unknown。
    """
    rhs = None
    for ln in body.splitlines():
        hits = list(re.finditer(
            rf"(?<![\w.]){re.escape(var)}\s*=(?!=)\s*([^;]+)", ln))
        if hits:
            rhs = _strip_line_comment(hits[-1].group(1)).strip()
    return rhs


def _strip_cast(expr: str) -> str:
    """去掉前置强转：`(String) map.get("k")` → `map.get("k")`。"""
    return re.sub(r"^\s*\([A-Za-z_][\w.<>\[\]]*\)\s*", "", expr.strip())


def _looks_like_external(rhs: str) -> bool:
    """右值是否直接来自请求（含包装对象取值）。"""
    return bool(re.search(r"\b(?:request|req)\b|\bscr\s*\.", rhs))


def _helper_return(body: str) -> str | None:
    """helper 里最后一次 `return X;` 的 X。"""
    hits = re.findall(r"\breturn\s+([^;]+);", body)
    return _strip_line_comment(hits[-1]).strip() if hits else None


def _raw_params(sig: str) -> list[str]:
    """签名里的**全部**形参名（不过滤框架注入类型 —— 这里要的是位置对齐）。"""
    sig = re.sub(r"@\w+\s*(?:\([^)]*\))?", " ", sig)
    return [name for _typ, name in _PARAM_SEG_RE.findall(sig)]


def _split_args(args: str) -> list[str]:
    """按**顶层**逗号拆实参（`(String) x, y` 里的逗号不拆）。"""
    out, depth, cur = [], 0, ""
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _named_methods_with_sig(helpers: str, name: str) -> list[tuple[list[str], str]]:
    """同名方法的 [(形参名列表, 方法体)]。

    带形参名是为了做**位置映射**：`thing.doSomething(g55109)` 的实参是常量，
    但 helper 里写的是 `String r = i; return r;` —— 不把 `i` 映射回实参，
    就只能把形参一律当外部输入，于是这条 safe 样本判成漏洞。

    同名方法可能不止一个（OWASP 每个文件都有自己的 `private class Test`，
    跨文件还有 `Thing1/Thing2`），所以调用方必须按**实参个数**挑，
    不能拿第一个匹配就用 —— 00330 的 `thing.doSomething(x)` 就撞上了
    隔壁签名两参的 `doSomething(HttpServletRequest, String)`。
    """
    out: list[tuple[list[str], str]] = []
    for m in re.finditer(
            r"\b" + re.escape(name) + r"\s*\(([^)]*)\)\s*(?:throws[^{]*)?\{", helpers):
        depth, end = 1, len(helpers)
        for i in range(m.end(), len(helpers)):
            if helpers[i] == "{":
                depth += 1
            elif helpers[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        out.append((_raw_params(m.group(1)), helpers[m.end():end]))
    return out


def _brace_block(text: str, pos: int) -> str:
    """从 `pos` 之后第一个 `{` 起，取到配平的 `}`（含内部）。找不到返回 ""。"""
    i = text.find("{", pos)
    if i < 0:
        return ""
    depth = 0
    for k in range(i, len(text)):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return text[i + 1:k]
    return text[i + 1:]


def _ambiguous_control_flow(body: str, var: str) -> bool:
    """变量被"多条互斥路径"赋值 → 不判来源（控制流没建模）。

    两个真实踩到的形态：

      - switch：OWASP `01807` 最后一个分支是 `default: bar = "bobs_your_uncle";`，
        而实际选中的 'C' 走 `bar = param;`。"取最后一处赋值"会把**真漏洞判成
        safe**，比漏报危险。
      - 非恒定 if：`if (values != null) param = values[0];` 与开头的
        `String param = "";` 同时存在，取哪个都不对。OWASP `02272` 因此被判成
        safe（真值 vul）—— 那次是**漏报**，比误报更该拦住。

    **判据必须落在"这个 if/switch 真的给 var 赋了值"上。** 第一版写成
    "body 里有非恒定 if 且 var 被赋过多次"，结果 00365 的三次**顺序**赋值
    （`bar = "safe!"` → `get(keyB)` → `get(keyA)`）被一个无关的
    `if (param == null) param = "";` 连带判成互斥，安全样本翻成漏洞。
    """
    if len(_assign_spans(body, var)) <= 1:
        return False
    env = _numeric_locals(body)

    # switch：只看它自己那块里有没有给 var 赋值
    for m in re.finditer(r"\bswitch\s*\(", body):
        if re.search(rf"(?<![\w.]){re.escape(var)}\s*=(?!=)", _brace_block(body, m.end())):
            return True

    # if：行内赋值看同一行；块内赋值看配平的块
    for m in _IF_RE.finditer(body):
        cond = _balanced_cond(body, m.end())
        if cond is None or _const_cond_truth(cond, env) is not None:
            continue                    # 恒真/恒假由 `_const_branch_rhs` 精确处理
        start = m.end() + len(cond) + 1
        tail = body[start:]
        seg = _brace_block(body, start) if tail.lstrip().startswith("{") else tail.split(";")[0]
        if re.search(rf"(?<![\w.]){re.escape(var)}\s*=(?!=)", seg):
            return True
    return False


def _resolve_rhs_origin(rhs: str, body: str, helpers: str, depth: int,
                        var: str = "", params: set[str] | None = None,
                        p2a: dict[str, str] | None = None) -> str:
    """右值表达式的来源：'lit' / 'tainted' / 'unknown'。

    `p2a` = 形参名 → 实参来源（"lit"/"tainted"/"unknown"），用于进 helper 后
    继续追：`doSomething(g55109)` 里的 `i` 应该按 `g55109` 的来源算。
    """
    expr = _strip_cast(_strip_line_comment(rhs))
    params = params or set()
    p2a = p2a or {}

    # 三元：条件可求值就只看被选中那一支
    tri = _split_ternary(expr)
    if tri:
        cond, a, b = tri
        truth = _const_cond_truth(cond, _numeric_locals(body))
        if truth is None:
            return "unknown"
        return _resolve_rhs_origin(a if truth else b, body, helpers, depth + 1,
                                   var, params, p2a)

    if _literal_or_none(expr) is not None:
        return "lit"

    # 容器取值：先放常量再覆盖 / List remove 后下标指向常量 —— 已在
    # `_last_assignment_untainted` 里推演过，直接复用。
    if re.search(r"\b[A-Za-z_]\w*\s*\.\s*get\s*\(", expr):
        return "lit" if _last_assignment_untainted(body, var) else "unknown"

    # helper 调用：实现体在证据段里就进去看它 return 什么。
    # 接收者有三种形态，必须都认：
    #     doSomething(x)              ← 同文件静态方法
    #     new Test().doSomething(x)   ← 内部类实例（OWASP 的 Test）
    #     thing.doSomething(x)        ← 局部变量/字段（ThingInterface）
    # 第一版只写了前两种，`thing.doSomething(g55109)` 直接落到
    # `_looks_like_external`（实参里没有 request，于是 unknown）。
    cm = re.match(
        r"(?:(?:new\s+)?[\w.]+\s*\([^)]*\)\s*\.\s*|[\w.]+\s*\.\s*)?"
        r"(?P<name>[A-Za-z_]\w*)\s*\((?P<args>.*)\)\s*$",
        expr, re.S)
    if cm and depth < 6:
        name, args = cm.group("name"), cm.group("args")
        actuals = _split_args(args)
        for formals, impl in _named_methods_with_sig(helpers, name):
            if len(formals) != len(actuals):
                continue                  # 同名不同参：不是这个被调用的方法
            ret = _helper_return(impl)
            if ret is None:
                continue
            mapping = {
                f: _resolve_rhs_origin(a, body, helpers, depth + 1, f, params, p2a)
                for f, a in zip(formals, actuals)
            }
            got = _resolve_rhs_origin(ret, impl, helpers, depth + 1,
                                      ret if re.fullmatch(r"[A-Za-z_]\w*", ret) else "",
                                      set(formals), mapping)
            if got != "unknown":
                return got
        # 实现体读不到：只剩"调用点只喂了常量"这一个可核对的事实。
        # **但接收者是请求对象时先判脏**：`request.getParameter("p")` 的实参
        # 也只有字面量，若在这里放行，会把所有读参数的样本判成 safe ——
        # 这是本轮真实踩到的方向性错误（三条真漏洞冒烟直接翻成 False）。
        if _looks_like_external(expr):
            return "tainted"
        if not _looks_like_external(args) and _args_all_constant(
                args, body, helpers, depth, params, p2a):
            return "lit"
        return "unknown"

    # 裸变量：继续上溯一层（`bar = param;` 这种）
    if re.fullmatch(r"[A-Za-z_]\w*", expr) and depth < 6:
        if _looks_like_external(expr):
            return "tainted"
        if expr in p2a:
            return p2a[expr]           # 形参 → 实参来源（在调用点已经算过）
        if expr in params:
            return "tainted"           # helper/入口的形参 = 外部输入
        if _ambiguous_control_flow(body, expr):
            # 互斥路径一般"取哪个都不对"。两类可逐行核对的例外：
            #   ① 最后一次赋值是容器 get 且容器推演为常量、guard 前旧值
            #      也是字面量 —— 两条路径都汇到常量（_container_proven_lit）
            #   ② switch 选择子能静态求值 —— 走哪一支是编译期事实
            #      （_switch_const_branch_rhs，`charAt(1)` 那一族）
            # **必须与 `_value_origin` 里的两条例外保持一致**：两处是不同的
            # 递归入口，只改一处会留下"单独调用正确、真实链路仍 unknown"
            # 的假象（01806 就是这么卡住的）。
            if _container_proven_lit(body, expr, helpers, params, p2a):
                return "lit"
            branch = _switch_const_branch_rhs(body, expr)
            if branch is not None:
                return _resolve_rhs_origin(branch, body, helpers, depth + 1,
                                           expr, params, p2a)
            if _all_assigns_lit(body, expr, helpers, params):
                return "lit"
            return "unknown"
        sub = _const_branch_rhs(body, expr) or _last_assign_rhs(body, expr)
        if sub is None:
            return "unknown"
        return _resolve_rhs_origin(sub, body, helpers, depth + 1, expr, params, p2a)

    if _looks_like_external(expr):
        return "tainted"
    return "unknown"


def _args_all_constant(args: str, body: str, helpers: str, depth: int,
                       params: set[str] | None = None,
                       p2a: dict[str, str] | None = None) -> bool:
    """实参是否**全部**能上溯到常量（字面量，或值为字面量的局部变量）。

    "调用点没把任何外部输入喂进去"是一个可逐行核对的事实：

        String g55109 = "barbarians_at_the_gate";   // 常量
        String bar = thing.doSomething(g55109);     // 实参只有这个常量

    边界（必须写在代码里，否则以后会把它当万能钥匙）：它**不**证明 helper
    内部没有别的输入通道（静态字段、请求上下文、ThreadLocal）—— 那超出单
    方法静态分析的范围。所以只在实现体读不到时使用，且实参不能为空。

    OWASP 的 `00330` / `02183` 就是这个形态，注释也写着
    "This is static so this whole flow is 'safe'"。
    """
    parts = [p.strip() for p in args.split(",") if p.strip()]
    if not parts:
        return False
    for p in parts:
        if _literal_or_none(p) is not None:
            continue
        if re.fullmatch(r"[A-Za-z_]\w*", p):
            got = _resolve_rhs_origin(p, body, helpers, depth + 1, p,
                                      params or set(), p2a)
            if got != "lit":
                return False
            continue
        return False                      # 嵌套调用/表达式：不表态
    return True


def _value_origin(body: str, var: str, helpers: str = "",
                  params: set[str] | None = None) -> str:
    """`var` 在给定作用域里的值来源：'lit' / 'tainted' / 'unknown'。"""
    if params is None:
        params = set(_bare_params(_entry_signature(body)))
    if _ambiguous_control_flow(body, var):
        # 互斥控制流里两类**可判定**的例外：走哪条路径值都确定。
        #   ① 容器先放常量再覆盖（02370 形态，见 _container_proven_lit）
        #   ② switch 选择子可静态求值（01806 的 charAt(1) 形态）
        # 顺序有意义：容器判据更严（要求 guard 前旧值也是字面量），先试它。
        if _container_proven_lit(body, var, helpers, params):
            return "lit"
        branch = _switch_const_branch_rhs(body, var)
        if branch is not None:
            return _resolve_rhs_origin(branch, body, helpers, 0, var, params)
        if _all_assigns_lit(body, var, helpers, params):
            return "lit"
        return "unknown"
    rhs = _const_branch_rhs(body, var) or _last_assign_rhs(body, var)
    if rhs is None:
        # 没有任何赋值：可能是裸形参（真外部输入），也可能是字段
        return "tainted" if var in params else "unknown"
    return _resolve_rhs_origin(rhs, body, helpers, 0, var, params)


def _operand_vars(rhs: str) -> list[str] | None:
    """把拼接右值拆成"需要判定来源"的局部变量；出现调用则返回 None。

    返回 None 表示"这条拼接里有函数调用，不归本闸门管"（`_concat_only_sanitized`
    已经处理那种形态），避免两个判据互相踩。
    """
    bare = _STR_LIT_RE.sub('""', rhs)
    out: list[str] = []
    for part in bare.split("+"):
        p = _strip_cast(part.strip())
        if not p or p == '""':
            continue
        if "(" in p:
            return None
        if re.fullmatch(r"[A-Za-z_]\w*", p):
            out.append(p)
        elif re.fullmatch(r"[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)+", p):
            # 字段访问（`Utils.TESTFILES_DIR`）：不归本闸门判，见下
            return None
    return out


def _sql_concat_all_constant(body: str, helpers: str) -> bool:
    """SQL 拼接的操作数是否**每一个**都能上溯到常量。

    只处理纯局部变量的拼接（出现调用/字段访问就退出，交给别的判据）。
    """
    seen = False
    for rhs in _sql_rhs_iter(body):
        vars_ = _operand_vars(rhs)
        if vars_ is None:
            return False
        for v in vars_:
            seen = True
            if _value_origin(body, v, helpers) != "lit":
                return False
    return seen


_FIELD_REF_RE = re.compile(r"^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)+$")

# 所有会"真的碰文件"的构造/调用。`FileOutputStream` 必须单列 ——
# `new\s+File\b` 匹配不到 `new java.io.FileOutputStream(...)`，
# 而 OWASP 00220/00628 正是用 FileOutputStream 承载路径变量的。
_PATH_API_RE = re.compile(
    r"(?:Paths\s*\.\s*get|new\s+(?:java\.io\.)?File(?:Input|Output)?Stream"
    r"|new\s+(?:java\.io\.)?File|FileInputStream|FileOutputStream|RandomAccessFile)\s*\(")


def _path_operand_is_constant(expr: str, body: str, helpers: str,
                              params: set[str]) -> bool | None:
    """路径实参/左式是否**只由常量与字段前缀**构成。

    True = 全常量；False = 有脏值或不可判形态；None = 这条表达式里
    一个局部变量都没有（纯字面量/纯字段），本闸门没有判断依据。
    """
    ok, checked = True, False
    for part in _STR_LIT_RE.sub('""', expr).split("+"):
        p = _strip_cast(part.strip())
        if not p or p == '""':
            continue
        if re.fullmatch(r"[A-Za-z_]\w*", p):
            checked = True
            if _value_origin(body, p, helpers, params) != "lit":
                ok = False
        elif _FIELD_REF_RE.match(p):
            leaf = p.split(".")[-1].strip()
            if re.search(rf"\b{re.escape(leaf)}\s*=(?!=)", body):
                ok = False           # 字段被写过，可能承载输入
        elif re.fullmatch(r"\d+", p) or re.fullmatch(r"\"[^\"]*\"", p):
            continue
        else:
            ok = False               # 调用/下标等：不表态
    return ok if checked else None


def _path_concat_all_constant(body: str, helpers: str) -> bool:
    """拼进文件 sink 的那个值是否只由「常量 + 字段前缀」构成。

    两种形态都要覆盖，此前只做了第一种：

      ① 中间变量：`String fileName = Utils.TESTFILES_DIR + bar;`
         之后 `new FileOutputStream(fileName)` —— 只看拼接左式。
      ② **直接构造**：`new java.io.File(bar, "/Test.txt")` /
         `Paths.get(prefix + bar)` —— 没有中间赋值可扫。OWASP 的
         pathtraver 大量用这一形态（00217/00220/00621/00863 …），
         漏掉它就等于这条闸门在这些样本上从来没生效过。

    字段前缀（`Utils.TESTFILES_DIR`）的值不参与判定（那是另一个类的常量，
    本判据不追），但要求它**在本方法内没被重新赋值** —— 否则它可能承载
    外部输入，`this.base = param` 之后拼进路径就是真漏洞。

    必须至少核到一个**局部变量**，否则不算通过：全靠字段/字面量拼出来的
    路径没有判断依据，交给别的判据。
    """
    params = set(_bare_params(_entry_signature(body)))

    # ① 中间变量形态
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);", body):
        var, rhs = m.group(1), m.group(2)
        if "+" not in rhs:
            continue
        if not re.search(rf"{_PATH_API_RE.pattern}[^;]*\b{re.escape(var)}\b", body):
            continue
        # 不要求 RHS 里有字符串字面量：文件路径的前缀常常是字段
        # （`Utils.TESTFILES_DIR + bar`），一个引号都没有。
        if _path_operand_is_constant(rhs, body, helpers, params) is True:
            return True

    # ② 直接构造形态：文件 API 的实参里直接出现裸变量
    for m in _PATH_API_RE.finditer(body):
        args = _balanced_cond(body, m.end())
        if args is None:
            continue
        hits = 0
        verdict = True
        for a in _split_args(args):
            if not a:
                continue
            got = _path_operand_is_constant(a, body, helpers, params)
            if got is None:
                continue
            hits += 1
            if got is False:
                verdict = False
        if hits and verdict:
            return True
    return False


# ---------------- 三元 / 循环：「常量分支可直接判定」 ----------------
#
# OWASP 用一堆"看起来像分支、其实恒真恒假"的写法来承载 true/false 样本，
# 这些条件全部只由编译期常量构成（`(7 * 18) + num > 200`），不可能失败。
#
# 结论的方向是**精确**的，先想清楚再落地：
#
#   恒真分支被选中 → 该分支赋字面量 ⇒ 脏值没进回显 ⇒ 安全（可以判 False）
#   恒真分支被选中 → 该分支赋 param  ⇒ 脏值进回显     ⇒ 真漏洞（维持 True）
#
# 所以这是"否定证据"性质的闸门：它只会把 True 改成 False，绝不反过来。
# 恒假条件、循环（OWASP 的循环一律是 `while(false)`，一次都不执行）、
# 或者条件里出现任何变量，一律不介入 —— 返回"无法判定"。
#
# 之前我把它写成"If 分支里出现字面量赋值就交模型"，方向保守但会白白丢掉
# 一批可判定的安全样本；正确的做法是判**哪一支会被选中**，再读那一支的值。

_IF_RE = re.compile(r"\bif\s*\(")
_WHILE_RE = re.compile(r"\bwhile\s*\(")


def _balanced_cond(line: str, start: int) -> str | None:
    """从 `start`（左括号之后）取到配平的右括号，返回括号内文本。"""
    depth = 1
    for k in range(start, len(line)):
        ch = line[k]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return line[start:k]
    return None


def _numeric_locals(body: str) -> dict[str, str]:
    """局部变量里哪些是**编译期常量数字**：`int num = 106;` → {num: "106"}。

    OWASP 的条件全部写在这类变量上（`(7 * 18) + num > 200`）。必须代入
    **真实数值**而不是占位符 —— 代入 0 会把 `252 > 200` 从真算成假。
    右侧只要出现标识符或方法调用就不算常量，不代入。
    """
    out: dict[str, str] = {}
    for m in re.finditer(
            r"\b(?:int|long|short|byte|double|float)\s+(\w+)\s*=(?!=)\s*([^;]+);",
            body):
        name, rhs = m.group(1), m.group(2).strip()
        if re.search(r"[A-Za-z_$]", rhs):
            continue                     # 右侧含变量/调用 → 不是编译期常量
        if re.fullmatch(r"[\d\s.+\-*/%()]+", rhs):
            out[name] = rhs
    return out


