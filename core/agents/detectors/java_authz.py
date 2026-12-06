"""M526：rule_detectors 拆分模块 `java_authz`（纯搬迁，判定逻辑未改）。

源区间：原 `core/agents/rule_detectors.py` L6117–L7244。跨模块调用由 facade 统一重绑定 globals，这里只导入**定义期**（装饰器/默认值/基类/类体/模块赋值）真正需要的早期符号。
"""
from __future__ import annotations

import re

from core.text_utils import strip_comments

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
_ANCHORED_REGEX_ALLOW_RE = re.compile(
    r"Pattern\s*\.\s*compile\s*\(\s*\"(?P<pat>[^\"]+)\"\s*\)")
_MATCHES_NOPARAM_RE = re.compile(r"\.\s*matches\s*\(\s*\)")
# 出现这些 → 拦截的是"字符/片段"（黑名单），天然可绕
_HELPER_DENY_RE = re.compile(
    r"\.\s*contains\s*\(\s*\"|"                       # content.contains("|")
    r"\.\s*indexOf\s*\(\s*\"|"                        # content.indexOf("..")
    r"\bblack_?list\b|\bdeny_?list\b|\bblackList\b|"   # 变量就叫黑名单
    r"\.\s*matches\s*\(\s*\"[^\"]*[\[\]\.\*\+\?]", re.I)

def _named_method_bodies(sib: str, names: set[str]) -> list[tuple[str, str]]:
    """在证据段里只截出**名字命中**的方法体，返回 [(方法名, 方法体)]。

    为什么必须截：`sib` 是整个 `// ----` 之后的内容 —— 同文件辅助方法整块、
    跨文件实现体、装配证据全在里面。原来 `_helper_guard_nature` 对每个候选
    名字在整段 `sib` 上做正则，等于"在这个 Controller 里所有非路由方法 +
    所有跨文件证据中找白名单"。两个后果都真实出现过：

      - `CommandController.vul3` 的 `switch(actionCode)` 落在同文件另一个路由
        方法里，被当成"当前入口做了枚举校验"，**真漏洞被静默判 safe**；
      - 只要同一个类里有任何一个别的私有方法写了 `ALLOWED.contains(x)`，
        当前入口就会被判 safe —— 而它可能压根没调过那个方法。

    正确做法就是这里的做法：先确定"入口实际调了哪些名字"，再只取这些名字
    的实现体。判断范围先于判断内容（记忆第 30 条）。
    """
    out: list[tuple[str, str]] = []
    for name in sorted(names):
        # 必须允许 throws 子句：OWASP 的 helper 签名是
        #     public String doSomething(HttpServletRequest request, String param)
        #             throws ServletException, IOException {
        # 少这一段，`\s*\{` 匹配不到，helper 一个都截不出来 —— 症状是
        # 规则"读不到实现体"，然后一路退回模型，不报错。
        for m in re.finditer(
                r"\b" + re.escape(name) + r"\s*\([^)]*\)\s*(?:throws[^{]*)?\{", sib):
            depth, end = 1, len(sib)
            for i in range(m.end(), len(sib)):
                if sib[i] == "{":
                    depth += 1
                elif sib[i] == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
            out.append((name, sib[m.end():end]))
    return out


def _is_anchored_charset_guard(impl: str, sib: str) -> bool:
    """实现体是不是"锚定字符集正则 + matches() 全串匹配"这种白名单。

    形态（java-sec-code `SecurityUtil.cmdFilter`）：

        Pattern.compile("^[a-zA-Z0-9_/\\.-]+$")   ← 类字段，不一定在 impl 里
        if (!FILTER_PATTERN.matcher(input).matches()) return null;   ← 在 impl 里
        return input;

    为什么算白名单：`matches()` 是全串匹配，配上 `^…+$` 的字符集，等价于
    "每个字符都必须在集合内"。空格 / `;` / `|` / `&` / `$` 全被拒绝，
    `"ls -la " + input` 这种拼接没有注入面。

    为什么不干脆认所有 `.matcher(`：`Pattern.compile(".*")`、
    `Pattern.compile("[abc]")`（未锚定 = `find` 语义）、
    `Pattern.compile("cat|dog")`（片段之一）全都拦不住注入。
    只认**锚定 + 纯字符集**，其余不表态。
    """
    if not _MATCHES_NOPARAM_RE.search(impl):
        return False
    for m in _ANCHORED_REGEX_ALLOW_RE.finditer(sib):
        pat = m.group("pat")
        anchored = pat.startswith("^") or pat.endswith("$")
        if not anchored:
            continue
        # 有 `|` → 是"几个片段之一"，不是字符集枚举
        if "|" in pat:
            continue
        # 主体必须只剩字符类 `[...]`、量词、锚点、转义。
        # 出现裸字母（除转义外）说明它匹配的是**具体字符串**，不是字符集。
        body = pat.replace("^", "").replace("$", "")
        body = re.sub(r"\[[^\]]*\]", " ", body)      # 挖掉字符类
        body = re.sub(r"\\[A-Za-z]|\\[^\w]", " ", body)  # 挖掉转义
        body = re.sub(r"[+*?{}\s]", " ", body)       # 挖掉量词
        if re.search(r"[A-Za-z0-9_.]", body):
            continue                                  # 还剩裸字面 → 不是字符集
        return True
    return False


def _helper_guard_nature(body: str, sib: str) -> bool | None:
    """入口调了认不出的校验函数，但辅助段里能读到它的实现 —— 判性质。

    返回 False=safe（值级白名单可确认）、None=规则不该下结论。
    **不返回 True**：黑名单读到了也不代表"一定可绕"。

    为什么不肯给 True —— 这是本轮踩出来的边界，两次都栽在同一处：

    `java-sec-code` 的 `SecurityUtil.pathFilter(filepath)` 是
    `indexOf('%')` 循环 URLDecode 之后再判 `contains("..")`；
    `Hello-Java-Sec` 的 `Security.checkOs(filepath)` 是
    `black_list = {"|", ",", "&", "&&", ";", "||"}` 循环 `contains(s)`。
    两个都是黑名单，但**两个靶场都把对应路由标成 safe**。

    起初我把"黑名单"判成 True，结果 java-sec-code 的 `getImageSec`
    与 Hello-Java-Sec 的 `processbuilderSafe` 双双误报 —— 一个规则同时
    打坏两个靶场。加一层"有解码前置就退回"后，pathFilter 修好了，
    checkOs 仍然误报。

    根因不是判据写得不够细，而是**这类问题的答案不在"是不是黑名单"上**：
    "这条黑名单够不够严"取决于攻击者能构造出什么编码变体，
    而规则手里只有 `contains("|")` 这一行，没有可逐行核对的事实支点。
    按第 5 条（兜底分支不能 return True），这种情况只能是 None。

    能确认为 False 的只剩真正可核对的那种：拦截的是**值的集合**
    （`whitelist.contains(cmd)` 且拒绝路径阻断），不是字符片段。
    """
    if not sib:
        return None
    # 排除 Java 关键字与常见库方法，减少无谓扫描
    _skip = {"if", "for", "while", "switch", "catch", "return", "new", "super",
             "this", "exec", "start", "command", "getRuntime", "println"}
    names = {n for n in re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)
             if n not in _skip}
    if not names:
        return None
    hit_allow = hit_deny = hit_ambiguous = False
    # 只取**名字命中**的实现体，不在整段证据里乱找（见 _named_method_bodies）
    for _name, impl in _named_method_bodies(sib, names):
        if _HELPER_DENY_RE.search(impl) and not _HELPER_ALLOW_RE.search(impl):
            # 读到的是黑名单（含"先解码再判"那种）—— 够不够严取决于
            # 攻击者能构造什么编码变体，没有可逐行核对的事实支点。
            # 一律不回 True，见函数 docstring。
            hit_ambiguous = True
        elif _HELPER_ALLOW_RE.search(impl) and not _HELPER_DENY_RE.search(impl):
            hit_allow = True
        # 字符集正则白名单：`!FILTER_PATTERN.matcher(input).matches()` 拦
        # 干净退出。注意**不能只看这一个方法体** —— 模式字符串本体
        # （`^[a-zA-Z0-9_/\.-]+$`）定义在类的静态字段上，与方法是同级兄弟，
        # 不在 `impl` 里。所以要到整段 `sib` 里找 `Pattern.compile("…")`。
        if _is_anchored_charset_guard(impl, sib):
            hit_allow = True
    if hit_ambiguous:
        return None
    if hit_allow:
        return False           # 值级白名单
    return None


# ---------------- pathtraver（路径遍历） ----------------
#
# 支点同样是两个可核对事实：
#   1) 可控值有没有进入文件 API
#   2) 路径是否被"限制在基目录内"（规范化 + 前缀校验 / 只取文件名）
#
# 必须区分的半吊子防护（真实项目里非常常见）：
#   `if (!Security.checkTraversal(name)) { ... }` 而实现是
#       return content.contains("..") || content.contains("/");
#   函数名是 checkTraversal，写着"检测非法文件名"，看起来是防护；
#   但靶场里 `safe` 那条**根本没有文件操作**（只是把结果放进 map 返回），
#   而 `download` 那条压根没调用它。两个事实都必须核对，只看函数名会判反。
PATH_SINK_RE = re.compile(
    r"new\s+File(?:InputStream|OutputStream|Reader|Writer)?\s*\(|"
    r"Files\s*\.\s*(?:readAllBytes|readAllLines|readString|newInputStream|"
    r"newOutputStream|copy|write|delete|move)\s*\(|"
    # M309：大小写敏感 —— Python 的 `paths.get(key)`（dict 方法）不能当
    # Java 的 `Paths.get(...)`（文件 API）。dramaclaw 的 sketch_grid_preview
    # 就是被这条 re.I 误伤的。
    r"(?-i:\bPaths\s*\.\s*get\s*\()|"
    # M327：FileUtils.writeStringToFile / writeByteArrayToFile / writeLines
    # 即使不出现 new File(...) 也要算文件 sink。
    r"FileUtils\s*\.\s*(?:read|copy|write|open)\w*\s*\(|"
    # M64 淬火⑨：IOUtils 读 `request.getInputStream()` 是读 **HTTP 请求体**
    # （litemall payNotify 微信回调解析），不是文件路径面 —— 排除。
    r"IOUtils\s*\.\s*(?:toByteArray|copy|toString)\s*\("
    r"(?!\s*request\s*\.\s*getInputStream)"
    r"|"
    # M309：只认 Java 的 `new ZipFile(...)`（读压缩包）；Python 的
    # `zipfile.ZipFile(tmp, "w")` 是写临时包，属于 zip_slip 类目，不是路径穿越。
    #
    # M468：`.listFiles(` 从本正则里**移除**，改由 `_path_sink_matches()`
    # 做接收者归属校验。裸 `\.listFiles\(` 会把纯 DB/R2DBC 分页查询
    # （`fileService.listFiles(request)`）当成 java.io.File.listFiles()，
    # 11-22 的 novanova-studio StorageBillingController.listFiles 就是这么
    # 被判成路径穿越的 —— 入口体里没有任何文件 API。
    r"getResourceAsStream\s*\(|new\s+ZipFile\s*\(",
    re.I)
# M468：`.listFiles(` 的精确归属 —— 只有接收者确实是 File 才算文件 sink。
_LISTFILES_CALL_RE = re.compile(
    r"(?P<recv>new\s+(?:java\.io\.)?File\s*\([^;{}]{0,300}?\)"
    r"|[A-Za-z_]\w*\s*\(\s*\)"
    r"|[A-Za-z_]\w*)\s*\.\s*listFiles\s*\(")
_FILE_VAR_DECL_RE = re.compile(
    r"\b(?:java\.io\.)?File\s*(?:\[\s*\])?\s+([A-Za-z_]\w*)\s*(?=[=;,)])")


def _listfiles_sink_hit(text: str) -> bool:
    """`xxx.listFiles(` 的接收者是不是 `java.io.File`（M468）。

    novanova-studio 的 `StorageBillingController.listFiles` 入口体是
    `return fileService.listFiles(request).map(ApiResponse::ok);` —— 纯
    R2DBC 分页查询，却因为 `fileService` 后面跟着同名方法命中了旧的
    `\\.\\s*listFiles\\s*\\(` 而被判路径穿越（A 板第 4 条假阳）。

    认三种接收者形态，其余一律不算文件 sink：
      · `new File(...).listFiles()`；
      · 本切片里声明为 `File` / `File[]` 的变量（`File dir = ...`）；
      · 名字里带 file 的 getter 调用（`getUploadFile().listFiles()`）。
    """
    file_vars = set(_FILE_VAR_DECL_RE.findall(text))
    extends_file = bool(re.search(
        r"class\s+\w+\s+extends\s+(?:java\.io\.)?File\b", text))
    for m in _LISTFILES_CALL_RE.finditer(text):
        recv = re.sub(r"\s+", "", m.group("recv"))
        if recv.startswith("new"):
            return True
        if recv in file_vars:
            return True
        if recv in ("this", "super"):
            if extends_file:
                return True
            continue
        if re.fullmatch(r"[A-Za-z_]\w*\([^)]*\)", recv) and re.search(
                r"(?i)file", recv):
            return True
    return False


def _path_sink_matches(text: str):
    """路径穿越的全部文件 sink 命中：PATH_SINK_RE + 归属校验后的 listFiles。"""
    out = list(PATH_SINK_RE.finditer(text))
    if _listfiles_sink_hit(text):
        out.extend(_LISTFILES_CALL_RE.finditer(text))
    return out


def _path_sink_search(text: str) -> bool:
    return bool(PATH_SINK_RE.search(text)) or _listfiles_sink_hit(text)

# 真正的路径约束：规范化后再比较，或直接剥掉目录
PATH_SAFE_RE = re.compile(
    r"getCanonicalPath\s*\(\s*\)\s*\.\s*startsWith\s*\(|"
    r"normalize\s*\(\s*\)\s*\.\s*(?:toString\s*\(\s*\)\s*\.\s*)?startsWith\s*\(|"
    r"toRealPath\s*\(\s*\)\s*\.\s*startsWith\s*\(|"
    r"FilenameUtils\s*\.\s*getName\s*\(|"
    r"getFileName\s*\(\s*\)|"
    r"\.\s*getName\s*\(\s*\)\s*;?\s*$|"
    # M309：Python 侧的等价防护 —— 规范化后再做前缀/归属校验。
    # dramaclaw / 常见 FastAPI 仓都写成 Path(...).resolve().is_relative_to(root)
    # 或 os.path.realpath(p).startswith(base)，旧词表只认 Java 形态。
    r"os\s*\.\s*path\s*\.\s*(?:realpath|abspath)\s*\([^)]*\)\s*"
    r"\.\s*startswith\s*\(|"
    r"\.\s*resolve\s*\(\s*\)\s*\.\s*(?:is_relative_to|startswith)\s*\(|"
    r"\.\s*(?:is_)?relative_to\s*\(",
    re.I)
# 疑似防护调用（含黑名单），只用于决定"是否退回模型"
_PATH_GUARD_RE = re.compile(
    r"\b\w*(?:check|filter|valid|verify|allow|safe|traversal)\w*\s*\(", re.I)

# ---- 后缀截取：`S = F.substring(F.lastIndexOf("."))` 抹掉了目录能力 ----
#
# 为什么这是确定性事实，而不是"看起来没事"：
# `lastIndexOf(".")` 定位的是**最后一个点**，截出的串必然形如
# 「"." + 一段不含点的尾巴」。尾巴里没有点 ⇒ 拼不出 `..`；
# 以 "." 开头 ⇒ 不可能是绝对路径。所以无论原始文件名里塞多少 `../`，
# 落到 sink 的值最多带 `/`（进子目录），无法上跳基目录。
# 这是字符串的几何性质，与"开发者意图"无关，可逐字符核对。
#
# 但截断必须**真的把值挡在门外**，三条同时成立才算数：
#   ① 存在 `S = F.substring(F.lastIndexOf("."))` 这条赋值；
#   ② 除该赋值与 F 自身的定义外，F 在方法体里一次都不再出现
#      —— 原文名被另外拼进路径，截断就形同虚设（最常见的半吊子写法）；
#   ③ 文件 API 实参里的每个动态变量都能沿「赋值 / append / 构造实参」链
#      走到 S —— 切个后缀只为打日志、路径仍用别的东西拼，不算。
#
# 方向照旧：本判据只出**否定证据**（True→False），不参与"判漏洞"。
_SUFFIX_CUT_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=(?!=)[^;]*?\b([A-Za-z_]\w*)\s*\.\s*substring\s*\(\s*"
    r"\2\s*\.\s*lastIndexOf\s*\(\s*(?:'\.'|\"\.\")\s*\)\s*\)\s*;")


def _var_build_edges(body: str) -> dict[str, set[str]]:
    """变量之间的「由…构成」边：赋值右式 / `append(实参)` / 构造实参。

    只收裸标识符（`_expr_identifiers` 已排除类名与字段链），
    用来回答"这个变量是不是由那个变量拼出来的"。
    """
    edges: dict[str, set[str]] = {}

    def _add(dst: str, names: set[str]) -> None:
        if names:
            edges.setdefault(dst, set()).update(names)

    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);", body):
        _add(m.group(1), _expr_identifiers(m.group(2)))
    # `sb.append(a).append(b).append(c);` —— 链式调用的接收者只有第一个，
    # 后两段前面是 `)` 而不是变量名，按 `.append(` 逐个抓会丢掉 b/c。
    # 因此按语句为单位：语句的**首个变量**就是接收者，整句里所有 append
    # 实参都算它的构成来源（实测 newbee 的 `suffixName` 正是第 3 段）。
    for stmt in body.split(";"):
        if ".append" not in stmt:
            continue
        head = re.match(r"\s*([A-Za-z_]\w*)\s*\.", stmt)
        if not head:
            continue
        names: set[str] = set()
        for am in re.finditer(r"\.\s*append\s*\(", stmt):
            a = _balanced_cond(stmt, am.end())
            if a is not None:
                names |= _expr_identifiers(a)
        _add(head.group(1), names)
    return edges


def _builds_from(edges: dict[str, set[str]], start: str, target: str,
                 depth: int = 3) -> bool:
    """沿「由…构成」边向上走 `depth` 跳，能否到达 target。"""
    if start == target:
        return True
    seen, cur = {start}, {start}
    for _ in range(depth):
        nxt: set[str] = set()
        for v in cur:
            for w in edges.get(v, ()):      # noqa: PLC0206
                if w == target:
                    return True
                if w not in seen:
                    seen.add(w)
                    nxt.add(w)
        if not nxt:
            return False
        cur = nxt
    return False


def _path_suffix_cut_masks_taint(body: str, helpers: str = "") -> bool:
    """写盘路径里唯一来自用户的片段是否被后缀截取锁死（三条全部成立）。"""
    cut = _SUFFIX_CUT_RE.search(body)
    if not cut:
        return False
    suffix_var, src_var = cut.group(1), cut.group(2)

    # ② 原文名不许在别处再用（去掉截断式与 F 的定义后再找一遍）
    residue = _SUFFIX_CUT_RE.sub(" ", body)
    residue = re.sub(rf"\b{re.escape(src_var)}\s*=(?!=)[^;]*;", " ", residue)
    if re.search(rf"(?<![\w.]){re.escape(src_var)}\b", residue):
        return False

    # ③ 文件 API 实参里的每个动态变量都必须由 S 构成（或本身是常量）
    edges = _var_build_edges(body)
    params = set(_bare_params(_entry_signature(body)))
    checked = False
    for api in _PATH_API_RE.finditer(body):
        args = _balanced_cond(body, api.end())
        if args is None:
            return False
        for part in _STR_LIT_RE.sub('""', args).split("+"):
            p = _strip_cast(part.strip())
            if not p:
                continue
            names = _expr_identifiers(p)
            if not names:
                continue        # 字段链（`Constants.FILE_UPLOAD_DIC`）/ 字面量 / 全大写常量
            # `sb.toString()` 是纯取值，不改变内容，按 `sb` 本身继续判；
            # 其它调用（`getXxx()` / `Paths.get(...)`）一律不下结论。
            m_to = re.fullmatch(r"([A-Za-z_]\w*)\s*\.\s*toString\s*\(\s*\)", p)
            if m_to:
                names = {m_to.group(1)}
            elif "(" in p:
                return False
            for v in names:
                checked = True
                if _builds_from(edges, v, suffix_var):
                    continue
                if _value_origin(body, v, helpers, params) == "lit":
                    continue        # 生成名（UUID / 时间戳）也算常量侧
                return False
    return checked


def _sink_call_args(line: str, start: int) -> str:
    """取 sink 调用括号内的实参文本（从 match 起点后第一个 `(` 起配平）。"""
    i = line.find("(", start)
    if i < 0:
        return line[start:]
    depth = 0
    for j in range(i, len(line)):
        if line[j] == "(":
            depth += 1
        elif line[j] == ")":
            depth -= 1
            if depth == 0:
                return line[i + 1:j]
    return line[i + 1:]


_PATH_REQUEST_READ_RE = re.compile(
    r"\brequest\s*\.\s*(?:getParameter|getParameterMap|getParameterValues|"
    r"getHeader|getQueryString|getPathInfo|getRequestURI|getInputStream|"
    r"getCookies)\s*\(", re.I)


def _path_sink_param_linked(body: str, source: str,
                            params: set[str]) -> bool:
    """路径 sink 与外部输入的相关性（M64 淬火⑧，litemall 实测）。

    sink 行（或 sink 变量的赋值链）里出现**入口形参名**才构成路径遍历面。
    litemall 的 `new FileInputStream(file)` 里 file 来自微信二维码生成的
    内部临时路径（`createWxaCodeUnlimit("goods," + goodId, ...)`），与
    username/id 等形参毫无交集 —— 形态上命中弱 sink，机制上无遍历面。
    不相关 → 交模型（不硬判 safe）。

    M69 RuoYi 实测：只看整行标识符会把局部变量 `File file = new
    File(filePath)` 里的 `file` 当成入口形参 `MultipartFile file`（同名
    遮蔽），把只会删服务端头像文件的路径判成遍历。只取 **sink 调用括号
    内的实参**，局部变量声明名不参与匹配。
    """
    if not params:
        return True                # 无形参可判 → 不设门
    for seg in (body, _sibling_methods(source)):
        for line in seg.splitlines():
            for m in _path_sink_matches(line):
                args = _sink_call_args(line, m.start())
                ids = set(re.findall(r"\b([A-Za-z_]\w*)\b", args))
                if ids & params or _PATH_REQUEST_READ_RE.search(args):
                    return True
                # sink 实参里的每个标识符都上溯一层赋值链（`String filePath =
                # ... + filename;` —— 参数不直接出现在实参里，但出现在
                # 它的赋值右值里）
                for v in ids:
                    for am in re.finditer(
                            rf"\b{re.escape(v)}\s*=(?!=)[^;]*;", seg):
                        if (set(re.findall(r"\b([A-Za-z_]\w*)\b",
                                           am.group(0))) & params
                                or _PATH_REQUEST_READ_RE.search(am.group(0))):
                            return True
    return False


_SIMPLE_PARAM_TYPES = frozenset({
    "String", "int", "long", "short", "byte", "char", "float", "double",
    "boolean", "Integer", "Long", "Short", "Byte", "Character", "Float",
    "Double", "Boolean", "Object", "Map", "List", "Set", "Collection",
    "Optional", "Iterable", "Number", "BigDecimal", "BigInteger",
})


def _hop_param_names(source: str) -> set[str]:
    """入口 DTO 类型在 Hop 方法形参里的同名形参（M327）。

    x-springboot 的真实形态：

        create(@RequestBody MakerConfigEntity makerConfigEntity)   // 入口
          -> generatorCode(MakerConfigEntity config)               // Hop 1
            -> maker(MakerConfigEntity makerConfig, ...)           // Hop 2
                 new FileWriter(filePath + path);                  // sink

    入口形参名 `makerConfigEntity` 与 sink 处的 `makerConfig` 不同名，旧的
    `_path_sink_param_linked` 只认入口形参名，于是把这条任意文件写入判成
    "路径与外部输入无关联" → None。这里按**类型**把同一切片里 Hop 方法接收
    的同一 DTO 形参也记为污染源；是否真的连到 sink 仍由调用链赋值检查决定。
    """
    entry_sig = _entry_signature(source)
    if not entry_sig:
        return set()
    tainted_types: set[str] = set()
    for typ, _name in _PARAM_SEG_RE.findall(
            re.sub(r"@\w+\s*(?:\([^)]*\))?", " ", entry_sig)):
        if typ in FRAMEWORK_INJECTED_TYPES or typ in _SIMPLE_PARAM_TYPES:
            continue
        tainted_types.add(typ)
    if not tainted_types:
        return set()
    evidence = _all_evidence(source)
    names: set[str] = set()
    for m in re.finditer(
            r"(?:public|private|protected)\s+[\w<>\[\],.?\s]+\s+\w+\s*\(",
            evidence):
        sig = _balanced_cond(evidence, m.end())
        if not sig:
            continue
        for typ, name in _PARAM_SEG_RE.findall(
                re.sub(r"@\w+\s*(?:\([^)]*\))?", " ", sig)):
            if typ in tainted_types:
                names.add(name)
    return names


def _path_sink_identifiers(text: str) -> set[str]:
    """所有文件 sink 语句（所在行）上出现的标识符集合（M97）。

    用于回答一个很窄的问题：入口体与 sink 语句**有没有用到同一个名字**。
    没有 ⇒ 路径与入口外部输入之间没有任何可见的关联。
    """
    out: set[str] = set()
    for m in _path_sink_matches(text):
        start = text.rfind("\n", 0, m.start()) + 1
        end = text.find("\n", m.end())
        line = text[start: end if end >= 0 else len(text)]
        out |= set(re.findall(r"\b([A-Za-z_]\w*)\b", line))
    return out


_PATHVAR_PARAM_RE = re.compile(
    r"@PathVariable\s*(?:\([^)]*\))?\s*"
    r"(?:@\w+\s*(?:\([^)]*\))?\s*)*"
    r"(?:final\s+)?[\w.<>\[\],?]+\s+(\w+)")
_ROUTE_DECL_RE = re.compile(
    r"^//\s*(?:Full-Route|Alias-Route):\s*(.+)$", re.M)
_ROUTE_PLACEHOLDER_RE = re.compile(r"\{([^}]*)\}")


def _single_segment_pathvar_params(source: str) -> set[str]:
    """单段 @PathVariable 形参（M329）。

    oinone 容器实测：Spring MVC 6.1 + Tomcat 10.1 默认配置下，单段
    `{uniqueFileName}` 的 @PathVariable 拿不到 `/` 或 `..` —— 字面 `../`
    被容器归一化，`%2f/%5c` 被 400 拒绝，双重编码经容器解一层后 Spring
    PathPatternParser 不做二次解码。因此这类形参不构成路径穿越污染源。

    只在以下条件全部成立时豁免：
      · 路由里的每个 `{...}` 都是纯单段名（不含 `*` / `:` 正则）；
      · 切片里没有 URLDecoder.decode / AntPathMatcher 等二次解码或通配；
      · 入口签名里确实有 @PathVariable 形参。

    否则返回空集，保持原判（宁可多查，不可漏判）。
    """
    if ("URLDecoder.decode" in source or "AntPathMatcher" in source
            or "PATH_WITHIN_HANDLER_MAPPING_ATTRIBUTE" in source):
        return set()
    routes: list[str] = []
    for line in _ROUTE_DECL_RE.findall(source):
        routes.extend(x.strip() for x in line.split(",") if x.strip())
    if not routes:
        for m in re.finditer(
                r"@(?:RequestMapping|GetMapping|PostMapping|PutMapping|"
                r"DeleteMapping|PatchMapping)\s*\(([^)]*)\)", source):
            routes.extend(re.findall(r'"([^"]*)"', m.group(1)))
    if not routes:
        return set()
    placeholders: list[str] = []
    for route in routes:
        for ph in _ROUTE_PLACEHOLDER_RE.findall(route):
            placeholders.append(ph)
            # {*path} / {path:.*} / {id:[0-9]+} 一律不豁免。
            if not re.fullmatch(r"[A-Za-z_][\w-]*", ph):
                return set()
    if not placeholders:
        return set()
    sig = _entry_signature(source)
    if not sig:
        return set()
    return set(_PATHVAR_PARAM_RE.findall(sig))


_NIO_NORMALIZE_RE = re.compile(r"\.\s*normalize\s*\(\s*\)")
_NIO_WHITELIST_IF_RE = re.compile(
    r"if\s*\(\s*!\s*([A-Za-z_]\w*)\s*\.\s*startsWith\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\)")


def _nio_normalize_whitelist(body: str) -> bool:
    """M488：Java NIO 规范化 + 前缀白名单 + 中止分支。

    形态（MyProject-SDAgent `loadFromDirectory`）：

        Path target = Paths.get(path).toAbsolutePath().normalize();
        Path root = Paths.get(importRoot).toAbsolutePath().normalize();
        if (!target.startsWith(root)) {
            throw new BusinessException(…);   // 中止
        }
        … load(target.toString()) …

    旧 `PATH_SAFE_RE` 只认链式 `normalize().startsWith(...)`，赋值后再比较
    的写法整类漏过，于是把已做白名单校验的入口判成路径穿越。
    """
    if not _NIO_NORMALIZE_RE.search(body):
        return False
    for m in _NIO_WHITELIST_IF_RE.finditer(body):
        var = m.group(1)
        seg = body[m.end(): m.end() + 300]
        if not re.search(r"\b(?:throw|return)\b", seg):
            continue
        if re.search(rf"\b{re.escape(var)}\s*=[^;]{{0,240}}?\.\s*"
                     rf"(?:toAbsolutePath\s*\(\s*\)\s*\.\s*)?"
                     rf"normalize\s*\(\s*\)", body):
            return True
    return False


def pathtraver_verdict(source: str) -> bool | None:
    body = entry_body(source)
    if not body:
        return None
    # M327：入口 DTO 类型在 Hop 方法里的形参也算污染源（同名形参不成立时
    # 唯一能连上 create -> generatorCode -> maker 的锚点）。
    _entry_params_all = set(_bare_params(_entry_signature(source)))
    # M329：单段 @PathVariable 在容器/框架层拿不到 "/" 与 ".."，从污染源剔除。
    _single_pathvars = _single_segment_pathvar_params(source)
    _entry_params = _entry_params_all - _single_pathvars
    _hop_params = _hop_param_names(source)
    # 只有单段 @PathVariable（没有 @RequestParam/@RequestBody/Hop DTO）时，
    # 源码拼接仍是缺陷，但不可达 ⇒ None，而不是 True。
    if _single_pathvars and not (_entry_params or _hop_params):
        return None
    # M313：classpath 常量资源（`getResourceAsStream("stencilset.json")`）没有
    # 外部输入面，不是路径穿越（skyeye 的 getStencilset 被判 True 就是这条）。
    _sink_all = [m for m in _path_sink_matches(body)
                 if "IOUtils" not in m.group(0)]
    _stream = [m for m in _sink_all if "getResourceAsStream" in m.group(0)]
    if (_stream and len(_stream) == len(_sink_all)
            and not re.search(r"getResourceAsStream\s*\(\s*[A-Za-z_]", body)):
        return False
    # Python 分支（Module 24，pygoat 实测）：裸 `open(path)` / `send_file`
    # 的路径若来自 request 输入且无清洗 → True。os.path.join(常量, 输入)
    # **不**清洗 `..` 与绝对路径（输入以 / 开头时 join 直接丢弃前缀）——
    # "有常量前缀"不构成防护。清洗只认 secure_filename / basename；
    # send_from_directory 是 Flask 专门防遍历的 API（越界即 404）→ safe。
    # Image.open 这类方法调用不算（ lookbehind 排除 `.open(`）。
    if re.search(r"(?<![\w.])open\s*\(|\bsend_file\s*\(", body):
        if re.search(r"\b(?:secure_filename|os\.path\.basename)\s*\(", body):
            return False
        if re.search(r"\brequest\s*\.\s*(?:form|args|values|files|cookies)\b", body):
            # M430：只有 open()/send_file() 的路径实参真的引用请求输入/形参
            # 才判穿越；`open(ROOT_DIR + "/prompt.json")` 是常量路径。
            def _arg_tainted(_a: str, _depth: int = 0) -> bool:
                if _depth > 3:
                    return True
                if re.search(r"\brequest\s*\.", _a):
                    return True
                if any(re.search(rf"\b{re.escape(p)}\b", _a)
                       for p in _entry_params_all):
                    return True
                _vm = re.fullmatch(r"[A-Za-z_]\w*", _a.strip())
                if _vm:
                    _rhs = _last_assign_rhs(body, _vm.group(0))
                    if _rhs and _arg_tainted(_rhs, _depth + 1):
                        return True
                # M430：复合表达式里的每个标识符都可能是 request 派生变量
                # （`os.path.join(dir, file)` 的 file = request.form.get(...)）。
                for _id in set(re.findall(r"\b[A-Za-z_]\w*\b", _a)):
                    if _id in ("os", "request", "open", "self", "path"):
                        continue
                    if _id in _entry_params_all:
                        return True
                    _rhs2 = _last_assign_rhs(body, _id)
                    if _rhs2 and _arg_tainted(_rhs2, _depth + 1):
                        return True
                return False
            _any_tainted = any(
                _arg_tainted(m.group(1))
                for m in re.finditer(
                    r"(?<![\w.])open\s*\(\s*([^)]{0,200})\)", body))
            _any_tainted = _any_tainted or any(
                _arg_tainted(m.group(1))
                for m in re.finditer(
                    r"\bsend_file\s*\(\s*([^)]{0,200})\)", body))
            return True if _any_tainted else False
    if not body:
        return None
    sink_in = body
    if not _path_sink_search(body):
        # 入口体没命中 sink 时**不能直接判安全** —— sink 往往在同文件的私有
        # 辅助方法里。`java-sec-code` 的 `getImage(filepath)` 入口体只有一句
        # `return getImgBase64(filepath);`，真正的 `new File` / `Files.readAllBytes`
        # 全在 `getImgBase64` 里。只看入口体会把它误判成"无文件操作"。
        # （这条是本轮真实踩到的回归：规则一度把 2/2 的 pathtraver 打成 1/2。）
        #
        # 依次退到：同文件私有辅助方法（在 source 的 `// ---- 同文件辅助方法`
        # 段里，但 `entry_body` 截掉了）→ 跨文件辅助段。
        sink_in = _all_evidence(source)
        if not _path_sink_search(sink_in):
            # 到这里才能说"整份切片里都没有文件 API"。
            # 半吊子样本（`if (!Security.checkTraversal(name)) {...}` 只返回字符串）
            # 就是靠这一条与 `download` 那条真漏洞区分开的。
            if _FILE_API_NAME_RE.search(sink_in):
                return None      # 出现了文件相关名字但没命中 sink 形态，交给模型
            return False

    # M97：sink 只出现在**跨跳辅助段**里时，要求它跟入口体真有交集。
    #
    # 这是 waynboot 实测出来的形态：`DictTypeController.export` 的入口体里
    # 一个文件 API 都没有，唯一的 `new File(...)` 来自 Hop 2 的
    # `ExcelUtil.getAbsoluteFile(String filename, String path)`：
    #     String downloadPath = path + File.separator + filename;
    #     File desc = new File(downloadPath);
    # 而 `path` / `filename` 在中转层由**服务端配置 + 常量**填充（路径不是
    # 用户可控的），入口体里根本没有这些名字。判 True 是把"切片把无关实现体
    # 拼进来了"当成"用户能控制路径"。
    #
    # 判据：sink 行上的标识符与入口体标识符**零交集** ⇒ 外部输入与路径 sink
    # 无关联 ⇒ 退回 None（不硬判 False —— 我们只是看不到关联，没证明无关）。
    #
    # 反例保护：java-sec-code 的 `return getImgBase64(filepath);` 入口体里有
    # `filepath`，与 sink 行交集非空 ⇒ 不受本早退影响（回归门禁盯着这条）。
    # M318：防护可能写在 Hop 段（DbBackupService.safeResolve 这类），
    # 只在入口体里找 PATH_SAFE 会漏。
    if sink_in is not body and PATH_SAFE_RE.search(sink_in):
        return False
    # 只有“Hop 专属形参”才算跨跳污染证据：CommonFileController.uploadFile
    # 的 helper 只是复用了入口的 MultipartFile file，且内部用
    # encodingFilename/genNewFilename 重写了文件名 —— 不能因为它同名就
    # 绕过“sink 与入口体零交集”的门。
    _hop_only = _hop_params - _entry_params
    # M330：整条链上没有任何污染源（无入口形参、无 Hop 专属形参、也不直接读
    # request）时，路径不可能由用户控制 —— hardcoded `new File("F:\\...").listFiles()`
    # 这类"把本地数据目录写死的工具方法"不应判路径穿越。
    if not (_entry_params | _hop_only) and not re.search(
            r"request\s*\.\s*(?:getParameter|getHeader|getPathInfo|"
            r"getQueryString|getInputStream)", body):
        return False
    # 空形参时 _path_sink_param_linked 返回 True（“不设门”），这是旧行为：
    # 规范化/常量/零交集等前置闸门已经先跑过，不能在这里把它翻成 None。
    _linked = _path_sink_param_linked(body, source,
                                      _entry_params | _hop_only)
    if sink_in is not body:
        _sink_ids = _path_sink_identifiers(sink_in)
        if (_sink_ids and not (_sink_ids & _path_sink_identifiers(body))
                and not (_hop_only and _linked)):
            return None

    # 1) 规范化 + 前缀校验 / 只取文件名 → 目录逃逸被物理阻断
    if PATH_SAFE_RE.search(body):
        return False
    # 1a) M488：Java NIO 赋值式白名单（normalize 后再 if (!x.startsWith(root))）。
    if _nio_normalize_whitelist(body):
        return False

    # 1c) 只取「最后一个点之后」的后缀再落盘 → `..` 在几何上拼不出来。
    #     必须三条全过（见 _path_suffix_cut_masks_taint）：有截断式、原文名
    #     没在别处再用、目标确实由截断结果构成。少一条都退回原判。
    if _path_suffix_cut_masks_taint(body, _sibling_methods(source)):
        return False

    # 1b) 拼进 sink 的那个变量能上溯到常量（容器先放常量再覆盖 / 恒真分支 /
    #     helper 返回字面量）。同 sqli 的理由：OWASP 把这三类模板复用到了
    #     pathtraver，而闸门此前只挂在 xss 上。
    if _path_concat_all_constant(body, _sibling_methods(source)):
        return False

    # 2) 有疑似校验调用：先尝试在**跨文件辅助段**里读到它的实现体。
    #    读到值级白名单（前缀校验/枚举）→ 判 safe。
    #    读到黑名单（`contains("..")` / `indexOf("/")`）→ **不判漏洞**，
    #    交回模型。"这条黑名单够不够严"取决于能否构造出编码变体，
    #    java-sec-code 的 `pathFilter` 做了循环 URLDecode 前置、
    #    Hello-Java-Sec 的 `checkOs` 直接黑名单，两处都标 safe ——
    #    规则手里没有可逐行核对的支点，只能退回（见 _helper_guard_nature）。
    if _PATH_GUARD_RE.search(body):
        sib = _sibling_methods(source)
        if _helper_guard_nature(body, sib) is False:
            return False       # 值级白名单（前缀校验/枚举）
        return None
    # M64 淬火⑧：路径 sink 必须与外部输入相关（sink 行/赋值链含形参）。
    # 放在全部确定性 safe 判定之后：常量上溯/规范化已证明 safe 的不受
    # 影响（My-Blog 上传的 new File(常量+Random文件名) 保持 False）；
    # 弱形态（new FileInputStream(file) 等）与形参无交集时不是本单元的
    # 遍历面 → 退 None 交模型。
    if not _linked:
        return None
    return True


# ---------------- xpathi ----------------
#
# 为什么这个类目到今天才有 verdict：此前 4 条 OWASP FP 全是
# `missing_property`（模型投票抖动），"规则层一条没错"只是没判错——
# 没有 verdict 入口时规则只能返回 None，**可证为常量的 safe 样本照样被
# 送进模型抽签**。2026-10-20 核对了全部 4 条 FP 源码：
# 00117/01893 是恒真分支赋字面量、02370/02457 是容器顶掉脏值，
# 全部落在 `_value_origin` 已实现的机制上。
# 方向照旧写死：只做**否定证据**短路（True→False），判不了的一律 None。

_XPATH_SINK_RE = re.compile(
    r"\b(?:XPathFactory|XPathExpression|newXPath)\b|\.compile\s*\(|\.evaluate\s*\(")


def _xpath_concat_all_constant(body: str, helpers: str) -> bool:
    """拼进 XPath 表达式的操作数是否**每一个**都能上溯到常量。

    形态：`String expression = "...'" + bar + "']";` → `xp.evaluate(expression, doc)`。
    只处理纯局部变量拼接（出现函数调用/字段访问就退出，交给别的判据，
    与 `_sql_concat_all_constant` 同一边界）。
    """
    sink_vars = set(re.findall(r"\.(?:compile|evaluate)\s*\(\s*([A-Za-z_]\w*)", body))
    if not sink_vars:
        return False
    seen = False
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);", body):
        var, rhs = m.group(1), m.group(2)
        if var not in sink_vars or "+" not in rhs:
            continue
        vars_ = _operand_vars(rhs)
        if vars_ is None:
            return False
        for v in vars_:
            seen = True
            if _value_origin(body, v, helpers) != "lit":
                return False
    return seen


def xpathi_verdict(source: str) -> bool | None:
    body = entry_body(source)
    if not body:
        return None
    sink_in = body
    if not _XPATH_SINK_RE.search(body):
        # 入口体没命中 sink 不直接判安全 —— sink 可能在同文件私有方法里
        # （与 pathtraver 的 `getImgBase64` 同理），退到全量证据段再看。
        sink_in = _all_evidence(source)
        if not _XPATH_SINK_RE.search(sink_in):
            # 有 XPath 相关名字但没命中 sink 形态 → 交给模型；
            # 连名字都没有才敢说"这个入口根本不做 XPath"。
            if re.search(r"\bXPath\b|\bevaluate\s*\(", sink_in):
                return None
            return False

    # ① 变量绑定是 XPath 注入的标准修复：$var 由 resolver 绑值，不进表达式串
    if re.search(r"XPathVariableResolver", sink_in):
        return False
    # ② ESAPI 转义后拼进表达式
    if re.search(r"encodeForXPath\s*\(", sink_in):
        return False
    # ③ 拼进表达式的操作数全部上溯到常量
    #   （恒真分支 / 容器顶掉 / helper 返回字面量 —— 4 条 FP 的全部机制）
    if _xpath_concat_all_constant(body, _sibling_methods(source)):
        return False
    return None


# "看起来像在做文件操作"的名字（含变量名、方法名），只用来把"完全没有文件面"
# 与"有文件面但没命中 sink 形态"分开。前者可确定性判安全，后者必须交模型。
_FILE_API_NAME_RE = re.compile(
    r"\b(?:File|Files|Path|Paths|InputStream|OutputStream|FileInputStream|"
    r"FileOutputStream|FileReader|FileWriter|RandomAccessFile|Resource|"
    r"getResource|ClassPathResource|ZipEntry|ZipFile|FileSystem)\b", re.I)


# 证据段头（切片器拼接的几段）。`entry_body()` 会在第一个 `// ----` 处截断，
# 所以"入口体里有没有 sink"和"整份切片里有没有 sink"是两个不同的问题。
_EVIDENCE_SEP_RE = re.compile(r"^\s*//\s*-{2,}", re.M)


def _all_evidence(source: str) -> str:
    """整份切片去掉分隔注释行后的全部代码（入口体 + 同文件辅助 + 跨文件段）。

    为什么需要：sink 经常不在入口方法体里。
    `PathTraversal.getImage(filepath)` 的入口体只有 `return getImgBase64(filepath);`，
    `new File` / `Files.readAllBytes` 全在同文件的私有辅助方法里；
    MyBatis 的 `${}` 在 Mapper 实现体里，`SecurityUtil.pathFilter` 的
    黑名单实现在跨文件辅助段里。判"到底有没有 sink"必须看全量证据，
    判"入口自己做了什么"才用 `entry_body`。

    分隔注释行（`// ---- 同文件辅助方法 ----`）本身不是代码，逐行剥掉；
    但它后面的**注入代码是真实代码**，不剥 —— 与 `wiring_block()` 的处理
    相反，因为那一段是 `//   ` 逐行渲染的，这里不是。
    """
    out: list[str] = []
    for ln in source.splitlines():
        if _EVIDENCE_SEP_RE.match(ln):
            continue
        out.append(ln)
    return strip_comments("\n".join(out), keep_lines=False)


# "认不出性质的输入校验调用"：形参名带 cmd/file/path 的 if 判断，
# 排除已识别的白名单形态。与 ssrf 的 `_has_unknown_url_guard` 同构。
_UNKNOWN_INPUT_GUARD_RE = re.compile(
    r"if\s*\(\s*[^)]*\b\w*(?:cmd|command|file|path|name|input|param)\w*\b[^)]*\)",
    re.I)


def _has_unknown_input_guard(body: str) -> bool:
    for m in _UNKNOWN_INPUT_GUARD_RE.finditer(body):
        if CMDI_WHITELIST_RE.search(m.group(0)):
            continue
        return True
    return False


# ---------------- 对外门面 ----------------

# ---------------- authz：越权与未授权访问 ----------------
#
# 判据来源是**靶场自述原文**，不是想象（JavaSecLab 的 idor 页面）：
#   "服务端把用户可控的对象标识符直接用于查询或操作资源，
#    但没有校验该资源是否属于当前登录用户"
#   "当前用户身份从 Session、JWT、OAuth Token 等可信上下文获取，
#    不从请求参数决定"
#   "管理员接口必须在服务端校验当前用户角色、权限点和资源归属"
#
# 这段自述直接给出了"事实支点"：**当前主体从哪里取** + **有没有与资源标识比对**。
# 两者都是可逐行核对的行，不需要推断业务意图。
#
# 能力边界（必须写在代码里，否则以后会把它当万能钥匙）：
#   ① 只覆盖"方法体或方法注解里能看到校验"的形态。校验写在全局 Filter /
#      Interceptor / Spring Security 配置里的，本函数读不到 —— 那是
#      `framework_wiring` 的活，不能在这里猜。
#   ② **垂直越权不硬判 True**。`@GetMapping("/vul")` 返回 admin 页面、
#      方法体无角色校验，这是"缺少校验"的事实，但"缺少校验"不等于
#      "任何人都能访问"（可能被全局拦截器挡住）。按记忆第 26 条，
#      看到名称类弱证据只能交给模型。

# 从**可信上下文**取当前主体。注意 `getParameter`/`getHeader` 一律不算 ——
# 那正是攻击者能控制的地方，用它当"当前用户"本身就是漏洞。
_AUTHZ_SUBJECT_RE = re.compile(
    r"SecurityContextHolder\s*\.\s*getContext\s*\(\s*\)\s*\.\s*getAuthentication\s*\(\s*\)"
    r"|getAuthentication\s*\(\s*\)\s*\.\s*(?:getName|getPrincipal)\s*\(\s*\)"
    r"|@AuthenticationPrincipal"
    r"|getSession\s*\(\s*\)\s*\.\s*getAttribute\s*\("
    # Spring MVC 的另一种主体获取方式：`HttpSession` 作为**方法形参**注入，
    # 直接 `httpSession.getAttribute(KEY)`。旧判据只认 `request.getSession()`，
    # 于是真实业务项目里**所有**主体获取都看不见（newbee-mall 实测 6 条误报：
    # orderDetailPage / cancelOrder / selectPayType / 购物车增改全被判成越权）。
    r"|\w*[Ss]ession\s*\.\s*getAttribute\s*\("
    r"|@SessionAttribute|@RequestAttribute"
    r"|\bJwtUtils\s*\.|\bjwtUtils\s*\."
    r"|StpUtil\s*\.\s*getLoginId|SecurityUtils\s*\.\s*getSubject"
    # M98：mall4j / 常见国产脚手架的 `SecurityUtils.getUser()` —— 与 Shiro 的
    # `SecurityUtils.getSubject()` 同一机制（从服务端 ThreadLocal / 会话取
    # 当前登录主体，客户端伪造不了），只是方法名不同。C 端 22 个"按
    # userId 查自己的地址/订单/购物车"的接口此前因主体源缺失整批判 True。
    r"|SecurityUtils\s*\.\s*getUser\s*\("
    r"|\bgetLoginIdAsLong\s*\(|\bgetLoginIdAsString\s*\("
    # Shiro 体系（RuoYi 实测，Module 23）：BaseController/ShiroUtils 的
    # 主体获取助手。裸 getSysUser() 只在 Shiro 项目里是主体链
    # （ShiroUtils.getSysUser → getSubject().getPrincipal()），Java 线
    # 其余靶场无此命名冲突。
    r"|ShiroUtils\s*\."
    r"|\bgetSysUser\s*\(\s*\)", re.I)

# 主体**链式取值**赋给局部变量：`Long userId = ShiroUtils.getSysUser().getUserId();`
# / `SysUser user = getSysUser();`。供 2g（主体值直接作 Service 实参）使用。
_AUTHZ_SUBJECT_CHAIN_VAR_RE = re.compile(
    r"(\w+)\s*=\s*[^;\n]*\b(?:getSysUser\s*\(\s*\)|getSubject\s*\(\s*\)"
    r"|getPrincipal\s*\(\s*\)|ShiroUtils\s*\."
    # M98：mall4j 形态 —— `String userId = SecurityUtils.getUser().getUserId();`
    # SecurityUtils 已在 `_AUTHZ_SUBJECT_RE` 里是可信主体源，但"赋给局部变量"
    # 这条正则此前没登记它，于是 2g（主体值直接作 Service 实参）整批落空，
    # C 端 22 个按主体查库的接口被当成"入参直查"判 True。
    r"|SecurityUtils\s*\.)", re.I)
# Module 38：Spring Security 服务端取主体（mall-portal 形态）——
# `memberService.getCurrentMember().getId()` 直接作 Service 实参。
# getCurrentMember 实现里是 SecurityContextHolder 取当前用户（服务端
# 事实，客户端伪造不了），机制与 getSysUser/getPrincipal 同类。链式
# 取值（无局部变量）时 2g 的"赋局部变量"落空，需单独认直接实参形态。
_AUTHZ_MEMBER_CHAIN_RE = re.compile(
    r"\bgetCurrentMember\s*\(\s*\)\s*\.\s*get\w*[Ii]d\s*\(\s*\)")

# 主体**变量名**：`NewBeeMallUserVO user = (NewBeeMallUserVO) httpSession.getAttribute(KEY);`
# 只有拿到变量名，才能查"它有没有被当作资源定位条件"。
_AUTHZ_SUBJECT_VAR_RE = re.compile(
    r"(\w+)\s*=\s*\(?\s*[A-Z][\w.]*\s*\)?\s*\w*[Ss]ession\s*\.\s*getAttribute\s*\(")

# 认证入口（登录/注册/验证码）。它们本身就是**建立身份**的地方，
# 不做授权判定 —— 把 `login(loginName, password)` 的入参当成"直查资源"
# 会稳定误报（旧判据下 newbee-mall 的 /login 与 /register 都判 True）。
#
# `logout` **不**在此列：注销是"使用/销毁当前身份"，不是"建立身份"，走正常判据链
#   · 主体自己的 token/session 作资源键（`logout(adminUser.getAdminUserId())`）
#     → 2b 判 False；
#   · 接收外部可控 userId 注销他人会话且无主体 → 4) 判 True；
#   · 只 `session.invalidate()` / `removeAttribute` 的 → 证据不足退 None。
# 旧口径把 logout 一并排除，newbee-mall-api 的 /manage-api/v1/logout 因此静默退回。
_AUTHZ_AUTHN_ROUTE_RE = re.compile(
    r"@(?:Request|Get|Post|Put|Delete|Patch)Mapping\s*\(\s*(?:value\s*=\s*)?\{?[^)]{0,200}?"
    r"\"(?:/?(?:admin/)?(?:login|register|signin|signup|kaptcha|captcha))\"", re.I)

# 声明式角色/权限校验。注解在方法签名上，`entry_body` 里看不到，必须扫 source。
_AUTHZ_ROLE_RE = re.compile(
    r"@PreAuthorize|@PostAuthorize|@Secured|@RolesAllowed"
    r"|@RequiresRoles|@RequiresPermissions|@PreFilter|@PostFilter"
    # M97：国产主流鉴权框架 **Sa-Token**。注解式（`@SaCheckPermission` /
    # `@SaCheckRole` / `@SaCheckLogin` / `@SaIgnore`）在方法签名上，
    # `entry_body` 里看不到，必须扫 source；编程式 `StpUtil.checkXxx()`
    # 与注解同义（会话身份已在 StpUtil 里）。
    r"|@SaCheckPermission|@SaCheckRole|@SaCheckLogin|@SaCheckSafe"
    r"|@SaCheckDisable|StpUtil\s*\.\s*check(?:Permission|Role|Login|Safe|Disable)"
    r"|\bhasRole\s*\(|\bhasAuthority\s*\(|\bhasAnyRole\s*\("
    r"|checkPermission\s*\(|checkRole\s*\(", re.I)

# 拒绝分支：只记日志/返回 null 不算，必须是"终止请求"。
_AUTHZ_DENY_RE = re.compile(
    r"return\s+(?:R|Result|AjaxResult|ResponseEntity|ApiResponse)\s*\.\s*"
    r"(?:error|fail|forbidden|unauthorized)\s*\(|"
    r"return\s+\"redirect:/login|"
    r"throw\s+new\s+\w*(?:AccessDenied|Auth|Permission|Forbidden|Security)\w*Exception|"
    # 项目自定义的「抛业务异常」写法：`NewBeeMallException.fail(...)` 内部是
    # `throw new NewBeeMallException(msg)`（newbee-mall 实证），等价于终止请求。
    # 判据要求方法名是 fail/deny/forbidden 这类**语义明确**的终止动作，
    # 不认 `xxxException.warn(...)` 之类的软处理。
    r"\w*(?:Exception|Error)\s*\.\s*(?:fail|deny|forbidden|throw\w*)\s*\(|"
    # M153：Servlet 常量写法（kkFileView）—— sendError(SC_UNAUTHORIZED)
    # 与字面量 401 同义；只认数字会让共享密钥门的拒绝分支看不见。
    r"\.\s*sendError\s*\(\s*(?:40[13]"
    r"|(?:javax\.servlet\.http\.)?HttpServletResponse\s*\.\s*"
    r"SC_(?:UNAUTHORIZED|FORBIDDEN))", re.I)

# 资源访问：Mapper / Repository / DAO 上的方法调用。
_AUTHZ_RESOURCE_RE = re.compile(
    r"\b\w*(?:Mapper|Repository|Dao|DAO|Service)\s*\.\s*\w+\s*\(", re.I)

# 前缀级鉴权拦截器：`addPathPatterns("/admin/**")`。它由框架层统一拦，
# 方法体里看不到任何主体判断 —— 这正是设计上"全局鉴权覆盖 → None"的情形。
# 必须与 `/**` 的通用拦截器区分：后者多半只做计数/编码，不构成鉴权。
_AUTHZ_GLOBAL_GUARD_RE = re.compile(
    r'addPathPatterns\(\s*"\s*/(?!\*\*)[\w-]+/\*\*\s*"\s*\)')


# 除 `_AUTHZ_DENY_RE` 之外的终止写法：返回失败结果对象。
# 只在"已经比对了资源归属"的前提下使用（见 2e），不单独构成校验证据。
_AUTHZ_ABORT_EXTRA_RE = re.compile(
    r"\w*Result\w*\s*\.\s*gen\w*(?:[Ff]ail|[Ee]rror)\w*\s*\("
    r"|\breturn\s+\w+\s*\.\s*(?:fail|error)\w*\s*\("
    r"|\bthrow\s+new\s+\w+", re.I)


# 会话自毁类调用：只针对**当前请求自身**的会话/凭据，不触及其它主体。
_LOGOUT_DESTROY_RE = re.compile(
    r"\.\s*invalidate\s*\(\s*\)"
    r"|\.\s*removeAttribute\s*\("
    r"|SecurityUtils\s*\.\s*getSubject\s*\(\s*\)\s*\.\s*logout\s*\("
    r"|SecurityContextLogoutHandler\s*\(\s*\)\s*\.\s*logout"
    r"|\.\s*logout\s*\(\s*\)", re.I)
# 注销/删凭据类调用（实参里可能带主键 —— 主体自己的 id 算安全，外部裸形参不算）。
_LOGOUT_CRED_CALL_RE = re.compile(
    r"\.\s*(?:logout|deleteToken|removeToken|destroyToken|destoryToken)\s*\(", re.I)


def _ownership_compared(body: str, subject: str) -> bool:
    """主体 id 是否在 `if (` 里与**另一个对象**的 id 做过比较。

    三件事实：① 条件里出现 `subject.getXxxId()`；② 条件里还出现**另一个变量**
    的 id 取值（`user.getUserId().equals(user.getUserId())` 自比不算校验，
    `!user.getUserId().equals(addr.getUserId())` 才算）；③ 位置在 `if` 条件内。

    用「取 if 条件体再查」而不是一条长正则：长度正则写不对就会漏掉
    `Objects.equals(a, b)` 这种非 `equals` 调用形态，而漏掉的表现是
    「规则退回 None」—— 静默、不报错。
    """
    k = rf"\b{re.escape(subject)}\s*\.\s*get\w*[Ii]d\s*\(\s*\)"
    for m in _IF_RE.finditer(body):
        cond = _balanced_cond(body, m.end())
        if not cond:
            continue
        if re.search(k, cond):
            others = set(re.findall(
                r"([A-Za-z_]\w*)\s*\.\s*get\w*[Ii]d\s*\(\s*\)", cond))
            if others - {subject}:
                return True
            continue
        # M98：主体 id 已经**落到局部变量**上的形态（mall4j 实测）。
        #     `String userId = SecurityUtils.getUser().getUserId();`
        #     `if (!Objects.equals(order.getUserId(), userId)) throw …`
        # 此时条件里没有 `subject.getXxxId()`，只有裸变量 userId ——
        # 上面那条 `k` 正则接不住，而这是"归属写死在 Controller 里比对"
        # 的标准写法之一（另一侧仍是**另一个对象**的 id 取值）。
        if re.search(rf"\b{re.escape(subject)}\b", cond):
            others = set(re.findall(
                r"([A-Za-z_]\w*)\s*\.\s*get\w*[Ii]d\s*\(\s*\)", cond))
            if others:
                return True
    return False


def _container_flows_to_service(body: str, holder: str) -> bool:
    """容器（或其包装对象）是否**真作为实参**进了 Service/Mapper 调用。

    只往容器里放东西说明不了任何查询范围 —— 得看到它被交出去。
    容器常被包一层：`PageQueryUtil pageUtil = new PageQueryUtil(params);`
    所以同时接受"包装后的变量名"。
    """
    holders = {holder}
    for wm in re.finditer(r"\b(\w+)\s*=\s*new\s+[\w.<>]+\s*\(\s*(\w+)\s*[,)]", body):
        if wm.group(2) in holders:
            holders.add(wm.group(1))
    alt = "|".join(sorted(map(re.escape, holders)))
    return re.search(rf"\b\w*(?:Service|Mapper|Dao|DAO)\s*\.\s*\w+\s*\("
                     rf"[^;]{{0,240}}?\b(?:{alt})\b", body) is not None


_AUTHZ_PUBLIC_WRITE_RE = re.compile(
    r"\b(?:insert|update|delete|remove|save|upload|create|edit|modify)\w*\s*\(",
    re.I)
_AUTHZ_ADMIN_PREFIXES = ("/admin", "/sys", "/system", "/manage", "/monitor")
# 用户私有资源：这些 Service/Mapper 背后是"归属于某个主体"的表。命中即不是
# 公共目录 —— 只读也一样（`orderService.getOrderByOrderNumber` 就是真实 IDOR 面）。
_AUTHZ_PRIVATE_RES_RE = re.compile(
    r"\b(?:order|cart|address|addr|user|account|wallet|pay|member)\w*"
    r"\s*(?:Service|Mapper|Dao|DAO)\b|\buser_?id\b|\bmember_?id\b"
    r"|\bbuyer_?id\b", re.I)
# M104：**正面**目录白名单。这一条是"公共目录"的**必要证据**，不是可选加分。
#
# 教训（M104 第一版）：曾用"不含私有资源词"作判据 —— 那是**否定式**，任何
# 认不出的查询都会落进来，于是冒烟里三条本该 True/None 的样本（裸形参直查、
# 非 Unique 命名、垂直越权视图路由）全被翻成 False。否定式证据在安全判定里
# 永远不够用：看不见 ≠ 不存在。
#
# 现在要求**先认出它是目录**：路由前缀或 Service/Mapper 名里出现商品/公告/
# 验证码/分类/品牌/轮播/搜索这类**全站共享**的实体名。认不出就照原样走
# True/None，绝不因为"没提 user_id"就判安全。
_AUTHZ_CATALOG_RES_RE = re.compile(
    r"\b(?:prod|product|goods|goodsInfo|sku|spu|notice|noticeInfo|captcha"
    r"|category|cate|brand|banner|advert|advertisement|seckill|flashsale"
    r"|comment|review|search|dict|config)\w*\s*(?:Service|Mapper|Dao|DAO)\b",
    re.I)
_AUTHZ_CATALOG_ROUTE_RE = re.compile(
    r"(?i)^/(?:prod|product|goods|sku|spu|notice|captcha|category|cate|brand"
    r"|banner|advert|seckill|flashsale|comment|search|dict|config|home|index)"
    r"(?:/|$)")


