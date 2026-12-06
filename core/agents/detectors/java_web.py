"""M526：rule_detectors 拆分模块 `java_web`（纯搬迁，判定逻辑未改）。

源区间：原 `core/agents/rule_detectors.py` L757–L2289。跨模块调用由 facade 统一重绑定 globals，这里只导入**定义期**（装饰器/默认值/基类/类体/模块赋值）真正需要的早期符号。
"""
from __future__ import annotations

import re

from core.text_utils import strip_comments


# ---- fastjson：**版本决定结论**，代码本身给不出答案 ----
#
# `JSON.parseObject(body, X.class)` 这一行：
#   fastjson 1.2.31 —— autoType 可被 `@type` 劫持（<=1.2.47 的 Class 缓存
#                     绕过全线通杀，1.2.31 正是靶场里那个）
#   fastjson 1.2.83 —— safeMode 默认开启，同一行不可利用
# 判据必须问版本，而版本在 pom.xml 里。切片尾部的
# `// ---- 依赖组件版本 ----` 由 core/context/dependency_versions.py 注入。
#
# 三态写死：低于 1.2.83 → True；>= 1.2.83 → False；**没有版本证据 → None**。
# 少了第三条，"我不知道"就会被伪装成"我有把握"。
FASTJSON_SAFE_VERSION = "1.2.83"
_FASTJSON_SINK_RE = re.compile(
    r"\bJSON\s*\.\s*parse(?:Object|Array)?\s*\(|"
    r"\bJSONObject\s*\.\s*parse\w*\s*\(|"
    r"\bJSON\s*\.\s*parseWithException\s*\(", re.I)
# 全局关掉 autoType / 打开 safeMode：与版本无关地消除该风险
_FASTJSON_SAFE_RE = re.compile(
    r"setSafeMode\s*\(\s*true|ParserConfig\s*\.\s*getGlobalInstance\s*\(\s*\)\s*\."
    r"\s*setSafeMode|setAutoTypeSupport\s*\(\s*false", re.I)


def _fastjson_verdict(source: str, body: str) -> bool | None:
    from core.context.dependency_versions import compare_versions, parse_block

    if _FASTJSON_SAFE_RE.search(source):
        return False                    # 代码里显式关了 autoType
    if not has_external_input(source):
        return None                     # 解析的是常量，谈不上注入面
    ver = parse_block(source).get("fastjson")
    rel = compare_versions(ver, FASTJSON_SAFE_VERSION)
    if rel is None:
        return None                     # 没有版本证据：不表态
    return rel < 0


def deserial_verdict(source: str) -> bool | None:
    body = entry_body(source)
    # fastjson 单独一条：同一行代码在两个版本上是两个结论。
    if _FASTJSON_SINK_RE.search(body):
        return _fastjson_verdict(source, body)
    # Python 分支（Module 25，pygoat 实测）：pickle/yaml 是 Python 生态的
    # 反序列化入口，判据挂 API 语义：
    #   · pickle.loads/load / dill.loads —— 标准库无内置防护，外部数据即
    #     任意对象构造（OWASP 反序列化速查表口径）→ True；
    #   · yaml.unsafe_load / full_load → True（FullLoader 有过 CVE-2020-14343
    #     前科，不与版本挂钩就当不可信）；
    #   · yaml.load(x, Loader=...SafeLoader) 全部调用都带 SafeLoader → False；
    #   · 只有 yaml.safe_load → False（值域锁死在基础类型）。
    # 都没有才走下面的 Java 流程 —— 两套 API 名字不相交，不会互相误吞。
    if re.search(r"\bpickle\s*\.\s*loads?\s*\(|\bcpickle\s*\.\s*loads?\s*\("
                 r"|\bdill\s*\.\s*loads?\s*\("
                 r"|\byaml\s*\.\s*(?:unsafe_load|full_load)\s*\(", body):
        return True
    yl = list(re.finditer(r"\byaml\s*\.\s*load\s*\(", body))
    if yl:
        saw_safe = False
        for m in yl:
            args = _balanced_cond(body, m.end()) or ""
            if re.search(r"Loader\s*=\s*(?:yaml\s*\.\s*)?SafeLoader\b", args):
                saw_safe = True
            else:
                return True
        return False if saw_safe else None
    if re.search(r"\byaml\s*\.\s*safe_load\s*\(", body):
        return False
    # M345：readValue(input, ConcreteModel.class) 是具体类型绑定，不是
    # 多态 gadget；XmlDecoder/readObject 等仍在下面按原判据处理。
    if _typed_read_value_safe(source, body):
        return False
    # 只有当**入口体自己**把外部数据交给反序列化 API 时才判；
    # 体里没有 sink 就说明反序列化发生在别处（helper），交给 LLM。
    #
    # 这里复用 DESERIAL_SINK_RE，不再单独写一份枚举 —— 两份枚举必然漂移，
    # 事实上就漂过一次：`readUnshared` 只补进了常量那份，判定用的这份漏了，
    # 于是 `in.readUnshared()` 的样本被判"没有 sink"退回模型。
    if not DESERIAL_SINK_RE.search(body):
        return None
    if DESERIAL_SAFE_RE.search(body):
        return False
    return True                        # 含黑名单也算"未防护"


# ---------------- SpEL / 表达式注入 ----------------
#
# 判据是纯客观的"用了哪个 Context 类"，与输入是否可达无关：
#   StandardEvaluationContext / 不带 context 的 getValue()  → 可实例化任意类 → 不安全
#   SimpleEvaluationContext（forReadOnlyDataBinding / forPropertyAccessors）→ 安全
# 模型在这条上会摇摆（SpEL.spel_sec 5 轮里 1 轮判成有漏洞），
# 而它本质和 AES vs DES 一样是"选了哪个 API"的事实题，不该交给概率模型。

EXPR_SINK_RE = re.compile(
    r"parseExpression\s*\(|SpelExpressionParser|ExpressionParser|"
    r"GroovyShell|ScriptEngine.*\.eval\s*\(|engine\s*\.\s*eval\s*\(|"
    r"ImageMath\s*\.\s*eval\s*\(|(?<![\w.])eval\s*\(|"
    # 裸 `.getValue()` 太宽：Cookie.getValue() / Map.Entry.getValue() 都会
    # 命中（RuoYi 实测 2 条 FP）。只认 SpEL 表达式变量名的接收者。
    # M434：`\w*` 会把 executionReadinessService.evaluate(...) 这类业务方法
    # 当成 SpEL（EAF 实测）—— 只允许数字后缀，不再吞掉任意单词。
    r"\b(?:ex|exp|expr|expression|spel|parser)\d*\s*\.\s*"
    r"(?:getValue|evaluate)\s*\(", re.I)
EXPR_STANDARD_CTX_RE = re.compile(r"new\s+StandardEvaluationContext\s*\(", re.I)
EXPR_SIMPLE_CTX_RE = re.compile(r"SimpleEvaluationContext|"
                                r"forReadOnlyDataBinding|forPropertyAccessors", re.I)

# 输入本身的精确白名单 —— 与"受限上下文"是**两类不同的事实**：
#   受限 Context  限的是"表达式能访问什么"（属性？任意类？）
#   输入白名单    限的是"能传进来的表达式是哪几条"（枚举/精确比对）
# 两者互不替代。旧判据只认前者，于是 GroovyVul.safe 这种
#     List<String> safeCodeList = Arrays.asList("\"id\".execute()", ...);
#     if (!safeCodeList.contains(cmd)) throw new RuntimeException(...);
#     shell.evaluate(cmd);
# 被两个模型**一致**判成"没有受限 Context ⇒ 未防护"。这不是模型笨：
# 判据里确实没写这一条，它只是严格照办。判据写窄导致的一致误判，
# 修 Prompt 是没用的，必须修判据本身。
#
# 匹配必须带 `!` 或 `== false`：只认出"拒绝路径"，因为只有拒绝路径才
# 意味着"通过了校验的值必然在名单内"。`if (safe.contains(x)) { ... }`
# 是允许路径，后面的代码不必然受它保护。
EXPR_INPUT_WHITELIST_RE = re.compile(
    r"if\s*\(\s*!\s*[\w.]*(?:white|safe|allow|permit|legal|valid)\w*\s*\.\s*"
    r"(?:contains|equals|equalsIgnoreCase)\s*\(|"
    r"if\s*\(\s*[\w.]*(?:white|safe|allow|permit|legal|valid)\w*\s*\.\s*"
    r"(?:contains|equals|equalsIgnoreCase)\s*\([^)]*\)\s*==\s*false",
    re.I)
# 校验失败的处置动作。没有阻断就等于"记了个日志继续执行"，不构成防护。
_BLOCK_STMT_RE = re.compile(r"\b(?:throw|return|continue|break)\b")
# 对表达式实参的未知校验：认得名字的（白名单）已在上一步排除，
# 剩下的校验调用性质不明，退回模型而不是武断判漏洞。
_EXPR_UNKNOWN_GUARD_RE = re.compile(
    r"if\s*\(\s*[^)]*\b(?:cmd|code|expr|script|content|input|param|payload|ex|"
    r"template|el|value)\w*\b[^)]*\)", re.I)


def _guard_blocks(body: str, guard_re: re.Pattern[str]) -> bool:
    """guard 条件成立时，其分支内是否有阻断语句（throw/return/...）。"""
    for m in guard_re.finditer(body):
        seg = body[m.end(): m.end() + 400]
        # 只看条件块内部：截到与之配对的 `}`（这里做近似：取第一段
        # 括号平衡的内容，足够覆盖靶场与真实项目里的常见写法）
        depth, end = 1, len(seg)
        for i, ch in enumerate(seg):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if _BLOCK_STMT_RE.search(seg[:end]):
            return True
    return False


def _has_unknown_expr_guard(body: str) -> bool:
    """存在对表达式实参的校验，但我们判断不了它是否构成防护。"""
    for m in _EXPR_UNKNOWN_GUARD_RE.finditer(body):
        # 已经认出是白名单形态的，不归这里管：它"没阻断"这件事在上一步
        # 已经判过了（没有阻断 = 不构成防护 = 判漏洞），再当成未知防护退回模型，
        # 等于让模型重新猜一个规则已经知道答案的问题。
        if EXPR_INPUT_WHITELIST_RE.search(m.group(0)):
            continue
        return True
    return False


def spel_verdict(source: str) -> bool | None:
    body = entry_body(source)
    if not EXPR_SINK_RE.search(body):
        return None
    # 优先看输入白名单：即使配了 StandardEvaluationContext，
    # 只要表达式本身被枚举限死，攻击面也已关闭。
    if _guard_blocks(body, EXPR_INPUT_WHITELIST_RE):
        return False
    if EXPR_SIMPLE_CTX_RE.search(body):
        return False                   # 受限 Context，只允许属性读写
    if EXPR_STANDARD_CTX_RE.search(body):
        return True                    # 完整 Context，T() 可实例化任意类
    # 不带 context 的 parseExpression(x).getValue()：用的是默认 StandardEvaluationContext
    if re.search(r"parseExpression\s*\([^)]*\)\s*\.\s*getValue\s*\(\s*\)", body):
        return True
    # TemplateParserContext 只影响占位符语法，不构成沙箱
    if re.search(r"new\s+TemplateParserContext\s*\(", body) and \
            not EXPR_SIMPLE_CTX_RE.search(body):
        return True
    # 裸 evaluate(cmd) / parseExpression(ex) 后接中间变量：既没有受限 Context，
    # 也没有输入白名单 —— 两类防护都已排除，这是可核对的事实，判漏洞。
    # 只有当存在**我们叫不出名字**的校验调用时，才退回模型（见下）。
    # 只有当存在**我们叫不出名字**的校验调用时，才退回模型（见下）。
    if _has_unknown_expr_guard(body):
        return None
    return True


# ---------------- XXE ----------------
#
# 判据同样是"选了哪个 API"的事实题，不是语义推理：
# 解析 XML 之前有没有关掉外部实体，是可以逐行核对的事实。
#
# 安全写法（任一成立即安全）：
#   4.1  dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
#        —— 直接禁掉 DOCTYPE，实体声明无从谈起，最彻底
#   4.2  同时把两个外部实体开关置 false：
#        external-general-entities / external-parameter-entities
#
# 必须区分的坑：
#   `setFeature(..., true)` 与 `setFeature(..., false)` 的意义**相反**。
#   disallow-doctype-decl 置 true 是"禁止"，两个 entities 置 false 是"关闭"。
#   只按"出现过 setFeature"判安全会把 vuln 样本全判成安全 ——
#   所以必须连取值一起判。
#
# XInclude 单独处理：setXIncludeAware(true) 会打开另一条读取外部文件的通道，
# 但它**不绕过** DOCTYPE 禁用（xinclude 处理的是 <xi:include href>，
# 仍需 DOCTYPE 才谈得上实体）。所以判据不变：看实体开关，不看 XInclude。
# 实测 /DocumentBuilder/xinclude/sec 开了 XInclude 但有全部三项防护，是安全的。

XXE_SINK_RE = re.compile(
    r"\.newDocumentBuilder\s*\(|\.newSAXParser\s*\(|"
    r"XMLReaderFactory\s*\.\s*createXMLReader\s*\(|"
    r"new\s+SAXBuilder\s*\(|new\s+SAXReader\s*\(|new\s+Digester\s*\(|"
    r"DocumentHelper\s*\.\s*parseText\s*\(|"
    r"SchemaFactory\s*\.\s*newInstance\s*\(|"
    r"\.parse\s*\(\s*new\s+InputSource|\.build\s*\(\s*new\s+InputSource|"
    r"\.read\s*\(\s*new\s+InputSource|\.parse\s*\(\s*new\s+StringReader|"
    r"\.build\s*\(\s*new\s+StringReader|\.read\s*\(\s*new\s+StringReader|"
    # JAXB：Unmarshaller.unmarshal(XMLStreamReader/InputStream/Reader)
    r"\.unmarshal\s*\(|"
    r"TransformerFactory\s*\.\s*newInstance\s*\(", re.I)

# disallow-doctype-decl = true
XXE_NO_DOCTYPE_RE = re.compile(
    r"""setFeature\s*\(\s*["']http://apache\.org/xml/features/disallow-doctype-decl["']"""
    r"""\s*,\s*true\s*\)""", re.I)
# external-general-entities / external-parameter-entities = false
XXE_NO_EXT_GEN_RE = re.compile(
    r"""setFeature\s*\(\s*["']http://xml\.org/sax/features/external-general-entities["']"""
    r"""\s*,\s*false\s*\)""", re.I)
XXE_NO_EXT_PARAM_RE = re.compile(
    r"""setFeature\s*\(\s*["']http://xml\.org/sax/features/external-parameter-entities["']"""
    r"""\s*,\s*false\s*\)""", re.I)
# 其它等效写法：直接禁用外部 DTD / 安全处理
XXE_OTHER_SAFE_RE = re.compile(
    r"setExpandEntityReferences\s*\(\s*false\s*\)|"
    r"setEntityResolver\s*\(\s*new\s+\w*NoOp\w*|"
    r"XMLConstants\.FEATURE_SECURE_PROCESSING\s*[\"']?\s*,?\s*true|"
    r"FEATURE_SECURE_PROCESSING[\"']\s*,\s*true", re.I)


def xxe_verdict(source: str) -> bool | None:
    body = entry_body(source)
    # Python 分支（Module 24，pygoat 实测）：xml.sax 的外部实体开关是
    # 解析器事实 —— `setFeature(feature_external_ges, True)` 就是把 XXE
    # 打开的那一行；defusedxml / 显式 False / lxml 的 resolve_entities=False
    # 是关掉的那一行。纯常量 XML（无 request 输入）不在此下结论。
    if re.search(r"\bmake_parser\s*\(|\bparseString\s*\("
                 r"|\betree\s*\.\s*(?:fromstring|parse)\s*\("
                 r"|\bfromstring\s*\("
                 r"|\blxml\b", body):
        if re.search(r"\bdefusedxml\b|feature_external_ges\s*,\s*False"
                     r"|resolve_entities\s*=\s*False|no_network\s*=\s*True", body):
            return False
        if re.search(r"feature_external_ges\s*,\s*True", body) \
                and re.search(r"\brequest\s*\.", body):
            return True
        return None
    if not XXE_SINK_RE.search(body):
        return None                    # 入口体里没有 XML 解析 sink，交回 LLM

    if XXE_NO_DOCTYPE_RE.search(body):
        return False                   # 禁了 DOCTYPE，最彻底
    if XXE_NO_EXT_GEN_RE.search(body) and XXE_NO_EXT_PARAM_RE.search(body):
        return False                   # 两个外部实体开关都关了
    if XXE_OTHER_SAFE_RE.search(body):
        return False
    return True                        # 有 sink 且没关外部实体


# ---------------- SQL 注入 ----------------
#
# 三条**互不重叠**的客观判据，覆盖 java-sec-code 全部 10 条 sqli 样本：
#
#   A. JDBC 层：SQL 是用字符串拼接拼出来的，还是用 `?` 占位 + setXxx 绑定
#      - `createStatement()` + 拼接          → 可注入
#      - `prepareStatement("... ?")` + setXxx → 预编译占位，不可注入
#      - `prepareStatement(拼接出来的 sql)`   → **仍可注入**（占位符是空的）
#        这一条最容易判错：看到 prepareStatement 就判安全是错的。
#        java-sec-code 的 jdbc_ps_vuln 就是这个坑。
#
#   B. MyBatis 层：Mapper 语句里是 `${}` 还是 `#{}`
#      - `${}` 是字符串替换，值直接拼进 SQL 文本 → 可注入
#      - `#{}` 是 PreparedStatement 占位符        → 不可注入
#      证据来自切片尾部的「跨文件证据」段（Mapper XML 或 @Select 注解），
#      切片器已经把它带上了，这里只是核对到底用的是哪种。
#
#   C. 白名单过滤：入参经 `sqlFilter()` 这类**全串白名单**校验后才进 SQL
#      必须要求"全串匹配"（`matches()`），`contains()` / 黑名单关键字
#      替换都不算 —— 同 deserial 的黑名单问题。
#      反例：mybatisOrderBySec04 的 Mapper 里有 `${order}`，
#      但入口传的是 `sqlFilter(sort)`，而 sqlFilter 用
#      `^[a-zA-Z0-9_/\.-]+$` 做全串校验，order by 注入的所需字符全部被拒。
#      只按 B 判会误报这一条。
#
# 优先级：C（有白名单）> A（JDBC 形态）> B（MyBatis 形态）。

SQLI_JDBC_SINK_RE = re.compile(
    r"\.\s*(?:executeQuery|executeUpdate|execute)\s*\(", re.I)
SQLI_CREATE_STMT_RE = re.compile(r"\.\s*createStatement\s*\(", re.I)
# Spring 的 JdbcTemplate 直接收原始 SQL，不经过 Statement/PreparedStatement。
# 只看这两个 API 会把 `jdbctemplate.queryForMap("..." + id)` 整类漏掉
# （Hello-Java-Sec 的 JDBC.safe4 就是这样，规则返回 None 交模型，模型判错）。
SQLI_JDBCTEMPLATE_RE = re.compile(
    # M345：必须挂在 jdbcTemplate / namedParameterJdbcTemplate 这类接收者上。
    # 裸 `update(` 会把 MyBatis-Plus pageActionEventMapper.update(...) 当成
    # JdbcTemplate（EnterpriseAgentFramework 5 条假阳的根因）。
    r"\b\w*(?:jdbc|jdbctemplate)\w*\s*\.\s*"
    r"(?:queryForMap|queryForList|queryForObject|queryForRowSet|"
    r"update|batchUpdate)\s*\(", re.I)
SQLI_PREPARE_RE = re.compile(r"\.\s*prepare(?:Statement|Call)\s*\(\s*([^;]{0,300})", re.I | re.S)
# MyBatis-Plus 条件构造器（Module 29）：参数化条件方法 vs 拼接出口。
# `.apply("/.last("/.inSql("/.orderBySql(" 是 Wrapper 的显式 SQL 拼接出口，
# 实参含拼接或裸变量即注入面；`.eq/.like/...` 则由框架参数化。
_MP_WRAPPER_RE = re.compile(
    r"\.(?:eq|ne|like|notLike|in|notIn|between|notBetween|gt|ge|lt|le|"
    r"allEq|apply|last|inSql|orderBySql|orderBy\w+)\s*\(")
_MP_CONCAT_EXIT_RE = re.compile(
    r"\.(?:apply|last|inSql|orderBySql)\s*\("
    # 前导填充必须与实参字符同类排除引号：否则 `"name = {0}", name` 这种
    # 占位符绑定会把整段字符串吞进填充、再拿第二实参的裸变量凑成"拼接"。
    # M313：去掉"裸标识符"分支 —— `service.apply(event)` 会被它误当成
    # MyBatis-Plus 拼接出口（EA framework 的 apply 就是这种）。
    r"[^()\"]*(?:\"[^\"]*\"\s*\+|\+\s*\")")
# 裸变量出口（`.last(orderBy)`）：只有变量是 String 形参或由字符串拼接赋值时
# 才算注入面；`service.apply(event)` 的 event 是业务对象，不算。
_MP_BARE_ARG_RE = re.compile(
    r"\.(?:apply|last|inSql|orderBySql)\s*\(\s*([A-Za-z_]\w*)\s*\)")
# JPA / ORM / DSL 的手写查询入口：
#   `entityManager.createQuery(jpql)` / `createNativeQuery(sql)`（JPA / Hibernate）
#   `session.createSQLQuery(sql)`（Hibernate 原生 SQL）
#   `Application.createQueryNoFilter(sql)`（rebuild 的 AjQL/persist4j 查询 API）
#   `createCustomQuery(sql)`（业务自定义 DSL 查询）
# 它们与 `prepareStatement` 同构：传进去的是**语句文本**，不是参数，
# 所以判据与 prepareStatement 完全同构：先回溯源变量，再看文本里有没有拼接。
#
# JavaSecLab `JPAController` 给了三个对照样本：
#     vul1  jpql = "... s.username = '" + username + "'"      → 拼接 ⇒ 注入
#     vul2  jpql = "... ORDER BY s." + orderBy                → 拼接 ⇒ 注入
#     safe  jpql = "... s.username = :username" + setParameter → 绑定 ⇒ 安全
# 三条此前全部退回模型（判据只认 prepareStatement），模型对 JPQL 的
# 命名参数与字符串拼接最容易看反 —— 这正是"规则能确定性判定就别交模型"的场景。
#
# M491：rebuild `ProjectTaskController.taskList`（CVE-2026-129872）用的是
# `Application.createQueryNoFilter(countSql)`，旧词表只有 createQuery /
# createNativeQuery，整类 AjQL 查询连 sink 都识别不到。
#
# **两条正则分工**：
#   · `SQLI_JPA_QUERY_RE` 仍只覆盖 JPQL 世界的 createQuery / createNativeQuery
#     —— 它的下游分支（`_resolve_sql_var` + `SQLI_CONCAT_RE`）是按 JPQL
#     绑定参数写的，把 AjQL 的 `"..." + "..."` 跨行字面量也当成拼接注入，
#     会把 rebuild 里一堆 `... where x = ?` + setParameter 误判（11-28 复扫
#     实测 +12 条假 A）。
#   · `SQLI_QUERY_BUILDER_RE` 覆盖全部查询构建器，供 M491 的拼接判据用。
SQLI_JPA_QUERY_RE = re.compile(
    r"\.\s*create(?:Native)?Query\s*\(\s*([^;]{0,200})", re.I)
SQLI_QUERY_BUILDER_RE = re.compile(
    r"\.\s*create(?:QueryNoFilter|NativeQuery|SQLQuery|CustomQuery|Query)\s*"
    r"\(\s*([^;]{0,200})", re.I)
# 字符串拼接：`"..." + 变量` 或 `变量 + "..."`
SQLI_CONCAT_RE = re.compile(
    r'"[^"]*"\s*\+|\+\s*"[^"]*"')
# 白名单过滤：全串匹配的正则/校验
# matches() 必须**带实参**才算白名单。别写成 `\([^)]*\)` —— 那样空括号
# 也能匹配（`*` 允许零次），等于没改。这里要求括号内至少一个非空白字符。
# 原因：`id.matches()` 在 Java 里没有这种重载，是编译不过的死代码；把它当
# 白名单证据会让真实注入被漏判。而 `matcher(x).matches()` 的无参形式才是
# 合法的全串校验，由第三条正则单独覆盖。
SQLI_WHITELIST_RE = re.compile(
    r"\.\s*matches\s*\(\s*[^)\s][^)]*\)|sqlFilter|checkSql|isValidOrder|"
    r"FILTER_PATTERN\s*\.\s*matcher\s*\([^)]*\)\s*\.\s*matches", re.I)
# MyBatis XML / 注解里的 ${} 与 #{}
MYBATIS_DOLLAR_RE = re.compile(r"\$\{\s*_?\w+\s*\}")
MYBATIS_HASH_RE = re.compile(r"#\{\s*_?\w+\s*\}")


# ---------------- Spring Data 仓库：框架生成的查询必然是参数化的 ----------------
#
# micro_service_seclab 的 `/sqlinjection/jpaone` 与 `/jpaWithAnnotations`：
#
#     public interface PersonRepository extends JpaRepository<Person, String> {
#         public List<Person> findPersonByUsername(String username);            // 派生查询
#         @Query("SELECT nickname FROM Person WHERE nickname = '?1'")
#         public List<Person> findPersonByNickname(String nickname);            // JPQL 绑定
#     }
#
# 这是**可逐行核对的框架契约**，不是语义推断：`findPersonByUsername` 由方法名
# 派生（`username` 是实体属性），Spring Data 生成的永远是 `where username = ?`；
# `@Query` 里的 `?1` 是位置占位符，绑定到 `setParameter`。两条路径都不拼接字符串。
#
# 判据必须同时满足两条，少一条都不判 safe：
#   ① 切片里有 `interface X extends <某个 Spring Data 仓库接口>`
#   ② 该声明段内**没有任何字符串拼接**（`"..." + x`）
#
# ② 是防漏报闸门：`@Query` 里手写 `+` 是真实存在的写法（nativeQuery 拼表名），
# 那种情况参数化与否取决于拼进去的是什么，不能一概放行。
# 反过来，只要没有任何拼接，就不存在注入面 —— 这与"白名单够不够严"不同，
# 是个封闭问题。
_JPA_REPO_DECL_RE = re.compile(
    r"\binterface\s+\w+\s+extends\s+[^{;]*\b(?:JpaRepository|JpaSpecificationExecutor|"
    r"CrudRepository|PagingAndSortingRepository|MongoRepository|"
    r"ReactiveCrudRepository|R2dbcRepository|ElasticsearchRepository)\b")
_CONCAT_ANY_RE = re.compile(r'"[^"\n]*"\s*\+|\+\s*"')


def _jpa_derived_query_safe(source: str) -> bool:
    """切片里有 Spring Data 仓库接口声明，且整段声明没有任何字符串拼接。"""
    marker = "被调方法的接口声明"
    i = source.find(marker)
    if i < 0:
        return False
    seg = source[i:]
    nxt = _SEP.search(seg[len(marker):])
    if nxt:
        seg = seg[: len(marker) + nxt.start()]
    if not _JPA_REPO_DECL_RE.search(seg):
        return False
    if _CONCAT_ANY_RE.search(seg):
        return False
    return True


def _mybatis_text(source: str) -> str:
    """所有 MyBatis 语句证据：实现体段 **+** 每跳的 `[Hop N] —— mybatis_xml` 段。

    为什么不能只用 `_impl_segment`：真实分层项目里 Mapper 语句是在第 2~3 跳被
    切片器按调用链拉进来的，段头是 `// 来自 XxxMapper.xml [Hop 2] —— mybatis_xml`，
    而 `_impl_segment` 从「跨文件证据：以下为实现体」开始截 —— 那个段**在它后面**。
    于是切片里有 `#{}`、判据读不到，70/70 全部退回模型（newbee-mall 实测）。

    仍然只取**本路由调用链上的**语句段，不是全仓库扫描：段头由切片器写，
    只有被调用到的 Mapper 才会出现。
    """
    parts: list[str] = []
    impl = _impl_segment(source)
    if impl:
        parts.append(impl)
    for m in re.finditer(r"(?m)^// 来自 [^\n]*\[Hop \d+\] —— mybatis_(?:xml|anno)$",
                         source):
        tail = source[m.end():]
        nxt = re.search(r"(?m)^// (?:来自 |---- )", tail)
        parts.append(tail[: nxt.start()] if nxt else tail)
    return "\n".join(parts)


# A1) 整句 SQL 由用户控制（Module 46，WebGoat 形态）
#
#     statement.executeQuery(query) —— query 是 String 形参（@RequestParam），
#     **整句 SQL** 由攻击者给。这不是"拼接"形态，而是比拼接更彻底的形态：
#     之前的 JDBC 分支只在 SQLI_CONCAT_RE 命中（看到 `+` 拼接）时才给结论，
#     于是"整句可控"这一整类经典注入全部退回 None（WebGoat SqlInjection
#     Lesson2/3/4/5 等 10 余个关卡实测全退）。
#
#     判据（挂机制不挂名字）：
#       ① sink 是 JDBC 执行方法（executeQuery/executeUpdate/execute）；
#       ② 实参是**标识符**（不是 SQL 字面量、不含 ? 占位符）；
#       ③ 该实参是所在方法的 **String 型形参**（数字型形参注入不了 ——
#          Spring/JDBC 已把入参解析成 int）；
#       ④ 该形参的值确实来自外部输入：它是入口的用户输入形参
#          （@RequestParam/@PathVariable/@RequestBody/@RequestHeader），
#          或它所在方法被入口以"用户输入形参"调用（一跳）。
#
#     ④ 是关键闸门：没有它，形如 `helper(String fixed)` 里 executeQuery(fixed)
#     会被误判成注入。
_SQLI_WHOLE_STMT_SINK_RE = re.compile(
    r"\.\s*(?:executeQuery|executeUpdate|execute)\s*\(\s*([A-Za-z_]\w*)\s*\)")
_USER_INPUT_ANN_RE = re.compile(
    r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|"
    r"ModelAttribute|RequestPart)\b")
_NUMERIC_JAVA_TYPE_RE = re.compile(
    r"\b(?:int|long|short|byte|float|double|Integer|Long|Short|Byte|Float|"
    r"Double|BigInteger|BigDecimal)\b")
_JAVA_METHOD_SIG_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:@\w+(?:\([^()]*\))?[ \t]*\n[ \t]*)*"
    r"(?:public|protected|private|static|final|synchronized|abstract|native|"
    r"default|strictfp|\s)+[\w<>\[\],\.\s]*?\b(\w+)\s*\(([^)]*)\)"
    r"\s*(?:throws\s+[\w,\.\s]+)?\s*\{")


def _java_method_segments(source: str) -> list[tuple[str, str, str, int]]:
    """切出 (方法名, 签名, 方法体, 体起始偏移) 列表。

    只用正则切方法头 + 括号配平找体尾 —— 不引 Java 解析器（依赖树里没有），
    也不做完整语法分析：判据只需要"这个 sink 落在哪个方法的形参域里"。
    """
    segs: list[tuple[str, str, str, int]] = []
    for m in _JAVA_METHOD_SIG_RE.finditer(source):
        name, sig = m.group(1), m.group(2)
        # 找方法体的括号配平
        start = source.find("{", m.end() - 1)
        if start < 0:
            continue
        depth = 0
        end = len(source)
        for i in range(start, len(source)):
            if source[i] == "{":
                depth += 1
            elif source[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        segs.append((name, sig, source[start:end], start))
    return segs


def _sql_stmt_whole_user_controlled(source: str) -> bool | None:
    """整句 SQL 由外部输入控制 → True；证据不足 → None。"""
    segs = _java_method_segments(source)
    if not segs:
        return None
    entry_name = ""
    for name, _sig, _body, _off in segs:
        entry_name = name
        break                       # 切片里第一个方法通常是入口
    # 入口的用户输入形参
    entry_user_params: set[str] = set()
    entry_has_request = False
    for name, sig, _b, off in segs:
        if name != entry_name:
            continue
        if re.search(r"HttpServletRequest", sig):
            entry_has_request = True
        # HTTP 入口判定：方法体之前最近的一个注解里有没有 @*Mapping。
        # Spring MVC 的**默认参数绑定**事实：HTTP 入口方法上没加注解的
        # String 形参，按参数名从请求参数取值（WebGoat SqlInjectionLesson5
        # 的 `completed(String query)` 就是这种 —— 攻击者整句可控）。
        # 只有确认是 HTTP 入口才敢用这条，否则内部方法的无注解形参会被误当输入。
        head = source[max(0, off - 400):off]
        is_http_entry = bool(re.search(
            r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b", head))
        for pm in re.finditer(r"(@\w+(?:\([^()]*\))?\s*)*([\w<>\[\],\.\s]+?)\s+(\w+)\s*(?:,|$)",
                             sig):
            ann, ty, pname = pm.group(1) or "", pm.group(2) or "", pm.group(3)
            if _NUMERIC_JAVA_TYPE_RE.search(ty):
                continue
            if _USER_INPUT_ANN_RE.search(ann):
                entry_user_params.add(pname)
            elif is_http_entry and re.search(r"\bString\b", ty):
                entry_user_params.add(pname)
    if not entry_user_params:
        return None
    for m in _SQLI_WHOLE_STMT_SINK_RE.finditer(source):
        arg = m.group(1)
        # 定位 sink 所在方法段
        host = None
        for name, sig, body, off in segs:
            if off <= m.start() < off + len(body):
                host = (name, sig, body, off)
                break
        if host is None:
            continue
        hname, hsig, hbody, hoff = host
        ptypes = _param_decl_types(hsig)
        if arg not in ptypes:
            continue                  # 实参不是本段形参（局部变量/字段）
        ty = ptypes.get(arg, "")
        if _NUMERIC_JAVA_TYPE_RE.search(ty):
            return False             # 数字型形参：注入不了
        # 整句 SQL 的实参必须是字符串；`xxxQryExe.execute(qry)` 里的
        # DTO 不是 SQL 文本（KCloud 的 3 条 sqli 就是被 .execute( 误伤）。
        if ty and not re.search(r"\b(?:String|CharSequence)\b", ty):
            continue
        if hname == entry_name:
            if arg in entry_user_params:
                return True
            continue
        # 一跳：该辅助方法被入口以"用户输入形参"调用
        for cm in re.finditer(rf"(?<![.\w]){re.escape(hname)}\s*\(([^){{]{{0,200}})\)",
                              source):
            cargs = cm.group(1)
            for cm2 in re.finditer(r"([A-Za-z_]\w*)", cargs):
                if cm2.group(1) in entry_user_params:
                    return True
    return None


def _java_numeric_expr(expr: str, source: str) -> bool:
    """实参是否只由数字 / 整型变量 / 整型方法返回值拼成（M313）。

    MyBatis-Plus `.last("limit " + n)` 里 n 若是 int，落进 SQL 的只能是
    数字，注入不了。EA framework 的 5 条 sqli 全是这种（safeLimit /
    Math.max/min / page*pageSize）。判据：剥掉字符串字面量后，剩下的
    标识符必须都能在切片里找到 int/long 声明（变量或方法返回类型）。
    """
    stripped = re.sub(r'"[^"]*"', "", expr)
    names = re.findall(r"[A-Za-z_]\w*", stripped)
    if not names:
        return True
    int_decl = (r"\b(?:int|long|short|byte|Integer|Long|Short|Byte)\s+"
                r"([A-Za-z_]\w*)\s*[=;,)]")
    int_vars = set(re.findall(int_decl, source))
    int_methods = set(re.findall(
        r"\b(?:int|long|short|byte|Integer|Long|Short|Byte)\s+"
        r"([A-Za-z_]\w*)\s*\(", source))
    allowed = {"Math", "max", "min", "abs", "toIntExact", "parseInt",
               "parseLong", "valueOf", "intValue", "longValue", "floor",
               "ceil", "round"}
    return all(n in int_vars or n in int_methods or n in allowed for n in names)


def _sql_builder_placeholder_only(source: str) -> bool:
    """SQL 由 StringBuilder 拼"纯 ? 字面量片段"构成（M322）。

    Mestudy 的 NetPortalRepository.userWhere 形态：
        where.append(" and name like ?"); parameters.add("%" + name + "%");
        String sql = "select ... where " + where;
        PreparedStatement ps = connection.prepareStatement(sql); bind(ps, parameters);
    动态段里只有占位符，值走参数绑定 —— 不是拼接注入。
    """
    for m in re.finditer(r"\b(?:StringBuilder|StringBuffer)\s+(\w+)\s*=", source):
        var = m.group(1)
        args: list[str] = []
        for mm in re.finditer(rf"\b{re.escape(var)}\s*\.\s*append\s*\(", source):
            arg = _balanced_cond(source, mm.end())
            if arg is not None:
                args.append(arg.strip())
        if not args or not any("?" in a or re.search(r":\w+", a) for a in args):
            continue
        if all(re.fullmatch(r'"[^"]*"|\'[^\']*\'', a) for a in args):
            return True
    return False


def _sql_constant_prefix_param_query(body: str) -> bool:
    """M488：局部常量 SQL 前缀 + 字面量片段 + `?` 占位符 + setParameter。

    rebuild `ClassificationController.loadDataItems` 形态：

        String baseSql = "select … where dataId = ? and ";
        Application.createQuery(baseSql + "parent = ? order by code,name")
                .setParameter(1, dataId).setParameter(2, parentId).array();

    拼接两端都是字面量，动态值全部走 `.setParameter(...)` 绑定 —— 参数化
    查询，不是注入。只认"变量=纯字面量 + 片段=纯字面量 + 链上立即 setParameter"
    三条件同时成立；任何一段掺入变量就退回原判。

    M491：sink 词表与 `SQLI_JPA_QUERY_RE` 同步 —— `createQueryNoFilter` /
    `createNativeQuery` / `createSQLQuery` / `createCustomQuery` 的同类
    参数化写法也必须继续豁免，否则新纳入的 sink 会把 safe 样本判成注入。
    """
    if ".setParameter(" not in body:
        return False
    for m in re.finditer(
            r"\bString\s+([A-Za-z_]\w*)\s*=\s*\"([^\"]*)\"\s*;", body):
        var, sql0 = m.group(1), m.group(2)
        if "?" not in sql0:
            continue
        for call in re.finditer(
                rf"\bcreate(?:QueryNoFilter|NativeQuery|SQLQuery|CustomQuery|Query)"
                rf"\s*\(\s*{re.escape(var)}\s*"
                rf"(?:\+\s*\"([^\"]*)\")?\s*\)", body):
            frag = call.group(1) or ""
            if "${" in frag or "${" in sql0:
                continue
            tail = body[call.end(): call.end() + 300]
            if not re.match(r"\s*\.\s*setParameter\s*\(", tail):
                continue
            chain = body[call.start(): call.end() + 300]
            # 链上出现 `+ 变量` 就不再是纯字面量拼接
            if re.search(r'\+\s*(?!")[A-Za-z_]\w*', chain):
                continue
            return True
    return False


# ---------------- M491：查询构建器拼接 / 引号转义误当清洗 ----------------
#
# rebuild 的两类真实形态：
#
#   ① `String queryWhere = "(" + buildCustomPlanSql(planKey, projectId) + ")";`
#      `Application.createQueryNoFilter(countSql)` —— 语句文本由外部 `plan` 拼出；
#   ② helper 里 `"priority = " + CommonsUtils.escapeSql(planValue)` ——
#      escapeSql 只把 `'` 变成 `''`，拼在**非引号包裹**的标识符/子句位置
#      （`priority = ` 后面）时 `1 OR 1=1` 原样穿过，不是白名单清洗。
#
# 判据只认确定性事实，不猜语义：
#   · sink 实参（含局部变量 / 同文件 helper 返回值）里出现 `+` /
#     `String.format` / `StringBuilder.append`；
#   · 拼接项里有外部输入（请求读取、入口 String 形参、由二者派生的变量）；
#   · 语句没有走 `?`/`:name` + `.setParameter(...)` 绑定；
#   · 引号转义被用在**引号外**，或有外部值未经清洗直接拼进子句位置 → True。
# 引号内的 escapeSql（`"... like '%" + escapeSql(x) + "%'"`）是有效防护，
# 不在此列 —— 否则 QueryRecords 这类 MCP 工具会被误判。
SQLI_QUOTE_ESCAPE_RE = re.compile(
    r"(?:\b\w+\s*\.\s*)?"
    r"(?:escapeSql|escapeSQL|sqlEscape|escapeQuotes?|escapeQuote)\s*\(|"
    r"\.\s*replace\s*\(\s*[\"']'[\"']\s*,\s*[\"']''[\"']\s*\)", re.I)
# 外部输入读取：request.getParameter / getParameterNotNull / getHeader /
# ServletUtils.getRequestJson / body 读取。MCP Tool 的入口 String 形参由
# `_bare_params` 单独兜底（工具参数就是外部输入）。
SQLI_EXT_READ_RE = re.compile(
    r"\bget(?!Int|Long|Boolean|Double|Float|Short|Byte)\w*Parameter\w*\s*\(|"
    r"\bgetHeader\s*\(|\bgetQueryString\s*\(|"
    r"\bgetPathInfo\s*\(|\bgetRequestURI\s*\(|\bgetCookies?\s*\(|"
    r"\bgetRequestJson\s*\(|\bgetInputStream\s*\(|\bgetReader\s*\(", re.I)


def _sql_assign_rhs_all(text: str, var: str) -> list[str]:
    """`var = ...;` 与 `var += ...;` 的全部右值（M491）。"""
    return [m.group(1) for m in re.finditer(
        rf"(?<![\w.]){re.escape(var)}\s*(?:\+?=)(?!=)\s*([^;]{{0,600}});", text)]


def _sql_ext_direct_leaf(source: str, hay: str) -> set[str]:
    """**直接**由外部读取/入口 String 形参得到的变量（不传递）。"""
    leaf: set[str] = set()
    sig = _entry_signature(source)
    # `_param_decl_types` 的返回是 **形参名 → 声明类型**（注意顺序）。
    # 只收 String/JSON 系：`ID` 是框架校验过的标识符类型（`ID.isId` /
    # `ID.valueOf`），`"where taskId = '" + taskId + "'"` 注入不了
    # （rebuild taskGet / ModelExtras 三条 11-28 复扫假阳）。
    for name, typ in _param_decl_types(sig).items():
        if re.search(r"\b(?:String|CharSequence|JSON\w*)\b", typ):
            leaf.add(name)
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*=(?!=)\s*"
                         r"([^;]{0,600});", hay):
        if SQLI_EXT_READ_RE.search(m.group(2)):
            leaf.add(m.group(1))
    # 已被 ID / 实体元数据白名单校验过的变量不是自由文本：
    # `MetadataHelper.getEntity(entity)` 只接受已注册实体名，
    # `ID.isId(x)` / `ID.valueOf(x)` 只接受合法 ID 字面量。
    for var in list(leaf):
        if re.search(rf"(?:ID\s*\.\s*(?:isId|valueOf)|"
                     rf"MetadataHelper\s*\.\s*getEntity|"
                     rf"EntityHelper\s*\.\s*getEntity)\s*\(\s*"
                     rf"{re.escape(var)}\b", hay):
            leaf.discard(var)
    return leaf


def _sql_ext_closure(hay: str, leaf: set[str]) -> set[str]:
    """把直接外部变量沿赋值链传递（`planKey` → `planValue`）。"""
    ext = set(leaf)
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


def _sql_concat_inside_quote(before: str) -> bool:
    """拼接点前紧邻的字符串字面量是否停在单引号内部（M491）。

    只看**最后一个**字面量的内容里单引号个数的奇偶：
      `"select … id = '"` → 内容以 `'` 结尾 → 奇 → 在引号内
      `"'%"`             → 奇 → 在引号内（前缀开启了一个引号）
      `"priority = "`    → 偶 → 不在引号内（标识符/子句位置）
    """
    last = None
    for lm in _STR_LIT_RE.finditer(before or ""):
        last = lm
    if last is None:
        return False
    content = last.group(0)[1:-1]
    return content.count("'") % 2 == 1


def _sql_quote_escape_outside_quote(text: str, ext: set[str]) -> bool:
    """引号转义函数作用在**引号外**拼接点，且操作数是外部值 → 清洗无效。

    只认参与拼接/格式化语句的转义调用。`q = CommonsUtils.escapeSql(q);`
    这种"先清洗再在引号内使用"的写法不是拼接点，不能在这里判 True ——
    rebuild `ApisManagerController.requestLogs` 就是这种（11-28 复扫假阳）。
    """
    for m in SQLI_QUOTE_ESCAPE_RE.finditer(text):
        open_i = text.find("(", m.end() - 1)
        args = _balanced_cond(text, open_i + 1) if open_i >= 0 else None
        if not args:
            continue
        if not (set(re.findall(r"\b[A-Za-z_]\w*\b", args)) & ext):
            continue
        lo = text.rfind(";", 0, m.start()) + 1
        before = text[max(lo, m.start() - 140):m.start()]
        # 只看**紧邻**转义调用的拼接点。chain 是多个右值片段的拼接（无分号），
        # 用整条 stmt 判 "+" 会把上一条语句的拼接算到独立清洗语句头上
        # （rebuild RelatedListController 的 `sortExpr = escapeSql(sortExpr)`）。
        before = text[:m.start()][-140:]
        if not ("+" in before or ".format(" in before
                or ".append(" in before):
            continue                    # 独立清洗语句，不是拼接点
        if _sql_concat_inside_quote(text[:m.start()]):
            continue                    # 引号内转义：有效防护，不是注入面
        return True
    return False


def _sql_format_args_unsafe(stmt: str, direct: set[str],
                            escaped: set[str]) -> bool:
    """`String.format(fmt, 外部值)` 里外部值是否落在非引号/未清洗位置。"""
    for fm in re.finditer(r"\.\s*format\s*\(", stmt):
        open_i = stmt.find("(", fm.end() - 1)
        inner = _balanced_cond(stmt, open_i + 1) if open_i >= 0 else None
        if not inner:
            continue
        args = _split_args(inner)
        if len(args) < 2:
            continue
        fmt = "".join(re.findall(r"\"((?:\\.|[^\"\\])*)\"", args[0]))
        quote_inside: list[bool] = []
        q = 0
        for i, ch in enumerate(fmt):
            if ch == "'":
                q += 1
            if fmt.startswith("%s", i):
                quote_inside.append(q % 2 == 1)
        for arg in args[1:]:
            a = arg.strip()
            if a not in direct:
                continue
            if a in escaped and quote_inside and all(quote_inside):
                continue                # 已转义且每个 %s 都在引号内
            return True
    return False


def _sql_raw_ext_concat(text: str, direct: set[str]) -> bool:
    """外部值未经任何清洗、直接拼进子句位置（M491）。

    · 引号内：直接拼入的裸外部值仍可闭合引号 → 不安全；只有**先经
      `x = escapeSql(x)` 清洗过**的变量在引号内才算安全。
    · 引号外：即使清洗过也只是引号转义，挡不住 `1 OR 1=1` → 不安全。
    """
    escaped = set(re.findall(
        r"(?<![\w.])([A-Za-z_]\w*)\s*=\s*[^;]{0,160}?"
        r"(?:escapeSql|escapeSQL|sqlEscape|escapeQuotes?)\s*\(", text, re.I))
    escaped |= set(re.findall(
        r"(?<![\w.])([A-Za-z_]\w*)\s*=\s*[^;]{0,160}?"
        r"\.\s*replace\s*\(\s*[\"']'[\"']\s*,\s*[\"']''[\"']\s*\)",
        text, re.I))
    for stmt in text.split(";"):
        if _sql_format_args_unsafe(stmt, direct, escaped):
            return True
        if "+" not in stmt:
            continue
        parts = stmt.split("+")
        for i, part in enumerate(parts):
            op = part.strip().strip("()").strip()
            if op in direct:
                ident = op
            else:
                # `sortExpr.replace(":", " ")`：拼接项以外部变量开头、后面
                # 跟一串转换方法。只看裸标识符会漏掉 ORDER BY 这类
                # "变量 → escapeSql → replace → 拼进子句" 的真实形态。
                lead = re.match(r"([A-Za-z_]\w*)\s*\.", op)
                ident = lead.group(1) if lead and lead.group(1) in direct else None
            if not ident:
                continue
            if _sql_concat_inside_quote("+".join(parts[:i])):
                if ident in escaped:
                    continue            # 已做引号转义，且值在引号内
                return True             # 裸外部值在引号内：可闭合引号
            return True                 # 引号外：引号转义无效
    return False


def _sql_query_chain_text(arg: str, hay: str,
                          ext: set[str], direct: set[str]) -> str:
    """sink 实参 + 其变量赋值链 + 以外部实参调用的同文件 helper 方法体。"""
    assigned = set(re.findall(
        r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\+?=)(?!=)", hay))
    texts: list[str] = [arg]
    seen: set[str] = set()
    queue = [v for v in _expr_identifiers(arg) if v in assigned]
    while queue:
        v = queue.pop(0)
        if v in seen:
            continue
        seen.add(v)
        for rhs in _sql_assign_rhs_all(hay, v):
            texts.append(rhs)
            queue.extend(x for x in _expr_identifiers(rhs)
                         if x in assigned and x not in seen)
        # StringBuilder.append 形态：动态段由 append 累加
        for am in re.finditer(
                rf"(?<![\w.]){re.escape(v)}\s*\.\s*append\s*\(", hay):
            chunk = _balanced_cond(hay, am.end())
            if chunk:
                texts.append(chunk)
    added: set[str] = set()
    for _ in range(3):
        joined = "\n".join(texts)
        progressed = False
        for name, cargs in _calls_with_args(joined):
            if name in added:
                continue
            cids = set(re.findall(r"\b[A-Za-z_]\w*\b", cargs))
            if not (cids & (ext | direct)):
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
        if len(texts) > 400:            # 预算：异常大的切片不无限展开
            break
    return "\n".join(texts)[:200_000]


def _sql_query_builder_concat_verdict(source: str) -> bool:
    """M491：查询构建器 sink + 拼接/格式化外部输入 → 注入。"""
    body = entry_body(source)
    sib = _sibling_methods(source)
    if not (SQLI_QUERY_BUILDER_RE.search(body)
            or re.search(r"create(?:QueryNoFilter|NativeQuery|SQLQuery|"
                         r"CustomQuery|Query)\s*\(", sib)):
        return False
    # 只展开入口直接调用得到的同文件 helper（可达性），不把整个证据段当入口。
    hops = _reachable_hop_text(body, sib)
    hay = body + "\n" + hops
    direct = _sql_ext_direct_leaf(source, hay)
    if not direct:
        return False
    ext = _sql_ext_closure(hay, direct)
    for m in SQLI_QUERY_BUILDER_RE.finditer(hay):
        open_i = hay.find("(", m.start())
        raw_arg = _balanced_cond(hay, open_i + 1) if open_i >= 0 else None
        if not raw_arg or not raw_arg.strip():
            continue
        # 配平后的右括号位置必须先算：strip() 会改变长度。
        close_i = open_i + 1 + len(raw_arg)
        arg = raw_arg.strip()
        tail = hay[close_i: close_i + 400]
        chain = _sql_query_chain_text(arg, hay, ext, direct)
        # 参数化绑定：SQL 文本里有 `?`/`:name`，且链上紧跟 setParameter。
        # 必须先看 chain 再看 tail —— 正则捕获会吞掉后面的 `.setParameter`，
        # 用 m.end() 取 tail 会漏判（rebuild requestLogs 实测）。
        if (re.search(r"\?", chain) or re.search(r":\s*\w", chain)) \
                and re.search(r"\.\s*setParameter\s*\(", tail + chain):
            continue
        if _sql_quote_escape_outside_quote(chain, ext):
            return True
        if _sql_raw_ext_concat(chain, direct):
            return True
    return False



def sqli_verdict(source: str) -> bool | None:
    body = entry_body(source)
    impl = _impl_segment(source)
    # M345：JDBC DatabaseMetaData.getTables/getColumns/getPrimaryKeys/
    # getIndexInfo 是元数据目录 API，tableName 是元数据参数，不是 SQL 文本。
    # 只有元数据查询、没有 createStatement/JdbcTemplate/execute 时判安全。
    if (re.search(r"\bDatabaseMetaData\b|\.\s*getMetaData\s*\(\s*\)", source)
            and not (SQLI_CREATE_STMT_RE.search(body)
                     or SQLI_JDBCTEMPLATE_RE.search(body)
                     or SQLI_JDBC_SINK_RE.search(body))):
        return False
    # M345：CommonUtils.buildQueryConditions 字段名是编译期常量、值走
    # params.add / ? 绑定；切片只要同时带 helper 调用与参数列表即判安全。
    if ("buildQueryConditions(" in source
            and re.search(r"params\s*\.\s*add\s*\(", source)
            and re.search(r"whereSql", source)
            and re.search(r"\?\s*", source)):
        return False
    # M488：局部常量 SQL 前缀 + 字面量片段 + ? 占位符 + setParameter 绑定
    # （rebuild ClassificationController.loadDataItems 的参数化查询）。
    if _sql_constant_prefix_param_query(body):
        return False
    # M491：ORM/DSL 查询构建器把外部值拼进**语句文本**（createQueryNoFilter /
    # createNativeQuery / createSQLQuery / createCustomQuery / createQuery）。
    # 放在白名单之前：rebuild taskList 里 `search.matches(...)` 只约束 search，
    # 不能给 planKey/`priority = ` 子句里的拼接背书。
    if _sql_query_builder_concat_verdict(source):
        return True
    # C) 白名单过滤优先：入参被全串白名单约束过，后续拼接不构成注入。
    #    这里曾经要求"必须同时出现 sqlFilter/checkSql/isValidOrder 这几个名字之一"，
    #    等于把判据绑死在某几个函数名上。Hello-Java-Sec 的 JDBC.safe5 用的是
    #    标准库写法 `Pattern.matches("^[a-zA-Z0-9]+$", name)`，名字不在白名单里，
    #    于是白名单没被认出来，一路落到 createStatement + 拼接 → 误报。
    #    `.matches(...)` 在 Java 里**本身就是全串匹配**，不需要再看函数名。
    m_wl = SQLI_WHITELIST_RE.search(body)
    if m_wl and not _TRIVIAL_WHITELIST_RE.search(m_wl.group(0)):
        return False

    # C2) Spring Data 仓库：切片里带着 `extends JpaRepository` 的声明段，
    #     且整段没有任何字符串拼接 → 查询由框架生成，必然参数化。
    #     放在 MyBatis 之前：Mapper 接口与 Repository 接口都只有声明，
    #     但只有后者能靠 extends 子句给出确定性答案。
    if _jpa_derived_query_safe(source):
        return False

    # M322：动态段全由 "?" 字面量拼成 + 参数绑定 → 参数化，不是注入。
    if (_sql_builder_placeholder_only(source)
            and re.search(r"\b(?:prepareStatement|setString|setObject|"
                          r"setInt|bind)\s*\(", source)
            and re.search(r"parameters\s*\.\s*add\s*\(|\bbind\s*\(|"
                          r"\.\s*addValue\s*\(|\bsetParameter\s*\(",
                          source)):
        return False

    # C3) MyBatis-Plus 条件构造器（Module 29，eladmin-mp 靶场形态）：
    #     拼接出口 `.apply("col = '" + x + "'")` / `.last("limit " + p)` /
    #     `.inSql(...)` 实参含拼接或裸变量 → True（显式 SQL 拼接出口）。
    #     置于 MyBatis 判定之前：拼接出口是显式注入面，优先级高于 ${}/#{}
    #     的其它证据。False 侧（纯参数化 Wrapper）在 B 之后收口（C4），
    #     避免与集合方法 `.in(`、MyBatis ${} 判定互相打架。
    # M313：拼接出口里如果只有数字/整型变量（`.last("limit " + safeLimit)`），
    # 落进 SQL 的是数字，不是注入面 —— 继续走后面的参数化判定。
    _mp_hit = False
    for _mp in _MP_CONCAT_EXIT_RE.finditer(body):
        _open = body.find("(", _mp.start())
        _args = _balanced_cond(body, _open + 1) if _open >= 0 else None
        # M345：.last("limit " + UPPER_CONST) 是 int 常量，不是拼接注入。
        if _args is not None and re.fullmatch(
                r'\s*"limit\s+"\s*\+\s*[A-Z_][A-Z0-9_]*\s*', _args):
            continue
        if _args is None or not _java_numeric_expr(_args, source):
            _mp_hit = True
            break
    if not _mp_hit:
        for _mb in _MP_BARE_ARG_RE.finditer(body):
            _var = _mb.group(1)
            if re.search(rf"\bString\s+{re.escape(_var)}\b", source):
                _mp_hit = True
                break
            if re.search(rf"\b{re.escape(_var)}\s*=\s*[^;\n]*\"[^\"]*\"\s*\+",
                         source):
                _mp_hit = True
                break
    if _mp_hit:
        return True

    # C2b) MyBatis Generator Example 参数化（Module 38，mall 形态）：
    #     `XxxMapper.selectByExample(new XxxExample())` 是 MBG 生成的
    #     安全查询载体 —— andXxx(constraint, value) 全部走 #{} 预编译
    #     绑定，唯一的字符串替换出口是 XML 里的 `${orderByClause}`。
    #     于是机制判据精确对准这一个出口：
    #       · setOrderByClause(实参) 有一个是**非字符串字面量** → True
    #         （形参/变量拼进 ORDER BY，${} 直替 —— 经典注入面）；
    #       · 全部是字面量（`"sort desc"`）且切片无 JDBC sink → False
    #         （Example 条件绑定参数化，无注入面）。
    #     只看切片里真有 selectByExample 调用 + Example 构造 —— 接口
    #     声明段不算数（ MallExample 只是个 POJO 名字，查询载体事实在
    #     impl 段）。放 C3 之后：显式拼接出口优先级最高。
    #
    #     M64 litemall 淬火：入口形参带 **Bean Validation 白名单注解**
    #     （`@Sort(accepts={"add_time","id"})` + 类级 @Validated —— 框架
    #     在参数解析阶段强制白名单，非法值 400）时，`setOrderByClause
    #     (sort + " " + order)` 的实参变量全部在白名单里 → 不是注入面，
    #     不判 True。切片头 `[param-validated]` 标记由切片器打。
    _param_validated: set[str] = set()
    _pvm = re.search(r"//\s*\[param-validated\]\s*(.+)", source)
    if _pvm:
        _param_validated = {s.strip() for s in _pvm.group(1).split(",")
                            if s.strip()}
    _ob_safety = _ob_exit_safety(source, _param_validated)
    if re.search(r"selectByExample\w*\s*\(", source) and re.search(
            r"Example\s*\(\s*\)", source):
        if _ob_safety == "unsafe":
            return True
        if _ob_safety == "safe" and not SQLI_JDBC_SINK_RE.search(source):
            return False
        if _ob_safety == "none" and not SQLI_JDBC_SINK_RE.search(source):
            return False

    # B) MyBatis：只有能确认用的是 ${} 还是 #{} 才判
    mb = _mybatis_text(source)
    if MYBATIS_DOLLAR_RE.search(mb):
        # `${}` 是字符串替换，但对**数字类型**的参数无注入面：Spring/MyBatis
        # 已经把入参解析成 int/Integer 了，`1 OR 1=1` 根本绑不上。
        # Hello-Java-Sec 的 queryById（/safe/id/{id}）正是这种，作者注明
        # 「使用${}，但写死Int类型，无法注入」。这是可核对的事实，不是语义推断。
        if _dollar_params_all_numeric(body, mb):
            return False
        # M64 litemall 淬火⑤：`${orderByClause}` 是 MBG Example 的**结构
        # 性必然出口** —— 每个 Example 查询的 Mapper XML 里都有它，但它
        # 只能经 `setOrderByClause(...)` 到达。本单元可见调用链（入口体 +
        # Hop 实现体）没有任何 orderByClause 写入、Example 又是切片里
        # 现场构造的（`new XxxExample()`），XML 里的这个 ${} 就不构成
        # 本单元的注入面（delete → deleteByPrimaryKey 这种纯主键流）。
        hits = MYBATIS_DOLLAR_RE.findall(mb)
        if all(h.strip() == "${orderByClause}" for h in hits) \
                and _ob_exit_safety(source, _param_validated) == "safe":
            return False
        if all(h.strip() == "${orderByClause}" for h in hits) \
                and _ob_exit_safety(source, _param_validated) == "none" \
                and re.search(r"new\s+\w+Example\s*\(", source):
            return False
        # M156：${} 必须能被入口**形参**触达才算本单元的注入面。
        # Apollo 实测：importConfigByZip 的切片里带着别的 Mapper 语句
        # ${appId}/${namespaceName}，而这两个名字根本不在本入口签名里 ——
        # 证据段混入即判 True 是"看得见不等于够得着"的典型假阳。
        _params = set(_bare_params(_entry_signature(source)))
        _vars = {re.split(r"[.\[]", h.strip("${} "))[0] for h in hits}
        if not (_vars & _params):
            return None
        return True
    if MYBATIS_HASH_RE.search(mb) and not SQLI_JDBC_SINK_RE.search(body):
        return False

    # C4) MyBatis-Plus 纯参数化 Wrapper（Module 29 False 侧）：走到这里说明
    #     没有 MyBatis ${}/#{证据、没有 JDBC sink，body 里只有条件构造器的
    #     参数化方法（.eq/.like/...）——查询由框架参数化，判 False。
    #     放在 B 之后是刻意的：集合方法 `.in(` 与 Wrapper `.in(` 同貌，
    #     只有排除了 MyBatis 证据链后才允许这条收 False。
    if _MP_WRAPPER_RE.search(body) and not (
            SQLI_CREATE_STMT_RE.search(body)
            or SQLI_JDBCTEMPLATE_RE.search(body)
            or SQLI_JDBC_SINK_RE.search(body)):
        return False
    # 语句是纯固定文本（无任何占位符），调用也不带实参 → 没有注入面。
    # 切片器会在 Mapper 语句下方标注「无外部占位符（语句为固定文本）」，
    # 这是比"看到了 #{}"更强的证据：连参数都没有，谈不上注入。
    if "无外部占位符" in mb and not SQLI_JDBC_SINK_RE.search(body):
        return False

    # A0) 入口体里没有 sink，但**跨文件调用链**里有拼接 SQL + 执行方法。
    #
    #     切片器已经把 Controller → Facade → Service → Dao 展开到 4 跳
    #     （`JavaSlicer.MAX_HOPS`），SQL 拼接在第 3~4 跳是常态。此前判据只读
    #     `entry_body`，于是"证据在切片里、判据看不到"—— 规则返回 None，
    #     模型同样看不到 sink 就答 No，真漏洞被静默放行。
    #
    #     三个条件缺一不可，少一个就会误报：
    #       ① 有执行方法（execute/query/update/batchUpdate）
    #       ② 有字符串拼接造 SQL
    #       ③ 拼接的操作数里有**裸变量**，且该变量在段内被声明为形参
    #          （`String id` / `Integer id`）。常量与字段不构成注入。
    if not (SQLI_CREATE_STMT_RE.search(body) or SQLI_JDBCTEMPLATE_RE.search(body)
            or SQLI_JDBC_SINK_RE.search(body)):
        hv = _helper_concat_sql(source)
        if hv is True:
            # 下一跳的"拼接"只是 where.append(" AND x = :name")，值走
            # params.addValue 绑定（funchole 形态）→ 参数化，不是注入。
            if _sql_builder_placeholder_only(source) and re.search(
                    r"\.\s*addValue\s*\(|\bsetParameter\s*\(|"
                    r"parameters\s*\.\s*add\s*\(", source):
                return False
            # 字面量拼接 + ? 占位 + args 绑定（tagent 的 EXACT_USER 形态）
            _bsql2 = re.search(r"String\s+sql\s*=\s*([^;]{0,1500});", source)
            if _bsql2 and "?" in _bsql2.group(1):
                _ids2 = re.findall(r"\+\s*([A-Za-z_]\w*)", _bsql2.group(1))
                if _ids2 and all(re.fullmatch(r"[A-Z][A-Z0-9_]*", i)
                                 for i in _ids2) and re.search(
                        r"\.\s*(?:queryForList|queryForObject|query|update|"
                        r"execute)\s*\(\s*sql\s*,", source):
                    return False
            return True
        if hv is False:
            # 值域锁死（`List<Long>` / `Integer`）—— 与入口体里的
            # `_concat_params_all_numeric` 是同一条事实，只是形参在下一跳。
            return False

    # A) JDBC：看 SQL 是怎么造出来的
    if SQLI_CREATE_STMT_RE.search(body) or SQLI_JDBCTEMPLATE_RE.search(body):
        # createStatement 无法绑定参数，只要 SQL 里出现拼接就可注入。
        # 但三种情况必须让路：
        #   1) 参与拼接的参数全是数字类型（`safe4(Integer id)`）——
        #      和 MyBatis 的 `${}` 同构，Spring 已把它解析成 int，注入不了；
        #   2) 拼接的操作数是**已知 SQL 编码函数**（ESAPI.encodeForSQL）且
        #      拼接点在引号内 —— 见 `_sql_encoded_concat_safe`；
        #   3) 拼接的操作数是**没见过的清洗函数** ——
        #      那是"不确定"，不是"有把握"。
        if SQLI_CONCAT_RE.search(body):
            # M323：动态段全是 ?/:name 占位符 + 参数绑定（funchole 的
            # where.append(" AND i.source = :source") + params.addValue）。
            if _sql_builder_placeholder_only(source) and re.search(
                    r"\.\s*addValue\s*\(|\bsetParameter\s*\(|"
                    r"parameters\s*\.\s*add\s*\(", body):
                return False
            if _concat_params_all_numeric(body):
                return False
            # 字面量拼接 + `?` 占位 + args 绑定：拼接项全是全大写常量
            # （tagent 的 EXACT_USER），用户值走 like() → ? → 参数化。
            _bsql = re.search(r"String\s+sql\s*=\s*([^;]{0,1500});", body)
            if _bsql and "?" in _bsql.group(1):
                _ids = re.findall(r"\+\s*([A-Za-z_]\w*)", _bsql.group(1))
                if _ids and all(re.fullmatch(r"[A-Z][A-Z0-9_]*", i)
                                for i in _ids) and re.search(
                        r"\.\s*(?:queryForList|queryForObject|query|update|"
                        r"execute)\s*\(\s*sql\s*,", body):
                    return False
            # 1b) 拼接进来的每个局部变量都能上溯到常量 —— 容器覆盖、恒真分支、
            #     helper 返回字面量。OWASP 的 sqli 把这三类机制整套放进了
            #     同文件的 `private class Test` 里，入口体只剩一句
            #     `bar = new Test().doSomething(request, param)`。
            #     此前这套判据只写在 xss 里，sqli 看到"bar 拼进 SQL"就判 True。
            if _sql_concat_all_constant(body, _sibling_methods(source)):
                return False
            if _concat_only_sanitized(body):
                # 操作数全是函数调用：是已知 SQL 编码且拼接点在引号内 → safe；
                # 是没见过的清洗函数 → "不确定"，退模型。
                return False if _sql_encoded_concat_safe(body) else None
            return True
        return None                    # 常量 SQL，不是注入面
    m = SQLI_JPA_QUERY_RE.search(body)
    if m:
        arg = _resolve_sql_var(body, m.group(1))
        if SQLI_CONCAT_RE.search(arg):
            if _sql_concat_all_constant(body, _sibling_methods(source)):
                return False
            return True
        # `:name`（JPQL 命名参数）与 `?1`（位置参数）都是绑定，不可能注入
        if "?" in arg or re.search(r":\s*\w", arg):
            return False
        # `createQuery(cq)` 的 Criteria API 形态：查询由构造器拼出，不在文本里。
        # 判不了就是判不了。
        return None
    m = SQLI_PREPARE_RE.search(body)
    if m:
        arg = m.group(1)
        # 实参往往只是个变量名（`prepareStatement(sql)`），
        # 真正的拼接和 `?` 都在它的赋值语句里，必须回溯源变量。
        arg = _resolve_sql_var(body, arg)
        # prepareStatement 的参数里出现拼接 → 占位符承载不了，仍可注入。
        # 但操作数全是常量时同样没有注入面（`{call " + bar + "}` 且
        # `bar` 来自 `thing.doSomething(常量)`）—— 与 createStatement 分支
        # 共用同一道闸门，否则 00330 会从这里漏过去。
        if SQLI_CONCAT_RE.search(arg):
            if _sql_concat_all_constant(body, _sibling_methods(source)):
                return False
            return True
        if "?" in arg:
            return False
        return None
    # A1) 整句 SQL 由用户控制：sink 实参是 String 型用户输入形参。
    # 放在所有既有分支**之后**：拼接形态/参数化形态的结论一律优先，
    # 本分支只接管"本来会退 None"的整句可控场景（只认 True，不覆盖
    # 任何 False —— 覆盖 False 就是把参数化查询判成有漏洞，方向反了）。
    whole = _sql_stmt_whole_user_controlled(source)
    if whole is True:
        return True
    return None


# 毫无约束力的"白名单"：`matches(".*")`、`matches("^.*$")` 匹配一切，
# 把它当防护会让真实注入漏判。只挡这两种最常见的写法。
_TRIVIAL_WHITELIST_RE = re.compile(r'matches\s*\(\s*"\s*(?:\^?\.\*\$?|)\s*"\s*[,)]')

# ---------------- SQL 编码函数（拼接点的确定性 safe） ----------------
#
#     "select * from users where id = '"
#         + ESAPI.encoder().encodeForSQL(oracleCodec, id) + "'"
#
# Hello-Java-Sec `JDBC.safe3` 与 JavaSecLab `JdbcController.safe5` 同形态，
# 跨两个靶场一致 —— 这正是"同一判据在两个靶场同时成立"的先例条件。
#
# **单引号上下文是硬前提，对两个函数都一样**：
# `encodeForSQL(OracleCodec, x)` 与 `escapeSql(x)` 做的是同一件事 —— 把 `'`
# 中和成 `''`。这只在**字符串位置**（拼接点前紧邻 `'`）有效；若代码写的是
# 无引号拼接 `"SELECT ... WHERE id = " + encodeForSQL(codec, id)`（数字型
# 注入位），`1 OR 1=1` 原样穿过编码函数。所以判据不是"调了编码函数"，
# 而是"**编码函数的拼接点前面是一个以 `'` 结尾的字面量**"。
# 查不出引号上下文就不表态（None），不猜。
SQL_ENCODE_RE = re.compile(
    r"(?:ESAPI\s*\.\s*encoder\s*\(\s*\)\s*\.\s*)?encodeForSQL\s*\(|"
    r"escapeSql\s*\(", re.I)


def _sql_encoded_concat_safe(body: str) -> bool | None:
    """SQL 拼接的操作数是否全部是**已知 SQL 编码函数**且拼接点在引号内。

    返回 True = 全部满足，判 safe；None = 有编码函数但引号上下文查不出
    （或混着别的未知函数），维持退模型。**不返回 False** —— 这条判据
    只用于放行 safe，发现"裸变量原样进 SQL"是 `_concat_only_sanitized`
    的事，两条判据不要互相越界。
    """
    saw_encode = False
    for rhs in _sql_rhs_iter(body):
        for m in SQL_ENCODE_RE.finditer(rhs):
            before = rhs[: m.start()]
            last_lit = None
            for lm in _STR_LIT_RE.finditer(before):
                last_lit = lm
            # 前一个字面量必须存在且以 `'` 结尾（引号内的拼接点）。
            # 注意 `group(0)` 自带结尾的双引号，要先剥掉再判 ——
            # 直接 `endswith("'")` 永远是 False（实测栽过）。
            if last_lit is None or not last_lit.group(0)[:-1].endswith("'"):
                return None             # 无引号上下文 → 数字注入位，不表态
            saw_encode = True
    return saw_encode

# 拼接右操作数是函数调用（而不是裸变量）时，说明入参经过了某个清洗/编码函数。
# 我们不认识那个函数不代表它没用 —— 这种情况必须交模型，不能判 True。
_ASSIGN_RHS_RE = re.compile(r"(?:String\s+)?\w+\s*\+?=\s*([^;]{0,400});")
_STR_LIT_RE = re.compile(r'"(?:\\.|[^"\\])*"')
# 数字类型的参数声明（入口形参或 Mapper 接口声明）
_NUMERIC_TYPES = r"(?:int|Integer|long|Long|short|Short|byte|Byte|BigDecimal|BigInteger)"

# 只保留"看起来是 SQL 语句"的拼接 RHS。
#
# 不加这一步，`_concat_only_sanitized()` / `_concat_params_all_numeric()`
# 会被**无关的拼接**污染：JavaSecLab 的 `JdbcController.safe5` 里有两处拼接
#
#     String sql = "select * from sqli where id = '" + ESAPI.encodeForSQL(codec, id) + "'";
#     return "查询成功，用户名：" + user + " 密码：" + pass;
#
# 第二条是返回给前端的结果拼接，跟 SQL 毫无关系，但它含两个裸变量
# `user` / `pass` → `_concat_only_sanitized` 见到裸变量就 return False，
# 于是"操作数全是清洗函数"这个事实被另一条语句否掉了，判成误报。
# 这与 memory 第 11 条（切片污染）是同一类错误：判据扫了不该扫的范围。
_SQL_STMT_HINT_RE = re.compile(
    r"\b(?:select|insert|update|delete|from|where|order\s+by|group\s+by|"
    r"values|set|join|limit|union)\b|"
    # 条件片段：SQL 被拆成多段拼接、或者语句头存在常量里时，
    # 当前这一行的字面量只剩 `" AND id = "` 这种尾巴。只认 select/from
    # 会把整行漏掉，于是"这条拼接里有裸变量"的事实根本没被检查。
    #
    # 但 `and` / `or` / `set` 也是英文常用词：`"张三 and 李四"` 会被误认成
    # SQL。误认的代价是**多扫一条无关拼接**，只有当它恰好含裸变量时才退回
    # 模型（保守方向），不会凭空判漏洞 —— 所以宁松不宁漏。
    r"\band\b|\bor\b|\blike\b|\bin\s*\(|"
    # JDBC 的存储过程调用语法 `{call proc(?)}`。OWASP 的 00330/02183 用
    # `String sql = "{call " + bar + "}";` —— 里面既没有 select/from，也没有
    # 等号，不加这一条整条拼接都不会被当成 SQL，闸门连机会都没有。
    r"\bcall\b|"
    # `= '` 这类"等号后面紧跟引号"的形态，是"值要进 SQL"的强特征。
    # 注意字面量本身已经被引号包住，`id = ` 后面那一位在**字面量内部**
    # 是结尾引号，所以这里不该再要求 `'` —— 只认 "等号 + 空格" 即可。
    r"=\s", re.I)


def _sql_rhs_iter(body: str):
    """遍历"看起来是 SQL"的赋值语句右值（含拼接）。

    注意判据要用**字面量内部**的关键字：`"select * from t where id = " + x`
    里的 `select`/`from` 都在字符串里，剥掉字面量再判就会一个都看不到
    （第一版写成 `_STR_LIT_RE.sub(" ", rhs)`，结果 count=0，白改一场）。
    """
    for m in _ASSIGN_RHS_RE.finditer(body):
        rhs = m.group(1)
        if '"' not in rhs or "+" not in rhs:
            continue
        # 只看**字符串字面量**里有没有 SQL 关键字 —— 这才是 SQL 语句的特征
        for lit in _STR_LIT_RE.findall(rhs):
            if _SQL_STMT_HINT_RE.search(lit):
                yield rhs
                break


def _concat_only_sanitized(body: str) -> bool:
    """SQL 拼接的操作数是否**全部**是函数调用（没有任何裸变量参与）。

    只对"字符串 + 函数调用"这种形态成立：
        "select ... id = '" + ESAPI.encoder().encodeForSQL(codec, id) + "'"
    只要还有一处 `+ id +`（裸变量），就说明入参原样进了 SQL，仍可判 True。

    实现上按赋值语句拆操作数，而不是用一条大正则去套调用形态 ——
    `ESAPI.encoder().encodeForSQL(a, b)` 这种链式调用，正则很容易写成只认
    单层调用（我第一版就是这样，结果漏掉了 safe3）。

    **只看像 SQL 的赋值语句**，见 `_sql_rhs_iter()`：否则"查询成功：" + user
    这种结果拼接里的裸变量会把结论推翻。
    """
    found_call = False
    for rhs in _sql_rhs_iter(body):
        bare = _STR_LIT_RE.sub('""', rhs)
        for part in bare.split("+"):
            p = part.strip()
            if not p or p == '""':
                continue                    # 纯字面量
            if "(" in p:
                found_call = True           # 函数调用：可能是清洗
            elif re.fullmatch(r"[A-Za-z_]\w*", p):
                return False                # 裸变量原样进 SQL
    return found_call


def _dollar_params_all_numeric(body: str, impl: str) -> bool:
    """`${x}` 里的每个参数是否都被声明成数字类型。"""
    names = set(re.findall(r"\$\{\s*_?(\w+)\s*\}", impl))
    if not names:
        return False
    hay = body + "\n" + impl
    for n in names:
        if not re.search(rf"\b{_NUMERIC_TYPES}\s+{re.escape(n)}\b", hay):
            return False
    return True


def _concat_params_all_numeric(body: str) -> bool:
    """JDBC 拼接里出现的裸变量是否**全部**是数字类型。

        safe4(Integer id)  →  "select ... id = " + id   ⇒ 不可注入
        vul1(String id)    →  "select ... id = '" + id + "'"  ⇒ 可注入

    为什么这是确定性事实而不是语义推断：入参声明成 `Integer` 之后，
    Spring 在参数绑定阶段就把它解析成数字，`1 OR 1=1` 连绑定都过不了。
    规则只需要核对"形参声明"这一行，不需要理解 SQL 语义。

    **局部变量也算**：JavaSecLab 的 `JdbcController.safe4` 形参是 String，
    但中间做了 `Integer userId = Integer.valueOf(id);`，随后拼进 SQL 的是
    `userId`（Integer 类型）。只认形参声明会把这条判成误报。
    判据同样是可核对的事实：`<类型> <变量> = Integer.valueOf(...)` 这一行
    就在源码里，变量类型一眼可见。
    """
    bare: list[str] = []
    for rhs in _sql_rhs_iter(body):
        for part in _STR_LIT_RE.sub('""', rhs).split("+"):
            p = part.strip()
            if re.fullmatch(r"[A-Za-z_]\w*", p or ""):
                bare.append(p)
    if not bare:
        return False
    for n in bare:
        if re.search(rf"\b{_NUMERIC_TYPES}\s+{re.escape(n)}\b", body):
            continue                       # 形参或局部变量声明为数字类型
        # 局部变量：`Integer x = Integer.valueOf(...)` / `int x = ...`
        if re.search(rf"\b{_NUMERIC_TYPES}\s+{re.escape(n)}\s*=", body):
            continue
        return False
    return True


_SQL_VAR_ASSIGN_RE = r"String\s+{name}\s*=\s*"


def _resolve_sql_var(body: str, arg: str) -> str:
    """把 `prepareStatement(sql)` 的 sql 换成它最近一次赋值的右侧。

    只看实参本身会把 `jdbc_ps_vuln` 判成 None：
        String sql = "select * from users where username = '" + username + "'";
        PreparedStatement st = con.prepareStatement(sql);
    实参 `sql)` 里既没有 `?` 也没有拼接，但 SQL 本身是拼出来的。
    """
    name = arg.strip()
    # 链式调用：`createQuery(jpql).setParameter("x", y)` 的实参段是
    # `jpql)\n.setParameter(...)`，只做 rstrip(")") 会连方法名一起留下，
    # 结果不是纯标识符、原样返回，于是 JPQL 常量 + setParameter 的安全样本
    # 被判成"查不出语句"。先取第一个 `)` 之前的标识符。
    m0 = re.match(r"([A-Za-z_]\w*)\s*\)", name)
    name = m0.group(1) if m0 else name.rstrip(")").strip()
    if not re.fullmatch(r"[A-Za-z_]\w*", name):
        return arg
    m = re.findall(rf"\b(?:String\s+)?{re.escape(name)}\s*=\s*([^;]+);", body)
    return m[-1] if m else arg


def _impl_segment(source: str) -> str:
    """取切片尾部的「跨文件证据（实现体）」段。

    这一段放的是 Mapper XML / @Select 注解 / 接口实现类的方法体 ——
    判断 ${} vs #{} 只能在这里找，入口方法体只有一行 mapper 调用。

    **必须锚定"以下为实现体"这个完整段头**，不能只找"跨文件证据"：
    切片器还有其他同前缀的段（`跨文件证据：被调方法的接口声明`、
    `跨文件证据：xxx() 的接口实现类方法体`）。只找前缀会把接口声明段
    一并吞进来 —— java-sec-code 的 `UserMapper` Javadoc 里那句
    「If using ${username} ...」正是这样把 `#{}` 安全样本判成了注入。
    判据扫的范围比判据本身更容易错，这是第三次栽在同一处。
    """
    i = source.find("跨文件证据：以下为实现体")
    if i < 0:
        i = source.find("跨文件证据")
    return source[i:] if i >= 0 else ""


_SQL_EXEC_RE = re.compile(
    r"\.\s*(?:execute|executeQuery|executeUpdate|executeBatch|query|queryForList"
    r"|queryForObject|update|batchUpdate)\s*\(", re.I)


# ---------------- 值域判据：类型能不能承载危险字符 ----------------
#
# micro_service_seclab 把这个问题的**唯一正确答案**放在了一行类型声明里：
#
#     in(@RequestBody List<String> user_list)      → 拼接进 SQL  ⇒ 注入
#     longin(@RequestBody List<Long> user_list)    → 拼接进 SQL  ⇒ 不注入
#
# 两个方法**逐字同构**，连 `Joiner.on("','").join(name_list)` 都一模一样，
# 差异只有泛型实参。作者在 `/longin` 上方写着：
#     // 这并不是一个注入，如果SAST扫描器将这个报为SQL注入漏洞，那么这是一个误报问题
#
# 判据不能靠"看它像不像在拼接"，只能靠"**被拼进去的值能不能是 `'`**"。
# 类型就是这件事的事实支点，而且逐行可核对 —— 不需要理解 SQL 语义。
#
# 为什么 `List<Long>` 真的安全：Jackson 把 `["1 or 1=1"]` 反序列化成
# `List<Long>` 时直接抛类型异常，请求到不了业务代码；就算到了，
# `Joiner` 也只是把数字转成字符串，`'` 无从出现。
#
# **未知一律 None，不猜**：`Object`、`var`、没见过的类都在这一档。
# 这条判据只用于**放行 safe**（False），判漏洞仍由污点链负责。
_SAFE_SCALAR_TYPES = frozenset({
    "int", "integer", "long", "short", "byte", "double", "float",
    "boolean", "bool", "bigdecimal", "biginteger", "number",
})
_STR_SCALAR_TYPES = frozenset({
    "string", "char", "character", "charsequence", "text",
    "stringbuilder", "stringbuffer",
})
# 容器/包装：剥一层再看里面的元素类型。`Iterable` 与 `Collection` 都算，
# 因为 `Joiner.join(Iterable)` 吃的是元素。
_CONTAINER_TYPE_RE = re.compile(
    r"^(?:[\w.]*\b)?(?:List|Set|Collection|Iterable|Queue|Deque|"
    r"ArrayList|LinkedList|HashSet|TreeSet|LinkedHashSet|Optional)\s*<(.+)>$",
    re.I)


def _type_carries_taint(ty: str) -> bool | None:
    """声明类型 `ty` 的值能否携带能破坏 SQL 的字符（`'` / `--` / `OR`）。

    True = 可以（String 族）；False = 不可以（数值族）；None = 不知道。
    """
    ty = (ty or "").strip()
    if not ty:
        return None
    # 数组：String[] / Long[]
    if ty.endswith("[]"):
        return _type_carries_taint(ty[:-2])
    m = _CONTAINER_TYPE_RE.match(ty)
    if m:
        return _type_carries_taint(m.group(1))
    bare = ty.rsplit(".", 1)[-1].strip().lower()
    if bare in _SAFE_SCALAR_TYPES:
        return False
    if bare in _STR_SCALAR_TYPES:
        return True
    return None


