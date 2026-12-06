"""M526：rule_detectors 拆分模块 `common`（纯搬迁，判定逻辑未改）。

源区间：原 `core/agents/rule_detectors.py` L18–L756。跨模块调用由 facade 统一重绑定 globals，这里只导入**定义期**（装饰器/默认值/基类/类体/模块赋值）真正需要的早期符号。
"""
from __future__ import annotations

import re

from core.text_utils import strip_comments


# ---------------- 算法强度表 ----------------

WEAK_CIPHERS = ("DES", "DESEDE", "TRIPLEDES", "RC2", "RC4", "ARCFOUR", "BLOWFISH", "IDEA")
# RSA 的 ECB 是填充/工作模式标识，不构成 ECB 可预测性缺陷，必须排除
RSA_FAMILY = ("RSA", "OAEP", "MGF1")

WEAK_HASHES = ("MD2", "MD4", "MD5", "SHA", "SHA-0", "SHA-1", "SHA1")

# M395：Solidity 专属类目的**唯一真源**。规则层（本文件 verdict）与降噪层
# （core/context/wild_noise.py 的 SOLIDITY_ONLY）必须保持同一份集合，否则
# 会出现"规则判 True、降噪没拦"或"降噪拦了、规则仍产假根因"的错位。
# 背景：agenticos 的 Python 路由里 `twilio_client.calls.transfer(a, b)` 和
# `oracle.latestRoundData()` 本是普通业务调用，却被 DeFi 规则当成
# ERC20/Chainlink 判成 True，B 板一次冒出 400+ 条跨语言假根因。
# 除这 11 类外，Solidity 切片上只允许 hardcoded_secret / weakrand 两个
# 跨语言类目（私钥硬编码、弱随机数在 .sol 里同样成立）。
SOLIDITY_ONLY_CATEGORIES = frozenset({
    "reentrancy", "access_control", "broken_access",
    "unchecked_low_level_calls", "arithmetic", "bad_randomness",
    "tx_origin", "delegatecall_untrusted", "signature_replay",
    "unchecked_erc20_return", "oracle_stale_price",
})

# 与降噪层共用的跨语言白名单（Solidity 切片上仍可判定的 Web/通用类目）。
SOLIDITY_SHARED_CATEGORIES = frozenset({"hardcoded_secret", "weakrand"})


# ---------------- 入口体切分 ----------------
#
# 切片里除了入口方法体，还拼了同文件辅助方法、跨文件实现体、配置取值。
# 逐行扫关键词做规则判定时，必须只扫**入口方法自己的体**，否则：
#   - Cors.vuls1 的切片里躺着同类的 seccode()（安全写法，含 checkURL 白名单），
#     扫"有没有白名单校验"会把 vuln 判成 safe；
#   - Rce.yarm 的切片里躺着同文件的 CommandExec()（含 exec），
#     扫"有没有 exec"会把 yaml 反序列化判成命令注入。
# 两类污染都是真实踩出来的，所以统一先截到第一个分隔注释之前。

_SEP = re.compile(r"^//\s*----", re.M)


# ---------------- M361：WebSocket 前置鉴权 ----------------
#
# FastAPI / Starlette 的 WebSocket 路由不走 HTTP 的 Depends() 依赖链，鉴权
# 通常写成"在 accept() 之前校验 Cookie/Token，不通过就 close(4401/1008)"：
#
#     def _authed(ws):
#         token = ws.cookies.get("rc_session")
#         return bool(token) and jwt.decode(token, settings.jwt_secret, ...)
#
#     @router.websocket("/ws/shell/{shell_id}")
#     async def ws_shell(ws, shell_id):
#         if not _authed(ws):
#             await ws.close(code=4401)
#             return
#         await ws.accept()
#
# 旧判据只认 @PreAuthorize / Depends(...) 这类声明式守卫，于是把 redcell 的
# 5 条 WS 路由全判成"缺鉴权"（a006c2a 之前的 B 板噪音）。这里按**机制**认：
# 守卫调用 + 拒绝 close，且两者都必须发生在 accept() 之前 —— accept() 之后
# 再校验的不算（连接已经建立，数据可能已发）。
_WS_ROUTE_RE = re.compile(r"@\w[\w.]*\.websocket\s*\(")
_WS_GUARD_CALL_RE = re.compile(
    r"(?:\b(?:_authed|authenticate|authorize|verify_token|verify_jwt|"
    r"check_token|check_auth|require_auth)\s*\(|"
    r"\bjwt\s*\.\s*decode\s*\(|"
    r"\b(?:get_current_user|current_user)\s*\()", re.I)
_WS_DENY_CLOSE_RE = re.compile(
    # M376：补齐常见"未授权/策略拒绝"关闭码（redcell 4401、通用 4001/4003）。
    r"\.\s*close\s*\(\s*(?:code\s*=\s*)?(?:1008|4001|4003|4401|4403)\b")


def ws_auth_guard(source: str) -> bool:
    """WebSocket 路由是否在 `accept()` 前做了主体校验并拒绝未授权连接。

    True 表示"鉴权存在"，可据此判 False（安全）；False 表示看不出前置守卫，
    仍需按普通 authz 口径继续判定。
    """
    if not source or not _WS_ROUTE_RE.search(source):
        return False
    idx = source.find(".accept(")
    head = source[:idx] if idx > 0 else source
    return bool(_WS_GUARD_CALL_RE.search(head)
                and _WS_DENY_CLOSE_RE.search(head))


def entry_body(source: str) -> str:
    """只保留入口方法体：截到第一个 `// ---- ...` 分隔注释之前，并**剥掉注释**。

    剥注释这一步不能省。Hello-Java-Sec 的 XXE 样本里，作者把修复写法注释掉
    留在原地：

        // 修复：禁用外部实体
        // xmlReader.setFeature("...disallow-doctype-decl", true);
        xmlReader.parse(...);

    不剥注释，`XXE_NO_DOCTYPE_RE` 就会命中那行注释，把真漏洞判成"已禁用
    DOCTYPE = 安全" —— 一条规则把整个类的真值判反，而且不报错、不留痕迹。
    真实项目里"留一行注释掉的修复"很常见（java-sec-code 整个 CorsConfig2.java
    就是被注释掉的死配置）。

    注意只剥**入口体**的注释：分隔符之后的证据块本身是用 `//` 渲染的代码，
    剥掉就把证据删了。
    """
    m = _SEP.search(source)
    body = source[: m.start()] if m else source
    return strip_comments(body, keep_lines=False)


def _sibling_methods(source: str) -> str:
    """分隔注释之后的部分（同文件辅助方法 + 跨文件实现体 + 装配证据），不含配置块。

    这里踩过一个坑：切片有两种"实现体"通道，位置不同 ——

        // ---- 跨文件辅助方法实现（入口方法调用的外部方法…）----   ← obj.method() 形式
        // ---- 跨文件证据：checkOs() 的接口实现类方法体 @ … ----     ← 接口实现/MyBatis 通道

    `Security.checkOs(...)` 走的是**第二条**（静态工具类被当"接口实现类"解析）。
    只截到第一个「相关配置实际取值」之前、或者只认段名里带"辅助方法"的那一段，
    这段就会被整体漏掉 —— 于是明明证据就在下面 10 行，规则却说"读不到实现"。
    这里改为：配置块之后的所有内容都算证据（配置在段首，实现在段尾）。
    """
    m = _SEP.search(source)
    if not m:
        return ""
    body = source[m.start():]
    cfg_mark = "相关配置实际取值"
    i = body.find(cfg_mark)
    if i < 0:
        return body
    # 配置段从它自己的 `// ----` 行开始，结束于下一个 `// ----` 行。
    # 跳过整段配置，保留其后所有实现体/装配证据。
    nxt = _SEP.search(body, body.find("\n", i) + 1)
    if nxt and nxt.start() > i:
        # 保留配置段之前的头部说明 + 配置段之后的全部内容
        return body[: body.rfind("\n", 0, i) + 1] + body[nxt.start():]
    return body[: body.rfind("\n", 0, i) + 1]


_WIRING_MARK = "框架装配证据"


def wiring_block(source: str) -> str:
    """抽取切片里的框架装配证据段（Filter / Interceptor / CORS Bean 的配置体）。

    为什么需要：CORS 有一半样本入口方法体是空的 ——

        @GetMapping("/sec/webMvcConfigurer")
        public CsrfToken getCsrfToken_01(CsrfToken token) { return token; }

    防护完全在方法外的 Filter / WebMvcConfigurer / CorsConfigurationSource 里。
    切片器已经把那段配置体当证据拼进来了（`// ---- 框架装配证据 ----`），
    但规则此前只扫入口体，看不见 —— 于是这几条仍然靠模型猜。
    有了这个函数，规则就能吃到同一份证据。

    返回的是**去掉了每行 `// ` 前缀的纯代码**，方便直接复用正则。
    """
    i = source.find(_WIRING_MARK)
    if i < 0:
        return ""
    # 回退到该行行首，避免把 "// ---- " 截一半
    lo = source.rfind("\n", 0, i)
    lines: list[str] = []
    for ln in source[lo + 1:].splitlines():
        s = ln.lstrip()
        if not s.startswith("//"):
            break                       # 装配块结束
        body = s[2:]
        if body.startswith("   ") or body.startswith("  "):
            lines.append(body[3:] if body.startswith("   ") else body.strip())
        else:
            lines.append(body)          # 头部说明行（[filter] ...）保留也无害
    return "\n".join(lines)


def _wiring_sections(wblock: str) -> list[tuple[str, str]]:
    """把装配块切成 [(组件名, 组件体)]。

    头部形如 `[filter] ReferFilter  urlPatterns=['/*'] ...` / `[cors-config] ...`。
    块首那一行 `---- 框架装配证据：... ----` 不是组件，必须丢掉 ——
    否则会产出一个名字为空、体为说明文字的伪组件。
    """
    out: list[tuple[str, str]] = []
    name = ""
    buf: list[str] = []

    def flush() -> None:
        if name:
            out.append((name, "\n".join(buf)))

    for ln in wblock.splitlines():
        m = re.match(r"\s*\[([\w-]+)\]\s+(\w+)", ln)
        if m:
            flush()
            name, buf = m.group(2), []
        elif name:
            buf.append(ln)
        # 组件出现之前的任何行（标题、空行）直接忽略
    flush()
    return out


def _entry_head(source: str) -> str:
    """入口方法的注解 + 签名 + 方法体（不含兄弟方法）。

    `entry_body()` 截到第一个分隔注释，已经排除了兄弟**方法体**，
    但注解行也在入口体前面，这里不需要额外处理 —— 保留此别名是为了
    语义清晰：凡涉及"这个入口上的注解"都应走它，而不是裸 `source`。
    """
    return entry_body(source)


def _norm(alg: str) -> str:
    return alg.strip().upper()


def cipher_is_weak(alg: str) -> bool | None:
    """判定 Cipher 算法字符串是否弱加密。返回 None 表示无法判定。"""
    if not alg:
        return None
    a = _norm(alg)
    if any(k in a for k in RSA_FAMILY):
        return False                       # RSA-OAEP 系列：安全
    if any(k in a for k in WEAK_CIPHERS):
        return True                        # DES / 3DES / RC4 ...
    if a.startswith("AES"):
        # AES-ECB 无 IV，相同明文产生相同密文，属可预测模式
        if re.search(r"(^|/)ECB(/|$)", a):
            return True
        return False                       # AES-GCM / CBC / CCM 等
    if a.startswith("CHACHA") or a.startswith("POLY1305"):
        return False
    return None


def hash_is_weak(alg: str) -> bool | None:
    """判定 MessageDigest 算法是否弱哈希。"""
    if not alg:
        return None
    a = _norm(alg).replace("_", "-")
    if a in ("SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512",
             "SHA-512/256", "SHA-256/224"):
        return False
    if a in ("MD5", "SHA-1", "SHA1", "SHA-0", "MD2", "MD4", "SHA"):
        return True
    if a.startswith("SHA-") and a.split("-")[1].isdigit():
        return int(a.split("-")[1]) < 224  # SHA-1 系列归弱
    if a.startswith("SHA3-"):
        return False
    return None


# ---------------- 证据提取 ----------------

# Cipher.getInstance("ALG") 直接字面量（可能跨行、可能带 provider 第二参数）
CIPHER_LITERAL = re.compile(r'Cipher\s*\.\s*getInstance\s*\(\s*"([A-Za-z0-9/_\-]+)"', re.I)
HASH_LITERAL = re.compile(r'MessageDigest\s*\.\s*getInstance\s*\(\s*"([A-Za-z0-9/_\-]+)"', re.I)
# M431：工具类调用名本身即算法（MD5Utils.MD5Encode / DigestUtils.md5Hex）。
_HASH_CALL_ALG_RE = re.compile(
    r"\b(?:MD5|SHA-?1|SHA-?256|SHA-?512)(?:Utils|Util|Hex|Encode|Digest|Hash)?\w*\s*\(",
    re.I)
PROP_REF = re.compile(r'getProperty\s*\(\s*"([^"]+)"')


def extract_cipher_alg(source: str, config: dict[str, str] | None = None) -> str | None:
    """从源码里提取实际生效的 Cipher 算法：优先字面量，其次配置回填值。"""
    m = CIPHER_LITERAL.search(source)
    if m:
        return m.group(1)
    return _from_config(source, config, hints=("cryptoalg", "cipher", "encrypt"))


def extract_hash_alg(source: str, config: dict[str, str] | None = None) -> str | None:
    m = HASH_LITERAL.search(source)
    if m:
        return m.group(1)
    # M431：`MD5Utils.MD5Encode(...)` 这类 helper 调用名即算法。
    m2 = _HASH_CALL_ALG_RE.search(source)
    if m2:
        _raw = m2.group(0).split("(")[0].upper().replace("-", "")
        if "MD5" in _raw:
            return "MD5"
        if "SHA1" in _raw:
            return "SHA-1"
        if "SHA256" in _raw:
            return "SHA-256"
        if "SHA512" in _raw:
            return "SHA-512"
    return _from_config(source, config, hints=("hashalg", "hash", "digest"))


def _from_config(source: str, config: dict[str, str] | None, hints: tuple[str, ...]) -> str | None:
    """源码里 getProperty 引用的键，或配置块（切片尾部回填）里的算法键。"""
    if not config:
        return None
    for m in PROP_REF.finditer(source):
        key = m.group(1)
        if key in config:
            return config[key]
    for k, v in config.items():
        if any(h in k.lower() for h in hints) and "/" in str(v):
            return str(v)
    return None


# ---------------- M464：非密码学弱哈希（缓存键 / ETag / 去重指纹） ----------------
# `hashlib.md5/sha1` 不只用于口令与签名：缓存键、ETag/条件请求校验、
# 内容指纹、去重摘要用的也是它，而这些场景不承担对抗性预映像安全。
# 11-21 的 fojin 两条 A 板（get_kg_timeline / get_kg_lineage_arcs）就是
# `cache_key = f"kg:timeline:{hashlib.sha1(...).hexdigest()}"  # nosec B324`。
#
# 判据分两层，都只对 **Python 的 hashlib 弱哈希调用**生效（Java 的
# MessageDigest/DigestUtils 仍走原逻辑）：
#   1) 显式声明：该调用行带 `# nosec`（bandit B324）或调用参数带
#      `usedforsecurity=False`（hashlib 官方非安全用途开关）。
#   2) 上下文推断：入口体里**所有**弱哈希调用都落在缓存键 / ETag / 指纹
#      语境，且整段没有任何 password/token/secret/sign/hmac/auth 字样。
# 任何一条不满足就退回原判定 —— 宁可漏压一条缓存键，也不放过口令哈希。
_PY_WEAK_HASH_CALL_RE = re.compile(
    r"hashlib\s*\.\s*(?:md5|sha1)\s*\(", re.I)
# M483：Java 侧同语义的弱哈希调用面。`SecureUtil.md5(tempFile)`（Hutool）、
# `DigestUtils.md5DigestAsHex(queryCondition)`（Spring）与 Python hashlib
# 完全同构 —— 缓存键、内容寻址文件名、去重指纹用的也是它们。11-27
# ani-rss 与 11-25 yu-picture 的三条 A 板就是被 Python-only 判据整类漏掉的。
_JAVA_WEAK_HASH_CALL_RE = re.compile(
    r"SecureUtil\s*\.\s*(?:md5|sha1)\s*\("
    r"|DigestUtils\s*\.\s*(?:md5DigestAsHex|md5Hex|sha1Hex|md5|sha1)\s*\("
    r"|MD5Utils\s*\.\s*\w+\s*\("
    r"|Hashing\s*\.\s*(?:md5|sha1)\s*\("
    r"|MessageDigest\s*\.\s*getInstance\s*\(\s*[\"'](?:MD5|SHA-?1)[\"']",
    re.I)
_WEAK_HASH_CALL_RE = re.compile(
    rf"(?:{_PY_WEAK_HASH_CALL_RE.pattern})|"
    rf"(?:{_JAVA_WEAK_HASH_CALL_RE.pattern})", re.I)
_HASH_NOSEC_RE = re.compile(
    r"#\s*nosec\b|#\s*noqa\s*:\s*S324\b", re.I)
_HASH_USED_FOR_SECURITY_FALSE_RE = re.compile(
    r"usedforsecurity\s*=\s*False", re.I)
# M488：内容寻址/文件去重命名词。ani-rss 的
# `String s = SecureUtil.md5(tempFile); String saveName = s + "." + extName;`
# 一行之内就把"哈希 = 落盘名"说清楚了，窗口取 [i-1 .. i+2] 即可覆盖。
# M518：词表移到 `config/rules_policy.yaml`（non_security_hash_context）；
# 缺 pyyaml 时由 policy_loader 内置解析器读同一份文件，坏配置回退内置默认。
from core.context import policy_loader as _policy_loader      # noqa: E402

_HASH_NON_SECURITY_CONTEXT_RE = _policy_loader.build_regex(
    "non_security_hash_context", policy=_policy_loader.load_policy(warn=False))
# M488：`auth` 必须按词首匹配 —— MovieClaw theme_file 只是抛了
# `UnauthorizedException`（"Unauthorized" 里的 auth 不在词首），却把整条
# ETag 的 md5 判成密码学用途。`oauth` 仍单列（它本身不含 \bauth）。
_HASH_SECURITY_CONTEXT_RE = re.compile(
    r"password|passwd|pwd|token|secret|sign|hmac|\bauth\w*|oauth", re.I)
# M483：注解行不参与安全语境判定。ani-rss 的上传入口挂 `@Auth`，整词
# `auth` 会让"缓存键/落盘名"判据直接失效；而 `@Auth` 是**入口权限**，
# 不是"这段哈希为鉴权服务"的证据（后者只会出现在方法体里）。
_HASH_ANNOTATION_LINE_RE = re.compile(r"^[ \t]*@[\w.]+")


def _hash_body_view(body: str) -> str:
    """剥掉注解行后的方法体视图（M483）。"""
    return "\n".join(
        ln for ln in (body or "").splitlines()
        if not _HASH_ANNOTATION_LINE_RE.match(ln))


def _weak_hash_is_non_security(region: str, body: str) -> bool:
    """M464/M483：入口域里的弱哈希是否只用于缓存/指纹等非密码学用途。

    `region` 是**未剥注释**的入口段（能看见 `# nosec B324`），`body` 是剥完
    注释的入口方法体（用来做上下文归属）。

    M525：上下文视图改由 `FunctionIR.body_no_comments` 提供 —— 注解与注释
    的位置判定交给 IR（注解行来自声明头，不再靠逐行正则猜），本函数只读
    结构化事实。对已剥注释的 `body`，IR 视图与旧的 `_hash_body_view` 等价。
    """
    if not _WEAK_HASH_CALL_RE.search(region or ""):
        return False
    # 1) 显式声明优先：入口段里每一处弱哈希调用都带 nosec / usedforsecurity=False。
    #    只对 Python 的 hashlib 生效 —— Java 没有这两个开关。
    _calls = [ln for ln in region.splitlines()
              if _PY_WEAK_HASH_CALL_RE.search(ln)]
    if _calls and all(_HASH_NOSEC_RE.search(ln)
                      or _HASH_USED_FOR_SECURITY_FALSE_RE.search(ln)
                      for ln in _calls):
        return True
    # 2) 上下文推断：先排除任何安全语义，再要求每处调用都在缓存/指纹语境。
    from core.slicer.ir import extract_function_ir
    _view = extract_function_ir(body, "java").body_no_comments or body
    lines = _view.splitlines()
    hit_idx = [i for i, ln in enumerate(lines)
               if _WEAK_HASH_CALL_RE.search(ln)]
    if not hit_idx:
        return False
    if _HASH_SECURITY_CONTEXT_RE.search(_view):
        return False
    for i in hit_idx:
        ctx = " ".join(lines[max(0, i - 1): i + 3])
        if not _HASH_NON_SECURITY_CONTEXT_RE.search(ctx):
            return False
    return True


def parse_config_block(source: str) -> dict[str, str]:
    """解析切片尾部注入的 `// key = value` 配置块。"""
    out: dict[str, str] = {}
    in_block = False
    for line in source.splitlines():
        if "相关配置实际取值" in line:
            in_block = True
            continue
        if in_block:
            s = line.strip()
            if not s.startswith("//"):
                break
            body = s[2:].strip()
            if "=" in body:
                k, _, v = body.partition("=")
                out[k.strip()] = v.strip()
    return out


# ---------------- 形参主体注解 ----------------
#
# 前后端分离项目里主体在**签名**上，方法体里没有任何 `session.getAttribute`：
#
#     public Result orders(@TokenToMallUser MallUser loginMallUser, ...) {
#         ... orderService.getMyOrders(p, loginMallUser.getUserId()) ...
#
# 切片器会把「哪个注解注入主体」写进注释块（来源是仓库里的
# `implements HandlerMethodArgumentResolver`，见 core/context/argument_resolvers.py）：
#
#     // ---- 形参主体注解（判定"当前用户从哪来"以此为准）----
#     // @TokenToMallUser -> 形参 loginMallUser   由 TokenToMallUserMethodArgumentResolver 注入
#
# 规则读回它，只是把 `loginMallUser` 加入"主体变量"集合 —— **不**因此认为
# 已经做过校验。是否算校验仍由「主体 id 是否作资源键」决定（2b/2b-2/2c）。
# 这个区分很关键：注解形参只说明"知道当前用户是谁"，不说明"检查了资源归属"。
_SUBJECT_PARAM_RE = re.compile(r"^//\s*@(\w+)\s*->\s*形参\s+(\w+)")


def parse_subject_params(source: str) -> dict[str, str]:
    """读回切片里的「主体注解 → 形参名」。没有该块时返回空 dict。"""
    out: dict[str, str] = {}
    in_block = False
    for line in source.splitlines():
        s = line.strip()
        if "形参主体注解" in s and s.startswith("//"):
            in_block = True
            continue
        if in_block:
            if not s.startswith("//"):
                break
            m = _SUBJECT_PARAM_RE.match(s)
            if m:
                out[m.group(1)] = m.group(2)
    return out


# ---------------- CORS ----------------
# 为什么 CORS 必须用规则而不是问模型：Java 里 CORS 防护的写法极度分散，
# 同一个仓库里四种写法（@CrossOrigin 注解 / WebMvcConfigurer / Spring Security
# CorsConfiguration / Filter），模型每次都在"这段代码有没有设置 ACAO"和
# "有没有校验 Origin"之间摇摆。实测 8 条 CORS 样本 5 轮里 7 条结果不一致。
# 而判据本身是完全客观的：回显 Origin 且带 Allow-Credentials 就是漏洞。
#
# 三种结论：
#   True  — 入口体内回显了外部 Origin（或写 *），且没有本地 Origin 校验
#   False — 有 Origin 白名单校验，或 ACAO 是写死的固定域名（不看请求）
#   None  — 入口体内根本没有 CORS 响应头 → 防护在方法外（Filter/Bean 装配），
#           这类必须交给装配解析器，规则不做猜测（见 core/context/framework_wiring.py）

ACAO_RE = re.compile(
    r"""setHeader\s*\(\s*["']Access-Control-Allow-Origin["']\s*,\s*([^)]*)\)""", re.I)
# 请求头读法：getHeader("Origin") 及其变体
ORIGIN_READ_RE = re.compile(
    r"""getHeader\s*\(\s*["']origin["']\s*\)""", re.I)
# 本地 Origin 校验的迹象（白名单比对 / 正则 / equals 判断）
ORIGIN_CHECK_RE = re.compile(
    r"checkURL|checkOrigin|allowedOrigins?|whiteList|whitelist|"
    r"isAllowedOrigin|matches\s*\(|\.equals\s*\(\s*origin", re.I)
# 单个标识符即"原样回显请求头"
_IDENT = re.compile(r"^[A-Za-z_]\w*(\s*\.\s*\w+\s*\(\s*\))?$")


# ---------------- CORS：装配型证据 ----------------
#
# 入口方法体里没有 CORS 头时，防护只可能在方法外，共有四种装配形态：
#
#   1. @WebFilter + doFilter 里 setHeader           → OriginFilter
#   2. WebMvcConfigurer.addMapping(...).allowedOrigins(...)  → CustomCorsConfig
#   3. CorsConfigurationSource.registerCorsConfiguration("/path", cfg)
#                                                    → BaseCorsFilter / WebSecurityConfig
#   4. @CrossOrigin 注解直接写在入口方法上（入口体里，不走这里）
#
# 判据与入口体型完全一致：**回显外部 Origin 且允许携带凭据 = 漏洞**。
# 关键客观事实是 `allowedOrigins` / `addAllowedOrigin` 的取值：
#   - 全部是固定字面量域名（且不是 "*"）→ 有白名单，安全
#   - 出现 "*" 或 allowedOriginPatterns("*")     → 过宽，不安全
#   - allowedOrigins 被注释掉 / 完全缺失          → 等于不限 Origin，不安全
# 最后一条是 CustomCorsConfig 的真实情况：`.allowedOrigins(allowOrigins)` 整行
# 被注释掉，只剩 allowCredentials(true)，即"任意 Origin 可携带 Cookie"。

CORS_CFG_ALLOW_RE = re.compile(
    r"""\.\s*(?:allowedOrigins?|addAllowedOrigin|setAllowedOrigins?|"""
    r"""addAllowedOriginPattern|setAllowedOriginPatterns?)\s*\(([^;]*?)\)\s*(?:\.|;|$)""",
    re.I | re.S)
CORS_CFG_CRED_RE = re.compile(
    r"(?:allowCredentials|setAllowCredentials)\s*\(\s*true\s*\)", re.I)
CORS_CFG_ANY_RE = re.compile(
    r"""setAllowedOrigins?\s*\(\s*(?:Arrays\s*\.\s*asList\s*\(\s*)?"\*"|"""
    r"""addAllowedOrigin\s*\(\s*"\*"|"""
    r"""allowedOriginPatterns?\s*\(\s*"\*"|addAllowedOriginPattern\s*\(\s*"\*"|"""
    r"""setAllowedOriginPatterns?\s*\(\s*"\*"|"""
    r"""\.\s*allowedOrigins?\s*\(\s*"\*"|\.\s*allowedOriginPatterns?\s*\(\s*"\*" """,
    re.I)


def cors_wiring_verdict(wblock: str) -> bool | None:
    """从装配证据判定 CORS。True=有漏洞，False=有防护，None=证据不足以判定。

    **组件有优先级，不能简单"任一不安全即不安全"**：

      cors-processor  自定义 CorsProcessor 重写了 checkOrigin。
                      它**优先于** allowedOrigins 生效 —— Spring 的
                      DefaultCorsProcessor 先按 config 校验，取不到再走
                      子类覆写。所以只要 processor 做了白名单校验，
                      allowedOrigins 缺失就不再等于"不限 Origin"。
                      实测反例：CustomCorsConfig 里 allowedOrigins(...)
                      整行被注释，只有 allowCredentials(true)，
                      单看它是"任意源可带凭据"；但同一个 Mapping 类
                      setCorsProcessor(new CustomCorsProcessor())，
                      而 CustomCorsProcessor.checkOrigin 里走了
                      SecurityUtil.checkURL 白名单。作者把该路由标为
                      /sec/webMvcConfigurer（安全），是对的。

    因此：先看 processor 的结论，有结论就以它为准；没有再看配置型组件。
    """
    if not wblock.strip():
        return None

    sections = _wiring_sections(wblock)
    proc = [v for name, body in sections
            if re.search(r"checkOrigin\s*\(", _strip_java_comments(body))
            for v in [_cors_from_one(body)] if v is not None]
    if proc:
        return True if any(proc) else False

    verdicts: list[bool] = []
    for name, body in sections:
        v = _cors_from_one(body)
        if v is None:
            continue
        # 配置型组件：任一装配放宽了 Origin，整体就是可跨域读取。
        # 因此"任一处不安全"即不安全，全部安全才算安全。
        verdicts.append(v)

    if not verdicts:
        return None
    return True if any(verdicts) else False


def _cors_from_one(body: str) -> bool | None:
    """对单个装配组件给出的配置体做 CORS 判定。"""
    txt = _strip_java_comments(body)

    # --- 形态 D：自定义 CorsProcessor，重写 checkOrigin 做域名校验 ---
    # checkOrigin() 的返回契约：返回请求源 = 允许，返回 null = 拒绝。
    # 只要它调用了白名单校验（checkURL / 白名单集合 contains / endsWith）
    # 并在失败时 return null，就等价于 allowedOrigins 白名单，判安全。
    if re.search(r"\bcheckOrigin\s*\(", txt):
        if re.search(r"checkURL|allowedOrigins?|whiteList|whitelist|safeDomains?|"
                     r"isAllowedOrigin", txt, re.I) and re.search(r"return\s+null", txt):
            return False
        if re.search(r"return\s+requestOrigin\s*;|return\s+origin\s*;", txt) and \
                not re.search(r"checkURL|whiteList|whitelist", txt, re.I):
            return True                 # 原样返回任意 Origin
        return None

    # --- 形态 A：Filter.doFilter 里直接写响应头（与入口体同一判据） ---
    if ACAO_RE.search(txt):
        echoes = False
        for m in ACAO_RE.finditer(txt):
            val = m.group(1).strip()
            if val in ('"*"', "'*'"):
                echoes = True
            elif val.startswith('"') or val.startswith("'"):
                continue                # 固定域名
            elif _IDENT.match(val):
                echoes = True           # 变量，通常是 getHeader("Origin")
        if not echoes:
            return False
        if ORIGIN_READ_RE.search(txt) and ORIGIN_CHECK_RE.search(txt):
            return False                # 先校验再回显
        return True

    # --- 形态 B/C：CorsConfiguration 的 allowedOrigins 取值 ---
    if not re.search(r"allowedOrigin|AllowCredentials", txt, re.I):
        return None

    cred = bool(CORS_CFG_CRED_RE.search(txt))
    if CORS_CFG_ANY_RE.search(txt):
        return True                     # "*"：任意 Origin（带凭据时更危险）

    allowed = CORS_CFG_ALLOW_RE.findall(txt)
    if allowed:
        # 有非空取值：必须全部是固定字面量域名
        for raw in allowed:
            vals = re.findall(r'"([^"]*)"', raw)
            if not vals:
                # 传的是变量（如 allowOrigins 列表），看它是否被定义过
                if re.search(r"\.\s*(?:add|set)Origin", txt, re.I):
                    return None         # 列表内容不在切片里，交回 LLM
                continue
            if any(v.strip() == "*" for v in vals):
                return True
        return False

    # 完全没有 allowedOrigins 取值：等于不限 Origin。
    # 只有**同时**开了 allowCredentials 才构成"任意源可带凭据读取"，
    # 否则只是没限制，不构成该类的判定依据。
    return True if cred else None


def _strip_java_comments(text: str) -> str:
    """剥掉 // 与 /* */ 注释，避免把被注释掉的配置当成生效。

    CustomCorsConfig 里 `.allowedOrigins(allowOrigins)` 是注释状态，
    不剥注释会误判成"有白名单"。
    """
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


def cors_verdict(source: str) -> bool | None:
    body = entry_body(source)

    # 入口体里自己写了 CORS 头 → 就地判（含 @CrossOrigin 走 Spring 默认策略的情况）
    if ACAO_RE.search(body):
        echoes_origin = False
        for m in ACAO_RE.finditer(body):
            val = m.group(1).strip()
            if val in ('"*"', "'*'"):
                # ACAO=* 且带 Credentials：浏览器实际会拒绝这种组合，
                # 单独 * 不构成"读取任意响应"的漏洞，但仍是过宽的跨域策略。
                # 这里保守判定为不安全（作者也把它标成 /vuln/setHeader）。
                echoes_origin = True
                continue
            if val.startswith('"') or val.startswith("'"):
                continue               # 固定字面量域名，不看请求，安全
            if _IDENT.match(val) and ORIGIN_READ_RE.search(body):
                echoes_origin = True   # 变量 = getHeader("Origin")，原样回显
            elif _IDENT.match(val):
                # 变量来源不明，但 body 里出现过读 Origin 头的动作
                echoes_origin = echoes_origin or bool(ORIGIN_READ_RE.search(body))

        if ORIGIN_READ_RE.search(body) and ORIGIN_CHECK_RE.search(body):
            return False               # 读了 Origin，但先做了白名单校验
        return echoes_origin or None

    # @CrossOrigin 注解：Spring 按 origins 列表做白名单，列的是固定域名即安全。
    # 必须只看**入口方法自己的注解**（entry_body），不能用整份 source ——
    # 切片里拼了同文件兄弟方法，Cors.secCrossOrigin 就带 @CrossOrigin，
    # 在全文里搜会把 getCsrfToken_01 也判成"有白名单"，直接漏报。
    own = _entry_head(source)
    if re.search(r"@CrossOrigin", own):
        m = re.search(r"@CrossOrigin\s*\(([^)]*)\)", own)
        if m and re.search(r"origins?\s*=\s*\{", m.group(1)):
            vals = re.findall(r'"([^"]+)"', m.group(1))
            if vals and all(v.strip() != "*" for v in vals):
                return False
        return None

    # 入口体没有 CORS 头 → 防护在方法外，交给装配证据
    return cors_wiring_verdict(wiring_block(source))


# ---------------- 反序列化 ----------------
#
# 只有"白名单 / 关闭多态"才算防护。黑名单（resolveClass 里 startsWith 几个包名）
# 天然可绕，必须判为不安全 —— 模型在这一条上会摇摆（Deserialize.rememberMeVul
# 5 轮里 2 轮判成 protected），所以也交给规则。

DESERIAL_SINK_RE = re.compile(
    r"\.readObject\s*\(|\.readUnshared\s*\(|"
    r"new\s+(?:[A-Za-z_][\w.]*\.)?(?:ObjectInputStream|XStream)\b|"
    r"\.fromXML\s*\(|enableDefaultTyping|readValue\s*\(|"
    r"new\s+(?:[A-Za-z_][\w.]*\.)?Yaml\s*\(", re.I)
# 白名单式防护
DESERIAL_SAFE_RE = re.compile(
    r"SafeConstructor|safeMode|setAllowedClasses|ObjectInputFilter|"
    r"createFilter\s*\(|allowList|whitelist|setWhiteList|"
    r"ValidatingObjectInputStream|\.\s*accept\s*\(\s*[\w.]+\.class", re.I)

# M345：Jackson 具体 POJO 绑定不是多态反序列化。只有 Object/Serializable/
# Map/List/集合/JsonNode 这类“可承载任意类型”的目标才保留原有判据；
# 具体 Model/DTO/VO/Entity 且无 default typing / 无 Id.CLASS|NAME 时判安全。
_TYPED_READ_VALUE_RE = re.compile(r"\breadValue\s*\(([^;]{0,600})\)", re.S)
_TYPED_TARGET_SAFE = {"Object", "Serializable"}
_UNSAFE_TYPE_INFO_RE = re.compile(
    r"@JsonTypeInfo\s*\([^)]*Id\.(?:CLASS|NAME|MINIMAL_CLASS)", re.S)
_SAFE_TYPE_INFO_RE = re.compile(
    r"@JsonTypeInfo\s*\([^)]*Id\.NONE", re.S)


def _typed_read_value_safe(source: str, body: str) -> bool:
    """readValue 的目标是具体 POJO 且未开多态 → 不是 gadget 面。"""
    if re.search(r"enableDefaultTyping|activateDefaultTyping", source):
        return False
    if _UNSAFE_TYPE_INFO_RE.search(source):
        return False
    if _SAFE_TYPE_INFO_RE.search(source):
        return True
    # TypeReference<List<ExecutionReference>> 同样是具体类型绑定；
    # 只有 Object/Serializable 这类可承载任意类型的根才保留原判据。
    # M423：Map/List/JsonNode/Collection 在未开 default typing 时只会
    # 解析为 LinkedHashMap/ArrayList/JsonNode，不会实例化 Gadget。
    for tr in re.finditer(r"new\s+TypeReference\s*<\s*([^>]+)>", source):
        inner = tr.group(1)
        concrete = [x for x in re.findall(r"\b[A-Z]\w+\b", inner)
                    if x not in _TYPED_TARGET_SAFE]
        if concrete:
            return True
    # M423：菱形 `new TypeReference<>() {}` —— 看赋值左侧声明类型；
    # Map/List/JsonNode 等容器 → 安全，Object/Serializable → 仍不安全。
    _diamond = re.search(
        r"([A-Za-z_][\w.]*)\s*(?:<[^;=]*>)?\s+\w+\s*=\s*[^;]*?"
        r"new\s+TypeReference\s*<\s*>\s*\(\s*\)", source, re.S)
    if _diamond:
        _base = _diamond.group(1).split(".")[-1]
        if _base in _TYPED_TARGET_SAFE:
            return False
        return True
    if re.search(r"new\s+TypeReference\s*<\s*>\s*\(\s*\)", source):
        return True
    for m in _TYPED_READ_VALUE_RE.finditer(body):
        args = m.group(1)
        tm = re.search(r",\s*([A-Za-z_][\w.]*)\.class\s*$", args.strip(), re.S)
        if not tm:
            continue
        target = tm.group(1).split(".")[-1]
        if target not in _TYPED_TARGET_SAFE:
            return True
    return False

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
