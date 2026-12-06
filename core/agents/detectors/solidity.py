"""M526：rule_detectors 拆分模块 `solidity`（纯搬迁，判定逻辑未改）。

源区间：原 `core/agents/rule_detectors.py` L8690–L11417。跨模块调用由 facade 统一重绑定 globals，这里只导入**定义期**（装饰器/默认值/基类/类体/模块赋值）真正需要的早期符号。
"""
from __future__ import annotations

import re

from core.text_utils import strip_comments

_PY_OWNERSHIP_RE = re.compile(
    r"current_user\s*\.\s*id\s*==|==\s*current_user\s*\.\s*id|"
    r"current_user\s*\.\s*id\s*!=|!=\s*current_user\s*\.\s*id|"
    r"\.filter(?:_by)?\s*\([^)]*(?:user_id|owner_id)\s*=\s*current_user\s*\.\s*id|"
    r"\.filter\s*\([^)]*==\s*current_user\s*\.\s*id|"
    r"(?:user_id|owner_id)\s*=\s*current_user\s*\.\s*id|"
    r"abort\s*\(\s*40[13]\s*\)"
    # M137：Flask 的 `g.current_user` 主体形态 —— flasky 的归属校验写成
    #   `if g.current_user != post.author and not g.current_user.can(ADMIN):`
    #   `return forbidden('Insufficient permissions')`
    # 主体比较与拒绝分支都在，只是主体不在 `current_user` 而是 `g.current_user`；
    # 另外 `comment.author = g.current_user` 是"新记录归属当前用户"的写法，
    # 同样把资源绑到了主体上（写自己的资源不是越权面）。
    r"|\bg\s*\.\s*current_user\b\s*[!=]="
    r"|\.\s*(?:author|user|owner|user_id|owner_id)\s*=\s*g\s*\.\s*current_user\b"
    r"|return\s+[\w.]*forbidden\s*\("
    r"|raise\s+\w*(?:Forbidden|PermissionDenied)\w*"
    # M168：Flask-JWT-Extended 的 current_user.profile 主体形态。
    r"|(?:author|user|owner)_id\s*=\s*current_user\s*\."
    r"|(?:author|user|owner)\s*=\s*current_user\b"
    r"|current_user\s*\.\s*\w+\s*\.\s*(?:append|add|remove|follow|unfollow)\b"
    r"|current_user\s*\.\s*profile\s*[,)]"
    r"|\.\s*(?:favourite|favorite|unfavourite|unfavorite|follow|unfollow)"
    r"\s*\(\s*profile\b",
       re.I)


def _py_public_catalog_read(source: str, body: str) -> bool:
    """公开内容只读面（M137，Flask 教程应用的 `/user/<username>` 形态）。

    与 Java 侧 `_is_public_catalog_read` 同一套**正面证据**口径：

      ① 无写动作（`db.session.add/commit/delete`、`.save()`、`.update(`、
         INSERT/UPDATE/DELETE 语句都没有）；
      ② 不碰主体私有资源（password / email / token / secret / order /
         cart / wallet / admin 一律视为私有面）；
      ③ **正面认出路由指向公开内容**（`// Route:` 里出现 posts / comments /
         followers / timeline / user 这类"人人可见"的实体名）。

    第 ③ 条是必要条件：认不出就不豁免，仍按 True/None 走 —— 否定式
    （"没提到 user_id 就算公开"）会把 VAmPI 那种真正的对象级越权洗成安全。
    """
    if not body:
        return False
    if _PY_WRITE_CALL_RE.search(body):
        return False
    if _PY_PRIVATE_RES_RE.search(body):
        return False
    rm = re.search(r"//\s*Route:\s*(\S+)", source)
    route = rm.group(1) if rm else ""
    if not route:
        return False
    return bool(_PY_PUBLIC_ROUTE_RE.search(route))


_PY_WRITE_CALL_RE = re.compile(
    r"db\s*\.\s*session\s*\.\s*(?:add|add_all|delete|commit|merge|bulk_\w+)\s*\("
    r"|\.\s*(?:save|delete|update|upsert)\s*\(\s*\)"
    r"|\.\s*(?:update|delete)\s*\([^)]"
    r"|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b", re.I)
_PY_PRIVATE_RES_RE = re.compile(
    r"\b(?:password|passwd|token|secret|api_key|email|credit|wallet|payment"
    r"|order|cart|invoice|admin|permission|role)s?\b", re.I)
_PY_PUBLIC_ROUTE_RE = re.compile(
    r"(?:^|/)(?:posts?|comments?|followers?|followed_by|timeline|users?|profiles?"
    r"|index|home|feed|articles?|tags?)(?:/|$|\?)", re.I)


def python_authz_verdict(source: str) -> bool | None:
    """Python Authz：FastAPI `Depends(get_current_user)` / Flask
    `@login_required` + 归属比对（current_user.id 参与查询或比较）→ False；
    路由形参直接查改删且无任何主体 → True；其余退 None。"""
    # FastAPI 依赖注入的认证/权限门（M80）：
    # `current_user: User = Depends(require_superuser)` 是框架级授权声明；
    # 但 `Depends(get_current_user)` 只证明"知道是谁"，主体可能继续下沉到
    # Service 做归属比对 —— 不能直接判安全（否则会吃掉 BOLA 的 None）。
    body = entry_body(source)
    # M199：OAuth2 授权服务器的 token/revoke 端点（Django OAuth Toolkit）：
    # 身份由 client credentials/refresh token 建立，不判"匿名越权"。
    if re.search(r"create_token_response|create_revocation_response|"
                 r"class\s+(?:TokenView|RevokeTokenView)\b", source):
        return None
    # M137：装饰器守卫证据头（`@admin_required` / `@permission_required`）。
    #
    # 只认**管理员面**（admin_required）→ 确定性 False：管理员对全站资源做
    # 特权操作是设计意图，不是越权（flasky 的 edit_profile_admin 就是这个语义）。
    # `permission_required(Permission.WRITE)` **不能**直接判 False —— 它只证明
    # "这个角色能写"，不证明"只能写自己的"；把它当安全会把 BOLA 洗白。
    # 那类仍走下面的主体/归属判据（`g.current_user != post.author` 等）。
    _guards = re.findall(r"//\s*Auth-Guard:\s*(\w+)", source)
    if "admin_required" in _guards or "@admin_required" in source:
        return False
    # M184：Flask-JWT-Extended 的装饰器证据头（切片器把无括号装饰器
    # 归一成 // Auth-Guard: jwt_required）。
    if any(g in ("jwt_required", "fresh_jwt_required") for g in _guards):
        return False
    # M154：M80 只认了 body 里的 Depends(...) —— FastAPI 模板把权限声明写在
    # 路由装饰器上（dependencies=[Depends(get_current_active_superuser)]），
    # body 里一个字符都没有。改为扫 source，并补上 superuser 这一族。
    if re.search(r"Depends\s*\(\s*(?:require|permission|login_required"
                 r"|auth_required|authorize|superuser"
                 r"|get_current_(?:active_)?superuser)\w*", source, re.I):
        return False
    has_subject = (_PY_SUBJECT_RE.search(source) is not None
                   or _PY_SUBJECT_RE_JWT.search(source) is not None)
    if has_subject:
        if _py_public_catalog_read(source, body):
            return False
        if _PY_OWNERSHIP_RE.search(source):
            return False
        # Module 37 a) admin 门（VAmPI delete_user 形态）：主体链取到
        # 当前用户后，特权动作之前有 `user.admin` 真值检查 —— 调用者
        # 身份进入了授权判定，机制上等价于 ownership 比对 → False。
        if re.search(r"\bif\s+(?:not\s+)?[\w.]+\.admin\s*:|\bif\s+[\w.]+\.admin\b",
                     source):
            return False
        # Module 37 b) 资源形参直写（BOLA 写路径，VAmPI update_password
        # vuln 分支）：主体链虽然在场，但写/删操作的目标记录由 **URL
        # 资源形参** 定位（filter_by(attr=形参) 或 delete_xxx(形参)），
        # 主体没有参与目标定位 —— 谁登录的都能改别人的 → True。
        # 只读形参查询不算写路径（那是 get_by_username 的只读 BOLA，
        # 由下方无主体分支覆盖）。
        params = _py_func_params(source)
        res_params = {p for p in params
                      if re.search(r"(?:id|no|name|key|slug|uuid)$", p)}
        for p in res_params:
            if re.search(rf"filter_by\s*\([^)]*=\s*{p}\b", source) and re.search(
                    r"\.\s*(?:password|email|admin|balance)\s*=[^=]"
                    r"|\bdelete\w*\s*\(\s*[^)]*\b" + p + r"\b", source):
                return True
        # M154：只服务"当前主体"的自助路由（read_user_me / delete_user_me /
        # create_item）。判 False 需要的两个可核对事实：
        #   ① 没有 URL 资源形参（user_id / id / name ...）；
        #   ② 主体只以 current_user 出现，操作对象就是它（或新建记录归属它）。
        # 没有"他人资源键"就没有水平越权面；这与"有主体但不比对"不同。
        if not res_params and re.search(r"\bcurrent_user\b", body):
            return False
        # 有主体但方法体看不出比对：主体可能下沉到 Service —— 不表态
        if re.search(r"(?:service|repo|dao|crud|manager|store)\s*\.\s*\w+\s*\(",
                     source, re.I):
            return None
        # Module 37 b2) 成对双形态只读 BOLA（get_by_title 形态）：同一
        # 切片里既有主体键查询（filter_by(user=user / username=resp['sub'])
        # —— fixed 分支）又有 **URL 资源形参**直接定位目标的查询
        # （filter_by(book_title=str(形参)) —— vuln 分支），且无 admin 门。
        # 这是作者指名的 vuln 开关双形态：形参定位绕过了主体归属 → True。
        # （资源形参不在任何查询里、只有主体键查询的单元不命中 ——
        # 那是 me/update_email 的"查自己"形态，走下方 c 分支 False。）
        # 值位置精确判定：形参必须是查询的**值**（`= 形参` / `= str(形参)`
        # / 位置实参），键名同名不算（update_email 的 filter_by(username=
        # resp['sub']) 左边键名与形参同名，但值是主体取值 —— 不命中）。
        for p in params:
            if re.search(rf"filter(?:_by)?\s*\([^)]*(?:=\s*str\s*\(\s*{p}\b"
                         rf"|=\s*{p}\b|\(\s*{p}\b|,\s*{p}\b)", source):
                return True
        # Module 37 c) 主体键 ORM 查询（me/update_email 形态）：JWT 主体
        # 取值（resp['sub']）直接作 filter_by 查询键 —— 查的就是"谁登录
        # 谁的记录"，写也只能写自己 → False（铁律 12：主体链取值作
        # Service/ORM 实参 → False）。
        if _PY_SUBJECT_RE_JWT.search(source) and re.search(
                r"filter_by\s*\([^)]*=\s*\w+\[\s*['\"]sub['\"]\s*\]", source):
            return False
        return None
    params = _py_func_params(source)
    resource_params = {p for p in params
                       if re.search(r"(?:id|no|name|key|slug|uuid)$", p)}
    if resource_params and re.search(
            r"\.\s*(?:query|get|filter|filter_by|delete|update|execute|first|"
            r"scalar|one)\s*\(", source):
        # M137：公开内容只读面（`/user/<username>` / `/posts/<id>/comments/`）。
        # 正面认出是公开内容 + 无写动作 + 不碰私有资源 → 不是对象级越权面。
        if _py_public_catalog_read(source, body):
            return False
        return True
    return None


_SOLIDITY_MOD_SEP = "// ---- 修饰符定义（本合约，供核验）----"
# 父合约**修饰符**实现体（M39）与父合约**普通函数**实现体（M54）是两种
# 不同的证据，必须用不同段头隔开 —— 否则父合约函数体会被 modifier 扫描
# 误当成"本合约的 modifier 保护"（判反方向）。
_SOLIDITY_INH_MOD_SEP = "// ---- 父合约继承证据 ["
_SOLIDITY_INH_FUNC_SEP = "// ---- 父合约函数证据 ["
_SOLIDITY_SAME_FILE_SEP = "// ---- 同文件辅助函数证据 ["


def _split_sol_sections(source: str) -> tuple[str, str, str]:
    """把切片拆成（函数自身源码, 修饰符证据块, 父合约函数证据块）。

    **函数体到第一个证据段头为止**（M54 实测教训）：父合约的代码是
    **别的函数**的代码，混进本函数的源码里会让判据看到不属于本函数的
    Sink/漏洞行 —— 0x52d2 的 `withdrawTokens` 就因为父合约证据段里带着
    兄弟合约 `getTokens` 的 `addr.call.value(0 wei)()` 被误判成
    unchecked_low_level_calls（真漏洞在 getTokens，不在 withdrawTokens）。
    """
    pos: list[tuple[int, str]] = []
    for sep in (_SOLIDITY_MOD_SEP, _SOLIDITY_INH_MOD_SEP,
                _SOLIDITY_INH_FUNC_SEP, _SOLIDITY_SAME_FILE_SEP):
        i = source.find(sep)
        if i >= 0:
            pos.append((i, sep))
    if not pos:
        return source, "", ""
    cut = min(p[0] for p in pos)
    func_src, tail = source[:cut], source[cut:]
    # 证据段的拼装顺序（切片层）：修饰符证据 → 父合约函数证据 →
    # 同文件辅助函数证据。把后两段切出来，修饰符证据块里就不会混进
    # 别的函数的代码（否则 modifier 扫描会误认父合约的检查为本合约的保护）。
    i_func = tail.find(_SOLIDITY_INH_FUNC_SEP)
    i_same = tail.find(_SOLIDITY_SAME_FILE_SEP)
    ends = [i for i in (i_func, i_same) if i >= 0]
    if ends:
        return func_src, tail[:min(ends)], tail[min(ends):]
    return func_src, tail, ""


def _split_sol_modifier_block(source: str) -> tuple[str, str]:
    """把切片拆成（函数自身源码, 修饰符证据块）。无块时块为空串。

    修饰符证据块 = 本合约 modifier 定义体 + 父合约 modifier 实现体
    （M39/M54）；**不含**父合约普通函数实现体。
    """
    func_src, mod_ev, _func_ev = _split_sol_sections(source)
    return func_src, mod_ev


def _sol_signature(source: str) -> str:
    """函数签名段：从 `function` 关键字到其后的第一个 `{`。

    不能整体 split("{")[0]：合成夹具/整合约文本里 contract 的 `{`
    出现在函数声明之前，会切掉整个签名段（实测 [57] 三条断言静默
    退 None 后修正）。
    """
    m = re.search(r"\bfunction\s+[A-Za-z_]\w*", source)
    if not m:
        return ""
    brace = source.find("{", m.start())
    return source[m.start(): brace if brace != -1 else len(source)]


# 只读函数标记（Module 18）。`constant` 是 0.4.x 的写法，`view`/`pure` 是
# 0.4.16 之后；三个都是**编译器强制**的限制，不是注释或约定：
#   view/constant → 函数体不得修改状态（写状态变量直接编译不过）
#   pure          → 连读状态都不许
# 于是它能确定性排除两类漏洞，不需要问模型：
#   · 重入：受害者必须在外部调用**之后**写状态才有可重入的窗口，
#     不写状态就没有这个窗口；
#   · 越权：特权操作（转币/销毁/改 owner/铸币）全都是状态写入，
#     只读函数做不了这些事。
# 这条按「能确定性判定的不交 LLM」归到规则层，而不是往提示词里加排除条款 ——
# 提示词是**建议**，编译器是**事实**。实测这一条收掉 smartbugs 退回批里
# 37/182 条 safe（access_control 20 / reentrancy 17），全部真值 safe。
_SOLIDITY_READONLY_RE = re.compile(r"\b(?:constant|view|pure)\b")


def _sol_is_readonly(sig: str) -> bool:
    """签名段带 constant/view/pure → 编译器保证不改状态。"""
    return bool(_SOLIDITY_READONLY_RE.search(sig))


def _sol_is_internal_only(sig: str) -> bool:
    """签名显式声明 internal / private → 外部调不到，攻击面为零。

    重入需要"外部入口 + 外部调用"两个条件，越权需要"外部可调的特权
    动作"—— 两者都以"函数对外可达"为前提。可见性在编译期固化，属于
    **编译器强制**的事实，不是提示词能商量的判断。

    为什么必须只看 `)` 之后的尾段：参数名/返回类型里出现 internal 这种
    词法是可能的（`function f(bool internal_)`），把函数体里的 `internal`
    当可见性会把带保护的业务函数整片误判 safe。没有显式可见性的老语法
    （`function foo()`，默认 public）**不在这里排除** —— 默认可达是事实，
    不能靠"没写"推"不可达"。
    """
    tail = sig[sig.find(")") + 1:] if ")" in sig else sig
    return bool(re.search(r"\b(?:internal|private)\b", tail))


def _sol_mutex_modifier_names(mod_block: str) -> set[str]:
    """识别"状态位互斥锁" modifier（M79 UniswapV3 `lock()` 实测）。

    通用结构（不看名字）：
        require(<state>, ...) / if (<state>) ...   // 前置检查
        <state> = false;                           // `_` 之前加锁
        _;
        <state> = true;                            // `_` 之后解锁

    只认**同一个状态变量**在 `_;` 前后分别被置 false/0 与 true/1，且前面
    有 require/if 读取；只有赋值没有前检 → 不算锁（防"半吊子互斥"误判安全）。
    """
    names: set[str] = set()
    for mm in re.finditer(r"\bmodifier\s+([A-Za-z_]\w*)\s*(?:\([^)]*\))?"
                          r"\s*[^{]*\{", mod_block):
        body = _sol_block_body(mod_block, mm.end() - 1)
        if not body:
            continue
        pre, sep, post = body.partition("_;")
        if not sep:
            continue
        locked = set(re.findall(
            r"([\w.\[\]]+)\s*=\s*(?:false|0)\s*;", pre))
        unlocked = set(re.findall(
            r"([\w.\[\]]+)\s*=\s*(?:true|1)\s*;", post))
        if not (locked & unlocked):
            continue
        if not re.search(r"\b(?:require|if)\s*\(", pre):
            continue
        names.add(mm.group(1))
    return names


def solidity_reentrancy_verdict(source: str) -> bool | None:
    """Solidity 重入：CEI 顺序是逐行可核对的事实。

    · 签名带 `nonReentrant`（或体内有重入锁）→ False
    · 签名引用**状态位互斥锁 modifier**（M79：`lock()` 结构）→ False
    · 只读函数（view/pure/constant）→ False（编译器保证不写状态，无重入窗口）
    · 显式 internal/private → False（外部调不到，没有入口就没有重入）
    · 所有外部转账调用的行号**严格大于**状态扣减行号 → False（CEI 正序）
    · 外部调用在扣减**之前**且无锁 → True
    · 缺少任一侧证据 → None

    Module 13（smartbugs 实测）：老语法 `msg.sender.call.value(x)()`
    （0.4.x 时代的主流写法）必须与 `.call{value:` 同等对待，否则
    PrivateBank/CashOut、SimpleBank/Collect 这批经典真漏洞全部静默退回。
    """
    func_src, mod_block = _split_sol_modifier_block(source)
    sig = _sol_signature(func_src)
    if _sol_is_readonly(sig) or _sol_is_internal_only(sig):
        return False
    if re.search(r"\bnonReentrant\b|locked|entered|_status\s*==\s*1|_reentrancyGuard",
                 func_src):
        return False
    # M79：自定义状态位互斥锁（UniswapV3 `lock()`）—— 看 modifier 体结构，
    # 不看名字；只有签名真的引用了该 modifier 才生效。
    for mname in _sol_mutex_modifier_names(mod_block):
        if re.search(rf"\b{re.escape(mname)}\b", sig):
            return False
    # 外部调用分类：硬外转（可携带任意 gas，回调能重入）vs 津贴外转。
    # `.transfer(x)` / `.send(x)` 单参形态是 address 内建方法 —— EVM 固定
    # 只给 2300 gas 津贴，fallback 连发起一次新的外部调用都不够，重入在
    # VM 层就不可能（nssc Reentrancy.sol 注释指名："send() and transfer()
    # are safe against reentrancy"）。双参 `.transfer(to, amount)` 是
    # ERC20/777 token 调用 —— 777 有 tokensReceived 钩子，**不是**津贴
    # 形态，照旧进 CEI 行序判定。
    ext_calls: list[tuple[int, str]] = []
    for m in re.finditer(r"\.\s*call\s*\{[^}]*value:|\.send\s*\(\s*[^(),]*\)"
                         r"|\.transfer\s*\(\s*[^(),]*\)"
                         r"|\.\s*call\s*\.\s*value\s*\(|\.\s*call\s*\.\s*gas\s*\("
                         r"|\.send\s*\(|\.transfer\s*\(",
                         func_src):
        text = m.group(0)
        if re.search(r"\bcall\b", text):
            kind = "hard"
        elif re.fullmatch(r"\.\s*(?:send|transfer)\s*\(\s*[^(),]*\)", text):
            kind = "stipend"
        else:
            kind = "token"          # 多参 transfer/send：ERC20/777，可回调
        ext_calls.append((func_src[:m.start()].count("\n") + 1, kind))
    # 状态扣减/累加：映射/变量减法与清零（`balances[x] -=` / `acc.balance = 0`）。
    # 扣减只认函数自身源码 —— 修饰符定义块里的同名赋值不是本函数的 CEI 证据。
    ded_lines = []
    # 映射索引写（`x[k] += / -= / = 0`）：Solidity 映射不可能是局部变量，
    # 索引写必然是状态变更 —— 机制层证据，不依赖命名关键词
    # （M36：ERC777 claim 的 `_mints[account] += amount`，mints 不在
    # 旧关键词表里，导致唯一真值退回）。
    for m in re.finditer(r"^\s*[\w\[\]\.]+\[[^\]]*\]\s*(?:\+=|-=)\s*[^;]+;|"
                         r"^\s*[\w\[\]\.]+\s*(?:-=|\s*=\s*0\s*;)", func_src, re.M):
        ln = func_src[:m.start()].count("\n") + 1
        line = func_src.splitlines()[ln - 1]
        if re.search(r"[Bb]alance|[Dd]eposit|shares|stake|funds|credit|[Cc]redit"
                     r"|\[[^\]]*\]\s*(?:\+=|-=)", line):
            ded_lines.append(ln)
    if not ext_calls or not ded_lines:
        return None
    hard = [ln for ln, k in ext_calls if k == "hard"]
    token = [ln for ln, k in ext_calls if k == "token"]
    stipend = [ln for ln, k in ext_calls if k == "stipend"]
    if not hard and not token and stipend:
        # 全部外转都是津贴形态：VM 层重入不可能，CEI 行序无关紧要。
        # （Module 21：nssc 探针抓出的真误报 withdrawBalance_fixed_2。）
        return False
    ext_lines = sorted(hard + token + stipend)
    if min(ext_lines) > max(ded_lines):
        return False                    # 先扣减后外转：CEI 正序
    if max(ext_lines) < min(ded_lines):
        return True                     # 先外转后扣减：经典重入面
    return None                         # 交错：行序不足以下结论


_SOLIDITY_OWNERISH_RE = re.compile(
    r"\b(?:owner|creator|owner_|contract_owner|admin)\b(?:\s*\.\s*balance)?\s*"
    r"(?<!=[=!<>])=(?!=)", re.I)
# 局部变量声明的类型前缀 —— 用来区分"状态变量写"与"局部变量声明"。
#
# M54 实测（Top200 33 条误报）：OpenZeppelin ERC20 里
#   `address owner = _msgSender();`
# 是**局部变量声明**（函数内的临时量），不是 owner 态写。按名字判
# "owner 态被改"会凭空造 33 条漏洞。
#
# 区分机制（不挂名字，挂**语法位置**）：Solidity 里状态变量的赋值
# **左侧没有类型前缀**（`owner = newOwner;`），局部变量声明**有**
# （`address owner = ...;`）。所以看赋值左侧的**前一个 token** 是不是
# 类型关键字即可。
_SOL_DECL_TYPE_WORDS = frozenset({
    "address", "bool", "var", "string", "bytes", "byte", "uint", "int",
    "uint8", "uint16", "uint32", "uint64", "uint128", "uint256",
    "int8", "int16", "int32", "int64", "int128", "int256",
    "bytes1", "bytes2", "bytes3", "bytes4", "bytes8", "bytes16", "bytes20",
    "bytes24", "bytes28", "bytes32", "payable", "memory", "calldata",
    "storage", "mapping",
})


def _sol_owner_state_write(func_src: str) -> bool:
    """是否存在 **owner 态（状态变量）** 的写。

    与 `_SOLIDITY_OWNERISH_RE` 的差别只有一个：排除**局部变量声明**
    （`address owner = _msgSender();`）。状态变量赋值左侧没有类型
    前缀，局部变量声明有 —— 看左侧前一个 token 是不是类型关键字。
    """
    for m in _SOLIDITY_OWNERISH_RE.finditer(func_src):
        toks = re.findall(r"[A-Za-z_]\w*", func_src[:m.start()])
        if toks and toks[-1] in _SOL_DECL_TYPE_WORDS:
            continue                    # 局部变量声明 → 不是状态写
        return True
    return False


_SOLIDITY_SELFDESTRUCT_RE = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")
_SOLIDITY_DRAIN_RE = re.compile(
    r"\.\s*(?:transfer|send)\s*\([^;]*(?:address\s*\(\s*this\s*\)|\bthis)\s*\.\s*balance"
    r"|\.call\s*\{[^}]*\}\s*\([^;]*(?:address\s*\(\s*this\s*\)|\bthis)\s*\.\s*balance",
    re.S)
_SOLIDITY_MSGSENDER_CHECK_RE = re.compile(
    r"require\s*\(\s*(?:msg\s*\.\s*sender\s*==|msg\s*\.\s*sender\s*!=|\w+\s*==\s*msg\s*\.\s*sender)"
    r"|assert\s*\(\s*msg\s*\.\s*sender\s*=="
    # `if (msg.sender != owner) { throw; }` —— **花括号块**形态
    # （M54 实测：CrowdsaleToken 的 onlyOwner 写成块，里面是 throw）。
    # 块里必须真的有中止语义（revert/throw/return），否则不是保护。
    r"|if\s*\(\s*msg\s*\.\s*sender\s*!=\s*[\w.]+\s*\)\s*\{[^}]{0,200}?"
    r"\b(?:revert|throw|return)\b"
    r"|if\s*\(\s*msg\s*\.\s*sender\s*!=\s*\w+\s*\)\s*(?:revert|throw|return)")
# 块形态的**语义核验**：`if (msg.sender != X) { ... }` 的块里到底有没有
# 中止语义。上面的正则只保证"块里有 revert/throw/return 字样"，
# 但 `if (msg.sender != owner) { log("not owner"); }` 只是记录日志，
# 不是保护 —— 需要单独核验块里是**中止**（revert/throw/return）
# 而不是普通语句。
_SOL_BLOCK_ABORT_RE = re.compile(
    r"\b(?:revert\s*\(|"
    # M87：0.8.x 的**自定义错误**中止。`revert NotOwner();` /
    # `revert InsufficientBalance(from, to);` 是 0.8.4 起的标准守卫写法，
    # 与 `revert("msg")` / 裸 `revert;` 并列的**第三种**语法形态。
    # 此前它靠 `revert\b` 碰巧命中 —— 显式列出后，判据才是"挂了机制"
    # 而不是"撞上了巧合"（一旦有人给 `revert\b` 加负向断言就会静默失效）。
    r"revert\s+[A-Za-z_]\w*|"
    r"revert\b|throw\b|return\b|selfdestruct\s*\(|"
    r"require\s*\([^;]*(?:false|0)\s*\))", re.S)


# M96：身份**函数**形态的恒等校验 —— `require(_msgSender() == address(POOL))`。
#
# Aave V3 / OpenZeppelin / solmate 都把调用者身份封成零参函数（`_msgSender()`、
# `msgSender()`、`_sender()`）。此时比较的一侧不是 `msg.sender` 字面量，
# `_SOLIDITY_MSGSENDER_CHECK_RE` 看不见 —— 于是把 `onlyPool` 修饰的函数
# 判成"缺访问控制"（实测 Aave `AToken.transferOnLiquidation`：修饰符
# 定义体就在父合约证据段里，`require(_msgSender() == address(POOL), ...)`）。
#
# 判据挂机制：require/assert 的条件里出现**恒等**比较（`==`）且一侧是
# 身份函数。只认 `==` 不认 `!=` —— `require(_msgSender() != address(0))`
# 是"调用者非零地址"，不是授权判定（把它算成保护会造出假阴性）。
_SOL_IDENTITY_FN_RE = re.compile(
    r"\bmsg\s*\.\s*sender\b|_msgSender\s*\(\s*\)|msgSender\s*\(\s*\)|"
    r"_sender\s*\(\s*\)")


def _sol_identity_call_check(text: str) -> bool:
    """require/assert 条件里是否有"身份函数 == 主体"的恒等比较（M96）。"""
    for m in re.finditer(r"\b(?:require|assert)\s*\(", text):
        close = _sol_match_paren(text, m.end() - 1)
        if close < 0:
            continue
        cond = text[m.end():close]
        if "==" not in cond:
            continue
        if not _SOL_IDENTITY_FN_RE.search(cond):
            continue
        return True
    return False


def _sol_predicate_authz_check(text: str) -> bool:
    """**谓词式**授权（M108，synthetix 实测形态）。

        modifier onlyOwner() { require(isOwner(), "caller is not the owner"); _; }
        function isOwner() public view returns (bool) {
            return _msgSender() == _owner;
        }

    身份比较被封进一个谓词函数，外层只看得到 `require(isOwner(), …)` ——
    任何"在 require 里找 `==`"的判据都看不见它，于是 `transferOwnership`
    被判成"缺访问控制"（sushiswap-zapper 两条误报就是这么来的）。

    判据挂机制：① 在全文里找出**函数体内部做了身份比较**的谓词函数名；
    ② 该函数名出现在 require/assert 条件里，或出现在 `if (...)` 条件里且
    该 if 的分支**会中止**。
    """
    preds: set[str] = set()
    for m in re.finditer(
            r"\bfunction\s+([A-Za-z_]\w*)\s*\([^)]*\)[^{;]*\{", text):
        blk = _sol_block_body(text, m.end() - 1)
        if not blk:
            continue
        if _SOL_IDENTITY_FN_RE.search(blk) and re.search(r"[!=]=", blk):
            # 排除"只比零地址"的谓词：那不是身份判定
            if not re.fullmatch(r"[\s\S]*?[!=]=\s*address\s*\(\s*0\s*\)"
                                r"[\s\S]*", blk):
                preds.add(m.group(1))
    if not preds:
        return False
    for name in preds:
        if re.search(rf"\b(?:require|assert)\s*\([^;]{{0,160}}?\b{name}\s*\(",
                     text):
            return True
        for m in _IF_RE.finditer(text):
            close = _sol_match_paren(text, m.end() - 1)
            if close < 0:
                continue
            cond = text[m.end():close]
            if not re.search(rf"\b{name}\s*\(", cond):
                continue
            blk = _sol_block_body_at(text, close + 1)
            if blk and _sol_block_aborts(blk):
                return True
    return False


def _sol_inverted_identity_guard(text: str) -> bool:
    """**反向条件**式授权：`if (X != _msgSender()) { revert }`（M108）。

    与 `require(X == _msgSender())` **完全等价** —— 中止发生在"不相等"分支。
    M96 记的是"只认 `==` 不认 `!=`"，那句针对的是 `require`：`require(sender
    != address(0))` 是零地址检查，不是授权。但**反过来**写在 if 里就翻面了：

        require(a != b)      → 要求"不等"，不是授权
        if (a != b) revert   → 要求"相等"，是授权

    synthetix 的 `acceptPoolOwnership` 就是后者：
        if (pool.nominatedOwner != ERC2771Context._msgSender()) {
            revert AccessError.Unauthorized(...);
        }

    排除项：对手方是 `address(0)` / 同义零地址（那是零地址检查）。

    M108 补丁：**身份别名**。synthetix 的 `SnapshotRewardsDistributor` 写成

        address sender = ERC2771Context._msgSender();
        if (sender != rewardsManager) { revert ... }

    条件里没有身份函数，只有别名变量 `sender` —— 必须先把别名认出来，
    否则这条守卫看不见（与 M95 的 `_sol_identity_alias_check` 同一机制，
    只是那边认 `==`、这边认 if 里的 `!=`）。
    """
    aliases = set(_sol_identity_aliases(text))
    for m in _IF_RE.finditer(text):
        close = _sol_match_paren(text, m.end() - 1)
        if close < 0:
            continue
        cond = text[m.end():close]
        blk = _sol_block_body_at(text, close + 1)
        if not blk or not _sol_block_aborts(blk):
            continue
        for part in re.split(r"\|\||&&", cond):
            if "!=" not in part:
                continue
            if re.search(r"address\s*\(\s*0\s*\)|\b0x0+\b", part):
                continue
            if _SOL_IDENTITY_FN_RE.search(part):
                return True
            if any(re.search(rf"\b{re.escape(a)}\b", part) for a in aliases):
                return True
    return False


def _sol_identity_aliases(text: str) -> list[str]:
    """收集 `address x = <身份函数>;` 形态的别名变量名（M108）。"""
    out: list[str] = []
    for m in re.finditer(
            r"\baddress\s+(?:payable\s+)?([A-Za-z_]\w*)\s*=\s*([^;]+);", text):
        if _SOL_IDENTITY_FN_RE.search(m.group(2)):
            out.append(m.group(1))
    return out


def _sol_negated_identity_call(text: str) -> bool:
    """`if (!<校验>(<身份函数>, …)) { revert }` 型授权（M108）。

        if (!_isApprovedOrOwner(ERC2771Context._msgSender(), tokenId)) {
            revert AccessError.Unauthorized(ERC2771Context._msgSender());
        }

    与 `require(_isApprovedOrOwner(_msgSender(), tokenId))` **同义** ——
    只是把"取反 + 中止"写成了 if。旧判据只认 require 形态，synthetix 的
    ERC721.transferFrom 因此被判成缺访问控制。

    判据挂机制（两条同时成立）：
      ① `if (!<call>(...))` 形状，且该 if 的分支**会中止**；
      ② 该 call 的实参里有**身份函数**（`_msgSender()`/`msg.sender`/`_sender()`）。
    实参里没有身份就不是授权判定 —— 那是普通过滤条件，不算保护。
    """
    for m in _IF_RE.finditer(text):
        close = _sol_match_paren(text, m.end() - 1)
        if close < 0:
            continue
        cond = text[m.end():close]
        cm = re.search(r"!\s*([A-Za-z_]\w*)\s*\(", cond)
        if not cm:
            continue
        blk = _sol_block_body_at(text, close + 1)
        if not blk or not _sol_block_aborts(blk):
            continue
        cclose = _sol_match_paren(cond, cm.end() - 1)
        args = cond[cm.end():cclose] if cclose > 0 else ""
        if _SOL_IDENTITY_FN_RE.search(args):
            return True
    return False


def _sol_block_body_at(text: str, pos: int) -> str:
    """从 `pos` 起**跳过空白**再取 `{...}` 块（M108）。

    `_sol_block_body` 要求下标正好落在 `{` 上。守卫写法的 `)` 与 `{` 之间
    常有空格或换行（`if (!f(x)) {` / `if (a != b)\\n{`），直接传 `close+1`
    会拿到空白 → 返回空串 → 判定静默失效（不是报错，是永远判 False）。
    """
    i = pos
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    return _sol_block_body(text, i)


def _sol_block_aborts(body: str) -> bool:
    """`if (...) { ... }` 块里是否有**中止**语义。

    判据（挂机制不挂名字）：块里出现 revert / throw / return（裸 return
    也算 —— 它终止了本函数）/ selfdestruct。

    注意 `return` 的歧义：`return;` 与 `return x;` 都终止本函数，
    在 modifier 语境下等价于"不执行 `_`"—— 也就是**拒绝了非 owner 的
    调用**，是保护。但 `if (c) { return someValue; }` 在普通函数里
    只是提前返回 —— 修饰符语境下仍是"非 owner 走别的分支"，
    保护性成立（owner 才会继续执行 `_`）。
    """
    return bool(_SOL_BLOCK_ABORT_RE.search(body))
# 权限映射成员检查（M36，430 桶榜首确定性子簇）：msg.sender 作映射键且
# 做"非零成员"判定 —— `owners[msg.sender] != 0` / 裸真值
# `require(approvedPlayers[msg.sender])` / 连接词前缀
# `require(owners[msg.sender] && ...)`。调用者身份进入了授权判定，机制
# 与恒等检查等价。**余额比较不算**（`balances[msg.sender] >= _value`
# 是资金充足性检查，右侧是数量不是成员资格）——所以只认 `)` 结尾、
# `!= 0 / != address(0)`、或 `&&` 连接三种形态，任何 `< > <= >=` 关系
# 比较都不匹配。
_SOLIDITY_MSGSENDER_MEMBER_RE = re.compile(
    r"(?:require|assert|if)\s*\(\s*\w+\s*\[\s*msg\s*\.\s*sender\s*\]\s*"
    # 末尾可以是 `)`（无消息）/ `,`（require 带错误消息）/ `!= 0` / `&&`
    # —— M54 实测：`require(_executionOperators[msg.sender], "only ...")`
    # 的逗号形态原先不匹配 ⇒ 权限映射检查被漏掉。
    r"(?:\)|,|!=\s*(?:0|address\s*\(\s*0\s*\))|&&)")


# ---- M136：调用者键控的**授权映射**（MakerDAO dss `wards[msg.sender] == 1`）----
#
# `_SOLIDITY_MSGSENDER_MEMBER_RE` 只认"裸真值 / != 0 / &&"三种形态，碰上
# dss 的显式等值写法就漏了：
#
#     modifier auth {
#         require(wards[msg.sender] == 1, "Vat/not-authorized");
#         _;
#     }
#
# 于是 `rely` / `deny` / `file` / `cage` 这些只该管理员调的函数会被判成
# "缺访问控制" —— 判反方向（把安全判成漏洞）。
#
# 判据挂机制，且**必须同时满足两条**，否则会把余额检查误当授权：
#   ① 槽位是**调用者键控**的（`<映射>[msg.sender]`）；
#   ② 与**真值常量**做**恒等**比较（`== 1` / `== true`，或反向
#      `if (wards[msg.sender] == 0) { revert }` 的中止块）。
# 只认 `==`：`balances[msg.sender] >= amount` 是资金充足性检查，
# 授权与否跟它无关 —— 把它算成保护会吃掉真正的越权（铁律 22 的反面）。
_SOL_CALLER_MAP_EQ_RE = re.compile(
    r"(?:require|assert)\s*\(\s*[^;]{0,120}?"
    r"[A-Za-z_]\w*(?:\s*\[[^\]]*\])?\s*\[\s*msg\s*\.\s*sender\s*\]"
    r"\s*==\s*(?:1|true)\b"
    r"|(?:require|assert)\s*\(\s*(?:1|true)\s*==\s*"
    r"[A-Za-z_]\w*(?:\s*\[[^\]]*\])?\s*\[\s*msg\s*\.\s*sender\s*\]",
    re.S)
_SOL_CALLER_MAP_NEG_RE = re.compile(
    r"if\s*\(\s*[A-Za-z_]\w*(?:\s*\[[^\]]*\])?\s*\[\s*msg\s*\.\s*sender\s*\]"
    r"\s*==\s*(?:0|false)\s*\)", re.S)


def _sol_caller_map_auth(text: str) -> bool:
    """`wards[msg.sender] == 1` 型授权映射守卫（M136，MakerDAO dss）。

    机制：**调用者键控的授权表**在条件里与真值常量做等值比较。
    正向形态（`require(wards[msg.sender] == 1, ...)`）本身就中止；
    反向形态（`if (wards[msg.sender] == 0) { revert ... }`）还要求块内
    真的**中止**（`if` 里只写日志不是保护）。
    """
    if _SOL_CALLER_MAP_EQ_RE.search(text):
        return True
    for m in _SOL_CALLER_MAP_NEG_RE.finditer(text):
        blk = _sol_block_body(text, m.end() - 1)
        if blk and _sol_block_aborts(blk):
            return True
    return False

# ---- M54：tx.origin 恒等比较（带"另一侧"捕获） ----
#
# 判据要区分**比较的另一侧**：另一侧是 msg.sender ⇒ "拒绝合约调用"
# 语义（收紧访问控制，不是漏洞）；另一侧是存储的主体（owner 等）
# ⇒ 钓鱼反模式（Phishable）。
#
# 两种书写顺序都要抓：`tx.origin == X` 与 `X == tx.origin`。
# 另一侧的形态：标识符 / `this.owner` / `_owner` / `owner()`。
_SOL_TXORIGIN_EQ_RE = re.compile(
    r"(?:require|assert|if)\s*\([^;]{0,160}?"
    r"(?:([A-Za-z_][\w.]*)\s*==\s*tx\s*\.\s*origin"
    r"|tx\s*\.\s*origin\s*==\s*([A-Za-z_][\w.]*))", re.S)

# ---- M54：委托形态（限定调用） ----
#
# `X.transferFrom(from, ...)` / `X._transfer(from, ...)` —— 接收者是
# **另一个合约**（`IERC20(target)` / `token` / `super`）⇒ 转出逻辑在
# 对方那边，本合约看不到授权判定 ⇒ 缺证据。
#
# 与本地调用区分：`transferFrom(from, ...)` / `_transfer(from, ...)`
# （前面没有限定符）是本合约的辅助函数 ⇒ 实现体在切片里 ⇒ 可核验。
_SOL_DELEGATED_FROM_RE = re.compile(
    # 接收者形态：`标识符` / `标识符(实参)`（`IERC20(target).transferFrom`）
    # / `super`。
    r"(?:[A-Za-z_]\w*(?:\s*\([^()]{0,80}\))?\s*\.\s*|super\s*\.\s*)"
    r"(?:transferFrom|_transfer|_safeTransfer)\s*\(\s*_?from\b")

# ---- M54：owner 写委托形态 ----
#
# `transferOwnership(...)` 作为**裸调用**（前面没有限定符）才是本合约
# 自己的 owner 写；`X.transferOwnership(...)`（限定调用）是把 owner 写
# **委托**给别的合约/库 —— 写在哪、谁有权限都在对方那边，本合约看不到
# ⇒ 不能据此判越权（缺证）。
#
# 例（Top200 ContractOwnershipBase）：
#   ContractOwnershipStorage.layout().transferOwnership(_msgSender(), newOwner);
# —— owner 实际写在**另一个文件**的 library 里（该库内部有
# `require(sender == s.contractOwner)` 的授权判定）。
#
# 判反风险锚点：smartbugs access_control 真阳 19 条里，
# `transferOwnership(` 调用形态 **0 条**（裸调用 / 限定调用都没有），
# 且真阳的 owner 写都是**裸标识符赋值**（owner = xxx）——
# 那条判据（`_sol_owner_state_write`）不受影响。
_SOL_BARE_TRANSFER_OWNERSHIP_RE = re.compile(
    r"transferOwnership\s*\(")
# 裸调用判定：调用点**前面**不是限定形式。
# Python 后向断言必须定宽，所以用"取前缀再判断"而不是 lookbehind。
#
# 限定形式可以是任意长的链：`X.y()` / `X.layout()` / `X.layout().y()`
# —— 所以前缀要匹配"以 `.` 或 `)` 结尾的限定链"。
_SOL_CALL_PREFIX_RE = re.compile(
    r"((?:[A-Za-z_]\w*(?:\s*\([^()]{0,80}\))?\s*\.\s*)*"
    r"(?:[A-Za-z_]\w*\s*\([^()]{0,80}\)\s*\.\s*)?)$")

# ---- M54：间接身份检查（父合约函数体核验） ----
#
# OpenZeppelin 的 `require(_owner == _msgSender())` 里没有 msg.sender 字面，
# 但 Context 基类的 `_msgSender()` 实现体就是 `return msg.sender;`。
# "看实现体不看名字"铁律要求核验实现体 —— 切片层（M54）把父合约的
# 函数体拼进"父合约继承证据"段，规则层据此认出身份检查。
#
# 机制口径（不挂名字）：比较式的一侧是**某个函数调用**，而该函数在
# 切片证据段里的实现体**返回 msg.sender** → 它就是身份获取。
_SOL_IDENTITY_FUNC_BODY_RE = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\([^)]*\)[^{;]*\{[^}]*\breturn\s+"
    r"\(?\s*msg\s*\.\s*sender\s*\)?\s*;", re.S)
_SOL_COMPARE_CALL_RE = re.compile(
    r"(?:require|assert|if)\s*\([^;]{0,160}?\b([A-Za-z_]\w*)\s*\(\s*\)"
    r"\s*(?:==|!=)\s*[^;]{0,80}?\)", re.S)
# 比较的**另一侧**是身份函数调用：`require(_owner == _msgSender(), '...')`
# —— 调用后面可能还有 require 的错误消息参数（逗号 + 字符串）。
_SOL_COMPARE_CALL_RE2 = re.compile(
    r"(?:require|assert|if)\s*\([^;]{0,160}?(?:==|!=)\s*"
    r"\b([A-Za-z_]\w*)\s*\(\s*\)\s*(?:,|\))", re.S)

# 谓词式身份函数：`function isOwner() ... { return msg.sender == _owner; }`
# —— 实现体里**拿 msg.sender 做比较**（不一定是 return msg.sender）。
# 比较式在函数体内（`msg.sender == x` / `x == msg.sender`），
# 但函数名不在比较的一侧 —— 消费点在 require(f()) 里。
_SOL_PREDICATE_BODY_RE = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\([^)]*\)[^{;]*\{[^}]*?"
    r"msg\s*\.\s*sender\s*(?:==|!=)[^;}]*;[^}]*\}", re.S)


def _sol_indirect_identity_check(func_src: str, mod_ev: str,
                                func_ev: str) -> bool:
    """切片里是否存在**间接身份检查**（比较的一侧是身份获取函数）。

    两种机制，都挂**机制**不挂名字：

    A. **取值式**：比较的一侧是某个函数 f()，f 的实现体返回 msg.sender
       （OpenZeppelin `require(_owner == _msgSender())` + Context 的
       `return msg.sender;`）。
       判据：① 实现体在切片证据段里；② 本合约自己的代码里拿 f() 做比较。

    B. **谓词式**：本合约代码里出现 `require(f())`，而 f 的实现体里
       **拿 msg.sender 做比较**（`isOwner()` → `return msg.sender == _owner;`）。
       判据：① f 的实现体在切片证据段里；② 它的实现体含 msg.sender 比较；
       ③ 本合约代码里 `require(f())` / `assert(f())` 消费了它。
       —— 谓词式没有"比较的一侧"，比较**藏在 f 里面**。

    C. **modifier 调用链**（M54）：`modifier onlyOwner() { _checkOwner(); _; }`
       —— modifier 体里调的 `_checkOwner()`，其实现体（证据段里）
       含 `require(owner() == _msgSender())`。这条链是**三层**：
       modifier → 辅助函数 → 身份函数 → `return msg.sender;`。
       判据：① modifier 体调用的函数 f；② f 的实现体在证据段里；
       ③ f 的实现体里有身份检查（取值式或谓词式）。
       —— 与 A/B 的区别：A/B 要求"比较式在本合约代码里"，
       C 允许比较式在**modifier 调用链的实现体**里。因为 modifier
       展开后那段代码就**跑在本函数体之前**，它就是本函数的实际保护。

    **比较式只在 func_src + mod_ev 里找**（M54 实测教训）：父合约**函数**
    实现体里的比较是父合约自己的检查，保护不了子合约的函数 —— 拿它给
    子函数判"有保护"是判反方向。父合约**修饰符**里的比较则可以（父合约
    的 onlyOwner 就是子合约函数的实际保护）。C 分支是这条原则的延伸：
    修饰符**调用链**上的辅助函数（modifier 展开即执行）也算。
    """
    own = func_src + "\n" + mod_ev
    evid = own + "\n" + func_ev

    # ---- A. 取值式：实现体返回 msg.sender ----
    identity_funcs = {m.group(1)
                      for m in _SOL_IDENTITY_FUNC_BODY_RE.finditer(evid)}
    if identity_funcs:
        for pat in (_SOL_COMPARE_CALL_RE, _SOL_COMPARE_CALL_RE2):
            for m in pat.finditer(own):
                if m.group(1) in identity_funcs:
                    return True

    # ---- B. 谓词式：辅助函数实现体里拿 msg.sender 做比较 ----
    for m in _SOL_PREDICATE_BODY_RE.finditer(evid):
        fname = m.group(1)
        # 消费点：本合约代码里 require(f()) / assert(f()) / if (f())
        if re.search(rf"(?:require|assert|if)\s*\(\s*{re.escape(fname)}\s*\(",
                     own):
            return True

    # ---- C. modifier 调用链上的身份检查 ----
    # modifier 体里调用的函数 f，其实现体里的身份检查就是本函数的保护。
    # 判据按**调用链**（modifier → f），不按函数名。
    for f in _sol_modifier_callees(mod_ev):
        body = _sol_func_body_by_name(evid, f)
        if not body:
            continue
        # C-a 取值式：body 里比较的一侧是身份函数
        for pat in (_SOL_COMPARE_CALL_RE, _SOL_COMPARE_CALL_RE2):
            for m in pat.finditer(body):
                if m.group(1) in identity_funcs:
                    return True
        # C-b 谓词式：body 里 require(g())，g 的实现体拿 msg.sender 比较
        for m in _SOL_PREDICATE_BODY_RE.finditer(evid):
            g = m.group(1)
            if g == f:
                return True
            if re.search(rf"(?:require|assert|if)\s*\(\s*{re.escape(g)}\s*\(",
                         body):
                return True
    # ---- D. 身份沿调用链传递到权限判定（角色检查形态） ----
    #   modifier onlyRole(role) → _checkRole(role)
    #   → _checkRole(role, _msgSender()) → if (!hasRole(role, account)) revert
    # 身份被**当实参传下去**，形参参与下游的中止性判定。
    if _sol_identity_propagated_auth(mod_ev, evid, identity_funcs):
        return True
    return False


# ---- M54：身份沿调用链传递到权限判定 ----
#
# OpenZeppelin 的角色检查把身份**当实参传下去**：
#   modifier onlyRole(bytes32 role) { _checkRole(role); _; }
#   → function _checkRole(role) { _checkRole(role, _msgSender()); }
#   → function _checkRole(role, account) { if (!hasRole(role, account)) revert; }
# 身份（`_msgSender()`）是**实参**，account 形参在下游参与中止性判定。
#
# 与 A/C 的区别：A/C 是"比较的一侧是身份函数"（身份直接参与比较），
# 这里是"身份被传下去，形参参与判定"（身份经**位置对应**落到形参）。
#
# 判据（挂机制不挂名字）：
#   ① modifier 调用链的某个实现体里，调用 g(..., X, ...) 的实参 X
#      是身份来源（msg.sender 字面 / 身份函数调用）；
#   ② g 的形参**按位置**对应到 X；
#   ③ g 的实现体里，该形参参与了**中止性判定**（出现在 if/require
#      条件里，且条件为假时中止）。
_SOL_ABORT_CONTEXT_RE = re.compile(
    r"(?:require|assert|if)\s*\(", re.S)


def _sol_identity_propagated_auth(mod_ev: str, evid: str,
                                  identity_funcs: set[str]) -> bool:
    """身份沿调用链传递到权限判定 ⇒ 本函数受保护。

    机制（挂机制不挂名字）：
      ① modifier 调用链的某个实现体里，调用 `g(..., X, ...)` 的实参 X
         是**身份来源**（msg.sender 字面，或返回 msg.sender 的函数）；
      ② g 的**形参按位置**对应到 X（实参下标 → 形参下标）；
      ③ g 的实现体里，该形参参与了**授权判定**（中止型或放行型）。

    **多跳**（M54）：角色检查链是三层的 ——
      modifier onlyRole → `_checkRole(role)` →
      `_checkRole(role, _msgSender())` →
      `if (!hasRole(role, account)) revert`
    身份在**第二跳**才被传下去（第一跳的实参是 role，不是身份），
    且第三跳才出现消费点。所以要沿链**递归**（带 `_visited` 防环）。

    判反风险锚点：smartbugs access_control 真阳 19 条里，modifier 调用
    链把身份当实参传下去再判定的形态 **0 条**（probe_m54_ac_risk2.py
    的 M2 命中 0 条）。
    """
    return _sol_idprop_walk(mod_ev, evid, identity_funcs,
                            _sol_modifier_callees(mod_ev), set(), 0)


def _sol_idprop_walk(mod_ev: str, evid: str, identity_funcs: set[str],
                     funcs: set[str], visited: set[tuple],
                     depth: int) -> bool:
    """沿调用链递归找"身份 → 形参 → 授权判定"。

    **层次语义**（M54）：
      · 第 0 层的"调用点"在 **modifier 体**里 —— 形参实参对应要用
        modifier 体里的**调用表达式**（`require(isAuthorized(msg.sender,
        msg.sig))`），不是函数定义体；
      · 第 1 层起进函数**定义体**，找下一跳的调用表达式。

    visited 按 **(函数名, 实参个数)** 记 —— 同名重载是**不同**的
    实现体（`_checkRole(role)` 与 `_checkRole(role, account)`），
    按函数名去重会把重载那一跳误判成环。

    depth 上限 3（modifier → g → g2 → g3）。
    """
    if depth > 3:
        return False
    for f in funcs:
        # 第 0 层：调用点在 modifier 体；之后：调用点在函数定义体
        if depth == 0:
            call_sites = _sol_modifier_bodies(mod_ev)
            bodies_here = call_sites
        else:
            bodies_here = [_sol_func_body_by_name(evid, f)]
            call_sites = bodies_here
        for body in bodies_here:
            if not body:
                continue
            for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", body):
                g = m.group(1)
                args = _sol_parse_args(body, m.end() - 1)
                if not args:
                    continue
                key = (g, len(args))
                if key in visited:
                    continue
                # **按实参个数**取重载版本（位置对应必须用对的实现体）
                gbody = _sol_func_body_by_name(evid, g, argc=len(args))
                if not gbody:
                    continue
                params = _sol_param_list(gbody)
                if not params:
                    continue
                for i, arg in enumerate(args):
                    if i >= len(params):
                        break
                    pname = params[i]
                    if not pname:
                        continue
                    if not _sol_arg_is_identity(arg, identity_funcs):
                        continue
                    # 形参 pname 在 g 的实现体里参与了授权判定？
                    if _sol_param_in_abort_cond(gbody, pname):
                        return True
                # 下一跳：g 的实现体里调的其它函数
                visited.add(key)
                nxt: set[str] = set()
                for m2 in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", gbody):
                    g2 = m2.group(1)
                    if g2 in identity_funcs:
                        continue
                    a2 = _sol_parse_args(gbody, m2.end() - 1)
                    if not a2:
                        continue
                    if (g2, len(a2)) in visited:
                        continue
                    if _sol_func_body_by_name(evid, g2, argc=len(a2)):
                        nxt.add(g2)
                if nxt and _sol_idprop_walk(mod_ev, evid, identity_funcs, nxt,
                                            visited, depth + 1):
                    return True
    return False


def _sol_arg_is_identity(arg: str, identity_funcs: set[str]) -> bool:
    """实参是否是**身份来源**。

    两种形态：① msg.sender 字面；② 返回 msg.sender 的函数调用
    （`_msgSender()`）。后者靠 identity_funcs（实现体核验过的）。
    """
    a = arg.strip()
    if re.fullmatch(r"msg\s*\.\s*sender", a):
        return True
    for f in identity_funcs:
        if re.fullmatch(rf"{re.escape(f)}\s*\(\s*\)", a):
            return True
    return False


def _sol_param_in_abort_cond(body: str, pname: str) -> bool:
    """形参 pname 是否参与了**授权判定**。

    两种机制，都算保护：

    ① **中止型**：pname 出现在 `require(...)` / `assert(...)` 的条件里，
       或 `if (...)` 条件里且条件为假时**中止**（revert/throw/return）。
       典型：`_checkRole(role, account) { if (!hasRole(role, account)) revert; }`

    ② **放行型**：pname 出现在某个 `if (...)` 条件里，且该分支
       **放行**（`return true`）—— 这是"授权通过则继续"的写法。
       典型（DSAuth）：`isAuthorized(src, sig) { if (src == owner) return true; }`
       modifier 侧是 `require(isAuthorized(msg.sender, msg.sig))`。

    判反风险锚点：smartbugs access_control 真阳 19 条里，"modifier 调用
    链把 msg.sender 当实参传下去"的形态 **0 条**
    （probe_m54_ac_risk2.py 的 M2 + 本轮锚点脚本）。
    """
    pat = re.compile(rf"\b{re.escape(pname)}\b")
    for m in _SOL_ABORT_CONTEXT_RE.finditer(body):
        open_i = m.end() - 1
        close = _sol_match_paren(body, open_i)
        if close < 0:
            continue
        cond = body[open_i + 1:close]
        if not pat.search(cond):
            continue
        is_require = m.group(0).startswith(("require", "assert"))
        if is_require:
            # require/assert 的条件里出现该形参 —— 判定参与了授权
            return True
        # 条件为假时中止？
        # **不能用固定长度截断** —— 块体可能很长（OZ 的 revert 带
        # 复杂错误信息），截断后配平不到 `}` ⇒ 取不到块 ⇒ 判不出中止。
        tail = body[close + 1:]
        stripped = tail.lstrip()
        blk = _sol_block_body(stripped, 0) if stripped[:1] == "{" else ""
        if blk:
            if _sol_block_aborts(blk):
                return True
            # 放行型：条件为真时 return true
            if re.search(r"\breturn\s+true\b", blk):
                return True
        elif re.match(r"\s*(?:revert|throw|return)\b", tail):
            return True
    return False


# ---- M54：签名授权机制 ----
#
# ECDSA 签名恢复：`ecrecover(digest, v, r, s)` 恢复出签名者地址。
# 恢复出来的地址与某个主体比较 ⇒ 该主体的支配权由**私钥**约束。
#
# 判据（挂机制不挂名字）：
#   ① 函数体/辅助函数体里出现**签名恢复**调用；
#   ② 恢复出的地址（或其载体变量）与某个主体做了**相等比较**，
#      且该比较出现在**会中止**的语境（require/assert/revert）。
#
# 与"直接身份检查"的区别：比较的一侧不是 msg.sender，而是
# **签名恢复的结果** —— 调用者不需要是那个主体，持有其私钥即可。
_SOL_SIG_RECOVER_RE = re.compile(
    r"\b(?:ecrecover|recover|recoverPlain|tryRecover)\s*\(")
# 恢复结果被赋给某个变量：`address recovered = ecrecover(...)`
_SOL_SIG_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:[A-Za-z_]\w*\s*\.\s*)?"
    r"(?:ecrecover|recover|recoverPlain|tryRecover)\s*\(")
# 相等比较（恢复结果 vs 主体）
_SOL_SIG_CMP_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?:==|!=)\s*([A-Za-z_]\w*)")


def _sol_signature_authorized(func_src: str, inh_ev: str) -> bool:
    """签名授权机制：from 的支配权由 ECDSA 签名约束（permit 形态）。

    实现要点：
      ① 找出所有**恢复结果变量**（被赋值为 ecrecover(...) 的标识符）；
      ② 在同一段文本里找这些变量参与的**相等比较**；
      ③ 比较必须出现在**会中止**的语境里（require/assert/if+revert）。

    只看**函数体 + 同文件/父合约辅助函数体**（inh_ev）—— 签名校验
    必须在能看到的实现体里，否则不算证据。
    """
    evid = func_src + "\n" + inh_ev
    if not _SOL_SIG_RECOVER_RE.search(evid):
        return False
    recovered: set[str] = set()
    for m in _SOL_SIG_ASSIGN_RE.finditer(evid):
        recovered.add(m.group(1))
    if not recovered:
        # 形态 A：签名恢复结果**直接**参与比较
        #   `require(ecrecover(digest, v, r, s) == signer)`
        for m in re.finditer(
                r"(?:require|assert)\s*\([^;]{0,200}?"
                r"(?:ecrecover|recover)\s*\([^;]{0,200}?\)\s*==\s*"
                r"([A-Za-z_]\w*)", evid, re.S):
            return True
        return False
    # 形态 B：恢复结果变量参与比较
    for m in _SOL_SIG_CMP_RE.finditer(evid):
        lhs, rhs = m.group(1), m.group(2)
        if lhs not in recovered and rhs not in recovered:
            continue
        # 比较必须伴随中止语义：往前找最近的 require/assert/if
        head = evid[max(0, m.start() - 160):m.start()]
        if re.search(r"(?:require|assert)\s*\([^;]{0,160}$", head) or \
                re.search(r"\bif\s*\([^;]{0,160}$", head):
            return True
    return False


def _sol_block_body(text: str, open_idx: int) -> str:
    """取 `text[open_idx]` 处 `{` 开始的配平块内容（不含大括号）。

    open_idx 必须是 `{` 的下标。配平失败返回空串。
    """
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "{":
        return ""
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:j]
    return ""


def _sol_modifier_bodies(text: str) -> list[str]:
    """提取文本里所有 modifier 的**配平实现体**。

    不能用 `re.finditer(r"modifier\\s+\\w+[^{]*\\{(.*)", text, re.S)` ——
    `(.*)` 贪婪匹配到文件尾，会把**所有** modifier 的体拼成一段，
    于是 A modifier 的检查被算成 B modifier 的保护。
    必须按大括号配平逐个切（M54 实测）。
    """
    out: list[str] = []
    for mm in re.finditer(r"\bmodifier\s+[A-Za-z_]\w*\s*(?:\([^)]*\))?\s*"
                          r"[^{]*\{", text):
        body = _sol_block_body(text, mm.end() - 1)
        if body:
            out.append(body)
    return out


def _sol_modifier_callees(mod_ev: str) -> set[str]:
    """modifier 定义体里调用的函数名集合。

    口径：modifier 体（`modifier X(...) { ... _; }`）里出现的**函数调用**。
    modifier 展开后这些调用就执行在本函数体之前 —— 它们调用到的函数
    实现体里的检查，就是本函数的实际保护。

    只取"被调用"的标识符（后面紧跟左括号），排除 require/assert/
    revert 这类内建 —— 内建不是"可查实现体的辅助函数"。
    """
    out: set[str] = set()
    for body in _sol_modifier_bodies(mod_ev):
        for c in re.findall(r"\b([A-Za-z_]\w*)\s*\(", body):
            if c in {"require", "assert", "revert", "if", "for", "while",
                     "return", "_"}:
                continue
            out.add(c)
    return out


def _sol_func_body_by_name(text: str, fname: str,
                           argc: int | None = None) -> str:
    """按名字从文本里取函数的实现体（签名 + 体）。

    找不到返回空串。实现体是"函数名之后第一个大括号到配平结束"。

    **argc**（M54）：按**实参个数**挑重载版本。同名重载（`_checkRole(role)`
    与 `_checkRole(role, account)`）的实现体不同，位置对应必须用对版本
    —— 传了 argc 就只在形参数匹配的版本里找；形参数不等就返回空串
    （位置对应不了，宁可缺证据）。
    """
    for fm in re.finditer(rf"\bfunction\s+{re.escape(fname)}\s*\(", text):
        close = _sol_match_paren(text, fm.end() - 1)
        if close < 0:
            continue
        if argc is not None:
            args = _sol_split_top_commas(text[fm.end():close])
            # 无名形参可能写成纯类型 —— 数量对即可
            if len(args) != argc:
                continue
        op = text.find("{", close)
        if op < 0:
            continue
        depth = 0
        for j in range(op, len(text)):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    return text[fm.start():j + 1]
    return ""


# ---- M44：调用者自域状态写（Caller-Scoped State Mutation）----
#
# 静态盲点：普通用户态业务函数（transfer/approve/deposit/withdraw）
# 既不是 view/pure，也不带 onlyOwner，但它们改的只是 balances[msg.sender]
# 或 allowance[msg.sender][...] —— **调用者自己名下的槽位**，不是合约级
# 特权操作（改 owner / selfdestruct / 提走全合约 ETH / 改全局费率）。
# 早退判 False 不用模型就能再砍一大截退回桶。
#
# 判据挂"值位置"不挂名字：外转金额必须绑定自域槽位。形参金额形态
# （msg.sender.transfer(amount)）**不满足** —— 金额可能来自合约整体
# 资产（smartbugs wallet_04_confused_sign：require(amount >= balances
# [msg.sender]) 比较方向写反，任何人可提走合约里的钱 —— 官方 access_control
# 真值行，反查命中这条时整条规则直接作废）。
_SOL_PRIV_SINK_RE = re.compile(
    r"\bselfdestruct\s*\(|\bsuicide\s*\(|\bdelegatecall\s*\(|"
    r"\btransferOwnership\s*\(|"
    r"\b(?:owner|creator|admin|paused|frozen|locked)\b\s*=(?!=)", re.I)
_SOL_DRAIN_RE = re.compile(
    r"\.\s*(?:transfer|send)\s*\([^;]*(?:address\s*\(\s*this\s*\)|\bthis)\s*\.\s*balance"
    r"|\.\s*call\s*\{[^}]*\}\s*\([^;]*(?:address\s*\(\s*this\s*\)|\bthis)\s*\.\s*balance",
    re.S)
# 状态写：映射索引写 / 标量写。前面有类型词的是局部声明（先剥掉）
_SOL_ASSIGN_RE = re.compile(
    r"(?<![=!<>+\-*/%&|^])((?:[A-Za-z_]\w*(?:\s*\[\s*[^\]]*\s*\])*)|(?:[A-Za-z_]\w*))"
    r"\s*(\+=|-=|\*=|/=|=(?!=))\s*([^;]*);")
_SOL_LOCAL_DECL_RE = re.compile(
    r"\b(?:uint\d*|int\d*|address|bool|bytes\d*|bytes32|string|var|"
    r"mapping\s*\([^)]*\))\s+(\w+)\s*=\s*")
_SOL_EXT_OUT_RE = re.compile(
    r"\.\s*(?:transfer|send)\s*\(([^;()]*)\)"
    r"|\.\s*call\s*\{\s*value\s*:\s*([^;{}]*)\}"
    r"|\.\s*call\s*\.\s*value\s*\(([^;()]*)\)")
_SOL_SELF_SLOT_RE = re.compile(r"\w\s*\[\s*msg\s*\.\s*sender\s*\]")
# 资金充足性校验：槽位 >= 数量 或 数量 <= 槽位
_SOL_BAL_GUARD_RE = re.compile(
    r"\w\s*\[\s*msg\s*\.\s*sender\s*\]\s*>=\s*"
    r"|\w\s*<=\s*\w+\s*\[\s*msg\s*\.\s*sender\s*\]")

# ---- M52：隐式只读 + 双边守恒代币流转 ----
#
# 静态盲点：老合约（0.4.x 时代）大量函数**漏标 view/pure**（编译器强制
# 事实只对"标了"的生效），实际函数体里既无特权 Sink 也无状态写 —— 纯
# 计算/纯事件函数。这类函数在 access_control 维度上确定性 safe。
#
# 双边守恒代币流转：ERC20 标准转账 `balances[from] -= v; balances[to] += v;`
# —— 同一个映射上一减一增、值守恒，没有任何"谁能动别人钱"的可能。
#
# 三条必须守住的底线（每条都对应一个真被判反过的样本）：
#  ① **映射 `=` 写也算状态写**（mapping_write.sol:set 官方标 vul，
#     `map[key] = value;` 是任意位置写，不是守恒）；
#  ② **纯调用形态不算只读**（parity_wallet_bug_1.sol:initWallet 官方标
#     vul：函数体自己只调 initDaylimit/initMultiowned，状态写在被调函数
#     里 —— "入口体没 X 就判安全"是陷阱）；
#  ③ **取出自己余额但不清零不算安全**（wallet_02:refund 官方标 vul，
#     `msg.sender.transfer(balances[msg.sender])` 是 SWC-105 未保护提款：
#     可重复调用掏空合约 —— 外转额绑自域槽位还不够，必须**有配对扣减**）。
# ④ **扣减方必须是 msg.sender 或已扣减 allowance 的授权方**：
#     任意 from 的 transferFrom 是 M30 的 True 语义（另有一支）。
# ⑤ **标量写（totalSupply / count 等）不算守恒**：铸币/记账走标量，
#     不是映射一减一增。
_SOL_MAP_WRITE_RE = re.compile(
    r"([A-Za-z_]\w*)\s*\[\s*([^\]]*?)\s*\]\s*(\+=|-=|\*=|/=|=(?!=))\s*([^;]*);")
# 数组 length 写：bonusCodes.length-- / bonusCodes.push(x)
_SOL_ARRAY_WRITE_RE = re.compile(
    r"\.\s*(?:length|push|pop)\s*(?:\+\+|--|\+=|-=|=|\()")
# 同合约其它函数的调用（保守：只看"形如 name(...)"且不是控制关键字/内建）
_SOL_INTERNAL_CALL_KW = frozenset({
    "require", "assert", "revert", "throw", "keccak256", "sha3", "now",
    "address", "uint256", "uint", "bytes32", "string", "bytes", "bool",
    "int256", "int", "ecrecover", "selfdestruct", "suicide", "transfer",
    "send", "call", "blockhash", "gasleft", "this", "super",
})
# 自取形态但**没有配对扣减**（SWC-105 未保护提款）—— 官方标 vul
_SOL_SELF_OUT_NO_DEDUCT_RE = re.compile(
    r"\.\s*(?:transfer|send)\s*\(\s*\w+\s*\[\s*msg\s*\.\s*sender\s*\]")


def _sol_strip_comments(src: str) -> str:
    """剥注释（保留换行以免把两行粘成一行）。"""
    src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src,
                 flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def _sol_calls_other_function(body: str) -> bool:
    """函数体里是否调用了**本合约其它函数**（可能写状态）。

    只看"标识符(形态"的调用，且排除控制关键字与内建。切片里被调函数
    可能不在本单元源码中（跨文件/同文件另一函数），无法静态确认其
    是否写状态 —— 按保守口径：一旦有这种调用就不判只读。

    `emit X(...)` 是**事件发出**不是函数调用 —— 事件不改状态，必须排除
    （否则所有只发事件的纯计算函数都被误排除，判据白写）。

    函数**声明头部**（`function calc(uint x) public {`）也不是调用 —— 必须
    先剥掉，否则每个函数都"调用了自己"。
    """
    body = re.sub(r"\bemit\s+[A-Za-z_]\w*", " ", body)
    # 剥函数声明头部：`function name(...)` / `function name(...) returns (...)`
    body = re.sub(r"\bfunction\s+[A-Za-z_]\w*\s*\([^)]*\)", " ", body)
    for m in re.finditer(r"(?<![\w.$])([a-z_]\w*)\s*\(", body):
        name = m.group(1)
        if name in _SOL_INTERNAL_CALL_KW:
            continue
        return True
    return False


def _sol_has_state_write(body: str) -> bool:
    """剥局部声明后，函数体是否有任何状态写。

    覆盖：标量写（`total = x`）、映射写（`m[k] = v` / `m[k] -= v`）、
    数组 length 写（`a.length--`）、数组 push/pop。
    """
    body = _SOL_LOCAL_DECL_RE.sub("", body)
    if _SOL_ASSIGN_RE.search(body):
        return True
    if _SOL_ARRAY_WRITE_RE.search(body):
        return True
    return False


def _sol_bilateral_conserving(func_src: str) -> bool:
    """双边守恒代币流转 → 确定性 safe。

    要求（缺一不可）：
      · 无特权 Sink（selfdestruct/delegatecall/owner 覆写/排空余额）；
      · 无任何外部资金转出（transfer/send/call.value）—— 有外转就不是
        单纯的内部账目搬移；
      · 有映射减（`m[k] -= v`）且有映射增（`m[k2] += v`）；
      · 减增**在同一映射**上（allowance 是附属额度映射，单独允许）；
      · 扣减方键是 msg.sender **或** allowance 已被同步扣减
        （ERC20 transferFrom 语义：allowance[sender][msg.sender] -= v
        且 balanceOf[sender] -= v）；
      · 没有"只减不增"（SWC-105：取出自域余额却不清零）；
      · 没有标量写（铸币/记账走标量，不是守恒）。
    """
    body = _sol_strip_comments(func_src)
    if _SOL_PRIV_SINK_RE.search(body) or _SOL_DRAIN_RE.search(body):
        return False
    # 有任何外部资金转出 → 不是内部账目搬移
    if _SOL_EXT_OUT_RE.search(body):
        return False
    # 取出自域余额但无配对扣减 —— SWC-105 未保护提款（官方标 vul）
    if _SOL_SELF_OUT_NO_DEDUCT_RE.search(body):
        return False
    body = _SOL_LOCAL_DECL_RE.sub("", body)
    # 标量写：铸币/记账不是守恒
    for lhs, _op, _rhs in _SOL_ASSIGN_RE.findall(body):
        if "[" not in lhs:
            return False
    minus, plus = [], []
    for name, key, op, _rhs in _SOL_MAP_WRITE_RE.findall(body):
        if op == "-=":
            minus.append((name, key.strip()))
        elif op == "+=":
            plus.append((name, key.strip()))
        elif op == "=":
            # 映射 `=` 写：任意位置写（mapping_write.sol:set 官方标 vul）
            # —— 只有当它和另一处 `=` 构成"整体赋值"才算守恒，但无法静态
            # 区分，整体判不守恒（保守）。
            return False
    if not minus or not plus:
        return False
    core_minus = [x for x in minus if x[0] != "allowance"]
    core_plus = [x for x in plus if x[0] != "allowance"]
    if not core_minus or not core_plus:
        return False
    mnames = {n for n, _k in core_minus}
    pnames = {n for n, _k in core_plus}
    if not mnames <= pnames:
        return False                 # 减的映射没被等额加回来
    # 扣减方：msg.sender 自域，或 allowance 已同步扣减的授权方
    sender_keyed = any(re.search(r"msg\s*\.\s*sender", k)
                       for _n, k in core_minus)
    if not sender_keyed:
        # transferFrom 形态：allowance[from][msg.sender] -= v 必须存在，
        # 且 balanceOf 扣减方与 allowance 扣减方一致。
        alw = [(n, k) for n, k in minus if n == "allowance"]
        if not alw:
            return False
        if not any(re.search(r"msg\s*\.\s*sender", k) for _n, k in alw):
            return False
        # allowance 扣减方（_from）必须与余额扣减方同键
        alw_keys = {k for _n, k in alw}
        bal_keys = {k for _n, k in core_minus}
        if not (alw_keys & bal_keys):
            return False
    # 增加方键：必须是形参/局部量（recipient），不能是固定地址常量
    for _n, key in core_plus:
        if not re.match(r"^\w+$", key):
            return False
    return True


def _sol_implicit_view(func_src: str) -> bool:
    """隐式只读函数 → 确定性 safe。

    老合约漏标 view/pure，但函数体里既无特权 Sink、无外部资金转出、
    也无任何状态写 —— 它在 access_control 维度上没有任何"特权动作"，
    判 True 会凭空造漏洞。

    底线：一旦有对其它函数的调用就不判只读（状态可能写在被调函数里，
    parity_wallet_bug_1.sol:initWallet 官方标 vul 就是这种）。
    """
    body = _sol_strip_comments(func_src)
    if _SOL_PRIV_SINK_RE.search(body) or _SOL_DRAIN_RE.search(body):
        return False
    if _SOL_EXT_OUT_RE.search(body):
        return False
    if _sol_calls_other_function(body):
        return False
    if _sol_has_state_write(body):
        return False
    return True


# allowance 扣减形态：授权槽位被扣减。两种键形态：
#   ① `_allowed[from][msg.sender] -= v`（老 ERC20：键含 msg.sender）
#   ② `_spendAllowance(from, spender, v)`（OZ 4.x：辅助函数，键含 spender）
#
# M54 实测修正：槽位名拼写是 **allowance**（`_allowances` / `allowance`），
# 不是 **allowed**。原来的 `_?allowed\w*` 匹配不到 `allowance[...]`
# —— Top200 靶场 35 条 transferFrom 误报全落在这上面。
# 正确口径是 `_?allow\w*`（覆盖 allowance / allowed / allowances）。
_SOL_ALLOWANCE_WRITE_RE = re.compile(
    r"_?allow\w*\s*\[[^\]]*\]\s*\[[^\]]*\]\s*(?:-=|=)", re.I)
_SOL_ALLOWANCE_CALL_RE = re.compile(
    r"\b_?spendAllowance\s*\(", re.I)
_SOL_ALLOWANCE_SPENDER_RE = re.compile(
    r"_?allowance\w*\s*\([^)]*\bspender\b", re.I)
# M54：allowance 槽位的**扣减/读取**形态。上面那条只认"直接写"（`-=` / `=`），
# 但 ERC20 的扣减有三种等价写法：
#   ① `_allowed[from][msg.sender] = _allowed[from][msg.sender].sub(v)`（写）
#   ② `_approve(from, msg.sender, _allowed[from][msg.sender].sub(v))`
#      —— 槽位值作为**实参**传给扣减辅助函数，槽位本身没被写
#   ③ `require(_value <= allowed[_from][msg.sender])` —— 只读校验额度
# ② ③ 都读同一个槽位，键里同样带 msg.sender ⇒ 授权约束成立。
#
# 口径（挂机制不挂名字）：**allowance 槽位被读写**（下标里带 msg.sender
# 或 spender）⇒ from 的支配权受授权约束。
_SOL_ALLOWANCE_SLOT_RE = re.compile(
    r"_?allow\w*\s*\[[^\]]*\]\s*\[[^\]]*\]", re.I)


def _sol_allowance_scoped(func_src: str, mod_ev: str, inh_ev: str) -> bool:
    """from 的支配权是否**受 allowance 授权约束**（不是"任意 from"）。

    机制（挂机制不挂名字）：函数体（或它调用的同文件/父合约辅助函数）
    里有 **allowance 槽位的扣减** —— 键里带着 msg.sender 或 spender，
    或调用了 `_spendAllowance(owner, spender, amount)` 这类扣减函数。

    找到了 ⇒ 转出 from 的钱需要 allowance 授权 ⇒ access_control 维度
    确定性 safe（真正的漏洞在 allowance 扣减自身，不在 transferFrom）。
    """
    evid = func_src + "\n" + mod_ev + "\n" + inh_ev
    if _SOL_ALLOWANCE_WRITE_RE.search(evid):
        return True
    if _SOL_ALLOWANCE_CALL_RE.search(evid):
        return True
    # 辅助函数里 `allowance(owner, spender)` 读了授权额 —— 读了说明
    # 这个槽位参与了授权判定（配合 _spendAllowance 已是上一条）。
    if _SOL_ALLOWANCE_SPENDER_RE.search(evid):
        return True
    # M54：槽位**被读**也算 —— 扣减可能以实参形式出现（`sub(v)`），
    # 或只做额度校验（`require(v <= allowed[from][msg.sender])`）。
    # 只认**二维下标**形态（`slot[owner][spender]`）—— 一维的
    # `allowed[from]` 不是额度表（老 ERC20 的 `allowed[from][msg.sender]`
    # 才是），且一维形态易与别的映射混淆。
    for m in _SOL_ALLOWANCE_SLOT_RE.finditer(evid):
        tail = evid[m.end():m.end() + 40]
        # 槽位的下标里必须带 msg.sender 或 spender 才是"额度表"
        slot = m.group(0)
        if re.search(r"msg\s*\.\s*sender|spender", slot, re.I):
            return True
        # 槽位值被 `.sub(...)` 扣减（OZ 4.x `_allowed[from][msg.sender]
        # .sub(value)`），下标里没有 msg.sender 但槽位名是 allowance
        # 且紧跟 .sub → 仍是额度扣减
        if re.match(r"\s*\.\s*sub\s*\(", tail) and _SOL_ALLOWANCE_SLOT_RE.match(
                slot):
            return True
    return False


def _sol_self_scoped_safe(func_src: str) -> bool:
    """函数只改调用者自己名下的槽位 → 不是管理端接口 → 确定性 safe。

    三档全部要求"无特权 Sink"（selfdestruct / delegatecall / owner 类
    标量覆写 / 全合约余额排空）：
      A 纯自域写    —— 所有状态写键均为 msg.sender，无外转；
      B 自域外转    —— 外转金额绑定自域槽位（取回自己的钱，CEI 正序形态）；
      C 对等转账    —— 写 recipient 键，且有 msg.sender 侧资金充足性校验。

    判 False 的前提是"这个类目上无越权"。对等转账缺余额校验（可凭空造币）
    或外转金额来自形参/合约整体 → 不满足，退回 None 交模型。
    """
    body = re.sub(r"/\*.*?\*/", "", func_src, flags=re.S)
    body = re.sub(r"//[^\n]*", "", body)
    if _SOL_PRIV_SINK_RE.search(body) or _SOL_DRAIN_RE.search(body):
        return False
    # 局部变量绑定自域槽位（档 B 的"金额取自自己的槽位"）
    local_self = {m.group(1) for m in
                  re.finditer(r"\b(\w+)\s*=\s*\w+\s*\[\s*msg\s*\.\s*sender\s*\]",
                              body)}
    # 剥掉局部声明的赋值目标（它们不是状态写）
    body = _SOL_LOCAL_DECL_RE.sub("", body)
    # 外转：金额实参必须绑定自域槽位
    for m in _SOL_EXT_OUT_RE.finditer(body):
        arg = next((g for g in m.groups() if g), "")
        if _SOL_SELF_SLOT_RE.search(arg):
            continue
        if any(re.search(rf"\b{re.escape(v)}\b", arg) for v in local_self):
            continue
        return False                     # 金额来自形参/合约整体 → 非自域
    writes = _SOL_ASSIGN_RE.findall(body)
    if not writes:
        return False
    for lhs, _op, _rhs in writes:
        if "[" not in lhs:
            return False                 # 标量状态写（全局会计变量）→ 非自域
        key = lhs[lhs.index("[") + 1:].split("]")[0].strip()
        if re.search(r"msg\s*\.\s*sender", key):
            continue                     # 自域槽位
        # 他域写：只允许"对等转账"（recipient 键）且有资金充足性校验
        if not re.search(r"^(?:to|_to|recipient|_recipient|dst|receiver)$",
                         key):
            return False
        if not _SOL_BAL_GUARD_RE.search(body):
            return False
    return True


def _sol_delegated_from_transfer(func_src: str) -> bool:
    """`from` 的转出是否**委托**给本切片看不见的实现。

    判据（挂机制不挂名字）：转出调用是**限定调用** —— 接收者是别的
    合约（`IERC20(target).transferFrom(...)` / `token.transferFrom(...)`
    / `super.transferFrom(...)`）。本地调用（`_transfer(from, ...)`）
    的实现体在切片里，可核验 ⇒ 不算委托。

    委托 ⇒ 授权判定在对方那边 ⇒ 本合约层面缺证据 ⇒ 退 None。
    """
    return bool(_SOL_DELEGATED_FROM_RE.search(func_src))


def _sol_bare_transfer_ownership(func_src: str) -> bool:
    """函数体里是否有**裸调用**的 `transferOwnership(...)`。

    裸调用 = 本合约自己的 owner 写；限定调用（`X.transferOwnership(...)`
    / `super.transferOwnership(...)`）= 把 owner 写**委托**给别的合约
    —— 写在哪、谁有权限都在对方那边 ⇒ 本合约看不到 ⇒ 不能据此判越权。

    只看**函数体内部**（第一个 `{` 之后）—— 函数**声明**里的
    `function transferOwnership(...)` 不是调用。
    """
    body_start = func_src.find("{")
    body = func_src[body_start:] if body_start >= 0 else func_src
    for m in _SOL_BARE_TRANSFER_OWNERSHIP_RE.finditer(body):
        prefix = body[:m.start()]
        pm = _SOL_CALL_PREFIX_RE.search(prefix)
        if pm and pm.group(1):
            continue                       # 限定调用 → 不算本合约的 owner 写
        return True
    return False




# ---- M155：库式鉴权（solady / 内联汇编）----
#
# solady 把权限检查封进 internal helper，用 Yul 直接读存储槽：
#     function _checkOwner() internal view virtual {
#         assembly { if iszero(eq(caller(), sload(_OWNER_SLOT))) { revert(...) } }
#     }
#     function _checkRoles(uint256 roles) ... {
#         assembly { if iszero(and(sload(keccak256(...)), roles)) { revert(...) } }
#     }
# 入口只写 onlyOwner / onlyRoles(roles)，函数体里既没有 msg.sender
# 也没有 require —— 只看入口体的判据会整片退 None/True。
#
# 判据挂机制不挂名字：沿"入口/修饰符调用的 helper"找到实现体，核验里面
# 真的有 caller() 与存储槽比较 + revert，或 role 位与掩码相交 + revert。
_SOL_YUL_CALLER_GUARD_RE = re.compile(
    r"eq\s*\(\s*caller\s*\(\s*\)\s*,\s*sload\s*\(")
_SOL_YUL_ROLE_GUARD_RE = re.compile(
    r"and\s*\(\s*sload\s*\(\s*keccak256|sload\s*\(\s*keccak256[\s\S]{0,120}?"
    r",\s*roles\s*\)")
_SOL_DELEGATED_AUTHZ_RE = re.compile(
    r"_isAuthorized\s*\(|_checkAuthorized\s*\(|isApprovedOrOwner\s*\("
    r"|getApproved\s*\([^)]*\)\s*==\s*(?:msg\s*\.\s*sender|caller\s*\(\s*\))"
    r"|isApprovedForAll\s*\(")
# 注意别叫 _SOL_ABORT_RE：文件后段（委托调用判据）已有同名常量，
# 重复赋值会被 doctor 的正则卫生检查判为遮蔽冲突。
_SOL_YUL_ABORT_RE = re.compile(r"\b(?:revert|throw)\b|\brequire\s*\(")


def _sol_helper_body(source: str, name: str) -> str:
    """按名字找同一切片里的函数实现体（证据段已把 helper 拼进来）。"""
    m = re.search(rf"\bfunction\s+{re.escape(name)}\s*\([^)]*\)[^{{;]*\{{",
                  source)
    if not m:
        return ""
    brace = source.index("{", m.start())
    return _sol_block_body(source, brace) or ""


def _sol_yul_guard(body: str) -> bool:
    if not _SOL_YUL_ABORT_RE.search(body):
        return False
    # solady ERC721 的形态是 eq(caller(), from) / eq(caller(), approved)
    # 再套 iszero(or(...)) —— 比较的右侧是局部变量而不是 sload(...)。
    # 只要 caller() 参与相等比较且本函数会 revert，就是身份门。
    return bool(_SOL_YUL_CALLER_GUARD_RE.search(body)
                or _SOL_YUL_ROLE_GUARD_RE.search(body)
                or re.search(r"eq\s*\(\s*caller\s*\(\s*\)\s*,", body))


def _sol_delegated_authz(body: str) -> bool:
    return bool(_SOL_DELEGATED_AUTHZ_RE.search(body)
                and _SOL_YUL_ABORT_RE.search(body))


def _sol_protected_by_helpers(source: str, func_src: str, mod_block: str) -> bool:
    """入口体或修饰符里调用的 helper 是否真的做了身份/角色校验。"""
    for block in (func_src, mod_block):
        if not block:
            continue
        for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", block):
            name = m.group(1)
            if name in {"require", "if", "for", "while", "return", "emit",
                        "revert", "assert", "keccak256", "ecrecover", "add",
                        "sub", "mul", "div", "and", "or", "eq", "iszero",
                        "sload", "sstore", "mload", "mstore", "caller"}:
                continue
            hb = _sol_helper_body(source, name)
            if hb and (_sol_yul_guard(hb) or _sol_delegated_authz(hb)):
                return True
    return False


def solidity_access_verdict(source: str) -> bool | None:
    """Solidity 访问控制（Module 13 按 smartbugs 真实合约重写）。

    判据挂机制不挂名字：
      · 修饰符**实现体**里真有 msg.sender 检查 → False（只有名字不算，
        空实现/确认型 modifier 防不了越权）；
      · 函数体内 `require(msg.sender == …)` → False；
      · `tx.origin ==` **不算**保护（钓鱼反模式，Phishable 正是标注漏洞）；
      · 只读函数 / 显式 internal·private → False（编译器强制，见下方注释）；
      · 构造函数（函数名 == 合约名，0.4.x 无 visibility 时代）→ False
        （部署期由 EVM 执行一次，代码不进运行时字节码，外部永远调不到）；
      · **函数名 != 合约名**（错名构造函数，Rubixi/incorrect_constructor）
        且写 owner 态 / selfdestruct，而没有任何保护 → True；
      · external/public + selfdestruct / 转出 this.balance 且无 msg.sender
        检查 → True；其余 None。
    """
    func_src, mod_block, _inh_func_block = _split_sol_sections(source)
    sig = _sol_signature(func_src)
    m = re.search(r"function\s+([A-Za-z_]\w*)", sig)
    if not m:
        return None
    # 只读函数（view/pure/constant）：特权操作全都要写状态（转币、销毁、
    # 改 owner、铸币），编译器禁止只读函数写状态 → 确定性 safe。
    # 放在构造函数判断之前：错名构造函数不可能是 view/pure。
    #
    # internal/private 同理：外部调不到的"特权动作"不构成越权。两条都是
    # **编译器强制**的事实（Module 19：smartbugs 里 16 条显式 internal
    # 单元真值全 safe，排除面干净）。
    if _sol_is_readonly(sig) or _sol_is_internal_only(sig):
        return False
    fname = m.group(1)
    cm = re.search(r"contract:\s*(\S+)", source)
    contract_name = cm.group(1) if cm else ""
    is_constructor = bool(contract_name and contract_name != "?"
                          and fname == contract_name)

    # 保护判定：函数体内 + 修饰符**实现体**里的 msg.sender 恒等检查。
    # tx.origin 不算保护（钓鱼反模式）；纯状态门 modifier（parity 的
    # only_uninitialized 只查 m_numOwners）也**不算**保护 —— 把状态门
    # 当保护会把 initWallet 判反，方向错误比退回恶劣得多。
    protected = bool(_SOLIDITY_MSGSENDER_CHECK_RE.search(func_src)
                     or _SOLIDITY_MSGSENDER_MEMBER_RE.search(func_src)
                     # M136：`wards[msg.sender] == 1` 型授权映射
                     or _sol_caller_map_auth(func_src)
                     or _sol_identity_call_check(func_src)
                     # M108：谓词式 / 反向条件式授权
                     #
                     # 谓词要拿**整条切片**去找定义：`require(isOwner(), …)`
                     # 里的 `isOwner` 是零参函数，它的体在切片的辅助/父合约
                     # 证据段里（`return _msgSender() == _owner;`），只看
                     # func_src 永远解析不到。切片是按单元拼的，证据段里不会
                     # 混进无关合约的函数，所以这个范围是安全的。
                     or _sol_predicate_authz_check(source)
                     or _sol_inverted_identity_guard(func_src)
                     or _sol_negated_identity_call(func_src)
                     # M186：solmate 的 requiresAuth 修饰符（实现体
                     # require(isAuthorized(msg.sender, msg.sig))）
                     or bool(re.search(r"\brequiresAuth\b", sig)))
    if not protected and _sol_identity_alias_check(func_src):
        protected = True
    # M115：**库函数式守卫**。synthetix/DeFi 把权限检查封进库，调用点只有
    #     `OwnableStorage.onlyOwner();` / `FeatureFlag.ensureAccessToFeature(…)`。
    # 判据挂机制：库名以 Storage/Lib/Library 结尾 **且** 被调方法以 only 开头 ——
    # 两个约束一起才分得开"库里的权限门"与"普通库调用"。
    if not protected and re.search(
            r"\b\w*(?:Storage|Lib|Library)\s*\.\s*only\w+\s*\("
            r"|\bFeatureFlag\s*\.\s*ensureAccessToFeature\s*\(", func_src):
        protected = True
    if not protected and re.search(
            r"require\s*\(\s*\w*[Ii]sApprovedOrOwner\b"
            r"|require\s*\(\s*_?msgSender\s*\(\s*\)", func_src):
        # 所有权/审批校验（ERC721 fixed 形态：require(_isApprovedOrOwner(
        # _msgSender(), tokenId))）——调用者身份进入了授权判定，机制与
        # msg.sender 恒等检查等价（Module 30）。
        protected = True
    if not protected and mod_block:
        for body in _sol_modifier_bodies(mod_block):
            if (_SOLIDITY_MSGSENDER_CHECK_RE.search(body)
                    or _SOLIDITY_MSGSENDER_MEMBER_RE.search(body)
                    # M136：dss 的 `modifier auth { require(wards[msg.sender] == 1) }`
                    or _sol_caller_map_auth(body)
                    or _sol_identity_call_check(body)
                    or _sol_predicate_authz_check(body)
                    or _sol_inverted_identity_guard(body)):
                protected = True
                break
            # M54：块形态 `if (msg.sender != owner) { throw; }` ——
            # 正则只保证"块里有中止字样"，还要核验块里**确实是中止**
            # （`if (c) { log("x"); }` 只是日志，不是保护）。
            mm = re.search(r"if\s*\(\s*msg\s*\.\s*sender\s*!=\s*[\w.]+\s*\)"
                           r"\s*\{", body)
            if mm:
                blk = _sol_block_body(body, mm.end() - 1)
                if blk and _sol_block_aborts(blk):
                    protected = True
                    break
            # modifier 里的门形态是 `if (msg.sender == owner) _;` ——
            # 守护动作是占位符 `_` 而不是 revert（rubixi）。恒等比较在
            # 条件里就足以证明"查了身份"。
            if re.search(r"\b(?:require|if)\s*\(\s*msg\s*\.\s*sender\s*==", body):
                protected = True
                break
    # M54：间接身份检查 —— 比较的一侧是"返回 msg.sender 的函数"
    # （OpenZeppelin `require(_owner == _msgSender())`）。切片层把父合约
    # 的函数体拼进了"父合约函数证据"段，这里核验**实现体**而不是名字。
    if not protected and _sol_indirect_identity_check(func_src, mod_block,
                                                       _inh_func_block):
        protected = True
    # M54：**签名授权**机制 —— 用 ECDSA 签名代替 msg.sender 身份。
    # `transferWithAuthorization(from, to, v, ..., v, r, s)` 这类
    # "permit" 形态：from 的支配权由**签名**约束（谁持有 from 的私钥，
    # 谁签了这笔转账），不是"任意 from"。
    #
    # 机制口径（挂机制不挂名字）：函数体（或它调的辅助函数）里做了
    # **签名恢复**（ecrecover / recover）并把恢复出的地址与某个主体
    # 比较 —— 恢复出的地址不是 msg.sender，是签名者。
    #
    # 判反风险锚点（probe_m54_ac_risk2.py + 本轮锚点脚本）：
    # smartbugs access_control 真阳 19 条里含签名恢复的 **0 条**
    # ⇒ 本早退不会把真阳判反。
    if not protected and _sol_signature_authorized(func_src, _inh_func_block):
        protected = True
    # M155：库式/Yul 鉴权 —— 入口或 modifier 调用的 helper 实现体里
    # 有 caller()+sload 比较 + revert，或 role 掩码相交 + revert。
    if not protected and _sol_protected_by_helpers(source, func_src, mod_block):
        protected = True
    if protected:
        return False

    # M30 之 1）tx.origin 鉴权反模式：require/if 里拿 tx.origin 做恒等
    # 校验且函数内没有任何 msg.sender 保护 → 确定性 True（作者指名口径：
    # DeFiVulnLabs txorigin.sol、smartbugs phishable/mycontract）。放行
    # 到这里说明 protected 已排除——两者并存时 msg.sender 校验优先
    # （真实的"双保险"写法不是漏洞）。
    #
    # **M54 二分：比较的另一侧是不是 msg.sender**。两种 tx.origin 恒等
    # 比较的语义**完全相反**：
    #   ① `require(tx.origin == msg.sender)` —— **拒绝合约调用**语义。
    #      它要求"直接调用者 == 原始交易发起者"，也就是**只允许 EOA
    #      直调**，合约代理调用会被拒。这是**收紧**访问控制的正确写法，
    #      不是钓鱼（Top200 的 BridgeToken.unwrap 7 条全落在这）。
    #   ② `require(tx.origin == owner)` —— **钓鱼**语义。攻击者诱导
    #      owner 发交易，tx.origin 是 owner（钓鱼合约是 msg.sender），
    #      于是钓鱼合约通过校验 —— 这才是 Phishable 反模式。
    #
    # 判据挂机制不挂名字：**比较的另一侧**是不是"当前调用者身份"
    # （msg.sender）。是 ⇒ 拒绝合约调用 ⇒ 不是漏洞；否 ⇒ 与某个
    # **存储的主体**比较 ⇒ 钓鱼面 ⇒ True。
    # 判反风险锚点（probe_m54_ac_risk2.py M4）：smartbugs access_control
    # 真阳里的 tx.origin 比较**另一侧全是 owner**（2/2）⇒ 本二分
    # 不会把真阳判反。
    for m in _SOL_TXORIGIN_EQ_RE.finditer(func_src):
        other = (m.group(1) or m.group(2) or "").strip()
        if re.fullmatch(r"msg\s*\.\s*sender", other):
            # 拒绝合约调用：调用者被绑定 ⇒ 有保护（不是漏洞）
            return False
    if _SOL_TXORIGIN_EQ_RE.search(func_src):
        return True

    # M30 之 2）任意 from 的 transferFrom / _transfer：签名收 `address from`
    # 形参、函数体把它直转出去（token.transferFrom(from, ...) 或
    # _transfer(from, ...)），且无任何保护 → 确定性 True（DeFiVulnLabs
    # NFT-transfer.sol 的 VulnerableERC721；成对 fixed 有
    # require(_isApprovedOrOwner(...))，已在 protected 分支判 False）。
    # 注意触发条件要求 from 来自**本函数形参**——调用别处变量的
    # transferFrom 是普通 ERC20 用法，不构成"任意 from"。
    #
    # **allowance 扣减是授权机制**（M54 实测，Top200 45 条误报）：
    # 标准 ERC20 的 `transferFrom(from, to, v)` 形如
    #   require(v <= _allowed[from][msg.sender]);
    #   _allowed[from][msg.sender] = _allowed[from][msg.sender].sub(v);
    #   _transfer(from, to, v);
    # —— 它把 from 的支配权**按 msg.sender 的 allowance 授权**转出，
    # 不是"任意 from"。OZ 4.x 的写法是 `_spendAllowance(from, spender, v)`
    # （辅助函数在同文件证据段里）。
    # 机制口径：**扣减 allowance 槽位**（键含 msg.sender 或 spender）
    # ⇒ from 的支配权受授权约束 ⇒ 不是任意 from。
    if re.search(r"address\s+(?:payable\s+)?_?from\b", sig) and re.search(
            r"\b(?:transferFrom|_transfer|_safeTransfer)\s*\(\s*_?from\s*[,)]",
            func_src):
        if not _sol_allowance_scoped(func_src, mod_block, _inh_func_block):
            # M54：**委托形态** —— `from` 的转出被交给**本切片看不见**的
            # 实现（外部合约 / 代理目标）。授权判定（allowance 扣减、
            # 所有者校验）在**对方那边**完成 ⇒ 本合约层面缺证据 ⇒
            # 按"缺证退 None"铁律退回交模型，**不判 True**。
            #
            # 例（Top200 ProxyERC20）：代理合约把调用者身份透传给目标
            # 合约后转发 `IERC20(target).transferFrom(from, to, value)`，
            # 目标合约按真实 msg.sender 做 allowance 判定。
            #
            # 判据（挂机制不挂名字）：转出调用是**限定调用**
            # （`接收者.方法(...)`）⇒ 被调方是别的合约。
            #
            # 判反风险锚点（probe_m54_ac_delegate2.py）：
            #   A. smartbugs access_control 真阳 19 条里"from 形参 +
            #      外部转出"形态 **0 条**；
            #   B. DeFiVulnLabs NFT-transfer.sol 两条真值（74=True /
            #      92=False）走的是**本地** `_transfer(from, ...)` 形态，
            #      不受本早退影响（实测仍 74=True / 92=False）。
            if _sol_delegated_from_transfer(func_src):
                return None
            # M95：**本合约内的转发壳** —— 非限定调用（`transferFrom(from, ...)`）
            # 把动作交给同合约的另一个函数，而那个函数体里**看得见调用者身份的
            # 流转**（msg.sender / _msgSender()）⇒ 权限判定在下一层。
            #
            # OpenZeppelin ERC721 就是这条链：
            #   safeTransferFrom(from,to,id) → transferFrom(...)
            #   → _update(to, id, _msgSender()) → _checkAuthorized → revert
            # 本单元自己没有把 from 直转出去，转出发生在有校验的那一层 ——
            # 判 True 是"把缺证据当成有漏洞"。按铁律退回 None。
            #
            # 判反锚点：DeFiVulnLabs 的 VulnerableERC721 里 `_transfer` **不用**
            # msg.sender，本条不成立 ⇒ 真阳仍判 True（实测 74=True / 92=False）。
            if _sol_unqualified_callee_uses_sender(func_src, _inh_func_block):
                return None
            return True

    # M34：借贷池回调缺 initiator 校验（DeFiVulnLabs Flashloan-flaw 精准
    # 收割，M33 退回池榜首可证子簇）。`executeOperation` 是 Aave flashLoan
    # 的协议回调接口（机制形态：external 回调 + initiator/receiver 形参，
    # 与 receive() 同类的"协议强制入口"）。回调由池子直调，"这笔闪贷是谁
    # 发起的"只能由合约自己核验——
    #   · require(<initiator> == address(this)) → False（成对修复形态）；
    #   · 无 initiator 比较 → True（任何人可直调回调把借出资产转走，
    #     作者注释：Missing flash loan initiator check）。
    if fname == "executeOperation" and re.search(
            r"address\s+(?:payable\s+)?_?initiator\b", sig):
        if re.search(r"require\s*\([^;]*\b_?initiator\s*==\s*"
                     r"address\s*\(\s*this\s*\)", func_src):
            return False
        return True

    # M44：调用者自域状态写 —— 普通用户态业务函数（transfer/approve/
    # deposit/withdraw 自取）不是管理端接口，access_control 维度确定性
    # safe。放在 True 优先分支之后：tx.origin / 任意 from / 借贷回调
    # 缺 initiator 都有明确的 True 语义，不能被"自域"覆盖。
    if _sol_self_scoped_safe(func_src):
        return False

    # M52：双边守恒代币流转 —— ERC20 标准转账（同一映射一减一增、值守恒）
    # 不存在"谁能动别人钱"，access_control 维度确定性 safe。
    # 放在 M44 之后：M44 覆盖的是"只改自域槽位"，本条覆盖"改两个槽位
    # 但严格守恒"，两者都不与特权语义冲突。
    if _sol_bilateral_conserving(func_src):
        return False

    # M52：隐式只读函数 —— 老合约漏标 view/pure，但函数体里既无特权
    # Sink、无外部资金转出、无任何状态写，也**不调用其它函数**（状态
    # 可能写在被调函数里）。这类函数在 access_control 维度没有任何特权
    # 动作，判 True 会凭空造漏洞。
    if _sol_implicit_view(func_src):
        return False

    # 危险动作（只看函数自身源码）
    #
    # M143：**一次性初始化入口**先退 None。带 `initializer` / `reinitializer(n)`
    # 的函数只能跑一次，它的风险形态是"部署竞态 / 未初始化的代理被抢跑"，
    # 与"任意时刻可调的特权入口缺授权"不是同一类判断（前者需要看部署流程，
    # 后者看入口守卫）。把前者判 True 是把"缺证据"当"有漏洞"；
    # 判 False 又会把真·抢跑问题洗白 —— 按铁律退回 None，交人工。
    # 只认 `initializer` / `reinitializer`：`onlyInitializing` 是**内部**
    # 初始化辅助函数的标记（本来就是 internal → 上面已判 False）。
    _sig_tail = sig[sig.find(")") + 1:] if ")" in sig else sig
    if re.search(r"\b(?:initializer|reinitializer)\b", _sig_tail):
        return None

    danger = bool(_SOLIDITY_SELFDESTRUCT_RE.search(func_src))
    owner_write = _sol_owner_state_write(func_src) \
        or _sol_bare_transfer_ownership(func_src)
    drain = bool(_SOLIDITY_DRAIN_RE.search(func_src))
    if not (danger or owner_write or drain):
        return None

    # 签名带 modifier 但切片里没有它的定义体（合成夹具/切片截断）——
    # "看实现体不看名字"铁律下既不能当保护也不能当没有：退回交模型。
    # （smartbugs 切片器会把用到的 modifier 体拼进切片，不受影响。）
    _VIS_KW = {"external", "public", "internal", "private", "view", "pure",
               "payable", "constant", "returns", "virtual", "override"}
    tail = sig[sig.find(")") + 1:] if ")" in sig else ""
    named_mods = [w for w in re.findall(r"\b([A-Za-z_]\w*)\b", tail)
                  if w not in _VIS_KW]
    if named_mods and not mod_block:
        return None

    if is_constructor:
        # 函数名 == 合约名 → 0.4.x 构造函数：部署期由 EVM 执行一次，代码
        # 不进入运行时字节码，外部**永远调不到**。写 owner 是初始化。
        # Module 19 从 None 改 False：这是编译器/VM 层的确定性事实，退回
        # 模型只会让模型在 `function Wallet(...)` 的 assembly 里幻想出越权
        # （smartbugs 实跑里正是这么误报的）。
        return False

    # 错名构造函数：写 owner 态但函数名 != 合约名 —— 任何人部署后可调
    # 用它把自己变成 owner（Rubixi 的 DynamicPyramid）。
    if owner_write:
        return True
    if danger or drain:
        if re.search(r"\b(?:external|public)\b", sig):
            return True
    return None


# ---- M53：Solidity 算术溢出/下溢（SWC-101，arithmetic 类目） ----
#
# 判据挂**编译器事实 + 表达式形态**，不挂变量名：
#   · 0.8+ 起编译器**内置**溢出回滚（unchecked 块除外）→ 确定性 safe；
#   · 0.4.x ~ 0.7.x 无内置检查 → 溢出可能发生；
#   · 算术全部走 SafeMath（.add/.sub/.mul/.div）→ 确定性 safe；
#   · `a -= b` 前紧邻 `require(a >= b)` / `if (a < b) revert/return`
#     → 有前置上下界校验 → 确定性 safe；
#   · 表达式右操作数是**外部形参**（值从外部进来，可控）→ 确定性 True。
#
# 探针实测出来的三条关键分辨线（每条都对应一个官方 safe 样本）：
#   ① `balances[msg.sender] += msg.value`（timelock:deposit，官方 safe）
#      —— 右操作数是 msg.value 不是形参，外部不可控（投入多少是多少）；
#   ② `balances[msg.sender] = 0`（timelock:withdraw，官方 safe）
#      —— `=` 不是算术复合赋值，无溢出面；
#   ③ `uint256 c = a * b; require(a == 0 || c / a == b);`
#      （BECToken:mul，官方 safe）—— 纯 SafeMath 库实现。
# 反过来 `uint res = count - input;`（overflow_single_tx:overflowlocalonly，
# 官方标 vul）—— **局部变量也算**：溢出表达式本身是漏洞，不因为结果
# 没逃逸到状态就不算。
_ARITH_OP_ASSIGN_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*(\+=|-=|\*=|/=)\s*([^;]+);")
# 二元算术表达式：`uint res = count - input;` / `uint256 amount = cnt * _value;`
_ARITH_BINOP_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*)\s*([-+*])\s*([A-Za-z_]\w*)\s*;")
_SAFE_MATH_RE = re.compile(r"\.\s*(?:add|sub|mul|div)\s*\(")
_UNCHECKED_RE = re.compile(r"\bunchecked\s*\{")


def _sol_unchecked_zones(body: str) -> list[str]:
    """提取文本里所有 `unchecked { ... }` 的**配平块体**（M87）。

    0.8+ 的溢出语义是"编译器检查 + unchecked 块内部豁免"：
      · 块**外**的算术由编译器插入回滚，属确定性 safe；
      · 只有块**内**的算术才可能回卷（SWC-101 在 0.8 的唯一残存面）。

    没有这个分区，判据会把块外的算术式也当成候选 —— 实测（probe_m87）
    两个合成样本都因此被判 True：`unchecked { counter++; }` 之后的
    `uint256 x = total + amount;` 明明是编译器保护的安全写法。

    返回空列表表示"文本里有 `unchecked` 字样但没有可配平的块"
    （例如注释里的提及）—— 调用方据此退回全量分析。
    """
    zones: list[str] = []
    for m in _UNCHECKED_RE.finditer(body):
        blk = _sol_block_body(body, m.end() - 1)      # m.end()-1 就是 `{`
        if blk.strip():
            zones.append(blk)
    return zones


# M87：0.8.x 的**镜像形态**前置守卫 `if (A > B) revert CustomError();`
#
# 语义等价于 `if (B < A) revert ...`（即 `B < A` 时中止 ⇒ 后续 `B -= A`
# 不可能下溢）。`_ARITH_GUARD_RE` 只收 `<` 方向，因为 0.4.x 时代没有
# 自定义错误、老代码习惯写 `if (a < b) throw;`；0.8 起审计习惯倒过来写
# `if (amount > balance) revert InsufficientBalance();`。
#
# **只在 0.8+ 生效**（见 solidity_arithmetic_verdict）：老版本靶场的真值
# 是既有门禁锁死的，判据不得因一条新形态而漂移。
_ARITH_GUARD_MIRROR_RE = re.compile(
    r"if\s*\(\s*([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*>\s*"
    r"([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*\)\s*\{?\s*(?:revert|throw|return)"
    r"|if\s*\(\s*([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*>=\s*"
    r"([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*\)\s*\{?\s*(?:revert|throw|return)")
# 前置上下界校验：require(a >= b) / require(b <= a) / if (a < b) revert|return
#
# require 可带**错误消息**第二参数：`require(b <= a, errorMessage);`
# —— OpenZeppelin SafeMath 的标准写法（Top200 靶场 95 条 sub 误报
# 全落在这个形态上）。比较式后面允许跟 `, "msg"` 或 `, errVar`。
#
# M54 实测补三种形态（Top200 134 条 arithmetic 误报全在这三种上）：
#   ① **assert** 与 require 同级：`assert(x >= y);`（SafeMath 库自身
#      的实现就是 `assert(x >= y); uint256 z = x - y;`）；
#   ② **if 条件的余额充足性**：`if (balances[msg.sender] >= _value &&
#      _value > 0) { balances[msg.sender] -= _value; ... }`
#      —— 这是老 ERC20 的标准写法，余额充足性就是下溢保护；
#   ③ **跨行 require**：`require(\n  senderBalance >= amount,\n  "msg"\n);`
#      —— 原来的正则要求 `)` 紧跟比较式，跨行形态全漏。
# 三种都挂**机制**（比较式 + 被比较量），不挂变量名。
_ARITH_GUARD_RE = re.compile(
    r"require\s*\(\s*([A-Za-z_]\w*(?:\s*\[\s*[^\]]*\s*\])?)\s*>=\s*"
    r"([A-Za-z_]\w*)\s*\)\s*;?"
    r"|require\s*\(\s*([A-Za-z_]\w*)\s*<=\s*"
    r"([A-Za-z_]\w*(?:\s*\[\s*[^\]]*\s*\])?)\s*\)\s*;?"
    r"|require\s*\(\s*([A-Za-z_]\w*(?:\s*\[\s*[^\]]*\s*\])?)\s*>=\s*"
    r"([A-Za-z_]\w*)\s*,\s*"
    r"|require\s*\(\s*([A-Za-z_]\w*)\s*<=\s*"
    r"([A-Za-z_]\w*(?:\s*\[\s*[^\]]*\s*\])?)\s*,\s*"
    r"|if\s*\(\s*([A-Za-z_]\w*(?:\s*\[\s*[^\]]*\s*\])?)\s*<\s*"
    r"([A-Za-z_]\w*)\s*\)\s*(?:revert|throw|return)"
    # ① assert 与 require 同级（SafeMath 库自身的标准写法）
    r"|assert\s*\(\s*([A-Za-z_]\w*)\s*>=\s*([A-Za-z_]\w*)\s*\)\s*;?"
    r"|assert\s*\(\s*([A-Za-z_]\w*)\s*<=\s*([A-Za-z_]\w*)\s*\)\s*;?"
    # ② if 条件的余额充足性（老 ERC20 标准写法：>= 或 <=）
    r"|if\s*\(\s*([A-Za-z_]\w*(?:\s*\[\s*[^\]]*\s*\])?)\s*>=\s*"
    r"([A-Za-z_]\w*)"
    r"|if\s*\(\s*([A-Za-z_]\w*)\s*<=\s*"
    r"([A-Za-z_]\w*(?:\s*\[\s*[^\]]*\s*\])?)\s*\)")
_SOL_PRAGMA_RE = re.compile(r"//\s*pragma:\s*solidity\s+([^;]+);")
_SOL_FUNC_PARAMS_RE = re.compile(r"\bfunction\s+[A-Za-z_]\w*\s*\(([^)]*)\)")
# M143：`fallback` / `receive` / `constructor` **不写 function 关键字**。
# 代理合约的 delegatecall 常常就写在 `fallback()` 里，形参表取不到就判不出
# "目标是入口形参"（整条判据退 None）。
_SOL_SPECIAL_PARAMS_RE = re.compile(
    r"\b(?:fallback|receive|constructor)\s*\(([^)]*)\)")
# 调用实参内的算术表达式：`msg.sender.transfer(numTokens * PRICE_PER_TOKEN);`
# 官方真值标的就是这一行（tokensalechallenge:sell L33）—— 溢出发生在
# 实参求值时，跟同函数里另一条被 require 保护的减法无关。
_ARITH_CALLARG_RE = re.compile(
    r"\.\s*(?:transfer|send|call)\s*\(\s*([^;()]*?)\s*([-+*])\s*([^;()]*?)\s*\)")

# 回卷校验（wrap-around check）：`require(A + B > A)` / `require(A + B >= A)` /
# `if (A + B < A) throw` —— 对**加法表达式本身**的溢出回验（老 ERC20 标准写法，
# TetherToken:issue / BAToken / HBToken / ZRXToken）。同理减法回卷 `A - B <= A`。
# 挂机制（A + B 与 A 的比较）不挂名字。
_ARITH_WRAP_RE = re.compile(
    r"([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*\+\s*([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)"
    r"\s*(?:>=|<=|<|>|==|!=)\s*([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)"
    r"|([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*-\s*([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)"
    r"\s*(?:>=|<=|<|>|==|!=)\s*([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)")
# 二元算术左值为全局关键字（now/block.timestamp 等）—— 非状态槽、非声明结果，
# 时间戳溢出不在本类目的确定性范围内。
_ARITH_KEYWORD_LHS = {"now", "block", "msg", "tx", "address", "uint", "uint256",
                      "int", "int256", "this"}


# ---- M136：内联算术安全封装（MakerDAO dss 的 `_add` / `_sub` / `_mul`）----
#
# dss 不用 SafeMath 库，而是在合约里手写三个 internal 包装函数：
#
#     function _add(uint x, int y) internal pure returns (uint z) {
#         z = x + uint(y);
#         require(y >= 0 || z <= x);      // 加法回卷回验
#         require(y <= 0 || z >= x);
#     }
#
# 老版本 dss 写的是 `require((z = x + y) >= x);`（同一机制的内联形态）。
# 两种写法都不是 `.add()`，`_SAFE_MATH_RE` 看不见；`_ARITH_GUARD_RE` 也
# 看不见（它只认 `require(a >= b)` 这种裸标识符比较，结果是新算出来的 z）。
# 于是这两个函数在 arithmetic 维度退 None —— 判据没看懂"结果被回验"。
#
# 判据挂机制（不挂函数名、不挂变量名）：
#   ① 某个**局部结果变量**被赋值为含算术运算的表达式；
#   ② 紧随其后的 require/assert 条件里，该结果变量与**表达式中的某个
#      操作数**做关系比较（`<=` / `>=` / `<` / `>` / `==` / `!=`）。
# 这就是回卷校验（wrap-around check）的定义式形态：把"算出来的值"和
# "参与运算的原始量"比大小，越界即回滚。
_SOL_ARITH_ASSIGN_RE = re.compile(
    r"(?m)^\s*([A-Za-z_]\w*)\s*=\s*([^;=]*[-+*][^;=]*);")
_SOL_ARITH_CHECK_RE = re.compile(
    r"(?:require|assert)\s*\(([^;]{0,240}?)\)\s*;", re.S)
# 内联在条件里的赋值形态：`require((z = x + y) >= x);`（老 dss 写法）
_SOL_INLINE_COND_ARITH_RE = re.compile(
    r"(?:require|assert)\s*\(\s*\(?\s*([A-Za-z_]\w*)\s*=\s*([^;()]*[-+*][^;()]*)"
    r"\)?\s*(?:<=|>=|<|>|==|!=)\s*([A-Za-z_]\w*)")


def _sol_inline_arith_results(body: str) -> set[str]:
    """返回"被回卷校验覆盖的结果变量名"集合（M136）。

    只看**纯局部变量**左值（`z = ...`）：映射/数组槽位的复合赋值
    （`balances[x] += y`）不在此列 —— 那类的结果就是槽位本身，回验它
    是马后炮，判据不给它记保护。
    """
    out: set[str] = set()
    for m in _SOL_INLINE_COND_ARITH_RE.finditer(body):
        result, expr, cmp_var = m.group(1), m.group(2), m.group(3)
        operands = set(re.findall(r"\b([A-Za-z_]\w*)\b", expr)) - {result}
        if cmp_var in operands:
            out.add(result)
    for m in _SOL_ARITH_ASSIGN_RE.finditer(body):
        result, expr = m.group(1), m.group(2)
        operands = set(re.findall(r"\b([A-Za-z_]\w*)\b", expr)) - {result}
        if not operands:
            continue
        tail = body[m.end(): m.end() + 400]
        for cm in _SOL_ARITH_CHECK_RE.finditer(tail):
            cond = cm.group(1)
            rel = re.search(rf"\b{re.escape(result)}\b\s*(?:<=|>=|<|>|==|!=)"
                            rf"|(?:<=|>=|<|>|==|!=)\s*\b{re.escape(result)}\b",
                            cond)
            if not rel:
                continue
            if any(re.search(rf"\b{re.escape(o)}\b", cond) for o in operands):
                out.add(result)
                break
    return out


def _sol_pragma_major(source: str) -> int | None:
    """从切片头部的 `// pragma: solidity X;` 注释读主版本号。

    切片层（M53）把这个事实写进头部 —— 函数级切片本来没有文件头，
    而"0.8 内置溢出回滚 / 0.4 不检查"是**编译器事实**，不能靠猜。
    读不到（合成夹具/旧切片）→ 返回 None（判据退回 None，不硬判）。

    注意 `^0.8.19` 的**主版本号是 8**（0.x 系列里 x 才是主版本），
    所以要取小数点后的那个数，不是小数点前的 0。
    """
    m = _SOL_PRAGMA_RE.search(source)
    if not m:
        return None
    spec = m.group(1).strip()
    vm = re.search(r"(\d+)\s*\.\s*(\d+)", spec)
    if not vm:
        return None
    minor = int(vm.group(2))
    major = int(vm.group(1))
    # 0.x 系列的"主版本"是小数点后的数（0.8 → 8）；1.x 起是正常语义
    if major == 0:
        return minor
    return major


def _sol_param_names(source: str) -> set[str]:
    """函数签名里的形参名集合。

    M143：`fallback` / `receive` / `constructor` 没有 `function` 关键字，
    主正则匹配不到时回落到特殊入口正则。
    """
    m = _SOL_FUNC_PARAMS_RE.search(source) or _SOL_SPECIAL_PARAMS_RE.search(source)
    if not m:
        return set()
    out = set()
    for p in m.group(1).split(","):
        p = p.strip()
        if not p:
            continue
        out.add(p.split()[-1])          # "uint256 input" → "input"
    return out


def solidity_arithmetic_verdict(source: str) -> bool | None:
    """Solidity 算术溢出/下溢（Module 53，smartbugs arithmetic 类目）。

    判据挂编译器事实 + 表达式形态：

      False（确定性 safe）：
        · pragma 0.8+ 且算术表达式不在 unchecked 块内（编译器内置回滚）；
        · 算术全部走 SafeMath（.add/.sub/.mul/.div）；
        · 每条算术表达式都有对应的溢出校验（前置上下界校验，或结果变量
          被随后的 require 消费 —— SafeMath 库的标准写法）；
        · 右操作数不含外部形参（外部不可控，如 `+= msg.value`）；
        · 没有任何算术表达式（不归本类目管）。

      True（确定性 vul）：
        · pragma 0.4.x~0.7.x（读不到版本 → 退 None，不硬判）；
        · 存在算术表达式（复合赋值 / 二元算术 / 调用实参内的算术），
        · 其右操作数含**外部形参**（值从外部进来，可控），
        · 且该表达式**没有**任何溢出校验。

    **逐表达式独立判定** —— 不能因函数里某一条表达式受保护就放过另一条：
    tokensalechallenge:sell 里 `balanceOf[msg.sender] -= numTokens` 有
    require 保护（官方没标它），但 `msg.sender.transfer(numTokens *
    PRICE_PER_TOKEN)` 的实参溢出**才是官方标注的漏洞行**（官方标 L33）。

    其余 → None（退回交模型）。
    """
    func_src, _mod = _split_sol_modifier_block(source)
    body = re.sub(r"//[^\n]*", "", func_src)
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    if not body.strip():
        return None

    # internal/private 的可见性检查放在**保护分析之后**：受保护的
    # internal 函数（SafeMath 库自身实现）仍判 False；只有"未保护且
    # internal"才退 None —— 不可从外部直接到达（须经 public 包装，
    # 包装侧守卫本单元看不到），确定性不成立。Top200 上 73 条 OZ
    # `_transfer`/`_mint`/`_burn`/`tryMul` 误报全落在这里；smartbugs
    # 20 条真阳全部 public/default（锚点探针实测 0 条 internal）。
    vm = re.search(r"function\s+[A-Za-z_]\w*\s*\([^)]*\)\s*([^{;]*)", func_src)
    # 构造函数只在部署时执行一次，实参由部署者指定，溢出只会让部署
    # 回滚 —— 不构成部署后可利用面（编译器/VM 强制事实，铁律 22）。
    # smartbugs 20 条真阳无一是构造函数（锚点探针实测）。
    if vm:
        fname = re.search(r"function\s+([A-Za-z_]\w*)", func_src)
        cm = re.search(r"//\s*contract:\s*([A-Za-z_]\w*)", source)
        if fname and ((cm and fname.group(1) == cm.group(1))
                      or fname.group(1) == "constructor"):
            return False

    # 0.8+ 编译器内置溢出检查（unchecked 块除外）—— 编译器强制的事实
    major = _sol_pragma_major(source)
    if major is not None and major >= 8 and not _UNCHECKED_RE.search(body):
        return False
    if major is None:
        # 读不到 pragma（合成夹具/旧切片）→ 不猜版本
        return None

    # ---- M87：0.8+ 的 `unchecked` 分区 -------------------------------
    # 有 unchecked 块时**只有块内**算术可能回卷：块外由编译器插桩回滚。
    # 表达式从块内收集；守卫仍从**全函数体**收集 —— 守卫写在块外正是
    # `if (amount > balance) revert ...; unchecked { balance -= amount; }`
    # 的标准形态（probe_m87 P2c）。
    scoped_unchecked = major >= 8
    expr_src = body
    if scoped_unchecked:
        zones = _sol_unchecked_zones(body)
        if zones:
            expr_src = "\n".join(zones)

    params = _sol_param_names(func_src)

    # M136：先算"被回卷校验覆盖的结果变量"—— 它既用于 `exprs` 为空的
    # 纯封装函数，也并入后面的 `checked_results`（局部声明形态的后置回验）。
    inline_results = _sol_inline_arith_results(body)

    # ---- 收集算术表达式：(左值/宿主, 运算符, 右操作数文本, 是否复合赋值) ----
    # 复合赋值（`x += y`）与局部声明（`uint c = a * b;`）的**校验口径不同**：
    # 前者的结果就是 x 本身（回验 x 是马后炮），后者的结果是新算出来的
    # c（回验 c 才是有效的溢出证明 —— SafeMath 库的标准写法）。
    exprs: list[tuple[str, str, str, bool]] = []
    for m in _ARITH_OP_ASSIGN_RE.finditer(expr_src):
        exprs.append((m.group(1).strip(), m.group(2), m.group(3).strip(), True))
    # 二元算术：`uint res = count - input;` / `uint256 amount = cnt * _value;`
    for m in _ARITH_BINOP_RE.finditer(expr_src):
        exprs.append((m.group(1), m.group(2), m.group(3), False))
    # 调用实参内的算术：`msg.sender.transfer(numTokens * PRICE_PER_TOKEN);`
    for m in _ARITH_CALLARG_RE.finditer(expr_src):
        exprs.append(("", m.group(2), m.group(1), False))

    if not exprs:
        # 0.8+ 的 unchecked 分区里没有任何算术式（只有普通赋值或循环游标
        # `i++` / `i += 1`）⇒ 编译器保护块外 + 块内无回卷面 ⇒ 确定性 safe。
        # 老版本（scoped_unchecked=False）保持原语义：不归本类目管 → None。
        #
        # M136：整函数就是一个**内联算术封装**（dss 的 `_add`/`_sub`：
        # `z = x + uint(y); require(y >= 0 || z <= x);`）—— 表达式形态
        # 不被上面的收集器识别，但回卷校验已被 `_sol_inline_arith_results`
        # 证实存在 ⇒ 确定性 safe。
        if inline_results:
            return False
        return False if scoped_unchecked else None

    # ---- 溢出校验集合 ----
    # ① **前置上下界校验**：require(a >= b) / require(b <= a) /
    #    if (a < b) revert —— 保护的是**被减的那个量**。
    #    注意区分"余额充足性"与"溢出"：
    #      require(balanceOf[msg.sender] >= _value) 是**余额充足性**检查
    #      （槽位 vs 数量），它保证减法结果非负，但**不防加法溢出**
    #      （insecure_transfer 官方标 vul：balanceOf[_to] += _value 会溢出）。
    #      所以只有"被减量与减数直接比较"才算前置溢出校验。
    guards: set[str] = set()
    for m in _ARITH_GUARD_RE.finditer(body):
        for g in m.groups():
            if g:
                guards.add(g.strip())
    # M87：0.8+ 的镜像形态守卫 `if (amount > balance) revert CustomError();`。
    # 只在 0.8+ 收 —— 老版本靶场真值已由既有门禁锁死，判据不得漂移。
    if scoped_unchecked:
        for m in _ARITH_GUARD_MIRROR_RE.finditer(body):
            for g in m.groups():
                if g:
                    guards.add(g.strip())
    # ⑤ if 花括号块形态的守卫：`if (balances[msg.sender] < _value) { throw; }`
    #    （GnosisToken 老式写法）—— 块内有中止语义才算守卫。
    #    条件允许 **析取尾随**（`A < B || C < D`）—— 首个析取支仍是
    #    完整的"槽位 < 数量"比较，块内中止即生效。
    for im in re.finditer(
            r"if\s*\(\s*([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*<\s*"
            r"([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*(?:\|\|[^)]*)?\)\s*\{", body):
        blk = _sol_block_body(body, im.end() - 1)
        if blk and _sol_block_aborts(blk):
            guards.add(im.group(1).strip())
            guards.add(im.group(2).strip())
    # ② **后置结果校验**：只对"局部变量声明"形态的结果有效。
    #    SafeMath 库标准写法：`uint256 c = a * b; require(a == 0 || c / a == b);`
    #    —— c 是**新算出来的结果**，回验 c 就能证明没溢出。
    #    但**复合赋值**（`x -= y` / `x += y`）的结果就是 x 本身，"回验 x"
    #    是马后炮（溢出已经写进 x 了），不能算保护 ——
    #    `require(balances[msg.sender] - _value >= 0)` 正是这种：0.4.x 下
    #    减法自身溢出成巨值，`>= 0` 恒真，形同虚设（token.sol 官方标 vul）。
    #    反例：`require(balanceOf[msg.sender] >= _value)` 是余额充足性检查，
    #    不含结果变量、也不是回验式，不是溢出保护。
    checked_results: set[str] = set()
    for m in re.finditer(r"(?:require|assert)\s*\(([^;()]*)\)", body):
        arg = m.group(1)
        if not re.search(r"[-+*/]|\|\||&&", arg):
            continue                          # 没有运算 → 不是回验式校验
        for name in re.findall(r"\b([A-Za-z_]\w*)\b", arg):
            checked_results.add(name)
    # M136：内联算术封装 —— 结果变量被紧随其后的 require 与操作数比大小
    # （dss `z = x + uint(y); require(y >= 0 || z <= x);`）。
    checked_results |= inline_results
    # ③ SafeMath 调用：`.sub(x)` / `.add(x)` —— 库自带溢出检查
    safemath = bool(_SAFE_MATH_RE.search(body))
    # ④ 回卷校验：比较式中出现 `A + B` 或 `A - B`，被比较量与表达式左值
    #    同名同槽 → 该表达式有显式溢出回验（TetherToken:issue 等）。
    for wm in _ARITH_WRAP_RE.finditer(body):
        for g in wm.groups():
            if g:
                guards.add(g.strip())

    has_unprotected_param_expr = False
    has_slot_add_uncovered = False
    for lhs, _op, rhs, is_compound in exprs:
        # 该表达式的右操作数是否含外部形参（值可控）
        if not any(re.search(rf"\b{re.escape(p)}\b", rhs) for p in params):
            continue                          # 外部不可控 → 不是本类目的面
        # 该表达式是否被校验覆盖？
        base = lhs.split("[")[0].strip() if lhs else ""
        if base and (base in guards or lhs in guards):
            continue                          # 前置上下界校验覆盖
        # 后置回验校验只对**局部声明**的结果有效（复合赋值的结果就是
        # 左值本身，回验它是马后炮 —— 见上面 checked_results 的注释）
        if base and not is_compound and base in checked_results:
            continue                          # 后置回验校验覆盖（SafeMath 写法）
        if safemath and not lhs:
            continue                          # 实参里的算术但整体走 SafeMath
        if lhs and not is_compound and lhs.split("[")[0].strip() in _ARITH_KEYWORD_LHS:
            continue                          # 全局关键字左值（now 等）→ 非状态槽
        has_unprotected_param_expr = True
        # "部分守护 + 未覆盖的加减法"：函数里存在溢出/充足性守卫，但该
        # 表达式没有被任何守卫覆盖 —— 与 smartbugs 真阳 insecure_transfer
        # （官方标 vul）机械同形，而 Top200 已审计代币同形标 safe ——
        # 两侧真值冲突 ⇒ 确定性不成立，退回模型（铁律：口径冲突不硬判）。
        # 完全无守卫的加减法（timelock / integer_overflow_minimal 形态）
        # 仍判 True —— 那是 smartbugs 真阳的主流形态。
        if _op in ("+=", "-=") and guards:
            has_slot_add_uncovered = True

    if has_unprotected_param_expr:
        if has_slot_add_uncovered:
            return None
        if vm and re.search(r"\b(?:internal|private)\b", vm.group(1)):
            return None                       # 未保护 + 不可外部直达 → 退回
        return True
    # 有算术表达式但要么外部不可控、要么全被校验覆盖 → 确定性 safe
    return False


# ---- M54：底层调用返回值"是否被消费"（Consumed Return Value）----
#
# 判据的**机制内核**：unchecked_low_level_calls（SWC-104）的危害是
# "底层调用失败被**静默忽略**" —— 返回值被丢弃，失败后代码照常往下走。
# 只要返回值没有丢弃，危害就不成立。反过来（= 被消费）有四种形态：
#
#   ① 内联消费：`if (x.call(...))` / `require(x.send(...))`
#   ② 同函数消费：赋值给局部变量 V，V 被 require/if/assert 读
#   ③ **跨函数消费**：V 作为实参传给辅助函数 F，F 的实现体里对应
#      形参为 false 时会**中止**（revert/require/assert）——
#      OpenZeppelin `verifyCallResultFromTarget(target, success, ...)`
#      的 `if (success) {...} else { _revert(...); }` 就是标准形态。
#   ④ **上交消费**：V 被函数 return 出去（显式 return 或命名返回值）——
#      失败与否交给调用方判断，入口函数这一层没有丢弃它。
#
# ③ 必须**看实现体**（切片证据段里的 helper body），不按名字认
#    （铁律：判据挂机制不挂名字）。④ 的"上交"不等于调用方一定检查，
#    但入口函数这一层确实没有丢弃 —— 丢弃发生在别的调用点，超出本单元。

# 失败即中止的语义标记：revert / require / assert。
_SOL_ABORT_RE = re.compile(r"\brevert\b|\brequire\s*\(|\bassert\s*\(", re.S)

# Solidity 类型关键字 —— 用于分辨"命名返回值"里哪个是名字哪个是类型。
_SOL_TYPE_WORDS = frozenset({
    "bool", "uint", "uint8", "uint16", "uint32", "uint64", "uint128", "uint256",
    "int", "int8", "int16", "int32", "int64", "int128", "int256",
    "address", "bytes", "byte", "string", "bytes32", "bytes4", "bytes1",
    "bytes8", "bytes16", "bytes20", "bytes24", "bytes28", "bytes3",
    "memory", "calldata", "storage", "payable", "indexed", "returns",
})


def _sol_strip_noise(text: str) -> str:
    """去注释与字符串字面量（保行保偏移）。

    "失败即中止"要看 `revert` / `require` / `assert` 关键字 —— 但错误
    消息里常写着这些词（"revert" 出现在字符串里），不去噪就会把
    `require(x, "must revert")` 当成中止语义。
    """
    text = re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), text)
    text = re.sub(r"/\*.*?\*/",
                  lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    text = re.sub(r'"(?:[^"\\]|\\.)*"',
                  lambda m: '"' + " " * max(0, len(m.group(0)) - 2) + '"', text)
    text = re.sub(r"'(?:[^'\\]|\\.)*'",
                  lambda m: "'" + " " * max(0, len(m.group(0)) - 2) + "'", text)
    return text


def _sol_split_top_commas(s: str) -> list[str]:
    """按**顶层**逗号切分（跳过括号内的逗号）。"""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for c in s:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(c)
    parts.append("".join(buf))
    return parts


def _sol_match_paren(text: str, open_idx: int) -> int:
    """text[open_idx] 处是 '(' —— 返回配平后的 ')' 下标；找不到返回 -1。"""
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] in "([{":
            depth += 1
        elif text[j] in ")]}":
            depth -= 1
            if depth == 0:
                return j
    return -1


def _sol_parse_args(text: str, open_idx: int) -> list[str] | None:
    """text[open_idx] 处是 '(' —— 返回顶层实参列表。配平失败返回 None。"""
    close = _sol_match_paren(text, open_idx)
    if close < 0:
        return None
    return _sol_split_top_commas(text[open_idx + 1:close])


def _sol_find_func_body(text: str, fname: str) -> str:
    """在 text 里找 `function fname(...)` 的**整段**（签名 + 实现体）。

    必须带签名 —— 上层要按**实参位置 → 形参位置**对应，
    只给实现体就没法定位形参。
    """
    m = re.search(rf"\bfunction\s+{re.escape(fname)}\s*\(", text)
    if not m:
        return ""
    close = _sol_match_paren(text, m.end() - 1)
    if close < 0:
        return ""
    b = text.find("{", close)
    if b < 0:
        return ""
    depth = 0
    for j in range(b, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():j + 1]
    return ""


def _sol_param_list(body: str) -> list[str]:
    """从函数体（以 `function name(...)` 开头）解析**有序**形参名列表。

    与 `_sol_param_names`（集合版，用于"是否含外部形参"）分开：
    这里是**按位置**对应 —— 实参下标 → 形参下标，不能只按名字碰巧对上。

    无名形参（只写类型）返回空串占位 —— 上层据此判定"无法按位置对应"。
    """
    m = re.match(r"\s*function\s+[A-Za-z_]\w*\s*\(", body)
    if not m:
        return []
    args = _sol_parse_args(body, m.end() - 1)
    if args is None:
        return []
    names: list[str] = []
    for a in args:
        toks = re.findall(r"[A-Za-z_]\w*", a)
        if not toks:
            names.append("")
            continue
        last = toks[-1]
        names.append("" if last in _SOL_TYPE_WORDS else last)
    return names


def _sol_named_returns(text: str) -> dict[str, str]:
    """解析签名里的**命名返回值**：{名字: 类型}。

    `returns (bool success, bytes memory returnData)` → {"success": "bool",
    "returnData": "bytes memory"}；`returns (bool, bytes memory)` → {}。
    """
    out: dict[str, str] = {}
    for m in re.finditer(r"\breturns\s*\(", text):
        args = _sol_parse_args(text, m.end() - 1)
        if args is None:
            continue
        for a in args:
            toks = re.findall(r"[A-Za-z_]\w*", a)
            if len(toks) < 2:
                continue
            name = toks[-1]
            if name in _SOL_TYPE_WORDS:
                continue
            out[name] = " ".join(toks[:-1])
    return out


def _sol_branch_texts(text: str, pos: int) -> tuple[str, str]:
    """pos 处开始的一个 if 分支 → (then 文本, else 文本)。"""
    p = pos
    while p < len(text) and text[p] in " \t\r\n":
        p += 1
    then_txt = ""
    if p < len(text) and text[p] == "{":
        depth = 0
        for j in range(p, len(text)):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    then_txt = text[p:j + 1]
                    p = j + 1
                    break
    else:
        s = text.find(";", p)
        then_txt = text[p:s + 1] if s >= 0 else ""
        p = s + 1 if s >= 0 else p
    else_txt = ""
    m2 = re.match(r"\s*else\b", text[p:])
    if m2:
        q = p + m2.end()
        while q < len(text) and text[q] in " \t\r\n":
            q += 1
        if re.match(r"if\b", text[q:]):
            else_txt = ""                    # else if 交给外层循环
        elif q < len(text) and text[q] == "{":
            depth = 0
            for j in range(q, len(text)):
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                    if depth == 0:
                        else_txt = text[q:j + 1]
                        break
        else:
            s = text.find(";", q)
            else_txt = text[q:s + 1] if s >= 0 else ""
    return then_txt, else_txt


def _sol_has_abort(text: str, evidence: str) -> bool:
    """这段代码里有没有"失败即中止"的语义。

    两种认法：① 段内直接有 revert/require/assert；② 段内调用了某个
    helper，而**该 helper 的实现体**（在证据段里）有中止语义 ——
    OpenZeppelin 的 `_revert(returndata, errorMessage)` 就是这种。
    """
    t = _sol_strip_noise(text)
    if _SOL_ABORT_RE.search(t):
        return True
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", t):
        body = _sol_find_func_body(evidence, m.group(1))
        if body and _SOL_ABORT_RE.search(_sol_strip_noise(body)):
            return True
    return False


def _sol_helper_aborts_on_false(body: str, pname: str,
                                evidence: str) -> bool:
    """helper 实现体里，形参 pname 为 false 时会中止吗？

    判据：`if (pname)` 的 else 分支 / `if (!pname)` 的 then 分支里有
    中止语义（revert/require/assert，或调用了带中止语义的 helper）。
    """
    b = _sol_strip_noise(body)
    for m in _IF_RE.finditer(b):
        open_i = m.end() - 1
        depth = 0
        end_i = -1
        for j in range(open_i, len(b)):
            if b[j] == "(":
                depth += 1
            elif b[j] == ")":
                depth -= 1
                if depth == 0:
                    end_i = j
                    break
        if end_i < 0:
            continue
        cond_txt = b[open_i + 1:end_i]
        if not re.search(rf"\b{re.escape(pname)}\b", cond_txt):
            continue
        then_txt, else_txt = _sol_branch_texts(b, end_i + 1)
        neg = bool(re.search(rf"!\s*{re.escape(pname)}\b", cond_txt)) or \
            bool(re.search(rf"{re.escape(pname)}\s*==\s*false", cond_txt))
        fail = then_txt if neg else else_txt
        if fail and _sol_has_abort(fail, evidence):
            return True
    return False


def _sol_value_consumed_by_helper(func_src: str, evidence: str,
                                   var: str) -> bool:
    """返回值变量 var 是否被**传给辅助函数**并由它消费（失败即中止）。

    位置对应：实参下标 → helper 形参下标 —— 不能只按名字碰巧对上。
    """
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", func_src):
        fname = m.group(1)
        args = _sol_parse_args(func_src, m.end() - 1)
        if not args:
            continue
        idx = -1
        for i, a in enumerate(args):
            if re.fullmatch(r"\s*" + re.escape(var) + r"\s*", a):
                idx = i
                break
        if idx < 0:
            continue
        body = _sol_find_func_body(evidence, fname)
        if not body:
            continue
        params = _sol_param_list(body)
        if idx >= len(params) or not params[idx]:
            continue
        if _sol_helper_aborts_on_false(body, params[idx], evidence):
            return True
        # M95：**看过即消费** —— helper 里把该 bool 用于分支/事件/返回，
        # 即使处理策略不是 revert（ERC-7579 的 try-execute 刻意不 revert），
        # 也不构成"返回值被静默丢弃"。
        if _sol_var_inspected_by_helper(body, params[idx]):
            return True
    return False


def _sol_body_callees(text: str) -> set[str]:
    """函数体里调用的函数名集合（不含内建关键字）。

    与 `_sol_modifier_callees` 同口径，只是起点换成**函数体**：用于"权限
    判定在下一层"这类转发壳（ERC721.safeTransferFrom → transferFrom）。
    """
    out: set[str] = set()
    for c in re.findall(r"\b([A-Za-z_]\w*)\s*\(", text):
        if c in {"require", "assert", "revert", "if", "for", "while",
                 "return", "_", "emit"}:
            continue
        out.add(c)
    return out


def _sol_unqualified_callee_uses_sender(func_src: str, evidence: str) -> bool:
    """本合约内的非限定调用里，是否有被调函数体**用了调用者身份**（M95）。

    判据（挂机制不挂名字）：
      ① 调用是**非限定**的（`f(` 而不是 `x.f(`）—— 限定调用是别的合约，
         归 `_sol_delegated_from_transfer` 管；
      ② 被调函数的实现体**在证据段里**（看不见就不算证据）；
      ③ 那个实现体里出现 msg.sender / _msgSender() / msgSender()。

    满足三条只说明"身份在下一层参与了"，**不能**证明下一层的判定充分 ——
    所以调用方给 None（缺证据），不给 False。
    """
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*\(", func_src):
        fname = m.group(1)
        if fname in {"require", "assert", "if", "for", "while", "return"}:
            continue
        body = _sol_find_func_body(evidence, fname)
        if not body:
            continue
        if re.search(r"\bmsg\s*\.\s*sender\b|_msgSender\s*\(\s*\)|"
                     r"\bmsgSender\s*\(\s*\)", body):
            return True
    return False


_SOL_IDENTITY_ALIAS_SRC_RE = re.compile(
    r"\b(?:address|Account)\s+(?:payable\s+)?([A-Za-z_]\w*)\s*=\s*"
    r"(?:payable\s*\(\s*)?(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\)|"
    r"msgSender\s*\(\s*\))")
# 条件表达式入口（if / require / assert / while）。
# 抽成顶层正则而不是函数内内联字面量 —— 内联会与顶层同名 pattern 冲突，
# 被正则卫生审计记成"内联遮蔽"（M95 实测）。
