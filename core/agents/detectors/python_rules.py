"""M526：rule_detectors 拆分模块 `python_rules`（纯搬迁，判定逻辑未改）。

源区间：原 `core/agents/rule_detectors.py` L7245–L8689。跨模块调用由 facade 统一重绑定 globals，这里只导入**定义期**（装饰器/默认值/基类/类体/模块赋值）真正需要的早期符号。
"""
from __future__ import annotations

import re

from core.text_utils import strip_comments



def _is_public_catalog_read(source: str, body: str) -> bool:
    """公共目录只读查询判定（M104）。

    四件事实缺一不可：
      ① 无写动作；
      ② 非管理端路由；
      ③ 不碰用户私有资源（order/cart/address/user/... 或 user_id 条件列）；
      ④ **正面认出它是目录**（路由前缀或 Service/Mapper 名命中文档实体）。

    第 ④ 条是必要条件、且是**正面证据**：认不出就不豁免。否定式判据
    （"没提 user_id 就算公共"）会把所有认不出的查询判成安全，M104 第一版
    正是这么把三条冒烟护栏翻红的。
    """
    if _AUTHZ_PUBLIC_WRITE_RE.search(body):
        return False
    rm = re.search(r"//\s*Full-Route:\s*(\S+)", source)
    route = (rm.group(1) if rm else "")
    if any(route.lower().startswith(p) for p in _AUTHZ_ADMIN_PREFIXES):
        return False
    if _AUTHZ_PRIVATE_RES_RE.search(body):
        return False
    return bool(_AUTHZ_CATALOG_RES_RE.search(body)
                or (_route_check_catalog(route)))


def _route_check_catalog(route: str) -> bool:
    """路由前缀是否指向全站共享目录（M104 的正面证据之一）。"""
    return bool(route) and bool(_AUTHZ_CATALOG_ROUTE_RE.match(route))


# 全局鉴权拦截器：名字带鉴权语义 + 注册在 `/**` 或前缀上（M110）。
_AUTHZ_AUTH_INTERCEPTOR_RE = re.compile(
    # `new X()` 与裸注入 `x` 两种写法都要认：xxl-job 写的是
    # `addInterceptor(new CookieInterceptor())`，缺了可选的 `()` 就漏。
    r"addInterceptor\s*\(\s*(?:new\s+)?([A-Za-z_]\w*)\s*(?:\(\s*\))?\s*\)"
    r"\s*[^;]{0,120}?addPathPatterns\s*\(", re.S)


def _authz_auth_interceptor(source: str) -> bool:
    """装配证据里是否有**名字带鉴权语义**的全局拦截器（M110）。

    机制：Spring 的 `HandlerInterceptor` 只要注册在路由上就会对匹配的请求
    生效；名字里带 permission/auth/login/token/security/jwt/sso/oauth 的
    拦截器，其职责就是鉴权（这是框架层的命名约定，不是业务猜测）。

    刻意**不看**通用拦截器（encoding/metrics/trace/log）：那类拦截器不鉴权，
    把它们当保护会把所有"靠全局拦截器"的项目一律豁免成 None，等于把判据关掉。
    """
    for m in _AUTHZ_AUTH_INTERCEPTOR_RE.finditer(source):
        name = m.group(1).lower()
        if any(t in name for t in ("permission", "auth", "login", "token",
                                   "security", "jwt", "sso", "oauth",
                                   "session")):
            return True
    return False


def _drf_authz_verdict(source: str, body: str, action: str) -> bool | None:
    """DRF 类视图的鉴权判定（M121）。

    DRF 把鉴权声明放在**类属性** `permission_classes` 上，方法体里看不到 ——
    切片器已把它写进头部（`// Permission-Classes:` + `// View-Action:`）。

    判据分读写两种动作，因为它们的安全含义完全不同：

      · **读动作**（`list`/`retrieve`/`get`）：`AllowAny` /
        `IsAuthenticatedOrReadOnly` / `IsAuthenticated` 都表示"这个读是被允许的"，
        django-realworld 的 `ArticleViewSet.retrieve` 就是公开读 → **False**。
      · **写动作**（`create`/`update`/`partial_update`/`destroy`/`post`/…）：
        `IsAuthenticated` / `IsAuthenticatedOrReadOnly` 只要求**登录**，不核对
        **归属** —— 任何登录用户都能改别人的文章，这是 BOLA → **True**。
        只有 `IsAdminUser` / `IsOwnerOrReadOnly` / `IsAuthorOrReadOnly`，
        或方法体里出现 `request.user` 与资源属主的比较，才算核对了归属 → False。

    "只要求登录 ≠ 核对归属"这条区分是本判据的核心：把它混为一谈，
    要么给 django-realworld 报假阳（retrieve），要么漏掉真阳（update）。
    """
    perms = ""
    pm = re.search(r"//\s*Permission-Classes:\s*(.+)", source)
    if pm:
        perms = pm.group(1).strip()
    pl = perms.lower()
    reads = {"list", "retrieve", "get"}
    writes = {"create", "update", "partial_update", "destroy",
              "post", "put", "patch", "delete"}
    act = action.lower()
    if act in reads:
        if any(t in pl for t in ("allowany", "isauthenticated",
                                 "isadminuser")):
            return False
        return None
    if act not in writes:
        return None
    # 显式核对归属的三条证据
    if any(t in pl for t in ("isadminuser", "isownerorreadonly",
                             "isauthororreadonly", "isowner")):
        return False
    if re.search(r"request\s*\.\s*user\b[^;\n]{0,80}?(?:!=|==)"
                 r"|\b(?:!=|==)[^;\n]{0,80}?request\s*\.\s*user\b", body):
        return False
    if re.search(r"\.\s*author\b[^;\n]{0,60}(?:!=|==)[^;\n]{0,60}"
                 r"request\s*\.\s*user", body):
        return False
    # **先取现成资源**才谈得上越权。`create` / "收藏" / "关注" / 登录注册
    # 都不从 queryset 取别人的对象 —— 结构上没有可被越权的资源，
    # 判 True 只会造出一批假阳（django-realworld 实测 8 条里只有 1 条真）。
    if not re.search(r"self\s*\.\s*queryset\s*\.\s*get\s*\("
                     r"|self\s*\.\s*get_object\s*\("
                     r"|\bget_object_or_404\s*\(", body):
        return False
    if "isauthenticated" in pl:
        return True                    # 登录即可写 = 未核对归属
    if "allowany" in pl:
        return True                    # 匿名即可写
    return None


# M525：声明式鉴权注解（只认声明头）+ 编程式校验（正文视图）。
_AUTHZ_DECL_ANN_RE = re.compile(
    r"^@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|RequiresRoles|"
    r"RequiresPermissions|PreFilter|PostFilter|SaCheckPermission|"
    r"SaCheckRole|SaCheckLogin|SaCheckSafe|SaCheckDisable)\b", re.I)
_AUTHZ_SPRING_EL_RE = re.compile(
    r"@PreAuthorize\s*\(\s*[\"']@\w+\.\w+\(")


def _authz_declared_guard(ir) -> bool:
    """入口方法自身是否有声明式/编程式鉴权（M525 结构化读取）。

    注解走 `ir.annotations`（只认声明头）；编程式校验走正文视图 + 旧
    `_AUTHZ_ROLE_RE` 兜底（覆盖 IR 没切到的类级/多函数切片形态）。
    """
    for ann in ir.annotations or []:
        if _AUTHZ_DECL_ANN_RE.match(str(ann).strip()):
            return True
        if _AUTHZ_SPRING_EL_RE.search(str(ann)):
            return True
    view = ir.body_no_comments or ""
    return bool(_AUTHZ_ROLE_RE.search(view)
                or _AUTHZ_SPRING_EL_RE.search(view))


def authz_verdict(source: str) -> bool | None:
    """越权/未授权的确定性判定：False(有校验) / True(入参直查且无主体) / None。"""
    body = entry_body(source)
    if not body:
        return None

    # M361：WebSocket 前置鉴权（accept() 前 _authed / jwt.decode + close(4401)）
    # 是确定性守卫 —— redcell 5 条 WS 路由由此判 False，不再进 B 板。
    if ws_auth_guard(source):
        return False

    # M121：DRF 类视图（切片头带 `// View-Action:`）走专门的口径。
    _va = re.search(r"//\s*View-Action:\s*(\w+)", source)
    if _va:
        return _drf_authz_verdict(source, body, _va.group(1))

    # 0) 认证入口本身不做授权判定。登录接口的"资源"就是凭据库，身份由口令校验
    #    建立；把 `login(loginName, password)` 的入参当成"直查资源"是口径错误。
    #    logout 不在此列（"使用身份"≠"建立身份"，见正则上方注释）。
    if _AUTHZ_AUTHN_ROUTE_RE.search(body):
        return None

    # 0b) @AnonymousAccess 显式匿名声明（eladmin-mp 形态，Module 29）：
    #     作者把接口设计为匿名可达，"未授权访问"是设计意图不是缺陷——
    #     与登录入口同语义，不做授权判定，退 None。
    if "@AnonymousAccess" in source:
        return None
    # M185：RuoYi-Vue-Pro 的 @PermitAll 与 @AnonymousAccess 同义 ——
    # 作者显式声明匿名可达，不按"缺鉴权"判 True。
    if "@PermitAll" in source:
        return None
    # M199：OAuth2 授权服务器的 token/revoke 端点，身份由 client_id +
    # client_secret / refresh_token 建立，不是"匿名访问用户资源"。
    if re.search(r"create_token_response|create_revocation_response|"
                 r"class\s+(?:TokenView|RevokeTokenView)\b", source):
        return None

    # 1a) FastAPI `Depends(require_superuser)` / `Depends(get_current_user)`
    #     是框架级认证/权限依赖（M80 实测）。依赖名必须是认证语义；
    #     只认 `Depends(get_db)` 这类资源依赖时不得误判安全。
    # M154：必须扫 source —— 路由级 dependencies 与 Annotated 别名都展开在
    # 切片头部的 Auth-Dependency 证据里，不在 entry_body 内。
    if re.search(r"Depends\s*\(\s*(?:require|get_current|current_user|auth"
                 r"|permission|login_required)\w*", source, re.I):
        return False

    # 1a-3) xxl-job 的 @XxlSso 注解（M170）：
    #   @XxlSso(role = Consts.ADMIN_ROLE) 是管理员角色门 -> False；
    #   @XxlSso(login = false) 是作者显式声明的匿名入口 -> None（设计意图，
    #   不按"缺鉴权"判 True）。
    if "@XxlSso" in source:
        if re.search(r"@XxlSso\s*\([^)]*login\s*=\s*false", source):
            return None
        if re.search(r"@XxlSso\s*\([^)]*role\s*=", source):
            return False

    # 1a-4) xxl-job 的 JobGroupPermissionUtil.validJobGroupPermission：
    #   用当前登录用户的 jobGroup 权限校验目标 group；机制等价于资源归属
    #   校验（不是"知道是谁"，而是"这个组归不归你管"）。
    if re.search(r"validJobGroupPermission\s*\(", body):
        return False
    # triggerJob 用 loginCheckWithAttr 建立身份，再把 loginInfo 交给
    # Service 做 group 权限判定；切片里看不到 Service 实现，判 None。
    if re.search(r"XxlSsoHelper\s*\.\s*loginCheckWithAttr\s*\(", source):
        return None

    # 1) 声明式校验：`@PreAuthorize("hasRole('ADMIN')")` 这类。
    #    M525：先沿用整份切片上的旧正则（保证与拆分前**逐字等价**，含类级/
    #    多函数切片与自定义注解 `@el.check` 形态），再用 FunctionIR 的
    #    声明头注解做等价的第二判据（注释里的 `@` 不会被误认）。
    if _AUTHZ_ROLE_RE.search(source) or _AUTHZ_SPRING_EL_RE.search(source):
        return False
    from core.slicer.ir import extract_function_ir
    _authz_ir = extract_function_ir(
        source, "python" if _looks_python(source) else "java")
    if _authz_declared_guard(_authz_ir):
        return False

    # 1a-2) 认证由**部署 profile** 决定的仓库（M156 Apollo）：
    # anyRequest().hasAnyRole(...) 只在 auth/ldap/oidc profile 下生效，
    # 默认配置直接放行。没有方法级 @PreAuthorize 的入口，静态切片无法
    # 证明"线上缺鉴权"——退 None，不判 True。
    if "[auth-profile-dependent]" in source:
        return None

    # 1b) 共享密钥门（M153 kkFileView 实测）：
    #         if (WebUtils.validateKey(key)) { response.sendError(401); return; }
    #     谓词实现是 `return !"false".equals(configKey) && !configKey.equals(key)`
    #     —— 服务端配置值参与比较，客户端伪造不了，机制与主体鉴权同类。
    #     判据必须看**实现体**（切片证据段里有 configKey.equals），只认
    #     validateKey 这个名字等于"认名字不认机制"。
    if _AUTHZ_DENY_RE.search(body):
        for pm in re.finditer(
                r"if\s*\(\s*!?\s*([\w.]+)\s*\(\s*(\w+)\s*\)\s*\)", body):
            var = pm.group(2)
            if re.search(
                    rf"(?:config|expected|stored|server|secret)\w*\s*\.\s*"
                    rf"equals\s*\(\s*{re.escape(var)}\b", source, re.I):
                return False

    # 2) 主体获取 + 拒绝分支。两个条件缺一不可：
    #    只取主体不比对（`log.info(currentUser)`）不构成校验；
    #    只比对不拒绝（`if (!ok) log.warn(...)`）也不构成校验。
    has_subject = _AUTHZ_SUBJECT_RE.search(body) is not None
    if has_subject and _AUTHZ_DENY_RE.search(body):
        return False

    # 形参注入的主体：`@TokenToMallUser MallUser loginMallUser`。
    # 它只证明"知道当前用户是谁"，**不构成任何校验** —— 所以只并进
    # "主体变量"集合，供下面三条"主体参与资源选择"的判据使用。
    ann_params = parse_subject_params(source)
    subject_vars = set(_AUTHZ_SUBJECT_VAR_RE.findall(body)) | set(ann_params.values())
    has_any_subject = has_subject or bool(ann_params)

    # M185：yudao（RuoYi-Vue-Pro）App 端自助接口 —— getLoginUserId() 直接
    # 作为 Service 实参、且没有 URL 资源主键（@PathVariable）。操作对象
    # 就是"当前登录用户"，不存在他人资源键；判 False。
    if (re.search(r"getLoginUserId\s*\(\s*\)", body)
            and "@PathVariable" not in source):
        return False

    # 2b) 主体标识被当作**资源定位条件** —— 校验下沉到 Service/Mapper 的
    #     `where user_id = ?` 里，控制器侧没有 if/throw：
    #
    #         getOrderDetailByOrderNo(orderNo, user.getUserId())
    #         item.setUserId(user.getUserId());  再落库
    #
    #     这是可逐行核对的事实（主体值参与了资源选择），比"有没有拒绝分支"
    #     更贴近真实写法。newbee-mall 的订单详情 / 取消 / 购物车增改都是这一形态。
    if has_any_subject:
        for var in subject_vars:
            key = rf"\b{var}\s*\.\s*get\w*[Ii]d\s*\(\s*\)"
            if re.search(rf"\b\w*(?:Service|Mapper|Dao|DAO)\s*\.\s*\w+\s*\("
                         rf"[^;]{{0,240}}?{key}", body):
                return False

    # 2b-2) 主体 ID 先赋给 **DTO/实体属性**，再把整个对象交给 Service ——
    #     与 2c 同构，载体从 Map 换成实体字段：
    #
    #         item.setUserId(user.getUserId());
    #         cartService.saveNewBeeMallCartItem(item);   // → where user_id = ?
    #
    #     两个事实缺一不可，只 set 不传不算数（`log.info(item)` 之后什么都没发生，
    #     主体并没有参与资源选择）。右式必须是**会话/Principal 主体变量**，
    #     严禁认 `@RequestBody Order order` 自带的 `order.getUserId()` ——
    #     那是客户端可控值，把它当主体就是把越权当校验。
    if has_any_subject:
        for var in subject_vars:
            key = rf"\b{var}\s*\.\s*get\w*[Ii]d\s*\(\s*\)"
            for sm in re.finditer(rf"\b(?<!this\.)([A-Za-z_]\w*)\s*\.\s*set\w*[Ii]d\s*"
                                  rf"\(\s*{key}\s*\)", body):
                if _container_flows_to_service(body, sm.group(1)):
                    return False

    # 2c) 主体值先写进**查询容器**，再整体交给 Service（Map / DTO / PageQueryUtil）：
    #
    #         params.put("userId", user.getUserId());
    #         PageQueryUtil pageUtil = new PageQueryUtil(params);
    #         orderService.getMyOrders(pageUtil);       // → where user_id = ?
    #
    #     与 2b 是同一件事（主体值参与资源选择），只是载体从"实参"换成了
    #     "容器字段"，2b 的「Service 实参里出现 user.getUserId()」便整条落空。
    #     两个事实缺一不可：① 主体 id 被放进某个容器；② 该容器（或包了它的
    #     那个对象）确实作为实参进了 Service/Mapper 调用 —— 只放不传说明不了
    #     任何查询范围。newbee-mall 的 `/orders` 是标准形态。
    if has_any_subject:
        for var in subject_vars:
            key = rf"\b{var}\s*\.\s*get\w*[Ii]d\s*\(\s*\)"
            for pm in re.finditer(
                    rf"\b(\w+)\s*\.\s*(?:put|putAll|add)\s*\("
                    rf"\s*\"[^\"]*\"\s*,\s*{key}\s*\)", body):
                if _container_flows_to_service(body, pm.group(1)):
                    return False

    # 2g) 主体值经链式取值赋给局部变量，再**直接作为 Service 实参**
    #     （RuoYi 实测形态，Module 23）：
    #
    #         Long userId = ShiroUtils.getSysUser().getUserId();
    #         noticeReadService.markRead(noticeId, userId);   // 标记"自己"已读
    #         SysUser user = getSysUser();
    #         return passwordService.matches(user, password); // 校验"自己"的密码
    #
    #     资源操作的主键来自会话主体——markRead 是"把自己标记为已读"，
    #     checkPassword 是"验证当前会话用户的密码"——没有可被水平越权的
    #     他人资源键。判 False 需要：① 确有主体获取（has_any_subject）；
    #     ② 主体链取值赋给局部变量；③ 该变量出现在 Service/Mapper 调用
    #     实参里。三者缺一会把"客户端 DTO 自带 userId"（checkXxxUnique
    #     的 user.getUserId()，RuoYi 同文件就有）误当主体——那个不能进
    #     这条，所以正则只认 getSysUser/getSubject/getPrincipal/ShiroUtils
    #     这四个可信源，裸 getUserId() 不算。
    if has_any_subject:
        subj_local = set(_AUTHZ_SUBJECT_CHAIN_VAR_RE.findall(body))
        if subj_local:
            for sm in re.finditer(
                    r"\b\w*(?:Service|Mapper|Dao|DAO)\s*\.\s*\w+\s*\(([^;]{0,240})",
                    body):
                if any(re.search(rf"\b{v}\b", sm.group(1)) for v in subj_local):
                    return False

    # 2g-2) Spring Security 服务端主体链直接作实参（mall-portal 形态，
    #     Module 38）：`memberService.getCurrentMember().getId()` 作为
    #     Service 实参 —— 资源操作的主键来自服务端会话主体，没有可被
    #     水平越权的他人资源键。getCurrentMember 的实现（mall-security
    #     UserService）从 SecurityContextHolder 取当前登录用户，客户端
    #     伪造不了 —— 机制与 2g 的四个可信源同类，只是链式直接进实参、
    #     没有局部变量中转，2g 的"赋局部变量"形态接不住。
    for sm in re.finditer(
            r"\b\w*(?:Service|Mapper|Dao|DAO)\s*\.\s*\w+\s*\(([^;]{0,240})",
            body):
        if _AUTHZ_MEMBER_CHAIN_RE.search(sm.group(1)):
            return False

    # 2h) 只读唯一性校验助手（RuoYi checkXxxUnique 实测形态，Module 28）：
    #
    #         @PostMapping("/checkLoginNameUnique")
    #         public boolean checkLoginNameUnique(SysUser user) {
    #             return userService.checkLoginNameUnique(user);
    #         }
    #
    #     返回值只是 boolean 存在性（"0"/"1" 语义），不回显数据库实体详情、
    #     不执行写操作——前端表单重复性提示，水平越权面为零。判 False 需要
    #     三个可核对的事实缺一不可：① 入口签名返回 boolean；② body 无写
    #     操作（insert/update/delete/save/remove/add）；③ 对 Service/Mapper
    #     的**全部**调用都是 check*Unique 形态——有一条别的 Service 调用
    #     （如 selectMenuById、checkCronExpressionIsValid）就不豁免，
    #     那些是未标注授权的实体读取面，维持 True 单列供人工复核。
    if (re.search(r"public\s+boolean\s+\w+\s*\(", source)
            and not re.search(r"\b(?:insert|delete|update|save|remove|add)"
                              r"\w*\s*\(", body, re.I)
            and re.search(r"\w*(?:Service|Mapper|Dao|DAO)\s*\.\s*"
                          r"check\w*Unique\s*\(", body)
            and not re.search(r"\w*(?:Service|Mapper|Dao|DAO)\s*\.\s*"
                              r"(?!check\w*Unique\b)\w+\s*\(", body)):
        return False

    # 2e) 主体 id 与**查回来的资源**的归属字段做相等比较，且比对为真时终止请求：
    #
    #         MallUserAddress addr = service.getMallUserAddressById(addressId);
    #         if (!loginMallUser.getUserId().equals(addr.getUserId())) {
    #             return ResultGenerator.genFailResult(...);   // 或 throw
    #         }
    #
    #     这是水平越权最标准的防护写法，却正好落在前面几条的缝里：
    #     资源查询的实参里没有主体 id（2b 落空）、没有 setter（2b-2 落空）、
    #     没有容器（2c 落空），而拒绝动作常写成 `genFailResult`，
    #     不在 `_AUTHZ_DENY_RE` 认的那几种里。newbee-mall-api 的
    #     deleteAddress / getMallUserAddress 两条就这么被判成"证据不足"。
    #
    #     三件可核对的事实缺一不可：
    #       ① 比较的一侧是主体变量的 getXxxId()
    #       ② 另一侧是**另一个对象**的取值（自己跟自己比不构成任何校验）
    #       ③ 比较在 `if (` 条件里，且方法内存在终止动作（只比对只打日志不算）
    if has_any_subject:
        abort = (_AUTHZ_DENY_RE.search(body) is not None
                 or _AUTHZ_ABORT_EXTRA_RE.search(body) is not None)
        if abort:
            for var in subject_vars:
                if _ownership_compared(body, var):
                    return False

    # 2d) 主体由**被调方**获取：控制器把 `HttpSession` / `HttpServletRequest`
    #     原样传给 Service，由 Service 内部 `session.getAttribute(...)` 取当前用户
    #     再按该 userId 查库（newbee-mall `updateUserInfo` 就是这一形态）。
    #     方法体内没有主体变量可查，但**也没有把入参当资源键**——证据不足，退回 None。
    #     注意不能据此判 False：`paySuccess(orderNo, payType)` 这种既不取主体、
    #     也不传会话的才是真越权，它不会命中这一条。
    if not has_any_subject and re.search(
            r"\b\w*(?:Service|Mapper|Dao|DAO)\s*\.\s*\w+\s*\([^;]{0,160}?"
            r"\b\w*[Ss]ession\b", body):
        return None

    # 3) 角色常量比对：`if ("admin".equals(currentUsername))`
    #    这是垂直越权安全样本的写法（JavaSecLab VerticalController.safe）。
    if has_any_subject and re.search(
            r"\"(?:admin|ADMIN|ROLE_\w+)\"\s*\.\s*equals\s*\(", body):
        return False

    # 4) 入参被**原样**用作资源查询条件，且方法内没有任何主体获取 → 水平越权。
    #    判据要求两个事实同时成立，任一缺失就退回 None：
    #      a) 有 Mapper/Repository/Service 调用，且实参里出现裸形参
    #      b) 方法内没有从可信上下文取主体的语句
    #      c) 该路由没有被前缀级鉴权拦截器整体覆盖（后台 `/admin/**`）
    params_sig = _entry_signature(source)
    params = _bare_params(params_sig)
    if params and not has_any_subject and _AUTHZ_RESOURCE_RE.search(body) \
            and not _AUTHZ_GLOBAL_GUARD_RE.search(source):
        # 4-豁免）仓库级全局鉴权机器标记（Module 38）：切片头有
        # "全局鉴权：Spring Security 过滤器统一认证"标记时，认证由
        # JwtAuthenticationTokenFilter 统一强制 —— controller 逐方法
        # 的"无主体形参直查"不再构成"未授权访问"结论，降 None。
        # （mall-admin 全部 controller 都无方法级注解，但未登录请求在
        # 过滤器层就被 401；不豁免会把整个安全的生产级项目判成漏洞。）
        if "[global-authz]" in source:
            return None
        # 4-豁免）**全局鉴权拦截器**（M110，jeecg-boot/xxl-job 实测形态）。
        #
        # 装配证据里出现"名字带鉴权语义的拦截器注册在 /** 上"：
        #     [interceptor] interceptor urlPatterns=['/**'] 来源 WebMvcConfig.java
        #     registry.addInterceptor(permissionInterceptor).addPathPatterns("/**");
        #     registry.addInterceptor(cookieInterceptor).addPathPatterns("/**");
        #
        # xxl-job 的 160 个后台接口全部靠这个 `PermissionInterceptor` 统一拦，
        # controller 方法体里一个主体判断都没有 —— 方法层看不见 ≠ 没有鉴权。
        # 与 `[global-authz]` 同一口径：**退 None，不判 False**（静态切片无法
        # 证明拦截器实现真的会拒绝）。
        #
        # 只认**名字里带鉴权语义**的拦截器（permission/auth/login/token/
        # security/jwt/sso/oauth）。`encodingInterceptor` / `metricsInterceptor`
        # 这类通用拦截器不算 —— 那正是 `_AUTHZ_GLOBAL_GUARD_RE` 当初排除
        # `/ **` 的理由，现在用"名字语义"把这个口子补回来。
        if _authz_auth_interceptor(source):
            return None
        # M64 litemall 淬火⑦：显式 token 鉴权模块 —— 模块鉴权模型是
        # "逐路由显式声明主体"（@LoginUser resolver），未声明主体的路由
        # 就是匿名面（C 端浏览），形参直查不构成"缺鉴权"结论。
        if "[explicit-auth-module]" in source:
            return None

        # 4-豁免）**公共目录只读查询**（M104，mall4j 实测形态）。
        #
        # 判据挂"被查的到底是什么资源"，不挂路由名。三件可核对的事实缺一不可：
        #   ① 纯读：方法体里没有任何写动作（insert/update/delete/save/remove/
        #      upload/create/edit/modify 一个都没有）；
        #   ② 非管理端：`// Full-Route:` 不以 /admin /sys /system /manage
        #      /monitor 开头；
        #   ③ 资源不属任何主体：方法体里既不取当前主体（本分支已由
        #      `not has_any_subject` 保证），也不碰用户私有资源
        #      （order/cart/address/user/account/wallet/pay/member 的
        #      Service/Mapper），更不含 user_id/member_id/buyer_id 条件列。
        #
        # 为什么判 False 而不是 None：authz 类目问的是"访问**归属于某个主体**
        # 的资源有没有核对归属"。商品详情、公告、验证码、销量榜是全站共享的
        # 公共目录 —— **不存在"A 用户越权读 B 用户商品"这个定义**，越权面为零。
        #
        # 反例保护（必须留在 True / None）：
        #   · `DeliveryController.checkDelivery` —— 按 orderNumber 查**订单**
        #     （order 命中私有资源词），猜单号就能查别人的物流 → 真 IDOR；
        #   · 后台 `FileController.upload*` —— 有 upload 写动作 → ①不过；
        #   · 任何带主体的接口 —— 根本进不到本分支。
        if _is_public_catalog_read(source, body):
            return False

        # M63 My-Blog 淬火：**公开内容路由豁免**。类目 sink 定义是"访问
        # 归属于某个主体的资源"—— 博客文章/标签/分类/搜索页按内容主键
        # 查公开内容（/blog/{id}、/tag/{name}、/search），匿名访问本来就是
        # 设计意图，不构成越权面；RuoYi 的 /system/** 后台路由不受此豁免。
        # 判别信号 = 路由语境（内容型前缀 / 根级单段通配 {subUrl}），
        # 与 M15 的主体命名语义同一口径。豁免 → None（不硬判安全）。
        _rp = (re.search(r"//\s*(?:Full-Route|Alias-Route):\s*(\S+)", source)
               or [None, ""])[1] if False else ""
        _rpm = re.search(r"//\s*(?:Full-Route|Alias-Route):\s*(\S+)", source)
        _rp = _rpm.group(1) if _rpm else ""
        if re.match(r"(?i)^/(?:blog|article|post|news|tag|category|archives"
                    r"|search|about|link)(?:/|$)", _rp) \
                or re.fullmatch(r"/\{[^}]+\}", _rp):
            return None

        for m in _AUTHZ_RESOURCE_RE.finditer(body):
            args = _balanced_cond(body, m.end())
            if args is None:
                continue
            for a in _split_args(args):
                a = a.strip()
                if re.fullmatch(r"[A-Za-z_]\w*", a) and a in params:
                    return True

    # 2f) 会话自毁分支：logout / signout 入口的**全部动作**只是销毁当前请求
    #     自己的会话与凭据 ——
    #
    #         session.invalidate();
    #         session.removeAttribute("loginUser");
    #         SecurityUtils.getSubject().logout();
    #         new SecurityContextLogoutHandler().logout(request, response, auth);
    #
    #     没有任何"外部可控主键被交给注销/删凭据"的调用 → 判 False。
    #     放在分支 4 之后：`userService.logout(userId)` 这种把外部裸形参送进
    #     注销的形态在 4) 已判 True（无主体）—— 2f 不能把它翻成安全。
    #     带主体的 `xxx.logout(adminUser.getAdminUserId())` 早已被 2b 判 False。
    #     两者都没命中而凭据调用实参不可解析时，不表态（退 None）。
    if _LOGOUT_DESTROY_RE.search(body):
        # 路由/方法名是否为 logout：方法名取入口体的第一个调用头（与
        # `_entry_signature` 同一正则，取 group(0) 里的名字）；路由取入口
        # 注解行。两者任一命中即可 —— 同一机制有两种命名位。
        head = source.split("// ----", 1)[0]     # 注解 + 签名（不含证据段）
        mm = re.search(r"(?<![@\w])\b([A-Za-z_]\w*)\s*\(", body)
        method_name = (mm.group(1) if mm else "")
        route_name = ""
        for am in re.finditer(
                r"@(?:Request|Get|Post|Put|Delete|Patch)Mapping\s*\([^)]*\)", head):
            route_name += am.group(0)
        gate = f"{method_name} {route_name}".lower()
        if re.search(r"\blog\s?out\b|\bsign\s?out\b", gate):
            suspicious = False
            for cm in _LOGOUT_CRED_CALL_RE.finditer(body):
                cargs = _balanced_cond(body, cm.end())
                if not cargs or not cargs.strip():
                    continue                  # 无实参：销毁自身凭据
                if any(a.strip() in params for a in _split_args(cargs)):
                    suspicious = True         # 外部裸形参被交给注销/删凭据
                    break
                # 实参存在但解析不出裸形参 → 不在 2f 下结论
                if not any(re.fullmatch(r"[A-Za-z_]\w*", a.strip())
                           for a in _split_args(cargs)):
                    suspicious = True
                    break
            if not suspicious:
                return False

    # 2i) **公共目录只读查询**豁免（M104）。判据实现在 `_is_public_catalog_read`，
    # 由 4) 入参直查分支调用 —— 这里再兜一次 `has_any_subject` 为假但走不到 4)
    # 的形态（无 Mapper 调用、或无裸形参），保持口径一致。
    if not has_any_subject and _is_public_catalog_read(source, body):
        return False

    # 垂直越权 / 未授权 / 校验在全局配置里 —— 方法体看不到，交模型。
    return None


# ---------------- 语言识别与 Python / Solidity 分支 ----------------
#
# `verdict()` 只拿得到切片文本。语言靠结构特征判定：
#   Python —— `^def `（顶层/缩进皆可）且无 Java 可见性修饰符开头的方法；
#   Solidity —— `pragma solidity` / `contract X {`。
# 误判方向要可控：Java 源码绝不会有 `^\s*def\s+\w+\(`，Python 源码不会有
# `public class`。两条都过不了就不会进错分支，宁可退 None 交模型。

def _looks_python(source: str) -> bool:
    if re.search(r"\b(?:public|private|protected)\s+(?:class|static|\w+\s+\w+\s*\()", source):
        return False
    return bool(re.search(r"(?m)^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(", source))


def _looks_solidity(source: str) -> bool:
    # M297：Python 切片里只要出现 `contract = ...` 之类的词，旧正则
    # `\bcontract\s+[A-Za-z_]\w*` 就会把整段判成 Solidity，Solidity 专有类目
    # （unchecked_low_level_calls 等）随即落到 .py 入口上。先按语言排除：
    # 有 `def` 且没有 `pragma solidity` 的切片不可能是 Solidity。
    if _looks_python(source) and not re.search(r"\bpragma\s+solidity\b", source):
        return False
    if re.search(r"\bpragma\s+solidity\b|\bcontract\s+[A-Za-z_]\w*", source):
        return True
    # 函数级切片（smartbugs 逐函数审计）：文件头不在切片里，
    # 靠"Solidity 签名 + Solidity 专属词法"识别。Java/Python 都没有
    # `function` 关键字，这一条是硬门槛；后一条只是佐证。
    #
    # Module 18 补词表：原先只认 uint/address/payable/msg.sender/selfdestruct/
    # mapping(/require(，于是 `function supportsToken() external pure
    # returns(bytes32)` 这种**一个都没有**的切片被判成"不是 Solidity"，
    # verdict 直接退 None —— 与 Module 13 那个"函数级切片恒 False"是同一类
    # 静默漏斗。真实靶场里它侥幸没暴露，是因为切片首行注释 `// contract: X`
    # 命中上面那条正则；换句话说，判据靠注释在撑。现在把类型/修饰符
    # 词表补齐，去掉这个依赖。
    return bool(re.search(r"\bfunction\s+\w+\s*\([^)]*\)", source)
                and re.search(r"\b(?:uint\d*|int\d*|address|bytes\d*|string|bool|payable"
                              r"|msg\s*\.\s*sender|tx\s*\.\s*origin|block\s*\."
                              r"|selfdestruct|keccak256|mapping\s*\(|require\s*\("
                              r"|external|public|internal|private|view|pure|constant)\b",
                              source))


def _py_func_params(source: str) -> set[str]:
    """入口（切片里第一个 def）的裸形参名 —— 客户端可控值。"""
    m = re.search(r"(?m)^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(", source)
    if not m:
        return set()
    sig = _balanced_cond(source, m.end())
    if sig is None:
        return set()
    out = set()
    for part in _split_args(sig):
        pm = re.search(r"([A-Za-z_]\w*)\s*(?::[^=]+)?\s*(?:=[^,]*)?$", part.strip())
        if pm and pm.group(1) not in {"self", "cls", "request", "response", "db"}:
            out.add(pm.group(1))
    return out




_PY_SQL_SINK_RE = re.compile(r"\.\s*execute(?:script)?\s*\(|\.\s*executemany\s*\(")
# SQLAlchemy 2.0 Core/ORM 表达式：`session.execute(select(Model).where(...))`
# 是绑定参数，不是 SQL 文本（M80 FastAPI 实测）。
_PY_ORM_EXPR_RE = re.compile(
    r"^\s*(?:[\w.]+\.)?(?:select|insert|update|delete|"
    r"sql_delete|sql_insert|sql_update)\s*\(", re.I)

# M301：不算“客户端可控”的形参名（连接/会话/文件句柄/自身）。
_PY_NON_INPUT_PARAMS = frozenset({
    "self", "cls", "db", "session", "conn", "connection", "cursor",
    "file", "fp", "engine", "tx", "trx"})


def _py_enclosing_def(source: str, pos: int | None):
    """pos 所在的 def：返回 (函数名, 形参名列表, def 起点)。"""
    if pos is None:
        return None
    defs = list(re.finditer(r"(?m)^[ \t]*(?:async\s+)?def\s+(\w+)\s*\(",
                            source[:pos]))
    if not defs:
        return None
    m = defs[-1]
    params = _balanced_cond(source, m.end())
    names: list[str] = []
    for p in _split_args(params or ""):
        p = p.strip()
        if not p or p in {"*", "/"}:
            continue
        mm = re.match(r"\*{0,2}([A-Za-z_]\w*)", p)
        if mm:
            names.append(mm.group(1))
    return m.group(1), names, m.start()


def _py_is_input_param(source: str, name: str, pos: int | None) -> bool:
    """裸标识符是不是当前函数的**真实形参**（M301 收紧）。

    旧行为：入口区域找不到赋值就 return True —— 于是 ORM 表达式里的
    模型类名（`select(ListingMonitorTask)`）被当成客户端可控值，把
    `session.execute(stmt)` 判成 SQL 注入。现在只认 def 的形参表，
    且排除 self/cls/db/session/conn/file 与全大写常量。
    """
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
        return False
    if name in _PY_NON_INPUT_PARAMS:
        return False
    info = _py_enclosing_def(source, pos)
    if info:
        return name in info[1]
    if pos is None:
        # 兼容旧调用方（无 pos）：按全源码的 def 形参表判断。
        return bool(re.search(
            rf"(?m)^\s*(?:async\s+)?def\s+\w*\s*\([^)]*\b{re.escape(name)}\b",
            source))
    return False


# M307：这些动词几乎都是"某个对象的方法"，跨模块同名函数（如
# distroless-entrypoint.py 的 run(cmd)）不能因为 service.run( 就被绑上。
# 只收"几乎只作为对象方法出现"的动词；get/save/load 这类是常见辅助函数名，
# 收进来会把 dao.get(...) 这种合法跨跳路径判丢（冒烟 [289] 回归）。
_GENERIC_HOP_NAMES = frozenset({
    "run", "execute", "start", "call", "handle", "process", "apply"})


def _py_sink_reachable(source: str, pos: int) -> bool:
    """sink 所在的辅助函数是否真被入口调用（M301 跨跳归属）。

    upload_image 的切片把同模块别的 service 的 `session.execute(stmt)`
    带了进来，入口根本没调用那个 service —— 这种跳不进证据链。
    多跳链路要跟着走：vulpy 的 do_key_create → keygen(Hop 1) → login(Hop 2)，
    sink 在 Hop 2，只查"入口直接调用"会把真漏洞判丢。
    """
    info = _py_enclosing_def(source, pos)
    if not info:
        return True
    name, _params, start = info
    # M307：模块尾部的 `if __name__ == "__main__":` 自测块不属于任何路由，
    # 即使它前面最近的 def 是入口函数也不能算"入口体里"。
    if source.rfind('__name__ == "__main__"', 0, pos) > start:
        return False
    entry = _py_entry_region(source)
    if start < len(entry):
        return True                        # sink 就在入口体里
    if name in _GENERIC_HOP_NAMES:
        # 只认裸调用或 self.xxx（真辅助方法）；service.run(...) 是别的对象的方法。
        bare = re.search(rf"(?<![.\w]){re.escape(name)}\s*\(", entry)
        self_call = re.search(rf"\bself\s*\.\s*{re.escape(name)}\s*\(", entry)
        if not bare and not self_call:
            return False
    seen: set[str] = set()
    queue = re.findall(r"\b([A-Za-z_]\w*)\s*\(", entry)
    while queue and len(seen) < 200:
        cur = queue.pop()
        if cur in seen:
            continue
        seen.add(cur)
        if cur == name:
            return True
        body = _py_function_body(source, cur)
        if body:
            queue.extend(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body))
    return False


def _py_entry_has_no_input(source: str) -> bool:
    """入口完全没有外部输入面（无请求参数、也不读 request）。"""
    entry = _py_entry_region(source)
    m = re.search(r"(?m)^[ \t]*(?:async\s+)?def\s+\w+\s*\(", entry)
    if not m:
        return False                       # 解析不出入口就不启用守卫
    params = _balanced_cond(entry, m.end())
    if params is None:
        return False
    names = []
    for p in _split_args(params):
        p = p.strip()
        if not p or p in {"*", "/"}:
            continue
        mm = re.match(r"\*{0,2}([A-Za-z_]\w*)", p)
        if mm:
            names.append(mm.group(1))
    names = [n for n in names if n not in {"self", "cls"}]
    if names:
        return False
    return not re.search(r"\brequest\b", entry)


_PY_TEXT_WRAP_RE = re.compile(r"^(?:(?:sa|sqlalchemy)\s*\.\s*)?text\s*\(",
                               re.I)


def _py_text_wrapper_inner(expr: str) -> str | None:
    """`text("...") / sa.text(...)` 的内层实参；不是整串包装就返回 None。

    M301：SQLAlchemy 的 `text()` 只是把字符串标成 SQL 文本，值域判定必须
    看**里面的字符串**（`text("SELECT 1")` → 安全；`text(f"...{x}")` → 注入）。
    """
    m = _PY_TEXT_WRAP_RE.match(expr)
    if not m:
        return None
    inner = _balanced_cond(expr, m.end())
    if inner is None:
        return None
    close = m.end() + len(inner)
    if expr[close:].strip() != ")":
        return None
    return inner


_ORM_CHAIN_METHODS = frozenset({
    "where", "limit", "offset", "order_by", "join", "filter", "filter_by",
    "group_by", "having", "options", "distinct", "select_from", "subquery",
    "outerjoin", "with_for_update", "execution_options"})


def _py_strip_outer_parens(expr: str) -> str:
    e = expr.strip()
    while e.startswith("(") and e.endswith(")"):
        inner = _balanced_cond(e, 1)
        if inner is None or inner.strip() != e[1:-1].strip():
            break
        e = e[1:-1].strip()
    return e


def _py_assignments(region: str, name: str) -> list[str]:
    """region 里该名字的**全部**赋值右值（含 PEP 8 折行续行）。"""
    lines = region.split("\n")
    # M372：支持带类型注解的赋值（`stmt: Select = select(...)`）——
    # 旧正则只认 `name =`，SQLAlchemy 常见的注解写法整条漏掉。
    pat = re.compile(
        rf"^[ \t]*{re.escape(name)}\s*(?::\s*[^=\n]+)?=\s*(?!=)(.*)$")
    out: list[str] = []
    i = 0
    while i < len(lines):
        m = pat.match(lines[i])
        if not m:
            i += 1
            continue
        buf = [m.group(1)]
        depth = (sum(lines[i].count(c) for c in "([{")
                 - sum(lines[i].count(c) for c in ")]}"))
        j = i + 1
        while depth > 0 and j < len(lines):
            buf.append(lines[j])
            depth += (sum(lines[j].count(c) for c in "([{")
                      - sum(lines[j].count(c) for c in ")]}"))
            j += 1
        out.append("\n".join(buf).strip())
        i = j
    return out


def _py_function_body(source: str, name: str) -> str:
    m = re.search(rf"(?m)^[ \t]*(?:async\s+)?def\s+{re.escape(name)}\s*\(",
                  source)
    if not m:
        return ""
    nxt = re.search(r"(?m)^[ \t]*(?:async\s+)?def\s+\w+\s*\(",
                    source[m.end():])
    end = m.end() + nxt.start() if nxt else len(source)
    return source[m.start():end]


def _py_reachable_bodies(source: str, limit: int = 60) -> str:
    """入口沿调用链可达的 Python 函数体（M308）。

    白名单/固定重命名常写在被调用的 `save_image(...)` / `upload_helper(...)`
    里，只看入口体（entry_body）会漏证据，把已校验的上传报成任意上传。
    只走**入口真正调用到**的函数，避免把同模块无关方法的校验算进来。
    """
    entry = _py_entry_region(source)
    seen: set[str] = set()
    queue = re.findall(r"\b([A-Za-z_]\w*)\s*\(", entry)
    out: list[str] = []
    while queue and len(seen) < limit:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        body = _py_function_body(source, name)
        if not body:
            continue
        out.append(body)
        queue.extend(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body))
    return "\n".join(out)


def _py_upload_helper_bodies(source: str) -> str:
    """入口把**上传对象本身**交给的辅助函数体（M308/M309）。

    只跟"实参里出现 <upload>.filename 的那个对象"的调用，避免把
    `uploader.upload_image(temp_path)` 这类下游处理函数也算进上传面
    （send_image 就是这样被误判回 True 的）。
    """
    entry = _py_entry_region(source)
    uploads = set(re.findall(r"\b([A-Za-z_]\w*)\s*\.\s*filename\b", entry))
    # 入口自己没读 .filename、直接整体传给辅助函数时，靠注解认上传对象。
    uploads |= set(re.findall(
        r"\b([A-Za-z_]\w*)\s*:\s*(?:UploadFile|FileStorage)\b", entry))
    if not uploads:
        return ""
    called: list[str] = []
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", entry):
        args = _balanced_cond(entry, m.end())
        if not args:
            continue
        if any(re.search(rf"(?<![\w.]){re.escape(u)}\b", args) for u in uploads):
            called.append(m.group(1))
    out: list[str] = []
    for name in dict.fromkeys(called):
        body = _py_function_body(source, name)
        if body:
            out.append(body)
    return "\n".join(out)


def _py_orm_expr(expr: str, source: str, pos: int | None = None,
                 _depth: int = 0) -> bool:
    """表达式是不是 SQLAlchemy ORM 语句对象（绑定参数，永不是 SQL 文本）。

    覆盖三种真实写法：直接构造 `select(Model)...`、变量持有（含折行与
    `.where/.limit` 链式追加）、以及 `self._xxx_stmt(...)` 这类只返回
    语句对象的构造函数。
    """
    if _depth > 3:
        return False
    e = _py_strip_outer_parens(expr)
    if _PY_ORM_EXPR_RE.match(e):
        return True
    # M372：链式语句对象（`stmt.where(...).limit(...)`）与 ORM 条件链
    # （`t.c.x == v` / `.in_(...)`）—— 旧实现只认 `select(` 开头，链式
    # 追加后的表达式整条漏判。含 `text(` 的不算（那是真的 SQL 文本）。
    if (re.search(r"\.\s*(?:where|filter|filter_by|in_|join|order_by|"
                  r"limit|offset|group_by|having)\s*\(", e)
            and not re.search(r"\btext\s*\(", e)):
        return True
    if re.fullmatch(r"[A-Za-z_]\w*", e) and pos is not None:
        region = _py_local_region(source, pos)
        for rhs in _py_assignments(region, e):
            rhs = _py_strip_outer_parens(rhs)
            if _PY_ORM_EXPR_RE.match(rhs):
                return True
            m = re.match(r"([A-Za-z_]\w*)\s*\.\s*(\w+)\s*\(", rhs)
            if (m and m.group(2) in _ORM_CHAIN_METHODS
                    and m.group(1) != e
                    and _py_orm_expr(m.group(1), source, pos, _depth + 1)):
                return True
            if (re.match(r"[A-Za-z_][\w.]*\s*\(", rhs)
                    and _py_orm_expr(rhs, source, pos, _depth + 1)):
                return True
        # M372：形参在调用点收到的是 ORM 语句
        # （`_fetch_batch(stmt.where(...))` 里的 `session.execute(stmt)`）。
        if _py_param_receives_orm(source, e, pos, _depth):
            return True
        return False
    m = re.match(r"(?:self\s*\.\s*)?([A-Za-z_]\w*)\s*\(", e)
    if m:
        fname = m.group(1)
        body = _py_function_body(source, fname)
        if body:
            return bool(_PY_ORM_EXPR_RE.search(body)
                        or re.search(r"\.\s*(?:where|limit|offset|order_by)\s*\(",
                                     body))
        # 函数体不在切片里、名字明显是"造语句"的构造器 —— 按语句对象处理。
        if re.search(r"(?:_stmt|_statement|_query|_select|_clause)$", fname, re.I):
            return True
    return False


def _py_param_receives_orm(source: str, name: str, pos: int | None,
                           _depth: int = 0) -> bool:
    """该形参在**调用点**收到的是不是 ORM 语句（M372）。

    `_fetch_batch(stmt)` 里 `session.execute(stmt)` 的 `stmt` 是形参，
    局部区域看不到赋值；但调用点写的是 `_fetch_batch(stmt.where(...))`。
    只看"形参 = 客户端可控"会把 fojin 的三个导出接口全判成注入。
    """
    if _depth > 3:
        return False
    info = _py_enclosing_def(source, pos)
    if not info:
        return False
    fname, params, _start = info
    if name not in params:
        return False
    idx = params.index(name)
    for m in re.finditer(rf"(?<![\w.]){re.escape(fname)}\s*\(", source):
        before = source[max(0, m.start() - 40):m.start()]
        if re.search(r"\b(?:async\s+)?def\s+$", before):
            continue                       # 定义本身，不是调用
        args = _balanced_cond(source, m.end())
        if args is None:
            continue
        parts = _split_args(args)
        if idx >= len(parts):
            continue
        if _py_orm_expr(parts[idx], source, m.start(), _depth + 1):
            return True
    return False


def python_entry_sql_sink(source: str, entry_name: str = "") -> bool:
    """入口函数体（含其可达辅助函数）里是否有 SQL 执行调用（M372）。

    `NO_SQL_SINK` 旧判据看**整份文件**有没有 `.execute`：只要文件里
    别处有一处执行，入口体无 SQL 也会放行（apowerb 的 `list_skills` /
    `list_tool_configs` 就是这么进的 A 板）。这里从入口函数出发，沿
    调用链只走它**真正调用到**的函数。
    """
    entry = (_py_function_body(source, entry_name) if entry_name
             else _py_entry_region(source))
    if not entry:
        return bool(_PY_SQL_SINK_RE.search(source))
    seen: set[str] = set()
    queue = list(re.findall(r"\b([A-Za-z_]\w*)\s*\(", entry))
    hay = entry
    while queue and len(seen) < 60:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        body = _py_function_body(source, name)
        if not body:
            continue
        hay += "\n" + body
        queue.extend(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body))
    return bool(_PY_SQL_SINK_RE.search(hay))


def python_sqli_verdict(source: str) -> bool | None:
    """Python SQLi：参数化/ORM → False；格式化拼接且非常量/数值转换 → True。

    可逐行核对的事实（与 Java `${}` vs `#{}` 同构）：
      · `execute(sql, (x,))` / `execute(sql, {...})` —— 参数化 → safe
      · `cursor.execute("... WHERE id = " + int(x) + ...)` —— 值域锁死 → safe
      · `f"... WHERE id = {x}"` / `"... %s" % x` / `"... " + x` / `.format(x)`
        且 x 非纯数值转换 → True
    三态：无 sink → None；每个 sink 都安全 → False；任一 sink 可注入 → True。
    """
    if not _PY_SQL_SINK_RE.search(source):
        # 只有 ORM 调用：filter/filter_by/get 按字段绑定，天然参数化
        if re.search(r"\.\s*(?:filter|filter_by|get|query|first|all)\s*\(", source):
            return False
        # M120：**非 execute 形态的参数化封装**。fastapi-realworld 的
        # `databases` 库走自己的方法名：
        #     await self._force_fetch(query, values={"slug": slug})
        # SQL 里是 `:slug` 占位符，值是**另一个实参** —— 与
        # `execute(sql, (x,))` 完全同构，只是方法名不在 sink 词表里。
        # 判据挂机制：SQL 字面量里有占位符（`:name` / `$1` / `%(x)s` / `?`）
        # 且同一次调用还带第二个实参。
        for m in re.finditer(r"\b\w*(?:fetch|execute|select|query|run)\w*\s*\(",
                             source, re.I):
            args = _balanced_cond(source, m.end())
            if args is None:
                continue
            parts = _split_args(args)
            if len(parts) < 2 or not parts[1].strip():
                continue
            first = parts[0]
            if re.search(r"[:$][A-Za-z_]\w*|\$\d+|%\([^)]*\)s|\?", first):
                return False           # 占位符 + 独立实参 = 绑定
        return None
    # M301：入口没有任何外部输入面（无请求参数也不读 request）——
    # 无论切片里带进来多少个 execute(...)，都不可能是客户端驱动的注入。
    if _py_entry_has_no_input(source):
        return False
    saw_safe = False
    for m in _PY_SQL_SINK_RE.finditer(source):
        # M334：`scan_use_case.execute(request)` 是业务用例调用，不是 SQL。
        # CLI/服务层常用 *UseCase.execute(...) 承载请求对象，裸 .execute 会把
        # 它当 SQL 文本；先按接收者名排除（只排除 *use_case/*usecase）。
        _prefix = source[max(0, m.start() - 64):m.start()]
        if re.search(r"\b\w*use_?case\s*$", _prefix, re.I):
            continue
        args = _balanced_cond(source, m.end())
        if args is None:
            continue
        parts = _split_args(args)
        if not parts:
            continue
        if len(parts) >= 2 and parts[1].strip():
            saw_safe = True            # 带参数元组/字典 → 参数化
            continue
        sql = parts[0].strip()
        if _py_orm_expr(sql, source, m.start()):
            saw_safe = True            # SQLAlchemy ORM 语句对象，绑定参数
            continue
        # M301：sink 在 Hop 段里、但入口根本没调用那个辅助函数 —— 不进证据链。
        if not _py_sink_reachable(source, m.start()):
            continue
        nat = _py_value_text_capable(sql, source, pos=m.start())
        if nat is True:
            return True
        if nat is False:
            saw_safe = True
    return False if saw_safe else None


def _py_entry_region(source: str) -> str:
    """入口方法自身区域：跨文件辅助/证据/配置段之前（Module 24）。

    赋值链只在该区域内追。pygoat 实测反例：切片后段带着 User 模型类，
    `username = db.Column(...)` 会把入口的
    `username = request.form.get(...)` 遮蔽成 None —— "最后一次赋值
    wins" 的约定只在入口体内部成立，辅助段里同名赋值是**别的函数**的
    局部变量，不是这条链的事实。
    """
    for marker in ("// ---- 跨文件辅助", "// ---- 跨文件证据", "// ---- 相关配置"):
        i = source.find(marker)
        if i >= 0:
            source = source[:i]
    return source


def _py_local_region(source: str, pos: int) -> str:
    """sink 所在函数的局部区域（Module 24 修正版）。

    从 sink 位置向上找最近的段标记（`// ----` 头或 `// 来自 x:N [Hop n]`），
    区域从标记之后开始到 sink 为止；sink 在入口体里则从头开始。
    两个反例一起解：
      · pygoat：sink 在入口体，hop 段的 User 模型 `username = db.Column(...)`
        不得遮蔽入口的 `request.form` 赋值（段在 sink 之后，天然排除）；
      · 多跳：sink 在 dao 的 Hop 2 段里，`sql = "..."` 赋值就在同段——
        只看入口区域会把它切掉（冒烟 [62] 的真实回归）。
    """
    starts = [m.start() for m in re.finditer(r"// ----|// 来自 ", source)
              if m.start() < pos]
    seg = starts[-1] if starts else 0
    return source[seg:pos]


# M371：SQL 标识符/值转义函数 —— 名字里带 sql/ident/quote 的视为已清洗。
# 不按 "escape" 泛匹配：`escape_html` 不做 SQL 转义，不能当安全证据。
_PY_SQL_SANITIZER_RE = re.compile(r"(?:sql|ident|quote)", re.I)
# 值域透传包装：只剥这几个壳，其余未知调用一律不猜。
_PY_TRANSPARENT_WRAPPERS = frozenset({"str", "repr", "format"})


def _py_value_text_capable(expr: str, source: str, depth: int = 0,
                           pos: int | None = None) -> bool | None:
    """SQL 文本表达式能否携带运行时值（三态）。None=查不出，保守不判。"""
    if depth > 3:
        return None
    e = expr.strip()
    if not e:
        return None
    # 顶层括号包裹（pygoat 实测：`sql_query = (\n  f"SELECT ... {x}"\n)`，
    # 长表达式按 PEP 8 折行是最常见的写法）—— 剥到最内层再走正常分支。
    while e.startswith("(") and e.endswith(")"):
        inner = _balanced_cond(e, 1)
        if inner is None or inner.strip() != e[1:-1].strip():
            break
        e = e[1:-1].strip()
    # 纯字面量（无任何插值/拼接痕迹）。Python 字符串单双引号都合法 ——
    # vulpy 的 `request.form.get('username')` 里实参就是单引号字面量，
    # 只认双引号会让"实参是常量"判成 None（实测 bad 侧真漏洞因此丢判）。
    if re.fullmatch(r"(?:f|rf|fr|r)?['\"][^'\"]*['\"](?:\s*%s*)?", e) and "{" not in e \
            and "+" not in e and "%" not in e and ".format(" not in e:
        return False
    # M301：SQLAlchemy text(...) 只是"这是 SQL 文本"的包装，剥开看内层。
    _inner = _py_text_wrapper_inner(e)
    if _inner is not None:
        return _py_value_text_capable(_inner, source, depth + 1, pos=pos)
    # f-string / % / + / .format
    # f-string 必须有 f 前缀：普通字符串里的 '{}' 占位符（vulpy 的
    # "... username = '{}'".format(x)）会让 `{` 出现在表达式里，若只看
    # 花括号就把 .format 调用误路由进来 —— 花括号里没有内容可分析，
    # 返回 None，真漏洞静默丢失（vulpy bad 实测）。
    if re.match(r"(?:[rR][fF]|[fF][rR]?)[\"']", e) and "{" in e:
        # f-string：花括号里的表达式
        natures = []
        for im in re.finditer(r"\{([^{}]+)\}", e):
            natures.append(_py_interp_text_capable(im.group(1), source, depth,
                                                     pos))
        if natures and all(n is False for n in natures):
            return False
        if any(n is True for n in natures):
            return True
        return None
    if "%s" in e or "'%" in e or '"%' in e or re.search(r"\"\s*%\s", e):
        # 顶层 % 运算符：必须找**字符串字面量之外**的 % —— SQL 里满是
        # '%s' 占位符，瞎抓第一个 % 会把 `s" % uid` 当成插值列表。
        in_s = in_d = False
        last = -1
        for i, ch in enumerate(e):
            if ch == '"' and not in_s:
                in_d = not in_d
            elif ch == "'" and not in_d:
                in_s = not in_s
            elif ch == "%" and not in_s and not in_d:
                last = i
        if last != -1:
            rhs = e[last + 1:].strip()
            if rhs.startswith("(") and rhs.endswith(")"):
                rhs = rhs[1:-1]
            natures = [_py_interp_text_capable(a, source, depth, pos)
                       for a in _split_args(rhs)]
            if natures and all(n is False for n in natures):
                return False
            if any(n is True for n in natures):
                return True
        return None
    if ".format(" in e:
        call_args = _balanced_cond(e, e.find(".format(") + len(".format("))
        if call_args is not None:
            natures = [_py_interp_text_capable(a, source, depth, pos)
                       for a in _split_args(call_args)]
            if natures and all(n is False for n in natures):
                return False
            if any(n is True for n in natures):
                return True
        return None
    if "+" in e:
        parts = [p for p in e.split("+") if p.strip()]
        natures = [_py_value_text_capable(p, source, depth + 1, pos=pos)
                   for p in parts]
        if natures and all(n is False for n in natures):
            return False
        if any(n is True for n in natures):
            return True
        return None
    # 裸变量：沿赋值链追；追不到时看它是不是**函数形参** ——
    # 形参就是客户端可控值（多跳切片里 dao.fetch(uid) 的 uid 正是这种）。
    # 裸变量：沿赋值链追；追不到时看它是不是**函数形参** ——
    # 形参就是客户端可控值（多跳切片里 dao.fetch(uid) 的 uid 正是这种）。
    if re.fullmatch(r"[A-Za-z_]\w*", e):
        region = _py_local_region(source, pos) if pos is not None \
            else _py_entry_region(source)
        lines = region.split("\n")
        pat = re.compile(rf"^[ \t]*{re.escape(e)}\s*(?::\s*[^=\n]+)?=[^=]")
        rhs = None
        d = 0
        i = 0
        while i < len(lines):
            ln = lines[i]
            if d == 0:
                m = pat.match(ln)
                if m:
                    # 语句级赋值（括号深度 0 处）才作数：多行调用里的
                    # 关键字实参 `sql_query=sql_query,` 与赋值同貌，
                    # pygoat 实测会把右值遮成 'ql_query,'。
                    # 从 '=' 之后吃到括号配平（PEP 8 多行右值）。
                    buf = [ln[m.end():]]
                    dd = ln.count("(") + ln.count("[") - ln.count(")") - ln.count("]")
                    j = i + 1
                    while dd > 0 and j < len(lines):
                        buf.append(lines[j])
                        dd += lines[j].count("(") + lines[j].count("[") \
                            - lines[j].count(")") - lines[j].count("]")
                        j += 1
                    rhs = "\n".join(buf).strip()
                    i = j
                    continue
            d += ln.count("(") + ln.count("[") - ln.count(")") - ln.count("]")
            if d < 0:
                d = 0
            i += 1
        if rhs is not None:
            return _py_value_text_capable(rhs, source, depth + 1, pos=pos)
        if _py_is_input_param(source, e, pos):
            return True
        return None
    # 方法调用：int()/float()/len() 锁死值域；str(x)/foo(x) 取实参值域。
    if re.fullmatch(r"(?:int|float|len|bool)\s*\([^()]*\)", e):
        return False
    # Flask 请求读取就是外部输入（vulpy：request.form.get('username')）。
    # 判据挂机制不挂写法：form/args/values/cookies/headers/json/data/files。
    # M88 增量：Django 的 `request.GET` / `request.POST` / `request.FILES` /
    # `request.body` / `request.META`，以及 DRF 的 `request.query_params`。
    # 前三者在 Django 里是 QueryDict（`.get('x')` / `['x']` 两种取法），
    # `request.body` 是原始字节流 —— 与 Flask 的 `request.data` 同级。
    if re.search(r"\brequest\s*\.\s*(?:form|args|values|cookies|headers|json|"
                 r"data|files|GET|POST|FILES|body|META|query_params)\b", e):
        return True
    mm = re.match(r"[\w.]+\s*\(", e)
    if mm:
        # M371：**不能把任意函数调用当透传包装**。旧实现把
        # `quote_sqlite_ident(table)` 剥壳成 `table`，于是专门做标识符
        # 白名单转义的函数反而被判成注入源（MimirQ 实测）。
        # 现在：已知转义/白名单函数 → False；已知透传（str/repr/format）
        # → 剥壳看实参；其余未知调用 → None（与 Java `_concat_only_sanitized`
        # 的"未知调用不退 True"同口径）。
        callee = re.match(r"([\w.]+)\s*\(", e).group(1).split(".")[-1]
        if _PY_SQL_SANITIZER_RE.search(callee):
            return False
        if callee not in _PY_TRANSPARENT_WRAPPERS:
            return None
        args = _balanced_cond(e, mm.end())
        # 关键字实参取值：`f(sql=sql)` 的值域跟 `sql` 走，不是跟着字面名
        # "sql=sql" 走（pygoat 实测：kwargs 形态在真实代码里常见）。
        parts2 = []
        for a in _split_args(args or ""):
            a = a.strip()
            km = re.match(r"[A-Za-z_]\w*\s*=\s*(.+)$", a, re.S)
            parts2.append(km.group(1).strip() if km else a)
        natures = [_py_interp_text_capable(a, source, depth + 1, pos)
                   for a in parts2]
        if natures and all(n is False for n in natures):
            return False
        if any(n is True for n in natures):
            return True
    return None


def _py_interp_text_capable(expr: str, source: str, depth: int = 0,
                            pos: int | None = None) -> bool | None:
    """插值表达式（f-string 花括号 / % 元组元素 / format 实参）的值域。

    M301：带 pos 时按**sink 所在函数**找局部赋值（旧实现只看入口区域，
    Hop 段的 `stmt = select(...)` 完全看不见）；找不到赋值时只认真正的
    形参，模型类名 / 模块别名 / 常量一律返回 None，不再无条件判 True。
    """
    e = expr.strip()
    if re.fullmatch(r"-?\d+(?:\.\d+)?", e):
        return False
    if re.fullmatch(r"(?:int|float)\(([^()]*)\)", e):
        return False                      # int()/float() 转换锁死值域
    if re.fullmatch(r"[A-Za-z_]\w*", e):
        region = (_py_local_region(source, pos) if pos is not None
                  else _py_entry_region(source))
        rhs = None
        for am in re.finditer(
                rf"(?m)^[ \t]*{re.escape(e)}\s*(?::\s*[^=\n]+)?=\s*(.+)$",
                region):
            rhs = am.group(1)
        if rhs is not None:
            return _py_value_text_capable(rhs, source, depth + 1, pos=pos)
        if _py_is_input_param(source, e, pos):
            return True                   # 真形参：客户端可控
        return None                       # 类名/模块/常量：不判
    return _py_value_text_capable(e, source, depth + 1, pos=pos)


_PY_TPL_STRING_RE = re.compile(r"\brender_template_string\s*\(|\bMarkup\s*\(|\bmarkupsafe\s*\.\s*Markup\s*\(")
_PY_TPL_SAFE_RE = re.compile(r"\brender_template\s*\(")


# M321：Django / Flask 的"原样回显"响应 —— `HttpResponse(x)` 默认
# text/html 且不做转义；`make_response(x)` 同理。
_PY_ECHO_SINK_RE = re.compile(
    r"(?<![\w.])(?:HttpResponse|HttpResponseBadRequest|HttpResponseNotFound|"
    r"make_response)\s*\(")
_PY_ECHO_ESCAPE_RE = re.compile(
    r"\b(?:escape|html\s*\.\s*escape|markupsafe\s*\.\s*escape|"
    r"conditional_escape)\s*\(")
_PY_ECHO_SAFE_CTYPE_RE = re.compile(
    r"""["'](?:text/plain|application/json|application/xml|text/xml)""")


def _py_echo_xss(source: str) -> bool | None:
    """`HttpResponse(可控值[, content_type])` 反射型 XSS（M321）。"""
    body = entry_body(source)
    if not body:
        return None
    verdicts: list[bool | None] = []
    for m in _PY_ECHO_SINK_RE.finditer(body):
        args = _balanced_cond(body, m.end())
        if not args:
            continue
        parts = [p.strip() for p in _split_args(args) if p.strip()]
        if not parts:
            continue
        first = parts[0]
        if _PY_ECHO_ESCAPE_RE.search(first):
            verdicts.append(False)
            continue
        # Jinja 文件模板的渲染结果已经自动转义；jsonify 也不是 HTML。
        if re.match(r"\s*(?:render_template|render|jsonify|JsonResponse|"
                    r"HttpResponseRedirect)\s*\(", first):
            verdicts.append(False)
            continue
        nature = _py_value_text_capable(first, source)
        if nature is False:
            verdicts.append(False)
            continue
        if nature is None:
            verdicts.append(None)
            continue
        ctype = None
        for p in parts[1:]:
            if p.startswith("content_type="):
                ctype = p.split("=", 1)[1].strip()
            elif not re.match(r"\w+\s*=", p):
                ctype = p
        if ctype is None:
            verdicts.append(True)          # 默认 text/html
        elif _PY_ECHO_SAFE_CTYPE_RE.search(ctype):
            verdicts.append(False)         # 显式非 HTML 类型
        elif ctype.strip() in ('""', "''", "None"):
            # 空 content-type：是否被嗅探取决于 nosniff，规则不表态
            verdicts.append(None)
        else:
            verdicts.append(True)          # 显式 text/html 等
    if any(v is True for v in verdicts):
        return True
    if verdicts and all(v is False for v in verdicts):
        return False
    return None


def python_xss_verdict(source: str) -> bool | None:
    """Python XSS（Module 11）：Jinja2 模板机制的确定性判定。

    可逐行核对的事实：
      · `render_template("x.html", k=v)` —— Jinja2 默认对变量自动转义，
        文件模板不走 `|safe` 过滤器的形态判 safe（模板内容有 |safe 时
        由切片证据段另行暴露，此处按机制判 False）
      · `render_template_string(f"...{x}...")` / `Markup(x)` —— 字符串
        模板**没有**文件模板的自动转义语境（vulnhuntr 的经典结论：
        SSTI/XSS 双漏洞），实参可携带外部输入 → True
    三态：无 sink → None；sink 实参全常量/数值 → False；任一可达 → True。
    """
    # M321：先看 Django/Flask 的 HttpResponse / make_response 原样回显
    _echo = _py_echo_xss(source)
    if _echo is True:
        return True
    if not (_PY_TPL_STRING_RE.search(source) or _PY_TPL_SAFE_RE.search(source)):
        return _echo
    saw_safe = False
    for m in _PY_TPL_STRING_RE.finditer(source):
        args = _balanced_cond(source, m.end())
        if args is None:
            continue
        parts = [p for p in _split_args(args) if p.strip()]
        if not parts:
            continue
        natures = [_py_value_text_capable(p, source) for p in parts]
        if natures and all(n is False for n in natures):
            saw_safe = True
            continue
        if any(n is True for n in natures):
            return True
        return None                      # 查不出 → 交模型，不假装安全
    for m in _PY_TPL_SAFE_RE.finditer(source):
        args = _balanced_cond(source, m.end())
        if args is None:
            continue
        parts = [p for p in _split_args(args) if p.strip()]
        if len(parts) >= 2 and not parts[0].strip().startswith(("f", 'f"')):
            saw_safe = True              # 文件模板 + 显式变量 → 自动转义
    if saw_safe:
        return False
    return _echo


_PY_CMDSINK_RE = re.compile(
    r"\bos\s*\.\s*system\s*\(|\bos\s*\.\s*popen\s*\(|"
    r"subprocess\s*\.\s*(?:Popen|call|run|check_output|check_call)\s*\(")
_PY_SHELL_TRUE_RE = re.compile(r"shell\s*=\s*True")
_PY_SHLEX_RE = re.compile(r"shlex\s*\.\s*(?:quote|split|join)\s*\(")


def python_cmdi_verdict(source: str) -> bool | None:
    """Python CMDi：列表传参（shell=False）→ False；字符串命令拼接进
    `os.system` / `shell=True` 且无 shlex → True。

    三态：无 sink → None；外部输入进字符串命令且无 shlex → True；
    全部 sink 都走列表传参或 shlex 加固 → False。
    """
    if not _PY_CMDSINK_RE.search(source):
        return None
    if _PY_SHLEX_RE.search(source):
        return False
    tainted = False
    safe = False
    for m in _PY_CMDSINK_RE.finditer(source):
        # M307：跨跳归属 —— 入口没调用到的辅助函数里的 subprocess 不算。
        # codex-lb 的 cache_isolation_probe 因通用方法名 .run() 被贴进
        # 别的模块的 subprocess.run(...)，入口根本没调它。
        if not _py_sink_reachable(source, m.start()):
            continue
        args = _balanced_cond(source, m.end())
        if args is None:
            continue
        call_seg = source[m.start(): m.end() + len(args or "") + 40]
        parts = _split_args(args)
        if not parts:
            continue
        first = parts[0].strip()
        is_list = first.startswith("[")
        has_shell_true = _PY_SHELL_TRUE_RE.search(call_seg) is not None
        if is_list and not has_shell_true:
            safe = True                   # 列表传参：参数边界由 execve 保证
            continue
        nat = _py_value_text_capable(first, source, pos=m.start())
        if nat is True:
            tainted = True
        else:
            # M307：nat is None = "证明不了外部输入流进命令参数"。
            # 旧实现仅凭"入口有形参"就兜底判 True，纯内部命令（探针/运维脚本）
            # 会被整片报成 CMDi；现在 None 保持 None，只认确定性的 True。
            safe = safe or nat is False
    if tainted:
        return True
    return False if safe else None


_PY_SUBJECT_RE = re.compile(
    r"Depends\s*\(\s*get_current_user\s*\)|@login_required|@jwt_required|"
    r"\bcurrent_user\b|\bg\s*\.\s*user\b|\bg\s*\.\s*current_user\b|"
    r"\brequest\s*\.\s*user\b|get_jwt_identity\s*\(|@requires_auth"
    r"|getLoginUserId\s*\(|getLoginUser\s*\(", re.I)
# Module 37：JWT 主体链第二形态（VAmPI）。Connexion/OpenAPI 无装饰器，
# 主体经 `User.decode_auth_token(token)` 解出 claim 再取 `resp['sub']`
# 作查询键 —— 机制与 get_jwt_identity 完全同类（"是谁"由 token 决定）。
_PY_SUBJECT_RE_JWT = re.compile(
    r"\bdecode_auth_token\s*\(|\[\s*['\"]sub['\"]\s*\]", re.I)
