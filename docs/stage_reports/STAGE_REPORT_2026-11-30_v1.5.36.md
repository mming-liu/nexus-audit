# STAGE REPORT · v1.5.36（M491–M494：查询构建器 SQLi / Location 敏感 Token / MCP Tool 入口 / B 板高敏雷达）

> 日期：2026-11-30 ｜ 基线：v1.5.35（`eb53a5f`，门禁 1,904）
> 主题：补齐 AjQL/ORM 查询构建器 sink 与「Location 头泄漏 CSRF token」类目；
> 把 MCP / AI Agent `Tool` 纳入入口发现；B 板新增只读「高敏写接口雷达」。
> 结论：smoke **PASS**（`[359]` 17 项）/ triage **16/16** / doctor PASS /
> OWASP 回归零漂移（A 15、B 新增 0、合计 1,355）；
> rebuild（`fffc62a1`）两条目标 CVE 成功召回、4 条 11-28 假阳保持清零；
> 11-28/11-29 离线复扫 **A = 0**，未引入新假 A。

## 〇、背景（M489 尸检 → 本轮补召回）

v1.5.35 的 rebuild 尸检定位了四条漏检方向，本轮取其中三条落地：

| # | 尸检结论 | 本轮动作 |
|---|---|---|
| ① | `Application.createQueryNoFilter(...)` 不在 SQL sink 词表，AjQL 查询整类静默放行 | M491.1：纳入 5 种查询构建器 + 拼接/引号转义判据 |
| ② | 现有 redir 只判「host 是否可控」，没有「Location 泄漏 CSRF token」类目 | M491.2：新增独立高信噪比分支 |
| ③ | `QueryRecords implements Tool` 不是 HTTP controller，切片器 0 单元 | M492：Java/Python MCP Tool 入口发现 |
| ④ | 泛实体 `record-save` 批量赋值归因 | 本轮不做（字段归属仍无法在切片内闭合） |

## 一、M491：SQL 查询构建器 sink + 重定向敏感 Token

### 1) 查询构建器 sink 词表

`SQLI_QUERY_BUILDER_RE` 覆盖：

```
createQuery(  createQueryNoFilter(  createNativeQuery(
createSQLQuery(  createCustomQuery(
```

分工要点（11-28 复扫踩出来的）：

- **`SQLI_JPA_QUERY_RE` 保持只认 `createQuery` / `createNativeQuery`**。
  它的下游是 JPQL 绑定参数判据；把 AjQL 也塞进去会把
  `"select ..." + " ... where x = ?"` 这种跨行字面量当成拼接注入，
  首轮复扫实测 **+12 条假 A**（commentList / listApprovals / fetchFeeds …）。
- 新构建器统一走 `_sql_query_builder_concat_verdict()`：
  - sink 实参（含变量赋值链、可达同文件 helper）里有 `+` /
    `String.format` / `StringBuilder.append`；
  - 拼接项里有外部输入（请求读取、入口 String 形参、派生变量）；
  - 没有 `?`/`:name` + `.setParameter(...)` 绑定；
  - 防护只有 `escapeSql` / `replace("'", "''")` 这类**引号转义**，且：
    - 引号**外**的转义 → 不算清洗（`"priority = " + escapeSql(v)`）；
    - 引号内的裸外部值 → 仍可闭合引号，不算清洗；
    - 引号内且变量先经 `escapeSql` 清洗 → 有效防护，不判 True。

### 2) 目标样本（rebuild `fffc62a1`）

| 单元 | 旧 | 新 | 说明 |
|---|---|---|---|
| `ProjectTaskController.taskList` | False | **True** | `plan` → `buildCustomPlanSql` → `"priority = " + escapeSql(planValue)`，引号外拼接（CVE-2026-129872） |
| `FilePreviewer.ooPreview` | False | **True** | `sendRedirect(previewUrl)`，helper `getFileFullUrl` 把 `_csrfToken` 拼进 URL（CVE-2026-129873） |
| `ClassificationController.loadDataItems` | False | **False** | M488 参数化豁免（`baseSql + "parent = ?"` + `setParameter`）保持 |
| `FileDownloader.download` 等 3 条下载 | B | **B** | `SERVER_BUILT_REDIRECT` 不清零 |

### 3) Location 敏感 Token 分支

新分支位于「无 sink 早退」之前（sink 可在可达 Hop helper 里），三条同时成立：

1. 入口或可达 Hop helper 有下发 Location 的 sink；
2. 跳转目标构造链（含 `+` / `String.format` / `append`）里出现敏感参数
   （`_csrfToken` / `csrf_token` / `access_token` / `id_token` /
   `session_id` / `jwt` / `api_key` 等）且是 URL/查询串形态；
3. 目标由外部参数参与构造（请求读取 / 入口 String 形参 / 派生变量）。

两个精度闸门（都是复扫实测加的）：

- **URL 形态窗口**：`map.put("csrfToken", "sk:" + shareKey)` 这类模板变量
  赋值不算泄漏 —— 否则 `FileShareController.viewSharedFile` 会从 B 弹回 A；
- **路径互斥**：`FilePreviewer.ooEditor` 在 `if (isUseOoPreview())` 才调 helper，
  而 helper 里的 `sendRedirect` 在 `if (!isUseOoPreview())` 下 —— 两条路径
  不可能同时成立，判 False。

`wild_noise` 同步：`SERVER_BUILT_REDIRECT` 对含敏感凭据参数的跳转**不再生效**，
避免真泄漏被「host 由服务端决定」压回 B。

## 二、M492：MCP / AI Agent `Tool` 入口发现

### 1) Java（`JavaSlicer._mcp_tool_units`）

只认显式契约，不泛扫 `ToolUtil`：

- `implements Tool` / `McpTool` / `FunctionTool`（词边界，`ToolHelper` 不中）；
- 或方法/类带 Spring AI / LangChain4j `@Tool`；
- 执行方法：`execute` / `call` / `run` / `invoke` / `tool`
  （rebuild 的 `Tool` 接口方法就叫 `tool`）+ 带 `@Tool` 的方法；
- 同文件其它方法作为辅助方法拼进切片；`entry_kind="mcp_tool"`，不标路由。

实测 rebuild：**450 → 473 单元**，其中 `aibot2` **0 → 23** 个 `mcp_tool`，
`QueryRecords.tool` 被发现（切片 8.4 KB，含 `queryByName/queryByFilter/queryList`）。

### 2) Python（`WebTreeSitterSlicer._mcp_tool_units`）

追加式识别 `@mcp.tool` / `@server.call_tool` / `@tool`（末段标识符精确匹配），
`@mcp.resource` 与普通 `DateUtils` 不收；同样标 `entry_kind="mcp_tool"`。

### 3) `CodeUnit.entry_kind`

新增字段默认 `"http"`，MCP 单元标 `"mcp_tool"`；下游可按入口类型分账，
不再把 `QueryRecords.tool(String arguments)` 与 Controller 混淆。

## 三、M493：B 板高敏写接口雷达

`LIVE_HUNT_REPORT.md` 板块 B 末尾新增只读小节：

- 仅 `noise_code == UNVERIFIED_WILD_AUTHZ`；`AUTHZ_CLASS_OR_BASE_GUARD`
  等其它降噪码一律排除；
- unit / 路由命中高敏写关键词：`delete|remove|assign|grant|role|perm|admin|
  upload|install|import|export|password|reset|config|save|updateStatus`；
- 读/判定前缀（`has/is/can/check/get/list/query/view/search/count/...`）不收 ——
  `CustomFormDataController.hasCreatePermission` 这类权限检查不进写接口雷达；
- 每仓最多 5 条，按 (关键词权重, 命中数, r90) 降序；
- `r90 = 90 − HEAD 距今天数`（0–90，越大越新）；
- **不修改** A/B 分板与 `by_status`：报告头、`live_hunt_counts` 注释、
  JSON 计数三者逐字一致。

实测（11-29 缓存）：

| REPO | 雷达条数 | 样例 |
|---|---|---|
| CordysCRM | 5 | `ApprovalCommentController.delete` / `ClueController.batchDelete` / `ContractPaymentRecordController.batchDelete` / `CustomerContactController.batchDelete` / `FollowUpPlanCommentController.delete` |
| MyProject-SDAgent | 5 | `AdminKnowledgeController.deleteUrlImport` / `deleteUrlImportItem` / `deleteDocument` / `deleteFolder` / `rejectUrlImport` |

`LIVE_HUNT_REPORT.md` 已用 11-29 09:07 的同源 records 重生成：
除新增雷达 17 行外，A/B 行、状态计数、表头 **逐字未变**（A 3 / B 257）。

## 四、M494：门禁、rebuild 召回对照与回归

### 1) `[359]` 门禁（17 项）

| 组 | 断言 |
|---|---|
| M491 | `createQueryNoFilter` + escapeSql（引号外）→ True；`createNativeQuery` / `createSQLQuery` 拼接 → True；`createCustomQuery(String.format)` → True |
| M491 | M488 参数化 `createQuery` / `createQueryNoFilter` + setParameter → False；引号内 escapeSql 不判 True |
| M491 | `sendRedirect` 拼 `_csrfToken` + 外部 `src` → True；`QiniuCloud.makeUrl` 签名下载 → B |
| M492 | Java `implements Tool` + `execute()` → `mcp_tool`；普通 `StringTool` / `DateUtils` 不收 |
| M492 | Python `@mcp.tool()` / `@server.call_tool` → `mcp_tool`；`@mcp.resource` 不收 |
| M493 | 每个 REPO ≤5；仅 `UNVERIFIED_WILD_AUTHZ`；不出现 Guard/其它降噪码；A/B 计数不变 |

### 2) rebuild（`fffc62a1`）召回对照

| 类目 | 单元 | verdict | 噪声码 | A 板 | 结论 |
|---|---|---|---|---|---|
| sqli | `ProjectTaskController.taskList` | True | — | ✔ | **CVE-2026-129872 召回** |
| redir | `FilePreviewer.ooPreview` | True | — | ✔ | **CVE-2026-129873 召回** |
| sqli | `ClassificationController.loadDataItems` | False | — | ✘ | M488 假阳保持清零 |
| redir | `FileDownloader.download` | True | SERVER_BUILT_REDIRECT | ✘ | 11-28 假阳保持清零 |
| redir | `FileManagerController.download` | True | SERVER_BUILT_REDIRECT | ✘ | 同上 |
| redir | `FileShareController.viewSharedFile` | True | SERVER_BUILT_REDIRECT | ✘ | 同上 |
| redir | `FilePreviewer.ooEditor` | False | — | ✘ | 新增路径互斥对照 |

附加：M491 还浮出一条**规则真阳**（非假 A）——
`RelatedListController.relatedList` 的 `sort` 经 `escapeSql` 后
直接拼进 `order by`，属「引号转义拼在子句位置」；已记录待人工核验，
不计入离线 A 板（离线 A = 0）。

### 3) 全量离线重放（空账本，`max_roots=0`，`min_units=8`）

| 口径 | 11-28（rebuild / access / MovieClaw） | 11-29（SDAgent / CordysCRM） |
|---|---|---|
| 根因 | 152（v1.5.35：153） | 258 |
| 板块 A | **0** | **0** |
| by repo | rebuild 6 / access 30 / MovieClaw 116 | CordysCRM 227 / SDAgent 31 |
| by code | AUTHZ 63 / UNVERIFIED 83 / SERVER_BUILT 5 / LOCAL_LOOPBACK 1 | AUTHZ 178 / UNVERIFIED 80 |

FRESH 桩（严格口径，非官方 A 板）：11-28 **17** 条 = 基线 13 + 两条目标
CVE + `relatedList`；4 条旧假阳与 `ooEditor` **均不在列**。
11-29 FRESH 桩 53 条与 v1.5.35 完全一致（未引入新假 A）。

### 4) 门禁

| 门禁 | 结果 |
|---|---|
| `benchmarks/smoke_test_chains.py` | **PASS，1,922 项断言**（v1.5.35：1,904；`[359]` +17，M488/M491 各 +1） |
| `benchmarks/triage_fallbacks.py --check-floor` | **16/16** |
| `python cli.py doctor` | **PASS** |
| `benchmarks/regress_owasp_rules.py` | A 15 / B 新增 0 / 合计 **1,355**（逐字一致） |
| `pre-push`（smoke + 争议核对 + 地板 + 靶场基线） | 见推送记录 |

## 五、说明与遗留

- `_sql_query_builder_concat_verdict` 的变量外部性按「请求读取 + 入口 String
  形参 + 赋值传递」推导；`ID` 类型与经 `MetadataHelper.getEntity` / `ID.isId`
  校验的变量不算自由文本（否则 rebuild 的 `taskGet` / `ModelExtras` 会误报）。
- `RelatedListController.relatedList` 的 `sort` 注入面需人工确认 AjQL 对
  ORDER BY 子句/函数的接受度；规则层证据是确定的（escapeSql 只中和引号）。
- 本轮 MCP 只收显式 Tool 契约；`extends RbvTool` 的商业版空实现类未纳入
  （方法体只抛「商业版功能」异常，无审计价值）。
- 本轮**未做**任何对外发送（无 Issue / Advisory / 邮件）。

## 六、提交清单

- `core/agents/rule_detectors.py` — M491 查询构建器 / Location 敏感 Token 判据
- `core/context/wild_noise.py` — M491 `SERVER_BUILT_REDIRECT` 敏感 Token 豁免
- `core/models.py` — M492 `CodeUnit.entry_kind`
- `core/slicer/java_servlet.py` — M492 Java MCP Tool 发现
- `core/slicer/web_treesitter.py` — M492 Python MCP Tool 发现
- `core/context/live_hunt_report.py` — M493 高敏写接口雷达
- `benchmarks/smoke_test_chains.py` — M494 `[359]` 门禁
- `LIVE_HUNT_REPORT.md` — 11-29 同源 records 重生成（仅新增雷达小节）
- `STAGE_REPORT_2026-11-30_v1.5.36.md` — 本报告

> `.cache/v1536/`、`benchmarks/results/daily_hunt*.json` 均由 `.gitignore`
> 排除，不进入提交。
