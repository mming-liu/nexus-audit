# STAGE REPORT · v1.5.35（M487–M490：repo_dedup 根治 / 11-28+11-29 A 板清零 / rebuild 4 CVE 尸检）

> 日期：2026-11-29 ｜ 基线：v1.5.34（`c123e19`，门禁 1,882）
> 主题：终结仓级查重的外溢与审计盲区；清零 11-28 A=10、11-29 A=3；
> `rebuild` 4 条已公开 CVE 的召回尸检；`MovieClaw` hash 错标定位。
> 结论：smoke **PASS**（`[358]` 20 项）/ triage **16/16** / doctor PASS /
> OWASP 回归零漂移（A 15 历史项、B 0 新增、合计 1,355）；
> 目标 13 条 A 记录逐条重放 **13 → 0**；CordysCRM `DUPLICATE_CVE` **47 → 0**。

## 〇、背景（两日巡猎）

| 项目 | 11-28 09:01 | 11-29 09:01 |
|---|---|---|
| 候选 = 实扫 + 跳过 + 失败 | 8 = 6 + 1 + 0（已处理 7，差 1 见 M487.4） | 6 = 2 + 4 + 0 |
| 新增根因 | 238（A **10** / B 228） | 260（A **3** / B 257） |
| 状态计数 | 全 UNKNOWN | **DUPLICATE_CVE 47** / DUPLICATE_ISSUE_OR_GHSA 2 / UNKNOWN 208 |
| 实扫仓根因 | rebuild 5 / MovieClaw 117 / TrailSnap 36 / access 35 / kaloscope 45 | CordysCRM 227 / MyProject-SDAgent 33 |

11-28 A 板 10 条：`MovieClaw` hash ×1、`access` unsafe_reflection ×5、
`rebuild` redir ×3 + sqli ×1。
11-29 A 板 3 条：`MyProject-SDAgent` authz / pathtraver / regex_dos 各 1。

## 一、M487：repo_dedup 外溢与审计盲区

### 1) `_unit_in_text()`：泛化方法名不再被裸词连坐

`cve_dedup.py:679` 旧逻辑对任何长度 > 3 的方法名做裸标识符匹配 —— `query` /
`update` / `delete` 这类泛化名会被 CVE 正文里任意一处英文单词命中，
CordysCRM 47 条 `DUPLICATE_CVE` 的主要来源。

新逻辑：当 `key in _GENERIC_METHODS` 时，必须满足以下任一"带身份"的证据：

| 证据 | 例子 |
|---|---|
| `ClassName.method` / `ClassName#method` / `ClassName::method` | `AnalyticsController.query` |
| 非泛化类名整词出现（`_class_wide_match`） | `AnalyticsController` |
| 路由路径（末段=方法名，前段含类名派生名词） | `POST /analytics/query` |

非泛化方法名（如 `loadDataItems`）保持原有的裸词匹配，避免误伤。

### 2) 可审计正文：`sources[].items` + `matched_items`

- `sources[name]` 新增 `items`（每源最多 5 条，`{id, title[:160], url}`）；
- `_finish()` 结果新增 `matched_items`（真正命中 unit 的条目）；
- `live_hunt.run_one()` 把 `matched_items` / `repo_cve_hints` 写进记录；
- 落盘到 `daily_hunt.json`，消除"有 ID 无正文、无法核对"的缺口。

### 3) B 板仓级查重只做注记，不污染 `by_status`

- `dedup_repo_level()`：CIRCL / repo_advisories / global_advisories 命中时
  **status 保持 `UNKNOWN`**，命中项写入 `repo_cve_hints`（ID + 标题 + 来源 + URL）；
  只有 `local_seed` 精确命中 unit 时才写 `DUPLICATE_CVE/ISSUE`；
- `noise_record()`：不再用 `repo_dedup.status` 覆盖主状态，只保留注记与 hints。

| CordysCRM（227 条 B） | 修复前 | 修复后（联机复放，fresh cache） |
|---|---|---|
| `status = DUPLICATE_CVE` | **47** | **0** |
| 携带 `repo_cve_hints` | 0 | **16** |
| `sources.circl.items` | 无 | **5 条/源**（id/title/url） |

### 4) 候选账本补齐（11-28「候选 8 / 已处理 7」）

漏账分支是 `scanned_slots >= limit` 的 `break` —— 名额用尽后剩余候选被静默丢弃。
现在按 `items[idx:]` 逐条补 `SKIPPED(limit_reached)`，`processed == candidates`
恒成立；报告头的"（已处理 N）"只在两数不等时出现，因此不再触发。

## 二、M488：规则与 ADMIN 路由误报清零

| # | 修复 | 命中样本 | 旧 → 新 |
|---|---|---|---|
| 1 | Java NIO 赋值式白名单：`.normalize()` + `if (!x.startsWith(root))` + 中止分支 | SDAgent `loadFromDirectory` | True → **False** |
| 2 | Java `regex_dos` 对齐 M446：常量/`static final` 判 False、形参判 True、`PasswordEncoder.matches(raw, enc)` 不算正则 | SDAgent `changePassword` | True → **False** |
| 3 | 参数化查询：局部常量 SQL 前缀 + 字面量片段 + `?` + `.setParameter(...)` | rebuild `loadDataItems` | True → **False** |
| 4 | `_reflect_whitelisted`：`model_fields_set` / `__fields_set__` / 字面量元组循环 / 枚举 `.value`；修正 `getattr(嵌套调用, "literal")` 的实参解析 | access ×5 | True ×5 → **False ×5** |
| 5 | Spring Security URL 前缀 ADMIN：`requestMatchers("…").hasRole("ADMIN")` + 控制器类/方法映射 | SDAgent `deleteDocuments` | A → **B `AUTHZ_CLASS_OR_BASE_GUARD`** |
| 6 | redir：云存储/CDN 签名 URL（`QiniuCloud.makeUrl` / presigned）与相对内部路由 | rebuild ×3 | A ×3 → **B `SERVER_BUILT_REDIRECT`** |
| 7 | hash：`# noqa: S324` 视为显式非安全声明；`auth` 改按词首匹配 | MovieClaw `theme_file` | True → **False** |

> 第 5 条只对 `authz` 与 `_ADMIN_ONLY_CATEGORIES` 生效；非 ADMIN 的
> `anyRequest().authenticated()` 不受影响（smoke 有反例）。

## 三、M489：rebuild 4 CVE 召回尸检（只读）

审计 HEAD：`fffc62a1d21f`（2026-11-25）。`_bench_gen_units` 对 rebuild 产出
**450 个单元**；CVE 引用提交为 `741e3e50`，行号按当前 HEAD 核对。

| CVE | 端点/位置 | 漏检阶段 | 证据与根因 |
|---|---|---|---|
| **CVE-2026-129872** AjQL SQLi（`plan` 参数） | `POST /project/tasks/list`；`ProjectTaskController.taskList` → `buildCustomPlanSql` | **sink（静默放行）** | 单元已发现（450 中）；`sqli_verdict(taskList)` = **False** —— rebuild 的查询 API 是 `Application.createQueryNoFilter(...)` / AjQL builder，不在 `SQLI_JDBC_SINK_RE`（execute*/createStatement）、JdbcTemplate、MyBatis 任一 sink 集合；拼接发生在 helper 里，`CommonsUtils.escapeSql` 只转义引号，不构成白名单 |
| **CVE-2026-129873** `/commons/file-preview` CSRF token 泄漏 | `FilePreviewer.ooPreview` → `getFileFullUrl` 把 `_csrfToken` 拼进 `/filex/download/...` 后 `sendRedirect` | **verdict（类目缺口）** | 单元已发现（`FilePreviewer.ooPreview`）；现有 redir 规则只判"host 是否可控"，没有"Location 头泄漏 CSRF token"这一类；authz 也没有"低权用户换取 SYSTEM_USER token"的判据 |
| **CVE-2026-129874** `/app/entity/record-save` 批量赋值 | `GeneralOperatingController.save` → `EntityHelper.parse` / `EntityRecordCreator` | **verdict（不可归因）** | 单元已发现（450 中，xxe 候选亦命中同一入口）；`mass_assignment_verdict(save)` = **None** —— 泛实体 JSON 解析，`roleId` 等敏感字段不在入口体里，字段归属无法在切片内归因 |
| **CVE-2026-129875** MCP QueryRecords 口令哈希泄漏 | `core/aibot2/tool/QueryRecords.tool` + `AdvFilterParser` | **入口发现** | `_bench_gen_units` 产出 450 units，**`aibot2` 0 个** —— `QueryRecords implements Tool`，MCP 工具方法不是 HTTP controller，切片器不把它当入口；即使切到，SQL sink 仍是 `Application.createQuery`（同 872） |

**MovieClaw `theme_file` 错标核实**：该方法**确有** `hashlib.md5`，但用途是 ETag
缓存校验（`etag = '"' + hashlib.md5(f"{target}:{stat.st_mtime_ns}:{stat.st_size}") ...`，
行内带 `# noqa: S324 -- 只做缓存校验`）。漏压的两处原因：
① `_HASH_NOSEC_RE` 只认 `# nosec`，不认 bandit 的 `# noqa: S324`；
② 安全语境 `auth` 子串命中了方法里的 `UnauthorizedException`（`auth` 不在词首）。
已在 M488 修复并补 `[358]` 断言。

## 四、M490：门禁、双日重放与推送

### 1) 门禁 `[358]`（20 项）

| 组 | 断言 | 结果 |
|---|---|---|
| M487 | 泛化方法名裸词不命中 / 类名限定命中 | ✅ |
| M487 | REPO_LEVEL 命中保持 UNKNOWN + `repo_cve_hints` | ✅ |
| M487 | `sources.items` 含 id/title/url；B 板不改 status | ✅ |
| M487 | 名额用尽补 `limit_reached`；candidates == processed | ✅ |
| M488 | NIO `normalize+startsWith` → False；去守卫 → True | ✅ |
| M488 | `static final` 正则 → False；形参 → True；`PasswordEncoder.matches` → False | ✅ |
| M488 | 参数化 baseSql → False；拼接变量不判参数化 | ✅ |
| M488 | `model_fields_set` → False；无白名单 → True | ✅ |
| M488 | `/api/admin/**` hasRole(ADMIN) → AUTHZ 守卫；非 ADMIN 不降噪 | ✅ |
| M488 | `QiniuCloud.makeUrl` → SERVER_BUILT_REDIRECT；自由参数不降噪 | ✅ |

### 2) 目标 A 记录逐条重放（真实源码 + 真实 `repo_root`）

| 记录 | 旧 | 新 |
|---|---|---|
| MovieClaw `theme_file`（hash） | A | **False** |
| access `groups_and_roles` / `put_app` / `put_group` / `put_tag` / `users_and_groups` | A ×5 | **False ×5** |
| rebuild `FileDownloader.download` / `FileManagerController.download` / `FileShareController.viewSharedFile` | A ×3 | **B `SERVER_BUILT_REDIRECT`** |
| rebuild `ClassificationController.loadDataItems` | A | **False** |
| SDAgent `DocumentController.deleteDocuments` | A | **B `AUTHZ_CLASS_OR_BASE_GUARD`** |
| SDAgent `DocumentController.loadFromDirectory` | A | **False** |
| SDAgent `AdminAuthController.changePassword` | A | **False** |

→ **11-28 A 10 → 0；11-29 A 3 → 0**（`.cache/v1535/replay.json`）。

### 3) 全量离线重放（空账本，`max_roots=0`，`min_units=8`）

| 口径 | 11-28（rebuild / access / MovieClaw） | 11-29（SDAgent / CordysCRM） |
|---|---|---|
| 根因 | 153 | 258 |
| 板块 A | **0** | **0** |
| `DUPLICATE_CVE` | 0 | **0** |
| by repo | rebuild 7 / access 30 / MovieClaw 116 | CordysCRM 227 / SDAgent 31 |
| by code | AUTHZ 63 / UNVERIFIED 83 / SERVER_BUILT_REDIRECT 6 / LOCAL_LOOPBACK 1 | AUTHZ 178 / UNVERIFIED 80 |

- 11-28 三条 redir 与 SDAgent 三条均已从 A 落 B；MovieClaw hash 与 access 5 条
  规则层直接 False（不再成根因）。
- `data-product-portal` 之外的其它仓未受影响（本轮未重放）。

### 4) 仓级联机复放（11-29，fresh cache）

| 指标 | 修复前（09:07 实盘） | 修复后 |
|---|---|---|
| CordysCRM `DUPLICATE_CVE` | **47** | **0** |
| 携带 `repo_cve_hints` 的 B 记录 | 0 | **16** |
| `sources.circl.items` | 无 | **5 条/源**（id/title/url） |
| 样板记录主状态 | DUPLICATE_CVE | **UNKNOWN**（noise_code 保留） |

> 严格口径说明：用 FRESH 桩把"查重通过的根因"也强行当 A 时，11-28 会浮现
> 13 条、11-29 会浮现 53 条 —— 它们**不是** 11-28/29 的 A 记录（原本被
> 查重或 `max_roots` 截断），只是 FRESH 桩下的规则真阳，不在本轮 A 板口径内。

### 5) 全部门禁

| 门禁 | 结果 |
|---|---|
| `benchmarks/smoke_test_chains.py` | **PASS，1,904 项断言**（v1.5.34 为 1,882，+22：`[358]` 20 项 + M327/M467 各 +1 项语义断言） |
| `benchmarks/triage_fallbacks.py --check-floor` | **16/16** |
| `python cli.py doctor` | **PASS** |
| `benchmarks/regress_owasp_rules.py` | 与基线逐字一致：A 15 / B 0 新增 / 合计 1,355 |

## 五、说明与遗留

- `[358]` 里 3 条 M487 断言与 1 条 M456 断言的标签含"仓"字会被
  `_BENCH_LABEL_RE` 的 benchmark 过滤误伤，已改为 `REPO_LEVEL` 措辞，确保真正执行。
- `sources[].items` 的 title 对 CIRCL 是原始 CVE JSON 的前 160 字；如需
  "一句话摘要"，下一轮可在 `_circl_parse` 里提取 `summary` 字段（不影响本轮结论）。
- M489 的四条漏检方向已明确，`v1.5.36` 可按此补召回：
  ① AjQL/persist4j `Application.createQuery*` 纳入 SQL sink；
  ② MCP `Tool` 实现类纳入入口发现（`core/aibot2/tool/*.java`）；
  ③ 泛实体 `record-save` 的批量赋值归因（`EntityHelper.parse` → `EntityRecordCreator`）；
  ④ "Location 头携带 CSRF token" 类目（可与 redir 并列，但判据是 token 泄漏而非 host 可控）。
- 本轮**未做**任何对外发送（无 Issue / Advisory / 邮件）。

## 六、提交清单

- `core/context/cve_dedup.py` — M487 泛化方法名 / items / matched_items / repo hints
- `core/context/daily_hunt.py` — M487 B 板注记 + limit 账本
- `core/context/live_hunt.py` — matched_items / repo_cve_hints 透传
- `core/agents/rule_detectors.py` — M488 pathtraver / regex_dos / sqli / reflection / hash
- `core/context/wild_noise.py` — M488 Spring Security ADMIN 前缀 + 签名 URL redir
- `benchmarks/smoke_test_chains.py` — M490 门禁 `[358]` + M487 语义断言改写
- `LIVE_HUNT_REPORT.md` — 11-29 巡猎产物（docs 提交，修复前快照 A=3/B=257）
- `STAGE_REPORT_2026-11-29_v1.5.35.md` — 本报告

> `.cache/upstream/`、`.cache/v1535/`、`benchmarks/results/daily_hunt*.json`
> 均由 `.gitignore` 排除，不进入提交。
