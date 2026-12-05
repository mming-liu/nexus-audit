# STAGE REPORT · v1.5.37（M495–M498：去虚假断言 / 版本门禁 / 资产化 / A 板价值分档）

> 基线 `origin/main`：`a26755e`（v1.5.36）
> 结论：smoke **PASS**（1,969 项断言，v1.5.36 为 1,922；`[360]` +47）/
> triage **16/16** / doctor **PASS** / OWASP 回归零漂移
> （A 15、B 新增 0、合计 1,355）/ pre-push 全绿。
> 纪律：只读核验、**0 外部提交**（未向任何厂商/CNA/公告渠道发送内容）。

## 一、总览

| 里程碑 | 交付 | 文件 |
|---|---|---|
| M495 | 删硬编码可达性断言 + `reachability_status` 三态 + `entry_kind` 适配 + 版本阻断 + AI 披露 | `core/context/live_hunt_report.py`、`core/context/daily_hunt.py`、`core/context/live_hunt.py`、`cli.py`、`core/context/advisory_exporter.py` |
| M496 | `cases.json` 单一事实源 + `finding_events.jsonl` + 脱敏资产索引 | `cve_submission_kit/cases.json`、`benchmarks/results/finding_events.jsonl`、`tools/finding_events.py`、`tools/build_case_portfolio.py`、`docs/CASE_PORTFOLIO.md` |
| M497 | A 板 5 维价值评分 / A1–A3 分档 / `tier` 列排序 | `core/context/live_hunt_report.py` |
| M498 | `[360]` 回归 + rebuild 只读核验 + 全门禁 | `benchmarks/smoke_test_chains.py`、`.githooks/pre-push`、本报告 |

## 二、M495：去虚假断言 + 版本门禁 + AI 披露

### 2.1 删除硬编码可达性断言

- `_cve_services_description()` 里的
  `"The affected entry point is reachable through the product's documented API surface."`
  **整句删除**；`[360]` 断言 playbook 绝不出现 `documented API surface`。
- 新增结构化 `reachability_status`：`verified` / `static_route_only` / `uncertain`。
  - `verified` 只在显式记录或 `runtime_verified/poc_verified is True` 时成立；
  - 其余只输出**静态定位**，不写任何动态可达；
  - 无 `entry_kind` 的历史记录落 `uncertain`，不猜"HTTP API"。
- `entry_kind`（v1.5.36 的 `http` / `mcp_tool`）适配：
  - `http` / `http_route` / `route` / `servlet` → 归一化为 `http`；
  - `mcp_tool` / `mcp` / `tool` → `mcp_tool`，渲染为
    "MCP tool invocation surface … rather than an HTTP route"；
  - `cli.py::_build_root_causes` 与 `--summary-json` 的 `root_causes`
    新增 `entry_kind` 透传，`live_hunt._base_record` 落到记录上。
- 结构化字段落 JSON（机器事实源，不只活在渲染函数里）：A 板记录在
  `write_outputs` 时写 `reachability_status` / `ai_used_stage` /
  `value_tier` / `value_score`，`summary` 同时给出
  `version_verified` / `version_unverified`。

### 2.2 版本范围补齐与 Playbook 硬阻断

- `backfill_version_evidence()`（只读、不联网）：A 板逐条尝试
  ① 记录自带 `version_evidence` / `latest_release_tag`；
  ② `benchmarks/results/release_tags.json` 元数据（须 `affected_code_at_tag=true`）；
  ③ `.cache/upstream` 克隆里已有的 tag（`git tag --contains HEAD`）。
  三条都拿不到 → `version_verified=false`，A 板保留供人工复核。
- `render_playbook()` 顶部（标题后第 3 行）输出
  `[BLOCKER: unverified_version — 未确认受影响正式版 tag，禁止外发]`；
  已确认版本不输出；新增 Step 0 版本门禁清单。
- 汇总阶段落 `version_verified` / `version_unverified` / `version_blocked`
  （`summary`、`daily` 元数据与报告头部行三处同源）。
- 历史 `daily_hunt.json`（599 条，A/B=3/596）缺失新字段时渲染层兜底：
  `[360]` 实测渲染不报错、`BOARD_A/BOARD_B` 与 `summary` 逐字一致，
  `by_status` 未被改写。

### 2.3 AI 使用披露

- `render_playbook()` 新增固定第 ⑥ 段 `## ⑥ AI Assistance Disclosure`：
  AI 仅用于**静态候选筛选**与**文案起草**；根因/影响须人工核验；
  责任归属提交人，AI 不构成背书。
- 披露模板 `advisory_exporter.py`（ADVISORY.md）同步第 ⑥ 段英文版。
- 支持记录 `ai_used_stage`（字符串或列表；缺省
  `static_candidate_screening, draft_writing`），在 ⑥ 段回显。

## 三、M496：统一资产库 + 事件审计表

### 3.1 `cve_submission_kit/cases.json`

8 单（01_metasfresh … 08_youlai_boot），10 个必需字段：
`case_id` / `slug` / `cwe` / `channel` / `external_id` / `status` /
`submitted_at` / `last_followup_at` / `closed_with_credit` / `kit_path`，
并附字段口径 `_field_notes`。

| case_id | slug | channel | status | submitted_at | last_followup_at | credit |
|---|---|---|---|---|---|---|
| 01_metasfresh | metasfresh/metasfresh | mitre | pending_review | 2026-11-08 | 2026-11-24 | false |
| 02_x_springboot | yzcheng90/x-springboot | mitre | pending_review | 2026-11-08 | 2026-11-24 | false |
| 03_workflow | risesoft-y9/WorkFlow-Engine | mitre | pending_review | 2026-11-08 | 2026-11-24 | false |
| 04_network | risesoft-y9/Network-Drive | mitre | pending_review | 2026-11-08 | 2026-11-24 | false |
| 05_eladmin | elunez/eladmin | mitre | pending_review | 2026-11-08 | 2026-11-24 | false |
| 06_android_agent | ghost-in-the-droid/android-agent | ghsa | pending_triage | 2026-11-17 | 2026-11-27 | false |
| 07_dify_for_dsl | wwwzhouhui/dify-for-dsl | issue | pending_review | 2026-11-17 | 2026-11-24 | false |
| 08_youlai_boot | youlaitech/youlai-boot | archived_only | archived | — | 2026-11-27 | false |

状态汇总：**8 单 / 已提交 7 / 归档未外发 1 / 已获致谢关闭 0**；
渠道 mitre 5 / ghsa 1 / issue 1 / archived_only 1。

### 3.2 `benchmarks/results/finding_events.jsonl`

- append-only，字段 `ts` / `finding_key` / `from_status` / `to_status` /
  `actor` / `note`；读写 API 在 `tools/finding_events.py`
  （`append_event` / `read_events` / `events_for` / `last_status`）。
- 播种 16 行历史事件，`actor=backfill`，每行 `note` 注明来源
  （`CVE_AUTO_SUBMIT_2026-11-08.md` / `FOLLOWUP_2026-11-21.md` /
  `FOLLOWUP_2026-11-24.md` / commit `268e202`），不回写、不覆盖。
- `[360]` 覆盖：两次追加顺序保留、旧内容一字不改、字段齐全、
  按 `finding_key` 取最后状态、非法 `actor` 被拒。

### 3.3 `tools/build_case_portfolio.py` → `docs/CASE_PORTFOLIO.md`

- 只读 `cases.json`；校验 8 单/字段/重复 ID/channel/status/kit 存在。
- 生成脱敏单页：外部编号掩码（`CAN-••••-2689`、`GHSA-••••-••••-269p`、
  `#••`），不含载荷/联系人；明确 `CAN ≠ CVE`、`closed_with_credit=0` 不得写闭环。
- `--check` 门禁：索引与 `cases.json` 漂移即非 0；已接入 pre-push。

## 四、M497：A 板 S3 价值分档

- 五维只读评分（0–100，`bounty` 权重显式 0、不使用 `dependents`）：

| 维度 | 权重 | 依据（只读取证） |
|---|---|---|
| impact | 0.35 | 类目危级 + `default_config` / `requires_config` |
| exploit | 0.25 | 未授权、非 `/admin`、HIGH 置信度、triage 结论 |
| signal | 0.15 | `SECURITY.md` / 私密 Advisory 通道（缺字段 = 中性 50） |
| evidence_cost | 0.15 | 受影响路由数、triage、补丁自检（核实成本代理） |
| dup_risk | 0.10 | `matched_ids` / `coverage.checked` / `checked_at` |

- 分档：`A1` 高危类目（RCE/注入/鉴权绕过/路径穿越等）且 `signal ≥ 80` 优先；
  `A2` 中危或待补核验排队；`A3` = `hash` / `hardcoded_secret` / `weakrand` /
  `securecookie` / `cors` / `csrf` 仅存档。
- 板块 A 表格新增 `tier` 列，按 `A1 → A2 → A3` 稳定排序；A/B 总条数、
  `live_hunt_counts` 与 M493 雷达段落逐字不变（`[360]` 三项断言）。
- 实测：`sqli`/`cmdi` + `SECURITY.md` → A1；`sqli` 无信号 → A2；
  `hash`/`hardcoded_secret` → A3；历史 A 板 3 条（hash/hash/hardcoded_secret）
  全部落 A3，不占人时。

## 五、M498：回归测试与门禁

### 5.1 `benchmarks/smoke_test_chains.py` → `[360]`

43+4 项断言，覆盖任务要求的正反例：

- M495：无 `documented API surface`；`mcp_tool` 不写成 HTTP API；
  `http_route` 归一化；`version_evidence` 缺失必出
  `[BLOCKER: unverified_version` 且位于顶部；已确认版本不输出；
  ⑥ AI 披露段与 `ai_used_stage` 默认/覆盖；旧 JSON 缺字段渲染不报错、
  A/B 计数不变；元数据回填 `through <tag>` 与
  "tag 存在但代码不在 tag 内 → false"；结构化字段落 JSON；
  人工确认无 tag 时不把 unknown 写成"已确认"；
  工具回填的 unverified 可在元数据补齐后重评。
- M496：`cases.json` 8 单齐全、10 字段完整、ID 无重复、channel 合法、
  kit 存在、索引脱敏（原始 CAN/GHSA 不出现）；事件表追加顺序、
  只增不改、字段齐全、`last_status`、非法 actor 拒绝。
- M497：`sqli`/`cmdi`+`SECURITY.md` → A1；`hash`/`hardcoded_secret` → A3；
  `bounty` 权重 0、无 `dependents`；A/B 计数不变；`tier` 列与 A1→A3 排序；
  M493 雷达逐字不变。

### 5.2 rebuild `RelatedListController.relatedList` 只读核验（3 行结论，不改规则、不外发）

1. **字符串层是注入面**：`sort` 参数经 `CommonsUtils.escapeSql`
   （只把 `\` 转义、`'` 交给 Spring `escapeSql`）后直接拼成
   `" order by " + sortExpr.replace(":", " ")`（`RelatedListController.java:77-86`）；
   `,` `(` `)` `#`/`--` 与子查询关键字均原样保留，且 `#` 可注释掉后续
   `, autoId`，语法层未见白名单。
2. **AjQL 语法边界未能本地实证**：`QueryHelper.createQuery` →
   `Application.createQuery` → 未随源码发布的 `cn.devezhao.persist4j.query.AjqlQuery`
   （pom 注释 "Unpublished libs"），本机无该 jar、不联网构建，因此
   `ORDER BY <attacker>` 是否允许子查询/函数/多列无法确认；按
   `reachability_status=uncertain / static_route_only` 记账，**不得宣称可利用**。
3. **旧 CVE 查重已撞面**：`CVE-2026-129872`（2026-11-16，2.7.0–4.5.4，
   `plan` 参数注入 AjQL 条件，CVSS 7.7）与 `CVE-2025-28056`
   （`/admin/admin-cli/exec` SQLi，9.8）占住"rebuild AjQL/SQLi"查重面；
   `sort` 是不同参数/端点，但同属 AjQL 注入族，任何提交前必须引用并区分，
   否则易被判重复。参考：
   [CVE-2026-129872](https://www.rapid7.com/db/vulnerabilities/cve-2026-129872/)、
   [CVE-2025-28056](https://osv.dev/vulnerability/CVE-2025-28056)。

### 5.3 门禁数字（本机实测）

| 门禁 | 结果 |
|---|---|
| `benchmarks/smoke_test_chains.py` | **PASS，1,969 项**（v1.5.36：1,922；`[360]` +47） |
| `benchmarks/triage_fallbacks.py --check-floor` | **16/16** |
| `python cli.py doctor` | **PASS（全部就绪）** |
| `benchmarks/regress_owasp_rules.py` | A **15** / B 新增 **0** / 合计 **1,355**（逐字一致） |
| `benchmarks/export_disputes.py --check` | 4 条争议通过（JavaSecLab 未克隆跳过） |
| `pre-push`（smoke + 争议 + 资产索引 + 地板 + 靶场基线） | 见推送记录 |

## 六、遗留与风险（如实记录）

- A 板 3 条版本核验：`brekkylab/backlot` 有 `v0.1.1` 且代码在 tag 内
  （`version_verified=true`）；`yijiejiang/kaogong-school` 与
  `siam1026/siam-cloud` **无正式 release**（API 404），`version_verified=false`，
  playbook 顶部带 BLOCKER，禁止外发。
- 这 3 条本身都是 A3（hash / hash / hardcoded_secret），按 S3 口径不投入人时。
- `FOLLOWUP` 的历史跟进为只读复查；`finding_events.jsonl` 的播种行
  `actor=backfill`，不是当时的实时写入，已在 `note` 标明。
- 未改动任何检测规则、未回写 `wild_hunt`/`daily_hunt` 历史计数、未外发。

## 七、文件清单

修改：
`core/context/live_hunt_report.py`、`core/context/daily_hunt.py`、
`core/context/live_hunt.py`、`core/context/advisory_exporter.py`、
`cli.py`、`benchmarks/smoke_test_chains.py`、`cve_submission_kit/README.md`、
`.githooks/pre-push`

新增：
`cve_submission_kit/cases.json`、`benchmarks/results/finding_events.jsonl`、
`benchmarks/results/release_tags.json`、`tools/__init__.py`、
`tools/finding_events.py`、`tools/build_case_portfolio.py`、
`docs/CASE_PORTFOLIO.md`、本报告

（工作区里 `LIVE_HUNT_REPORT.md` 的 11-30 巡猎改动为既有未提交产物，
本次不纳入 v1.5.37 提交。）
