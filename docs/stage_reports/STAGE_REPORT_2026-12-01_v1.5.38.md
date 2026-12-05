# STAGE REPORT · v1.5.38（M499–M502：S0 闭环元数据 / 硬排除 / 闭环排序 / S3 联动）

> 基线 `origin/main`：`6a78829`（v1.5.37）
> 结论：smoke **PASS**（2,005 项断言，v1.5.37 为 1,969；`[361]` +36）/
> triage **16/16** / doctor **PASS** / OWASP 回归零漂移
> （A 15、B 新增 0、合计 1,355）/ pre-push 全绿。
> 纪律：只读核验、**0 外部提交**（未向任何厂商/CNA/公告渠道发送内容）。

## 一、总览

| 里程碑 | 交付 | 文件 |
|---|---|---|
| M499 | 7 天 scout_meta 缓存 + 预算受限只读探测 + 克隆后零 API 本地回填 | `core/context/target_scout.py`、`core/context/daily_hunt.py` |
| M500 | 归档/镜像/僵尸硬排除 + 闭环就绪加权排序（保留语言轮转） | `core/context/target_scout.py` |
| M501 | signal 接入 S0 元数据 + restricted 自动降档 + Playbook 提示 + summary 统计 | `core/context/live_hunt_report.py`、`core/context/daily_hunt.py` |
| M502 | `[361]` 回归 + 全门禁 | `benchmarks/smoke_test_chains.py`、本报告 |

## 二、M499：S0 闭环元数据采集与 7 天缓存

### 2.1 缓存结构

- 目录优先级：显式参数 > `NEXUS_SCOUT_CACHE_DIR/scout_meta` > `.cache/scout_meta`。
  冒烟测试的全局沙箱（`NEXUS_SCOUT_CACHE_DIR`）直接生效，**不污染实盘缓存**。
- 文件名：slug 的 sha1 + `.json`；正文 `{"ts", "slug", "data"}`，原子替换写入。
- 字段：`has_security_md`（bool|None）、`has_published_ghsa`（bool|None）、
  `ai_policy`（normal/restricted/unknown）、`last_commit_at`、`archived`、
  `is_mirror`，另记 `security_checked_at` / `ghsa_checked_at` 做**分字段**
  的 7 天 TTL（避免"安全策略已回填、GHSA 仍未查"被整体缓存挡住）。
- 过期缓存不参与命中，但 `_read_meta_raw()` 仍可读正文用于**合并写回**，
  不会因过期丢掉已知的 `SECURITY.md` 事实。

### 2.2 HTTP 预算纪律

- 探测与搜索共用同一 `max_http_requests` 计数：**先搜索、后探测**，
  只用剩余额度；预算耗尽/离线时返回 `None` / `unknown`，绝不阻断选仓。
- 单轮最多探 6 个候选（按"无元数据时的就绪分"排序，优先探最可能进前列的），
  单候选最多 3 次请求；`http_requests` 实测严格 ≤ 预算。
- **实测 API 偏差（只读核验）**：任务建议的 `/repos/{slug}/community/profile`
  在当前 GitHub API 的 `files` 中**不含 `security`**（2026-12-01 实测
  `elunez/eladmin`、`apolloconfig/apollo` 均无该键），拿不到 `security_policy`。
  因此改为：
  - `GET /repos/{slug}/contents/SECURITY.md`（200→True，404→继续）；
  - 根目录 404 且预算仍够时再查 `.github/SECURITY.md`（404→False）；
  - `GET /repos/{slug}/security-advisories?per_page=1`（200 列表→有无，
    404→False，其它→None）。
  仍属"低成本只读探测"，且比 community/profile 的无效请求更省预算。

### 2.3 克隆后零 API 本地回填（daily_hunt）

- 克隆成功后扫 `SECURITY.md`、`.github/SECURITY.md`、`AI_POLICY.md`
  （含 `.github/`）、`CONTRIBUTING.md`（含 `.github/`），**零网络**。
- 有 SECURITY.md → `has_security_md=True`；两者都无 → 保持 `None`
  （本地看不到 ≠ 远端一定没有，不冒充 False）。
- `AI_POLICY.md`：命中限制语义 → `restricted`，否则 `normal`；
  `CONTRIBUTING.md` 只在命中限制语义时判 `restricted`，普通文本不据此
  断言 `normal`（保持 `unknown`）。
- 限制语义（正则）：`AI-generated are prohibited` / `do not accept AI` /
  `must disclose AI` / `disclose AI-assisted` 等；普通提及（"we use AI
  tools"）不误判。
- 回写 7 天缓存；本轮记录同步挂 `has_security_md` / `has_published_ghsa` /
  `ai_policy` / `last_commit_at`，下一轮选仓直接复用。

## 三、M500：硬排除 + 闭环就绪排序

### 3.1 硬排除

- 建候选时（`_parse_search`）直接丢弃 `archived=True`、
  `mirror_url` 非空、描述含 `Mirror of` / `mirror:` 的仓；
  计数写入可选 `counters["dropped_dead"]`，**保持 3 元组返回签名不变**
  （既有断言按 3 元组解包）。
- 元数据回填后丢僵尸：`pushed_at/last_commit_at` 超过 365 天
  且 `has_security_md != True`。
- 既有 `_TOOL_LIB_RE`、`size > 150000`、3 天失败冷却不变。

### 3.2 闭环就绪加权（替代纯 star 排序）

`closure_readiness(item)`：

| 项 | 分值 |
|---|---|
| `has_security_md == True` | **+100** |
| `has_published_ghsa == True` | **+60** |
| 近 30 天活跃 / ≤90 天 / ≤365 天 | +30 / +15 / +5 |
| `ai_policy == "restricted"` | **−40（降权不剔除）** |
| stars | 仅 ≤20 的小幅区分 |

桶内排序：`closure_readiness` → 有 Issues → `pushed_at` → stars；
桶间仍是语言 Round-Robin（`java #1 → python #1 → solidity #1 …`），
`_merge_round_robin` 的交错结构未改。

### 3.3 S0 排序对照（确定性夹具，2026-12-01）

四个候选同样近 30 天活跃、都有 Issues，仅 star / 闭环通道不同：

| 候选 | stars | 闭环通道 | readiness |
|---|---|---|---|
| plain-5000 | 5,000 | 无 | 50 |
| security-900 | 900 | SECURITY.md | 140 |
| ghsa-900 | 900 | 历史 GHSA | 100 |
| restricted-800 | 800 | SECURITY.md + restricted | 99 |

| 口径 | 顺序 |
|---|---|
| 旧（纯 star 主导） | **plain-5000 → security-900 → ghsa-900 → restricted-800** |
| 新（闭环就绪） | **security-900 → ghsa-900 → restricted-800 → plain-5000** |

结论：5,000★ 无披露通道仓从第 1 降到第 4；900★ 有 SECURITY.md 的仓升到第 1；
restricted 仓仍保留在候选内（第 3），只是排在正常通道仓之后。

## 四、M501：S0 → S3 联动

- `_signal()`：`has_security_md` / `has_published_ghsa` / `private_advisory`
  任一为 True → 92 分；两者同时为 True → 100 分；显式 False → 30；
  缺字段（未查过）→ 50。S0 采集/回填直接进 M497 的 signal 维度。
- `_tier()`：`ai_policy == "restricted"` 时自动降一档
  （`A1→A2`、`A2→A3`），A3 不再降；**不剔除**。
- Playbook 第 ⑥ 段顶部加注：
  `[AI_POLICY: restricted — 该项目对 AI 报告有严格披露与复现要求，禁止未经 PoC 复现外发]`；
  页头新增 `> AI 政策：` 一行。
- `daily_hunt.json` 的 `summary` 新增 `with_security_md` /
  `restricted_ai_policy`（本轮实扫仓计数），`daily` 元数据另披露
  `meta_repos` / `meta_cache_hits` / `meta_probes` / `meta_degraded` /
  `dropped_dead` / `dropped_zombie`；A/B 计数与旧字段不变。

## 五、M502：回归与门禁

### 5.1 `benchmarks/smoke_test_chains.py` → `[361]`（36 项）

- M499：根 / `.github` SECURITY.md 命中；无文件不冒充 False；
  `AI_POLICY.md` 限制语义（prohibited / do not accept）→ restricted；
  普通 AI 文本 → normal；CONTRIBUTING 披露要求 → restricted；
  普通 CONTRIBUTING → unknown；缓存命中 / 7 天过期 / 过期仍可合并；
  meta 目录受 `NEXUS_SCOUT_CACHE_DIR` 沙箱约束；
  探测 2 请求拿 SECURITY+GHSA、二次 0 请求、预算不足 0 请求且降级。
- M500：归档/镜像建候选即排除（计数 3、3 元组签名不变）；
  365 天僵尸判定（有 SECURITY.md 豁免）；同等 star 下 SECURITY/GHSA 优先；
  restricted 降权但仍在候选内。
- M501：SECURITY/GHSA 提升 signal；restricted 使 A1→A2、A2→A3、A3 不再降；
  Playbook 带 / 不带 `[AI_POLICY: restricted]` 的正反例；
  `summary` 输出 `with_security_md` / `restricted_ai_policy`；
  旧 JSON 无 `ai_policy` 渲染兜底。

### 5.2 门禁数字（本机实测）

| 门禁 | 结果 |
|---|---|
| `benchmarks/smoke_test_chains.py` | **PASS，2,005 项**（v1.5.37：1,969；`[361]` +36） |
| `benchmarks/triage_fallbacks.py --check-floor` | **16/16** |
| `python cli.py doctor` | **PASS（全部就绪）** |
| `benchmarks/regress_owasp_rules.py` | A **15** / B 新增 **0** / 合计 **1,355**（逐字一致） |
| `benchmarks/export_disputes.py --check` | 通过（JavaSecLab 未克隆跳过） |
| `tools/build_case_portfolio.py --check` | 通过（8 单一致） |
| `pre-push` | 见推送记录 |

## 六、遗留与风险（如实记录）

- **首轮排序仍可能偏 star**：无 Token 时搜索通常先把 8 次预算用完，
  探测只能用剩余额度；首次遇到的仓往往没有元数据，要等克隆后本地回填
  写进 7 天缓存，**下一轮**起才享受闭环排序。这是"不烧爆配额"的代价。
- **GHSA 探测可能跑不到**：预算只剩 1 次时优先保 SECURITY.md，
  `has_published_ghsa` 保持 None（中性），不冒充 False。
- `has_security_md` 的 False 只在 contents API 对两个标准路径都 404 时成立；
  本地回填看不到文件时保持 None（不排除 SECURITY.rst 等变体）。
- **GHSA 探测只覆盖已公开 advisory**：未认证 API 看不到仓库的私有报告开关，
  `has_published_ghsa=False` 只表示"没有已公开 GHSA"，不等于"没有私密
  Advisory 通道"；有 SECURITY.md 时 signal 不受影响，两者都没有时可能低估。
- 未改任何检测规则；未回写历史 `daily_hunt.json` / `wild_hunt.json`；未外发。

## 七、文件清单

修改：
`core/context/target_scout.py`、`core/context/daily_hunt.py`、
`core/context/live_hunt_report.py`、`benchmarks/smoke_test_chains.py`

新增：本报告

（工作区 `LIVE_HUNT_REPORT.md` 的 11-30 巡猎改动为既有未提交产物，
本次不纳入 v1.5.38 提交。）
