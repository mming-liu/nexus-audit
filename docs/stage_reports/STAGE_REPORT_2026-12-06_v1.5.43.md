# 阶段报告 2026-12-06（v1.5.43 · M517–M520）

> 主题：单文件 SQLite 状态层、策略词表配置化解耦、异常驱动复核门标与
> 健康看板。基线 `origin/main` @ `c87dff4`（v1.5.42）。
> 纪律：零新增强制外部依赖（`sqlite3` 内置；无 `pyyaml` 优雅降级）、
> 不改任何检测规则、triage 16/16、OWASP 1,355 零漂移、Tier 1 零真实仓
> 0 SKIP、`git status` 零污染、0 外部提交。

## 1. M517：单文件 SQLite 统一状态层

`core/context/state_store.py`，默认库 `.state/nexus.db`（`.gitignore` 已加）。

| 表 | 主键 | 用途 |
|---|---|---|
| `targets` | `slug` | 仓级元数据 + `closure_readiness`（SECURITY.md 0.6 + GHSA 0.4） |
| `scans` | `run_id` | 每轮汇总（候选/实扫/跳过/失败/AB/needs_review） |
| `findings` | `finding_key` | 每条根因当前状态、板块、价值档、降噪码、版本核验 |
| `events` | `id` | 状态流转（唯一键 `ts+finding_key+from+to+actor+note` 防重复迁移） |
| `cases` | `case_id` | 交单台账（渠道/外部号/闭环致谢） |

- `sync_from_files(cases_path, events_path, daily_json_path, db_path|conn)`：
  三份文件幂等入库；`run_id` 由 `started_at|generated_at|scanned` 的 sha1
  稳定派生，同一份 `daily_hunt.json` 反复同步只 upsert 不新增。
- 双写入口（全部 try/except，库坏了不阻断主流程）：
  `daily_hunt.run(db_path=…)`、`cli.py case-update --db`、
  `TwoStateVerifier(db_path=…)`。默认 `None` = 不落库，冒烟全跑临时库。
- 向后兼容：JSON / Markdown 产物字段只增不改，`--json` 结构不变。

## 2. M518：策略词表配置化解耦

`config/rules_policy.yaml` 抽离 4 组纯策略词表，`core/context/policy_loader.py`：

| 组 | 原位置 | 等价性 |
|---|---|---|
| `tool_lib_patterns` + `tool_lib_ide_prefixes` | `target_scout._TOOL_LIB_RE` | 逐字等价（70 + 4 词） |
| `high_sens_mutating_keywords` | `live_hunt_report.RADAR_KEYWORDS` | 权重 3/2/1 原样保留 |
| `non_security_hash_context` | `rule_detectors._HASH_NON_SECURITY_CONTEXT_RE` | 逐字等价（16 词） |
| `object_storage_upload_hints` | `wild_noise._OBJECT_STORAGE_UPLOAD_RE` | 逐字等价（8 词） |

- 有 `pyyaml` 用 `safe_load`；没有则用内置轻量解析器（本项目 YAML 子集：
  顶层 key、块列表、一层权重映射）读**同一份文件**；
- 校验：组必须非空、元素非空字符串、正则片段可编译；任一失败该组回退
  内置默认并打 warning，其余组照常 —— 配置坏了不打死离线门禁；
- 实测：`load_policy()` 与 `DEFAULTS` 五组全等；抽样正则匹配结果无差异。

## 3. M519：异常驱动复核门标 + `cli.py stats`

`compute_needs_review(records, daily_meta)` 为确定性纯函数，仅在下列任一
成立时 `needs_review=True` 并给出 `reasons`：

1. `A1 ≥ 1`；
2. B 板远程高敏雷达：`UNVERIFIED_WILD_AUTHZ` + 破坏性/权限/凭据写（权重≥3）
   且远程可达，或远程暴露 MCP 高危项；
3. `failed > 0`；
4. A 板存在 `version_verified == False`；
5. `incomplete_dedup > 0`（NVD/GitHub 限流留下的查重洞）。

结果同时写入报告头（`- 人工复核：无需人工复核（…）` / `**需要**（原因）`）
与 `daily_hunt.json` 的 `summary.needs_review` / `needs_review_reasons`。

`cli.py stats [--json] [--db PATH] [--refresh]`：从 SQLite 输出扫描轮次、
`A1/A2/A3` 分布、交单闭环率（`closed_with_credit / submitted`）、状态/渠道
分布、`SECURITY.md` 仓占比；库不存在时用内存 `sync_from_files` 现算，
**不创建实盘库**。

## 4. M520：回归锁与门禁

`[364]` 新增 21 条正反例：五表建表、`sync_from_files` 幂等、`daily_hunt`
双写与二跑不膨胀、`case-update --db` 同步、默认库未被创建、策略加载/缺失
/坏正则回退、内置 YAML 解析、正则等价抽样、`needs_review` 四种触发与
空盘日、报告头双分支、`stats --json` 计数与不建实盘库。

```
smoke_test_chains.py ×2        → PASS 2,230 项断言（Tier1 基线 2,228）
triage_fallbacks --check-floor → 16/16
cli.py doctor                  → PASS（[12/12] sha256 284ec8c3217b5720）
regress_owasp_rules.py         → exit 0，规则层 1,355 条零漂移
verify_reproducibility --check → PASS（284ec8c3217b5720）
build_case_portfolio --check   → 一致（8 单）
git status --short             → 仅本次源文件 + 文档（`.state/` 未创建）
```
