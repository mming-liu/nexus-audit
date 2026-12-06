# 阶段报告 2026-12-06（v1.5.44 · M521–M524）

> 主题：`git worktree` 自动双态执行、周度 GHSA 靶向选仓、维护者活性预检与
> 披露 SLA 提醒、双轨巡猎运维说明。基线 `origin/main` @ `25c95a2`（v1.5.43）。
> 纪律：不改任何检测规则、triage 16/16、OWASP 1,355 零漂移、Tier 1 零真实仓
> 0 SKIP、冒烟全程纯离线本地夹具（0 网络 / 0 真实仓 / 0 工作区污染）、
> 0 外部提交。

## 1. M521：`git worktree` 自动双态执行器

`core/sandbox/worktree_runner.py`：

```
原仓（只读）
 ├─ worktree add --detach tmp/pre  HEAD     → 补丁前
 └─ worktree add --detach tmp/post HEAD     → post 树 + git apply --check/apply
        ↓
   TwoStateVerifier.verify(pre, post)  （pre 必须 FAIL / post 必须 PASS）
        ↓ finally
   worktree remove --force + prune  → 工作树数回到 1，原仓 status 为空
```

- 只读原仓：唯一写操作是 worktree 元数据；不 checkout、不改 HEAD、不在主工作
  树 apply；`GIT_TERMINAL_PROMPT=0` 防卡凭据；
- 补丁先在 post 树 `--check`，失败返回 `patch_apply_error`（绝不半应用）；
- `WorktreeRunResult` 带 `patch_apply_ok / cleanup_ok / worktrees_before→after /
  verification`，可直接 JSON 落盘；
- `cli.py verify-finding` 两种互斥模式：手动 `--pre-dir/--post-dir`、
  自动 `--repo/--patch`（`--ref` 默认 HEAD，`--timeout` 默认 120s）。

## 2. M522：周度 GHSA 选仓 + 活性预检 + 披露 SLA

### 2.1 `scout-ghsa`（`target_scout.scout_ghsa_targets`）

- 数据源：`/advisories?type=reviewed`，每页扣 1 预算（默认 Token 24 / 无
  Token 8），`NEXUS_NO_NETWORK=1` 零请求；`fetch_fn` 可注入离线夹具；
- 过滤（确定性）：`withdrawn_at` 撤稿、`github_reviewed_at` 为空未复核、
  `published_at` 超窗、`repo_archived` 归档、生态非 Maven/Pip/Solidity；
- 去重：同一 `owner/repo` 合并 `ghsa_count` 与最新披露时间；排序按
  `closure_readiness`（GHSA=0.4，DB 已知 SECURITY.md 再加 0.6）降序；
- 落盘 `.cache/scout_meta/ghsa_targets.json` + SQLite `targets`
  （`has_published_ghsa=1`）；`--out` / `--db` / `--advisories-json` 可覆盖。

### 2.2 `evaluate_case_sla`（`tools/build_case_portfolio.py`）

- 只对 `pending_review` / `pending_triage` 生效，`archived` 不再提醒；
- 计时起点 `last_followup_at` 优先，否则 `submitted_at`；缺日期 → `unscheduled`；
- 节点：`>=7d` 首次跟进、`>=14d` 换通道/备用邮箱、`>=30d` 止损转档或转 MITRE；
- `summarize_sla()` 压成看板计数（T+30 / T+14 / T+7 / 在轨 / 未排期）。

### 2.3 `check_maintainer_liveness`

窗口默认 30 天；bot（`*[bot]` 与已知机器人）、空 actor、超窗事件一律不计；
支持 `maintainer_logins` 白名单区分"社区路人回复"。返回
`alive / count / last_at / last_actor / stale_days / skipped_bot`。

### 2.4 `cli.py stats`

新增 `sla.alerts` / `sla.counts` 与可选 `liveness`；控制台追加两行
（披露 SLA、维护者活性），原有 `scan_runs / tiers / cases / findings_by_status /
targets` 字段零改动。

## 3. M523：离线回归与运维说明

`[365]` 23 条正反例（全部临时目录，0 网络）：

- 临时 git 仓 + 修复 diff + 测试脚本 → `WorktreeRunner` 跑出
  `pre=FAIL → post=PASS`、`verified=True`，原仓 `status` 为空、
  `worktree list` 只剩 1 棵、HEAD 未变、临时树目录已删；
- 坏补丁 → `patch_apply_error` 且同样清理干净；CLI 自动模式 exit 0；
  `--repo` 与 `--pre-dir` 互斥 exit 2；
- mock advisory 列表 → 三个目标仓、五类剔除计数、GHSA 合并、SQLite
  `targets` 行、落盘 JSON、`NEXUS_NO_NETWORK` 零请求、CLI 离线回放；
- `evaluate_case_sla` 四档边界（3/8/15/31 天）+ 归档跳过 + 缺日期 +
  `last_followup_at` 优先；`check_maintainer_liveness` 正反例 + 白名单；
- `stats --json` 含 `sla` 且原字段仍在；`--activity-json` 输出 `liveness`。

新增 `docs/OPS_PLAYBOOK.md`：日轨（追新提交）/ 周轨（追披露）分工、周度
策略词表批处理纪律、worktree 双态用法、SLA 节奏、发版门禁。未改
`docs/CASE_PORTFOLIO.md` 的任何契约。

## 4. 门禁

```
smoke_test_chains.py ×2        → PASS 2,253 项断言（Tier1 基线 2,251）
triage_fallbacks --check-floor → 16/16
cli.py doctor                  → PASS（[12/12] sha256 284ec8c3217b5720）
regress_owasp_rules.py         → 1,355 条零漂移
verify_reproducibility --check → PASS（284ec8c3217b5720）
build_case_portfolio --check   → 一致（8 单）
git status --porcelain         → 仅本次源文件 + 文档（无 `.state/`、无 `.cache` 写入）
```
