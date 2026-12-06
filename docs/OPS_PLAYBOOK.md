# OPS PLAYBOOK — 双轨巡猎与周度批处理纪律

> 面向"每天/每周要做什么"的运维口径。这里只写**操作节奏与纪律**，
> 不改任何对外契约：`docs/CASE_PORTFOLIO.md` 仍是 `cases.json` 的只读派生页，
> `LIVE_HUNT_REPORT.md` / `daily_hunt.json` 的字段只增不改。

## 1. 双轨巡猎（日 + 周）

| 轨 | 入口 | 频率 | 目标 | 产物 |
|---|---|---|---|---|
| 日轨 | `python cli.py daily-hunt` | 每日 09:00 | 追**新提交**：近 14 天有 push 的业务仓，只报新引入/未导出的 `ZERO_RECORD_FRESH` 根因 | `LIVE_HUNT_REPORT.md`、`daily_hunt.json`、`benchmarks/results/daily_hunt_runs/` 快照、`finding_events.jsonl`、`.state/nexus.db` |
| 周轨 | `python cli.py scout-ghsa --days 90` | 每周一 | 追**披露**：近 90 天有已复核 GHSA 的 Java/Python/Solidity 仓，说明维护者走过披露流程 | `.cache/scout_meta/ghsa_targets.json`、SQLite `targets` |

纪律：

1. **日轨只看新**：同 HEAD 直接跳过（`unchanged_head`），失败/超时也入账；
   `A=0` 且 `needs_review=false` 的轮次**不需要人工过盘**，看板只留一行。
2. **周轨只补池**：`scout-ghsa` 只写候选池与 `targets`，**不扫代码、不发报告**。
   选进来的仓由下一轮日轨按正常流程消费。
3. 两轨共用同一份 `.state/nexus.db`（可重建的派生索引）；JSON / Markdown 才是
   对外事实源。库坏了删掉重跑 `python cli.py stats --refresh` 即可。

## 2. 周度规则批处理（不动检测逻辑）

- 每周固定一次窗口处理"策略词表"类改动：只改
  `config/rules_policy.yaml`（工具库 / 高敏写 / 哈希语境 / 对象存储四组），
  不改任何判据函数；改完必须跑：
  ```bash
  python benchmarks/smoke_test_chains.py          # Tier 1，纯离线
  python benchmarks/regress_owasp_rules.py        # 1,355 条零漂移
  python benchmarks/verify_reproducibility.py --check
  ```
- 词表只允许"增删词/调权重"；**不允许**借批处理窗口改判定分支。判据改动走
  独立版本 + 全量门禁（triage 16/16、OWASP 1,355、repRO sha256 三项同时绿）。
- 配置坏了不会炸：`policy_loader` 逐组回退内置默认并打 warning；看到 warning
  先修 YAML，不要直接改默认常量（那会让 `config/` 与代码脱钩）。

## 3. 双态验证（worktree 自动模式）

```bash
python cli.py verify-finding \
  --repo /path/to/local/clone \
  --patch fix.diff \
  --finding-key 'owner/repo|cmdi|Cmd.run' \
  --test-file test_security.py \
  --test-command 'pytest -q test_security.py' \
  --db .state/nexus.db
```

- `WorktreeRunner` 只读原仓：`git worktree add --detach` 切两棵树、补丁只打在
  post 树、`finally` 强制 `worktree remove --force` + `prune`；
- 补丁先在 post 树 `git apply --check`，失败即 `patch_apply_error`，**绝不半应用**；
- 结论只有 `pre=FAIL → post=PASS` 才叫 `verified`；非 A1 默认 `skipped_non_a1`；
- 跑完检查 `git -C <repo> status` 为空、`git worktree list` 只剩主工作树。

## 4. 交单节奏（披露 SLA）

`python cli.py stats [--json]` 会输出在途单子的 SLA 节点（纯提醒，不改台账）：

| 已过天数 | 节点 | 动作 |
|---|---|---|
| ≥ 7d | `first_followup` | 原线程 @ 维护者，补最小复现 |
| ≥ 14d | `switch_channel` | 换通道 / 备用邮箱 |
| ≥ 30d | `escalate` | 止损：转 `archived_only` 或转 MITRE（附完整时间线） |

外发前用 `check_maintainer_liveness()`（或 `stats --activity-json events.json`）
确认目标仓近 30 天有**真人维护者**活动；只有 bot / 超窗路人回复的仓先不进外发队列。

## 5. 发版门禁（每次都一样）

```bash
python benchmarks/smoke_test_chains.py          # 连跑两遍
python cli.py doctor
python benchmarks/triage_fallbacks.py --check-floor      # 16/16
python benchmarks/regress_owasp_rules.py                 # 1,355 零漂移
python tools/build_case_portfolio.py --check
python benchmarks/verify_reproducibility.py --check
git status --porcelain                          # 必须为空
```
