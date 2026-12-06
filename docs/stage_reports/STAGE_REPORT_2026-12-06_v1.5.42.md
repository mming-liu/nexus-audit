# 阶段报告 2026-12-06（v1.5.42 · M513–M516）

> 主题：远程 Linux 实测抓出的 POSIX/时区 Bug 清零 + 闭环三件套接进 CLI +
> `mcp_tool` 专属判据。基线 `origin/main` @ `f4bbb65`（v1.5.41）。
> 纪律：不改任何检测判据、triage 16/16、OWASP 1,355 零漂移、Tier 1 零真实仓
> 0 SKIP、`git status` 零污染、0 外部提交。

## 1. M513：POSIX / 时区 Bug

| 问题 | 现场 | 修法 |
|---|---|---|
| `_force_rmtree` POSIX 权限 | `chmod(dir, S_IWRITE)` = `0o200` 会剥掉目录 r/x 位；`os.walk` 立刻进不去、`rmtree` EACCES —— Linux 上失败仓缓存永远删不掉，残留死锁目录 | 目录 `S_IRWXU`（0o700，保留 rwx）、文件 `S_IRUSR\|S_IWUSR`（0o600）、根 `S_IRWXU` |
| `M295` 冒烟污染真实缓存 | 缓存目录建在 `.cache/upstream/acme__broken-scan`，失败仓场景会把仓库缓存当试验场 | 改建 `_out295/"cache"` 并给 `run(cache_root=…)` 注入；新增「真实 `.cache/upstream` 未被触碰」断言 |
| `M391` 东八区硬编码 | 本地时间串写死 `2026-11-14 20:28:00`，UTC/西半球机器上 15:00Z / 10:00Z 两条断言一正一反 | 改为 `12:28Z → astimezone()` 动态构造；`[363]` 另加「本地串 epoch == 同一 UTC 时刻」 |

## 2. M514：闭环三件套 → CLI 与每日巡猎

| 入口 | 行为 |
|---|---|
| `cli.py verify-finding` | `--finding-key/--pre-dir/--post-dir/--test-file/--tier`（默认 A1）+ `--force-tier`；调 `TwoStateVerifier.verify()`，打印双态，落结构化证据，写 `finding_events.jsonl`（actor=verifier）。非 A1 → `skipped_non_a1` 且 0 次执行 |
| `cli.py case-update` | `--case-id/--status/--external-id/--credit/--note`；`cases.json` 临时文件 + `os.replace` 原子写，追加 actor=human 事件，自动刷新 `docs/CASE_PORTFOLIO.md`（`--no-portfolio` 可跳过） |
| `daily_hunt.run(events_path=…)` | A 板新记录与 status 变更自动追加 actor=daily_hunt；默认 `None` = 不落盘（库/测试安全），只有 `cli.py daily-hunt` 显式传实盘路径 |
| `doctor [1/12]` | `GITHUB_TOKEN` / `GH_TOKEN` / `NVD_API_KEY` 非阻断提示（`[提示(可选)]`，不影响 PASS） |

## 3. M515：`mcp_tool` 专属降噪与提权

- `wild_noise.LOCAL_MCP_STDIO_ONLY`：仓内 MCP 启动面只有 `transport="stdio"`
  （或 `mcp.run()` 默认 stdio）时，`mcp_tool` 的 `authz` 归此码压 B，不再落
  `UNVERIFIED_WILD_AUTHZ`。三态判定 `mcp_remote_exposed()`：True 远程 /
  False 明确本地 / None 无证据（不猜）。
- `live_hunt_report` S3：远程 MCP（`sse`/`streamable-http`/`http` 非回环）+
  `cmdi`/`pathtraver`/`ssrf`/`sqli`/`arbitrary_file_delete`（或无鉴权破坏性操作）
  → `impact` +8（远程）+6（高危）、`signal` 抬到 ≥80，`_tier` 直接落 `A1`。
- 暴露面证据由 `daily_hunt._root_view` 带入记录（`mcp_remote_exposed` /
  `mcp_exposure`），只在有结论时落字段，非 MCP 记录字节不变。

## 4. M516：回归锁与门禁

`[363]` 新增 21 条正反例：只读目录/文件删除、不可删锚点、时区无关性、
`verify-finding` 正例 + 非 A1 门控、`case-update` 原子更新/事件/索引/未知 ID、
`daily_hunt` 自动事件与二跑不膨胀、本地 stdio MCP 降噪、远程 SSE MCP 不压 B
且 S3 落 A1、未远程暴露则不提权。

```
smoke_test_chains.py（连跑两遍） → PASS 2,209 项断言（Tier1 基线 2,207）
triage_fallbacks --check-floor  → 16/16 地板达标
cli.py doctor                   → PASS（[12/12] sha256 284ec8c3217b5720）
regress_owasp_rules.py          → exit 0，规则层 1,355 条零漂移
verify_reproducibility --check  → PASS（284ec8c3217b5720）
git status --short              → 仅本次 7 个源文件 + 文档（无测试副产物）
```
