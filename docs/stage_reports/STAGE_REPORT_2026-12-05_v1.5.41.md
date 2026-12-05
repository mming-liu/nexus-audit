# 阶段报告 2026-12-05（v1.5.41 · M509–M512）

> 目标：**零真实开源仓、零工作区污染、Linux/Windows 双平台干净克隆一把全绿**。
> 基线：`origin/main` @ `57e282a`（v1.5.40）。本阶段不动任何漏洞检测判据。

## 1. M509：跨平台崩溃与污染面

| 问题 | 现场 | 修法 |
|---|---|---|
| `_cached_tag_for()` 权限崩溃 | `(repo/".git").is_dir()` 在受限目录（Linux CI 的 `/root`、只读挂载）抛 `PermissionError`（pathlib 只忽略 `ENOENT/ENOTDIR/EBADF/ELOOP`），整份活报告被打死 | `core/context/live_hunt_report.py`：目录探测包 `except OSError: return ""`。版本回填是**可选只读取证**，探不到就当没有 |
| daily-evict 冒烟污染真实缓存 | `smoke` 直接 `rmtree`/`copytree` `.cache/upstream/acme__daily-evict`；删不掉（安全删除阈值 / ACL）就留受限目录，二次运行撞 `FileExistsError` | `daily_hunt.run(cache_root=...)` 可注入缓存根；`_evict(cache_root=...)` 同步。冒烟改跑工作区临时根，新增两条断言：沙箱根焚后为空、真实 `.cache/upstream` 前后不变 |
| 冒烟覆写已追踪文件 | `probe_m52_fallback.py` 默认写 `benchmarks/results/probe_m52.json`（已追踪）；干净克隆里跑一遍写成零统计 | 新增 `--out PATH`（`--json` 兼容别名）；缺 `reference_repos/smartbugs-curated-main` 时**直接不写盘**。冒烟一律传临时路径 |
| `.tmp/` 未追踪 | 之前只写在本机 `.git/info/exclude`，干净克隆跑一遍冒烟 `git status` 就多一个 `?? .tmp/` | `.tmp/` 进 `.gitignore` |

## 2. M510：冒烟分层 + 三处脆弱断言解耦

旧机制：`RULE_ONLY`（按 50 仓注册表齐全度）+ `_BENCH_LABEL_RE`（标签正则）在**运行期猜**
哪条断言该跳过。两个真实后果：

1. 干净克隆里 **301 条断言静默 SKIP** —— 绿是"没跑"的绿；
2. 正则把纯内存断言一起误关（标签含 `M24` 里程碑号），于是它们悄悄腐坏：
   `M24：关键字实参不算赋值（污染）` 自 M148 起就没真跑过，规则在 M371 改口径后
   早已不是 `True`（未知包装函数 → `None`）。

分层后：

| 层 | 入口 | 依赖 | 结果 |
|---|---|---|---|
| Tier 1 | `benchmarks/smoke_test_chains.py` | **零** `reference_repos/` | 2,187 项断言；干净克隆 0 FAIL / 0 SKIP |
| Tier 2 | `benchmarks/smoke_repos_suite.py`（新） | 本机真实开源仓 | 静态 198 条；本机 54 条执行、74 组缺仓 SKIP、0 FAIL |

- Tier 1 新增 `--strict-offline`（默认语义）：收尾断言"未探测 `reference_repos`"
  + "已执行断言数 == 离线基线 2185"。**这条自检当场抓到一个残留的环境依赖**
  （M495 旧版 JSON 夹具原来读 `.gitignore` 里的 `daily_hunt.json`，干净克隆少跑
  一条），已改为内联合成夹具 —— 两个环境的断言数因此严格相等。
- Tier 2 由 `.githooks/pre-push` 按 `reference_repos/` 是否存在条件调用；
  `--list` 只列本机已落地/缺失的注册仓。
- 被误关的纯内存断言（M21 `msg.sender.transfer`、M23 `@RequiresPermissions`、
  M24 关键字实参、迷你 XSS/deserial 等）回到 Tier 1 真正执行。
- 三处绑死"活报告/派生目录"的断言：
  - **M120**：CVSS 从同一个 `compute_cvss31` 现算，GHSA / SARIF / HTML 三面
    同源对账（不再写死 6.5）；草稿按 `GHSA-*.md` 点名（不靠 readdir 顺序）。
  - **M154**：目录数改为"有根因的战场数"派生 + 三个集合关系（空目录不进 Git，
    干净克隆 27 个是正常的，旧判据 `27 != 50` 必红）。
  - **M270**：活报告只做自洽对账（头部行 / 状态注记 / 总数守恒）＋临时夹具
    同源渲染；不再假设 `benchmarks/results/daily_hunt.json` 存在。

## 3. M511：仓库卫生 + `ai_policy` 归一化

- `git rm -r ecommerce-plan/`（误入仓的 `taobao-tmall-launch-plan.html`）。
- 104 份 `STAGE_REPORT_2026-*.md` → `docs/stage_reports/`（`git mv`，内容零改动）。
  代码里没有硬编码根路径引用（`git grep STAGE_REPORT` 仅在归档自身）。
- `daily_hunt.py`：`ai_policy` 缺失 / `None` / 空串统一归一化为 `unknown`
  （新增 `_norm_ai_policy`，A/B 记录与扫描账本三处都过）。

## 4. M512：验收

### 场景 A（干净克隆，`reference_repos/` 只有 `.gitkeep`）

```
python benchmarks/smoke_test_chains.py            → PASS 2,187 项（连跑两遍均 0 异常）
python cli.py doctor                              → PASS（exit 0）
python benchmarks/triage_fallbacks.py --check-floor → 16 项地板全达标
python tools/build_case_portfolio.py --check      → 与 cases.json 一致（8 单）
git status --short                                → 空（运行前后都空）
```

无 `FileExistsError` / `PermissionError` / `Traceback`；`benchmarks/results/probe_m52.json`
未被改写。

### 场景 B（本机含 10 个真实仓）

```
python benchmarks/smoke_repos_suite.py   → PASS 54 项（74 组缺仓 SKIP / 0 FAIL）
python benchmarks/regress_owasp_rules.py → exit 0，规则层合计判定 1,355 条（零漂移）
sh .githooks/pre-push                    → exit 0（Tier1 + Tier2 + 争议核对 + 资产索引
                                            + 6 段靶场基线 + 覆盖地板）
git status --short                       → 空
```

### 纪律核对

- 漏洞检测判据**零改动**：40 类 verdict 路由、35 类补丁器、OWASP 1,355 条判定
  与 triage 16/16 地板全部不变。
- 0 外部提交（CVE / GHSA / Issue 通道未动）。
