# CASE PORTFOLIO — 披露资产索引（脱敏）

> 生成：2026-12-18 21:16:43 ｜ 事实源：`cve_submission_kit/cases.json`（schema 1）
> 只读派生页：不含攻击载荷、PoC、联系人或私有讨论链接；外部编号已掩码。**CAN ≠ CVE**，且“已建档”不等于“漏洞成立”。

## 一、总量

| 指标 | 值 |
|---|---|
| 建档单数 | **9** |
| 已对外提交 | 7 |
| 仅归档未外发 | 2 |
| 已获致谢关闭 | 0 |
| 渠道 | ghsa 1 / mitre 5 / issue 1 / archived_only 2 |
| 状态 | pending_review 6 / pending_triage 1 / archived 2 |

## 二、单页索引

| # | case_id | 仓库 | CWE | 渠道 | 外部编号（掩码） | 状态 | 提交 | 最近跟进 | 致谢 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `01_metasfresh` | metasfresh/metasfresh | CWE-89 | mitre | CAN-••••-2689 | pending_review | 2026-11-08 | 2026-11-24 | false |
| 2 | `02_x_springboot` | yzcheng90/x-springboot | CWE-22/CWE-73 | mitre | CAN-••••-2693 | pending_review | 2026-11-08 | 2026-11-24 | false |
| 3 | `03_workflow` | risesoft-y9/WorkFlow-Engine | CWE-89 | mitre | CAN-••••-2690 | pending_review | 2026-11-08 | 2026-11-24 | false |
| 4 | `04_network` | risesoft-y9/Network-Drive | CWE-22 | mitre | CAN-••••-2691 | pending_review | 2026-11-08 | 2026-11-24 | false |
| 5 | `05_eladmin` | elunez/eladmin | CWE-862 | mitre | CAN-••••-2692 | pending_review | 2026-11-08 | 2026-11-24 | false |
| 6 | `06_android_agent` | ghost-in-the-droid/android-agent | CWE-862/CWE-22 | ghsa | GHSA-••••-••••-269p | pending_triage | 2026-11-17 | 2026-11-27 | false |
| 7 | `07_dify_for_dsl` | wwwzhouhui/dify-for-dsl | CWE-918 | issue | #•• | pending_review | 2026-11-17 | 2026-11-24 | false |
| 8 | `08_youlai_boot` | youlaitech/youlai-boot | CWE-862 | archived_only | — | archived | — | 2026-11-27 | false |
| 9 | `09_fastchannels` | kineticman/FastChannels | CWE-918 | archived_only | — | archived | — | 2026-12-18 | false |

## 三、口径（别把数量当战果）

- 9 单 = 已建档的交单包，不代表 9 个已确认漏洞；`pending_*` 一律按“等待对方处理”计，不按“已确认”计。
- `CAN-*` 是 MITRE 工单号（预留/跟踪），不是 CVE 编号；只有出现公开 CVE 记录才能写“已分配”。
- `closed_with_credit=true` 当前 0 单；没有公开致谢证据之前，任何文档不得写“已闭环/已致谢”。
- 归档未外发（`archived_only`）不进入提交率分母的“已提交”列。

## 四、指标口径（为后续统计打底）

| 指标 | 公式 | 当前值 |
|---|---|---|
| 提交率 | submitted / total | 7/9 |
| 闭环率 | closed_with_credit / total | 0.00 |
| 误报率 | 人工标注 false_positive / 已核验 | n/a（未采集标注） |
| 单 case 人时 | 事件表首末 ts 差值 | n/a（事件流刚建立，历史为回填） |

> 事件流：`benchmarks/results/finding_events.jsonl`（append-only）。历史行 `actor=backfill`，来源见各行 `note`；不回写、不覆盖。
