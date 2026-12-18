# CVE 傻瓜式三步交单套件（2026-11-08）

> **机器事实源（v1.5.37 / M496）**：[`cases.json`](cases.json) 收编 01–09 共 9 单，
> 记录 channel / external_id / status / submitted_at / last_followup_at /
> closed_with_credit 等字段；本 README 只做叙述，**编号与状态以 JSON 为准**。
> 状态流转追加进 `benchmarks/results/finding_events.jsonl`（append-only），
> 脱敏单页索引由 `python tools/build_case_portfolio.py` 生成
> [docs/CASE_PORTFOLIO.md](../docs/CASE_PORTFOLIO.md)。

按“傻瓜式三步交单手册”模板生成的 5 份 CVE 文档；第 1 单 ruoyi-vue-pro 已有 CAN-2026-2041058，不在本套件内。5 份均已通过 MITRE CVE form API 提交。

| # | 单 | 文件 | Issue | CWE | CAN（2026-11-08） |
|---|---|---|---|---|---|
| 1 | metasfresh SQLi | 01_metasfresh.md | #27079 | CWE-89 | CAN-2026-2042689 |
| 2 | x-springboot /sys/gen/create | 02_x_springboot.md | #47 | CWE-22/73 | CAN-2026-2042693 |
| 3 | WorkFlow-Engine 9 路由 SQLi | 03_workflow.md | #4 | CWE-89 | CAN-2026-2042690 |
| 4 | Network-Drive chunk 路径穿越 | 04_network.md | #2 | CWE-22 | CAN-2026-2042691 |
| 5 | eladmin S3 upload 缺授权 | 05_eladmin.md | #926 | CWE-862 | CAN-2026-2042692 |

当前 6 单状态总表见 [CVE_AUTO_SUBMIT_2026-11-08.md](CVE_AUTO_SUBMIT_2026-11-08.md)：6 个 CAN 均为 PUBLISHED，等待 MITRE 审核分配正式 CVE。

## v1.5.17 新增候选（防御修复包，未提交）

| # | 单 | 文件 | 披露入口 | CWE | 状态 |
|---|---|---|---|---|---|
| 6 | android-agent 未授权目录删除 | [06_android_agent.md](06_android_agent.md) | GitHub Private Security Advisory / security@ghostinthedroid.com | CWE-22 / CWE-862 | **已提交：GHSA-368h-5897-269p（2026-11-17，triage）** |

该文件只含代码定位与防御补丁，不含攻击载荷或 `curl` 攻击命令。

## v1.5.20 新增候选（防御修复包，未提交）

| # | 单 | 文件 | 披露入口 | CWE | 状态 |
|---|---|---|---|---|---|
| 7 | dify-for-dsl 未授权 SSRF | [07_dify_for_dsl.md](07_dify_for_dsl.md) | GitHub Issue / 私密 Security Advisory（仓库无 SECURITY.md） | CWE-918 | **已提交：Issue #23（2026-11-17；私密报告已关闭）** |

该文件只含代码定位与防御补丁，不含攻击载荷或 `curl` 攻击命令。

每份都包含：Step 1 提交入口、Step 2 GitHub 标题/描述、Step 3 CVE.org 六框、Step 3B CVE Services 逐框值、过审三要素、固定答法、提交前检查。

## v1.5.34 新增候选（防御修复包，未提交）

| # | 单 | 文件 | 披露入口 | CWE | 状态 |
|---|---|---|---|---|---|
| 8 | youlai-boot 认证后任意文件删除 | [08_youlai_boot.md](08_youlai_boot.md) | MITRE CVE.org（仓库未开启私密 Advisory、无 SECURITY.md） | CWE-862（主）/ CWE-22（仅 local 存储） | **已归档，未外发**（2026-11-27） |

> 触发前提：2.x 需 `oss.type=local`、4.x 需 `storage.type=local`；默认 `minio` / `s3` 下
> 只有 CWE-862 对象删除面，CWE-22 不适用。核验记录见文件第 0 节（默认值 / release tag / Issues 查重）。

## v1.5.46 新增归档（防御修复包，未外发）

| # | 单 | 文件 | 披露入口 | CWE | 状态 |
|---|---|---|---|---|---|
| 9 | FastChannels 未授权读回型 SSRF | [09_fastchannels.md](09_fastchannels.md) | GitHub Private Vulnerability Reporting 未开启（待批准后发不含细节的通道请求）/ MITRE CVE.org | CWE-918 | **已归档，未外发**（2026-12-18） |

> 最新正式版 `v6.4.0`（commit `0984b5e703980d9977fdb6abb05d7b53c89d4542`）已确认受影响；
> 默认未授权，开启管理员登录后 `/images/` 仍公开。`/images/proxy/<img_type>/<hash_ext>`、
> `/posters/<filename>` 与后台 `prewarm_logo_cache` 共用 `_fetch_and_cache`，补丁统一落在该 sink。
> 2026-12-18 本机回环双态：`pre=FAIL 200` → `post=PASS 403`；未向任何线上实例发包，
> 未发送任何 Issue/Advisory/邮件。
