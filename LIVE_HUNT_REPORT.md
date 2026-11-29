# 活水首杀作战大盘（LIVE_HUNT）

> 机器事实源：benchmarks/results/daily_hunt.json。本报告的 A/B 行数必须与 JSON 计数一致；ZERO_RECORD_FRESH 只代表四个来源**实际查过且 0 命中**，不代表漏洞一定成立，更不代表人工已核验。

- 生成时间：2026-11-29 09:07:28
- 总条数：260 ｜ 板块 A：**3** ｜ 板块 B：**257**
- 状态计数：ZERO_RECORD_FRESH 3 / DUPLICATE_CVE 47 / DUPLICATE_ISSUE_OR_GHSA 2 / PATCHED_UPSTREAM 0 / STALE_REPO 0 / UNKNOWN 208

<!-- live_hunt_counts: {"BOARD_A": 3, "BOARD_B": 257, "DUPLICATE_CVE": 47, "DUPLICATE_ISSUE_OR_GHSA": 2, "PATCHED_UPSTREAM": 0, "STALE_REPO": 0, "UNKNOWN": 208, "ZERO_RECORD_FRESH": 3} -->

## 今日巡猎（daily-hunt）

> 自动流水线：近 14 天有提交的 java/python/solidity 仓 → 同 HEAD 直接跳过 → 只报新引入或尚未导出的 ZERO_RECORD_FRESH 根因；本次即扫即焚 0 个缓存。

- 候选仓：6 ｜ 实扫：2 ｜ 跳过：4 ｜ 失败：0 ｜ 候选来源：github_search
- 本次新增根因：260 ｜ 板块 A：3 ｜ 拦截进 B：257
- 证据不足未列：0 条（NVD 熔断 / 全网 Issue 限流，未宣称 FRESH，需人工复核）
- 冷却期免克隆：0 个（--cooldown-days 7：距上次扫描不足 7 天的仓直接 0 秒顺延）
- 侦察免克隆排除（未变老仓）：0 个
- 侦察缓存与回填：缓存命中 0 页 / 限流回填 1 仓

| 仓库 | HEAD | 结果 | 新增 |
|---|---|---|---|
| 1Panel-dev/CordysCRM | 349f82a53d63 | SCANNED | 227 |
| Henriettepedersen30/Stablecoin-Payment-Gateway | 0926f435c37c | SKIPPED (ZERO_ENTRY_LIB) | 0 |
| liyupi/yu-ai-agent | 8b08b4bd51ec | SKIPPED (low_units_6) | 0 |
| asdfghj1237890/WebVideo2NAS | 81cc90b1b75c | SKIPPED (all_local_or_demo) | 0 |
| Lvyizhuo/MyProject-SDAgent | 3dbbba253bdb | SCANNED | 33 |
| yuuouu/WeChat-Bridge | 101acd965792 | SKIPPED (ZERO_ENTRY_LIB) | 0 |

## 板块 A｜🟢 可直接交单的 ZERO_RECORD_FRESH

| # | 仓库 | 类目 | 根因 | 置信度 | HEAD 提交日期 | HEAD | 源码行 | 提单入口 | 本地手册 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | MyProject-SDAgent | authz | DocumentController.deleteDocuments | HIGH | 2026-11-10 (18.7d) | 3dbbba253bdb | [backend/src/main/java/com/shandong/policyagent/controller/DocumentController.java:80](https://github.com/Lvyizhuo/MyProject-SDAgent/blob/3dbbba253bdb925ec90923ca37ffcaea3fb6b45d/backend/src/main/java/com/shandong/policyagent/controller/DocumentController.java#L80) | [Advisory](https://github.com/Lvyizhuo/MyProject-SDAgent/security/advisories/new) · [Issue](https://github.com/Lvyizhuo/MyProject-SDAgent/issues/new) · [CVE.org](https://www.cve.org/ReportRequest/ReportRequestForNonCNAs) | [SUBMISSION_PLAYBOOK.md](benchmarks/results/daily_hunt_packs/MyProject-SDAgent_authz_deleteDocuments/SUBMISSION_PLAYBOOK.md) |
| 2 | MyProject-SDAgent | pathtraver | DocumentController.loadFromDirectory | — | 2026-11-10 (18.7d) | 3dbbba253bdb | [backend/src/main/java/com/shandong/policyagent/controller/DocumentController.java:55](https://github.com/Lvyizhuo/MyProject-SDAgent/blob/3dbbba253bdb925ec90923ca37ffcaea3fb6b45d/backend/src/main/java/com/shandong/policyagent/controller/DocumentController.java#L55) | [Advisory](https://github.com/Lvyizhuo/MyProject-SDAgent/security/advisories/new) · [Issue](https://github.com/Lvyizhuo/MyProject-SDAgent/issues/new) · [CVE.org](https://www.cve.org/ReportRequest/ReportRequestForNonCNAs) | [SUBMISSION_PLAYBOOK.md](benchmarks/results/daily_hunt_packs/MyProject-SDAgent_pathtraver_loadFromDirectory/SUBMISSION_PLAYBOOK.md) |
| 3 | MyProject-SDAgent | regex_dos | AdminAuthController.changePassword | — | 2026-11-10 (18.7d) | 3dbbba253bdb | [backend/src/main/java/com/shandong/policyagent/controller/AdminAuthController.java:73](https://github.com/Lvyizhuo/MyProject-SDAgent/blob/3dbbba253bdb925ec90923ca37ffcaea3fb6b45d/backend/src/main/java/com/shandong/policyagent/controller/AdminAuthController.java#L73) | [Advisory](https://github.com/Lvyizhuo/MyProject-SDAgent/security/advisories/new) · [Issue](https://github.com/Lvyizhuo/MyProject-SDAgent/issues/new) · [CVE.org](https://www.cve.org/ReportRequest/ReportRequestForNonCNAs) | [SUBMISSION_PLAYBOOK.md](benchmarks/results/daily_hunt_packs/MyProject-SDAgent_regex_dos_changePassword/SUBMISSION_PLAYBOOK.md) |

## 板块 B｜🔴 自动拦截 / 不可交单

| # | 仓库 | 类目 | 根因 | 状态 | 命中证据 | 拦截原因 | 官方链接 |
|---|---|---|---|---|---|---|---|
| 1 | CordysCRM | authz | AnalyticsController.query | **DUPLICATE_CVE** | CVE-2026-76899 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-76899） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 2 | CordysCRM | authz | AnalyticsController.schema | **DUPLICATE_ISSUE_OR_GHSA** | GHSA-46p5-m7pq-82hm | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_GHSA: GHSA-46p5-m7pq-82hm） | https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 3 | CordysCRM | authz | ApprovalActionController.add | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 4 | CordysCRM | authz | ApprovalActionController.approve | **DUPLICATE_CVE** | CVE-2026-76900 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-76900） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 5 | CordysCRM | authz | ApprovalActionController.back | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 6 | CordysCRM | authz | ApprovalActionController.batchApprove | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 7 | CordysCRM | authz | ApprovalActionController.batchReject | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 8 | CordysCRM | authz | ApprovalActionController.getResubmitNodes | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 9 | CordysCRM | authz | ApprovalActionController.reject | **DUPLICATE_ISSUE_OR_GHSA** | GHSA-fg6q-pfj7-fghw | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_GHSA: GHSA-fg6q-pfj7-fghw） | https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 10 | CordysCRM | authz | ApprovalActionController.revoke | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 11 | CordysCRM | authz | ApprovalCommentController.add | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 12 | CordysCRM | authz | ApprovalCommentController.delete | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 13 | CordysCRM | authz | ApprovalCommentController.page | **DUPLICATE_CVE** | CVE-2026-108692、CVE-2026-76899、CVE-2026-52745 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-108692, CVE-2026-76899, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 14 | CordysCRM | authz | ApprovalCommentController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 15 | CordysCRM | authz | ApprovalFlowController.getByFormType | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 16 | CordysCRM | authz | ApprovalResourceController.batchPush | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 17 | CordysCRM | authz | ApprovalResourceController.getHistoryInstanceDetail | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 18 | CordysCRM | authz | ApprovalResourceController.getRecordDetail | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 19 | CordysCRM | authz | ApprovalResourceController.push | **DUPLICATE_CVE** | CVE-2026-108703 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-108703） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM |
| 20 | CordysCRM | authz | ApprovalResourceController.resourceDetail | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 21 | CordysCRM | authz | ApprovalResourceController.revoke | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 22 | CordysCRM | authz | ApprovalTodoController.ccPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 23 | CordysCRM | authz | ApprovalTodoController.initiatedPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 24 | CordysCRM | authz | ApprovalTodoController.mentionPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 25 | CordysCRM | authz | ApprovalTodoController.processedPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 26 | CordysCRM | authz | ApprovalTodoController.todo | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 27 | CordysCRM | authz | BusinessTitleController.revoke | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 28 | CordysCRM | authz | ClueController.batchDelete | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 29 | CordysCRM | authz | ClueController.batchToPool | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 30 | CordysCRM | authz | ClueController.batchTransfer | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 31 | CordysCRM | authz | ClueController.batchTransition | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 32 | CordysCRM | authz | ClueController.chart | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 33 | CordysCRM | authz | ClueController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 34 | CordysCRM | authz | ClueController.get | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 35 | CordysCRM | authz | ClueController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 36 | CordysCRM | authz | ClueController.preCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 37 | CordysCRM | authz | ClueController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 38 | CordysCRM | authz | ClueController.toPool | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 39 | CordysCRM | authz | ClueController.transfer | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 40 | CordysCRM | authz | ClueController.transform | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 41 | CordysCRM | authz | ClueController.transitionCustomerList | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 42 | CordysCRM | authz | ContractController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 43 | CordysCRM | authz | ContractController.get | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 44 | CordysCRM | authz | ContractController.getFormSnapshot | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 45 | CordysCRM | authz | ContractController.getSnapshot | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 46 | CordysCRM | authz | ContractController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 47 | CordysCRM | authz | ContractController.sortModule | **DUPLICATE_CVE** | CVE-2026-108701 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108701） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM |
| 48 | CordysCRM | authz | ContractInvoiceController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 49 | CordysCRM | authz | ContractInvoiceController.get | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 50 | CordysCRM | authz | ContractInvoiceController.getFormSnapshot | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 51 | CordysCRM | authz | ContractInvoiceController.getSnapshot | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 52 | CordysCRM | authz | ContractInvoiceController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 53 | CordysCRM | authz | ContractInvoiceController.preCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 54 | CordysCRM | authz | ContractInvoiceController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 55 | CordysCRM | authz | ContractPaymentPlanController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 56 | CordysCRM | authz | ContractPaymentPlanController.get | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 57 | CordysCRM | authz | ContractPaymentPlanController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 58 | CordysCRM | authz | ContractPaymentPlanController.preCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 59 | CordysCRM | authz | ContractPaymentPlanController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 60 | CordysCRM | authz | ContractPaymentRecordController.batchDelete | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 61 | CordysCRM | authz | ContractPaymentRecordController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 62 | CordysCRM | authz | ContractPaymentRecordController.get | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 63 | CordysCRM | authz | ContractPaymentRecordController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 64 | CordysCRM | authz | ContractPaymentRecordController.preCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 65 | CordysCRM | authz | ContractPaymentRecordController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 66 | CordysCRM | authz | ContractPaymentRecordController.searchStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 67 | CordysCRM | authz | CustomFormController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 68 | CordysCRM | authz | CustomFormController.get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 69 | CordysCRM | authz | CustomFormController.getAdmins | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 70 | CordysCRM | authz | CustomFormController.setAdmins | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 71 | CordysCRM | authz | CustomFormDataController.add | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 72 | CordysCRM | authz | CustomFormDataController.batchDelete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 73 | CordysCRM | authz | CustomFormDataController.batchUpdate | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 74 | CordysCRM | authz | CustomFormDataController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 75 | CordysCRM | authz | CustomFormDataController.downloadImportTpl | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 76 | CordysCRM | authz | CustomFormDataController.get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 77 | CordysCRM | authz | CustomFormDataController.getTabEnableConfig | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 78 | CordysCRM | authz | CustomFormDataController.hasCreatePermission | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 79 | CordysCRM | authz | CustomFormDataController.importPreCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 80 | CordysCRM | authz | CustomFormDataController.page | **DUPLICATE_CVE** | CVE-2026-108692、CVE-2026-76899、CVE-2026-52745 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108692, CVE-2026-76899, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 81 | CordysCRM | authz | CustomFormDataController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 82 | CordysCRM | authz | CustomFormDataController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 83 | CordysCRM | authz | CustomFormRoleController.addUsers | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 84 | CordysCRM | authz | CustomFormRoleController.getDeptUserTree | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 85 | CordysCRM | authz | CustomFormRoleController.listByFormId | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 86 | CordysCRM | authz | CustomFormRoleController.listUsersByRole | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 87 | CordysCRM | authz | CustomFormRoleController.removeUsers | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 88 | CordysCRM | authz | CustomFormUserViewController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 89 | CordysCRM | authz | CustomFormUserViewController.detail | **DUPLICATE_CVE** | CVE-2026-76901 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-76901） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 90 | CordysCRM | authz | CustomFormUserViewController.editPos | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 91 | CordysCRM | authz | CustomFormUserViewController.enable | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 92 | CordysCRM | authz | CustomFormUserViewController.fixed | **DUPLICATE_CVE** | CVE-2026-76902、CVE-2026-76901、CVE-2026-76900、CVE-2026-76899、CVE-2026-63647 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-76902, CVE-2026-76901, CVE-2026-76900） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM |
| 93 | CordysCRM | authz | CustomFormUserViewController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 94 | CordysCRM | authz | CustomerCollaborationController.batchDelete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 95 | CordysCRM | authz | CustomerCollaborationController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 96 | CordysCRM | authz | CustomerCollaborationController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 97 | CordysCRM | authz | CustomerCollaborationController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 98 | CordysCRM | authz | CustomerContactController.batchDelete | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 99 | CordysCRM | authz | CustomerContactController.batchUpdate | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 100 | CordysCRM | authz | CustomerContactController.chart | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 101 | CordysCRM | authz | CustomerContactController.get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 102 | CordysCRM | authz | CustomerContactController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 103 | CordysCRM | authz | CustomerContactController.list#2 | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 104 | CordysCRM | authz | CustomerContactController.preCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 105 | CordysCRM | authz | CustomerContactController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 106 | CordysCRM | authz | CustomerRelationController.add | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 107 | CordysCRM | authz | CustomerRelationController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 108 | CordysCRM | authz | CustomerRelationController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 109 | CordysCRM | authz | CustomerRelationController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 110 | CordysCRM | authz | CustomerRelationController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 111 | CordysCRM | authz | DetailTabDataController.cluePage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 112 | CordysCRM | authz | DetailTabDataController.clueStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 113 | CordysCRM | authz | DetailTabDataController.contactPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 114 | CordysCRM | authz | DetailTabDataController.contactStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 115 | CordysCRM | authz | DetailTabDataController.contractPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 116 | CordysCRM | authz | DetailTabDataController.contractPaymentPlanPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 117 | CordysCRM | authz | DetailTabDataController.contractPaymentPlanStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 118 | CordysCRM | authz | DetailTabDataController.contractPaymentRecordPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 119 | CordysCRM | authz | DetailTabDataController.contractPaymentRecordStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 120 | CordysCRM | authz | DetailTabDataController.contractStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 121 | CordysCRM | authz | DetailTabDataController.customFormStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 122 | CordysCRM | authz | DetailTabDataController.customerPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 123 | CordysCRM | authz | DetailTabDataController.customerStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 124 | CordysCRM | authz | DetailTabDataController.followPlanPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 125 | CordysCRM | authz | DetailTabDataController.followPlanStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 126 | CordysCRM | authz | DetailTabDataController.followRecordPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 127 | CordysCRM | authz | DetailTabDataController.followRecordStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 128 | CordysCRM | authz | DetailTabDataController.invoicePage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 129 | CordysCRM | authz | DetailTabDataController.invoiceStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 130 | CordysCRM | authz | DetailTabDataController.opportunityPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 131 | CordysCRM | authz | DetailTabDataController.opportunityStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 132 | CordysCRM | authz | DetailTabDataController.orderPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 133 | CordysCRM | authz | DetailTabDataController.orderPage#2 | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 134 | CordysCRM | authz | DetailTabDataController.orderStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 135 | CordysCRM | authz | DetailTabDataController.quotationPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 136 | CordysCRM | authz | DetailTabDataController.quotationStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 137 | CordysCRM | authz | ExportTaskCenterController.cancel | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 138 | CordysCRM | authz | ExportTaskCenterController.download | **DUPLICATE_CVE** | CVE-2026-76902 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-76902） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 139 | CordysCRM | authz | ExportTaskCenterController.queryList | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 140 | CordysCRM | authz | FollowUpPlanCommentController.delete | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 141 | CordysCRM | authz | FollowUpPlanCommentController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 142 | CordysCRM | authz | FollowUpPlanController.add | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 143 | CordysCRM | authz | FollowUpPlanController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 144 | CordysCRM | authz | FollowUpPlanController.importData | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 145 | CordysCRM | authz | FollowUpPlanController.importPreCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 146 | CordysCRM | authz | FollowUpPlanController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 147 | CordysCRM | authz | FollowUpPlanController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 148 | CordysCRM | authz | FollowUpPlanController.updateStatus | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 149 | CordysCRM | authz | FollowUpRecordCommentController.delete | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 150 | CordysCRM | authz | FollowUpRecordCommentController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 151 | CordysCRM | authz | FollowUpRecordController.add | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 152 | CordysCRM | authz | FollowUpRecordController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 153 | CordysCRM | authz | FollowUpRecordController.importData | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 154 | CordysCRM | authz | FollowUpRecordController.importPreCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 155 | CordysCRM | authz | FollowUpRecordController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 156 | CordysCRM | authz | FollowUpRecordController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 157 | CordysCRM | authz | GlobalSearchController.globalSearchCount | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 158 | CordysCRM | authz | LocaleLanguageController.localeLanguageChange | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 159 | CordysCRM | authz | McpController.getMcpField | **DUPLICATE_CVE** | CVE-2026-63646 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-63646） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 160 | CordysCRM | authz | ModuleController.getModuleList | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 161 | CordysCRM | authz | ModuleFieldController.checkRepeat | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 162 | CordysCRM | authz | ModuleFieldController.getDatasourceRefDetail | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 163 | CordysCRM | authz | ModuleFieldController.getDeptUserTree | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 164 | CordysCRM | authz | ModuleFieldController.getFieldList | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 165 | CordysCRM | authz | ModuleFieldController.getSourceFormConfig | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 166 | CordysCRM | authz | ModuleFieldController.list | **DUPLICATE_CVE** | CVE-2026-108700 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 167 | CordysCRM | authz | ModuleFieldController.list#2 | **DUPLICATE_CVE** | CVE-2026-108700 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 168 | CordysCRM | authz | ModuleFieldController.refreshStatisticField | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 169 | CordysCRM | authz | ModuleFieldController.sourceBusinessTitlePage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 170 | CordysCRM | authz | ModuleFieldController.sourceCluePage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 171 | CordysCRM | authz | ModuleFieldController.sourceContactPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 172 | CordysCRM | authz | ModuleFieldController.sourceContractPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 173 | CordysCRM | authz | ModuleFieldController.sourceCustomFormDataPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 174 | CordysCRM | authz | ModuleFieldController.sourceCustomerPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 175 | CordysCRM | authz | ModuleFieldController.sourceOpportunityPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 176 | CordysCRM | authz | ModuleFieldController.sourceOpportunityQuotationPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 177 | CordysCRM | authz | ModuleFieldController.sourcePlanPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 178 | CordysCRM | authz | ModuleFieldController.sourceRecordPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 179 | CordysCRM | authz | NotificationController.countNotification | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 180 | CordysCRM | authz | NotificationController.listNotification | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 181 | CordysCRM | authz | NotificationController.read | **DUPLICATE_CVE** | CVE-2026-126496、CVE-2026-108703、CVE-2026-76901、CVE-2026-63647 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-126496, CVE-2026-108703, CVE-2026-76901） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 182 | CordysCRM | authz | OpportunityController.add | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 183 | CordysCRM | authz | OpportunityController.chart | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 184 | CordysCRM | authz | OpportunityController.delete | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 185 | CordysCRM | authz | OpportunityController.deleteOpportunity | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 186 | CordysCRM | authz | OpportunityController.get | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 187 | CordysCRM | authz | OpportunityController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 188 | CordysCRM | authz | OpportunityController.list#2 | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 189 | CordysCRM | authz | OpportunityController.preCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 190 | CordysCRM | authz | OpportunityController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 191 | CordysCRM | authz | OpportunityController.searchStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 192 | CordysCRM | authz | OpportunityController.sortModule | **DUPLICATE_CVE** | CVE-2026-108701 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108701） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM |
| 193 | CordysCRM | authz | OpportunityController.transfer | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 194 | CordysCRM | authz | OpportunityController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 195 | CordysCRM | authz | OpportunityQuotationController.add | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 196 | CordysCRM | authz | OpportunityQuotationController.approve | **DUPLICATE_CVE** | CVE-2026-76900 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-76900） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 197 | CordysCRM | authz | OpportunityQuotationController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 198 | CordysCRM | authz | OpportunityQuotationController.download | **DUPLICATE_CVE** | CVE-2026-76902 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-76902） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 199 | CordysCRM | authz | OpportunityQuotationController.get | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 200 | CordysCRM | authz | OpportunityQuotationController.getFormSnapshot | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 201 | CordysCRM | authz | OpportunityQuotationController.getSnapshot | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 202 | CordysCRM | authz | OpportunityQuotationController.list | **DUPLICATE_CVE** | CVE-2026-108700 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 203 | CordysCRM | authz | OpportunityQuotationController.revoke | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 204 | CordysCRM | authz | OpportunityQuotationController.update | **DUPLICATE_CVE** | CVE-2026-108705、CVE-2026-108701、CVE-2026-52745 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108705, CVE-2026-108701, CVE-2026-52745） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 205 | CordysCRM | authz | OpportunityQuotationController.voidQuotation | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 206 | CordysCRM | authz | OrderController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 207 | CordysCRM | authz | OrderController.download | **DUPLICATE_CVE** | CVE-2026-76902 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-76902） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 208 | CordysCRM | authz | OrderController.get | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 209 | CordysCRM | authz | OrderController.getFormSnapshot | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 210 | CordysCRM | authz | OrderController.getSnapshot | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 211 | CordysCRM | authz | OrderController.list | **DUPLICATE_CVE** | CVE-2026-108700 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 212 | CordysCRM | authz | OrderController.preCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 213 | CordysCRM | authz | OrderController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 214 | CordysCRM | authz | OrderController.searchStatistic | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 215 | CordysCRM | authz | OrderController.sortModule | **DUPLICATE_CVE** | CVE-2026-108701 | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权（REPO_LEVEL_CVE: CVE-2026-108701） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM |
| 216 | CordysCRM | authz | OrganizationSettingsController.getThirdConfigByType | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 217 | CordysCRM | authz | OrganizationUserController.getUserList | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 218 | CordysCRM | authz | PersonalCenterController.list | **DUPLICATE_CVE** | CVE-2026-108700 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-108700） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 219 | CordysCRM | authz | PersonalCenterController.sendCode | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 220 | CordysCRM | authz | PoolClueController.get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 221 | CordysCRM | authz | PoolClueController.preCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 222 | CordysCRM | authz | PoolClueController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 223 | CordysCRM | authz | PoolCustomerController.get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 224 | CordysCRM | authz | PoolCustomerController.preCheck | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 225 | CordysCRM | authz | PoolCustomerController.realImport | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 226 | CordysCRM | authz | SseController.close | **DUPLICATE_CVE** | CVE-2026-63647 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-63647） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 227 | CordysCRM | authz | SseController.subscribe | **DUPLICATE_CVE** | CVE-2026-63647 | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A（REPO_LEVEL_CVE: CVE-2026-63647） | https://cve.circl.lu/api/search/1Panel-dev/CordysCRM、https://api.github.com/repos/1Panel-dev/CordysCRM/security-advisories |
| 228 | MyProject-SDAgent | authz | AdminKnowledgeController.cancelUrlImport | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 229 | MyProject-SDAgent | authz | AdminKnowledgeController.deleteDocument | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 230 | MyProject-SDAgent | authz | AdminKnowledgeController.deleteFolder | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 231 | MyProject-SDAgent | authz | AdminKnowledgeController.deleteUrlImport | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 232 | MyProject-SDAgent | authz | AdminKnowledgeController.deleteUrlImportItem | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 233 | MyProject-SDAgent | authz | AdminKnowledgeController.downloadDocument | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 234 | MyProject-SDAgent | authz | AdminKnowledgeController.extractDocumentMetadata | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 235 | MyProject-SDAgent | authz | AdminKnowledgeController.getDocument | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 236 | MyProject-SDAgent | authz | AdminKnowledgeController.getDocumentPreview | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 237 | MyProject-SDAgent | authz | AdminKnowledgeController.getUrlImportItem | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 238 | MyProject-SDAgent | authz | AdminKnowledgeController.listDocumentChunks | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 239 | MyProject-SDAgent | authz | AdminKnowledgeController.listDocumentSelection | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 240 | MyProject-SDAgent | authz | AdminKnowledgeController.listDocuments | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 241 | MyProject-SDAgent | authz | AdminKnowledgeController.reingestDocument | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 242 | MyProject-SDAgent | authz | AdminKnowledgeController.rejectUrlImport | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 243 | MyProject-SDAgent | authz | AdminKnowledgeController.updateFolder | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 244 | MyProject-SDAgent | authz | AgentInstanceController.delete | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 245 | MyProject-SDAgent | authz | AgentInstanceController.duplicate | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 246 | MyProject-SDAgent | authz | AgentInstanceController.get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 247 | MyProject-SDAgent | authz | AgentInstanceController.setDefault | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 248 | MyProject-SDAgent | authz | ModelCardController.get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 249 | MyProject-SDAgent | authz | ModelCardController.list | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 250 | MyProject-SDAgent | authz | ModelCardController.setDefault | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 251 | MyProject-SDAgent | authz | ModelCardController.testConnection | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 252 | MyProject-SDAgent | authz | ToolDefinitionController.create | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 253 | MyProject-SDAgent | authz | ToolDefinitionController.delete | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 254 | MyProject-SDAgent | authz | ToolDefinitionController.get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 255 | MyProject-SDAgent | authz | ToolDefinitionController.setEnabled | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 256 | MyProject-SDAgent | authz | ToolDefinitionController.test | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 257 | MyProject-SDAgent | authz | ToolDefinitionController.update | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |

### 高敏写接口雷达（仅 `UNVERIFIED_WILD_AUTHZ`，不计入 A）

> 只读视图：与板块 B 同源 records，不改变 A/B 分板与 `by_status` 计数。
> 关键词权重：delete/remove/assign/grant/role/perm/admin/password/reset > upload/install/import/export > config/save/updateStatus；
> `r90` = 90 − HEAD 距今天数（0–90，越大越新）；每仓最多 5 条。

- CordysCRM / ApprovalCommentController.delete / backend/crm/src/main/java/cn/cordys/crm/approval/controller/ApprovalCommentController.java:53 / r90=89.1
- CordysCRM / ClueController.batchDelete / backend/crm/src/main/java/cn/cordys/crm/clue/controller/ClueController.java:175 / r90=89.1
- CordysCRM / ContractPaymentRecordController.batchDelete / backend/crm/src/main/java/cn/cordys/crm/contract/controller/ContractPaymentRecordController.java:124 / r90=89.1
- CordysCRM / CustomerContactController.batchDelete / backend/crm/src/main/java/cn/cordys/crm/customer/controller/CustomerContactController.java:162 / r90=89.1
- CordysCRM / FollowUpPlanCommentController.delete / backend/crm/src/main/java/cn/cordys/crm/follow/controller/FollowUpPlanCommentController.java:59 / r90=89.1
- MyProject-SDAgent / AdminKnowledgeController.deleteUrlImport / backend/src/main/java/com/shandong/policyagent/controller/AdminKnowledgeController.java:424 / r90=71.3
- MyProject-SDAgent / AdminKnowledgeController.deleteUrlImportItem / backend/src/main/java/com/shandong/policyagent/controller/AdminKnowledgeController.java:485 / r90=71.3
- MyProject-SDAgent / AdminKnowledgeController.deleteDocument / backend/src/main/java/com/shandong/policyagent/controller/AdminKnowledgeController.java:258 / r90=71.3
- MyProject-SDAgent / AdminKnowledgeController.deleteFolder / backend/src/main/java/com/shandong/policyagent/controller/AdminKnowledgeController.java:99 / r90=71.3
- MyProject-SDAgent / AdminKnowledgeController.rejectUrlImport / backend/src/main/java/com/shandong/policyagent/controller/AdminKnowledgeController.java:408 / r90=71.3

## 对账

| 板块 | 行数 |
|---|---|
| A（ZERO_RECORD_FRESH） | 3 |
| B（其余状态） | 257 |
| 合计 | 260 |
