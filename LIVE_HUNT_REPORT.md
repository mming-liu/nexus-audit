# 活水首杀作战大盘（LIVE_HUNT）

> 机器事实源：benchmarks/results/daily_hunt.json。本报告的 A/B 行数必须与 JSON 计数一致；ZERO_RECORD_FRESH 只代表四个来源**实际查过且 0 命中**，不代表漏洞一定成立，更不代表人工已核验。

- 生成时间：2026-12-14 09:08:17
- 总条数：180 ｜ 板块 A：**4** ｜ 板块 B：**176**
- 状态计数：ZERO_RECORD_FRESH 4 / DUPLICATE_CVE 0 / DUPLICATE_ISSUE_OR_GHSA 0 / PATCHED_UPSTREAM 0 / STALE_REPO 0 / UNKNOWN 176

<!-- live_hunt_counts: {"BOARD_A": 4, "BOARD_B": 176, "DUPLICATE_CVE": 0, "DUPLICATE_ISSUE_OR_GHSA": 0, "PATCHED_UPSTREAM": 0, "STALE_REPO": 0, "UNKNOWN": 176, "ZERO_RECORD_FRESH": 4} -->

## 今日巡猎（daily-hunt）

> 自动流水线：近 14 天有提交的 java/python/solidity 仓 → 同 HEAD 直接跳过 → 只报新引入或尚未导出的 ZERO_RECORD_FRESH 根因；本次即扫即焚 0 个缓存。

- 候选仓：40 ｜ 实扫：6 ｜ 跳过：33 ｜ 失败：1 ｜ 候选来源：github_search
- 本次新增根因：180 ｜ 板块 A：4 ｜ 拦截进 B：176
- 证据不足未列：1 条（NVD 熔断 / 全网 Issue 限流，未宣称 FRESH，需人工复核）
- 版本核验（A 板）：已确认 0 / 待确认 4（待确认项 playbook 顶部带 [BLOCKER: unverified_version]，禁止外发）
- 人工复核：**需要**（B板远程高敏雷达=5、failed=1、A板版本未验证=4、查重不完整=1）
- 冷却期免克隆：0 个（--cooldown-days 7：距上次扫描不足 7 天的仓直接 0 秒顺延）
- 侦察免克隆排除（未变老仓）：0 个

| 仓库 | HEAD | 结果 | 新增 |
|---|---|---|---|
| pig-mesh/pig | 742ef9cd7ee3 | SCANNED | 168 |
| jazzband/django-silk | 52d05e62b40d | SCANNED | 4 |
| apache/avro | 85fe3d30732f | SCANNED | 4 |
| django-commons/django-debug-toolbar | 257874c6486d | SKIPPED (low_units_1) | 0 |
| Loophole-LLC/Bastillion | e909a1591779 | SKIPPED (low_units_4) | 0 |
| seanmorley15/AdventureLog | e17bc9a05e08 | SCANNED | 0 |
| google/jimfs | f17f119b8b52 | SKIPPED (ZERO_ENTRY_LIB) | 0 |
| wger-project/wger | 44761f131632 | SCANNED | 3 |
| apache/logging-flume |  | FAILED (clone_failed: Cloning into 'C:\myFloders) | 0 |
| FuzzyGrim/Yamtrack | 133c7c2956aa | SCANNED | 1 |
| webbukkit/dynmap |  | SKIPPED (limit_reached) | 0 |
| vitalik/django-ninja |  | SKIPPED (limit_reached) | 0 |
| unfoldadmin/django-unfold |  | SKIPPED (limit_reached) | 0 |
| authlib/authlib |  | SKIPPED (limit_reached) | 0 |
| zappa/Zappa |  | SKIPPED (limit_reached) | 0 |
| django-oscar/django-oscar |  | SKIPPED (limit_reached) | 0 |
| modoboa/modoboa |  | SKIPPED (limit_reached) | 0 |
| opencve/opencve |  | SKIPPED (limit_reached) | 0 |
| viewflow/viewflow |  | SKIPPED (limit_reached) | 0 |
| rafalp/Misago |  | SKIPPED (limit_reached) | 0 |
| suitenumerique/meet |  | SKIPPED (limit_reached) | 0 |
| Django-CRM/Django-CRM |  | SKIPPED (limit_reached) | 0 |
| fabiocaccamo/django-admin-interface |  | SKIPPED (limit_reached) | 0 |
| python-social-auth/social-app-django |  | SKIPPED (limit_reached) | 0 |
| django/djangoproject.com |  | SKIPPED (limit_reached) | 0 |
| fim-ai/fim-one |  | SKIPPED (limit_reached) | 0 |
| aegra/aegra |  | SKIPPED (limit_reached) | 0 |
| DresdenGman/QuietFrame |  | SKIPPED (limit_reached) | 0 |
| jackson-cmd/zeus-options-terminal |  | SKIPPED (limit_reached) | 0 |
| OschAI/VisioFirm |  | SKIPPED (limit_reached) | 0 |
| doganarif/fastapi-radar |  | SKIPPED (limit_reached) | 0 |
| geolens-io/geolens |  | SKIPPED (limit_reached) | 0 |
| scub-france/docling-Studio |  | SKIPPED (limit_reached) | 0 |
| sebaandrada-cell/PcapAnalyzer |  | SKIPPED (limit_reached) | 0 |
| xiao-villamor/PrintStash |  | SKIPPED (limit_reached) | 0 |
| brekkylab/backlot |  | SKIPPED (limit_reached) | 0 |
| JJJJSTIYYYY/alira |  | SKIPPED (limit_reached) | 0 |
| snake-aabb-wtf/deepseek-web2api-free |  | SKIPPED (limit_reached) | 0 |
| PXSYS13/yadisk_backup |  | SKIPPED (limit_reached) | 0 |
| chattermate/chattermate.chat |  | SKIPPED (limit_reached) | 0 |

## 板块 A｜🟢 可直接交单的 ZERO_RECORD_FRESH

| # | 仓库 | 类目 | 根因 | tier | 置信度 | HEAD 提交日期 | HEAD | 源码行 | 提单入口 | 本地手册 |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | avro | pathtraver | DataFileRepairTool.run | **A2** | — | 2026-12-12 (1.5d) | 85fe3d30732f | [lang/java/tools/src/main/java/org/apache/avro/tool/DataFileRepairTool.java:73](https://github.com/apache/avro/blob/85fe3d30732fbc56f633770b44a9d83964c92bbc/lang/java/tools/src/main/java/org/apache/avro/tool/DataFileRepairTool.java#L73) | [Advisory](https://github.com/apache/avro/security/advisories/new) · [Issue](https://github.com/apache/avro/issues/new) · [CVE.org](https://www.cve.org/ReportRequest/ReportRequestForNonCNAs) | [SUBMISSION_PLAYBOOK.md](benchmarks/results/daily_hunt_packs/avro_pathtraver_run/SUBMISSION_PLAYBOOK.md) |
| 2 | avro | pathtraver | IdlToSchemataTool.run | **A2** | — | 2026-12-12 (1.5d) | 85fe3d30732f | [lang/java/tools/src/main/java/org/apache/avro/tool/IdlToSchemataTool.java:39](https://github.com/apache/avro/blob/85fe3d30732fbc56f633770b44a9d83964c92bbc/lang/java/tools/src/main/java/org/apache/avro/tool/IdlToSchemataTool.java#L39) | [Advisory](https://github.com/apache/avro/security/advisories/new) · [Issue](https://github.com/apache/avro/issues/new) · [CVE.org](https://www.cve.org/ReportRequest/ReportRequestForNonCNAs) | [SUBMISSION_PLAYBOOK.md](benchmarks/results/daily_hunt_packs/avro_pathtraver_run/SUBMISSION_PLAYBOOK.md) |
| 3 | avro | pathtraver | RpcSendTool.run | **A2** | — | 2026-12-12 (1.5d) | 85fe3d30732f | [lang/java/tools/src/main/java/org/apache/avro/tool/RpcSendTool.java:55](https://github.com/apache/avro/blob/85fe3d30732fbc56f633770b44a9d83964c92bbc/lang/java/tools/src/main/java/org/apache/avro/tool/RpcSendTool.java#L55) | [Advisory](https://github.com/apache/avro/security/advisories/new) · [Issue](https://github.com/apache/avro/issues/new) · [CVE.org](https://www.cve.org/ReportRequest/ReportRequestForNonCNAs) | [SUBMISSION_PLAYBOOK.md](benchmarks/results/daily_hunt_packs/avro_pathtraver_run/SUBMISSION_PLAYBOOK.md) |
| 4 | avro | pathtraver | or.run | **A2** | — | 2026-12-12 (1.5d) | 85fe3d30732f | [lang/java/tools/src/main/java/org/apache/avro/tool/InduceSchemaTool.java:34](https://github.com/apache/avro/blob/85fe3d30732fbc56f633770b44a9d83964c92bbc/lang/java/tools/src/main/java/org/apache/avro/tool/InduceSchemaTool.java#L34) | [Advisory](https://github.com/apache/avro/security/advisories/new) · [Issue](https://github.com/apache/avro/issues/new) · [CVE.org](https://www.cve.org/ReportRequest/ReportRequestForNonCNAs) | [SUBMISSION_PLAYBOOK.md](benchmarks/results/daily_hunt_packs/avro_pathtraver_run/SUBMISSION_PLAYBOOK.md) |

## 板块 B｜🔴 自动拦截 / 不可交单

| # | 仓库 | 类目 | 根因 | 状态 | 命中证据 | 拦截原因 | 官方链接 |
|---|---|---|---|---|---|---|---|
| 1 | Yamtrack | log_injection | media_save | **UNKNOWN** | — | LOW_SEVERITY_LOG_INJECTION: CWE-117 日志伪造（CRLF 注入）属低危，不作为首杀交单项 | — |
| 2 | django-silk | authz | get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 3 | django-silk | authz | get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 4 | django-silk | authz | get | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 5 | django-silk | log_injection | get | **UNKNOWN** | — | LOW_SEVERITY_LOG_INJECTION: CWE-117 日志伪造（CRLF 注入）属低危，不作为首杀交单项 | — |
| 6 | pig | authz | GenCreateTableController.getById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 7 | pig | authz | GenCreateTableController.getPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 8 | pig | authz | GenCreateTableController.removeById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 9 | pig | authz | GenCreateTableController.removeById#2 | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 10 | pig | authz | GenCreateTableController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 11 | pig | authz | GenCreateTableController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 12 | pig | authz | GenDsConfController.getById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 13 | pig | authz | GenDsConfController.getSysDatasourceConfPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 14 | pig | authz | GenDsConfController.save | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 15 | pig | authz | GenDsConfController.updateById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 16 | pig | authz | GenFieldTypeController.getById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 17 | pig | authz | GenFieldTypeController.getFieldTypePage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 18 | pig | authz | GenFieldTypeController.save | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 19 | pig | authz | GenFieldTypeController.updateById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 20 | pig | authz | GenGroupController.getById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 21 | pig | authz | GenGroupController.getgenGroupPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 22 | pig | authz | GenGroupController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 23 | pig | authz | GenGroupController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 24 | pig | authz | GenTableController.getColumn | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 25 | pig | authz | GenTableController.getDdl | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 26 | pig | authz | GenTableController.getTable | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 27 | pig | authz | GenTableController.getTable#2 | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 28 | pig | authz | GenTableController.getTablePage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 29 | pig | authz | GenTableController.listTable | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 30 | pig | authz | GenTableController.syncTable | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 31 | pig | authz | GenTableController.updateById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 32 | pig | authz | GenTableController.updateTableField | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 33 | pig | authz | GenTemplateController.getById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 34 | pig | authz | GenTemplateController.getGenTemplatePage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 35 | pig | authz | GenTemplateController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 36 | pig | authz | GenTemplateController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 37 | pig | authz | GenTemplateGroupController.getById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 38 | pig | authz | GenTemplateGroupController.getgenTemplateGroupPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 39 | pig | authz | GenTemplateGroupController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 40 | pig | authz | GenTemplateGroupController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 41 | pig | authz | GeneratorController.checkPath | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 42 | pig | authz | GeneratorController.preview | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 43 | pig | authz | PigTokenEndpoint.checkToken | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 44 | pig | authz | PigTokenEndpoint.removeToken | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 45 | pig | authz | SysApiKeyController.create | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 46 | pig | authz | SysApiKeyController.delete | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 47 | pig | authz | SysApiKeyController.getByHash | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 48 | pig | authz | SysApiKeyController.page | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 49 | pig | authz | SysApiKeyController.update | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 50 | pig | authz | SysAreaController.existsByAdcode | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 51 | pig | authz | SysAreaController.getDetails | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 52 | pig | authz | SysAreaController.getManageChildren | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 53 | pig | authz | SysAreaController.getSysAreaPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 54 | pig | authz | SysAreaController.getSysAreaTree | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 55 | pig | authz | SysAreaController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 56 | pig | authz | SysAreaController.searchManage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 57 | pig | authz | SysAreaController.sort | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 58 | pig | authz | SysAreaController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 59 | pig | authz | SysClientController.add | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 60 | pig | authz | SysClientController.getOauthClientDetailsPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 61 | pig | authz | SysClientController.update | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 62 | pig | authz | SysDeptController.getById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 63 | pig | authz | SysDeptController.getDescendantList | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 64 | pig | authz | SysDeptController.getOrgTreeUser | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 65 | pig | authz | SysDeptController.getTree | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 66 | pig | authz | SysDeptController.importDept | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 67 | pig | authz | SysDeptController.listOrgTree | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 68 | pig | authz | SysDeptController.removeById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 69 | pig | authz | SysDeptController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 70 | pig | authz | SysDeptController.update | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 71 | pig | authz | SysDictController.removeDictItemById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 72 | pig | authz | SysDictController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 73 | pig | authz | SysDictController.save#2 | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 74 | pig | authz | SysDictController.sortDictItem | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 75 | pig | authz | SysDictController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 76 | pig | authz | SysDictController.updateById#2 | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 77 | pig | authz | SysFileController.addGroup | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 78 | pig | authz | SysFileController.file | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 79 | pig | authz | SysFileController.getSysFilePage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 80 | pig | authz | SysFileController.innerUpload | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 81 | pig | authz | SysFileController.listGroup | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 82 | pig | authz | SysFileController.moveFileGroup | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 83 | pig | authz | SysFileController.rename | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 84 | pig | authz | SysFileController.updateGroup | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 85 | pig | authz | SysFileController.updateGroup#2 | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 86 | pig | authz | SysFileController.upload | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 87 | pig | authz | SysI18nController.getById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 88 | pig | authz | SysI18nController.getsysI18nPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 89 | pig | authz | SysI18nController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 90 | pig | authz | SysI18nController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 91 | pig | authz | SysJobController.getById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 92 | pig | authz | SysJobController.getJobLog | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 93 | pig | authz | SysJobController.removeById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 94 | pig | authz | SysJobController.runJob | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 95 | pig | authz | SysJobController.shutdownJob | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 96 | pig | authz | SysJobController.startJob | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 97 | pig | authz | SysJobController.validate | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 98 | pig | authz | SysJobLogController.getSysJobLogPage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 99 | pig | authz | SysLogController.getLogPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 100 | pig | authz | SysLogController.save | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 101 | pig | authz | SysLogController.saveBatchLogs | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 102 | pig | authz | SysMenuController.getRoleTree | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 103 | pig | authz | SysMenuController.getTree | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 104 | pig | authz | SysMenuController.getUserMenu | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 105 | pig | authz | SysMenuController.removeById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 106 | pig | authz | SysMenuController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 107 | pig | authz | SysMenuController.sort | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 108 | pig | authz | SysMenuController.update | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 109 | pig | authz | SysMessageController.getById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 110 | pig | authz | SysMessageController.getSysMessagePage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 111 | pig | authz | SysMessageController.getUserMessageList | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 112 | pig | authz | SysMessageController.getUserMessageList#2 | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 113 | pig | authz | SysMessageController.listHookBizCode | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 114 | pig | authz | SysMessageController.read | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 115 | pig | authz | SysMessageController.removeUserMessage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 116 | pig | authz | SysMessageController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 117 | pig | authz | SysMessageController.send | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 118 | pig | authz | SysMessageController.sendEmail | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 119 | pig | authz | SysMessageController.sendNotice | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 120 | pig | authz | SysMessageController.sendSms | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 121 | pig | authz | SysMessageController.sendSmsCode | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 122 | pig | authz | SysMessageController.sendWebhook | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 123 | pig | authz | SysMessageController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 124 | pig | authz | SysPublicParamController.getById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 125 | pig | authz | SysPublicParamController.getSysPublicParamPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 126 | pig | authz | SysPublicParamController.publicKey | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 127 | pig | authz | SysPublicParamController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 128 | pig | authz | SysPublicParamController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 129 | pig | authz | SysRegisterController.forgetUserPassword | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 130 | pig | authz | SysRegisterController.registerUser | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 131 | pig | authz | SysRegisterController.resetUserPassword | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 132 | pig | authz | SysRoleController.export | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 133 | pig | authz | SysRoleController.getById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 134 | pig | authz | SysRoleController.getRoleList | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 135 | pig | authz | SysRoleController.getRolePage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 136 | pig | authz | SysRoleController.getRoleWidget | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 137 | pig | authz | SysRoleController.importRole | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 138 | pig | authz | SysRoleController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 139 | pig | authz | SysRoleController.saveRoleMenus | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 140 | pig | authz | SysRoleController.saveRoleWidget | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 141 | pig | authz | SysRoleController.update | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 142 | pig | authz | SysScheduleController.getById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 143 | pig | authz | SysScheduleController.getSchedulePage | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 144 | pig | authz | SysScheduleController.list | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 145 | pig | authz | SysScheduleController.save | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 146 | pig | authz | SysScheduleController.updateById | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 147 | pig | authz | SysSensitiveWordController.getSysSensitiveWordPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 148 | pig | authz | SysSensitiveWordController.match | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 149 | pig | authz | SysSensitiveWordController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 150 | pig | authz | SysSensitiveWordController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 151 | pig | authz | SysSocialDetailsController.bindSocial | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 152 | pig | authz | SysSocialDetailsController.getSocialDetailsPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 153 | pig | authz | SysSocialDetailsController.getUserInfo | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 154 | pig | authz | SysSocialDetailsController.info | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 155 | pig | authz | SysSocialDetailsController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 156 | pig | authz | SysSocialDetailsController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 157 | pig | authz | SysSystemConfigController.getDetails | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 158 | pig | authz | SysSystemConfigController.getSysSystemConfigPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 159 | pig | authz | SysSystemConfigController.save | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 160 | pig | authz | SysSystemConfigController.updateById | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 161 | pig | authz | SysSystemInfoController.clarity | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 162 | pig | authz | SysSystemInfoController.updateSiteConfig | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 163 | pig | authz | SysTokenController.getTokenPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 164 | pig | authz | SysUserController.export | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 165 | pig | authz | SysUserController.getUserPage | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 166 | pig | authz | SysUserController.importUser | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 167 | pig | authz | SysUserController.listAncestorUsers | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 168 | pig | authz | SysUserController.lockUser | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 169 | pig | authz | SysUserController.unbinding | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 170 | pig | authz | SysUserController.updateUser | **UNKNOWN** | — | AUTHZ_CLASS_OR_BASE_GUARD: 当前类或继承基类挂有类级 @Permission/鉴权注解，框架已在类层面鉴权 | — |
| 171 | pig | authz | SysUserController.updateUserInfo | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 172 | pig | authz | SysUserController.user | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 173 | pig | authz | SysUserController.user#2 | **UNKNOWN** | — | UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A | — |
| 174 | wger | log_injection | calculate_activities | **UNKNOWN** | — | LOW_SEVERITY_LOG_INJECTION: CWE-117 日志伪造（CRLF 注入）属低危，不作为首杀交单项 | — |
| 175 | wger | log_injection | calculate_bmr | **UNKNOWN** | — | LOW_SEVERITY_LOG_INJECTION: CWE-117 日志伪造（CRLF 注入）属低危，不作为首杀交单项 | — |
| 176 | wger | log_injection | upload_powersync_data | **UNKNOWN** | — | LOW_SEVERITY_LOG_INJECTION: CWE-117 日志伪造（CRLF 注入）属低危，不作为首杀交单项 | — |

### 高敏写接口雷达（仅 `UNVERIFIED_WILD_AUTHZ`，不计入 A）

> 只读视图：与板块 B 同源 records，不改变 A/B 分板与 `by_status` 计数。
> 关键词权重：delete/remove/assign/grant/role/perm/admin/password/reset > upload/install/import/export > config/save/updateStatus；
> `r90` = 90 − HEAD 距今天数（0–90，越大越新）；每仓最多 5 条。

- pig / SysRegisterController.resetUserPassword / pig-upms/pig-upms-biz/src/main/java/com/pig4cloud/pig/admin/controller/SysRegisterController.java:48 / r90=86.3
- pig / PigTokenEndpoint.removeToken / pig-auth/src/main/java/com/pig4cloud/pig/auth/endpoint/PigTokenEndpoint.java:178 / r90=86.3
- pig / SysDictController.removeDictItemById / pig-upms/pig-upms-biz/src/main/java/com/pig4cloud/pig/admin/controller/SysDictController.java:241 / r90=86.3
- pig / SysMessageController.removeUserMessage / pig-upms/pig-upms-biz/src/main/java/com/pig4cloud/pig/admin/controller/SysMessageController.java:155 / r90=86.3
- pig / SysRegisterController.forgetUserPassword / pig-upms/pig-upms-biz/src/main/java/com/pig4cloud/pig/admin/controller/SysRegisterController.java:63 / r90=86.3

## 对账

| 板块 | 行数 |
|---|---|
| A（ZERO_RECORD_FRESH） | 4 |
| B（其余状态） | 176 |
| 合计 | 180 |
