"""本地工具包（M496）：只读汇总与追加式事件表。

模块：
  · build_case_portfolio —— 从 cve_submission_kit/cases.json 生成脱敏资产索引
  · finding_events       —— finding_events.jsonl 的 append-only 读写

约定：本包不调用模型、不联网、不改交单包；写入面只有显式指定的
输出文件（索引 / 事件表）。
"""
