"""nexus-audit CLI：命令行入口与 GitHub Action CI/CD 触发入口。

用法：
  python cli.py scan <repo_path> [--offline] [--output report.md]
      全量扫描：切片 → 跨文件上下文 → 两步法初筛 → 反方挑刺 → 沙箱验证 → 报告
  python cli.py pr-scan --base origin/main
      GitHub PR 增量扫描（仅解析 git diff 影响的调用链，第4周）

--offline：使用内置离线 PoC 模板（不调用任何 LLM API），用于演示与回归测试。
"""
from __future__ import annotations

import argparse
import asyncio
import difflib
import hashlib
import importlib
import json
import os
import re
import subprocess
import time
import sys
from pathlib import Path

from core.agents.router import TwoTierRouter
from core.agents.scenario_matcher import ScenarioMatcher
from core.agents.skeptic_reviewer import SkepticReviewer
from core.context.tool_handlers import run_context_loop
from core.models import base_unit_name
from core.sandbox.patch_generator import PatchGenerator
from core.sandbox.web_docker_verifier import WebDockerVerifier
from core.slicer.web_treesitter import WebTreeSitterSlicer


# --- agent-hub 统一飞书发信（daily-hunt 可选推送，失败静默降级，不影响退出码） ---
AGENT_HUB_ROOT = r"C:\myFloders\git\agent-hub"
AGENT_HUB_PYTHON = r"C:\myFloders\git\agent-hub\.venv\Scripts\python.exe"
NEXUS_NOTIFY_PROJECT = "nexus-audit"


def _daily_hunt_level(board_a: int) -> str:
    """板块 A 命中 -> warn（醒目提示高价值），否则 info。"""
    return "warn" if int(board_a or 0) > 0 else "info"


def _daily_hunt_notify_skipped(no_notify: bool, dry_run: bool, *,
                               check_pytest: bool = True) -> bool:
    """--no-notify / NEXUS_NO_NOTIFY=1 / pytest 环境 / dry-run 都跳过真实发信。

    ``check_pytest`` 为 False 时（单测注入显式 runner）不再因
    ``PYTEST_CURRENT_TEST`` 自动跳过，便于离线校验参数拼装。
    """
    if no_notify or dry_run:
        return True
    if os.environ.get("NEXUS_NO_NOTIFY") == "1":
        return True
    if check_pytest and os.environ.get("PYTEST_CURRENT_TEST"):
        return True
    return False


def _send_daily_hunt_notify(
    *, level: str, title: str, body: str, runner=None, timeout: int = 15,
) -> bool:
    """子进程调用 agent-hub 的 ``core.feishu_send``；任何异常静默降级返回 False。"""
    runner = runner or subprocess.run
    try:
        runner(
            [AGENT_HUB_PYTHON, "-m", "core.feishu_send",
             "--project", NEXUS_NOTIFY_PROJECT, "--level", level,
             "--title", title, "--body", body],
            cwd=AGENT_HUB_ROOT, timeout=timeout,
            capture_output=True, text=True, check=False,
        )
        return True
    except Exception:  # noqa: BLE001 - 发信失败绝不影响 daily-hunt 退出码与输出
        return False


def _notify_daily_hunt(res: dict, *, no_notify: bool = False,
                       dry_run: bool = False, runner=None) -> bool:
    """daily-hunt 汇总后可选推送飞书；不抛异常、不改变原退出码与输出。"""
    dry_run = dry_run or bool(res.get("dry_run"))
    # 注入 runner 视为测试显式接入：不再因 pytest 环境自动降级（--no-notify/
    # dry-run 与 NEXUS_NO_NOTIFY 仍生效）。
    if _daily_hunt_notify_skipped(no_notify, dry_run, check_pytest=runner is None):
        return False
    d = res.get("daily") or {}
    board_a = int(d.get("board_a", 0))
    board_b = int(d.get("blocked", 0))
    level = _daily_hunt_level(board_a)
    report = res.get("report") or ""
    body_lines = [
        f"候选 {d.get('candidates', 0)} ｜ 新增根因 {d.get('new_roots', 0)}",
        f"板块 A {board_a} ｜ 板块 B {board_b} ｜ "
        f"冷却跳过 {d.get('cooldown_skipped', 0)}",
    ]
    if report:
        body_lines.append(f"报告：{report}")
    title = "每日巡猎简报（板块 A 命中）" if board_a > 0 else "每日巡猎简报"
    return _send_daily_hunt_notify(
        level=level, title=title, body="\n".join(body_lines), runner=runner,
    )


def build_report(repo: str, hypotheses, poc_results, skipped_skeptic: int) -> str:
    ran = sum(1 for r in poc_results if r.sandbox_ran)
    confirmed = sum(1 for r in poc_results if r.sandbox_ran and r.verified)
    static_only = sum(1 for r in poc_results if not r.sandbox_ran and r.verified)
    lines = [f"# nexus-audit 扫描报告", "",
             f"- 目标仓库：`{repo}`",
             f"- 初筛漏洞假设：{len(hypotheses)}",
             f"- 沙箱验证确认：{confirmed}",
             # 没跑沙箱的高置信假设必须单独列出。混进"确认"是冒充验证结果，
             # 完全不计又是漏报 —— 两者都会让读者对"到底验证过没有"产生误判。
             f"- 静态高危候选（未跑沙箱）：{static_only}"
             + ("（本赛道未执行 make test / forge test，需人工或 CI 复核）"
                if static_only else ""), ""]
    for r in poc_results:
        h = r.hypothesis
        # 状态必须区分"跑过沙箱"和"没跑过沙箱"。
        #
        # 早期版本只有两档（verified / 未verified），而 Web3 赛道根本不跑
        # Foundry，`verified` 是由静态置信度推出来的。结果报告里出现
        # "✔ 已复现（高危）"—— 从未执行过任何 PoC 的静态猜测被冒充成
        # 验证过的漏洞，比漏报更危险。现在把三种状态分开写。
        if not r.sandbox_ran:
            status = ("⚠ 静态高危候选（待 forge 验证）" if r.verified
                      else "⚠ 静态低置信度候选（未验证）")
        else:
            status = "✔ 已复现（沙箱确认）" if r.verified else "✘ 未复现（沙箱已执行）"
        lines += [f"## [{h.vuln_type.upper()}] {h.unit.unit_name}",
                  f"- 位置：`{h.unit.file_path}:{h.unit.start_line}`",
                  f"- 状态：{status}",
                  f"- 缺失校验：{h.property_missing or '无'}",
                  f"- 分析：{h.reasoning_summary}",
                  f"- 沙箱摘要：{r.output_digest.splitlines()[0] if r.output_digest else '无'}",
                  f"- PoC 脚本：`{r.poc_script_path}`",
                  f"- 自愈轮数：{r.self_heal_rounds}", ""]
    if not poc_results:
        lines.append("（无进入沙箱验证的假设）")
    return "\n".join(lines)


def _collect_rule_true(units, categories) -> list:
    """收集规则层确定性判 True 的 (unit, category)。

    只认 True —— False 是"这一类目上安全"，没有可验证的攻击面；
    None 是证据不足，合成出来的 PoC 只会是凭空断言。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    hits = []
    for u in units:
        for c in categories:
            try:
                if rule_verdict(c, u.source_code) is True:
                    hits.append((u, c))
            except Exception:  # noqa: BLE001 —— 单条判据异常不许中断整批合成
                continue
    return hits


def _emit_pocs(units, categories, out_dir: str) -> int:
    """把规则层 True 命中翻译成可运行的 PoC 骨架并落盘（M45）。"""
    from core.sandbox.poc_synthesizer import PocSynthesizer
    hits = _collect_rule_true(units, categories)
    print(f"[PoC] 规则层确定性命中 {len(hits)} 条，开始合成验证骨架 ...")
    rep = PocSynthesizer().synthesize_many(hits, Path(out_dir))
    for a in rep.artifacts:
        flag = "OK " if a.self_check_ok else "FAIL"
        print(f"  [{flag}] {a.path:44} {a.language:9} {a.category:14} {a.self_check_msg}")
    for e in rep.errors:
        print(f"  [ERR] {e}")
    print(f"[PoC] 产出 {len(rep.artifacts)} 份（自检通过 {rep.ok_count}）→ {out_dir}")
    return 0 if rep.ok_count == len(rep.artifacts) else 1


def cmd_scan_snippet(args) -> int:
    """M273：单文件 / stdin 代码片段直扫（不依赖完整工程）。"""
    import json as _json
    import sys as _sys
    from pathlib import Path as _Path
    from core.agents.rule_detectors import verdict, build_rule_diagnostic
    from core.agents.vuln_categories import CATEGORIES
    from core.slicer.snippet_slicer import slice_text
    from core.context import watchtower as _W

    if getattr(args, "stdin", False):
        import uuid as _uuid
        text = _sys.stdin.read()
        suffix = {"java": ".java", "solidity": ".sol"}.get(
            (getattr(args, "lang", None) or "python"), ".py")
        tmp = _Path(".tmp") / "snippet_stdin"
        tmp.mkdir(parents=True, exist_ok=True)
        tmp_file = tmp / f"stdin_{_uuid.uuid4().hex}{suffix}"
        tmp_file.write_text(text, encoding="utf-8")
        filename, scope = str(tmp_file), "snippet"
    else:
        p = _Path(args.snippet)
        text = p.read_text(encoding="utf-8", errors="replace")
        filename, scope = str(p), "single_file"
    units = slice_text(text, filename, getattr(args, "lang", None))
    cats = sorted(CATEGORIES)
    p0: list[dict] = []
    needs: list[dict] = []
    for u in units:
        for cat in cats:
            if cat in ("authz", "cors"):
                v = verdict(cat, u.source_code)
                if v is True or build_rule_diagnostic(cat, u.source_code):
                    needs.append({
                        "category": cat, "unit": u.unit_name,
                        "file": u.file_path, "line": u.start_line,
                        "reason": "单文件/片段缺少全局安全装配证据，"
                                  "authz/cors 只能 NEEDS_HUMAN"})
                continue
            try:
                v = verdict(cat, u.source_code)
            except Exception:                              # noqa: BLE001
                continue
            if v is True:
                p0.append({
                    "category": cat, "unit": u.unit_name,
                    "file": u.file_path, "line": u.start_line,
                    "end_line": u.end_line,
                    "severity": "P0"})
    patches: list[dict] = []
    repo = _Path(filename).resolve().parent if filename != "<stdin>" else _Path.cwd()
    for row in p0:
        u = next((x for x in units if x.unit_name == row["unit"]), None)
        if u is None:
            continue
        try:
            diff, _rep, ok = _W._try_patch(repo, u, row["category"])
        except Exception:                                  # noqa: BLE001
            diff, ok = "", False
        if ok and diff:
            patches.append({"category": row["category"],
                            "unit": row["unit"], "diff": diff})
            row["patch_verified"] = True
    payload = {
        "mode": "snippet", "evidence_scope": scope,
        "file": filename, "language": units[0].language.value,
        "units": len(units), "p0": p0, "needs_human": needs,
        "patches": patches,
        "limitations": [
            "单文件/片段模式没有 pom.xml、路由表与全局 SecurityConfig；",
            "authz/cors 结论只进 NEEDS_HUMAN，不冒充确定无越权；",
            "补丁只对当前片段做过 True→False 自检，合入前需在完整工程复跑。"]}
    if getattr(args, "summary_json", None):
        _Path(args.summary_json).parent.mkdir(parents=True, exist_ok=True)
        _Path(args.summary_json).write_text(
            _json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8")
    out = getattr(args, "output", None)
    md = [f"# 代码片段扫描报告（{scope}）", "",
          f"- 文件：{filename}",
          f"- 单元：{len(units)} ｜ P0：{len(p0)} ｜ "
          f"待人工：{len(needs)} ｜ 已验证补丁：{len(patches)}", "",
          "## P0 [Confirmed]", ""]
    md += [f"- [{r['category']}] {r['unit']} @ {r['file']}:{r['line']}"
           for r in p0] or ["- 无"]
    md += ["", "## NEEDS_HUMAN", ""]
    md += [f"- [{r['category']}] {r['unit']}：{r['reason']}"
           for r in needs] or ["- 无"]
    md += ["", "## 限制", ""] + [f"- {x}" for x in payload["limitations"]]
    text_md = "\n".join(md) + "\n"
    if out:
        _Path(out).write_text(text_md, encoding="utf-8")
        print(f"[snippet] 报告 → {out}")
    else:
        print(text_md)
    print(f"[snippet] P0={len(p0)} NEEDS_HUMAN={len(needs)} "
          f"patches={len(patches)}")
    return 0


def cmd_scan(args):
    if getattr(args, "snippet", None) or getattr(args, "stdin", False):
        return cmd_scan_snippet(args)
    repo = Path(args.repo_path or ".").resolve()
    if args.web3:
        return cmd_scan_web3(args, repo)

    # Java 赛道：按类目做两步法（Web 赛道的 IDOR/越权场景不适用于 Servlet 用例）
    if args.java:
        return cmd_scan_java(args, repo)

    # M58 野战模式：全类目规则普查 + Sink 门控漏斗（无需人工指定类目）
    if getattr(args, "auto", False):
        return cmd_scan_auto(args, repo)

    print(f"[1/5] 切片：提取路由入口 ...")
    units = WebTreeSitterSlicer(repo).extract_entry_units(repo)
    print(f"      共 {len(units)} 个路由入口")

    # PoC 合成模式：只跑规则层 + 合成，不调模型
    if getattr(args, "emit_poc", None):
        from core.agents.vuln_categories import OWASP_KEYS
        cats = ([c.strip() for c in args.categories.split(",")]
                if getattr(args, "categories", None) else list(OWASP_KEYS))
        return _emit_pocs(units, cats, args.emit_poc)

    print(f"[2/5] 跨文件上下文扩展循环 ...")
    ctx = run_context_loop(units, repo)
    print(f"      平均 {sum(r['rounds'] for r in ctx)/max(len(ctx),1):.1f} 轮索取")
    # 把展开到的跨文件实现**写回切片**，否则下一步的 audit_repo 拿到的还是
    # 未展开的原切片 —— 模型看不到被调用方法的内部实现，只能靠猜。
    # run_context_loop 只负责返回 context_blocks，回写是调用方的责任。
    by_name = {u.unit_name: u for u in units}
    expanded = 0
    for rec in ctx:
        u = by_name.get(rec["unit"])
        if not u:
            continue
        blocks = [b for b in rec.get("context_blocks", [])
                  if b.get("role") == "expansion" and "未找到符号" not in (b.get("source") or "")]
        if not blocks:
            continue
        extra = ["", "// ---- 跨文件上下文（按需展开） ----"]
        for b in blocks:
            extra.append(f"// [{b['symbol']}]")
            extra.extend("//   " + ln for ln in (b["source"] or "").splitlines())
        u.source_code += "\n".join(extra)
        expanded += 1
    print(f"      已回写 {expanded} 个入口的跨文件实现")

    print(f"[3/5] 两步法初筛（Scenario + Property）...")
    if args.offline:
        # 离线模式：本地启发式初筛（关键词命中场景 + 规则核对属性），不调用任何 API
        from core.models import VulnHypothesis

        class OfflineMatcher:
            async def audit_repo(self, us):
                hs = []
                for unit in us:
                    src = unit.source_code
                    if any(k in src for k in ("order_id", "account_id", "user_id")):
                        missing = not any(k in src for k in ("owner_id", "current_user", "abort(403)"))
                        hs.append(VulnHypothesis(
                            unit=unit, vuln_type="idor", scenario_hit=True,
                            property_missing="资源归属人与会话身份未比对" if missing else "",
                            confidence=0.6 if missing else 0.1))
                return hs
        matcher = OfflineMatcher()
        hypotheses = asyncio.run(matcher.audit_repo(units))
    else:
        # 免费模型优先：探测 FREE_CANDIDATES，全不可用再走付费降级链
        from core.agents.model_selector import auto_select_and_print
        tier1_model = auto_select_and_print(tier=1)
        tier1 = _router_with_cache(args)
        tier1.tier1.model = tier1_model
        matcher = ScenarioMatcher(router=tier1)
        hypotheses = asyncio.run(matcher.audit_repo(units))
    if hypotheses and isinstance(hypotheses[0], list):
        hypotheses = [h for sub in hypotheses for h in sub]
    hypotheses = [h for h in hypotheses if h.property_missing]
    print(f"      进入复核队列：{len(hypotheses)}")

    print(f"[4/5] 反方挑刺（Skeptic）...")
    if args.offline:
        skeptic = SkepticReviewer(llm=lambda p: '{"rejected": false, "reason": "offline 模式默认放行进入沙箱"}')
        kept = asyncio.run(skeptic.filter_false_positives(hypotheses))
    else:
        kept = asyncio.run(SkepticReviewer(router=_router_with_cache(args)).filter_false_positives(hypotheses))
    print(f"      保留 {len(kept)} 个假设进入沙箱")

    print(f"[5/5] 沙箱动态验证 ...")
    verifier = WebDockerVerifier(python=args.python)
    results = [verifier.verify_finding(h) for h in kept]

    report = build_report(str(repo), kept, results, len(hypotheses) - len(kept))
    out = Path(args.output or "report.md")
    out.write_text(report, encoding="utf-8")
    print(f"\n完成：报告已写入 {out}")
    print(f"确认漏洞 {sum(1 for r in results if r.verified)}/{len(results)}")

    # --- SARIF 2.1.0 导出（Python/Web3 赛道）---
    if getattr(args, "sarif", None):
        entries = [{"file": r.hypothesis.unit.file_path,
                    "line": r.hypothesis.unit.start_line,
                    "category": r.hypothesis.vuln_type,
                    "unit": r.hypothesis.unit.unit_name,
                    "level": "warning" if r.verified else "note",
                    "message": f"[{r.hypothesis.vuln_type.upper()}] "
                               f"{r.hypothesis.unit.unit_name}（{r.hypothesis.property_missing or '候选'}）"}
                   for r in results]
        write_sarif(args.sarif, entries, repo)
        print(f"      SARIF 已写入 {args.sarif}（{len(entries)} 条 results）")

    # --- M57：单文件交互式 HTML 报告 ---
    if getattr(args, "html", None):
        entries = [{"file": r.hypothesis.unit.file_path,
                    "line": r.hypothesis.unit.start_line,
                    "category": r.hypothesis.vuln_type,
                    "unit": r.hypothesis.unit.unit_name,
                    "level": "warning" if r.verified else "note",
                    "priority": "P0" if r.verified else "P2",
                    "message": (r.hypothesis.property_missing
                                or f"{r.hypothesis.vuln_type} 高危候选"),
                    "code": r.hypothesis.unit.source_code,
                    "code_from": r.hypothesis.unit.start_line}
                   for r in results]
        _write_html(args, entries, repo)


_SOLIDITY_AUTO_CATS = ["reentrancy", "access_control",
                       "unchecked_low_level_calls", "arithmetic"]


_TEST_PATH_PARTS = {"test", "tests", "__tests__", "mock", "mocks", "testing"}


def _is_test_path(path: str | Path) -> bool:
    """测试/夹具路径：生产扫描默认排除（M79 Uniswap `contracts/test/`）。"""
    return any(part.lower() in _TEST_PATH_PARTS for part in Path(path).parts)


# M164：只扫**能定义密钥的源码/配置**。minified JS bundle 与 i18n JSON
# 里的 "secret" 是文案/字段名，不是凭证 —— kkFileView 的 index.umd.js、
# Apollo 的 en.json 实测各贡献 1 条假阳。JS/TS/JSON 不作为文件级密钥面。
_SECRET_FILE_EXTS = {
    ".py", ".java", ".sol", ".properties", ".yml", ".yaml", ".env",
    ".conf", ".ini", ".toml",
}
_SECRET_FILE_SKIP = {
    ".git", "__pycache__", "node_modules", "target", "build", "dist",
    "vendor", "tests", "test",
    # M184：示例/文档里的 JWT_SECRET_KEY 是教学占位，不是生产凭证。
    "examples", "example", "docs", "doc",
}




def _root_cause_key(unit, cat: str) -> tuple[str, str, str]:
    """M71：把路由级 P0 归并到独立根因。

    返回 (signature, kind, evidence_file)：
      · kind=global-config —— CORS 结论完全来自 `框架装配证据` 的同一份全局
        配置（入口体里没有 Access-Control-Allow-Origin），按配置体哈希归并；
      · kind=file-level    —— 硬编码密钥文件级伪单元，一个文件一个根因；
      · kind=endpoint      —— 其余按 (类目, 文件, 起始行, 单元名) 独立。
    """
    from core.agents.rule_detectors import entry_body, wiring_block
    src = unit.source_code or ""
    if cat == "cors" and "Access-Control-Allow-Origin" not in entry_body(src):
        blk = wiring_block(src)
        if blk:
            # M97：装配证据的**第一行标题**带路由别名
            # （`…（别名 system/user、system/user/{userId} 全部命中）`），
            # 同一份全局 CORS 配置在不同路由上因此算出不同签名 ——
            # waynboot 实测 162 条折成 1 个根因、另 1 条因为别名不同单列。
            # 根因的物理载体是**配置体**，不是别名清单，所以先剥掉标题行
            # 再归一化。
            body_only = re.sub(r"(?s)^.*?----\s*\n", "", blk, count=1) \
                if blk.lstrip().startswith("----") else blk
            if not body_only.strip():
                body_only = blk
            norm = re.sub(r"\s+", " ", body_only).strip()
            m = _WIRING_SOURCE_RE.search(blk)
            evidence = m.group(1) if m else ""
            return (f"cors:{hashlib.sha256(norm.encode()).hexdigest()[:12]}",
                    "global-config", evidence)
    if cat == "hardcoded_secret" and getattr(unit, "file_level", False):
        p = str(Path(unit.file_path).resolve())
        return f"hardcoded_secret:file:{p}", "file-level", unit.file_path
    p = str(Path(unit.file_path).resolve())
    return (f"{cat}:{p}:{unit.start_line}:{unit.unit_name}", "endpoint",
            unit.file_path)


def _baseline_keys(path: str | Path, repo: Path) -> set[tuple[str, str, str]]:
    """读 SARIF / --summary-json 基线，返回 (类目, uri, 根因签名) 集合。"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    keys: set[tuple[str, str, str]] = set()
    if isinstance(data, dict) and "runs" in data:
        for run in data.get("runs", []):
            for r in run.get("results", []):
                rule = str(r.get("ruleId") or "").upper()
                locs = r.get("locations") or []
                uri = ""
                if locs:
                    pl = locs[0].get("physicalLocation") or {}
                    uri = (pl.get("artifactLocation") or {}).get("uri", "")
                root = (r.get("properties") or {}).get("root_cause")
                if root:
                    keys.add((rule, uri, str(root)))
                unit = (r.get("properties") or {}).get("unit")
                if unit:
                    keys.add((rule, uri, str(unit)))
    elif isinstance(data, dict):
        for rc in data.get("root_causes", []):
            keys.add((str(rc.get("category") or "").upper(),
                      _sarif_rel(rc.get("file", ""), repo),
                      str(rc.get("signature") or "")))
    return keys


def _apply_baseline(root_causes: list[dict], p0: list[tuple],
                    path: str | Path, repo: Path) -> tuple[list, list, int, int]:
    """按 (类目, uri, 根因签名) 抑制存量，返回
    (new_p0, new_roots, suppressed_routes, suppressed_roots)。"""
    keys = _baseline_keys(path, repo)
    kept_roots: list[dict] = []
    suppressed_routes = 0
    for rc in root_causes:
        k = (str(rc["category"]).upper(),
             _sarif_rel(rc["file"], repo), str(rc["signature"]))
        if k in keys:
            suppressed_routes += int(rc["affected_routes"])
        else:
            kept_roots.append(rc)
    kept_sigs = {rc["signature"] for rc in kept_roots}
    new_p0 = [(u, c) for u, c in p0 if _root_cause_key(u, c)[0] in kept_sigs]
    return (new_p0, kept_roots, suppressed_routes,
            len(root_causes) - len(kept_roots))


def _build_root_causes(p0: list[tuple]) -> list[dict]:
    """把 [(unit, cat)] 折叠成独立根因列表（保持首次出现顺序）。"""
    groups: dict[str, dict] = {}
    for u, cat in p0:
        key, kind, evidence = _root_cause_key(u, cat)
        g = groups.get(key)
        if g is None:
            g = {"signature": key, "category": cat, "kind": kind,
                 "evidence_file": evidence, "units": []}
            groups[key] = g
        g["units"].append(u)
    out: list[dict] = []
    for g in groups.values():
        us = g["units"]
        rep = us[0]
        out.append({
            "signature": g["signature"], "category": g["category"],
            "kind": g["kind"], "evidence_file": g["evidence_file"],
            "representative": rep, "affected_routes": len(us),
            "routes": [x.unit_name for x in us[:5]],
            "file": rep.file_path, "line": rep.start_line,
            "unit_name": rep.unit_name,
            # M495：把 v1.5.36 的入口类型（http / mcp_tool）带到根因与
            # 交单手册层，报告才能对 MCP Tool 生成"工具调用面"而不是
            # "HTTP API"的错误静态描述。
            "entry_kind": getattr(rep, "entry_kind", "") or "http",
        })
    return out


def _scan_secret_files(repo: Path) -> list:
    """M67 补充：配置文件/工具类里的硬编码密钥不挂在路由入口上。

    `scan --auto` 的切片单位是路由函数，VAmPI 的 `config.py`、litemall 的
    `JwtHelper.java` 这类"密钥定义在入口之外"的文件永远不会进切片。这里
    做一遍文件级 hardcoded_secret 普查（只收规则层 True），作为伪单元并入
    P0；不参与 unit×类目漏斗计数，单独在简报里记 `secret_files_flagged`。
    """
    from core.models import CodeUnit, Language
    from core.agents.rule_detectors import verdict as rule_verdict
    out: list = []
    for p in repo.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in _SECRET_FILE_EXTS:
            continue
        if any(part in _SECRET_FILE_SKIP for part in p.parts):
            continue
        try:
            if p.stat().st_size > 300_000:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if rule_verdict("hardcoded_secret", text,
                        filename=str(p)) is not True:
            continue
        suffix = p.suffix.lower()
        lang = (Language.JAVA_WEB if suffix == ".java"
                else Language.SOLIDITY_WEB3 if suffix == ".sol"
                else Language.PYTHON_WEB)
        u = CodeUnit(file_path=str(p), language=lang,
                     unit_name=f"[secret-file] {p.name}",
                     start_line=1, end_line=text.count("\n") + 1,
                     source_code=text, own_body=text)
        u.file_level = True                      # 供补丁器识别，免重切片
        out.append(u)
    return out


def cmd_scan_auto(args, repo: Path):
    """M58 野战模式：全类目毫秒级规则普查 + Sink 门控漏斗。

    两级漏斗：
      第一级（全类目规则普查）——按 unit 语言自动遍历全部适用类目：
        · rule_verdict == True  → P0（确定性实锤），不调模型；
        · rule_verdict == False → 静默排除；
      第二级（Sink 门控模型派发）——对 None 的 (unit, 类目) 对用
        build_rule_diagnostic 检查是否"真有外部输入 + 敏感 Sink"：
        无事实的（纯计算函数等）直接过滤，不派发模型；
        有事实的才是模型复核候选（P1/P2，模型层在 M60 分桶）。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            build_rule_diagnostic,
                                            _looks_solidity,
                                            _looks_python)
    from core.agents.vuln_categories import CATEGORIES

    print(f"[auto/1] 全语言切片 ...")
    units = list(WebTreeSitterSlicer(repo).extract_entry_units(repo))
    from core.slicer.web3_slither import SoliditySlicer
    units += list(SoliditySlicer(repo).extract_entry_units(repo))
    from core.slicer.java_servlet import JavaSlicer
    units += list(JavaSlicer(repo).extract_entry_units())
    test_units = [u for u in units if _is_test_path(u.file_path)]
    units = [u for u in units if not _is_test_path(u.file_path)]
    print(f"      共 {len(units)} 个入口"
          + (f"（已排除测试/夹具 {len(test_units)} 个）" if test_units else ""))

    web_cats = sorted(c for c in CATEGORIES if c not in _SOLIDITY_AUTO_CATS)
    p0: list[tuple] = []            # [(unit, cat)] 规则实锤
    secret_covered: set[Path] = set()   # 已被路由切片判过硬编码密钥的文件
    model_candidates: list[tuple] = []   # None + 有 Sink/输入事实
    n_filtered = 0                  # None 且无 Sink 事实 → 不派发
    n_false = 0                     # 规则确定性排除
    t0 = time.monotonic()

    print(f"[auto/2] 全类目规则普查（毫秒级/单元）...")
    for u in units:
        if _looks_solidity(u.source_code):
            cats = _SOLIDITY_AUTO_CATS
        else:
            cats = web_cats
        for cat in cats:
            v = rule_verdict(cat, u.source_code)
            if v is True:
                p0.append((u, cat))
                if cat == "hardcoded_secret":
                    secret_covered.add(Path(u.file_path).resolve())
            elif v is False:
                n_false += 1
            else:
                # Sink 门控：诊断非空 ⇔ 该单元真的存在外部输入行 + 敏感 Sink 行
                if build_rule_diagnostic(cat, u.source_code):
                    model_candidates.append((u, cat))
                else:
                    n_filtered += 1
    secret_units = [x for x in _scan_secret_files(repo)
                    if Path(x.file_path).resolve() not in secret_covered]
    p0 += [(u, "hardcoded_secret") for u in secret_units]
    root_causes = _build_root_causes(p0)
    all_root_causes = list(root_causes)
    suppressed_routes = 0
    suppressed_roots = 0
    if getattr(args, "baseline", None):
        p0, root_causes, suppressed_routes, suppressed_roots = _apply_baseline(
            root_causes, p0, args.baseline, repo)
    elapsed_ms = (time.monotonic() - t0) * 1000
    per_unit_ms = elapsed_ms / max(len(units), 1)
    n_pairs = (len(p0) - len(secret_units) + n_false
               + len(model_candidates) + n_filtered)
    filter_rate = n_filtered / max(n_filtered + len(model_candidates), 1)
    print(f"      {n_pairs} 次（unit × 类目）判定，耗时 {elapsed_ms:.0f} ms"
          f"（均值 {per_unit_ms:.2f} ms/单元）")
    print(f"      P0 实锤 {len(p0)} ｜ 独立根因 {len(root_causes)} ｜ "
          f"规则排除 {n_false} ｜ "
          f"模型候选 {len(model_candidates)} ｜ Sink 漏斗过滤 {n_filtered}"
          f"（过滤率 {filter_rate:.0%}）")
    if secret_units:
        print(f"      另：配置/工具类硬编码密钥文件 {len(secret_units)} 个"
              "（文件级普查，不计入路由单元）")
    if getattr(args, "baseline", None):
        print(f"      基线抑制 {suppressed_roots} 个独立根因 / "
              f"{suppressed_routes} 条路由级命中；本次净增 {len(p0)} 条")

    # --- 产出（P0 落报告；模型候选在 --offline 下标 P2 待复核）---
    lines = [f"# 野战扫描报告（--auto 全类目普查）—— {repo}", "",
             f"- 切片单元：{len(units)}",
             f"- 判定对：{n_pairs}（unit × 类目），规则普查 {elapsed_ms:.0f} ms",
             f"- P0 实锤：{len(p0)}（独立根因 {len(root_causes)}）；"
             f"规则排除：{n_false}",
             f"- Sink 漏斗：过滤 {n_filtered}，模型候选 {len(model_candidates)}"
             f"（过滤率 {filter_rate:.0%}）"]
    if test_units:
        lines.append(f"- 已排除测试/夹具路径：{len(test_units)} 个入口")
    if getattr(args, "baseline", None):
        lines.append(f"- 基线抑制：{suppressed_roots} 个独立根因 / "
                     f"{suppressed_routes} 条路由级命中；本次净增 {len(p0)} 条")
    if secret_units:
        lines.append(f"- 文件级硬编码密钥：{len(secret_units)} 个"
                     "（配置/工具类，不占路由入口）")
    lines.append("")
    if p0:
        lines.append(f"## P0 [Confirmed] 规则实锤"
                     f"（{len(root_causes)} 个独立根因 / {len(p0)} 条路由级命中）")
        lines.append("")
        for rc in root_causes:
            u, cat = rc["representative"], rc["category"]
            if rc["affected_routes"] > 1:
                ev = (Path(rc["evidence_file"]).name
                      if rc["evidence_file"] else "全局装配证据")
                lines.append(f"- **[{cat}]** 全局根因 `{ev}`"
                             f"（影响 {rc['affected_routes']} 条路由）")
                lines.append(f"  - 代表入口：`{u.unit_name}` @ "
                             f"`{u.file_path}:{u.start_line}`")
                lines.append("  - 前 5 条路由：" + "；".join(
                    f"`{x}`" for x in rc["routes"]))
            else:
                lines.append(f"- **[{cat}]** `{u.unit_name}` @ "
                             f"`{u.file_path}:{u.start_line}`")
            if getattr(args, "graph", None):
                from core.context.taint_graph import build_taint_graph
                g = build_taint_graph(u, cat)
                if g:
                    lines += [g, ""]
        lines.append("")
    # M60：报告固定按 P0 → P1 → P2 三档渲染（段序即优先级）。
    # P1 [High-Confidence]：规则退 None、含敏感 Sink、经模型 Cite-Before-Verdict
    # 双引证且 Skeptic 未推翻 —— 模型阶段产出；--offline 下留空段。
    lines.append("## P1 [High-Confidence] 模型双引证通过")
    lines.append("")
    if not args.offline:
        pass  # 模型阶段接入点：双引证通过者在此归档
    lines.append("")
    lines.append("## P2 [Review-Needed] Sink 门控候选（模型复核队列）")
    lines.append("")
    if model_candidates:
        for u, cat in model_candidates[:50]:
            lines.append(f"- [{cat}] `{u.unit_name}` @ "
                         f"`{u.file_path}:{u.start_line}`")
        if len(model_candidates) > 50:
            lines.append(f"- ...（共 {len(model_candidates)} 条）")
        lines.append("")
    out = Path(args.output or "report_auto.md")
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n完成：野战报告已写入 {out}")

    # --- M61：野战一键组合（--fix / --emit-poc 与漏斗联动）---
    patches_verified = 0
    fix_text = ""
    if getattr(args, "fix", None) and p0:
        _fix_out = out.with_name("fix_report_auto.md")
        _verify_fixes_any(repo, [u for u, _ in p0], out_path=str(_fix_out))
        if _fix_out.exists():
            fix_text = _fix_out.read_text(encoding="utf-8")
            patches_verified = fix_text.count("```diff")
    pocs_generated = 0
    if getattr(args, "emit_poc", None) and p0:
        from core.sandbox.poc_synthesizer import PocSynthesizer
        _syn = PocSynthesizer().synthesize_many(list(p0), Path(args.emit_poc))
        pocs_generated = _syn.ok_count

    if getattr(args, "advisory_dir", None):
        from core.context.advisory_exporter import export_advisories
        adv_paths = export_advisories(root_causes, repo,
                                      Path(args.advisory_dir),
                                      fix_text=fix_text)
        print(f"      披露草稿 {len(adv_paths)} 份（按独立根因，"
              f"不按路由）-> {args.advisory_dir}")

    # --- M66：机器可读狩猎简报 ---
    if getattr(args, "summary_json", None):
        route_by_cat: dict[str, int] = {}
        unique_by_cat: dict[str, int] = {}
        for _, cat in p0:
            route_by_cat[cat] = route_by_cat.get(cat, 0) + 1
        for rc in root_causes:
            unique_by_cat[rc["category"]] = unique_by_cat.get(
                rc["category"], 0) + 1
        summary = {
            "repo": str(repo),
            "total_units": len(units),
            "test_units_skipped": len(test_units),
            "total_pairs_evaluated": n_pairs,
            # 兼容既有门禁：p0_confirmed 仍是路由级命中数。
            "p0_confirmed": len(p0),
            "p0_route_level_hits": len(p0),
            "p0_unique_root_causes": len(root_causes),
            "p0_route_by_cat": route_by_cat,
            "p0_unique_by_cat": unique_by_cat,
            "root_causes": [{
                "category": rc["category"], "kind": rc["kind"],
                "signature": rc["signature"],
                "affected_routes": rc["affected_routes"],
                "representative": rc["unit_name"],
                "file": rc["file"], "line": rc["line"],
                "routes": rc["routes"],
                # M495：入口类型透传到 summary-json，供 live-hunt/daily-hunt
                # 生成静态定位描述（HTTP 路由 vs MCP Tool）。
                "entry_kind": rc.get("entry_kind") or "http",
            } for rc in root_causes],
            "secret_files_flagged": len(secret_units),
            "funnel_filtered_out": n_filtered,
            "funnel_filter_rate": round(filter_rate, 4),
            "llm_dispatched": len(model_candidates),
            "model_candidates": [{
                "unit": u.unit_name, "category": cat,
                "file": u.file_path, "line": u.start_line,
                "diagnostic": build_rule_diagnostic(cat, u.source_code)[:1200],
            } for u, cat in model_candidates[:20]],
            "patches_verified": patches_verified,
            "pocs_generated": pocs_generated,
            "baseline": str(getattr(args, "baseline", "") or ""),
            "suppressed_by_baseline": suppressed_routes,
            "suppressed_root_causes": suppressed_roots,
            "new_findings": len(p0),
            "elapsed_ms": round(elapsed_ms, 1),
        }
        Path(args.summary_json).write_text(
            json.dumps(summary, ensure_ascii=False, indent=2),
            encoding="utf-8")
        print(f"      狩猎简报已写入 {args.summary_json}")

    if getattr(args, "sarif", None):
        entries = [{"file": rc["file"], "line": rc["line"],
                    "category": rc["category"],
                    "unit": (rc["unit_name"] if rc["affected_routes"] == 1
                             else f"{rc['category']} 全局根因"),
                    "level": "warning", "priority": "P0",
                    "affected_routes_count": rc["affected_routes"],
                    "root_cause": rc["signature"],
                    "root_kind": rc["kind"],
                    "message": (f"[{rc['category']}] 规则层确定性实锤（P0）"
                                + (f"；同一全局配置影响 "
                                   f"{rc['affected_routes']} 条路由"
                                   if rc["affected_routes"] > 1 else ""))}
                   for rc in root_causes]
        entries += [{"file": u.file_path, "line": u.start_line,
                     "category": cat, "unit": u.unit_name,
                     "level": "note", "priority": "P2",
                     "message": f"[{cat}] Sink 门控候选（待模型复核）"}
                    for u, cat in model_candidates]
        write_sarif(args.sarif, entries, repo)
        print(f"      SARIF 已写入 {args.sarif}（{len(entries)} 条 results）")
    # M127：GitLab SAST（gl-sast-report.json v15）—— 与 SARIF 同一份根因集合
    if getattr(args, "gitlab_sast", None):
        from core.context.gitlab_exporter import (
            build_sast_report, validate_sast_report, write_sast_report)
        _gl_findings = [{
            "file": rc["file"], "line": rc["line"],
            "category": rc["category"],
            "severity": _gl_severity(rc["category"]),
            "cwe": CATEGORIES[rc["category"]].cwe
            if rc["category"] in CATEGORIES else "",
            "name": f"{rc['category']} in {rc['unit_name']}",
            "message": (f"[{rc['category']}] 规则层确定性实锤（P0）"),
            "description": (f"根因签名 {rc['signature']}；"
                            f"影响 {rc['affected_routes']} 条路由。"),
        } for rc in root_causes]
        _gl = build_sast_report(_gl_findings, repo)
        _gl_errs = validate_sast_report(_gl)
        write_sast_report(args.gitlab_sast, _gl)
        print(f"      GitLab SAST 已写入 {args.gitlab_sast}"
              f"（{len(_gl['vulnerabilities'])} 条 vulnerabilities）")
        if _gl_errs:
            print(f"      [!] schema 自检发现 {len(_gl_errs)} 处问题："
                  f"{_gl_errs[:3]}")
    if getattr(args, "html", None):
        html_entries = [{"file": rc["file"], "line": rc["line"],
                         "category": rc["category"],
                         "unit": (rc["unit_name"] if rc["affected_routes"] == 1
                                  else f"{rc['category']} 全局根因"),
                         "priority": "P0", "level": "warning",
                         "message": (f"{rc['category']} 规则层确定性实锤（P0）"
                                     + (f"；影响 {rc['affected_routes']} 条路由"
                                        if rc["affected_routes"] > 1 else "")),
                         "code": rc["representative"].source_code,
                         "code_from": rc["representative"].start_line,
                         "affected_routes": rc["affected_routes"],
                         "routes": rc["routes"]}
                        for rc in root_causes]
        html_entries += [{"file": u.file_path, "line": u.start_line,
                          "category": cat, "unit": u.unit_name,
                          "priority": "P2", "level": "note",
                          "message": f"{cat} Sink 门控候选（待模型复核）",
                          "code": u.source_code, "code_from": u.start_line}
                         for u, cat in model_candidates]
        prio_rank = {"P0": 0, "P1": 1, "P2": 2}
        html_entries.sort(key=lambda e: prio_rank.get(str(e.get("priority")), 3))
        from core.context.report_html import build_html_report
        out_html = Path(args.html)
        out_html.write_text(build_html_report(
            html_entries, str(repo),
            funnel={"total_units": len(units), "p0_confirmed": len(p0),
                    "p0_route_level_hits": len(p0),
                    "p0_unique_root_causes": len(root_causes),
                    "funnel_filtered": n_filtered,
                    "funnel_dispatched": len(model_candidates)}),
            encoding="utf-8")
        print(f"      HTML 报告已写入 {out_html}（{len(html_entries)} 条）")


def emit_github_annotations(flagged, failed, repo: Path) -> int:
    """向 stdout 输出 GitHub Actions 行级 annotation，返回输出条数。

    格式：`::warning file={path},line={n},title={cat}::{msg}`
    GitHub 会把这条挂到 PR 的 Files Changed 里对应代码行下方 —— 这是审阅者
    真正会看到的位置，比让人去翻 CI 日志有效得多。

    只在 `GITHUB_ACTIONS` 环境下输出：本地跑时一堆 `::` 行会淹没正常输出。
    路径必须转成相对仓库根，否则 GitHub 对不上文件（它按仓库相对路径索引）。
    """
    if not os.environ.get("GITHUB_ACTIONS"):
        return 0
    n = 0
    for u, cat in flagged:
        try:
            rel = Path(u.file_path).resolve().relative_to(repo.resolve()).as_posix()
        except ValueError:
            rel = Path(u.file_path).as_posix()
        # annotation 的消息体不能有裸换行（会截断），逗号和冒号要转义
        msg = f"可能存在 {cat.upper()}；入口 {u.unit_name}".replace("\n", " ")
        msg = msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::warning file={rel},line={u.start_line},title={cat.upper()}::{msg}")
        n += 1
    for u, cat in failed:
        try:
            rel = Path(u.file_path).resolve().relative_to(repo.resolve()).as_posix()
        except ValueError:
            rel = Path(u.file_path).as_posix()
        print(f"::error file={rel},line={u.start_line},title=判定失败::"
              f"{cat.upper()} 判定失败（限流/超时），需重跑，不是无漏洞")
        n += 1
    return n


def _router_with_cache(args) -> "TwoTierRouter":
    """M59：构造带磁盘缓存的路由器（--no-llm-cache 禁用）。

    缓存键 = sha256(model + messages + temperature)，只缓存成功响应；
    扫描中断后重跑，已完成的调用毫秒级命中，不重复消耗 Token。
    """
    from core.agents.router import TwoTierRouter, CachedLLMClient, LLMDiskCache
    r = TwoTierRouter()
    if getattr(args, "no_llm_cache", False):
        return r
    cache = LLMDiskCache(path=getattr(args, "llm_cache_path", None)
                         or ".cache/llm_responses.jsonl")
    r.tier1 = CachedLLMClient(r.tier1, cache)
    return r


def _write_html(args, entries: list[dict], repo: Path) -> None:
    """M57：把检出项写成单文件交互式 HTML 报告。

    entries 与 SARIF 导出共用同一份 dict（单一事实源）；code / fix_diff
    为可选字段 —— 有则渲染带行号 Sink 高亮的代码块与补丁 Diff 框。
    """
    from core.context.report_html import build_html_report
    out = Path(args.html)
    out.write_text(build_html_report(entries, str(repo)), encoding="utf-8")
    print(f"      HTML 报告已写入 {out}（{len(entries)} 条）")


def _sarif_rel(file_path: str, repo: Path) -> str:
    """SARIF 的 artifactLocation.uri 必须是**仓库相对路径**（GitHub 按仓库
    相对路径索引文件），对不上时退回 POSIX 绝对路径并保留可读性。

    M507：先把反斜杠显式换成 `/` 再交给 Path —— Linux 的 PosixPath
    不把反斜杠当分隔符，`Path(r"src\\a.java").as_posix()` 会原样保留，
    同一份输入在 Windows 与 Linux 会得到两个不同 URI。
    """
    raw = str(file_path or ".").replace("\\", "/")
    try:
        return Path(raw).resolve().relative_to(Path(repo).resolve()).as_posix()
    except (ValueError, OSError):
        return Path(raw).as_posix()


def build_sarif(entries: list[dict], repo: str | Path = ".") -> dict:
    """把审计命中序列化为 SARIF v2.1.0（GitHub Code Scanning 原生格式）。

    entries: [{file, line, category, unit, message, level?, flow?}]，
    flow 为可选的调用链 [{file, line, message?}] → results[].codeFlows。
    结构必须含 GitHub 校验的三要素：runs[0].tool.driver.rules、
    runs[0].results[].locations[].physicalLocation（uri + region.startLine）。
    """
    rules: dict[str, dict] = {}
    results: list[dict] = []
    from core.context.cvss import compute_cvss31
    for e in entries:
        cat = str(e.get("category") or "UNKNOWN").upper()
        if cat not in rules:
            cvss = compute_cvss31(cat.lower())
            rules[cat] = {
                "id": cat,
                "shortDescription": {"text": f"{cat} 漏洞候选"},
                # GitHub Code Scanning 原生读取 security-severity（0.0–10.0）
                "properties": {
                    "security-severity": f"{cvss['score']:.1f}",
                    "cvss": cvss["vector"],
                    "severity": cvss["severity"],
                },
            }
        uri = _sarif_rel(e.get("file", "."), repo)
        line = int(e.get("line") or 1)
        phys = {"artifactLocation": {"uri": uri},
                "region": {"startLine": max(1, line)}}
        res = {"ruleId": cat,
               "level": e.get("level") or "warning",
               "message": {"text": e.get("message") or f"{cat} @ {e.get('unit', '')}"},
               # M60：置信度分档进 properties（GitHub Code Scanning 会透出）
               "properties": {"priority": e.get("priority")
                              or ("P0" if e.get("level") != "note" else "P2"),
                              **({"unit": e["unit"]} if e.get("unit") else {}),
                              **({"security-severity":
                                  f"{compute_cvss31(cat.lower())['score']:.1f}"}
                                 if e.get("level") != "note" else {}),
                              **({"affected_routes_count":
                                  int(e["affected_routes_count"])}
                                 if e.get("affected_routes_count") else {}),
                              **({"root_cause": e["root_cause"]}
                                 if e.get("root_cause") else {}),
                              **({"root_kind": e["root_kind"]}
                                 if e.get("root_kind") else {})},
               "locations": [{"physicalLocation": phys}],
               # codeFlows 常驻：哪怕是单点链路，GitHub 的 "Code flow" 面板
               # 也要有东西可渲染；多跳链路把 flow 传进来即可。
               "codeFlows": [{"threadFlows": [{"locations": [
                   {"location": {"message": {"text": f.get("message", "")}
                                 if f.get("message") else {},
                                 "physicalLocation": {
                                     "artifactLocation": {
                                         "uri": _sarif_rel(f.get("file", e.get("file", ".")), repo)},
                                     "region": {"startLine": max(1, int(f.get("line") or line))}}}}
                   for f in (e.get("flow") or [{"file": e.get("file", "."), "line": line}])]}]}]}
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "nexus-audit",
                "version": "1.0.0",
                "informationUri": "https://owasp.org/www-project-benchmark/",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


def write_sarif(path: str | Path, entries: list[dict], repo: str | Path = ".") -> int:
    """写 SARIF 文件，返回 results 条数（0 也照写 —— 空结果本身是事实）。"""
    sarif = build_sarif(entries, repo)
    Path(path).write_text(json.dumps(sarif, ensure_ascii=False, indent=2),
                          encoding="utf-8")
    return len(sarif["runs"][0]["results"])


def emit_step_summary(report_path: Path) -> bool:
    """把 Markdown 报告追加到 `$GITHUB_STEP_SUMMARY` 指向的文件。

    这是 GitHub Actions 的原生能力：往那个文件写 Markdown，PR 页面就会多出
    一张渲染好的看板，**不需要任何 Token 权限**。比"把报告塞进 artifact
    让人下载"体验好得多，也比调 GitHub API 发评论少一层授权麻烦。

    注意是**追加**：同一个 job 里多个步骤都可以往里写，各自成一段。
    """
    p = os.environ.get("GITHUB_STEP_SUMMARY")
    if not p:
        return False
    try:
        body = Path(report_path).read_text(encoding="utf-8")
    except OSError:
        return False
    with open(p, "a", encoding="utf-8") as f:
        f.write("\n\n---\n\n" + body + "\n")
    return True


def cmd_scan_java(args, repo: Path):
    """Java Web 赛道：Servlet/Spring 入口切片 + 按漏洞类目两步法。"""
    from core.agents.vuln_categories import OWASP_KEYS
    from core.agents.scenario_matcher import ScenarioMatcher
    from core.slicer.java_servlet import JavaSlicer

    # 默认只跑 OWASP 的 11 类，避免对每个入口 × 全部类目做 N×M 次模型调用；
    # 真实项目需覆盖 SSRF/XXE/表达式注入等，用 --categories 显式指定。
    categories = [c.strip() for c in args.categories.split(",")] if args.categories else OWASP_KEYS

    print(f"[1/4] Java 入口切片 ...")
    preset = getattr(args, "_units", None)
    if preset is not None:
        units = preset
        print(f"      使用 PR 增量受影响子集，共 {len(units)} 个入口")
    else:
        units = JavaSlicer(repo).extract_entry_units()
        # 同一用例的 doGet 只是转发，保留 doPost 即可，避免重复计费
        units = [u for u in units if not u.unit_name.endswith(".doGet")]
        print(f"      共 {len(units)} 个入口")
    if not units:
        print("      未发现 Java Web 入口（需 @WebServlet / @GetMapping 等注解）")
        return

    if getattr(args, "emit_poc", None):
        return _emit_pocs(units, categories, args.emit_poc)

    print(f"[2/4] 类目选择：{', '.join(categories)}")
    print(f"[3/4] 两步法初筛（规则前置 + 并发 {args.concurrency}）...")

    from core.agents.rule_detectors import verdict as rule_verdict

    # --- 规则前置 ---------------------------------------------------------
    # 凡客观可判定的（用了哪个算法 / 哪个 Context / ACAO 取值 / 反序列化白名单），
    # 先由确定性规则给结论，模型只处理剩余部分。
    # 理由见 core/agents/rule_detectors.py 顶部：模型在这些"事实题"上会摇摆，
    # 而摇摆无法靠补充上下文纠正。
    decided: dict[tuple[str, str], bool] = {}     # (unit_name, cat) -> bool
    pending: list[tuple] = []
    for u in units:
        for c in categories:
            v = rule_verdict(c, u.source_code)
            if v is None:
                pending.append((u, c))
            else:
                decided[(u.unit_name, c)] = v
    print(f"      规则直接判定 {len(decided)} 项，余 {len(pending)} 项交模型")

    # --- RuleDiagnostic：半成品事实移交 -----------------------------------
    # 规则退回 None 的入口，把"已经核实了一半的事实"（候选输入行 / 候选
    # sink 行）作为纯客观注释头拼进送审代码段顶部。只给定位参考，不下结论
    # —— 结论仍是模型的。注释行不会被 Cite-Before-Verdict 当成可引用证据。
    # line_offset：头部行数会使代码整体下移，重建一次让 L 编号自洽。
    from core.agents.rule_detectors import build_rule_diagnostic
    by_uid: dict[int, tuple] = {}
    for u, c in pending:
        prev = by_uid.get(id(u))
        by_uid[id(u)] = (u, [c]) if prev is None else (u, prev[1] + [c])
    diag_n = 0
    for u, cats in by_uid.values():
        headers = [d for c in cats if (d := build_rule_diagnostic(c, u.source_code))]
        if not headers:
            continue
        n = len(headers)
        headers = [d for c in cats
                   if (d := build_rule_diagnostic(c, u.source_code, line_offset=n))]
        u.source_code = "\n".join(headers) + "\n" + u.source_code
        diag_n += 1
    if diag_n:
        print(f"      已向 {diag_n} 个入口注入静态前筛事实注释头")

    failed: list[tuple] = []          # 调用失败，必须与"判为无漏洞"区分
    model_flagged: list[tuple] = []
    if pending and args.offline:
        from benchmarks.offline_baseline import offline_predict
        model_flagged = [(u, c) for u, c in pending if offline_predict(u.source_code, c)]
    elif pending:
        from core.agents.model_selector import auto_select_and_print
        from core.agents.router import OpenAICompatClient, TwoTierRouter
        model = args.model or auto_select_and_print(tier=1)
        matcher = ScenarioMatcher(
            router=TwoTierRouter(tier1=OpenAICompatClient(model=model)),
            max_concurrency=args.concurrency, code_language="java_web")
        # 按入口聚合待判类目，避免同一入口被拆成多次调用
        by_unit: dict[str, tuple] = {}
        for u, c in pending:
            prev = by_unit.get(u.unit_name)
            by_unit[u.unit_name] = (u, [c]) if prev is None else (u, prev[1] + [c])
        batch = list(by_unit.values())
        results = asyncio.run(matcher.audit_many(batch, "java_web"))
        pairs = {u.unit_name: (u, cs) for u, cs in batch}
        for (u, cs), hs in zip(batch, results):
            if not hs:
                # 空结果 = 该入口所有类目都没走完，视为调用失败而非"无漏洞"
                failed += [(u, c) for c in cs]
                continue
            got = {h.vuln_type for h in hs if h.property_missing}
            model_flagged += [(u, c) for c in cs if c in got]

    flagged = [(u, c) for (name, c), v in decided.items() if v
               for u in units if u.unit_name == name] + model_flagged

    # --- 反方挑刺（Skeptic）-----------------------------------------------
    # 只复核**模型判出来**的命中。规则命中的结论是逐行可核对的事实
    # （算法名、setSecure 调没调、${} vs #{}），让概率型质检员去推翻确定性
    # 结论，等于把规则已经消掉的不确定性重新引进来 —— 方向反了。
    # 这是记忆第 10 条的直接应用：能规则化的场合不要用抽样/复核去兜。
    skeptic_rejected: list[tuple] = []
    if model_flagged and not args.no_skeptic:
        from core.models import VulnHypothesis
        from core.agents.skeptic_reviewer import SkepticReviewer

        hyps = [VulnHypothesis(unit=u, vuln_type=c, scenario_hit=True,
                               property_missing="见扫描结论",
                               reasoning_summary=f"两步法初筛命中 {c}")
                for u, c in model_flagged]
        if args.offline:
            reviewer = SkepticReviewer(
                llm=lambda p: '{"rejected": false, "reason": "offline 模式默认放行"}')
        else:
            from core.agents.router import TwoTierRouter
            reviewer = SkepticReviewer(router=TwoTierRouter())
        kept_h = asyncio.run(reviewer.filter_false_positives(hyps))
        kept_pairs = {(h.unit.unit_name, h.vuln_type) for h in kept_h}
        skeptic_rejected = [(u, c) for u, c in model_flagged
                            if (u.unit_name, c) not in kept_pairs]
        # 被推翻的从命中里剔除，但**单独列出**：静默删掉会让"漏报"和
        # "被判定为误报"无法区分，事后无从审计复核质量。
        model_flagged = [(u, c) for u, c in model_flagged
                         if (u.unit_name, c) in kept_pairs]
        flagged = [(u, c) for (name, c), v in decided.items() if v
                   for u in units if u.unit_name == name] + model_flagged
        print(f"      反方挑刺：推翻 {len(skeptic_rejected)} 项，保留 {len(model_flagged)} 项")

    print(f"      命中 {len(flagged)} 处")
    if getattr(args, "baseline", None):
        _keys = _baseline_keys(args.baseline, repo)
        _before = len(flagged)
        flagged = [(u, c) for u, c in flagged
                   if (c.upper(), _sarif_rel(u.file_path, repo),
                       u.unit_name) not in _keys]
        print(f"      基线抑制 {_before - len(flagged)} 条；本次净增 {len(flagged)} 条")
    if failed:
        print(f"      [警告] {len(failed)} 项判定失败（不计为无漏洞，需重跑）："
              f"{', '.join(f'{u.unit_name}:{c}' for u, c in failed[:5])}"
              f"{' ...' if len(failed) > 5 else ''}")

    print(f"[4/4] 写报告 ...")
    lines = [f"# nexus-audit Java 扫描报告", "",
             f"- 目标仓库：`{repo}`",
             f"- 审计入口：{len(units)}",
             f"- 规则直接判定：{len(decided)} 项（命中 {sum(decided.values())}）",
             f"- 交模型判定：{len(pending)} 项（命中 {len(model_flagged)}）",
             f"- 反方挑刺推翻：{len(skeptic_rejected)} 项"
             + ("（仅复核模型命中；规则命中为确定性事实，不经复核）"
                if skeptic_rejected else ""),
             f"- **判定失败：{len(failed)} 项**" if failed else "- 判定失败：0",
             f"- 命中：{len(flagged)}", ""]
    for u, cat in flagged:
        lines += [f"## [{cat.upper()}] {u.unit_name}",
                  f"- 位置：`{u.file_path}:{u.start_line}`",
                  f"- 路由：{', '.join(u.decorators_or_modifiers)}", ""]
        if getattr(args, "graph", None):
            from core.context.taint_graph import build_taint_graph
            g = build_taint_graph(u, cat)
            if g:
                lines += [g, ""]
    if failed:
        lines += ["## 判定失败（需重跑，不是无漏洞）", ""]
        for u, c in failed:
            lines.append(f"- `{u.unit_name}` / {c} @ `{u.file_path}:{u.start_line}`")
    out = Path(args.output or "report_java.md")
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n完成：报告已写入 {out}")

    # --- SARIF 2.1.0 导出（GitHub Code Scanning 可直接上传）---
    if getattr(args, "sarif", None):
        entries = [{"file": u.file_path, "line": u.start_line, "category": c,
                    "unit": u.unit_name,
                    "message": f"[{c.upper()}] 入口 {u.unit_name}（规则/模型命中）"}
                   for u, c in flagged]
        entries += [{"file": u.file_path, "line": u.start_line, "category": c,
                     "unit": u.unit_name, "level": "error",
                     "message": f"{c.upper()} 判定失败（限流/超时），需重跑，不是无漏洞"}
                    for u, c in failed]
        n = write_sarif(args.sarif, entries, repo)
        print(f"      SARIF 已写入 {args.sarif}（{n} 条 results）")

    # --- M57：单文件交互式 HTML 报告（Java 赛道）---
    if getattr(args, "html", None):
        html_entries = [{"file": u.file_path, "line": u.start_line,
                         "category": c, "unit": u.unit_name,
                         "priority": "P0", "level": "warning",
                         "message": f"{c} 规则/模型命中（P0 规则实锤）",
                         "code": u.source_code, "code_from": u.start_line}
                        for u, c in flagged]
        _write_html(args, html_entries, repo)
    if getattr(args, "github_comment", False):
        n = emit_github_annotations(flagged, failed, repo)
        summed = emit_step_summary(out)
        if n:
            print(f"      已输出 {n} 条 GitHub 行级 annotation")
        if summed:
            print(f"      已追加到 $GITHUB_STEP_SUMMARY（PR 页面会渲染成看板）")
        if not n and not summed:
            print("      [提示] 未检测到 GITHUB_ACTIONS / GITHUB_STEP_SUMMARY，"
                  "GitHub 输出已跳过（本地运行时属正常）")


def cmd_scan_web3(args, repo: Path):
    """Web3 赛道：Solidity 函数切片 + 精度/优先级缺陷检测（对标 DVDF 已知缺陷）。"""
    from core.slicer.web3_slither import (SoliditySlicer, detect_precision_loss,
                                          detect_reentrancy_surface, detect_arbitrary_call,
                                          detect_missing_receive)
    from core.models import PoCResult

    print(f"[1/4] Solidity 函数切片 ...")
    units = SoliditySlicer().extract_entry_units(repo)
    print(f"      共 {len(units)} 个函数")

    if getattr(args, "emit_poc", None):
        # Solidity 侧确定性 True 的两类：重入 / 越权（tx.origin 钓鱼也归
        # access_control —— 规则层对 tx.origin 鉴权直接判 True）
        return _emit_pocs(units, ["reentrancy", "access_control"], args.emit_poc)

    print(f"[2/4] Scenario 场景匹配 ...")
    print(f"[3/4] Property 属性核对（精度/重入/任意外部调用/ETH 接收）...")
    hyps = (detect_precision_loss(units)
            + detect_reentrancy_surface(units)
            + detect_arbitrary_call(units)
            + detect_missing_receive(units, repo))
    print(f"      假设：{len(hyps)}")

    print(f"[4/4] 报告（Web3 动态验证需 Foundry，此处为静态高置信结论）...")
    # sandbox_ran=False：本赛道不跑 Foundry，verified 只是静态置信度的阈值化，
    # 不能当作"已复现"。报告侧据此渲染成"静态高危候选（待 forge 验证）"。
    results = [PoCResult(hypothesis=h, verified=(h.confidence >= 0.8),
                         sandbox_ran=False,
                         output_digest="static: 未执行 forge test，仅静态推断")
               for h in hyps]
    out = Path(args.output or "report.md")
    out.write_text(build_report(str(repo), hyps, results, 0), encoding="utf-8")
    print(f"\n完成：报告已写入 {out}（静态高危候选 {sum(1 for r in results if r.verified)}/{len(results)}，"
          f"均未执行 forge test）")


def cmd_pr_scan(args):
    """PR 增量扫描：只审计受 git diff 影响的路由。

    为什么不能只列文件名：一个 `SecurityUtil.checkURL()` 的改动会影响所有
    调用它的路由，而调用关系是**反向**的（改的是被调方，风险在调用方）。
    所以这里做三件事：
      1. 从 diff 取出变更文件与变更函数名
      2. 在全量切片里找"直接位于变更文件中的入口"（hot）
      3. 再找"调用了变更函数的入口"（dependent）—— 这是漏报最容易发生的地方

    注意：只扫 `.py` 是旧实现的遗留限制，Java 赛道同样要覆盖，否则改了
    Controller 却报"无变更，跳过"。
    """
    repo = Path(args.repo or ".").resolve()
    # git 命令必须在**被审计仓库**里执行。否则 `--repo /tmp/target`
    # 会读到当前工作目录（引擎自己）的 diff，把引擎改动当成目标仓库变更 ——
    # 实测就是这么误报的。
    diff = subprocess.run(["git", "-C", str(repo), "diff", "--name-only",
                           args.base, "HEAD"],
                          capture_output=True, text=True)
    if diff.returncode != 0:
        print(f"[!] git diff 失败：{diff.stderr.strip()[:200]}")
        print(f"    检查 `{repo}` 是否为 git 仓库、`{args.base}` 是否存在"
              f"（可用 --base HEAD~1 或具体 commit）")
        return
    changed = [l.strip() for l in diff.stdout.splitlines() if l.strip()]
    # .xml 必须在列：Mapper XML 是 SQL 注入真值的所在地（第 2/3 跳），
    # 把它当"非代码"过滤掉，改 Mapper 的 PR 会被误判为"无变更，跳过"
    # （实测 newbee-mall 的 C 场景：diff 明明有文件，却报 0 个）。
    code_exts = (".py", ".java", ".kt", ".go", ".js", ".ts", ".sol", ".xml")
    changed = [f for f in changed if f.endswith(code_exts)]
    print(f"PR 增量扫描：{len(changed)} 个代码文件变更（基于 {args.base}）")
    for f in changed:
        print(f"  - {f}")
    if not changed:
        if getattr(args, "fix", False):
            # fix 模式不依赖 diff：补丁自检的对象是"规则层命中"，全量即可
            print("无代码变更；--fix 模式改为覆盖全量入口")
            _verify_fixes_any(repo, _slice_for_pr(repo, args.language))
            return
        print("无代码变更，跳过")
        return

    # 变更函数名：用 diff 里被改动的行反推所属方法，避免整文件当成变更面
    funcs = _changed_symbols(repo, args.base, changed)
    if funcs:
        print(f"  涉及的函数/方法：{', '.join(sorted(funcs)[:12])}"
              f"{' ...' if len(funcs) > 12 else ''}")

    repo = Path(args.repo or ".")
    units = _slice_for_pr(repo, args.language)
    if not units:
        print("未发现在支持的赛道上可切的入口，跳过")
        return
    # 防呆：如果切出来几千个入口，说明 repo 指到了引擎自己或巨型仓库，
    # 这时"受影响子集"的判定没有意义（引擎代码不是被审计目标）。
    if len(units) > 2000:
        print(f"[!] {repo} 切出 {len(units)} 个入口，疑似指向了引擎自身或过大的仓库。"
              f"请用 --repo 指定**被审计的业务仓库**。")
        return
    print(f"  全量入口 {len(units)} 个，开始求受影响子集 ...")

    hot, dependent = [], []
    changed_set = {str(Path(f).as_posix()) for f in changed}

    # 精确到"变更行落在哪个方法里"。只按文件判定会把同文件的所有路由
    # 都算成受影响 —— Cors.java 里改 vuls2 一行，9 个路由全被拉进来，
    # 增量扫描就退化成全量扫描了。
    changed_methods = _changed_methods_of(repo, args.base, changed)

    # Mapper XML 变更：`_changed_methods_of` 的方法签名正则在 XML 上必然
    # 落空，而 XML 恰恰是 SQL 注入真值的所在地（第 2/3 跳）。两步走：
    #   精确层：从 diff 里抓被改的语句 id（<select id="x">），
    #           命中"切片里贴进了这条语句"的入口；
    #   兜底层：解析不出 id 时，凡切片引用了该 XML 文件名的入口全部拉入
    #           （宁多不漏，与 hot 的文件级退回同一原则）。
    xml_ids: set[str] = set()
    xml_bases: list[str] = []
    for f in changed:
        if not f.endswith(".xml"):
            continue
        xml_bases.append(Path(f).name)
        r = subprocess.run(["git", "-C", str(repo), "diff", "-U3", args.base, "HEAD", "--", f],
                           capture_output=True, text=True)
        ids = _xml_statement_ids(r.stdout)
        if ids:
            xml_ids |= ids
    if xml_ids:
        print(f"  变更的 Mapper 语句：{', '.join(sorted(xml_ids)[:10])}"
              f"{' ...' if len(xml_ids) > 10 else ''}")

    # 所有被改动的方法名（跨文件合并），供反向依赖使用。
    # 注意不能只用 _changed_symbols()：它从 diff 文本抓签名，改动内容是
    # `// patched` 这种注释时抓不到任何签名。_changed_methods_of() 是按
    # 行号反查所属方法，更可靠，两者取并集。
    changed_funcs: set[str] = set()
    for v in changed_methods.values():
        changed_funcs |= (v or set())
    changed_funcs |= funcs

    for u in units:
        up = str(u.file_path).replace("\\", "/")
        match_file = next((c for c in changed_set if up.endswith(c) or c.endswith(up)), None)
        if match_file:
            meths = changed_methods.get(match_file)
            if meths is None:
                hot.append(u)          # 拿不到方法级信息，退回文件级（宁多不漏）
                continue
            # 同名重载的 unit_name 带 `#N` 后缀（`update` / `update#2`），
            # 与 git diff 给的方法名对不上 —— 先剥掉再比。
            if base_unit_name(u.unit_name).split(".")[-1] in meths:
                hot.append(u)
            continue
        # 2) 入口调用了变更函数 —— 反向依赖。
        #    这是增量扫描真正的价值所在：改一个 SecurityUtil.checkURL，
        #    所有调用它的路由都可能受影响，而改动文件本身一个入口都没有。
        #
        #    调用集合必须取**整份切片**而不只是 called_symbols（后者只来自
        #    入口自身方法体 = 第 1 跳直调）。切片的 [Hop N] 段里出现的
        #    方法调用正是"该入口可达"的证据：改 ServiceImpl 里的深层方法、
        #    Mapper 语句，只要切片穿透到了它，就该算受影响。
        called = (set(getattr(u, "called_symbols", []) or [])
                  | set(_java_called_names(u.source_code)))
        # 自己的方法名不算"调用了变更函数"：切片的签名行 `public String logout(`
        # 会被抓成一次 `logout` 调用，把同名的其它入口全串进来
        # （实测改 PersonalController.logout 会多拉进 AdminController.logout）。
        called.discard(base_unit_name(u.unit_name).split(".")[-1])
        if changed_funcs and called & changed_funcs:
            dependent.append(u)
            continue
        if xml_ids and any(f'id="{s}"' in u.source_code for s in xml_ids):
            dependent.append(u)
            continue
        if xml_bases and any(b in u.source_code for b in xml_bases):
            dependent.append(u)        # XML 变了但解析不出语句 id → 兜底
            continue

    # 3) 装配级反向依赖：改动的函数被某个 Filter / Interceptor / CorsProcessor
    #    调用，而该组件作用于一批路由 —— 这些路由全部受影响。
    #    只做方法级调用链会漏掉这一层：改 SecurityUtil.checkURL，入口直接调它的
    #    只有 4 条，但 OriginFilter / ReferFilter / CustomCorsProcessor 都调它，
    #    它们保护的路由同样受影响，而这层关系只存在于框架装配里。
    wired = _wiring_dependents(repo, changed_funcs, units, {u.unit_name for u in hot + dependent})
    dependent += wired

    print(f"  直接变更的入口 {len(hot)} 个；反向依赖命中 {len(dependent)} 个")

    subset = hot + dependent
    if not subset:
        if getattr(args, "fix", False):
            # fix 模式不依赖 diff：没有变更面时对全量入口做修复自检
            print("无受影响路由，补丁自检改为覆盖全量入口")
            _verify_fixes_any(repo, units)
            return
        print("无受影响路由，本次 PR 无需审计")
        return

    if getattr(args, "fix", False):
        _verify_fixes_any(repo, subset)
        return

    if args.dry_run:
        lines = ["# PR 增量扫描：受影响路由（dry-run）", "",
                 f"- 基线：`{args.base}`",
                 f"- 变更文件：{len(changed)}",
                 f"- 受影响入口：{len(subset)}", ""]
        for u in hot:
            lines.append(f"- [变更文件] `{u.unit_name}` @ `{u.file_path}:{u.start_line}`")
        for u in dependent:
            lines.append(f"- [反向依赖] `{u.unit_name}` @ `{u.file_path}:{u.start_line}`")
        out = Path(args.output or "report_pr.md")
        out.write_text("\n".join(lines), encoding="utf-8")
        print(f"\n完成（dry-run）：受影响路由已写入 {out}")
        return

    # 真正进入审计：复用 scan 的规则前置 + 模型两步法
    ns = argparse.Namespace(
        repo_path=str(repo), offline=args.offline, web3=False, java=True,
        categories=args.categories, model=args.model, concurrency=args.concurrency,
        output=args.output or "report_pr.md", python=None, _units=subset,
        no_skeptic=getattr(args, "no_skeptic", False),
        github_comment=getattr(args, "github_comment", False),
        sarif=getattr(args, "sarif", None),
        html=getattr(args, "html", None),
        baseline=getattr(args, "baseline", None),
        auto=getattr(args, "auto", False))
    print("\n进入审计（仅上述受影响路由）...")
    cmd_scan_java(ns, repo)

    # M112：把本次增量结果转成 GitHub PR 行级 review 载荷。
    # 直接复用刚写出的 summary json（与报告同一份事实源，不重算一遍）。
    gh_out = getattr(args, "gh_comments", None)
    if gh_out:
        from core.context.pr_commenter import (build_review_payload,
                                               write_review_payload)
        findings: list[dict] = []
        sum_path = Path(getattr(ns, "summary_json", "") or "")
        if sum_path.is_file():
            try:
                data = json.loads(sum_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = {}
            for hit in data.get("p0_confirmed_details", []) or []:
                findings.append({
                    "file": hit.get("file", ""),
                    "line": hit.get("line", 0),
                    "category": hit.get("category", ""),
                    "severity": hit.get("severity", "HIGH"),
                    "cwe": hit.get("cwe", ""),
                    "message": hit.get("message", ""),
                })
        payload = build_review_payload(findings, repo)
        out_gh = write_review_payload(gh_out, payload)
        print(f"GitHub PR review 载荷：{len(payload['comments'])} 条评论"
              f" → {out_gh}")
        if payload["comments"]:
            print("  提交方式：gh api repos/{owner}/{repo}/pulls/{n}/reviews "
                  "--input " + str(out_gh))


def _hunt_repo_name(repo: Path) -> str:
    """仓库显示名：取最后一段目录名；`contracts` 这类泛名再往上取一层。"""
    name = repo.name
    if name in ("contracts", "src", "app", "") and repo.parent.name:
        name = f"{repo.parent.name}-{name}"
    return name


def _hunt_one(repo: Path, outdir: Path, advisory_root: str | None,
              extra: list[str], timeout: int = 1800) -> dict:
    """对单个仓库跑一次 `scan --auto`（子进程：与野战命令同一条路径）。

    刻意不复用仓库内函数而是**再调一次 cli.py**：hunt 的价值是"把你手工
    会跑的那条命令批量跑一遍"，两条路径必须是同一条。子进程还顺带隔离了
    单仓崩溃（rc≠0 只记在该仓名下，不中断整批）。
    """
    name = _hunt_repo_name(repo)
    outdir.mkdir(parents=True, exist_ok=True)
    summary = outdir / "summary.json"
    cmd = [sys.executable, str(Path(__file__).resolve()),
           "scan", str(repo), "--auto", "--offline",
           "--summary-json", str(summary),
           "--output", str(outdir / "report.md"),
           "--html", str(outdir / "report.html"),
           "--sarif", str(outdir / "report.sarif"), *extra]
    if advisory_root:
        cmd += ["--advisory-dir", str(Path(advisory_root) / name)]
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, cwd=Path(__file__).resolve().parent,
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        rc = p.returncode
        tail = "\n".join([x for x in ((p.stdout or "") + (p.stderr or ""))
                          .strip().splitlines() if x.strip()][-3:])
    except subprocess.TimeoutExpired:
        rc, tail = 124, f"超时（{timeout}s）"
    dt = time.monotonic() - t0
    data: dict = {}
    if summary.exists():
        try:
            data = json.loads(summary.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            data = {}
    return {
        "name": name, "path": str(repo), "scan_rc": rc,
        "duration_s": round(dt, 2),
        "units": data.get("total_units", 0),
        "p0_route": data.get("p0_route_level_hits", data.get("p0_confirmed", 0)),
        "p0_unique": data.get("p0_unique_root_causes", 0),
        "by_cat": data.get("p0_unique_by_cat") or data.get("p0_route_by_cat") or {},
        "funnel_filtered": data.get("funnel_filtered_out", 0),
        "patches_verified": data.get("patches_verified", 0),
        "tail": tail,
    }


def cmd_hunt(args) -> int:
    """M91：多仓批量野战 + Portfolio 总览大屏。

        python cli.py hunt repoA repoB repoC --html portfolio.html \\
               --advisory-dir advisories/ --summary-json hunt.json

    逐仓（或 --jobs N 并发）跑 `scan --auto`，产出：
      · 每个仓自己的 report.md / report.html / report.sarif / summary.json
        （落在 <outdir>/<仓名>/ 下）；
      · 跨仓汇总 JSON（--summary-json）；
      · 单文件 Portfolio 大屏（--html）；
      · 去重后的 GHSA 披露草稿目录（--advisory-dir，每仓一个子目录，
        仓内按"独立根因"去重 —— 与单仓 --advisory-dir 同一口径）。
    """
    repos = [Path(p) for p in args.repos]
    missing = [str(p) for p in repos if not p.exists()]
    if missing:
        print(f"! 目录不存在：{', '.join(missing)}")
        return 2
    outdir = Path(args.outdir or "hunt_results")
    outdir.mkdir(parents=True, exist_ok=True)
    extra: list[str] = []
    if getattr(args, "fix", False):
        extra.append("--fix")
    if getattr(args, "emit_poc", None):
        extra += ["--emit-poc", str(args.emit_poc)]

    print(f"[hunt] {len(repos)} 个仓库 → {outdir}"
          + (f"（并发 {args.jobs}）" if args.jobs > 1 else "（顺序）"))
    records: list[dict] = []
    jobs = max(1, int(args.jobs or 1))
    if jobs > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=jobs) as ex:
            futs = {ex.submit(_hunt_one, r, outdir / _hunt_repo_name(r),
                              args.advisory_dir, extra): r for r in repos}
            for fut, r in futs.items():          # 保序收集
                rec = fut.result()
                records.append(rec)
                print(f"  [{rec['name']}] rc={rec['scan_rc']} "
                      f"units={rec['units']} 根因={rec['p0_unique']} "
                      f"{rec['duration_s']}s")
    else:
        for r in repos:
            rec = _hunt_one(r, outdir / _hunt_repo_name(r),
                            args.advisory_dir, extra)
            records.append(rec)
            print(f"  [{rec['name']}] rc={rec['scan_rc']} units={rec['units']} "
                  f"根因={rec['p0_unique']} {rec['duration_s']}s")

    agg = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "repos": records,
        "totals": {
            "repos": len(records),
            "units": sum(int(r["units"]) for r in records),
            "p0_route_level_hits": sum(int(r["p0_route"]) for r in records),
            "p0_unique_root_causes": sum(int(r["p0_unique"]) for r in records),
            "failed_repos": sum(1 for r in records if r["scan_rc"] != 0),
        },
    }
    if args.summary_json:
        Path(args.summary_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.summary_json).write_text(
            json.dumps(agg, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"      汇总 JSON → {args.summary_json}")
    if args.html:
        from core.context.report_html import build_portfolio_html
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.html).write_text(
            build_portfolio_html(records), encoding="utf-8")
        print(f"      Portfolio 大屏 → {args.html}")
    if args.advisory_dir:
        adv = Path(args.advisory_dir)
        n = sum(1 for _ in adv.rglob("*.md")) if adv.exists() else 0
        print(f"      披露草稿 → {adv}（{n} 份）")

    t = agg["totals"]
    print(f"\n[hunt] {t['repos']} 仓 / {t['units']} 入口 / "
          f"{t['p0_unique_root_causes']} 独立根因 / "
          f"{t['p0_route_level_hits']} 条路由级命中 / 失败 {t['failed_repos']}")
    return 0 if t["failed_repos"] == 0 else 1


_BENCH_TEMPLATE = '''"""@@NAME@@（@@TARGET@@）—— 由 `cli.py benchmark-gen` 自动固化的回归门禁。

## 这个文件是怎么来的

M93 之前每个野战仓的回归门禁都是**手抄**一份：抄默认路径、抄单元数地板、
抄几条代表性锚点。抄三份就开始漂（M73/M79/M80 各漂过一次），而且新仓
上手要重抄一遍。

`cli.py benchmark-gen <repo>` 把那一遍自动化了：对目标仓库跑一次全量
切片 + 全类目规则普查，把**当时的事实**固化成本脚本：

  · 切片单元 @@UNIT_COUNT@@ 个、确定性判定 @@PAIRS@@ 对；
  · 确定性 True @@N_TRUE@@ 条（逐条登记为 TRUE_ANCHORS，漏一条就红）；
  · 确定性命中 False 的锚点 @@N_FALSE@@ 条（代表"已确认安全"的写法，
    翻成 True 就说明新判据把安全代码判成了漏洞）。

生成时间：@@GEN_TS@@
生成命令：`python cli.py benchmark-gen @@TARGET@@ --out <本文件>`

## 门禁（--strict）

  1. 切片 ≥ MIN_UNITS（切片器退化能当场发现）
  2. 确定性判定 ≥ MIN_DECIDED（判据静默退回能当场发现）
  3. TRUE_ANCHORS 全部仍判 True（零漏报 / 零判反）
  4. 除 TRUE_ANCHORS 外零 True（零误报）
  5. FALSE_ANCHORS 全部仍判 False（安全锚点不得翻面）

> 这个门禁锁的是"**相对生成时刻不漂**"，不是"这套真值绝对正确"。
> 生成时那批 True 是否真是漏洞，仍需人工逐条核查（M63 起的野战纪律）。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _find_root(start: Path) -> Path:
    """定位仓库根（含 core/agents/rule_detectors.py 的那一层）。

    不能写死 `parent.parent`：生成到 `benchmarks/` 之外时（冒烟与临时仓
    都是这样）`sys.path` 会指错，脚本连 import 都进不去。先向上走
    （正常情形：生成在 benchmarks/ 下），走不到就用生成时记录的根路径。
    """
    for p in [start, *start.parents]:
        if (p / "core" / "agents" / "rule_detectors.py").is_file():
            return p
    hint = Path(ROOT_HINT)
    if (hint / "core" / "agents" / "rule_detectors.py").is_file():
        return hint
    return start.parent


# 生成时所在仓库根（只有向上走找不到时才用到）
ROOT_HINT = r"@@ROOT_HINT@@"
ROOT = _find_root(Path(__file__).resolve().parent)
sys.path.insert(0, str(ROOT))

from benchmarks.slice_cache import cached_units              # noqa: E402
from core.agents.rule_detectors import (                     # noqa: E402
    _looks_solidity, verdict as rule_verdict)
from core.agents.vuln_categories import CATEGORIES           # noqa: E402

DEFAULT_TARGET = ROOT / "@@TARGET@@"
BENCH_KEY = "@@BENCH_KEY@@"
MIN_UNITS = @@MIN_UNITS@@
MIN_DECIDED = @@MIN_DECIDED@@

SOL_CATS = ["reentrancy", "access_control",
            "unchecked_low_level_calls", "arithmetic"]
WEB_CATS = sorted(c for c in CATEGORIES if c not in SOL_CATS)

# (仓库内相对路径, 单元名, 类目)
TRUE_ANCHORS = {
@@TRUE_ANCHORS@@}

FALSE_ANCHORS = [
@@FALSE_ANCHORS@@]


def _rel(repo: Path, file_path: str) -> str:
    try:
        return Path(file_path).resolve().relative_to(repo.resolve()).as_posix()
    except (ValueError, OSError):
        return Path(file_path).as_posix()


def build_units(repo: Path) -> list:
    """三语言切片（与 `cli.py scan --auto` 同口径）。"""
    from core.slicer.java_servlet import JavaSlicer
    from core.slicer.web3_slither import SoliditySlicer
    from core.slicer.web_treesitter import WebTreeSitterSlicer
    units = list(WebTreeSitterSlicer(repo).extract_entry_units(repo))
    units += list(SoliditySlicer(repo).extract_entry_units(repo))
    units += list(JavaSlicer(repo).extract_entry_units())
    return units


def main() -> int:
    ap = argparse.ArgumentParser(description="@@NAME@@ 自动生成回归门禁")
    ap.add_argument("target", nargs="?", default=str(DEFAULT_TARGET))
    ap.add_argument("--strict", action="store_true",
                    help="单元/判定地板 + 真值全命中 + 零误报 + 安全锚点不翻面")
    ap.add_argument("--no-cache", action="store_true", help="禁用切片温缓存")
    ap.add_argument("--offline", action="store_true", help="规则层（默认）")
    ap.add_argument("--output",
                    default=str(ROOT / "benchmarks" / "results" /
                                "@@BENCH_KEY@@.json"))
    args = ap.parse_args()

    repo = Path(args.target)
    if not repo.exists():
        print(f"! 找不到 {repo}")
        return 2

    units = cached_units(repo, BENCH_KEY, lambda: build_units(repo),
                         no_cache=args.no_cache)
    print(f"靶场：{repo}")
    print(f"      切片单元 {len(units)} 个（地板 {MIN_UNITS}）")

    verdicts: dict[tuple[str, str, str], bool] = {}
    n_decided = 0
    for u in units:
        rel = _rel(repo, u.file_path)
        cats = SOL_CATS if _looks_solidity(u.source_code) else WEB_CATS
        for c in cats:
            v = rule_verdict(c, u.source_code)
            if v is None:
                continue
            n_decided += 1
            verdicts[(rel, u.unit_name, c)] = v

    true_hits = {k for k, v in verdicts.items() if v is True}
    missed = sorted(TRUE_ANCHORS - (true_hits & TRUE_ANCHORS))
    unexpected = sorted(true_hits - TRUE_ANCHORS)
    broken_false = sorted(k for k in FALSE_ANCHORS
                          if verdicts.get(k) is not False)

    print("=" * 72)
    print("@@NAME@@ 结果（benchmark-gen 固化门禁）")
    print("=" * 72)
    print(f"  切片单元              ：{len(units)}")
    print(f"  确定性判定            ：{n_decided}（地板 {MIN_DECIDED}）")
    print(f"  真值锚点命中          ：{len(TRUE_ANCHORS) - len(missed)}"
          f"/{len(TRUE_ANCHORS)}")
    print(f"  误报（真值外 True）   ：{len(unexpected)}")
    print(f"  安全锚点翻面          ：{len(broken_false)}/{len(FALSE_ANCHORS)}")
    for k in missed[:10]:
        print(f"    [漏报] {k[0]}:{k[1]} [{k[2]}]")
    for k in unexpected[:10]:
        print(f"    [误报] {k[0]}:{k[1]} [{k[2]}]")
    for k in broken_false[:10]:
        print(f"    [翻面] {k[0]}:{k[1]} [{k[2]}]")

    bad = []
    if len(units) < MIN_UNITS:
        bad.append(f"切片 {len(units)} < {MIN_UNITS}")
    if n_decided < MIN_DECIDED:
        bad.append(f"判定 {n_decided} < {MIN_DECIDED}")
    if missed:
        bad.append(f"漏报 {len(missed)} 条")
    if unexpected:
        bad.append(f"误报 {len(unexpected)} 条")
    if broken_false:
        bad.append(f"安全锚点翻面 {len(broken_false)} 条")
    ok = not bad
    print(f"\\n{'STRICT PASS ✔（真值全命中 / 零误报 / 锚点未翻面）' if ok else 'STRICT FAIL ✘ ' + '；'.join(bad)}")

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "bench": BENCH_KEY, "units": len(units), "total_units": len(units),
        "decided": n_decided, "rule_evaluations": n_decided,
        "correct": len(TRUE_ANCHORS) - len(missed),
        "fp": len(unexpected), "reverse_fn": len(missed) + len(broken_false),
        "truth_n": len(TRUE_ANCHORS),
        "missed": [list(k) for k in missed],
        "unexpected": [list(k) for k in unexpected],
        "broken_false": [list(k) for k in broken_false],
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"结果写入 {out}")
    return 0 if (ok or not args.strict) else 1


if __name__ == "__main__":
    sys.exit(main())
'''


def _bench_gen_units(repo: Path) -> list:
    """与 `cli.py scan --auto` 同口径的三语言切片。"""
    from core.slicer.web_treesitter import WebTreeSitterSlicer
    units = list(WebTreeSitterSlicer(repo).extract_entry_units(repo))
    from core.slicer.web3_slither import SoliditySlicer
    units += list(SoliditySlicer(repo).extract_entry_units(repo))
    from core.slicer.java_servlet import JavaSlicer
    units += list(JavaSlicer(repo).extract_entry_units())
    return units


def cmd_benchmark_gen(args) -> int:
    """M93：把一个野战仓库一键转成回归门禁脚本。

    自动化的是**抄写**，不是判断：生成器只把"此刻的事实"（切片单元数、
    确定性判定数、当时判 True 的锚点、几条有代表性的 False 锚点）固化下来，
    真值是否成立仍要人工核查。所以脚本的 docstring 里明写
    "锁的是相对生成时刻不漂，不是这套真值绝对正确"。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            _looks_solidity)
    from core.agents.vuln_categories import CATEGORIES
    from benchmarks.slice_cache import cached_units

    repo = Path(args.repo_path)
    if not repo.exists():
        print(f"! 仓库不存在：{repo}")
        return 2
    name = _hunt_repo_name(repo)
    bench_key = args.bench_key or re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_")
    out = Path(args.out or f"benchmarks/benchmark_{bench_key}.py")

    units = cached_units(repo, f"{bench_key}_gen",
                         lambda: _bench_gen_units(repo),
                         no_cache=getattr(args, "no_cache", False))
    sol_cats = list(_SOLIDITY_AUTO_CATS)
    web_cats = sorted(c for c in CATEGORIES if c not in sol_cats)

    def rel(fp: str) -> str:
        try:
            return Path(fp).resolve().relative_to(repo.resolve()).as_posix()
        except (ValueError, OSError):
            return Path(fp).as_posix()

    verdicts: dict[tuple[str, str, str], bool] = {}
    n_decided = 0
    for u in units:
        r = rel(u.file_path)
        cats = sol_cats if _looks_solidity(u.source_code) else web_cats
        for c in cats:
            v = rule_verdict(c, u.source_code)
            if v is None:
                continue
            n_decided += 1
            verdicts[(r, u.unit_name, c)] = v

    true_keys = sorted(k for k, v in verdicts.items() if v is True)
    # False 锚点取样：每个类目最多 3 条，总量上限 24 条 —— 全量写进去会让
    # 生成脚本变成第二个靶场，失去"锚点"的意义。
    by_cat: dict[str, list] = {}
    for k, v in sorted(verdicts.items()):
        if v is False:
            by_cat.setdefault(k[2], []).append(k)
    false_keys: list = []
    for c in sorted(by_cat):
        false_keys += by_cat[c][:3]
    false_keys = false_keys[:24]

    gen_ts = time.strftime("%Y-%m-%d %H:%M:%S")
    root_dir = Path(__file__).resolve().parent
    try:
        target_rel = repo.resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        target_rel = str(repo).replace("\\", "/")
    script = (_BENCH_TEMPLATE
              .replace("@@NAME@@", name)
              .replace("@@TARGET@@", target_rel)
              .replace("@@BENCH_KEY@@", bench_key)
              .replace("@@ROOT_HINT@@", str(root_dir).replace("\\", "/"))
              .replace("@@GEN_TS@@", gen_ts)
              .replace("@@UNIT_COUNT@@", str(len(units)))
              .replace("@@PAIRS@@", str(n_decided))
              .replace("@@N_TRUE@@", str(len(true_keys)))
              .replace("@@N_FALSE@@", str(len(false_keys)))
              .replace("@@MIN_UNITS@@", str(max(1, int(len(units) * 0.8))))
              .replace("@@MIN_DECIDED@@", str(max(1, int(n_decided * 0.8))))
              .replace("@@TRUE_ANCHORS@@",
                       "".join(f"    ({k[0]!r}, {k[1]!r}, {k[2]!r}),\n"
                               for k in true_keys))
              .replace("@@FALSE_ANCHORS@@",
                       "".join(f"    ({k[0]!r}, {k[1]!r}, {k[2]!r}),\n"
                               for k in false_keys)))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(script, encoding="utf-8")
    print(f"[benchmark-gen] {name} → {out}")
    print(f"  切片 {len(units)} 单元 / 判定 {n_decided} 对 / "
          f"True 锚点 {len(true_keys)} / False 锚点 {len(false_keys)}")
    print(f"  单元地板 {max(1, int(len(units) * 0.8))} / "
          f"判定地板 {max(1, int(n_decided * 0.8))}")
    return 0


def _matrix_probe_units() -> dict[str, list]:
    """三语言探针语料（M100）：每种语言取**两个**小靶场的切片。

    为什么两个：单库覆盖不全就会在矩阵里报出**假的缺口**（java-sec-code
    没有 crypto/hash/weakrand 样本，矩阵会显示这三类"Java 不支持"）。
    拼两个互补的库才能让 "—" 真的表示"判据缺失"而不是"语料没样本"。
    刻意不用大靶场：矩阵问的是能力有没有，不是准确率。
    """
    root = Path(__file__).resolve().parent / "reference_repos"
    out: dict[str, list] = {}
    try:
        from core.slicer.java_servlet import JavaSlicer
        units: list = []
        for name in ("java-sec-code", "Hello-Java-Sec-master"):
            p = root / name
            if p.exists():
                units += list(JavaSlicer(p).extract_entry_units())
        # M153：zip_slip 在真实业务代码上的唯一入口证据。
        # kkFileView 的解压落在 service 层（无 Controller 注解），JavaSlicer
        # 的入口切片看不到它；矩阵问的是"判据有没有"，因此单独把
        # unRar + helper 证据拼成一个单元纳入 Java 探针。
        kk_reader = (root / "kkFileView" / "server" / "src" / "main" /
                     "java" / "cn" / "keking" / "service" /
                     "CompressFileReader.java")
        if kk_reader.is_file():
            from core.models import CodeUnit, Language
            _text = kk_reader.read_text(encoding="utf-8", errors="replace")

            def _span(sig: str) -> str:
                _i = _text.index(sig)
                _j = _text.index("{", _i)
                _depth = 0
                for _k in range(_j, len(_text)):
                    if _text[_k] == "{":
                        _depth += 1
                    elif _text[_k] == "}":
                        _depth -= 1
                        if _depth == 0:
                            return _text[_i:_k + 1]
                return _text[_i:]

            try:
                _unrar = _span("public String unRar(")
                _helper = _span("private Path getFilePathInsideArchive(")
                units.append(CodeUnit(
                    file_path=str(kk_reader), language=Language.JAVA_WEB,
                    unit_name="CompressFileReader.unRar",
                    start_line=_text[:_text.index("public String unRar(")].count("\n") + 1,
                    end_line=_text[:_text.index("public String unRar(")].count("\n")
                    + _unrar.count("\n") + 1,
                    decorators_or_modifiers=[], called_symbols=[],
                    source_code=_unrar + "\n\n" + _helper,
                    own_body=_unrar))
            except ValueError:
                pass
        if units:
            out["java"] = units
    except Exception:                                        # noqa: BLE001
        pass
    try:
        from core.slicer.web_treesitter import WebTreeSitterSlicer
        units = []
        for name in ("vulpy-master", "pygoat-master"):
            p = root / name
            if p.exists():
                units += list(WebTreeSitterSlicer(p).extract_entry_units(p))
        if units:
            out["python"] = units
    except Exception:                                        # noqa: BLE001
        pass
    try:
        from core.slicer.web3_slither import SoliditySlicer
        units = []
        for name in ("DeFiVulnLabs-main", "smartbugs-curated-main"):
            p = root / name
            if p.exists():
                units += list(SoliditySlicer(p).extract_entry_units(p))
        if units:
            out["solidity"] = units
    except Exception:                                        # noqa: BLE001
        pass
    return out


# 类目 → 确定性补丁器（--fix）。没有补丁器的类目在矩阵里显示 "—"。
MATRIX_FIX_MAP: dict[str, tuple[str, ...]] = {
    "sqli": ("_fix_sqli_targets", "_fix_python_sqli", "_fix_mp_concat"),
    "xss": ("_fix_xss_targets",),
    "deserial": ("_fix_deserial_targets", "_fix_python_deserial",
                 "_fix_python_yaml"),
    "cmdi": ("_fix_python_shell",),
    "redir": ("_fix_python_redirect",),
    "cors": ("_fix_cors_config",),
    "hardcoded_secret": ("_fix_hardcoded_secret",),
    "jwt_weakness": ("_fix_jwt_weakness",),
    "reentrancy": ("_fix_solidity_reentrancy",),
    "access_control": ("_fix_solidity_onlyowner", "_fix_solidity_initiator",
                       "_fix_solidity_txorigin"),
    "arithmetic": ("_fix_solidity_arith_guard",),
    "unchecked_low_level_calls": ("_fix_solidity_unchecked_wrap",),
    # M139–M141：第 28、29、30 类
    "unsafe_reflection": ("_fix_java_unsafe_reflection",),
    "zip_slip": ("_fix_zip_slip",),
    "delegatecall_untrusted": ("_fix_solidity_delegatecall",),
    # M151：把早已就位、却漏登记的 4 个补丁器接回矩阵。
    # 矩阵的 "--fix" 列读的是这张表，不是 doctor 的名单 —— 表漏登就会
    # 在能力矩阵里显示 "—"（看起来"没有补丁器"），而 --fix 实际能跑。
    "ssti": ("_fix_java_ssti_viewname",),
    "header_injection": ("_fix_java_header_injection",),
    "mass_assignment": ("_fix_java_mass_assignment",),
    "weakrand": ("_fix_java_weakrand",),
    # M157/M158：第 31、32 类
    "unrestricted_upload": ("_fix_unrestricted_upload",),
    "signature_replay": ("_fix_solidity_ecrecover",),
    # M171/M172：第 33、34 类
    "nosqli": ("_fix_nosqli",),
    "log_injection": ("_fix_log_injection",),
    # M187/M188：第 35、36 类
    "unchecked_erc20_return": ("_fix_solidity_erc20_return",),
    "oracle_stale_price": ("_fix_solidity_oracle_stale",),
    # M203/M204：第 37、38 类
    "csrf_disabled": ("_fix_csrf_disabled",),
    "regex_dos": ("_fix_regex_dos",),
    # M219/M220：第 39、40 类
    "jndi_injection": ("_fix_java_jndi",),
    "arbitrary_file_delete": ("_fix_file_delete",),
}


def cmd_matrix(args) -> int:
    """M100：24 类 × 三语言 ×（规则 / --fix / --emit-poc / CVSS）能力矩阵。

    口径说清楚：**"✓" 表示"该语言下这个类目至少有一条真实入口被规则判出
    确定性结论（True 或 False）"**，不是"准确率 100%"。矩阵回答的是覆盖
    缺口（哪一类在哪一门语言上根本判不出来），不是质量。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    from core.agents.vuln_categories import CATEGORIES
    from core.context.cvss import compute_cvss31

    probes = _matrix_probe_units()
    if not probes:
        print("! 三语言探针语料都不可用（reference_repos 缺失）")
        return 2
    langs = ["java", "python", "solidity"]
    print("== nexus-audit 能力覆盖矩阵（规则 / --fix / --emit-poc / CVSS）==")
    print("   ✓ = 该语言下有真实入口被判出确定性结论（True/False）")
    print("   — = 覆盖缺口（该类目在该语言上一条判据都没有）")
    print()
    hdr = (f"{'类目':<26}{'Java':>6}{'Python':>8}{'Solidity':>10}"
           f"{' --fix':>8}{' --emit-poc':>12}{' CVSS':>7}")
    print(hdr)
    print("-" * len(hdr))

    gaps: list[tuple[str, str]] = []
    n_fix_total = 0
    for cat in sorted(CATEGORIES):
        cells = []
        for lang in langs:
            units = probes.get(lang) or []
            hit = 0
            for u in units:
                if rule_verdict(cat, u.source_code) is not None:
                    hit += 1
                    break
            cells.append("✓" if hit else "—")
            if not hit:
                gaps.append((cat, lang))
        fixes = MATRIX_FIX_MAP.get(cat, ())
        fix_cell = "✓" if fixes else "—"
        if fixes:
            n_fix_total += 1
        try:
            from core.models import CodeUnit, Language
            from core.sandbox.poc_synthesizer import PocSynthesizer
            _synth = PocSynthesizer()
            _probes = (
                ("OrderController", Language.JAVA_WEB,
                 "public void f(String q) { jdbc.query(q); }"),
                ("app", Language.PYTHON_WEB,
                 "def f():\n    cur.execute('select ' + x)"),
                ("Contract", Language.SOLIDITY_WEB3,
                 "function f() public { msg.sender.transfer(1); }"),
            )
            _ok = 0
            for _tgt, _lg, _body in _probes:
                _u = CodeUnit(file_path="X", language=_lg, unit_name=_tgt,
                              start_line=1, end_line=2, decorators_or_modifiers=[],
                              called_symbols=[], source_code=_body, own_body=_body)
                _art = _synth.synthesize(_u, cat)
                if _art is not None and _art.self_check_ok:
                    _ok += 1
            poc_cell = "✓" if _ok == len(_probes) else ("~" if _ok else "—")
        except Exception:                                    # noqa: BLE001
            poc_cell = "—"
        cv = compute_cvss31(cat, "x", False)
        cv_cell = "✓" if str(cv.get("vector", "")).startswith("CVSS:3.1/") else "—"
        print(f"{cat:<26}{cells[0]:>6}{cells[1]:>8}{cells[2]:>10}"
              f"{fix_cell:>8}{poc_cell:>12}{cv_cell:>7}")

    print()
    print(f"类目总数 {len(CATEGORIES)} ｜ 有确定性补丁器的类目 {n_fix_total} ｜ "
          f"MATRIX_FIX_MAP 登记的补丁器 {len(DOCTOR_PATCHERS)} 个")
    print(f"覆盖缺口（类目 × 语言）：{len(gaps)} 处")
    for cat, lang in gaps[:20]:
        print(f"    - {cat} / {lang}")
    if len(gaps) > 20:
        print(f"    …（共 {len(gaps)} 处）")
    # M233：--check 的单一事实源校验。CVSS 由 core.context.cvss 现算，
    # PoC 由 synthesize 的真实自检决定，补丁器由注册表展开 —— 三者缺一即红。
    issues: list[str] = []
    for cat, meta in CATEGORIES.items():
        if not getattr(meta, "cwe", ""):
            issues.append(f"{cat}: 缺 CWE")
        cv = compute_cvss31(cat, "x", False)
        if not str(cv.get("vector", "")).startswith("CVSS:3.1/"):
            issues.append(f"{cat}: 缺 CVSS 3.1 向量")
    ghost = sorted(set(MATRIX_FIX_MAP) - set(CATEGORIES)
                   - {"unchecked_low_level_calls"})
    if ghost:
        issues.append(f"矩阵幽灵类目: {ghost}")
    if args.json:
        print(json.dumps({
            "categories": len(CATEGORIES),
            "patchers": len(DOCTOR_PATCHERS),
            "matrix_categories": len(MATRIX_FIX_MAP),
            "gaps": len(gaps),
            "issues": issues,
        }, ensure_ascii=False))
    if args.check:
        if issues:
            print("MATRIX CHECK FAIL ✘ " + "；".join(issues))
            return 1
        print(f"MATRIX CHECK PASS ✔（{len(CATEGORIES)} 类 / "
              f"{len(DOCTOR_PATCHERS)} 补丁器 / CVSS 3.1 全覆盖）")
        return 0

    # 缺口数与门禁的互锁：写进 json 供冒烟断言"缺口不增长"
    if args.summary_json:
        Path(args.summary_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.summary_json).write_text(json.dumps({
            "categories": sorted(CATEGORIES),
            "languages": langs,
            "gaps": [{"category": c, "language": l} for c, l in gaps],
            "gap_count": len(gaps),
            "fix_map": {k: list(v) for k, v in MATRIX_FIX_MAP.items()},
            "patchers": len(DOCTOR_PATCHERS),
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"矩阵 JSON → {args.summary_json}")
    return 0


# M527：补丁器实现已迁到 `core/fixers/`；这里把全部名字合并回本模块，
# 保证 `_fix_*` / `_verify_fixes_any` / `DOCTOR_PATCHERS` 等外部引用与
# `globals().get(...)` 自检 100% 兼容（纯别名，不复制实现）。
from core import fixers as _fixers_mod

for _fix_name, _fix_value in list(vars(_fixers_mod).items()):
    if not _fix_name.startswith("__") and _fix_name not in globals():
        globals()[_fix_name] = _fix_value



def cmd_doctor(args) -> int:
    """M527：委托 `core.doctor.run_doctor`（12 段自检逻辑已迁出）。"""
    from core.doctor import run_doctor
    return run_doctor(args)





def cmd_watch(args) -> int:
    """M152：增量首杀监控入口。"""
    from core.context.watchtower import WATCH_CATEGORIES, run_watch

    cats = ([c.strip() for c in args.categories.split(",") if c.strip()]
            if args.categories else None)
    unknown = sorted(set(cats or []) - set(WATCH_CATEGORIES))
    if unknown:
        print(f"[!] 未注册类目：{unknown}")
        return 2
    payload = run_watch(
        args.repos, since=args.since, state_file=args.state_file,
        bundle_dir=args.bundle_dir, categories=cats,
        check_baseline=not args.no_baseline,
        include_existing=args.include_existing, dry_run=args.dry_run)
    for r in payload["repos"]:
        state = ("ERROR " + r["error"]) if r["error"] else (
            r["skipped"] or f"命中 {r['hits']}")
        print(f"[watch] {Path(r['repo']).name}: {state}")
    if payload["hits"]:
        print("\n增量命中：")
        for h in payload["hits"]:
            print(f"  - [{h['category']}] {h['unit']} @ {h['file']}:{h['line']}"
                  f"（{h['origin']} / {h['baseline']}）")
    print(f"\n产物 {payload['bundle_count']} 个 → {Path(args.bundle_dir)}")
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                                   encoding="utf-8")
        print(f"摘要 JSON → {args.json}")
    errors = [r for r in payload["repos"] if r["error"]]
    if errors:
        print(f"[!] {len(errors)} 个仓库未能监控")
        return 1
    return 0




def cmd_live_hunt(args) -> int:
    """M271：活水首杀流水线。"""
    from pathlib import Path as _Path
    from core.context import live_hunt
    res = live_hunt.run(
        args.repos, offline=args.offline, limit=args.limit,
        report=_Path(args.report), json_path=_Path(args.json),
        packs_dir=_Path(args.packs_dir), slug=args.slug,
        max_head_age_days=args.max_head_age_days,
        dry_run=args.dry_run)
    s = res["summary"]
    if args.dry_run:
        print(f"[live-hunt] dry-run：{s.get('total', 0)} 条（未落盘）")
    else:
        print(f"[live-hunt] 总 {s.get('total', 0)} ｜ A {s.get('board_a', 0)} ｜ "
              f"B {s.get('board_b', 0)}")
        print(f"[live-hunt] 报告 → {args.report}；JSON → {args.json}")
    return 0


def _default_events_path() -> Path:
    """M514：实盘事件流路径（单一事实源在 tools/finding_events.py）。"""
    from tools.finding_events import DEFAULT_EVENTS
    return Path(DEFAULT_EVENTS)


def _resolve_state_db(db: str | None = None) -> Path:
    """M517：状态库路径（显式 > NEXUS_STATE_DB > .state/nexus.db）。"""
    from core.context import state_store
    return Path(state_store.resolve_db_path(db))


def cmd_stats(args) -> int:
    """M519：闭环健康看板（SQLite；库不存在时用内存 sync 现算，不落盘）。

    口径：
      · 扫描轮次 = scans 行数；
      · A1/A2/A3 = findings.value_tier 分布；
      · 闭环率 = closed_with_credit / submitted（提交过才有分母）；
      · SECURITY.md 占比 = 有 SECURITY.md 的仓 / 已探测过该字段的仓。
    """
    from core.context import state_store

    db = _resolve_state_db(args.db)
    synced = False
    if db.is_file() and not args.refresh:
        conn = state_store.connect(db)
    else:
        conn = state_store.connect(in_memory=True)
        state_store.sync_from_files(cases_path=args.cases,
                                    events_path=args.events,
                                    daily_json_path=args.daily_json,
                                    conn=conn)
        synced = True
        if db.is_file() or args.refresh:
            try:
                file_conn = state_store.connect(db)
                try:
                    state_store.sync_from_files(
                        cases_path=args.cases, events_path=args.events,
                        daily_json_path=args.daily_json, conn=file_conn)
                finally:
                    file_conn.close()
            except Exception:                                  # noqa: BLE001
                pass
    summary = state_store.health_summary(conn)
    conn.close()
    # M522：披露 SLA（纯函数，读 cases.json，不写回）+ 可选维护者活性预检。
    try:
        from tools import build_case_portfolio as _portfolio
        _case_data = _portfolio.load_cases(
            Path(args.cases) if args.cases else None)
        _alerts = _portfolio.evaluate_case_sla(_case_data["cases"])
        summary["sla"] = {"alerts": _alerts,
                          "counts": _portfolio.summarize_sla(_alerts)}
    except Exception as e:                                     # noqa: BLE001
        summary["sla"] = {"alerts": [], "counts": {},
                          "error": f"{type(e).__name__}: {e}"}
    if args.activity_json:
        try:
            _activity = json.loads(
                Path(args.activity_json).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            _activity = []
            summary["liveness"] = {"alive": False, "count": 0,
                                   "error": f"{type(e).__name__}: {e}"}
        if isinstance(_activity, dict):
            _activity = (_activity.get("events")
                         or _activity.get("items") or [])
        if "liveness" not in summary:
            summary["liveness"] = _portfolio.check_maintainer_liveness(
                _activity, window_days=30)
    summary["db"] = str(db)
    summary["db_exists"] = db.is_file()
    summary["synced_in_memory"] = synced

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    c = summary["cases"]
    t = summary["tiers"]
    tgt = summary["targets"]
    print(f"[stats] 库：{db}"
          + ("（不存在，本次内存现算）" if synced and not db.is_file() else ""))
    print(f"  扫描轮次：{summary['scan_runs']}")
    print(f"  价值分档：A1 {t['A1']} ｜ A2 {t['A2']} ｜ A3 {t['A3']}")
    print(f"  交单：{c['total']} 单 ｜ 已提交 {c['submitted']} ｜ "
          f"已致谢 {c['closed_with_credit']} ｜ "
          f"闭环率 {c['closure_rate'] * 100:.1f}%")
    print("  状态：" + ("、".join(f"{k}={v}" for k, v in
                                  sorted(c["by_status"].items())) or "—"))
    print("  渠道：" + ("、".join(f"{k}={v}" for k, v in
                                  sorted(c["by_channel"].items())) or "—"))
    print(f"  SECURITY.md：{tgt['with_security_md']}/{tgt['security_md_known']} 仓"
          f"（{tgt['security_md_ratio'] * 100:.1f}%）")
    _sla = summary.get("sla") or {}
    _sc = _sla.get("counts") or {}
    if _sc:
        print(f"  披露 SLA：T+30 {_sc.get('T+30', 0)} ｜ T+14 "
              f"{_sc.get('T+14', 0)} ｜ T+7 {_sc.get('T+7', 0)} ｜ "
              f"在轨 {_sc.get('on_track', 0)}")
        _overdue = [a for a in (_sla.get("alerts") or [])
                    if a.get("stage") not in (None, "", "none",
                                              "unscheduled")]
        if _overdue:
            print("  待跟进：" + "、".join(
                f"{a['case_id']}(T+{a['days']}d)" for a in _overdue[:6]))
    if "liveness" in summary:
        _lv = summary["liveness"]
        print(f"  维护者活性（近 30 天）："
              f"{'活跃' if _lv.get('alive') else '无真人活动'} "
              f"｜ {_lv.get('count', 0)} 条"
              + (f" ｜ 最近 {_lv.get('last_at')}" if _lv.get("last_at") else ""))
    return 0


def cmd_scout_ghsa(args) -> int:
    """M522：周度 GHSA 靶向选仓（近 N 天有已复核披露的目标生态仓）。"""
    from core.context import target_scout

    fetch_fn = None
    if args.advisories_json:
        try:
            payload = json.loads(Path(args.advisories_json).read_text(
                encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"[scout-ghsa] 读不到 --advisories-json: {e}", file=sys.stderr)
            return 2
        items = payload.get("items") if isinstance(payload, dict) else payload
        items = [x for x in (items or []) if isinstance(x, dict)]

        def fetch_fn(*, url, page):          # noqa: ARG001
            return {"ok": True,
                    "items": items if int(page) == 1 else [],
                    "error": ""}

    db_path = None if args.no_db else _resolve_state_db(args.db)
    res = target_scout.scout_ghsa_targets(
        days=args.days, per_page=args.per_page, max_pages=args.max_pages,
        max_http_requests=args.max_requests, fetch_fn=fetch_fn,
        db_path=db_path, out=args.out)
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(res, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    if not res.get("ok"):
        if res.get("reason") == "network_disabled":
            print("[scout-ghsa] 网络被禁用（NEXUS_NO_NETWORK=1）；"
                  "可用 --advisories-json 离线回放", file=sys.stderr)
            return 3
        print(f"[scout-ghsa] 未选出目标（fetched={res.get('fetched', 0)}）"
              + (f"：{res.get('error')}" if res.get("error") else ""),
              file=sys.stderr)
        return 1
    dropped = res.get("dropped") or {}
    print(f"[scout-ghsa] 近 {res['window_days']} 天已复核披露 → "
          f"{len(res['targets'])} 个目标仓（请求 {res['http_requests']} 次）")
    print("  过滤：撤稿 {withdrawn} ｜ 未复核 {unreviewed} ｜ 超期 {stale} ｜ "
          "归档 {archived} ｜ 非目标生态 {ecosystem} ｜ 无仓 {no_repo}".format(
              **{k: dropped.get(k, 0) for k in
                 ("withdrawn", "unreviewed", "stale", "archived",
                  "ecosystem", "no_repo")}))
    for item in res["targets"][:8]:
        print(f"  - {item['slug']} ｜ {'/'.join(item['languages'])} ｜ "
              f"GHSA×{item['ghsa_count']} ｜ 就绪度 "
              f"{item['closure_readiness']}")
    print(f"  输出：{args.out or '（默认 .cache/scout_meta/ghsa_targets.json）'}"
          f" ｜ 入库 {res.get('db_written', 0)} 行")
    return 0


def cmd_daily_hunt(args) -> int:
    """M285-M288：每日自动巡猎（scout → 只扫新提交 → 只报新根因）。"""
    from pathlib import Path as _Path
    from core.context import daily_hunt
    from core.text_utils import ensure_utf8_stdio
    ensure_utf8_stdio()
    langs = [x.strip() for x in (args.languages or "").split(",") if x.strip()]
    from core.context import cve_dedup as _cd318
    _cd318.set_refresh_advisories(getattr(args, "refresh_advisories", False))
    res = daily_hunt.run(
        languages=langs or ["java", "python", "solidity"],
        days=args.days, limit=args.limit, min_stars=args.min_stars,
        max_stars=args.max_stars, max_roots=args.max_roots,
        state_path=_Path(args.state) if args.state else None,
        report=_Path(args.report) if args.report else None,
        json_path=_Path(args.json) if args.json else None,
        packs_dir=_Path(args.packs_dir) if args.packs_dir else None,
        evict_cache=args.evict_cache, offline=args.offline,
        dedup_online=not args.offline_dedup, dry_run=args.dry_run,
        max_head_age_days=args.max_head_age_days,
        repo_timeout=args.repo_timeout, cooldown_days=args.cooldown_days,
        min_units=args.min_units,
        # M514：每日巡猎是"实盘"入口 —— 显式落事件流（A 板新记录 / 状态变更）。
        events_path=_default_events_path(),
        # M517：实盘入口同时双写 SQLite 状态库（失败不阻断报告与账本）。
        db_path=_resolve_state_db(getattr(args, "db", None)),
        repos=([s.strip() for s in (args.repos or "").split(",") if s.strip()]
               or None))
    d = res["daily"]
    tag = "（dry-run，未落盘）" if res.get("dry_run") else ""
    # M467：候选数与已处理数分开报 —— 11-22 实盘日志是"候选 18 ｜ 实扫 6 ｜
    # 跳过 8"，三个分项加起来只有 14，差额是缺 slug 被静默丢弃的候选。
    print(f"[daily-hunt]{tag} 候选 {d['candidates']}（已处理 "
          f"{d.get('processed', d['scanned'] + d['skipped'] + d['failed'])}）"
          f" ｜ 实扫 {d['scanned']} ｜ "
          f"跳过 {d['skipped']} ｜ 失败 {d['failed']}")
    print(f"[daily-hunt] 新增根因 {d['new_roots']} ｜ 板块 A {d['board_a']} ｜ "
          f"拦截进 B {d['blocked']} ｜ 即扫即焚 {len(d['evicted'])} 个")
    print(f"[daily-hunt] 冷却期免克隆 {d.get('cooldown_skipped', 0)} 个"
          f"（--cooldown-days {d.get('cooldown_days', 0)}）")
    if not res.get("dry_run"):
        print(f"[daily-hunt] 报告 → {res['report']}；JSON → {res['json']}；"
              f"账本 → {res['state_path']}")
    # 可选飞书推送：级别按板块 A 命中判定，失败静默降级，不影响退出码与输出。
    _notify_daily_hunt(
        res,
        no_notify=getattr(args, "no_notify", False),
        dry_run=bool(res.get("dry_run")),
    )
    return 0 if res.get("ok") else 1


def cmd_org_hunt(args) -> int:
    """M347：组织矿脉深扫。"""
    from pathlib import Path as _Path
    from core.context import org_hunt
    from core.text_utils import ensure_utf8_stdio
    ensure_utf8_stdio()
    orgs = [x.strip() for x in (args.orgs or "").split(",") if x.strip()]
    langs = [x.strip() for x in (args.languages or "").split(",") if x.strip()]
    res = org_hunt.run(
        orgs=orgs, languages=langs, max_roots=args.max_roots,
        min_units=args.min_units, limit=args.limit,
        report=_Path(args.report), json_path=_Path(args.json),
        packs_dir=_Path(args.packs_dir), offline=args.offline,
        dedup_online=not args.offline_dedup,
        evict_cache=args.evict_cache, repo_timeout=args.repo_timeout)
    if not res.get("ok"):
        print(f"[org-hunt] 失败：{res.get('error') or 'no repos'}")
        return 1
    print(f"[org-hunt] 组织 {len(orgs)} ｜ 业务仓 {len(res['repos'])} ｜ "
          f"实扫 {res['scanned']} ｜ 根因 {res['new_roots']} ｜ "
          f"A {res['board_a']}")
    print(f"[org-hunt] 报告 → {res['report']}；JSON → {res['json']}")
    return 0


def cmd_cve_submit(args) -> int:
    """M356：MITRE CVE form API 直投。"""
    from core.context import mitre_cna as mc
    from core.text_utils import ensure_utf8_stdio
    ensure_utf8_stdio()
    if args.list_targets:
        for key, spec in mc.CNA_TARGETS.items():
            print(f"{key:18s} {spec['repo']:38s} {spec['cwe']:8s} "
                  f"CVSS {spec['cvss']}")
        return 0
    token = args.token or ""
    info = None
    if token:
        try:
            info = mc.parse_login_blob(token)
        except mc.MitreCveError as exc:
            print(f"[cve-submit] token 解析失败：{exc}")
            return 2
        print(f"[cve-submit] token: {info['email'] or '?'} | "
              f"sid={info['sid'][:8]} | remaining={info['remaining_sec']}s")
        if info["expired"]:
            print("[cve-submit] token 已过期（8 分钟窗口），请重新登录复制新的 login success 行")
            if args.reserve_and_submit or args.submit:
                return 2
    if args.status:
        client = mc.CveFormClient(
            token=(info or {}).get("access_token", ""),
            email=(args.email or (info or {}).get("email", "")),
            org=(info or {}).get("org", ""))
        try:
            res = client.status(args.status)
        except mc.MitreCveError as exc:
            print(f"[cve-submit] 查询失败：{exc}")
            return 1
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if not args.target:
        print("[cve-submit] 需要 --target，或 --status，或 --list")
        return 2
    spec = mc.CNA_TARGETS.get(args.target)
    if not spec:
        print(f"[cve-submit] 未知标的：{args.target}")
        return 2
    can_id = args.can or spec.get("can_id") or "CAN-2026-0000001"
    record = mc.build_cna_record(
        spec, can_id,
        requester_id=(info or {}).get("sub", ""),
        org=(info or {}).get("org", ""),
        org_id="")
    errors = mc.validate_cna_record(record)
    if errors:
        print("[cve-submit] 本地校验失败：")
        for _e in errors:
            print("  - " + _e)
        return 1
    if args.dry_run or (not args.reserve_and_submit and not args.submit):
        text = json.dumps(record, ensure_ascii=False, indent=2)
        print(text)
        if args.json:
            Path(args.json).write_text(text + chr(10), encoding="utf-8")
            print(f"[cve-submit] 已写入 {args.json}")
        return 0
    if not info or info.get("expired"):
        print("[cve-submit] 需要有效的 8 分钟 token")
        return 2
    client = mc.CveFormClient(
        token=info["access_token"], email=(args.email or info["email"]),
        org=info.get("org", ""))
    try:
        _org_id = ""
        try:
            _oi = client.org_info()
            _org_id = str(_oi.get("UUID") or _oi.get("uuid") or "")
        except mc.MitreCveError:
            _org_id = ""
        if args.reserve_and_submit:
            can_id = client.reserve_can(args.year or 0 or None)
            print(f"[cve-submit] 已预留 {can_id}")
        record = mc.build_cna_record(
            spec, can_id, requester_id=info.get("sub", ""),
            org=info.get("org", ""), org_id=_org_id)
        res = client.submit_record(can_id, record)
        out = {"can_id": can_id, "target": args.target,
               "response": res, "record": record}
        path = client.save(can_id, out)
        print(json.dumps({"ok": True, "can_id": can_id, "saved": str(path),
                          "response": res}, ensure_ascii=False, indent=2))
        return 0
    except mc.MitreCveError as exc:
        print(f"[cve-submit] 提交失败：{exc}")
        return 1


def cmd_client_audit(args) -> int:
    """M274/M290：客户离线交付五件套 / 售前预览单。"""
    import zipfile
    from pathlib import Path as _Path
    from core.reporting.client_deliverable import build
    from core.text_utils import ensure_utf8_stdio
    ensure_utf8_stdio()
    target = _Path(args.target).resolve()
    if not target.exists():
        print(f"[!] 目标不存在：{target}")
        return 2
    if target.suffix.lower() == ".zip":
        dest = _Path(__file__).resolve().parent / ".cache" / "client_extract" / target.stem
        dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(target) as zf:
            for m in zf.infolist():
                out = (dest / m.filename).resolve()
                if not str(out).startswith(str(dest.resolve())):
                    raise ValueError(f"zip 路径逃逸：{m.filename}")
                if m.is_dir():
                    out.mkdir(parents=True, exist_ok=True)
                else:
                    out.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(m) as src, open(out, "wb") as dst:
                        dst.write(src.read())
        target = dest
    if target.is_file():
        # 单文件：先落到临时工程目录，仍走同一套离线交付
        work = _Path(__file__).resolve().parent / ".cache" / "client_single" / target.stem
        work.mkdir(parents=True, exist_ok=True)
        dst = work / target.name
        dst.write_bytes(target.read_bytes())
        target = work
    outdir = _Path(args.outdir) if args.outdir else (
        _Path(__file__).resolve().parent / "benchmarks" / "results" /
        "client_deliverables" / (args.project_name or target.name))
    baseline = _Path(args.baseline_report) if args.baseline_report else None
    manifest = build(target, outdir, args.project_name or target.name, baseline,
                     presale=bool(getattr(args, "presale_preview", False)))
    print(f"[client-audit] {manifest['root_causes']} 根因 / "
          f"{manifest['patches']} 补丁 / LOC {manifest['loc']['lines']:,}")
    if manifest.get("presale"):
        print(f"[client-audit] 售前预览单 → {outdir}")
    else:
        print(f"[client-audit] 五件套 → {outdir}")
    return 0


def cmd_export_packs(args) -> int:
    """M234：Top-10 交单包生成 + INDEX.md。"""
    import subprocess
    script = Path(__file__).resolve().parent / "benchmarks" / "first_blood_packs.py"
    cmd = [sys.executable, str(script)]
    if args.check:
        cmd.append("--check")
    rc = subprocess.run(cmd, cwd=Path(__file__).resolve().parent).returncode
    if rc != 0:
        return rc
    out = Path(__file__).resolve().parent / "benchmarks" / "results" / "first_blood_packs"
    packs = sorted(d for d in out.iterdir() if d.is_dir()) if out.exists() else []
    sel_path = out / "SELECTION.json"
    sel = {}
    if sel_path.is_file():
        try:
            sel = {t.get("pack"): t for t in json.loads(
                sel_path.read_text(encoding="utf-8")).get("targets", [])}
        except Exception:                                    # noqa: BLE001
            sel = {}
    packs.sort(key=lambda d: sel.get(d.name, {}).get("rank", 999))
    lines = [f"# Top-10 候选交单包（nexus-audit v1.3.3 · 非教学仓严选；"
             f"{len(packs)} 条通过补丁自检）", "",
             "> M259：剔除教学仓与纯 CORS，同函数多规则合并，每仓最多 2 条；"
             "补丁自检 True -> False 才入包。目标 Top-10，实测不足时**不拿"
             "未验证补丁凑数**，缺额如实标注。", "",
             "| # | 包 | 角色 | 来源 | 类目 | CVSS | 四件套 |",
             "|---|---|---|---|---|---|---|"]
    for i, d in enumerate(packs, 1):
        need = ("ADVISORY.md", "fix.patch", "SUBMISSION_CHECKLIST.md")
        ok = all((d / f).is_file() for f in need)
        t = sel.get(d.name, {})
        lines.append(f"| {i} | {d.name} | {t.get('repo_role', '—')} | "
                     f"{t.get('origin', 'UNVERIFIED')} | "
                     f"{t.get('category', '—')} | {t.get('cvss', '—')} | "
                     f"{'✔' if ok else '✘'} |")
    (out / "INDEX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[export-packs] {len(packs)} 包 → {out / 'INDEX.md'}")
    return 0


def cmd_ci_init(args) -> int:
    """M235：生成 CI / 定时挂机配置（命令参数与 cli.py 严格一致）。"""
    root = Path(args.out).resolve()
    targets = [args.target] if args.target else ["github", "gitlab", "watchtower"]
    gh = root / ".github" / "workflows" / "nexus-audit.yml"
    gl = root / ".gitlab-ci.yml"
    wt = root / "watchtower.cron"
    text_gh = """name: nexus-audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.14'
      - run: pip install -r requirements.txt
      - run: python cli.py scan . --auto --offline --sarif nexus.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: nexus.sarif
"""
    text_gl = """stages: [audit]
nexus-audit:
  image: python:3.14
  stage: audit
  script:
    - pip install -r requirements.txt
    - python cli.py scan . --auto --offline --sarif nexus.sarif
  artifacts:
    paths: [nexus.sarif]
    expire_in: 7 days
"""
    text_wt = """# M235：每日 02:00 增量首杀（只报新引入的规则层 P0）
0 2 * * * cd /path/to/nexus-audit && python cli.py watch /path/to/target-repo --bundle-dir watch_bundles --state-file .watch_state.json
"""
    n = 0
    for t in targets:
        if t == "github":
            gh.parent.mkdir(parents=True, exist_ok=True)
            gh.write_text(text_gh, encoding="utf-8"); n += 1
            print(f"[ci-init] GitHub Actions → {gh}")
        elif t == "gitlab":
            gl.write_text(text_gl, encoding="utf-8"); n += 1
            print(f"[ci-init] GitLab CI → {gl}")
        else:
            wt.write_text(text_wt, encoding="utf-8"); n += 1
            print(f"[ci-init] Watchtower cron → {wt}")
    print(f"[ci-init] 生成 {n} 个配置")
    return 0


def cmd_verify_finding(args) -> int:
    """M514/M521：双态负对照验证（手动两棵树 / worktree 自动模式）。

    `TwoStateVerifier` 的结论只有一档可信：pre_patch 必须 FAIL、post_patch
    必须 PASS（`verified`）。其余状态一律不是实证 —— 非 A1 直接
    `skipped_non_a1`，缺 post 树 `unverified_single_state`，假桩同样单态。

    两种互斥模式：
      · 手动：`--pre-dir` + `--post-dir`（调用方自己准备两棵树）；
      · 自动：`--repo` + `--patch`（WorktreeRunner 切两棵树、打补丁、清理）。

    退出码：0 = verified；1 = 未通过（含门控跳过）；2 = 用法/环境错误。
    """
    from core.sandbox.web_docker_verifier import (
        DEFAULT_TEST_FILE, TwoStateVerifier, finding_key_for,
    )

    record: dict = {}
    if args.record:
        try:
            record = json.loads(Path(args.record).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"[verify-finding] 读不到 --record: {e}", file=sys.stderr)
            return 2
        if not isinstance(record, dict):
            print("[verify-finding] --record 必须是 JSON 对象", file=sys.stderr)
            return 2
    if args.status:
        record["status"] = args.status

    key = (str(getattr(args, "finding_key", "") or "").strip()
           or finding_key_for(record))
    if not key:
        print("[verify-finding] 缺 --finding-key（且 --record 里推不出来）",
              file=sys.stderr)
        return 2

    auto = bool(args.repo)
    manual = bool(args.pre_dir or args.post_dir)
    if auto and manual:
        print("[verify-finding] --repo/--patch 与 --pre-dir/--post-dir 互斥",
              file=sys.stderr)
        return 2
    if auto and not args.patch:
        print("[verify-finding] 自动模式必须给 --patch <diff>", file=sys.stderr)
        return 2
    if not auto and not args.pre_dir:
        print("[verify-finding] 缺 --pre-dir（或改用 --repo + --patch）",
              file=sys.stderr)
        return 2

    events_path = Path(args.events) if args.events else None
    evidence_dir = Path(args.evidence_dir) if args.evidence_dir else None
    db_path = None if args.no_db else _resolve_state_db(args.db)
    if args.test_command:
        import shlex
        # posix=True 才剥引号：posix=False（Windows 默认）会把 `"C:\...\python.exe"`
        # 的引号原样留在 token 里，execve 找不到可执行文件 → env_error。
        cmd = shlex.split(args.test_command, posix=True)
    else:
        cmd = None

    if auto:
        from core.sandbox.worktree_runner import WorktreeRunner
        runner = WorktreeRunner(evidence_dir=evidence_dir,
                                events_path=events_path, db_path=db_path,
                                timeout=int(args.timeout))
        wr = runner.run(
            repo_dir=args.repo, patch_file=args.patch, finding_key=key,
            value_tier=args.tier, test_file=args.test_file or DEFAULT_TEST_FILE,
            test_command=cmd, ref=args.ref or "HEAD", record=record,
            force_tier=bool(args.force_tier), timeout=int(args.timeout))
        payload = wr.to_dict()
        if args.json:
            out = Path(args.json)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                           encoding="utf-8")
        print(f"[verify-finding] worktree: {key} → "
              f"{wr.verification_status}（verified={wr.verified}）")
        print(f"  patch_apply_ok={wr.patch_apply_ok} "
              f"cleanup_ok={wr.cleanup_ok} "
              f"worktrees={wr.worktrees_before}→{wr.worktrees_after}"
              + (f" reason={wr.reason}" if wr.reason else ""))
        return 0 if wr.verified else 1

    patch_diff = ""
    if args.patch:
        try:
            patch_diff = Path(args.patch).read_text(encoding="utf-8")
        except OSError as e:
            print(f"[verify-finding] 读不到 --patch: {e}", file=sys.stderr)
            return 2

    verifier = TwoStateVerifier(evidence_dir=evidence_dir,
                                events_path=events_path,
                                db_path=db_path)
    result = verifier.verify(
        finding_key=key,
        pre_patch_dir=args.pre_dir,
        post_patch_dir=args.post_dir,
        test_file=args.test_file or DEFAULT_TEST_FILE,
        test_command=cmd,
        value_tier=args.tier,
        record=record,
        force_tier=bool(args.force_tier),
        patch_diff=patch_diff,
    )
    payload = {
        "finding_key": result.finding_key,
        "value_tier": result.value_tier,
        "verification_status": result.verification_status,
        "verified": bool(result.verified),
        "pre_patch": result.pre_patch,
        "post_patch": result.post_patch,
        "pre_patch_exit_code": result.pre_patch_exit_code,
        "post_patch_exit_code": result.post_patch_exit_code,
        "stub_detected": bool(result.stub_detected),
        "patch_diff_sha256": result.patch_diff_sha256,
        "evidence_path": str(result.evidence_path or ""),
        "reason": result.reason,
        "duration_ms": result.duration_ms,
    }
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(f"[verify-finding] {key} → {result.verification_status}"
          f"（verified={bool(result.verified)} / tier={result.value_tier}）")
    print(f"  pre_patch={result.pre_patch}·{result.pre_patch_exit_code} "
          f"post_patch={result.post_patch}·{result.post_patch_exit_code}"
          f" reason={result.reason or '—'}")
    if payload["evidence_path"]:
        print(f"  证据：{payload['evidence_path']}")
    return 0 if result.verified else 1


def cmd_case_update(args) -> int:
    """M514：人工更新交单台账（cases.json）+ 事件流 + 资产索引原子刷新。

    一次动作三处同步，避免"JSON 改了、索引没刷新、事件没记"的三方漂移：
      ① `cve_submission_kit/cases.json`（临时文件 + os.replace 原子写）；
      ② `finding_events.jsonl` 追加 `actor="human"`；
      ③ `docs/CASE_PORTFOLIO.md` 重新生成（`--no-portfolio` 可跳过）。
    """
    from tools import finding_events

    cases_path = Path(args.cases) if args.cases else (
        ROOT / "cve_submission_kit" / "cases.json")
    portfolio_path = Path(args.portfolio) if args.portfolio else (
        ROOT / "docs" / "CASE_PORTFOLIO.md")
    events_path = Path(args.events) if args.events else None
    try:
        data = json.loads(cases_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"[case-update] 读不到 {cases_path}: {e}", file=sys.stderr)
        return 2
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list):
        print("[case-update] cases.json 缺少 cases 数组", file=sys.stderr)
        return 2
    target = next((c for c in cases
                   if isinstance(c, dict)
                   and str(c.get("case_id") or "") == args.case_id), None)
    if target is None:
        print(f"[case-update] 找不到 case_id={args.case_id!r}", file=sys.stderr)
        return 2

    old_status = str(target.get("status") or "")
    changed: list[str] = []
    if args.status:
        if args.status != old_status:
            target["status"] = args.status
            changed.append(f"status {old_status}→{args.status}")
        else:
            target["status"] = args.status
    if args.external_id is not None:
        target["external_id"] = str(args.external_id)
        changed.append("external_id")
    if args.credit:
        target["closed_with_credit"] = True
        changed.append("closed_with_credit=true")
    if args.followup:
        target["last_followup_at"] = args.followup
        changed.append("last_followup_at")
    new_status = str(target.get("status") or old_status or "pending_review")
    data["updated_at"] = str(args.today or time.strftime("%Y-%m-%d"))

    tmp = cases_path.with_name(cases_path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    os.replace(tmp, cases_path)

    note = str(args.note or "")
    if changed:
        note = (note + "；" if note else "") + "变更：" + "，".join(changed)
    try:
        finding_events.append_event(
            f"case:{args.case_id}", old_status or "new", new_status,
            actor="human", note=note, path=events_path)
    except (ValueError, OSError) as e:
        print(f"[case-update] 事件写入失败（台账已更新）: {e}",
              file=sys.stderr)
        return 1

    if not args.no_portfolio:
        from tools import build_case_portfolio
        rc = build_case_portfolio.main([
            "--cases", str(cases_path), "--out", str(portfolio_path)])
        if rc != 0:
            print("[case-update] 资产索引刷新失败", file=sys.stderr)
            return rc

    # M517：可选双写 SQLite（与 cases.json 同一事实；失败不阻断台账更新）。
    db_written = False
    if not args.no_db:
        from core.context import state_store
        db_written = state_store.save_case(
            _resolve_state_db(args.db), target)

    print(f"[case-update] {args.case_id}: {old_status or 'new'} → {new_status}"
          f"（{len(changed)} 项变更）"
          + ("｜ 已双写状态库" if db_written else ""))
    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"case_id": args.case_id,
                                   "from_status": old_status,
                                   "to_status": new_status,
                                   "changed": changed},
                                  ensure_ascii=False, indent=2),
                       encoding="utf-8")
    return 0


def main():
    from core.text_utils import ensure_utf8_stdio
    ensure_utf8_stdio()
    load_dotenv(Path(__file__).resolve().parent / ".env")
    parser = argparse.ArgumentParser(prog="nexus-audit", description="AI 自动化漏洞挖掘审计框架")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor", help="依赖/规则注册表/缓存指纹/补丁器就位自检（只读）")
    p_scan = sub.add_parser("scan", help="全量扫描目标仓库 / 单文件 / 片段")
    p_scan.add_argument("repo_path", nargs="?", default=None)
    p_scan.add_argument("--snippet", default=None, metavar="FILE",
                        help="M273：单文件直扫（不依赖完整工程）")
    p_scan.add_argument("--stdin", action="store_true",
                        help="M273：从 stdin 读取代码片段")
    p_scan.add_argument("--lang", default=None,
                        choices=["java", "python", "solidity"],
                        help="片段语言（默认按扩展名推断）")
    p_scan.add_argument("--offline", action="store_true", help="离线演示模式（不调用 LLM API）")
    p_scan.add_argument("--web3", action="store_true", help="Web3 赛道（Solidity 精度/逻辑缺陷检测）")
    p_scan.add_argument("--java", action="store_true", help="Java 赛道（Servlet/Spring 入口切片）")
    p_scan.add_argument("--categories", default=None,
                        help="Java 赛道指定漏洞类目，逗号分隔（默认全部 11 类）")
    p_scan.add_argument("--model", default=None, help="指定模型名（跳过免费模型探测）")
    p_scan.add_argument("--concurrency", type=int, default=6, help="LLM 并发数")
    p_scan.add_argument("--no-skeptic", action="store_true",
                        help="跳过反方挑刺复核（仅影响模型命中，规则命中不受影响）")
    p_scan.add_argument("--github-comment", dest="github_comment", action="store_true",
                        help="输出 GitHub Actions 行级 annotation + 写入 $GITHUB_STEP_SUMMARY")
    p_scan.add_argument("--output", default=None, help="报告输出路径")
    p_scan.add_argument("--graph", action="store_true",
                        help="M49：报告中内嵌 Mermaid 污点传播路径图"
                             "（入口 → Hop → Sink 行号）")
    p_scan.add_argument("--emit-poc", "--synth-poc", dest="emit_poc",
                        default=None, metavar="DIR",
                        help="M45：把规则层确定性 True 命中合成为可运行 PoC "
                             "骨架（Solidity .t.sol / Python pytest / Java MockMvc）"
                             "并落盘到 DIR（--synth-poc 是同一开关的别名）")
    p_scan.add_argument("--sarif", default=None, metavar="OUT.sarif",
                        help="将命中结果导出为 SARIF v2.1.0（GitHub Code Scanning 格式）")
    p_scan.add_argument("--gitlab-sast", dest="gitlab_sast", default=None,
                        metavar="gl-sast-report.json",
                        help="M127：导出 GitLab SAST v15 报告"
                             "（GitLab Ultimate / 极狐安全面板格式）")
    p_scan.add_argument("--html", default=None, metavar="OUT.html",
                        help="M57：产出零外部依赖的单文件交互式 HTML 报告")
    p_scan.add_argument("--summary-json", default=None, metavar="OUT.json",
                        help="M66：输出机器可读的狩猎漏斗统计（Hunt Dossier）")
    p_scan.add_argument("--advisory-dir", default=None, metavar="DIR",
                        help="M77：按独立根因导出 GitHub Security Advisory 草稿")
    p_scan.add_argument("--baseline", default=None, metavar="PREV.sarif",
                        help="M84：抑制基线中的存量根因，只报本次净增 P0")
    p_scan.add_argument("--no-llm-cache", dest="no_llm_cache", action="store_true",
                        help="M59：禁用大模型响应磁盘缓存（默认开）")
    p_scan.add_argument("--auto", action="store_true",
                        help="M58 野战模式：全类目规则普查 + Sink 门控漏斗，"
                             "无需人工指定类目")
    p_scan.add_argument("--fix", action="store_true",
                        help="M61：野战组合 —— 对 P0 实锤跑确定性补丁自检"
                             "（报告写入 fix_report_auto.md）")
    p_scan.add_argument("--python", default=None, help="PoC 执行使用的 Python 解释器")
    p_pr = sub.add_parser("pr-scan", help="PR 增量扫描（仅 git diff 影响的调用链）")
    p_pr.add_argument("--base", default="origin/main", help="diff 基线，如 origin/main 或 HEAD~1")
    p_pr.add_argument("--repo", default=".", help="仓库根目录（默认当前目录）")
    p_pr.add_argument("--language", default="auto", choices=["auto", "java", "python"],
                      help="目标语言；auto 时先试 Java 再试 Python")
    p_pr.add_argument("--categories", default=None,
                      help="漏洞类目，逗号分隔（默认 OWASP 11 类）")
    p_pr.add_argument("--model", default=None, help="指定模型名")
    p_pr.add_argument("--concurrency", type=int, default=4, help="LLM 并发数")
    p_pr.add_argument("--offline", action="store_true", help="离线模式（不调用 LLM）")
    p_pr.add_argument("--github-comment", dest="github_comment", action="store_true",
                      help="输出 GitHub Actions 行级 annotation + 写入 $GITHUB_STEP_SUMMARY")
    p_pr.add_argument("--dry-run", action="store_true",
                      help="只列出受影响路由，不做审计")
    p_pr.add_argument("--gh-comments", dest="gh_comments", default=None,
                      metavar="OUT.json",
                      help="M112：导出 GitHub PR 行级 review 载荷（path/line/body，"
                           "带 ```suggestion 一键采纳补丁）")
    p_pr.add_argument("--fix", action="store_true",
                      help="对规则层确定性命中（sqli/xss 模板/deserial fastjson 版本）"
                           "生成补丁并重跑规则自检（写 fix_report.md，不改仓库文件）")
    p_pr.add_argument("--sarif", default=None, metavar="OUT.sarif",
                      help="将命中结果导出为 SARIF v2.1.0（GitHub Code Scanning 格式）")
    p_pr.add_argument("--baseline", default=None, metavar="PREV.sarif",
                      help="M84：抑制基线中的存量根因（透传到增量扫描）")
    p_pr.add_argument("--no-llm-cache", dest="no_llm_cache", action="store_true",
                      help="M59：禁用大模型响应磁盘缓存（默认开）")
    p_pr.add_argument("--html", default=None, metavar="OUT.html",
                      help="M57：产出零外部依赖的单文件交互式 HTML 报告")
    p_pr.add_argument("--output", default=None, help="报告输出路径")
    p_pr.add_argument("--graph", action="store_true",
                      help="M49：报告中内嵌 Mermaid 污点传播路径图")
    p_hunt = sub.add_parser(
        "hunt", help="M91：多仓批量野战 + Portfolio 总览大屏 + 披露草稿")
    p_hunt.add_argument("repos", nargs="+", metavar="REPO",
                        help="一个或多个仓库/子目录路径")
    p_hunt.add_argument("--outdir", default="hunt_results",
                        help="每仓产物的落盘根目录（默认 hunt_results/）")
    p_hunt.add_argument("--html", default=None, metavar="OUT.html",
                        help="跨仓 Portfolio 单文件大屏")
    p_hunt.add_argument("--summary-json", default=None, metavar="OUT.json",
                        help="跨仓汇总 JSON")
    p_hunt.add_argument("--advisory-dir", default=None, metavar="DIR",
                        help="GHSA 披露草稿目录（每仓一个子目录）")
    p_hunt.add_argument("--emit-poc", default=None, metavar="DIR",
                        help="为每仓 P0 合成 PoC 脚本目录")
    p_hunt.add_argument("--fix", action="store_true",
                        help="对每仓 P0 跑确定性补丁自检（--fix）")
    p_hunt.add_argument("--jobs", type=int, default=1,
                        help="并发仓数（≥2 启用并发，默认顺序）")
    p_gen = sub.add_parser(
        "benchmark-gen", help="M93：把野战仓库一键转成回归门禁脚本")
    p_gen.add_argument("repo_path")
    p_gen.add_argument("--out", default=None, metavar="OUT.py",
                       help="生成的脚本路径（默认 benchmarks/benchmark_<name>.py）")
    p_gen.add_argument("--bench-key", default=None,
                       help="urn：结果 json 与切片缓存键（默认由目录名派生）")
    p_gen.add_argument("--no-cache", action="store_true", help="禁用切片温缓存")
    p_matrix = sub.add_parser(
        "matrix", help="M100：24 类 × 三语言 ×（规则/--fix/PoC/CVSS）能力矩阵")
    p_matrix.add_argument("--summary-json", default=None, metavar="OUT.json",
                          help="矩阵 JSON（供冒烟断言缺口不增长）")
    p_matrix.add_argument("--check", action="store_true",
                          help="M233：校验 40 类规则 CVSS/PoC/补丁器全覆盖，exit 0/1")
    p_matrix.add_argument("--json", action="store_true",
                          help="M233：stdout 追加机器可读 JSON 摘要")
    p_live = sub.add_parser("live-hunt",
                            help="M271：活水首杀（HEAD 存活 + CVE 查重 + 大盘）")
    p_live.add_argument("repos", nargs="+", metavar="REPO",
                        help="owner/repo 或本地路径")
    p_live.add_argument("--offline", action="store_true",
                        help="不联网/不 clone；只能产出 UNKNOWN 或本地种子重复")
    p_live.add_argument("--limit", type=int, default=0,
                        help="每仓最多复核多少条根因")
    p_live.add_argument("--max-head-age-days", type=int, default=180,
                        help="HEAD 提交超过该天数即判 STALE_REPO（默认 180）")
    p_live.add_argument("--report", default="LIVE_HUNT_REPORT.md")
    p_live.add_argument("--json", default="benchmarks/results/live_hunt.json")
    p_live.add_argument("--packs-dir", default="benchmarks/results/live_hunt_packs")
    p_live.add_argument("--slug", default=None, help="显式 owner/repo")
    p_live.add_argument("--dry-run", action="store_true")
    p_daily = sub.add_parser(
        "daily-hunt",
        help="M285：每日自动巡猎（抓新仓 → 只扫新提交 → 只报新根因）")
    p_daily.add_argument("--languages", default="java,python,solidity",
                         help="逗号分隔语言（默认 java,python,solidity）")
    p_daily.add_argument("--days", type=int, default=14,
                         help="只看最近 N 天有 push 的仓（默认 14）")
    p_daily.add_argument("--limit", type=int, default=10,
                         help="每天最多实扫多少个候选仓（默认 10）")
    p_daily.add_argument("--max-roots", type=int, default=5,
                         help="每仓最多复核多少条根因（默认 5；0=全部）")
    p_daily.add_argument("--repos", default=None,
                         help="显式重扫名单（逗号分隔 owner/repo，跳过侦察）")
    p_daily.add_argument("--min-stars", type=int, default=300,
                         help="星级下限（默认 300，过滤个人练手玩具仓）")
    p_daily.add_argument("--max-stars", type=int, default=10000)
    p_daily.add_argument("--max-head-age-days", type=int, default=180,
                         help="HEAD 提交超过该天数即判 STALE_REPO")
    p_daily.add_argument("--repo-timeout", type=int, default=900,
                         help="单仓扫描软超时秒数（默认 900，超时记 FAILED 并焚缓存）")
    p_daily.add_argument("--cooldown-days", type=int, default=7,
                         help="克隆前冷却期：距上次扫描不足 N 天的仓免克隆顺延"
                              "（默认 7；0=关闭，每次有新提交都重扫）")
    p_daily.add_argument("--min-units", type=int, default=8,
                         help="最小路由密度：0<入口数<N 的迷你仓记 SKIPPED、"
                              "不占实扫名额（默认 8；0=关闭，出现 A 根因时放行）")
    p_daily.add_argument("--state", default=None,
                         help="账本路径（默认 benchmarks/results/daily_hunt_state.json）")
    p_daily.add_argument("--report", default=None)
    p_daily.add_argument("--json", default=None)
    p_daily.add_argument("--packs-dir", default=None)
    p_daily.add_argument("--evict-cache", action="store_true",
                         help="提取完证据后删掉 .cache/upstream/<repo>（即扫即焚）")
    p_daily.add_argument("--offline", action="store_true",
                         help="完全离线：只用 .cache/upstream 里已有克隆")
    p_daily.add_argument("--offline-dedup", action="store_true",
                         help="不联网查 CVE/Issue（此时不可能判 FRESH）")
    p_daily.add_argument("--refresh-advisories", action="store_true",
                         help="强制刷新全局 GitHub Advisory 缓存（默认 24h 复用）")
    p_daily.add_argument("--dry-run", action="store_true")
    p_daily.add_argument("--no-notify", action="store_true",
                         help="跳过本次 daily-hunt 的飞书推送（另受 NEXUS_NO_NOTIFY=1 "
                              "与 pytest 环境自动降级控制）")
    p_daily.add_argument("--db", default=None, metavar="DB",
                         help="M517：状态库路径（默认 .state/nexus.db）")
    p_org = sub.add_parser(
        "org-hunt",
        help="M347：组织矿脉深扫（GitHub org → 业务仓 → 大深度根因）")
    p_org.add_argument("--orgs", required=True,
                       help="逗号分隔组织/用户（如 risesoft-y9,jeecgboot）")
    p_org.add_argument("--languages", default="java,python")
    p_org.add_argument("--max-roots", type=int, default=25,
                       help="每仓最多复核多少条根因（默认 25）")
    p_org.add_argument("--min-units", type=int, default=5,
                       help="最小路由密度（默认 5）")
    p_org.add_argument("--limit", type=int, default=0,
                       help="最多扫描多少个仓（0=组织内全部业务仓）")
    p_org.add_argument("--report", default="ORG_HUNT_REPORT.md")
    p_org.add_argument("--json", default="benchmarks/results/org_hunt.json")
    p_org.add_argument("--packs-dir", default="benchmarks/results/org_hunt_packs")
    p_org.add_argument("--offline", action="store_true")
    p_org.add_argument("--offline-dedup", action="store_true")
    p_org.add_argument("--evict-cache", action="store_true")
    p_org.add_argument("--repo-timeout", type=int, default=300)
    p_cve = sub.add_parser(
        "cve-submit",
        help="M353-M356：MITRE CVE form API 直投（CAN 预留 + CVE 5.2 提交）")
    p_cve.add_argument("--list", action="store_true", dest="list_targets",
                       help="列出内置可投递标的")
    p_cve.add_argument("--target", default=None,
                       help="标的 key（metasfresh / workflow-engine / ...）")
    p_cve.add_argument("--token", default=None,
                       help="Login 弹窗整行文本 / {access_token} JSON / 裸 JWT")
    p_cve.add_argument("--email", default=None,
                       help="可选：覆盖 login blob 里的邮箱")
    p_cve.add_argument("--status", default=None,
                       help="查询 CAN/CVE 状态，例如 CAN-2026-2041058")
    p_cve.add_argument("--can", default=None,
                       help="已知 CAN/CVE 编号（配合 --submit）")
    p_cve.add_argument("--dry-run", action="store_true",
                       help="离线生成并校验 CVE 5.2 JSON，不发请求")
    p_cve.add_argument("--reserve-and-submit", action="store_true",
                       help="预留新 CAN 并立即提交")
    p_cve.add_argument("--submit", action="store_true",
                       help="配合 --can 提交已有记录")
    p_cve.add_argument("--year", type=int, default=0)
    p_cve.add_argument("--json", default=None,
                       help="dry-run 输出 JSON 文件")
    p_client = sub.add_parser("client-audit",
                              help="M274/M290：客户离线交付五件套 / 售前预览单")
    p_client.add_argument("target", help="目录 / zip / 单文件")
    p_client.add_argument("--project-name", default=None)
    p_client.add_argument("--outdir", default=None)
    p_client.add_argument("--baseline-report", default=None,
                          help="上次 summary.json，用于 05 复测销账")
    p_client.add_argument("--allow-llm", action="store_true",
                          help="显式允许模型（默认 100%% 离线）")
    p_client.add_argument("--presale-preview", action="store_true",
                          help="M290：只出一页纸售前预览单（不生成补丁/PoC/复测）")
    p_export = sub.add_parser("export-packs",
                              help="M234：生成 Top-10 交单包 + INDEX")
    p_export.add_argument("--check", action="store_true",
                          help="只校验四件套，不重新生成")
    p_ci = sub.add_parser("ci-init", help="M235：生成 GitHub/GitLab/Watchtower CI")
    p_ci.add_argument("--target", choices=["github", "gitlab", "watchtower"],
                      default=None, help="只生成一个目标（默认全部）")
    p_ci.add_argument("--out", default=".", help="输出根目录（默认仓库根）")
    p_verify = sub.add_parser(
        "verify-finding",
        help="M514：双态负对照验证（pre 必须 FAIL / post 必须 PASS，"
             "只对 A1 执行）")
    p_verify.add_argument("--finding-key", default=None, metavar="KEY",
                          help="<owner/repo>|<category>|<unit>"
                               "（缺省时由 --record 推导）")
    p_verify.add_argument("--pre-dir", default=None, metavar="DIR",
                          help="补丁前工作目录（必须能复现失败；手动模式）")
    p_verify.add_argument("--post-dir", default=None, metavar="DIR",
                          help="补丁后工作目录（缺省 → unverified_single_state）")
    p_verify.add_argument("--repo", default=None, metavar="DIR",
                          help="M521：本地 git 仓（自动模式，与 --pre-dir 互斥）")
    p_verify.add_argument("--ref", default="HEAD", metavar="REF",
                          help="M521：worktree 切出点（默认 HEAD）")
    p_verify.add_argument("--timeout", type=int, default=120, metavar="SEC",
                          help="M521：worktree/测试超时秒数（默认 120）")
    p_verify.add_argument("--test-file", default=None, metavar="FILE",
                          help="两态共用的测试文件名（默认 test_security.py）")
    p_verify.add_argument("--tier", default="A1",
                          choices=["A1", "A2", "A3"],
                          help="价值档位门控（默认只放行 A1）")
    p_verify.add_argument("--force-tier", dest="force_tier",
                          action="store_true",
                          help="跳过 A1/板块门控（仅人工排障用）")
    p_verify.add_argument("--record", default=None, metavar="JSON",
                          help="finding 记录 JSON（用于推导 key / 板块 / 档位）")
    p_verify.add_argument("--status", default=None,
                          help="覆盖记录 status（决定 A/B 板门控）")
    p_verify.add_argument("--test-command", default=None, metavar="CMD",
                          help="两态各执行一次的命令（默认 pytest）")
    p_verify.add_argument("--patch", default=None, metavar="FILE",
                          help="补丁 diff 文件（落 patch_diff_sha256）")
    p_verify.add_argument("--evidence-dir", default=None, metavar="DIR",
                          help="证据落盘目录（默认 benchmarks/results/"
                               "verification_evidence）")
    p_verify.add_argument("--events", default=None, metavar="JSONL",
                          help="事件流路径（默认 benchmarks/results/"
                               "finding_events.jsonl）")
    p_verify.add_argument("--db", default=None, metavar="DB",
                          help="M517：状态库路径（默认 .state/nexus.db）")
    p_verify.add_argument("--no-db", dest="no_db", action="store_true",
                          help="M517：不写状态库（沙箱/冒烟用）")
    p_verify.add_argument("--json", default=None, metavar="OUT.json",
                          help="机器可读结果")
    p_case = sub.add_parser(
        "case-update", help="M514：人工更新交单台账 + 事件流 + 资产索引")
    p_case.add_argument("--case-id", required=True, metavar="ID",
                        help="cases.json 里的 case_id")
    p_case.add_argument("--status", default=None,
                        choices=["pending_review", "pending_triage", "archived"],
                        help="生命周期阶段")
    p_case.add_argument("--external-id", dest="external_id", default=None,
                        help="CAN / GHSA / Issue 号（archived_only 传空串）")
    p_case.add_argument("--credit", action="store_true",
                        help="标记已关闭且获得公开致谢")
    p_case.add_argument("--note", default=None, help="事件备注（不外发）")
    p_case.add_argument("--followup", default=None, metavar="YYYY-MM-DD",
                        help="最近一次跟进日期")
    p_case.add_argument("--cases", default=None, metavar="JSON",
                        help="cases.json 路径（默认 cve_submission_kit/cases.json）")
    p_case.add_argument("--portfolio", default=None, metavar="MD",
                        help="资产索引输出（默认 docs/CASE_PORTFOLIO.md）")
    p_case.add_argument("--events", default=None, metavar="JSONL",
                        help="事件流路径（默认 benchmarks/results/"
                             "finding_events.jsonl）")
    p_case.add_argument("--db", default=None, metavar="DB",
                        help="M517：状态库路径（默认 .state/nexus.db）")
    p_case.add_argument("--no-db", dest="no_db", action="store_true",
                        help="M517：不写状态库（沙箱/冒烟用）")
    p_case.add_argument("--no-portfolio", dest="no_portfolio",
                        action="store_true", help="不刷新资产索引")
    p_case.add_argument("--today", default=None, metavar="YYYY-MM-DD",
                        help="覆盖 updated_at（确定性测试用）")
    p_case.add_argument("--json", default=None, metavar="OUT.json",
                        help="机器可读结果")
    p_stats = sub.add_parser("stats", help="M519：闭环健康看板（SQLite 状态库）")
    p_stats.add_argument("--db", default=None, metavar="DB",
                         help="状态库路径（默认 .state/nexus.db）")
    p_stats.add_argument("--refresh", action="store_true",
                         help="先把 cases/events/daily JSON 同步进库再统计")
    p_stats.add_argument("--json", default=None, metavar="OUT.json",
                         help="机器可读结果")
    p_stats.add_argument("--cases", default=None, metavar="JSON",
                         help="cases.json 路径（默认 cve_submission_kit/cases.json）")
    p_stats.add_argument("--events", default=None, metavar="JSONL",
                         help="事件流路径（默认 benchmarks/results/"
                              "finding_events.jsonl）")
    p_stats.add_argument("--daily-json", dest="daily_json", default=None,
                         metavar="JSON",
                         help="daily_hunt.json 路径（默认 benchmarks/results/"
                              "daily_hunt.json）")
    p_stats.add_argument("--activity-json", dest="activity_json", default=None,
                         metavar="JSON",
                         help="M522：维护者活跃事件 JSON（列表或 {events:[…]}），"
                              "用于外发前 30 天活性预检")
    p_scout_ghsa = sub.add_parser(
        "scout-ghsa",
        help="M522：周度 GHSA 靶向选仓（近 90 天有已复核披露的目标生态仓）")
    p_scout_ghsa.add_argument("--days", type=int, default=90,
                              help="披露窗口天数（默认 90）")
    p_scout_ghsa.add_argument("--per-page", dest="per_page", type=int,
                              default=100, help="每页条数（默认 100）")
    p_scout_ghsa.add_argument("--max-pages", dest="max_pages", type=int,
                              default=5, help="最多翻几页（默认 5）")
    p_scout_ghsa.add_argument("--max-requests", dest="max_requests",
                              type=int, default=None,
                              help="本轮 HTTP 预算（默认按 Token 24 / 8）")
    p_scout_ghsa.add_argument("--db", default=None, metavar="DB",
                              help="状态库路径（默认 .state/nexus.db）")
    p_scout_ghsa.add_argument("--out", default=None, metavar="JSON",
                              help="选仓结果输出（默认 .cache/scout_meta/"
                                   "ghsa_targets.json）")
    p_scout_ghsa.add_argument("--advisories-json", dest="advisories_json",
                              default=None, metavar="JSON",
                              help="离线回放：本地 advisory 列表（list 或 "
                                   "{items:[…]}），零网络")
    p_scout_ghsa.add_argument("--json", default=None, metavar="OUT.json",
                              help="机器可读结果")
    p_scout_ghsa.add_argument("--no-db", dest="no_db", action="store_true",
                              help="不写状态库（沙箱/冒烟用）")
    p_watch = sub.add_parser(
        "watch", help="M152：增量首杀监控（只报本次提交新引入的规则层 P0）")
    p_watch.add_argument("repos", nargs="+", metavar="REPO",
                         help="一个或多个本地 Git 仓库")
    p_watch.add_argument("--since", default=None,
                         help="对比基线（默认读 state_file 里的 last_sha；"
                              "首跑回看 HEAD~1）")
    p_watch.add_argument("--state-file", default=".watch_state.json",
                         help="监控状态文件（默认 .watch_state.json）")
    p_watch.add_argument("--bundle-dir", default="watch_bundles",
                         help="交单四件套输出目录（默认 watch_bundles/）")
    p_watch.add_argument("--categories", default=None,
                         help="只监控指定类目，逗号分隔（默认全部 31 类）")
    p_watch.add_argument("--no-baseline", dest="no_baseline", action="store_true",
                         help="跳过基线 worktree（更快，但无法区分存量/新增）")
    p_watch.add_argument("--include-existing", dest="include_existing",
                         action="store_true",
                         help="基线已存在的命中也产包（默认只产新增）")
    p_watch.add_argument("--dry-run", action="store_true",
                         help="只判定不落盘（不写 bundle，也不更新状态）")
    p_watch.add_argument("--json", default=None, metavar="OUT.json",
                         help="机器可读摘要（供冒烟/CI 断言）")
    args = parser.parse_args()
    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "doctor":
        sys.exit(cmd_doctor(args))
    elif args.command == "hunt":
        sys.exit(cmd_hunt(args))
    elif args.command == "benchmark-gen":
        sys.exit(cmd_benchmark_gen(args))
    elif args.command == "matrix":
        sys.exit(cmd_matrix(args))
    elif args.command == "watch":
        sys.exit(cmd_watch(args))
    elif args.command == "ci-init":
        sys.exit(cmd_ci_init(args))
    elif args.command == "live-hunt":
        sys.exit(cmd_live_hunt(args))
    elif args.command == "daily-hunt":
        sys.exit(cmd_daily_hunt(args))
    elif args.command == "org-hunt":
        sys.exit(cmd_org_hunt(args))
    elif args.command == "cve-submit":
        sys.exit(cmd_cve_submit(args))
    elif args.command == "client-audit":
        sys.exit(cmd_client_audit(args))
    elif args.command == "export-packs":
        sys.exit(cmd_export_packs(args))
    elif args.command == "verify-finding":
        sys.exit(cmd_verify_finding(args))
    elif args.command == "case-update":
        sys.exit(cmd_case_update(args))
    elif args.command == "stats":
        sys.exit(cmd_stats(args))
    elif args.command == "scout-ghsa":
        sys.exit(cmd_scout_ghsa(args))
    else:
        cmd_pr_scan(args)


if __name__ == "__main__":
    main()
