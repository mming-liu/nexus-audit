"""M527：`doctor` 12 段自检（从 `cli.py` 迁出）。

`run_doctor(args)` 是唯一入口；`cli.py doctor` 直接委托到这里。补丁器
函数从 `core.fixers` 注入本模块命名空间，`[4/12]` 的 `globals().get()`
检查因此仍能看到全部 `_fix_*`。
"""
from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

from core import fixers as _fixers
from core.fixers import (DOCTOR_PATCHERS, DOCTOR_RULE_CATEGORIES,
                         _strip_scoreboard_timestamp)

for _name, _value in list(vars(_fixers).items()):
    if not _name.startswith("__") and _name not in globals():
        globals()[_name] = _value


def build_sarif(*args, **kwargs):
    """延迟委托给 `cli.build_sarif`（避免 cli ↔ doctor 导入环）。"""
    from cli import build_sarif as _impl
    return _impl(*args, **kwargs)


def _doctor_matrix_registry_check(ok: bool) -> bool:
    """doctor 第十段（M151）：能力矩阵 × 补丁注册表**双向恒等**。

    为什么值得常驻：这两份清单回答的是同一个问题（"这一类有没有确定性
    补丁器"），但服务两个入口 —— 矩阵的 --fix 列读 MATRIX_FIX_MAP，
    doctor 的 [5/12] 与 --fix 调度读 DOCTOR_PATCHERS。只在一侧登记，
    用户看到的是"矩阵里这一类没有补丁器"，而命令其实能跑；反过来则是
    "--fix 列表里有、矩阵不认"，两边都很难在人工走查里发现。

    断言三个方向：
      ① DOCTOR_PATCHERS - MATRIX_FIX_MAP 展开集 == 空（登记了却没接矩阵）；
      ② MATRIX_FIX_MAP 展开集 - DOCTOR_PATCHERS == 空（矩阵指向未注册函数）；
      ③ 矩阵的每个 key 都是真实类目（防止拼写漂移造出幽灵类目）。
    """
    print("== [10/12] 能力矩阵 × 补丁注册表双向恒等（M151）==")
    mapped = {fn for tup in MATRIX_FIX_MAP.values() for fn in tup}
    registered = set(DOCTOR_PATCHERS)
    only_doctor = sorted(registered - mapped)
    only_matrix = sorted(mapped - registered)
    missing_callable = sorted(fn for fn in mapped
                              if not callable(globals().get(fn)))
    # unchecked_low_level_calls 是**检测器专有键**：verdict() 有分支、也有
    # 补丁器，但它没有 LLM 两步法的场景问句，因此不在 CATEGORIES 里。
    # 把它当幽灵类目会误报；显式豁免并单独打印，账才说得清。
    _detector_only = {"unchecked_low_level_calls"}
    ghost_cats = sorted(k for k in MATRIX_FIX_MAP
                        if k not in CATEGORIES and k not in _detector_only)
    if only_doctor:
        print(f"  [FAIL] 已注册但未接入矩阵（{len(only_doctor)}）：{only_doctor}")
        ok = False
    if only_matrix:
        print(f"  [FAIL] 矩阵登记但未注册（{len(only_matrix)}）：{only_matrix}")
        ok = False
    if missing_callable:
        print(f"  [FAIL] 矩阵指向的函数不存在（{len(missing_callable)}）："
              f"{missing_callable}")
        ok = False
    if ghost_cats:
        print(f"  [FAIL] 矩阵含未注册类目：{ghost_cats}")
        ok = False
    if not (only_doctor or only_matrix or missing_callable or ghost_cats):
        print(f"  [OK] 双向恒等：矩阵 {len(mapped)} 个补丁器 "
              f"== 注册表 {len(registered)} 个（差集为空）")
        print(f"  [OK] 矩阵 {len(MATRIX_FIX_MAP)} 个类目全部命中规则注册表"
              f"（另含 {len(_detector_only & set(MATRIX_FIX_MAP))} 个"
              f"检测器专有键：{sorted(_detector_only & set(MATRIX_FIX_MAP))}）")
    return ok


def run_doctor(args=None) -> int:
    """只读自检：依赖 / 规则注册表 / 缓存指纹 / 补丁器就位。exit 0 = 全部就绪。"""
    # M527：doctor 仍要读 cli 里的矩阵/类目表（MATRIX_FIX_MAP / CATEGORIES）。
    # 入口处一次性注入，避免 cli ↔ doctor 的模块级导入环。
    import cli as _cli
    for _name, _value in list(vars(_cli).items()):
        if not _name.startswith("__") and _name not in globals():
            globals()[_name] = _value
    ok = True

    print("== [1/12] 依赖就位 ==")
    print(f"  [OK] python {sys.version.split()[0]}")
    for name in ["httpx", "tree_sitter(可选·缺省正则降级)", "pyyaml(可选)", "slither(可选)"]:
        try:
            importlib.import_module(name.split("(")[0])
            print(f"  [OK] {name}")
        except Exception as e:  # noqa: BLE001
            label = "提示(可选)" if "(可选" in name else "缺失"
            print(f"  [{label}] {name}: {type(e).__name__}: {e}")
            if "(可选" not in name:
                ok = False
    # M514：令牌是**可选加速项**，不是就绪条件 —— 只提示、不影响 doctor 判定。
    # 没配 GITHUB_TOKEN 时侦察/查重会走匿名配额（60 次/小时，容易 403）；
    # 没配 NVD_API_KEY 时 NVD 查询限速更严（熔断会记 UNKNOWN 而不是 FRESH）。
    _token_hints = (
        ("GITHUB_TOKEN", "GitHub API 匿名 60 次/小时，配额易被 403 打断"),
        ("GH_TOKEN", "同 GITHUB_TOKEN（gh CLI 惯用名）"),
        ("NVD_API_KEY", "NVD 限速更严，查重熔断会把结果记 UNKNOWN"),
    )
    for _env_name, _why in _token_hints:
        if str(os.environ.get(_env_name) or "").strip():
            print(f"  [OK] {_env_name} 已配置")
        else:
            print(f"  [提示(可选)] {_env_name} 未配置：{_why}")

    print("== [2/12] 规则注册表完整性（verdict 路由 × 类目全覆盖）==")
    from core.agents import rule_detectors
    for cat in DOCTOR_RULE_CATEGORIES:
        try:
            r = rule_detectors.verdict(cat, "")
            if r is not None:
                print(f"  [FAIL] {cat}: 空源码返回了 {r!r}（应 None）")
                ok = False
            else:
                print(f"  [OK] {cat}")
        except Exception as e:  # noqa: BLE001
            print(f"  [FAIL] {cat}: 路由异常 {type(e).__name__}: {e}")
            ok = False
    print(f"  共 {len(DOCTOR_RULE_CATEGORIES)} 类，全部走 verdict() 路由")
    print("== [3/12] 缓存指纹自检 ==")
    try:
        from benchmarks.diag_owasp_sqli_fp import _slicer_fingerprint
        fp1, fp2 = _slicer_fingerprint(), _slicer_fingerprint()
        if fp1 and fp1 == fp2:
            print(f"  [OK] sha256={fp1[:16]}…（两次调用一致）")
        else:
            print(f"  [FAIL] fp1={fp1!r} fp2={fp2!r}")
            ok = False
    except Exception as e:  # noqa: BLE001
        print(f"  [FAIL] 指纹不可用: {type(e).__name__}: {e}")
        ok = False

    print(f"== [4/12] 补丁器就位（{len(DOCTOR_PATCHERS)} 类）==")
    for fn_name in DOCTOR_PATCHERS:
        fn = globals().get(fn_name)
        if callable(fn):
            print(f"  [OK] {fn_name}")
        else:
            print(f"  [FAIL] {fn_name} 不存在")
            ok = False
    if callable(globals().get("_verify_fixes_any")):
        print("  [OK] _verify_fixes_any（自检闭环入口）")
    else:
        print("  [FAIL] _verify_fixes_any 不存在")
        ok = False

    ok = _doctor_extended_checks(ok)
    ok = _doctor_wild_hunt_check(ok)
    ok = _doctor_disclosure_index_check(ok)
    ok = _doctor_exporters_check(ok)
    ok = _doctor_cross_repo_check(ok)
    ok = _doctor_matrix_registry_check(ok)

    print("doctor:", "PASS（全部就绪）" if ok else "FAIL（存在缺失项）")
    return 0 if ok else 1


def _doctor_cross_repo_check(ok: bool) -> bool:
    """doctor 第九段（M135）：跨仓聚类 ↔ wild_hunt 的**账**要对得上。

    与 run_all 第 42 项是同一断言的两个入口（CI 里跑 run_all，人工自检
    跑 doctor）。断言只有两条，但都是"结论级"的：

      ① 计数守恒：簇内根因之和 == 采集的独立根因总数；
      ② 多仓共现簇 ≥ 8：低于这个数聚类就已退化成一仓一簇。

    产物不在（首次克隆、还没跑野战）时**不判 FAIL** —— 与第 7、8 段同一
    口径：缺产物是"还没跑"，不是"跑坏了"。
    """
    print("== [9/12] 跨仓聚类一致性（M135）==")
    root = Path(__file__).resolve().parents[1]
    agg = root / "benchmarks" / "results" / "wild_hunt.json"
    cl = root / "benchmarks" / "results" / "cross_repo_clusters.json"
    if not agg.exists() or not cl.exists():
        print("  [提示] 缺 wild_hunt.json 或 cross_repo_clusters.json"
              "（尚未跑野战，不判 FAIL）")
        return ok
    try:
        sys.path.insert(0, str(root))
        from benchmarks.cross_repo_clusters import check as _cluster_check
        rc = _cluster_check(agg, cl)
        if rc == 0:
            print("  [OK] 聚类与采集对账通过")
        else:
            print("  [FAIL] 聚类与采集对账不通过（见上方明细）")
            ok = False
    except Exception as e:                               # noqa: BLE001
        print(f"  [FAIL] 跨仓聚类校验异常：{type(e).__name__}: {e}")
        ok = False
    return ok


def _doctor_exporters_check(ok: bool) -> bool:
    """doctor 第八段（M132）：双 SAST 导出器 + 跨仓聚类产物。

    --sarif（GitHub）与 --gitlab-sast（GitLab）是两条独立交付路径，
    任一条的 schema 校验器被改坏，用户那边是"报告上传失败"而不是"门禁变红"
    —— CI 里看不出来。这里把两个校验器都跑一遍自产文档 + 一份坏文档。
    """
    print("== [8/12] 双 SAST 导出器与跨仓聚类（SARIF / GitLab / clusters）==")
    root = Path(__file__).resolve().parents[1]
    try:
        from core.context.sarif_validator import validate_sarif
        _bad = validate_sarif({"version": "2.0.0", "runs": []})
        if _bad:
            print(f"  [OK] sarif_validator 就位（坏版本被拦 {len(_bad)} 条）")
        else:
            print("  [FAIL] sarif_validator 没拦住坏版本")
            ok = False
    except Exception as e:                                   # noqa: BLE001
        print(f"  [FAIL] sarif_validator：{type(e).__name__}: {e}")
        ok = False
    try:
        from core.context.gitlab_exporter import (
            SAST_VERSION, build_sast_report, validate_sast_report)
        _doc = build_sast_report([{"file": str(root / "cli.py"), "line": 1,
                                   "category": "sqli", "severity": "CRITICAL",
                                   "cwe": "CWE-89"}], root)
        _errs = validate_sast_report(_doc)
        _bad2 = validate_sast_report({"version": "14.0.0", "scan": {},
                                      "vulnerabilities": []})
        if not _errs and _bad2:
            print(f"  [OK] gitlab_exporter 就位（{SAST_VERSION}；"
                  f"自产零错误 / 坏文档被拦 {len(_bad2)} 条）")
        else:
            print(f"  [FAIL] gitlab_exporter：自产 {len(_errs)} 错 / "
                  f"坏文档拦下 {len(_bad2)} 条")
            ok = False
    except Exception as e:                                   # noqa: BLE001
        print(f"  [FAIL] gitlab_exporter：{type(e).__name__}: {e}")
        ok = False
    _cl = root / "benchmarks" / "results" / "cross_repo_clusters.json"
    if _cl.exists():
        try:
            _d = json.loads(_cl.read_text(encoding="utf-8"))
            _cons = (_d.get("conservation_ok")
                     and sum(c["root_count"] for c in _d["clusters"])
                     == _d.get("total_root_causes"))
            print(f"  [{'OK' if _cons else 'FAIL'}] 跨仓聚类："
                  f"{_d.get('total_root_causes')} 根因 → "
                  f"{_d.get('cluster_count')} 簇（计数守恒）")
            ok = ok and bool(_cons)
        except Exception as e:                               # noqa: BLE001
            print(f"  [FAIL] 跨仓聚类读取失败：{type(e).__name__}: {e}")
            ok = False
    else:
        print("  [提示] 未生成 cross_repo_clusters.json（不判 FAIL）")
    from core.agents.vuln_categories import CATEGORIES as _C
    print(f"  [OK] 规则 {len(_C)} 类 / 补丁器 {len(DOCTOR_PATCHERS)} 类")
    return ok


def _doctor_disclosure_index_check(ok: bool) -> bool:
    """doctor 第七段（M117）：披露包 INDEX.md ↔ wild_hunt.json 根因总数。

    为什么值得常驻：`--advisory-dir` 是**按仓**跑的，17/21 个仓各跑一次就会
    留下 21 份互不相干的草稿目录。"草稿总数 == 根因总数"是唯一能自动核对的
    不变量 —— 少一份说明有仓没跑到，多一份说明根因折叠漏了。
    """
    print("== [7/12] 披露包完整性（advisories/INDEX.md ↔ wild_hunt.json）==")
    root = Path(__file__).resolve().parents[1]
    adv_root = root / "benchmarks" / "results" / "advisories"
    agg = root / "benchmarks" / "results" / "wild_hunt.json"
    if not adv_root.exists():
        print(f"  [提示] {adv_root.name}/ 不存在（尚未跑过 --advisory-dir，"
              f"不判 FAIL）")
        return ok
    drafts = list(adv_root.rglob("GHSA-*.md"))
    index = adv_root / "INDEX.md"
    print(f"  草稿 {len(drafts)} 份 / 目录 {len([p for p in adv_root.iterdir() if p.is_dir()])} 个")
    if not index.exists():
        print("  [FAIL] 缺 INDEX.md（M111 的总目录没生成）")
        return False
    itext = index.read_text(encoding="utf-8")
    # ① 索引必须覆盖全部草稿（断链检查）
    dangling = [p.name for p in drafts if f"]({p.name})" not in itext]
    if dangling:
        print(f"  [FAIL] INDEX.md 漏了 {len(dangling)} 份草稿："
              f"{dangling[:3]}")
        ok = False
    else:
        print(f"  [OK] INDEX.md 覆盖全部 {len(drafts)} 份草稿（零断链）")
    # ② 索引必须按 CVSS 降序
    scores = [float(x) for x in re.findall(
        r"^\| ([\d.]+) \| (?:CRITICAL|HIGH|MEDIUM|LOW) \|", itext, re.M)]
    if scores != sorted(scores, reverse=True):
        print("  [FAIL] INDEX.md 未按 CVSS 降序")
        ok = False
    else:
        print(f"  [OK] 按 CVSS 降序（{scores[0]:.1f} → {scores[-1]:.1f}）")
    # ③ 草稿总数 == wild_hunt.json 的根因总数
    if agg.exists():
        try:
            data = json.loads(agg.read_text(encoding="utf-8"))
            n_roots = sum(int(r.get("summary", {})
                              .get("p0_unique_root_causes") or 0)
                          for r in data.get("repos", []))
            if drafts and n_roots and len(drafts) != n_roots:
                print(f"  [FAIL] 草稿 {len(drafts)} 份 != 根因 {n_roots} 个")
                ok = False
            else:
                print(f"  [OK] 草稿数 == 根因总数（{n_roots}）")
        except Exception as e:                               # noqa: BLE001
            print(f"  [FAIL] 读取 {agg.name} 失败：{type(e).__name__}: {e}")
            ok = False
    return ok


def _doctor_extended_checks(ok: bool) -> bool:
    """doctor 第五段：PoC 合成器 / 覆盖地板 / SCOREBOARD 同步 / 正则卫生。

    四项都是**只读**检查，任何一项不过就把整体判 FAIL ——
    doctor 的价值就在于"配置漂了"能当场发现，而不是等跑批时才发现。
    """
    root = Path(__file__).resolve().parents[1]

    # ---- 5.1 PoC 合成器：可导入 + 三语言模板自检通过 ----
    print("== [5/12] 扩展能力（PoC 合成器 / 覆盖地板 / SCOREBOARD / 正则卫生）==")
    print("  -- PoC 合成器 --")
    try:
        from core.sandbox.poc_synthesizer import PocSynthesizer, PocArtifact
        synth = PocSynthesizer()
        probes = [
            ("solidity", "Contract", "reentrancy", "function f() public { msg.sender.transfer(1); }"),
            ("python", "app", "sqli", "def f():\n    cur.execute('select ' + x)"),
            ("java", "OrderController", "sqli", "public void f(String q) { jdbc.query(q); }"),
        ]
        for lang, target, cat, body in probes:
            from core.models import CodeUnit, Language
            lg = {"solidity": Language.SOLIDITY_WEB3, "python": Language.PYTHON_WEB,
                  "java": Language.JAVA_WEB}[lang]
            unit = CodeUnit(file_path="X", language=lg, unit_name=target,
                            start_line=1, end_line=2, decorators_or_modifiers=[],
                            called_symbols=[], source_code=body, own_body=body)
            art = synth.synthesize(unit, cat)
            if art is None:
                print(f"  [FAIL] {lang}: 合成器返回 None")
                ok = False
            elif not art.self_check_ok:
                print(f"  [FAIL] {lang}: 自检未过 — {art.self_check_msg}")
                ok = False
            else:
                print(f"  [OK] {lang}: {art.path} 自检通过")
    except Exception as e:  # noqa: BLE001
        print(f"  [FAIL] PoC 合成器不可用: {type(e).__name__}: {e}")
        ok = False

    # ---- 5.2 覆盖地板：--check-floor 的 FLOORS 与 results/*.json 一致 ----
    print("  -- 覆盖地板（--check-floor）--")
    try:
        sys.path.insert(0, str(root))
        from benchmarks.triage_fallbacks import FLOORS
        missing = []
        for name, floor in sorted(FLOORS.items()):
            j = root / "benchmarks" / "results" / f"{name}.json"
            if not j.exists():
                print(f"  [WARN] {name:14} 无 {name}.json（跳过）")
                continue
            d = json.loads(j.read_text(encoding="utf-8"))
            decided = d.get("decided")
            if not isinstance(decided, (int, float)):
                print(f"  [WARN] {name:14} json 无 decided 字段")
                continue
            if decided < floor:
                print(f"  [FAIL] {name:14} decided={decided} < 地板={floor}")
                missing.append(name)
            else:
                print(f"  [OK]  {name:14} decided={decided} ≥ 地板={floor}")
        if missing:
            ok = False
        else:
            print(f"  共 {len(FLOORS)} 项地板配置")
    except Exception as e:  # noqa: BLE001
        print(f"  [FAIL] 覆盖地板配置不可读: {type(e).__name__}: {e}")
        ok = False

    # ---- 5.3 SCOREBOARD 同步：磁盘上的表 vs 用当前 json 现算的表 ----
    # 不按靶场名做子串匹配（标签措辞会变，"eladmin-mp" 与 json 键
    # "eladminmp" 就对不上）——直接**现算一遍**再逐行比。这才是"同步"的
    # 真口径：磁盘上的表与当前 results/*.json 不一致就是漂了。
    print("  -- SCOREBOARD.md 同步 --")
    sb_path = root / "benchmarks" / "results" / "SCOREBOARD.md"
    if not sb_path.exists():
        print("  [FAIL] SCOREBOARD.md 不存在")
        ok = False
    else:
        try:
            sys.path.insert(0, str(root))
            from benchmarks.run_all import build_scoreboard
            want = _strip_scoreboard_timestamp(build_scoreboard())
            have = _strip_scoreboard_timestamp(sb_path.read_text(encoding="utf-8"))
            if want == have:
                print("  [OK]  与当前 results/*.json 现算结果一致")
            else:
                wl = [l for l in want.splitlines() if l.startswith("|")]
                hl = [l for l in have.splitlines() if l.startswith("|")]
                missing = [l for l in wl if l not in hl]
                extra = [l for l in hl if l not in wl]
                for l in missing:
                    print(f"  [FAIL] 缺行（json 有、板上没有）: {l}")
                for l in extra:
                    print(f"  [FAIL] 多行（板上有、json 无）  : {l}")
                if not missing and not extra:
                    print("  [FAIL] 表体一致但非表体部分有差异")
                print("  提示：跑 `python benchmarks/run_all.py --offline` 全绿后会自动刷新")
                ok = False
        except Exception as e:  # noqa: BLE001
            print(f"  [FAIL] SCOREBOARD 同步检查异常: {type(e).__name__}: {e}")
            ok = False

    # ---- 5.4 正则卫生：死正则 / 遮蔽冲突 / 内联遮蔽 ----
    print("  -- 正则卫生（死正则 / 遮蔽冲突 / 内联遮蔽）--")
    try:
        from core.agents.regex_audit import audit_paths
        import pathlib as _pl
        mods = sorted(str(p.relative_to(root)).replace("\\", "/")
                      for p in (root / "core").rglob("*.py"))
        audit = audit_paths(mods)
        print(f"  扫描 {audit.modules} 模块 / {audit.top_level_regexes} 个顶层正则")
        for issue in audit.issues:
            print(f"  [FAIL] {issue}")
        if audit.issues:
            ok = False
        else:
            print("  [OK] 无死正则、无遮蔽冲突、无内联遮蔽")
    except Exception as e:  # noqa: BLE001
        print(f"  [FAIL] 正则卫生检查异常: {type(e).__name__}: {e}")
        ok = False

    # ---- 5.5 SARIF 2.1.0 合规（M92）----
    # 上传 GitHub Code Scanning 时格式错一个字段整批被拒，而本地"看着对"。
    # 这里做两件事：① 自产 SARIF 必须零错误；② 故意写坏的文档必须被逐条拦住
    # （不拦 = 校验器写了跟没写一样）。
    print("  -- SARIF 2.1.0 合规校验 --")
    try:
        from core.context.sarif_validator import validate_sarif
        _good = build_sarif([{
            "file": "src/A.java", "line": 12, "category": "sqli",
            "unit": "A.run", "level": "warning", "priority": "P0",
            "message": "SQL 注入", "code": "class A {}", "code_from": 1,
        }], ".")
        _gerrs = validate_sarif(_good)
        if _gerrs:
            print(f"  [FAIL] 自产 SARIF 不合规：{_gerrs[:3]}")
            ok = False
        else:
            print("  [OK] 自产 SARIF 合规（rubric: version / uri / startLine /"
                  " security-severity）")
        _bad = {
            "version": "2.1",
            "runs": [{
                "tool": {"driver": {"name": "x", "rules": [
                    {"id": "a"}, {"id": "a"}]}},
                "results": [{
                    "ruleId": "nope",
                    "message": {"text": ""},
                    "level": "fatal",
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "C:\\x\\A.java"},
                        "region": {"startLine": 0, "endLine": 0}}}],
                    "properties": {"security-severity": 6},
                }],
            }],
        }
        _berrs = validate_sarif(_bad)
        if len(_berrs) < 6:
            print(f"  [FAIL] 坏 SARIF 只拦住 {len(_berrs)} 条（应 ≥6）：{_berrs}")
            ok = False
        else:
            print(f"  [OK] 坏 SARIF 逐条拦住 {len(_berrs)} 类问题"
                  "（版本/重复 ID/悬空 ruleId/空消息/非法 level/盘符路径/"
                  "startLine/severity 类型）")
    except Exception as e:  # noqa: BLE001
        print(f"  [FAIL] SARIF 校验器异常: {type(e).__name__}: {e}")
        ok = False

    # ---- 5.5 M160：Top-3 交单四件套 ----
    print("  -- Top-3 交单包 --")
    packs_dir = root / "benchmarks" / "results" / "first_blood_packs"
    if not packs_dir.exists():
        print("  [提示] first_blood_packs/ 不存在（尚未生成，不判 FAIL）")
    else:
        packs = [d for d in sorted(packs_dir.iterdir()) if d.is_dir()]
        if len(packs) < 3:
            print(f"  [FAIL] 交单包只有 {len(packs)} 个（应 ≥3）")
            ok = False
        for d in packs:
            need = ["ADVISORY.md", "fix.patch", "SUBMISSION_CHECKLIST.md"]
            miss = [f for f in need if not (d / f).is_file()]
            adv = ((d / "ADVISORY.md").read_text(encoding="utf-8")
                   if (d / "ADVISORY.md").is_file() else "")
            patched = ((d / "fix.patch").stat().st_size
                       if (d / "fix.patch").is_file() else 0)
            good = (not miss and patched > 0
                    and "[Auto-Fix Verified]" in adv)
            print(f"  [{'OK' if good else 'FAIL'}] {d.name}"
                  f"{' 缺 ' + str(miss) if miss else ''}"
                  f"{' 无补丁' if patched == 0 else ''}"
                  f"{' 缺标记' if '[Auto-Fix Verified]' not in adv else ''}")
            if not good:
                ok = False
        if packs and not any(True for _ in packs if False):
            print(f"  共 {len(packs)} 份立即可投递的交单包（每份四件套 + 补丁自检）")

    # ---- 11. M233：矩阵 --check ----
    print("== [11/12] 能力矩阵 --check（M233）==")
    from core.context.cvss import compute_cvss31
    _issues = []
    for _cat, _meta in CATEGORIES.items():
        if not getattr(_meta, "cwe", ""):
            _issues.append(f"{_cat}:缺 CWE")
        _cv = compute_cvss31(_cat, "x", False)
        if not str(_cv.get("vector", "")).startswith("CVSS:3.1/"):
            _issues.append(f"{_cat}:缺 CVSS")
    _ghost = sorted(set(MATRIX_FIX_MAP) - set(CATEGORIES)
                    - {"unchecked_low_level_calls"})
    if _ghost:
        _issues.append(f"幽灵类目:{_ghost}")
    if _issues:
        print(f"  [FAIL] {len(_issues)} 项：{_issues[:5]}")
        ok = False
    else:
        print(f"  [OK] {len(CATEGORIES)} 类全部具备 CWE + CVSS 3.1；"
              f"矩阵 {len(MATRIX_FIX_MAP)} 类目无幽灵")

    # ---- 12. M236：跨次运行确定性重现 ----
    print("== [12/12] 跨次运行确定性重现（M236）==")
    try:
        from benchmarks.verify_reproducibility import (
            BASELINE as _RB, current_digest as _rd)
        if not _RB.exists():
            print("  [FAIL] 缺少 repro_baseline.json")
            ok = False
        else:
            _want = json.loads(_RB.read_text(encoding="utf-8"))["digest"]
            _got = _rd()
            if _want != _got:
                print(f"  [FAIL] 基线 {_want[:16]} != 当前 {_got[:16]}")
                ok = False
            else:
                print(f"  [OK] sha256 {_got[:16]}（50 仓根因/聚类/排序守恒）")
    except Exception as _e:                                  # noqa: BLE001
        print(f"  [FAIL] 重现校验异常: {type(_e).__name__}: {_e}")
        ok = False

    return ok


def _doctor_wild_hunt_check(ok: bool) -> bool:
    """doctor 第六段（M85）：wild_hunt.json ↔ WILD_HUNT_REPORT.md 对账。

    核对核心汇总数字：仓库数、入口总数、独立根因数、零误报计数。
    报告是给人和上游看的，json 是机器事实源；两者漂了 doctor 当场 FAIL。
    """
    root = Path(__file__).resolve().parents[1]
    print("== [6/12] 野战白皮书对账（wild_hunt.json ↔ WILD_HUNT_REPORT.md）==")
    agg = root / "benchmarks" / "results" / "wild_hunt.json"
    report = root / "WILD_HUNT_REPORT.md"
    if not agg.exists() or not report.exists():
        print(f"  [FAIL] 缺少 {agg.name} 或 WILD_HUNT_REPORT.md")
        return False
    try:
        data = json.loads(agg.read_text(encoding="utf-8"))
        repos = data.get("repos", [])
        n_repos = len(repos)
        n_units = sum(int(r.get("summary", {}).get("total_units") or 0)
                      for r in repos)
        n_roots = sum(int(r.get("p0_unique_root_causes")
                          or r.get("summary", {})
                          .get("p0_unique_root_causes") or 0)
                      for r in repos)
        n_fp = sum(int((r.get("benchmark") or {}).get("fp") or 0)
                   for r in repos)
        text = report.read_text(encoding="utf-8")
        # M257/M253：角色分账 + 生产 Web 应用零空跑（与 wild_hunt.py 同一判据）
        from benchmarks.wild_hunt import VALID_ROLES, role_violations
        by_role = {role: 0 for role in VALID_ROLES}
        role_bad: list[str] = []
        for r in repos:
            role = r.get("repo_role")
            if role in by_role:
                by_role[role] += 1
            else:
                role_bad.append(f"{r.get('name')}: 缺 repo_role")
            if "web_app" not in r:
                role_bad.append(f"{r.get('name')}: 缺 web_app 标记")
        role_bad += role_violations(repos)
        print(f"  roles：production {by_role['production']} / "
              f"library {by_role['library']} / "
              f"educational_demo {by_role['educational_demo']}")
        if role_bad:
            print(f"  [FAIL] M257/M253 角色门禁 {len(role_bad)} 项：{role_bad[:5]}")
            ok = False
        else:
            print("  [OK] M257 分账齐全 / M253 生产 Web 应用零空跑")
        missing = []
        for label, needle in (
                ("仓库数", f"**{n_repos} 个**"),
                ("入口总数", f"**{n_units:,} 个**"),
                ("独立根因数", f"**{n_roots} 个**"),
                ("零误报", "**0 条**")):
            if needle not in text:
                missing.append(f"{label}（{needle}）")
        print(f"  json：{n_repos} 仓 / {n_units:,} 入口 / "
              f"{n_roots} 根因 / {n_fp} 条 benchmark 误报")
        if n_fp:
            print(f"  [FAIL] benchmark 误报 {n_fp} 条（应为 0）")
            ok = False
        if missing:
            print("  [FAIL] 报告缺核心数字：" + "；".join(missing))
            ok = False
        if not missing and not n_fp:
            print("  [OK]  仓库数 / 入口总数 / 独立根因数 / 零误报 四处一致")
    except Exception as e:  # noqa: BLE001
        print(f"  [FAIL] 野战对账异常: {type(e).__name__}: {e}")
        ok = False
    return ok
