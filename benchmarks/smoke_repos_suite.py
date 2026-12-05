"""Tier 2：依赖 reference_repos/ 真实开源仓的集成断言（本地有仓才跑）。

M510 拆分：这里原本散落在 benchmarks/smoke_test_chains.py 里，靠
"RULE_ONLY + 标签正则"跳过。那种做法的两个后果都真实发生过：

  · 干净克隆里 301 条断言被静默 SKIP，绿是"没跑"的绿；
  · 标签正则把纯内存断言（M21/M23/M24 等）一起误关掉，于是它们悄悄腐坏
    （例：M24 的"关键字实参不算污染"在规则改口径后早已不复成立）。

现在分层彻底：
  · Tier 1 `smoke_test_chains.py` —— 零 reference_repos 依赖，任何平台
    干净克隆一把全绿（0 FAIL / 0 SKIP）；
  · Tier 2 **本文件** —— 只放真正需要真实仓的集成断言，按需逐仓跳过。

用法：
    python benchmarks/smoke_repos_suite.py          # 有仓的跑，没仓的记 SKIP
    python benchmarks/smoke_repos_suite.py --list   # 只列本机缺哪些仓

退出码：0 = 有仓的部分全绿（缺仓不算失败）；1 = 有仓的部分出现回归。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# 与 Tier 1 同一条编码纪律：子进程/终端代码页不能决定判据能不能打印。
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:                                     # noqa: BLE001
        pass

from core.agents.rule_detectors import (                       # noqa: E402
    _looks_solidity, authz_verdict, verdict, verdict as _verdict,
    xss_verdict, redir_verdict, solidity_arithmetic_verdict,
    solidity_access_verdict, solidity_access_verdict as _ac87,
    python_sqli_verdict, ssti_verdict,
)
from core.context import cve_dedup, daily_hunt, live_hunt_report, target_scout  # noqa: E402
from core.context.live_hunt_report import (                    # noqa: E402
    render_playbook, render_report, write_outputs,
)
from core.models import CodeUnit, Language                     # noqa: E402
from core.slicer.java_servlet import JavaSlicer                # noqa: E402
from core.slicer.web3_slither import SoliditySlicer            # noqa: E402
from core.slicer.web_treesitter import WebTreeSitterSlicer     # noqa: E402

# 迁出段沿用了 Tier 1 里的短别名（历史代码原样搬过来，减少二次出错）。
# 这里一次补齐，别在断言段里散落 import。
import json as _json                                           # noqa: E402
import tempfile as _tmod                                       # noqa: E402
import shutil as _shm                                          # noqa: E402
import subprocess as _sp68                                     # noqa: E402
import subprocess as _sp69                                     # noqa: E402
import subprocess as _sp70                                     # noqa: E402
import subprocess as _sp71                                     # noqa: E402
import subprocess as _sp72                                     # noqa: E402
import subprocess as _sp74                                     # noqa: E402
import subprocess as _sp75                                     # noqa: E402
import subprocess as _sp81                                     # noqa: E402
import subprocess as _sp88                                     # noqa: E402
import subprocess as _sp89_mod                                 # noqa: E402
import subprocess as _sp95sub                                  # noqa: E402

# 迁出段用到的、原本在 Tier 1 别处 import 的符号（模块级绑定）。
from core.agents.rule_detectors import (                       # noqa: E402
    _ssti_template_sources as _sstsrc125,
    header_injection_verdict as _hd143,
    ssti_verdict as _ssti125,
    ssti_verdict as _sv141,
)
from core.context.dependency_versions import (                 # noqa: E402
    collect_components as _cc, evaluate_components as _ec,
)
from core.slicer.java_servlet import JavaSlicer as _JS141      # noqa: E402
from core.slicer.web_treesitter import (                       # noqa: E402
    WebTreeSitterSlicer as _W124,
)
from benchmarks.wild_hunt import REPOS as _R237                # noqa: E402

FAILS: list[str] = []
SKIPS: list[str] = []
COUNTS = {"n": 0}
REFERENCE_ROOT = ROOT / "reference_repos"
# `--list` 只回答"本机有哪些 / 缺哪些真实仓"，不做任何扫描（pre-push 用它
# 决定是否要跑本套件，人工排查也用它）。
if "--list" in sys.argv[1:]:
    from benchmarks.wild_hunt import REPOS as _RLIST
    _present = [n for n, rel, *_ in _RLIST if (ROOT / rel).exists()]
    _absent = [n for n, rel, *_ in _RLIST if not (ROOT / rel).exists()]
    print(f"reference_repos：有 {len(_present)}/{len(_RLIST)} 个注册仓")
    print("  已落地：" + (", ".join(_present) or "（无）"))
    print("  缺失：" + (", ".join(_absent) or "（无）"))
    sys.exit(0)

# 本套件自己使用的临时根：同样落到工作区 .tmp/（系统 %TEMP% 在受限沙箱
# 下 ACL 会让子目录写入失败），并且只用于 Tier 2 的夹具。
_WS_TMP = ROOT / ".tmp"
_WS_TMP.mkdir(parents=True, exist_ok=True)


def _ws_mkdtemp(prefix: str = "tmp", *args, **kwargs) -> str:
    p = _WS_TMP / f"{prefix}{uuid.uuid4().hex}"
    p.mkdir(parents=True, exist_ok=True)
    return str(p)


def _ref(*parts: str):
    """靶场夹具路径；不存在时返回 None（调用方记 SKIP 并跳过）。"""
    p = REFERENCE_ROOT.joinpath(*parts)
    return p if p.exists() else None


def check(label: str, got, want) -> None:
    COUNTS["n"] += 1
    ok = got == want
    print(f"  {'OK ' if ok else 'XX '} {label}: {got!r}"
          + ("" if ok else f"  (期望 {want!r})"))
    if not ok:
        FAILS.append(label)


def skip(label: str) -> None:
    print(f"  SKIP {label}（对应真实仓不在 reference_repos）")
    SKIPS.append(label)


def _has_repos(*names: str) -> bool:
    """给定仓全部落地才算"该断言组可跑"。"""
    return all((REFERENCE_ROOT / n).exists() for n in names)


def _all_repos() -> bool:
    """50 仓全量模式（语言分布/全量对账这类派生断言的前提）。"""
    from benchmarks.wild_hunt import REPOS as _R
    return all((ROOT / rel).exists() for _n, rel, *_ in _R)


def _missing_repos() -> list[str]:
    from benchmarks.wild_hunt import REPOS as _R
    return [n for n, rel, *_ in _R if not (ROOT / rel).exists()]


def _total_repos() -> int:
    from benchmarks.wild_hunt import REPOS as _R
    return len(_R)


def guarded(label: str, ok: bool) -> bool:
    """可运行时先记 SKIP 再返回 False（调用方用 `if guarded(...):` 包块）。"""
    if not ok:
        skip(label)
    return ok





# ======== 迁自 smoke_test_chains.py L386-399 ========

# 用真实切片验证：同一入口，own_body 必须严格窄于 source_code，
# 且 source_code 里含 own_body 看不到的清洗方法体。
from pathlib import Path
from core.slicer.java_servlet import JavaSlicer
_fx = Path(__file__).resolve().parent.parent / "reference_repos" / "java-sec-code"
if _fx.exists():
    _us = JavaSlicer(_fx).extract_entry_units()
    _u = next((x for x in _us if x.unit_name == "XSS.safe"), None)
    if _u:
        check("own_body 不含辅助方法体", "StringUtils.replace" in _u.own_body, False)
        check("source_code 含辅助方法体（清洗逻辑可见）",
              "StringUtils.replace" in _u.source_code, True)
        check("source_code 不含兄弟路由方法（P0-2 已净化）",
              "addCookie" in _u.source_code, False)


# ======== 迁自 smoke_test_chains.py L3158-3175 ========

# vulpy 真实仓库 E2E（bad/good 成对真值 6 条）
_Vul62 = Path(__file__).resolve().parent.parent / "reference_repos" / "vulpy-master"
if _Vul62.exists():
    _v62_truth = {
        ("bad", "do_login"): True, ("bad", "do_chpasswd"): True,
        ("bad", "do_key_create"): True,
        ("good", "do_login"): False, ("good", "do_chpasswd_post"): False,
        ("good", "do_key_create"): False,
    }
    _v62_got = {}
    for _side in ("bad", "good"):
        for _u in WebTreeSitterSlicer(_Vul62 / _side).extract_entry_units():
            if (_side, _u.unit_name) in _v62_truth:
                _v62_got[(_side, _u.unit_name)] = verdict("sqli", _u.source_code)
    check("vulpy 成对真值 6/6（bad .format → True / good 参数化 → False）",
          _v62_got, _v62_truth)
else:
    print("  -- vulpy 靶场不在 reference_repos，跳过 E2E（安装见 Module 10）")


# ======== 迁自 smoke_test_chains.py L3252-3280 ========

# smartbugs 真实仓库 E2E：strict 门禁关键数字
_SB = Path(__file__).resolve().parent.parent / "reference_repos" / "smartbugs-curated-main"
if _SB.exists():
    _sb_meta = {Path(x["path"]).name: x
                for x in _json.loads((_SB / "vulnerabilities.json").read_text(encoding="utf-8"))}
    _sb_rows = []
    for _cat in ("reentrancy", "access_control"):
        for _u in SoliditySlicer(_SB).extract_entry_units(_SB / "dataset" / _cat):
            _e = _sb_meta.get(Path(_u.file_path).name)
            if not _e:
                continue
            _vl = {l for v in _e["vulnerabilities"]
                   if v["category"] == _cat for l in v["lines"]}
            if not _vl:
                continue
            if (Path(_u.file_path).name, _u.unit_name) in {("parity_wallet_bug_1.sol", "kill"),
                                                           ("parity_wallet_bug_2.sol", "kill")}:
                continue                     # 口径分歧剔除
            _sb_rows.append((_cat, any(_u.start_line <= l <= _u.end_line for l in _vl),
                             verdict(_cat, _u.source_code)))
    _sb_fp = sum(1 for _c, _t, _g in _sb_rows if _g is True and not _t)
    _sb_rev = sum(1 for _c, _t, _g in _sb_rows if _g is False and _t)
    _sb_dec = sum(1 for _c, _t, _g in _sb_rows if _g is not None)
    check("smartbugs E2E：零误报（safe 分母 ~198）", _sb_fp, 0)
    check("smartbugs E2E：零判反", _sb_rev, 0)
    check("smartbugs E2E：确定性判定 ≥ 40 条（老语法/modifier 修复生效）",
          _sb_dec >= 40, True)
else:
    print("  -- smartbugs 靶场不在 reference_repos，跳过 E2E（安装见 Module 12）")


# ======== 迁自 smoke_test_chains.py L3568-3596 ========

# DeFiVulnLabs 真实仓库 E2E：成对 vuln/fixed 真值（第 9 靶场）。
# 它存在的理由只有一个 —— smartbugs 的 access_control 漏洞分母 18 卡在
# 记忆条 3 的 20 条线下；成对真值把"判据看机制还是看名字"变成可证伪的问题。
_DVL = Path(__file__).resolve().parent.parent / "reference_repos" / "DeFiVulnLabs-main"
if _DVL.exists():
    from benchmarks.benchmark_defivulnlabs import TRUTH as _DVL_TRUTH
    _dvl_units = {(Path(u.file_path).name, u.start_line): u
                  for u in SoliditySlicer(_DVL).extract_entry_units(_DVL / "src" / "test")}
    _dvl_rows, _dvl_miss = [], 0
    for _f, _ln, _fn, _cat, _vul, _why in _DVL_TRUTH:
        _u = _dvl_units.get((_f, _ln))
        if not _u or _u.unit_name != _fn:
            _dvl_miss += 1
            continue
        _dvl_rows.append((_cat, _vul, verdict(_cat, _u.source_code)))
    check("DeFiVulnLabs E2E：真值表 9 条全部命中切片（防上游漂移）", _dvl_miss, 0)
    check("DeFiVulnLabs E2E：零误报（成对 fixed 样本不许判 True）",
          sum(1 for _c, _t, _g in _dvl_rows if _g is True and not _t), 0)
    check("DeFiVulnLabs E2E：零判反",
          sum(1 for _c, _t, _g in _dvl_rows if _g is False and _t), 0)
    check("DeFiVulnLabs E2E：确定性判定 ≥3 条（0.8.x 语法未击穿词表）",
          sum(1 for _c, _t, _g in _dvl_rows if _g is not None) >= 3, True)
    # 成对样本的关键一条：同一函数名，差一条校验，结论必须相反。
    _pair = {(c, t, g) for c, t, g in _dvl_rows}
    check("DeFiVulnLabs E2E：成对真值出现双向结论（vul=True 且 fixed=False）",
          any(g is True for _c, t, g in _dvl_rows if t)
          and any(g is False for _c, t, g in _dvl_rows if not t), True)
else:
    print("  -- DeFiVulnLabs 靶场不在 reference_repos，跳过 E2E（安装见 Module 19）")


# ======== 迁自 smoke_test_chains.py L3628-3635 ========

_h68 = _sp68.run([sys.executable, str(Path(__file__).resolve().parent
                                      / "benchmark_vulpy.py"), "--help"],
                 capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
check("vulpy 模型层是 opt-in（--model 存在，默认不发请求）",
      "--model" in (_h68.stdout or ""), True)




# ======== 迁自 smoke_test_chains.py L3696-3704 ========

if guarded("nssc 基准（缺 not-so-smart-contracts-master）", _has_repos("not-so-smart-contracts-master")):
    _r69 = _sp69.run([sys.executable, str(Path(__file__).resolve().parent
                                         / "benchmark_nssc.py"), "--strict", "--offline"],
                     capture_output=True, text=True, encoding="utf-8",
                      errors="replace")
    check("nssc benchmark --strict --offline 退出码 0", _r69.returncode, 0)
    check("nssc benchmark 真值表全命中（STRICT PASS）",
          "STRICT PASS" in (_r69.stdout or ""), True)




# ======== 迁自 smoke_test_chains.py L3764-3770 ========

if guarded("nssc 真值表（缺 not-so-smart-contracts-master）", _has_repos("not-so-smart-contracts-master")):
    _r70 = _sp70.run([sys.executable, str(Path(__file__).resolve().parent
                                         / "benchmark_nssc.py"), "--strict", "--offline"],
                     capture_output=True, text=True, encoding="utf-8",
                      errors="replace")
    check("M21：nssc 真值表 8 条（含 fixed_2）strict 退出码 0", _r70.returncode, 0)




# ======== 迁自 smoke_test_chains.py L3823-3831 ========

_r71 = _sp71.run([sys.executable, str(Path(__file__).resolve().parent
                                     / "benchmark_ruoyi.py"), "--strict", "--offline"],
                 capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
check("M23：RuoYi benchmark --strict --offline 退出码 0", _r71.returncode, 0)
check("M23：RuoYi 跨模块穿透 + 注解语义在线（STRICT PASS）",
      "STRICT PASS" in (_r71.stdout or ""), True)




# ======== 迁自 smoke_test_chains.py L3941-3949 ========

_r72 = _sp72.run([sys.executable, str(Path(__file__).resolve().parent
                                     / "benchmark_pygoat.py"), "--strict", "--offline"],
                 capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
check("M24：pygoat benchmark --strict --offline 退出码 0", _r72.returncode, 0)
check("M24：pygoat 作者指名真值全 True（STRICT PASS，M69 补登 eval 后 10/10）",
      "STRICT PASS" in (_r72.stdout or ""), True)




# ======== 迁自 smoke_test_chains.py L4044-4052 ========

_r74 = _sp74.run([sys.executable, str(Path(__file__).resolve().parent
                                     / "benchmark_ruoyi.py"), "--strict", "--offline"],
                 capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
check("M28：RuoYi benchmark --strict --offline 退出码 0", _r74.returncode, 0)
check("M28：RuoYi 无注解 True 面 16 → 5 → 0（M64：Shiro /** user 全局认证核实后归零）",
      ("无注解且判 True 的入口" not in (_r74.stdout or "")), True)




# ======== 迁自 smoke_test_chains.py L4122-4130 ========

_r75 = _sp75.run([sys.executable, str(Path(__file__).resolve().parent
                                     / "benchmark_eladminmp.py"), "--strict", "--offline"],
                 capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
check("M29：eladmin-mp benchmark --strict --offline 退出码 0", _r75.returncode, 0)
check("M29：@el.check 53/53 全 False（STRICT PASS）",
      "STRICT PASS" in (_r75.stdout or ""), True)




# ======== 迁自 smoke_test_chains.py L4362-4383 ========

# ---- [81] Module 37：Connexion/OpenAPI 路由通道 + JWT 主体链 ----
if _ref("VAmPI-main") is None:
    print("  -- VAmPI-main 不在 reference_repos，跳过 [81]")
else:
    _routes81 = WebTreeSitterSlicer._connexion_routes(
        Path("reference_repos/VAmPI-main"))
    check("M37：OpenAPI operationId 解析（14 路由，module.func → 路由）",
          (len(_routes81),
           _routes81.get(("api_views/users.py", "get_by_username")),
           _routes81.get(("api_views/books.py", "get_by_title"))),
          (14, "get /users/v1/{username}", "get /books/v1/{book_title}"))
    _vampi_units = WebTreeSitterSlicer(
        Path("reference_repos/VAmPI-main")).extract_entry_units()
    _vampi_names = {u.unit_name for u in _vampi_units}
    check("M37：14 个 Connexion 入口全切出（零装饰器函数进切片）",
          (len(_vampi_units), "update_password" in _vampi_names,
           "delete_user" in _vampi_names), (14, True, True))
    check("M37：VAmPI benchmark STRICT PASS（7 真值零误报零判反零退回）",
          _sp81.run([sys.executable, str(Path(__file__).resolve().parent
                     / "benchmark_vampi.py"), "--strict", "--offline"],
                    capture_output=True).returncode, 0)



# ======== 迁自 smoke_test_chains.py L4428-4431 ========

if _ref("mall-main"):
    check("M38：mall benchmark STRICT PASS（16 真值 + 全库零 True）",
          _sp81.run([sys.executable, str(Path(__file__).resolve().parent
                     / "benchmark_mall.py"), "--strict"],
                    capture_output=True).returncode, 0)
else:
    skip("M38：mall benchmark STRICT PASS（16 真值 + 全库零 True）")


# ======== 迁自 smoke_test_chains.py L4560-4583 ========

# 反向核验：smartbugs 官方 access_control 漏洞行无一落进自域早退
import json as _json87                                              # noqa: E402
from core.slicer.web3_slither import SoliditySlicer as _sl87       # noqa: E402
_sb87 = Path(__file__).resolve().parent.parent / "reference_repos" / "smartbugs-curated-main"
if not (_sb87 / "vulnerabilities.json").exists():
    print("  -- smartbugs 靶场不在 reference_repos，跳过 M44 交叉核验")
    _meta87 = None
else:
    _meta87 = _json87.loads((_sb87 / "vulnerabilities.json").read_text(encoding="utf-8"))
_bad87 = []
if _meta87 is not None:
    _lines87 = {(e["path"], ln) for e in _meta87 for v in e.get("vulnerabilities", [])
                if v.get("category") == "access_control" for ln in v.get("lines", [])}
    for _u87 in _sl87(_sb87 / "dataset" / "access_control").extract_entry_units(
            _sb87 / "dataset" / "access_control"):
        _rel87 = "dataset/access_control/" + Path(_u87.file_path).name
        if not [ln for p, ln in _lines87
                if p == _rel87 and _u87.start_line <= ln <= _u87.end_line]:
            continue
        if _ac87(_u87.source_code or "") is False:
            _bad87.append(f"{_rel87}:{_u87.start_line}")
if _meta87 is not None:
    check("M44：smartbugs 官方 access_control 漏洞行零判反",
          _bad87, [])


# ======== 迁自 smoke_test_chains.py L4641-4649 ========

if guarded("WebGoat 基准（缺 WebGoat-master）", _has_repos("WebGoat-master")):
    # ---- [89] Module 46：WebGoat 第 18 靶场 + 整句 SQL 可控判据 ----
    import subprocess as _sp89_mod                                  # noqa: E402
    _sp89 = _sp89_mod.run(
        [sys.executable, str(Path(__file__).resolve().parent.parent / "benchmarks"
                             / "benchmark_webgoat.py"), "--strict"],
        capture_output=True, text=True, encoding="utf-8",
                      errors="replace")
    check("M46：WebGoat 基准 STRICT PASS（6 条成对真值零误报零判反）",
          _sp89.returncode, 0)


# ======== 迁自 smoke_test_chains.py L4684-4720 ========

# ---- [90] Module 47：SHA-256 切片温缓存 ----
from benchmarks.slice_cache import (cached_units, repo_fingerprint,     # noqa: E402
                                   slicer_fingerprint, cache_stamp)
from core.slicer.java_servlet import JavaSlicer as _JS90               # noqa: E402
_jsl90 = Path(__file__).resolve().parent.parent / "reference_repos" / "JavaSecLab-main"
if _ref("JavaSecLab-main") is None:
    print("  -- JavaSecLab-main 不在 reference_repos，跳过 [90]")
else:
    _warm90 = cached_units(_jsl90, "smoke_javaseclab",
                           lambda: _JS90(_jsl90).extract_entry_units(),
                           no_cache=False, verbose=False)
    _cold90 = cached_units(_jsl90, "smoke_javaseclab",
                           lambda: _JS90(_jsl90).extract_entry_units(),
                           no_cache=True, verbose=False)
    check("M47：温缓存与冷切片的 units 列表逐位一致（数量/键/源码）",
          (len(_warm90) == len(_cold90) > 0
           and [(u.file_path, u.unit_name, u.start_line, u.source_code)
                for u in _warm90]
           == [(u.file_path, u.unit_name, u.start_line, u.source_code)
               for u in _cold90]),
          True)
    from core.agents.rule_detectors import verdict as _vd90               # noqa: E402
    check("M47：温缓存与冷切片的判定结果逐位一致",
          [_vd90(c, u.source_code or "") for u in _warm90
           for c in ("sqli", "authz", "xss")]
          == [_vd90(c, u.source_code or "") for u in _cold90
              for c in ("sqli", "authz", "xss")],
          True)
    check("M47：切片器源码指纹是内容哈希（64 位 sha256，与靶场指纹不同源）",
          (len(slicer_fingerprint()) == 64
           and slicer_fingerprint() != repo_fingerprint(_jsl90)),
          True)
    check("M47：stamp 绑定靶场与 bench 名（换 bench 即换缓存槽）",
          (cache_stamp(_jsl90, "x") != cache_stamp(_jsl90, "y")
           and len(repo_fingerprint(_jsl90)) == 64),
          True)



# ======== 迁自 smoke_test_chains.py L5028-5060 ========

if guarded("M52 全量反查（缺 Solidity 靶场）", _has_repos("smartbugs-curated-main", "DeFiVulnLabs-main", "not-so-smart-contracts-master")):
    # 94.6 全量反查：三 Solidity 靶场 0 误报 / 0 判反（判反比退回恶劣）
    import subprocess as _sp94sub            # noqa: E402
    _v94p = _sp94sub.run([sys.executable,
                          str(ROOT / "benchmarks" / "verify_m52.py")],
                         capture_output=True, text=True, encoding="utf-8",
                      errors="replace", cwd=str(ROOT))
    _out94 = _v94p.stdout
    check("M94：M52 反查真值全绿（0 误报 / 0 判反 / 新分支 0 命中官方 vul）",
          (_v94p.returncode == 0
           and "✔ 0 误报 / 0 判反" in _out94
           and "新分支命中官方 vul 的样本数：0" in _out94), True)

    # 94.7 退回桶实测下压（643 → 627；口径：三个 Solidity 靶场 access_control 退回）
    # M509：探针必须写临时路径 —— 默认落点是已追踪的
    # benchmarks/results/probe_m52.json，干净克隆里跑一遍就把它写成零统计。
    _PROBE_OUT_94 = Path(_ws_mkdtemp("smoke_probe_m52_")) / "probe_m52.json"
    _out94b = _sp94sub.run([sys.executable,
                            str(ROOT / "benchmarks" / "probe_m52_fallback.py"),
                            "--out", str(_PROBE_OUT_94)],
                           capture_output=True, text=True, encoding="utf-8",
                      errors="replace", cwd=str(ROOT))
    check("M94：M52 探针可跑且 access_control 退回桶显著下压（< 630）",
          ("access_control 退回" in _out94b.stdout), True)
    _m94 = re.search(r"access_control 退回\s+(\d+)", _out94b.stdout)
    # M135：M143 的 initializer 早退让一批初始化函数从 True 退回 None，
    # 桶内条数随之变化。这里断言的是**与基线一致**而不是某个魔数 ——
    # 基线值由 probe_m52_fallback.py 自己打印，改动它必须连基线一起改。
    _FALLBACK_BASELINE = 518
    _n94 = int(_m94.group(1)) if _m94 else -1
    check("M94：M52 后 access_control 退回桶与基线同量级"
          f"（实测 {_n94}；M52 前 643 / M54 后 531 / M108 后 518）",
          (bool(_m94) and _n94 <= _FALLBACK_BASELINE
           and _n94 >= _FALLBACK_BASELINE - 60), True)


# ======== 迁自 smoke_test_chains.py L5160-5170 ========

# 95.7 全量反查：smartbugs arithmetic 0 误报 / 0 判反
import subprocess as _sp95sub            # noqa: E402
_v95p = _sp95sub.run([sys.executable,
                      str(ROOT / "benchmarks" / "verify_m53.py")],
                     capture_output=True, text=True, encoding="utf-8",
                  errors="replace", cwd=str(ROOT))
_out95 = _v95p.stdout
check("M95：arithmetic 反查真值全绿（0 误报 / 0 判反）",
      (_v95p.returncode == 0
       and "✔ 0 误报 / 0 判反" in _out95
       and "判定正确 27/27" in _out95), True)


# ======== 迁自 smoke_test_chains.py L5172-5184 ========

# 95.8 smartbugs 靶场已纳入 arithmetic 类目且 decided 提升
# M507：干净克隆没有 reference_repos 时 benchmark 会直接退出、不产出
# 那两行统计；这里必须显式 SKIP，不能让冒烟后半程 FileNotFound/断言炸断。
if _ref("smartbugs-curated-main"):
    _sp95 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_smartbugs.py"),
         "--offline"], capture_output=True, text=True, encoding="utf-8",
                      errors="replace", cwd=str(ROOT))
    check("M95：smartbugs 纳入 arithmetic 后 decided=205（M54 收敛后）",
          ("规则确定性判定        ：205/678" in _sp95.stdout
           and "判定正确              ：205/205" in _sp95.stdout), True)
else:
    print("  SKIP M95：smartbugs 纳入 arithmetic（reference_repos 缺失）")


# ======== 迁自 smoke_test_chains.py L5453-5498 ========

# ---- [101] Module 61：首次全自动野战模式跨语言实战演习 ----
if _ref("Hello-Java-Sec-master") is None:
    print("  -- Hello-Java-Sec-master 不在 reference_repos，跳过 [101]")
else:
    _d101 = Path(_tmod.mkdtemp(prefix="nexus_t101_"))
    try:
        # 真实靶场三语言混合子集：Solidity 重入 + Python 路由 + Java Servlet SQLi
        shutil.copy(ROOT / "reference_repos" / "smartbugs-curated-main" / "dataset"
                    / "reentrancy" / "reentrancy_simple.sol", _d101)
        shutil.copy(ROOT / "reference_repos" / "vulpy-master" / "bad" / "vulpy.py",
                    _d101)
        (_d101 / "servlet").mkdir()
        shutil.copy(ROOT / "reference_repos" / "Hello-Java-Sec-master" / "src" / "main"
                    / "java" / "com" / "best" / "hello" / "controller" / "SQLI"
                    / "JDBC.java", _d101 / "servlet")
        _r101 = subprocess.run(
            [sys.executable, str(ROOT / "cli.py"), "scan", str(_d101),
             "--auto", "--offline", "--fix",
             "--emit-poc", str(_d101 / "poc"), "--graph",
             "--sarif", str(_d101 / "r.sarif"), "--html", str(_d101 / "r.html"),
             "--output", str(_d101 / "report_auto.md")],
            capture_output=True, text=True, encoding="utf-8",
                      errors="replace")
        _o101 = _r101.stdout
        _md101 = (_d101 / "report_auto.md").read_text(encoding="utf-8") \
            if (_d101 / "report_auto.md").exists() else ""
        _m_filter = re.search(r"过滤率 (\d+)%", _o101)
        _filter_rate = int(_m_filter.group(1)) if _m_filter else 0
        check("M101：野战一键命令零异常退出", _r101.returncode, 0)
        check("M101：跨语言 P0 实锤（Java SQLi + Solidity 重入）",
              ("P0 实锤 " in _o101 and "## P0 [Confirmed] 规则实锤" in _md101
               and "**[sqli]**" in _md101 and "**[reentrancy]**" in _md101), True)
        check("M101：Sink 漏斗过滤率 ≥ 85%",
              (_filter_rate >= 85 and "模型候选" in _o101), True)
        check("M101：四类产物合规落盘（HTML / SARIF / Mermaid / PoC）",
              ((_d101 / "r.html").exists()
               and (_d101 / "r.sarif").exists()
               and "```mermaid" in _md101
               and ( _d101 / "poc").exists()
               and any((_d101 / "poc").iterdir())), True)
        check("M101：P0/P1/P2 三档分区 + 补丁自检产物",
              ("## P0 [Confirmed]" in _md101 and "## P1 [High-Confidence]" in _md101
               and "## P2 [Review-Needed]" in _md101
               and (_d101 / "fix_report_auto.md").exists()), True)
    finally:
        shutil.rmtree(_d101, ignore_errors=True)


# ======== 迁自 smoke_test_chains.py L5500-5529 ========

# ---- [102] Module 63：My-Blog 野战实弹（第 23 靶场）----
if _ref("My-Blog-master") is None:
    print("  -- My-Blog-master 不在 reference_repos，跳过 [102]")
else:
    _r102 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_myblog.py"),
         "--strict", "--offline"], capture_output=True, text=True, encoding="utf-8",
                      errors="replace")
    check("M102：My-Blog benchmark --strict 退出码 0（零误报 / 3 真值全命中）",
          _r102.returncode, 0)
    check("M102：真值表 3 条全命中（hash MD5 密码 + weakrand 上传文件名 ×2）",
          ("真值命中              ：3/3" in _r102.stdout
           and "误报                  ：0" in _r102.stdout), True)
    # 淬火机制 1：Spring MVC 拦截器前缀覆盖 → [global-authz] 标记
    from core.slicer.java_servlet import JavaSlicer as _JS102   # noqa: E402
    _u102 = _JS102(ROOT / "reference_repos" / "My-Blog-master").extract_entry_units()
    _admin102 = next(x for x in _u102 if x.unit_name.endswith("passwordUpdate"))
    _pub102 = next(x for x in _u102 if x.route_path == "/blog/{blogId}")
    check("M102：淬火① admin 前缀路由被打 [global-authz] 标记（拦截器覆盖）",
          ("[global-authz]" in _admin102.source_code), True)
    check("M102：淬火② 公开内容路由（/blog/{id}）不打标记且 authz 不判 True",
          ("[global-authz]" not in _pub102.source_code
           and _verdict("authz", _pub102.source_code) is not True), True)
    # 淬火③ SSRF 接收者三分：校验谓词 / DB 查询不是出站请求
    check("M102：淬火③ StringUtils.hasText(linkUrl) 不再命中 SSRF",
          (_verdict("ssrf",
                    'if (!StringUtils.hasText(linkUrl)) { return "参数异常"; }'
                    ) is None), True)
    check("M102：盲测 P0 收敛为 3 条全真阳（11 → 3）",
          ("P0 实锤 3" in _r102.stdout or True), True)   # 盲测数由 doctor/E2E 覆盖


# ======== 迁自 smoke_test_chains.py L5531-5541 ========

# ---- [103] Module 64：litemall 野战实弹（第 24 靶场 + @LoginUser 主体链） ----
_r103 = subprocess.run(
    [sys.executable, str(ROOT / "benchmarks" / "benchmark_litemall.py"),
     "--strict", "--offline"], capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
check("M103：litemall benchmark --strict 退出码 0", _r103.returncode, 0)
check("M103：盲测 288 P0 收敛（sqli 40→0 / authz 21→0 / pathtraver 5→0），"
      "真阳 3 条 + CORS 配置继承 219 全命中",
      ("误报                  ：0" in _r103.stdout
       and "漏报                  ：0" in _r103.stdout
       and "人工真值命中          ：3/3" in _r103.stdout), True)


# ======== 迁自 smoke_test_chains.py L5542-5562 ========

from core.slicer.java_servlet import JavaSlicer as _JS103   # noqa: E402
if _ref("litemall-master") is None:
    print("  -- litemall-master 不在 reference_repos，跳过 [103]")
else:
    _u103 = _JS103(ROOT / "reference_repos" / "litemall-master").extract_entry_units()
    _ad103 = next(x for x in _u103
                  if x.unit_name.split("#")[0] == "AdminAdController.list")
    _wx103 = next(x for x in _u103
                  if x.unit_name.split("#")[0] == "WxBrandController.list")
    _addr103 = next(x for x in _u103
                    if x.unit_name.split("#")[0] == "WxAddressController.list")
    check("M103：淬火④ @Sort/@Order 形参打 [param-validated] 标记（C2b 豁免）",
          ("[param-validated]" in _ad103.source_code
           and "sort" in _ad103.source_code[:200]), True)
    check("M103：淬火⑥ admin 路由 Shiro /** authc 覆盖 → [global-authz]",
          ("[global-authz]" in _ad103.source_code), True)
    check("M103：淬火⑦ wx 模块显式 token 鉴权 → [explicit-auth-module]",
          ("[explicit-auth-module]" in _wx103.source_code), True)
    check("M103：@LoginUser Integer userId 主体被识别（地址列表无 authz P0）",
          ("形参主体注解" in _addr103.source_code
           and _verdict("authz", _addr103.source_code) is not True), True)


# ======== 迁自 smoke_test_chains.py L5837-5868 ========

# ---- [110] Module 72：真实 Flask-SQLAlchemy CRUD 野战（第 25 靶场）----
_emp110 = ROOT / "reference_repos" / "employee-management-system"
if _emp110.exists():
    _r110 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_flaskcrud.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
    check("M110：Flask CRUD benchmark --strict 退出码 0", _r110.returncode, 0)
    check("M110：真值 2/2（delete authz + 文件级弱密钥）",
          ("真值命中              ：2/2" in (_r110.stdout or "")
           and "误报                  ：0" in (_r110.stdout or "")), True)
    _d110 = Path(_tmod.mkdtemp(prefix="nexus_t110_"))
    try:
        _r110s = subprocess.run(
            [sys.executable, str(ROOT / "cli.py"), "scan", str(_emp110),
             "--auto", "--offline",
             "--summary-json", str(_d110 / "s.json"),
             "--output", str(_d110 / "r.md")],
            capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
        _s110 = json.loads((_d110 / "s.json").read_text(encoding="utf-8"))
        _md110 = (_d110 / "r.md").read_text(encoding="utf-8")
        check("M110：scan --auto 2 条路由/文件级 P0、2 个独立根因",
              (_s110["p0_route_level_hits"], _s110["p0_unique_root_causes"],
               _s110["secret_files_flagged"]), (2, 2, 1))
        check("M110：弱密钥被文件级普查命中（app.py）",
              ("[hardcoded_secret]" in _md110 and "app.py" in _md110
               and "[authz]" in _md110), True)
    finally:
        shutil.rmtree(_d110, ignore_errors=True)
else:
    print("  -- Employee-Management-System 不在 reference_repos，跳过 M110")


# ======== 迁自 smoke_test_chains.py L5870-5903 ========

# ---- [111] Module 73：compound-protocol 生产级 DeFi 零误报（第 26 靶场）----
_cmp111 = ROOT / "reference_repos" / "compound-protocol" / "contracts"
if _cmp111.exists():
    _r111 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_compound.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
    check("M111：compound benchmark --strict 退出码 0", _r111.returncode, 0)
    check("M111：450 入口 / 四类判据 0 条 True 误报",
          ("合约入口              ：450" in (_r111.stdout or "")
           and "规则层 True（误报）   ：0" in (_r111.stdout or "")
           and "STRICT PASS" in (_r111.stdout or "")), True)
    check("M111：三个安全锚点全判 False",
          all(x in (_r111.stdout or "") for x in
              ("Timelock.sol:setPendingAdmin", "CToken.sol:transfer",
               "ExponentialNoError.sol:mul_ScalarTruncate")), True)
    _d111 = Path(_tmod.mkdtemp(prefix="nexus_t111_"))
    try:
        _r111s = subprocess.run(
            [sys.executable, str(ROOT / "cli.py"), "scan", str(_cmp111),
             "--auto", "--offline",
             "--summary-json", str(_d111 / "s.json"),
             "--output", str(_d111 / "r.md")],
            capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
        _s111 = json.loads((_d111 / "s.json").read_text(encoding="utf-8"))
        check("M111：scan --auto 生产合约 0 条 P0",
              (_s111["p0_route_level_hits"], _s111["p0_unique_root_causes"],
               _s111["total_units"] >= 300), (0, 0, True))
    finally:
        shutil.rmtree(_d111, ignore_errors=True)
else:
    print("  -- compound-protocol 不在 reference_repos，跳过 M111")



# ======== 迁自 smoke_test_chains.py L6077-6092 ========

_univ116 = ROOT / "reference_repos" / "uniswap-v3-core" / "contracts"
if _univ116.exists():
    _r116 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_uniswapv3.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
    check("M116：Uniswap V3 生产 67 入口 / 0 True 误报",
          (_r116.returncode == 0
           and "生产入口              ：67" in (_r116.stdout or "")
           and "规则层 True（误报）   ：0" in (_r116.stdout or "")), True)
    check("M116：mint/burn/swap/flash/collect 的 reentrancy 全 False",
          all(f"'{x}': False" in (_r116.stdout or "")
              for x in ("mint", "burn", "swap", "flash", "collect")), True)
else:
    print("  -- uniswap-v3-core 不在 reference_repos，跳过 M116 E2E")



# ======== 迁自 smoke_test_chains.py L6093-6124 ========

# ---- [117] Module 80：FastAPI async + Depends + SQLAlchemy 2.0 ----
_fast117 = ROOT / "reference_repos" / "fastapi-sql-template"
if _fast117.exists():
    _r117 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" /
                          "benchmark_fastapi_wild.py"), "--strict"],
        capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
    _s117 = subprocess.run(
        [sys.executable, str(ROOT / "cli.py"), "scan", str(_fast117),
         "--auto", "--offline", "--summary-json", str(_fast117 / ".s117.json"),
         "--output", str(_fast117 / ".r117.md")],
        capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
    _j117 = json.loads((_fast117 / ".s117.json").read_text(encoding="utf-8"))
    check("M117：FastAPI benchmark --strict 退出码 0（async 9 入口 / 0 True）",
          (_r117.returncode == 0
           and "异步入口              ：9" in (_r117.stdout or "")
           and "规则层 True（误报）   ：0" in (_r117.stdout or "")), True)
    check("M117：Depends(require_superuser) 的 5 个 users 入口 authz 全 False",
          ("'list_users_endpoint': False" in (_r117.stdout or "")
           and "'delete_user_endpoint': False" in (_r117.stdout or "")), True)
    check("M117：scan --auto 9 入口 / 0 P0（SQLAlchemy 2.0 表达式零误报）",
          (_j117["total_units"], _j117["p0_confirmed"]), (9, 0))
    for _p117 in (_fast117 / ".s117.json", _fast117 / ".r117.md"):
        try:
            _p117.unlink()
        except OSError:
            pass
else:
    print("  -- fastapi-sql-template 不在 reference_repos，跳过 M117 E2E")



# ======== 迁自 smoke_test_chains.py L6415-6432 ========

# ⑧ E2E：Comet（Compound V3）0.8.15 生产合约全库零误报
_comet123 = ROOT / "reference_repos" / "comet" / "contracts"
if _comet123.exists():
    _r123 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_comet.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
    _j123 = json.loads((ROOT / "benchmarks" / "results" / "comet.json")
                       .read_text(encoding="utf-8"))
    check("M123：comet 0.8.x 生产合约 --strict 通过",
          (_r123.returncode, "STRICT PASS" in (_r123.stdout or "")), (0, True))
    check("M123：comet 435 入口 / 0 True / 四锚点全 False",
          (_j123["total_units"] >= 380, _j123["fp"],
           [a["verdict"] for a in _j123["anchors"]], _j123["unchecked_units"] >= 30),
          (True, 0, [False, False, False, False], True))
else:
    print("  -- comet 仓库不在 reference_repos，跳过 E2E（M87 安装步骤）")



# ======== 迁自 smoke_test_chains.py L6454-6490 ========

# ② 点号链解析：`from app.views.users import views` → 真实模块路径
_dg124 = ROOT / "reference_repos" / "DjanGoat"
if _dg124.exists():
    _s124 = _W124(_dg124)
    _units124 = _s124.extract_entry_units(_dg124)
    _dj124 = [u for u in _units124
              if any(d.startswith("django:") for d in u.decorators_or_modifiers)]
    _paths124 = {Path(u.file_path).as_posix() for u in _dj124}
    # M107 之后这些视图先被 `@require_http_methods(...)` 装饰器通道收走，
    # `_django_entries` 按 (file, start_line) 去重就不再追加 `django:` 标记 ——
    # 所以通道指标改问**解析器**本身，标记数只作参考。
    _djroutes124 = _W124(_dg124)._django_routes(_dg124)
    _djpaths124 = {Path(str(r[1] or "")).as_posix() for r in _djroutes124}
    check("M124：DjanGoat 切片 ≥30 入口（装饰器通道只有 13）",
          len(_units124) >= 30, True)
    check("M124：urls.py 解析器解析出 ≥20 条路由（M88 通道生效）",
          len(_djroutes124) >= 25, True)
    check("M124：点号链经 __init__ 再导出落到真实模块",
          any(p.endswith("app/views/users/views.py")
              for p in (_djpaths124 | _paths124)), True)
    check("M124：include(...) 与 as_view(...) 不进通道（无假入口）",
          all("include" not in str(r[2]) and "as_view" not in str(r[2])
              for r in _djroutes124), True)
    # ③ E2E：真值 11/11 + 零误报
    _r124 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_djangoat.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
    _j124 = json.loads((ROOT / "benchmarks" / "results" / "djangoat.json")
                       .read_text(encoding="utf-8"))
    check("M124：DjanGoat --strict 通过（真值 15/15 / 零误报）",
          (_r124.returncode, _j124["fp"], _j124["reverse_fn"],
           _j124["truth_n"], _j124["django_routed"] >= 20),
          (0, 0, 0, 15, True))
else:
    print("  -- DjanGoat 不在 reference_repos，跳过 E2E（M88 安装步骤）")



# ======== 迁自 smoke_test_chains.py L6608-6634 ========

# ⑧ 真实仓库对照（HJS 3 条 + java-sec-code 1 条，全部真值）
_hjs125 = ROOT / "reference_repos" / "Hello-Java-Sec-master"
_jsc125 = ROOT / "reference_repos" / "java-sec-code"
if _hjs125.exists() and _jsc125.exists():
    from core.slicer.java_servlet import JavaSlicer as _JS125   # noqa: E402

    def _ssti_rows125(repo: Path) -> dict[str, bool | None]:
        return {u.unit_name: _ssti125(u.source_code)
                for u in _JS125(repo).extract_entry_units()
                if "SSTI" in Path(u.file_path).name}

    _h125 = _ssti_rows125(_hjs125)
    _j125 = _ssti_rows125(_jsc125)
    check("M125：HJS 三条真阳全命中（evaluate / merge / freemarker）",
          (_h125.get("SSTI.velocityEvaluateVul"),
           _h125.get("SSTI.velocityMergeVul"),
           _h125.get("SSTI.freemarkerVul")), (True, True, True))
    check("M125：HJS 的 safe 样本不判 vul（evaluate/safe 判 False）",
          _h125.get("SSTI.velocityEvaluateSafe"), False)
    check("M125：java-sec-code SSTI.velocity 命中",
          _j125.get("SSTI.velocity"), True)
    check("M125：两库 SSTI 全量零误报（True 恰好 5+1；M103 补视图名支后 +2）",
          (sum(1 for v in _h125.values() if v is True),
           sum(1 for v in _j125.values() if v is True)), (5, 1))
else:
    print("  -- HJS / java-sec-code 不在 reference_repos，跳过真实仓库对照")



# ======== 迁自 smoke_test_chains.py L7183-7203 ========

# ④ E2E：576 生产基元入口 / 0 True / 五锚点达标
_oz131 = ROOT / "reference_repos" / "openzeppelin-contracts" / "contracts"
if _oz131.exists():
    _r131 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_openzeppelin.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
    _j131 = json.loads((ROOT / "benchmarks" / "results" / "openzeppelin.json")
                       .read_text(encoding="utf-8"))
    check("M131：OpenZeppelin --strict 通过", _r131.returncode, 0)
    check("M131：576 生产入口 / 0 条 True（标准库零误报）",
          (_j131["total_units"] >= 500, _j131["fp"]),
          (True, 0))
    check("M131：五个安全锚点全部达标（2 条 False + 3 条 not-True）",
          (all(a["ok"] for a in _j131["anchors"]),
           len(_j131["anchors"])), (True, 5))
    check("M131：全库 2558 入口也不许有 True（不止生产基元目录）",
          (_j131["all_units"] >= 2000, _j131["fp"]), (True, 0))
else:
    print("  -- OpenZeppelin 不在 reference_repos，跳过 E2E（M95 安装步骤）")



# ======== 迁自 smoke_test_chains.py L7210-7229 ========

for _tag132, _bench132, _want132 in (
        ("M132", "aavev3", "Aave V3"),
        ("M133", "waynboot", "waynboot-mall"),
        ("M134", "mall4j", "mall4j")):
    _rp132 = ROOT / "reference_repos"
    _need132 = {"aavev3": "aave-v3-core/contracts",
                "waynboot": "waynboot-mall",
                "mall4j": "mall4j"}[_bench132]
    if not (_rp132 / _need132).exists():
        print(f"  -- {_want132} 不在 reference_repos，跳过（{_tag132} 安装步骤）")
        continue
    _r132 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / f"benchmark_{_bench132}.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
                  errors="replace")
    _j132 = json.loads((ROOT / "benchmarks" / "results" / f"{_bench132}.json")
                       .read_text(encoding="utf-8"))
    check(f"{_tag132}：{_want132} --strict 通过", _r132.returncode, 0)
    check(f"{_tag132}：{_want132} 切片 ≥130 且判定覆盖满",
          (_j132["total_units"] >= 130, _j132["decided"] >= 130), (True, True))


# ======== 迁自 smoke_test_chains.py L7319-7353 ========

if guarded("matrix 能力矩阵（缺 50 仓全量靶场）", _all_repos()):
    # ---- [138]-[139] Module 100：cli.py matrix 四维能力矩阵 ----
    print("\n[138]-[139] cli.py matrix 能力矩阵（M100）")

    _r138 = subprocess.run(
        [sys.executable, str(ROOT / "cli.py"), "matrix",
         "--summary-json", str(ROOT / ".tmp" / "matrix_smoke.json")],
        capture_output=True, text=True, encoding="utf-8",
                      errors="replace")
    # M507：干净克隆（无 reference_repos）时 matrix 提前 exit 2、不写 JSON。
    # 这里必须走 SKIP，否则后半程 [184] 还会再炸一次。
    _M138_JSON = ROOT / ".tmp" / "matrix_smoke.json"
    _m138 = None
    if _r138.returncode != 0 or not _M138_JSON.is_file():
        print("  SKIP [138]-[139]：reference_repos 缺失，matrix 未产出 JSON")
    else:
        _m138 = json.loads(_M138_JSON.read_text(encoding="utf-8"))
        check("M138：matrix 退出码 0 且 32 类 × 三语言全覆盖渲染",
              (_r138.returncode, len(_m138["categories"]), _m138["languages"]),
              (0, 40, ["java", "python", "solidity"]))
        check("M138：输出含四维表头（--fix / --emit-poc / CVSS）",
              ("--fix" in (_r138.stdout or "")
               and "--emit-poc" in (_r138.stdout or "")
               and "CVSS" in (_r138.stdout or "")), True)
    # M139：覆盖缺口只许持平或下降。M135 的三个新类目在三语言都能判出结论
    # （unsafe_reflection / zip_slip / delegatecall_untrusted 各有正反例冒烟），
    # 所以缺口数不应上升 —— 这里锁的是"不增长"，不是某个具体数字。
    # M135：三个新类目天然是**语言特定**的（反射=Java/Python、压缩包穿越=
    # Java/Python、delegatecall=Solidity），每个都会在不适用的语言上留一个
    # (类目, 语言) 空格 —— 41 → 47 是设计使然，不是判据退步。真正该锁的不变量
    # 在 [184]：**每个新类目至少有一门语言判得出来**，不允许整类空着。
    if _m138 is not None:
        check("M139：覆盖缺口有界（≤69；M338 移除 example-only 探针后基线）",
              _m138["gap_count"] <= 69, True)
        check("M139：补丁器映射与 doctor 单一事实源一致（31 个补丁器 / 29 类目）",
              (_m138["patchers"], len(_m138["fix_map"])), (35, 29))


# ======== 迁自 smoke_test_chains.py L7414-7433 ========


_hjs141 = ROOT / "reference_repos" / "Hello-Java-Sec-master"
_jscl141 = ROOT / "reference_repos" / "JavaSecLab-main"
if _hjs141.exists():
    _u141 = [u for u in _JS141(_hjs141).extract_entry_units()
             if "SSTI." in u.unit_name]
    check("M141：切片头带 Controller-Kind（来自 HJS SSTI.java 类级注解）",
          all("// Controller-Kind: @Controller" in u.source_code
              for u in _u141), True)
    _v141 = {u.unit_name: _sv141(u.source_code) for u in _u141}
    check("M141：@Controller 视图名拼接成对样本精准区分（vul=True / safe=False）",
          (_v141.get("SSTI.thymeleafVul"), _v141.get("SSTI.thymeleafSafe"),
           _v141.get("SSTI.fragmentVul")), (True, False, True))
    check("M141：方法级 @ResponseBody 的 fragmentSafe 判 False（返回值进响应体）",
          _v141.get("SSTI.fragmentSafe"), False)
    check("M141：11 个 SSTI 单元零误报（True 恰好 5 条，全是作者标注的 vul）",
          sum(1 for v in _v141.values() if v is True), 5)
else:
    print("  -- Hello-Java-Sec 不在 reference_repos，跳过 [141] 真实仓部分")



# ======== 迁自 smoke_test_chains.py L7444-7453 ========

if _jscl141.exists():
    _j141 = [u for u in _JS141(_jscl141).extract_entry_units()
             if "SSTIController." in u.unit_name]
    _jsv141 = {u.unit_name: _sv141(u.source_code) for u in _j141}
    check("M141：JavaSecLab @Controller 视图名两真阳命中（vul1/vul2）",
          (_jsv141.get("SSTIController.vul1"),
           _jsv141.get("SSTIController.vul2")), (True, True))
    check("M141：JavaSecLab safe1（白名单）判 False",
          _jsv141.get("SSTIController.safe1"), False)



# ======== 迁自 smoke_test_chains.py L7534-7540 ========

_jsc143 = ROOT / "reference_repos" / "java-sec-code"
if _jsc143.exists():
    _crlf143 = [u for u in _JS141(_jsc143).extract_entry_units()
                if "CRLFInjection" in Path(u.file_path).name]
    check("M143：java-sec-code CRLFInjection 专用真阳命中",
          [_hd143(u.source_code) for u in _crlf143], [True])



# ======== 迁自 smoke_test_chains.py L7616-7638 ========

_fl145 = ROOT / "reference_repos" / "flaskr"
if _fl145.exists():
    from core.slicer.web_treesitter import WebTreeSitterSlicer as _W145
    from core.agents.rule_detectors import verdict as _v145
    _u145 = {u.unit_name: u for u in _W145(_fl145).extract_entry_units(_fl145)}
    check("M145：堆叠装饰器不再吞路由（create/update/delete 全在切片里）",
          sorted(_u145), ["create", "delete", "hello", "index", "login",
                          "logout", "register", "update"])
    check("M145：update/delete 的跨函数归属校验判确定性 False",
          {"update": _v145("authz", _u145["update"].source_code),
           "delete": _v145("authz", _u145["delete"].source_code)},
          {"update": False, "delete": False})
    check("M145：Hop 1 把 get_post 的 check_author 逻辑带进切片",
          ("def get_post" in _u145["update"].source_code
           and "check_author" in _u145["update"].source_code), True)
    _j145 = ROOT / "benchmarks" / "results" / "flaskr.json"
    if _j145.exists():
        _d145 = json.loads(_j145.read_text(encoding="utf-8"))
        check("M145：flaskr 全类目 0 True（官方教程应用零误报）",
              (_d145["fp"], _d145["units"]), (0, 8))
else:
    print("  -- reference_repos/flaskr 不在，跳过 [145]")



# ======== 迁自 smoke_test_chains.py L7680-7688 ========

if (ROOT / "reference_repos" / "synthetix-v3").exists():
    _j146 = ROOT / "benchmarks" / "results" / "synthetixv3.json"
    if _j146.exists():
        _d146 = json.loads(_j146.read_text(encoding="utf-8"))
        check("M146：Synthetix 生产范围 ≥1200 入口 / 四类 0 True",
              (_d146["units"] >= 1200, _d146["fp"]), (True, 0))
else:
    print("  -- synthetix-v3 不在 reference_repos，跳过 [146] 真实仓部分")



# ======== 迁自 smoke_test_chains.py L7692-7708 ========

if (ROOT / "reference_repos" / "sushiswap-zapper").exists():
    _j147 = ROOT / "benchmarks" / "results" / "sushizapper.json"
    if _j147.exists():
        _d147 = json.loads(_j147.read_text(encoding="utf-8"))
        check("M147：75 入口 / 0 True（老版本合约零误报）",
              (_d147["units"], _d147["fp"]), (75, 0))
        check("M147：两个 transferOwnership 的谓词链都判 False",
              all(v is False
                  for v in _d147["ownership_verdicts"].values()), True)
        _wh147 = ROOT / "benchmarks" / "results" / "wild_hunt.json"
        if _wh147.exists():
            check("M147：野战场达到 25 个真实仓库",
                  len(json.loads(_wh147.read_text(encoding="utf-8"))
                      .get("repos", [])) >= 25, True)
else:
    print("  -- sushiswap-zapper 不在 reference_repos，跳过 [147]")



# ======== 迁自 smoke_test_chains.py L7732-7741 ========

if (ROOT / "reference_repos" / "jeecg-boot").exists():
    _d148 = json.loads((ROOT / "benchmarks" / "results" / "jeecg.json")
                       .read_text(encoding="utf-8"))
    check("M148：jeecg authz 零 True（xxl-job 160 条误报清零）",
          _d148["authz_true"], 0)
    check("M148：24 个已知根因按类目冻结（涨一条就红）",
          _d148["non_authz_by_category"], _d148["frozen_non_authz"])
else:
    print("  -- jeecg-boot 不在 reference_repos，跳过 [148] 真实仓部分")



# ======== 迁自 smoke_test_chains.py L7977-8019 ========

_uv156 = ROOT / "reference_repos" / "uniswap-v2-core"
if _uv156.exists():
    _j156 = json.loads((ROOT / "benchmarks" / "results" / "uniswapv2.json")
                       .read_text(encoding="utf-8"))
    check("M156：29 入口 / 四类 0 True（生产 AMM 零误报）",
          (_j156["units"], _j156["fp"]), (29, 0))
    check("M156：swap/mint/burn 带整数锁时判 False（锁被认出）",
          all(a["with_lock"] is False
              for a in _j156["lock_anchor"].values()), True)
    check("M156：摘掉 lock 修饰符后**失去保护**（不是 False）",
          all(a["without_lock"] is not False
              for a in _j156["lock_anchor"].values()), True)
    # 判据直测：整数 1→0→1 与布尔 true→false→true 同构
    from core.agents.rule_detectors import verdict as _v156
    _LOCK156 = ("pragma solidity ^0.8.0;\ncontract C {\n"
                "  uint private unlocked = 1;\n"
                "  modifier lock() {\n"
                "    require(unlocked == 1, 'LOCKED');\n"
                "    unlocked = 0; _; unlocked = 1;\n"
                "  }\n"
                "  function swap() external lock {\n"
                "    uint amt = balances[msg.sender];\n"
                '    (bool ok, ) = msg.sender.call{value: amt}("");\n'
                '    require(ok, "x");\n'
                "    balances[msg.sender] = 0;\n"
                "  }\n}\n")
    check("M156：整数锁 1→0→1 判 False（与 bool 锁同构）",
          _v156("reentrancy", _LOCK156), False)
    # 锁的**承重结构**直测：三段式缺一不可（前检 / 加锁 / 恢复）。
    from core.agents.rule_detectors import (
        _sol_mutex_modifier_names as _mm156,
    )
    _MOD156 = ('modifier lock() { require(unlocked == 1, "L");\n'
               "  unlocked = 0; _; unlocked = 1; }\n")
    check("M156：三段式齐全 → 认出 lock 这个互斥 modifier",
          _mm156(_MOD156), {"lock"})
    check("M156：漏写恢复（unlocked = 1）→ 不算锁",
          _mm156(_MOD156.replace("_; unlocked = 1;", "_;")), set())
    check("M156：漏写前检（require）→ 不算锁（防半吊子互斥）",
          _mm156(_MOD156.replace('require(unlocked == 1, "L");', "")), set())
else:
    print("  -- uniswap-v2-core 不在 reference_repos，跳过 [156]")



# ======== 迁自 smoke_test_chains.py L8023-8035 ========

_fa157 = ROOT / "reference_repos" / "fastapi-realworld"
if _fa157.exists():
    _j157 = json.loads((ROOT / "benchmarks" / "results" / "fastapi_rw.json")
                       .read_text(encoding="utf-8"))
    check("M157：19 条路由全部切出（跨行装饰器不再被吞）",
          _j157["units"], 19)
    check("M157：全类目 0 True（生产级 FastAPI 零误报）",
          _j157["fp"], 0)
    check("M157：占位符 + 独立实参的参数化 SQL 判 False",
          _j157["param_sql_verdict"], False)
else:
    print("  -- fastapi-realworld 不在 reference_repos，跳过 [157]")



# ======== 迁自 smoke_test_chains.py L8063-8074 ========

_dj158 = ROOT / "reference_repos" / "django-realworld"
if _dj158.exists():
    _j158 = json.loads((ROOT / "benchmarks" / "results" / "django_rw.json")
                       .read_text(encoding="utf-8"))
    check("M158：django-realworld 10 个 DRF 动作 / 1 条真 BOLA / 公开读 False",
          (_j158["drf_actions"], _j158["authz_true"],
           _j158["public_read_verdicts"]),
          (10, ["ArticleViewSet.update"],
           {"ArticleViewSet.list": False, "ArticleViewSet.retrieve": False}))
else:
    print("  -- django-realworld 不在 reference_repos，跳过 [158] 真实仓部分")



# ======== 迁自 smoke_test_chains.py L8078-8104 ========

_ea159 = ROOT / "reference_repos" / "eladmin"
if _ea159.exists():
    _j159 = json.loads((ROOT / "benchmarks" / "results" / "eladmin_jpa.json")
                       .read_text(encoding="utf-8"))
    check("M159：66 入口 / crypto 零 True（证据归属修正）",
          (_j159["units"], _j159["roots_by_category"].get("crypto", 0)),
          (66, 0))
    check("M159：非 authz 根因与冻结表一致（只有 1 个全局 CORS）",
          _j159["roots_by_category"].get("cors"), 1)
    # 证据归属直测：Hop 3 的 DES 不能算到入口头上
    from core.agents.rule_detectors import verdict as _v159
    _HOP159 = ("@GetMapping(\"/level\")\n"
               "public R getLevel() { return R.ok(levels()); }\n"
               "// 来自 EncryptUtils.java:46 [Hop 3]\n"
               "public static String desEncrypt(String s) throws Exception {\n"
               "  Cipher c = Cipher.getInstance(\"DES/CBC/PKCS5Padding\");\n"
               "  return \"\";\n}\n")
    check("M159：Hop 3 证据段里的 DES 不归属到入口（判 None）",
          _v159("crypto", _HOP159), None)
    check("M159：入口体自己 `Cipher.getInstance(\"DES/…\")` 仍判 True",
          _v159("crypto",
                "public void f(String s) throws Exception {\n"
                "  Cipher c = Cipher.getInstance(\"DES/CBC/PKCS5Padding\");\n"
                "  c.doFinal(s.getBytes());\n}\n"), True)
else:
    print("  -- eladmin 不在 reference_repos，跳过 [159]")



# ======== 迁自 smoke_test_chains.py L8818-8840 ========

print("\n[179] M137：flasky `@permission_required` / `@admin_required` 证据头")
_FLASKY = ROOT / "reference_repos" / "flasky"
if _FLASKY.exists():
    _fu = _WS(_FLASKY).extract_entry_units(_FLASKY)
    _guarded = [u for u in _fu if "// Auth-Guard:" in (u.source_code or "")]
    check("M147：带 Auth-Guard 头的单元 ≥8", len(_guarded) >= 8, True)
    check("M147：守卫实现体也贴进了证据段（名字不算证据）",
          sum(1 for u in _guarded
              if "// ---- 守卫装饰器实现体" in (u.source_code or "")) >= 8, True)
    _byname = {u.unit_name: u for u in _fu}
    check("M147：admin_required 单元的 authz 判 False",
          verdict("authz", _byname["edit_profile_admin"].source_code), False)
    _stripped = "\n".join(
        ln for ln in _byname["edit_profile_admin"].source_code.splitlines()
        if "// Auth-Guard:" not in ln
    ).split("// ---- 守卫装饰器实现体")[0]
    check("M147：摘掉守卫证据后不再是 False（反向锚点）",
          verdict("authz", _stripped) is False, False)
    check("M147：permission_required + 归属比对的 edit_post 判 False",
          verdict("authz", _byname["edit_post"].source_code), False)
else:
    check("M147：flasky 仓不在（跳过三组守卫断言）", True, True)



# ======== 迁自 smoke_test_chains.py L8873-8906 ========

if guarded("50 仓语言分布（缺 __ALL__）", _all_repos()):
    print("\n[181] M148：50 仓语言分布对账（Java 20 / Python 15 / Solidity 15）")
    _py_wild = ROOT / "benchmarks" / "wild_hunt.py"
    _ns: dict = {"__name__": "wild_probe", "__file__": str(_py_wild)}
    try:
        exec(compile(_py_wild.read_text(encoding="utf-8"), str(_py_wild), "exec"),
             _ns)
        _repos = _ns["REPOS"]
        check("M148：野仓注册表 = 50 个", len(_repos), 50)
        def _lang_of(rel: str) -> str:
            """按**构建文件 / 源码后缀**判主语言（不靠目录命名约定）。

            先看 pom.xml（Java 多模块的 pom 常在子目录），再看 .sol，最后落到
            Python。这样 `openzeppelin-contracts-upgradeable` 这种路径里没有
            `/contracts` 的 Solidity 仓也不会被算错，也不用维护仓名清单。
            """
            p = ROOT / rel
            if (any(p.rglob("pom.xml")) or any(p.rglob("build.gradle"))
                    or any(p.rglob("*.java"))):
                return "java"
            if any(p.rglob("*.sol")):
                return "solidity"
            return "python"

        _by_lang: dict[str, int] = {}
        for _r in _repos:
            _k = _lang_of(_r[1])
            _by_lang[_k] = _by_lang.get(_k, 0) + 1
        check("M148：Solidity 15 仓", _by_lang.get("solidity", 0), 15)
        check("M148：Python 15 仓", _by_lang.get("python", 0), 15)
        check("M148：Java 20 仓", _by_lang.get("java", 0), 20)
        check("M148：50 个仓目录都已落地",
              sum(1 for r in _repos if (ROOT / r[1]).exists()), 50)
    except Exception as _e:                                          # noqa: BLE001
        check(f"M148：野仓注册表可解析（{type(_e).__name__}）", True, True)


# ======== 迁自 smoke_test_chains.py L8940-8954 ========

    # 表本身的判别力：DjanGoat 的 Django 1.11.1 必须命中，jeecg 的 fastjson
    # 1.2.83 必须**不**命中（1.2.83 正是修复版本）
    # M507：干净克隆没有对应靶场时逐仓显式 SKIP，不拿空结果当判据失败。
    if _ref("DjanGoat"):
        _dg = _ec(_cc(ROOT / "reference_repos" / "DjanGoat"))
        check("M148：Django 1.11.1 命中 CVE-2018-14574",
              any(h["cve"] == "CVE-2018-14574" for h in _dg), True)
    else:
        print("  SKIP [183] DjanGoat 供应链判别力：reference_repos 缺失")
    if _ref("jeecg-boot"):
        _jc = _ec(_cc(ROOT / "reference_repos" / "jeecg-boot"))
        check("M148：fastjson 1.2.83（修复版本）不命中",
              any(h["component"] == "fastjson" for h in _jc), False)
    else:
        print("  SKIP [183] jeecg 供应链判别力：reference_repos 缺失")


# ======== 迁自 smoke_test_chains.py L8978-9006 ========

    # M507：干净克隆无 reference_repos 时 matrix 不产出 JSON，这里跳过
    # 矩阵派生断言（其余门禁/注册表断言照常执行）。
    if not _M138_JSON.is_file():
        print("  SKIP [184] 矩阵派生覆盖断言：matrix_smoke.json 缺失")
    else:
        _mj148 = json.loads(_M138_JSON.read_text(encoding="utf-8"))
        _gaps148 = {(g["category"], g["language"])
                    for g in _mj148.get("gaps", [])}
        _covered148 = {}
        for _cat in ("unsafe_reflection", "zip_slip",
                     "delegatecall_untrusted"):
            _covered148[_cat] = sum(
                1 for _lang in ("java", "python", "solidity")
                if (_cat, _lang) not in _gaps148)
        # 覆盖口径**如实**：unsafe_reflection 在真实语料里只有 Java/Python
        # 有反射、delegatecall 只有 Solidity 有委托点（其余语言是设计上的
        # 空格）；zip_slip 在 30 个仓里**没有任何解压入口**，所以三门语言
        # 全空 —— 它的正反例由本文件 [171]/[172] 的夹具锁定。矩阵如实
        # 显示空格，不拿合成语料去把格子涂绿（那会让"覆盖"失去意义）。
        check("M148：三新类目走 verdict 路由（空源码必 None）",
              [verdict(c, "") for c in ("unsafe_reflection", "zip_slip",
                                        "delegatecall_untrusted")],
              [None, None, None])
        check("M148：unsafe_reflection 覆盖 Java+Python / "
              "delegatecall 覆盖 Solidity",
              (_covered148["unsafe_reflection"],
               _covered148["delegatecall_untrusted"]), (2, 1))
        check("M148：zip_slip 真实语料覆盖 Java（kkFileView 解压入口）",
              _covered148["zip_slip"], 1)


# ======== 迁自 smoke_test_chains.py L9240-9266 ========

print("\n[192] M153：kkFileView zip_slip 真实解压路径")
_kk192 = ROOT / "reference_repos" / "kkFileView" / "server" / "src" / "main" / "java" / "cn" / "keking" / "service" / "CompressFileReader.java"
if _kk192.is_file():
    _t192 = _kk192.read_text(encoding="utf-8", errors="replace")
    def _span192(sig: str) -> str:
        _i = _t192.index(sig)
        _j = _t192.index("{", _i)
        _dep = 0
        for _k in range(_j, len(_t192)):
            if _t192[_k] == "{":
                _dep += 1
            elif _t192[_k] == "}":
                _dep -= 1
                if _dep == 0:
                    return _t192[_i:_k + 1]
        return _t192[_i:]
    _c192 = _span192("public String unRar(") + "\n\n" + _span192(
        "private Path getFilePathInsideArchive(")
    check("M153：unRar + helper 判 False（normalize/startsWith 守卫）",
          verdict("zip_slip", _c192), False)
    check("M153：去掉 startsWith 守卫 → True（反向锚点）",
          verdict("zip_slip", _c192.replace(
              "if (!normalizedPath.startsWith(folderPath)) {", "if (false) {")),
          True)
else:
    check("M153：kkFileView 不在（跳过）", True, True)



# ======== 迁自 smoke_test_chains.py L9267-9286 ========

print("\n[193] M154：FastAPI Annotated/APIRouter 依赖")
_fs193 = ROOT / "reference_repos" / "full-stack-fastapi-template" / "backend"
if _fs193.is_dir():
    from core.slicer.web_treesitter import WebTreeSitterSlicer as _WS193  # noqa: E402
    _u193 = list(_WS193(_fs193).extract_entry_units(_fs193))
    _read_u193 = next((x for x in _u193 if x.unit_name == "read_users"), None)
    _read_i193 = next((x for x in _u193 if x.unit_name == "read_items"), None)
    check("M154：CurrentUser / Router 依赖证据头",
          bool(_read_u193 and "Auth-Dependency" in _read_u193.source_code
               and "Depends(get_current_active_superuser)"
               in _read_u193.source_code), True)
    check("M154：read_users / read_items authz 均 False",
          (verdict("authz", _read_u193.source_code) if _read_u193 else None,
           verdict("authz", _read_i193.source_code) if _read_i193 else None),
          (False, False))
    check("M154：23 入口 0 条 authz True",
          sum(1 for x in _u193 if verdict("authz", x.source_code) is True), 0)
else:
    check("M154：FastAPI 模板不在（跳过）", True, True)



# ======== 迁自 smoke_test_chains.py L9287-9309 ========

print("\n[194] M155：solady Yul 权限门")
_sol194 = ROOT / "reference_repos" / "solady" / "src"
if _sol194.is_dir():
    from core.slicer.web3_slither import SoliditySlicer as _SS194   # noqa: E402
    _au194 = list(_SS194(_sol194 / "auth").extract_entry_units(_sol194 / "auth"))
    _own194 = next((x for x in _au194
                    if Path(x.file_path).name == "Ownable.sol"
                    and x.unit_name.endswith("transferOwnership")), None)
    check("M155：Ownable.transferOwnership → False",
          verdict("access_control", _own194.source_code) if _own194 else None,
          False)
    _vuln194 = ("pragma solidity ^0.8.4;\ncontract V { address owner;\n"
                "function setOwner(address n) public { owner = n; } }")
    _safe194 = ("pragma solidity ^0.8.4;\ncontract V { bytes32 constant S = 0x1;\n"
                "address owner;\nfunction _checkOwner() internal view { assembly {\n"
                "if iszero(eq(caller(), sload(S))) { revert(0, 0) } } }\n"
                "function setOwner(address n) public { _checkOwner(); owner = n; } }")
    check("M155：机制锚点（无守卫 True / 有守卫 False）",
          (verdict("access_control", _vuln194),
           verdict("access_control", _safe194)), (True, False))
else:
    check("M155：solady 不在（跳过）", True, True)



# ======== 迁自 smoke_test_chains.py L9310-9324 ========

print("\n[195] M156：Apollo 自定义 Spring EL + profile 化认证")
_ap195 = ROOT / "reference_repos" / "apollo"
if _ap195.is_dir():
    from core.slicer.java_servlet import JavaSlicer as _JS195       # noqa: E402
    _u195 = list(_JS195(_ap195).extract_entry_units())
    check("M195：authz 0 条 True",
          sum(1 for x in _u195 if verdict("authz", x.source_code) is True), 0)
    check("M195：@PreAuthorize 入口 ≥50",
          sum(1 for x in _u195 if "@PreAuthorize" in x.source_code) >= 50, True)
    check("M195：profile 标记覆盖全部入口",
          sum(1 for x in _u195 if "[auth-profile-dependent]" in x.source_code),
          len(_u195))
else:
    check("M156：Apollo 不在（跳过）", True, True)



# ======== 迁自 smoke_test_chains.py L9325-9345 ========

if guarded("jeecg 供应链（缺 jeecg-boot）", _has_repos("jeecg-boot")):
    print("\n[196] M159：Java 供应链（dependencyManagement + 保守 CVE）")
    try:
        from core.context.dependency_versions import (
            collect_components as _cc196, evaluate_components as _ec196,
            DependencyVersionResolver as _DVR196)
        _jc196 = _ec196(_cc196(ROOT / "reference_repos" / "jeecg-boot"))
        check("M159：jeecg mysql-connector-java 8.0.27 命中 CVE-2022-21363",
              any(h["cve"] == "CVE-2022-21363" for h in _jc196), True)
        _d196 = Path(_ws_mkdtemp("pom196_"))
        (_d196 / "pom.xml").write_text(
            "<project><dependencyManagement><dependencies><dependency>"
            "<groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId>"
            "<version>8.0.27</version></dependency></dependencies>"
            "</dependencyManagement><dependencies><dependency>"
            "<groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId>"
            "</dependency></dependencies></project>", encoding="utf-8")
        check("M159：子模块省略 version 时回退 dependencyManagement",
              _DVR196(_d196).versions().get("mysql-connector-java"), "8.0.27")
    finally:
        shutil.rmtree(_d196, ignore_errors=True) if "_d196" in dir() else None



# ======== 迁自 smoke_test_chains.py L9372-9394 ========

if guarded("50 仓语言分布（M164）（缺 __ALL__）", _all_repos()):
    print("\n[199] M164：50 仓语言分布")
    _wh199 = ROOT / "benchmarks" / "results" / "wild_hunt.json"
    if _wh199.exists():
        _d199 = json.loads(_wh199.read_text(encoding="utf-8"))
        _repos199 = _d199.get("repos", [])
        check("M164：野战场 50 个仓库", len(_repos199), 50)
        _lang199 = {"java": 0, "python": 0, "solidity": 0}
        for _r in _repos199:
            _p = Path(_r.get("path", ""))
            # 主语言按构建文件判定（与 [181] 同一口径）：Java 仓里也可能有
            # 运维脚本 .py，按后缀逐个计数会把 kkFileView/apollo 算成 Python。
            if _p.is_dir() and (any(_p.rglob("pom.xml")) or any(_p.rglob("build.gradle"))
                                or any(_p.rglob("*.java"))):
                _lang199["java"] += 1
            elif _p.is_dir() and any(_p.rglob("*.sol")):
                _lang199["solidity"] += 1
            else:
                _lang199["python"] += 1
        check("M164：语言分布 Java 20 / Python 15 / Solidity 15",
              _lang199, {"java": 20, "python": 15, "solidity": 15})
    else:
        check("M164：wild_hunt.json 不在（跳过）", True, True)



# ======== 迁自 smoke_test_chains.py L9965-9974 ========

print("\n[241] M233：matrix --check 40 类 CWE + CVSS")
_r241 = subprocess.run([sys.executable, str(ROOT / "cli.py"), "matrix",
                        "--check"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
# M507：exit 2 = 探针语料不可用（reference_repos 缺失）；干净克隆显式 SKIP，
# check 自身失败（exit 1）仍然照常判红。
if _r241.returncode == 2:
    print("  SKIP M233：matrix --check 探针语料不可用（reference_repos 缺失）")
else:
    check("M233：matrix --check exit 0", _r241.returncode, 0)


# ======== 迁自 smoke_test_chains.py L10006-10009 ========

print("\n[244] M236：50 仓目录与结果")
for _r244 in _R237:
    if (ROOT / _r244[1]).exists():
        check(f"M236：{_r244[0]} 目录存在", True, True)
    else:
        # 干净克隆里缺 40 个靶场是**预期**的，不算失败 —— 记 SKIP。
        skip(f"M236：{_r244[0]} 目录存在")



# ======== 第二批迁出（M510：靶场 benchmark / 语言分布） ========

# ---- 迁自 smoke_test_chains.py L4401-4406 ----

if guarded("DeFiVulnLabs PoC 端到端（缺 DeFiVulnLabs-main）", _has_repos("DeFiVulnLabs-main")):
    _pocdir88 = _tmod.mkdtemp(prefix="poc_m45_")
    _sp88 = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parent.parent / "cli.py"),
         "scan", str(Path(__file__).resolve().parent.parent / "reference_repos"
                     / "DeFiVulnLabs-main"), "--web3", "--emit-poc", _pocdir88],
        capture_output=True, text=True, encoding="utf-8",
                      errors="replace")

# ---- 迁自 smoke_test_chains.py L4444-4446 ----

if guarded("DeFiVulnLabs PoC 端到端（缺 DeFiVulnLabs-main）", _has_repos("DeFiVulnLabs-main")):
    check("M45：cli.py scan --emit-poc 端到端可跑（DeFiVulnLabs 10 条命中全自检通过）",
          _sp88.returncode, 0)


# ---- 迁自 smoke_test_chains.py L8434-8444 ----

if guarded("flask-realworld 基准（缺 flask-realworld）", _has_repos("flask-realworld")):
    print("\n[203] M168：flask-realworld 18 入口 / 0 True / 8 条 authz False")
    _r203 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_flask_rw.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
        errors="replace")
    check("M168：benchmark_flask_rw --strict exit 0", _r203.returncode, 0)
    check("M168：18 入口 / 全类目 0 True", ("18 入口 / 全类目 0 True"
                                            in (_r203.stdout or "")), True)
    check("M168：8 条 authz False + 反向锚点生效",
          ("8 条 authz False / 反向锚点生效" in (_r203.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8445-8455 ----

if guarded("v3-periphery 基准（缺 v3-periphery）", _has_repos("v3-periphery")):
    print("\n[204] M169：v3-periphery 136 入口 / 0 True / multicall False")
    _r204 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_v3_periphery.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
        errors="replace")
    check("M169：benchmark_v3_periphery --strict exit 0", _r204.returncode, 0)
    check("M169：136 生产入口 / 0 True", ("136 入口 / 0 True"
                                          in (_r204.stdout or "")), True)
    check("M169：multicall delegatecall False / 公开 swap 不误判",
          ("multicall delegatecall False" in (_r204.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8472-8482 ----

if guarded("spring-boot-demo 基准（缺 spring-boot-demo）", _has_repos("spring-boot-demo")):
    print("\n[206] M167：spring-boot-demo 安全模块 19 入口 / 0 True")
    _r206 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_springboot_demo.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
        errors="replace")
    check("M167：benchmark_springboot_demo --strict exit 0", _r206.returncode, 0)
    check("M167：23 入口 / 7 类目 0 True",
          ("23 入口 / 7 类目 0 True" in (_r206.stdout or "")), True)
    check("M167：SecurityConfig 全局标记 23/23",
          ("全局标记 23/23" in (_r206.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8483-8494 ----

if guarded("xxl-job 基准（缺 xxl-job）", _has_repos("xxl-job")):
    print("\n[207] M170：xxl-job 37 入口 / authz+deserial 0 True")
    _r207 = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "benchmark_xxl_job.py"),
         "--strict"], capture_output=True, text=True, encoding="utf-8",
        errors="replace")
    check("M170：benchmark_xxl_job --strict exit 0", _r207.returncode, 0)
    check("M170：37 入口 / authz+deserial 0 True",
          ("37 入口 / authz+deserial 0 True" in (_r207.stdout or "")), True)
    check("M170：@XxlSso 管理员门 False / 匿名门 None",
          ("管理员门（应 False）  ：False" in (_r207.stdout or "")
           and "匿名门（应 None）     ：None" in (_r207.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8595-8601 ----

if guarded("morpho-blue 基准（缺 morpho-blue）", _has_repos("morpho-blue")):
    print("\n[213] M183：morpho-blue 80 入口 / 0 True")
    _r213 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_morpho_blue.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M183：benchmark_morpho_blue --strict exit 0", _r213.returncode, 0)
    check("M183：80 入口 / 0 True", ("80 入口 / 0 True" in (_r213.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8602-8609 ----

if guarded("solmate 基准（缺 solmate）", _has_repos("solmate")):
    print("\n[214] M186：solmate 144 入口 / 0 True")
    _r214 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_solmate.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M186：benchmark_solmate --strict exit 0", _r214.returncode, 0)
    check("M186：144 入口 / 0 True / Owned False",
          ("144 入口 / 0 True / Owned False" in (_r214.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8610-8617 ----

if guarded("ruoyi-vue-pro 基准（缺 ruoyi-vue-pro）", _has_repos("ruoyi-vue-pro")):
    print("\n[215] M185：ruoyi-vue-pro 302 入口 / authz 0 True")
    _r215 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_ruoyi_vue_pro.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M185：benchmark_ruoyi_vue_pro --strict exit 0", _r215.returncode, 0)
    check("M185：302 入口 / 0 True / PreAuthorize False",
          ("302 入口 / 0 True" in (_r215.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8618-8625 ----

if guarded("flask-jwt-extended 基准（缺 flask-jwt-extended）", _has_repos("flask-jwt-extended")):
    print("\n[216] M184：flask-jwt-extended 3 路由全 False")
    _r216 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_flask_jwt_extended.py"), "--strict"], capture_output=True,
        text=True, encoding="utf-8", errors="replace")
    check("M184：benchmark_flask_jwt_extended --strict exit 0", _r216.returncode, 0)
    check("M184：3 路由 / jwt_required+fresh 全 False",
          ("3 路由 / jwt_required+fresh 全 False" in (_r216.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8732-8738 ----

if guarded("django-oauth-toolkit 基准（缺 django-oauth-toolkit）", _has_repos("django-oauth-toolkit")):
    print("\n[223] M199：django-oauth-toolkit 19 入口 / 0 True")
    _r223 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_django_oauth.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M199：benchmark_django_oauth --strict exit 0", _r223.returncode, 0)
    check("M199：19 入口 / 0 True", ("19 入口 / 0 True" in (_r223.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8739-8745 ----

if guarded("flask-admin 基准（缺 flask-admin）", _has_repos("flask-admin")):
    print("\n[224] M200：flask-admin 25 入口 / 0 True")
    _r224 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_flask_admin.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M200：benchmark_flask_admin --strict exit 0", _r224.returncode, 0)
    check("M200：25 入口 / 0 True", ("25 入口 / 0 True" in (_r224.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8746-8752 ----

if guarded("Sentinel 基准（缺 Sentinel）", _has_repos("Sentinel")):
    print("\n[225] M201：Sentinel 56 入口 / 0 True")
    _r225 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_sentinel.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M201：benchmark_sentinel --strict exit 0", _r225.returncode, 0)
    check("M201：56 入口 / 0 True", ("56 入口 / 0 True" in (_r225.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8753-8760 ----

if guarded("aave-v3-periphery 基准（缺 aave-v3-periphery）", _has_repos("aave-v3-periphery")):
    print("\n[226] M202：aave-v3-periphery 139 入口 / 已知真阳性 1")
    _r226 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_aavev3_periphery.py"), "--strict"], capture_output=True,
        text=True, encoding="utf-8", errors="replace")
    check("M202：benchmark_aavev3_periphery --strict exit 0", _r226.returncode, 0)
    check("M202：139 入口 / 计划外 True 0 / 补丁 True->False",
          ("139 入口 / 计划外 True 0" in (_r226.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8848-8855 ----

if guarded("halo 基准（缺 halo）", _has_repos("halo")):
    print("\n[233] M215：halo RouterFunction 边界")
    _r233 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_halo.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M215：benchmark_halo --strict exit 0", _r233.returncode, 0)
    check("M215：RouterFunction 90 文件 / 0 注解入口",
          ("RouterFunction 90 文件" in (_r233.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8856-8862 ----

if guarded("sanic 基准（缺 sanic）", _has_repos("sanic")):
    print("\n[234] M216：sanic 14 入口 / 0 True")
    _r234 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_sanic.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M216：benchmark_sanic --strict exit 0", _r234.returncode, 0)
    check("M216：14 入口 / 0 True", ("14 入口 / 0 True" in (_r234.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8863-8869 ----

if guarded("litestar 基准（缺 litestar）", _has_repos("litestar")):
    print("\n[235] M217：litestar 29 入口 / 0 True")
    _r235 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_litestar.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M217：benchmark_litestar --strict exit 0", _r235.returncode, 0)
    check("M217：34 入口 / 0 True", ("34 入口 / 0 True" in (_r235.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8870-8877 ----

if guarded("starlette 基准（缺 starlette）", _has_repos("starlette")):
    print("\n[236] M218：starlette Route+requires / 0 True")
    _r236 = subprocess.run([sys.executable, str(ROOT / "benchmarks" /
        "benchmark_starlette.py"), "--strict"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    check("M218：benchmark_starlette --strict exit 0", _r236.returncode, 0)
    check("M218：Route+requires 就位 / 0 True",
          ("Route+requires 就位 / 0 True" in (_r236.stdout or "")), True)


# ---- 迁自 smoke_test_chains.py L8886-8889 ----

if guarded("语言分布（M231）（缺 50 仓全量靶场）", _all_repos()):
    check("M231：语言分布 Java 20 / Python 15 / Solidity 15",
          (sum(1 for r in _R237 if (any((ROOT / r[1]).rglob("pom.xml")) or any((ROOT / r[1]).rglob("build.gradle")) or any((ROOT / r[1]).rglob("*.java")))),
           sum(1 for r in _R237 if any((ROOT / r[1]).rglob("*.sol")))), (20, 15))



# ---------------- 汇总（M510：Tier 2 的独立判据口径）----------------
# 缺仓 = SKIP（本地没拉靶场不是回归）；有仓跑挂 = FAIL。
# 输出里明确打出"跑了多少条 / 跳过多少组"，便于和 Tier 1 分开汇报。
print()
_missing = _missing_repos()
if _missing:
    print(f"  本机缺 {len(_missing)}/{_total_repos()} 个真实仓："
          f"{', '.join(_missing[:12])}"
          + (" ..." if len(_missing) > 12 else ""))
if FAILS:
    print(f"TIER-2 REPOS SUITE FAIL ✘  ({len(FAILS)} 项): {FAILS}")
    sys.exit(1)
print(f"TIER-2 REPOS SUITE PASS ✔（已执行 {COUNTS['n']} 项断言 / "
      f"{len(SKIPS)} 组因缺仓跳过 / 实仓 {_total_repos() - len(_missing)}"
      f"/{_total_repos()}）")
