"""M527：`cli.py` 的 35 类补丁器实现与注册表（从主入口迁出）。

纯搬迁：函数体、常量、注册表顺序全部未改。`cli.py` 仍通过兼容 re-export
暴露 `_fix_*` / `_verify_fixes_any` / `DOCTOR_PATCHERS` 等名字，外部
`from cli import ...` 与 `--fix` 行为 100% 不变。
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

from core.models import base_unit_name  # noqa: E402

_WIRING_SOURCE_RE = re.compile(r"来源\s+([^\s]+)")


def _reslice_for_fix(repo: Path, unit_name: str):
    """补丁写入后重新切片并取回同一入口（剥 `#N` 后缀比对）。

    清缓存是硬前提：`java_impl_resolver._FILE_CACHE` 按路径缓存不看 mtime，
    不清空的话重切片读到的还是补丁前的旧内容 —— "补丁后仍 True"就是
    缓存造出来的假结论。`DependencyVersionResolver` / `view_templates`
    都按次实例化/读盘，无需额外清理。
    """
    from core.context.java_impl_resolver import _FILE_CACHE
    _FILE_CACHE.clear()
    from core.slicer.java_servlet import JavaSlicer
    return next((x for x in JavaSlicer(repo).extract_entry_units()
                 if base_unit_name(x.unit_name) == base_unit_name(unit_name)), None)


def _verify_fixes(repo: Path, units: list, out_path: str | Path = "fix_report.md") -> None:
    """对规则层判 True 的确定性命中生成补丁并自检（sqli / xss / deserial）。

    只处理**规则层确定性命中**：模型命中没有可机械验证的修复模板，
    让 LLM 生成补丁再让 LLM 验收等于自己给自己判卷。
    自检 = 把补丁写进被审计仓库重新切片、重跑对应规则；验证不过的
    补丁一律不推荐 —— 一个"修完规则还报"的补丁比不修更危险。
    工作树在 finally 里还原（`newline=""` 字节级往返，Windows 文本模式
    会把还原变成 CRLF 篡改），`--fix` 从不留下未声明的文件变更。
    **验证器只能验证"规则收口"，验证不了"补丁语义正确"—— diff 必须打给人。**
    """
    from core.agents.rule_detectors import verdict as rule_verdict

    buckets: dict[str, list] = {"sqli": [], "xss": [], "deserial": []}
    for u in units:
        try:
            for cat in buckets:
                if rule_verdict(cat, u.source_code) is True:
                    buckets[cat].append(u)
        except Exception:
            continue
    if not any(buckets.values()):
        print("\n补丁自检：没有规则层判 True 的命中，无需修复")
        return
    print(f"\n补丁自检：sqli {len(buckets['sqli'])} / xss {len(buckets['xss'])} / "
          f"deserial {len(buckets['deserial'])} 条规则层命中")

    lines = ["# 补丁自检（sqli `${}`→`#{}` / xss `th:utext`→`th:text` /"
             " deserial fastjson→1.2.83）", ""]
    fixed = (_fix_sqli_targets(repo, buckets["sqli"], lines)
             + _fix_xss_targets(repo, buckets["xss"], lines)
             + _fix_deserial_targets(repo, buckets["deserial"], lines))
    out = Path(out_path)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"  生成并验证通过 {fixed} 个补丁 → {out}")


def _fix_sqli_targets(repo: Path, targets: list, lines: list) -> int:
    """`${}` → `#{}`：只对切片里贴了 Mapper XML 语句的 sqli 命中生效。"""
    if not targets:
        return 0
    fixed = 0
    seg_re = re.compile(r"// 来自 (\S+\.xml)[^\n]*\n(.*?)(?=\n// 来自 |\Z)", re.S)
    for u in targets:
        for m in seg_re.finditer(u.source_code):
            xml_name, body = m.group(1), m.group(2)
            if "${" not in body:
                continue
            hit = next(repo.rglob(xml_name), None)
            if hit is None:
                continue
            with open(hit, encoding="utf-8", errors="replace", newline="") as fh:
                original = fh.read()
            # 替换必须用函数：替换串里写 r"#\{\1\}" 会把 `\{` 原样留在结果里
            # （实测产出 `#\{name\}`，规则验证还通过了 —— 坏补丁骗过规则）。
            patched = re.sub(r"\$\{(\w+)\}", lambda mm: "#{" + mm.group(1) + "}", original)
            if patched == original:
                continue
            try:
                with open(hit, "w", encoding="utf-8", newline="") as fh:
                    fh.write(patched)
                u2 = _reslice_for_fix(repo, u.unit_name)
                from core.agents.rule_detectors import verdict as rule_verdict
                v2 = rule_verdict("sqli", u2.source_code) if u2 else None
            finally:
                with open(hit, "w", encoding="utf-8", newline="") as fh:
                    fh.write(original)      # 还原，不留变更
                from core.context.java_impl_resolver import _FILE_CACHE
                _FILE_CACHE.clear()
            if v2 is False:
                fixed += 1
                diff = difflib.unified_diff(
                    original.splitlines(), patched.splitlines(),
                    fromfile=f"a/{xml_name}", tofile=f"b/{xml_name}", lineterm="")
                lines += [f"## [sqli] {u.unit_name}（`{xml_name}`）", "```diff",
                          *diff, "```", "",
                          "> 自检通过：重切片 + 重跑 sqli 规则 → False。",
                          "> 注意 `${}`→`#{}` 把值改为绑定参数；order by / 列名等",
                          "> **标识符拼接**场景不能这样修，应改白名单 —— 需人工确认。", ""]
            else:
                lines += [f"## [sqli] {u.unit_name}（`{xml_name}`）",
                          f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


_TPL_FILE_RE = re.compile(r"//\s+(\S+\.(?:html|ftl|jsp)):\d+")
_TPL_HIT_RE = re.compile(r"//\s*>>?\s*(\d+)\s*\|\s?(.*)")


def _fix_xss_targets(repo: Path, targets: list, lines: list) -> int:
    """`th:utext=` → `th:text=`：模板文件路径从切片段头精确反解。

    只改"关联视图模板"证据块里标了 `>>` 的渲染点行，不整文件替换 ——
    模板里别的 `th:utext` 可能渲染的是别的（已编码的）键。
    """
    if not targets:
        return 0
    fixed = 0
    for u in targets:
        i = u.source_code.find("关联视图模板")
        if i < 0:
            lines += [f"## [xss] {u.unit_name}",
                      "- 切片里没有模板渲染证据段，跳过（无确定性修复模板）", ""]
            continue
        seg = u.source_code[i:]
        fm = _TPL_FILE_RE.search(seg)
        hits = [(int(n), raw) for n, raw in _TPL_HIT_RE.findall(seg)
                if "th:utext=" in raw.lower()]
        if fm is None or not hits:
            lines += [f"## [xss] {u.unit_name}",
                      "- 证据段里解析不到模板文件或 th:utext 渲染点，跳过", ""]
            continue
        rel = fm.group(1)
        tpl = repo / rel
        if not tpl.is_file():
            tpl = next(repo.rglob(Path(rel).name), None)   # 配置根与仓库根不同级时兜底
        if tpl is None:
            lines += [f"## [xss] {u.unit_name}",
                      f"- 模板文件 `{rel}` 不在仓库内，跳过", ""]
            continue
        with open(tpl, encoding="utf-8", errors="replace", newline="") as fh:
            original = fh.read()
        patched_lines = original.splitlines(keepends=True)
        changed: list[int] = []
        for n, _raw in hits:
            if 1 <= n <= len(patched_lines):
                new = patched_lines[n - 1].replace("th:utext=", "th:text=")
                if new != patched_lines[n - 1]:
                    patched_lines[n - 1] = new
                    changed.append(n)
        if not changed:
            continue
        patched = "".join(patched_lines)
        try:
            with open(tpl, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            u2 = _reslice_for_fix(repo, u.unit_name)
            from core.agents.rule_detectors import verdict as rule_verdict
            v2 = rule_verdict("xss", u2.source_code) if u2 else None
        finally:
            with open(tpl, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(
                original.splitlines(), patched.splitlines(),
                fromfile=f"a/{rel}", tofile=f"b/{rel}", lineterm="")
            lines += [f"## [xss] {u.unit_name}（`{rel}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 xss 规则 → False。"
                      "（th:text 自动转义；如该值本应承载富文本，需人工确认。）", ""]
        else:
            lines += [f"## [xss] {u.unit_name}（`{rel}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


_FASTJSON_SAFE_VERSION = "1.2.83"


def _fastjson_pom_patches(repo: Path) -> list[tuple[Path, str, str]]:
    """定位 fastjson 依赖的版本声明，产出 (pom, 原文, 补丁后文本)。

    版本可能直接写在 `<version>` 里，也可能经 `<properties>` 占位符
    （`${fastjson.version}`）—— 占位符必须改属性定义，只改引用处等于没改。
    """
    out: list[tuple[Path, str, str]] = []
    seen: set[Path] = set()
    for pom in sorted(repo.rglob("pom.xml")):
        if pom in seen or "target" in pom.parts:
            continue
        try:
            # M507：read_text 的 newline 参数是 Python 3.13 才新增的；
            # Linux 服务器 / CI 默认 3.11/3.12 会直接 TypeError。用 open() 兜底。
            with open(pom, "r", encoding="utf-8", errors="replace",
                      newline="") as fh:
                text = fh.read()
        except OSError:
            continue
        if "<artifactId>fastjson</artifactId>" not in text:
            continue
        seen.add(pom)
        new_text = text
        for dm in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
            blk = dm.group(1)
            if "<artifactId>fastjson</artifactId>" not in blk:
                continue
            vm = re.search(r"<version>([^<]+)</version>", blk)
            if not vm:
                continue
            val = vm.group(1).strip()
            if val.startswith("${") and val.endswith("}"):
                prop = val[2:-1].strip()
                pm = re.search(rf"<({re.escape(prop)})>([^<]*)</\1>", new_text)
                if pm:
                    new_text = new_text[:pm.start(2)] + _FASTJSON_SAFE_VERSION \
                        + new_text[pm.end(2):]
            else:
                s, e = vm.span(1)
                new_text = new_text[:s] + _FASTJSON_SAFE_VERSION + new_text[e:]
        if new_text != text:
            out.append((pom, text, new_text))
    return out


def _fix_deserial_targets(repo: Path, targets: list, lines: list) -> int:
    """fastjson 版本 → 1.2.83（默认 safeMode）：版本决定结论的类目，
    修复落在 pom.xml 而不是代码 —— 这本身就是"版本是代码给不出的事实"
    的反向应用。"""
    if not targets:
        return 0
    patches = _fastjson_pom_patches(repo)
    if not patches:
        for u in targets:
            lines += [f"## [deserial] {u.unit_name}",
                      "- 仓库内没有带版本声明的 fastjson 依赖，跳过", ""]
        return 0
    fixed = 0
    try:
        for pom, _original, patched in patches:
            with open(pom, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
        u2 = _reslice_for_fix(repo, targets[0].unit_name)
        from core.agents.rule_detectors import verdict as rule_verdict
        v2 = rule_verdict("deserial", u2.source_code) if u2 else None
    finally:
        for pom, original, _patched in patches:
            with open(pom, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        from core.context.java_impl_resolver import _FILE_CACHE
        _FILE_CACHE.clear()
    if v2 is False:
        fixed = len(targets)
        for pom, original, patched in patches:
            diff = difflib.unified_diff(
                original.splitlines(), patched.splitlines(),
                fromfile=f"a/{pom.relative_to(repo).as_posix()}",
                tofile=f"b/{pom.relative_to(repo).as_posix()}", lineterm="")
            lines += ["```diff", *diff, "```"]
        names = ", ".join(u.unit_name for u in targets)
        lines += ["", f"> 自检通过：{names}",
                  "> 重切片 + 重跑 deserial 规则 → False（fastjson 1.2.83 起"
                  " 默认 safeMode，autoType 不可劫持）。", ""]
    else:
        lines += [f"## [deserial] {', '.join(u.unit_name for u in targets)}",
                  f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


# ---------------- Module 14：Python / Solidity 确定性补丁 ----------------

def _verify_fixes_any(repo: Path, units: list, out_path: str | Path = "fix_report.md") -> None:
    """按语言把命中分发给对应的确定性修复器（Java/Python/Solidity）。

    语言判定复用规则层的识别函数 —— 同一套"这是什么代码"的口径，
    避免路由判 Python、规则判 Java 的分裂。
    """
    from core.agents.rule_detectors import _looks_python, _looks_solidity
    # 每次扫描重建补丁报告：旧实现 append 到上次的 fix_report，重复 --fix 时
    # patches_verified 会把上一轮 diff 也算进来（VAmPI 实测 1 条报成 2 条）。
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("", encoding="utf-8")
    py = [u for u in units if _looks_python(u.source_code)]
    sol = [u for u in units if _looks_solidity(u.source_code)]
    rest = [u for u in units if not _looks_python(u.source_code)
            and not _looks_solidity(u.source_code)]
    n = 0
    report: list[str] = ["# 补丁自检（Python 参数化 / Solidity CEI）", ""]
    n += _fix_jwt_weakness(repo, units, report)
    if py:
        n += _fix_python_sqli(repo, py, report)
        n += _fix_python_deserial(repo, py, report)
        n += _fix_python_shell(repo, py, report)
        n += _fix_python_yaml(repo, py, report)
        n += _fix_python_redirect(repo, py, report)
        n += _fix_hardcoded_secret(repo, py, report)
        # M140：Python 侧 Zip Slip（`extractall(..., filter="data")`）
        n += _fix_zip_slip(repo, py, report)
        # M157：第 31 类 —— Python UploadFile 文件名校验
        n += _fix_unrestricted_upload(repo, py, report)
        # M171/M172：第 33、34 类
        n += _fix_nosqli(repo, py, report)
        n += _fix_log_injection(repo, py, report)
        n += _fix_csrf_disabled(repo, py, report)
        n += _fix_regex_dos(repo, py, report)
        n += _fix_file_delete(repo, py, report)
    if sol:
        n += _fix_solidity_txorigin(repo, sol, report)
        n += _fix_solidity_reentrancy(repo, sol, report)
        n += _fix_solidity_initiator(repo, sol, report)
        n += _fix_solidity_onlyowner(repo, sol, report)
        n += _fix_solidity_arith_guard(repo, sol, report)
        n += _fix_solidity_unchecked_wrap(repo, sol, report)
        # M141：不受信 delegatecall → 目标收窄到 address(this)
        n += _fix_solidity_delegatecall(repo, sol, report)
        # M158：第 32 类 —— ecrecover 零地址校验 + nonce 消费
        n += _fix_solidity_ecrecover(repo, sol, report)
        # M187/M188：第 35、36 类
        n += _fix_solidity_erc20_return(repo, sol, report)
        n += _fix_solidity_oracle_stale(repo, sol, report)
    if rest:
        n += _fix_cors_config(repo, rest, report)
        n += _fix_hardcoded_secret(repo, rest, report)
        n += _fix_mp_concat(repo, rest, report)
        # M106：第 19、20 类 —— 两个 Java 侧确定性补丁
        n += _fix_java_ssti_viewname(repo, rest, report)
        n += _fix_java_header_injection(repo, rest, report)
        n += _fix_java_mass_assignment(repo, rest, report)
        n += _fix_java_weakrand(repo, rest, report)
        # M139/M140：第 23、24 类 —— 反射白名单 / 解压前缀校验
        n += _fix_java_unsafe_reflection(repo, rest, report)
        n += _fix_zip_slip(repo, rest, report)
        # M157：第 31 类 —— Java MultipartFile 文件名校验
        n += _fix_unrestricted_upload(repo, rest, report)
        # M171/M172：第 33、34 类
        n += _fix_nosqli(repo, rest, report)
        n += _fix_log_injection(repo, rest, report)
        n += _fix_csrf_disabled(repo, rest, report)
        n += _fix_regex_dos(repo, rest, report)
        n += _fix_java_jndi(repo, rest, report)
        n += _fix_file_delete(repo, rest, report)
        _verify_fixes(repo, rest, out_path)
    if n:
        out = Path(out_path)
        out.open("a", encoding="utf-8").write("\n".join(report) + "\n")
    if not (py or sol or rest):
        print("\n补丁自检：没有规则层判 True 的命中，无需修复")


def _py_parametrize_call(node) -> object | None:
    """把 ast 层的注入型 execute 实参改写为参数化形态，返回新 Call 节点。

    支持四种拼接形态（vulpy 实测三种）：
      `"..." % x` / `f"...{x}..."` / `"...{}".format(x)` / `"..." + x`
    全部归一为 `execute("... ? ...", (x,))`。`%` 占位符 `%s/%d/%f`
    与 `{}` 都替换成 DB-API 的 `?`。无法识别的形态返回 None（不生成
    补丁 —— 宁可不修也不产坏补丁）。
    """
    import ast as _ast

    call = node
    if not (isinstance(call, _ast.Call) and isinstance(call.func, _ast.Attribute)
            and call.func.attr == "execute" and call.args):
        return None
    sql_node = call.args[0]
    sql_parts: list[str] = []
    values: list[_ast.expr] = []

    def literal_of(n: _ast.expr) -> str | None:
        return n.value if isinstance(n, _ast.Constant) and isinstance(n.value, str) else None

    def walk(n: _ast.expr) -> bool:
        lit = literal_of(n)
        if lit is not None:
            sql_parts.append(lit)
            return True
        if isinstance(n, _ast.BinOp) and isinstance(n.op, _ast.Mod):
            if not walk(n.left):
                return False
            vals = n.right.elts if isinstance(n.right, _ast.Tuple) else [n.right]
            values.extend(vals)
            return True
        if isinstance(n, _ast.BinOp) and isinstance(n.op, _ast.Add):
            # M152 实测缺口：原实现要求左右**都是字面量**，于是
            # `"select ... " + uid` 这种最常见的拼接根本进不了 edits，
            # 规则判 True 却永远修不了。右操作数只要是表达式就当作绑定值；
            # 左边继续递归（覆盖 "a" + b + c 的左结合形态）。
            if not walk(n.left):
                return False
            if literal_of(n.right) is not None:
                sql_parts.append(literal_of(n.right))
            else:
                # 拼接点必须补一个 ? 占位符：只把值挪进参数元组而 SQL 里
                # 不留占位符，会得到 "where id = " 这种把整段值丢掉的
                # 坏补丁 —— 规则层却会因为"看见参数化调用"判 False。
                sql_parts.append("?")
                values.append(n.right)
            return True
        if isinstance(n, _ast.JoinedStr):
            for part in n.values:
                if isinstance(part, _ast.Constant):
                    sql_parts.append(part.value)
                else:
                    sql_parts.append("?")
                    values.append(part.value)
            return True
        if isinstance(n, _ast.Call) and isinstance(n.func, _ast.Attribute) \
                and n.func.attr == "format" and literal_of(n.func.value) is not None:
            sql_parts.append(n.func.value.value)
            values.extend(n.args)
            return True
        return False

    if not walk(sql_node) or not values:
        return None
    sql = "".join(sql_parts)
    sql = re.sub(r"%[sdf]", "?", sql)
    sql = sql.replace("{}", "?")
    new_args = [_ast.Constant(value=sql),
                _ast.Tuple(elts=list(values), ctx=_ast.Load())]
    return _ast.Call(func=call.func, args=new_args, keywords=[])


def _fix_python_deserial(repo: Path, targets: list, lines: list) -> int:
    """Python yaml.load → yaml.safe_load 补丁（Module 25，第 6 类确定性修复）。

    只对 deserial 判 True 且源码里有 `yaml.load(` 的单元动手。ast 定位
    `Call(func=Attribute(attr='load'))`，改名 `safe_load` 并丢弃 Loader
    实参（safe_load 不收 Loader kwarg）。重切片 + 重跑 deserial 规则
    自检，与 py-sqli 补丁同一套闭环；pickle 没有等价安全 API，不生成
    补丁（宁可不修也不产坏补丁）。
    """
    import ast as _ast
    from core.agents.rule_detectors import verdict as rule_verdict

    fixed = 0
    for u in targets:
        if rule_verdict("deserial", u.source_code) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        try:
            tree = _ast.parse(original)
        except SyntaxError:
            continue
        edits: list[tuple[int, int, int, int, str]] = []
        has_load = False
        for node in _ast.walk(tree):
            if not (isinstance(node, _ast.Call)
                    and isinstance(node.func, _ast.Attribute)
                    and node.func.attr == "load"
                    and isinstance(node.func.value, _ast.Name)
                    and node.func.value.id == "yaml"):
                continue
            has_load = True
            # `load` → `safe_load`（只改属性名那段，yaml 对象保持原样）
            edits.append((node.func.value.end_lineno, node.func.value.end_col_offset,
                          node.func.end_lineno, node.func.end_col_offset,
                          ".safe_load"))
            # 丢弃 Loader 实参：safe_load 不收 kwarg，留着会 TypeError
            for kw in node.keywords:
                edits.append((kw.lineno, kw.col_offset,
                              kw.end_lineno, kw.end_col_offset, ""))
        if not has_load:
            continue
        src_lines = original.splitlines(keepends=True)
        ok = True
        for l1, c1, l2, c2, new in sorted(edits, reverse=True):
            if l1 != l2:
                ok = False          # Loader 跨行的形态交给人工，不产坏补丁
                break
            src_lines[l1 - 1] = src_lines[l1 - 1][:c1] + new + src_lines[l1 - 1][c2:]
        if not ok:
            continue
        patched = "".join(src_lines)
        try:
            _ast.parse(patched)      # 补丁必须仍是合法 Python
        except SyntaxError:
            continue
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web_treesitter import WebTreeSitterSlicer
            u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("deserial", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [py-deserial] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 deserial 规则 → False"
                      "（safe_load 值域锁死在基础类型）。", ""]
        else:
            lines += [f"## [py-deserial] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


def _fix_python_sqli(repo: Path, targets: list, lines: list) -> int:
    """Python SQLi 参数化补丁：拼接实参 → `execute("... ?", (x,))`。

    用 ast 定位与改写（正则配平嵌套括号在真实代码上必然踩坑），
    ast.unparse 生成调用片段，行级替换；重切片 + 重跑 sqli 规则自检。
    """
    import ast as _ast

    fixed = 0
    for u in targets:
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        try:
            tree = _ast.parse(original)
        except SyntaxError:
            continue
        edits: list[tuple[int, int, int, int, str]] = []   # (l1,c1,l2,c2,new)
        for node in _ast.walk(tree):
            new = _py_parametrize_call(node)
            if new is not None:
                edits.append((node.lineno, node.col_offset,
                              node.end_lineno, node.end_col_offset,
                              _ast.unparse(new)))
        if not edits:
            continue
        src_lines = original.splitlines(keepends=True)
        for l1, c1, l2, c2, new in sorted(edits, reverse=True):
            if l1 == l2:
                src_lines[l1 - 1] = src_lines[l1 - 1][:c1] + new + src_lines[l1 - 1][c2:]
        patched = "".join(src_lines)
        try:
            _ast.parse(patched)          # 补丁必须仍是合法 Python
        except SyntaxError:
            continue
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web_treesitter import WebTreeSitterSlicer
            from core.agents.rule_detectors import verdict as rule_verdict
            u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            if u2 is None and getattr(u, "snippet", False):
                # 单文件/片段模式没有 Flask 工程可重切；直接对补丁后全文
                # 重跑规则，仍是 True→False 的真实自检。
                v2 = rule_verdict("sqli", patched)
            else:
                v2 = rule_verdict("sqli", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [py-sqli] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 sqli 规则 → False。", ""]
        else:
            lines += [f"## [py-sqli] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


_SOLID_EXT_LINE_RE = re.compile(
    r"\.\s*call\s*\{[^}]*value:|\.\s*call\s*\.\s*value\s*\(|\.send\s*\(|\.transfer\s*\(")
_SOLID_DED_LINE_RE = re.compile(
    r"^\s*[\w\[\]\.]+\s*(?:-=|\s*=\s*0\s*;)")


def _sol_slice_line_to_file(u, src_idx: int) -> int:
    """切片 source_code 的行索引 → 源文件的行号（1-based）。

    切片头部可能有多行注入注释（`// contract: X` / `// pragma: solidity …`
    —— M53 加了后者），它们**不属于**源文件。直接用
    `u.start_line + src_idx - 1` 会整体偏移 1 行，补丁写到错误的行上
    （实测 CEI 补丁自检因此判不出"规则翻转 False"）。

    口径：切片头部的连续注释行（以 `//` 开头）数 = 偏移量，源文件行号
    从 `u.start_line` 起算，头部行不算。
    """
    src_lines = u.source_code.splitlines()
    header = 0
    for ln in src_lines:
        if ln.lstrip().startswith("//"):
            header += 1
        else:
            break
    # 切片第 header 行（0-based）= 源文件第 u.start_line 行，逐行 +1 对应。
    # 实测锚点：Bank.sol withdraw start_line=4，切片 idx3 的外转行 = 文件第 5 行。
    return u.start_line + (src_idx - header)


def _fix_solidity_reentrancy(repo: Path, targets: list, lines: list) -> int:
    """Solidity CEI 补丁：把"外转之后的清零/扣减行"移到外转之前。

    只处理两行紧邻（间隔 ≤ 6 行）的单纯反序 —— 复杂控制流（条件分支里
    的扣减、多处扣减）行交换语义不可靠，一律跳过交人工。自检同前：
    重切片 + 重跑 reentrancy 规则。
    """
    fixed = 0
    for u in targets:
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        file_lines = original.splitlines(keepends=True)
        # 切片首行是 "// contract: X" 注入行（可能还有 "// pragma:"）；
        # source_code 第 idx 行对应文件第 _sol_slice_line_to_file 行。
        src_lines = u.source_code.splitlines()
        ext_idx = ded_idx = None
        for i, ln in enumerate(src_lines):
            if ext_idx is None and _SOLID_EXT_LINE_RE.search(ln):
                ext_idx = i
            elif ext_idx is not None and ded_idx is None \
                    and _SOLID_DED_LINE_RE.search(ln) \
                    and re.search(r"[Bb]alance|[Dd]eposit|shares|stake|funds|credit", ln):
                ded_idx = i
                break
        if ext_idx is None or ded_idx is None or ded_idx - ext_idx > 6 \
                or ext_idx == 0:
            continue
        f_ext = _sol_slice_line_to_file(u, ext_idx)
        f_ded = _sol_slice_line_to_file(u, ded_idx)
        if not (1 <= f_ext <= len(file_lines) and 1 <= f_ded <= len(file_lines)):
            continue
        patched_lines = list(file_lines)
        patched_lines[f_ext - 1], patched_lines[f_ded - 1] = \
            patched_lines[f_ded - 1], patched_lines[f_ext - 1]
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web3_slither import SoliditySlicer
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            from core.agents.rule_detectors import verdict as rule_verdict
            v2 = rule_verdict("reentrancy", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [sol-reentrancy] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 reentrancy 规则 → False（CEI 正序）。",
                      "> 注意：若扣减可能 revert（余额不足），先扣减后转账的顺序", 
                      "> 同时改变了失败语义 —— 需人工确认回滚路径。", ""]
        else:
            lines += [f"## [sol-reentrancy] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


def _fix_solidity_initiator(repo: Path, targets: list, lines: list) -> int:
    """补丁第 9 类（Module 40）：executeOperation 回调插 initiator 校验。

    Aave 借贷池回调 `executeOperation` 缺 `require(initiator == address(this))`
    时任何人可直调回调转走资产（M34 判据的真值形态）。修复 = 在函数体
    `{` 后插入 initiator 恒等校验（形参名从签名抓：initiator/_initiator），
    重切片 + 重跑 access_control 翻 False 才算自检通过，finally 字节级还原。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if "executeOperation" not in src:
            continue
        if rule_verdict("access_control", src) is not True:
            continue
        pm = re.search(r"executeOperation\s*\([^)]*\b(?:_)?initiator\b", src)
        if not pm:
            continue
        im = re.search(r"address\s+(?:payable\s+)?(_?initiator)\b", src)
        if not im:
            continue
        init_var = im.group(1)
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        # 在 executeOperation 函数体 `{` 之后插入校验行（取入口行区间内
        # 签名的第一个 `{`；插入行带原文件缩进 8 空格的兜底——按函数体
        # 首个非空行的缩进对齐更稳）。
        lines_all = original.splitlines(keepends=True)
        insert_at = None
        indent = "        "
        for i in range(max(0, u.start_line - 1), min(u.end_line, len(lines_all))):
            if i < u.start_line - 1:
                continue
            if "executeOperation" in lines_all[i]:
                # 找签名 `{`：若在本行，插入点 = 下一行；若签名跨行，
                # 继续向下找首个 `{`
                seg = lines_all[i]
                if "{" in seg:
                    insert_at = i + 1
                else:
                    for j in range(i + 1, min(u.end_line, len(lines_all))):
                        if "{" in lines_all[j]:
                            insert_at = j + 1
                            break
                break
        if insert_at is None:
            continue
        # 缩进对齐：看插入点前一非空行
        for k in range(insert_at - 1, -1, -1):
            t = lines_all[k].lstrip()
            if t and not t.startswith("//"):
                indent = lines_all[k][: len(lines_all[k]) - len(t)]
                break
        stmt = (f'{indent}require({init_var} == address(this), '
                f'"Unauthorized initiator");\n')
        patched_lines = lines_all[:insert_at] + [stmt] + lines_all[insert_at:]
        patched = "".join(patched_lines)
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web3_slither import SoliditySlicer
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("access_control", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [sol-initiator] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 access_control 规则 → False。",
                      "> 回调只允许本合约发起的闪贷触发，外部直调 revert。", ""]
        else:
            lines += [f"## [sol-initiator] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


_PY_SHELL_TRUE_RE = re.compile(
    r"((?:subprocess\.\w+|os\.system)\s*\()([^;]{0,200}?shell\s*=\s*True[^;]{0,80}?\))",
    re.S)


def _fix_python_shell(repo: Path, targets: list, lines: list) -> int:
    """补丁第 10 类（Module 40）：Python `shell=True` 改列表传参。

    `subprocess.run(cmd, shell=True, ...)` → `subprocess.run(
    shlex.split(cmd), ...)`：拆掉 shell 解释层，注入面消失（元字符不再
    被 /bin/sh 解释）。os.system 形态的命令拼接太自由（整串含重定向等
    shell 语义），不能机械改写 —— 不处理，宁可不修也不产坏补丁。
    需要时在文件头补 `import shlex`。自检同前：重切片 cmdi 翻 False。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if "shell=True" not in src or "os.system" in src:
            continue
        m = _PY_SHELL_TRUE_RE.search(src)
        if not m:
            continue
        inner = m.group(2)
        # 命令必须是单个裸变量名（shlex.split(var)）—— 字符串字面量/
        # f-string/拼接形态交人工（shlex.split 一个已拼好的串防不住
        # 注入，必须改源头）。
        cm = re.match(r"\s*([A-Za-z_]\w*)\s*[,)]", inner)
        if not cm:
            continue
        var = cm.group(1)
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        new_call = re.sub(
            r"(\(\s*)" + re.escape(var) + r"\s*,([^;]{0,200}?)shell\s*=\s*True\s*,?\s*",
            rf"\g<1>shlex.split({var}),\2", original, count=1, flags=re.S)
        if new_call == original:
            # shell=True 在尾参位置（后面没有逗号）
            new_call = re.sub(
                r"\(\s*" + re.escape(var) + r"\s*,([^;]{0,200}?)shell\s*=\s*True\s*\)",
                rf"(shlex.split({var}),\1)", original, count=1, flags=re.S)
        if new_call == original:
            continue
        if "import shlex" not in new_call:
            new_call = "import shlex\n" + new_call
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(new_call)
            from core.slicer.web_treesitter import WebTreeSitterSlicer
            u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("cmdi", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), new_call.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [py-shell] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 cmdi 规则 → False。",
                      "> shell=True → shlex.split 列表传参：元字符不再被", ""
                      "> /bin/sh 解释，命令注入面消失。", ""]
        else:
            lines += [f"## [py-shell] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


def _fix_solidity_onlyowner(repo: Path, targets: list, lines: list) -> int:
    """补丁第 11 类（Module 48）：Solidity 高危函数补挂 onlyOwner 修饰符。

    形态（同合约里**已经有** `modifier onlyOwner { require(msg.sender == owner); }`
    定义，只是高危函数忘了挂）：nssc Unprotected.sol 的 changeOwner 就是
    这样 —— 修饰符在文件里，函数上没挂。修复 = 在函数签名的修饰符位插
    `onlyOwner`，重切片后 access_control 判据看到修饰符**实现体**里的
    msg.sender 恒等检查 → 翻 False。

    三道闸门（少一道就可能改坏）：
      ① 规则层已判 access_control=True（确实是越权面）；
      ② 切片里能找到 `modifier onlyOwner` 的**定义**（不是名字，是定义）；
      ③ 目标函数签名上**没有** already 挂 onlyOwner。
    自检同前：重切片 + 重跑 access_control 翻 False，finally 字节级还原。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("access_control", src) is not True:
            continue
        fname = re.search(r"function\s+([A-Za-z_]\w*)", src)
        if not fname:
            continue
        fname = fname.group(1)
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        # modifier 定义要从**文件**里找：切片只拼"本函数用到的"修饰符，
        # 而本函数恰恰是**漏挂**的那个 —— 切片里根本没有 onlyOwner 的定义。
        if not re.search(r"\bmodifier\s+onlyOwner\b", original):
            continue
        # 定位目标函数的定义行（不是调用点、不是 modifier 体）
        mdef = re.search(rf"function\s+{re.escape(fname)}\s*\(", original)
        if not mdef:
            continue
        # 签名可能跨行：向后找该函数的第一个 `{`
        brace = original.find("{", mdef.end())
        if brace < 0:
            continue
        head = original[mdef.start():brace]
        if re.search(r"\bonlyOwner\b", head):
            continue                      # 已挂，跳过
        # 修饰符位：在可见性关键字之后（没有可见性就贴在 `)` 之后）
        mm = re.search(r"\b(public|external|internal|private)\b", head)
        if mm:
            ins = mdef.start() + mm.end()
        else:
            close = head.rfind(")")
            if close < 0:
                continue
            ins = mdef.start() + close + 1
        patched = original[:ins] + " onlyOwner " + original[ins:]
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web3_slither import SoliditySlicer
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("access_control", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [sol-onlyowner] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 access_control 规则 → False。",
                      "> 同合约已定义 onlyOwner 修饰符，只是高危函数漏挂；"
                      "> 补挂后调用者身份进入授权判定。", ""]
        else:
            lines += [f"## [sol-onlyowner] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


def _fix_python_yaml(repo: Path, targets: list, lines: list) -> int:
    """补丁第 12 类（Module 48）：Python YAML 反序列化改 safe_load。

    `yaml.load(x)`（未指定 SafeLoader）/ `yaml.unsafe_load(x)` /
    `yaml.full_load(x)` → `yaml.safe_load(x)`：值域锁死在基础类型，
    构造器劫持面消失。语义安全（safe_load 只少支持自定义 tag，不改正常
    业务数据的读法）。自检：重切片 + 重跑 deserial 翻 False。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("deserial", src) is not True:
            continue
        if not re.search(r"\byaml\s*\.\s*(?:unsafe_load|full_load|load)\s*\(", src):
            continue
        if re.search(r"\byaml\s*\.\s*safe_load\s*\(", src):
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        # 只改**没有**显式 SafeLoader 的调用：带 Loader=... 的换法要保留
        # 其余参数，直接改名会把 Loader 关键字参数留在 safe_load 上（非法）。
        patched = re.sub(r"\byaml\s*\.\s*(?:unsafe_load|full_load|load)\s*\(",
                         "yaml.safe_load(", original)
        if patched == original:
            continue
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web_treesitter import WebTreeSitterSlicer
            u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("deserial", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [py-yaml] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 deserial 规则 → False。",
                      "> yaml.load/unsafe_load/full_load → yaml.safe_load："
                      "值域锁死在基础类型，构造器劫持面消失。", ""]
        else:
            lines += [f"## [py-yaml] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


def _fix_python_redirect(repo: Path, targets: list, lines: list) -> int:
    """补丁第 18 类（Module 90）：Python/Django 开放重定向补同源校验。

    修法只有一个（Django 官方推荐的那一个）：在跳转前用
    `url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()})`
    做同源判定，不通过就退回站内固定路径。

    **不采用**"自己写 startswith('/') 校验"：`//evil.com` 是协议相对 URL，
    单看首字符 `/` 挡不住它 —— 那会产出一个"看起来修了、实际还能跳出去"的
    坏补丁。也不采用域名黑名单：黑名单天然可绕。

    插入点是跳转语句**之前**的一行，缩进与之对齐；形参目标不就地赋值
    （`request.POST['x'] = "/"` 非法），统一用 `return redirect("/")` 早退。
    自检同前：重切片 + 重跑 redir 规则 → False。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            _PY_REDIR_SINK_RE)
    fixed = 0
    imp = "from django.utils.http import url_has_allowed_host_and_scheme"
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("redir", src) is not True:
            continue
        m = _PY_REDIR_SINK_RE.search(src)
        if not m:
            continue
        # 取整条调用原文（跨行也要完整），到文件里按原文定位
        call_txt = _py_call_text(src, m.end() - 1)
        if not call_txt:
            continue
        args = _py_first_arg(call_txt)
        if not args:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        idx = original.find(call_txt)
        if idx < 0:
            continue
        line_start = original.rfind("\n", 0, idx) + 1
        indent = original[line_start:idx]
        if indent.strip():
            continue                     # 不是行首（同行有别名赋值）→ 交人工
        guard = (f"{indent}if not url_has_allowed_host_and_scheme({args}, "
                 f"allowed_hosts={{request.get_host()}}):\n"
                 f"{indent}    return redirect(\"/\")\n")
        patched = original[:line_start] + guard + original[line_start:]
        if imp not in patched:
            # `from __future__` 必须是文件的第一条语句 —— import 插在它之前
            # 会直接把文件写成 SyntaxError（实测过）。有它就跟在它后面。
            fut = re.search(r"(?m)^from\s+__future__\s+import[^\n]*\n", patched)
            if fut:
                at = fut.end()
                patched = patched[:at] + imp + "\n" + patched[at:]
            else:
                patched = imp + "\n" + patched
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web_treesitter import WebTreeSitterSlicer
            u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("redir", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [py-redir] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 redir 规则 → False。",
                      "> 跳转前用 url_has_allowed_host_and_scheme 做同源判定，",
                      "> 不通过则退回站内固定路径（不用 startswith('/')，",
                      "> 因为 `//evil.com` 是协议相对 URL，首字符校验挡不住）。", ""]
        else:
            lines += [f"## [py-redir] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


def _py_call_text(src: str, open_idx: int) -> str:
    """取 `src[open_idx]` 处 `(` 开始的完整调用原文（引号感知配平）。"""
    depth = 0
    quote = ""
    i = open_idx
    while i < len(src):
        c = src[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                start = src.rfind("\n", 0, open_idx) + 1
                return src[start:i + 1].strip()
        i += 1
    return ""


def _py_first_arg(call_txt: str) -> str:
    """调用原文的第一个实参（顶层逗号切分）。"""
    oi = call_txt.find("(")
    if oi < 0:
        return ""
    depth = 0
    quote = ""
    for i in range(oi + 1, len(call_txt)):
        c = call_txt[i]
        if quote:
            if c == "\\":
                continue
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return call_txt[oi + 1:i].strip()
            depth -= 1
        elif c == "," and depth == 0:
            return call_txt[oi + 1:i].strip()
    return ""


def _fix_solidity_txorigin(repo: Path, targets: list, lines: list) -> int:
    """补丁第 7 类（Module 31）：权限校验里的 `tx.origin ==` 改 `msg.sender ==`。

    只替换入口行区间内的 `tx.origin`；重切片 + 重跑 access_control 规则
    翻 False 才算自检通过，finally 字节级还原。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if "tx.origin" not in src:
            continue
        if rule_verdict("access_control", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        file_lines = original.splitlines(keepends=True)
        patched_lines = list(file_lines)
        changed = False
        for i in range(max(0, u.start_line - 1), min(u.end_line, len(patched_lines))):
            if re.search(r"\btx\s*\.\s*origin\b", patched_lines[i]):
                new = re.sub(r"\btx\s*\.\s*origin\b", "msg.sender",
                             patched_lines[i])
                if new != patched_lines[i]:
                    patched_lines[i] = new
                    changed = True
        if not changed:
            continue
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web3_slither import SoliditySlicer
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("access_control", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [sol-txorigin] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 access_control 规则 → False。",
                      "> tx.origin → msg.sender：钓鱼调用里 msg.sender 是攻击者",
                      "> 自身，无法再冒充外部交易的发起人。", ""]
        else:
            lines += [f"## [sol-txorigin] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


# ---- Module 55：第 13 类（arithmetic 守卫注入）/ 第 14 类（unchecked 调用包裹） ----

# 复合赋值语句：`balances[msg.sender] -= amt;` / `totalSupply += amount;`
_SOL_COMPOUND_ASSIGN_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<lhs>[A-Za-z_]\w*(?:\s*\[[^\]]*\])*)"
    r"\s*(?P<op>\+=|-=)\s*(?P<rhs>[^;]+);\s*$")
# 独立语句行的裸底层调用：`target.send(amt);` / `target.call(...);`
# 也覆盖老语法 `msg.sender.call.value(1)();`（0.4.x 常见形态）。
# —— 左侧无赋值（有赋值说明返回值已被消费，不是本类目的面）
_SOL_BARE_CALL_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<expr>[A-Za-z_][\w.]*\s*\.\s*"
    r"(?:send|call)\b[^;]*)\s*;\s*$")


def _fix_solidity_arith_guard(repo: Path, targets: list, lines: list) -> int:
    """补丁第 13 类（Module 55）：算术溢出/下溢守卫注入。

    对规则层判 True 的复合赋值语句，在语句前插入前置守卫：
      `x -= y;` → `require(x >= y, "underflow");` + 原语句
      `x += y;` → `require(x + y >= x, "overflow");` + 原语句
    自检闭环：重切片 + 重跑 arithmetic 规则 → False。
    只处理单行复合赋值；多行/嵌套形态交人工。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    from core.slicer.web3_slither import SoliditySlicer
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("arithmetic", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        file_lines = original.splitlines(keepends=True)
        patched_lines = list(file_lines)
        inserts: list[tuple[int, str]] = []      # (行号, 守卫行)
        for i in range(max(0, u.start_line - 1),
                       min(u.end_line, len(patched_lines))):
            m = _SOL_COMPOUND_ASSIGN_RE.match(patched_lines[i].rstrip("\r\n"))
            if not m:
                continue
            indent, lhs, op, rhs = (m.group("indent"), m.group("lhs"),
                                    m.group("op"), m.group("rhs"))
            if op == "-=":
                guard = f'{indent}require({lhs} >= {rhs}, "underflow");'
            else:
                guard = f'{indent}require({lhs} + {rhs} >= {lhs}, "overflow");'
            inserts.append((i, guard))
        if not inserts:
            continue
        for i, guard in sorted(inserts, reverse=True):
            patched_lines.insert(i, guard + "\n")
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("arithmetic", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(),
                                        patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [sol-arith-guard] {u.unit_name}（`{f.name}`）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 arithmetic 规则 → False。",
                      "> 前置上下界守卫在溢出发生前中止，是 0.4.x~0.7.x",
                      "> 的标准写法（0.8+ 编译器已内置）。", ""]
        else:
            lines += [f"## [sol-arith-guard] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


def _fix_solidity_unchecked_wrap(repo: Path, targets: list, lines: list) -> int:
    """补丁第 14 类（Module 55）：底层调用返回值检查包裹。

    对规则层判 True 的裸底层调用语句（`target.send(amt);` / 
    `target.call(...);`），包裹 `require(..., "call failed");`。
    自检闭环：重切片 + 重跑 unchecked_low_level_calls 规则 → False。
    有赋值的调用（返回值已被消费）不是本类目的面，不动。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    from core.slicer.web3_slither import SoliditySlicer
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("unchecked_low_level_calls", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        file_lines = original.splitlines(keepends=True)
        patched_lines = list(file_lines)
        changed = False
        for i in range(max(0, u.start_line - 1),
                       min(u.end_line, len(patched_lines))):
            raw = patched_lines[i].rstrip("\r\n")
            m = _SOL_BARE_CALL_RE.match(raw)
            if not m or "=" in raw.split("(")[0]:
                continue
            indent, expr = m.group("indent"), m.group("expr")
            patched_lines[i] = (f'{indent}require({expr}, "call failed");\n')
            changed = True
        if not changed:
            continue
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = (rule_verdict("unchecked_low_level_calls", u2.source_code)
                  if u2 else None)
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(),
                                        patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [sol-unchecked-wrap] {u.unit_name}（`{f.name}`）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 unchecked_low_level_calls",
                      "> 规则 → False。失败即中止（SWC-104）：底层调用失败",
                      "> 不再被静默忽略。", ""]
        else:
            lines += [f"## [sol-unchecked-wrap] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


# ---- Module 68：第 15 类（hardcoded_secret → 环境变量读取） ----

# Python：SECRET_KEY = "..." / secret_key = '...' / config['SECRET_KEY'] = "..."
# 凭证词必须落在标识符末尾（`secret_content` 是数据字段，不是密钥）。
_SECRET_NAME_RE = (
    r"(?:jwt[_-]?secret|access[_-]?key[_-]?secret|client[_-]?secret"
    r"|api[_-]?secret|app[_-]?secret|secret[_-]?key|secretkey"
    r"|private[_-]?key|signing[_-]?key|secret)")
_SECRET_PY_ASSIGN_RE = re.compile(
    r"^(?P<prefix>[ \t]*[^=\n]*?" + _SECRET_NAME_RE + r")"
    r"(?P<tail>(?![\w])[^=\n]*?=\s*)['\"](?P<val>[^'\"]{1,})['\"]"
    r"(?P<suffix>\s*)$", re.I)
# Java：String jwtSecret = "..."; / String API_SECRET = "...";
_SECRET_JAVA_ASSIGN_RE = re.compile(
    r"^(?P<prefix>[ \t]*(?:(?:private|public|protected|static|final)"
    r"\s+)*String\s+(?P<name>\w*?" + _SECRET_NAME_RE + r"))"
    r"(?P<tail>(?![\w])\s*=\s*)['\"](?P<val>[^'\"]{1,})['\"]"
    r"(?P<suffix>\s*;\s*)$", re.I)


def _env_name(var: str) -> str:
    """从赋值左侧推导环境变量名。

    优先取**引号内的键名**（`config['SECRET_KEY']` → SECRET_KEY）；
    否则取最后一个标识符并转大写蛇形（`jwtSecret` → JWT_SECRET）。
    """
    km = re.search(r"['\"]([A-Za-z_]\w*)['\"]", var)
    if km:
        return km.group(1).upper()
    names = re.findall(r"[A-Za-z_]\w*", var)
    ident = names[-1] if names else "APP"
    env = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", ident).upper()
    return env or "APP_SECRET"


# ---- Module 75：第 16 类（全局 CORS 通配 → 固定白名单） ----

_CORS_WILDCARD_PATCHES = [
    (re.compile(r'\.\s*allowedOriginPatterns\s*\(\s*"\*"\s*\)'),
     '.allowedOriginPatterns("https://app.example.com")'),
    (re.compile(r'\.\s*allowedOrigins\s*\(\s*"\*"\s*\)'),
     '.allowedOrigins("https://app.example.com")'),
    (re.compile(r'\.\s*addAllowedOriginPattern\s*\(\s*"\*"\s*\)'),
     '.addAllowedOriginPattern("https://app.example.com")'),
    (re.compile(r'\.\s*addAllowedOrigin\s*\(\s*"\*"\s*\)'),
     '.addAllowedOrigin("https://app.example.com")'),
    (re.compile(r'\.\s*setAllowedOrigins\s*\(\s*"\*"\s*\)'),
     '.setAllowedOrigins("https://app.example.com")'),
]


def _fix_cors_config(repo: Path, targets: list, lines: list) -> int:
    """第 16 类补丁：全局 CORS 通配 + 凭据 → 固定白名单。

    一条 `CorsConfig` / `WebMvcConfigurer` 配置会污染整仓所有路由；这里按
    装配证据里的 `来源 X.java` 归并，每个配置文件只打一处补丁，然后重切片
    验证**代表性路由**的 cors_verdict 翻 False，finally 字节级还原。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    from core.agents.rule_detectors import wiring_block
    by_file: dict[Path, list] = {}
    for u in targets:
        if rule_verdict("cors", u.source_code) is not True:
            continue
        blk = wiring_block(u.source_code)
        m = _WIRING_SOURCE_RE.search(blk) if blk else None
        if not m:
            continue
        rel = m.group(1).replace("\\", "/")
        cand = repo / rel
        if not cand.is_file():
            cand = next(repo.rglob(Path(rel).name), None)
        if cand and cand.is_file():
            by_file.setdefault(cand, []).append(u)
    fixed = 0
    for cfg, units in by_file.items():
        with open(cfg, encoding="utf-8", errors="replace", newline="") as fh:
            original = fh.read()
        patched = original
        for pat, repl in _CORS_WILDCARD_PATCHES:
            patched = pat.sub(repl, patched)
        if patched == original:
            lines += [f"## [cors] 全局配置 `{cfg.name}`",
                      "- 未找到可确定性替换的 `*` 通配，跳过", ""]
            continue
        try:
            with open(cfg, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
            from core.slicer.java_servlet import JavaSlicer
            fresh = {x.unit_name: x for x in
                     JavaSlicer(repo).extract_entry_units()}
            rep = units[0]
            u2 = fresh.get(rep.unit_name)
            v2 = (rule_verdict("cors", u2.source_code) if u2 else None)
        finally:
            with open(cfg, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
        rel = cfg.relative_to(repo).as_posix()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(
                original.splitlines(), patched.splitlines(),
                fromfile=f"a/{rel}", tofile=f"b/{rel}", lineterm="")
            lines += [f"## [cors] 全局配置 `{rel}`（影响 {len(units)} 条路由）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 cors 规则 → False。",
                      "> 通配改为固定白名单；若确需多域名，请从环境变量读取",
                      "> 白名单并在启动时校验。", ""]
        else:
            lines += [f"## [cors] 全局配置 `{rel}`",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）",
                      ""]
    return fixed


def _ensure_os_import(lines: list[str]) -> list[str]:
    """Python 补丁引用 `os.environ` 时，缺 `import os` 就补一行。

    插入点跳过模块 docstring 与 `from __future__`（后者必须位于文件最前，
    放它前面会直接 SyntaxError）；已有 `import os` / `from os import` 则不动。
    """
    if any(re.match(r"\s*(?:import\s+os\b|from\s+os\s+import\b)", ln)
           for ln in lines):
        return lines
    idx, n = 0, len(lines)
    while idx < n and (not lines[idx].strip()
                       or lines[idx].lstrip().startswith("#")):
        idx += 1
    if idx < n:
        m = re.match(r'\s*[rRuUbBfF]{0,2}("""|\'\'\')', lines[idx])
        if m:
            q = m.group(1)
            if q in lines[idx][m.end():]:
                idx += 1
            else:
                idx += 1
                while idx < n and q not in lines[idx]:
                    idx += 1
                idx = min(idx + 1, n)
    while idx < n:
        s = lines[idx].strip()
        if not s or s.startswith("#") or re.match(
                r"from\s+__future__\s+import\b", s):
            idx += 1
            continue
        break
    lines.insert(idx, "import os\n")
    return lines


def _fix_jwt_weakness(repo: Path, targets: list, lines: list) -> int:
    """第 17 类补丁（M82）：关验签/alg none/未签名解析器 → 强制验签。

    Python：`verify_signature: False` → True；`verify=False` → True；
            `algorithms=["none"]` → `["HS256"]`。
    Java：`parseClaimsJwt(` → `setSigningKey(env).parseClaimsJws(`。
    写入后重切片、重跑规则翻 False，finally 字节级还原。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    by_file: dict[Path, object] = {}
    for u in targets:
        if rule_verdict("jwt_weakness", u.source_code) is not True:
            continue
        by_file.setdefault(Path(u.file_path), u)
    fixed = 0
    for path, rep in by_file.items():
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            original = fh.read()
        patched = original
        if path.suffix == ".py":
            patched = re.sub(
                r'(["\'])verify_signature\1\s*:\s*False',
                lambda m: f'{m.group(1)}verify_signature{m.group(1)}: True',
                patched)
            patched = re.sub(r"\bverify\s*=\s*False", "verify=True", patched)
            patched = re.sub(
                r"(algorithms\s*=\s*\[)([^\]]*)(\])",
                lambda m: (m.group(1)
                           + m.group(2).replace('"none"', '"HS256"')
                           .replace("'none'", "'HS256'")
                           + m.group(3)), patched)
        else:
            if "setSigningKey" not in patched:
                patched = re.sub(
                    r"Jwts\s*\.\s*parser\s*\(\s*\)",
                    'Jwts.parser().setSigningKey('
                    'System.getenv("JWT_SECRET"))', patched)
            patched = re.sub(r"\.parseClaimsJwt\s*\(", ".parseClaimsJws(",
                             patched)
        if patched == original:
            lines += [f"## [jwt_weakness] `{path.name}`",
                      "- 未找到可确定性替换的验签开关，跳过", ""]
            continue
        try:
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            if path.suffix == ".py":
                from core.slicer.web_treesitter import WebTreeSitterSlicer
                fresh = {x.unit_name: x for x in
                         WebTreeSitterSlicer(repo).extract_entry_units(repo)}
            else:
                from core.context.java_impl_resolver import _FILE_CACHE
                _FILE_CACHE.clear()
                from core.slicer.java_servlet import JavaSlicer
                fresh = {x.unit_name: x for x in
                         JavaSlicer(repo).extract_entry_units()}
            u2 = fresh.get(rep.unit_name)
            v2 = (rule_verdict("jwt_weakness", u2.source_code) if u2 else None)
        finally:
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            if path.suffix != ".py":
                from core.context.java_impl_resolver import _FILE_CACHE
                _FILE_CACHE.clear()
        rel = path.relative_to(repo).as_posix() if path.is_relative_to(repo) \
            else path.name
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(
                original.splitlines(), patched.splitlines(),
                fromfile=f"a/{rel}", tofile=f"b/{rel}", lineterm="")
            lines += [f"## [jwt_weakness] `{rel}`",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 `jwt_weakness` → False。",
                      "> 验签开关已强制开启 / 算法已限定 HS256；"
                      "Java 需注入 `JWT_SECRET` 环境变量。", ""]
        else:
            lines += [f"## [jwt_weakness] `{rel}`",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）",
                      ""]
    return fixed


def _fix_hardcoded_secret(repo: Path, targets: list, lines: list) -> int:
    """补丁第 15 类（Module 68）：硬编码密钥改环境变量读取。

    Python：`SECRET_KEY = "xxx"` → `SECRET_KEY = os.environ.get("XXX")`
    Java：  `String jwtSecret = "xxx";` →
            `String jwtSecret = System.getenv("JWT_SECRET");`
    自检闭环：重切片 + 重跑 hardcoded_secret 规则 → False。
    占位符值（your-secret/123456 等）不修（本来就不构成泄露）。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            SECRET_PLACEHOLDER_RE)
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("hardcoded_secret", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        is_py = str(f).endswith(".py")
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        file_lines = original.splitlines(keepends=True)
        patched_lines = list(file_lines)
        changed = False
        lo = max(0, u.start_line - 1)
        hi = min(u.end_line, len(patched_lines))
        for i in range(lo, hi):
            raw = patched_lines[i].rstrip("\r\n")
            if is_py:
                m = _SECRET_PY_ASSIGN_RE.match(raw)
                if not m:
                    continue
                if SECRET_PLACEHOLDER_RE.search(m.group("val")):
                    continue
                env = _env_name(m.group("prefix"))
                patched_lines[i] = (f'{m.group("prefix")}{m.group("tail")}'
                                    f'os.environ.get("{env}")'
                                    f'{m.group("suffix") or ""}\n')
                changed = True
            else:
                m = _SECRET_JAVA_ASSIGN_RE.match(raw)
                if not m:
                    continue
                if SECRET_PLACEHOLDER_RE.search(m.group("val")):
                    continue
                env = _env_name(m.group("name"))
                patched_lines[i] = (f'{m.group("prefix")}{m.group("tail")}'
                                    f'System.getenv("{env}");\n')
                changed = True
        if not changed:
            continue
        if is_py and any("os.environ.get" in ln for ln in patched_lines):
            patched_lines = _ensure_os_import(patched_lines)
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            # Java 切片器按路径缓存源码，不看 mtime；重切片前必须清掉
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
            if getattr(u, "file_level", False):
                # 文件级伪单元（配置/工具类）：没有路由可重切，直接对补丁后
                # 的全文重跑规则。
                v2 = rule_verdict("hardcoded_secret", patched)
            # 重切片按语言分流：py 用 WebTreeSitterSlicer，java 用 JavaSlicer
            elif str(f).endswith(".py"):
                from core.slicer.web_treesitter import WebTreeSitterSlicer
                u2 = next((x for x in WebTreeSitterSlicer(repo)
                           .extract_entry_units(repo)
                           if x.unit_name == u.unit_name
                           and Path(x.file_path) == f), None)
                v2 = (rule_verdict("hardcoded_secret", u2.source_code)
                      if u2 else None)
            else:
                from core.slicer.java_servlet import JavaSlicer
                u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                           if x.unit_name == u.unit_name
                           and Path(x.file_path) == f), None)
                v2 = (rule_verdict("hardcoded_secret", u2.source_code)
                      if u2 else None)
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(),
                                        patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [hardcoded-secret] {u.unit_name}（`{f.name}`）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 hardcoded_secret 规则 →",
                      "> False。密钥移出代码由环境注入（CWE-798 消解）；",
                      "> 注意同步更新部署环境与密钥轮换。", ""]
        else:
            lines += [f"## [hardcoded-secret] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）",
                      ""]
    return fixed


_MP_CONCAT_RE = re.compile(
    r'(\.apply|\.last)\s*\(\s*"([^"]*)"\s*\+\s*([A-Za-z_]\w*)'
    r'(?:\s*\+\s*"([^"]*)")?\s*\)')


def _fix_mp_concat(repo: Path, targets: list, lines: list) -> int:
    """补丁第 8 类（Module 31）：MyBatis-Plus 拼接出口改占位符绑定。

    `.apply("col = '" + x + "'")` → `.apply("col = '{0}'", x)`；
    `.last("limit " + p)` → `.last("limit {0}", p)`。只处理单变量拼接，
    多变量/含函数调用的形态交人工。自检同前：重切片 + 重跑 sqli 规则。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if not re.search(r"\.(?:apply|last)\s*\(", src):
            continue
        if rule_verdict("sqli", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        file_lines = original.splitlines(keepends=True)
        patched_lines = list(file_lines)
        changed = False
        for i in range(max(0, u.start_line - 1), min(u.end_line, len(patched_lines))):
            new = _MP_CONCAT_RE.sub(
                lambda mm: f'{mm.group(1)}("{mm.group(2)}{{0}}'
                           f'{mm.group(4) or ""}", {mm.group(3)})',
                patched_lines[i])
            if new != patched_lines[i]:
                patched_lines[i] = new
                changed = True
        if not changed:
            continue
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            u2 = _reslice_for_fix(repo, u.unit_name)
            v2 = rule_verdict("sqli", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [mp-concat] {u.unit_name}（`{f.name}`）", "```diff",
                      *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 sqli 规则 → False（{0} 占位符",
                      "> 由 Wrapper 预编译绑定，与 .eq 同语义）。", ""]
        else:
            lines += [f"## [mp-concat] {u.unit_name}（`{f.name}`）",
                      f"- 补丁后规则仍报 `{v2}`，**不推荐**该补丁（自检未过）", ""]
    return fixed


def _changed_symbols(repo: Path, base: str, files: list[str]) -> set[str]:
    """从 diff 的新增/删除行里反推被改动的函数名。

    不做完整语法解析，只抓"变更行附近最近的方法签名"。够用于
    「这次改动影响了哪些方法」这种粗粒度判断；误报方向是多抓，
    宁可多审计一个入口也不要漏。"""
    funcs: set[str] = set()
    for f in files:
        r = subprocess.run(["git", "-C", str(repo), "diff", "-U15", base, "HEAD", "--", f],
                           capture_output=True, text=True)
        if r.returncode != 0:
            continue
        for ln in r.stdout.splitlines():
            if not ln.startswith(("+", "-")) or ln.startswith(("+++", "---")):
                continue
            s = ln[1:]
            for pat in (
                r"\bdef\s+(\w+)\s*\(",                        # python
                r"\b(?:public|private|protected)\s[\w<>\[\],\s]+\s+(\w+)\s*\(",  # java
                r"\bfunction\s+(\w+)\s*\(",                   # solidity/js
                r"\bfunc\s+(?:\([^)]*\)\s*)?(\w+)\s*\(",      # go
            ):
                for m in re.finditer(pat, s):
                    if m.group(1) not in {"if", "for", "while", "switch", "catch"}:
                        funcs.add(m.group(1))
    return funcs


_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", re.M)
_METHOD_SIG_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native)\s+)*"
    r"(?:[\w<>\[\],.?\s]+\s+)?(\w+)\s*\([^;{]*\)\s*(?:throws\s+[\w.,\s]+)?\{",
    re.M)

_XML_STMT_RE = re.compile(
    r"<(?:select|insert|update|delete|sql)\b[^>]*?\bid=\"(\w+)\"", re.I)


def _xml_statement_ids(diff_text: str) -> set[str]:
    """从 Mapper XML 的 diff 里抓被改到的语句 id。

    `select`/`insert`/`update`/`delete` 是可执行语句，`sql` 是被
    `<include refid>` 复用的片段 —— 改片段等于改所有引用它的语句。
    `resultMap` 不收：它太宽（一个 ResultMap 常被全文件共用），
    收进来会让兜底层失去意义；resultMap 变更由"切片引用了该 XML
    文件名"这条兜底规则接住。
    """
    ids: set[str] = set()
    for ln in diff_text.splitlines():
        if not ln.startswith(("+", "-")) or ln.startswith(("+++", "---")):
            continue
        ids |= set(_XML_STMT_RE.findall(ln))
    return ids


def _java_called_names(source: str) -> set[str]:
    """切片全文里的方法调用名（与 JavaSlicer._called_symbols 同一口径）。

    called_symbols 只来自入口自身方法体（第 1 跳）；反向依赖必须连
    [Hop N] 段里的调用一起看，否则改第 2/3 跳的方法会漏。
    """
    exclude = {"if", "for", "while", "switch", "catch", "return", "new",
               "super", "this", "println", "String", "Integer"}
    out = set()
    for m in re.finditer(r"(?:\.|\b)([A-Za-z_]\w*)\s*\(", source):
        n = m.group(1)
        if n not in exclude:
            out.add(n)
    return out


def _changed_methods_of(repo: Path, base: str, files: list[str]) -> dict[str, set[str] | None]:
    """返回 {变更文件相对路径: 受影响的函数名集合}；None 表示解析不出、退回文件级。

    做法：解析 unified diff 的 hunk 头拿到"变更起点在新文件中的行号"，
    再在**当前工作区文件**里查这一行落在哪个方法体内。
    之所以不靠 diff 的上下文行抓签名：`+int patched = 1;` 这种改动
    周围 3 行内可能一个签名都没有，抓不到就只能退回文件级，
    结果一个文件的全部路由都被当成受影响。
    """
    out: dict[str, set[str] | None] = {}
    for f in files:
        r = subprocess.run(["git", "-C", str(repo), "diff", "-U3", base, "HEAD", "--", f],
                           capture_output=True, text=True)
        if r.returncode != 0:
            out[f] = None
            continue
        starts = _added_line_numbers(r.stdout)
        if not starts:
            out[f] = None
            continue
        try:
            src = (repo / f).read_text(encoding="utf-8", errors="replace")
        except OSError:
            out[f] = None
            continue
        names: set[str] = set()
        ok = False
        for ln in starts:
            n = _method_at_line(src, ln)
            if n:
                names.add(n)
                ok = True
        out[f] = names if ok else None
    return out


def _method_at_line(src: str, line_no: int) -> str | None:
    """找出第 line_no 行（1-based）属于哪个方法。

    从该行**往前**扫，用花括号收支判断"什么时候走出了方法体"：
    向前看时，`}` 表示"我在这个块外面"（+1），`{` 表示"我进了这个块"（-1）。
    当收支回到 <=0 时遇到的第一个方法签名，就是所属方法。
    这个方向不能反：反过来会让上一行的方法（vuls1）把下一行抢走。
    """
    lines = src.splitlines()
    if not (1 <= line_no <= len(lines)):
        return None
    depth = 0
    for i in range(min(line_no, len(lines)) - 1, -1, -1):
        s = lines[i]
        # 先看签名（当前行就是签名行时 depth 才是 0），再更新收支
        m = _METHOD_SIG_RE.match(s)
        if m and depth <= 0:
            name = m.group(1)
            if name not in {"if", "for", "while", "switch", "catch",
                            "synchronized", "try", "else"}:
                return name
        depth += s.count("}") - s.count("{")
        if depth < -2:
            break
    return None


def _wiring_dependents(repo: Path, changed_funcs: set[str], units, already: set[str]) -> list:
    """找出受"被改动的全局组件"影响的入口。

    路径：变更函数 → 哪个 Filter/Processor 调了它 → 该组件作用于哪些 URL
         → 这些 URL 对应的入口。
    用 framework_wiring 的 URL→组件映射做反查，避免再造一套 Filter 解析。
    """
    if not changed_funcs:
        return []
    try:
        from core.context.framework_wiring import FrameworkWiringResolver
    except Exception:
        return []
    try:
        fw = FrameworkWiringResolver(repo)
        comps = fw.wiring
    except Exception:
        return []

    # 哪些组件的代码里调用了变更函数
    dirty = []
    for w in comps:
        body = getattr(w, "body", "") or ""
        if not body:
            continue
        if any(re.search(rf"\b{re.escape(f)}\s*\(", body) for f in changed_funcs):
            dirty.append(w)
    if not dirty:
        return []

    # 每个入口的路由 → 是否被 dirty 组件覆盖
    out = []
    # 把"作用于全部路由"的组件单独摘出来：它一旦命中，受影响的确实是全部路由，
    # 但那不是"精确增量"，而应提示走全量回归。同时**不能**因此丢弃
    # 其它精确组件的命中 —— 否则 CustomCorsProcessor 那一条就白算了。
    global_comps = [w.name for w in dirty
                    if any(p in ("/*", "/**", "*", "**") for p in (w.url_patterns or []))]
    precise = [w for w in dirty if w.name not in global_comps]

    for u in units:
        if u.unit_name in already:
            continue
        url = _route_of_unit(u)
        if not url:
            continue
        if any(_ant_match_simple(p, url) for w in precise for p in (w.url_patterns or [])):
            out.append(u)

    if global_comps:
        print(f"  [提示] 改动同时命中全局组件 {', '.join(sorted(set(global_comps)))}"
              f"（urlPatterns=/*），理论上影响全部路由；"
              f"上方只列出精确命中的 {len(out)} 条，建议对全局组件覆盖范围做全量回归。")
    return out


def _route_of_unit(u) -> str:
    """取出**完整**路由 = 类级 @RequestMapping 前缀 + 方法级路径。

    必须带类前缀：framework_wiring 里的 urlPatterns 是完整 URL
    （`/cors/sec/httpCors`），而切片里 annotations 只记方法级路径
    （`/sec/httpCors`）。不拼前缀就永远匹配不上，装配级反向依赖全部失效。
    """
    route = (u.decorators_or_modifiers[0] if getattr(u, "decorators_or_modifiers", None) else "")
    m = re.search(r'"([^"]*)"', route)
    method_path = m.group(1) if m else ""

    prefix = ""
    try:
        lines = Path(u.file_path).read_text(encoding="utf-8", errors="ignore").splitlines()
        # 先定位**类声明行**，再往上找它的注解。
        # 直接向上扫 @RequestMapping 会拿到上一个方法的注解：
        # Cors.java 里 `@RequestMapping("/sec/corsFilter")` 就在相邻方法上，
        # 结果拼出 `/sec/corsFilter/sec/checkOrigin` 这种不存在的路由。
        cls_line = None
        for i in range(min(u.start_line - 1, len(lines)) - 1, -1, -1):
            if re.search(r"^\s*(?:public\s+|final\s+|abstract\s+)*(?:class|interface|enum)\s+\w+",
                         lines[i]):
                cls_line = i
                break
        if cls_line is not None:
            for i in range(cls_line, max(cls_line - 12, -1), -1):
                cm = re.search(r'@RequestMapping\s*\(\s*(?:value\s*=\s*)?"([^"]*)"', lines[i])
                if cm:
                    prefix = cm.group(1)
                    break
    except (OSError, AttributeError):
        pass

    if not prefix:
        return method_path
    if not method_path:
        return prefix
    return prefix.rstrip("/") + "/" + method_path.lstrip("/")


def _ant_match_simple(pattern: str, url: str) -> bool:
    """轻量 ant 匹配，与 framework_wiring._ant_match 语义一致（宁多不少）。"""
    import fnmatch
    if pattern in ("/*", "/**", "*", "**"):
        return True
    if pattern == url:
        return True
    rx = re.escape(pattern).replace(r"\*\*", "\x00").replace(r"\*", "[^/]*")
    rx = rx.replace("\x00", ".*")
    return re.fullmatch(rx, url) is not None


def _added_line_numbers(diff_text: str) -> list[int]:
    """从 unified diff 里取出所有**新增/删除行**在新文件中的行号。

    必须逐行跟踪，不能只用 hunk 头。hunk 头 `@@ -32,6 +32,7 @@` 的 `+32`
    是**上下文起始行**，真正被改的那一行可能是 32+3=35。
    只听 hunk 头会落到上一个方法末尾的空白行上，方法定位直接失效 ——
    实测就是这样把 vuls2 的改动算到了 vuls1 头上。
    """
    out: list[int] = []
    cur, in_hunk = 0, False
    for ln in diff_text.splitlines():
        m = _HUNK_RE.match(ln)
        if m:
            cur, in_hunk = int(m.group(1)), True
            continue
        if not in_hunk or ln.startswith(("+++", "---")):
            continue
        if ln.startswith("+"):
            out.append(cur)
            cur += 1
        elif ln.startswith("-"):
            out.append(cur)          # 删除行在当前游标处生效
        elif ln[:1] in (" ", ""):
            cur += 1
        else:
            in_hunk = False
    return out


def _slice_for_pr(repo: Path, language: str):
    """按语言选切片器；auto 时先试 Java 再试 Python。"""
    lang = (language or "auto").lower()
    units = []
    if lang in ("auto", "java"):
        try:
            from core.slicer.java_servlet import JavaSlicer
            units = JavaSlicer(repo).extract_entry_units()
        except Exception:
            units = []
    if not units and lang in ("auto", "py", "python"):
        try:
            from core.slicer.flask_routes import FlaskRouteSlicer
            units = FlaskRouteSlicer().extract_entry_units(repo)
        except Exception:
            units = []
    return units


def load_dotenv(path: str | Path = ".env") -> None:
    """极简 .env 加载（不覆盖已有环境变量）。"""
    import os
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())


# doctor 的规则注册表检查直接从 vuln_categories.CATEGORIES 派生 ——
# 单一事实源，避免两份清单漂移（M54 实测：手抄清单漏类目导致 20 vs 21）。
from core.agents.vuln_categories import CATEGORIES  # noqa: E402
DOCTOR_RULE_CATEGORIES = sorted(CATEGORIES.keys())

DOCTOR_PATCHERS = [
    "_fix_sqli_targets", "_fix_xss_targets", "_fix_deserial_targets",
    "_fix_python_deserial", "_fix_python_sqli", "_fix_python_shell",
    "_fix_python_yaml", "_fix_solidity_reentrancy", "_fix_solidity_initiator",
    "_fix_solidity_onlyowner", "_fix_solidity_txorigin", "_fix_mp_concat",
    "_fix_solidity_arith_guard", "_fix_solidity_unchecked_wrap",
    "_fix_hardcoded_secret", "_fix_cors_config", "_fix_jwt_weakness",
    "_fix_python_redirect",
    # M106：第 19、20 类 —— Java 视图名注入白名单 / 响应头 CRLF 清洗
    "_fix_java_ssti_viewname", "_fix_java_header_injection",
    # M125：第 21、22 类 —— 批量赋值忽略列表 / 弱随机源
    "_fix_java_mass_assignment", "_fix_java_weakrand",
    # M139-M141：第 23、24、25 类 —— 反射白名单 / 解压前缀 / 委托目标
    "_fix_java_unsafe_reflection", "_fix_zip_slip",
    "_fix_solidity_delegatecall",
    # M157/M158：第 31、32 类
    "_fix_unrestricted_upload", "_fix_solidity_ecrecover",
    # M171/M172：第 33、34 类
    "_fix_nosqli", "_fix_log_injection",
    # M187/M188：第 35、36 类
    "_fix_solidity_erc20_return", "_fix_solidity_oracle_stale",
    # M203/M204：第 37、38 类
    "_fix_csrf_disabled", "_fix_regex_dos",
    # M219/M220：第 39、40 类
    "_fix_java_jndi", "_fix_file_delete",
]


def _fix_java_ssti_viewname(repo: Path, targets: list, lines: list) -> int:
    r"""补丁第 19 类（Module 106）：Thymeleaf/Spring MVC **视图名注入**。

    修法：在 `return "<字面量>" + <形参>` 之前插一行**视图名白名单**守卫 ——

        java.util.Set<String> __safeView = java.util.Set.of("index", "home");
        if (!__safeView.contains(para)) { return "error/404"; }

    **不采用**"给方法补 `@ResponseBody`"：那会把整条路由的语义从"渲染视图"
    改成"直接输出字符串"，页面会白屏 —— 是"看起来修了、实际把业务改坏"的
    坏补丁。白名单守卫保留视图机制，只把不认识的名字挡在门外。

    守卫刻意写成**不嵌套括号**的两行（`__safeView.contains(para)`），
    这样 `ssti_verdict` 的白名单正则（`if\s*\([^)]*\.contains\(\s*var\s*\)`）
    能逐字匹配到 —— 补丁必须能被自己的判据复核，否则自检就是自欺。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            _SSTI_THYMELEAF_RET_RE)
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("ssti", src) is not True:
            continue
        m = next((x for x in _SSTI_THYMELEAF_RET_RE.finditer(src)
                  if x.group(1) is not None), None)
        if not m:
            continue
        var = m.group(3)
        ret_txt = m.group(0)
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        idx = original.find(ret_txt)
        if idx < 0:
            continue
        line_start = original.rfind("\n", 0, idx) + 1
        indent = original[line_start:idx]
        if indent.strip():
            continue                       # 不是行首 → 交人工
        guard = (f"{indent}java.util.Set<String> __safeView = "
                 f"java.util.Set.of(\"index\", \"home\");\n"
                 f"{indent}if (!__safeView.contains({var})) {{ "
                 f"return \"error/404\"; }}\n")
        patched = original[:line_start] + guard + original[line_start:]
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            # 清跨文件实现体缓存：`java_impl_resolver._FILE_CACHE` 按路径缓存、
            # 不看 mtime —— 不清就永远读回未修补的旧内容，自检必然看到 True。
            from core.context.java_impl_resolver import _FILE_CACHE as _FC
            _FC.clear()
            from benchmarks.slice_cache import cached_units  # noqa: F401
            from core.slicer.java_servlet import JavaSlicer
            u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("ssti", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE as _FC2
            _FC2.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(),
                                        patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [java-ssti-view] {u.unit_name}（`{f.name}`）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 ssti 规则 → False。",
                      f"> 视图名前加白名单守卫（`{var}` 只允许已知视图名），",
                      "> 不认识的路径返回 error/404 —— 不给 @ResponseBody，",
                      "> 那会把'渲染视图'改成'输出字符串'，页面直接白屏。", ""]
    return fixed


def _fix_java_header_injection(repo: Path, targets: list,
                               lines: list) -> int:
    """补丁第 20 类（Module 106）：HTTP 响应头 CRLF 注入。

    修法：把响应头的 value 表达式整体包一层 CR/LF 清洗 ——

        resp.setHeader("Content-Disposition",
                       ("attachment; filename=" + name).replaceAll("[\\r\\n]", ""));

    必须**整体加括号**：`"a" + b.replaceAll(...)` 只清洗了 `b`，
    `"a" + b` 里若 `a` 本身含 CR/LF 仍会被注入；而且运算符优先级会让
    拼接发生在清洗之后。括号是这条补丁的正确性前提，不是风格问题。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            _HDR_SINK_RE, _HDR_SANITIZE_RE,
                                            _hdr_value_idents,
                                            _ssti_call_args,
                                            _bare_params, _entry_signature,
                                            _REQUEST_READ_RE)
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("header_injection", src) is not True:
            continue
        params = set(_bare_params(_entry_signature(src)))
        for m in _HDR_SINK_RE.finditer(src):
            args = _ssti_call_args(src, m.end() - 1)
            if len(args) < 2:
                continue
            value = args[1]
            if _HDR_SANITIZE_RE.search(value):
                continue
            idents = _hdr_value_idents(value)
            if not (params & idents or _REQUEST_READ_RE.search(value)):
                continue
            f = Path(u.file_path)
            if not f.is_file():
                continue
            with open(f, encoding="utf-8", newline="") as fh:
                original = fh.read()
            idx = original.find(value)
            if idx < 0:
                continue
            # 只在实参**恰好**是这一段时替换（避免把子串误替换）
            patched = (original[:idx] + f"({value}).replaceAll(\"[\\\\r\\\\n]\", \"\")"
                       + original[idx + len(value):])
            v2 = None
            try:
                with open(f, "w", encoding="utf-8", newline="") as fh:
                    fh.write(patched)
                from core.context.java_impl_resolver import _FILE_CACHE as _FC
                _FC.clear()
                from core.slicer.java_servlet import JavaSlicer
                u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                           if x.unit_name == u.unit_name
                           and Path(x.file_path) == f), None)
                v2 = rule_verdict("header_injection",
                                  u2.source_code) if u2 else None
            finally:
                with open(f, "w", encoding="utf-8", newline="") as fh:
                    fh.write(original)
                from core.context.java_impl_resolver import _FILE_CACHE as _FC2
                _FC2.clear()
            if v2 is False:
                fixed += 1
                diff = difflib.unified_diff(original.splitlines(),
                                            patched.splitlines(),
                                            fromfile=f"a/{f.name}",
                                            tofile=f"b/{f.name}", lineterm="")
                lines += [f"## [java-hdr-crlf] {u.unit_name}（`{f.name}`）",
                          "```diff", *diff, "```", "",
                          "> 自检通过：重切片 + 重跑 header_injection → False。",
                          "> 头值整体加括号后 replaceAll 剥掉 CR/LF ——",
                          "> 不加括号只会清洗最后一段拼接，等于没修。", ""]
            break                          # 一个单元修一处即可
    return fixed


def _gl_severity(category: str) -> str:
    """类目 → GitLab 严重级（M127）。

    取值只有五档，判据挂"这个类目的**直接后果**"，不是拍脑袋：
      · 能直接拿服务器执行权/读全库 → CRITICAL（cmdi / deserial / sqli）
      · 能越权读写他人数据 / 读任意文件 / 打内网 → HIGH
      · 客户端脚本执行 / 跳转钓鱼 / 弱凭证 → MEDIUM
      · 配置类（CORS 通配、弱算法、信任边界）→ LOW
    """
    crit = {"cmdi", "deserial", "sqli", "unchecked_low_level_calls",
            "reentrancy", "access_control", "arithmetic"}
    high = {"authz", "pathtraver", "ssrf", "xxe", "spel", "ssti",
            "ldapi", "xpathi", "header_injection"}
    med = {"xss", "redir", "hardcoded_secret", "jwt_weakness", "crypto",
           "hash", "weakrand", "mass_assignment", "bad_randomness"}
    cat = (category or "").lower()
    if cat in crit:
        return "CRITICAL"
    if cat in high:
        return "HIGH"
    if cat in med:
        return "MEDIUM"
    return "LOW"


def _fix_java_mass_assignment(repo: Path, targets: list, lines: list) -> int:
    """补丁第 21 类（Module 125）：Java 批量赋值补**忽略列表**。

    `BeanUtils.copyProperties(src, dst)` 把整个请求体灌进实体；Spring 的三参
    重载就是官方的排除列表机制：

        BeanUtils.copyProperties(src, dst, "id", "role", "isAdmin", "password");

    为什么不全字段白名单化：那需要改实体/DTO 结构，属于业务重构，不是确定性
    补丁。忽略列表是同一个 API 的既有语义，改完行为可预测、可自检。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            _MASS_JAVA_SINK_RE)
    fixed = 0
    ignore = ', "id", "role", "isAdmin", "is_superuser", "password"'
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("mass_assignment", src) is not True:
            continue
        m = _MASS_JAVA_SINK_RE.search(src)
        if not m:
            continue
        call = m.group(0)
        if call.count(",") > 1:
            continue                       # 已经有排除列表
        new_call = call[:-1] + ignore + ")"
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        idx = original.find(call)
        if idx < 0:
            continue
        patched = original[:idx] + new_call + original[idx + len(call):]
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE as _FC
            _FC.clear()
            from core.slicer.java_servlet import JavaSlicer
            u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("mass_assignment",
                              u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE as _FC2
            _FC2.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(),
                                        patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [java-mass-assign] {u.unit_name}（`{f.name}`）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 mass_assignment → False。",
                      "> 用 Spring 三参重载的排除列表挡住权限字段；",
                      "> 不做全字段白名单（那是业务重构，不是确定性补丁）。", ""]
    return fixed


def _fix_java_weakrand(repo: Path, targets: list, lines: list) -> int:
    """补丁第 22 类（Module 125）：Java 弱随机源 → `SecureRandom`。

    `new Random()` / `Math.random()` 是线性同余发生器，种子可预测；安全敏感
    场景（令牌、验证码、盐、临时密码）必须换 `java.security.SecureRandom`。

    只改**构造点**，不引入新变量名 —— `new Random()` → `new SecureRandom()`
    是同一接口（`java.util.Random` 的 API 是 `SecureRandom` 的超集），
    调用方 `nextInt()` 等一行不用动。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("weakrand", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        patched = re.sub(r"\bnew\s+(?:java\.util\.)?Random\s*\(\s*\)",
                         "new java.security.SecureRandom()", original, count=1)
        if patched == original:
            continue
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE as _FC
            _FC.clear()
            from core.slicer.java_servlet import JavaSlicer
            u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("weakrand", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE as _FC2
            _FC2.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(),
                                        patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [java-weakrand] {u.unit_name}（`{f.name}`）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 weakrand → False。",
                      "> `new Random()` → `new SecureRandom()`：同一接口，",
                      "> 调用方不用改；线性同余种子可预测的问题根除。", ""]
    return fixed


def _fix_java_unsafe_reflection(repo: Path, targets: list, lines: list) -> int:
    """补丁第 23 类（M139）：反射目标加**白名单守卫**。

    修法（在反射调用前插一行守卫）：

        java.util.Set<String> __allowedReflect = java.util.Set.of("java.lang.String");
        if (!__allowedReflect.contains(cls)) { throw new IllegalArgumentException(...); }

    为什么不改成 `Class.forName("常量")`：那会把"按名字查表"的动态能力改没，
    业务直接坏掉 —— 是"看起来修了、实际把功能删了"的坏补丁。白名单保住
    动态性，只把**取值集合**收窄到可信类。

    变量名刻意不带点、不嵌括号：判据层 `_reflect_whitelisted` 认的就是
    `<容器>.contains(<变量>)` 这一形态 —— 补丁必须能被自己的判据复核。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            _JAVA_REFLECT_RE,
                                            _reflect_sink_arg)
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("unsafe_reflection", src) is not True:
            continue
        var = ""
        call = ""
        for m in _JAVA_REFLECT_RE.finditer(src):
            arg = _reflect_sink_arg(m)
            if re.fullmatch(r"[A-Za-z_]\w*", arg):
                var, call = arg, m.group(0)
                break
        if not var or not call:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        original = f.read_text(encoding="utf-8")
        idx = original.find(call)
        if idx < 0:
            continue
        line_start = original.rfind("\n", 0, idx) + 1
        # 反射调用常在语句**中间**（`Class<?> c = Class.forName(cls);`）——
        # 守卫要插在**整条语句之前**，缩进取行首缩进，不是调用点前的空白。
        lead = re.match(r"[ \t]*", original[line_start:]).group(0)
        guard = (f'{lead}java.util.Set<String> __allowedReflect = '
                 f'java.util.Set.of("java.lang.String");\n'
                 f'{lead}if (!__allowedReflect.contains({var})) {{ '
                 f'throw new IllegalArgumentException('
                 f'"reflection target not allowlisted"); }}\n')
        patched = original[:line_start] + guard + original[line_start:]
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE as _FC
            _FC.clear()
            from core.slicer.java_servlet import JavaSlicer
            u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = rule_verdict("unsafe_reflection", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE as _FC2
            _FC2.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [java-unsafe-reflect] {u.unit_name}（`{f.name}`）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 unsafe_reflection → False。",
                      f"> 反射目标 `{var}` 现在必须先过白名单集合。", ""]
    return fixed


def _fix_zip_slip(repo: Path, targets: list, lines: list) -> int:
    """补丁第 24 类（M140）：解压落盘前的**规范化前缀校验**。

    Java：在 `new File(dest, entry.getName())` 之后插三行 ——

        java.io.File __destDir = new java.io.File(dest.toString()).getCanonicalFile();
        java.io.File __canonTarget = target.getCanonicalFile();
        if (!__canonTarget.getPath().startsWith(__destDir.getPath()
                + java.io.File.separator)) { throw new java.io.IOException(...); }

    关键点是**先规范化再比前缀**：只拼 `dest + name` 拦不住 `../`，
    只 `contains("..")` 拦不住符号链接与编码变体。`toString()` 让 String
    与 File 两种基路径都能编译（String 的 toString 是恒等）。

    Python：`extractall(dest)` → `extractall(dest, filter="data")`（PEP 706）。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("zip_slip", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        original = f.read_text(encoding="utf-8")
        patched = ""
        note = ""
        if _looks_python_src(src):
            m = re.search(r"\.\s*extractall\s*\(", original)
            if not m:
                continue
            patched = (original[:m.end()] + 'filter="data", '
                       + original[m.end():])
            note = '> `extractall(..., filter="data")`（PEP 706）。'
        else:
            fm = re.search(
                r"(?m)^([ \t]*)(?:[A-Za-z_][\w.<>\[\]]*\s+)?([A-Za-z_]\w*)"
                r"\s*=\s*new\s+File\s*\(\s*([A-Za-z_]\w*)\s*,\s*"
                r"[^;]*?getName\s*\(\s*\)\s*\)\s*;",
                original)
            if not fm:
                continue
            indent, var, dest = fm.group(1), fm.group(2), fm.group(3)
            guard = (
                f"\n{indent}java.io.File __destDir = "
                f"new java.io.File({dest}.toString()).getCanonicalFile();"
                f"\n{indent}java.io.File __canonTarget = "
                f"{var}.getCanonicalFile();"
                f"\n{indent}if (!__canonTarget.getPath().startsWith("
                f"__destDir.getPath() + java.io.File.separator)) {{ "
                f"throw new java.io.IOException(\"Zip Slip detected\"); }}\n")
            patched = original[:fm.end()] + guard + original[fm.end():]
            note = ("> 规范化前缀校验：`getCanonicalFile()` 之后按 "
                    f"`{dest}` 的规范路径比 `startsWith`。")
        if patched == original:
            continue
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE as _FC
            _FC.clear()
            u2 = _reslice_unit(repo, u, src, f)
            v2 = rule_verdict("zip_slip", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE as _FC2
            _FC2.clear()
            if _looks_python_src(src):
                from benchmarks.slice_cache import cached_units  # noqa: F401
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [zip-slip] {u.unit_name}（`{f.name}`）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 zip_slip → False。", note, ""]
    return fixed


def _fix_solidity_delegatecall(repo: Path, targets: list, lines: list) -> int:
    """补丁第 25 类（M141）：委托目标收窄到**可信集合**。

    修法：在 `target.delegatecall(...)` 之前插一行

        require(target == address(this), "delegatecall target not allowlisted");

    `address(this)` 是**唯一**在"看不见对方代码"的前提下可证明可信的目标
    （自委托只执行本合约自己的代码）。要保留跨合约委托的，把这里换成
    管理员维护的白名单槽位即可 —— 判据认的是"目标被约束"这个机制，
    不认具体是哪一个容器。
    """
    from core.agents.rule_detectors import verdict as rule_verdict
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("delegatecall_untrusted", src) is not True:
            continue
        m = re.search(r"([A-Za-z_]\w*)\s*\.\s*delegatecall", src)
        if not m:
            continue
        target, stmt = m.group(1), m.group(0)
        f = Path(u.file_path)
        if not f.is_file():
            continue
        original = f.read_text(encoding="utf-8")
        idx = original.find(stmt)
        if idx < 0:
            continue
        line_start = original.rfind("\n", 0, idx) + 1
        indent = original[line_start:idx]
        if indent.strip():
            continue
        guard = (f'{indent}require({target} == address(this), '
                 f'"delegatecall target not allowlisted");\n')
        patched = original[:line_start] + guard + original[line_start:]
        v2 = None
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web3_slither import SoliditySlicer
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name
                       and Path(x.file_path) == f), None)
            v2 = (rule_verdict("delegatecall_untrusted", u2.source_code)
                  if u2 else None)
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [sol-delegatecall] {u.unit_name}（`{f.name}`）",
                      "```diff", *diff, "```", "",
                      "> 自检通过：重切片 + 重跑 delegatecall_untrusted → False。",
                      f"> 委托目标 `{target}` 现在必须等于 `address(this)`。", ""]
    return fixed



def _fix_unrestricted_upload(repo: Path, targets: list, lines: list) -> int:
    """第 31 类（M157）：给"原始文件名直接落盘"补**后缀白名单**守卫。

    只改"文件名先赋给变量、再落盘"的形态（有明确插入点）；文件名内联在
    transferTo/open 里的写法不硬改 —— 在表达式里塞守卫会破坏语法，宁可不修。
    白名单变量名刻意写得能被执行后的判据逐字复核（_upload_has_guard 的
    if + raise/throw 结构）。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            _looks_python)
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("unrestricted_upload", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        file_lines = original.splitlines(keepends=True)
        py = _looks_python(src)
        ins_at = None
        indent = ""
        name_var = "name"
        if py:
            m = re.search(r"(?m)^([ \t]*)(\w+)\s*=\s*\w+\s*\.\s*filename\s*$",
                          original)
            if m:
                # +1：插到赋值行的**下一行**。count("\n") 得到的是该行行号
                # （0-based），直接当插入下标会把守卫插到赋值之前，
                # 生成 name 未定义就先用的坏补丁。
                ins_at = original[:m.end()].count("\n") + 1
                indent = m.group(1)
                name_var = m.group(2)
            block = (f"{indent}ALLOWED_EXT = {{\"jpg\", \"jpeg\", \"png\", \"gif\", \"pdf\"}}\n"
                     f"{indent}_ext = {name_var}.rsplit(\".\", 1)[-1].lower()\n"
                     f"{indent}if _ext not in ALLOWED_EXT:\n"
                     f"{indent}    raise ValueError(\"unsupported file type\")\n")
        else:
            m = re.search(
                r"(?m)^([ \t]*)(?:String|var)\s+(\w+)\s*=\s*\w+\s*\.\s*"
                r"get(?:OriginalFilename|SubmittedFileName)\s*\(\s*\)\s*;",
                original)
            if m:
                ins_at = original[:m.end()].count("\n") + 1
                indent = m.group(1)
                name_var = m.group(2)
            block = (f"{indent}java.util.Set<String> ALLOWED_EXT = "
                     f"java.util.Set.of(\"jpg\", \"jpeg\", \"png\", \"gif\", \"pdf\");\n"
                     f"{indent}String _ext = {name_var}"
                     f".substring({name_var}.lastIndexOf('.') + 1)"
                     f".toLowerCase();\n"
                     f"{indent}if (!ALLOWED_EXT.contains(_ext)) {{ "
                     f"throw new IllegalArgumentException(\"unsupported file type\"); }}\n")
        if ins_at is None:
            lines += [f"## [unrestricted_upload] {u.unit_name}",
                      "- 找不到文件名赋值插入点，跳过（不硬改表达式）", ""]
            continue
        patched_lines = list(file_lines)
        patched_lines.insert(ins_at, block)
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            if py:
                from core.slicer.web_treesitter import WebTreeSitterSlicer
                u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units(repo)
                           if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
            else:
                # 缓存按路径缓存、不看 mtime：不清空的话重切片读到的还是
                # 补丁前的旧内容，"补丁后仍 True"就是缓存造出来的假结论。
                from core.context.java_impl_resolver import _FILE_CACHE
                _FILE_CACHE.clear()
                from core.slicer.java_servlet import JavaSlicer
                u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                           if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
            v2 = rule_verdict("unrestricted_upload", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [unrestricted_upload] {u.unit_name}（{f.name}）",
                      "\x60\x60\x60diff", *diff, "\x60\x60\x60", "",
                      "> 自检通过：重切片 + 重跑 unrestricted_upload -> False。",
                      "> 白名单是**示例**（jpg/png/gif/pdf）；上线前按业务改成",
                      "> 真实允许的类型，别把业务需要的格式挡掉。", ""]
        else:
            lines += [f"## [unrestricted_upload] {u.unit_name}（{f.name}）",
                      f"- 补丁后规则仍报 {v2!r}，**不推荐**该补丁（自检未过）", ""]
    return fixed



def _fix_solidity_ecrecover(repo: Path, targets: list, lines: list) -> int:
    """第 32 类（M158）：原生 ecrecover 补零地址校验 + 一次性 nonce 消费。

    两处插入：
      ① 赋值行后：require(signer != address(0)) + require(!__usedSig[h]) +
         __usedSig[h] = true；
      ② 合约开括号后：mapping(bytes32 => bool) private __usedSig;
    拿不到合约声明/bytes32 形参时**不修** —— 生成一个编译不过的补丁比不修更糟。
    """
    from core.agents.rule_detectors import (verdict as rule_verdict,
                                            _sol_has_nonce_consumption)
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("signature_replay", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        file_lines = original.splitlines(keepends=True)
        lo = max(0, int(getattr(u, "start_line", 1)) - 1)
        hi = min(len(file_lines), int(getattr(u, "end_line", len(file_lines))))
        assign = None
        for i in range(lo, hi):
            if re.search(r"\baddress(?:\s+payable)?\s+\w+\s*=\s*ecrecover\s*\(",
                         file_lines[i]):
                assign = i
                break
        if assign is None:
            continue
        am = re.search(r"\baddress(?:\s+payable)?\s+(\w+)\s*=\s*ecrecover",
                       file_lines[assign])
        var = am.group(1)
        indent = re.match(r"[ \t]*", file_lines[assign]).group(0)
        sig_m = re.search(r"bytes32\s+(\w+)", src)
        hash_var = sig_m.group(1) if sig_m else None
        need_zero = not re.search(
            rf"\b{re.escape(var)}\s*!=\s*address\s*\(\s*0\s*\)", src)
        need_nonce = not _sol_has_nonce_consumption(src)
        inserts: list[tuple[int, str]] = []
        guard = ""
        if need_zero:
            guard += f"{indent}require({var} != address(0), \"invalid signature\");\n"
        if need_nonce:
            if hash_var is None:
                lines += [f"## [signature_replay] {u.unit_name}",
                          "- 找不到 bytes32 签名哈希形参，nonce 消费无法自动插入", ""]
                continue
            guard += (f"{indent}require(!__usedSig[{hash_var}], \"signature used\");\n"
                      f"{indent}__usedSig[{hash_var}] = true;\n")
            c_at = None
            for i in range(lo, -1, -1):
                if re.search(r"^\s*contract\s+\w+", file_lines[i]):
                    c_at = i
                    break
            if c_at is None:
                lines += [f"## [signature_replay] {u.unit_name}",
                          "- 切片里没有合约声明行，无法声明 nonce 映射", ""]
                continue
            brace = c_at
            while brace < len(file_lines) and "{" not in file_lines[brace]:
                brace += 1
            if brace >= len(file_lines):
                continue
            inserts.append((brace + 1,
                            "    mapping(bytes32 => bool) private __usedSig;\n"))
        if guard:
            inserts.append((assign + 1, guard))
        patched_lines = list(file_lines)
        for at, text in sorted(inserts, reverse=True):
            patched_lines.insert(at, text)
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
            from core.slicer.web3_slither import SoliditySlicer
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
            v2 = rule_verdict("signature_replay", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}",
                                        tofile=f"b/{f.name}", lineterm="")
            lines += [f"## [signature_replay] {u.unit_name}（{f.name}）",
                      "\x60\x60\x60diff", *diff, "\x60\x60\x60", "",
                      "> 自检通过：重切片 + 重跑 signature_replay -> False。",
                      "> nonce 映射名 __usedSig 是**示例**；生产代码应并入现有",
                      "> nonce 体系，并让签名消息本身绑定 chainId/合约地址。", ""]
        else:
            lines += [f"## [signature_replay] {u.unit_name}（{f.name}）",
                      f"- 补丁后规则仍报 {v2!r}，**不推荐**该补丁（自检未过）", ""]
    return fixed



def _fix_nosqli(repo: Path, targets: list, lines: list) -> int:
    """第 33 类（M171）：Mongo 查询前拒绝 $ 操作符键。"""
    from core.agents.rule_detectors import verdict as rule_verdict, _looks_python
    fence = chr(96) * 3
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("nosqli", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        py = _looks_python(src)
        if py:
            m = re.search(r"(?m)^([ \t]*)(\w+)\s*=\s*request\s*\.\s*"
                          r"(?:json|get_json|args|form)", original)
            if not m:
                continue
            var, indent = m.group(2), m.group(1)
            at = original[:m.end()].count("\n") + 1
            guard = (f"{indent}if any(str(k).startswith(\"$\") for k in {var}):\n"
                     f"{indent}    raise ValueError(\"mongo operator\")\n")
        else:
            m = re.search(r"(?m)^([ \t]*).*?\b(?:Document|BasicDBObject)\s*"
                          r"\.\s*parse\s*\(\s*(\w+)", original)
            if not m:
                continue
            var, indent = m.group(2), m.group(1)
            at = original[:m.start()].count("\n")
            guard = (f"{indent}if ({var}.contains(\"$\")) {{ "
                     f"throw new IllegalArgumentException(\"mongo operator\"); }}\n")
        patched_lines = original.splitlines(keepends=True)
        patched_lines.insert(at, guard)
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
            if py:
                from core.slicer.web_treesitter import WebTreeSitterSlicer
                u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units(repo)
                           if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
            else:
                from core.slicer.java_servlet import JavaSlicer
                u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                           if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
            v2 = rule_verdict("nosqli", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}", tofile=f"b/{f.name}",
                                        lineterm="")
            lines += [f"## [nosqli] {u.unit_name}（{f.name}）", fence + "diff",
                      *diff, fence, "",
                      "> 自检通过：重切片 + 重跑 nosqli -> False。",
                      "> 拒绝 $ 操作符键；上线前请同时限制查询深度与键集合。", ""]
        else:
            lines += [f"## [nosqli] {u.unit_name}（{f.name}）",
                      f"- 补丁后规则仍报 {v2!r}，**不推荐**该补丁", ""]
    return fixed


def _fix_log_injection(repo: Path, targets: list, lines: list) -> int:
    """第 34 类（M172）：日志调用前剥离 CR/LF。"""
    from core.agents.rule_detectors import verdict as rule_verdict, _looks_python
    fence = chr(96) * 3
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("log_injection", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        py = _looks_python(src)
        log_re = (r"(?m)^([ \t]*).*\b(?:logging|log|logger|LOG|LOGGER)\s*\.\s*"
                  r"(?:info|warn|warning|error|debug|trace)\s*\(")
        m = re.search(log_re, original)
        if not m:
            continue
        indent = m.group(1)
        line_end = original.find("\n", m.start())
        line = original[m.start(): line_end if line_end >= 0 else len(original)]
        body = original[:m.start()]
        cands = re.findall(r"\b([a-zA-Z_]\w*)\b", line)
        params = set()
        if py:
            for c in cands:
                if re.search(rf"\b{c}\s*=\s*request\s*\.", body):
                    params.add(c)
        else:
            for c in cands:
                if re.search(rf"\bString\s+{re.escape(c)}\b", body):
                    params.add(c)
        if not params:
            continue
        var = sorted(params, key=len, reverse=True)[0]
        if py:
            guard = (f"{indent}{var} = str({var}).replace(\"\\r\", \"\")"
                     f".replace(\"\\n\", \"\")\n")
        else:
            guard = (f"{indent}{var} = String.valueOf({var})"
                     f".replace(\"\\r\", \"\").replace(\"\\n\", \"\");\n")
        at = original[:m.start()].count("\n")
        patched_lines = original.splitlines(keepends=True)
        patched_lines.insert(at, guard)
        patched = "".join(patched_lines)
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
            if py:
                from core.slicer.web_treesitter import WebTreeSitterSlicer
                u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units(repo)
                           if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
            else:
                from core.slicer.java_servlet import JavaSlicer
                u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                           if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
            v2 = rule_verdict("log_injection", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}", tofile=f"b/{f.name}",
                                        lineterm="")
            lines += [f"## [log_injection] {u.unit_name}（{f.name}）", fence + "diff",
                      *diff, fence, "",
                      "> 自检通过：重切片 + 重跑 log_injection -> False。", ""]
        else:
            lines += [f"## [log_injection] {u.unit_name}（{f.name}）",
                      f"- 补丁后规则仍报 {v2!r}，**不推荐**该补丁", ""]
    return fixed



def _fix_solidity_erc20_return(repo: Path, targets: list, lines: list) -> int:
    """第 35 类（M187）：裸 ERC20 调用包 require，检查 bool 返回值。"""
    from core.agents.rule_detectors import (
        verdict as rule_verdict, unchecked_erc20_return_verdict)
    fence = chr(96) * 3
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if unchecked_erc20_return_verdict(src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        m = re.search(r"(?m)^([ \t]*)([^;\n]*\.\s*(?:transfer|transferFrom)\s*"
                      r"\([^;\n]*\))\s*;", original)
        if not m:
            continue
        indent, call = m.group(1), m.group(2)
        if re.search(r"require\s*\(|if\s*\(|\breturn\b", original[m.start():m.start() + 40]):
            continue
        patched = original[:m.start()] + indent + \
            f"require({call}, \"ERC20 transfer failed\");" + \
            original[m.end():]
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web3_slither import SoliditySlicer
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name
                       and Path(x.file_path).resolve() == f.resolve()), None)
            v2 = rule_verdict("unchecked_erc20_return",
                              u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}", tofile=f"b/{f.name}",
                                        lineterm="")
            lines += [f"## [unchecked_erc20_return] {u.unit_name}（{f.name}）",
                      fence + "diff", *diff, fence, "",
                      "> 自检通过：重切片 + 重跑 unchecked_erc20_return -> False。",
                      "> 生产建议直接改用 SafeERC20.safeTransfer。", ""]
    return fixed


def _fix_solidity_oracle_stale(repo: Path, targets: list, lines: list) -> int:
    """第 36 类（M188）：latestRoundData 后补零价与 updatedAt 新鲜度校验。"""
    from core.agents.rule_detectors import (
        verdict as rule_verdict, oracle_stale_price_verdict)
    fence = chr(96) * 3
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if oracle_stale_price_verdict(src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        m = re.search(r"(?m)^([ \t]*)([^=\n]*\([^)]*\))\s*=\s*[^;\n]*"
                      r"latestRoundData\s*\([^;\n]*\)\s*;", original)
        if not m:
            continue
        indent, lhs = m.group(1), m.group(2)
        pm = re.search(r"\b(?:int256|uint256)\s+(\w+)", lhs)
        um = re.search(r"uint256\s+(\w+)\s*,\s*\)?\s*$", lhs)
        price_var = pm.group(1) if pm else "answer"
        upd_var = um.group(1) if um else "updatedAt"
        guard = (f"{indent}require({price_var} > 0, \"stale price\");\n"
                 f"{indent}require(block.timestamp - {upd_var} <= 3600, "
                 f"\"stale round\");\n")
        at = original.find("\n", m.end())
        at = len(original) if at < 0 else at + 1
        patched = original[:at] + guard + original[at:]
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.slicer.web3_slither import SoliditySlicer
            u2 = next((x for x in SoliditySlicer(repo).extract_entry_units(repo)
                       if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
            v2 = rule_verdict("oracle_stale_price",
                              u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}", tofile=f"b/{f.name}",
                                        lineterm="")
            lines += [f"## [oracle_stale_price] {u.unit_name}（{f.name}）",
                      fence + "diff", *diff, fence, "",
                      "> 自检通过：重切片 + 重跑 oracle_stale_price -> False。",
                      "> 阈值 3600 秒需按喂价 heartbeat 调整。", ""]
    return fixed



def _fix_csrf_disabled(repo: Path, targets: list, lines: list) -> int:
    """第 37 类（M203）：移除 CSRF 关闭（Java .csrf().disable() / @csrf_exempt）。"""
    from core.agents.rule_detectors import verdict as rule_verdict
    fence = chr(96) * 3
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("csrf_disabled", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        if ".csrf().disable()" in original:
            patched = original.replace(".csrf().disable()", ".csrf()")
            check_src = patched
        elif "@csrf_exempt" in original:
            patched = re.sub(r"(?m)^[ \t]*@csrf_exempt[ \t]*\n", "", original)
            check_src = patched
        else:
            continue
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            if "@csrf_exempt" in original:
                from core.slicer.web_treesitter import WebTreeSitterSlicer
                u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units(repo)
                           if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
                v2 = rule_verdict("csrf_disabled", u2.source_code) if u2 else None
            else:
                v2 = rule_verdict("csrf_disabled", check_src)
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is not True:                 # None = 已无 csrf 关闭语句
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}", tofile=f"b/{f.name}",
                                        lineterm="")
            lines += [f"## [csrf_disabled] {u.unit_name}（{f.name}）", fence + "diff",
                      *diff, fence, "",
                      "> 自检通过：重跑 csrf_disabled -> False。",
                      "> 无状态 JWT API 可保留原配置，此项按会话型应用给建议。", ""]
    return fixed


def _fix_regex_dos(repo: Path, targets: list, lines: list) -> int:
    """第 38 类（M204）：外部模式用 Pattern.quote / re.escape 转义。"""
    from core.agents.rule_detectors import verdict as rule_verdict, _looks_python
    fence = chr(96) * 3
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("regex_dos", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        py = _looks_python(src)
        if py:
            m = re.search(r"\bre\s*\.\s*(compile|search|match|findall|fullmatch)"
                          r"\s*\(\s*([^,)]+)", original)
            if not m:
                continue
            arg = m.group(2).strip()
            if "re.escape(" in arg:
                continue
            patched = original[:m.start(2)] + f"re.escape({arg})" + original[m.end(2):]
        else:
            m = re.search(r"Pattern\s*\.\s*compile\s*\(\s*([^)]+)\)", original)
            if not m:
                continue
            arg = m.group(1).strip()
            if "Pattern.quote(" in arg:
                continue
            patched = original[:m.start(1)] + f"Pattern.quote({arg})" + original[m.end(1):]
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
            if py:
                from core.slicer.web_treesitter import WebTreeSitterSlicer
                u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units(repo)
                           if x.unit_name == u.unit_name and Path(x.file_path) == f), None)
            else:
                from core.slicer.java_servlet import JavaSlicer
                u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                           if x.unit_name == u.unit_name
                           and Path(x.file_path).resolve() == f.resolve()), None)
            v2 = rule_verdict("regex_dos", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}", tofile=f"b/{f.name}",
                                        lineterm="")
            lines += [f"## [regex_dos] {u.unit_name}（{f.name}）", fence + "diff",
                      *diff, fence, "",
                      "> 自检通过：重切片 + 重跑 regex_dos -> False。", ""]
    return fixed



def _fix_java_jndi(repo: Path, targets: list, lines: list) -> int:
    """第 39 类（M219）：lookup 名前缀限制到 java:comp/env/。"""
    from core.agents.rule_detectors import verdict as rule_verdict
    fence = chr(96) * 3
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("jndi_injection", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        m = re.search(r"(?m)^([ \t]*)([^;\n]*\.\s*lookup\s*\(\s*(\w+)\s*\))", original)
        if not m:
            continue
        indent, call, var = m.group(1), m.group(2), m.group(3)
        guard = (f"{indent}if (!{var}.startsWith(\"java:comp/env/\")) {{ "
                 f"throw new IllegalArgumentException(\"jndi name\"); }}\n")
        patched = original[:m.start()] + guard + original[m.start():]
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
            from core.slicer.java_servlet import JavaSlicer
            u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                       if x.unit_name == u.unit_name
                       and Path(x.file_path).resolve() == f.resolve()), None)
            v2 = rule_verdict("jndi_injection", u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}", tofile=f"b/{f.name}",
                                        lineterm="")
            lines += [f"## [jndi_injection] {u.unit_name}（{f.name}）",
                      fence + "diff", *diff, fence, "",
                      "> 自检通过：重切片 + 重跑 jndi_injection -> False。", ""]
    return fixed


def _fix_file_delete(repo: Path, targets: list, lines: list) -> int:
    """第 40 类（M220）：删除前做规范化和基准目录校验。"""
    from core.agents.rule_detectors import verdict as rule_verdict, _looks_python
    fence = chr(96) * 3
    fixed = 0
    for u in targets:
        src = u.source_code or ""
        if rule_verdict("arbitrary_file_delete", src) is not True:
            continue
        f = Path(u.file_path)
        if not f.is_file():
            continue
        with open(f, encoding="utf-8", newline="") as fh:
            original = fh.read()
        py = _looks_python(src)
        if py:
            m = re.search(r"(?m)^([ \t]*)(?:os\s*\.\s*(?:remove|unlink)|"
                          r"shutil\s*\.\s*rmtree)\s*\(\s*([^)]+)", original)
        else:
            m = re.search(r"(?m)^([ \t]*)[^;\n]*Files\s*\.\s*delete(?:IfExists)?"
                          r"\s*\(\s*([^)]+)", original)
        if not m:
            continue
        indent, arg = m.group(1), m.group(2).strip()
        if py:
            guard = (f"{indent}if not os.path.realpath({arg}).startswith(BASE_DIR):\n"
                     f"{indent}    raise ValueError(\"path\")\n")
        else:
            guard = (f"{indent}if (!new java.io.File({arg}).getCanonicalPath()"
                     f".startsWith(BASE_DIR)) {{ "
                     f"throw new IllegalArgumentException(\"path\"); }}\n")
        patched = original[:m.start()] + guard + original[m.start():]
        try:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(patched)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
            if py:
                from core.slicer.web_treesitter import WebTreeSitterSlicer
                u2 = next((x for x in WebTreeSitterSlicer(repo).extract_entry_units(repo)
                           if x.unit_name == u.unit_name
                           and Path(x.file_path).resolve() == f.resolve()), None)
            else:
                from core.slicer.java_servlet import JavaSlicer
                u2 = next((x for x in JavaSlicer(repo).extract_entry_units()
                           if x.unit_name == u.unit_name
                           and Path(x.file_path).resolve() == f.resolve()), None)
            v2 = rule_verdict("arbitrary_file_delete",
                              u2.source_code) if u2 else None
        finally:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)
            from core.context.java_impl_resolver import _FILE_CACHE
            _FILE_CACHE.clear()
        if v2 is False:
            fixed += 1
            diff = difflib.unified_diff(original.splitlines(), patched.splitlines(),
                                        fromfile=f"a/{f.name}", tofile=f"b/{f.name}",
                                        lineterm="")
            lines += [f"## [arbitrary_file_delete] {u.unit_name}（{f.name}）",
                      fence + "diff", *diff, fence, "",
                      "> 自检通过：重切片 + 重跑 arbitrary_file_delete -> False。", ""]
    return fixed


def _looks_python_src(src: str) -> bool:
    from core.agents.rule_detectors import _looks_python
    return _looks_python(src)


def _reslice_unit(repo: Path, u, src: str, f: Path):
    """按语言重切片并挑回同名单元（补丁自检用）。"""
    from core.agents.rule_detectors import _looks_python
    if _looks_python(src):
        from core.slicer.web_treesitter import WebTreeSitterSlicer
        units = WebTreeSitterSlicer(repo).extract_entry_units(repo)
    else:
        from core.slicer.java_servlet import JavaSlicer
        units = JavaSlicer(repo).extract_entry_units()
    return next((x for x in units
                 if x.unit_name == u.unit_name and Path(x.file_path) == f), None)


def _strip_scoreboard_timestamp(text: str) -> str:
    """去掉 SCOREBOARD 里的"生成时间"行。

    时间戳每次现算都不同，比对它没有意义（而且会让 doctor 永远 FAIL）。
    同步真正要看的是**表体**（靶场行 + 合计行）是否与当前 json 一致。
    """
    return "\n".join(l for l in text.splitlines()
                     if not l.startswith("生成时间"))
