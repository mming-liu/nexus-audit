"""M525：轻量只读函数 IR（中间表示）。

为什么需要：规则层有大量"这段文本里有没有 X"的辅助判断，最容易被注释、
字符串字面量、注解词串台 —— 例如 `// hashlib.md5(...)` 进了调用点集合，
或者 `@Auth` 这种入口权限注解让"哈希用于缓存键"的判据失效。把函数拆成
**声明头 / 方法体 / 调用点 / 字符串** 四类结构化事实，判据只读事实，
不再自己猜文本边界。

设计约束：
  · 零强制依赖：Python 用内置 `ast`；Java/Solidity 优先试可选 tree-sitter，
    缺失时走确定性词法状态机（剥注释时保留字符串内容）；
  · 只读：`FunctionIR` 是 frozen dataclass，不持有源码引用；
  · 确定性：同一输入永远同一输出，不做任何启发式改写。
"""
from __future__ import annotations

import ast
import dataclasses
import re

__all__ = ["FunctionIR", "extract_function_ir"]

_SOLIDITY_HINT_RE = re.compile(r"\bpragma\s+solidity\b|\bcontract\s+\w+")
_JAVA_HINT_RE = re.compile(
    r"\b(?:public|private|protected)\s+(?:static\s+|final\s+|synchronized\s+)*"
    r"[\w<>\[\],.?]+\s+\w+\s*\(")
_PY_HINT_RE = re.compile(r"(?m)^\s*(?:async\s+)?def\s+\w+\s*\(")
_MODIFIERS = {
    "public", "protected", "private", "static", "final", "abstract", "native",
    "synchronized", "strictfp", "default", "transient", "volatile",
}
_CALL_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "synchronized", "return", "new",
    "throw", "assert", "super", "this", "else", "do", "try", "finally",
    "instanceof", "case", "yield", "await", "lambda", "function", "require",
    "assert", "revert", "emit", "delete", "typeof", "sizeof",
}


@dataclasses.dataclass(frozen=True)
class FunctionIR:
    """一个函数的只读结构化视图。

    language       python / java / solidity / unknown
    name           函数名（片段无法判定时为空串）
    annotations    仅**声明头**注解/修饰注解（不含方法体里的 `@`）
    params         形参名（不含类型）
    calls          调用点名称/限定名（不含注释与字符串字面量）
    string_literals 字符串字面量内容（转义保留原样）
    return_type    返回类型（Python 为注解文本，Java 为声明头类型）
    body_no_comments 已剥注释与声明头注解的正文（保留声明行与行号占位）
    """

    language: str = "unknown"
    name: str = ""
    annotations: list[str] = dataclasses.field(default_factory=list)
    params: list[str] = dataclasses.field(default_factory=list)
    calls: list[str] = dataclasses.field(default_factory=list)
    string_literals: list[str] = dataclasses.field(default_factory=list)
    return_type: str = ""
    body_no_comments: str = ""


# ---------------- 词法工具 ----------------

def _strip_comments(text: str, *, line: str = "//",
                    block_start: str = "/*", block_end: str = "*/",
                    quotes: tuple[str, ...] = ('"', "'")) -> str:
    """剥注释但**保留字符串字面量**；注释字符换成空格、换行原样保留。"""
    out: list[str] = []
    i, n = 0, len(text)
    quote = ""
    while i < n:
        ch = text[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in quotes:
            quote = ch
            out.append(ch)
            i += 1
            continue
        if text.startswith(line, i):
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if text.startswith(block_start, i):
            while i < n and not text.startswith(block_end, i):
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            for _ in range(len(block_end)):
                if i < n:
                    out.append(" ")
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _match_paren(text: str, start: int) -> int:
    """从 `text[start] == '('` 起找配对的 `)`，跳过字符串。"""
    depth = 0
    quote = ""
    i = start
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_top(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    depth = 0
    quote = ""
    cur: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in ('"', "'"):
            quote = ch
            cur.append(ch)
        elif ch in "([{<":
            depth += 1
            cur.append(ch)
        elif ch in ")]}>":
            depth -= 1
            cur.append(ch)
        elif ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _mask_strings(text: str) -> str:
    """把字符串/字符字面量替换成等长空格（调用点提取前用，防串台）。"""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append(" ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                if c == quote:
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _string_literals(text: str) -> list[str]:
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            buf: list[str] = []
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    buf.append(c)
                    buf.append(text[i + 1])
                    i += 2
                    continue
                if c == quote:
                    break
                buf.append(c)
                i += 1
            out.append("".join(buf))
        i += 1
    return out


def _annotation_block(text: str) -> tuple[list[str], int]:
    """取声明头连续的 `@...` 注解块，返回 (注解文本列表, 块结束偏移)。

    支持跨行注解参数（`@PreAuthorize(\n "hasRole('ADMIN')"\n)`），遇到第一行
    非注解内容即停 —— 方法体里的 `@` 不会被误当声明头。
    """
    annotations: list[str] = []
    offset = 0
    while offset < len(text):
        m = re.match(r"[ \t\r\n]*(@[\w.]+)", text[offset:])
        if not m:
            break
        start = offset + m.start(1)
        i = start
        while i < len(text):
            ch = text[i]
            if ch in ('"', "'"):
                quote = ch
                i += 1
                while i < len(text) and text[i] != quote:
                    i += 2 if text[i] == "\\" else 1
            elif ch in "([":
                end = _match_paren(text, i) if ch == "(" else -1
                i = end + 1 if end >= 0 else i + 1
                continue
            elif ch in "\r\n;{" or (ch.isspace() and i + 1 < len(text)
                                    and text[i + 1] not in " \t\r\n@"):
                break
            i += 1
        annotations.append(text[start:i].strip())
        offset = i
    return annotations, offset


def _clean_body_view(clean: str, annotations: list[str]) -> str:
    """正文视图：去掉所有 `@` 开头的注解行（与旧 `_hash_body_view` 逐字等价）。"""
    return "\n".join(ln for ln in clean.splitlines()
                     if not ln.lstrip().startswith("@"))


# ---------------- Python ----------------

def _attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _py_ir(source: str) -> FunctionIR:
    tree = ast.parse(source)
    funcs = [n for n in ast.walk(tree)
             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    if not funcs:
        return FunctionIR(language="python",
                          body_no_comments=_strip_py_comments(source))
    func = min(funcs, key=lambda n: (n.lineno, n.col_offset))
    annotations = []
    for dec in func.decorator_list:
        seg = ast.get_source_segment(source, dec) or ""
        if seg:
            annotations.append("@" + seg.lstrip("@"))
    args = func.args
    params = [a.arg for a in list(args.posonlyargs) + list(args.args)
              + list(args.kwonlyargs)]
    if args.vararg:
        params.append("*" + args.vararg.arg)
    if args.kwarg:
        params.append("**" + args.kwarg.arg)
    calls: list[str] = []
    strings: list[str] = []
    for stmt in func.body:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Call):
                name = _attr_chain(node.func)
                if name and name.split(".")[-1] not in _CALL_KEYWORDS:
                    calls.append(name)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                strings.append(node.value)
    return_type = ""
    if func.returns is not None:
        return_type = ast.get_source_segment(source, func.returns) or ""
    saved = func.decorator_list
    func.decorator_list = []
    try:
        body = ast.unparse(func)
    finally:
        func.decorator_list = saved
    return FunctionIR(language="python", name=func.name,
                      annotations=annotations, params=params,
                      calls=calls, string_literals=strings,
                      return_type=return_type, body_no_comments=body)


def _strip_py_comments(source: str) -> str:
    return "\n".join(ln.split("#", 1)[0] if not ln.lstrip().startswith("#")
                     else "" for ln in source.splitlines())


# ---------------- Java / Solidity（词法） ----------------

def _decl_head(clean: str, language: str) -> tuple[str, list[str], str, str]:
    """从干净文本里切出 (name, params, return_type, signature_offset)。"""
    pattern = (r"(?m)^[ \t]*(?:(?:public|protected|private|static|final|"
               r"abstract|native|synchronized|strictfp|external|internal|"
               r"pure|view|payable|virtual|override|public|private)\s+)*"
               r"([\w<>\[\],.?]+(?:\[\])?)\s+(\w+)\s*\(")
    m = re.search(pattern, clean)
    if not m:
        m2 = re.search(r"(?m)^[ \t]*(?:function\s+)?(\w+)\s*\(", clean)
        if not m2:
            return "", [], "", 0
        name = m2.group(1)
        paren = clean.index("(", m2.start())
        end = _match_paren(clean, paren)
        params = _param_names(clean[paren + 1:end]) if end > 0 else []
        return name, params, "", m2.start()
    ret_type, name = m.group(1), m.group(2)
    paren = clean.index("(", m.start(2))
    end = _match_paren(clean, paren)
    params = _param_names(clean[paren + 1:end]) if end > 0 else []
    return name, params, ret_type.strip(), m.start()


def _param_names(raw: str) -> list[str]:
    names: list[str] = []
    for part in _split_top(raw):
        part = re.sub(r"@\w+(?:\([^)]*\))?", " ", part).strip()
        identifiers = re.findall(r"[A-Za-z_$][\w$]*", part)
        if not identifiers:
            continue
        names.append(identifiers[-1])
    return names


def _head_annotations(clean: str, head: int) -> list[str]:
    """收集紧贴声明头之前的注解块（含跨行参数，类注解不会被误当方法注解）。"""
    prefix = clean[:head]
    brace = prefix.rfind("{")
    segment = prefix[brace + 1:] if brace >= 0 else prefix
    anns: list[str] = []
    for m in re.finditer(
            r"@[\w.]+(?:\s*\((?:[^()]|\([^()]*\))*\))?", segment):
        anns.append(m.group(0).strip())
    return anns


def _lexical_ir(source: str, language: str) -> FunctionIR:
    clean = _strip_comments(source)
    annotations, _ = _annotation_block(clean)
    name, params, return_type, head = _decl_head(clean, language)
    if head:
        for ann in _head_annotations(clean, head):
            if ann not in annotations:
                annotations.append(ann)
    # 方法体起点：声明头之后第一个 `{`（Solidity 的 `;` 视为无体）
    brace = clean.find("{", head) if head else clean.find("{")
    body = clean[brace:] if brace >= 0 else clean
    calls = []
    for m in re.finditer(
            r"(?<![\w$])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(",
            _mask_strings(body)):
        name_part = re.sub(r"\s+", "", m.group(1))
        if name_part.split(".")[-1] in _CALL_KEYWORDS:
            continue
        if name_part == name:
            continue
        calls.append(name_part)
    return FunctionIR(language=language, name=name,
                      annotations=list(annotations), params=params,
                      calls=calls, string_literals=_string_literals(body),
                      return_type=return_type,
                      body_no_comments=_clean_body_view(clean, annotations))


def _tree_sitter_java_ir(source: str) -> FunctionIR | None:
    """可选 tree-sitter 路径；任何一步不可用就返回 None 交回词法扫描。"""
    try:                                                     # noqa: SIM105
        import tree_sitter  # type: ignore
        import tree_sitter_java  # type: ignore
    except Exception:                                        # noqa: BLE001
        return None
    try:
        parser = tree_sitter.Parser()
        language = tree_sitter.Language(tree_sitter_java.language())
        parser.language = language
        tree = parser.parse(source.encode("utf-8"))
        for node in _walk_ts(tree.root_node):
            if node.type != "method_declaration":
                continue
            src = source.encode("utf-8")
            name = ""
            params: list[str] = []
            ret = ""
            for child in node.children:
                if child.type == "identifier" and not name:
                    name = src[child.start_byte:child.end_byte].decode()
                elif child.type == "formal_parameters":
                    raw = src[child.start_byte:child.end_byte].decode()
                    params = _param_names(raw.strip()[1:-1])
                elif child.type in ("type_identifier", "generic_type",
                                    "integral_type", "floating_point_type",
                                    "void_type", "array_type"):
                    ret = src[child.start_byte:child.end_byte].decode()
            body_node = node.child_by_field_name("body")
            body = (src[body_node.start_byte:body_node.end_byte].decode()
                    if body_node else "")
            if not name:
                return None
            return FunctionIR(language="java", name=name, params=params,
                              calls=_calls_from_text(body), return_type=ret,
                              string_literals=_string_literals(body),
                              body_no_comments=_clean_body_view(
                                  _strip_comments(source), []))
    except Exception:                                        # noqa: BLE001
        return None
    return None


def _walk_ts(node):
    yield node
    for child in node.children:
        yield from _walk_ts(child)


def _calls_from_text(text: str) -> list[str]:
    out = []
    for m in re.finditer(
            r"(?<![\w$])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(",
            _mask_strings(text)):
        name = re.sub(r"\s+", "", m.group(1))
        if name.split(".")[-1] not in _CALL_KEYWORDS:
            out.append(name)
    return out


# ---------------- 入口 ----------------

def detect_language(source: str) -> str:
    """按确定性特征判断语言（不猜：都不像就 unknown）。"""
    text = source or ""
    if _SOLIDITY_HINT_RE.search(text):
        return "solidity"
    if _JAVA_HINT_RE.search(text):
        return "java"
    if _PY_HINT_RE.search(text):
        return "python"
    if "{" in text and ";" in text and re.search(r"\b(?:void|int|String|boolean)\b",
                                                 text):
        return "java"
    return "unknown"


def extract_function_ir(source: str, language: str = "") -> FunctionIR:
    """把源码/切片解析成 `FunctionIR`（Python 走 ast，Java 走词法/可选 AST）。"""
    text = source or ""
    lang = (language or "").strip().lower()
    if not lang:
        lang = detect_language(text)
    if lang in ("py", "python3"):
        lang = "python"
    if lang == "python":
        try:
            return _py_ir(text)
        except SyntaxError:
            return _lexical_ir(text, "python")
        except Exception:                                    # noqa: BLE001
            return FunctionIR(language="python",
                              body_no_comments=_strip_py_comments(text))
    if lang == "java":
        ts = _tree_sitter_java_ir(text)
        if ts is not None:
            return ts
        return _lexical_ir(text, "java")
    if lang in ("sol", "solidity"):
        return _lexical_ir(text, "solidity")
    return _lexical_ir(text, lang or "unknown")
