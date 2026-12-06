"""M518：策略词表加载器（`config/rules_policy.yaml` → 已校验的编译产物）。

设计约束：
  · **零强制外部依赖**：有 `pyyaml` 就用它；没有就用内置轻量解析器读同一份
    YAML（只支持本项目用到的子集：顶层 `key:` + 标量、块列表、一层嵌套映射
    加块列表）。最小 Python 3.11 环境不允许因为少个 wheel 就起不来。
  · **失败隔离**：文件缺失 / 字段为空 / 正则编译不过 → 该组回退内置默认
    （与 `config/rules_policy.yaml` 逐字等价），只打 warning，不抛异常。
  · **不改判定逻辑**：模块只负责"词表 → 正则 / 权重表"，谁用谁负责语义。
"""
from __future__ import annotations

import copy
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = ROOT / "config" / "rules_policy.yaml"

# 内置默认 = 引入 YAML 前的硬编码词表（逐字搬运，保证 100% 等价）。
DEFAULTS: dict = {
    "version": 1,
    "tool_lib_patterns": [
        "driver", "drivers", "sdk", "plugin", "plugins", "sphinx", "cli",
        "desktop", "eval", r"evaluat\w*", "benchmark", "generator",
        "generators", "codegen", "datamodel", "telemetry", "observability",
        "logfire", "spring-tools", "citrus", "test-framework",
        "testing-framework", "testcontainers", "stubs", "djlint", "linter",
        "auditlog", "graphql", "huey", "celery", "defectdojo",
        "spring-boot-admin", r"home[-_]?assistant", "hacs", "custom_components",
        "esphome", "comfyui", "sd-webui", "stable-diffusion", "gradio",
        "streamlit", "jupyter", "notebook", "mcp-server", "vllm", "sglang",
        "tensorrt-llm", r"llama\.cpp", "agentkit", "agent-kit", "toolkit",
        "toolkits", "starter-kit", "starterkit", "dev-kit", "devkit",
        "autocve", "vuln-scanner", "pentest", "exploit-db", "honeypot", "poc",
        "pocs", "vulnerability-wiki", "vuln-wiki", "writeup", "writeups",
        "payloads", "nuclei-templates", r"cve-\d{4}",
    ],
    "tool_lib_ide_prefixes": ["ide", "vscode", "intellij", "eclipse"],
    "high_sens_mutating_keywords": {
        3: ["delete", "remove", "grant", "assign", "role", "perm", "admin",
            "password", "reset"],
        2: ["upload", "install", "import", "export"],
        1: ["config", "save", "updatestatus"],
    },
    "non_security_hash_context": [
        "cache", "etag", r'W/\"', "fingerprint", "content_hash", "checksum",
        "dedup", "saveName", "fileName", "extName", "tempFile",
        "MultipartFile", "fileKey", "objectKey", "redisKey", "queryCondition",
    ],
    "object_storage_upload_hints": [
        "putObject", "putObjectRequest", "cosClient", "cosManager",
        "ossClient", "s3Client", "minioClient", "uploadObject",
    ],
}

LIST_GROUPS = ("tool_lib_patterns", "tool_lib_ide_prefixes",
               "non_security_hash_context", "object_storage_upload_hints")
WEIGHTED_GROUPS = ("high_sens_mutating_keywords",)


def _warn(message: str) -> None:
    if _WARN_ENABLED:
        print(f"[policy_loader] WARN {message}", file=sys.stderr)


_WARN_ENABLED = True


# ---------------- 轻量 YAML 解析（无 pyyaml 时的唯一路径） ----------------

def _strip_comment(line: str) -> str:
    """去掉行尾注释（引号内的 `#` 不算）。"""
    quote = ""
    for i, ch in enumerate(line):
        if ch in ("'", '"'):
            if quote == ch:
                quote = ""
            elif not quote:
                quote = ch
        elif ch == "#" and not quote:
            return line[:i]
    return line


def _scalar(text: str):
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        body = text[1:-1]
        if text[0] == '"':
            body = body.replace('\\"', '"').replace("\\\\", "\\")
        else:
            body = body.replace("''", "'")
        return body
    if re.fullmatch(r"-?\d+", text or ""):
        return int(text)
    if text in ("true", "false"):
        return text == "true"
    return text


def parse_minimal_yaml(text: str) -> dict:
    """解析本项目用到的 YAML 子集；不认识的形态直接跳过（由校验兜底）。

    支持：
        key:                       → 空
          - item                   → 列表
          - "item with # hash"
        key:
          3:                       → 一层嵌套映射（权重 → 列表）
            - delete
    """
    out: dict = {}
    current = None          # 当前顶层 key
    nested_key = None       # 当前嵌套映射的 key
    for raw in (text or "").splitlines():
        line = _strip_comment(raw).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        body = line.strip()
        if indent == 0:
            nested_key = None
            if body.endswith(":") and not body.startswith("-"):
                current = body[:-1].strip()
                out.setdefault(current, None)
            elif ":" in body:
                key, value = body.split(":", 1)
                current = key.strip()
                out[current] = _scalar(value.strip())
            continue
        if current is None:
            continue
        if body.startswith("- "):
            item = _scalar(body[2:])
            if nested_key is not None:
                bucket = out.get(current)
                if isinstance(bucket, dict):
                    bucket.setdefault(nested_key, []).append(item)
            else:
                if not isinstance(out.get(current), list):
                    out[current] = []
                out[current].append(item)
            continue
        if body.endswith(":"):
            key = body[:-1].strip()
            if not isinstance(out.get(current), dict):
                out[current] = {}
            nested_key = int(key) if re.fullmatch(r"\d+", key) else key
            out[current].setdefault(nested_key, [])
    return {k: v for k, v in out.items() if v is not None}


def _load_yaml(path: Path) -> dict:
    try:
        import yaml  # type: ignore
    except Exception:                                       # noqa: BLE001
        yaml = None
    text = path.read_text(encoding="utf-8")
    if yaml is not None:
        data = yaml.safe_load(text)
        return data if isinstance(data, dict) else {}
    return parse_minimal_yaml(text)


# ---------------- 校验 ----------------

def _valid_list(group: str, value) -> bool:
    if not isinstance(value, list) or not value:
        _warn(f"{group} 不是非空列表，回退内置默认")
        return False
    for item in value:
        if not isinstance(item, str) or not item.strip():
            _warn(f"{group} 含空/非字符串项，回退内置默认")
            return False
        try:
            re.compile(item)
        except re.error as e:
            _warn(f"{group} 的正则片段 {item!r} 编译失败（{e}），回退内置默认")
            return False
    return True


def _valid_weighted(group: str, value) -> bool:
    if not isinstance(value, dict) or not value:
        _warn(f"{group} 不是权重映射，回退内置默认")
        return False
    for weight, words in value.items():
        try:
            int(weight)
        except (TypeError, ValueError):
            _warn(f"{group} 的权重键 {weight!r} 不是整数，回退内置默认")
            return False
        if not isinstance(words, list) or not words or not all(
                isinstance(w, str) and w.strip() for w in words):
            _warn(f"{group}[{weight}] 不是非空字符串列表，回退内置默认")
            return False
    return True


def load_policy(path: Path | str | None = None, *,
                warn: bool = True) -> dict:
    """读配置并逐组校验；任何一组不合法都回退该组默认值。"""
    global _WARN_ENABLED
    _WARN_ENABLED = bool(warn)
    target = Path(path) if path else Path(
        os.environ.get("NEXUS_RULES_POLICY") or DEFAULT_POLICY)
    policy = copy.deepcopy(DEFAULTS)
    if target.is_file():
        try:
            data = _load_yaml(target)
        except Exception as e:                              # noqa: BLE001
            _warn(f"读取 {target} 失败（{type(e).__name__}: {e}），全部回退默认")
            data = {}
        for group in LIST_GROUPS:
            if group in data and _valid_list(group, data[group]):
                policy[group] = list(data[group])
        for group in WEIGHTED_GROUPS:
            if group in data and _valid_weighted(group, data[group]):
                policy[group] = {int(k): list(v) for k, v in data[group].items()}
        if "version" in data and isinstance(data["version"], int):
            policy["version"] = data["version"]
    elif path is not None or os.environ.get("NEXUS_RULES_POLICY"):
        # 显式指定却不存在 → 提醒；默认路径缺失是干净克隆的正常形态。
        _warn(f"策略文件不存在：{target}，使用内置默认")
    return policy


# ---------------- 编译产物 ----------------

def alternation(items) -> str:
    """把词表拼成正则分支体（调用方自己包 `(?:...)`）。"""
    return "|".join(str(x) for x in items)


def build_regex(group: str, *, template: str = "(?:{alts})",
                flags: int = re.IGNORECASE, policy: dict | None = None
                ) -> re.Pattern:
    """列表组 → 编译正则；默认模板 `(?:alts)`。"""
    data = policy or load_policy()
    alts = alternation(data.get(group) or DEFAULTS[group])
    return re.compile(template.format(alts=alts), flags)


def keyword_weights(group: str = "high_sens_mutating_keywords",
                    policy: dict | None = None) -> tuple[tuple[str, int], ...]:
    """权重映射 → `((词, 权重), ...)`，权重降序、同权重保持配置顺序。"""
    data = policy or load_policy()
    bucket = data.get(group) or DEFAULTS[group]
    out: list[tuple[str, int]] = []
    for weight in sorted((int(k) for k in bucket), reverse=True):
        out.extend((str(w), weight) for w in bucket[weight])
    return tuple(out)
