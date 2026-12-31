"""M270：活水首杀作战大盘 + 傻瓜式三步交单手册。

两级产物：
  · LIVE_HUNT_REPORT.md —— 板块 A（ZERO_RECORD_FRESH）/ 板块 B（拦截项）
  · 每个 FRESH 包内 SUBMISSION_PLAYBOOK.md —— Step 1/2/3 零占位符

报告与 JSON 同源：所有行都来自 live_hunt.json 的 records，禁止另算一套。
永久链接必须带 head_sha；没有 head_sha 的记录只能进 B 的 UNKNOWN。
"""
from __future__ import annotations

import json
import re
import shutil
import time
from pathlib import Path

from core.agents.vuln_categories import CATEGORIES
from core.context.cve_dedup import (STATUS_CVE, STATUS_FRESH, STATUS_ISSUE,
                                    STATUS_PATCHED, STATUS_STALE,
                                    STATUS_UNKNOWN)

TEMPLATE_VERSION = "playbook-1.2"
CVE_FORM = "https://www.cve.org/ReportRequest/ReportRequestForNonCNAs"
A, B = "A", "B"
FENCE = chr(96) * 3

# ---------------- M495：可达性口径（只读、可审计） ----------------
#
# v1.5.36 的 playbook 在 CVE Services Description 里硬编码了一句
# "The affected entry point is reachable through the product's documented
# API surface." —— 工具只做了静态定位，从未发过一次真实请求，这句话是
# **无证据的断言**，且对所有 entry_kind（HTTP 路由 / MCP Tool）一视同仁。
# M495 起改为结构化三态 + 按 entry_kind 生成静态定位描述：
#   · verified          —— 有受控本地复现证据（只有显式记录才成立）
#   · static_route_only —— 只有静态代码位置（HTTP 路由 / MCP 工具面）
#   · uncertain         —— 入口面无法分类，连"静态入口"都不敢断言
# 非 verified 时**禁止**任何动态可达性断言。
REACH_VERIFIED = "verified"
REACH_STATIC = "static_route_only"
REACH_UNCERTAIN = "uncertain"
REACH_STATUSES = (REACH_VERIFIED, REACH_STATIC, REACH_UNCERTAIN)
# v1.5.36 的 entry_kind 取值为 "http" / "mcp_tool"；M495 接受
# "http_route" 等别名，统一归一化后再渲染，避免把 MCP 工具写成 HTTP API。
_ENTRY_KIND_HTTP = frozenset({"http", "http_route", "route", "servlet",
                              "controller", "web"})
_ENTRY_KIND_MCP = frozenset({"mcp_tool", "mcp", "tool", "ai_tool"})

AI_DISCLOSURE_HEADING = "AI Assistance Disclosure"
# 固定第 ⑥ 段：AI 只做静态候选筛选与文案起草，根因/影响必须人工核验。
_DEFAULT_AI_STAGE = "static_candidate_screening, draft_writing"
UNKNOWN_VERSION = "unknown, pending maintainer confirmation"
VERSION_BLOCKER = ("[BLOCKER: unverified_version — 未确认受影响正式版 tag，"
                   "禁止外发]")


def _meta(cat: str) -> dict:
    m = CATEGORIES.get(cat)
    return {"cwe": getattr(m, "cwe", "") if m else "",
            "display": getattr(m, "display", cat) if m else cat}


def _advisory_url(slug: str) -> str:
    return f"https://github.com/{slug}/security/advisories/new"


def _issue_url(slug: str) -> str:
    return f"https://github.com/{slug}/issues/new"


def _raw_version_evidence(rec: dict) -> str:
    """记录里的原始版本证据（不做 unknown 兜底，供 version_verified 判定）。"""
    return str(rec.get("version_evidence") or "").strip()


def _version_evidence(rec: dict) -> str:
    v = _raw_version_evidence(rec)
    return v if v else UNKNOWN_VERSION


def is_unknown_version(value: str) -> bool:
    """版本证据是否仍是"未确认"口径（含历史 JSON 的兜底串）。"""
    text = str(value or "").strip().lower()
    return (not text) or text.startswith("unknown") or "pending maintainer" in text


def version_verified(rec: dict) -> bool:
    """M495：版本门禁的唯一判据（只读）。

    显式 `version_verified` 优先（False 也尊重，便于人工把闸门重新关上）；
    否则"有非 unknown 的 version_evidence"即视为已确认。历史 JSON 没有该
    字段、version_evidence 为空 → False，渲染层据此输出 [BLOCKER]。
    """
    if rec.get("version_verified") is True:
        return True
    if rec.get("version_verified") is False:
        return False
    return not is_unknown_version(_raw_version_evidence(rec))


def entry_kind(rec: dict) -> str:
    """归一化入口类型：'http' / 'mcp_tool' / ''（未知）。

    只认 `entry_kind` 字段 —— 不能用 `kind`，那里存的是根因类型
    （endpoint / global-config / file-level），语义完全不同。
    """
    raw = str(rec.get("entry_kind") or "").strip().lower()
    if raw in _ENTRY_KIND_MCP or raw.startswith("mcp"):
        return "mcp_tool"
    if raw in _ENTRY_KIND_HTTP:
        return "http"
    return ""


def verification_evidence_ok(rec: dict) -> bool:
    """M505：双态证据摘要是否成立（verified 的唯一放行条件）。

    要求 `verification_status == "verified"`，且摘要里
    `pre_patch=FAIL -> post_patch=PASS` + 非空 `patch_diff_sha256`。
    """
    status = str(rec.get("verification_status") or "").strip().lower()
    if status != "verified":
        return False
    ev = rec.get("verification_evidence")
    if not isinstance(ev, dict):
        return False
    pre = str(ev.get("pre_patch") or "").strip().upper()
    post = str(ev.get("post_patch") or "").strip().upper()
    sha = str(ev.get("patch_diff_sha256") or "").strip()
    return pre == "FAIL" and post == "PASS" and bool(sha)


def reachability(rec: dict) -> dict:
    """M495/M505：结构化可达性三态（只读推导，不写回 records）。

    优先级：显式 `reachability_status` > 双态验证证据（M505）> 有入口面
    则 static_route_only > 无法分类则 uncertain。

    M505 收紧：**只有** `verification_status == "verified"` 且证据摘要
    完整（pre=FAIL → post=PASS + patch sha256）才升级为 verified；
    任何非 verified 的双态结论（patch_ineffective / inconclusive /
    unverified_single_state / env_error / skipped_non_a1）都不会升级，
    写入其中的显式 `reachability_status="verified"` 也会被降回静态口径。
    """
    raw = str(rec.get("reachability_status") or "").strip().lower()
    v_present = bool(str(rec.get("verification_status") or "").strip())
    v_ok = verification_evidence_ok(rec)
    kind = entry_kind(rec)
    if raw in REACH_STATUSES:
        status = raw
        if status == REACH_VERIFIED and v_present and not v_ok:
            status = REACH_STATIC if kind else REACH_UNCERTAIN
    elif v_ok:
        status = REACH_VERIFIED
    elif kind:
        status = REACH_STATIC
    else:
        status = REACH_UNCERTAIN
    return {"status": status, "entry_kind": kind}


def reachability_sentence(rec: dict) -> str:
    """按 entry_kind 生成英文静态定位描述（非 verified 禁止动态可达断言）。

    禁止出现 "documented API surface" —— 这是 M495 要彻底删除的虚假断言。
    """
    info = reachability(rec)
    kind = info["entry_kind"]
    unit = rec.get("unit") or "the affected entry"
    loc = f"{rec.get('file', '')}:{rec.get('line', 0)}"
    if kind == "mcp_tool":
        surface = (f"the MCP tool invocation surface (`{unit}`), which is "
                   f"exposed as a tool handler rather than an HTTP route")
        where = "an MCP tool surface"
    elif kind == "http":
        surface = f"the HTTP route handler (`{unit}`)"
        where = "an HTTP route"
    else:
        surface = f"the entry surface (`{unit}`)"
        where = "an unclassified entry surface"
    if info["status"] == REACH_VERIFIED:
        if verification_evidence_ok(rec):
            ev = rec.get("verification_evidence") or {}
            pre = str(ev.get("pre_patch") or "FAIL").upper()
            post = str(ev.get("post_patch") or "PASS").upper()
            sha = str(ev.get("patch_diff_sha256") or "")
            return (f"Reachability status: verified by a two-state control "
                    f"(pre_patch: {pre} -> post_patch: {post}; "
                    f"patch_diff_sha256: {sha}). The affected code is "
                    f"located at {loc} ({surface}).")
        return (f"Reachability status: verified (explicitly recorded by a "
                f"reviewer; no two-state evidence summary attached). The "
                f"affected code is located at {loc} ({surface}).")
    if info["status"] == REACH_UNCERTAIN:
        return (f"Reachability status: uncertain. The affected code is "
                f"statically located at {loc} ({surface}), but {where} could "
                f"not be classified, so no dynamic reachability is asserted.")
    return (f"Reachability status: static entry only. The affected code is "
            f"statically located at {loc} ({surface}); no dynamic request or "
            f"tool invocation was executed, so dynamic reachability is not "
            f"asserted.")


# ---------------- M495：A 板版本证据只读回填 ----------------
#
# A 板只证明"静态根因 + 四源查重 0 命中"，**不证明**受影响正式版 tag。
# 汇总阶段只做只读取证：
#   ① 记录自带 version_evidence / latest_release_tag（人工或上游回填）
#   ② benchmarks/results/release_tags.json 元数据缓存（含 affected_code_at_tag）
#   ③ .cache/upstream 克隆里若已有 tag refs，用 `git tag --contains HEAD`
# 三条都拿不到 → version_verified=False，渲染层输出 [BLOCKER]，A 板保留
# 供人工复核。**绝不联网、绝不改 status / by_status。**
ROOT = Path(__file__).resolve().parents[2]
RELEASE_TAG_METADATA = ROOT / "benchmarks" / "results" / "release_tags.json"


def _load_release_metadata(path: Path | str | None = None) -> dict:
    p = Path(path) if path else RELEASE_TAG_METADATA
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    repos = data.get("repos") if isinstance(data, dict) else None
    return repos if isinstance(repos, dict) else {}


def _cached_tag_for(rec: dict, cache_root: Path | str | None = None) -> str:
    """只读：缓存克隆里包含当前 HEAD 的最新 tag（没有就返回空串）。"""
    slug = str(rec.get("slug") or "").strip()
    head = str(rec.get("head_sha") or "").strip()
    if not slug or not head:
        return ""
    try:
        from core.context import upstream_sync
    except Exception:                                         # noqa: BLE001
        return ""
    root = Path(cache_root) if cache_root else upstream_sync.CACHE_ROOT
    # M509：缓存根可能落在受限目录（Linux CI 的 /root、Windows 的 ProgramData
    # 或只读挂载）——目录探测本身就可能抛 PermissionError。版本回填是**可选
    # 只读取证**，探不到就当没有，绝不能让一次 stat 把整份报告打死。
    try:
        repo = root / upstream_sync.safe_dirname(slug)
        if not (repo / ".git").is_dir():
            return ""
    except OSError:
        return ""
    rc, out = upstream_sync._git(
        ["tag", "--contains", head, "--sort=-v:refname"], cwd=repo, timeout=20)
    if rc != 0:
        return ""
    for line in out.splitlines():
        tag = line.strip()
        if tag and not tag.startswith(("fatal:", "warning:", "error:")):
            return tag
    return ""


def _usable_local_version(version: str) -> bool:
    """M538：非占位的清单声明版本才可作为版本证据（0.0.0/dev/SNAPSHOT 不算）。"""
    v = str(version or "").strip()
    if not v or len(v) > 80 or any(c.isspace() for c in v):
        return False
    low = v.lower()
    if low in ("0.0.0", "v0.0.0"):
        return False
    if any(x in low for x in ("snapshot", "alpha", "beta", "dev")):
        return False
    if any(x in v for x in ("${", "{{", "$", "{", "}", "<", ">")):
        return False
    return True


def _pyproject_version(text: str) -> str:
    """M538：首选 tomllib；缺 tomllib/解析失败时退回按节扫 version 行。"""
    try:
        import tomllib
        data = tomllib.loads(text)
        proj = data.get("project") if isinstance(data, dict) else None
        if isinstance(proj, dict) and isinstance(proj.get("version"), str):
            return proj["version"].strip()
        tool = data.get("tool") if isinstance(data, dict) else None
        poetry = tool.get("poetry") if isinstance(tool, dict) else None
        if isinstance(poetry, dict) and isinstance(poetry.get("version"), str):
            return poetry["version"].strip()
    except Exception:                                             # noqa: BLE001
        pass
    section = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s.strip("[]").strip()
            continue
        if section in ("project", "tool.poetry"):
            m = re.match(r"""version\s*=\s*["']([^"']+)["']""", s)
            if m:
                return m.group(1).strip()
    return ""


def detect_local_manifest_version(repo_root: Path | str) -> tuple[str, str]:
    """M538：只读仓库根清单的声明版本，返回 (版本, 来源标)。

    顺序：pyproject.toml（[project] / [tool.poetry]）→ pom.xml 的主
    <project><version>（跳过 ${...}，不认 <parent> 版本）→ package.json 顶层
    version。只是取证：非占位校验与 version_verified 判定由回填函数统一做。
    """
    root = Path(repo_root)
    p = root / "pyproject.toml"
    if p.is_file():
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            text = ""
        v = _pyproject_version(text) if text else ""
        if v:
            return v, "manifest:pyproject.toml"

    p = root / "pom.xml"
    if p.is_file():
        try:
            import xml.etree.ElementTree as ET
            project = ET.parse(p).getroot()
        except Exception:                                         # noqa: BLE001
            project = None
        if project is not None and str(project.tag).rsplit("}", 1)[-1] == "project":
            for child in list(project):
                if (isinstance(child.tag, str)
                        and child.tag.rsplit("}", 1)[-1] == "version"):
                    v = str(child.text or "").strip()
                    if v and "${" not in v:
                        return v, "manifest:pom.xml"
                    break

    p = root / "package.json"
    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict) and isinstance(data.get("version"), str):
            v = data["version"].strip()
            if v:
                return v, "manifest:package.json"
    return "", ""


def backfill_version_evidence(records: list[dict], *,
                              metadata_path: Path | str | None = None,
                              cache_root: Path | str | None = None,
                              only_board_a: bool = True,
                              probe_cache: bool = True) -> dict:
    """M495：对 A 板候选只读回填版本证据，返回汇总（不改计数）。"""
    meta = _load_release_metadata(metadata_path)
    stats = {"checked": 0, "verified": 0, "unverified": 0,
             "blocked": [], "by_source": {}}
    for r in records:
        if not isinstance(r, dict):
            continue
        if only_board_a and _board(r) != A:
            continue
        stats["checked"] += 1
        slug = str(r.get("slug") or "")
        entry = meta.get(slug) or {}
        explicit_block = (r.get("version_verified") is False
                          and not str(r.get("version_source") or "").strip())
        tag = str(r.get("latest_release_tag") or "").strip()
        source = "record" if tag else ""
        verified = version_verified(r)
        if verified:
            source = source or "record"
        if not verified and not explicit_block:
            if not tag:
                tag = str(entry.get("latest_release_tag") or "").strip()
                if tag:
                    source = "metadata_cache"
            # 元数据必须同时证明"受影响代码在该 tag 内"，否则只是 tag 存在。
            if tag and entry.get("affected_code_at_tag") is True:
                if is_unknown_version(_raw_version_evidence(r)):
                    r["version_evidence"] = f"through {tag}"
                verified = True
                source = source or "metadata_cache"
            elif not tag and probe_cache:
                tag = _cached_tag_for(r, cache_root)
                if tag:
                    r["version_evidence"] = f"through {tag}"
                    verified = True
                    source = "cache_git_tags"
            # M538：metadata 与 cache_git_tags 均未命中时，才用本轮扫描前从
            # 根清单读到的声明版本兜底；占位/0.0.0/SNAPSHOT/dev 一律不算。
            if not verified and not tag:
                local_version = str(r.get("local_version") or "").strip()
                local_source = str(r.get("local_version_source") or "").strip()
                if local_source and _usable_local_version(local_version):
                    r["version_evidence"] = f"{local_version} ({local_source})"
                    verified = True
                    source = local_source
        if tag:
            r["latest_release_tag"] = tag
        r["version_verified"] = bool(verified)
        if verified:
            r["version_source"] = source or "record"
            stats["verified"] += 1
            stats["by_source"][r["version_source"]] = (
                stats["by_source"].get(r["version_source"], 0) + 1)
        else:
            r["version_source"] = "unknown"
            stats["unverified"] += 1
            stats["blocked"].append(slug or str(r.get("repo") or ""))
    return stats


def _age_days(rec: dict) -> float:
    """HEAD 年龄；0.0 是合法值（今天刚提交），只有缺失才是未知。"""
    raw = rec.get("head_age_days")
    try:
        return float(raw) if raw not in (None, "") else 999999.0
    except (TypeError, ValueError):
        return 999999.0


def _board(rec: dict) -> str:
    if rec.get("status") != STATUS_FRESH:
        return B
    if rec.get("stale") or _age_days(rec) > float(
            rec.get("max_head_age_days") or 180):
        return B
    if not str(rec.get("head_commit_date") or "").startswith("2026-"):
        return B
    if not rec.get("head_sha") or not str(rec.get("permalink") or "").startswith(
            "https://github.com/"):
        return B
    if "/blob/" not in str(rec.get("permalink") or ""):
        return B
    return A


def scout_cache_line(cache_hits: int = 0, backfilled: int = 0,
                     cache_backfilled: int | None = None,
                     seed_backfilled: int | None = None) -> str:
    """M396/M405：侦察缓存/回填的头部披露行（唯一渲染点）。

    放在本模块而非 daily_hunt，是为了让 LIVE_HUNT_REPORT 的排版责任留在
    报告层；daily_hunt._header 只负责把 scout 字典里的数传进来。
    两者都为 0 时返回空串，不污染历史报告格式。

    M405：`seed_backfilled > 0` 时展开两级分账
    （`（缓存 X / 种子 Y）`）；`seed_backfilled == 0` 保持旧格式，
    兼容 `[335]` 的等值断言。
    """
    try:
        hits, filled = int(cache_hits or 0), int(backfilled or 0)
    except (TypeError, ValueError):
        return ""
    if hits <= 0 and filled <= 0:
        return ""
    try:
        seeds = int(seed_backfilled or 0)
    except (TypeError, ValueError):
        seeds = 0
    if seeds > 0:
        try:
            cached = int(cache_backfilled) if cache_backfilled is not None \
                else max(0, filled - seeds)
        except (TypeError, ValueError):
            cached = max(0, filled - seeds)
        return (f"- 侦察缓存与回填：缓存命中 {hits} 页 / "
                f"限流回填 {filled} 仓（缓存 {cached} / 种子 {seeds}）")
    return (f"- 侦察缓存与回填：缓存命中 {hits} 页 / "
            f"限流回填 {filled} 仓")


def _ai_used_stage(rec: dict) -> str:
    """M495：记录 AI 参与阶段（字符串或列表），缺省写固定两段。"""
    raw = rec.get("ai_used_stage")
    if isinstance(raw, (list, tuple)):
        parts = [str(x).strip() for x in raw if str(x).strip()]
        return ", ".join(parts) if parts else _DEFAULT_AI_STAGE
    text = str(raw or "").strip()
    return text or _DEFAULT_AI_STAGE


# ---------------- M497：A 板 S3 价值分档（只读视图） ----------------
# 目标：A 板条目按"值不值得投入人时"分三档，**不改 A/B 计数、不改雷达**。
# 五个只读维度（0–100，越高越值得投入）：
#   · impact        类目危级 + 默认配置（default_config / requires_config）
#   · exploit       利用前置条件（未授权、非 /admin、置信度）
#   · signal        披露信号（SECURITY.md / 私密 Advisory 通道）
#   · evidence_cost 核实成本代理（路由数、triage 结论、补丁自检）
#   · dup_risk      查重覆盖缺口（matched_ids / checked_at）
# `bounty` 权重显式置 0（本仓不做赏金估算）；`dependents` 一律不使用
# （没有可信依赖数据，拿 star 数之类代替就是编造）。
VALUE_WEIGHTS = {"impact": 0.35, "exploit": 0.25, "signal": 0.15,
                 "evidence_cost": 0.15, "dup_risk": 0.10, "bounty": 0.0}
# A1 可进入的"高危类目"：RCE / 注入 / 鉴权绕过 / 路径穿越等。
A1_CATEGORIES = frozenset({
    "cmdi", "deserial", "ssti", "jndi_injection", "spel",
    "unrestricted_upload", "arbitrary_file_delete",
    "sqli", "xxe", "pathtraver", "zip_slip", "ldapi",
})
# A3：低署名价值类目 —— 只存档，不投入人时。
A3_CATEGORIES = frozenset({
    "hash", "hardcoded_secret", "weakrand", "securecookie", "cors", "csrf",
})
# M515：远程暴露的 MCP tool 上，这几个类目直接等于"远程可调用的破坏面"。
# 本地 stdio 的同类命中不在此列（由 wild_noise.LOCAL_MCP_STDIO_ONLY 压 B）。
MCP_REMOTE_HIGH_RISK = frozenset({
    "cmdi", "pathtraver", "ssrf", "sqli", "arbitrary_file_delete",
})
_CATEGORY_IMPACT = {
    "cmdi": 95, "deserial": 95, "ssti": 95, "jndi_injection": 95, "spel": 95,
    "unrestricted_upload": 92, "arbitrary_file_delete": 92,
    "sqli": 90, "xxe": 88, "pathtraver": 85, "zip_slip": 85,
    "ssrf": 80, "authz": 78, "ldapi": 74, "xpathi": 70,
    "xss": 55, "redir": 45, "log_injection": 40,
    "crypto": 45, "hash": 20, "hardcoded_secret": 18,
    "weakrand": 30, "securecookie": 30, "cors": 25, "csrf": 25,
}
TIER_ORDER = {"A1": 0, "A2": 1, "A3": 2}


def _clamp(value: float) -> int:
    return int(max(0, min(100, round(value))))


def _is_mcp_remote(rec: dict) -> bool:
    """M515：远程暴露的 MCP tool 入口（`mcp_remote_exposed is True`）。"""
    return (str(rec.get("entry_kind") or "") == "mcp_tool"
            and rec.get("mcp_remote_exposed") is True)


def mcp_remote_escalation(rec: dict) -> bool:
    """M515：远程 MCP + 高危类目（或无鉴权破坏性操作）→ S3 提权。

    口径刻意窄：只有**远程**（非 stdio / 非回环）且类目本身是破坏面才提权。
    本地 MCP 的同类命中在降噪层已被压 B，不会走到这里。
    """
    if not _is_mcp_remote(rec):
        return False
    cat = str(rec.get("category") or "").lower()
    if cat in MCP_REMOTE_HIGH_RISK:
        return True
    return (rec.get("requires_auth") is False
            and (cat in A1_CATEGORIES
                 or cat in ("unrestricted_upload", "arbitrary_file_delete")))


# M519：被降噪层判成"本地/回环"的 noise_code —— 这些不是远程暴露面。
_LOCAL_NOISE_CODES = frozenset({
    "LOCAL_LOOPBACK_ONLY", "LOCAL_UNIX_SOCKET_SERVER",
    "AUTHENTICATED_LOCAL_ONLY", "LOCAL_MCP_STDIO_ONLY",
})


def is_remote_exposed(rec: dict) -> bool:
    """M519：这条记录是否代表"远程可达"的入口。

    有显式 MCP 暴露结论就按它；否则看降噪码 —— 被判成本地/回环的码不算
    远程暴露，其余（含没判定过）按"未证明本地"处理。
    """
    exposed = rec.get("mcp_remote_exposed")
    if exposed is True:
        return True
    if exposed is False:
        return False
    return str(rec.get("noise_code") or "") not in _LOCAL_NOISE_CODES


def compute_needs_review(records: list[dict],
                         daily_meta: dict | None = None) -> dict:
    """M519：异常驱动复核门标（确定性纯函数）。

    只有**下面任一**成立才需要人工过盘，否则空盘日直接静默归档：
      · A1 条数 ≥ 1；
      · B 板远程高敏复核项（M533 更名，口径未变）：
        - `UNVERIFIED_WILD_AUTHZ` + 破坏性/权限/凭据写且权重 ≥3，远程可达；
        - 或 B 板远程暴露的 MCP 高危项（`MCP_REMOTE_HIGH_RISK`）。
        不设每仓上限；与报告「高敏写接口雷达」小节的展示口径不同
        （后者仅 `UNVERIFIED_WILD_AUTHZ`、权重 >0、每仓最多
        `RADAR_MAX_PER_REPO` 条），两边数字不要求一致，不得互相反推；
      · 本轮 `failed > 0`；
      · A 板存在 `version_verified == False`（版本证据没回填）；
      · 查重不完整（`incomplete_dedup > 0`，NVD/GitHub 限流留下的洞）。

    返回 `{"needs_review": bool, "reasons": [...]}`，reasons 是给人看的
    短标签（进报告头与 JSON summary，便于一眼知道为什么被叫醒）。
    """
    daily = daily_meta if isinstance(daily_meta, dict) else {}
    reasons: list[str] = []
    rows = [r for r in (records or []) if isinstance(r, dict)]

    a1_count = sum(1 for r in rows if value_tier(r) == "A1")
    if a1_count:
        reasons.append(f"A1={a1_count}")

    radar_b = 0
    for r in rows:
        if _board(r) != B or not is_remote_exposed(r):
            continue
        cat = str(r.get("category") or "").lower()
        if _is_mcp_remote(r) and cat in MCP_REMOTE_HIGH_RISK:
            radar_b += 1
            continue
        if (str(r.get("noise_code") or "") == RADAR_NOISE_CODE
                and _radar_weight(r)[0] >= 3):
            radar_b += 1
    if radar_b:
        # M533：reason 标签与展示用雷达小节区分（门标无每仓上限，另含 MCP 高危）。
        reasons.append(f"B板远程高敏复核项={radar_b}")

    failed = int(daily.get("failed") or 0)
    if failed > 0:
        reasons.append(f"failed={failed}")

    unverified = sum(1 for r in rows
                     if _board(r) == A and r.get("version_verified") is False)
    if unverified:
        reasons.append(f"A板版本未验证={unverified}")

    incomplete = int(daily.get("incomplete_dedup") or 0)
    if incomplete > 0:
        reasons.append(f"查重不完整={incomplete}")

    # M540：零实扫退化门标 —— 候选 > 0 但实扫 = 0 且非全冷却免扫（尤其是
    # offline_seed 无缓存全跳过）时，绝不能静默归档为"无需人工复核"。
    candidates = int(daily.get("candidates") or 0)
    scanned = int(daily.get("scanned") or 0)
    skipped = int(daily.get("skipped") or 0)
    cooldown_skipped = int(daily.get("cooldown_skipped") or 0)
    scout_source = str(daily.get("scout_source") or "")
    if (candidates > 0 and scanned == 0 and failed == 0
            and (scout_source == "offline_seed"
                 or skipped > cooldown_skipped)):
        src_tag = f"{scout_source}," if scout_source else ""
        reasons.append(f"零实扫({src_tag}skipped={skipped})")

    return {"needs_review": bool(reasons), "reasons": reasons}


def format_incomplete_dedup(items, *, limit: int = 5) -> list[str]:
    """M529：把「查重不完整」的根因压成报告正文行（最多 `limit` 条）。

    `daily_hunt` 会把 NVD 熔断 / GitHub Issue 限流导致既没进 A 也没进 B 的
    根因计数汇总到页眉；只有数字没有明细时，人工复核无从下手。这里把
    `slug / category / unit` 紧凑列在「证据不足未列」行下方，页眉与正文
    互相印证（详情仍以 `benchmarks/results/daily_hunt.json` 为准）。
    """
    rows = [x for x in (items or []) if isinstance(x, dict)]
    if not rows:
        return []
    lines: list[str] = []
    for item in rows[:max(0, int(limit))]:
        slug = str(item.get("slug") or "?")
        category = str(item.get("category") or "?")
        unit = str(item.get("unit") or "?")
        lines.append(f"  - {slug} ｜ {category} ｜ {unit}")
    rest = len(rows) - max(0, int(limit))
    if rest > 0:
        lines.append(f"  - …另有 {rest} 条（见 benchmarks/results/daily_hunt.json）")
    return lines


def _impact(rec: dict) -> int:
    score = _CATEGORY_IMPACT.get(str(rec.get("category") or "").lower(), 50)
    if rec.get("default_config") is True:
        score += 6
    if rec.get("requires_config") is True:
        score -= 15
    # M515：远程 MCP tool 是"网络可达 + 工具即能力"，影响面比同类的
    # 本地/HTTP 未知入口更实；高危类目再叠一档，确保排进 A1。
    if _is_mcp_remote(rec):
        score += 8
    if mcp_remote_escalation(rec):
        score += 6
    return _clamp(score)


def _exploit(rec: dict) -> int:
    score = 65.0
    if rec.get("requires_auth") is False:
        score += 12
    elif rec.get("requires_auth") is True:
        score -= 22
    if rec.get("default_config") is True:
        score += 8
    routes = " ".join(str(x).lower() for x in (rec.get("routes") or []))
    if "/admin" in routes:
        score -= 15
    if str(rec.get("confidence") or "").upper() == "HIGH":
        score += 8
    if str(rec.get("triage") or "") == "LIKELY_FP_GUARDED":
        score -= 30
    return _clamp(score)


def _signal(rec: dict) -> int:
    """披露信号：SECURITY.md / 历史 GHSA / 私密 Advisory 通道 → 高信号。

    M501：`has_published_ghsa` 与 `has_security_md` 都视为"有闭环通道"；
    显式 False 才是"确无通道"，缺字段表示本轮没查过 → 中性 50。
    M515：远程 MCP 高危提权项的信号下限抬到 80 —— 这类命中"有没有披露
    通道"不该决定是否排进 A1（远程可调用的破坏面本身就值得先交单）。
    """
    sec = rec.get("has_security_md")
    ghsa = rec.get("has_published_ghsa")
    priv = rec.get("private_advisory")
    base = 50
    if sec is True or ghsa is True or priv is True:
        base = 100 if (sec is True and ghsa is True) else 92
    elif sec is False or ghsa is False or priv is False:
        base = 30
    if mcp_remote_escalation(rec):
        return max(base, 80)
    return base


def _evidence_cost(rec: dict) -> int:
    """核实成本代理：路由越少、补丁自检通过、triage 已判 → 越便宜。"""
    score = 70.0
    try:
        routes = max(1, int(rec.get("affected_routes") or 1))
    except (TypeError, ValueError):
        routes = 1
    score -= min(30, (routes - 1) * 6)
    if str(rec.get("triage") or "") in ("LIKELY_FP_GUARDED", "NEEDS_HUMAN"):
        score -= 15
    if rec.get("patch_verified"):
        score += 15
    return _clamp(score)


def _dup_risk(rec: dict) -> int:
    """查重覆盖缺口：分数越高 = 越干净（撞车风险越低）。"""
    if rec.get("matched_ids"):
        return 10
    coverage = rec.get("coverage") or {}
    checked = coverage.get("checked") if isinstance(coverage, dict) else None
    if rec.get("status") == STATUS_FRESH and checked:
        return 85
    if rec.get("checked_at"):
        return 60
    if rec.get("status") == STATUS_FRESH:
        return 55
    return 40


def value_assessment(rec: dict) -> dict:
    """M497：五维只读价值评分 + value_tier（纯函数，无副作用）。"""
    impact = _impact(rec)
    exploit = _exploit(rec)
    signal = _signal(rec)
    evidence = _evidence_cost(rec)
    dup = _dup_risk(rec)
    dims = {"impact": impact, "exploit": exploit, "signal": signal,
            "evidence_cost": evidence, "dup_risk": dup, "bounty": 0}
    total_w = sum(w for k, w in VALUE_WEIGHTS.items() if k != "bounty")
    score = sum(dims[k] * w for k, w in VALUE_WEIGHTS.items()
                if k != "bounty") / total_w
    return {**dims, "score": _clamp(score), "value_tier": _tier(rec, signal)}


def _tier(rec: dict, signal: int | None = None) -> str:
    cat = str(rec.get("category") or "").strip().lower()
    if cat in A3_CATEGORIES:
        return "A3"
    sig = _signal(rec) if signal is None else signal
    high_value = cat in A1_CATEGORIES or (
        cat == "authz" and str(rec.get("confidence") or "").upper() == "HIGH")
    # M515：远程 MCP 高危项按"高危类目"处理，且信号已在 _signal 抬到 ≥80。
    if mcp_remote_escalation(rec):
        high_value = True
        sig = max(sig, 80)
    tier = "A1" if (high_value and sig >= 80) else "A2"
    # M501：项目明确限制 AI 报告 → 只降一档，不剔除（人工可按 Playbook 提示复核）。
    if str(rec.get("ai_policy") or "").strip().lower() == "restricted":
        tier = {"A1": "A2", "A2": "A3"}.get(tier, tier)
    return tier


def value_tier(rec: dict) -> str:
    """M497：A1（优先投入）/ A2（排队）/ A3（仅存档）。"""
    return _tier(rec)


def _row_a(i: int, r: dict, with_confidence: bool = False) -> str:
    playbook = r.get("playbook") or ""
    link = (f"[{Path(playbook).name}]({playbook})" if playbook else "—")
    age = r.get("head_age_days", "")
    date = r.get("head_commit_date", "")
    tier = value_tier(r)
    conf = f" {r.get('confidence') or '—'} |" if with_confidence else ""
    return (f"| {i} | {r.get('repo', '')} | {r.get('category', '')} | "
            f"{r.get('unit', '')} | **{tier}** |{conf} {date} ({age}d) | "
            f"{r.get('head_sha', '')[:12]} | "
            f"[{r.get('file', '')}:{r.get('line', 0)}]({r.get('permalink', '')}) | "
            f"[Advisory]({_advisory_url(r.get('slug', ''))}) · "
            f"[Issue]({_issue_url(r.get('slug', ''))}) · "
            f"[CVE.org]({CVE_FORM}) | {link} |")


def _row_b(i: int, r: dict) -> str:
    evidence = "、".join(r.get("evidence_urls") or []) or "—"
    matched = "、".join(r.get("matched_ids") or []) or "—"
    reason = r.get("reason") or (
        "local_seed_hit" if r.get("matched_ids") else "—")
    return (f"| {i} | {r.get('repo', '')} | {r.get('category', '')} | "
            f"{r.get('unit', '')} | **{r.get('status', '')}** | "
            f"{matched} | {reason} | {evidence} |")


# ---------------- M493：B 板高敏写接口雷达（只读视图） ----------------
#
# 野仓里 UNVERIFIED_WILD_AUTHZ 是"没查到兄弟鉴权反差、也非 /admin"的裸
# authz，人工复核时最该先看的是**破坏性/权限/数据进出**那几个写接口。
# 本小节只从板块 B 的同源 records 派生，**不进入 A 板、不改任何计数**：
#   · 仅 noise_code == UNVERIFIED_WILD_AUTHZ（AUTHZ_CLASS_OR_BASE_GUARD
#     等其它降噪码一律排除）；
#   · unit / 方法 / 路由命中高敏写操作关键词；
#   · 每仓最多 5 条，按 (关键词权重, 命中数, r90) 降序。
# r90 = 90 − HEAD 距今天数（0–90，越大越新），用于同权重下先看新代码。
# M533：本节是**展示视图**，不是 compute_needs_review() 的计数明细。
# 门标「B板远程高敏复核项」另含远程 MCP 高危、只计权重 ≥3、不设每仓上限；
# 本节只展示 UNVERIFIED_WILD_AUTHZ 且权重 >0、每仓最多 5 条 —— 两边数字
# 不要求一致，不得用一方的条数去反推另一方是否漏算。
RADAR_NOISE_CODE = "UNVERIFIED_WILD_AUTHZ"
RADAR_MAX_PER_REPO = 5
# M518：关键词/权重移到 `config/rules_policy.yaml`（high_sens_mutating_keywords）。
from core.context import policy_loader as _policy            # noqa: E402

RADAR_KEYWORDS: tuple[tuple[str, int], ...] = _policy.keyword_weights(
    policy=_policy.load_policy(warn=False))
# 读/判定语义的方法名不进"高敏写接口"雷达：`hasCreatePermission` 命中
# `perm` 但它是权限**检查**，不是写接口（CordysCRM 实测），混进来会稀释雷达。
# M542④：补齐只读名词前缀（nameList/options/assigned* 等）；写动词优先于
# 只读判定（saveNameList/deleteOptions/assignRole 仍须命中）。
_RADAR_READ_PREFIX_RE = re.compile(
    r"(?i)^(?:has|is|can|check|get|list|query|view|search|count|find|"
    r"select|read|show|page|preview)")
_RADAR_READ_NOUN_PREFIX_RE = re.compile(
    r"^(?:names?(?:List|Options?|Map|Tree|Set|Ids?|Count|Page|View|Nodes?|"
    r"Data|Users?|Roles?)?$"
    r"|options?(?:List|Map|Tree)?$"
    r"|(?:assigned|selected|tree|details?|info)"
    r"(?:List|Options?|Map|Tree|Set|Ids?|Count|Page|View|Nodes?|Data|"
    r"Users?|Roles?)?$)")
_RADAR_WRITE_VERBS = (
    "save", "delete", "remove", "add", "create", "insert", "update", "edit",
    "modify", "set", "assign", "grant", "revoke", "reset", "import", "export",
    "upload", "install", "uninstall", "enable", "disable", "change", "clear",
    "purge", "drop", "sync", "publish", "submit", "approve", "reject",
    "cancel", "execute", "write", "put", "post", "patch", "bind", "unbind",
    "register", "unregister", "send", "push", "generate", "refresh", "reload",
    "apply", "confirm", "pay", "refund", "transfer", "copy", "move", "lock",
    "unlock", "init", "start", "stop", "restart", "run", "do", "make",
    "store", "persist", "merge",
)


def _radar_is_write_method(method: str) -> bool:
    """M542④：方法名以写动词开头（camelCase 词边界）时按写处理。

    词边界用首字母大小写区分：assignRole 命中写动词，assignedList 不命中。
    """
    low = method.lower()
    for verb in _RADAR_WRITE_VERBS:
        if low.startswith(verb):
            rest = method[len(verb):]
            if not rest or not rest[0].islower():
                return True
    return False


def _radar_is_read_method(method: str) -> bool:
    """M542④：只读方法 = 读/判定动词前缀或只读名词前缀（写动词优先）。"""
    if _radar_is_write_method(method):
        return False
    if _RADAR_READ_PREFIX_RE.match(method):
        return True
    key = method[:1].lower() + method[1:]
    return bool(_RADAR_READ_NOUN_PREFIX_RE.match(key))


def _radar_r90(rec: dict) -> float:
    age = _age_days(rec)
    if age >= 999999.0:
        return 0.0
    return round(max(0.0, 90.0 - age), 1)


def _radar_weight(rec: dict) -> tuple[int, int]:
    unit = str(rec.get("unit") or "")
    method = unit.rsplit(".", 1)[-1].split("#", 1)[0]
    if _radar_is_read_method(method):
        return 0, 0
    # M542④：只匹配方法名与路由，不拼类名（SysRoleController 的 role 不得
    # 污染 nameList / add 等无高敏关键词的方法）。
    text = " ".join(
        [method, *(str(r) for r in (rec.get("routes") or []))]).lower()
    hits = [w for kw, w in RADAR_KEYWORDS if kw in text]
    if not hits:
        return 0, 0
    return max(hits), len(hits)


def _radar_rows(records: list[dict]) -> dict[str, list[dict]]:
    """按仓分组的高敏写接口（每仓 ≤5，仅 UNVERIFIED_WILD_AUTHZ）。"""
    groups: dict[str, list[dict]] = {}
    for r in records:
        if r.get("noise_code") != RADAR_NOISE_CODE:
            continue
        weight, hits = _radar_weight(r)
        if weight <= 0:
            continue
        groups.setdefault(str(r.get("repo") or "?"), []).append(
            {**r, "_radar_weight": weight, "_radar_hits": hits,
             "_r90": _radar_r90(r)})
    out: dict[str, list[dict]] = {}
    for repo, rows in groups.items():
        rows.sort(key=lambda x: (-x["_radar_weight"], -x["_radar_hits"],
                                 -x["_r90"], str(x.get("unit") or "")))
        out[repo] = rows[:RADAR_MAX_PER_REPO]
    return out


def _render_radar(records: list[dict]) -> list[str]:
    """高敏写接口雷达小节（只读、不计入 A、不改 by_status）。"""
    groups = _radar_rows(records)
    lines = [
        "", "### 高敏写接口雷达（仅 `UNVERIFIED_WILD_AUTHZ`，不计入 A）", "",
        "> 只读视图：与板块 B 同源 records，不改变 A/B 分板与 `by_status` 计数。",
        "> 口径：本节只是展示视图（`UNVERIFIED_WILD_AUTHZ`、权重 >0、每仓最多 "
        f"{RADAR_MAX_PER_REPO} 条）；页眉「B板远程高敏复核项」门标另含远程 MCP "
        "高危项、只计权重 ≥3，且不设每仓上限 —— 两边数字不要求一致。",
        "> 关键词权重：delete/remove/assign/grant/role/perm/admin/password/reset"
        " > upload/install/import/export > config/save/updateStatus；",
        "> `r90` = 90 − HEAD 距今天数（0–90，越大越新）；每仓最多 "
        f"{RADAR_MAX_PER_REPO} 条。", "",
    ]
    if not groups:
        lines.append("- （本轮无命中）")
        return lines
    for repo in sorted(groups):
        for r in groups[repo]:
            lines.append(
                f"- {repo} / {r.get('unit', '')} / "
                f"{r.get('file', '')}:{r.get('line', 0)} / "
                f"r90={r.get('_r90', 0.0):.1f}")
    return lines


# ---------------- M539：B 板常规 authz 噪音折叠（只影响展示行） ----------------
# 同一 (repo, authz, block_code) 的常规拦截若 ≥5 条，压成一行汇总，避免
# 一团重复 authz 把 B 板其它可交单/高危记录挤到看不见。以下内容**不折叠**：
#   · 所有非 authz 的 B record；
#   · 高敏写接口命中（与雷达同口径：_radar_weight > 0），这些行继续展开；
#   · 不在白名单里的 block_code 或同组不足 5 条。
# 只改 render_report 的 B 表行：len(b)、live_hunt_counts、daily JSON records、
# _render_radar(b) 的输入与输出全部保持原样（对账/门标/雷达不丢记录）。
B_FOLD_CODES = frozenset({
    "UNVERIFIED_WILD_AUTHZ",
    "AUTHZ_CLASS_OR_BASE_GUARD",
    "LOCAL_LOOPBACK_ONLY",
    "LOCAL_MCP_STDIO_ONLY",
})
B_FOLD_MIN = 5


def _b_keep_expanded(r: dict) -> bool:
    """M539：非 authz 或高敏写命中（雷达权重 >0）的 B 行始终逐条展开。"""
    if str(r.get("category") or "").lower() != "authz":
        return True
    return _radar_weight(r)[0] > 0


def _b_fold_row(i: int, repo: str, code: str,
                members: list[dict]) -> str:
    units: list[str] = []
    for r in members:
        u = str(r.get("unit") or "").strip()
        if u and u not in units:
            units.append(u)
    examples = ", ".join(units[:3])
    if len(members) > 3:
        examples += " ..."
    if not examples:
        examples = "—"
    kept = sum(1 for r in members if _b_keep_expanded(r))
    reason = code
    if kept:
        reason += f"（{kept} 条高敏写命中保留展开）"
    return (f"| {i} | {repo} | authz | 共 {len(members)} 条，示例：{examples} | "
            f"**已折叠** | — | {reason} | — |")


def _render_b_rows(b: list[dict]) -> list[str]:
    """M539：渲染 B 表；仅折叠同组 ≥5 的常规 authz 噪音，其余逐条保留。"""
    groups: dict[tuple[str, str], list[int]] = {}
    for i, r in enumerate(b):
        if str(r.get("category") or "").lower() != "authz":
            continue
        code = str(r.get("noise_code") or "")
        if code not in B_FOLD_CODES:
            continue
        groups.setdefault((str(r.get("repo") or ""), code), []).append(i)
    summaries: dict[int, tuple[str, str, list[dict]]] = {}
    hidden: set[int] = set()
    for (repo, code), idxs in groups.items():
        if len(idxs) < B_FOLD_MIN:
            continue
        folded = [i for i in idxs if not _b_keep_expanded(b[i])]
        if not folded:
            continue                        # 全是高敏写命中：保持逐条展开
        summaries[idxs[0]] = (repo, code, [b[i] for i in idxs])
        hidden.update(folded)
    lines: list[str] = []
    num = 0
    for i, r in enumerate(b):
        if i in summaries:
            num += 1
            repo, code, members = summaries[i]
            lines.append(_b_fold_row(num, repo, code, members))
        if i in hidden:
            continue
        num += 1
        lines.append(_row_b(num, r))
    return lines


def render_report(records: list[dict], generated_at: str | None = None,
                  header_extra: str = "",
                  with_confidence: bool = False,
                  source_json: str = "") -> str:
    generated_at = generated_at or time.strftime("%Y-%m-%d %H:%M:%S")
    rows = sorted(records, key=lambda r: (r.get("repo", ""),
                                          r.get("category", ""),
                                          r.get("unit", "")))
    a = [r for r in rows if _board(r) == A]
    b = [r for r in rows if _board(r) == B]
    # M497：A 板只按价值档位稳定排序（A1→A2→A3），档内保持既有
    # repo/category/unit 顺序；B 板与计数完全不动。
    a = sorted(a, key=lambda r: TIER_ORDER.get(value_tier(r), 9))
    counts = {k: sum(1 for r in rows if r.get("status") == k) for k in
              (STATUS_FRESH, STATUS_CVE, STATUS_ISSUE, STATUS_PATCHED,
               STATUS_STALE, STATUS_UNKNOWN)}
    counts["BOARD_A"] = len(a)
    counts["BOARD_B"] = len(b)
    # M368：NVD 熔断时经 CIRCL+GHSA 四源仲裁放行的条数（报告须可解释）。
    fallback = sum(1 for r in rows if r.get("nvd_fallback"))
    lines = [
        "# 活水首杀作战大盘（LIVE_HUNT）", "",
        "> 机器事实源：" + (source_json or
                          "benchmarks/results/live_hunt.json") + "。"
        "本报告的 A/B 行数必须与 JSON 计数一致；"
        "ZERO_RECORD_FRESH 只代表四个来源**实际查过且 0 命中**，"
        "不代表漏洞一定成立，更不代表人工已核验。", "",
        f"- 生成时间：{generated_at}",
        f"- 总条数：{len(rows)} ｜ 板块 A：**{len(a)}** ｜ 板块 B：**{len(b)}**",
        f"- 状态计数：ZERO_RECORD_FRESH {counts[STATUS_FRESH]} / "
        f"DUPLICATE_CVE {counts[STATUS_CVE]} / "
        f"DUPLICATE_ISSUE_OR_GHSA {counts[STATUS_ISSUE]} / "
        f"PATCHED_UPSTREAM {counts[STATUS_PATCHED]} / "
        f"STALE_REPO {counts[STATUS_STALE]} / "
        f"UNKNOWN {counts[STATUS_UNKNOWN]}",
        *([f"- NVD 熔断兜底：{fallback} 条经 CIRCL+GHSA 仲裁（NVD 未查）"]
          if fallback else []),
        "",
        "<!-- live_hunt_counts: " + json.dumps(counts, ensure_ascii=False,
                                                sort_keys=True) + " -->",
        "",
    ]
    if header_extra:
        lines += [header_extra.rstrip(), ""]
    head_cells = ("| # | 仓库 | 类目 | 根因 | tier | 置信度 | HEAD 提交日期 | HEAD | "
                  "源码行 | 提单入口 | 本地手册 |" if with_confidence else
                  "| # | 仓库 | 类目 | 根因 | tier | HEAD 提交日期 | HEAD | 源码行 | "
                  "提单入口 | 本地手册 |")
    sep = ("|---|---|---|---|---|---|---|---|---|---|---|" if with_confidence else
           "|---|---|---|---|---|---|---|---|---|---|")
    lines += ["## 板块 A｜🟢 可直接交单的 ZERO_RECORD_FRESH", "", head_cells, sep]
    lines += [_row_a(i, r, with_confidence) for i, r in enumerate(a, 1)]
    if not a:
        cells = " — |" * (11 if with_confidence else 10)
        lines.append("|" + cells)
    lines += ["", "## 板块 B｜🔴 自动拦截 / 不可交单", "",
              "| # | 仓库 | 类目 | 根因 | 状态 | 命中证据 | 拦截原因 | 官方链接 |",
              "|---|---|---|---|---|---|---|---|"]
    lines += _render_b_rows(b)
    if not b:
        lines.append("| — | — | — | — | — | — | — | — |")
    # M493：板块 B 末尾的高敏写接口雷达（只读视图，不计入 A/不改进数）。
    lines += _render_radar(b)
    lines += ["", "## 对账", "",
              "| 板块 | 行数 |", "|---|---|",
              f"| A（{STATUS_FRESH}） | {len(a)} |",
              f"| B（其余状态） | {len(b)} |",
              f"| 合计 | {len(rows)} |", ""]
    return "\n".join(lines)


def _english_description(r: dict) -> str:
    meta = _meta(r.get("category", ""))
    patch_sentence = (
        "A deterministic fix patch is included and passed the True-to-False "
        "self-check ([Auto-Fix Verified])."
        if r.get("patch_verified") else
        "No verified automatic patch is included; a manual fix is required.")
    return (
        f"The {r.get('repo', '')} repository at commit {r.get('head_sha', '')} "
        f"contains a {r.get('category', '')} issue in {r.get('file', '')} "
        f"(line {r.get('line', 0)}), entry {r.get('unit', '')}. "
        f"The rule layer reports it as a deterministic P0 root cause "
        f"({meta['cwe'] or 'CWE-000'}). "
        f"Source permalink: {r.get('permalink', '')}. {patch_sentence}")


def _cve_services_description(r: dict) -> str:
    """CVE Services 提交用 Description：事实句 + 修复状态，可整体粘贴。

    过审三要素中的「根因」「影响」两句需人工按 Step 3B 的句式范例补写
    （工具只知道类目与位置，不知道具体触发机制，禁止机器编造）。
    """
    meta = _meta(r.get("category", ""))
    display = meta["display"]
    cwe = meta["cwe"] or "CWE-000"
    fix_sentence = (
        "A deterministic fix patch is included in the submission pack and "
        "passed the True-to-False self-check."
        if r.get("patch_verified") else
        "No verified automatic patch is included; the code remains unfixed "
        "at the referenced commit.")
    return (
        f"The {r.get('repo', '')} repository "
        f"(https://github.com/{r.get('slug', '')}) at commit "
        f"{r.get('head_sha', '')} is affected by a {display} vulnerability "
        f"({cwe}) in {r.get('unit', '')} of {r.get('file', '')} "
        f"(line {r.get('line', 0)}). {reachability_sentence(r)} "
        f"{fix_sentence}")


def render_playbook(r: dict) -> str:
    meta = _meta(r.get("category", ""))
    slug = r.get("slug", "")
    owner, _, product = slug.partition("/")
    version = _version_evidence(r)
    v_ok = version_verified(r)
    v_tag = str(r.get("latest_release_tag") or "").strip()
    reach = reachability(r)
    ai_stage = _ai_used_stage(r)
    ai_policy = str(r.get("ai_policy") or "unknown").strip().lower()
    ai_policy_note = ""
    if ai_policy == "restricted":
        ai_policy_note = (
            "> [AI_POLICY: restricted — 该项目对 AI 报告有严格披露与复现要求，"
            "禁止未经 PoC 复现外发]\n")
    verification_line = ""
    v_status = str(r.get("verification_status") or "").strip().lower()
    if v_status:
        if verification_evidence_ok(r):
            ev = r.get("verification_evidence") or {}
            verification_line = (
                f"> 双态验证：pre_patch: {str(ev.get('pre_patch')).upper()} -> "
                f"post_patch: {str(ev.get('post_patch')).upper()} ｜ "
                f"patch_diff_sha256=`{ev.get('patch_diff_sha256')}`")
        else:
            verification_line = (
                f"> 双态验证：`{v_status}`（未通过双态负对照，禁止宣称可达）")
    cwe = meta["cwe"] or "CWE-000"
    display = meta["display"]
    title = (f"[{r.get('category', '').upper()}] "
             f"{r.get('unit', '')} in {Path(r.get('file', '')).name}")
    desc = _english_description(r)
    cve_desc = _cve_services_description(r)
    purl = f"pkg:github/{owner}/{product}"
    patch_line = ("see fix.patch ([Auto-Fix Verified])"
                  if r.get("patch_verified")
                  else "manual patch required (no verified patch in this pack)")
    blocker = "" if v_ok else f"\n> {VERSION_BLOCKER}\n"
    if v_ok and v_tag:
        version_line = f"> 版本核验：已确认（latest_release_tag：{v_tag}）"
    elif v_ok and not is_unknown_version(version):
        version_line = f"> 版本核验：已确认（version_evidence：{version}）"
    elif v_ok:
        # 显式人工确认但没留下 tag/证据：不把 unknown 写成"已确认"。
        version_line = "> 版本核验：已确认（人工标注，未记录 tag）"
    else:
        version_line = (f"> 版本核验：**未确认**（current: {version}）→ 禁止外发，"
                        f"先按 Step 0 核对正式版 tag")
    return f"""# 傻瓜式三步交单手册（{r.get('repo', '')} / {r.get('category', '')}）
{blocker}
> 模板版本：{TEMPLATE_VERSION} ｜ 事实源：live_hunt.json
> 本文**不是**漏洞成立的法律证明；提交前请人工复核版本影响面与可达性。
> 状态：{r.get('status', '')} ｜ HEAD：{r.get('head_sha', '')}
> HEAD 提交日期：{r.get('head_commit_date', '')}（{r.get('head_age_days', '')} 天前）
{version_line}
> 可达性：`{reach['status']}` ｜ entry_kind：`{reach['entry_kind'] or 'unknown'}`
> AI 政策：`{ai_policy}`
{f"{verification_line}{chr(10)}" if verification_line else ""}

## Step 0：发之前先过版本门禁

- [ ] 受影响正式版 tag 已确认（当前：{v_tag or '—'}）；未确认时本文顶部
      会打印版本阻断横幅（`unverified_version`），**不得外发**。
- [ ] 版本证据不是 `{UNKNOWN_VERSION}`。A 板只代表"静态根因 + 四源查重
      0 命中"，不代表维护者已确认版本区间。

## Step 1：点哪个网址

- GitHub 私密 Advisory（优先）：
  {_advisory_url(slug)}
- GitHub Issue（仓库未开启私密 Advisory 时）：
  {_issue_url(slug)}
- MITRE / CVE.org 申请表：
  {CVE_FORM}

## Step 2：GitHub 页面填什么

### Title

{FENCE}
{title}
{FENCE}

### Description（直接复制）

{FENCE}
{desc}

Repository: https://github.com/{slug}
Affected file: {r.get('file', '')}:{r.get('line', 0)}
Entry point: {r.get('unit', '')}
Entry kind: {reach['entry_kind'] or 'unknown'}
Reachability: {reach['status']}
HEAD permalink: {r.get('permalink', '')}
Affected routes: {r.get('affected_routes', 1)}
CWE: {cwe}
Fix: {patch_line}
{FENCE}

## Step 3：CVE.org 表单 6 个框

| 字段 | 预填值 |
|---|---|
| Vendor | {owner} |
| Product | {product} |
| Version affected | {version} |
| Vulnerability Type | {cwe} |
| Affected Component | {r.get('file', '')}:{r.get('line', 0)} |
| Suggested Description | {desc} |

## Step 3B：CVE Services（MITRE CNA-LR）逐框填写

> 入口提示：cve.org 的 ReportRequestForNonCNAs 页面**只是流程指引**，
> 真正的表单在指引页里 "MITRE CNA-LR — CVE ID Requests → Go to web form"
> 打开的 CVE Program Portal（选 production 环境）。
> 流程：Google 登录 → Reserve One CAN（领 CAN-YYYY-##### 跟踪号，
> **它不是 CVE 编号**）→ 按下表逐框填写 → 红标清零 → Download 存草稿
> → Submit Request。审核通知走登录用的 Google 邮箱。

### 逐框预填值

| CVE Services 字段 | 预填值 |
|---|---|
| Problem types | {cwe}，描述填：{display} |
| Vendor or project | {owner} |
| Product name | {product} |
| Purl | {purl} |
| Source repository | https://github.com/{slug} |
| Program routines (OSS) | {r.get('unit', '')} |
| References | {r.get('permalink', '')} |
| Description | 见下方整段粘贴 |

### Versions 表（versionType 选 custom）

| 列 | 值 |
|---|---|
| Affected | y |
| Version (or start of a range) | 0 |
| <= Version (range) | {version} |
| Default status | y |

### Description（整段粘贴）

{FENCE}
{cve_desc}
{FENCE}

**过审三要素**——提交前在 Description 末尾手工补两句，缺了会被退回：

1. **根因句**（代码层面怎么触发）：例如缺权限注解类写
   "lacks a @PreAuthorize permission annotation, which is the sole
   function-level authorization mechanism in this framework; any
   authenticated low-privileged user can therefore ..."；
   注入类写 "the parameter is concatenated directly into the SQL
   statement without parameterization or identifier validation"。
2. **影响句**（攻击者拿到什么）：例如 "read or modify database
   contents" / "trigger a refund of another user's order"。
3. **修复状态句**：写 "unfixed as of <branch> (<date>)"——用真实分支名
   与日期，已核实 HEAD 未修复才可写。

> 可达性句**不要**改写成"默认配置可远程触发"之类：本包只做了静态定位，
> 除非 `reachability_status=verified` 并附复现记录，否则只能照抄
> Step 2 的 `Reachability: {reach['status']}`。

### 表单问题区固定答法

| 问题 | 答法 |
|---|---|
| 确认已阅读 CNA-LR 主页信息 | yes |
| CVE partner onboarding 注册组织 | 留空（个人报告者） |
| 是否已联系供应商要 CVE | 未联系过选 no（供应商不在 Partner 列表属正常） |
| 是否现在就在 CVE List 公开 | yes |
| Additional Information | 默认留空；仅当同时走了 GitHub 私密 Advisory 时写 "A private GitHub Security Advisory has also been drafted. Please coordinate CVE ID assignment to avoid duplication." |

### Tags 判断

- 厂商历史 CVE 记录里出现 "contacted but did not respond" → 加
  unsupported-when-assigned 标签，可加快审阅。
- 厂商有配合记录（如 issue 修复跟踪）→ 不加。

### 单 CNA 红线

- 一个漏洞只能投一个 CNA：若已开 GitHub 私密 Advisory（发布时 GitHub
  自动发号），**不要再投 MITRE**；普通公开 issue 不冲突。
- 审核期间 CAN 号与漏洞细节不得在任何渠道对外披露。

## ⑥ {AI_DISCLOSURE_HEADING}

{ai_policy_note}> 固定披露段（模板 {TEMPLATE_VERSION}）：结论口径不得删改，可整体外发。

- **AI 使用范围**：AI 仅用于**静态候选筛选**与**文案起草**
  （`ai_used_stage`：{ai_stage}）；不做动态验证，不签发漏洞结论。
- **人工核验**：根因（root cause）与影响（impact）均经人工核验后定稿；
  未经核验的推断已在本手册中用 `reachability_status` 与版本核验行显式标注。
- **责任归属**：提交内容的准确性、受影响版本区间与披露时机由提交人负责；
  AI 参与不构成厂商或 CNA 的结论背书。

## 提交前检查

- [ ] HEAD 仍是 {r.get('head_sha', '')}（若已变化，重新跑 live-hunt）
- [ ] fix.patch 能在目标仓 git apply --check 通过
- [ ] 版本影响面已由维护者/README/tag 确认；否则保留 {version}
- [ ] 不在公开 issue 里贴未修复细节，先走私密 Advisory
- [ ] 已阅读并保留第 ⑥ 段 AI Assistance Disclosure
"""


def write_outputs(records: list[dict], report_path: Path,
                  json_path: Path, packs_dir: Path,
                  generated_at: str | None = None,
                  header_extra: str = "",
                  with_confidence: bool = False,
                  extra: dict | None = None,
                  source_json: str = "",
                  summary_extra: dict | None = None) -> dict:
    """写 JSON + Markdown + 每个 FRESH 包的 Playbook（幂等）。"""
    generated_at = generated_at or time.strftime("%Y-%m-%d %H:%M:%S")
    records = sorted(records, key=lambda r: (r.get("repo", ""),
                                             r.get("category", ""),
                                             r.get("unit", "")))
    report_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    packs_dir.mkdir(parents=True, exist_ok=True)
    a = [r for r in records if _board(r) == A]
    # M495：汇总阶段先做一次只读版本回填（本地元数据 / 缓存 tag），
    # 再写 playbook —— 门禁结果只落在 A 板记录与 summary，不动计数。
    version_stats = backfill_version_evidence(records)
    legacy = (Path(__file__).resolve().parents[2] / "benchmarks" /
              "results" / "first_blood_packs")
    for r in a:
        raw = (f"{r.get('repo', 'repo')}_{r.get('category', 'cat')}_"
               f"{r.get('unit', 'unit').split('.')[-1]}")
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in raw)
        pack = packs_dir / safe
        pack.mkdir(parents=True, exist_ok=True)
        src_pack = legacy / safe
        r["patch_verified"] = bool((src_pack / "fix.patch").is_file() and
                                   (src_pack / "fix.patch").stat().st_size > 0)
        # M497：只读价值档位（不参与 A/B 分板）。
        r["value_tier"] = value_tier(r)
        r["value_score"] = value_assessment(r)["score"]
        # M495：结构化字段落 JSON（机器事实源），供下游与人工复核直接消费。
        r["reachability_status"] = reachability(r)["status"]
        r["ai_used_stage"] = _ai_used_stage(r)
        if r["patch_verified"]:
            for name in ("fix.patch", "ADVISORY.md"):
                if (src_pack / name).is_file():
                    shutil.copy2(src_pack / name, pack / name)
        playbook = pack / "SUBMISSION_PLAYBOOK.md"
        playbook.write_text(render_playbook(r), encoding="utf-8")
        try:
            r["playbook"] = playbook.relative_to(
                Path(__file__).resolve().parents[2]).as_posix()
        except ValueError:
            r["playbook"] = playbook.as_posix()
    if not source_json:
        try:
            source_json = json_path.resolve().relative_to(
                Path(__file__).resolve().parents[2]).as_posix()
        except ValueError:
            source_json = json_path.as_posix()
    report = render_report(records, generated_at, header_extra=header_extra,
                           with_confidence=with_confidence,
                           source_json=source_json)
    report_path.write_text(report, encoding="utf-8")
    payload = {
        "generated_at": generated_at,
        "generator": "core/context/live_hunt_report.py",
        "human_verified": False,
        "template_version": TEMPLATE_VERSION,
        "summary": {
            "total": len(records), "board_a": len(a),
            "board_b": len(records) - len(a),
            "version_verified": version_stats["verified"],
            "version_unverified": version_stats["unverified"],
            "by_status": {k: sum(1 for r in records
                                 if r.get("status") == k) for k in
                          (STATUS_FRESH, STATUS_CVE, STATUS_ISSUE,
                           STATUS_PATCHED, STATUS_STALE, STATUS_UNKNOWN)},
        },
        "records": records,
    }
    # M501：本轮扫描仓的 S0 闭环元数据分账（与 A/B 计数并列，不参与分板）。
    if isinstance(summary_extra, dict):
        for key, value in summary_extra.items():
            payload["summary"][key] = value
    if isinstance(extra, dict):
        daily = extra.get("daily")
        if isinstance(daily, dict):
            daily["version_verified"] = version_stats["verified"]
            daily["version_unverified"] = version_stats["unverified"]
            daily["version_blocked"] = version_stats["blocked"][:20]
    if extra:
        payload.update(extra)
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    return payload["summary"]
