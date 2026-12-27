"""M269/M285：活水目标侦察（GitHub 搜索 + 离线种子回退）。

M269 只做“找候选仓”；M285 增加 scout_daily()：

  · 查询窗口：pushed:>={近 N 天} stars:{min}..{max} archived:false fork:false
  · 多语言轮询：java / python / solidity（可传任意语言）
  · 自动剔除 demo / tutorial / ctf / interview 等教学仓
  · 优先保留开启 Issues 的仓（有私密 Security Advisory 的仓同样能走
    advisory 入口，见 live_hunt_report._advisory_url）
  · 无 token 时 GitHub 限流严格，失败就回退到本地种子，并明确标注 source

本模块只负责“找候选仓”，不克隆、不扫描。
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import time
import urllib.parse
from pathlib import Path

try:
    import httpx
except ImportError:                                          # pragma: no cover
    httpx = None

GH_API = "https://api.github.com"
UA = "nexus-audit/1.3"

# M399：单轮 HTTP 预算耗尽时的哨兵错误。它**不是**告警（不写 errors），
# 只表示"本轮不再发真实请求"，剩余 specs 仍可命中本地缓存。
BUDGET_EXHAUSTED = "http_budget_exhausted"


def _default_http_budget() -> int:
    """M399：单轮搜索网络请求预算。

    无 Token 时 GitHub `/search/repositories` 只有 10 次/分钟，取 8 留 2 次
    余量；有 Token 时 30 次/分钟，取 24 同样留余量。NEXUS_GITHUB_TOKEN 与
    `_headers()` 的取值口径保持一致，避免"实际带 Token 却按无 Token 限流"。
    """
    token = (os.getenv("GITHUB_TOKEN") or os.getenv("NEXUS_GITHUB_TOKEN")
             or os.getenv("GH_TOKEN") or "").strip()
    return 24 if token else 8

# M396：GitHub 搜索响应本地磁盘缓存。无 Token 时 /search/repositories 只有
# 10 次/分钟，一轮 scout_daily 动辄十几次查询，跑到一半 403 就前功尽弃。
# 6 小时内的相同 URL 直接复用本地响应（0 网络请求），半途限流时还能把
# 历史缓存页当"备用候选池"回填，避免一轮只剩 1 个仓。
DEFAULT_CACHE_DIR = (Path(__file__).resolve().parents[2] / ".cache" /
                     "scout_search")
DEFAULT_CACHE_TTL = 21600                      # 6 小时


def _cache_dir(explicit: Path | str | None = None) -> Path:
    """缓存目录优先级：显式参数 > NEXUS_SCOUT_CACHE_DIR > 仓库内默认值。"""
    if explicit is not None:
        return Path(explicit)
    env = (os.getenv("NEXUS_SCOUT_CACHE_DIR") or "").strip()
    return Path(env) if env else DEFAULT_CACHE_DIR


# ---------------- M499：S0 闭环元数据（7 天磁盘缓存 + 零 API 本地回填） ----------------
#
# 目标：选仓阶段就知道"这个仓有没有 SECURITY.md / 历史 GHSA / 是否限制
# AI 报告"，而不是克隆扫完才发现没有私密披露通道。三条纪律：
#   ① 元数据缓存 7 天 TTL，按 slug 的 sha1 落盘，命中 0 网络请求；
#   ② 联网探测只在**搜索预算仍有剩余**时做，预算不足/离线优雅降级为
#      None / "unknown"，绝不阻断选仓；
#   ③ 克隆完成后用本地文件零 API 回填（SECURITY.md / AI_POLICY.md /
#      CONTRIBUTING.md），回写缓存供下一轮直接复用。
META_CACHE_TTL = 7 * 86400                     # 7 天
DEFAULT_META_DIR = (Path(__file__).resolve().parents[2] / ".cache" /
                    "scout_meta")
# 元数据结构固定字段；缺字段一律按 None / "unknown" 读，兼容旧缓存。
META_FIELDS = ("has_security_md", "has_published_ghsa", "ai_policy",
               "last_commit_at", "archived", "is_mirror")
AI_POLICY_NORMAL = "normal"
AI_POLICY_RESTRICTED = "restricted"
AI_POLICY_UNKNOWN = "unknown"
AI_POLICIES = (AI_POLICY_NORMAL, AI_POLICY_RESTRICTED, AI_POLICY_UNKNOWN)
SECURITY_FILES = ("SECURITY.md", ".github/SECURITY.md")
# 本地扫描的 AI 政策文本来源（任务列的四类 + 常见的 .github 变体）。
AI_POLICY_FILES = ("AI_POLICY.md", ".github/AI_POLICY.md",
                   "CONTRIBUTING.md", ".github/CONTRIBUTING.md")
_AI_POLICY_MAX_BYTES = 200_000
# 受限 AI 政策的判定：AI 词 + 禁止/必须披露语义。宁可多标 restricted
# 交人工核验，也不要把"禁止 AI 报告"的仓当普通仓去外发。
_AI_TERM = (r"(?:ai|a\.i\.|llm|large[- ]language[- ]model|"
            r"machine[- ]generated|ai[- ]generated|ai[- ]assisted|"
            r"generative[- ]ai)")
_AI_RESTRICTED_RES = (
    re.compile(r"(?:prohibit(?:ed|ion)?|ban(?:ned)?|forbid(?:den)?|"
               r"disallow(?:ed)?)\b[^.\n]{0,160}" + _AI_TERM, re.I),
    re.compile(_AI_TERM + r"\b[^.\n]{0,160}\b(?:is|are)\s+(?:strictly\s+)?"
               r"(?:prohibited|banned|forbidden|disallowed|not\s+accepted)",
               re.I),
    re.compile(r"(?:\bdo not\b|don't|does not|doesn't|cannot|can't|"
               r"will not|won't|must not|never)\s+"
               r"(?:accept|allow|permit|use|merge|include)\b[^.\n]{0,160}"
               + _AI_TERM, re.I),
    re.compile(r"\bnot\s+(?:accepted|allowed|permitted)\b[^.\n]{0,120}"
               + _AI_TERM, re.I),
    re.compile(r"(?:must|shall|required to|requires?|needs? to)\s+"
               r"(?:be\s+)?disclos(?:e|ed|ing|ure)\b[^.\n]{0,120}"
               r"(?:" + _AI_TERM + r"|\bai\b)", re.I),
    re.compile(r"\bdisclos(?:e|ing|ure)\b[^.\n]{0,80}"
               r"(?:ai[- ]assisted|ai[- ]generated|\bai\b|\bllm\b)", re.I),
)


def _meta_dir(explicit: Path | str | None = None) -> Path:
    """元数据缓存目录：显式参数 > NEXUS_SCOUT_CACHE_DIR/scout_meta > 默认。

    测试只要设了 `NEXUS_SCOUT_CACHE_DIR`，元数据就落在同一个沙箱里，
    绝不污染实盘 `.cache/scout_meta`。
    """
    if explicit is not None:
        return Path(explicit)
    env = (os.getenv("NEXUS_SCOUT_CACHE_DIR") or "").strip()
    return Path(env) / "scout_meta" if env else DEFAULT_META_DIR


def meta_path(slug: str, meta_dir: Path | str | None = None) -> Path:
    key = hashlib.sha1(str(slug or "").encode("utf-8")).hexdigest()
    return _meta_dir(meta_dir) / f"{key}.json"


def _is_real_meta_dir(meta_dir: Path | str | None = None) -> bool:
    if (os.getenv("NEXUS_SCOUT_CACHE_DIR") or "").strip():
        return False
    if meta_dir is None:
        return True
    try:
        return Path(meta_dir).resolve() == DEFAULT_META_DIR.resolve()
    except OSError:
        return False


def empty_meta() -> dict:
    return {"has_security_md": None, "has_published_ghsa": None,
            "ai_policy": AI_POLICY_UNKNOWN, "last_commit_at": "",
            "archived": None, "is_mirror": None,
            "security_checked_at": 0.0, "ghsa_checked_at": 0.0,
            "source": ""}


def _read_meta_raw(slug: str,
                   meta_dir: Path | str | None = None) -> dict | None:
    """读缓存正文（忽略 TTL；仅供合并/测试，不是对外口径）。"""
    path = meta_path(slug, meta_dir)
    try:
        if not path.is_file():
            return None
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        return None
    data = dict(payload["data"])
    data["_ts"] = float(payload.get("ts") or 0)
    data["_slug"] = str(payload.get("slug") or slug)
    return data


def read_meta(slug: str, *, meta_dir: Path | str | None = None,
              ttl: int = META_CACHE_TTL) -> dict | None:
    """7 天内的元数据缓存；未命中/过期/坏文件返回 None（不抛异常）。"""
    data = _read_meta_raw(slug, meta_dir)
    if data is None:
        return None
    if time.time() - float(data.get("_ts") or 0) > max(0, int(ttl)):
        return None
    data.pop("_ts", None)
    data.pop("_slug", None)
    return _normalize_meta(data)


def _normalize_meta(data: dict) -> dict:
    out = empty_meta()
    for key in META_FIELDS:
        if key in data:
            out[key] = data[key]
    for key in ("security_checked_at", "ghsa_checked_at"):
        try:
            out[key] = float(data.get(key) or 0.0)
        except (TypeError, ValueError):
            out[key] = 0.0
    out["source"] = str(data.get("source") or "")
    return out


def write_meta(slug: str, data: dict, *,
               meta_dir: Path | str | None = None,
               merge: bool = True) -> dict:
    """原子写元数据；merge=True 时与旧缓存合并（新值覆盖同名字段）。

    默认实盘目录拒绝 acme/example 测试夹具（与 `_write_cache` 同口径）。
    """
    if _is_real_meta_dir(meta_dir) and str(slug or "").startswith(
            ("acme/", "example/")):
        return _normalize_meta(dict(data))
    current = _read_meta_raw(slug, meta_dir) or {}
    if merge:
        merged = {**{k: v for k, v in current.items()
                    if not str(k).startswith("_")}, **dict(data)}
    else:
        merged = dict(data)
    payload = {"ts": time.time(), "slug": str(slug or ""),
               "data": _jsonable_meta(merged)}
    path = meta_path(slug, meta_dir)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.parent / f"{path.stem}.{os.getpid()}.tmp"
        tmp.write_text(json.dumps(payload, ensure_ascii=False),
                       encoding="utf-8")
        tmp.replace(path)
    except (OSError, ValueError, TypeError):
        pass
    return _normalize_meta(merged)


def _jsonable_meta(data: dict) -> dict:
    out = {}
    for key, value in data.items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            out[key] = value
    return out


def detect_ai_policy(text: str) -> str:
    """从政策文本判定 restricted / normal；无文本返回 unknown。

    只看**明确限制语义**：`AI-generated are prohibited` / `do not accept AI`
    / `must disclose AI` 等。普通提及（"we use AI tools"）不算受限。
    """
    body = str(text or "")
    if not body.strip():
        return AI_POLICY_UNKNOWN
    for pattern in _AI_RESTRICTED_RES:
        if pattern.search(body):
            return AI_POLICY_RESTRICTED
    return AI_POLICY_NORMAL


def _read_local_text(repo: Path, rel: str) -> str:
    path = Path(repo) / rel
    try:
        if not path.is_file():
            return ""
        if path.stat().st_size > _AI_POLICY_MAX_BYTES:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                return fh.read(_AI_POLICY_MAX_BYTES)
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def backfill_meta_from_repo(repo: Path, slug: str, *,
                            meta_dir: Path | str | None = None,
                            last_commit_at: str = "") -> dict:
    """M499③：克隆后零 API 本地回填，并回写 7 天缓存。

    - 有 `SECURITY.md` / `.github/SECURITY.md` → has_security_md=True；
      两者都没有时保持 None（本地看不到 ≠ 远端一定没有）。
    - `AI_POLICY.md` 明确受限 → restricted；存在但未受限 → normal；
      `CONTRIBUTING.md` 只在命中受限语义时判 restricted，普通文本不据此
      断言 normal。
    - 不联网、不改目标仓；任何读失败都降级为 None/unknown。
    """
    repo = Path(repo)
    has_security = any((repo / rel).is_file() for rel in SECURITY_FILES)
    ai_policy = AI_POLICY_UNKNOWN
    policy_text = _read_local_text(repo, "AI_POLICY.md") or \
        _read_local_text(repo, ".github/AI_POLICY.md")
    if policy_text:
        ai_policy = detect_ai_policy(policy_text)
    else:
        contrib = (_read_local_text(repo, "CONTRIBUTING.md")
                   or _read_local_text(repo, ".github/CONTRIBUTING.md"))
        if contrib and detect_ai_policy(contrib) == AI_POLICY_RESTRICTED:
            ai_policy = AI_POLICY_RESTRICTED
    fields = {
        "has_security_md": True if has_security else None,
        "ai_policy": ai_policy,
        "last_commit_at": str(last_commit_at or ""),
        "source": "local_backfill",
        # 本地已扫过两个标准位置：无论有没有，都记为"本轮已核验"，
        # 避免下一轮再用 API 重复探测同一件事。
        "security_checked_at": time.time(),
    }
    return write_meta(slug, fields, meta_dir=meta_dir)


def _contents_probe(slug: str, rel: str, get_fn) -> tuple[bool | None, int]:
    """只读探测单文件：200→True，404→False，其它→None。返回 (值, 请求数)。"""
    url = f"{GH_API}/repos/{slug}/contents/{rel}"
    ok, data, err = get_fn(url)
    if ok and isinstance(data, dict):
        return True, 1
    if not ok and str(err).startswith("http_404"):
        return False, 1
    return None, 1


def probe_meta(slug: str, *, meta_dir: Path | str | None = None,
               allow_online: bool = True, budget_left: int = 0,
               get_fn=None, ttl: int = META_CACHE_TTL) -> dict:
    """M499②：预算受限的只读元数据探测（社区数据 + GHSA）。

    返回 {"data": meta, "requests": n, "from_cache": bool, "degraded": bool}。
    只读、幂等、绝不因网络失败抛异常；`budget_left` 之外的请求一次不发。
    """
    cached = read_meta(slug, meta_dir=meta_dir, ttl=ttl)
    base = cached or empty_meta()
    now = time.time()
    fresh_security = (now - float(base.get("security_checked_at") or 0)
                      <= ttl)
    fresh_ghsa = (now - float(base.get("ghsa_checked_at") or 0) <= ttl)
    if cached is not None and fresh_security and fresh_ghsa:
        return {"data": cached, "requests": 0, "from_cache": True,
                "degraded": False}
    if not allow_online or budget_left < 1:
        return {"data": {**base, "has_security_md":
                         base.get("has_security_md"),
                         "ai_policy": base.get("ai_policy") or
                         AI_POLICY_UNKNOWN},
                "requests": 0, "from_cache": cached is not None,
                "degraded": True}
    get_fn = get_fn or _get
    fields: dict = {"source": "probe"}
    requests = 0
    left = max(0, int(budget_left))
    if not fresh_security:
        value, used = _contents_probe(slug, SECURITY_FILES[0], get_fn)
        requests += used
        left -= used
        if value is False and left >= 1:
            value2, used2 = _contents_probe(slug, SECURITY_FILES[1], get_fn)
            requests += used2
            left -= used2
            if value2 is not None:
                value = value2
        fields["has_security_md"] = value
        if value is not None:
            fields["security_checked_at"] = now
    if not fresh_ghsa and left >= 1:
        ok, data, err = get_fn(
            f"{GH_API}/repos/{slug}/security-advisories?per_page=1")
        requests += 1
        left -= 1
        if ok and isinstance(data, list):
            fields["has_published_ghsa"] = bool(data)
            fields["ghsa_checked_at"] = now
        elif not ok and str(err).startswith("http_404"):
            fields["has_published_ghsa"] = False
            fields["ghsa_checked_at"] = now
    if requests == 0:
        return {"data": base, "requests": 0, "from_cache": cached is not None,
                "degraded": True}
    merged = write_meta(slug, fields, meta_dir=meta_dir)
    return {"data": merged, "requests": requests,
            "from_cache": False, "degraded": False}


def apply_meta_to_item(item: dict, meta: dict | None) -> dict:
    """把元数据字段挂到候选 dict（只覆盖非 None 的确定值）。"""
    if not isinstance(item, dict) or not isinstance(meta, dict):
        return item
    for key in META_FIELDS:
        value = meta.get(key)
        if value is not None:
            item[key] = value
    item.setdefault("ai_policy", AI_POLICY_UNKNOWN)
    return item


def is_dead_target(item: dict) -> bool:
    """M500①：归档仓 / 明显镜像仓（归档标记或 mirror_url / 描述）。"""
    if item.get("archived") is True:
        return True
    if str(item.get("mirror_url") or "").strip():
        return True
    desc = str(item.get("description") or "").lower()
    return "mirror of" in desc or desc.startswith("mirror:")


def is_zombie_target(item: dict, today: _dt.date | None = None,
                     max_age_days: int = 365) -> bool:
    """M500①：一年没 push 且没有 SECURITY.md 的僵尸仓。"""
    if item.get("has_security_md") is True:
        return False
    stamp = _ts_epoch(str(item.get("last_commit_at")
                         or item.get("pushed_at") or ""))
    if stamp is None:
        return False
    today = today or _dt.date.today()
    cutoff = (_dt.datetime.combine(today, _dt.time())
              - _dt.timedelta(days=max(1, int(max_age_days)))).timestamp()
    return stamp < cutoff


def closure_readiness(item: dict) -> int:
    """M500②：闭环就绪分（越大越优先）。

    SECURITY.md / 历史 GHSA 显著加分（100 / 60），近 30 天活跃 +30；
    `ai_policy=restricted` 扣 40 但**不剔除**；stars 只作小幅区分（≤20）。
    """
    score = 0
    if item.get("has_security_md") is True:
        score += 100
    if item.get("has_published_ghsa") is True:
        score += 60
    if str(item.get("ai_policy") or "") == AI_POLICY_RESTRICTED:
        score -= 40
    stamp = _ts_epoch(str(item.get("last_commit_at")
                         or item.get("pushed_at") or ""))
    if stamp is not None:
        age_days = (time.time() - stamp) / 86400.0
        if age_days <= 30:
            score += 30
        elif age_days <= 90:
            score += 15
        elif age_days <= 365:
            score += 5
    try:
        stars = max(0, int(item.get("stars") or 0))
    except (TypeError, ValueError):
        stars = 0
    score += min(20, int((stars ** 0.5) / 3))
    return score


OFFLINE_SEEDS = [
    {"slug": "newbee-ltd/newbee-mall-api", "stars": 1200, "language": "Java"},
    {"slug": "newbee-ltd/newbee-mall", "stars": 4800, "language": "Java"},
    {"slug": "jeecgboot/JeecgBoot", "stars": 42000, "language": "Java"},
    {"slug": "apolloconfig/apollo", "stars": 29000, "language": "Java"},
    {"slug": "xuxueli/xxl-job", "stars": 27000, "language": "Java"},
    {"slug": "YunaiV/ruoyi-vue-pro", "stars": 26000, "language": "Java"},
    {"slug": "elunez/eladmin", "stars": 21000, "language": "Java"},
    {"slug": "macrozheng/mall", "stars": 78000, "language": "Java"},
    {"slug": "ZHENFENG13/My-Blog", "stars": 1800, "language": "Java"},
    {"slug": "linlinjava/litemall", "stars": 19000, "language": "Java"},
    {"slug": "flask-admin/flask-admin", "stars": 5800, "language": "Python"},
    {"slug": "bottlepy/bottle", "stars": 8500, "language": "Python"},
    {"slug": "OpenZeppelin/openzeppelin-contracts", "stars": 25000,
     "language": "Solidity"},
    {"slug": "Uniswap/v2-core", "stars": 2400, "language": "Solidity"},
    {"slug": "transmissions11/solmate", "stars": 4600, "language": "Solidity"},
]

# 教学/示例仓标记：命中即整仓丢弃。必须按“词”匹配，避免误杀
# democracy / demonstration 这类正常单词。
_TUTORIAL_RE = re.compile(
    r"(?:^|[^a-z0-9])(demo|demos|tutorial|tutorials|ctf|ctfs|interview|"
    r"interviews|awesome|example|examples|sample|samples|boilerplate|"
    r"starter|starters|course|courses|learning|practice|exercise|"
    r"homework|book|books|playground)(?:[^a-z0-9]|$)", re.I)


# M320：粘连命名的个人练习仓（Mestudy / javastudy / mylearn）——
# `study`/`learn` 前面没有分隔符，词边界正则抓不到。
_GLUED_STUDY_RE = re.compile(
    # M342：带连字符/下划线的练习仓（Java-Agent-Study / foo_learn）。
    r"(?:^|[-_])(?:study|learn|practice|homework)$|"
    r"(?:^|my|me|java|py|web|test|code)(?:study|learn|practice|homework)$",
    re.I)


def is_tutorial(slug: str, description: str = "",
                topics: list[str] | tuple[str, ...] = ()) -> bool:
    """仓库名 / 描述 / topics 命中教学标记即判教学仓。"""
    text = " ".join([slug or "", description or "", " ".join(topics or [])])
    if _TUTORIAL_RE.search(text):
        return True
    name = (slug or "").split("/")[-1]
    # M320 的既有边界：case-study 是业务/案例仓，不是练习仓；M342 只拦
    # Java-Agent-Study / foo_learn 这类后缀。
    if name.lower() == "case-study" or name.lower().endswith("-case-study"):
        return False
    return bool(_GLUED_STUDY_RE.search(name))


# M293：业务限定词。裸搜 language+pushed 抓回来的大半是驱动/插件/桌面工具，
# 按语言轮询注入一个业务词，把候选拉回“有 Web 路由的业务后台”。
BUSINESS_QUALIFIERS: dict[str, tuple[str, ...]] = {
    # M311：Java 富矿词池 —— 真实企业后台/脚手架（mybatis-plus / sa-token /
    # shiro 是出洞率最高的一批），不再只写一个裸 "spring-boot"。
    "java": ("mybatis-plus", "sa-token", "shiro", '"spring-boot" admin', "erp",
             "crm", "mall", "oa", "cms", "mes", "wms",
             # M419：企业后台富矿词（脚手架/中台/门户），与既有词轮换。
             "ruoyi", "jeecg", "yudao", "springboot", "portal", "gateway",
             "console", "platform", "dashboard", "system", "shop", "pay",
             "hospital"),
    # M311：Python 用"框架 + 业务"组合词，裸 django/fastapi 会捞回一堆
    # 类型桩/Linter/插件库（django-stubs、djLint、django-auditlog…）。
    # M419：追加高产单框架/Web 业务词；纯库/插件由 _TOOL_LIB_RE /
    # _COMPONENT_NAME_RE 在侦察阶段兜底剔除。
    "python": ("fastapi admin", "fastapi cms", "django erp", "django crm",
               "django mall", "flask admin", "rag admin",
               "fastapi", "django", "flask", "litestar", "sanic", "aiohttp",
               "tornado", "dashboard", "portal", "gateway", "panel", "studio",
               "console", "platform", "server", "webhook"),
    "solidity": ("vault", "staking", "lending", "swap"),
}

# M325：新生代赛道。2024-06 之后新建、2026-09 之后仍有 push 的仓，
# 传统猎手还没扫过；用 created/pushed 双时间窗把它们从“第 1 页老仓”里捞出来。
NEW_GEN_CREATED_SINCE = "2024-06-01"
NEW_GEN_PUSHED_SINCE = "2026-09-01"
NEW_GEN_STARS = (150, 5000)
NEW_GEN_KEYWORDS: dict[str, tuple[str, ...]] = {
    # 短词/缩写必须加引号：裸 mes 会捞回 meshcore/messages，裸 bi 会捞回
    # binary 之类；GitHub 的 quoted phrase 才按词匹配。
    # M335：Python 必须绑 Web 框架，否则裸 "iot"/"agent" 会捞回 Home Assistant
    # 插件与本地 CLI（v1.4.1 的 27 候选里 18 个因此白克隆）。
    "java": ('"spring-boot" "rag"', '"spring-boot" "agent"',
             '"spring-boot" "mcp"', 'mybatis-plus "workflow"',
             'mybatis-plus "text2sql"', '"spring-boot" "chatbi"',
             '"spring-boot" "knowledge-base"', 'mybatis-plus "lowcode"',
             '"spring-boot" "iot"', 'mybatis-plus "wms"',
             'mybatis-plus "mes"', '"spring-boot" "his"',
             'mybatis-plus "lims"', '"spring-boot" "report"',
             'mybatis-plus "bi"',
             # M443：去掉与 _TOOL_LIB_RE 冲突的 ollama/dify/vllm/openwebui/
             # fastgpt/langgraph/crewai/autogen（搜回来 100% 被 is_tool_lib
             # 丢掉），换成通用 Web 业务词，避免 Java 轨连续 0 命中烧预算。
             '"admin"', '"cms"', '"erp"', '"crm"', '"mall"', '"oa"',
             '"shop"', '"pay"', '"studio"', '"panel"', '"gateway"',
             '"console"', '"portal"', '"nas"', '"webhook"'),
    "python": ('fastapi "rag"', 'fastapi "agent"', 'fastapi "mcp"',
               'fastapi "workflow"', 'fastapi "text2sql"',
               'fastapi "chatbi"', 'fastapi "knowledge-base"',
               'fastapi "lowcode"', 'django "wms"', 'django "mes"',
               'django "his"', 'flask "iot"', 'fastapi "report"',
               'fastapi "bi"', 'django "erp"',
               # M443：同上，去掉工具库冲突词，换成通用 Web 业务词。
               '"fastapi"', '"django"', '"flask"', '"admin"', '"cms"',
               '"erp"', '"crm"', '"mall"', '"studio"', '"panel"',
               '"gateway"', '"console"', '"portal"', '"nas"', '"webhook"'),
}
# M339：新生代“框架+业务词”全干时的回退词。上一版回退到裸框架名，
# 把函数式库/桌面包装器当成了 Web 业务系统；这次只搜真实系统级业务词，
# 不再和框架硬 AND（靠 language/created/pushed/stars 自然筛）。
NEW_GEN_FALLBACK_WORDS = (
    "admin", "cms", "erp", "crm", "mall", "oa", "rbac", "portal",
    "workflow", "knowledge", "rag", "lowcode", "mes", "wms", "iot",
)
NEW_GEN_FALLBACK_CREATED_SINCE = "2024-01-01"
NEW_GEN_FALLBACK_STARS = (150, 5000)

# 传统业务词也按星标分桶；80..450 抓新锐小仓，451..2000 抓中型业务仓，
# 2001..10000 抓中大型活跃业务仓（M419：补齐此前从未覆盖的第三梯队）。
TRADITIONAL_STAR_BUCKETS = ((80, 450), (451, 2000), (2001, 10000))

# M400：缓存池回填的星标下限。在线查询下限是 M342 定的 150（新生代）/300
# （传统），但 6 小时缓存页里仍可能躺着更早抓到的 80..150 星新锐仓；回填只
# 消费**已经抓到**的页面，不该再被在线门槛二次过滤 —— 否则 pass2 这种
# "缓存全命中、但当页候选被冷却/未变清空"的轮次会被 min_stars=300 整池滤空。
CACHE_POOL_MIN_STARS = 80

# M400：缓存页的语言归属。缓存文件体里存了原始 URL，`language:java` 比
# "按本轮每个语言把同一页重复解析 N 次"可靠，也省掉 N 倍解析开销。
_LANG_IN_URL_RE = re.compile(r"language:([a-zA-Z0-9_+-]+)")


# M293/M300：纯工具库/驱动/插件/CLI/桌面/评测框架/开发工具/测试框架，
# 没有业务路由，直接丢。2026-10-31 实盘里 datamodel-code-generator（代码生成器）、
# logfire（日志 SDK）、citrus（测试框架）、spring-tools（IDE 工具）各占掉一个
# 实扫名额 —— 这些词必须在侦察阶段就挡掉，把名额留给真业务后台。
# 注意：IDE 系（ide-/vscode-/intellij-/eclipse-）只认带连字符的前缀，
# 避免把描述里写 “IDE integration” 的业务仓误杀。
# M518：词表移到 `config/rules_policy.yaml`（tool_lib_patterns /
# tool_lib_ide_prefixes）。缺 pyyaml 时由 policy_loader 内置解析器读同一份
# 文件；文件坏了逐组回退内置默认（与历史硬编码逐字等价）。
from core.context import policy_loader as _policy

_TOOL_POLICY = _policy.load_policy(warn=False)
_TOOL_LIB_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:"
    + _policy.alternation(_TOOL_POLICY["tool_lib_patterns"])
    + r")(?:[^a-z0-9]|$)|(?:"
    + _policy.alternation(_TOOL_POLICY["tool_lib_ide_prefixes"])
    + r")-", re.I)

# M312：名字以框架前缀开头、描述又是"库/插件/中间件/可复用包"的第三方组件，
# 不是端到端业务后台（如 django-layout、fastapi-utils 这类）。
_COMPONENT_NAME_RE = re.compile(r"^(?:django|flask|fastapi|spring)-", re.I)
_COMPONENT_DESC_RE = re.compile(
    r"\b(?:library|plugin|extension|middleware|reusable|package|adapter)\b",
    re.I)


_BUSINESS_SIGNAL_RE = re.compile(
    r"\b(?:platform|admin|management|erp|crm|mall|oa|workflow|"
    r"low[- ]?code|business|enterprise|system)\b", re.I)


def is_tool_lib(slug: str, description: str = "",
                topics: list[str] | tuple[str, ...] = ()) -> bool:
    """仓库名/描述/topics 命中工具库标记即丢（M293/M312）。

    M353：topics 里的 cli/codegenerator/mcp 不能单独否掉一个企业级低代码
    主仓（JeecgBoot 的 topics 同时有 cli/codegenerator/low-code）。因此
    slug+description 命中工具词仍直接丢；仅 topics 命中时，若同时存在
    platform/admin/low-code/erp 等业务信号，则保留。
    """
    text = " ".join([slug or "", description or "", " ".join(topics or [])])
    if _TOOL_LIB_RE.search(" ".join([slug or "", description or ""])):
        return True
    if _TOOL_LIB_RE.search(" ".join(topics or [])) and not _BUSINESS_SIGNAL_RE.search(text):
        return True
    name = (slug or "").split("/")[-1]
    return bool(_COMPONENT_NAME_RE.match(name)
                and _COMPONENT_DESC_RE.search(description or ""))


# M536：候选阶段的前置“无入口”轻量过滤 —— 只用 Search 已返回的 name /
# description / topics，零额外网络请求。**非入口词只查仓库名**（结构性包名），
# description/topics 只用于“服务端信号救回”：crm-skills/agent-skills 是业务
# 仓的 topic，media library 是业务描述，不能据此丢真实应用（CordysCRM /
# TrailSnap / kaloscope 实盘反例）。必须“名称命中非入口词 且 无服务端特征”
# 才丢：rebuild 的描述带 MCP、Amnezia-Web-Panel / FastChannels 是 Web 面板，
# 这些都保留（误杀真面板比漏掉一个库代价大）。
_NON_ENTRY_HINT_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:skills?|skill[-_ ]?packs?|skill[-_ ]?packages?|"
    r"awesome|tutorials?|benchmarks?|dotfiles?|cli[-_ ]?only|"
    r"libraries|library|sdks?)(?:$|[^a-z0-9])", re.I)
_SERVER_SIGNAL_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:servers?|apis?|web|panels?|dashboards?|consoles?|"
    r"mcp|gateways?)(?:$|[^a-z0-9])", re.I)


def is_non_entry_project(slug: str, description: str = "",
                         topics: list[str] | tuple[str, ...] = ()) -> bool:
    """M536：是否明显无 Web/API 入口的 skills/SDK/library/dotfiles 仓。"""
    name = str(slug or "").split("/")[-1]
    if not _NON_ENTRY_HINT_RE.search(name):
        return False
    text = " ".join([name, str(description or ""),
                     " ".join(str(t) for t in (topics or []))])
    return not _SERVER_SIGNAL_RE.search(text)


def next_qualifier(language: str, day_index: int) -> str:
    """按天轮询该语言的业务限定词（同一天结果稳定，逐日轮换）。"""
    qs = BUSINESS_QUALIFIERS.get(str(language).lower()) or ()
    return qs[day_index % len(qs)] if qs else ""


def search_query(language: str, min_stars: int, max_stars: int,
                 pushed_since: str, limit: int = 20,
                 qualifier: str = "", created_since: str = "",
                 star_range: tuple[int, int] | None = None) -> str:
    """GitHub Search 限定串（M285 口径 + M293 业务词 + M325 新生代窗口）。"""
    lo, hi = star_range if star_range else (min_stars, max_stars)
    base = (f"language:{language} stars:{int(lo)}..{int(hi)} "
            f"pushed:>{pushed_since}")
    if created_since:
        base += f" created:>{created_since}"
    base += " archived:false fork:false"
    return f"{qualifier} {base}".strip() if qualifier else base


def search_url(query: str, page: int = 1, per_page: int = 30) -> str:
    """GitHub 搜索 URL（M325：显式 page，不再永远第 1 页）。"""
    per_page = min(max(int(per_page), 1), 50)
    url = (f"{GH_API}/search/repositories?q={urllib.parse.quote(query)}"
           f"&sort=updated&order=desc&per_page={per_page}")
    if int(page) > 1:
        url += f"&page={int(page)}"
    return url


def _bounded_star_range(min_stars: int, max_stars: int,
                        bucket: tuple[int, int]) -> tuple[int, int]:
    """把分桶夹在调用方给的 min/max 内；夹空了就退回全局区间。"""
    lo = max(int(min_stars), int(bucket[0]))
    hi = min(int(max_stars), int(bucket[1]))
    return (lo, hi) if lo <= hi else (int(min_stars), int(max_stars))


def _headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "User-Agent": UA}
    token = (os.getenv("GITHUB_TOKEN") or os.getenv("NEXUS_GITHUB_TOKEN")
             or os.getenv("GH_TOKEN") or "").strip()
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _get(url: str, timeout: float = 20.0) -> tuple[bool, dict | None, str]:
    if os.getenv("NEXUS_NO_NETWORK", "").lower() in {"1", "true", "yes"}:
        return False, None, "network_disabled"
    if httpx is None:
        return False, None, "httpx_missing"
    try:
        with httpx.Client(timeout=timeout) as c:
            r = c.get(url, headers=_headers())
        if r.status_code != 200:
            return False, None, f"http_{r.status_code}"
        return True, r.json(), ""
    except Exception as e:                                    # noqa: BLE001
        return False, None, f"{type(e).__name__}: {e}"[:200]


def _cache_path(url: str, cache_dir: Path | None = None) -> Path:
    """缓存文件路径：URL 的 sha1 + .json。"""
    root = _cache_dir(cache_dir)
    key = hashlib.sha1(url.encode("utf-8")).hexdigest()
    return root / f"{key}.json"


def _is_real_cache_dir(cache_dir: Path | str | None = None) -> bool:
    """M404：目标是否为默认实盘缓存（未显式给目录、且未设置沙箱环境变量）。"""
    if (os.getenv("NEXUS_SCOUT_CACHE_DIR") or "").strip():
        return False
    if cache_dir is None:
        return True
    try:
        return Path(cache_dir).resolve() == DEFAULT_CACHE_DIR.resolve()
    except OSError:
        return False


def _read_cache(url: str, *, cache_dir: Path | None = None,
                cache_ttl: int = DEFAULT_CACHE_TTL) -> dict | None:
    """M396/M399：只读缓存；命中返回 data，未命中/过期/坏文件返回 None。"""
    path = _cache_path(url, cache_dir)
    try:
        if path.is_file():
            payload = json.loads(path.read_text(encoding="utf-8"))
            if (isinstance(payload, dict)
                    and isinstance(payload.get("data"), dict)
                    and time.time() - float(payload.get("ts") or 0)
                    <= max(0, int(cache_ttl))):
                return payload["data"]
    except (OSError, ValueError, TypeError):
        pass                                    # 坏缓存 == 没有缓存
    return None


def _write_cache(url: str, data: dict,
                 cache_dir: Path | None = None) -> None:
    """M396：成功响应落盘；目录不可写时静默降级，绝不阻塞侦察。

    M404：写默认实盘目录时拒绝全 `acme/*` / `example/*` 的测试夹具 ——
    冒烟测试已有全局沙箱（`NEXUS_SCOUT_CACHE_DIR`），这是第二道保险。
    """
    if _is_real_cache_dir(cache_dir):
        _items = data.get("items") if isinstance(data, dict) else None
        if _items and all(
                str(_it.get("full_name") or "").startswith(
                    ("acme/", "example/"))
                for _it in _items if isinstance(_it, dict)):
            return
    path = _cache_path(url, cache_dir)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.parent / f"{path.stem}.{os.getpid()}.tmp"
        tmp.write_text(json.dumps({"ts": time.time(), "url": url,
                                   "data": data}, ensure_ascii=False),
                       encoding="utf-8")
        tmp.replace(path)                       # 原子替换，避免读到半截 JSON
    except (OSError, ValueError, TypeError):
        pass


def _get_cached(url: str, *, cache_dir: Path | None = None,
                cache_ttl: int = DEFAULT_CACHE_TTL
                ) -> tuple[bool, dict | None, str, bool]:
    """M396：带 6 小时磁盘缓存的 `_get`。

    返回 (ok, data, err, from_cache)。`from_cache=True` 表示本次 **0 网络
    请求**，调用方可据此统计 cache_hits。缓存文件以 URL 的 sha1 命名，
    内容 {"ts", "url", "data"}；坏文件 / 过期 / 目录不可写一律静默降级为
    直连，绝不让缓存把侦察卡死。
    """
    cached = _read_cache(url, cache_dir=cache_dir, cache_ttl=cache_ttl)
    if cached is not None:
        return True, cached, "", True
    ok, data, err = _get(url)
    if not (ok and isinstance(data, dict)):
        return ok, data, err, False
    _write_cache(url, data, cache_dir)
    return True, data, "", False


def _offline(language: str, min_stars: int, max_stars: int,
             limit: int) -> dict:
    items = [dict(x, pushed_at="", description="offline seed",
                  has_issues=False, topics=[], channel="advisory",
                  source="offline_seed")
             for x in OFFLINE_SEEDS
             if x["language"].lower() == language.lower()
             and min_stars <= x["stars"] <= max_stars]
    return {"ok": True, "source": "offline_seed", "query": "", "queries": [],
            "items": items[:limit], "dropped": 0, "error": ""}


def _parse_search(payload: dict, language: str,
                  counters: dict | None = None
                  ) -> tuple[list[dict], int, int]:
    """把 GitHub 搜索响应转成候选项。

    返回 (items, 教学仓剔除数, 工具库剔除数) —— 保持 3 元组兼容既有调用。
    M500 的归档/镜像剔除数写进可选 `counters["dropped_dead"]`，不改返回
    形状（大量既有断言按 3 元组解包）。
    """
    items: list[dict] = []
    dropped = 0
    dropped_tool = 0
    dropped_dead = 0
    for it in (payload.get("items") or []):
        slug = it.get("full_name") or ""
        if not slug:
            continue
        desc = (it.get("description") or "")[:200]
        topics = [t for t in (it.get("topics") or []) if isinstance(t, str)]
        # M460：>150 MB 巨型仓/monorepo 克隆必超时，侦察阶段直接剔除。
        if int(it.get("size") or 0) > 150000:
            dropped_tool += 1
            continue
        if is_tutorial(slug, desc, topics):
            dropped += 1
            continue
        if is_tool_lib(slug, desc, topics):
            dropped_tool += 1
            continue
        if is_non_entry_project(slug, desc, topics):
            dropped_tool += 1
            continue
        # M500：归档仓 / 明显镜像仓在建候选时就丢弃（0 网络成本）。
        mirror_url = str(it.get("mirror_url") or "").strip()
        archived = bool(it.get("archived"))
        candidate = {"archived": archived, "mirror_url": mirror_url,
                     "is_mirror": bool(mirror_url)}
        if is_dead_target({**candidate, "description": desc}):
            dropped_dead += 1
            continue
        has_issues = bool(it.get("has_issues", True))
        items.append({
            "slug": slug,
            "stars": int(it.get("stargazers_count") or 0),
            "language": it.get("language") or language,
            "pushed_at": it.get("pushed_at") or "",
            # M499：闭环元数据的初始来源（搜索响应已是零额外请求）。
            "last_commit_at": it.get("pushed_at") or "",
            "archived": archived,
            "mirror_url": mirror_url,
            "is_mirror": bool(mirror_url),
            # M499：元数据默认值（未探测/未回填前是 None/"unknown"，不是 False）。
            "has_security_md": None,
            "has_published_ghsa": None,
            "ai_policy": AI_POLICY_UNKNOWN,
            "description": desc,
            "has_issues": has_issues,
            # 私密 Security Advisory 无法在无鉴权下探测；有 Issues 的仓优先进
            # “issue” 通道，其余仍可走 advisory 入口（手册里两条链接都给）。
            "channel": "issues" if has_issues else "advisory",
            "topics": topics[:10],
            "source": "github_search",
        })
    if isinstance(counters, dict):
        counters["dropped_dead"] = counters.get("dropped_dead", 0) + dropped_dead
    return items, dropped, dropped_tool


def scout(language: str = "java", min_stars: int = 300,
          max_stars: int = 5000, pushed_since: str = "2026-01-01",
          limit: int = 20, allow_online: bool = True) -> dict:
    """M269：单语言候选仓侦察（保留旧入口）。"""
    q = search_query(language, min_stars, max_stars, pushed_since, limit)
    url = (f"{GH_API}/search/repositories?q={urllib.parse.quote(q)}"
           f"&sort=updated&per_page={min(max(limit, 1), 50)}")
    if allow_online:
        ok, data, err = _get(url)
        if ok and isinstance(data, dict):
            items, dropped, dropped_tool = _parse_search(data, language)
            return {"ok": True, "source": "github_search", "query": q,
                    "queries": [q], "items": items[:limit], "dropped": dropped,
                    "dropped_tool": dropped_tool, "error": ""}
        fallback = _offline(language, min_stars, max_stars, limit)
        fallback["error"] = err
        return fallback
    return _offline(language, min_stars, max_stars, limit)


def _merge_round_robin(buckets: dict[str, list[dict]],
                       langs: list[str]) -> list[dict]:
    """按语言分桶排序后轮转交织（M311/M500）。

    桶内：闭环就绪分（SECURITY.md / 历史 GHSA / 近 30 天活跃）优先，
    其次有 Issues、最近 push、stars；`ai_policy=restricted` 只降权不剔除。
    桶间按 langs 顺序轮流取（java #1 → python #1 → solidity #1 …），
    保证前 N 个候选里每种语言都有份，不被单语言爆量挤占。
    """
    prepared: dict[str, list[dict]] = {}
    for lang in langs:
        uniq: dict[str, dict] = {}
        for it in buckets.get(lang) or []:
            cur = uniq.get(it["slug"])
            if (cur is None
                    or closure_readiness(it) > closure_readiness(cur)
                    or (closure_readiness(it) == closure_readiness(cur)
                        and int(it.get("stars") or 0)
                        > int(cur.get("stars") or 0))):
                uniq[it["slug"]] = it
        # M500：闭环就绪分优先（SECURITY.md / GHSA / 活跃度），star 只做小幅
        # 区分；has_issues 作为次级键保留，最后才是 pushed_at / stars。
        vals = sorted(
            uniq.values(),
            key=lambda x: (closure_readiness(x),
                           not x.get("has_issues", True),
                           _ts_epoch(str(x.get("pushed_at") or "")) or 0.0,
                           int(x.get("stars") or 0)),
            reverse=True)
        prepared[lang] = vals

    ordered: list[dict] = []
    seen: set[str] = set()
    idx = 0
    while True:
        added = False
        for lang in langs:
            vals = prepared.get(lang) or []
            if idx >= len(vals):
                continue
            added = True
            it = vals[idx]
            if it["slug"] in seen:
                continue
            seen.add(it["slug"])
            ordered.append(it)
        if not added:
            break
        idx += 1
    return ordered


def _is_rate_limit(err: object) -> bool:
    """GitHub 搜索限流（无 Token 10 次/分钟）（M393）。"""
    s = str(err or "").lower()
    return "403" in s or "429" in s or "rate limit" in s or "ratelimit" in s


def _ts_epoch(value: str) -> float | None:
    """ISO 时间 → UTC epoch 秒；无时区标记按**本地时区**解释（M391）。

    旧实现直接比较去 `Z` 的字符串，把 UTC 的 `pushed_at` 与本地
    `last_scanned_at` 混算 —— 在 UTC+8 下会把"扫描后 8 小时内"的新 push
    误判成"未变"，白白跳过刚更新的仓。
    """
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        if raw.endswith(("Z", "z")):
            dt = _dt.datetime.fromisoformat(raw[:-1] + "+00:00")
        else:
            dt = _dt.datetime.fromisoformat(raw)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                dt = _dt.datetime.strptime(raw[:19], fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        dt = dt.astimezone()  # naive → 本地时区
    return dt.timestamp()


def _pushed_before(item: dict, scanned_at: dict[str, str]) -> bool:
    """远端 pushed_at 是否 <= 上次扫描时刻（之后没有任何新 push）（M388/M391）。"""
    slug = str(item.get("slug") or "")
    pushed_ts = _ts_epoch(str(item.get("pushed_at") or ""))
    scanned_ts = _ts_epoch(scanned_at.get(slug) or "")
    if pushed_ts is None or scanned_ts is None:
        return False
    return pushed_ts <= scanned_ts


def scout_daily(languages: list[str] | tuple[str, ...] = ("java", "python",
                                                          "solidity"),
                days: int = 14, limit: int = 10, min_stars: int = 300,
                max_stars: int = 10000, allow_online: bool = True,
                today: _dt.date | None = None,
                terms_per_language: int = 2,
                exclude_slugs: set[str] | list[str] | None = None,
                scanned_at: dict[str, str] | None = None,
                cache_dir: Path | str | None = None,
                cache_ttl: int = DEFAULT_CACHE_TTL,
                max_http_requests: int | None = None) -> dict:
    """M285/M311/M325：每日动态抓新仓（跨语言 Round-Robin 混排）。

    每个语言分两条轨：
      · 新生代（约一半名额）：created:>2024-06-01 + pushed:>2026-09-01，
        关键词走 RAG/Agent/MES/WMS/HIS 等 2024-2026 新场景；
      · 传统业务：保留 erp/crm/mall 等词，但按天轮转 page=1..4 和星标分桶，
        避免每天都被第 1 页的 2018-2022 老仓占满。

    M399：specs 按语言**交织**生成（java#1 → python#1 → solidity#1 →
    java#2 …），并用 `max_http_requests` 给单轮真实网络请求封顶（默认有
    Token 24 / 无 Token 8）。缓存命中不占预算；预算耗尽后不再发请求，
    但继续检查剩余 specs 能否命中本地缓存。在线彻底没货时才回退离线种子。
    """
    langs = [str(x).strip() for x in (languages or []) if str(x).strip()]
    excluded = {str(x) for x in (exclude_slugs or set())}
    today = today or _dt.date.today()
    since = (today - _dt.timedelta(days=max(1, int(days)))).isoformat()
    per_page = min(max(int(limit) * 3, 30), 50)

    buckets: dict[str, list[dict]] = {lang: [] for lang in langs}
    specs: list[dict] = []
    queries: list[str] = []
    errors: list[str] = []
    dropped = 0
    dropped_tool = 0
    dropped_unchanged = 0
    dropped_dead = 0
    dropped_zombie = 0
    online_ok = 0
    # M499：元数据缓存/探测分账（探测只花搜索预算的剩余额度）。
    # 显式 cache_dir 时元数据跟着落到同一沙箱，避免测试污染实盘目录。
    meta_root = (_meta_dir() if cache_dir is None
                 else Path(cache_dir) / "scout_meta")
    meta_cache_hits = 0
    meta_probes = 0
    meta_degraded = 0
    _search_counters = {"dropped_dead": 0}
    day_index = today.toordinal()
    # M396：缓存目录 + 本轮统计。cache_hits 计「命中缓存的查询页数」，
    # backfilled 计「从缓存/离线种子补进来的仓数」。
    cache_root = _cache_dir(cache_dir)
    cache_hits = 0
    backfilled = 0
    # M405：回填来源分账 —— 第一级缓存池 vs 第二级离线种子。
    cache_backfilled = 0
    seed_backfilled = 0
    # M399：单轮 HTTP 预算。`http_requests` 只计真实 `_get`，缓存命中不计。
    budget = (_default_http_budget() if max_http_requests is None
              else max(0, int(max_http_requests)))
    http_requests = 0
    budget_exhausted = False

    def _fetch(url: str) -> tuple[bool, dict | None, str]:
        """M396/M399：缓存优先；未命中才消耗 HTTP 预算。"""
        nonlocal cache_hits, http_requests, budget_exhausted
        cached = _read_cache(url, cache_dir=cache_root, cache_ttl=cache_ttl)
        if cached is not None:
            cache_hits += 1
            return True, cached, ""
        if http_requests >= budget:
            budget_exhausted = True
            return False, None, BUDGET_EXHAUSTED
        ok, data, err = _get(url)
        http_requests += 1
        if ok and isinstance(data, dict):
            _write_cache(url, data, cache_dir=cache_root)
            return True, data, ""
        return ok, data, err

    terms = max(1, int(terms_per_language))
    if terms == 1:
        new_gen_terms, traditional_terms = 1, 0
    else:
        # 约 60% 名额给新生代；至少留 1 个传统词，避免完全丢掉老矿。
        new_gen_terms = min(terms - 1, max(1, int(round(terms * 0.6))))
        traditional_terms = terms - new_gen_terms

    # M399：先按语言生成各自的 specs，再按轮次交织 —— 否则 java 的
    # 新/传统两条轨会把前几个搜索配额吃光，python/solidity 永远轮不到。
    # M403：词索引按 `day_index * 每轮词数` 步进，保证相邻两天的**主查询词
    # 集合 0 重叠**（旧写法 `day_index + k` 在 terms=2 时相邻天有 50% 重叠，
    # 第二天有一半查询是昨天跑过的缓存页）。
    per_lang_specs: dict[str, list[dict]] = {}
    base_trad = day_index * max(1, traditional_terms)
    for lang in langs:
        lang_specs: list[dict] = []
        new_keywords = NEW_GEN_KEYWORDS.get(lang, ())
        ng = new_gen_terms if new_keywords else 0
        base_ng = day_index * max(1, ng)
        for k in range(ng):
            keyword = new_keywords[(base_ng + k) % len(new_keywords)]
            q = search_query(
                lang, NEW_GEN_STARS[0], NEW_GEN_STARS[1],
                NEW_GEN_PUSHED_SINCE, limit, keyword,
                created_since=NEW_GEN_CREATED_SINCE,
                star_range=NEW_GEN_STARS)
            lang_specs.append({"language": lang, "track": "new_gen",
                               "qualifier": keyword, "query": q, "page": 1})
        for k in range(traditional_terms):
            offset = base_trad + k
            qualifier = next_qualifier(lang, offset)
            bucket = TRADITIONAL_STAR_BUCKETS[
                offset % len(TRADITIONAL_STAR_BUCKETS)]
            star_range = _bounded_star_range(min_stars, max_stars, bucket)
            page = (offset % 4) + 1
            q = search_query(lang, min_stars, max_stars, since, limit,
                             qualifier, star_range=star_range)
            lang_specs.append({"language": lang, "track": "traditional",
                               "qualifier": qualifier, "query": q, "page": page})
        per_lang_specs[lang] = lang_specs
    for _round in range(max((len(v) for v in per_lang_specs.values()),
                            default=0)):
        for lang in langs:
            _vals = per_lang_specs.get(lang) or []
            if _round < len(_vals):
                specs.append(_vals[_round])

    # 纯离线模式：不发任何网络请求（连缓存也不消费），直接走离线种子。
    if not allow_online:
        _seeds: dict[str, list[dict]] = {}
        for lang in langs:
            _seeds[lang] = _offline(lang, min_stars, max_stars,
                                    per_page)["items"]
        _ordered = _merge_round_robin(_seeds, langs)
        return {"ok": bool(_ordered), "source": "offline_seed",
                "queries": [s["query"] for s in specs],
                "query_specs": specs,
                "new_gen_queries": sum(1 for s in specs
                                       if s["track"] == "new_gen"),
                "items": _ordered[:max(1, limit)],
                "dropped": 0, "dropped_tool": 0, "dropped_unchanged": 0,
                "dropped_dead": 0, "dropped_zombie": 0,
                "meta_cache_hits": 0, "meta_probes": 0, "meta_degraded": 0,
                "cache_hits": 0, "backfilled": 0,
                "cache_backfilled": 0, "seed_backfilled": 0,
                "http_requests": 0, "budget_exhausted": False,
                "error": ""}

    # M399：无 Token（预算 <= 8）时收敛单条 spec 的顺延/翻页次数，
    # 把有限配额留给"还没轮到"的语言。
    tight = budget <= 8
    alt_attempts = 1 if tight else 2
    fallback_attempts = 1 if tight else 5
    max_extra = 1 if tight else 2

    def _candidate_count() -> int:
        seen: set[str] = set()
        for vals in buckets.values():
            for it in vals:
                slug = it.get("slug")
                if slug and slug not in excluded:
                    seen.add(slug)
        return len(seen)

    def _rate_limited() -> bool:
        return any("403" in e or "429" in e or "rate" in e.lower()
                   for e in errors)

    rate_limited = False
    for spec in specs:
        if rate_limited:
            break
        queries.append(spec["query"])
        page = int(spec.get("page") or 1)
        ok, data, err = _fetch(search_url(spec["query"], page, per_page))
        if not ok or not isinstance(data, dict):
            if err == BUDGET_EXHAUSTED:
                # M399：预算耗尽不是告警；继续下一个 spec，仍可能命中缓存。
                continue
            errors.append(f"{spec['language']}: {err}")
            if _is_rate_limit(err):
                rate_limited = True
                break
            continue
        # 新生代词太窄/当天该词没结果时，顺延词表；无 Token 只试 1 次。
        if (spec["track"] == "new_gen"
                and int(data.get("total_count") or 0) == 0):
            kws = NEW_GEN_KEYWORDS.get(spec["language"], ())
            if kws and spec["qualifier"] in kws:
                start = kws.index(spec["qualifier"])
                for step in range(1, 1 + alt_attempts):
                    if rate_limited or budget_exhausted:
                        break
                    alt_kw = kws[(start + step) % len(kws)]
                    alt_q = search_query(
                        spec["language"], NEW_GEN_STARS[0], NEW_GEN_STARS[1],
                        NEW_GEN_PUSHED_SINCE, limit, alt_kw,
                        created_since=NEW_GEN_CREATED_SINCE,
                        star_range=NEW_GEN_STARS)
                    ok2, data2, err2 = _fetch(search_url(alt_q, 1, per_page))
                    if err2 == BUDGET_EXHAUSTED:
                        break
                    if not ok2 and _is_rate_limit(err2):
                        rate_limited = True
                        break
                    if (ok2 and isinstance(data2, dict)
                            and int(data2.get("total_count") or 0) > 0):
                        data = data2
                        spec["query"] = alt_q
                        spec["qualifier"] = alt_kw
                        spec["fallback"] = True
                        queries.append(alt_q)
                        break
        # M339：框架+业务词全干时，退到**单业务系统词**（admin/cms/erp/...），
        # 绝不再裸搜框架名；用 created:>2024-01-01 + stars:60..5000 保持新锐。
        if (not rate_limited and not budget_exhausted
                and spec["track"] == "new_gen"
                and int(data.get("total_count") or 0) == 0):
            words = NEW_GEN_FALLBACK_WORDS
            start = day_index % len(words)
            for step in range(min(fallback_attempts, len(words))):
                if rate_limited or budget_exhausted:
                    break
                word = words[(start + step) % len(words)]
                alt_q = search_query(
                    spec["language"], NEW_GEN_FALLBACK_STARS[0],
                    NEW_GEN_FALLBACK_STARS[1], NEW_GEN_PUSHED_SINCE, limit,
                    word, created_since=NEW_GEN_FALLBACK_CREATED_SINCE,
                    star_range=NEW_GEN_FALLBACK_STARS)
                ok3, data3, err3 = _fetch(search_url(alt_q, 1, per_page))
                if err3 == BUDGET_EXHAUSTED:
                    break
                if not ok3 and _is_rate_limit(err3):
                    rate_limited = True
                    break
                if (ok3 and isinstance(data3, dict)
                        and int(data3.get("total_count") or 0) > 0):
                    data = data3
                    spec["query"] = alt_q
                    spec["qualifier"] = word
                    spec["fallback"] = "business_word"
                    queries.append(alt_q)
                    break
        # M444：page>1 可能因总匹配数不足而返回空 items（total_count>0），
        # 此时必须回退第 1 页，不能只看 total_count。
        if (page > 1 and not (data.get("items") or [])
                and not rate_limited):
            ok, data, err = _fetch(search_url(spec["query"], 1, per_page))
            if not ok or not isinstance(data, dict):
                if err == BUDGET_EXHAUSTED:
                    continue
                errors.append(f"{spec['language']}: {err}")
                if _is_rate_limit(err):
                    rate_limited = True
                    break
                continue
            spec["page_used"] = 1
        else:
            spec.setdefault("page_used", page)
        online_ok += 1
        parsed, drop, drop_tool = _parse_search(
            data, spec["language"], counters=_search_counters)
        if excluded:
            parsed = [x for x in parsed if x.get("slug") not in excluded]
        # M388：已扫仓若远端 pushed_at 不晚于上次扫描时刻，说明自那以后
        # 没有任何新 push —— 侦察阶段直接排除，不克隆、不占名额。
        if scanned_at:
            _before = len(parsed)
            parsed = [x for x in parsed
                      if not _pushed_before(x, scanned_at)]
            dropped_unchanged += _before - len(parsed)
        # M346：当前页剔除冷却仓后不足 2 个，且还有下一页时，顺延 page+1/+2。
        # M399：无 Token 时最多多翻 1 页，避免一条 spec 把配额吃光。
        try:
            total_count = int(data.get("total_count") or 0)
        except (TypeError, ValueError):
            total_count = 0
        extra = 0
        while ((excluded or scanned_at) and len(parsed) < 2
               and extra < max_extra
               and total_count > (page + extra) * per_page
               and not rate_limited and not budget_exhausted):
            nxt = page + extra + 1
            okp, datap, errp = _fetch(search_url(spec["query"], nxt, per_page))
            if not okp or not isinstance(datap, dict):
                if errp == BUDGET_EXHAUSTED:
                    break
                errors.append(f"{spec['language']}: {errp}")
                if _is_rate_limit(errp):
                    rate_limited = True
                break
            more, d2, t2 = _parse_search(
                datap, spec["language"], counters=_search_counters)
            if excluded:
                more = [x for x in more if x.get("slug") not in excluded]
            # M444：翻页结果同样要排除未变老仓（pushed_at <= scanned_at）。
            if scanned_at:
                _b2 = len(more)
                more = [x for x in more if not _pushed_before(x, scanned_at)]
                dropped_unchanged += _b2 - len(more)
            parsed += more
            dropped += d2
            dropped_tool += t2
            spec["page_used"] = nxt
            spec["cooldown_pages"] = extra + 1
            extra += 1
        buckets[spec["language"]] += parsed
        dropped += drop
        dropped_tool += drop_tool
        # M399：凑够 limit 且每个语言都有货就提前收手，节省搜索配额。
        if (not rate_limited
                and _candidate_count() >= max(1, int(limit))
                and all(buckets.get(lang) for lang in langs)):
            break

    # M380/M403：有效候选不足 limit 时，用下一组轮换词补拉。
    # 背景：`--limit 8 --min-stars 300` 实测只回 3 个候选，供给不足会让
    # daily-hunt 的实扫名额空转。M403 把固定 2 轮升级为预算驱动的 8 轮：
    # 顺延查询若命中缓存（0 次 HTTP）且候选全被 excluded/scanned_at 滤空，
    # 循环会继续跨过已扫轮次，直到翻到当天未查过的词、用剩余预算抓新候选。
    max_extra_rounds = 8
    extra_rounds = 0

    def _topup_one(lang: str, track: str, q: str, qualifier: str,
                   page: int = 1) -> str:
        """M403：执行一条顺延查询；返回 ok / err / stop。"""
        nonlocal dropped, dropped_tool, rate_limited, budget_exhausted
        nonlocal online_ok, dropped_unchanged
        queries.append(q)
        specs.append({"language": lang, "track": track,
                      "qualifier": qualifier, "query": q, "page": page,
                      "topup_round": extra_rounds})
        ok, data, err = _fetch(search_url(q, page, per_page))
        if not ok or not isinstance(data, dict):
            if err == BUDGET_EXHAUSTED:
                budget_exhausted = True
                return "stop"
            errors.append(f"{lang}: {err}")
            if _is_rate_limit(err):
                rate_limited = True
                return "stop"
            return "err"
        online_ok += 1
        parsed, drop, drop_tool = _parse_search(
            data, lang, counters=_search_counters)
        if excluded:
            parsed = [x for x in parsed if x.get("slug") not in excluded]
        if scanned_at:
            _b = len(parsed)
            parsed = [x for x in parsed
                      if not _pushed_before(x, scanned_at)]
            dropped_unchanged += _b - len(parsed)
        # M444：page=1 过滤后不足 2 个且总匹配数仍超过一页时，按需补抓
        # page=2（而不是无条件 page=2 拿空 items）。
        if (page == 1 and len(parsed) < 2
                and int(data.get("total_count") or 0) > per_page
                and not rate_limited and not budget_exhausted):
            ok2, data2, err2 = _fetch(search_url(q, 2, per_page))
            if ok2 and isinstance(data2, dict):
                online_ok += 1
                more2, d3, t3 = _parse_search(
                    data2, lang, counters=_search_counters)
                if excluded:
                    more2 = [x for x in more2
                             if x.get("slug") not in excluded]
                if scanned_at:
                    _b3 = len(more2)
                    more2 = [x for x in more2
                             if not _pushed_before(x, scanned_at)]
                    dropped_unchanged += _b3 - len(more2)
                parsed += more2
                dropped += d3
                dropped_tool += t3
                if more2:
                    specs[-1]["page_used"] = 2
            elif err2 == BUDGET_EXHAUSTED:
                budget_exhausted = True
        buckets[lang] += parsed
        dropped += drop
        dropped_tool += drop_tool
        return "ok"

    # M419：limit>=6 时多备 2 个候选缓冲，防止个别候选克隆后因
    # ZERO_ENTRY_LIB / low_units 跳过导致实扫名额空转；limit<6 的小样本
    # 单测行为保持不变。
    buffer_limit = max(1, int(limit)) + (2 if int(limit) >= 6 else 0)

    while (allow_online and extra_rounds < max_extra_rounds
           and not rate_limited and not budget_exhausted
           and _candidate_count() < buffer_limit
           and not _rate_limited()):
        extra_rounds += 1
        _stop = False
        for lang in langs:
            # ① 新生代下一顺位词（跨过当天主查询用掉的 ng 个词）。
            kws = NEW_GEN_KEYWORDS.get(lang) or ()
            ng = new_gen_terms if kws else 0
            if kws:
                keyword = kws[(day_index * max(1, ng) + ng
                               + extra_rounds - 1) % len(kws)]
                q = search_query(
                    lang, NEW_GEN_STARS[0], NEW_GEN_STARS[1],
                    NEW_GEN_PUSHED_SINCE, limit, keyword,
                    created_since=NEW_GEN_CREATED_SINCE,
                    star_range=NEW_GEN_STARS)
                # M444：始终先抓第 1 页，由 _topup_one 内部按需补 page=2。
                if _topup_one(lang, "new_gen", q, keyword,
                              page=1) == "stop":
                    _stop = True
                    break
            # ② 传统轨下一顺位词（跨过当天主查询用掉的 traditional_terms 个）。
            offset = (day_index * max(1, traditional_terms)
                      + traditional_terms + extra_rounds - 1)
            qualifier = next_qualifier(lang, offset)
            bucket = TRADITIONAL_STAR_BUCKETS[
                offset % len(TRADITIONAL_STAR_BUCKETS)]
            star_range = _bounded_star_range(min_stars, max_stars, bucket)
            q = search_query(lang, min_stars, max_stars, since, limit,
                             qualifier, star_range=star_range)
            if _topup_one(lang, "traditional", q, qualifier) == "stop":
                _stop = True
                break
        if _stop or _candidate_count() >= buffer_limit:
            break

    # ---------------- M499/M500：元数据回填 + 僵尸排除 ----------------
    # 单个候选最多 2 次探测（SECURITY.md 首页 404 时才查 .github 变体），
    # 单轮最多探 6 个候选，剩余额度用尽即降级 —— 绝不挤占搜索配额。
    META_PROBE_MAX_PER_ROUND = 6

    def _enrich_meta(do_probe: bool = True) -> None:
        nonlocal http_requests, meta_cache_hits, meta_probes, meta_degraded
        flat: list[dict] = []
        for vals in buckets.values():
            flat.extend(vals)
        # 先按"没有元数据时的就绪分"排，优先给最可能进前列的候选探测。
        flat.sort(key=closure_readiness, reverse=True)
        probed = 0
        for it in flat:
            slug = str(it.get("slug") or "")
            if not slug:
                continue
            cached = read_meta(slug, meta_dir=meta_root)
            if cached is not None:
                meta_cache_hits += 1
                apply_meta_to_item(it, cached)
                now = time.time()
                sec_known = (now - float(cached.get("security_checked_at")
                                         or 0) <= META_CACHE_TTL)
                ghsa_known = (now - float(cached.get("ghsa_checked_at")
                                          or 0) <= META_CACHE_TTL)
                if sec_known and ghsa_known:
                    continue
            if not do_probe:
                continue
            left = int(budget) - int(http_requests)
            if left < 1:
                meta_degraded += 1
                continue
            if probed >= META_PROBE_MAX_PER_ROUND:
                meta_degraded += 1
                continue
            res = probe_meta(slug, meta_dir=meta_root,
                             allow_online=allow_online, budget_left=left)
            probed += 1
            used = int(res.get("requests") or 0)
            if used:
                http_requests += used
                meta_probes += used
            else:
                meta_degraded += 1
            apply_meta_to_item(it, res.get("data") or {})

    def _drop_zombies() -> None:
        nonlocal dropped_zombie
        for lang in list(buckets):
            kept: list[dict] = []
            for it in buckets[lang]:
                if is_zombie_target(it, today):
                    dropped_zombie += 1
                    continue
                kept.append(it)
            buckets[lang] = kept

    _enrich_meta(do_probe=True)
    _drop_zombies()

    # M396/M400：两级回填。
    # 第一级（缓存池）：只要主循环结束时候选不足 limit 就**无条件**启用 ——
    #   403/429、预算耗尽、以及 pass2 那种"缓存全命中但当页候选被冷却/未变
    #   清空"的轮次都算。缓存池只消费已经抓到的页面，所以星标下限放宽到
    #   CACHE_POOL_MIN_STARS（80），不再被在线 min_stars=300 误杀。
    # 第二级（离线种子）：只在线彻底没货（0 个真实候选）且确实撞了限流/
    #   预算/全失败时兜底，避免有 1 个真实候选时混入老种子。
    forced_source = ""
    if rate_limited and _candidate_count() == 0:
        # M393：0 在线候选也要显式标注来源，但不再早退 —— 统一走回填，
        # 让 cache_hits / backfilled 在报告里可解释。
        forced_source = "github_search_rate_limited"

    def _iter_round_robin(pool: dict[str, list[dict]]):
        lists = [pool.get(lang) or [] for lang in langs]
        i = 0
        while any(i < len(v) for v in lists):
            for lang_idx, vals in enumerate(lists):
                if i < len(vals):
                    yield langs[lang_idx], vals[i]
            i += 1

    def _fill(pool: dict[str, list[dict]], needed: int,
              seen: set[str], *, min_s: int = min_stars,
              max_s: int = max_stars) -> int:
        """把池里的有效候选按语言轮转补进 buckets，返回实际补入数。

        M400：星标范围由调用方分层给 —— 缓存池放宽到 80 星起，离线种子
        放宽上限到 100000，避免 `_fill` 用同一把在线尺子把池子滤空。
        """
        added = 0
        for lang, it in _iter_round_robin(pool):
            if added >= needed:
                break
            slug = str(it.get("slug") or "")
            if not slug or slug in seen or slug in excluded:
                continue
            try:
                stars = int(it.get("stars") or 0)
            except (TypeError, ValueError):
                stars = 0
            if not (min_s <= stars <= max_s):
                continue
            if scanned_at and _pushed_before(it, scanned_at):
                continue
            seen.add(slug)
            buckets.setdefault(lang, []).append(it)
            added += 1
        return added

    new_gen_queries = sum(1 for s in specs if s["track"] == "new_gen")

    ordered = _merge_round_robin(buckets, langs)
    if len(ordered) < max(1, int(limit)):
        needed = max(1, int(limit)) - len(ordered)
        seen = {str(x.get("slug") or "") for x in ordered}

        # ① 缓存页：按 ts 从新到旧，每页只解析一次（语言取自缓存 URL）。
        cached_pages: list[tuple[float, dict, str]] = []
        try:
            for p in cache_root.glob("*.json"):
                try:
                    payload = json.loads(p.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not (isinstance(payload, dict)
                        and isinstance(payload.get("data"), dict)):
                    continue
                try:
                    ts = float(payload.get("ts") or 0)
                except (TypeError, ValueError):
                    ts = 0.0
                url = str(payload.get("url") or "")
                _m = _LANG_IN_URL_RE.search(urllib.parse.unquote(url))
                cached_pages.append(
                    (ts, payload["data"], _m.group(1).lower() if _m else ""))
        except OSError:
            cached_pages = []
        cached_pages.sort(key=lambda x: x[0], reverse=True)

        lang_set = {str(x).lower() for x in langs}
        cache_pool: dict[str, list[dict]] = {lang: [] for lang in langs}
        pool_seen: set[str] = set()
        for _ts, data, page_lang in cached_pages:
            parsed, _, _ = _parse_search(data, page_lang)
            for x in parsed:
                slug = str(x.get("slug") or "")
                if not slug or slug in pool_seen:
                    continue
                item_lang = str(x.get("language") or page_lang
                                or "").strip().lower()
                if item_lang not in lang_set:
                    continue
                pool_seen.add(slug)
                cache_pool.setdefault(item_lang, []).append(x)
        _cache_added = _fill(cache_pool, needed, seen,
                             min_s=min(int(min_stars), NEW_GEN_STARS[0],
                                       CACHE_POOL_MIN_STARS),
                             max_s=max_stars)
        cache_backfilled += _cache_added
        needed -= _cache_added
        ordered = _merge_round_robin(buckets, langs)

        # ② 离线种子：仅当在线彻底没货（0 个真实候选）且确实撞了限流/
        # 预算/全部请求失败时兜底。
        if (needed > 0 and not ordered
                and (rate_limited or _rate_limited() or budget_exhausted
                     or online_ok == 0)):
            seed_pool: dict[str, list[dict]] = {}
            for lang in langs:
                # M400：种子池本身就要按放宽后的上限取，否则 >max_stars
                # 的大仓在进 `_fill` 之前就被 `_offline` 滤掉了。
                seed_pool[lang] = [
                    x for x in _offline(lang, min_stars,
                                        max(max_stars, 100000),
                                        per_page)["items"]
                    if x.get("slug") not in excluded]
            seed_backfilled += _fill(seed_pool, needed, seen,
                                     min_s=min_stars,
                                     max_s=max(max_stars, 100000))
            ordered = _merge_round_robin(buckets, langs)

        # 回填分支内才截断；正常路径仍不硬截断（M293：纯库仓不占名额）。
        if backfilled and len(ordered) > max(1, int(limit)):
            ordered = ordered[:max(1, int(limit))]

    # 回填进来的候选也要带上缓存元数据（只读缓存，不再花预算），并重排；
    # 这样本轮新补的仓不会因为"没有 meta"排到有 SECURITY.md 的仓前面。
    _enrich_meta(do_probe=False)
    _drop_zombies()
    ordered = _merge_round_robin(buckets, langs)
    dropped_dead = int(_search_counters.get("dropped_dead") or 0)

    # M405：来源精确归因。`backfilled` 是两级之和，source 细分到
    # 「全种子 / 搜索+种子混合 / 纯搜索」，报告侧据此渲染分账披露行。
    backfilled = cache_backfilled + seed_backfilled
    source = "github_search"
    if forced_source:
        source = forced_source
    elif seed_backfilled > 0 and len(ordered) == seed_backfilled:
        source = "offline_seed_backfill"
    elif seed_backfilled > 0:
        source = "github_search+seed_backfill"
    elif online_ok == 0:
        source = "offline_seed"
    return {"ok": bool(ordered), "source": source,
            "queries": queries, "query_specs": specs,
            "new_gen_queries": new_gen_queries,
            "items": ordered,
            "dropped": dropped, "dropped_tool": dropped_tool,
            "dropped_unchanged": dropped_unchanged,
            "dropped_dead": dropped_dead, "dropped_zombie": dropped_zombie,
            "meta_cache_hits": meta_cache_hits, "meta_probes": meta_probes,
            "meta_degraded": meta_degraded,
            "cache_hits": cache_hits, "backfilled": backfilled,
            "cache_backfilled": cache_backfilled,
            "seed_backfilled": seed_backfilled,
            "http_requests": http_requests,
            "budget_exhausted": budget_exhausted,
            "error": "; ".join(errors)[:400]}


# ---------------- M522：周度 GHSA 靶向选仓 ----------------
#
# 每日巡猎是"追新提交"，周度这条轨是"追披露"：近 90 天有**已复核 GHSA**
# 的目标生态仓，说明维护者真的走披露流程（比 SECURITY.md 更硬的闭环信号）。
# 选进来后按 closure_readiness 排序，优先做"维护者愿意配合"的仓。
GHSA_ADVISORY_URL = (f"{GH_API}/advisories?type=reviewed"
                     "&per_page={per_page}&page={page}")
GHSA_ECOSYSTEM_LANG = {"maven": "java", "gradle": "java", "pip": "python"}
# Solidity 在 GHSA 里没有独立 ecosystem，npm 包装的 solc/hardhat 工具链
# 用包名特征识别（只认明确指向 Solidity 工具链的词，不误吃普通 web3 库）。
SOLIDITY_NPM_RE = re.compile(
    r"solidity|solc|hardhat|foundry|truffle|openzeppelin|ethers|web3", re.I)
SEVERITY_RANK = {"critical": 4, "high": 3, "moderate": 2, "low": 1}


def _advisory_slug(adv: dict) -> str:
    """从 `source_code_location` / references 里取 `owner/repo`。"""
    candidates = [str(adv.get("source_code_location") or "")]
    for ref in adv.get("references") or []:
        if isinstance(ref, dict):
            candidates.append(str(ref.get("url") or ""))
        else:
            candidates.append(str(ref))
    for text in candidates:
        m = re.search(r"github\.com/([^/\s]+)/([^/\s#?]+)", text)
        if m:
            return f"{m.group(1)}/{m.group(2).removesuffix('.git')}"
    return ""


def _advisory_languages(adv: dict) -> set[str]:
    langs: set[str] = set()
    for vuln in adv.get("vulnerabilities") or []:
        pkg = (vuln or {}).get("package") or {}
        eco = str(pkg.get("ecosystem") or "").lower()
        name = str(pkg.get("name") or "")
        if eco in GHSA_ECOSYSTEM_LANG:
            langs.add(GHSA_ECOSYSTEM_LANG[eco])
        elif eco == "npm" and SOLIDITY_NPM_RE.search(name):
            langs.add("solidity")
    return langs


def scout_ghsa_targets(*, days: int = 90, per_page: int = 100,
                       max_pages: int = 5,
                       max_http_requests: int | None = None,
                       fetch_fn=None, now: float | None = None,
                       db_path: Path | str | None = None,
                       out: Path | str | None = None,
                       cache_dir: Path | str | None = None) -> dict:
    """近 N 天有已复核 GHSA 的目标生态仓（周度轨，默认 90 天）。

    预算与门禁沿用侦察既有纪律：
      · `NEXUS_NO_NETWORK=1` 时零请求（返回 `network_disabled`）；
      · `max_http_requests` 默认 `_default_http_budget()`，每翻一页扣 1；
      · `fetch_fn(url=…, page=…) -> {"ok", "items", "error"}` 可注入离线夹具。

    过滤（全部确定性，便于单测）：
      · `withdrawn_at` 非空 → 撤稿；
      · `github_reviewed_at` 为空 → 未复核（`type=reviewed` 的兜底校验）；
      · `published_at` 早于窗口 → 超期；
      · `repo_archived` / `archived` 为真 → 归档仓；
      · 生态不在 Java/Python/Solidity → 非目标。
    去重后按 `closure_readiness`（有 GHSA 记 0.4，DB 里已知 SECURITY.md 再
    加 0.6）降序、同分按最近披露降序。
    """
    if os.getenv("NEXUS_NO_NETWORK", "").lower() in {"1", "true", "yes"} \
            and fetch_fn is None:
        return {"ok": False, "source": "ghsa", "items": [],
                "reason": "network_disabled", "dropped": {}, "fetched": 0,
                "http_requests": 0}
    now_ts = float(now if now is not None else time.time())
    since = now_ts - max(1, int(days)) * 86400
    budget = (_default_http_budget() if max_http_requests is None
              else max(0, int(max_http_requests)))
    requests = 0
    fetched = 0
    errors: list[str] = []
    advisories: list[dict] = []
    for page in range(1, max(1, int(max_pages)) + 1):
        if budget <= 0:
            break
        url = GHSA_ADVISORY_URL.format(per_page=int(per_page), page=page)
        if fetch_fn is not None:
            payload = fetch_fn(url=url, page=page)
        else:
            ok, data, why = _get(url)
            payload = {"ok": ok,
                       "items": (data or {}).get("items") if isinstance(
                           data, dict) else (data if isinstance(data, list)
                                             else []),
                       "error": why}
        requests += 1
        budget -= 1
        if not payload.get("ok"):
            errors.append(str(payload.get("error") or "fetch_failed"))
            break
        items = payload.get("items") or []
        fetched += len(items)
        advisories.extend(x for x in items if isinstance(x, dict))
        if len(items) < int(per_page):
            break

    dropped = {"withdrawn": 0, "unreviewed": 0, "stale": 0, "archived": 0,
               "ecosystem": 0, "no_repo": 0}
    by_slug: dict[str, dict] = {}
    for adv in advisories:
        if str(adv.get("withdrawn_at") or "").strip():
            dropped["withdrawn"] += 1
            continue
        if not str(adv.get("github_reviewed_at")
                   or adv.get("reviewed_at") or "").strip():
            dropped["unreviewed"] += 1
            continue
        published = _ts_epoch(str(adv.get("published_at") or ""))
        if published is None or published < since:
            dropped["stale"] += 1
            continue
        if adv.get("repo_archived") or adv.get("archived"):
            dropped["archived"] += 1
            continue
        langs = _advisory_languages(adv)
        if not langs:
            dropped["ecosystem"] += 1
            continue
        slug = _advisory_slug(adv)
        if not slug:
            dropped["no_repo"] += 1
            continue
        item = by_slug.setdefault(slug, {
            "slug": slug, "languages": set(), "ghsa_ids": [],
            "latest_published_at": "", "latest_ts": 0.0,
            "severity": "", "ghsa_count": 0})
        item["languages"] |= langs
        item["ghsa_count"] += 1
        ghsa_id = str(adv.get("ghsa_id") or "")
        if ghsa_id:
            item["ghsa_ids"].append(ghsa_id)
        if published >= item["latest_ts"]:
            item["latest_ts"] = published
            item["latest_published_at"] = str(adv.get("published_at") or "")
            item["severity"] = str(adv.get("severity") or "").lower()

    # 读 DB 里已知的 SECURITY.md 状态 → 更准的 closure_readiness。
    readiness_known: dict[str, float] = {}
    if db_path is not None and Path(db_path).is_file():
        try:
            import sqlite3
            conn = sqlite3.connect(str(db_path))
            try:
                for slug, readiness in conn.execute(
                        "SELECT slug, closure_readiness FROM targets"):
                    readiness_known[str(slug)] = float(readiness or 0.0)
            finally:
                conn.close()
        except Exception:                                     # noqa: BLE001
            readiness_known = {}
    targets = []
    for slug, item in by_slug.items():
        readiness = readiness_known.get(slug)
        if readiness is None:
            from core.context.state_store import closure_readiness
            readiness = closure_readiness(None, True)          # GHSA = 0.4
        targets.append({
            "slug": slug,
            "languages": sorted(item["languages"]),
            "ghsa_count": item["ghsa_count"],
            "ghsa_ids": item["ghsa_ids"][:10],
            "latest_published_at": item["latest_published_at"],
            "severity": item["severity"],
            "closure_readiness": round(float(readiness), 2),
            "_ts": item["latest_ts"],
        })
    targets.sort(key=lambda x: (-x["closure_readiness"], -x["_ts"], x["slug"]))
    for item in targets:
        item.pop("_ts", None)

    written = False
    if out is not None:
        try:
            out_path = Path(out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(
                {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                 "window_days": int(days), "targets": targets},
                ensure_ascii=False, indent=2), encoding="utf-8")
            written = True
        except OSError as e:
            errors.append(f"write_out_failed: {type(e).__name__}: {e}"[:200])
    if out is None:
        try:
            default_out = _meta_dir(cache_dir) / "ghsa_targets.json"
            default_out.parent.mkdir(parents=True, exist_ok=True)
            default_out.write_text(json.dumps(
                {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                 "window_days": int(days), "targets": targets},
                ensure_ascii=False, indent=2), encoding="utf-8")
            written = True
        except OSError:
            written = False

    db_written = 0
    if db_path is not None and targets:
        try:
            from core.context import state_store
            conn = state_store.connect(db_path)
            try:
                for item in targets:
                    state_store.upsert_target(
                        conn, item["slug"], has_published_ghsa=True)
                conn.commit()
            finally:
                conn.close()
            db_written = len(targets)
        except Exception as e:                                # noqa: BLE001
            errors.append(f"db_write_failed: {type(e).__name__}: {e}"[:200])

    return {"ok": bool(targets), "source": "ghsa", "items": targets,
            "targets": targets, "fetched": fetched,
            "http_requests": requests, "window_days": int(days),
            "dropped": dropped, "out_written": written,
            "db_written": db_written, "error": "; ".join(errors)[:400]}
