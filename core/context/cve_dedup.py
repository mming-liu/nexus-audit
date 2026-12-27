"""M268：CVE / GHSA / Issue 自动查重（保守四态）。

状态：
  ZERO_RECORD_FRESH        四个来源都实际查过且 0 命中
  DUPLICATE_CVE            命中 NVD / 本地 CVE 种子
  DUPLICATE_ISSUE_OR_GHSA  命中 GitHub Issue / GHSA
  PATCHED_UPSTREAM         上游 HEAD 已修复（由 upstream_sync 判定）
  UNKNOWN                  任一来源未查/失败/限流；绝不降级成 FRESH

设计原则：**查不到 ≠ 没人报过**。只有所有来源都成功返回 0，才允许
ZERO_RECORD_FRESH；否则一律 UNKNOWN，并在 coverage 里写清楚谁没查。
"""
from __future__ import annotations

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

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "config" / "known_public_cves.json"
CACHE = ROOT / ".cache" / "cve_dedup"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CIRCL_API = "https://cve.circl.lu/api/search"
# CIRCL 固定 10 条/页；历史 CVE 会被新号挤到后续页（M323）。
CIRCL_MAX_PAGES = 3
GH_API = "https://api.github.com"

STATUS_FRESH = "ZERO_RECORD_FRESH"
STATUS_CVE = "DUPLICATE_CVE"
STATUS_ISSUE = "DUPLICATE_ISSUE_OR_GHSA"
STATUS_PATCHED = "PATCHED_UPSTREAM"
STATUS_STALE = "STALE_REPO"
STATUS_UNKNOWN = "UNKNOWN"
ALL_STATUSES = (STATUS_FRESH, STATUS_CVE, STATUS_ISSUE, STATUS_PATCHED,
                STATUS_STALE, STATUS_UNKNOWN)

_LAST_CALL = 0.0
_CACHE_TTL = 24 * 3600
# M294 性能：NVD 在部分网络被 TLS 阻断，每次白等 10s+；连续失败两次即熔断。
# 仓库级结果（CIRCL / advisories）在同一进程内只查一次，避免每根因重复请求。
_NVD_FAILS = 0
_REPO_MEMO: dict[tuple[str, str], dict] = {}


# M314：二开仓基座包名 → 上游主仓。芋道/若依/Jeecg 系二开仓的洞常常是
# 上游基座先公开过的；只按二开仓名查重会把上游旧洞当成"首杀"。
UPSTREAM_BASES: dict[str, tuple[str, ...]] = {
    "cn.iocoder.yudao": ("YunaiV/ruoyi-vue-pro", "yudao"),
    "org.jeecg": ("jeecgboot/JeecgBoot", "jeecg"),
    "com.ruoyi": ("yangzongzhuan/RuoYi", "ruoyi"),
    "com.baomidou": ("baomidou/mybatis-plus", "mybatis-plus"),
}
_UPSTREAM_PKG_RE = re.compile(
    r"package\s+(cn\.iocoder\.yudao|org\.jeecg|com\.ruoyi|com\.baomidou)\b")


def detect_upstream_aliases(repo_root: str | Path | None,
                            max_files: int = 400) -> list[str]:
    """扫源码里的基座包名，返回上游主仓别名（M314）。"""
    if not repo_root:
        return []
    root = Path(repo_root)
    if not root.exists():
        return []
    seen: set[str] = set()
    aliases: list[str] = []
    scanned = 0
    for p in root.rglob("*.java"):
        if any(part in (".git", "target", "build", "node_modules")
               for part in p.parts):
            continue
        scanned += 1
        if scanned > max_files:
            break
        try:
            head = p.read_text(encoding="utf-8", errors="replace")[:4000]
        except OSError:
            continue
        m = _UPSTREAM_PKG_RE.search(head)
        if not m:
            continue
        base = m.group(1)
        if base in seen:
            continue
        seen.add(base)
        aliases.extend(UPSTREAM_BASES.get(base, ()))
    # 包名被二开方改掉时（LZ-litchi 用 com.lz、yshop 用 co.yixiang），
    # 退到 pom.xml 的 artifactId / parent 里找基座指纹。
    for pom in list(root.rglob("pom.xml"))[:20]:
        try:
            text = pom.read_text(encoding="utf-8", errors="replace")[:8000].lower()
        except OSError:
            continue
        for token, repos in (("yudao", ("YunaiV/ruoyi-vue-pro", "yudao")),
                             ("ruoyi", ("yangzongzhuan/RuoYi", "ruoyi")),
                             ("jeecg", ("jeecgboot/JeecgBoot", "jeecg"))):
            if f"<artifactId>{token}" in text or f">{token}-" in text:
                aliases.extend(repos)
    return list(dict.fromkeys(a for a in aliases if a))


def load_signatures(path: Path = CONFIG) -> list[dict]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    return data.get("signatures") or []


def _cache_path(slug: str, category: str, unit: str) -> Path:
    key = f"{slug}|{category}|{unit}".lower()
    return CACHE / (hashlib.sha256(key.encode()).hexdigest()[:24] + ".json")


def _cache_get(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        rec = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    if time.time() - float(rec.get("_cached_at") or 0) > _CACHE_TTL:
        return None
    rec.pop("_cached_at", None)
    return rec


def _cache_put(path: Path, rec: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(rec)
    payload["_cached_at"] = time.time()
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                    encoding="utf-8")


def _throttle(seconds: float = 0.7) -> None:
    global _LAST_CALL
    delta = time.time() - _LAST_CALL
    if delta < seconds:
        time.sleep(seconds - delta)
    _LAST_CALL = time.time()


def _get_json(url: str, headers: dict | None = None,
              timeout: float = 20.0) -> tuple[bool, dict | list | None, str]:
    if os.getenv("NEXUS_NO_NETWORK", "").lower() in {"1", "true", "yes"}:
        return False, None, "network_disabled"
    if httpx is None:
        return False, None, "httpx_missing"
    _throttle()
    try:
        with httpx.Client(timeout=timeout) as c:
            r = c.get(url, headers=headers or {})
        if r.status_code in (429, 403):
            return False, None, f"rate_limited_http_{r.status_code}"
        if r.status_code != 200:
            return False, None, f"http_{r.status_code}"
        return True, r.json(), ""
    except Exception as e:                                    # noqa: BLE001
        return False, None, f"{type(e).__name__}: {e}"[:200]


def _local_match(slug: str, aliases: list[str], category: str,
                 unit: str) -> list[dict]:
    out: list[dict] = []
    for sig in load_signatures():
        repo = str(sig.get("repo") or "")
        repo_aliases = {repo.lower(), str(sig.get("repo", "")).lower()}
        repo_aliases |= {str(a).lower() for a in (sig.get("aliases") or [])}
        if slug.lower() not in repo_aliases and not any(
                a.lower() in repo_aliases for a in aliases):
            continue
        cat = str(sig.get("category") or "")
        uni = str(sig.get("unit") or "")
        if cat and category and cat.lower() != category.lower():
            continue
        if uni and unit:
            # 精确到方法名：CVE 修的是 getFollowUpRecord，不能连坐
            # 同文件的 getFollowUpRecordPage（后者仍是未修复入口）。
            norm = lambda s: s.split("#")[0].strip().lower()
            if norm(uni) != norm(unit):
                # M349：seed 的 unit 只写类名（CVE 描述只点名整类）时，
                # 允许匹配该类的任意方法；单方法 seed 仍精确匹配。
                if ("." in uni or not norm(unit).startswith(norm(uni) + ".")):
                    continue
        out.append(sig)
    return out


def query_nvd(keyword: str) -> dict:
    global _NVD_FAILS
    q = urllib.parse.quote(keyword)
    url = f"{NVD_API}?keywordSearch={q}&resultsPerPage=5"
    if _NVD_FAILS >= 2:
        return {"ok": False, "total": 0, "ids": [], "url": url,
                "error": "nvd_circuit_open"}
    # M368：NVD 对无 Key IP 极易 403/429；有 NVD_API_KEY 时附 apiKey 头。
    headers = {}
    _key = (os.getenv("NVD_API_KEY") or "").strip()
    if _key:
        headers["apiKey"] = _key
    ok, data, err = _get_json(url, headers=headers or None, timeout=8.0)
    if not ok or not isinstance(data, dict):
        _NVD_FAILS += 1
        return {"ok": False, "total": 0, "ids": [], "url": url, "error": err}
    _NVD_FAILS = 0
    vulns = data.get("vulnerabilities") or []
    ids = [v.get("cve", {}).get("id") for v in vulns
           if isinstance(v, dict) and v.get("cve", {}).get("id")]
    return {"ok": True, "total": int(data.get("totalResults") or len(ids)),
            "ids": ids[:5], "url": url, "error": ""}


# M359：判 FRESH 前的 NVD 单独重试。NVD 在部分网络被 TLS 阻断，
# 逐候选重试会把 8s 超时乘上候选数；每进程最多补查 3 次，
# 用尽后直接返回失败（调用方把该候选压进 B 板）。
_NVD_RETRY_BUDGET = 3
_NVD_RETRIES_LEFT = _NVD_RETRY_BUDGET


def _query_nvd_retry(keyword: str) -> dict:
    """熔断状态下对**单个候选**强制补查一次 NVD（M359）。

    只用于"本来就要判 ZERO_RECORD_FRESH"的极少数候选：不能凭 CIRCL
    0 命中就宣称 NVD 查过。重试失败后恢复熔断，避免逐条撞 8s 超时。
    """
    global _NVD_FAILS, _NVD_RETRIES_LEFT
    if _NVD_RETRIES_LEFT <= 0:
        return {"ok": False, "total": 0, "ids": [], "url": "",
                "error": "nvd_retry_budget_exhausted"}
    _NVD_RETRIES_LEFT -= 1
    saved = _NVD_FAILS
    _NVD_FAILS = 0
    res = query_nvd(keyword)
    if not res.get("ok"):
        _NVD_FAILS = max(saved, 2)
    return res


def _circl_parse(data: dict) -> tuple[int, list[str], list[dict]]:
    """CIRCL 单页 -> (total_count, 去重 ids, items)。"""
    total = int(data.get("total_count") or 0)
    ids: list[str] = []
    items: list[dict] = []
    results = data.get("results") or {}
    for key in ("nvd", "cvelistv5"):
        for item in results.get(key) or []:
            if not (isinstance(item, list) and item):
                continue
            cid = str(item[0]).upper()
            if cid in ids:
                continue
            ids.append(cid)
            items.append({"id": cid,
                          "text": json.dumps(item[1],
                                             ensure_ascii=False)[:6000]})
    return total, ids, items


def query_circl(slug: str) -> dict:
    """CIRCL CVE Search（NVD 在此网络被 TLS 阻断时的只读兜底）。

    M323 修两处漏判：
      1) 旧实现只要某 URL 返回 HTTP 200 就 return，哪怕 total_count == 0；
         于是 /owner/repo 的"0 命中"会吞掉 /repo 兜底。现在 0 结果必须
         continue 到下一个 URL。
      2) CIRCL 固定 10 条/页，旧实现只读第 1 页。x-springboot 的
         CVE-2025-6731 已被 2026 年的新 CVE 挤到第 2 页，只翻首页必然漏。
         现在按 total_count 翻页（最多 CIRCL_MAX_PAGES 页）。
    """
    memo_key = ("circl", slug)
    if memo_key in _REPO_MEMO:
        return _REPO_MEMO[memo_key]
    parts = [p for p in slug.split("/") if p]
    urls = []
    if len(parts) == 2:
        urls.append(f"{CIRCL_API}/{urllib.parse.quote(parts[0])}/"
                    f"{urllib.parse.quote(parts[1])}")
    if parts:
        urls.append(f"{CIRCL_API}/{urllib.parse.quote(parts[-1])}")
    last_err = ""
    zero: dict | None = None
    for url in urls:
        all_ids: list[str] = []
        all_items: list[dict] = []
        total = 0
        ok_any = False
        page_err = ""
        for page in range(1, CIRCL_MAX_PAGES + 1):
            page_url = url if page == 1 else f"{url}?page={page}"
            ok, data, err = _get_json(page_url)
            if not ok or not isinstance(data, dict):
                page_err = err
                break
            ok_any = True
            total, ids, page_items = _circl_parse(data)
            before = len(all_ids)
            for item in page_items:
                if item["id"] in all_ids:
                    continue
                all_ids.append(item["id"])
                all_items.append(item)
            # 空页 / 本页无新 ID / 已覆盖 total（total 是去重前计数，可能
            # 大于唯一 ID 数，三者任一满足即停，避免死循环）。
            if not ids or len(all_ids) == before or len(all_ids) >= total:
                break
        if not ok_any:
            last_err = page_err
            continue
        res = {"ok": True, "total": total, "ids": all_ids[:5],
               "items": all_items, "url": url,
               "error": "" if not page_err else f"partial: {page_err}"}
        if total > 0 or all_ids or all_items:
            _REPO_MEMO[memo_key] = res
            return res
        if zero is None:
            zero = res
    res = zero or {"ok": False, "total": 0, "ids": [], "items": [],
                   "url": urls[0] if urls else "",
                   "error": last_err or "no_url"}
    _REPO_MEMO[memo_key] = res
    return res


def _issue_item(it: dict, repo: str = "") -> dict:
    """把 GitHub search item 收成 {id, title, text}（M365）。

    旧实现只留 `#num title` 字符串，调用方拿到 total>0 就只能判重复 ——
    没有 title/body 就没法核对"这条 issue 是不是真的在说这个漏洞"。
    """
    title = str(it.get("title") or "")
    body = str(it.get("body") or "")
    num = it.get("number")
    return {
        "id": f"{repo}#{num} {title[:60]}" if repo else f"#{num} {title[:60]}",
        "title": title,
        "text": (title + "\n" + body)[:4000],
    }


def query_github_issues(slug: str, unit: str, category: str) -> dict:
    term = unit or category
    q = urllib.parse.quote(f"repo:{slug} {term}")
    url = f"{GH_API}/search/issues?q={q}&per_page=5"
    ok, data, err = _get_json(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "nexus-audit/1.2"})
    if not ok or not isinstance(data, dict):
        return {"ok": False, "total": 0, "ids": [], "items": [], "url": url,
                "error": err}
    raw = data.get("items") or []
    items = [_issue_item(it) for it in raw]
    return {"ok": True, "total": int(data.get("total_count") or len(items)),
            "ids": [x["id"] for x in items][:5], "items": items,
            "url": url, "error": ""}


def query_github_advisories(slug: str) -> dict:
    memo_key = ("advisories", slug)
    if memo_key in _REPO_MEMO:
        return _REPO_MEMO[memo_key]
    url = f"{GH_API}/repos/{slug}/security-advisories"
    ok, data, err = _get_json(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "nexus-audit/1.2"})
    if not ok:
        # 私有/无权限/未开启 advisories 的仓返回 404；这属于“没查到”，
        # 不等于“没有”，必须保留在 coverage 里。
        res = {"ok": False, "total": 0, "ids": [], "url": url, "error": err}
        _REPO_MEMO[memo_key] = res
        return res
    if not isinstance(data, list):
        res = {"ok": False, "total": 0, "ids": [], "url": url,
               "error": "non_list_response"}
        _REPO_MEMO[memo_key] = res
        return res
    ids = [x.get("ghsa_id") or x.get("cve_id") or "" for x in data
           if isinstance(x, dict)]
    ids = [x for x in ids if x]
    # M290：同时保留每条公告的文本（summary+description），供 dedup 做
    # 方法级匹配——"仓里有公告"不等于"这个端点已被覆盖"。
    items = [{"id": (x.get("ghsa_id") or x.get("cve_id") or ""),
              "text": " ".join(str(x.get(k) or "") for k in
                               ("summary", "description", "details"))}
             for x in data if isinstance(x, dict)]
    res = {"ok": True, "total": len(ids), "ids": ids[:5], "url": url,
           "items": items, "error": ""}
    _REPO_MEMO[memo_key] = res
    return res


def _search_global_issues(term: str) -> dict:
    """单次全网 Issue 搜索（M359 抽出：方法名 / 文件名两种查询共用）。"""
    q = urllib.parse.quote(term)
    url = f"{GH_API}/search/issues?q={q}&per_page=5"
    ok, data, err = _get_json(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "nexus-audit/1.3"})
    if not ok or not isinstance(data, dict):
        return {"ok": False, "total": 0, "ids": [], "items": [], "url": url,
                "error": err}
    items = []
    for it in data.get("items") or []:
        repo_url = str(it.get("repository_url") or "")
        repo = ("/".join(repo_url.rstrip("/").split("/")[-2:])
                if repo_url else "")
        items.append(_issue_item(it, repo=repo))
    return {"ok": True,
            "total": int(data.get("total_count") or len(items)),
            "ids": [x["id"] for x in items][:5], "items": items,
            "url": url, "error": "", "query": term}


def query_github_issues_global(class_name: str, method_name: str,
                                 repo_name: str = "") -> dict:
    """全网跨仓搜索 `"类名" "方法名"`（M314），并支持仓库名兜底（M323）。

    不锁 `repo:{slug}`：仓库改名（yshop-crm → yshop-oa-crm）、白帽把 PoC
    发到独立仓（W000i/vuln、LinYuanyi1/cve-request-poc）时，只有去掉 repo:
    才能搜到。

    M323：公开 CVE 报告常常只写 `"项目名" "方法名"`，不写 Java 控制器类名
    （CVE-2025-6731 只写 X-SpringBoot + uploadApk）。类名查询 0 命中时，
    再用 `"{repo_name}" "{method_name}"` 补一枪。
    """
    if not class_name or not method_name:
        return {"ok": True, "total": 0, "ids": [], "url": "",
                "error": "not_applicable"}
    terms = [f'"{class_name}" "{method_name}"']
    name = (repo_name or "").strip().split("/")[-1]
    if name and name.lower() not in class_name.lower():
        terms.append(f'"{name}" "{method_name}"')
    last_err = ""
    zero: dict | None = None
    for term in terms:
        res = _search_global_issues(term)
        if not res.get("ok"):
            last_err = str(res.get("error") or "")
            continue
        if res["total"] > 0 or res["ids"]:
            return res
        if zero is None:
            zero = res
    if zero is not None:
        # 有一个查询失败就不能宣称"全网已查且 0 命中"。
        if last_err:
            zero = dict(zero, ok=False, error=last_err)
        return zero
    return {"ok": False, "total": 0, "ids": [], "url": "",
            "error": last_err or "no_url"}


def query_github_issues_global_file(repo_name: str, file_stem: str) -> dict:
    """泛化方法名的退化检索：`"<repo_name>" "<file_stem>"`（M359）。

    `get_file` / `get_user` / `download` 这类方法名全网搜等于烧配额，
    旧实现直接 `skipped_generic`；但 file 的 stem 若是非泛化的业务文件名
    （assets / backup / export …），公开报告通常写 `"<项目名>" "<文件名>"`。
    用它补一枪，比"没查"多一层证据。
    """
    name = (repo_name or "").strip().split("/")[-1]
    stem = (file_stem or "").strip()
    if not name or not stem:
        return {"ok": True, "total": 0, "ids": [], "url": "",
                "error": "not_applicable"}
    return _search_global_issues(f'"{name}" "{stem}"')


GLOBAL_ADV_CACHE = CACHE / "_global_advisories.json"
_GLOBAL_ADV_MEMO: dict = {"ok": None, "items": [], "error": ""}


def set_refresh_advisories(enabled: bool = True) -> None:
    """M318：`--refresh-advisories` —— 强制下一轮重新拉全局公告。

    默认 24h 缓存保证挂机巡猎不撞配额；人工复核时用这个开关把
    `.cache/cve_dedup/_global_advisories.json` 与进程内 memo 一起清掉。
    """
    if not enabled:
        return
    _GLOBAL_ADV_MEMO.update(ok=None, items=[], error="")
    try:
        GLOBAL_ADV_CACHE.unlink(missing_ok=True)
    except OSError:
        pass


def _github_token() -> str:
    return (os.getenv("GITHUB_TOKEN") or os.getenv("NEXUS_GITHUB_TOKEN")
            or os.getenv("GH_TOKEN") or "").strip()


def load_global_advisories() -> tuple[bool, list[dict], str]:
    """整轮共用一份全局 advisory 列表（M317）。

    `GET /advisories` 与"当前查哪个方法"无关；旧实现每个单元翻 3 页，
    一个仓 5 个单元就发 15 次重复请求。现在 24h 落盘缓存 + 进程内 memo：
    无 Token 拉 1 页（100 条），有 Token 拉 2 页（200 条）。
    """
    if _GLOBAL_ADV_MEMO["ok"] is not None:
        return (_GLOBAL_ADV_MEMO["ok"], _GLOBAL_ADV_MEMO["items"],
                _GLOBAL_ADV_MEMO["error"])
    if GLOBAL_ADV_CACHE.is_file():
        try:
            rec = json.loads(GLOBAL_ADV_CACHE.read_text(encoding="utf-8"))
            if time.time() - float(rec.get("_cached_at") or 0) <= _CACHE_TTL:
                items = rec.get("items") or []
                _GLOBAL_ADV_MEMO.update(ok=True, items=items, error="")
                return True, items, ""
        except (json.JSONDecodeError, OSError, ValueError):
            pass
    pages = 2 if _github_token() else 1
    items: list[dict] = []
    ok_any = False
    err = ""
    for page in range(1, pages + 1):
        ok, data, e = _get_json(
            f"{GH_API}/advisories?per_page=100&page={page}",
            headers={"Accept": "application/vnd.github+json",
                     "User-Agent": "nexus-audit/1.3"})
        if not ok or not isinstance(data, list):
            err = e or "non_list_response"
            break
        ok_any = True
        items.extend(a for a in data if isinstance(a, dict))
        if len(data) < 100:
            break
    if ok_any:
        GLOBAL_ADV_CACHE.parent.mkdir(parents=True, exist_ok=True)
        GLOBAL_ADV_CACHE.write_text(json.dumps(
            {"_cached_at": time.time(), "items": items},
            ensure_ascii=False), encoding="utf-8")
    _GLOBAL_ADV_MEMO.update(ok=ok_any, items=items, error=err)
    return ok_any, items, err


def query_github_advisories_affects(repo_name: str) -> dict:
    """M323：`GET /advisories?affects={repo_name}` 按包名拉历史 GHSA。

    裸 `/advisories` 只返回最近 100 条全网公告（Linux 内核 / WordPress
    插件），目标仓的历史公告早就被冲掉。affects 由 GitHub 服务端按
    package 过滤，能直接取到该包名下的公告。

    注意：Java 仓大多没有 package ecosystem 元数据，返回空**不代表**
    没公告，所以它只是增量来源，不替代全局列表。
    """
    name = (repo_name or "").strip()
    if not name:
        return {"ok": True, "total": 0, "ids": [], "url": "",
                "items": [], "error": "not_applicable"}
    memo_key = ("advisories_affects", name.lower())
    if memo_key in _REPO_MEMO:
        return _REPO_MEMO[memo_key]
    url = (f"{GH_API}/advisories?affects={urllib.parse.quote(name)}"
           f"&per_page=30")
    ok, data, err = _get_json(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "nexus-audit/1.3"})
    if not ok or not isinstance(data, list):
        res = {"ok": False, "total": 0, "ids": [], "items": [], "url": url,
               "error": err or "non_list_response"}
        _REPO_MEMO[memo_key] = res
        return res
    items = []
    for adv in data:
        if not isinstance(adv, dict):
            continue
        aid = adv.get("cve_id") or adv.get("ghsa_id") or ""
        if not aid:
            continue
        text = " ".join(str(adv.get(k) or "") for k in
                        ("summary", "description", "source_code_location"))
        items.append({"id": aid, "text": text})
    ids = list(dict.fromkeys(x["id"] for x in items))
    res = {"ok": True, "total": len(ids), "ids": ids[:5], "items": items,
           "url": url, "error": ""}
    _REPO_MEMO[memo_key] = res
    return res


def query_github_global_advisories(slug: str, unit: str = "",
                                   file: str = "", pages: int = 0) -> dict:
    """GitHub 全局漏洞库 `GET /advisories` + `?affects=`（M314/M323）。

    `/repos/{slug}/security-advisories` 只返回作者手动发布的公告（国内仓几乎
    永远为空）；真正的 GHSA 在全局库里。全局列表只覆盖最近 100 条，因此
    先按仓库名在 summary/description/source_code_location 里匹配，再用
    `?affects=<包名>` 补拉该包历史公告；两者都过方法名收窄，避免"仓里有
    公告"连坐。
    """
    # 注意：memo 必须带 unit/file —— 同一仓库不同方法命中不同公告，
    # 只按 slug 缓存会把上一个方法的结果连坐给下一个（M317 修）。
    memo_key = ("global_advisories", slug.lower(), unit, file)
    if memo_key in _REPO_MEMO:
        return _REPO_MEMO[memo_key]
    ok_any, data, err = load_global_advisories()
    name = (slug.split("/")[-1] if slug else "").lower()
    ids: list[str] = []
    items: list[dict] = []
    for adv in data:
        if not isinstance(adv, dict):
            continue
        text = " ".join(str(adv.get(k) or "") for k in
                        ("summary", "description", "source_code_location"))
        low = text.lower()
        if name and name not in low:
            continue
        if unit and not _unit_in_text(unit, file, text):
            continue
        # CVE 优先：判重时 CVE 命中要压过 GHSA（[300] 也按 CVE 断言）
        aid = adv.get("cve_id") or adv.get("ghsa_id") or ""
        if aid:
            ids.append(aid)
            items.append({"id": aid, "text": text})
    # M323：再按 affects=<包名> 拉一次该仓历史公告。裸 /advisories 只有最近
    # 100 条，历史 GHSA 翻不到；affects 是服务端过滤，不要求文本里出现仓库名。
    aff = {"ok": True, "total": 0, "ids": [], "url": "",
           "items": [], "error": "not_applicable"}
    if name:
        aff = query_github_advisories_affects(name)
        for adv in aff.get("items") or []:
            aid = str(adv.get("id") or "")
            adv_text = str(adv.get("text") or "")
            if not aid or aid in ids:
                continue
            if unit and not _unit_in_text(unit, file, adv_text):
                continue
            ids.append(aid)
            items.append({"id": aid, "text": adv_text})
    res = {"ok": ok_any, "total": len(ids), "ids": ids[:5],
           "url": f"{GH_API}/advisories", "items": items, "error": err,
           "affects": {"ok": aff.get("ok"), "total": aff.get("total"),
                       "url": aff.get("url"), "error": aff.get("error")}}
    _REPO_MEMO[memo_key] = res
    return res


def _class_wide_match(unit: str, file: str, text: str) -> bool:
    """CVE 只点名 Controller 类、未点名方法 → 整类命中。

    CVE-2026-77036 的官方描述只写
    EmailController/AliPayController/GeneratorController/GenConfigController，
    没有方法名；这类描述对类内任意方法都应判重号。反之，CVE-2026-108706
    明确写 downloadS3Storage handler / GET .../download/{id}，只能拦下载方法，
    不能连坐同文件的 uploadS3Storage。
    """
    raw = text or ""
    t = raw.lower()
    cls = (unit.rsplit(".", 1)[0] if "." in unit else Path(file).stem).strip()
    cls = cls.split(".")[-1]
    if len(cls) < 8 or cls.lower() in {c.lower() for c in _GENERIC_CLASSES}:
        return False
    if not re.search(rf"(?<![A-Za-z0-9_]){re.escape(cls)}(?![A-Za-z0-9_])",
                     t, re.I):
        return False
    # 明确点名了另一个 lowerCamel 方法（downloadS3Storage handler）→ 不整类。
    # 有些 GHSA 只写 downloadS3Storage、不带 handler 后缀；因此按 lowerCamel
    # token 判断，并排除 URL 段（/api/s3Storage/...）与类名自身后缀。
    for tok in re.findall(r"(?<![A-Za-z0-9_])[a-z][A-Za-z0-9]*[A-Z][A-Za-z0-9]*(?![A-Za-z0-9_])", raw):
        if tok.lower() in cls.lower():
            continue
        if f"/{tok}" in raw or f"{tok}/" in raw:
            continue
        return False
    return True


def _unit_in_text(unit: str, file: str, text: str) -> bool:
    """CVE 描述是否精确提到这个方法；不能因为同文件别的 CVE 连坐。

    M487：泛化方法名（`query` / `update` / `delete` / `export` …）禁止仅凭
    裸词命中 CVE 正文 —— 否则 `AnalyticsController.query` 会被任何包含
    "query" 的 CVE 描述连坐（11-29 CordysCRM 47 条 `DUPLICATE_CVE` 外溢的
    根因之一）。泛化名必须满足以下任一"带身份"的证据才算命中：
      1) `ClassName.method` / `ClassName#method` / `ClassName::method`；
      2) 类名本身是非泛化类且作为整词出现（`_class_wide_match`）；
      3) 路由路径出现：路径最后一段等于方法名，且前段含类名派生的名词
         （`/analytics/query` ↔ `AnalyticsController.query`）。
    """
    key = unit.split(".")[-1].split("#")[0].strip().lower()
    stem = Path(file).stem.lower() if file else ""
    t = (text or "").lower()
    cls = (unit.rsplit(".", 1)[0].split(".")[-1] if "." in unit else "").strip()
    # 必须按标识符边界匹配：CVE JSON 里的 "VulDB entry created" 曾把
    # `create` 误判成命中（M327）。子串匹配会让 created/creator 连坐。
    if key and key in _GENERIC_METHODS:
        if cls and len(cls) >= 4:
            if re.search(
                    rf"(?<![A-Za-z0-9_]){re.escape(cls.lower())}"
                    rf"\s*(?:\.|#|::|/)\s*{re.escape(key)}(?![A-Za-z0-9_])",
                    t):
                return True
        if _class_wide_match(unit, file, text):
            return True
        if cls and _route_path_matches(cls, key, t):
            return True
        return False
    if key and len(key) > 3 and re.search(
            rf"(?<![A-Za-z0-9_]){re.escape(key)}(?![A-Za-z0-9_])", t):
        return True
    if not (not key and stem in _GENERIC_FILE_STEMS):
        if _class_wide_match(unit, file, text):
            return True
    return bool(not key and stem and len(stem) > 3
                and stem not in _GENERIC_FILE_STEMS
                and re.search(rf"(?<![A-Za-z0-9_]){re.escape(stem)}"
                              rf"(?![A-Za-z0-9_])", t))


def _route_path_matches(cls: str, key: str, text: str) -> bool:
    """路由路径证据（M487）：`/analytics/query` ↔ `AnalyticsController.query`。"""
    stem = re.sub(r"(?:Controller|Resource|Endpoint|Api|Handler)$", "",
                  cls or "", flags=re.I).lower()
    if len(stem) < 3:
        return False
    for m in re.finditer(r"/[A-Za-z0-9_\-./{}:]+", text or ""):
        segs = [s.lower() for s in m.group(0).strip("/").split("/") if s]
        if not segs or segs[-1] != key.lower():
            continue
        if any(stem in s for s in segs[:-1]):
            return True
    return False


_AUDIT_ITEM_LIMIT = 5


def _item_title(item: dict) -> str:
    """审计正文摘要（M487）：title/summary 优先，回退 text 前 160 字。"""
    if not isinstance(item, dict):
        return ""
    for k in ("title", "summary", "text"):
        v = str(item.get(k) or "").strip()
        if v:
            return v[:160]
    return ""


def _audit_items(items, source_url: str = "",
                 limit: int = _AUDIT_ITEM_LIMIT) -> list[dict]:
    """把源返回的 items 收成可核对的三元组（id / title[:160] / url）。

    M487：旧实现 `sources[name]` 只留 `ids`，报告里"有 ID 无正文"无法核对
    —— 例如 CordysCRM 的 38 条 CIRCL 命中只有编号，没人知道是哪条公告
    连坐的。现在每个来源最多留 5 条 `{id,title,url}` 落盘。
    """
    out: list[dict] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        _id = str(item.get("id") or "").strip()
        if not _id:
            continue
        out.append({
            "id": _id,
            "title": _item_title(item),
            "url": str(item.get("url") or source_url or "").strip(),
        })
        if len(out) >= max(1, int(limit)):
            break
    return out



# M365：Issue 证据门禁。旧实现只要 `repo:<slug> <method>` 或全网搜索
# total>0 就判 DUPLICATE_ISSUE_OR_GHSA —— 2026-11-13 实盘 201 条假重复：
#   · Dependabot "Bump the python group ..."          （MimirQ ×N）
#   · awesome-list "Add apowerb" / "Add FoJin"        （apowerb / fojin）
#   · 功能 issue "Cache preview renders ..."          （docling-Studio）
# GitHub 搜索按 token 分词（`get_block` → get + block），"命中"不等于
# "这条 issue 在说这个漏洞"。现在三条件缺一不可：
#   1) 标题不是依赖升级 / 收录 / 文档类噪音；
#   2) 标题含安全语义词（CVE/GHSA/injection/bypass/...）；
#   3) 方法名或文件名在标题+正文里**逐字**出现（_unit_in_text）。
_ISSUE_NOISE_TITLE_RE = re.compile(
    r"(?:^\s*(?:bump|chore\(deps\)|build\(deps\)|deps\b)|dependabot|renovate|"
    r"awesome[-\s]|project submission|^\s*add\s+\S+\s+(?:to|in)\b|"
    r"^\s*docs?\s*[(:]|\breadme\b)", re.I)
_ISSUE_SECURITY_TITLE_RE = re.compile(
    r"(?:cve-\d{4}-\d+|ghsa-|vulnerab|security|exploit|\brce\b|remote code|"
    r"sqli|sql injection|injection|\bxss\b|\bcsrf\b|\bssrf\b|\bxxe\b|"
    r"traversal|\blfi\b|\brfi\b|\bidor\b|bypass|unauthori[sz]ed|"
    r"unauthenticat|privilege|"
    r"deserial|open redirect|denial of service|\bdos\b|"
    r"information disclosure|arbitrary file|file read|file upload|"
    r"code execution|access control|authorization)", re.I)


def _issue_dup_evidence(unit: str, file: str, item: dict) -> bool:
    """这条 issue/PR 是否构成"本方法已被报过"的证据（M365）。"""
    title = str(item.get("title") or "")
    text = str(item.get("text") or "")
    if not title or _ISSUE_NOISE_TITLE_RE.search(title):
        return False
    if not _ISSUE_SECURITY_TITLE_RE.search(title):
        return False
    return _unit_in_text(unit, file, text)


# M317：泛化方法名 / 通用控制器 —— 这类组合全网搜只会烧配额，跳过。
_GENERIC_METHODS = frozenset({
    "apply", "test", "index", "login", "logout", "list", "page", "get",
    "create", "update", "delete", "save", "upload", "download", "export",
    "import", "query", "run", "execute", "handle", "main", "init", "info",
    "detail", "edit", "add", "remove", "search", "select",
})
_GENERIC_CLASSES = frozenset({
    "BaseController", "CommonController", "IndexController",
    "ApiController", "TestController", "FileController",
    "UserController", "RoleController", "AuthController",
    "LoginController", "UploadController", "AdminController",
    "SystemController", "MenuController", "DictController",
    "DeptController", "ConfigController",
})


# M359：泛化方法名判定。旧实现只认 `_GENERIC_METHODS` 里的单词动词，
# `get_file` / `get_user` 这类「动词_通用名词」漏网 —— 它们被当成独特方法名
# 发全网搜索（AutoCVE 知识库示例正是这么混进证据链的）。
_GENERIC_VERBS = frozenset({
    "get", "list", "query", "page", "search", "find", "select", "fetch",
    "count", "export", "download", "upload", "view", "show", "load",
    "detail", "info", "create", "update", "delete", "save", "add",
    "remove", "edit", "import", "run", "execute", "handle", "main",
    "init", "apply", "test", "index", "login", "logout",
})


def _is_generic_method(method_name: str) -> bool:
    """方法名是否泛化：`get` / `get_file` / `get_user` / `download`。

    两段式「动词_通用名词」一律算泛化；camelCase（`getUserDetails`）与
    三段以上（`list_audit_session_messages`）仍保留精确搜索。
    """
    m = (method_name or "").strip().lower()
    if not m:
        return True
    if m in _GENERIC_METHODS:
        return True
    parts = re.split(r"[_\-]", m)
    return len(parts) == 2 and parts[0] in _GENERIC_VERBS and len(parts[1]) <= 12


def _is_distinctive(class_name: str, method_name: str) -> bool:
    """类名 + 方法名是否足够独特，值得发一次全网 Issue 搜索（M317）。"""
    cls = (class_name or "").strip()
    meth = (method_name or "").strip()
    if not cls or not meth or len(meth) < 6:
        return False
    if _is_generic_method(meth):
        return False
    if cls in _GENERIC_CLASSES:
        return False
    return True


# M359：框架同名文件 —— 它们的 stem 就是框架名，拿来当检索词只会命中
# 全世界的教程与示例（AutoCVE 的 knowledge/frameworks/fastapi.py 正是
# 靠这一条挡住，不能因为"文件名独特"就去搜 "autocve" "fastapi"）。
_GENERIC_FILE_STEMS = frozenset({
    "fastapi", "flask", "django", "views", "routes", "api", "app",
    "main", "index", "admin",
    # M365：2026-11-13 实盘里 `"MimirQ" "datasets"` / `"apowerb" "tools"`
    # 这类"通用文件名"查询只会捞到 Dependabot 与 awesome-list，补进停用表。
    "tools", "utils", "helpers", "config", "settings", "models", "model",
    "data", "datasets", "pipeline", "groups", "observability", "analyses",
    "relations", "services", "service", "core", "common", "base",
})


def _distinctive_file_stem(file: str) -> str:
    """文件名是否足够独特，可作为泛化方法名的退化检索词（M359）。"""
    stem = Path(file).stem.lower() if file else ""
    if len(stem) < 4 or stem in _GENERIC_FILE_STEMS:
        return ""
    if stem in _GENERIC_METHODS:
        return ""
    return stem


# M359：这些"错误"是**设计上不查**，不算证据缺口。
_EVIDENCE_OK_ERRORS = frozenset({"not_needed", "skipped_short_circuit"})


def _dedup_quorum_ok(circl: dict, ghsa: dict, global_adv: dict,
                     issues: dict) -> bool:
    """M368：NVD 熔断时的多源仲裁（CIRCL + 仓内/全网 GHSA + 仓内 Issue）。

    四个独立来源**全部成功返回**才算数；任一被限流（403）/失败/跳过都
    不算 —— 否则"没查过"会被当成"查过且干净"。
    """
    for src in (circl, ghsa, global_adv, issues):
        if not src.get("ok"):
            return False
        err = str(src.get("error") or "")
        if err.startswith("skipped") or err == "not_needed":
            return False
    return True


def _evidence_gaps(sources: dict) -> list[str]:
    """列出没查成/被跳过的来源（M359）。

    `evidence_complete` 的定义：六个来源都实际查过（或设计上不需要查）。
    NVD 熔断、全网 Issue 泛化跳过、CIRCL 失败都会让 FRESH 的"四来源
    0 命中"变成一句空话，所以逐条记进 evidence_gaps。
    """
    gaps: list[str] = []
    for key in ("nvd", "circl", "github_issues", "github_advisories",
                "github_global_issues", "github_global_advisories"):
        src = sources.get(key) or {}
        err = str(src.get("error") or "")
        if err in _EVIDENCE_OK_ERRORS:
            continue
        if src.get("ok") and not err.startswith("skipped"):
            continue
        gaps.append(f"{key}:{err or 'failed'}")
    return gaps


def dedup(slug: str, category: str, unit: str, *,
          file: str = "", aliases: list[str] | None = None,
          allow_online: bool = True, use_cache: bool = True,
          repo_root: str | Path | None = None,
          class_name: str = "") -> dict:
    """四态查重。allow_online=False 时最多只能判 DUPLICATE_*，绝不 FRESH。"""
    aliases = list(aliases or [])
    # M314：二开仓自动挂上游主仓别名（cn.iocoder.yudao → ruoyi-vue-pro …）
    if repo_root:
        aliases += detect_upstream_aliases(repo_root)
    aliases = list(dict.fromkeys(a for a in aliases if a))
    cpath = _cache_path(slug, category, unit)
    # 离线模式绝不读在线缓存：缓存里可能是上次联网查到的 FRESH，
    # 直接复用会把“这次没查”伪装成“这次查过且 0 命中”。
    if use_cache and allow_online:
        cached = _cache_get(cpath)
        if cached and cached.get("status") in ALL_STATUSES:
            # M359：旧缓存没有 evidence_* 字段，且可能带着"NVD 熔断时判的
            # FRESH"。读缓存时按同一口径回填/降级，避免绕过新门禁。
            if "evidence_complete" not in cached:
                _gaps = _evidence_gaps(cached.get("sources") or {})
                cached["evidence_gaps"] = _gaps
                cached["evidence_complete"] = not _gaps
            if (cached.get("status") == STATUS_FRESH
                    and not ((cached.get("sources") or {}).get("nvd") or {}
                             ).get("ok")):
                _srcs = cached.get("sources") or {}
                _nvd = _srcs.get("nvd") or {}
                _nvd_err = str(_nvd.get("error") or "nvd_failed")
                # M415：缓存里的 FRESH 可能是 M368 四源仲裁的结论
                # （CIRCL + 仓内/全网 GHSA + 仓内 Issue 全通且 0 命中）。
                # 旧逻辑只看 NVD 就降级 UNKNOWN，把已经仲裁过的 FRESH
                # 又打回去 —— 这里按同一口径复核：带 nvd_fallback 标记、
                # 或四源仍全部成功，就保留 FRESH，绝不误降级。
                _quorum_ok = _dedup_quorum_ok(
                    _srcs.get("circl") or {},
                    _srcs.get("github_advisories") or {},
                    _srcs.get("github_global_advisories") or {},
                    _srcs.get("github_issues") or {})
                if cached.get("nvd_fallback") == "CIRCL+GHSA" or _quorum_ok:
                    cached["status"] = STATUS_FRESH
                    cached["nvd_fallback"] = "CIRCL+GHSA"
                    cached["reason"] = "via CIRCL+GHSA (nvd_circuit_open)"
                    _gaps = [
                        ("nvd_circuit_open_fallback_circl_ghsa"
                         if str(g).startswith("nvd:") else str(g))
                        for g in (cached.get("evidence_gaps") or [])]
                    if not any(g.startswith("nvd") for g in _gaps):
                        _gaps = ["nvd_circuit_open_fallback_circl_ghsa"] + _gaps
                    cached["evidence_gaps"] = _gaps
                    cached["evidence_complete"] = not _gaps
                else:
                    cached["status"] = STATUS_UNKNOWN
                    cached["reason"] = f"INCOMPLETE_DEDUP_EVIDENCE: {_nvd_err}"
            cached["from_cache"] = True
            return cached

    local = _local_match(slug, aliases, category, unit)
    if local:
        ids = [s.get("id") for s in local if s.get("id")]
        _items = [{"id": str(s.get("id") or ""),
                   "title": " · ".join(y for y in (
                       str(s.get("kind") or ""), str(s.get("category") or ""),
                       str(s.get("unit") or s.get("repo") or "")) if y
                   )[:160],
                   "url": str(s.get("url") or "")}
                  for s in local if s.get("id")][:_AUDIT_ITEM_LIMIT]
        kind_cve = any(str(s.get("kind")) == "cve" for s in local)
        status = STATUS_CVE if kind_cve else STATUS_ISSUE
        rec = {
            "status": status, "matched_ids": ids,
            "matched_items": _items,
            "sources": {"local_seed": {"ok": True, "total": len(local),
                                       "ids": ids, "items": _items}},
            "evidence_urls": [s.get("url") for s in local if s.get("url")],
            "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "coverage": {"local_seed": "checked", "online": "not_needed"},
            # 本地种子命中是确定性结论，不需要在线证据。
            "evidence_complete": True, "evidence_gaps": [],
        }
        if use_cache:
            _cache_put(cpath, rec)
        return rec

    if not allow_online:
        rec = {
            "status": STATUS_UNKNOWN, "matched_ids": [],
            "matched_items": [],
            "sources": {"local_seed": {"ok": True, "total": 0, "ids": [],
                                       "items": []}},
            "evidence_urls": [],
            "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "coverage": {"local_seed": "checked", "online": "skipped"},
            "reason": "online_disabled: freshness cannot be claimed offline",
            "evidence_complete": False,
            "evidence_gaps": ["online:skipped"],
        }
        return rec

    nvd = query_nvd(f"{slug} {unit}" if unit else f"{slug} {category}")
    circl: dict = {"ok": False, "total": 0, "ids": [], "url": "",
                   "error": "not_needed"}
    cve_src = nvd
    if not nvd.get("ok"):
        circl = query_circl(slug)
        cve_src = circl
    issues = query_github_issues(slug, unit, category)
    ghsa = query_github_advisories(slug)
    _cls = class_name or (unit.split(".")[0] if "." in unit else "")
    _meth = unit.split(".")[-1].split("#")[0] if unit else ""

    matched: list[str] = []
    evidence: list[str] = []
    matched_items: list[dict] = []
    status = ""
    rec_reason = ""
    nvd_fallback = False
    cve_hit = False
    circl_hit = False
    if cve_src.get("ok") and cve_src.get("total", 0) > 0:
        if cve_src is circl:
            # CIRCL 是“仓级”搜索，不能因为仓库有别的 CVE 就把每个端点都
            # 判重复；只在 CVE 描述里真的出现该方法/文件名时才命中。
            hits = [x for x in (circl.get("items") or [])
                    if _unit_in_text(unit, file, x.get("text", ""))]
            if hits:
                cve_hit = circl_hit = True
                matched += [x["id"] for x in hits]
                matched_items += _audit_items(hits, cve_src.get("url", ""))
                evidence.append(cve_src.get("url", ""))
        else:
            cve_hit = True
            matched += cve_src.get("ids") or []
            matched_items += _audit_items(cve_src.get("items"),
                                          cve_src.get("url", ""))
            evidence.append(cve_src.get("url", ""))
    gh_hits = [x for x in (ghsa.get("items") or [])
               if x.get("id") and _unit_in_text(unit, file, x.get("text", ""))]
    # M365：仓库内 Issue 必须逐条核对（标题安全语义 + 方法名逐字命中），
    # 不能只看 total>0 —— 否则 Dependabot / awesome-list / 功能 issue 全被
    # 当成"已报过"。
    issue_hits = [x for x in (issues.get("items") or [])
                  if _issue_dup_evidence(unit, file, x)]
    # M439：sources.total 对齐 M365 过滤后的真实证据命中数；原始搜索命中
    # 数保留在 raw_total，消除"total>0 却判 FRESH"的对账歧义。
    issues["raw_total"] = int(issues.get("total") or 0)
    issues["total"] = len(issue_hits)
    issues["ids"] = [x.get("id") for x in issue_hits][:5]

    if cve_hit:
        status = STATUS_CVE
    elif gh_hits:
        status = STATUS_ISSUE
        matched += [x["id"] for x in gh_hits]
        matched_items += _audit_items(gh_hits, ghsa.get("url", ""))
        evidence.append(ghsa.get("url", ""))
    elif issue_hits:
        status = STATUS_ISSUE
        matched += [x["id"] for x in issue_hits]
        matched_items += _audit_items(issue_hits, issues.get("url", ""))
        evidence.append(issues.get("url", ""))
    elif ghsa.get("ok") and ghsa.get("total", 0) > 0:
        # M290：仓库级公告列表不能连坐——只有公告文本真的命中方法/文件名
        # 才判重复；否则转 UNKNOWN 并注明"仓有公告但无方法级命中"。
        status = STATUS_UNKNOWN
        rec_reason = ("repo_advisories_no_unit_match: 仓库存在安全公告，"
                      "但均未命中本方法/文件，需人工查重后定性")

    # M317 短路早退：前面任一来源已命中 DUPLICATE_*，不再发全网查询；
    # 泛化类名/方法名也跳过（不记为 failed，仅 coverage 标 skipped）。
    global_issues: dict = {"ok": True, "total": 0, "ids": [], "url": "",
                           "error": "skipped_short_circuit"}
    global_adv: dict = {"ok": True, "total": 0, "ids": [], "url": "",
                        "error": "skipped_short_circuit"}
    if not status:
        global_adv = query_github_global_advisories(slug, unit, file)
        if _is_distinctive(_cls, _meth):
            global_issues = query_github_issues_global(
                _cls, _meth,
                repo_name=(slug.split("/")[-1] if slug else ""))
        else:
            # M359：泛化方法名不再一律 skipped_generic —— 文件名独特时
            # 退化为 `"<repo>" "<file_stem>"` 搜索，把"没查"变成"查过"。
            _stem = _distinctive_file_stem(file)
            if _stem:
                global_issues = query_github_issues_global_file(
                    (slug.split("/")[-1] if slug else ""), _stem)
            else:
                # M534：skipped_generic 是设计内跳过（泛化名不烧全网 Issue
                # 配额）：ok=True、total=0 不阻断 FRESH，但 evidence_gaps
                # 会记 github_global_issues:skipped_generic（覆盖缺口，不是失败）。
                global_issues = {"ok": True, "total": 0, "ids": [], "url": "",
                                 "error": "skipped_generic"}
        _gadv_items = [x for x in (global_adv.get("items") or []) if x.get("id")]
        _gadv_cve = [x for x in _gadv_items
                     if str(x.get("id", "")).upper().startswith("CVE-")]
        # M365：全网 Issue 同样要过证据门禁（Dependabot "Bump…"、
        # awesome-list "Add X" 都曾把真根因压成"重复"）。
        _gissue_hits = [x for x in (global_issues.get("items") or [])
                        if _issue_dup_evidence(unit, file, x)]
        # M439：全网 Issue 同样对齐过滤后口径。
        global_issues["raw_total"] = int(global_issues.get("total") or 0)
        global_issues["total"] = len(_gissue_hits)
        global_issues["ids"] = [x.get("id") for x in _gissue_hits][:5]
        _gissue_hit = bool(_gissue_hits)
        if _gadv_cve:
            status = STATUS_CVE
            matched += [x["id"] for x in _gadv_cve]
            matched_items += _audit_items(_gadv_cve, global_adv.get("url", ""))
            evidence.append(global_adv.get("url", ""))
        elif _gadv_items:
            status = STATUS_ISSUE
            matched += [x["id"] for x in _gadv_items]
            matched_items += _audit_items(_gadv_items,
                                          global_adv.get("url", ""))
            evidence.append(global_adv.get("url", ""))
        elif _gissue_hit:
            status = STATUS_ISSUE
            matched += [x["id"] for x in _gissue_hits]
            matched_items += _audit_items(_gissue_hits,
                                          global_issues.get("url", ""))
            evidence.append(global_issues.get("url", ""))
        elif not (cve_src.get("ok") and issues.get("ok") and ghsa.get("ok")
                  and global_issues.get("ok") and global_adv.get("ok")):
            status = STATUS_UNKNOWN
            # M368：说清楚是哪一源挂了（403 限流 / 失败），别只写一句
            # "one_or_more_sources_failed"。
            for _name, _src in (("cve", cve_src),
                                ("github_issues", issues),
                                ("github_advisories", ghsa),
                                ("github_global_issues", global_issues),
                                ("github_global_advisories", global_adv)):
                if not _src.get("ok"):
                    rec_reason = (f"INCOMPLETE_DEDUP_EVIDENCE: {_name}:"
                                  f"{_src.get('error') or 'failed'}")
                    break
        else:
            # M359：NVD 熔断时不能凭 CIRCL 0 命中就判 FRESH —— 那等于
            # "没查过也算查过"。对这批极少数候选单独补查一次 NVD：
            # 查到 CVE 直接判重，仍失败则压进 B 板（UNKNOWN）。
            if not nvd.get("ok"):
                _nvd_err = str(nvd.get("error") or "nvd_failed")
                _retry = _query_nvd_retry(
                    f"{slug} {unit}" if unit else f"{slug} {category}")
                if _retry.get("ok") and int(_retry.get("total") or 0) > 0:
                    nvd = _retry
                    status = STATUS_CVE
                    matched += nvd.get("ids") or []
                    evidence.append(nvd.get("url", ""))
                elif _retry.get("ok"):
                    nvd = _retry          # 0 命中，但这次是真的查过了
                elif _dedup_quorum_ok(circl, ghsa, global_adv, issues):
                    # M368：NVD 熔断不再一票否决 —— CIRCL + 仓内/全网 GHSA
                    # + 仓内 Issue 四源全通且 0 命中，判 FRESH（报告标注
                    # via CIRCL+GHSA）。只有这些源也失败/限流时才压 UNKNOWN。
                    nvd_fallback = True
                    status = STATUS_FRESH
                else:
                    status = STATUS_UNKNOWN
                    rec_reason = f"INCOMPLETE_DEDUP_EVIDENCE: {_nvd_err}"
            if not status:
                status = STATUS_FRESH

    sources = {"nvd": nvd, "circl": circl, "github_issues": issues,
               "github_advisories": ghsa,
               "github_global_issues": global_issues,
               "github_global_advisories": global_adv,
               "cve_org": {"ok": nvd.get("ok", False) or circl.get("ok", False),
                           "note": "CVE.org records via NVD/CIRCL"}}

    rec = {
        "status": status, "matched_ids": [x for x in matched if x],
        "matched_items": matched_items[:_AUDIT_ITEM_LIMIT],
        "sources": sources,
        "evidence_urls": [x for x in evidence if x],
        "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "coverage": {
            "local_seed": "checked",
            "nvd": "checked" if nvd.get("ok") else "failed",
            "circl": ("checked" if circl.get("ok") and not circl_hit
                      else "checked_hit" if circl_hit
                      else "skipped" if nvd.get("ok") else "failed"),
            "github_issues": "checked" if issues.get("ok") else "failed",
            "github_advisories": ("checked" if ghsa.get("ok")
                                  else "failed"),
            "github_global_issues": (
                "skipped" if str(global_issues.get("error", "")).startswith("skipped")
                else "checked" if global_issues.get("ok") else "failed"),
            "github_global_advisories": (
                "skipped" if str(global_adv.get("error", "")).startswith("skipped")
                else "checked" if global_adv.get("ok") else "failed"),
            "cve_org": "via_nvd" if nvd.get("ok") else
                       "via_circl" if circl.get("ok") else "unchecked",
        },
    }
    # M359：证据完整性（六来源逐一核对）。FRESH 只有在 evidence_complete
    # 为真时才站得住；缺口逐条写进 JSON，报告侧可直接引用。
    _gaps = _evidence_gaps(sources)
    if nvd_fallback:
        # M368：NVD 没查，但四源仲裁通过 —— 缺口记成可解释的一条，
        # 而不是笼统的 nvd:xxx，报告侧据此标注 "via CIRCL+GHSA"。
        _gaps = ["nvd_circuit_open_fallback_circl_ghsa"] + [
            g for g in _gaps if not g.startswith("nvd:")]
        rec["nvd_fallback"] = "CIRCL+GHSA"
        rec["reason"] = "via CIRCL+GHSA (nvd_circuit_open)"
    rec["evidence_complete"] = not _gaps
    rec["evidence_gaps"] = _gaps
    if status == STATUS_UNKNOWN:
        rec["reason"] = (rec_reason if rec_reason else
                         "one_or_more_sources_failed: freshness not claimed")
    if use_cache:
        _cache_put(cpath, rec)
    return rec

# ---------------- M448/M451：仓级 CVE/GHSA 查重（零 search 配额） ----------------
REPO_LEVEL_CACHE = CACHE / "_repo_level.json"
# 同仓多根因只查一次底层源（CIRCL / 仓公告）；M452 断言底层调用 1 次。
_REPO_LEVEL_SRC: dict[str, dict] = {}
# M460：进程级内存缓存 + 脏标记；循环内只改内存，flush 时写盘一次。
_REPO_LEVEL_CACHE_MEMO: dict | None = None
_REPO_LEVEL_MEMO_PATH: str | None = None
_REPO_LEVEL_DIRTY = False


def _repo_level_memo() -> dict:
    global _REPO_LEVEL_CACHE_MEMO, _REPO_LEVEL_MEMO_PATH
    path = str(REPO_LEVEL_CACHE)
    if _REPO_LEVEL_CACHE_MEMO is None or _REPO_LEVEL_MEMO_PATH != path:
        _REPO_LEVEL_CACHE_MEMO = _cache_get(REPO_LEVEL_CACHE) or {}
        _REPO_LEVEL_MEMO_PATH = path
    return _REPO_LEVEL_CACHE_MEMO


def flush_repo_level_cache() -> None:
    """把内存中的仓级查重缓存落盘一次（M460）。"""
    global _REPO_LEVEL_DIRTY
    if _REPO_LEVEL_DIRTY and _REPO_LEVEL_CACHE_MEMO is not None:
        try:
            _cache_put(REPO_LEVEL_CACHE, _REPO_LEVEL_CACHE_MEMO)
        except OSError:
            pass
        _REPO_LEVEL_DIRTY = False


def dedup_repo_level(slug: str, category: str, unit: str, *,
                     file: str = "", aliases: list[str] | None = None,
                     allow_online: bool = True) -> dict:
    """仓级多源查重：local seed + CIRCL + 仓公告 + 全局 GHSA。

    M451：先本地种子（0 网络）；在线只走仓级缓存接口（CIRCL 按仓、
    /repos/{slug}/security-advisories、/advisories 全局库），0 次
    GitHub Search 配额、0 次 NVD。逐条用 _unit_in_text 精确匹配方法名。
    """
    key = f"v2|{slug}|{category}|{unit}|{file}"
    cache = _repo_level_memo()
    hit = cache.get(key)
    if isinstance(hit, dict) and time.time() - float(hit.get("ts") or 0) < 86400:
        res = dict(hit.get("res") or {})
        res["from_cache"] = True
        return res

    def _finish(res: dict) -> dict:
        # M456：所有返回分支都带 checked_at / sources，便于报告留证。
        global _REPO_LEVEL_DIRTY
        res.setdefault("checked_at", time.strftime("%Y-%m-%d %H:%M:%S"))
        res.setdefault("sources", {})
        cache[key] = {"ts": time.time(), "res": res}
        _REPO_LEVEL_DIRTY = True          # M460：只标脏，flush 时写盘
        return res

    local = _local_match(slug, list(aliases or []), category, unit)
    if local:
        ids = [str(x.get("id") or "") for x in local if x.get("id")]
        urls = [str(x.get("url") or "") for x in local if x.get("url")]
        items = [{"id": str(x.get("id") or ""),
                  "title": " · ".join(y for y in (
                      str(x.get("kind") or ""), str(x.get("category") or ""),
                      str(x.get("unit") or x.get("repo") or "")) if y
                  )[:160],
                  "url": str(x.get("url") or "")}
                 for x in local if x.get("id")][:_AUDIT_ITEM_LIMIT]
        is_cve = any(i.upper().startswith("CVE-") for i in ids)
        return _finish({
            "status": STATUS_CVE if is_cve else STATUS_ISSUE,
            "reason": f"REPO_LEVEL_{'CVE' if is_cve else 'GHSA'}: "
                      + ", ".join(ids[:3]),
            "matched_ids": ids[:5], "evidence_urls": urls[:5],
            "matched_items": items,
            "sources": {"local_seed": {"ok": True, "total": len(local),
                                       "ids": ids[:5], "items": items}},
            "coverage": {"checked": ["local_seed"], "failed": [], "skipped": []},
        })

    if not allow_online:
        return _finish({
            "status": STATUS_UNKNOWN, "reason": "OFFLINE_REPO_LEVEL",
            "matched_ids": [], "evidence_urls": [], "sources": {},
            "coverage": {"checked": ["local_seed"],
                         "failed": ["online_sources"], "skipped": ["offline"]},
        })

    if slug not in _REPO_LEVEL_SRC:
        _REPO_LEVEL_SRC[slug] = {
            "circl": query_circl(slug),
            "adv": query_github_advisories(slug),
        }
    circl = _REPO_LEVEL_SRC[slug]["circl"]
    adv = _REPO_LEVEL_SRC[slug]["adv"]
    global_adv = query_github_global_advisories(slug, unit, file)

    sources = {
        "local_seed": {"ok": True, "total": 0, "ids": [], "items": []},
        "circl": {"ok": bool(circl.get("ok")),
                  "total": int(circl.get("total") or 0),
                  "ids": list(circl.get("ids") or [])[:5],
                  "items": _audit_items(circl.get("items"),
                                        circl.get("url", "")),
                  "url": circl.get("url", ""),
                  "error": circl.get("error", "")},
        "repo_advisories": {"ok": bool(adv.get("ok")),
                            "total": int(adv.get("total") or 0),
                            "ids": list(adv.get("ids") or [])[:5],
                            "items": _audit_items(adv.get("items"),
                                                  adv.get("url", "")),
                            "url": adv.get("url", ""),
                            "error": adv.get("error", "")},
        "github_global_advisories": {
            "ok": bool(global_adv.get("ok")),
            "total": int(global_adv.get("total") or 0),
            "ids": list(global_adv.get("ids") or [])[:5],
            "items": _audit_items(global_adv.get("items"),
                                  global_adv.get("url", "")),
            "url": global_adv.get("url", ""),
            "error": global_adv.get("error", "")},
    }
    checked: list[str] = ["local_seed"]
    failed: list[str] = []
    hints: list[dict] = []
    urls: list[str] = []
    for name, src in (("circl", circl), ("repo_advisories", adv),
                      ("github_global_advisories", global_adv)):
        if not src.get("ok"):
            failed.append(name)
            continue
        checked.append(name)
        for x in (src.get("items") or []):
            if not _unit_in_text(unit, file, str(x.get("text") or "")):
                continue
            _id = str(x.get("id") or "")
            if not _id:
                continue
            hints.append({"id": _id, "title": _item_title(x),
                          "source": name,
                          "url": str(x.get("url") or src.get("url") or "")})
            if src.get("url"):
                urls.append(str(src.get("url")))
    # M487.3：仓级查重只做注记，不污染 by_status。
    # 旧实现把 CIRCL/repo_advisories/global_advisories 的"仓里有过某个 CVE"
    # 直接写成 DUPLICATE_CVE —— 11-29 CordysCRM 47 条 B 板记录因此虚增。
    # 现在仓级命中保持 UNKNOWN，命中项进 repo_cve_hints（ID + 标题）留证；
    # 只有 local_seed 精确命中 unit 时才写 DUPLICATE_*（见上方分支）。
    res = {
        "status": STATUS_UNKNOWN,
        "reason": ("REPO_LEVEL_HINT: " + ", ".join(h["id"] for h in hints[:3])
                   if hints else "REPO_LEVEL_NO_MATCH"),
        "matched_ids": [],
        "matched_items": hints[:5],
        "repo_cve_hints": hints[:_AUDIT_ITEM_LIMIT * 2],
        "evidence_urls": urls[:5],
    }
    res["sources"] = sources
    res["coverage"] = {"checked": checked, "failed": failed, "skipped": []}
    return _finish(res)
