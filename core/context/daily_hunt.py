"""M286/M288：每日自动巡猎（daily-hunt）。

把「找新仓 → 浅克隆 → 同 SHA 直接跳过 → 只扫新提交 → 只报新根因 →
写手册 → 即扫即焚」串成一条可挂机流水线。调度不写进仓库：由 harness
的定时任务（session schedule）每天触发 python cli.py daily-hunt，
不生成 GitHub Actions，也不注册 Windows 计划任务。

状态账本（默认 benchmarks/results/daily_hunt_state.json）记录
last_scanned_sha 与 exported_roots；同 SHA 直接 0.1 秒跳过，同一个
“类目|入口|文件”根因只报一次。

M299：克隆前冷却期（--cooldown-days，默认 7 天）。距上次扫描不足 N 天
的仓，无论远端是否又推了新 Commit，都不再克隆，直接 0 秒记
SKIPPED (cooldown_Nd) 并顺延下一个候选 —— 否则 metasfresh 这类每天
推若干次的高频大仓会永久霸占当天的实扫名额，排在后面的新仓永远轮不到。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import time
from datetime import datetime
from pathlib import Path

from core.context import cve_dedup, live_hunt, live_hunt_report, target_scout
from core.context import upstream_sync, wild_noise

STATE_VERSION = 1
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_STATE = ROOT / "benchmarks" / "results" / "daily_hunt_state.json"
DEFAULT_REPORT = ROOT / "LIVE_HUNT_REPORT.md"
DEFAULT_JSON = ROOT / "benchmarks" / "results" / "daily_hunt.json"
DEFAULT_PACKS = ROOT / "benchmarks" / "results" / "daily_hunt_packs"
MAX_LEDGER_ROWS = 40
# M299：同一个仓默认 7 天内只完整克隆扫描一次（--cooldown-days 0 关闭）。
DEFAULT_COOLDOWN_DAYS = 7
# M326：浅克隆默认已是 50（比要求的 30 更深），最近提交窗口取 90 天/30 条。
RECENT_DAYS = 90
RECENT_LOG_DEPTH = 30
_TIME_FMT = "%Y-%m-%d %H:%M:%S"


def _now() -> str:
    return time.strftime(_TIME_FMT)


def _norm_ai_policy(value) -> str:
    """M511：ai_policy 归一化 —— 缺失 / None / 空白一律记 unknown。

    侦察器缓存与本地 AI_POLICY.md 回填都可能写回空串；报告侧要能区分
    “查过、确实没有策略文件”（unknown）与“这个字段丢了”（全空白）。
    """
    text = str(value or "").strip()
    return text or target_scout.AI_POLICY_UNKNOWN


def parse_scanned_at(value) -> datetime | None:
    """解析账本 last_scanned_at（本地时间；容忍 ISO 8601 与空格分隔写法）。"""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        pass
    for fmt in (_TIME_FMT, "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def last_scan_age_days(entry: dict, now: datetime | None = None) -> float | None:
    """距上次扫描过去了多少天；无记录/解析失败返回 None（按可扫处理）。"""
    stamp = parse_scanned_at((entry or {}).get("last_scanned_at"))
    if stamp is None:
        return None
    now = now or datetime.now()
    if stamp.tzinfo is not None and now.tzinfo is None:
        now = now.astimezone()
    return (now - stamp).total_seconds() / 86400.0


def empty_state() -> dict:
    return {"version": STATE_VERSION, "updated_at": "", "repos": {}}


def load_state(path: Path) -> dict:
    path = Path(path)
    if not path.is_file():
        return empty_state()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return empty_state()
    if not isinstance(data, dict):
        return empty_state()
    data.setdefault("repos", {})
    data.setdefault("version", STATE_VERSION)
    return data


def save_state(path: Path, state: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    state["version"] = STATE_VERSION
    state["updated_at"] = _now()
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2,
                              sort_keys=True), encoding="utf-8")
    tmp.replace(path)


def root_key(record: dict) -> str:
    """账本去重键：类目 + 入口 + 文件（同一入口的多条路由只算一条）。"""
    return "|".join((str(record.get("category") or ""),
                     str(record.get("unit") or ""),
                     str(record.get("file") or "")))


# M304：CVE 交单价值第一梯队。联网查重配额只花在这些类目 + HIGH authz 上。
HIGH_VALUE_CATEGORIES = (
    "sqli", "cmdi", "deserial", "ssti", "ssrf", "xxe", "jndi_injection",
    "unrestricted_upload", "zip_slip", "pathtraver", "arbitrary_file_delete",
    "spel",
)
_CATEGORY_RANK = {c: i for i, c in enumerate(HIGH_VALUE_CATEGORIES)}


def _is_recent_file(file: str, recent_files: set[str] | None) -> bool:
    """记录文件是否落在最近 90 天改动集合里（容忍绝对/相对路径前缀）。"""
    f = str(file or "").replace("\\", "/").lstrip("./")
    if not f or not recent_files:
        return False
    for r in recent_files:
        r = str(r or "").replace("\\", "/").lstrip("./")
        if r and (f == r or f.endswith("/" + r) or r.endswith("/" + f)):
            return True
    return False


def recent_files(repo: Path, days: int = RECENT_DAYS,
                 depth: int = RECENT_LOG_DEPTH) -> set[str]:
    """最近 N 天改动过的文件（相对仓库根，正斜杠）。

    M326：`git log -n 30 --since="90 days ago" --name-only`。浅克隆默认
    depth=50 已覆盖这 30 条；取不到（非 git 仓/超时）返回空集，绝不阻断扫描。
    """
    rc, out = upstream_sync._git(
        ["log", "-n", str(max(1, int(depth))),
         f"--since={max(1, int(days))} days ago",
         "--name-only", "--pretty=format:"],
        cwd=Path(repo), timeout=60)
    if rc != 0:
        return set()
    files: set[str] = set()
    for line in out.splitlines():
        s = line.strip().strip('"').replace("\\", "/")
        if s and not s.startswith(("fatal:", "warning:")):
            files.add(s)
    return files


def root_priority(record: dict, confidence: str = "",
                  recent_files: set[str] | None = None) -> tuple[int, int]:
    """查重优先级：**高危类目永远优先于普通类目**，同档内近期文件优先（M384）。

    四档（严格序）：
      1. 近 90 天 + 第一梯队高危  → (-2, 类目序)
      2. 非近 90 天 + 第一梯队高危 → (-1, 类目序)
      3. 近 90 天 + 普通类目       → (0, 0)
      4. 非近 90 天 + 普通类目     → (1, 0)

    旧实现把"近期的普通类目"放在 (-1, 0)，反而排到"陈旧但高危的 sqli"
    (0, rank) 之前 —— 2026-11-14 实盘：paicoding 的 5 条 redir 吃光了
    `--max-roots 5` 名额，把同仓 122 个高危根因全挤掉。
    """
    cat = str(record.get("category") or "")
    if cat in _CATEGORY_RANK:
        high, rank = True, _CATEGORY_RANK[cat]
    elif (cat == "authz"
          and str(confidence or record.get("confidence") or "") == "HIGH"):
        high, rank = True, len(_CATEGORY_RANK)
    else:
        high, rank = False, 0
    recent = _is_recent_file(str(record.get("file") or ""), recent_files)
    if high:
        return (-2, rank) if recent else (-1, rank)
    return (0, 0) if recent else (1, 0)


def _root_view(rc: dict, repo: Path) -> dict:
    """根因 → 降噪/提拔可读的最小记录（相对路径 + 入口名）。"""
    return {
        "category": str(rc.get("category") or ""),
        "unit": str(rc.get("unit_name") or rc.get("representative") or ""),
        "file": live_hunt._rel(repo, str(rc.get("file") or "")),
        "routes": list(rc.get("routes") or []),
        # M515：入口类型（http / mcp_tool）—— 降噪层要按它区分 MCP tool。
        "entry_kind": str(rc.get("entry_kind") or ""),
    }


_PRIV_ASSIGN_RE = re.compile(
    r"(?i)authorize(?:menu|permission)|"
    r"(?:grant|assign)(?:role|permission)s?|"
    r"/roles?(?:/|$)|/permissions?(?:/|$)")


def _is_privilege_assignment(view: dict) -> bool:
    """M433：角色/权限分配写接口 —— 高危，不按裸 authz 压 B。"""
    text = " ".join([str(view.get("unit") or ""),
                     " ".join(str(r) for r in (view.get("routes") or []))])
    return bool(_PRIV_ASSIGN_RE.search(text))


def is_bare_wild_authz(view: dict, promo: dict | None = None) -> bool:
    """野仓裸 authz：无兄弟鉴权反差（非 HIGH）且无 /admin 路由（M367）。

    与 `downgrade_wild_authz()` 同口径，但**必须在联网查重之前**判定 ——
    否则每仓上百条注定进 B 的裸 authz 会先烧掉几百次 NVD/GitHub 请求
    （2026-11-13 实盘：caura 157 次、MimirQ 128 次，直接撞 GitHub 403）。
    """
    if str(view.get("category") or "") != "authz":
        return False
    if str((promo or {}).get("level") or "") == "HIGH":
        return False
    # M433：角色/权限分配写接口保留人工复核入口。
    if _is_privilege_assignment(view):
        return False
    routes = [str(r).lower() for r in (view.get("routes") or [])]
    return not any("/admin" in r for r in routes)


def is_incomplete_dedup(record: dict) -> bool:
    """记录是否因查重证据不足被压成 UNKNOWN（M366）。"""
    return (record.get("status") == cve_dedup.STATUS_UNKNOWN
            and str(record.get("reason") or "").startswith(
                "INCOMPLETE_DEDUP_EVIDENCE"))


def noise_record(repo: Path, slug: str, rc: dict, head: dict,
                 max_head_age_days: int, noise: dict,
                 repo_dedup: dict | None = None) -> dict:
    """本地降噪命中的记录骨架（M304/M359）：0 次联网，直接进 B 板留证。

    M359：短路记录也要写**标准化** coverage —— 下游（报告/人工复核）不能
    把"没联网查"误读成"查过且干净"。
    M448：B 板短路记录接入仓级 CVE/GHSA 查重（零 search 配额）；命中
    仓级公告时改判 DUPLICATE_ISSUE_OR_GHSA，否则保持 UNKNOWN。
    """
    rec = live_hunt._base_record(repo, slug, rc, head, max_head_age_days)
    rec["status"] = cve_dedup.STATUS_UNKNOWN
    rec["noise_code"] = noise.get("code", "")
    rec["reason"] = f"{noise.get('code', '')}: {noise.get('reason', '')}"
    rec["coverage"] = {"checked": [], "failed": [],
                       "skipped": ["local_noise_shortcircuit"]}
    if repo_dedup:
        rec["coverage"] = dict(repo_dedup.get("coverage") or rec["coverage"])
        if repo_dedup.get("sources"):
            rec["sources"] = dict(repo_dedup["sources"])
        if repo_dedup.get("checked_at"):
            rec["checked_at"] = str(repo_dedup["checked_at"])
        rec["repo_dedup"] = {
            "status": repo_dedup.get("status", ""),
            "reason": repo_dedup.get("reason", ""),
        }
        # M487.3：B 板仓级查重只做注记，不污染 by_status。
        # 旧实现把仓级 CIRCL/公告命中直接写成 DUPLICATE_CVE —— 11-29
        # CordysCRM 47 条 B 记录因此虚增。仓级命中项只能进
        # repo_cve_hints / matched_items 供人工核对，status 保持 UNKNOWN。
        rec["repo_cve_hints"] = list(repo_dedup.get("repo_cve_hints") or [])
        rec["matched_items"] = list(repo_dedup.get("matched_items") or [])
        if repo_dedup.get("matched_ids"):
            rec["repo_dedup"]["matched_ids"] = list(
                repo_dedup.get("matched_ids") or [])[:5]
    if rec["head_sha"]:
        rec["permalink"] = upstream_sync.head_permalink(
            slug, rec["head_sha"], rec["file"], rec["line"])
    return rec


def process_repo(slug: str, repo: Path, entry: dict | None = None, *,
                 dedup_online: bool = False, max_roots: int = 0,
                 max_head_age_days: int = 180, dedup_fn=None,
                 repo_timeout: int = 900,
                 recent_boost: bool = True) -> dict:
    """扫一个仓库，返回本次“新引入且未导出”的根因（含本地拦截的 B 项）。

    返回值：records / entry / skipped_unchanged / head_sha / raw_roots /
    total_units（M293：0 表示纯库无路由，调用方据此不占名额）。

    M304：顺序必须是 **本地降噪 → 优先级排序 → 截断 → 联网查重**。
    旧实现先 roots[:max_roots] 再降噪，前 5 条若全是 UNVERIFIED_WILD_AUTHZ
    / log_injection，第 6 条真 sqli 会被直接丢掉，还白烧 5 次 API 配额。
    """
    repo = Path(repo)
    entry = dict(entry or {})
    # M326：只对真 git 仓取最近改动；测试夹具/非 git 目录直接跳过。
    recent = (recent_files(repo)
              if recent_boost and (repo / ".git").is_dir() else set())
    head = upstream_sync.local_head(repo)
    head_sha = head.get("head_sha") or ""
    base = {"scans": int(entry.get("scans") or 0) + 1}

    if head_sha and entry.get("last_scanned_sha") == head_sha:
        # M388：确认未变也要刷新 last_scanned_at，否则它永远停在首次扫描日，
        # 7 天后每轮都重新克隆一遍再跳过（6 个老仓白占 6 个候选名额）。
        return {"records": [],
                "entry": {**entry, **base, "last_scanned_at": _now()},
                "skipped_unchanged": True, "head_sha": head_sha,
                "raw_roots": 0, "total_units": None}

    scan = live_hunt.scan_repo(repo, timeout=repo_timeout)
    roots = list(scan["roots"])
    exported = set(entry.get("exported_roots") or [])

    kept: list[tuple[tuple[int, int], dict, dict]] = []
    blocked_roots: list[tuple[dict, dict]] = []
    for rc in roots:
        view = _root_view(rc, repo)
        if root_key(view) in exported:
            continue                     # 已导出过：不查重、不占名额
        # M515：MCP tool 的远程暴露面（仓级，memo 化）。结论挂到 rc 上，
        # 由 _base_record 带进最终记录，供 S3 评分提权 / 降噪共用同一事实。
        if view["entry_kind"] == "mcp_tool":
            _mcp_exposed, _mcp_ev = wild_noise.mcp_remote_exposed(repo)
            view["mcp_remote_exposed"] = _mcp_exposed
            rc["mcp_remote_exposed"] = _mcp_exposed
            if _mcp_ev:
                rc["mcp_exposure_evidence"] = _mcp_ev
        noise = wild_noise.classify(view, repo)
        if noise.get("blocked"):
            blocked_roots.append((rc, noise))
            continue
        promo = wild_noise.promote(view, repo)
        # M367：裸 authz 在**联网前**压 B —— 0 次请求、不占 max_roots 名额。
        if is_bare_wild_authz(view, promo):
            blocked_roots.append((rc, {
                "code": wild_noise.UNVERIFIED_WILD_AUTHZ,
                "reason": "无兄弟鉴权反差且非 /admin 入口，野仓模式不直接进 A"}))
            continue
        kept.append((root_priority(view, promo.get("level", ""), recent),
                     rc, promo))
    kept.sort(key=lambda x: x[0])        # 稳定排序：同档保持扫描顺序
    if max_roots:
        kept = kept[:max_roots]

    recs = live_hunt.run_one(repo, slug=slug, offline=not dedup_online,
                             max_head_age_days=max_head_age_days,
                             roots=[rc for _p, rc, _m in kept],
                             dedup_fn=dedup_fn)

    promo_by_key = {root_key(_root_view(rc, repo)): promo
                    for _p, rc, promo in kept}
    for rec in recs:
        promo = promo_by_key.get(root_key(rec)) or {}
        if promo.get("level"):
            rec["confidence"] = promo["level"]
            rec["authz_evidence"] = promo.get("evidence", "")
        rec["recent_90d"] = _is_recent_file(rec.get("file", ""), recent)

    # 噪音项：0 网络请求、不占 --max-roots 名额，直接进板块 B 留证。
    # M448：联网模式下补一次仓级 CVE/GHSA 查重（不消耗 search 配额）。
    for rc, noise in blocked_roots:
        _repo_dedup = None
        if dedup_online:
            _unit = str(rc.get("unit_name") or rc.get("representative")
                        or rc.get("unit") or "")
            _file = str(rc.get("file") or rc.get("file_path") or "")
            _repo_dedup = cve_dedup.dedup_repo_level(
                slug, str(rc.get("category") or ""), _unit,
                file=_file, allow_online=True)
        recs.append(noise_record(repo, slug, rc, head, max_head_age_days,
                                 noise, repo_dedup=_repo_dedup))
    if dedup_online:
        cve_dedup.flush_repo_level_cache()

    fresh_keys: list[str] = []
    new: list[dict] = []
    incomplete = 0
    # M529：只留前 20 条明细（报告正文最多列 5 条），不把整轮根因都攒在内存里。
    incomplete_items: list[dict] = []
    for rec in recs:
        if rec.get("noise_code"):
            new.append(rec)              # 本地已判 B，无需再查重
            continue
        if rec.get("status") != cve_dedup.STATUS_FRESH:
            # M366：v1.5.1 把"NVD 熔断"的候选降成 UNKNOWN 压 B，但这里
            # 非 FRESH 一律丢弃 —— 结果是这些根因既不进 A 也不进 B，
            # 报告上完全看不见（2026-11-13 实盘 515 条）。这里只计数，
            # 由 run() 在报告头部汇总，避免 B 板被 500 行"不可判"淹没。
            if is_incomplete_dedup(rec):
                incomplete += 1
                if len(incomplete_items) < 20:
                    incomplete_items.append({
                        "slug": str(slug or ""),
                        "category": str(rec.get("category") or ""),
                        "unit": str(rec.get("unit_name")
                                    or rec.get("representative") or ""),
                    })
            continue
        key = root_key(rec)
        fresh_keys.append(key)
        if key in exported:
            continue
        new.append(rec)

    upd = {
        **entry, **base,
        "last_scanned_sha": head_sha,
        "last_scanned_at": _now(),
        "head_commit_date": head.get("head_commit_date", ""),
        "branch": head.get("branch", ""),
        "fresh_total": len(fresh_keys),
        "last_new_roots": len(new),
        "exported_roots": sorted(exported | set(fresh_keys)),
    }
    # M538：在 run() 的 finally 驱逐缓存**之前**留下本地清单版本（只读根清单；
    # 仅作无 release tag 时的兜底证据，是否算已核验由回填函数按占位规则判定）。
    if new:
        local_version, local_version_source = (
            live_hunt_report.detect_local_manifest_version(repo))
        if local_version:
            for rec in new:
                rec["local_version"] = local_version
                rec["local_version_source"] = local_version_source
    return {"records": new, "entry": upd, "skipped_unchanged": False,
            "head_sha": head_sha, "raw_roots": len(roots),
            "recent_files": len(recent),
            "incomplete_dedup": incomplete,
            "incomplete_items": incomplete_items,
            "total_units": int(scan.get("total_units") or 0)}


def _force_rmtree(path: Path) -> bool:
    """Windows 下 .git/objects 是只读文件，直接 rmtree 会静默失败。

    M401：整段包 try/except —— 宿主环境的 safe-delete 钩子会按文件数阈值
    抛异常（`count=9580, threshold=50`），不能让它穿透到 `run()` 的收尾
    阶段；删不掉就返回 False，由调用方记入 `evict_skipped`。
    M513：POSIX 上 `chmod(S_IWRITE)` = `0o200` 会**剥掉目录的 r/x 位**。
    目录一旦失去 x 位，`os.walk` 立刻无法进入、`rmtree` 报 EACCES，留下
    删不掉的死锁残留（Linux 实测：失败仓的缓存永远焚不掉）。目录用
    `S_IRWXU`（0o700，保留 rwx），普通文件用 `S_IRUSR|S_IWUSR`（0o600）。
    """
    try:
        for base, dirs, files in os.walk(path):
            for name in dirs:
                try:
                    os.chmod(os.path.join(base, name), stat.S_IRWXU)
                except OSError:
                    pass
            for name in files:
                try:
                    os.chmod(os.path.join(base, name),
                             stat.S_IRUSR | stat.S_IWUSR)
                except OSError:
                    pass
        try:
            os.chmod(path, stat.S_IRWXU)
        except OSError:
            pass
        shutil.rmtree(path, ignore_errors=True)
    except Exception:                                         # noqa: BLE001
        return False
    return not path.exists()


def _evict(slug: str, evicted: list[str],
           evict_skipped: list[str] | None = None,
           cache_root: Path | str | None = None) -> bool:
    """删掉 .cache/upstream/<repo>，只留报告与账本；拒绝越界路径。

    M401：删除失败（safe-delete 阈值 / ACL / 只读文件）一律安全返回 False，
    并把 slug 记进 `evict_skipped`，绝不中断报告与账本落盘。
    M509：`cache_root` 可注入 —— 冒烟测试必须跑在临时缓存根里，不能把
    仓库真实的 .cache/upstream 当试验场（删不掉就留一堆受限 ACL 目录）。
    """
    root = (Path(cache_root) if cache_root
            else upstream_sync.CACHE_ROOT).resolve()
    # M509：目录探测同样可能抛 PermissionError（受限 ACL / 只读挂载），
    # 探测失败就当作"没有可焚目录"，绝不把异常漏进 run() 的收尾阶段。
    try:
        target = (root / upstream_sync.safe_dirname(slug)).resolve()
        if target.parent != root or not target.is_dir():
            return False
    except OSError:
        return False
    try:
        removed = _force_rmtree(target)
    except Exception:                                         # noqa: BLE001
        removed = False
    if not removed or target.exists():
        if evict_skipped is not None:
            evict_skipped.append(slug)
        return False
    evicted.append(slug)
    return True


def downgrade_wild_authz(record: dict) -> bool:
    """M294：动态野仓模式下的裸 authz 不直接进 A。

    没有“兄弟接口都有鉴权、唯它没有”的反差（置信度非 HIGH），又不是 /admin
    入口的 authz，一律降成 UNVERIFIED_WILD_AUTHZ 压进板块 B。
    """
    if record.get("category") != "authz":
        return False
    if str(record.get("confidence") or "") == "HIGH":
        return False
    # M433：角色/权限分配写接口保留人工复核入口。
    if _is_privilege_assignment(record):
        return False
    routes = [str(r).lower() for r in (record.get("routes") or [])]
    if any("/admin" in r for r in routes):
        return False
    record["status"] = cve_dedup.STATUS_UNKNOWN
    record["noise_code"] = wild_noise.UNVERIFIED_WILD_AUTHZ
    record["reason"] = ("UNVERIFIED_WILD_AUTHZ: 无兄弟鉴权反差且非 /admin 入口，"
                        "野仓模式不直接进 A")
    return True


def _counts(records: list[dict]) -> dict:
    a = sum(1 for r in records if live_hunt_report._board(r) == "A")
    return {"total": len(records), "board_a": a,
            "board_b": len(records) - a}


def _emit_finding_events(records: list[dict], *,
                         events_path: Path | str | None = None,
                         dry_run: bool = False) -> list[str]:
    """M514：把「新的 A 板记录 / 状态变更」自动落进 `finding_events.jsonl`。

    口径刻意保守，避免把事件表刷成流水账：
      · 首次出现的条目不落 B 板（否则每轮几百条 UNKNOWN 直接淹掉历史）；
      · 已出现过的条目只在 **to_status 真的变化**时追加一行；
      · 事件表是 append-only，不覆盖、不重写（tools/finding_events.py 的纪律）。

    `events_path=None` 时**不落盘**：run() 被冒烟/库调用时默认走空转，
    真正的每日巡猎由 `cli.py daily-hunt` 显式传入实盘路径。
    """
    if events_path is None or dry_run:
        return []
    try:
        from tools import finding_events
    except Exception:                                        # noqa: BLE001
        return []
    try:
        existing = {str(e.get("finding_key") or ""):
                    str(e.get("to_status") or "")
                    for e in finding_events.read_events(events_path)}
    except OSError:
        existing = {}
    emitted: list[str] = []
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        key = "|".join(x for x in (
            str(rec.get("slug") or rec.get("repo") or ""),
            str(rec.get("category") or ""),
            str(rec.get("unit") or "")) if x)
        status = str(rec.get("status") or "")
        if not key or not status:
            continue
        prev = existing.get(key, "")
        if prev:
            if prev == status:
                continue
            src = prev
        else:
            if str(live_hunt_report._board(rec) or "") != "A":
                continue
            src = "new"
        try:
            finding_events.append_event(
                key, src, status, actor="daily_hunt",
                note=f"每日巡猎汇总：{rec.get('repo') or rec.get('slug') or ''}",
                path=events_path)
        except (ValueError, OSError):
            continue
        existing[key] = status
        emitted.append(key)
    return emitted


def _header(ledger: list[dict], scout: dict, *, days: int,
            languages: list[str], evicted: list[str], summary: dict,
            blocked: int, cooldown_days: int = 0,
            cooldown_skipped: int = 0, incomplete_dedup: int = 0,
            candidates: int = 0, version_stats: dict | None = None,
            review: dict | None = None,
            incomplete_items: list[dict] | None = None) -> str:
    scanned = [x for x in ledger if x["result"] == "SCANNED"]
    skipped = [x for x in ledger if x["result"] == "SKIPPED"]
    failed = [x for x in ledger if x["result"] == "FAILED"]
    # M467：「候选仓」与「已处理」是两个不同的数：侦察返回 N 个候选，但
    # limit 截断 / 缺 slug 的候选不一定会进账本。两者相等时保持旧的简洁写法
    # （兼容既有断言），不等时把两个数都亮出来，避免"候选 14、账本 12"的
    # 报告与 JSON（daily_meta.candidates / daily_meta.processed）口径撕裂。
    if candidates and candidates != len(ledger):
        _cand = f"候选仓：{candidates}（已处理 {len(ledger)}）"
    else:
        _cand = f"候选仓：{len(ledger)}"
    lines = [
        "## 今日巡猎（daily-hunt）", "",
        f"> 自动流水线：近 {days} 天有提交的 {'/'.join(languages)} 仓 → "
        f"同 HEAD 直接跳过 → 只报新引入或尚未导出的 ZERO_RECORD_FRESH 根因；"
        f"本次即扫即焚 {len(evicted)} 个缓存。",
        "",
        f"- {_cand} ｜ 实扫：{len(scanned)} ｜ "
        f"跳过：{len(skipped)} ｜ 失败：{len(failed)} ｜ "
        f"候选来源：{scout.get('source', '') or '—'}",
        f"- 本次新增根因：{summary['total']} ｜ 板块 A：{summary['board_a']} ｜ "
        f"拦截进 B：{blocked}",
        # M366：这些根因**不在** A/B 任何一行里（非 FRESH 被丢弃），
        # 必须显式报数，否则"NVD 熔断"会让整轮静默变成空报告。
        f"- 证据不足未列：{incomplete_dedup} 条"
        f"（NVD 熔断 / 全网 Issue 限流，未宣称 FRESH，需人工复核）",
    ]
    # M536：侦察阶段前置过滤（教程/工具库/SDK/skills 等无入口仓，0 网络成本）
    # 也必须在报告头有数，否则限流后候选变少会被误读成"凭空丢仓"。
    _dropped_tool = int(scout.get("dropped_tool") or 0)
    if _dropped_tool:
        lines.append(
            f"- 侦察预筛剔除：{_dropped_tool} 个"
            "（工具库/SDK/skills 等无入口仓，未进候选）")
    # M529：数字之外补明细 —— 页眉的 "查重不完整=N" 必须能在正文对上号。
    _dedup_detail = live_hunt_report.format_incomplete_dedup(incomplete_items)
    if incomplete_dedup > 0 and _dedup_detail:
        lines.append("- 查重不完整明细（前 5 条）：")
        lines.extend(_dedup_detail)
    # M495：A 板版本门禁的头部披露（只读回填的结果；不改 A/B 计数）。
    if version_stats and version_stats.get("checked"):
        _vline = (f"- 版本核验（A 板）：已确认 {version_stats.get('verified', 0)} / "
                  f"待确认 {version_stats.get('unverified', 0)}")
        if version_stats.get("unverified"):
            _vline += ("（待确认项 playbook 顶部带 "
                       "[BLOCKER: unverified_version]，禁止外发）")
        lines.append(_vline)
    # M519：异常驱动复核门标 —— 空盘日显式写"无需人工复核"，省掉过盘动作。
    if isinstance(review, dict):
        if review.get("needs_review"):
            _why = "、".join(str(x) for x in (review.get("reasons") or [])) or "—"
            lines.append(f"- 人工复核：**需要**（{_why}）")
        else:
            lines.append("- 人工复核：无需人工复核（A1=0 且无失败/远程雷达异常）")
    lines += [
        f"- 冷却期免克隆：{cooldown_skipped} 个"
        + (f"（--cooldown-days {cooldown_days}：距上次扫描不足 "
           f"{cooldown_days} 天的仓直接 0 秒顺延）" if cooldown_days else "（已关闭）"),
        # M393：侦察阶段按 pushed_at 免克隆排除的未变仓数量。
        f"- 侦察免克隆排除（未变老仓）："
        f"{int(scout.get('dropped_unchanged') or 0)} 个",
    ]
    # M396：缓存命中 / 半途限流回填是「候选为什么够数」的唯二解释，必须
    # 在头部显式披露，否则 403 之后凭空多出的仓会被误读成在线搜索结果。
    _cache_line = live_hunt_report.scout_cache_line(
        scout.get("cache_hits"), scout.get("backfilled"),
        scout.get("cache_backfilled"), scout.get("seed_backfilled"))
    if _cache_line:
        lines.append(_cache_line)
    _scout_err = str(scout.get("error") or "").strip()
    if _scout_err:
        lines.append(f"- 侦察告警：{_scout_err[:300]}")
    lines += ["", "| 仓库 | HEAD | 结果 | 新增 |", "|---|---|---|---|"]
    for x in ledger[:MAX_LEDGER_ROWS]:
        _result = str(x.get("result", ""))
        _reason = str(x.get("reason") or "")
        # M393：FAILED/SKIPPED 必须带简短原因（clone_failed / cooldown_7d /
        # low_units_3 / unchanged_head），消除"空 HEAD + 裸 FAILED"。
        _label = (_result if _result not in ("FAILED", "SKIPPED") or not _reason
                  else f"{_result} ({_reason[:40]})")
        lines.append(f"| {x.get('slug', '')} | "
                     f"{str(x.get('head_sha') or '')[:12]} | "
                     f"{_label} | {x.get('new_roots', 0)} |")
    return "\n".join(lines)


def _snapshot_dir(report: Path, runs_dir: Path | str | None) -> Path:
    """M427：默认与主报告同根的 benchmarks/results/daily_hunt_runs。"""
    if runs_dir:
        return Path(runs_dir)
    return Path(report).parent / "benchmarks" / "results" / "daily_hunt_runs"


def _snapshot_stem(started: str, base: Path) -> str:
    run_id = str(started).replace("-", "").replace(":", "").replace(" ", "_")
    stem = run_id
    n = 1
    while (base / f"{stem}_LIVE_HUNT_REPORT.md").exists():
        n += 1
        stem = f"{run_id}_{n}"
    return stem


def _prune_snapshots(base: Path, keep: int = 30) -> None:
    """M427：只保留最近 keep 份快照（report + json 成对删除）。"""
    try:
        reports = sorted(base.glob("*_LIVE_HUNT_REPORT.md"),
                         key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return
    for old in reports[keep:]:
        for p in (old, old.with_name(
                old.name.replace("_LIVE_HUNT_REPORT.md", "_daily_hunt.json"))):
            try:
                p.unlink()
            except OSError:
                pass


def _should_preserve_root(json_path: Path, *, today: str,
                          offline: bool, scanned: int) -> bool:
    """M540：离线空转（offline=True 且 scanned=0）禁止覆盖同日已有告警或实扫的根产物。"""
    if not offline or int(scanned or 0) > 0:
        return False
    if not json_path.is_file():
        return False
    try:
        prev = json.loads(json_path.read_text(encoding="utf-8"))
    except Exception:                                         # noqa: BLE001
        return False
    if not isinstance(prev, dict):
        return False
    prev_day = str(prev.get("generated_at") or "")[:10]
    if not today or prev_day != today:
        return False
    prev_summary = prev.get("summary") if isinstance(prev.get("summary"), dict) else {}
    prev_daily = prev.get("daily") if isinstance(prev.get("daily"), dict) else {}
    return bool(prev_summary.get("needs_review") is True
                or int(prev_daily.get("scanned") or 0) > 0)


def run(*, languages=("java", "python", "solidity"), days: int = 14,
        limit: int = 10, min_stars: int = 150, max_stars: int = 10000,
        max_roots: int = 5, state_path: Path | str | None = None,
        report: Path | str | None = None, json_path: Path | str | None = None,
        packs_dir: Path | str | None = None, evict_cache: bool = False,
        offline: bool = False, dedup_online: bool = True,
        dry_run: bool = False, max_head_age_days: int = 180,
        repo_timeout: int = 900, cooldown_days: int = DEFAULT_COOLDOWN_DAYS,
        min_units: int = 8,
        recent_boost: bool = True,
        runs_dir: Path | str | None = None,
        cache_root: Path | str | None = None,
        events_path: Path | str | None = None,
        db_path: Path | str | None = None,
        scout_fn=None, sync_fn=None, dedup_fn=None,
        repos: list[str] | None = None) -> dict:
    """M286 主流程；scout_fn / sync_fn 可注入（冒烟测试不联网）。

    M509：`cache_root` 可注入缓存根。默认仍是 `.cache/upstream`；冒烟测试
    传临时目录，保证「即扫即焚」跑在沙箱里而不是仓库真实缓存上。
    M514：`events_path` 可注入事件流；默认 None = 不落盘（库/测试安全），
    只有 `cli.py daily-hunt` 会显式传实盘 `finding_events.jsonl`。
    M517：`db_path` 可注入 SQLite 状态库；默认 None = 不写库（测试安全），
    实盘由 `cli.py daily-hunt` 传 `.state/nexus.db`。
    """
    started = _now()
    state_path = Path(state_path) if state_path else DEFAULT_STATE
    report = Path(report) if report else DEFAULT_REPORT
    json_path = Path(json_path) if json_path else DEFAULT_JSON
    packs_dir = Path(packs_dir) if packs_dir else DEFAULT_PACKS
    scout_fn = scout_fn or target_scout.scout_daily
    sync_fn = sync_fn or upstream_sync.sync_repo
    cache_root = (Path(cache_root) if cache_root
                  else upstream_sync.CACHE_ROOT)
    lang_list = [str(x) for x in languages if str(x).strip()]
    cooldown_days = max(0, int(cooldown_days or 0))

    state = load_state(state_path)
    state.setdefault("repos", {})
    # M346：把仍在冷却期的仓传给侦察器，让它在当前页被冷却仓挤空时
    # 自动翻到下一页；否则 --min-stars 500 会反复抓回同一批老面孔。
    exclude: set[str] = set()
    scanned_at: dict[str, str] = {}
    for _slug, _entry in state["repos"].items():
        # M388：已扫仓的扫描时刻表，供侦察阶段按 pushed_at 免克隆排除。
        if _entry.get("last_scanned_sha") and _entry.get("last_scanned_at"):
            scanned_at[str(_slug)] = str(_entry["last_scanned_at"])
        if cooldown_days > 0:
            _age = last_scan_age_days(_entry)
            if _age is not None and _age < cooldown_days:
                exclude.add(str(_slug))
            # M405：失败/超时仓 3 天冷却 —— 防止 ruoyi-vue-pro 这类
            # 单仓超时在每轮都白卡 300s。只取 min(cooldown_days, 3)。
            _fail_age = last_scan_age_days(
                {"last_scanned_at": str(_entry.get("last_failed_at") or "")})
            if (_fail_age is not None
                    and _fail_age < min(cooldown_days, 3)):
                exclude.add(str(_slug))
    # M369：`--repos` 显式指定重扫名单（跳过侦察，只跑这几仓）。
    if repos:
        items = [{"slug": str(s).strip()} for s in repos if str(s).strip()]
        scout = {"items": items, "source": "explicit_repos"}
    else:
        try:
            scout = scout_fn(languages=lang_list, days=days, limit=limit,
                             min_stars=min_stars, max_stars=max_stars,
                             allow_online=not offline,
                             exclude_slugs=exclude or None,
                             scanned_at=scanned_at or None)
        except TypeError:
            try:
                scout = scout_fn(languages=lang_list, days=days, limit=limit,
                                 min_stars=min_stars, max_stars=max_stars,
                                 allow_online=not offline,
                                 exclude_slugs=exclude or None)
            except TypeError:
                scout = scout_fn(languages=lang_list, days=days, limit=limit,
                                 min_stars=min_stars, max_stars=max_stars,
                                 allow_online=not offline)
        # M293：候选不再硬截断到 limit —— 纯库/无路由仓不占名额，顺延抓下一个。
        items = list(scout.get("items") or [])

    records: list[dict] = []
    ledger: list[dict] = []
    evicted: list[str] = []
    evict_skipped: list[str] = []
    blocked = 0
    incomplete_dedup = 0
    incomplete_items: list[dict] = []
    scanned_slots = 0
    cooldown_skipped = 0
    # M501：本轮扫描仓的 S0 闭环元数据分账（只统计真正实扫的仓）。
    scan_meta = {"repos": 0, "with_security_md": 0,
                 "restricted_ai_policy": 0}

    for _idx, item in enumerate(items):
        if scanned_slots >= max(1, int(limit)):
            # M487.4：名额用完时其余候选逐条入账 SKIPPED(limit_reached)。
            # 旧实现直接 break，11-28「候选 8 / 已处理 7」差 1 即此分支：
            # 账本与候选数对不上，事后无法判断那个仓是被限流还是被丢弃。
            for _rest in items[_idx:]:
                _rs = str(_rest.get("slug") or "").strip() or "(missing_slug)"
                ledger.append({"slug": _rs, "result": "SKIPPED",
                               "reason": "limit_reached"})
            break
        slug = str(item.get("slug") or "").strip()
        if not slug:
            # M467：缺 slug 的候选不再静默丢弃。旧实现直接 continue，于是
            # 侦察返回的候选数（items）与账本行数（ledger）出现差额，报告
            # 头部只报账本数、JSON 报候选数，两个口径对不上。记一条
            # SKIPPED 让 daily_meta["processed"] == len(ledger) 覆盖它。
            ledger.append({"slug": "(missing_slug)", "result": "SKIPPED",
                           "reason": "missing_slug"})
            continue
        entry = dict(state["repos"].get(slug) or {})
        # M299：克隆前冷却期 —— 不足 N 天就免克隆跳过，把名额让给新候选。
        if cooldown_days > 0:
            age_days = last_scan_age_days(entry)
            if age_days is not None and age_days < cooldown_days:
                ledger.append({
                    "slug": slug, "result": "SKIPPED",
                    "reason": f"cooldown_{cooldown_days}d",
                    "age_days": round(age_days, 2),
                    "head_sha": str(entry.get("last_scanned_sha") or "")})
                cooldown_skipped += 1
                continue
            # M405：失败/超时仓 3 天冷却 —— 即使侦察器把 slug 又塞回来，
            # 这里也直接顺延，不再白卡一次克隆超时。
            _fail_age = last_scan_age_days(
                {"last_scanned_at": str(entry.get("last_failed_at") or "")})
            if _fail_age is not None and _fail_age < min(cooldown_days, 3):
                ledger.append({
                    "slug": slug, "result": "SKIPPED",
                    "reason": f"failed_cooldown_{min(cooldown_days, 3)}d",
                    "age_days": round(_fail_age, 2)})
                cooldown_skipped += 1
                continue
        try:
            if offline:
                cached = cache_root / upstream_sync.safe_dirname(slug)
                try:
                    cached_ok = cached.is_dir()
                except OSError:                       # M509：受限目录不炸
                    cached_ok = False
                if not cached_ok:
                    ledger.append({"slug": slug, "result": "SKIPPED",
                                   "reason": "offline_no_cache"})
                    continue
                repo = cached
            else:
                sync = sync_fn(slug)
                if sync.get("status") != "OK":
                    reason = str(sync.get("reason") or "sync_failed")[:200]
                    # M405：失败时间入账，3 天内不再重复拉取。
                    state["repos"][slug] = {
                        **entry, "last_failed_at": _now(),
                        "last_failed_reason": reason}
                    ledger.append({
                        "slug": slug, "result": "FAILED", "reason": reason})
                    continue
                repo = Path(sync["path"])

            # M499③：克隆完成后零 API 本地回填（SECURITY.md / AI_POLICY.md
            # / CONTRIBUTING.md）。失败不阻断选仓/扫描，结果写回 7 天缓存，
            # 下一轮 target_scout 直接复用。
            meta = {k: item.get(k) for k in target_scout.META_FIELDS
                    if item.get(k) is not None}
            # M511：ai_policy 缺失 / 空串统一归一化为 unknown。旧账本里
            # 出现过整列空白（侦察缓存写回 None），报告侧读到的就是空字段，
            # 无法区分"没查过"与"查过但没策略文件"。
            meta["ai_policy"] = _norm_ai_policy(meta.get("ai_policy"))
            try:
                local_meta = target_scout.backfill_meta_from_repo(
                    repo, slug,
                    last_commit_at=str(item.get("pushed_at")
                                       or meta.get("last_commit_at") or ""))
                for _key in target_scout.META_FIELDS:
                    if local_meta.get(_key) is not None:
                        meta[_key] = local_meta[_key]
            except Exception:                                # noqa: BLE001
                pass

            res = process_repo(slug, repo, entry, dedup_online=dedup_online,
                               max_roots=max_roots,
                               max_head_age_days=max_head_age_days,
                               dedup_fn=dedup_fn, repo_timeout=repo_timeout,
                               recent_boost=recent_boost)
            # M499：元数据挂到本轮记录上（M501 的 signal/分档直接消费）。
            # M511：A/B 记录的 ai_policy 也统一归一化 —— 侦察缓存里出现过
            # 空串，apply_meta_to_item 只跳过 None，空串会原样落到记录上。
            for _rec in res.get("records") or []:
                target_scout.apply_meta_to_item(_rec, meta)
                _rec["ai_policy"] = _norm_ai_policy(_rec.get("ai_policy"))
            if res["skipped_unchanged"]:
                state["repos"][slug] = res["entry"]
                ledger.append({"slug": slug, "result": "SKIPPED",
                               "head_sha": res["head_sha"],
                               "reason": "unchanged_head"})
                continue

            units = int(res.get("total_units") or 0)
            if units == 0:
                # M293③：纯库/文档仓，没有任何入口 —— 记账但不占当天名额。
                state["repos"][slug] = res["entry"]
                ledger.append({"slug": slug, "result": "SKIPPED",
                               "head_sha": res["head_sha"],
                               "reason": wild_noise.ZERO_ENTRY_LIB})
                continue
            # M339：2–7 个路由的本地小包装器不占实扫名额；但已经出现
            # ZERO_RECORD_FRESH 板块 A 根因的仓必须放行，不能把真洞一起跳掉。
            if (0 < units < int(min_units or 0)
                    and not any(r.get("status") == "ZERO_RECORD_FRESH"
                                for r in (res.get("records") or []))):
                state["repos"][slug] = res["entry"]
                ledger.append({"slug": slug, "result": "SKIPPED",
                               "head_sha": res["head_sha"],
                               "reason": f"low_units_{units}"})
                continue
            # M343：全噪仓退还实扫名额。若一个仓没有任何 FRESH 根因，且
            # 所有根因都被 wild_noise 判为 LOCAL_LOOPBACK_ONLY / DEMO_CONTROLLER，
            # 它本质上是本机桌面工具或纯演示工程 —— 记账防重扫，但不占名额。
            raw_records = list(res.get("records") or [])
            all_noise = bool(raw_records) and all(
                str(r.get("noise_code") or "") in {
                    wild_noise.LOCAL_LOOPBACK_ONLY,
                    wild_noise.DEMO_CONTROLLER}
                for r in raw_records)
            if (int(res["entry"].get("fresh_total") or 0) == 0
                    and all_noise):
                state["repos"][slug] = res["entry"]
                ledger.append({"slug": slug, "result": "SKIPPED",
                               "head_sha": res["head_sha"],
                               "reason": "all_local_or_demo"})
                continue

            new: list[dict] = []
            for rec in res["records"]:
                # M304：降噪/提拔已在 process_repo 的联网查重之前完成，
                # 这里只做计数与 authz 置信度门槛，不再重复读文件。
                if rec.get("noise_code"):
                    blocked += 1
                elif downgrade_wild_authz(rec):
                    blocked += 1
                new.append(rec)

            incomplete_dedup += int(res.get("incomplete_dedup") or 0)
            if len(incomplete_items) < 20:
                incomplete_items.extend(
                    (res.get("incomplete_items") or [])[:20 - len(incomplete_items)])
            records.extend(new)
            state["repos"][slug] = res["entry"]
            scanned_slots += 1
            scan_meta["repos"] += 1
            if meta.get("has_security_md") is True:
                scan_meta["with_security_md"] += 1
            if str(meta.get("ai_policy") or "") == \
                    target_scout.AI_POLICY_RESTRICTED:
                scan_meta["restricted_ai_policy"] += 1
            ledger.append({"slug": slug, "result": "SCANNED",
                           "head_sha": res["head_sha"],
                           "new_roots": len(new),
                           "fresh_total": res["entry"].get("fresh_total", 0),
                           "has_security_md": meta.get("has_security_md"),
                           "ai_policy": _norm_ai_policy(
                               meta.get("ai_policy"))})
        except Exception as e:                                # noqa: BLE001
            reason = f"{type(e).__name__}: {e}"[:300]
            # M405：超时/异常同样入账（last_failed_at），避免下一轮再卡 300s。
            state["repos"][slug] = {
                **entry, "last_failed_at": _now(),
                "last_failed_reason": reason[:200]}
            ledger.append({"slug": slug, "result": "FAILED",
                           "reason": reason})
        finally:
            # M295：缓存清理放进 finally —— 扫描失败/超时也不留 50MB 垃圾。
            # M401：safe-delete 阈值/ACL 拦截时只记 skipped，绝不中断报告落盘。
            if evict_cache and not dry_run:
                try:
                    _evict(slug, evicted, evict_skipped,
                           cache_root=cache_root)
                except Exception:                             # noqa: BLE001
                    evict_skipped.append(slug)

    # M359：started_at 是入口开始时刻，generated_at 必须是**完成**时刻 ——
    # 旧实现两者共用 started，报告时间戳比实际完成早 10 分钟（扫描 4 个仓
    # 的真实耗时），看起来像报告比数据旧。
    finished = _now()
    # M495：汇总阶段对 A 板做一次只读版本回填（本地元数据/缓存 tag），
    # 产出 version_verified；不改 status / by_status，不联网。
    version_stats = live_hunt_report.backfill_version_evidence(records)
    summary = _counts(records)
    # M514：A 板新记录 / 状态变更 → 追加 actor="daily_hunt" 事件（默认空转）。
    emitted_events = _emit_finding_events(records, events_path=events_path,
                                          dry_run=dry_run)
    daily_meta = {
        "started_at": started, "generated_at": finished,
        "languages": lang_list, "days": days,
        # M467：两个口径分开报 —— candidates 是侦察返回的候选总数，
        # processed 是真正走进账本（实扫 / 跳过 / 失败）的条数。报告头部
        # 与这里取同一份数，缺 slug 的候选现在也占一行 SKIPPED。
        "candidates": len(items),
        "processed": len(ledger),
        "scanned": sum(1 for x in ledger if x["result"] == "SCANNED"),
        "skipped": sum(1 for x in ledger if x["result"] == "SKIPPED"),
        "failed": sum(1 for x in ledger if x["result"] == "FAILED"),
        "new_roots": summary["total"], "board_a": summary["board_a"],
        "blocked": blocked, "evicted": evicted,
        # M495：A 板版本门禁分账（只读回填；unverified 项禁止外发）。
        "version_verified": version_stats["verified"],
        "version_unverified": version_stats["unverified"],
        "version_blocked": version_stats["blocked"][:20],
        # M501：S0 闭环元数据（本轮实扫仓；空值不冒充 False）。
        "meta_repos": scan_meta["repos"],
        "with_security_md": scan_meta["with_security_md"],
        "restricted_ai_policy": scan_meta["restricted_ai_policy"],
        "meta_cache_hits": int(scout.get("meta_cache_hits") or 0),
        "meta_probes": int(scout.get("meta_probes") or 0),
        "meta_degraded": int(scout.get("meta_degraded") or 0),
        "dropped_dead": int(scout.get("dropped_dead") or 0),
        "dropped_zombie": int(scout.get("dropped_zombie") or 0),
        "dropped_tool": int(scout.get("dropped_tool") or 0),
        "evict_skipped": evict_skipped,
        "incomplete_dedup": incomplete_dedup,
        # M529：查重不完整明细（最多 20 条；报告正文只列前 5 条）。
        "incomplete_dedup_items": incomplete_items[:20],
        "recent_90d_roots": sum(1 for r in records if r.get("recent_90d")),
        "cooldown_days": cooldown_days,
        "min_units": int(min_units or 0),
        "cooldown_skipped": cooldown_skipped,
        "scout_source": scout.get("source", ""),
        # M393：侦察阶段按 pushed_at 免克隆排除的未变仓 + 限流/告警原文。
        "dropped_unchanged": int(scout.get("dropped_unchanged") or 0),
        "scout_error": str(scout.get("error") or "")[:400],
        # M396：JSON 侧同源披露，报告头部与 daily 元数据取同一份数。
        # M405：回填来源分账（缓存池 / 离线种子）。
        "cache_hits": int(scout.get("cache_hits") or 0),
        "backfilled": int(scout.get("backfilled") or 0),
        "cache_backfilled": int(scout.get("cache_backfilled") or 0),
        "seed_backfilled": int(scout.get("seed_backfilled") or 0),
        "state_path": str(state_path),
    }
    if events_path is not None:
        daily_meta["events_emitted"] = len(emitted_events)

    # M519：异常驱动复核门标。先写 daily 再算（failed/incomplete_dedup 在
    # daily_meta 里），结果同时进 summary（JSON 机器事实源）与报告头。
    _review = live_hunt_report.compute_needs_review(records, daily_meta)
    summary["needs_review"] = _review["needs_review"]
    daily_meta["needs_review"] = _review["needs_review"]
    daily_meta["needs_review_reasons"] = list(_review["reasons"])

    if dry_run:
        return {"ok": True, "dry_run": True, "scout": scout, "ledger": ledger,
                "records": records, "summary": summary, "daily": daily_meta,
                "state_path": str(state_path), "report": str(report),
                "json": str(json_path), "evicted": evicted,
                "evict_skipped": evict_skipped, "run_snapshot": ""}

    # M427：每次 run 落一份不可变快照，开发/发版顺手跑不会覆盖定时巡猎产出。
    _snap_base = _snapshot_dir(report, runs_dir)
    _snap_base.mkdir(parents=True, exist_ok=True)
    _snap_stem = _snapshot_stem(started, _snap_base)
    _snap_report = _snap_base / f"{_snap_stem}_LIVE_HUNT_REPORT.md"
    _snap_json = _snap_base / f"{_snap_stem}_daily_hunt.json"
    daily_meta["run_snapshot"] = str(_snap_report)

    _preserve_root = _should_preserve_root(
        json_path, today=finished[:10], offline=bool(offline),
        scanned=int(daily_meta.get("scanned") or 0))
    daily_meta["root_preserved"] = _preserve_root
    _out_report = _snap_report if _preserve_root else report
    _out_json = _snap_json if _preserve_root else json_path

    live_hunt_report.write_outputs(
        records, _out_report, _out_json, packs_dir, generated_at=finished,
        header_extra=_header(ledger, scout, days=days, languages=lang_list,
                             evicted=evicted, summary=summary,
                             blocked=blocked, cooldown_days=cooldown_days,
                             cooldown_skipped=cooldown_skipped,
                             incomplete_dedup=incomplete_dedup,
                             incomplete_items=incomplete_items,
                             candidates=len(items),
                             version_stats=version_stats,
                             review=_review),
        with_confidence=True, extra={"daily": daily_meta},
        summary_extra={"with_security_md": scan_meta["with_security_md"],
                       "restricted_ai_policy": scan_meta["restricted_ai_policy"],
                       "needs_review": _review["needs_review"],
                       "needs_review_reasons": list(_review["reasons"])})
    try:
        if not _preserve_root:
            shutil.copyfile(report, _snap_report)
            shutil.copyfile(json_path, _snap_json)
        _prune_snapshots(_snap_base)
    except OSError:
        daily_meta["run_snapshot"] = ""
    save_state(state_path, state)
    # M517：可选双写 SQLite（默认 None = 测试/库调用不碰库；失败不阻断）。
    if db_path is not None:
        try:
            from core.context import state_store as _store
            _store.save_daily_run(
                db_path, records, daily_meta, generated_at=finished,
                needs_review=_review["needs_review"])
            daily_meta["db_written"] = True
        except Exception:                                  # noqa: BLE001
            daily_meta["db_written"] = False

    return {"ok": True, "dry_run": False, "scout": scout, "ledger": ledger,
            "records": records, "summary": summary, "daily": daily_meta,
            "state_path": str(state_path), "report": str(report),
            "json": str(json_path), "evicted": evicted,
            "evict_skipped": evict_skipped,
            "run_snapshot": daily_meta.get("run_snapshot", "")}
