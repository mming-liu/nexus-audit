"""M517：单文件 SQLite 统一状态层（`core/context/state_store.py`）。

为什么单文件库：cases.json / finding_events.jsonl / daily_hunt.json / 账本
各管一段状态，问一句"这单多久没动、闭环率多少、哪个仓还没 SECURITY.md"
就要同时读四份文件再手工对账。SQLite（Python 内置 `sqlite3`，零新依赖）
把五类事实收进一个文件，JSON / Markdown 仍是**唯一对外产物**（100% 向后
兼容），库只是可重建的派生索引。

五张表：
  targets   仓级元数据与闭环就绪度（slug 主键）
  scans     每轮巡猎的汇总（run_id 主键）
  findings  每条根因的当前状态（finding_key 主键）
  events    状态流转事件（append-only，唯一键防重复迁移）
  cases     交单台账（case_id 主键）

纪律：
  · 幂等：`sync_from_files()` 连跑两遍行数不膨胀；
  · 沙箱：`db_path=` / `NEXUS_STATE_DB` 可注入，测试全跑临时库；
  · 失败不阻断：所有写入入口都由调用方 try/except 包住，库坏了不能把
    报告/账本/交单流程打死。
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = ROOT / ".state" / "nexus.db"
DEFAULT_CASES = ROOT / "cve_submission_kit" / "cases.json"
DEFAULT_EVENTS = ROOT / "benchmarks" / "results" / "finding_events.jsonl"
DEFAULT_DAILY_JSON = ROOT / "benchmarks" / "results" / "daily_hunt.json"

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    slug                TEXT PRIMARY KEY,
    stars               INTEGER,
    has_security_md     INTEGER,
    has_published_ghsa  INTEGER,
    ai_policy           TEXT,
    last_commit_at      TEXT,
    last_scanned_at     TEXT,
    last_failed_at      TEXT,
    closure_readiness   REAL,
    updated_at          TEXT
);
CREATE TABLE IF NOT EXISTS scans (
    run_id          TEXT PRIMARY KEY,
    generated_at    TEXT,
    candidates      INTEGER,
    scanned         INTEGER,
    skipped         INTEGER,
    failed          INTEGER,
    board_a         INTEGER,
    board_b         INTEGER,
    needs_review    INTEGER,
    summary_json    TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    finding_key         TEXT PRIMARY KEY,
    run_id              TEXT,
    slug                TEXT,
    category            TEXT,
    entry_kind          TEXT,
    file                TEXT,
    line                INTEGER,
    unit                TEXT,
    board               TEXT,
    status              TEXT,
    value_tier          TEXT,
    noise_code          TEXT,
    reachability_status TEXT,
    version_verified    INTEGER,
    first_seen_at       TEXT,
    last_seen_at        TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT,
    finding_key  TEXT,
    from_status  TEXT,
    to_status    TEXT,
    actor        TEXT,
    note         TEXT,
    UNIQUE (ts, finding_key, from_status, to_status, actor, note)
);
CREATE TABLE IF NOT EXISTS cases (
    case_id             TEXT PRIMARY KEY,
    slug                TEXT,
    cwe                 TEXT,
    channel             TEXT,
    external_id         TEXT,
    status              TEXT,
    submitted_at        TEXT,
    last_followup_at    TEXT,
    closed_with_credit  INTEGER,
    kit_path            TEXT,
    updated_at          TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_slug   ON findings(slug);
CREATE INDEX IF NOT EXISTS idx_findings_board  ON findings(board);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_events_key      ON events(finding_key);
CREATE INDEX IF NOT EXISTS idx_scans_gen       ON scans(generated_at);
"""


# ---------------- 连接与建表 ----------------

def resolve_db_path(db_path: Path | str | None = None) -> Path:
    """显式参数 > `NEXUS_STATE_DB` > `.state/nexus.db`。"""
    if db_path:
        return Path(db_path)
    env = str(os.environ.get("NEXUS_STATE_DB") or "").strip()
    if env:
        return Path(env)
    return DEFAULT_DB


def connect(db_path: Path | str | None = None, *, in_memory: bool = False
            ) -> sqlite3.Connection:
    """打开库（自动建父目录 + 建表）。`:memory:` 用于一次性统计。"""
    if in_memory:
        conn = sqlite3.connect(":memory:")
    else:
        path = resolve_db_path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    init_schema(conn)
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    """幂等建表 + 索引（可反复调用）。"""
    conn.executescript(SCHEMA)
    conn.commit()


# ---------------- 写入 ----------------

def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _bool_int(value) -> int | None:
    if value is None or value == "":
        return None
    return 1 if bool(value) else 0


def closure_readiness(has_security_md, has_published_ghsa) -> float:
    """闭环就绪度 0–1：有 SECURITY.md 算 0.6，有历史 GHSA 算 0.4。

    两者都有 = 1.0（维护者既开私密通道、又走过披露流程）；两者都没查过
    （None）记 0.0 —— 报告侧要显式区分"没查"和"查了没有"时看原始列。
    """
    score = 0.0
    if has_security_md is True:
        score += 0.6
    if has_published_ghsa is True:
        score += 0.4
    return round(score, 2)


def upsert_target(conn: sqlite3.Connection, slug: str, *,
                  stars=None, has_security_md=None,
                  has_published_ghsa=None, ai_policy=None,
                  last_commit_at=None, last_scanned_at=None,
                  last_failed_at=None) -> None:
    if not str(slug or "").strip():
        return
    readiness = closure_readiness(has_security_md, has_published_ghsa)
    conn.execute(
        """INSERT INTO targets (slug, stars, has_security_md,
                                has_published_ghsa, ai_policy, last_commit_at,
                                last_scanned_at, last_failed_at,
                                closure_readiness, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(slug) DO UPDATE SET
             stars=COALESCE(excluded.stars, targets.stars),
             has_security_md=COALESCE(excluded.has_security_md,
                                      targets.has_security_md),
             has_published_ghsa=COALESCE(excluded.has_published_ghsa,
                                         targets.has_published_ghsa),
             ai_policy=COALESCE(excluded.ai_policy, targets.ai_policy),
             last_commit_at=COALESCE(excluded.last_commit_at,
                                     targets.last_commit_at),
             last_scanned_at=COALESCE(excluded.last_scanned_at,
                                      targets.last_scanned_at),
             last_failed_at=COALESCE(excluded.last_failed_at,
                                     targets.last_failed_at),
             closure_readiness=MAX(targets.closure_readiness,
                                   excluded.closure_readiness),
             updated_at=excluded.updated_at""",
        (str(slug), stars, _bool_int(has_security_md),
         _bool_int(has_published_ghsa),
         (str(ai_policy) if ai_policy not in (None, "") else None),
         last_commit_at, last_scanned_at, last_failed_at, readiness, _now()))


def upsert_case(conn: sqlite3.Connection, case: dict) -> None:
    if not isinstance(case, dict) or not str(case.get("case_id") or ""):
        return
    conn.execute(
        """INSERT INTO cases (case_id, slug, cwe, channel, external_id,
                              status, submitted_at, last_followup_at,
                              closed_with_credit, kit_path, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(case_id) DO UPDATE SET
             slug=excluded.slug, cwe=excluded.cwe, channel=excluded.channel,
             external_id=excluded.external_id, status=excluded.status,
             submitted_at=excluded.submitted_at,
             last_followup_at=excluded.last_followup_at,
             closed_with_credit=excluded.closed_with_credit,
             kit_path=excluded.kit_path, updated_at=excluded.updated_at""",
        (str(case["case_id"]), case.get("slug"), case.get("cwe"),
         case.get("channel"), case.get("external_id"), case.get("status"),
         case.get("submitted_at"), case.get("last_followup_at"),
         _bool_int(case.get("closed_with_credit")) or 0,
         case.get("kit_path"), _now()))


def append_event(conn: sqlite3.Connection, record: dict) -> bool:
    """事件写库；唯一键冲突返回 False（幂等迁移的关键）。"""
    if not isinstance(record, dict):
        return False
    cur = conn.execute(
        """INSERT OR IGNORE INTO events
           (ts, finding_key, from_status, to_status, actor, note)
           VALUES (?,?,?,?,?,?)""",
        (str(record.get("ts") or _now()),
         str(record.get("finding_key") or ""),
         str(record.get("from_status") or ""),
         str(record.get("to_status") or ""),
         str(record.get("actor") or "system"),
         str(record.get("note") or "")))
    return cur.rowcount > 0


def finding_key_of(rec: dict) -> str:
    return "|".join(x for x in (
        str(rec.get("slug") or rec.get("repo") or ""),
        str(rec.get("category") or ""),
        str(rec.get("unit") or "")) if x)


def run_id_of(daily: dict, generated_at: str = "") -> str:
    """稳定 run_id：同一份 daily 汇总反复同步得到同一个键。"""
    basis = "|".join([str(daily.get("started_at") or ""),
                      str(generated_at or daily.get("generated_at") or ""),
                      str(daily.get("scanned") or "")])
    return "run-" + hashlib.sha1(basis.encode("utf-8")).hexdigest()[:16]


def save_run(conn: sqlite3.Connection, records: list[dict],
             daily: dict, *, generated_at: str = "",
             needs_review: bool | None = None) -> str:
    """写一轮扫描：scans + findings + targets（幂等）。返回 run_id。"""
    daily = daily if isinstance(daily, dict) else {}
    generated_at = str(generated_at or daily.get("generated_at") or _now())
    run_id = run_id_of(daily, generated_at)
    conn.execute(
        """INSERT INTO scans (run_id, generated_at, candidates, scanned,
                              skipped, failed, board_a, board_b,
                              needs_review, summary_json)
           VALUES (?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(run_id) DO UPDATE SET
             generated_at=excluded.generated_at,
             candidates=excluded.candidates, scanned=excluded.scanned,
             skipped=excluded.skipped, failed=excluded.failed,
             board_a=excluded.board_a, board_b=excluded.board_b,
             needs_review=excluded.needs_review,
             summary_json=excluded.summary_json""",
        (run_id, generated_at, int(daily.get("candidates") or 0),
         int(daily.get("scanned") or 0), int(daily.get("skipped") or 0),
         int(daily.get("failed") or 0), int(daily.get("board_a") or 0),
         int(daily.get("board_b") or 0),
         _bool_int(needs_review), json.dumps(daily, ensure_ascii=False)))
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        key = finding_key_of(rec)
        if not key:
            continue
        board = ""
        tier = ""
        try:
            from core.context.live_hunt_report import _board, value_tier
            board = str(_board(rec) or "")
            tier = str(value_tier(rec) or "")
        except Exception:                                     # noqa: BLE001
            pass
        conn.execute(
            """INSERT INTO findings
                 (finding_key, run_id, slug, category, entry_kind, file,
                  line, unit, board, status, value_tier, noise_code,
                  reachability_status, version_verified,
                  first_seen_at, last_seen_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(finding_key) DO UPDATE SET
                 run_id=excluded.run_id, board=excluded.board,
                 status=excluded.status, value_tier=excluded.value_tier,
                 noise_code=excluded.noise_code,
                 reachability_status=excluded.reachability_status,
                 version_verified=excluded.version_verified,
                 last_seen_at=excluded.last_seen_at""",
            (key, run_id, str(rec.get("slug") or ""),
             str(rec.get("category") or ""), str(rec.get("entry_kind") or ""),
             str(rec.get("file") or ""), int(rec.get("line") or 0),
             str(rec.get("unit") or ""), board,
             str(rec.get("status") or ""), tier,
             str(rec.get("noise_code") or ""),
             str(rec.get("reachability_status") or ""),
             _bool_int(rec.get("version_verified")),
             generated_at, generated_at))
        slug = str(rec.get("slug") or "")
        if slug:
            upsert_target(
                conn, slug,
                has_security_md=rec.get("has_security_md"),
                has_published_ghsa=rec.get("has_published_ghsa"),
                ai_policy=rec.get("ai_policy"),
                last_commit_at=str(rec.get("head_commit_date") or "") or None,
                last_scanned_at=generated_at)
    conn.commit()
    return run_id


# ---------------- 幂等迁移 ----------------

def _load_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def sync_from_files(*, cases_path: Path | str | None = None,
                    events_path: Path | str | None = None,
                    daily_json_path: Path | str | None = None,
                    db_path: Path | str | None = None,
                    conn: sqlite3.Connection | None = None) -> dict:
    """把三份文件幂等导入库；连跑两遍行数不变。

    返回 {"cases", "events", "scans", "findings", "targets"} 的**总行数**，
    便于冒烟直接断言"第二遍不膨胀"。
    """
    own = conn is None
    conn = conn or connect(db_path)

    cases = _load_json(Path(cases_path) if cases_path else DEFAULT_CASES)
    for case in cases.get("cases") or []:
        upsert_case(conn, case)

    ev_path = Path(events_path) if events_path else DEFAULT_EVENTS
    if ev_path.is_file():
        for raw in ev_path.read_text(encoding="utf-8").splitlines():
            text = raw.strip()
            if not text:
                continue
            try:
                item = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                append_event(conn, item)

    daily_path = Path(daily_json_path) if daily_json_path else DEFAULT_DAILY_JSON
    if daily_path.is_file():
        payload = _load_json(daily_path)
        daily = payload.get("daily") if isinstance(payload, dict) else None
        records = payload.get("records") if isinstance(payload, dict) else None
        if isinstance(daily, dict):
            summary = payload.get("summary") or {}
            save_run(conn, records or [], daily,
                     generated_at=str(daily.get("generated_at") or ""),
                     needs_review=summary.get("needs_review"))

    counts = counts_of(conn)
    if own:
        conn.close()
    return counts


def counts_of(conn: sqlite3.Connection) -> dict:
    out = {}
    for table in ("cases", "events", "scans", "findings", "targets"):
        out[table] = int(conn.execute(
            f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    return out


def save_case(db_path: Path | str | None, case: dict) -> bool:
    """双写入口（CLI case-update）：失败返回 False，绝不抛给调用方。"""
    if db_path is None:
        return False
    try:
        conn = connect(db_path)
        try:
            upsert_case(conn, case)
            conn.commit()
        finally:
            conn.close()
        return True
    except Exception:                                          # noqa: BLE001
        return False


def save_event(db_path: Path | str | None, record: dict) -> bool:
    """双写入口（verifier / daily-hunt 事件）：失败返回 False。"""
    if db_path is None:
        return False
    try:
        conn = connect(db_path)
        try:
            ok = append_event(conn, record)
            conn.commit()
        finally:
            conn.close()
        return ok
    except Exception:                                          # noqa: BLE001
        return False


def save_daily_run(db_path: Path | str | None, records: list[dict],
                   daily: dict, *, generated_at: str = "",
                   needs_review: bool | None = None) -> bool:
    """双写入口（daily-hunt）：一轮扫描整体落库，失败不阻断主流程。"""
    if db_path is None:
        return False
    try:
        conn = connect(db_path)
        try:
            save_run(conn, records, daily, generated_at=generated_at,
                     needs_review=needs_review)
        finally:
            conn.close()
        return True
    except Exception:                                          # noqa: BLE001
        return False


# ---------------- 统计 ----------------

def health_summary(conn: sqlite3.Connection) -> dict:
    """`cli.py stats` 的数据源：一轮 SQL 出健康看板。"""
    scans = int(conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0])
    tiers = {str(row[0] or "?"): int(row[1]) for row in conn.execute(
        "SELECT COALESCE(value_tier,'?'), COUNT(*) FROM findings "
        "GROUP BY value_tier")}
    status_dist = {str(row[0] or "?"): int(row[1]) for row in conn.execute(
        "SELECT COALESCE(status,'?'), COUNT(*) FROM findings "
        "GROUP BY status")}
    channel_dist = {str(row[0] or "?"): int(row[1]) for row in conn.execute(
        "SELECT COALESCE(channel,'?'), COUNT(*) FROM cases GROUP BY channel")}
    case_status = {str(row[0] or "?"): int(row[1]) for row in conn.execute(
        "SELECT COALESCE(status,'?'), COUNT(*) FROM cases GROUP BY status")}
    submitted = int(conn.execute(
        "SELECT COUNT(*) FROM cases WHERE COALESCE(submitted_at,'') <> ''"
    ).fetchone()[0])
    closed = int(conn.execute(
        "SELECT COUNT(*) FROM cases WHERE closed_with_credit=1").fetchone()[0])
    tgt_total = int(conn.execute("SELECT COUNT(*) FROM targets").fetchone()[0])
    tgt_known = int(conn.execute(
        "SELECT COUNT(*) FROM targets WHERE has_security_md IS NOT NULL"
    ).fetchone()[0])
    tgt_sec = int(conn.execute(
        "SELECT COUNT(*) FROM targets WHERE has_security_md=1").fetchone()[0])
    return {
        "scan_runs": scans,
        "tiers": {k: tiers.get(k, 0) for k in ("A1", "A2", "A3")},
        "tiers_other": {k: v for k, v in tiers.items()
                        if k not in ("A1", "A2", "A3")},
        "cases": {
            "total": sum(case_status.values()),
            "submitted": submitted,
            "closed_with_credit": closed,
            "closure_rate": round(closed / submitted, 3) if submitted else 0.0,
            "by_status": case_status,
            "by_channel": channel_dist,
        },
        "findings_by_status": status_dist,
        "targets": {
            "total": tgt_total,
            "security_md_known": tgt_known,
            "with_security_md": tgt_sec,
            "security_md_ratio": (round(tgt_sec / tgt_known, 3)
                                  if tgt_known else 0.0),
        },
    }
