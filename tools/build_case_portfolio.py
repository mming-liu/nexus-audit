"""M496：从 `cve_submission_kit/cases.json` 生成脱敏单页资产索引。

只读约定：
  · 只读 cases.json，**不写回** cases.json，不碰任何交单包；
  · 输出 `docs/CASE_PORTFOLIO.md` 是可再生成的派生物（唯一写入目标）；
  · `--check` 只校验 cases.json 与磁盘上的索引是否一致，不落盘。

脱敏约定（本页可对外展示）：
  · 不含攻击载荷、PoC、联系人/邮箱、私有讨论链接；
  · 外部编号（CAN / GHSA / Issue）一律掩码，完整编号只在内部
    cases.json / 交单包里；
  · `closed_with_credit=false` 时不得写成"已闭环 / 已致谢"。

用法：
    python tools/build_case_portfolio.py            # 生成/刷新索引
    python tools/build_case_portfolio.py --check    # 门禁用：漂移即非 0
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CASES = ROOT / "cve_submission_kit" / "cases.json"
DEFAULT_OUT = ROOT / "docs" / "CASE_PORTFOLIO.md"

CHANNELS = ("ghsa", "mitre", "issue", "archived_only")
STATUSES = ("pending_review", "pending_triage", "archived")
REQUIRED_FIELDS = ("case_id", "slug", "cwe", "channel", "external_id",
                   "status", "submitted_at", "last_followup_at",
                   "closed_with_credit", "kit_path")


class CaseDataError(ValueError):
    """cases.json 结构/字段不合法（门禁必须红，不允许静默修正）。"""


def load_cases(path: Path | str | None = None) -> dict:
    p = Path(path) if path else DEFAULT_CASES
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except OSError as e:
        raise CaseDataError(f"读不到 {p}: {e}") from e
    except json.JSONDecodeError as e:
        raise CaseDataError(f"{p} 不是合法 JSON: {e}") from e
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list):
        raise CaseDataError("cases.json 缺少 cases 数组")
    seen: set[str] = set()
    for i, case in enumerate(cases, 1):
        if not isinstance(case, dict):
            raise CaseDataError(f"第 {i} 单不是对象")
        missing = [f for f in REQUIRED_FIELDS if f not in case]
        if missing:
            raise CaseDataError(f"第 {i} 单缺字段: {missing}")
        cid = str(case.get("case_id") or "")
        if not cid:
            raise CaseDataError(f"第 {i} 单 case_id 为空")
        if cid in seen:
            raise CaseDataError(f"case_id 重复: {cid}")
        seen.add(cid)
        if not str(case.get("slug") or "").strip():
            raise CaseDataError(f"{cid}: slug 为空")
        if str(case.get("channel")) not in CHANNELS:
            raise CaseDataError(f"{cid}: channel 非 {CHANNELS}")
        if str(case.get("status")) not in STATUSES:
            raise CaseDataError(f"{cid}: status 非 {STATUSES}")
        if not isinstance(case.get("closed_with_credit"), bool):
            raise CaseDataError(f"{cid}: closed_with_credit 必须是 bool")
        kit = ROOT / str(case.get("kit_path") or "")
        if not kit.is_file():
            raise CaseDataError(f"{cid}: kit_path 不存在 {case.get('kit_path')}")
    data["_path"] = str(p)
    return data


def _mask_id(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return "—"
    if text.startswith("CAN-"):
        tail = re.sub(r"[^0-9]", "", text)[-4:] or "????"
        return f"CAN-••••-{tail}"
    if text.startswith("GHSA-"):
        tail = text.rsplit("-", 1)[-1]
        return f"GHSA-••••-••••-{tail}"
    if text.startswith("#"):
        return "#••"
    return "•••"


def _counts(cases: list[dict]) -> dict:
    by_channel = {c: 0 for c in CHANNELS}
    by_status = {s: 0 for s in STATUSES}
    for case in cases:
        by_channel[str(case["channel"])] += 1
        by_status[str(case["status"])] += 1
    submitted = sum(1 for c in cases if str(c.get("submitted_at") or "").strip())
    credited = sum(1 for c in cases if c.get("closed_with_credit") is True)
    return {"total": len(cases), "submitted": submitted,
            "archived_only": by_channel["archived_only"],
            "credited": credited, "by_channel": by_channel,
            "by_status": by_status}


# ---------------- M522：披露 SLA 提醒 + 维护者活性预检 ----------------
#
# 交单不是"发出去就完事"：GHSA/CAN 走完流程少则两周、多则两月，没人盯就
# 烂在 pending 里。这里只做**确定性节点提醒**，不做自动外发、不改 cases.json。

SLA_STAGES = (
    (30, "escalate", "止损：转 archived_only 或转 MITRE（附完整时间线）"),
    (14, "switch_channel", "换通道/备用邮箱（GHSA 无回应时走 maintainer 私信）"),
    (7, "first_followup", "首次跟进：在原线程 @ 维护者并补最小复现"),
)
SLA_ACTIVE_STATUSES = ("pending_review", "pending_triage")
BOT_LOGINS = ("dependabot[bot]", "renovate[bot]", "github-actions[bot]",
              "codecov[bot]", "Copilot")


def _parse_day(value) -> "dt.date | None":
    text = str(value or "").strip()
    if len(text) < 10:
        return None
    try:
        return dt.date.fromisoformat(text[:10])
    except ValueError:
        return None


def _parse_ts(value) -> float | None:
    """ISO-8601 / epoch → epoch 秒；无时区标记按 UTC 解释（与报告口径一致）。"""
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        day = _parse_day(text)
        if day is None:
            return None
        parsed = dt.datetime(day.year, day.month, day.day)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.timestamp()


def _today(now=None) -> "dt.date":
    if now is None:
        return dt.date.today()
    if isinstance(now, dt.datetime):
        return now.date()
    if isinstance(now, dt.date):
        return now
    return dt.datetime.fromisoformat(str(now).replace("Z", "+00:00")).date()


def evaluate_case_sla(cases, *, now=None) -> list[dict]:
    """在途单子的 SLA 提醒（纯函数，按逾期天数降序）。

    · 计时起点 = `last_followup_at`（若有），否则 `submitted_at`；
    · `>=7d` 首次跟进、`>=14d` 换通道、`>=30d` 止损转档/转 MITRE；
    · 只对 `pending_review` / `pending_triage` 生效，`archived` 不再提醒；
    · 缺日期的单子给 `stage="unscheduled"`（先补台账，不猜天数）。
    """
    today = _today(now)
    rows: list[dict] = []
    for case in cases or []:
        if not isinstance(case, dict):
            continue
        status = str(case.get("status") or "")
        if status not in SLA_ACTIVE_STATUSES:
            continue
        base = _parse_day(case.get("last_followup_at")) \
            or _parse_day(case.get("submitted_at"))
        row = {
            "case_id": str(case.get("case_id") or ""),
            "status": status,
            "channel": str(case.get("channel") or ""),
            "external_id": str(case.get("external_id") or ""),
            "base_date": base.isoformat() if base else "",
        }
        if base is None:
            row.update({"days": 0, "stage": "unscheduled",
                        "action": "补 submitted_at / last_followup_at"})
            rows.append(row)
            continue
        days = max(0, (today - base).days)
        stage, action = "none", ""
        for threshold, name, text in SLA_STAGES:
            if days >= threshold:
                stage, action = name, text
                break
        row.update({"days": days, "stage": stage, "action": action})
        rows.append(row)
    rows.sort(key=lambda r: (-r["days"], r["case_id"]))
    return rows


def summarize_sla(alerts) -> dict:
    """把 `evaluate_case_sla` 的结果压成看板计数（供 CLI/JSON 共用）。"""
    buckets = {"T+30": 0, "T+14": 0, "T+7": 0, "on_track": 0, "unscheduled": 0}
    for alert in alerts or []:
        stage = str(alert.get("stage") or "")
        if stage == "escalate":
            buckets["T+30"] += 1
        elif stage == "switch_channel":
            buckets["T+14"] += 1
        elif stage == "first_followup":
            buckets["T+7"] += 1
        elif stage == "unscheduled":
            buckets["unscheduled"] += 1
        else:
            buckets["on_track"] += 1
    buckets["total"] = len(alerts or [])
    buckets["overdue"] = buckets["T+7"] + buckets["T+14"] + buckets["T+30"]
    return buckets


def check_maintainer_liveness(events_or_issues, *, now=None,
                              window_days: int = 30,
                              maintainer_logins=()) -> dict:
    """外发前预检：目标仓近 `window_days` 天有没有**真人维护者**活动。

    `events_or_issues` 每项至少要有 `actor`（或 `author`）与
    `created_at`（或 `ts` / `committed_at`）；bot 与空 actor 一律不计。
    给了 `maintainer_logins` 就只认名单内的人（区分"社区路人回复"）。
    """
    now_ts = _parse_ts(now) if now is not None else time.time()
    if now_ts is None:
        now_ts = time.time()
    cutoff = now_ts - max(1, int(window_days)) * 86400
    allowed = {str(x).lower() for x in (maintainer_logins or [])}
    kept: list[tuple[float, str]] = []
    skipped_bot = 0
    for item in events_or_issues or []:
        if not isinstance(item, dict):
            continue
        actor = str(item.get("actor") or item.get("author") or "").strip()
        if not actor:
            continue
        low = actor.lower()
        if low.endswith("[bot]") or low in {b.lower() for b in BOT_LOGINS}:
            skipped_bot += 1
            continue
        if allowed and low not in allowed:
            continue
        ts = _parse_ts(item.get("created_at") or item.get("ts")
                       or item.get("committed_at"))
        if ts is None or ts < cutoff:
            continue
        kept.append((ts, actor))
    kept.sort()
    last_ts, last_actor = (kept[-1] if kept else (0.0, ""))
    return {
        "alive": bool(kept),
        "count": len(kept),
        "window_days": int(window_days),
        "last_at": (dt.datetime.fromtimestamp(
            last_ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if kept else ""),
        "last_actor": last_actor,
        "stale_days": (round((now_ts - last_ts) / 86400.0, 1)
                       if kept else None),
        "skipped_bot": skipped_bot,
    }


def render(data: dict, generated_at: str | None = None) -> str:
    cases = data["cases"]
    stats = _counts(cases)
    generated_at = generated_at or time.strftime("%Y-%m-%d %H:%M:%S")
    closure = (stats["credited"] / stats["total"]) if stats["total"] else 0.0
    lines = [
        "# CASE PORTFOLIO — 披露资产索引（脱敏）",
        "",
        f"> 生成：{generated_at} ｜ 事实源：`cve_submission_kit/cases.json`"
        f"（schema {data.get('schema_version', 1)}）",
        "> 只读派生页：不含攻击载荷、PoC、联系人或私有讨论链接；"
        "外部编号已掩码。**CAN ≠ CVE**，且“已建档”不等于“漏洞成立”。",
        "",
        "## 一、总量",
        "",
        "| 指标 | 值 |",
        "|---|---|",
        f"| 建档单数 | **{stats['total']}** |",
        f"| 已对外提交 | {stats['submitted']} |",
        f"| 仅归档未外发 | {stats['archived_only']} |",
        f"| 已获致谢关闭 | {stats['credited']} |",
        "| 渠道 | " + " / ".join(
            f"{k} {v}" for k, v in stats["by_channel"].items()) + " |",
        "| 状态 | " + " / ".join(
            f"{k} {v}" for k, v in stats["by_status"].items()) + " |",
        "",
        "## 二、单页索引",
        "",
        "| # | case_id | 仓库 | CWE | 渠道 | 外部编号（掩码） | 状态 | 提交 | 最近跟进 | 致谢 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for i, case in enumerate(cases, 1):
        lines.append(
            f"| {i} | `{case['case_id']}` | {case['slug']} | {case['cwe']} | "
            f"{case['channel']} | {_mask_id(case.get('external_id', ''))} | "
            f"{case['status']} | {case.get('submitted_at') or '—'} | "
            f"{case.get('last_followup_at') or '—'} | "
            f"{'yes' if case.get('closed_with_credit') else 'false'} |")
    lines += [
        "",
        "## 三、口径（别把数量当战果）",
        "",
        f"- {stats['total']} 单 = 已建档的交单包，不代表 "
        f"{stats['total']} 个已确认漏洞；`pending_*` 一律按"
        "“等待对方处理”计，不按“已确认”计。",
        "- `CAN-*` 是 MITRE 工单号（预留/跟踪），不是 CVE 编号；"
        "只有出现公开 CVE 记录才能写“已分配”。",
        f"- `closed_with_credit=true` 当前 {stats['credited']} 单；"
        "没有公开致谢证据之前，任何文档不得写“已闭环/已致谢”。",
        "- 归档未外发（`archived_only`）不进入提交率分母的“已提交”列。",
        "",
        "## 四、指标口径（为后续统计打底）",
        "",
        "| 指标 | 公式 | 当前值 |",
        "|---|---|---|",
        f"| 提交率 | submitted / total | {stats['submitted']}/{stats['total']} |",
        f"| 闭环率 | closed_with_credit / total | {closure:.2f} |",
        "| 误报率 | 人工标注 false_positive / 已核验 | n/a（未采集标注） |",
        "| 单 case 人时 | 事件表首末 ts 差值 | n/a（事件流刚建立，历史为回填） |",
        "",
        "> 事件流：`benchmarks/results/finding_events.jsonl`（append-only）。"
        "历史行 `actor=backfill`，来源见各行 `note`；不回写、不覆盖。",
        "",
    ]
    return "\n".join(lines)


def _generated_at_of(text: str) -> str | None:
    m = re.search(r"^> 生成：([^｜]+?) ｜", text, re.M)
    return m.group(1).strip() if m else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="从 cases.json 生成脱敏资产索引（只读汇总）")
    ap.add_argument("--cases", default=str(DEFAULT_CASES))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--check", action="store_true",
                    help="只校验索引是否与 cases.json 一致（漂移返回 1）")
    args = ap.parse_args(argv)
    try:
        data = load_cases(args.cases)
    except CaseDataError as e:
        print(f"[FAIL] cases.json: {e}", file=sys.stderr)
        return 2
    out = Path(args.out)
    if args.check:
        if not out.is_file():
            print(f"[FAIL] 索引不存在：{out}", file=sys.stderr)
            return 1
        current = out.read_text(encoding="utf-8")
        expected = render(data, _generated_at_of(current))
        if current.rstrip("\n") != expected.rstrip("\n"):
            print(f"[FAIL] {out} 与 cases.json 不一致，请重新生成",
                  file=sys.stderr)
            return 1
        print(f"[OK] {out} 与 cases.json 一致"
              f"（{len(data['cases'])} 单）")
        return 0
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(data), encoding="utf-8")
    stats = _counts(data["cases"])
    print(f"[OK] {out} 已生成（{stats['total']} 单 / 已提交 "
          f"{stats['submitted']} / 归档 {stats['archived_only']}）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
