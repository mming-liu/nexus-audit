"""M496：`finding_events.jsonl` 追加式事件表（append-only）。

为什么要单独一张表：`cases.json` 只保存**当前状态**，一问"这单等了多久、
催过几次、为什么归档"就得翻聊天记录。事件表把每次状态流转/跟进落成
一行 JSON，保留历史、不覆盖，后续才能算闭环率、误报率、单 case 人时。

字段固定（缺一不可）：
     ts            ISO-8601 时间（写库时刻，可显式传入做历史回填）
     finding_key   `<owner/repo>|<category>|<unit>`（与 live-hunt 记录同构）
     from_status   流转前状态；新建用 "new"
     to_status     流转后状态
     actor         human | agent | backfill | system | verifier | daily_hunt
     note          自由文本（不外发；不写攻击载荷/凭据）

纪律：
  · 只追加（"a" 模式），**不覆盖、不重写、不删除**；
  · 读取按行解析，坏行跳过并计数，绝不因一行坏数据丢整份历史；
  · 本模块不做网络请求，不修改任何源码或交单包。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EVENTS = ROOT / "benchmarks" / "results" / "finding_events.jsonl"
FIELDS = ("ts", "finding_key", "from_status", "to_status", "actor", "note")
ACTORS = ("human", "agent", "backfill", "verifier", "system", "daily_hunt")


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _validate(finding_key: str, from_status: str, to_status: str,
              actor: str) -> None:
    if not str(finding_key or "").strip():
        raise ValueError("finding_key 不能为空")
    if not str(from_status or "").strip():
        raise ValueError("from_status 不能为空")
    if not str(to_status or "").strip():
        raise ValueError("to_status 不能为空")
    if str(actor or "") not in ACTORS:
        raise ValueError(f"actor 必须是 {ACTORS} 之一，收到 {actor!r}")


def append_event(finding_key: str, from_status: str, to_status: str, *,
                 actor: str = "human", note: str = "", ts: str | None = None,
                 path: Path | str | None = None) -> dict:
    """追加一行事件并返回该行（append-only，永不改写已有行）。"""
    _validate(finding_key, from_status, to_status, actor)
    record = {
        "ts": str(ts or _now_iso()),
        "finding_key": str(finding_key),
        "from_status": str(from_status),
        "to_status": str(to_status),
        "actor": str(actor),
        "note": str(note or ""),
    }
    target = Path(path) if path else DEFAULT_EVENTS
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, sort_keys=False) + "\n"
    with target.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)
    return record


def read_events(path: Path | str | None = None,
                include_bad: bool = False) -> list[dict]:
    """按写入顺序读取全部事件；坏行默认跳过（include_bad 时返回 _bad 行）。"""
    target = Path(path) if path else DEFAULT_EVENTS
    if not target.is_file():
        return []
    out: list[dict] = []
    for lineno, raw in enumerate(target.read_text(encoding="utf-8")
                                  .splitlines(), 1):
        text = raw.strip()
        if not text:
            continue
        try:
            item = json.loads(text)
        except json.JSONDecodeError:
            if include_bad:
                out.append({"_bad": True, "_line": lineno, "raw": text[:200]})
            continue
        if not isinstance(item, dict):
            if include_bad:
                out.append({"_bad": True, "_line": lineno, "raw": text[:200]})
            continue
        out.append(item)
    return out


def events_for(finding_key: str,
               path: Path | str | None = None) -> list[dict]:
    """某条 finding 的事件流（按时间顺序 = 文件顺序）。"""
    key = str(finding_key or "")
    return [e for e in read_events(path) if e.get("finding_key") == key]


def last_status(finding_key: str,
                path: Path | str | None = None) -> str:
    """事件流里最后一条 to_status（没有记录返回空串）。"""
    history = events_for(finding_key, path)
    return str(history[-1].get("to_status") or "") if history else ""
