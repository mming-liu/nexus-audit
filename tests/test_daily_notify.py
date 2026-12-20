"""daily-hunt 飞书推送的离线单测：级别判定、跳过条件、参数拼装与异常降级。

不联网：runner 用 FakeRunner 替身，绝不调用真实飞书接口。
"""
from __future__ import annotations

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import cli  # noqa: E402


def _make_res(board_a: int = 0, board_b: int = 2, *, dry_run: bool = False) -> dict:
    return {
        "ok": True,
        "dry_run": dry_run,
        "report": "LIVE_HUNT_REPORT.md",
        "daily": {
            "candidates": 12,
            "new_roots": 3,
            "board_a": board_a,
            "blocked": board_b,
            "cooldown_skipped": 5,
        },
    }


class FakeRunner:
    def __init__(self, raise_exc: Exception | None = None):
        self.calls: list[dict] = []
        self._raise = raise_exc

    def __call__(self, cmd, *, cwd=None, timeout=None, capture_output=None,
                 text=None, check=None):
        if self._raise is not None:
            raise self._raise
        self.calls.append({"cmd": cmd, "cwd": cwd, "timeout": timeout})
        return {"returncode": 0, "stdout": "", "stderr": ""}


# --- 级别判定 ---

@pytest.mark.parametrize("board_a,expected", [
    (1, "warn"),
    (7, "warn"),
    (0, "info"),
    (None, "info"),
])
def test_daily_hunt_level(board_a, expected):
    assert cli._daily_hunt_level(board_a) == expected


# --- 跳过条件 ---

def test_notify_skipped_by_flag():
    assert cli._daily_hunt_notify_skipped(no_notify=True, dry_run=False) is True


def test_notify_skipped_by_dry_run():
    assert cli._daily_hunt_notify_skipped(no_notify=False, dry_run=True) is True


def test_notify_skipped_by_env(monkeypatch):
    monkeypatch.setenv("NEXUS_NO_NOTIFY", "1")
    assert cli._daily_hunt_notify_skipped(False, False) is True


def test_notify_skipped_by_pytest_env(monkeypatch):
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "test_x")
    assert cli._daily_hunt_notify_skipped(False, False) is True


def test_notify_not_skipped_by_default(monkeypatch):
    monkeypatch.delenv("NEXUS_NO_NOTIFY", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    assert cli._daily_hunt_notify_skipped(False, False) is False


# --- 推送参数拼装 ---

def test_notify_warn_when_board_a_hit():
    runner = FakeRunner()
    res = _make_res(board_a=3, board_b=2)
    ok = cli._notify_daily_hunt(res, runner=runner)
    assert ok is True
    assert len(runner.calls) == 1
    cmd = runner.calls[0]["cmd"]
    assert "--project" in cmd and cmd[cmd.index("--project") + 1] == "nexus-audit"
    assert "--level" in cmd and cmd[cmd.index("--level") + 1] == "warn"
    body = cmd[cmd.index("--body") + 1]
    assert "候选 12" in body
    assert "新增根因 3" in body
    assert "板块 A 3" in body
    assert "板块 B 2" in body
    assert "冷却跳过 5" in body
    assert "LIVE_HUNT_REPORT.md" in body
    assert runner.calls[0]["cwd"] == cli.AGENT_HUB_ROOT
    assert runner.calls[0]["timeout"] == 15


def test_notify_info_when_no_board_a():
    runner = FakeRunner()
    res = _make_res(board_a=0, board_b=4)
    cli._notify_daily_hunt(res, runner=runner)
    cmd = runner.calls[0]["cmd"]
    assert cmd[cmd.index("--level") + 1] == "info"


def test_notify_dry_run_does_not_call_runner():
    runner = FakeRunner()
    res = _make_res(board_a=3, dry_run=True)
    assert cli._notify_daily_hunt(res, runner=runner) is False
    assert runner.calls == []


def test_notify_no_notify_does_not_call_runner():
    runner = FakeRunner()
    res = _make_res(board_a=3)
    assert cli._notify_daily_hunt(res, no_notify=True, runner=runner) is False
    assert runner.calls == []


def test_notify_runner_exception_degrades_silently():
    runner = FakeRunner(raise_exc=RuntimeError("boom"))
    res = _make_res(board_a=1)
    # 不抛异常，返回 False，daily-hunt 退出码与输出不受影响。
    assert cli._notify_daily_hunt(res, runner=runner) is False
