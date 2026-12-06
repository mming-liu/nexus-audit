"""Web 动态沙箱验证器（M503：双态负对照契约）。

**M503 起，单态断言不再算实证。** 旧实现里 `default_llm_poc_generator`
内置了一个恒返回 `{"ok": True}` 的 `simulate_delete` 演示桩，测试因此
必然断言失败，`verify_finding()` 把"断言失败"直接当成"漏洞复现" →
`verified=True`。这是把假桩的失败当成证据，比漏报更危险。

现在的契约（Two-State Verification Contract）：
  · 同一份安全回归测试必须在两态各跑一次：
      pre_patch  —— 未打补丁：预期 FAIL（复现缺陷）
      post_patch —— 应用候选补丁后：预期 PASS（证明补丁生效）
  · 只有 `pre=FAIL & post=PASS` 才允许 `verified=True`；
  · 其它组合落到 `patch_ineffective` / `inconclusive` /
    `unverified_single_state` / `env_error`，一律 `verified=False`；
  · 测试脚本里检测到假桩标记（`simulate_delete` / `always_pass` 等）
    直接判 `unverified_single_state`，不执行；
  · 非 A1 条目（或未显式 `--force-tier`）直接 `skipped_non_a1`，0 执行。

执行仍走可注入的本地子进程执行器（离线测试无需 Docker）。
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Callable

from core.models import VulnHypothesis, PoCResult

# 状态判定枚举（严格互斥）。
STATUS_VERIFIED = "verified"
STATUS_PATCH_INEFFECTIVE = "patch_ineffective"
STATUS_INCONCLUSIVE = "inconclusive"
STATUS_SINGLE_STATE = "unverified_single_state"
STATUS_ENV_ERROR = "env_error"
STATUS_SKIPPED_NON_A1 = "skipped_non_a1"
VERIFICATION_STATUSES = (
    STATUS_VERIFIED, STATUS_PATCH_INEFFECTIVE, STATUS_INCONCLUSIVE,
    STATUS_SINGLE_STATE, STATUS_ENV_ERROR, STATUS_SKIPPED_NON_A1,
)
STATE_PASS = "PASS"
STATE_FAIL = "FAIL"
STATE_ERROR = "ERROR"
STATE_MISSING = "MISSING"

# 假桩标记：命中即 `unverified_single_state`，不执行、不产生"证据"。
STUB_MARKERS = (
    "simulate_delete",
    "离线演示桩",
    "always_pass",
    "fake_pass",
    'return {"ok": true}',
    "return {'ok': true}",
)
DEFAULT_TEST_FILE = "test_security.py"
DEFAULT_EVIDENCE_DIR = (Path(__file__).resolve().parents[2] / "benchmarks" /
                        "results" / "verification_evidence")


def _evidence_dir(explicit: Path | str | None = None) -> Path:
    """证据目录：显式参数 > NEXUS_VERIFICATION_EVIDENCE_DIR > 仓库默认。

    测试用环境变量或显式参数落到沙箱，绝不污染实盘证据目录。
    """
    if explicit is not None:
        return Path(explicit)
    env = (os.getenv("NEXUS_VERIFICATION_EVIDENCE_DIR") or "").strip()
    return Path(env) if env else DEFAULT_EVIDENCE_DIR


def _sha256_text(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def finding_key_for(record: dict | None) -> str:
    """`<slug>|<category>|<unit>`（与 finding_events.jsonl 同构）。"""
    if not isinstance(record, dict):
        return ""
    slug = str(record.get("slug") or record.get("repo") or "").strip()
    cat = str(record.get("category") or "").strip()
    unit = str(record.get("unit") or "").strip()
    return "|".join(x for x in (slug, cat, unit) if x)


@dataclasses.dataclass
class VerificationResult:
    """一次双态验证的结构化结果（可直接落盘成证据）。"""

    finding_key: str = ""
    verification_status: str = STATUS_ENV_ERROR
    verified: bool = False
    pre_patch: str = STATE_MISSING
    post_patch: str = STATE_MISSING
    pre_patch_exit_code: int | None = None
    post_patch_exit_code: int | None = None
    patch_diff_sha256: str = ""
    test_command: list[str] = dataclasses.field(default_factory=list)
    duration_ms: int = 0
    stub_detected: bool = False
    reason: str = ""
    evidence_path: str = ""
    ts: str = ""
    value_tier: str = ""

    def evidence_summary(self) -> dict:
        return {
            "pre_patch": self.pre_patch,
            "post_patch": self.post_patch,
            "patch_diff_sha256": self.patch_diff_sha256,
            "test_command": list(self.test_command),
            "evidence_path": self.evidence_path,
            "ts": self.ts,
        }

    def to_evidence(self) -> dict:
        data = dataclasses.asdict(self)
        data["verified"] = bool(self.verified)
        data["evidence_summary"] = self.evidence_summary()
        return data


def _classify_exit(rc: int | None, output: str = "") -> str:
    """子进程退出码 → PASS / FAIL / ERROR。

    pytest 语义：0 通过；1 测试失败；5 未收集到测试。5 记为 PASS 会落到
    `inconclusive`（空测试不能证明任何事），而不是 env_error —— 这正是
    "空测试/恒通测试"反例的预期路径。2/3/4 与 124/127 是环境/用法错误。
    """
    if rc is None:
        return STATE_ERROR
    if rc == 0 or rc == 5:
        return STATE_PASS
    if rc in (2, 3, 4, 124, 127):
        return STATE_ERROR
    if "EXEC_ERROR" in str(output or ""):
        return STATE_ERROR
    return STATE_FAIL


def attach_verification(record: dict, result: VerificationResult) -> dict:
    """M504/M505：把双态结果挂到 live-hunt 记录上（只读之外的唯一写点）。

    `verification_evidence` 只在 `verified` 时写入；非 verified 状态
    清空该字段，避免下游把旧证据误读成当前结论。
    """
    if not isinstance(record, dict):
        return record
    record["verification_status"] = result.verification_status
    record["verification_reason"] = result.reason
    if result.verification_status == STATUS_VERIFIED:
        record["verification_evidence"] = result.evidence_summary()
    else:
        record["verification_evidence"] = None
    return record


class LocalExecutor:
    """本地子进程执行器（无 Docker 时的退化通道）。"""

    def run(self, cmd: list[str], timeout: int = 120,
            cwd: str | Path | None = None) -> tuple[int, str]:
        try:
            p = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout, cwd=cwd, encoding="utf-8",
                               errors="replace")
            return p.returncode, (p.stdout + "\n" + p.stderr)
        except subprocess.TimeoutExpired:
            return 124, "TIMEOUT: 脚本执行超时"
        except OSError as e:
            return 127, f"EXEC_ERROR: {type(e).__name__}: {e}"


def _read_text(path: Path, limit: int = 200_000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _stub_hit(texts: list[str]) -> str:
    blob = "\n".join(texts).lower()
    for marker in STUB_MARKERS:
        if marker.lower() in blob:
            return marker
    return ""


class TwoStateVerifier:
    """双态负对照验证器：pre_patch 必须 FAIL、post_patch 必须 PASS。"""

    def __init__(self, executor=None, python: str | None = None,
                 evidence_dir: Path | str | None = None,
                 events_path: Path | str | None = None,
                 db_path: Path | str | None = None):
        self.executor = executor or LocalExecutor()
        self.python = python
        self.evidence_dir = evidence_dir
        self.events_path = events_path
        # M517：可选 SQLite 双写；None = 不写库（冒烟/库调用默认安全）。
        self.db_path = db_path

    # ---- 公共入口 -------------------------------------------------
    def verify(self, *, pre_patch_dir: Path | str | None = None,
               post_patch_dir: Path | str | None = None,
               finding_key: str = "", test_file: str = DEFAULT_TEST_FILE,
               test_command: list[str] | None = None,
               value_tier: str | None = None, record: dict | None = None,
               force_tier: bool = False, patch_diff: str = "",
               evidence_dir: Path | str | None = None,
               events_path: Path | str | None = None,
               timeout: int = 120) -> VerificationResult:
        started = time.perf_counter()
        record = record if isinstance(record, dict) else {}
        finding_key = (str(finding_key or "").strip()
                       or finding_key_for(record) or "unknown")
        tier = self._resolve_tier(record, value_tier)
        result = VerificationResult(finding_key=finding_key,
                                    value_tier=tier,
                                    patch_diff_sha256=_sha256_text(patch_diff))
        # ① A1 门控：非 A1 / B 板不执行（force_tier 仅测试/人工显式放行）。
        board_ok = True
        if record.get("status"):
            try:
                from core.context.live_hunt_report import _board
                board_ok = str(_board(record) or "") == "A"
            except Exception:                                # noqa: BLE001
                board_ok = True
        if (tier != "A1" or not board_ok) and not force_tier:
            result.verification_status = STATUS_SKIPPED_NON_A1
            if not board_ok:
                result.reason = "非 A 板记录；只对 A 板 A1 做双态验证"
            else:
                result.reason = (f"value_tier={tier or 'unknown'} 非 A1；"
                                 f"只对 A1 做双态验证")
            return self._finish(result, started, evidence_dir, events_path)
        pre = Path(pre_patch_dir) if pre_patch_dir else None
        post = Path(post_patch_dir) if post_patch_dir else None
        if pre is None or not pre.is_dir():
            result.verification_status = STATUS_ENV_ERROR
            result.reason = "pre_patch_dir_missing"
            return self._finish(result, started, evidence_dir, events_path)
        test_file = str(test_file or DEFAULT_TEST_FILE)
        pre_test = pre / test_file
        if not pre_test.is_file():
            result.verification_status = STATUS_ENV_ERROR
            result.reason = "test_file_missing_in_pre_patch"
            return self._finish(result, started, evidence_dir, events_path)
        # ② 假桩检测：脚本自己造假，后面跑什么都不可信。
        post_test = (post / test_file) if post and post.is_dir() else None
        texts = [_read_text(pre_test)]
        if post_test is not None:
            texts.append(_read_text(post_test))
        stub = _stub_hit(texts)
        if stub:
            result.stub_detected = True
            result.reason = f"stub_marker_detected: {stub}"
        # ③ 缺 post 对照：单态一律不算实证。
        if post is None or not post.is_dir():
            result.verification_status = STATUS_SINGLE_STATE
            if not result.reason:
                result.reason = "post_patch_dir_missing"
            return self._finish(result, started, evidence_dir, events_path)
        if stub:
            result.verification_status = STATUS_SINGLE_STATE
            result.reason = f"stub_marker_detected: {stub}"
            return self._finish(result, started, evidence_dir, events_path)
        if post_test is None or not post_test.is_file():
            result.verification_status = STATUS_ENV_ERROR
            result.reason = "test_file_missing_in_post_patch"
            return self._finish(result, started, evidence_dir, events_path)
        # ④ 同一份测试、两态各跑一次（cwd 指向各自工作目录）。
        py = self.python or _find_python()
        cmd = list(test_command) if test_command else [
            py, "-m", "pytest", "-x", "-q", test_file]
        result.test_command = [str(x) for x in cmd]
        pre_rc, pre_out = self.executor.run(cmd, timeout=timeout, cwd=pre)
        result.pre_patch_exit_code = pre_rc
        result.pre_patch = _classify_exit(pre_rc, pre_out)
        if result.pre_patch == STATE_ERROR:
            result.verification_status = STATUS_ENV_ERROR
            result.reason = "pre_patch_execution_error"
            return self._finish(result, started, evidence_dir, events_path)
        post_rc, post_out = self.executor.run(cmd, timeout=timeout, cwd=post)
        result.post_patch_exit_code = post_rc
        result.post_patch = _classify_exit(post_rc, post_out)
        if result.post_patch == STATE_ERROR:
            result.verification_status = STATUS_ENV_ERROR
            result.reason = "post_patch_execution_error"
            return self._finish(result, started, evidence_dir, events_path)
        # ⑤ 严格互斥状态机（唯一 verified 分支）。
        if result.pre_patch == STATE_FAIL and result.post_patch == STATE_PASS:
            result.verification_status = STATUS_VERIFIED
            result.verified = True
            result.reason = "two_state_control_passed"
        elif result.pre_patch == STATE_FAIL and result.post_patch == STATE_FAIL:
            result.verification_status = STATUS_PATCH_INEFFECTIVE
            result.reason = "patch_does_not_change_test_outcome"
        else:
            # pre=PASS（无论 post）：测试没命中问题。
            result.verification_status = STATUS_INCONCLUSIVE
            result.reason = "pre_patch_did_not_reproduce"
        return self._finish(result, started, evidence_dir, events_path)

    # ---- 内部 ------------------------------------------------------
    @staticmethod
    def _resolve_tier(record: dict, value_tier: str | None) -> str:
        tier = str(value_tier or record.get("value_tier") or "").strip()
        if tier:
            return tier
        if not record:
            return ""
        try:
            from core.context.live_hunt_report import value_tier as _tier
            return str(_tier(record) or "").strip()
        except Exception:                                    # noqa: BLE001
            return ""

    def _finish(self, result: VerificationResult, started: float,
                evidence_dir: Path | str | None,
                events_path: Path | str | None) -> VerificationResult:
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        result.ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        self._write_evidence(result, evidence_dir)
        self._append_event(result, events_path)
        return result

    def _write_evidence(self, result: VerificationResult,
                        evidence_dir: Path | str | None) -> None:
        root = _evidence_dir(evidence_dir or self.evidence_dir)
        try:
            root.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha1(
                f"{result.finding_key}|{result.pre_patch}|{result.post_patch}|"
                f"{result.patch_diff_sha256}|{time.time()}".encode("utf-8")
            ).hexdigest()[:16]
            path = root / f"{digest}_{result.verification_status}.json"
            tmp = root / f"{path.stem}.{os.getpid()}.tmp"
            tmp.write_text(json.dumps(result.to_evidence(), ensure_ascii=False,
                                      indent=2), encoding="utf-8")
            tmp.replace(path)
            result.evidence_path = str(path)
        except OSError as e:
            result.reason = (result.reason + f"; evidence_write_failed: "
                             f"{type(e).__name__}").strip("; ")

    def _append_event(self, result: VerificationResult,
                      events_path: Path | str | None) -> None:
        try:
            from tools.finding_events import append_event
            target = events_path or self.events_path
            record = append_event(
                result.finding_key, "unverified",
                result.verification_status, actor="verifier",
                ts=result.ts,
                note=(f"two-state pre={result.pre_patch} "
                      f"post={result.post_patch} "
                      f"patch_sha256={result.patch_diff_sha256[:16]} "
                      f"tier={result.value_tier or 'unknown'} "
                      f"evidence={result.evidence_path}"),
                path=target)
        except Exception as e:                              # noqa: BLE001
            # 审计写失败不改变验证结论，但必须留痕。
            result.reason = (result.reason + f"; event_append_failed: "
                             f"{type(e).__name__}").strip("; ")
            return
        # M517：可选双写 SQLite（与 JSONL 同一行事实；失败不改变结论）。
        db_path = self.db_path
        if db_path is not None:
            try:
                from core.context import state_store
                state_store.save_event(db_path, record)
            except Exception:                               # noqa: BLE001
                pass


class WebDockerVerifier:
    """兼容旧入口：单态调用一律 `unverified_single_state`（M503）。

    `cli.py hunt` 仍会调用 `verify_finding()`，但这里**不再执行任何
    PoC**：没有 pre/post 两态目录就无法证明"补丁真的改变了测试结果"，
    跑一次断言失败只会重演旧假验证洞。需要实证时改用
    `TwoStateVerifier.verify(pre_patch_dir=..., post_patch_dir=...)`。
    """

    def __init__(self, poc_generator: Callable[[VulnHypothesis], str] | None = None,
                 executor=None, self_heal: Callable[[str, str], str] | None = None,
                 python: str | None = None, max_retries: int = 3):
        self.poc_generator = poc_generator or default_llm_poc_generator
        self.executor = executor or LocalExecutor()
        self.self_heal = self_heal
        self.python = python
        self.max_retries = max_retries

    def verify_finding(self, h: VulnHypothesis,
                       workdir: str | Path | None = None) -> PoCResult:
        result = PoCResult(hypothesis=h)
        result.verified = False
        result.sandbox_ran = False
        result.output_digest = (
            f"M503 single-state rejected: verification_status="
            f"{STATUS_SINGLE_STATE}（需要 pre_patch FAIL + post_patch PASS 双态证据）")
        return result


def default_llm_poc_generator(h: VulnHypothesis) -> str:
    """离线兜底模板：**不再生成 simulate_delete 假桩**。

    M503 后单态断言没有证据价值，模板显式 skip，避免把"模板失败"
    当成"漏洞复现"。真正的验证必须由两态夹具提供。
    """
    return '''"""离线兜底 PoC 模板（M503）
本模板不包含任何 simulate_delete 假桩；单态运行不构成实证。
"""
import pytest

pytest.skip(
    "offline PoC template is not a two-state verification; "
    "supply pre_patch/post_patch fixtures",
    allow_module_level=True,
)
'''


def _find_python() -> str:
    import sys
    return sys.executable
