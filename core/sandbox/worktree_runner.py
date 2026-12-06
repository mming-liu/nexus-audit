"""M521：`git worktree` 自动双态执行器。

为什么需要它：手工双态验证要求人先准备两棵"补丁前 / 补丁后"的树，再跑
`TwoStateVerifier`。真实流程里这一步最容易出错 —— 忘了还原、把补丁打在
原仓库上、跑完留下半棵工作树。`WorktreeRunner` 把这段做成一条命令：

    原仓库（只读，绝不 checkout / apply）
      ├─ git worktree add --detach tmp/pre  HEAD   → pre 树
      └─ git worktree add --detach tmp/post HEAD   → post 树 + git apply 补丁

然后把两棵树交给 `TwoStateVerifier.verify()`（pre 必须 FAIL / post 必须
PASS），最后在 `finally` 里 `worktree remove --force` + `worktree prune`，
**无论成功失败都零残留、零改动原仓库**。

安全边界：
  · 只读原仓库：唯一允许的写操作是 worktree 元数据（add/remove/prune），
    不切换分支、不改 HEAD、不在主工作树上 apply；
  · 补丁先在 post 树 `git apply --check`，失败即 `patch_apply_error`；
  · `GIT_TERMINAL_PROMPT=0`，不会卡在凭据提示上。
"""
from __future__ import annotations

import dataclasses
import json
import os
import shlex
import subprocess
import tempfile
import time
from pathlib import Path

from core.sandbox.web_docker_verifier import (
    DEFAULT_TEST_FILE, TwoStateVerifier,
)

STATUS_PATCH_APPLY_ERROR = "patch_apply_error"
STATUS_WORKTREE_ERROR = "worktree_error"


@dataclasses.dataclass
class WorktreeRunResult:
    """一次自动双态验证的结果（可直接 JSON 序列化）。"""

    finding_key: str = ""
    value_tier: str = ""
    verification_status: str = ""
    verified: bool = False
    ref: str = "HEAD"
    pre_patch_dir: str = ""
    post_patch_dir: str = ""
    patch_file: str = ""
    patch_apply_ok: bool = False
    patch_apply_error: str = ""
    cleanup_ok: bool = False
    worktrees_before: int = 0
    worktrees_after: int = 0
    duration_ms: int = 0
    reason: str = ""
    verification: dict = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict:
        data = dataclasses.asdict(self)
        data["verified"] = bool(self.verified)
        return data


def _run_git(git: str, args: list[str], *, cwd: Path | None = None,
             timeout: int = 60) -> tuple[int, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = "echo"
    try:
        proc = subprocess.run([git, *args], cwd=str(cwd) if cwd else None,
                              capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:            # noqa: BLE001
        return 127, f"{type(e).__name__}: {e}"
    out = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, out.strip()


def _worktree_count(git: str, repo: Path) -> int:
    rc, out = _run_git(git, ["worktree", "list", "--porcelain"], cwd=repo)
    if rc != 0:
        return -1
    return sum(1 for line in out.splitlines() if line.startswith("worktree "))


def _cleanup(git: str, repo: Path, trees: list[Path]) -> bool:
    """强制移除所有工作树 + prune；只要 `git worktree list` 回到 1 就算干净。"""
    ok = True
    for tree in trees:
        if tree.exists():
            rc, _ = _run_git(git, ["worktree", "remove", "--force",
                                   str(tree)], cwd=repo)
            ok = ok and rc == 0
            if tree.exists():                      # remove 失败时兜底删目录
                import shutil
                shutil.rmtree(tree, ignore_errors=True)
    rc, _ = _run_git(git, ["worktree", "prune"], cwd=repo)
    ok = ok and rc == 0
    return ok and _worktree_count(git, repo) == 1


class WorktreeRunner:
    """把「切两棵树 → 打补丁 → 双态验证 → 清理」封装成一次调用。"""

    def __init__(self, *, git: str = "git", python: str | None = None,
                 evidence_dir: Path | str | None = None,
                 events_path: Path | str | None = None,
                 db_path: Path | str | None = None,
                 timeout: int = 120, keep_worktrees: bool = False):
        self.git = git
        self.python = python
        self.evidence_dir = evidence_dir
        self.events_path = events_path
        self.db_path = db_path
        self.timeout = int(timeout)
        self.keep_worktrees = bool(keep_worktrees)

    def _add_worktree(self, repo: Path, dest: Path,
                      ref: str) -> tuple[bool, str]:
        rc, out = _run_git(self.git, ["worktree", "add", "--detach",
                                      str(dest), ref],
                           cwd=repo, timeout=self.timeout)
        return rc == 0, out

    def run(self, *, repo_dir: Path | str, patch_file: Path | str,
            finding_key: str = "", value_tier: str = "A1",
            test_file: str = DEFAULT_TEST_FILE,
            test_command: list[str] | str | None = None,
            ref: str = "HEAD", record: dict | None = None,
            force_tier: bool = False,
            timeout: int | None = None) -> WorktreeRunResult:
        started = time.perf_counter()
        repo = Path(repo_dir).resolve()
        patch_path = Path(patch_file).resolve()
        test_cmd: list[str] | None
        if isinstance(test_command, str):
            test_cmd = shlex.split(test_command, posix=True) or None
        else:
            test_cmd = list(test_command) if test_command else None
        result = WorktreeRunResult(
            finding_key=str(finding_key or ""), value_tier=str(value_tier),
            ref=str(ref or "HEAD"), patch_file=str(patch_path))

        def _done(status: str, *, verified: bool = False,
                  reason: str = "") -> WorktreeRunResult:
            result.verification_status = status
            result.verified = bool(verified)
            result.reason = reason
            result.duration_ms = int((time.perf_counter() - started) * 1000)
            return result

        rc, out = _run_git(self.git, ["rev-parse", "--is-inside-work-tree"],
                           cwd=repo)
        if rc != 0 or out.strip() != "true":
            return _done(STATUS_WORKTREE_ERROR,
                         reason=f"not_a_git_repo: {out[:200]}")
        if not patch_path.is_file():
            return _done(STATUS_PATCH_APPLY_ERROR,
                         reason=f"patch_file_missing: {patch_path}")
        patch_text = patch_path.read_text(encoding="utf-8", errors="replace")
        result.worktrees_before = _worktree_count(self.git, repo)
        trees: list[Path] = []
        tmp_ctx = tempfile.TemporaryDirectory(prefix="nexus_wt_")
        try:
            tmp = Path(tmp_ctx.name)
            pre = tmp / "pre"
            post = tmp / "post"
            ok, why = self._add_worktree(repo, pre, result.ref)
            if not ok:
                return _done(STATUS_WORKTREE_ERROR,
                             reason=f"worktree_add_pre_failed: {why[:300]}")
            trees.append(pre)
            ok, why = self._add_worktree(repo, post, result.ref)
            if not ok:
                return _done(STATUS_WORKTREE_ERROR,
                             reason=f"worktree_add_post_failed: {why[:300]}")
            trees.append(post)
            result.pre_patch_dir = str(pre)
            result.post_patch_dir = str(post)

            # ② 补丁只打在 post 树；先 --check，失败即返回，绝不半应用。
            rc, why = _run_git(self.git, ["apply", "--check", str(patch_path)],
                               cwd=post, timeout=self.timeout)
            if rc != 0:
                result.patch_apply_error = why[:500]
                return _done(STATUS_PATCH_APPLY_ERROR,
                             reason=f"git_apply_check_failed: {why[:300]}")
            rc, why = _run_git(self.git, ["apply", str(patch_path)],
                               cwd=post, timeout=self.timeout)
            if rc != 0:
                result.patch_apply_error = why[:500]
                return _done(STATUS_PATCH_APPLY_ERROR,
                             reason=f"git_apply_failed: {why[:300]}")
            result.patch_apply_ok = True

            # ③ 交给双态验证器（它自己管证据 / 事件 / SQLite 双写）。
            verifier = TwoStateVerifier(
                python=self.python, evidence_dir=self.evidence_dir,
                events_path=self.events_path, db_path=self.db_path)
            verification = verifier.verify(
                finding_key=finding_key, pre_patch_dir=pre,
                post_patch_dir=post, test_file=test_file,
                test_command=test_cmd, value_tier=value_tier,
                record=record, force_tier=force_tier,
                patch_diff=patch_text,
                timeout=int(timeout or self.timeout))
            result.verification = verification.to_evidence()
            return _done(verification.verification_status,
                         verified=verification.verified,
                         reason=verification.reason)
        finally:
            result.cleanup_ok = _cleanup(self.git, repo, trees)
            result.worktrees_after = _worktree_count(self.git, repo)
            if self.keep_worktrees:
                # 排障用：把两棵树留到进程退出前（TemporaryDirectory 仍会删，
                # 所以只把路径打进结果，调用方可自行 copy）。
                pass
            tmp_ctx.cleanup()
