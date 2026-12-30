"""M267：远端默认分支 HEAD 同步与“目标方法是否仍存活”校验。

活水首杀的第一道闸门不是“本地扫到了”，而是“远端最新 HEAD 上这个方法
还存在、且没有被修复注释停用”。本模块只做只读的 git 操作：

  · 远端仓浅克隆/fetch 到 .cache/upstream/（绝不改目标仓工作树）
  · 解析默认分支（main/master/其它）
  · 从 HEAD 读取目标文件，定位方法；被注释、被删除、上下文带 GHSA/CVE
    修复标记 → PATCHED_UPSTREAM
  · 返回 head_sha + 行号，供报告生成“永久链接”（禁止用分支名）

失败时一律返回 UNKNOWN，绝不把“没拉到”当成“还活着”。
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CACHE_ROOT = ROOT / ".cache" / "upstream"

_SLUG_RE = re.compile(r"github\.com[:/]+([^/]+)/([^/#?]+?)(?:\.git)?$", re.I)
_REPAIR_MARK_RE = re.compile(r"\b(?:GHSA-[0-9A-Za-z-]{8,}|CVE-\d{4}-\d{4,})\b")
# M540：瞬时 TLS/代理断流特征（命中时 clone 允许短退避重试 1 次）。
# M540 复审修复：禁止裸匹配 SSL/TLS（仓名/URL 含 ssl/tls 的 404/超时会误重试），
# 锚定真实握手/传输错误短语；TimeoutExpired 另由辅助函数显式排除。
_TRANSIENT_SSL_CLONE_RE = re.compile(
    r"SSL_connect|SSL routines|SSL certificate|TLS connect|"
    r"OpenSSL SSL_|error:0A000126|UNEXPECTED_EOF|Connection reset|"
    r"Recv failure|GnuTLS|schannel",
    re.I,
)
_CLONE_RETRY_SLEEP = 2.0


def _is_transient_ssl_clone_error(out: str, slug: str = "",
                                  dest: object = "") -> bool:
    """仅真实 TLS 握手/传输断流算瞬时；超时与 URL/dest 路径本身不算。"""
    text = out or ""
    if "TimeoutExpired" in text:
        return False
    for token in (remote_url(slug) if slug else "", str(dest) if dest else ""):
        if token:
            text = text.replace(token, " ")
    return bool(_TRANSIENT_SSL_CLONE_RE.search(text))


def _git(args: list[str], cwd: Path | None = None,
         timeout: int = 120) -> tuple[int, str]:
    try:
        env = {**os.environ, "GIT_SSL_BACKEND": "openssl",
               "GIT_TERMINAL_PROMPT": "0"}
        p = subprocess.run(["git", "-c", "http.sslBackend=openssl",
                            "-c", "core.longpaths=true", *args],
                           cwd=str(cwd) if cwd else None,
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, env=env)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        return 1, f"{type(e).__name__}: {e}"


def head_commit_info(repo: Path, sha: str | None = None) -> dict:
    """读取 HEAD 提交时间；用于“仓库是否还在维护”的硬门禁。"""
    rc, out = _git(["log", "-1", "--format=%ct|%ci", sha or "HEAD"],
                   cwd=repo, timeout=30)
    if rc != 0 or "|" not in out:
        return {"head_commit_timestamp": 0, "head_commit_date": "",
                "head_age_days": 999999.0}
    ts_s, date_s = out.strip().split("|", 1)
    try:
        ts = int(ts_s.strip())
    except ValueError:
        return {"head_commit_timestamp": 0, "head_commit_date": "",
                "head_age_days": 999999.0}
    return {"head_commit_timestamp": ts,
            "head_commit_date": date_s.strip()[:10],
            "head_age_days": round((time.time() - ts) / 86400.0, 1)}


def normalize_slug(value: str) -> str | None:
    """把 https URL / git@ URL / owner/repo 统一成 owner/repo。"""
    if not value:
        return None
    v = value.strip()
    m = _SLUG_RE.search(v)
    if m:
        return f"{m.group(1)}/{m.group(2)}"
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", v):
        return v
    return None


def remote_url(slug: str) -> str:
    return f"https://github.com/{slug}.git"


def safe_dirname(slug: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "__", slug)


def default_branch(slug: str, timeout: int = 60) -> str:
    rc, out = _git(["ls-remote", "--symref", remote_url(slug), "HEAD"],
                   timeout=timeout)
    if rc == 0:
        m = re.search(r"ref:\s+refs/heads/([^\s]+)\s+HEAD", out)
        if m:
            return m.group(1)
    for branch in ("main", "master"):
        rc, _ = _git(["ls-remote", "--exit-code", "--heads",
                      remote_url(slug), branch], timeout=timeout)
        if rc == 0:
            return branch
    return "main"


def _current_branch(dest: Path, slug: str) -> str:
    rc, out = _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=dest, timeout=30)
    branch = out.strip() if rc == 0 else ""
    return branch if branch and branch != "HEAD" else default_branch(slug)


def _is_link_or_junction(path: str | os.PathLike) -> bool:
    """是否为符号链接或 Windows junction（不可解引用删除/改权限）。"""
    try:
        if os.path.islink(path):
            return True
        isjunction = getattr(os.path, "isjunction", None)
        return bool(isjunction(path)) if isjunction else False
    except OSError:
        return True


def _unlink_link_entry(path: str | os.PathLike) -> None:
    """只拆除链接/junction 本身，绝不递归进入被指向目录。"""
    try:
        os.rmdir(path)
        return
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError:
        pass


def _cleanup_clone_dir(dest: Path, dest_root: Path) -> bool:
    """M540：清理本次 sync_repo 在 dest_root 下创建的部分克隆目录。

    Windows 下 git 把 .git/objects/pack/* 标为只读，`shutil.rmtree(...,
    ignore_errors=True)` 会静默失败，重试 clone 随即撞上 destination exists
    （M401 同源问题，daily_hunt._force_rmtree 已处理缓存驱逐，但同步路径
    漏了）。仅在目标确属 dest_root 的直接子目录时才删除，并先把只读位
    改回可写；删不掉返回 False，由调用方决定后续动作。

    M540 复审修复：dest 自身是 symlink/junction 直接拒绝；abspath 与 resolve
    双重校验直接子目录；walk 前后剔除链接/junction 不下钻、不改权限，避免
    误删同级目录或越界改写外部只读位。
    """
    dest_abs = os.path.abspath(os.fspath(dest))
    root_abs = os.path.abspath(os.fspath(dest_root))
    if _is_link_or_junction(dest_abs):
        return False
    if dest_abs == root_abs or os.path.dirname(dest_abs) != root_abs:
        return False
    try:
        root = dest_root.resolve()
        target = dest.resolve()
    except OSError:
        return False
    if target == root or root not in target.parents or target.parent != root:
        return False
    try:
        # 先恢复目标自身权限，POSIX 下顶层目录缺 r/x 时 os.walk 才能进入。
        try:
            os.chmod(target, stat.S_IRWXU)
        except OSError:
            pass
        for base, dirs, files in os.walk(target):
            keep_dirs: list[str] = []
            for name in dirs:
                full = os.path.join(base, name)
                if _is_link_or_junction(full):
                    # 嵌套 junction/symlink：只拆链接本身，绝不下钻。
                    _unlink_link_entry(full)
                    continue
                keep_dirs.append(name)
                try:
                    os.chmod(full, stat.S_IRWXU)
                except OSError:
                    pass
            dirs[:] = keep_dirs
            for name in files:
                full = os.path.join(base, name)
                if _is_link_or_junction(full):
                    _unlink_link_entry(full)
                    continue
                try:
                    os.chmod(full, stat.S_IRUSR | stat.S_IWUSR)
                except OSError:
                    pass
        shutil.rmtree(target, ignore_errors=True)
    except Exception:                                         # noqa: BLE001
        return False
    return not target.exists()


def sync_repo(slug: str, dest_root: Path = CACHE_ROOT,
              depth: int = 50, clone_timeout: int = 120) -> dict:
    """轻量浅克隆/fetch 到缓存目录；返回 head_sha / branch / path（M392）。

    首次克隆不再先发 `ls-remote` 探测默认分支（瞬断会盲退 main，非 main 仓
    直接失败），而是 `--single-branch --no-tags --filter=blob:none` 让远端
    HEAD 决定分支；老 git 不支持 `--filter` 时自动回退。

    M408：首次 clone 限时 `clone_timeout`（M412 调优为 180s）；**只有** git
    明确报"不支持 --filter"时才回退第二次 clone。超时/网络错误直接清理并
    返回 UNKNOWN —— 消灭"超时 300s 再全量重跑 300s"的双倍卡死。

    M534：每次成功 clone/fetch 后再 best-effort 补取一次 tags。缓存克隆
    带 `--no-tags`（且 `remote.origin.tagOpt=--no-tags`），此前
    `live_hunt_report._cached_tag_for()` 的 `git tag --contains HEAD` 永远
    为空 —— A 板 `version_evidence` 的 cache_git_tags 回填成了死路。
    补 tag 失败只影响版本证据，不影响代码扫描，故忽略返回码。
    """
    dest_root.mkdir(parents=True, exist_ok=True)
    dest = dest_root / safe_dirname(slug)
    # 上次失败残留（有目录但没有有效 .git/HEAD）先清掉，避免 clone 直接失败。
    # M401：safe-delete 钩子会按文件数阈值抛异常，清理失败不能穿透到同步流程。
    if dest.exists() and not (dest / ".git" / "HEAD").is_file():
        if not _cleanup_clone_dir(dest, dest_root) and dest.exists():
            return {"status": "UNKNOWN", "reason": "stale_cleanup_failed",
                    "slug": slug, "branch": "", "path": str(dest)}
    if (dest / ".git").is_dir():
        branch = _current_branch(dest, slug)
        rc, out = _git(["fetch", "--depth", str(depth), "origin",
                        f"refs/heads/{branch}"], cwd=dest, timeout=180)
        if rc != 0:
            return {"status": "UNKNOWN", "reason": f"fetch_failed: {out[-300:]}",
                    "slug": slug, "branch": branch, "path": str(dest)}
        rc, out = _git(["reset", "--hard", "FETCH_HEAD"], cwd=dest, timeout=60)
        if rc != 0:
            return {"status": "UNKNOWN", "reason": f"reset_failed: {out[-300:]}",
                    "slug": slug, "branch": branch, "path": str(dest)}
    else:
        rc, out = _git(["clone", "--depth", str(depth), "--filter=blob:none",
                        "--single-branch", "--no-tags",
                        remote_url(slug), str(dest)],
                       timeout=int(clone_timeout))
        if rc != 0:
            # M408：只有 git 明确不认识 --filter 才回退；超时/断网直接失败。
            _filter_unsupported = bool(re.search(
                r"unknown option|invalid.*filter|not support.*filter|"
                r"unrecognized argument", out or "", re.I))
            cleaned = _cleanup_clone_dir(dest, dest_root)
            if not cleaned and dest.exists():
                # M540 复审修复：清理失败不重试（二次 clone 必撞 destination
                # exists 并覆盖原 SSL 错），保留原错并注明清理失败。
                return {"status": "UNKNOWN",
                        "reason": f"clone_failed: {out[-300:]} (cleanup_failed)",
                        "slug": slug, "branch": "", "path": str(dest)}
            if not _filter_unsupported:
                # M540：瞬时 SSL/代理断流允许清理后短退避重试 1 次，避免单次抖动直接 failed。
                if _is_transient_ssl_clone_error(out, slug, dest):
                    if _CLONE_RETRY_SLEEP > 0:
                        time.sleep(_CLONE_RETRY_SLEEP)
                    rc, out = _git(
                        ["clone", "--depth", str(depth), "--filter=blob:none",
                         "--single-branch", "--no-tags",
                         remote_url(slug), str(dest)],
                        timeout=int(clone_timeout))
                    if rc != 0:
                        cleaned_retry = _cleanup_clone_dir(dest, dest_root)
                        reason = f"clone_failed: {out[-300:]}"
                        if not cleaned_retry and dest.exists():
                            reason += " (cleanup_failed)"
                        return {"status": "UNKNOWN", "reason": reason,
                                "slug": slug, "branch": "", "path": str(dest)}
                else:
                    return {"status": "UNKNOWN",
                            "reason": f"clone_failed: {out[-300:]}",
                            "slug": slug, "branch": "", "path": str(dest)}
            else:
                rc, out = _git(["clone", "--depth", str(depth), "--single-branch",
                                "--no-tags", remote_url(slug), str(dest)],
                               timeout=int(clone_timeout))
        if rc != 0:
            # M540 复审修复：--filter 不支持回退 clone 失败也必须清残。
            _cleanup_clone_dir(dest, dest_root)
            return {"status": "UNKNOWN", "reason": f"clone_failed: {out[-300:]}",
                    "slug": slug, "branch": "", "path": str(dest)}
        branch = _current_branch(dest, slug)
    # M534：显式 --tags 覆盖历史缓存里的 remote.origin.tagOpt=--no-tags。
    # M535：补 tag 只服务 cache_git_tags 回填，压到 30s 且不递归子模块
    # （大仓补标签不应卡满 3 分钟；超时/失败仍只影响版本证据）。
    _git(["fetch", "--depth", str(depth), "--no-recurse-submodules",
          "--tags", "origin"], cwd=dest, timeout=30)
    rc, sha = _git(["rev-parse", "HEAD"], cwd=dest, timeout=30)
    if rc != 0:
        return {"status": "UNKNOWN", "reason": "rev_parse_failed",
                "slug": slug, "branch": branch, "path": str(dest)}
    info = head_commit_info(dest, sha.strip())
    return {"status": "OK", "slug": slug, "branch": branch,
            "head_sha": sha.strip(), "path": str(dest), **info}


def local_head(repo: Path) -> dict:
    """本地仓 HEAD（用于 reference_repos 或客户仓）。"""
    repo = Path(repo).resolve()
    if not (repo / ".git").exists():
        return {"status": "UNKNOWN", "reason": "not_a_git_repo",
                "path": str(repo)}
    rc, sha = _git(["rev-parse", "HEAD"], cwd=repo, timeout=30)
    rc2, branch = _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo,
                       timeout=30)
    if rc != 0:
        return {"status": "UNKNOWN", "reason": "rev_parse_failed",
                "path": str(repo)}
    info = head_commit_info(repo, sha.strip())
    return {"status": "OK", "head_sha": sha.strip(),
            "branch": branch.strip() if rc2 == 0 else "",
            "path": str(repo), **info}


def read_at_head(repo: Path, rel_path: str, head_sha: str | None = None) -> str:
    repo = Path(repo)
    sha = head_sha or "HEAD"
    rel = rel_path.replace("\\", "/").lstrip("/")
    rc, out = _git(["show", f"{sha}:{rel}"], cwd=repo, timeout=60)
    return out if rc == 0 else ""


def _comment_flags(lines: list[str]) -> list[bool]:
    """每行是否处在 // 或 /* */ 注释中（含行尾注释）。"""
    out: list[bool] = []
    in_block = False
    for ln in lines:
        s = ln.strip()
        if in_block:
            out.append(True)
            if "*/" in s:
                in_block = False
            continue
        if s.startswith("//"):
            out.append(True)
            continue
        if s.startswith("/*"):
            out.append(True)
            if "*/" not in s:
                in_block = True
            continue
        # 行尾 // 不影响“这一行是否被整行注释”
        out.append(False)
    return out


def _class_span(lines: list[str], cls: str) -> tuple[int, int] | None:
    """M429：定位类体行区间（0-based，含声明行）。

    同名方法（多个 View 类都写 `def post`）必须先在类体内找，否则
    `_method_span` 会永远命中文件里第一个 `post`。
    """
    pat = re.compile(rf"^\s*class\s+{re.escape(cls)}\b")
    start = None
    for i, ln in enumerate(lines):
        if pat.search(ln):
            start = i
            break
    if start is None:
        return None
    if "{" in lines[start]:
        depth = 0
        seen = False
        for k in range(start, min(len(lines), start + 4000)):
            depth += lines[k].count("{") - lines[k].count("}")
            if "{" in lines[k]:
                seen = True
            if seen and depth <= 0:
                return start, k
        return start, len(lines) - 1
    base = len(lines[start]) - len(lines[start].lstrip())
    end = len(lines) - 1
    for k in range(start + 1, len(lines)):
        s = lines[k]
        if not s.strip():
            continue
        ind = len(s) - len(s.lstrip())
        if ind <= base and not s.lstrip().startswith(("@", "#")):
            end = k - 1
            break
    return start, end


def _method_span(lines: list[str], name: str,
                 cls: str = "") -> tuple[int, int] | None:
    """在 HEAD 文本里定位方法；返回 0-based (start,end)。

    M429：给了 `cls` 时先缩到类体内再找，修同名方法行号错位。
    """
    lo, hi = 0, len(lines)
    if cls:
        _cs = _class_span(lines, cls)
        if _cs:
            lo, hi = _cs
    pat = re.compile(rf"\b{re.escape(name)}\s*\(")
    for i in range(lo, hi):
        ln = lines[i]
        if not pat.search(ln):
            continue
        # 必须像方法声明，不能是调用：行首有修饰符/返回类型，或以 function/def 开头
        s = ln.strip()
        if not (re.match(r"(?:public|protected|private|static|final|synchronized|"
                         r"abstract|native|default|function|def|async|constructor|"
                         r"modifier)\b", s)
                or "{" in s):
            continue
        start = i
        # 向上带注解
        j = start
        while j > 0 and (lines[j - 1].strip().startswith("@")
                         or lines[j - 1].strip().startswith("///")
                         or lines[j - 1].strip().startswith("//")):
            j -= 1
        # 向下找配对花括号（最多 200 行）
        depth = 0
        seen = False
        end = start
        for k in range(start, min(len(lines), start + 220)):
            depth += lines[k].count("{") - lines[k].count("}")
            if "{" in lines[k]:
                seen = True
            if seen and depth <= 0:
                end = k
                break
            end = k
        return max(0, j), end
    return None


def verify_unit_alive_on_head(repo: Path, rel_path: str, unit_name: str,
                              head_sha: str | None = None) -> dict:
    """判定目标方法在 HEAD 上是否仍可达。

    返回 status: ALIVE / PATCHED_UPSTREAM / UNKNOWN；附带 reason / line /
    head_sha / evidence。任何不确定都走 UNKNOWN，不冒充“活着”。
    """
    repo = Path(repo)
    head = head_sha or local_head(repo).get("head_sha")
    if not head:
        return {"status": "UNKNOWN", "reason": "no_head_sha",
                "head_sha": "", "line": 0}
    text = read_at_head(repo, rel_path, head)
    if not text:
        return {"status": "PATCHED_UPSTREAM", "reason": "file_missing_on_head",
                "head_sha": head, "line": 0}
    lines = text.splitlines()
    _parts = [p for p in unit_name.split(".") if p]
    name = _parts[-1].split("#")[0].strip() if _parts else ""
    cls = _parts[-2] if len(_parts) >= 2 else ""
    span = _method_span(lines, name, cls=cls)
    if span is None:
        return {"status": "PATCHED_UPSTREAM",
                "reason": "unit_not_found_on_head", "head_sha": head,
                "line": 0}
    start, end = span
    flags = _comment_flags(lines)
    # 方法声明行 / 方法体是否整体被注释
    body = lines[start:end + 1]
    if flags[start] and all(flags[i] for i in range(start, end + 1)
                            if lines[i].strip()):
        return {"status": "PATCHED_UPSTREAM",
                "reason": "method_commented_out_on_head", "head_sha": head,
                "line": start + 1}
    # 方法体为空/只有注释
    body_text = "\n".join(ln for i, ln in enumerate(body, start)
                          if not flags[i]).strip()
    if body_text.count("{") <= 1 and re.search(r"\{\s*\}\s*$", body_text):
        return {"status": "PATCHED_UPSTREAM",
                "reason": "empty_method_body_on_head", "head_sha": head,
                "line": start + 1}
    # 修复标记：方法上下文 ±8 行，或文件头 80 行
    context = "\n".join(lines[max(0, start - 8): min(len(lines), end + 9)])
    header = "\n".join(lines[:80])
    m = _REPAIR_MARK_RE.search(context) or _REPAIR_MARK_RE.search(header)
    if m:
        return {"status": "PATCHED_UPSTREAM",
                "reason": f"repair_marker_on_head: {m.group(0)}",
                "head_sha": head, "line": start + 1,
                "evidence": m.group(0)}
    return {"status": "ALIVE", "reason": "method_present_on_head",
            "head_sha": head, "line": start + 1, "evidence": ""}


def head_permalink(slug: str, head_sha: str, rel_path: str,
                   start_line: int, end_line: int | None = None) -> str:
    """GitHub HEAD 永久链接：必须带 commit SHA，禁止分支名。"""
    rel = rel_path.replace("\\", "/").lstrip("/")
    frag = f"#L{start_line}" + (f"-L{end_line}" if end_line and
                                end_line != start_line else "")
    return f"https://github.com/{slug}/blob/{head_sha}/{rel}{frag}"
