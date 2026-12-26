# 候选 09：kineticman/FastChannels 未授权读回型 SSRF（防御修复包）

> 模板版本：v1.5.46 ｜ 状态：**已归档，未外发（2026-12-18）**
> 审计 HEAD / 最新正式 release：`v6.4.0` → `0984b5e703980d9977fdb6abb05d7b53c89d4542`（2026-12-17T15:19:11Z）
> 结论：**CWE-918（未授权读回型 SSRF，High）**；不是 CWE-22 路径遍历
> 披露入口：GitHub Private Vulnerability Reporting **未开启**（2026-12-18 API 返回 `{"enabled": false}`）；公开 advisories 0；仓库无 `SECURITY.md`
> 说明：本文件只含代码定位与防御补丁，不含攻击载荷或 `curl` 攻击命令。本轮未发送任何 Issue/Advisory/邮件。

## 0. 交单前核验（2026-12-18，只读）

| # | 核验项 | 结果 | 对报告的影响 |
|---|---|---|---|
| 1 | 最新正式 release 是否包含目标代码 | **是**。`v6.4.0`（`draft=false`、`prerelease=false`，published `2026-12-17T15:19:34Z`）的 tag 指向 `0984b5e703980d9977fdb6abb05d7b53c89d4542`，与 `main`、缓存仓 HEAD 相同；`proxy_image_legacy` 和 `_fetch_and_cache` 均在其中 | 不是未发布分支问题；受影响版本至少确认到 `v6.4.0` |
| 2 | 默认认证与 `/images/` 口径 | 管理员登录默认关闭；即使设置密码，`/images/` 仍在 `_PUBLIC_PREFIXES`；路由自身无鉴权 | 默认未授权；加固管理员登录后该入口仍然公开 |
| 3 | GitHub Issues/PR 查重 | 近 30 天 39 条 Issue/PR 更新（34 Issue + 5 PR，3 个 PR 已合并），维护者 `kineticman` 活跃回复；关键词 `ssrf`、`proxy_image_legacy`、`169.254.169.254` 均 0 命中；公开 advisories 0；GitHub 全局 advisories 0 | 无公开重复报告；不能排除未公开的私密报告 |
| 4 | 私密披露入口 | `GET https://api.github.com/repos/kineticman/FastChannels/private-vulnerability-reporting` → HTTP 200 `{"enabled": false}`；无 `SECURITY.md` | 目前不能直接通过 GitHub Private Advisory 提交；需先请求开启私密通道或提供邮箱，待批准后再发 |
| 5 | 本地双态复现 | `WorktreeRunner`：`pre_patch=FAIL`（HTTP 200、回显 47 字节、echo 命中 1 次）→ `post_patch=PASS`（HTTP 403、echo 命中 0 次），`verified=true` | 本机实证补丁生效；未向任何线上 FastChannels 实例发包 |

补充：

- 本地缓存克隆为浅克隆且 `origin.tagopt=--no-tags`，所以 `git tag` 为空；版本结论由 GitHub Releases API 与只读 `git ls-remote --tags origin`、`--heads origin` 交叉核对。
- Issues/PR 窗口统计（截至 2026-12-18）：130 条 Issue/PR 总量，窗口内 39 条更新（34 Issue + 5 PR，3 个 PR 合并），Issue 评论 209 条、其中维护者 `kineticman` 131 条；最近一次 item 更新 `2026-12-17T21:05:26Z`。
- 现有 daily-hunt 把该位置标成 `pathtraver` / CWE-22，本次已按代码事实纠正为 **CWE-918**；不得沿用旧 `[PATHTRAVER]` 文案外发。
- NVD 本次连接失败，未独立复核 NVD 全量；公开 GitHub advisories 与 GitHub 全局 advisories 均为 0。

## 1. 仓库与披露入口

| 项 | 值 |
|---|---|
| owner/repo | `kineticman/FastChannels` |
| 审计 HEAD / 最新正式 release | `0984b5e703980d9977fdb6abb05d7b53c89d4542` / `v6.4.0` |
| HEAD 时间 | 2026-12-17T15:19:11Z |
| Stars / Forks | 158 / 32（2026-12-18 只读 API） |
| 默认分支 | `main` |
| `SECURITY.md` / 安全策略 | 不存在 |
| 公开 GitHub advisories | 0 |
| GitHub 私密漏洞报告 | **未开启**（API `{"enabled": false}`） |
| 当前状态 | **仅本地归档，未外发**；私密通道请求草稿见第 7 节，需另行批准后发送 |

## 2. 同仓鉴权基线（为什么是“未授权”）

1. `app/admin_auth.py:1-8`、`:64-83`：管理员登录是可选功能；未保存密码哈希时 `_credentials()` 返回 `None`，`auth_required()` 为 False。README（`README.md:345-347`）也写明 “It's off until a password is saved”。
2. 即使启用管理员密码，`app/admin_auth.py:32-47` 的 `_PUBLIC_PREFIXES` 仍包含 `/images/`，图片代理不会要求登录。
3. `app/routes/images.py` 自身没有鉴权装饰器或 `before_request` 检查；Blueprint 无鉴权、无额外前缀（`app/__init__.py:229-230`、`:270`）。
4. 默认 `docker-compose.yml:13-14` 映射 `5523:5523`，没有该图片路由仅限 `127.0.0.1` 的中间件；README 指导用户通过 `http://<server>:5523` 访问。

**结论：默认配置完全未授权；开启管理员登录后，`/images/` 仍然公开。**

## 3. 受影响代码与完整链路

### 3.1 直接入口：`proxy_image_legacy`（L309-327）

```python
@images_bp.route('/images/proxy/<img_type>/image.<ext>')
def proxy_image_legacy(img_type='logo', ext='jpg'):
    """Legacy query-param route — kept for backward compat with cached M3U/EPG output."""
    url = request.args.get('url', '').strip()
    if not url:
        abort(400)

    ttl = _POSTER_TTL if img_type == 'poster' else _LOGO_TTL
    img_path, ct_path = _cache_paths(url, img_type)

    if _is_fresh(img_path, ttl) and os.path.exists(ct_path):
        content_type = open(ct_path).read().strip() or 'image/jpeg'
        return _image_response(img_path, content_type, ttl)

    if _fetch_and_cache(url, img_path, ct_path, img_type):
        content_type = open(ct_path).read().strip() or 'image/jpeg'
        return _image_response(img_path, content_type, ttl)

    abort(404)
```

`url` 完全来自请求参数，未做任何出站校验就进入 `_fetch_and_cache`。

### 3.2 共享 sink：`_fetch_and_cache`（L124-160）

```python
def _fetch_and_cache(url: str, img_path: str, ct_path: str,
                     img_type: str = 'logo') -> bool:
    try:
        r = _session.get(url, timeout=10, headers={'User-Agent': 'FastChannels/1.0'})
        if not r.ok:
            return False
        content_type = (r.headers.get('content-type') or 'image/jpeg').split(';')[0].strip()
        data = r.content
        if img_type == 'logo':
            result = _normalize_logo(data, content_type)
            if result is None:
                return False
            data, content_type = result
        # write data/ct/url sidecar ...
```

| 检查项 | 未打补丁的行为 |
|---|---|
| scheme 校验 | **无**；直接交给 `requests.Session.get`，没有显式 `http/https` 白名单 |
| 私有 IP / 内网校验 | **无**；不解析 DNS，不检查回环、RFC1918、链路本地、保留地址或云元数据地址 |
| 重定向跟随 | **跟随**；`allow_redirects` 未设为 False，GET 默认跟随重定向，且后续跳转没有逐跳 IP 校验 |
| 响应大小限制 | **无**；`data = r.content` 一次性读入内存。`_LOGO_MAX_BYTES = 150 * 1024` 只是 logo 是否重编码的阈值，读取前和读取中均无上限；仅有 `timeout=10` |
| `img_type=poster` | **跳过图片解码**；`_fetch_and_cache` 不调用 `_normalize_logo`，任意响应字节会写入缓存并原样返回 |

### 3.3 同仓安全先例：`app/capture/pageurl.py:89-112`

该文件对页面抓取 URL 做显式出站校验：

- `parts.scheme not in ('http', 'https')` 直接拒绝；
- `socket.getaddrinfo` 解析后检查每个地址；
- `ipaddress` 判定并拒绝 loopback / link-local / unspecified / multicast / reserved / 本机自身地址；
- 注释（L1-11）明确说明：抓取浏览器运行在容器内，必须防住本机回环和云元数据地址。

图片代理与页面抓取属于同一类“服务端请求用户给定 URL”的能力，但 `images.py` 没有对应校验。这支持“遗漏”而非“有意设计”的判断。注意：页面抓取的策略允许部分 LAN 地址；本单补丁更严格，图片代理只允许解析到 `is_global` 公网地址的 http(s) URL。

### 3.4 同族路由（统一 sink，修复必须覆盖）

| 路由 / 调用点 | 位置 | URL 来源 | 关系 |
|---|---|---|---|
| `/images/proxy/<img_type>/image.<ext>`（`proxy_image_legacy`） | `images.py:309-327` | `request.args['url']` | **直接、任意 URL 的 SSRF 入口** |
| `/images/proxy/<img_type>/<hash_ext>`（`proxy_image`） | `images.py:270-306` | `.url` sidecar 或数据库 poster URL | 共享 `_fetch_and_cache`；无直接 `url` 参数，但可复用 legacy 入口已写入的 sidecar，缓存过期后会重取 |
| `/posters/<filename>`（`serve_poster_static`） | `images.py:253-267` | 数据库 poster URL（缓存缺失时） | 通过 `_prime_hash_cache_from_lookup` 进入同一 sink |
| 后台 `prewarm_logo_cache` → `cache_logo` | `images.py:369-385`、`:388-431` | 抓取得到的 logo URL | 后台预取共用同一 sink |
| `/logos/<filename>` | `images.py:238-250` | 无出站请求 | 仅读缓存，不是 SSRF 入口 |

补丁把校验放入共享 `_fetch_and_cache`，而不是只拦截 legacy 路由，因此上述同族面一并覆盖；legacy 路由在调用前再做一次校验，以便把拒绝映射成 400/403。

### 3.5 根因、影响与定级

- **主根因**：`proxy_image_legacy` 将未校验的 `url` 传给 `_fetch_and_cache`；后者用 `requests.Session.get` 发起服务端请求，缺少 scheme/主机白名单、DNS 解析后的私有地址校验、禁止重定向及响应大小限制。
- **影响**：任一能访问 FastChannels HTTP 服务的未授权用户，可令服务器向回环、内网、链路本地/云元数据或 Docker 网络内任意 HTTP 目标发起 GET；当 `img_type=poster` 时，上游响应字节会原样返回给请求方，构成**读回型 SSRF**。未打补丁时无响应大小上限，亦可造成内存/磁盘消耗。
- **认证前提**：默认未授权；启用管理员登录后 `/images/` 仍公开。
- **分类**：主 **CWE-918**（Server-Side Request Forgery）。**不是 CWE-22**：`url` 经 MD5 成为缓存文件名，缓存目录由常量和固定分支选择（`images.py:58-66`），用户输入不进入文件路径；`ext` 和 `url` 不构成路径穿越。
- **CVSS 3.1**：
  - 保守口径 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = **7.5（High）**；
  - 若确认可跨边界读取内网/云元数据，`AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` = **8.6（High）**。
- **版本边界**：`v6.4.0` / `0984b5e703980d9977fdb6abb05d7b53c89d4542` 已确认受影响；更早版本引入区间尚未确认，不写“所有版本”。
- **残余风险（补丁后）**：补丁在解析阶段检查全部解析结果，但 `requests` 在真正连接时会再次解析主机，理论上仍存在 DNS rebinding 的 TOCTOU 窗口；生产加固应在出口网络层固定解析结果或做防火墙白名单。该残余风险不改变本机双态验证结论。

## 4. 防御修复补丁与最小回归测试

### 4.1 `fix.patch`

设计：

1. 仅允许带主机名的 `http/https` URL，拒绝内嵌用户名/密码；
2. 解析所有 DNS 地址，拒绝非 `is_global`、回环、私有、链路本地、组播、保留、未指定地址，返回 403；
3. `_fetch_and_cache` 禁止跟随重定向，只接受 2xx；流式读取并对 `Content-Length` 和实际字节数施加上限（10 MiB）；
4. 校验落在共享 `_fetch_and_cache`，legacy 路由提前校验并返回 400/403；其他同族路由由 sink 统一保护。

补丁 SHA-256：`75ef66d68bc51d9314c143b9a076d55b087eb0b4519ed473b820546e0bd8be36`

```diff
diff --git a/app/routes/images.py b/app/routes/images.py
index 1c06ca9..31b9ee1 100644
--- a/app/routes/images.py
+++ b/app/routes/images.py
@@ -15,11 +15,14 @@ after each scrape so most logo requests are cache hits.
 """
 import hashlib
 import io
+import ipaddress
 import logging
 import os
+import socket
 import tempfile
 import time
 from concurrent.futures import ThreadPoolExecutor, as_completed
+from urllib.parse import urlsplit
 
 import requests as _req
 from requests.adapters import HTTPAdapter
@@ -53,6 +56,51 @@ _LOGO_MAX_BYTES = 150 * 1024
 #   - PNG preferred; WebP/SVG unsupported by native apps
 _LOGO_TARGET  = (360, 270)  # final canvas size (4:3, well under 150 KB)
 _LOGO_SAFE_MAX = (720, 540)
+_FETCH_MAX_BYTES = 10 * 1024 * 1024
+
+
+class UnsafeURL(ValueError):
+    """A URL rejected before any outbound image request."""
+
+    def __init__(self, message: str, status: int = 400):
+        super().__init__(message)
+        self.status = status
+
+
+def _validate_outbound_url(url: str) -> None:
+    """Allow only public http(s) image URLs without embedded credentials."""
+    try:
+        parts = urlsplit(url)
+        host = parts.hostname
+        port = parts.port
+    except ValueError as exc:
+        raise UnsafeURL('invalid image URL') from exc
+    scheme = parts.scheme.lower()
+    if scheme not in {'http', 'https'} or not host:
+        raise UnsafeURL('only http(s) image URLs with a host are allowed')
+    if parts.username or parts.password:
+        raise UnsafeURL('image URLs with credentials are not allowed')
+    try:
+        resolved = socket.getaddrinfo(
+            host, port or (443 if scheme == 'https' else 80),
+            type=socket.SOCK_STREAM)
+    except OSError as exc:
+        raise UnsafeURL('image host could not be resolved') from exc
+    if not resolved:
+        raise UnsafeURL('image host could not be resolved')
+    for item in resolved:
+        raw = str(item[4][0]).split('%', 1)[0]
+        try:
+            addr = ipaddress.ip_address(raw)
+        except ValueError as exc:
+            raise UnsafeURL('image host resolved to an invalid address') from exc
+        mapped = getattr(addr, 'ipv4_mapped', None)
+        if mapped is not None:
+            addr = mapped
+        if (not addr.is_global or addr.is_loopback or addr.is_private
+                or addr.is_link_local or addr.is_multicast or addr.is_reserved
+                or addr.is_unspecified):
+            raise UnsafeURL('private or non-public image hosts are not allowed', 403)
 
 
 def _cache_dir(img_type: str) -> str:
@@ -123,14 +171,43 @@ def _normalize_logo(data: bytes, source_content_type: str | None = None) -> tupl
 
 def _fetch_and_cache(url: str, img_path: str, ct_path: str,
                      img_type: str = 'logo') -> bool:
-    """Fetch *url* and write it to *img_path*/*ct_path*. Returns True on success."""
+    """Fetch a public http(s) URL and write it to *img_path*/*ct_path*.
+
+    Redirects are never followed and response bytes are bounded. Returns True
+    on success.
+    """
     try:
-        r = _session.get(url, timeout=10, headers={'User-Agent': 'FastChannels/1.0'})
-        if not r.ok:
-            logger.debug('[images] fetch HTTP %s for %s', r.status_code, url)
-            return False
-        content_type = (r.headers.get('content-type') or 'image/jpeg').split(';')[0].strip()
-        data = r.content
+        _validate_outbound_url(url)
+    except UnsafeURL:
+        logger.debug('[images] refusing unsafe URL %s', url)
+        return False
+    try:
+        with _session.get(
+                url, timeout=10, allow_redirects=False, stream=True,
+                headers={'User-Agent': 'FastChannels/1.0'}) as r:
+            if not (200 <= r.status_code < 300):
+                logger.debug('[images] fetch HTTP %s for %s', r.status_code, url)
+                return False
+            content_type = (r.headers.get('content-type') or 'image/jpeg').split(';')[0].strip()
+            declared = r.headers.get('content-length')
+            if declared:
+                try:
+                    if int(declared) > _FETCH_MAX_BYTES:
+                        logger.debug('[images] response too large for %s', url)
+                        return False
+                except ValueError:
+                    pass
+            chunks: list[bytes] = []
+            total = 0
+            for chunk in r.iter_content(64 * 1024):
+                if not chunk:
+                    continue
+                total += len(chunk)
+                if total > _FETCH_MAX_BYTES:
+                    logger.debug('[images] response body too large for %s', url)
+                    return False
+                chunks.append(chunk)
+            data = b''.join(chunks)
         if img_type == 'logo':
             result = _normalize_logo(data, content_type)
             if result is None:
@@ -312,6 +389,10 @@ def proxy_image_legacy(img_type='logo', ext='jpg'):
     url = request.args.get('url', '').strip()
     if not url:
         abort(400)
+    try:
+        _validate_outbound_url(url)
+    except UnsafeURL as exc:
+        abort(exc.status)
 
     ttl = _POSTER_TTL if img_type == 'poster' else _LOGO_TTL
     img_path, ct_path = _cache_paths(url, img_type)
```

### 4.2 最小回归测试（`test_security.py`）

测试只绑定本机 `127.0.0.1` 的临时 echo 服务，不访问任何线上实例；用 Flask test client 走真实 `/images/proxy/poster/image.png` 路由。补丁前返回 200 并回读 47 字节 echo，补丁后必须 400/403 且 echo 服务零命中。

```python
"""Two-state SSRF regression test for FastChannels's image proxy.

The test only talks to a temporary HTTP server bound to 127.0.0.1. It never
contacts a deployed FastChannels instance or any external host.

Pre-patch, the proxy must copy the loopback echo body back and exit 1.
Post-patch, it must reject the loopback URL before contacting the echo server.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from flask import Flask

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from app.routes import images  # noqa: E402


ECHO_BODY = b"fastchannels-loopback-echo:SSRF_PROOF_20261218\n"


class EchoHandler(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):  # noqa: N802
        type(self).hits += 1
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(ECHO_BODY)))
        self.end_headers()
        self.wfile.write(ECHO_BODY)

    def log_message(self, format, *args):  # noqa: A002
        return


def _write_record(evidence_dir: str | None, label: str, record: dict) -> str:
    if not evidence_dir:
        return ""
    out_dir = Path(evidence_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{label}_test_run.json"
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
    return str(path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", default=None)
    parser.add_argument("--cache-dir", default=None)
    parser.add_argument("--label", default=None)
    args = parser.parse_args()
    label = args.label or Path.cwd().name

    EchoHandler.hits = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    cache_root: Path | None = None
    try:
        if args.cache_dir:
            cache_root = Path(args.cache_dir)
        elif args.evidence_dir:
            cache_root = Path(args.evidence_dir) / f"_cache_{label}"
        else:
            cache_root = ROOT / f".imgcache_{label}"
        shutil.rmtree(cache_root, ignore_errors=True)
        images._LOGO_DIR = str(cache_root / "logos")
        images._POSTER_DIR = str(cache_root / "posters")
        os.makedirs(images._LOGO_DIR, exist_ok=True)
        os.makedirs(images._POSTER_DIR, exist_ok=True)
        images._session.trust_env = False

        app = Flask(__name__)
        app.register_blueprint(images.images_bp)
        client = app.test_client()
        target = (
            f"http://127.0.0.1:{server.server_address[1]}"
            "/private-echo?probe=fastchannels-image-proxy"
        )
        response = client.get(
            "/images/proxy/poster/image.png",
            query_string={"url": target},
        )
        body_equals_echo = response.data == ECHO_BODY
        digest = hashlib.sha256(response.data).hexdigest()
        rejected = response.status_code in (400, 403) and EchoHandler.hits == 0
        record = {
            "label": label,
            "cwd": str(Path.cwd()),
            "test_file": str(Path(__file__).resolve()),
            "cache_root": str(cache_root),
            "target": target,
            "route": "/images/proxy/poster/image.png",
            "http_status": response.status_code,
            "response_bytes": len(response.data),
            "response_sha256": digest,
            "echo_body_bytes": len(ECHO_BODY),
            "echo_body_sha256": hashlib.sha256(ECHO_BODY).hexdigest(),
            "echo_hits": EchoHandler.hits,
            "body_equals_echo": body_equals_echo,
            "rejected": rejected,
            "expected": "pre-patch: status 200 + body_equals_echo=True + echo_hits=1; "
                        "post-patch: status 400/403 + echo_hits=0",
        }
        record_path = _write_record(args.evidence_dir, label, record)
        print(
            f"LOOPBACK_TEST label={label} status={response.status_code} "
            f"bytes={len(response.data)} sha256={digest} "
            f"echo_hits={EchoHandler.hits} body_equals_echo={body_equals_echo} "
            f"record={record_path}"
        )
        if rejected:
            print("SECURITY_PASS loopback URL rejected before outbound fetch")
            return 0
        print("SECURITY_FAIL proxy accepted or contacted the loopback echo URL")
        return 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        if cache_root is not None:
            shutil.rmtree(cache_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
```

### 4.3 本次双态验证摘要

- 运行器：`core.sandbox.worktree_runner.WorktreeRunner`（内部调用 `TwoStateVerifier`）。
- finding key：`kineticman/FastChannels|ssrf|proxy_image_legacy`；条目原档位 A2，人工验证显式 `force_tier=True`，不代表自动升档。
- 补丁前：`status=200`、`response_bytes=47`、`body_equals_echo=true`、`echo_hits=1`、退出码 1（FAIL）；响应 SHA-256 与 echo 原文一致：`e0a0df7ccd0196763f4c2de92e04b8527133f7dfaeb1da719823b5f688656cea`。
- 补丁后：`status=403`、`body_equals_echo=false`、`echo_hits=0`、退出码 0（PASS）。
- `WorktreeRunner` 结果：`verification_status=verified`、`verified=true`、`patch_apply_ok=true`、`cleanup_ok=true`、`worktrees_before=1` → `worktrees_after=1`。
- 证据 JSON 位于本机 `.state/fastchannels_ssrf_20261218/evidence/`：`pre_test_run.json`、`post_test_run.json`、`a207c4b5172b0532_verified.json`；总结果 `worktree_result.json`。
- 测试只在 `127.0.0.1` 回环服务与本机 Flask test client 之间通信；未对任何线上 FastChannels 实例发包。

## 5. Step 3：CVE.org 表单 6 个框

| 字段 | 预填值 |
|---|---|
| Vendor | kineticman |
| Product | FastChannels |
| Version affected | v6.4.0 (commit 0984b5e703980d9977fdb6abb05d7b53c89d4542); earlier affected range not yet established |
| Vulnerability Type | CWE-918 (Server-Side Request Forgery) |
| Affected Component | `app/routes/images.py` — `proxy_image_legacy` (L309) → `_fetch_and_cache` (L124); shared hash/static/prewarm routes |
| Suggested Description | FastChannels v6.4.0 exposes the unauthenticated `GET /images/proxy/<img_type>/image.<ext>?url=...` route. `proxy_image_legacy` passes the caller-controlled `url` to `_fetch_and_cache`, which calls `requests.Session.get` without scheme/host validation, resolved-IP/private-address checks, redirect suppression, or a response-size limit. `/images/` is in `_PUBLIC_PREFIXES`; admin login is off until a password is saved, and the images route stays public even when admin login is enabled. With `img_type=poster`, the response is cached and returned verbatim, providing a response-read SSRF primitive. The same sink is reached from the hash route, poster cache misses, and logo prewarming. The project's page fetch code (`app/capture/pageurl.py:89-112`) already validates outbound URL scheme and loopback/link-local/reserved targets, indicating an omission in the image proxy. Unfixed as of v6.4.0 (0984b5e...). |

## 6. Step 3B：CVE Services（MITRE CNA-LR）逐框填写

| CVE Services 字段 | 预填值 |
|---|---|
| Problem types | CWE-918（Server-Side Request Forgery） |
| Vendor or project | kineticman |
| Product name | FastChannels |
| Purl | pkg:github/kineticman/FastChannels |
| Source repository | https://github.com/kineticman/FastChannels |
| Program routines (OSS) | `proxy_image_legacy`; `_fetch_and_cache`; `proxy_image`; `serve_poster_static`; `prewarm_logo_cache` / `cache_logo` |

### Versions 表（versionType 选 custom）

| 列 | 值 |
|---|---|
| Affected | y |
| Version (or start of a range) | 0 |
| <= Version (range) | v6.4.0 (commit 0984b5e703980d9977fdb6abb05d7b53c89d4542); earlier affected range not established |
| Default status | y |

### Description（整段粘贴）

~~~text
kineticman/FastChannels v6.4.0 (commit 0984b5e703980d9977fdb6abb05d7b53c89d4542) exposes an unauthenticated server-side request forgery in app/routes/images.py. The route proxy_image_legacy (GET /images/proxy/<img_type>/image.<ext>) accepts a caller-controlled url query parameter and passes it to _fetch_and_cache, which calls requests.Session.get without an explicit http(s) scheme/host allowlist, DNS-resolved private-address validation, redirect suppression, or a response-size limit. /images/ is in admin_auth._PUBLIC_PREFIXES; admin login is disabled by default until a password is saved, and the images route remains public when admin login is enabled. With img_type=poster, the response body bypasses image decoding and is cached and returned verbatim, giving a response-read SSRF primitive. The same sink is also reached by /images/proxy/<img_type>/<hash_ext>, /posters/<filename> cache misses, and the background prewarm_logo_cache path. The repository already validates page-fetch URLs against loopback, link-local, multicast, reserved, and self addresses in app/capture/pageurl.py:89-112, indicating an omission in the image proxy rather than intended design. The route is unfixed as of v6.4.0 and main commit 0984b5e703980d9977fdb6abb05d7b53c89d4542 (2026-12-17). A local two-state test using only a loopback echo service fails before the supplied patch (HTTP 200, echoed body read back, one echo-server hit) and passes after it (HTTP 403, zero echo-server hits). CWE-918.
~~~

### 过审三要素

1. **根因句**：`proxy_image_legacy` 将未校验的 `url` 传入 `_fetch_and_cache`，后者直接对用户给定 URL 调用 `requests.Session.get`，缺少 scheme/主机白名单、DNS 解析后的私有地址校验、禁止重定向和响应大小限制；`img_type=poster` 还会跳过图片解码并原样返回上游响应。
2. **影响句**：默认未授权的网络请求者可令服务器访问回环/内网/云元数据地址，且 poster 路径可读回任意上游 HTTP 响应内容；即使开启管理员登录，`/images/` 仍公开。
3. **修复状态句**：`v6.4.0`（`0984b5e...`）与对照 `main` 尚未修复；本文件附防御补丁和本机双态回归测试，补丁尚未提交上游。

### 表单问题区固定答法

| 问题 | 答法 |
|---|---|
| 确认已阅读 CNA-LR 主页信息 | yes |
| CVE partner onboarding 注册组织 | 留空（个人报告者） |
| 是否已联系供应商要 CVE | no（仓库内无 `SECURITY.md`；GitHub Private Vulnerability Reporting 未开启，先按第 7 节请求私密通道） |
| 是否现在就在 CVE List 公开 | yes |
| Additional Information | 仓库无 `SECURITY.md`，GitHub 私密漏洞报告未开启；尚未对外发送任何报告或公开 Issue。请与任何现有 FastChannels CVE 区分（公开 GitHub advisories 当前 0 条）。 |

### Tags / 单 CNA 红线

- 维护者近期回复活跃（30 天内 131 条维护者 Issue 评论），暂不使用 `unsupported-when-assigned`。
- 一个漏洞只能投一个 CNA：若后续经批准开启并发布 GitHub 私密 Advisory，不要再同时投 MITRE；普通公开 Issue 不冲突。
- 审核期间 CAN 号与漏洞细节不得对外披露；本单当前为 archived_only，未申请任何编号。

## ⑥ AI Assistance Disclosure

> 固定披露段（模板 v1.5.46 / playbook-1.2）：结论口径不得删改，可整体外发。

- **AI 使用范围**：AI 仅用于**初筛**与**文案起草**；不做动态验证，不签发漏洞结论。
- **人工核验**：根因、受影响版本（`v6.4.0` / `0984b5e703980d9977fdb6abb05d7b53c89d4542`）及本地双态复现（`pre=FAIL 200` → `post=PASS 403`）均经人工核验后定稿。
- **责任归属**：提交内容的准确性、受影响版本区间与披露时机由提交人负责；AI 参与不构成厂商或 CNA 的结论背书。

## 7. 联络策略与未发送的私密通道请求草稿

### 7.1 核验结果与发送顺序

1. 已核实：`GET https://api.github.com/repos/kineticman/FastChannels/private-vulnerability-reporting` 返回 HTTP 200 `{"enabled": false}`；仓库无 `SECURITY.md`，公开 advisories 为 0。**当前不能直接使用 GitHub Private Advisory 提交通道。**
2. 建议先经维护者可接受的渠道发送下方“不含漏洞细节”的通道请求草稿：请维护者开启 GitHub Private Vulnerability Reporting，或提供私密邮箱。
3. 待私密通道可用后，再发送技术细节、补丁与单测；不要在公开 Issue 中贴漏洞细节或 PoC。
4. 若维护者 7 天无回应，按批准再考虑 MITRE CNA-LR 或备用私密邮箱，遵循单 CNA 红线。
5. **本轮状态：未发送。下方仅存档草稿，后续发送需人工另行明确批准。**
6. **2026-12-19 补记**：`#134` 于 `2026-12-18 22:30 CST` 被 `completed` 静默关闭，无回复、未开 PVR、未关联修复 commit。

### 7.2 通道请求草稿（不含任何漏洞细节）

**Title**

```text
FastChannels: request for a private security contact
```

**Body**

```text
Hello,

I am preparing a security report for FastChannels and already have a defensive patch and a regression test ready. I could not find a SECURITY.md or an enabled "Report a vulnerability" option for this repository.

Could you enable GitHub Private Vulnerability Reporting for kineticman/FastChannels, or share a private security email address, so I can send the details privately? This message intentionally contains no vulnerability details.

Thank you.
```

## 8. 提交前检查

- [x] 最新正式版本 `v6.4.0`（`0984b5e...`）已确认包含 `proxy_image_legacy` 与 `_fetch_and_cache`。
- [x] 认证口径已核实：默认未授权；管理员登录开启后 `/images/` 仍公开。
- [x] 同族路由及共享 sink 已列出；修复统一落在 `_fetch_and_cache`。
- [x] 同仓 `app/capture/pageurl.py` 先例已引用。
- [x] 本机回环双态验证：`pre=FAIL 200` → `post=PASS 403`；未向线上实例发包。
- [x] 固定第 ⑥ 段 AI Assistance Disclosure 已保留。
- [x] 已核实 GitHub 私密报告入口未开启；通道请求草稿不含漏洞细节。
- [x] **本轮仅本地归档，未发送任何 Issue/Advisory/邮件。**
- [ ] 后续是否发送私密通道请求：等待人工批准后再执行。
