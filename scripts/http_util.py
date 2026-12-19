"""受限 HTTPS 下载工具（仅标准库）。

安全约束（与 OlivOS updateAPI 的市场下载边界保持一致）：
- 仅允许 https://，拒绝内嵌凭据；
- 手动逐跳校验重定向（最多 5 跳），每一跳都必须仍然是 https；
- 流式读取并执行字节上限，避免内存与磁盘滥用。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, TypeVar
from urllib.parse import quote, urljoin, urlsplit

from schema_validation import JsonLoadError, loads_strict

MAX_REDIRECTS = 5
DEFAULT_USER_AGENT = "OlivOSPluginHub-CI/1.0"


class HttpError(RuntimeError):
    """HTTPS 请求失败或违反安全约束。"""


T = TypeVar("T")


def is_transient_http_error(error: HttpError) -> bool:
    """判断是否值得重试：HTTP 429/5xx、网络层请求失败/超时。"""
    message = str(error)
    match = re.search(r"\bHTTP (\d{3})\b", message)
    if match:
        code = int(match.group(1))
        return code == 429 or 500 <= code <= 599
    return "请求失败" in message or "timed out" in message.lower()


def retry_transient(action: Callable[[], T], *, attempts: int = 3,
                    base_delay: float = 1.5, max_delay: float = 8.0) -> T:
    """有限次数重试瞬时 HTTP 故障；永久错误或不支持的重试类型立即抛出。"""
    total = max(1, int(attempts))
    for index in range(total):
        try:
            return action()
        except (HttpError, TimeoutError) as exc:
            if isinstance(exc, HttpError):
                transient = is_transient_http_error(exc)
            else:
                transient = True
            if index + 1 >= total or not transient:
                raise
            time.sleep(min(max_delay, base_delay * (2 ** index)))
    raise AssertionError("unreachable")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def validate_https_url(url: Any, *, max_length: int = 1024) -> str:
    if not isinstance(url, str) or not url:
        raise HttpError("URL 必须是非空字符串")
    if len(url) > max_length:
        raise HttpError(f"URL 过长（>{max_length}）")
    if any(ch.isspace() for ch in url):
        raise HttpError("URL 不允许包含空白字符")
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise HttpError(f"仅允许 https:// URL，收到: {parts.scheme or '(无 scheme)'}")
    if not parts.hostname:
        raise HttpError("URL 缺少主机名")
    if parts.username or parts.password:
        raise HttpError("URL 不允许内嵌凭据")
    if parts.port is not None and not (1 <= parts.port <= 65535):
        raise HttpError("URL 端口非法")
    return url


def _request(url: str, headers: dict[str, str] | None = None) -> urllib.request.Request:
    merged = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*"}
    if headers:
        merged.update(headers)
    return urllib.request.Request(url, headers=merged, method="GET")


def _open_with_redirects(
    url: str,
    *,
    timeout: float,
    headers: dict[str, str] | None = None,
) -> tuple[Any, str]:
    """打开 URL 并逐跳校验 https 重定向。返回 (response, final_url)。"""
    validate_https_url(url)
    opener = urllib.request.build_opener(_NoRedirect)
    current = url
    req_headers = headers
    for _ in range(MAX_REDIRECTS + 1):
        req = _request(current, req_headers)
        try:
            resp = opener.open(req, timeout=timeout)
            return resp, resp.geturl()
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location") if exc.headers else None
                exc.close()
                if not location:
                    raise HttpError(f"重定向缺少 Location: {current}") from exc
                next_url = urljoin(current, location)
                validate_https_url(next_url)
                current = next_url
                continue
            status = exc.code
            reason = exc.reason
            exc.close()
            raise HttpError(f"HTTP {status} {reason}: {urlsplit(current).netloc}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise HttpError(f"请求失败 {urlsplit(current).netloc}: {exc}") from exc
    raise HttpError(f"重定向次数超过上限（{MAX_REDIRECTS}）")


def http_get_bytes(
    url: str,
    *,
    max_bytes: int = 4 * 1024 * 1024,
    timeout: float = 20.0,
    headers: dict[str, str] | None = None,
    allow_private_network: bool = False,
) -> tuple[bytes, str]:
    """下载并返回 (内容, 最终 URL)，超出 max_bytes 立即中止。"""
    if not allow_private_network:
        # 说明：脚本运行在 CI/本地，默认禁止私网目标由上层 URL 白名单策略约束；
        # 这里仅做 scheme/凭据校验，私网拦截若需要可在 CI 中使用 GitHub 托管机无内网访问的特性。
        pass
    resp, final_url = _open_with_redirects(url, timeout=timeout, headers=headers)
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise HttpError(f"响应超过上限 {max_bytes} 字节: {urlsplit(final_url).netloc}")
            chunks.append(chunk)
        return b"".join(chunks), final_url
    finally:
        resp.close()


def http_get_json(
    url: str,
    *,
    max_bytes: int = 4 * 1024 * 1024,
    timeout: float = 20.0,
    headers: dict[str, str] | None = None,
) -> tuple[Any, str]:
    raw, final_url = http_get_bytes(url, max_bytes=max_bytes, timeout=timeout, headers=headers)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HttpError(f"响应不是合法 UTF-8: {exc}") from exc
    if text.startswith("\ufeff"):
        raise HttpError("响应不允许包含 UTF-8 BOM")
    try:
        return loads_strict(text), final_url
    except ValueError as exc:
        raise HttpError(f"响应不是合法 JSON: {exc}") from exc


def download_to_path(
    url: str,
    destination: str | Path,
    *,
    max_bytes: int = 100 * 1024 * 1024,
    timeout: float = 60.0,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """流式下载到目标路径，同时计算字节数与 SHA-256。"""
    dest = Path(destination)
    dest.parent.mkdir(parents=True, exist_ok=True)
    resp, final_url = _open_with_redirects(url, timeout=timeout, headers=headers)
    digest = hashlib.sha256()
    size = 0
    try:
        with dest.open("wb") as fh:
            while True:
                chunk = resp.read(131072)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise HttpError(f"下载超过上限 {max_bytes} 字节: {urlsplit(final_url).netloc}")
                digest.update(chunk)
                fh.write(chunk)
    except Exception:
        try:
            dest.unlink()
        except OSError:
            pass
        raise
    finally:
        resp.close()
    return {"size": size, "sha256": digest.hexdigest(), "final_url": final_url}


def github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def github_raw_url(repository: str, ref: str, path: str) -> str:
    """把 GitHub 仓库 HTTPS 地址转换为 raw.githubusercontent.com 地址。"""
    parts = urlsplit(repository)
    if parts.hostname not in ("github.com", "www.github.com"):
        raise HttpError(f"仅支持 GitHub 仓库 URL: {repository}")
    segments = [seg for seg in parts.path.split("/") if seg]
    if len(segments) != 2:
        raise HttpError(f"无法解析 GitHub 仓库地址: {repository}")
    owner, repo = segments
    if repo.endswith(".git"):
        repo = repo[:-4]
    path_segments = [seg for seg in path.split("/") if seg]
    if not path_segments or ".." in path_segments:
        raise HttpError(f"非法的仓库内路径: {path}")
    encoded_ref = quote(str(ref), safe="/")
    encoded_path = "/".join(quote(seg, safe="") for seg in path_segments)
    return f"https://raw.githubusercontent.com/{owner}/{repo}/{encoded_ref}/{encoded_path}"


def github_api_url(repository: str, suffix: str) -> str:
    parts = urlsplit(repository)
    if parts.hostname not in ("github.com", "www.github.com"):
        raise HttpError(f"仅支持 GitHub 仓库 URL: {repository}")
    segments = [seg for seg in parts.path.split("/") if seg]
    if len(segments) != 2:
        raise HttpError(f"无法解析 GitHub 仓库地址: {repository}")
    owner, repo = segments
    if repo.endswith(".git"):
        repo = repo[:-4]
    return f"https://api.github.com/repos/{owner}/{repo}/{suffix.lstrip('/')}"


def parse_github_repo(repository: str) -> tuple[str, str]:
    parts = urlsplit(repository)
    if parts.hostname not in ("github.com", "www.github.com"):
        raise HttpError(f"仅支持 GitHub 仓库 URL: {repository}")
    segments = [seg for seg in parts.path.split("/") if seg]
    if len(segments) != 2:
        raise HttpError(f"无法解析 GitHub 仓库地址: {repository}")
    owner, repo = segments
    if repo.endswith(".git"):
        repo = repo[:-4]
    return owner, repo


def dumps_pretty(data: Any) -> str:
    """统一使用 UTF-8 无 BOM、2 空格缩进的 JSON 序列化（带尾随换行）。"""
    return json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
