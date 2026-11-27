"""HTTP 指纹伪装：curl_cffi chrome impersonation（JA3/HTTP2 指纹与真实浏览器一致）。

vendor 里有 curl_cffi 时所有纯 HTTP 侦察/注入/越权流量走 Chrome 指纹；
未安装或调用异常自动回退 urllib（不阻塞交战）。CAMTY_NO_IMPERSONATE=1 强制关闭。

代理策略：有代理跟代理走（环境变量优先，Windows 下回退注册表系统代理），
没代理直连——与 urllib 回退路径的系统语义对齐（实验实录：直连偶发 11.6s
尖刺与 Remote end closed，本机代理路径实测稳定）。
"""

from __future__ import annotations

import os
from urllib.parse import urlparse

IMPERSONATE = os.environ.get("CAMTY_IMPERSONATE", "chrome")


def _effective_proxies() -> dict:
    """有代理跟代理走：环境变量优先，Windows 回退注册表系统代理（getproxies 语义）。

    没代理返回空 dict（调用方直连，即默认行为）；只保留 http/https 两键。
    """
    try:
        import urllib.request

        raw = urllib.request.getproxies()
    except Exception:  # noqa: BLE001 - 代理探测失败不阻塞请求，直连兜底
        return {}
    return {k: v for k, v in raw.items() if k in ("http", "https") and v}


def available() -> bool:
    if os.environ.get("CAMTY_NO_IMPERSONATE"):
        return False
    try:
        import camty  # noqa: F401 - 触发 vendor 挂载

        from curl_cffi import requests as _cr  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def fetch(url: str, method: str = "GET", headers: dict | None = None,
          body: bytes | None = None, timeout: float = 15.0,
          impersonate: str | None = None) -> tuple[str | None, int | None] | None:
    """Chrome 指纹请求。可用性不足时返回 None（调用方回退 urllib）。

    返回 (text, status)；HTTPError 也归为正常返回（注入判定需要 4xx/5xx body）。
    """
    if not available():
        return None
    try:
        from curl_cffi import requests as cr

        proxies = _effective_proxies()
        if proxies:
            host = urlparse(url).hostname or ""
            try:
                import urllib.request

                if host and urllib.request.proxy_bypass(host):
                    proxies = {}  # 系统代理 bypass 名单命中（如 localhost）→ 直连
            except Exception:  # noqa: BLE001 - bypass 判定失败保守走代理
                pass
        resp = cr.request(
            method, url, data=body, headers=headers or {},
            timeout=timeout, impersonate=impersonate or IMPERSONATE,
            allow_redirects=True, proxies=proxies or None)
        return resp.text, resp.status_code
    except Exception:  # noqa: BLE001 - 指纹层故障不阻塞探测
        return None


def fetch_or_urllib(urllib_fetch, url: str, **kwargs):
    """优先指纹层，失败回退原 urllib 取数函数（模块无缝接入）。

    urllib_fetch 签名: (url, timeout=...) -> (text, status)
    """
    out = fetch(url, kwargs.get("method", "GET"),
                headers=kwargs.get("headers"), body=kwargs.get("body"),
                timeout=kwargs.get("timeout", 15.0))
    if out is not None:
        return out
    return urllib_fetch(url, timeout=kwargs.get("timeout", 15.0))
