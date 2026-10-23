"""v1.3.10 回归：SOAP 探测把扫描拖死（RG-BUG-023）／`--dynamic` 找不到浏览器（RG-BUG-024）。

实测背景（aml.zsins.com，2026-10-23）：
该站点把所有未知路径 302 到 ``http://aml.zsins.com/login.jsp``，而 **80 端口不回包**。
旧实现里 ``_probe_soap`` 的每个根路径候选都会跟随这个 302 → 一次吃满 connect 超时，
再叠加 ``MAX_REQUEST_RETRIES``；``MAX_SOAP_ROOTS=28`` 个候选 × 45 秒 ≈ **21 分钟**
无任何产物（py-spy 抓栈死在 `sock.connect`，12 个 socket 卡在 CLOSE-WAIT）。
同时 ``--dynamic`` 因为发行版 playwright 的默认浏览器路径不存在而整体失败。

修法：
1. SOAP 根路径探测**不跟随重定向**——判定只需要「这个路径是不是服务列举页/WSDL」；
2. ``browser_executable_candidates()`` 在默认路径找不到浏览器时给出兜底路径。
"""

from __future__ import annotations

import threading
import time
import types

import requests
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer

from rotor_goddess.models import Options, PageResult, ScanReport
from rotor_goddess.scanner import Scanner, browser_executable_candidates


class _RedirectHandler(BaseHTTPRequestHandler):
    """一切路径 302 到一个连不上的端口 —— 与真实站点同形。"""

    hits = 0

    def do_GET(self) -> None:  # noqa: N802 - http.server 约定
        type(self).hits += 1
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:1/dead")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: object) -> None:  # 静音
        return


def _serve() -> tuple[HTTPServer, str]:
    _RedirectHandler.hits = 0
    server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}/probe"


def _scanner(**kwargs: object) -> Scanner:
    return Scanner(Options(verify_tls=False, **kwargs), {"User-Agent": "test"}, {})


# --- RG-BUG-023：不跟随重定向 -------------------------------------------------


def test_fetch_without_redirects_is_single_request_and_fast() -> None:
    server, url = _serve()
    try:
        started = time.monotonic()
        page, _body = _scanner(timeout=15)._fetch(url, allow_redirects=False)
        elapsed = time.monotonic() - started
    finally:
        server.shutdown()
    assert page.status == 302
    assert page.final_url == url, "不该被重定向改写"
    assert _RedirectHandler.hits == 1, "不跟随就只该发一次请求"
    assert elapsed < 5, f"不跟随重定向却耗时 {elapsed:.1f}s"


def test_fetch_with_redirects_still_salvages_3xx_but_costs_more() -> None:
    """保留原行为：跟随失败时仍要把 3xx 证据抢救回来（RG-BUG-008）。"""
    server, url = _serve()
    try:
        page, _body = _scanner(timeout=2)._fetch(url, allow_redirects=True)
    finally:
        server.shutdown()
    assert page.status == 302
    assert _RedirectHandler.hits > 1, "跟随后失败应留下多次请求痕迹"


def test_soap_root_probe_never_follows_redirects() -> None:
    """_probe_soap 的每一次取页都必须 allow_redirects=False。"""
    scanner = _scanner(discover=True)
    calls: list[bool] = []

    def fake_fetch(url: str, allow_redirects: bool = True):
        calls.append(allow_redirects)
        return PageResult(url=url), ""

    scanner._fetch = fake_fetch  # type: ignore[method-assign]
    scanner._probe_soap(ScanReport(target="https://example.test/", started_utc="2026-10-23T00:00:00Z"), "https://example.test/", "example.test")

    assert calls, "SOAP 探测应当至少取一次页"
    assert all(flag is False for flag in calls), "SOAP 根路径探测不允许跟随重定向"


# --- RG-BUG-024：浏览器可执行文件兜底 ----------------------------------------


def test_browser_candidates_only_return_existing_paths() -> None:
    for path in browser_executable_candidates():
        assert Path(path).is_file(), f"返回了不存在的路径: {path}"


def test_browser_candidates_prefer_playwright_browsers_path(tmp_path, monkeypatch) -> None:
    fake = tmp_path / "firefox-9999" / "firefox" / "firefox"
    fake.parent.mkdir(parents=True)
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path))

    candidates = browser_executable_candidates()
    assert candidates, "设置了 PLAYWRIGHT_BROWSERS_PATH 就该找到该目录下的 firefox"
    assert candidates[0] == str(fake), "环境变量指定的目录应优先"


# --- RG-BUG-023：不可达跳转只付一次学费 ---------------------------------------


def test_connect_timeout_on_redirect_sets_flag_and_does_not_retry() -> None:
    """跳到黑洞端口时：只发一次请求、置标记、并抢救回 3xx 证据。"""
    scanner = _scanner(timeout=1)
    calls: list[bool] = []

    def fake_get(url, **kwargs):
        calls.append(kwargs.get("allow_redirects", True))
        raise requests.ConnectTimeout("blackhole")

    scanner._session = lambda: types.SimpleNamespace(  # type: ignore[method-assign]
        get=fake_get, post=fake_get, headers={}, proxies={}
    )
    salvaged = types.SimpleNamespace(is_redirect=True, status_code=302, url="http://x/", headers={"location": "/login.jsp"})
    scanner._request_no_follow = lambda url: (salvaged, "", 1)  # type: ignore[method-assign]

    response, error, _attempts = scanner._request_get("http://host/probe")

    assert response is salvaged
    assert error == ""
    assert scanner._redirect_unreachable.is_set(), "应记住本目标跟随跳转不可行"
    assert len(calls) == 1, "连接超时不该重试（每次都要吃满超时）"
    assert calls == [True]


def test_redirects_not_followed_once_flag_is_set() -> None:
    scanner = _scanner(timeout=1)
    scanner._redirect_unreachable.set()
    seen: list[bool] = []

    def fake_get(url, **kwargs):
        seen.append(kwargs.get("allow_redirects", True))
        return types.SimpleNamespace(
            status_code=200, headers={}, url=url, iter_content=lambda *a, **k: iter([b"ok"]),
            __enter__=lambda s: s, __exit__=lambda *a: False,
        )

    scanner._session = lambda: types.SimpleNamespace(get=fake_get, post=fake_get)  # type: ignore[method-assign]
    scanner._request_get("http://host/candidate")

    assert seen == [False], "标记已置位后，候选探测不应再跟随跳转"
