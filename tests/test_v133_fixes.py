# -*- coding: utf-8 -*-
"""v1.3.3 回归：第二个站点（传统 jQuery 多页应用）复测暴露的 4 个缺陷。

RG-BUG-006  jQuery 用 `type:` 而非 `method:`；`$.ajax` 的 url 常是表达式；
            且 `\\b(?:\\$|jQuery)` 里的 \\b 在 `$` 前根本不存在 → 所有 `$.xxx` 规则一直是死的。
RG-BUG-007  任意 JS 字符串都被补上 `/` 当路径，垃圾串（正则片段/报错文案/标识符）
            挤占候选预算，真实 API 被挤出名单。
RG-BUG-008  跟着重定向跳到不可达目标时，3xx 证据被当成传输错误丢掉，还白烧重试。
RG-BUG-009  发现阶段之后才抓的页面，其内联脚本里的接口只进报告、从没被请求过。
"""
from __future__ import annotations

import pytest

from rotor_goddess.discovery import extract_path_evidence, normalize_fragment
from rotor_goddess.models import (
    DiscoveryCandidate,
    Options,
    PageResult,
    PathEvidence,
    ScanReport,
)
from rotor_goddess.scanner import ProbeResult, Scanner

# ---------- 1. RG-BUG-007：字符串不是路径 ----------


@pytest.mark.parametrize(
    "raw",
    [
        "Object",
        "RegExp",
        "body",
        "message",
        "to",
        "_blank",
        "blank",
        "目标",
        "目標",
        "(string|element)",
        "+ result.value });",
        "1000 0.05",
        "Please enter a valid URL.",
        "urn:schemas-microsoft-com:vml",
        ".",
    ],
)
def test_normalize_rejects_non_path_strings(raw: str) -> None:
    """裸词、正则片段、报错文案、表达式残片都不是路径。"""
    assert normalize_fragment(raw) is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/cas/service/validateWeakPassword", "/cas/service/validateWeakPassword"),
        ("user/myApp.html", "/user/myApp.html"),
        ("select2/core", "/select2/core"),
        ("/api/internal/x", "/api/internal/x"),
        ("/thirdparty/api/internal/exec/HANDLE/A", "/thirdparty/api/internal/exec/HANDLE/A"),
        ("/目标/查询", "/目标/查询"),
        ("/a~b/c", "/a~b/c"),
        ("/", "/"),
    ],
)
def test_normalize_keeps_real_paths(raw: str, expected: str) -> None:
    """收紧后不能误杀真路径：相对路径、中文段、~ 等都要留。"""
    assert normalize_fragment(raw) == expected


def test_normalize_folds_dot_segments() -> None:
    assert normalize_fragment("./user/password.html") == "/user/password.html"
    assert normalize_fragment("/./user/password.html") == "/user/password.html"
    assert normalize_fragment("/a/../b") == "/b"


# ---------- 2. RG-BUG-006：jQuery 的 type / 表达式 url / $ 前缀 ----------


def _endpoints(js: str) -> list[tuple[str, str]]:
    pairs = []
    for item in extract_path_evidence(js, "https://x.test/page.html"):
        if item.source_kind == "api_endpoint":
            pairs.append((item.path, item.method))
    return pairs


def test_jquery_ajax_type_acts_as_method() -> None:
    js = """$.ajax({ type: "POST",
        url: window.location.origin + '/cas/service/validateWeakPassword',
        contentType: "application/json", data: JSON.stringify({a:1}) })"""
    assert ("/cas/service/validateWeakPassword", "POST") in _endpoints(js)


def test_jquery_ajax_url_before_type() -> None:
    js = """$.ajax({ url: Api.postUrl + 'userInfo/resetPassword', type: "POST", data: {} })"""
    assert ("/userInfo/resetPassword", "POST") in _endpoints(js)


def test_dollar_ajax_without_method_still_yields_endpoint() -> None:
    """`\\b` 去掉了：`$.ajax` 以前永远匹配不上，只有 `jQuery.ajax` 有效。"""
    assert ("/api/d", "") in _endpoints('$.ajax({data: x, url: "/api/d"})')


def test_dollar_post_is_recognised() -> None:
    assert ("/api/e", "POST") in _endpoints('$.post("/api/e", {a:1})')


def test_jquery_global_alias_still_works() -> None:
    assert ("/api/f", "GET") in _endpoints('jQuery.ajax({type:"GET", url:"/api/f"})')


def test_axios_adjacent_literals_unchanged() -> None:
    assert ("/api/a", "POST") in _endpoints('url: "/api/a", method: "post"')
    assert ("/api/b", "POST") in _endpoints('method: "POST", url: "/api/b"')
    assert ("/api/c", "DELETE") in _endpoints('url: "/api/c", type: "DELETE"')


def test_method_group_only_accepts_http_verbs() -> None:
    """`type: "application/json"` 不能被当成 method。"""
    assert _endpoints('url: "/api/g", type: "application/json"') == []


# ---------- 3. RG-BUG-008：重定向目标不可达时抢救 3xx ----------


class _FakeResponse:
    def __init__(self, status: int, location: str) -> None:
        self.status_code = status
        self.headers = {"location": location}
        self.url = "https://x.test/Seepln-User"
        self.encoding = ""
        self.apparent_encoding = ""
        self.is_redirect = status in {301, 302, 303, 307, 308}

    def close(self) -> None:
        pass

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: object) -> None:
        pass


class _FakeSession:
    """allow_redirects=True 时模拟「跳到不可达端口」，False 时正常回 301。"""

    def __init__(self) -> None:
        self.calls: list[bool] = []

    def get(self, url: str, **kwargs):  # noqa: ANN001, ANN003
        import requests

        follow = kwargs.get("allow_redirects", True)
        self.calls.append(follow)
        if follow:
            raise requests.ConnectTimeout(
                "HTTPConnectionPool(host='x.test', port=1080): Max retries exceeded"
            )
        return _FakeResponse(301, "http://x.test:1080/Seepln-User/")


def test_redirect_target_unreachable_salvages_301() -> None:
    scanner = Scanner(Options(threads=1, timeout=1), {}, {})
    session = _FakeSession()
    scanner._session = lambda: session  # type: ignore[assignment]
    response, error, _attempts = scanner._request_get("https://x.test/Seepln-User")
    assert error == ""
    assert response is not None
    assert response.status_code == 301
    assert response.headers["location"].endswith(":1080/Seepln-User/")
    assert False in session.calls, "必须用 no-follow 重取过"
    assert scanner._stats["redirect_unreachable"] == 1


def test_no_follow_helper_rejects_non_redirect() -> None:
    scanner = Scanner(Options(threads=1, timeout=1), {}, {})
    session = _FakeSession()
    session.get = lambda url, **kw: _FakeResponse(200, "")  # type: ignore[assignment]
    scanner._session = lambda: session  # type: ignore[assignment]
    response, error, _ = scanner._request_no_follow("https://x.test/x")
    assert response is None and error == ""


# ---------- 4. RG-BUG-009：后抓页面的接口要补测 ----------


def test_supplement_discovery_probes_late_endpoint() -> None:
    report = ScanReport(target="https://x.test/", started_utc="2026-10-21T00:00:00")
    page = PageResult(url="https://x.test/user/forgetPassword.html", status=200)
    page.path_evidence.append(
        PathEvidence(
            "/cas/service/validateWeakPassword",
            "/cas/service/validateWeakPassword",
            "api_endpoint",
            page.url,
            "POST",
            90,
        )
    )
    report.pages.append(page)

    scanner = Scanner(Options(threads=1, timeout=1, probe_post=True), {}, {})
    # 必须打在 _probe_value_with_method 上：POST 分支绕过了 _probe_value
    scanner._probe_value_with_method = lambda url, method: ProbeResult(  # type: ignore[assignment]
        status=200 if method == "POST" else 404, length=36, attempts=1
    )

    scanner._supplement_discovery(
        "https://x.test/", "x.test", report, {"https://x.test/"}
    )

    hit = [c for c in report.discovery_candidates if "validateWeakPassword" in c.url]
    assert hit, "后抓页面里的接口必须补成候选"
    assert hit[0].candidate_kind == "direct_endpoint"
    assert hit[0].method == "POST"
    assert hit[0].probed is True
    assert hit[0].accepted is True
    assert any("validateWeakPassword" in url for url in report.endpoints)


def test_supplement_discovery_skips_already_evaluated() -> None:
    report = ScanReport(target="https://x.test/", started_utc="2026-10-21T00:00:00")
    page = PageResult(url="https://x.test/a.html", status=200)
    page.path_evidence.append(
        PathEvidence("/api/known", "/api/known", "api_endpoint", page.url, "GET", 90)
    )
    report.pages.append(page)
    report.discovery_candidates.append(
        DiscoveryCandidate(url="https://x.test/api/known", score=390, candidate_kind="direct_endpoint")
    )

    scanner = Scanner(Options(threads=1, timeout=1), {}, {})
    called: list[int] = []
    scanner._probe_value = lambda url: called.append(1) or ProbeResult(status=404)  # type: ignore[assignment]
    scanner._supplement_discovery("https://x.test/", "x.test", report, set())
    assert not called, "已经评估过的 URL 不该再探一次"


def test_supplement_discovery_no_evidence_is_noop() -> None:
    report = ScanReport(target="https://x.test/", started_utc="2026-10-21T00:00:00")
    report.pages.append(PageResult(url="https://x.test/", status=200))
    scanner = Scanner(Options(threads=1, timeout=1), {}, {})
    scanner._supplement_discovery("https://x.test/", "x.test", report, set())
    assert report.discovery_candidates == []
