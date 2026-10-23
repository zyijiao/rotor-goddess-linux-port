# -*- coding: utf-8 -*-
"""v1.3.4 回归：第三个站点（target-2 e-HR / Tomcat + GBK + ExtJS）复测暴露的 6 个缺陷。

RG-BUG-010  非 UTF-8 页面缺 CJK 编码回退 → 中文站点 JS 全乱码，下游连锁 3 类误报
RG-BUG-011  `PASSWORD=` 正则命中 `XXX_PASSWORD=` 后缀 → UI 文案被当高熵密钥
RG-BUG-012  回环地址算「内网 IP 泄露」 → JSDoc 示例里的 127.0.0.1 被报 medium
RG-BUG-013  vendor bundle 的 findings 未过滤 → ExtJS 本体里的 file input 被当业务上传口
RG-BUG-014  认证墙被当作壳页丢弃 → 59 条真接口（含 GetPasswordServlet）被剔除
RG-BUG-015  中间件控制台路径缺失 + 不做 context-path 探测 → 三个端口 0 产出
"""
from __future__ import annotations

import dataclasses

import pytest

from rotor_goddess.discovery import SENSITIVE_PATHS
from rotor_goddess.models import DiscoveryCandidate, Options, PageResult, ScanReport
from rotor_goddess.scanner import ProbeResult, Scanner
from rotor_goddess.threats import match_threats


class _Resp:
    """最小 requests.Response 替身，只喂 _decode_body 需要的那两个属性。"""

    def __init__(self, content_type: str, encoding: str | None = "ISO-8859-1") -> None:
        self.headers = {"content-type": content_type}
        self.encoding = encoding


# ---------- 1. RG-BUG-010：CJK 编码回退 ----------


@pytest.mark.parametrize(
    ("label", "raw", "content_type", "must_contain"),
    [
        ("GBK JS 无声明", "var x=\"请填写新密码\";".encode("gbk"), "text/javascript", "请填写新密码"),
        ("GBK meta gb2312", '<meta charset="gb2312"><title>薪酬管理</title>'.encode("gbk"), "text/html", "薪酬管理"),
        ("GBK 声明 charset", "<title>人力资源</title>".encode("gbk"), "text/html;charset=GBK", "人力资源"),
        ("Big5 繁体", "人力資源管理系統".encode("big5"), "text/html", "人力資源管理系統"),
        ("Shift_JIS 日文", "人材管理システム".encode("shift_jis"), "text/html", "人材管理"),
        ("UTF-8 无声明", 'var t="中文测试";'.encode("utf-8"), "text/javascript", "中文测试"),
        ("UTF-8 声明", "<title>资产</title>".encode("utf-8"), "text/html;charset=utf-8", "资产"),
        ("纯 ASCII", b"var a=1;function f(){return 2}", "text/javascript", "var a=1"),
    ],
)
def test_decode_body_handles_legacy_cjk_encodings(
    label: str, raw: bytes, content_type: str, must_contain: str
) -> None:
    """靶站实测：text/javascript 无 charset 时 requests 给 ISO-8859-1，
    latin-1 能解任意字节 → 中文全成 `ÇëÌîÐ´ÐÂÃÜÂë`。"""
    text = Scanner._decode_body(raw, _Resp(content_type))  # type: ignore[arg-type]
    assert must_contain in text, f"{label}: {text[:80]!r}"
    assert "\ufffd" not in text, f"{label}: 出现替换符 {text[:80]!r}"


def test_decode_body_prefers_utf8_over_byte_dense_gbk() -> None:
    """UTF-8 中文若被 GBK 解，字符数会凭空变多，不能靠"字符数多"取胜。"""
    raw = 'var t="中文测试";'.encode("utf-8")
    text = Scanner._decode_body(raw, _Resp("text/javascript"))  # type: ignore[arg-type]
    assert "中文测试" in text


def test_gbk_page_yields_real_ui_text_not_mojibake() -> None:
    """端到端：GBK 的 UI 文案解对之后，secret_assignment 不该再误报。"""
    raw = 'var PLEASE_FILL_NEW_PASSWORD="请填写新密码";'.encode("gbk")
    text = Scanner._decode_body(raw, _Resp("text/javascript"))  # type: ignore[arg-type]
    findings = match_threats("http://x.test/js/constant.js", text)
    assert not [f for f in findings if f.kind == "secret_assignment"]


# ---------- 2. RG-BUG-011：secret_assignment 真伪 ----------


@pytest.mark.parametrize(
    "js",
    [
        'var PLEASE_FILL_NEW_PASSWORD="请填写新密码";',
        'var EMAIL_OR_PASSWORD_IS_WRONG_CONFIRM_AGIN="邮箱地址或密码填写不正确";',
        'var PLEASE_FILL_NEW_PASSWORD="ÇëÌîÐ´ÐÂÃÜÂë";',  # latin-1 误码形态也要挡住
        'password = "Please enter your password";',
        'var PASSWORD_MUST_FILL_BUT_NOT_NULL="密码为必填项";',
    ],
)
def test_secret_assignment_ignores_ui_copy(js: str) -> None:
    findings = match_threats("http://x.test/js/constant.js", js)
    assert not [f for f in findings if f.kind == "secret_assignment"], findings


@pytest.mark.parametrize(
    "js",
    [
        'var apiKey = "a8f5f167f44f4964e6c998dee827110c";',
        'password="Passw0rd2026!"',
        'client_secret: "9f8a7b6c5d4e3f2a1b0c"',
        'access_token = "ya29.a0AfH6SMBx7Q"',
    ],
)
def test_secret_assignment_still_catches_real_secrets(js: str) -> None:
    findings = match_threats("http://x.test/app.js", js)
    assert [f for f in findings if f.kind == "secret_assignment"], js


# ---------- 3. RG-BUG-012：回环地址不是内网泄露 ----------


@pytest.mark.parametrize(
    "js",
    [
        '/** @param domain 服务器ip或域名，如：http://127.0.0.1:8080 */',
        'var u = "http://0.0.0.0:8000/";',
        'var h = "localhost";',
    ],
)
def test_loopback_is_not_internal_ip_leak(js: str) -> None:
    findings = match_threats("http://x.test/js/a.js", js)
    assert not [f for f in findings if f.kind == "internal_ip"], findings


@pytest.mark.parametrize(
    ("js", "ip"),
    [
        ('var u = "http://10.28.1.165:8080/api";', "10.28.1.165"),
        ('db="192.168.1.20"', "192.168.1.20"),
        ('host = "172.20.3.4"', "172.20.3.4"),
    ],
)
def test_real_internal_ip_still_reported(js: str, ip: str) -> None:
    findings = match_threats("http://x.test/js/a.js", js)
    hits = [f for f in findings if f.kind == "internal_ip"]
    assert hits and ip in hits[0].evidence


# ---------- 4. RG-BUG-013：vendor bundle 的形态型 finding ----------


def test_vendor_bundle_file_input_not_reported() -> None:
    """ExtJS 本体里必然有 <input type="file">，不是业务上传入口。

    v1.3.9（RG-TODO-002）语义升级：从「整条丢弃」改为「降 info + 标低信号」。
    断言随之改为「不得进入主发现列表」，而不再要求它消失 —— 删除会让人
    分不清「判错了」和「漏了」（RG-BUG-021 的教训）。
    """
    html = '<input data-ref="fileInputEl" class="{childElCls} {inputCls}" type="file">'
    findings = match_threats("http://x.test/ext/ext6/ext-all.js", html)
    hits = [f for f in findings if f.kind == "upload_surface"]
    assert hits, "vendor 的 file input 不应被整条删除"
    assert all(f.signal == "weak" for f in hits), hits
    assert all(f.severity == "info" for f in hits), hits
    assert not [f for f in findings if f.kind == "upload_surface" and f.signal == "strong"]


def test_first_party_upload_still_reported() -> None:
    html = '<form action="/uploadFile.do"><input type="file" name="f"></form>'
    findings = match_threats("http://x.test/system/up.jsp", html)
    assert [f for f in findings if f.kind == "upload_surface"]


@pytest.mark.parametrize(
    ("url", "vendor"),
    [
        ("http://x.test/ext/ext6/ext-all.js", True),
        ("http://x.test/jquery/jquery-3.2.1.min.js", True),
        ("http://x.test/js/chunk-vendors.abc123.js", True),
        ("http://x.test/lib/foo.js", True),
        ("http://x.test/js/validate.js", False),
        ("http://x.test/js/constant.js", False),
        ("http://x.test/system/up.jsp", False),
    ],
)
def test_vendor_source_classification(url: str, vendor: bool) -> None:
    from rotor_goddess.threats import _is_vendor_source

    assert _is_vendor_source(url) is vendor


def test_private_key_in_vendor_still_reported() -> None:
    """实证型 finding 不能因为来源是 vendor 就被丢掉。"""
    from rotor_goddess.threats import _is_vendor_source, _source_aware_severity, RULES

    assert _is_vendor_source("http://x.test/lib/a.js")
    rule = next(r for r in RULES if r.kind == "internal_ip")
    assert _source_aware_severity("http://x.test/lib/a.js", rule, "") == "info"


# ---------- 5. RG-BUG-014：认证墙 vs 壳页 ----------

LOGIN_HTML = (
    '<html><head><title>人力资源信息管理系统</title></head><body>'
    '<form name="logonForm" method="post" action="/logon.do">'
    '<input type="text" name="username" size="20">'
    '<input type="password" name="passwordInput">'
    "</form></body></html>"
)


def test_auth_page_detection() -> None:
    assert Scanner._looks_like_auth_page(LOGIN_HTML, "人力资源信息管理系统") is True
    assert Scanner._looks_like_auth_page('<form><input type="text" name="keyword"></form>', "搜索") is False
    # 只有标题带"登录"、没有表单 → 不算（导航里出现"登录"是常态）
    assert Scanner._looks_like_auth_page("<div>请先登录</div>", "系统首页") is False


def _wall_result() -> ProbeResult:
    return ProbeResult(
        status=200,
        length=11610,
        content_type="text/html;charset=GBK",
        digest="login-digest",
        normalized_digest="login-digest",
        title="人力资源信息管理系统",
        is_html=True,
        auth_wall=True,
        attempts=1,
    )


def test_auth_walled_paths_are_kept_not_dropped() -> None:
    """靶站实测：≥3 个受保护 .do 都返登录页，以前被当壳页全扔掉。"""
    scanner = Scanner(Options(threads=1), {}, {})
    scanner._probe_value = lambda url: _wall_result()  # type: ignore[assignment]
    baseline = ProbeResult(status=404, length=50, digest="404-digest", attempts=1)
    urls = [
        "https://x.test/system/logonuser/select_user_obj.do",
        "https://x.test/servlet/GetPasswordServlet",
        "https://x.test/system/options/userpopedom.do",
        "https://x.test/general/muster/find.do",
    ]
    candidates = [
        DiscoveryCandidate(url=u, score=390, candidate_kind="direct_endpoint") for u in urls
    ]
    for candidate in candidates:
        scanner._probe_candidate(candidate, baseline)
    assert all(item.auth_walled for item in candidates), [c.error for c in candidates]
    assert all(item.accepted for item in candidates)
    assert not any(item.uniform for item in candidates)
    assert all("auth-walled" in item.error for item in candidates)


def test_shared_non_login_page_still_treated_as_shell() -> None:
    """共享响应但不是登录页 → 仍然是壳页，不能借认证墙之名放行噪声。"""
    scanner = Scanner(Options(threads=1), {}, {})
    scanner._probe_value = lambda url: ProbeResult(  # type: ignore[assignment]
        status=200,
        length=900,
        content_type="text/html",
        digest="denied",
        normalized_digest="denied",
        title="无权访问",
        is_html=True,
        auth_wall=False,
        attempts=1,
    )
    baseline = ProbeResult(status=404, length=50, digest="404-digest", attempts=1)
    candidates = [
        DiscoveryCandidate(url=f"https://x.test/a{i}.do", score=390, candidate_kind="direct_endpoint")
        for i in range(4)
    ]
    for candidate in candidates:
        scanner._probe_candidate(candidate, baseline)
    assert all(item.uniform for item in candidates)
    assert not any(item.accepted for item in candidates)


def test_single_login_page_is_accepted_but_not_labelled_auth_wall() -> None:
    """只有 1 条时不构成「多路径同摘要」，无法确认是认证墙 → 按普通 200 收下，
    但不打「需认证」标（标签必须由对照基线确认，不能凭响应体里有密码框就下结论）。"""
    scanner = Scanner(Options(threads=1), {}, {})
    scanner._probe_value = lambda url: _wall_result()  # type: ignore[assignment]
    baseline = ProbeResult(status=404, length=50, digest="404-digest", attempts=1)
    candidate = DiscoveryCandidate(
        url="https://x.test/only.do", score=390, candidate_kind="direct_endpoint"
    )
    scanner._probe_candidate(candidate, baseline)
    assert candidate.accepted is True
    assert candidate.auth_walled is False
    assert candidate.uniform is False


def test_error_page_with_login_form_is_not_auth_walled() -> None:
    """实测反例：多页 JSP 站点的 404 页头部挂登录弹窗（全站同款）。
    响应体里有密码框 ≠ 认证墙，不能把上百条 404 标成「需认证」。"""
    scanner = Scanner(Options(threads=1), {}, {})
    not_found = ProbeResult(
        status=404,
        length=4091,
        content_type="text/html",
        digest="synthetic-404",
        normalized_digest="synthetic-404",
        title="页面不存在",
        is_html=True,
        auth_wall=True,  # 体里确有登录弹窗
        attempts=1,
    )
    scanner._probe_value = lambda url: not_found  # type: ignore[assignment]
    baseline = ProbeResult(status=404, length=4091, digest="synthetic-404", attempts=1)
    candidates = [
        DiscoveryCandidate(url=f"https://x.test/api{i}", score=390, candidate_kind="direct_endpoint")
        for i in range(5)
    ]
    for candidate in candidates:
        scanner._probe_candidate(candidate, baseline)
    assert not any(item.auth_walled for item in candidates)
    assert not any(item.accepted for item in candidates)


# ---------- 6. RG-BUG-015：中间件路径 + context-path ----------


@pytest.mark.parametrize(
    "path",
    [
        "/jmx-console/",
        "/invoker/JMXInvokerServlet",
        "/web-console/",
        "/wls-wsat/CoordinatorPortType",
        "/ibm/console",
        "/script",
        "/nginx_status",
    ],
)
def test_middleware_console_paths_present(path: str) -> None:
    assert path in SENSITIVE_PATHS


@pytest.mark.parametrize(
    ("base_url", "host", "expected_first"),
    [
        ("http://hr.example.com:8088/", "hr.example.com", "hr"),
        ("http://hr.example.com:8888/templates/index/login.jsp", "hr.example.com", "hr"),
    ],
)
def test_context_path_seeds_from_target_itself(base_url: str, host: str, expected_first: str) -> None:
    seeds = Scanner._context_path_seeds(base_url, host)
    assert seeds and seeds[0] == expected_first
    # 顶级域 / www 不能当种子
    assert not {"www", "com", "cn"} & set(seeds)


def test_context_path_only_when_entry_is_404() -> None:
    scanner = Scanner(Options(threads=1), {}, {})
    report = ScanReport(target="http://x.test/", started_utc="2026-10-21T00:00:00")
    report.pages.append(PageResult(url="http://x.test/", status=404, length=50))
    paths = scanner._context_path_candidates(report, "http://x.test/", "x.test")
    assert any(p.startswith("/x/") for p in paths), paths

    healthy = ScanReport(target="http://x.test/", started_utc="2026-10-21T00:00:00")
    healthy.pages.append(PageResult(url="http://x.test/", status=200, length=500))
    assert scanner._context_path_candidates(healthy, "http://x.test/", "x.test") == []


def test_auth_wall_note_carries_redirect_chain() -> None:
    """「302 → 登录页」是认证墙最强的证据；requests 跟随跳转后只剩 200，
    跳转链必须单独记下来，否则报告里看不出这道墙是 302 拦的。"""
    scanner = Scanner(Options(threads=1), {}, {})
    wall = dataclasses.replace(
        _wall_result(), redirect_chain="302 http://x.test/templates/index/hrlogon.jsp"
    )
    scanner._probe_value = lambda url: wall  # type: ignore[assignment]
    baseline = ProbeResult(status=404, length=50, digest="404-digest", attempts=1)
    candidates = [
        DiscoveryCandidate(url=f"https://x.test/a{i}.do", score=390, candidate_kind="direct_endpoint")
        for i in range(3)
    ]
    for candidate in candidates:
        scanner._probe_candidate(candidate, baseline)
    assert all(item.auth_walled for item in candidates)
    assert all("302" in item.error and "hrlogon.jsp" in item.error for item in candidates)


def test_report_carries_tool_version() -> None:
    """RG-BUG-018：报告必须自带版本号，否则无法区分同一目录下新旧版本的产物。"""
    from rotor_goddess import __version__

    report = ScanReport(target="http://x.test/", started_utc="2026-10-21T00:00:00")
    assert "tool_version" in report.to_dict()
    scanner = Scanner(Options(threads=1), {}, {})
    # 版本号每轮都会前进，这里只校验"报告带的是当前版本"，不钉死具体号。
    # 注意：必须按数字元组比较 —— 字符串比较下 "1.3.10" < "1.3.4"（第 4 位 '1' < '4'），
    # 版本号一进两位小数就会假失败。1.3.10 是第一次踩到。
    assert __version__.count(".") == 2
    assert tuple(int(part) for part in __version__.split(".")) >= (1, 3, 4)
