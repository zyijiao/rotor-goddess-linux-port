# -*- coding: utf-8 -*-
"""v1.3.1 回归：wrapper/对象成员识别、噪声过滤、挂载前缀、探测优先级、
重定向基线、WAF 指纹、跨域关联、请求可观测性。"""
from __future__ import annotations

import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from rotor_goddess.discovery import (
    PROBE_KIND_PRIORITY,
    expand_path_variants,
    external_api_links,
    extract_path_evidence,
    generate_discovery_candidates,
)
from rotor_goddess.extractors import (
    extract_from_script,
    extract_javascript_references,
    extract_mount_declarations,
    extract_object_member_paths,
    extract_wrapper_calls,
    extract_wrapper_definitions,
)
from rotor_goddess.models import DiscoveryCandidate, EndpointEvidence, Options, ScanReport
from rotor_goddess.reporting import write_report
from rotor_goddess.scanner import ProbeResult, Scanner
from rotor_goddess.threats import detect_waf


# ---------- 1. RG-EXTRACT-002：封装函数与对象成员 ----------

def test_wrapper_definitions_found_by_body_not_by_name() -> None:
    js = """
    const api = axios.create({baseURL: "/gateway"});
    function l(t){ return api.get(t); }
    const r = (u) => axios.post(u);
    const plain = (x) => x + 1;
    """
    definitions = extract_wrapper_definitions(js)
    assert definitions["l"]["client"] == "api"
    assert definitions["l"]["method"] == "GET"
    assert definitions["r"]["method"] == "POST"
    assert "plain" not in definitions  # 不把普通函数当请求封装


def test_wrapper_calls_return_literal_and_method() -> None:
    js = """
    function l(t){ return api.get(t); }
    l("/wrapped/x");
    """
    calls = extract_wrapper_calls(js)
    assert calls and calls[0][0] == "/wrapped/x" and calls[0][1] == "GET"


def test_wrapper_call_composes_with_client_base() -> None:
    js = """
    const api = axios.create({baseURL: "/gateway"});
    function l(t){ return api.get(t); }
    l("/wrapped/x");
    """
    evidence = extract_path_evidence(js, "https://example.test/app/static/app.js")
    urls = {item.url: item.candidate_kind for item in generate_discovery_candidates(
        evidence, "https://example.test/app/", limit=100
    )}
    assert urls.get("https://example.test/gateway/wrapped/x") == "linked_api"


def test_object_member_concat_builds_path() -> None:
    js = 'var Api = {user:"/user"}; var u = Api.user + "/list";'
    assert extract_object_member_paths(js) == {"/user/list"}
    evidence = extract_path_evidence(js, "https://example.test/app.js")
    candidates = generate_discovery_candidates(evidence, "https://example.test/", limit=50)
    assert "https://example.test/user/list" in {item.url for item in candidates}


# ---------- 2. RG-NOISE-005：AMD / i18n 噪声 ----------

def test_amd_module_names_are_not_endpoints() -> None:
    js = 'define("select2/utils", ["jquery"], function($){ return {}; });'
    exposure = extract_path_evidence(js, "https://example.test/select2.js")
    assert not any("select2" in item.path for item in exposure)
    _, endpoints, _ = extract_from_script(js, "https://example.test/select2.js")
    assert not any("select2" in url for url in endpoints)


def test_i18n_source_does_not_produce_routes() -> None:
    js = 'const routes = [{path: "/admin"}]; fetch("/api/real");'
    exposure = extract_path_evidence(js, "https://example.test/static/i18n/zh-CN.js")
    kinds = {(item.source_kind, item.path) for item in exposure}
    assert ("route", "/admin") not in kinds
    assert any(item.source_kind == "api_endpoint" and item.path == "/api/real" for item in exposure)


# ---------- 3. RG-COMPOSE-001：显式挂载前缀 ----------

def test_mount_declarations_normalized() -> None:
    js = '__webpack_require__.p = "/app/static/"; const r = createWebHistory("/portal/");'
    assert extract_mount_declarations(js) == {"/app", "/portal"}


def test_declared_mount_generates_candidate_and_keeps_root() -> None:
    js = '__webpack_require__.p = "/app/static/"; const api = axios.create({baseURL:"/gateway"}); api.get("/records");'
    evidence = extract_path_evidence(js, "https://example.test/static/app.js")
    candidates = generate_discovery_candidates(evidence, "https://example.test/", limit=100)
    kinds = {item.url: item.candidate_kind for item in candidates}
    assert kinds.get("https://example.test/app/records") == "declared_mount_endpoint"
    assert "https://example.test/records" in kinds  # 根候选必须保留


# ---------- 4. RG-DISC-006 / N7：探测优先级 ----------

def test_direct_endpoint_probes_before_contextual() -> None:
    assert PROBE_KIND_PRIORITY["linked_api"] < PROBE_KIND_PRIORITY["direct_endpoint"]
    assert PROBE_KIND_PRIORITY["direct_endpoint"] < PROBE_KIND_PRIORITY["contextual_endpoint"]
    assert PROBE_KIND_PRIORITY["contextual_endpoint"] < PROBE_KIND_PRIORITY["standalone_variant"]


def test_variant_generation_avoids_text_and_icon_noise() -> None:
    variants = expand_path_variants(
        ["https://x.test/robots.txt", "https://x.test/app.js", "https://x.test/db.sql"],
        "https://x.test/",
    )
    assert "https://x.test/robots.txt.zip" not in variants
    assert "https://x.test/robots.min.txt" not in variants
    assert "https://x.test/app.min.js" in variants
    assert "https://x.test/app.js.map" in variants
    assert "https://x.test/db.sql.zip" in variants


def test_contextual_endpoint_score_below_linked_api() -> None:
    js = 'const api = axios.create({baseURL:"/api"}); api.get("/records");'
    evidence = extract_path_evidence(js, "https://example.test/app/static/app.js")
    candidates = {item.url: item for item in generate_discovery_candidates(
        evidence, "https://example.test/app/", limit=100
    )}
    linked = candidates["https://example.test/api/records"]
    contextual = candidates["https://example.test/app/api/records"]
    assert contextual.score < linked.score


# ---------- 5. RG-DISC-004：重定向基线 ----------

def test_redirect_baseline_matches_same_location() -> None:
    same_a = ProbeResult(status=302, redirect="/login", redirected=True)
    same_b = ProbeResult(status=302, redirect="https://x.test/login", redirected=True)
    other = ProbeResult(status=302, redirect="/anonym.jsp", redirected=True)
    assert Scanner._matches_not_found(same_a, same_b) is True
    assert Scanner._matches_not_found(other, same_b) is False


def test_redirect_only_candidate_is_not_accepted() -> None:
    scanner = Scanner(Options(), {}, {})
    scanner._probe_value = lambda url: ProbeResult(
        status=302, redirect="/login", redirected=True, attempts=1
    )
    candidate = DiscoveryCandidate(url="https://x.test/api/x", score=300, candidate_kind="direct_endpoint")
    scanner._probe_candidate(candidate, ProbeResult(status=404))
    assert candidate.accepted is False
    assert candidate.error.startswith("redirect-only")
    assert "302" in candidate.error


# ---------- 6. N4 / N5 / N6：拒绝原因、壳页剔出 ----------

def test_probe_rejection_reason_not_empty() -> None:
    scanner = Scanner(Options(), {}, {})
    scanner._probe_value = lambda url: ProbeResult(status=404, attempts=2)
    candidate = DiscoveryCandidate(url="https://x.test/missing", score=300, candidate_kind="direct_endpoint")
    scanner._probe_candidate(candidate, ProbeResult(status=404))
    # RG-BUG-005：method 未知（GET 兜底）时，404 不能断言"不存在"，必须写明不确定
    assert candidate.error
    assert "404" in candidate.error
    assert "inconclusive" in candidate.error
    assert candidate.inconclusive is True
    assert candidate.accepted is False
    assert candidate.attempts == 2


def test_probe_404_is_conclusive_when_path_and_method_are_explicit() -> None:
    """路径与方法都来自显式证据时，404 才是可信的"不存在"。"""
    scanner = Scanner(Options(), {}, {})
    scanner._probe_value = lambda url: ProbeResult(status=404, attempts=1)
    candidate = DiscoveryCandidate(
        url="https://x.test/missing",
        score=300,
        candidate_kind="direct_endpoint",
        method="GET",
    )
    scanner._probe_candidate(candidate, ProbeResult(status=404))
    assert candidate.error == "http 404 (not found)"
    assert candidate.inconclusive is False


def test_uniform_shell_page_is_not_accepted() -> None:
    scanner = Scanner(Options(), {}, {})
    scanner._probe_value = lambda url: ProbeResult(
        status=200, content_type="text/html", is_html=True,
        digest="same", normalized_digest="same", attempts=1,
    )
    candidates = [
        DiscoveryCandidate(url=f"https://x.test/p{i}", score=300, candidate_kind="direct_endpoint")
        for i in range(3)
    ]
    for item in candidates:
        scanner._probe_candidate(item, ProbeResult(status=404))
    assert all(item.uniform for item in candidates)
    assert not any(item.accepted for item in candidates)


# ---------- 7. RG-FP-007：WAF 指纹 ----------

def test_detect_waf_from_headers_cookies_body() -> None:
    assert detect_waf({"CF-RAY": "abc", "Server": "cloudflare"}, "") == ["Cloudflare"]
    assert "SafeLine(雷池)" in detect_waf({"sl-session": "x"}, "")
    assert "安全狗" in detect_waf({}, "<html>safedog 拦截</html>")


def test_waf_entry_status_marks_blocked_by_waf() -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b"<html>cloudflare blocked</html>"
            self.send_response(403)
            self.send_header("CF-RAY", "8")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        report = Scanner(Options(threads=2), {"User-Agent": "t"}, {}).scan(
            f"http://127.0.0.1:{server.server_port}/"
        )
        assert report.entry_status == "blocked_by_waf"
        assert "Cloudflare" in report.waf
    finally:
        server.shutdown()
        server.server_close()


# ---------- 8. RG-COMPOSE-003：跨域 baseURL 关联 ----------

def test_external_base_links_to_same_bundle_endpoint() -> None:
    js = (
        'const api = axios.create({baseURL:"https://weixin.example.com/dataViewApi/"});'
        'api.get("/getAudioTts");'
    )
    links = external_api_links(js, "https://app.example.test/app.js", "https://app.example.test/")
    joined = "\n".join(links)
    assert "weixin.example.com" in joined
    assert "/getAudioTts" in joined


# ---------- 9. RG-HTTP-008：请求可观测性 ----------

def test_adaptive_workers_reduce_on_reset_ratio() -> None:
    scanner = Scanner(Options(threads=10), {}, {})
    scanner._stats.update({"requests": 100, "connection_resets": 30})
    assert scanner._adaptive_workers(10) == 3
    scanner._stats.update({"requests": 100, "connection_resets": 15})
    assert scanner._adaptive_workers(10) == 5
    scanner._stats.update({"requests": 100, "connection_resets": 1})
    assert scanner._adaptive_workers(10) == 10


# ---------- 10. 端到端：尝试次数 / 统计 / 报告字段 ----------

class _EndpointHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/":
            body, status, ctype = (
                b'<html><script src="/app.js"></script></html>', 200, "text/html"
            )
        elif self.path == "/app.js":
            body, status, ctype = (b'fetch("/missing/x");', 200, "application/javascript")
        else:
            body, status, ctype = b"not found", 404, "text/plain"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_end_to_end_attempts_stats_and_reasons() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EndpointHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        options = Options(threads=2, discover=True, discovery_max_probes=20)
        report = Scanner(options, {"User-Agent": "t"}, {}).scan(
            f"http://127.0.0.1:{server.server_port}/"
        )
        assert report.request_stats["requests"] > 0
        probed = [item for item in report.discovery_candidates if item.probed]
        assert probed, "应当有候选被探测"
        assert all(item.attempts >= 1 for item in probed)
        rejected = [item for item in probed if not item.accepted]
        assert rejected and all(item.error for item in rejected), "拒绝原因不能为空"
    finally:
        server.shutdown()
        server.server_close()


def test_report_html_contains_new_sections() -> None:
    report = ScanReport(target="https://example.test/", started_utc="2026-01-01T00:00:00")
    report.waf = ["Cloudflare"]
    report.external_api_links = ["https://api.example.com + /x"]
    report.request_stats = {"requests": 3, "retries": 1}
    with tempfile.TemporaryDirectory() as tmp:
        json_path, html_path = write_report(report, Path(tmp))
        html_text = html_path.read_text(encoding="utf-8")
        assert "异域 baseURL 关联证据" in html_text
        assert "Cloudflare" in html_text
        assert "requests 3" in html_text
        assert json_path.exists()


# ---------- 11. RG-JS-002：Playwright 动态采集闭环（实跑） ----------

class _DynamicHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/":
            body, ctype = (
                b'<html><head><title>Dyn</title><script src="/dyn.js"></script>'
                b'<script>fetch("/dyn/inline");</script></head><body>ok</body></html>',
                "text/html",
            )
        elif self.path == "/dyn.js":
            body, ctype = b'fetch("/dyn/from-script");', "application/javascript"
        elif self.path.startswith("/dyn/"):
            body, ctype = b'{"ok":true}', "application/json"
        else:
            body, ctype = b"nf", "text/plain"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_dynamic_capture_feeds_endpoints() -> None:
    import pytest

    pytest.importorskip("playwright.sync_api")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DynamicHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        report = Scanner(
            Options(dynamic=True, threads=2, max_pages=2), {"User-Agent": "t"}, {}
        ).scan(f"http://127.0.0.1:{server.server_port}/")
        joined = "\n".join(report.endpoints)
        assert "/dyn/inline" in joined
        assert "/dyn/from-script" in joined
    finally:
        server.shutdown()
        server.server_close()


# ---------- 12. 只发 GET/HEAD：非幂等方法不代发 ----------

def test_post_candidate_is_not_probed() -> None:
    js = 'const api = axios.create({baseURL:"/api"});api.post("/users/delete");'
    evidence = extract_path_evidence(js, "https://x.test/app.js")
    candidates = generate_discovery_candidates(evidence, "https://x.test/", limit=50)
    post = [item for item in candidates if item.url.endswith("/users/delete")]
    assert post and post[0].method == "POST"

    scanner = Scanner(Options(), {}, {})
    calls: list[str] = []
    scanner._probe_value = lambda url: calls.append(url) or ProbeResult(status=200)
    scanner._probe_candidate(post[0], ProbeResult(status=404))
    assert post[0].accepted is False
    assert post[0].error.startswith("not probed: non-idempotent")
    assert calls == [], "POST 候选不得发出任何请求"


def test_denied_and_limited_statuses_are_not_confirmed() -> None:
    scanner = Scanner(Options(), {}, {})
    for status, fragment in ((403, "access denied"), (401, "access denied"), (429, "rate limited"), (405, "method not allowed")):
        scanner._probe_value = lambda url, s=status: ProbeResult(status=s)
        candidate = DiscoveryCandidate(url=f"https://x.test/a{status}", score=300, candidate_kind="direct_endpoint")
        scanner._probe_candidate(candidate, ProbeResult(status=404))
        assert candidate.accepted is False, status
        assert fragment in candidate.error, (status, candidate.error)


# ---------- 13. lazy chunk：压缩后的 webpack 映射 ----------

def test_webpack_chunk_maps_resolve_minified_forms() -> None:
    base = "https://x.test/app/static/js/main.js"
    wp4 = (
        '__webpack_require__.p="/app/static/";'
        '__webpack_require__.u=function(e){return"js/"+e+"."+{0:"2f3a",1:"9b1c"}[e]+".chunk.js"}'
    )
    wp5 = (
        '__webpack_require__.p="/app/static/";'
        '__webpack_require__.u=e=>"js/"+e+"."+{12:"abcdef"}[e]+".js"'
    )
    hash_first = (
        '__webpack_require__.p="/app/static/";'
        '__webpack_require__.u=(e)=>"js/"+{7:"abc123"}[e]+"."+e+".js"'
    )
    assert "https://x.test/app/static/js/0.2f3a.chunk.js" in extract_javascript_references(wp4, base)
    assert "https://x.test/app/static/js/1.9b1c.chunk.js" in extract_javascript_references(wp4, base)
    assert "https://x.test/app/static/js/12.abcdef.js" in extract_javascript_references(wp5, base)
    assert "https://x.test/app/static/js/abc123.7.js" in extract_javascript_references(hash_first, base)
    assert not any(u.endswith("/.chunk.js") for u in extract_javascript_references(wp4, base))


# ---------- 14. post9 #10：未知路径被重定向进登录循环 ----------

class _RedirectLoopHandler(BaseHTTPRequestHandler):
    seen: list[str] = []

    def do_GET(self):  # noqa: N802
        type(self).seen.append(self.path)
        if self.path == "/":
            body, status, ctype, location = b'<html><script src="/a.js"></script></html>', 200, "text/html", None
        elif self.path == "/a.js":
            body, status, ctype, location = b'fetch("/api/x");', 200, "application/javascript", None
        elif self.path.startswith("/api/"):
            body, status, ctype, location = b"", 302, "text/html", "/login"
        elif self.path.startswith("/login"):
            body, status, ctype, location = b"", 302, "text/html", "/login"  # 自跳转 = 会话循环
        else:
            body, status, ctype, location = b"nf", 404, "text/plain", None
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_login_redirect_loop_is_rejected_not_confirmed() -> None:
    _RedirectLoopHandler.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectLoopHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        report = Scanner(
            Options(threads=2, discover=True, discovery_max_probes=20), {"User-Agent": "t"}, {}
        ).scan(f"http://127.0.0.1:{server.server_port}/")
        target = [item for item in report.discovery_candidates if item.url.endswith("/api/x")]
        assert target, "应生成 /api/x 候选"
        assert all(not item.accepted for item in target)
        assert any(
            "baseline" in item.error or "redirect" in item.error for item in target
        ), [item.error for item in target]
        # 不能因为 302 就把登录页当成接口
        assert not any(item.url.endswith("/login") and item.accepted for item in report.discovery_candidates)
    finally:
        server.shutdown()
        server.server_close()


# ---------- 15. POST endpoint 仍作为证据保留，但不算已验证 ----------

class _PostHandler(BaseHTTPRequestHandler):
    hits: list[str] = []

    def do_GET(self):  # noqa: N802
        type(self).hits.append(self.path)
        if self.path == "/":
            body, ctype = b'<html><script src="/b.js"></script></html>', "text/html"
        elif self.path == "/b.js":
            body, ctype = b'const api={post:(u)=>u};api.post("/api/remove");', "application/javascript"
        else:
            body, ctype = b'{"ok":true}', "application/json"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_post_endpoint_kept_as_evidence_but_not_probed() -> None:
    _PostHandler.hits = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _PostHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        report = Scanner(
            Options(threads=2, discover=True, discovery_max_probes=20), {"User-Agent": "t"}, {}
        ).scan(f"http://127.0.0.1:{server.server_port}/")
        assert not any("/api/remove" in hit for hit in _PostHandler.hits), _PostHandler.hits
        # 证据保留：endpoints 里有该路径，但不代表已验证
        assert any(url.endswith("/api/remove") for url in report.endpoints)
        assert not any(url.endswith("/api/remove") for url in report.discovered_urls)
        post = [item for item in report.discovery_candidates if item.url.endswith("/api/remove")]
        assert post and post[0].method == "POST"
        assert all(not item.probed and not item.accepted for item in post)
        assert all(item.error.startswith("not probed") for item in post)
    finally:
        server.shutdown()
        server.server_close()


# ---------- 16. vendor bundle 的宽泛串不进接口清单 ----------

def test_vendor_generic_endpoint_is_filtered_but_evidence_kept() -> None:
    report = ScanReport(target="http://x.test/", started_utc="2026-01-01T00:00:00")
    report.endpoints = [
        "http://x.test/",
        "http://x.test/DD/MM/YYYY",
        "http://x.test/packages/button/src/button.vue",
        "http://x.test/api/real",
        "http://x.test/business/path",
    ]
    report.endpoint_evidence = [
        EndpointEvidence("http://x.test/DD/MM/YYYY", "static", "http://x.test/static/js/chunk-libs.1.js", confidence=60),
        EndpointEvidence("http://x.test/packages/button/src/button.vue", "static", "http://x.test/static/js/chunk-elementUI.2.js", confidence=60),
        EndpointEvidence("http://x.test/api/real", "static", "http://x.test/static/js/chunk-libs.1.js", confidence=93),
        EndpointEvidence("http://x.test/business/path", "static", "http://x.test/static/js/app.js", confidence=60),
    ]
    kept = Scanner._filter_vendor_endpoints(report)
    assert "http://x.test/DD/MM/YYYY" not in kept
    assert "http://x.test/packages/button/src/button.vue" not in kept
    assert "http://x.test/" in kept
    assert "http://x.test/api/real" in kept
    assert "http://x.test/business/path" in kept


# ---------- 17. 排队 ≠ 已验证 ----------

class _QueuedNotFoundHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/":
            body, status, ctype = (
                b'<html><a href="/maybe-404">x</a><script src="/a.js"></script></html>',
                200,
                "text/html",
            )
        elif self.path == "/a.js":
            body, status, ctype = b'fetch("/maybe-404");', 200, "application/javascript"
        else:
            body, status, ctype = b"not found", 404, "text/plain"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_queued_but_unfetched_candidate_is_not_accepted() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _QueuedNotFoundHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        report = Scanner(
            Options(threads=2, discover=True, discovery_max_probes=20), {"User-Agent": "t"}, {}
        ).scan(f"http://127.0.0.1:{server.server_port}/")
        matches = [item for item in report.discovery_candidates if item.url.endswith("/maybe-404")]
        assert matches
        assert all(not item.accepted for item in matches), [item.error for item in matches]
        assert all(
            item.error.startswith("already queued") or item.error.startswith("http 404")
            for item in matches
        ), [item.error for item in matches]
    finally:
        server.shutdown()
        server.server_close()
