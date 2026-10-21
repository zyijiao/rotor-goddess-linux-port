"""v1.3.2 缺陷修复回归测试。

覆盖站点缺陷记录 `RotorGoddess-output-combined/10.28.0.23/TOOL-DEFECTS-10.28.0.23.md`
里的 RG-BUG-001..005：
所有断言都基于**通用语法形态**，不含任何目标站点的具体路径，
保证修复在其它站点复测时同样成立。
"""

from __future__ import annotations

from rotor_goddess.discovery import (
    PROBE_KIND_PRIORITY,
    extract_path_evidence,
    generate_discovery_candidates,
    normalize_fragment,
)
from rotor_goddess.extractors import (
    _webpack_chunk_filenames,
    extract_interceptor_prefixes,
    extract_javascript_references,
    resolve_string_binding,
)
from rotor_goddess.models import DiscoveryCandidate, Options, PathEvidence
from rotor_goddess.scanner import ProbeResult, Scanner


# ---------- RG-BUG-001：压缩器把 __webpack_require__.u 提升成裸命名函数 ----------

MINIFIED_RUNTIME = (
    'function o(e){return d.p+"static/js/"+({}[e]||e)+"."+'
    '{"chunk-05a99c67":"d6640665","chunk-728e2da0":"aed4e154","chunk-037b4082":"64abfb69"}'
    '[e]+".js"}function d(n){if(r[n])return r[n].exports;var t=r[n]={i:n,l:!1,exports:{}};'
    'return u[n].call(t.exports,t,t.exports,d),t.l=!0,t.exports}'
)


def test_bare_function_chunk_map_is_resolved() -> None:
    filenames = _webpack_chunk_filenames(MINIFIED_RUNTIME)
    assert sorted(filenames) == [
        "static/js/chunk-037b4082.64abfb69.js",
        "static/js/chunk-05a99c67.d6640665.js",
        "static/js/chunk-728e2da0.aed4e154.js",
    ]


def test_bare_function_chunk_names_are_absolute_against_page_url() -> None:
    html = '<html><script src="/app.js"></script><script>' + MINIFIED_RUNTIME + "</script></html>"
    refs = extract_javascript_references(html, "https://x.test/console/")
    assert "https://x.test/console/static/js/chunk-05a99c67.d6640665.js" in refs
    assert not any("/console/static/js/static/js/" in url for url in refs)


def test_unrelated_function_is_not_treated_as_chunk_map() -> None:
    noise = 'function p(e){return "/api/"+e}function q(e){return e+1}'
    assert _webpack_chunk_filenames(noise) == []


# ---------- RG-BUG-002：client base 的点号链与变量间接写法 ----------

def test_client_base_with_dotted_chain_and_variable() -> None:
    script = 'var s="/thirdparty",l=c.a.create({baseURL:s,timeout:5e4});'
    assert resolve_string_binding(script, "s", script.find("c.a.create")) == "/thirdparty"
    evidence = extract_path_evidence(script, "https://x.test/app.js")
    bases = {item.path for item in evidence if item.source_kind == "client_base"}
    assert bases == {"/thirdparty"}


def test_client_base_literal_still_works() -> None:
    script = 'const api = axios.create({baseURL:"/gateway",timeout:1000});'
    evidence = extract_path_evidence(script, "https://x.test/app.js")
    assert {item.path for item in evidence if item.source_kind == "client_base"} == {"/gateway"}


# ---------- RG-BUG-003：拦截器按条件重写 URL ----------

INTERCEPTOR_SCRIPT = (
    'var s="/thirdparty",l=c.a.create({baseURL:s});'
    'l.interceptors.request.use(function(t){return t.url.indexOf("login/")>-1'
    '?t.url="/api/external"+t.url:t.url="/api/internal"+t.url,t});'
    'function a(){return b({url:"/supplier/QUERY/A",method:"post"})}'
)


def test_interceptor_prefixes_capture_condition() -> None:
    found = {
        prefix: (condition, owner)
        for prefix, condition, owner, _ in extract_interceptor_prefixes(INTERCEPTOR_SCRIPT)
    }
    assert found == {"/api/external": ("login/", "l"), "/api/internal": ("", "l")}


def test_interceptor_prefix_bound_to_its_own_client_instance() -> None:
    """拦截器前缀只能组合到挂载它的那个 client 上，不能蹭同文件别的 baseURL。"""
    script = (
        'var a="/other",p=axios.create({baseURL:a});'
        'var s="/thirdparty",l=c.a.create({baseURL:s});'
        'l.interceptors.request.use(function(t){return t.url="/api/internal"+t.url,t});'
        'function f(){return g({url:"/order/QUERY/A",method:"post"})}'
    )
    evidence = extract_path_evidence(script, "https://x.test/app.js")
    candidates = generate_discovery_candidates(evidence, "https://x.test/", limit=300)
    urls = {item.url for item in candidates}
    assert "https://x.test/thirdparty/api/internal/order/QUERY/A" in urls
    assert "https://x.test/other/api/internal/order/QUERY/A" not in urls


def test_interceptor_condition_routes_endpoints_to_matching_prefix() -> None:
    evidence = extract_path_evidence(INTERCEPTOR_SCRIPT, "https://x.test/app.js")
    candidates = generate_discovery_candidates(evidence, "https://x.test/", limit=200)
    urls = {item.url: item for item in candidates}
    assert "https://x.test/thirdparty/api/internal/supplier/QUERY/A" in urls
    # 不带 login/ 的接口绝不能落到 external 分支
    assert "https://x.test/thirdparty/api/external/supplier/QUERY/A" not in urls


def test_interceptor_condition_picks_external_for_login_paths() -> None:
    script = INTERCEPTOR_SCRIPT + 'function b(){return c({url:"/login/QUERY/A",method:"post"})}'
    evidence = extract_path_evidence(script, "https://x.test/app.js")
    candidates = generate_discovery_candidates(evidence, "https://x.test/", limit=200)
    urls = {item.url for item in candidates}
    assert "https://x.test/thirdparty/api/external/login/QUERY/A" in urls
    assert "https://x.test/thirdparty/api/internal/login/QUERY/A" not in urls


def test_composed_namespace_candidate_outranks_direct_endpoint() -> None:
    evidence = extract_path_evidence(INTERCEPTOR_SCRIPT, "https://x.test/app.js")
    candidates = generate_discovery_candidates(evidence, "https://x.test/", limit=200)
    ordered = sorted(
        (item for item in candidates if item.candidate_kind in
         {"client_base_namespace_endpoint", "direct_endpoint"}),
        key=lambda item: (
            PROBE_KIND_PRIORITY.get(item.candidate_kind, 99), -item.score, item.url,
        ),
    )
    assert ordered[0].candidate_kind == "client_base_namespace_endpoint"


# ---------- RG-BUG-004：url + method 相邻显式字面量 ----------

def test_method_extracted_from_adjacent_object_literal() -> None:
    for script in (
        'f({url:"/supplier/QUERY/A",method:"post",data:t})',
        'f({method:"post",url:"/supplier/QUERY/A",data:t})',
    ):
        evidence = extract_path_evidence(script, "https://x.test/app.js")
        methods = {
            (item.path, item.method.upper())
            for item in evidence
            if item.source_kind == "api_endpoint"
        }
        assert ("/supplier/QUERY/A", "POST") in methods


def test_method_bearing_evidence_dedupes_methodless_duplicate() -> None:
    script = 'f({url:"/supplier/QUERY/A",method:"post",data:t})'
    evidence = extract_path_evidence(script, "https://x.test/app.js")
    same_path = [item for item in evidence if item.path == "/supplier/QUERY/A"]
    assert same_path, evidence
    assert all(item.method for item in same_path)


# ---------- RG-BUG-005：不确定的 404 不能断言"不存在" ----------

def test_composed_candidate_404_is_inconclusive() -> None:
    scanner = Scanner(Options(), {}, {})
    scanner._probe_value = lambda url: ProbeResult(status=404, attempts=1)
    candidate = DiscoveryCandidate(
        url="https://x.test/a/b/c",
        score=300,
        candidate_kind="client_base_namespace_endpoint",
        method="GET",
    )
    scanner._probe_candidate(candidate, ProbeResult(status=404))
    assert candidate.inconclusive is True
    assert "inconclusive" in candidate.error
    assert candidate.accepted is False


# ---------- 探测开关：默认绝不代发非幂等请求 ----------

def test_post_probe_disabled_by_default() -> None:
    scanner = Scanner(Options(), {}, {})
    called: list[str] = []
    scanner._probe_value = lambda url: called.append(url) or ProbeResult(status=200)
    candidate = DiscoveryCandidate(
        url="https://x.test/x", score=300, candidate_kind="direct_endpoint", method="POST",
    )
    scanner._probe_candidate(candidate, ProbeResult(status=404))
    assert called == []
    assert "non-idempotent" in candidate.error


def test_post_probe_sends_empty_json_body_when_enabled() -> None:
    sent: list[dict[str, object]] = []

    class _Response:
        status_code = 200
        url = "https://x.test/x"
        headers = {"content-type": "application/json"}
        encoding = ""
        apparent_encoding = ""

        def iter_content(self, _size):  # noqa: ANN001
            yield b'{"ok":1}'

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    class _Session:
        def post(self, url, **kwargs):  # noqa: ANN001
            sent.append({"url": url, **kwargs})
            return _Response()

        def get(self, url, **kwargs):  # noqa: ANN001
            sent.append({"url": url, "method": "GET", **kwargs})
            return _Response()

    scanner = Scanner(Options(probe_post=True), {}, {})
    scanner._local.session = _Session()
    result = scanner._probe_value_with_method("https://x.test/x", "POST")
    assert result.status == 200
    assert sent and sent[0]["json"] == {}


# ---------- 噪声：被当成路径的字面量列表 ----------

def test_comma_separated_literal_is_not_a_path() -> None:
    assert normalize_fragment("/j_security_check,/j_security_logout") is None
    assert normalize_fragment("/api/internal/x") == "/api/internal/x"


# ---------- 组合候选不能因为全局 top-N 截断而漏掉整批接口 ----------

def test_composition_uses_all_endpoints_of_the_declaring_bundle() -> None:
    """`endpoints` 是全站 top-80；声明 client base 的文件必须按自身分桶组合。"""
    script = (
        'var s="/gw",l=c.a.create({baseURL:s});'
        'l.interceptors.request.use(function(t){return t.url="/api/internal"+t.url,t});'
        + "".join(f'function f{i}(){{return g({{url:"/mod{i}/QUERY/A",method:"post"}})}}'
                  for i in range(60))
    )
    evidence = extract_path_evidence(script, "https://x.test/big.js")
    # 其它 bundle 灌入大量更高分的直接接口，模拟真实站点的全局截断压力
    evidence.extend(
        PathEvidence(
            f"/noise{n}/QUERY/A", f"/noise{n}/QUERY/A", "api_endpoint",
            f"https://x.test/other{n}.js", "POST", 95,
        )
        for n in range(400)
    )
    candidates = generate_discovery_candidates(evidence, "https://x.test/", limit=300)
    composed = {
        item.url for item in candidates
        if item.candidate_kind == "client_base_namespace_endpoint"
    }
    assert "https://x.test/gw/api/internal/mod0/QUERY/A" in composed
    assert "https://x.test/gw/api/internal/mod59/QUERY/A" in composed


# ---------- 空 body POST 的统一报错不能当成壳页 ----------

def test_uniform_check_does_not_reject_empty_body_post() -> None:
    """各接口对空 body 都回同一句"参数无效"属正常，不能据此撤销 accepted。"""
    scanner = Scanner(Options(probe_post=True), {}, {})

    class _Same:
        def __init__(self) -> None:
            self.status = 200
            self.digest = "same"
            self.normalized_digest = "same"
            self.is_html = False
            self.error = ""
            self.redirected = False
            self.redirect = ""
            self.attempts = 1
            self.final_url = ""
            self.length = 120
            self.content_type = "application/json"

    scanner._probe_value_with_method = lambda url, method: _Same()
    candidates = [
        DiscoveryCandidate(
            url=f"https://x.test/api/h{i}", score=372,
            candidate_kind="client_base_namespace_endpoint", method="POST",
        )
        for i in range(5)
    ]
    for candidate in candidates:
        scanner._probe_candidate(candidate, ProbeResult(status=404))
    assert all(item.accepted for item in candidates), [i.error for i in candidates]
