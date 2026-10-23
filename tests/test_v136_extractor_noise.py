"""RG-BUG-014 / 015 / 016：压缩产物噪声与正则越界的回归测试。

三条缺陷都是**换站点验证时暴露**的 —— 在target-2/target-1 上完全看不出来，
换到一个 UmiJS 压缩单文件靶站（target-4.example）后：

* 172 个"接口"里 153 个是假的（模块名碎片、CSS 数值、日期格式）
* 内网 IP 报出 `10.26.424.298`（末段 424 > 255）
* 硬编码密钥报出 `key:"values"`（其实是三元表达式的冒号）

固定这些行为，避免下次再退回"只对一个站点成立"。
"""

from __future__ import annotations

import pytest

from rotor_goddess.extractors import (
    _looks_like_path_shape,
    extract_from_script,
    extract_root_relative,
    extract_wrapper_calls,
)
from rotor_goddess.threats import RULES, match_threats


class TestPathShapeHeuristic:
    """RG-BUG-016：路径形态判定必须同时挡住噪声、保住模块根。"""

    @pytest.mark.parametrize(
        "path",
        [
            # 真接口 / 真模块根（target-1 / hcm / hs 线上实际出现过）
            "/api/v1/common",
            "/auth/login",
            "/Seepln-User/",
            "/Glp/",
            "/Starbucks/",
            "/Trident/4.0",
            "/jobClient/",
            "/ufh/",
            "/DynamicForm/",
            "/SeeplnFoundation/",
            "/system/logonuser/org_tree.do",
            "/templates/index/hcmlogon.do;jsessionid=981725715D9ED906F8F26FC2392321F2",
            "/app.ts",
            "/claim",
            "/home",
            "/datadictionary/loadTreeByCode/",
            "saleTest/mobileTest",
            "pay/getAlipayUrl.do?",
        ],
    )
    def test_keeps_real_paths(self, path: str) -> None:
        assert _looks_like_path_shape(path) is True

    @pytest.mark.parametrize(
        "path",
        [
            # 模块名碎片
            "/0q/z", "/4O/9", "/5zm", "/79/T", "/1Y/n", "/2/Rp", "/dG/n",
            # CSS 数值 / 日期格式 / rel 词
            "3.6px/2px", "MM/DD/YYYY", "YYYY/M/D", "prefetch/preload",
            # 拼接残渣
            "cq/+", "/i6+/",
            # 首段数字开头
            "/500",
        ],
    )
    def test_rejects_noise(self, path: str) -> None:
        assert _looks_like_path_shape(path) is False

    def test_rejects_empty(self) -> None:
        assert _looks_like_path_shape("") is False
        assert _looks_like_path_shape("/") is False


class TestMinifiedBundleNoise:
    """压缩 bundle 不得再产出整片假接口。"""

    # 模拟 webpack 压缩产物：模块 require + CSS 数值 + 日期格式
    BUNDLE = (
        'var a=n("4/ic"),b=n("GqU"),c=n("0q/z"),d=n("b8u"),e=n("xke");'
        'var css="3.6px/2px",fmt="MM/DD/YYYY",rel="prefetch/preload";'
        'var api="/api/v1/policy",login="/auth/login";'
        'var app="/Seepln-User/",glp="/Glp/";'
    )

    def test_wrapper_calls_ignore_webpack_module_ids(self) -> None:
        """`n("4/ic")` 是模块加载，不是接口调用。"""
        # n 被识别成薄封装时，也不能把模块 id 当路径收进来
        paths = {item[0] for item in extract_wrapper_calls(self.BUNDLE)}
        assert "4/ic" not in paths
        assert "GqU" not in paths
        assert "0q/z" not in paths
        assert "b8u" not in paths
        assert "xke" not in paths

    def test_script_extraction_keeps_real_and_drops_noise(self) -> None:
        _, endpoints, _ = extract_from_script(self.BUNDLE, "http://t.example/")
        paths = {url.split("t.example", 1)[1] for url in endpoints}
        assert "/api/v1/policy" in paths
        assert "/auth/login" in paths
        assert "/Seepln-User/" in paths
        assert "/Glp/" in paths
        for junk in ("/4/ic", "/GqU", "/0q/z", "/b8u", "/xke", "3.6px/2px", "MM/DD/YYYY"):
            assert junk not in paths

    def test_root_relative_drops_noise(self) -> None:
        text = 'x="3.6px/2px";y="MM/DD/YYYY";z="saleTest/mobileTest";'
        found = {url.split("t.example", 1)[1] for url in extract_root_relative(text, "http://t.example/")}
        assert "/saleTest/mobileTest" in found
        assert "/3.6px/2px" not in found
        assert "/MM/DD/YYYY" not in found


class TestInternalIpOctetValidation:
    """RG-BUG-014：`\\d{1,3}` 会放过 424/298 这种越界八位组。"""

    @staticmethod
    def _rule():
        return next(rule for rule in RULES if rule.kind == "internal_ip")

    @pytest.mark.parametrize(
        "text",
        [
            "10.28.1.165",
            "10.187.7.59",
            "10.1.2.3",
            "192.168.91.185",
            "172.16.0.1",
            "172.20.5.9",
            "server 10.1.2.3:8080 up",
            "地址 10.1.2.3.",
        ],
    )
    def test_matches_valid_private_ip(self, text: str) -> None:
        assert self._rule().pattern.search(text) is not None

    @pytest.mark.parametrize(
        "text",
        [
            "10.26.424.298",   # 靶站实测误报
            "10.999.1.1",
            "192.168.1.300",
            "172.32.1.1",      # 不在 172.16-31 私网段
            "10.1.2",
        ],
    )
    def test_rejects_invalid_octets(self, text: str) -> None:
        assert self._rule().pattern.search(text) is None


class TestCryptoKeyTernaryColon:
    """RG-BUG-015：`obj.key:"x"` 是成员访问 + 三元冒号，不是对象属性。"""

    def test_iterator_ternary_not_reported(self) -> None:
        # umi.js 里的真实片段（压缩后）
        text = '"keys"===t?r.key:"values"===t?r.value:[r.key,r.value]'
        kinds = [f.kind for f in match_threats("http://t.example/umi.js", text)]
        assert "hardcoded_crypto_key" not in kinds

    def test_ternary_with_iv_prefix_not_reported(self) -> None:
        text = 'x?o.iv:"aaa":y'
        kinds = [f.kind for f in match_threats("http://t.example/a.js", text)]
        assert "hardcoded_crypto_key" not in kinds

    def test_real_assignment_still_reported(self) -> None:
        text = 'secret:"realSecretValue123"'
        findings = [f for f in match_threats("http://t.example/a.js", text) if f.kind == "hardcoded_crypto_key"]
        assert findings, "真实密钥赋值不能被降噪规则吃掉"

    def test_member_assignment_still_reported(self) -> None:
        """`=` 不是三元冒号，成员赋值仍应保留。"""
        text = 'obj.secret="realSecretValue123"'
        findings = [f for f in match_threats("http://t.example/a.js", text) if f.kind == "hardcoded_crypto_key"]
        assert findings


# ===== RG-BUG-017：sourcemap 源码路径不是接口 =====
# target-5.example（Vue CLI）实测：1101 个"接口"里 529 个 .vue + 66 个 .ts，
# 全部来自 .map 的 sourcesContent 被当 JS 再扫一遍。
@pytest.mark.parametrize(
    "raw",
    [
        "/js/App.vue",
        "/js/account/center/page/Article.vue",
        "/js/src/api/geo.ts",
        "/src/components/Chart.tsx",
        "/src/hooks/useAuth.jsx",
        "/styles/theme.scss",
        "/styles/mixins.less",
    ],
)
def test_source_file_paths_are_not_endpoints(raw: str) -> None:
    _, endpoints, _ = extract_from_script(f'x="{raw}";', "https://t.example/")
    assert not [e for e in endpoints if e.lower().endswith((".vue", ".ts", ".tsx", ".jsx", ".scss", ".less"))], (
        f"{raw} 是源码文件路径，不应进入接口清单：{endpoints}"
    )


def test_real_api_paths_survive_source_asset_filter() -> None:
    """过滤源码后缀不能误伤正常接口。"""
    _, endpoints, _ = extract_from_script(
        'a="/sys/user/list";b="/api/v1/report/data";c="/online/cgform/api/getData";',
        "https://t.example/",
    )
    for expect in ("/sys/user/list", "/api/v1/report/data", "/online/cgform/api/getData"):
        assert any(expect in item for item in endpoints), f"{expect} 被误删：{endpoints}"


# ===== RG-BUG-018：探针判为兜底页的路径不应继续算接口 =====
def _candidate(url: str, *, probed: bool, accepted: bool, error: str = "", uniform: bool = False):
    from rotor_goddess.models import DiscoveryCandidate

    return DiscoveryCandidate(
        url=url, score=80, probed=probed, accepted=accepted, error=error, uniform=uniform
    )


def _report_with(urls, candidates):
    from rotor_goddess.models import ScanReport

    report = ScanReport(target="https://t.example/", started_utc="", tool_version="test")
    report.endpoints = list(urls)
    report.discovery_candidates = list(candidates)
    return report


def test_catch_all_paths_are_split_out_not_destroyed() -> None:
    """RG-BUG-021：壳页路径从接口数里排除，但**必须保留**，不能销毁。

    target-4.example 是 SPA，任何不存在的路径都返回同一个 index.html，于是
    `/auth/login` 这类真实前端接口被探针判成 "matches not-found baseline"。
    早期实现直接删除 → 97 条接口掉到 8 条，真接口和噪声一起没了。
    """
    from rotor_goddess.scanner import Scanner

    report = _report_with(
        ["https://t.example/sys/a", "https://t.example/sys/b", "https://t.example/api/real"],
        [
            _candidate("https://t.example/sys/a", probed=True, accepted=False,
                       error="matches not-found baseline"),
            _candidate("https://t.example/sys/b", probed=True, accepted=False, uniform=True),
        ],
    )
    kept, catch_all = Scanner._split_catch_all_endpoints(report)
    assert kept == ["https://t.example/api/real"]
    assert catch_all == ["https://t.example/sys/a", "https://t.example/sys/b"]
    # 关键约束：一条都不能凭空消失
    assert sorted(kept + catch_all) == sorted(report.endpoints)


def test_auth_walled_and_method_rejected_endpoints_are_kept() -> None:
    """401/403/405 说明路径真实存在，不能当兜底页剔除。"""
    from rotor_goddess.scanner import Scanner

    report = _report_with(
        ["https://t.example/sys/a", "https://t.example/sys/b", "https://t.example/sys/c"],
        [
            _candidate("https://t.example/sys/a", probed=True, accepted=False, error="http 401"),
            _candidate("https://t.example/sys/b", probed=True, accepted=False, error="http 405 (method not allowed)"),
            _candidate("https://t.example/sys/c", probed=False, accepted=False),
        ],
    )
    kept, catch_all = Scanner._split_catch_all_endpoints(report)
    assert kept == ["https://t.example/sys/a", "https://t.example/sys/b", "https://t.example/sys/c"]
    assert catch_all == []


def test_unprobed_endpoints_are_never_dropped() -> None:
    from rotor_goddess.scanner import Scanner

    report = _report_with(
        ["https://t.example/sys/x"],
        [_candidate("https://t.example/sys/x", probed=False, accepted=False)],
    )
    kept, catch_all = Scanner._split_catch_all_endpoints(report)
    assert kept == ["https://t.example/sys/x"]
    assert catch_all == []


# ===== RG-BUG-019：站点根一级静态目录不是接口 =====
@pytest.mark.parametrize(
    "url",
    [
        "https://t.example/js/ar-sa",
        "https://t.example/js/de-at",
        "https://t.example/js/en-SG",
        "https://t.example/assets/index.css",
        "https://t.example/dist/app",
        "https://t.example/locales/zh-CN",
    ],
)
def test_static_root_dirs_are_not_endpoints(url: str) -> None:
    """date-fns/Vue 的 locale 模块名会被提取成 `/js/<语言码>`。"""
    from rotor_goddess.scanner import Scanner

    assert Scanner._is_noise_endpoint(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://t.example/api/sys/user/list",
        "https://t.example/api/sys/upload/img",
        "https://t.example/online/cgform/api/getData",
        "https://t.example/sys/common/static",
    ],
)
def test_real_api_paths_are_not_noise(url: str) -> None:
    """只比第一段 —— `/api/sys/upload/img` 里的 img 不能误杀。"""
    from rotor_goddess.scanner import Scanner

    assert not Scanner._is_noise_endpoint(url)


# ===== RG-BUG-020：开发期 mock 目录与站点根不是接口 =====
@pytest.mark.parametrize(
    "url",
    [
        "https://t.example/mock/api/area",
        "https://t.example/mock/api/user",
        "https://t.example/mock/vxe/getData",
        "https://mce_host/",
        "https://t.example/",
    ],
)
def test_mock_and_root_are_not_endpoints(url: str) -> None:
    """webpack devServer 的 mock 路由线上不存在；根路径不是接口。"""
    from rotor_goddess.scanner import Scanner

    assert Scanner._is_noise_endpoint(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://t.example/api/sys/user/list",
        "https://t.example/online/cgform/api/getData",
        "https://t.example/api/mock/list",
    ],
)
def test_mockish_api_paths_survive(url: str) -> None:
    """`/api/mock/list` 的一级目录是 api，不能因为含 mock 就误杀。"""
    from rotor_goddess.scanner import Scanner

    assert not Scanner._is_noise_endpoint(url)


# ===== RG-BUG-022：外域证据里的结构性噪声 =====
@pytest.mark.parametrize(
    "url",
    [
        "http://www.w3.org/1998/Math/MathML",
        "http://www.w3.org/2000/svg",
        "http://fb.me/use-check-prop-types",
        "http://momentjs.com/guides/",
        "https://reactjs.org/docs/error-decoder.html?invariant=",
        "http://a/",
        "http://a/c d?a=1&c=3",
        "https://a@b/",
        "http://x",
    ],
)
def test_junk_and_doc_hosts_are_not_external_evidence(url: str) -> None:
    from rotor_goddess.extractors import is_informative_external_host

    assert is_informative_external_host(url) is False


@pytest.mark.parametrize(
    "url",
    [
        "http://10.187.7.59/",
        "http://10.30.64.180/app/",
        "http://usercenter-server.test.example.net/",
        "http://localhost:8080/api",
        "https://api.example.com/v1/user",
        "http://192.168.43.16:8000/",
    ],
)
def test_real_hosts_survive_external_evidence_filter(url: str) -> None:
    """内网 IP、单段 localhost、真实业务域一律保留 —— 只剔结构性噪声。"""
    from rotor_goddess.extractors import is_informative_external_host

    assert is_informative_external_host(url) is True


@pytest.mark.parametrize(
    "url",
    [
        "https://m1.openfpcdn.io/fingerprintjs/v${g}/npm-monitoring`" + "!0),e.send()",
        "https://single-spa.js.org/error/?code=",
        "https://npms.io/search?q=ponyfill.",
        "https://fingerprint.com/github/?utm_source=oss",
    ],
)
def test_code_fragment_and_tracker_urls_are_not_evidence(url: str) -> None:
    from rotor_goddess.extractors import is_informative_external_host

    assert is_informative_external_host(url) is False
