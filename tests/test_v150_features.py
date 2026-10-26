"""v1.5.0 回归固化：把「靶站实测暴露出来的 5 类失真」各钉一条测试。

对应 TOOL-ISSUES.md 的 P1/P2/P3：
  1. des_usage 把库文件 JSDoc `@example` 注释当业务加密（10.28.0.37 六条全误报）
  2. des_usage 在加密库文件里命中库自身实现（应降级，不应删除）
  3. 发现数按正则命中计数而非问题个数（aikefu 3 个问题报成 10 条）
  4. 3xx 被误判成兜底页（10.28.0.37 的 302→/login 与 SPA 壳页混为一谈）
  5. 已知高危路径（wls-wsat / actuator / druid …）工具认得出却不认识含义
"""

from __future__ import annotations

import unittest

from rotor_goddess.models import DiscoveryCandidate, Finding, ScanReport
from rotor_goddess.scanner import Scanner, _merge_evidence, merge_findings
from rotor_goddess.threats import (
    detect_shiro_rememberme,
    known_path_findings,
    match_threats,
)


def _des_findings(url: str, text: str) -> list[Finding]:
    return [item for item in match_threats(url, text) if item.kind == "des_usage"]


class DesUsageCommentAwarenessTest(unittest.TestCase):
    """RG-1.5.0：注释里的写法不是用法。"""

    def test_jsdoc_example_block_is_ignored(self) -> None:
        text = """
        /**
         * @example
         *     var ciphertext = CryptoJS.AES.encrypt(message, key, cfg);
         *     var plaintext  = CryptoJS.AES.decrypt(ciphertext, key, cfg);
         */
        var CryptoJS = {};
        """
        self.assertEqual(_des_findings("http://t/js/des/crypto-js.js", text), [])

    def test_line_comment_is_ignored(self) -> None:
        text = '\n'.join(
            [
                "// CryptoJS.DES.encrypt(x, y)",
                "//  CryptoJS.TripleDES.decrypt(a, b)",
                "var untouched = 1;",
            ]
        )
        self.assertEqual(_des_findings("http://t/static/app.js", text), [])

    def test_real_call_site_still_reported(self) -> None:
        # aikefu 实测的真实调用点：必须保留，且是 strong / medium
        text = "var decrypt = CryptoJS.AES.decrypt(word, key, {mode: CryptoJS.mode.ECB});"
        findings = _des_findings("http://t/static/js/app.js", text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].signal, "strong")

    def test_url_inside_string_does_not_swallow_code(self) -> None:
        # `"http://..."` 里的 `//` 不是注释起点，否则后面整行都会被当注释吞掉
        text = 'var base = "http://t/api"; var x = CryptoJS.AES.encrypt(a, b);'
        self.assertEqual(len(_des_findings("http://t/static/js/app.js", text)), 1)

    def test_crypto_library_hit_downgraded_not_deleted(self) -> None:
        # 库文件里的真实代码：降为低信号保留证据，不能直接删（否则人工无从复查）
        text = "var enc = CryptoJS.AES.encrypt(data, key);"
        findings = _des_findings("http://t/js/aes.js", text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal, "weak")
        self.assertIn("crypto library", findings[0].signal_reason)

    def test_business_file_same_code_stays_strong(self) -> None:
        text = "var enc = CryptoJS.AES.encrypt(data, key);"
        findings = _des_findings("http://t/biz/order/list.js", text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].signal, "strong")


class FindingMergeTest(unittest.TestCase):
    """RG-1.5.0：发现数反映问题个数，反映取值个数。"""

    def test_surface_kinds_merge_by_url(self) -> None:
        raw = [
            Finding("des_usage", "medium", "http://u/app.js", "CryptoJS.AES.encrypt", "d"),
            Finding("des_usage", "medium", "http://u/app.js", "CryptoJS.AES.decrypt", "d"),
            Finding("des_usage", "medium", "http://u/app.js", "CryptoJS.DES.encrypt", "d"),
            Finding("des_usage", "medium", "http://u/app.js", "CryptoJS.DES.decrypt", "d"),
            Finding("des_usage", "medium", "http://u/app.js", "CryptoJS.TripleDES.encrypt", "d"),
            Finding("des_usage", "medium", "http://u/app.js", "CryptoJS.TripleDES.decrypt", "d"),
        ]
        merged = merge_findings(raw)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].occurrences, 6)

    def test_value_bearing_kinds_never_merge(self) -> None:
        # inskb 实测：同一个 index.js 里 4 个不同内网 IP = 4 条独立信息
        raw = [
            Finding("internal_ip", "medium", "http://u/i.js", "10.16.55.112", "d"),
            Finding("internal_ip", "medium", "http://u/i.js", "10.28.0.136", "d"),
            Finding("internal_ip", "medium", "http://u/i.js", "10.28.4.98", "d"),
        ]
        merged = merge_findings(raw)
        self.assertEqual(len(merged), 3)
        self.assertEqual({item.evidence for item in merged}, {"10.16.55.112", "10.28.0.136", "10.28.4.98"})

    def test_different_urls_never_merge(self) -> None:
        raw = [
            Finding("source_map", "info", "http://u/a.js", "sourceMappingURL=", "d"),
            Finding("source_map", "info", "http://u/b.js", "sourceMappingURL=", "d"),
        ]
        self.assertEqual(len(merge_findings(raw)), 2)

    def test_merge_evidence_is_bounded(self) -> None:
        merged = _merge_evidence("a", "b" * 500)
        self.assertLessEqual(len(merged), 240)


class CatchAllThreexxTest(unittest.TestCase):
    """RG-1.5.0：302 不是兜底页，且两个清单必须互斥。"""

    @staticmethod
    def _report(candidates: list[DiscoveryCandidate], endpoints: list[str]) -> ScanReport:
        report = ScanReport(target="http://t/", started_utc="now")
        report.endpoints = endpoints
        report.discovery_candidates = candidates
        return report

    def test_redirect_is_never_catch_all(self) -> None:
        # 10.28.0.37：/modules/* 全部 302 到 /login（0 字节），根页面同形态
        candidate = DiscoveryCandidate(
            url="http://t/modules/x.js",
            score=70,
            probed=True,
            accepted=False,
            status=302,
            error="matches not-found baseline",
        )
        report = self._report([candidate], ["http://t/modules/x.js"])
        kept, dropped = Scanner._split_catch_all_endpoints(report)
        self.assertEqual(dropped, [])
        self.assertIn("http://t/modules/x.js", kept)

    def test_uniform_200_is_catch_all_and_exclusive(self) -> None:
        candidate = DiscoveryCandidate(
            url="http://t/ContractInfoRecordList",
            score=90,
            probed=True,
            accepted=False,
            status=200,
            uniform=True,
        )
        report = self._report(
            [candidate], ["http://t/ContractInfoRecordList", "http://t/law/aiquery/loadHotSearch"]
        )
        kept, dropped = Scanner._split_catch_all_endpoints(report)
        self.assertEqual(dropped, ["http://t/ContractInfoRecordList"])
        self.assertEqual(kept, ["http://t/law/aiquery/loadHotSearch"])
        self.assertFalse(set(kept) & set(dropped))


class KnownRiskPathTest(unittest.TestCase):
    """RG-1.5.0：认得出路径，也要认得出含义。"""

    def test_weblogic_wls_wsat(self) -> None:
        findings = known_path_findings("http://cmp/wls-wsat/CoordinatorPortType")
        self.assertEqual([item.kind for item in findings], ["weblogic_wls_wsat"])
        self.assertEqual(findings[0].severity, "high")

    def test_actuator_sensitive_not_double_reported(self) -> None:
        kinds = [item.kind for item in known_path_findings("http://t/actuator/env")]
        self.assertEqual(kinds, ["actuator_sensitive"])

    def test_actuator_generic_still_reported(self) -> None:
        kinds = [item.kind for item in known_path_findings("http://t/actuator/health")]
        self.assertEqual(kinds, ["actuator_exposed"])

    def test_normal_business_path_is_silent(self) -> None:
        self.assertEqual(known_path_findings("http://t/law/aiquery/loadHotSearch"), [])


class KnownRiskAggregationTest(unittest.TestCase):
    """audit 实测：/actuator/metrics/* 24 条子路径把 5 条真发现淹成 35 条。"""

    def test_metrics_collapse_to_one_finding_per_host(self) -> None:
        report = ScanReport(target="https://a.test/", started_utc="now")
        report.endpoints = [f"https://a.test/actuator/metrics/m{i}" for i in range(10)]
        report.discovery_candidates = [
            DiscoveryCandidate(url=url, score=1, probed=True, accepted=True, status=200)
            for url in report.endpoints
        ]
        Scanner._append_known_risk_findings(report)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].kind, "actuator_exposed")
        self.assertEqual(report.findings[0].occurrences, 10)

    def test_unprobed_404_like_paths_are_silent(self) -> None:
        report = ScanReport(target="https://a.test/", started_utc="now")
        report.endpoints = ["https://a.test/wls-wsat/CoordinatorPortType"]
        report.discovery_candidates = [
            DiscoveryCandidate(
                url="https://a.test/wls-wsat/CoordinatorPortType",
                score=1,
                probed=True,
                accepted=False,
                status=404,
            )
        ]
        Scanner._append_known_risk_findings(report)
        self.assertEqual(report.findings, [])


class ShiroFingerprintTest(unittest.TestCase):
    def test_delete_me_cookie_detected(self) -> None:
        finding = detect_shiro_rememberme({"set-cookie": "rememberMe=deleteMe; Path=/"})
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.kind, "shiro_rememberme")
        # 只证明入口存在，不能暗示已验证可利用
        self.assertEqual(finding.severity, "medium")

    def test_other_cookie_is_silent(self) -> None:
        self.assertIsNone(detect_shiro_rememberme({"set-cookie": "JSESSIONID=abc"}))


if __name__ == "__main__":
    unittest.main()
