from __future__ import annotations

import unittest
from uuid import uuid4

from rotor_goddess.discovery import extract_path_evidence, generate_discovery_candidates
from rotor_goddess.models import PathEvidence


class DiscoveryRankingTests(unittest.TestCase):
    def test_realistic_generic_fragments_outrank_ui_getters(self) -> None:
        token = uuid4().hex[:10]
        route_path = f"/portal-{token}"
        api_prefix = f"/gateway-{token}"
        endpoint_path = f"/records-{token}/lookup-{token}"
        script = f'''
        const routes = [{{path: "{route_path}"}}];
        const client = axios.create({{baseURL: "{api_prefix}"}});
        client.post("{endpoint_path}");
        color.get("/alpha"); color.get("/hue"); color.get("/saturation");
        const decoys = [{{path: "/login"}}, {{path: "/401"}}, {{path: "/404"}}];
        '''
        evidence = extract_path_evidence(
            script,
            f"https://example.test/portal-{token}-page/static/js/app.js",
        )
        candidates = generate_discovery_candidates(
            evidence,
            f"https://example.test/portal-{token}-page/",
            limit=25,
        )
        expected = f"https://example.test{api_prefix}{endpoint_path}"
        urls = [item.url for item in candidates]
        self.assertIn(expected, urls)
        self.assertLess(urls.index(expected), 10)
        expected_candidate = next(item for item in candidates if item.url == expected)
        self.assertGreater(expected_candidate.score, 250)
        strong_endpoints = {
            item.path for item in evidence if item.source_kind == "api_endpoint"
        }
        self.assertNotIn("/alpha", strong_endpoints)
        self.assertNotIn("/hue", strong_endpoints)
        self.assertNotIn("/saturation", strong_endpoints)

    def test_unrelated_sources_are_not_cross_combined(self) -> None:
        evidence = [
            PathEvidence("/app", "/app", "route", "https://example.test/app.js", confidence=80),
            PathEvidence("/api", "/api", "api_prefix", "https://example.test/vendor.js", confidence=90),
            PathEvidence("/users", "/users", "api_endpoint", "https://example.test/client.js", method="GET", confidence=95),
        ]
        candidates = generate_discovery_candidates(evidence, "https://example.test/", limit=100)
        self.assertNotIn("https://example.test/app/api/users", {item.url for item in candidates})

    def test_trusted_api_prefix_rebuilds_backend_shaped_endpoint(self) -> None:
        evidence = [
            PathEvidence(
                "/api",
                "/api",
                "api_prefix",
                "https://example.test/bootstrap.js",
                confidence=93,
            ),
            PathEvidence(
                "/orders/orders/controller/order/list",
                "/orders/orders/controller/order/list",
                "api_endpoint",
                "https://example.test/orders.js",
                confidence=65,
            ),
        ]
        candidates = generate_discovery_candidates(evidence, "https://example.test/", limit=100)
        expected = "https://example.test/api/orders/orders/controller/order/list"
        inferred = next(item for item in candidates if item.url == expected)
        direct = next(
            item
            for item in candidates
            if item.url == "https://example.test/orders/orders/controller/order/list"
        )
        self.assertEqual(inferred.candidate_kind, "inferred_api_prefix")
        self.assertGreater(inferred.score, direct.score)

    def test_runtime_suffix_match_strengthens_inferred_prefix(self) -> None:
        evidence = [
            PathEvidence(
                "/gateway",
                "/gateway",
                "api_prefix",
                "https://example.test/bootstrap.js",
                confidence=92,
            ),
            PathEvidence(
                "/catalog/items",
                "/catalog/items",
                "generic",
                "https://example.test/catalog.js",
                confidence=55,
            ),
            PathEvidence(
                "/gateway/catalog/items",
                "/gateway/catalog/items",
                "api_endpoint",
                "https://example.test/app/#runtime-network",
                method="GET",
                confidence=100,
                provenance="runtime",
            ),
            PathEvidence(
                "/orders/controller/list",
                "/orders/controller/list",
                "api_endpoint",
                "https://example.test/orders.js",
                confidence=65,
            ),
        ]
        candidates = generate_discovery_candidates(evidence, "https://example.test/", limit=100)
        inferred = next(
            item
            for item in candidates
            if item.url == "https://example.test/gateway/orders/controller/list"
        )
        self.assertEqual(inferred.score, 390)
        self.assertIn("runtime-confirmed API prefix", inferred.reasons[0])

    def test_runtime_aligned_prefix_chain_stays_within_same_family(self) -> None:
        evidence = [
            PathEvidence("/portal", "/portal", "generic", "https://example.test/app.js", confidence=45),
            PathEvidence("/api/external", "/api/external", "generic", "https://example.test/app.js", confidence=63),
            PathEvidence("/login/QUERY/B", "/login/QUERY/B", "generic", "https://example.test/app.js", confidence=60),
            PathEvidence("/login/QUERY/C", "/login/QUERY/C", "generic", "https://example.test/app.js", confidence=60),
            PathEvidence("/supplier/QUERY/A", "/supplier/QUERY/A", "generic", "https://example.test/app.js", confidence=60),
            PathEvidence(
                "https://example.test/portal/api/external/login/QUERY/B",
                "/portal/api/external/login/QUERY/B",
                "api_endpoint",
                "https://example.test/#runtime-network",
                method="POST",
                confidence=100,
                provenance="runtime",
            ),
        ]
        candidates = generate_discovery_candidates(evidence, "https://example.test/", limit=100)
        urls = {item.url for item in candidates}
        expected = "https://example.test/portal/api/external/login/QUERY/C"
        self.assertIn(expected, urls)
        self.assertNotIn("https://example.test/portal/api/external/supplier/QUERY/A", urls)
        aligned = next(item for item in candidates if item.url == expected)
        self.assertEqual(aligned.candidate_kind, "runtime_aligned_prefix_chain")

    def test_target_mount_generates_contextual_endpoint_without_rewriting_root(self) -> None:
        evidence = extract_path_evidence(
            'client.get("/login/checkUser");',
            "https://example.test/PartManageCloud-app/js/app.js",
        )
        candidates = generate_discovery_candidates(
            evidence,
            "https://example.test/PartManageCloud-app/",
            limit=100,
        )
        urls = {item.url: item for item in candidates}
        self.assertIn("https://example.test/login/checkUser", urls)
        mounted = "https://example.test/PartManageCloud-app/login/checkUser"
        self.assertIn(mounted, urls)
        self.assertEqual(urls[mounted].candidate_kind, "contextual_endpoint")

    def test_root_target_can_use_first_party_asset_mount_context(self) -> None:
        evidence = extract_path_evidence(
            'client.get("/api/report");',
            "https://example.test/w-report-alm-web/js/app.js",
        )
        candidates = generate_discovery_candidates(
            evidence,
            "https://example.test/",
            limit=100,
        )
        urls = {item.url for item in candidates}
        self.assertIn("https://example.test/api/report", urls)
        self.assertIn("https://example.test/w-report-alm-web/api/report", urls)

    def test_external_absolute_endpoint_is_not_retargeted_to_scan_host(self) -> None:
        evidence = extract_path_evidence(
            'client.get("http://10.10.12.174:7007/dataViewApi/getAudioTts");',
            "https://example.test/app.js",
        )
        candidates = generate_discovery_candidates(
            evidence,
            "https://example.test/",
            limit=100,
        )
        urls = {item.url for item in candidates}
        self.assertNotIn("https://example.test/dataViewApi/getAudioTts", urls)

    def test_absolute_endpoint_prefix_concat_enters_path_evidence(self) -> None:
        evidence = extract_path_evidence(
            'const t="http://10.10.12.174:7007/dataViewApi/getAudioTts?content="+x;',
            "https://example.test/app.js",
        )
        self.assertTrue(
            any(
                item.source_kind == "api_endpoint"
                and item.raw.startswith("http://10.10.12.174:7007/")
                for item in evidence
            )
        )


if __name__ == "__main__":
    unittest.main()
