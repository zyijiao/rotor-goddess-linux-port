from __future__ import annotations

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rotor_goddess.discovery import extract_path_evidence, generate_discovery_candidates
from rotor_goddess.models import DynamicObservation, DynamicSnapshot, Options, PageResult, ScanReport
from rotor_goddess.scanner import Scanner, _url_identity


class SoftFallbackHandler(BaseHTTPRequestHandler):
    shell = (
        '<html><head><title>中文测试站点</title>'
        '<script src="/app/app.js"></script>'
        '<script src="/app/missing.js"></script>'
        '</head><body>app</body></html>'
    ).encode("utf-8")

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/app/":
            body = self.shell
            status = 200
            content_type = "text/html"
        elif self.path == "/app/app.js":
            body = (
                'const client = axios.create({baseURL: "/api"});'
                'client.get("/records");'
                'const routes = [{path: "/admin"}];'
            ).encode()
            status = 200
            content_type = "application/javascript"
        elif self.path == "/app/missing.js":
            body = b'<html><script>fetch("/poison-from-html")</script></html>'
            status = 200
            content_type = "text/html"
        elif self.path == "/api/records":
            body = b'{"ok":true}'
            status = 200
            content_type = "application/json"
        elif self.path.startswith("/app/"):
            body = self.shell
            status = 200
            content_type = "text/html"
        else:
            body = b'{"error":"not found"}'
            status = 404
            content_type = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class PrecisionRegressionTests(unittest.TestCase):
    def test_encoded_and_decoded_runtime_urls_share_identity(self) -> None:
        encoded = "https://example.test/api/event?name=%E8%BF%9B%E5%85%A5%E9%A6%96%E9%A1%B5"
        decoded = "https://example.test/api/event?name=进入首页"
        self.assertEqual(_url_identity(encoded), _url_identity(decoded))

    def test_vue_route_does_not_prefix_linked_api_client(self) -> None:
        script = '''
        const routes = [{path: "/unrelated-admin"}];
        const client = axios.create({baseURL: "/api/internal"});
        client.post("/supplier/query");
        '''
        evidence = extract_path_evidence(script, "https://example.test/app/static/app.js")
        candidates = generate_discovery_candidates(
            evidence,
            "https://example.test/app/",
            limit=100,
        )
        urls = {item.url for item in candidates}
        self.assertIn("https://example.test/api/internal/supplier/query", urls)
        self.assertIn("https://example.test/app/api/internal/supplier/query", urls)
        self.assertNotIn(
            "https://example.test/unrelated-admin/api/internal/supplier/query",
            urls,
        )

    def test_same_bundle_without_client_relation_is_not_cross_combined(self) -> None:
        script = '''
        const routes = [{path: "/orders"}];
        const config = {baseURL: "/api"};
        fetch("/unrelated/export");
        '''
        evidence = extract_path_evidence(script, "https://example.test/large-bundle.js")
        urls = {
            item.url
            for item in generate_discovery_candidates(
                evidence,
                "https://example.test/app/",
                limit=100,
            )
        }
        self.assertNotIn("https://example.test/api/unrelated/export", urls)
        self.assertNotIn("https://example.test/orders/api/unrelated/export", urls)

    def test_direct_endpoint_survives_route_heavy_candidate_budget(self) -> None:
        script = "\n".join(
            [f'const route{i} = {{path: "/page-{i}"}};' for i in range(500)]
            + ['fetch("/api/high-value")']
        )
        evidence = extract_path_evidence(script, "https://example.test/app.js")
        candidates = generate_discovery_candidates(evidence, "https://example.test/", limit=20)
        urls = {item.url for item in candidates}
        self.assertIn("https://example.test/api/high-value", urls)
        direct = next(item for item in candidates if item.url.endswith("/api/high-value"))
        self.assertEqual(direct.candidate_kind, "direct_endpoint")

    def test_soft_fallback_is_rejected_and_does_not_pollute_results(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), SoftFallbackHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}"
            scanner = Scanner(
                Options(
                    depth=2,
                    threads=4,
                    max_pages=30,
                    max_scripts=20,
                    discover=True,
                    discovery_max_candidates=100,
                    discovery_max_probes=100,
                ),
                {"User-Agent": "test"},
                {"禁止扫描": "", "重复页面过滤": "ON"},
            )
            report = scanner.scan(origin + "/app/")
            mounted = origin + "/app/api/records"
            root_api = origin + "/api/records"
            mounted_candidate = next(
                item for item in report.discovery_candidates if item.url == mounted
            )
            self.assertFalse(mounted_candidate.accepted)
            self.assertIn("not-found baseline", mounted_candidate.error)
            self.assertTrue(
                any(item.url == root_api and item.accepted for item in report.discovery_candidates)
            )
            self.assertIn(root_api, report.endpoints)
            self.assertNotIn(origin + "/poison-from-html", report.endpoints)
            self.assertFalse(any(page.url.endswith("/missing.js") for page in report.pages))
            target_page = next(page for page in report.pages if page.url == origin + "/app/")
            self.assertEqual(target_page.title, "中文测试站点")
        finally:
            server.shutdown()
            server.server_close()

    def test_runtime_script_merges_with_existing_static_page(self) -> None:
        target = "https://example.test/app/"
        script_url = "https://example.test/app/app.js"
        report = ScanReport(
            target=target,
            started_utc="now",
            pages=[
                PageResult(
                    url=script_url,
                    final_url=script_url,
                    status=200,
                    content_type="application/javascript",
                    length=20,
                )
            ],
        )
        snapshot = DynamicSnapshot(
            observations=[
                DynamicObservation(
                    script_url,
                    "script",
                    frame_url=target,
                    body='fetch("/api/runtime")',
                )
            ]
        )
        scanner = Scanner(Options(dynamic=True, discover=True), {}, {})
        scanner._merge_dynamic_snapshot(report, snapshot, "example.test")
        matching = [page for page in report.pages if page.url == script_url]
        self.assertEqual(len(matching), 1)
        self.assertEqual(set(matching[0].observed_by), {"http", "runtime"})


if __name__ == "__main__":
    unittest.main()
