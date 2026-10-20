from __future__ import annotations

import threading
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from rotor_goddess.discovery import extract_path_evidence
from rotor_goddess.extractors import extract_javascript_references
from rotor_goddess.models import (
    DynamicObservation,
    DynamicSnapshot,
    EndpointEvidence,
    Options,
    RuntimeRoute,
    ScanReport,
)
from rotor_goddess.reporting import write_report
from rotor_goddess.scanner import Scanner, VUE_ROUTE_SNAPSHOT_SCRIPT


class NestedScriptHandler(BaseHTTPRequestHandler):
    token = ""

    @classmethod
    def configure(cls) -> str:
        cls.token = uuid4().hex[:12]
        return cls.token

    def do_GET(self) -> None:  # noqa: N802
        token = self.token
        if self.path == "/":
            body = b'<html><script src="/assets/app.js"></script></html>'
            content_type = "text/html"
            status = 200
        elif self.path == "/assets/app.js":
            body = f'import("./chunks/lazy-{token}.js");'.encode()
            content_type = "application/javascript"
            status = 200
        elif self.path == f"/assets/chunks/lazy-{token}.js":
            body = (
                f'const routes = [{{path: "/panel-{token}"}}];'
                f'const client = axios.create({{baseURL: "/gateway-{token}"}});'
                f'client.get("/records/{token}");'
            ).encode()
            content_type = "application/javascript"
            status = 200
        else:
            body = b"not found"
            content_type = "text/plain"
            status = 404
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class RouteAssetDiscoveryTests(unittest.TestCase):
    def test_script_references_use_parent_url_and_rebuild_common_chunks(self) -> None:
        token = uuid4().hex[:12]
        script = f'''
        import("./chunks/lazy-{token}.js");
        const preload = ["../shared/common-{token}.mjs"];
        __webpack_require__.p = "/assets/";
        __webpack_require__.u = function(id) {{
          return "js/" + ({{17:"admin-{token}"}}[id] || id) + "." + {{17:"a1b2c3"}}[id] + ".js";
        }};
        '''
        references = extract_javascript_references(
            script,
            "https://example.test/static/app/main.js",
        )
        self.assertIn(
            f"https://example.test/static/app/chunks/lazy-{token}.js",
            references,
        )
        self.assertIn(
            f"https://example.test/static/shared/common-{token}.mjs",
            references,
        )
        self.assertIn(
            f"https://example.test/assets/js/admin-{token}.a1b2c3.js",
            references,
        )

    def test_navigation_apis_produce_route_evidence(self) -> None:
        token = uuid4().hex[:12]
        expected = {
            f"/history-{token}",
            f"/hash-{token}",
            f"/open-{token}",
            f"/assign-{token}",
        }
        script = f'''
        history.pushState({{}}, "", "/history-{token}");
        window.location.hash = "#/hash-{token}";
        window.open("/open-{token}");
        location.assign("/assign-{token}");
        '''
        evidence = extract_path_evidence(script, "https://example.test/app.js")
        routes = {item.path for item in evidence if item.source_kind == "route"}
        self.assertTrue(expected.issubset(routes))

    def test_template_routes_and_endpoints_keep_unknown_segments(self) -> None:
        token = uuid4().hex[:12]
        script = f'''
        router.push(`/users-{token}/${{userId}}`);
        fetch(`/api-{token}/items/${{itemId}}`);
        '''
        evidence = extract_path_evidence(script, "https://example.test/app.js")
        values = {(item.path, item.source_kind) for item in evidence}
        self.assertIn((f"/users-{token}/EXPR", "route"), values)
        self.assertIn((f"/api-{token}/items/EXPR", "api_endpoint"), values)

    def test_nested_javascript_is_scanned_outside_page_depth_budget(self) -> None:
        token = NestedScriptHandler.configure()
        server = ThreadingHTTPServer(("127.0.0.1", 0), NestedScriptHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}"
            scanner = Scanner(
                Options(
                    depth=1,
                    threads=2,
                    max_pages=1,
                    max_scripts=10,
                    script_depth=3,
                ),
                {"User-Agent": "test"},
                {"unknown": ""},
            )
            report = scanner.scan(origin + "/")
            lazy_url = origin + f"/assets/chunks/lazy-{token}.js"
            self.assertIn(lazy_url, report.javascript_urls)
            self.assertTrue(any(page.final_url == lazy_url and page.status == 200 for page in report.pages))
            self.assertIn(origin + f"/records/{token}", report.endpoints)
        finally:
            server.shutdown()
            server.server_close()

    def test_script_budget_stops_before_fetching_nested_asset(self) -> None:
        token = NestedScriptHandler.configure()
        server = ThreadingHTTPServer(("127.0.0.1", 0), NestedScriptHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}"
            scanner = Scanner(
                Options(depth=1, max_pages=1, max_scripts=1, script_depth=3),
                {"User-Agent": "test"},
                {},
            )
            report = scanner.scan(origin + "/")
            lazy_url = origin + f"/assets/chunks/lazy-{token}.js"
            self.assertIn(lazy_url, report.javascript_urls)
            self.assertFalse(any(page.final_url == lazy_url for page in report.pages))
        finally:
            server.shutdown()
            server.server_close()

    def test_dynamic_observations_and_read_only_routes_enter_report(self) -> None:
        token = uuid4().hex[:12]
        target = "https://example.test/"
        script_url = f"https://example.test/assets/runtime-{token}.js"
        xhr_url = f"https://example.test/api/runtime/{token}"
        route_url = f"https://example.test/hidden-{token}"
        snapshot = DynamicSnapshot(
            observations=[
                DynamicObservation(
                    script_url,
                    "script",
                    frame_url=target,
                    body=f'fetch("/inside/{token}")',
                ),
                DynamicObservation(xhr_url, "xhr", method="POST", frame_url=target),
            ],
            routes=[
                RuntimeRoute(
                    path=f"/hidden-{token}",
                    url=route_url,
                    framework="vue",
                    mode="history",
                )
            ],
        )
        report = ScanReport(target=target, started_utc="now")
        scanner = Scanner(Options(dynamic=True), {}, {})
        scanner._merge_dynamic_snapshot(report, snapshot, "example.test")
        self.assertIn(script_url, report.javascript_urls)
        self.assertIn(xhr_url, report.endpoints)
        self.assertIn(route_url, report.discovered_urls)
        self.assertEqual(report.runtime_routes, snapshot.routes)
        self.assertTrue(
            any(
                item.path == f"/api/runtime/{token}"
                and item.method == "POST"
                and item.confidence == 100
                for item in report.runtime_evidence
            )
        )

    def test_vue_runtime_collector_is_read_only(self) -> None:
        forbidden = (
            "beforeHooks",
            "meta.auth",
            "addRoute(",
            "removeRoute(",
            "router.push(",
            "router.replace(",
            "location.assign(",
            "location.replace(",
        )
        for token in forbidden:
            self.assertNotIn(token, VUE_ROUTE_SNAPSHOT_SCRIPT)
        self.assertIn("router.getRoutes()", VUE_ROUTE_SNAPSHOT_SCRIPT)

    def test_runtime_routes_are_written_to_html_and_json(self) -> None:
        token = uuid4().hex[:12]
        route = RuntimeRoute(
            path=f"/runtime-{token}",
            url=f"https://example.test/runtime-{token}",
            framework="vue-router",
            mode="history",
            frame_url="https://example.test/frame",
        )
        report = ScanReport(
            target="https://example.test/",
            started_utc="now",
            runtime_routes=[route],
            endpoints=["https://example.test/api/runtime"],
            endpoint_evidence=[
                EndpointEvidence(
                    url="https://example.test/api/runtime",
                    provenance="runtime-confirmed",
                    method="POST",
                    confidence=100,
                    verified=True,
                )
            ],
        )
        with tempfile.TemporaryDirectory() as temp:
            json_path, html_path = write_report(report, Path(temp))
            json_text = json_path.read_text(encoding="utf-8")
            html_text = html_path.read_text(encoding="utf-8")
        self.assertIn(route.path, json_text)
        self.assertIn(route.url, html_text)
        self.assertIn(route.frame_url, html_text)
        self.assertIn("runtime-confirmed", html_text)
        self.assertIn("POST", html_text)

    def test_dynamic_scan_uses_structured_snapshot(self) -> None:
        token = NestedScriptHandler.configure()
        server = ThreadingHTTPServer(("127.0.0.1", 0), NestedScriptHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{server.server_port}/"
            observed = target.rstrip("/") + f"/api/observed/{token}"
            snapshot = DynamicSnapshot(
                observations=[DynamicObservation(observed, "fetch", frame_url=target)],
            )
            scanner = Scanner(
                Options(dynamic=True, depth=1, max_pages=1),
                {"User-Agent": "test"},
                {},
            )
            with patch.object(scanner, "dynamic_collect_snapshot", return_value=snapshot):
                report = scanner.scan(target)
            self.assertIn(observed, report.endpoints)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
