from __future__ import annotations

import contextlib
import io
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from rotor_goddess.cli import _print_error_summary, parse_legacy_target
from rotor_goddess.config import load_headers, load_settings
from rotor_goddess.discovery import (
    expand_path_variants,
    extract_path_evidence,
    generate_discovery_candidates,
    normalize_fragment,
)
from rotor_goddess.extractors import extract_from_html, extract_from_script, extract_source_map_sources
from rotor_goddess.models import Options
from rotor_goddess.scanner import Scanner
from rotor_goddess.threats import match_threats


class FixtureHandler(BaseHTTPRequestHandler):
    route_path = "/route"
    api_prefix = "/api"
    endpoint_path = "/resource/item"

    @classmethod
    def configure(cls) -> tuple[str, str, str, str]:
        token = uuid4().hex[:10]
        cls.route_path = f"/app-{token}"
        cls.api_prefix = f"/api-{token}"
        cls.endpoint_path = f"/records-{token}/lookup-{token}"
        combined = f"{cls.api_prefix}{cls.endpoint_path}"
        return cls.route_path, cls.api_prefix, cls.endpoint_path, combined

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/app.js":
            body = (
                f'const routes = [{{path: "{self.route_path}"}}];\n'
                f'const client = axios.create({{baseURL: "{self.api_prefix}"}});\n'
                # 只能是 GET：工具只发 GET/HEAD，POST 端点按策略只记证据不探测
                f'client.get("{self.endpoint_path}");\n'
                'fetch("/api/users?id=");\n'
                '//# sourceMappingURL=app.js.map'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
        elif self.path == f"{self.api_prefix}{self.endpoint_path}":
            body = b'{"exposed":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        elif self.path.startswith("/api/users"):
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        elif self.path in {"/", "/index.html"}:
            body = b'<html><head><title>Fixture</title><script src="/app.js"></script></head><body><a href="/api/users?id=">API</a></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        else:
            body = b'not found'
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class EntryRecoveryHandler(BaseHTTPRequestHandler):
    @classmethod
    def configure(cls) -> tuple[str, str]:
        token = uuid4().hex[:10]
        return f"/gateway-{token}/", f"/api-{token}/health"

    gateway_path = "/gateway/"
    endpoint_path = "/api/health"

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/app.js":
            body = f'fetch("{self.endpoint_path}");'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
        elif self.path == self.endpoint_path:
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        elif self.path == "/":
            body = b'<html><head><title>Recovered SPA</title><script src="/app.js"></script></head><body></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        elif self.path == self.gateway_path:
            body = b"<html><head><title>404</title></head><body>gateway placeholder</body></html>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        else:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class CoreTests(unittest.TestCase):
    def test_legacy_arguments(self) -> None:
        target, options = parse_legacy_target(
            "https://example.test--cer--time=5--proxy=127.0.0.1:8080--sleep=0.5--scan=3"
        )
        self.assertEqual(target, "https://example.test")
        self.assertFalse(options["verify_tls"])
        self.assertEqual(options["timeout"], 5.0)
        self.assertEqual(options["depth"], 3)

    def test_extractors_preserve_query_endpoints(self) -> None:
        title, links = extract_from_html(
            '<title>X</title><script src="/a.js"></script>',
            "https://example.test/root",
        )
        self.assertEqual(title, "X")
        self.assertIn("https://example.test/a.js", links)
        urls, endpoints, parameters = extract_from_script(
            'fetch("/api/list?id="); const x="https://cdn.test/x.js"; //# sourceMappingURL=app.js.map',
            "https://example.test/",
        )
        self.assertIn("https://example.test/api/list?id=", endpoints)
        self.assertIn("id", parameters)
        self.assertIn("https://cdn.test/x.js", urls)
        self.assertIn("https://example.test/app.js.map", urls)

    def test_extractors_capture_absolute_endpoint_prefix_concat(self) -> None:
        text = (
            'const t="http://10.10.12.174:7007/dataViewApi/getAudioTts'
            '?content="+encodeURIComponent(e); client.get(t);'
        )
        _, endpoints, _ = extract_from_script(text, "https://example.test/app.js")
        self.assertIn(
            "http://10.10.12.174:7007/dataViewApi/getAudioTts?content=",
            endpoints,
        )

    def test_discovery_evidence_and_candidates(self) -> None:
        route_path, api_prefix, endpoint_path, _ = FixtureHandler.configure()
        script = '''
        const routes = [{path: "ROUTE_PATH"}];
        const client = axios.create({baseURL: "API_PREFIX"});
        client.post("ENDPOINT_PATH");
        '''
        script = script.replace("ROUTE_PATH", route_path).replace("API_PREFIX", api_prefix).replace("ENDPOINT_PATH", endpoint_path)
        evidence = extract_path_evidence(script, "https://example.test/app.js")
        self.assertTrue(any(item.path == route_path and item.source_kind == "route" for item in evidence))
        self.assertTrue(any(item.path == api_prefix and item.source_kind == "api_prefix" for item in evidence))
        self.assertTrue(
            any(item.path == endpoint_path and item.source_kind == "api_endpoint" for item in evidence)
        )
        candidates = generate_discovery_candidates(evidence, "https://example.test/", limit=100)
        root_api = f"https://example.test{api_prefix}{endpoint_path}"
        mounted_api = f"https://example.test{route_path}{api_prefix}{endpoint_path}"
        self.assertIn(root_api, {item.url for item in candidates})
        self.assertNotIn(mounted_api, {item.url for item in candidates})

    def test_discovery_extracts_xhr_and_jquery_requests(self) -> None:
        script = '''
        xhr.open("GET", "/api/xhr");
        $.post("/api/jquery");
        jQuery.ajax({method: "GET", url: "/api/ajax"});
        '''
        evidence = extract_path_evidence(script, "https://example.test/app.js")
        methods = {(item.path, item.method) for item in evidence if item.source_kind == "api_endpoint"}
        self.assertIn(("/api/xhr", "GET"), methods)
        self.assertIn(("/api/jquery", "POST"), methods)
        # RG-BUG-004：`$.ajax({method, url})` 的 method 是显式字面量，必须提取
        self.assertIn(("/api/ajax", "GET"), methods)

    def test_source_map_embedded_sources_are_available_for_analysis(self) -> None:
        text = '{"version":3,"sources":["src/app.ts"],"sourcesContent":["fetch(\\"/api/from-map\\")"]}'
        self.assertEqual(extract_source_map_sources(text), ['fetch("/api/from-map")'])

    def test_fragment_normalization_and_path_variants(self) -> None:
        self.assertEqual(
            normalize_fragment("https://example.test/section?x=1"),
            "/section?x=1",
        )
        self.assertEqual(normalize_fragment("//example.test/api/base"), "/api/base")
        variants = expand_path_variants(
            ["https://example.test/a/b/list.jsp"],
            "https://example.test/",
        )
        paths = [item.removeprefix("https://example.test") for item in variants]
        self.assertFalse(any("//" in item for item in paths))
        self.assertFalse(any("..zip" in item for item in paths))
        self.assertEqual(
            expand_path_variants(
                ["https://example.test/api/external", "https://example.test/login/QUERY/B"],
                "https://example.test/",
            ),
            [],
        )

    def test_compatible_config(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "settings.txt").write_text(
                '{\n"线程数": "7", # comment\n"Bing搜索语法": \'{url} test\'\n}',
                encoding="utf-8",
            )
            (root / "headers.txt").write_text("User-Agent: test\nCookie: a=b\n", encoding="utf-8")
            self.assertEqual(load_settings(root / "settings.txt")["线程数"], "7")
            self.assertEqual(load_headers(root / "headers.txt")["Cookie"], "a=b")

    def test_discovery_skips_when_seed_fetch_never_succeeds(self) -> None:
        scanner = Scanner(
            Options(
                depth=2,
                threads=2,
                max_pages=10,
                discover=True,
                discovery_max_candidates=100,
                discovery_max_probes=100,
            ),
            {"User-Agent": "test"},
            {"禁止扫描": "", "重复页面过滤": "OFF"},
        )
        with patch.object(
            Scanner,
            "_request_get",
            return_value=(None, "SSLError: CERTIFICATE_VERIFY_FAILED", 1),
        ):
            report = scanner.scan("https://example.test/")
        self.assertEqual(report.discovery_candidates, [])
        self.assertEqual(report.endpoints, [])
        self.assertTrue(any("CERTIFICATE_VERIFY_FAILED" in item for item in report.errors))

    def test_print_error_summary_shows_tls_hint(self) -> None:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            _print_error_summary(
                [
                    "https://example.test/: SSLError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed",
                    "dynamic scan: Error: NS_ERROR_UNKNOWN_HOST",
                ],
                verify_tls=True,
            )
        output = buffer.getvalue()
        self.assertIn("[!] 请求错误: 2", output)
        self.assertIn("CERTIFICATE_VERIFY_FAILED", output)
        self.assertIn("--cer", output)

    def test_session_disables_insecure_request_warning_when_tls_verify_off(self) -> None:
        scanner = Scanner(Options(verify_tls=False), {"User-Agent": "test"}, {})
        with patch("rotor_goddess.scanner.urllib3.disable_warnings") as disable_warnings:
            scanner._session()
        disable_warnings.assert_called_once()

    def test_jsencrypt_pem_markers_are_not_critical(self) -> None:
        text = (
            'function getPrivateKey(){return "-----BEGIN RSA PRIVATE KEY-----"'
            '+key+"-----END RSA PRIVATE KEY-----";}'
        )
        findings = match_threats("https://example.test/jsencrypt.js", text)
        self.assertFalse(
            any(item.kind == "private_key" and item.severity == "critical" for item in findings)
        )
        self.assertTrue(any(item.kind == "private_key_marker" for item in findings))

    def test_contiguous_der_pem_remains_critical(self) -> None:
        import base64

        inner = b"".join(b"\x02\x01\x01" for _ in range(20))
        der = b"\x30" + bytes([len(inner)]) + inner
        pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            + base64.b64encode(der).decode("ascii")
            + "\n-----END RSA PRIVATE KEY-----"
        )
        findings = match_threats("https://example.test/config.js", pem)
        self.assertTrue(
            any(item.kind == "private_key" and item.severity == "critical" for item in findings)
        )

    def test_offline_scan(self) -> None:
        FixtureHandler.configure()
        server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{server.server_port}/"
            scanner = Scanner(
                Options(depth=2, threads=2, max_pages=10),
                {"User-Agent": "test"},
                {"禁止扫描": "", "重复页面过滤": "OFF"},
            )
            report = scanner.scan(target)
            self.assertGreaterEqual(len(report.pages), 2)
            self.assertIn(f"http://127.0.0.1:{server.server_port}/app.js", report.discovered_urls)
            self.assertTrue(any("/api/users?id=" in item for item in report.endpoints))
        finally:
            server.shutdown()
            server.server_close()

    def test_discovery_scan_closes_candidate_loop(self) -> None:
        _, _, _, combined_path = FixtureHandler.configure()
        server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{server.server_port}/"
            expected = f"http://127.0.0.1:{server.server_port}{combined_path}"
            options = Options(
                depth=2,
                threads=4,
                max_pages=30,
                discover=True,
                discovery_max_candidates=100,
                discovery_max_probes=100,
            )
            scanner = Scanner(
                options,
                {"User-Agent": "test"},
                {"禁止扫描": "", "重复页面过滤": "OFF"},
            )
            report = scanner.scan(target)
            self.assertIn(expected, report.discovered_urls)
            self.assertIn(expected, report.endpoints)
            self.assertTrue(
                any(item.url == expected and item.accepted for item in report.discovery_candidates)
            )
            self.assertTrue(any(page.final_url == expected and page.status == 200 for page in report.pages))
        finally:
            server.shutdown()
            server.server_close()

    def test_entry_recovery_falls_back_to_root_spa(self) -> None:
        EntryRecoveryHandler.gateway_path, EntryRecoveryHandler.endpoint_path = EntryRecoveryHandler.configure()
        server = ThreadingHTTPServer(("127.0.0.1", 0), EntryRecoveryHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{server.server_port}{EntryRecoveryHandler.gateway_path}"
            expected_endpoint = f"http://127.0.0.1:{server.server_port}{EntryRecoveryHandler.endpoint_path}"
            scanner = Scanner(
                Options(depth=1, threads=2, max_pages=10),
                {"User-Agent": "test"},
                {"禁止扫描": "", "重复页面过滤": "OFF"},
            )
            report = scanner.scan(target)
            self.assertIn(f"http://127.0.0.1:{server.server_port}/", report.discovered_urls)
            self.assertIn(f"http://127.0.0.1:{server.server_port}/app.js", report.discovered_urls)
            self.assertIn(expected_endpoint, report.endpoints)
            recovered_page = next(
                page for page in report.pages if page.final_url == f"http://127.0.0.1:{server.server_port}/"
            )
            self.assertIn("entry-recovery", recovered_page.observed_by)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
