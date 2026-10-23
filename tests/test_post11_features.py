from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

from rotor_goddess.config import load_headers, load_settings
from rotor_goddess.models import Options, ScanReport
from rotor_goddess.scanner import Scanner
from rotor_goddess.threats import match_threats


class BlockedEntryHandler(BaseHTTPRequestHandler):
    token = ""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            body = b"forbidden"
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
        else:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # noqa: N802
        pass


class ExternalEvidenceHandler(BaseHTTPRequestHandler):
    token = ""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            body = (
                "<html><head><title>T</title></head><body>"
                '<script src="/app.js"></script>'
                "</body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
        elif self.path == "/app.js":
            body = (
                'var a = "http://10.10.12.174:7007/dataViewApi/getAudioTts?x=";\n'
                'var b = "https://target-7.example/dataViewApi/";\n'
                'fetch("https://other.example.com/api/x");\n'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
        else:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # noqa: N802
        pass


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _scanner() -> Scanner:
    options = Options(timeout=5, threads=2, discover=True, discovery_max_candidates=200, discovery_max_probes=100)
    headers = load_headers(PROJECT_ROOT / "config" / "headers.txt")
    settings = load_settings(PROJECT_ROOT / "config" / "settings.txt")
    return Scanner(options, headers, settings)


def _run(target: str) -> tuple[ScanReport, str]:
    scanner = _scanner()
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        report = scanner.scan(target)
    return report, buffer.getvalue()


class Post11EntryStatusTests(unittest.TestCase):
    def test_blocked_entry_403_reports_blocked_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = ThreadingHTTPServer(("127.0.0.1", 0), BlockedEntryHandler)
            port = server.server_address[1]
            thread = server.serve_forever  # placeholder; run in background thread below
            import threading as _t

            worker = _t.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                report, _ = _run(f"http://127.0.0.1:{port}/")
                self.assertEqual(report.entry_status, "blocked_entry")
                self.assertNotIn("scan_completed", report.entry_status)
            finally:
                server.shutdown()
                server.server_close()

    def test_entry_status_defaults_to_empty_for_constructed_report(self) -> None:
        report = ScanReport(target="https://example.test/", started_utc="2026-01-01T00:00:00")
        self.assertEqual(report.entry_status, "")


class Post11ExternalEvidenceTests(unittest.TestCase):
    def test_external_and_internal_hosts_recorded_but_not_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = ThreadingHTTPServer(("127.0.0.1", 0), ExternalEvidenceHandler)
            port = server.server_address[1]
            import threading as _t

            worker = _t.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                report, _ = _run(f"http://127.0.0.1:{port}/")
                joined = "\n".join(report.external_evidence)
                self.assertIn("10.10.12.174", joined)
                self.assertIn("target-7.example", joined)
                self.assertIn("other.example.com", joined)
                # 外域不应进入 endpoints 或 discovered_urls（未被自动扫描）
                all_scan_urls = "\n".join(report.endpoints + report.discovered_urls + report.javascript_urls)
                self.assertNotIn("10.10.12.174", all_scan_urls)
                self.assertNotIn("target-7.example", all_scan_urls)
                self.assertNotIn("other.example.com", all_scan_urls)
            finally:
                server.shutdown()
                server.server_close()


class Post11SourceAwareNoiseTests(unittest.TestCase):
    def test_monaco_theme_assignments_downgraded_to_info(self) -> None:
        monaco = (
            "monaco-editor theme definition: "
            'var theme = {base:"vs", inherit:true, rules:['
            '{token:"comment", foreground:"#6a9955"},'
            '{token:"keyword", foreground:"#569cd6"}],'
            'colors:{"editor.background":"#1e1e1e"}};'
        )
        findings = match_threats("https://example.test/vendor/monaco-editor.js", monaco)
        secret = [f for f in findings if f.kind == "secret_assignment"]
        self.assertTrue(secret)
        for item in secret:
            self.assertEqual(item.severity, "info")

    def test_css_property_assignments_downgraded_to_info(self) -> None:
        css = 'a { background: "red"; color: "#fff"; margin: "0 auto"; }'
        findings = match_threats("https://example.test/resource/style/common/layui.css", css)
        secret = [f for f in findings if f.kind == "secret_assignment"]
        for item in secret:
            self.assertEqual(item.severity, "info")

    def test_first_party_secret_stays_high(self) -> None:
        code = 'const apiKey = "Sk-9f8d7s6a5z4x3c2v1b0n";'
        findings = match_threats("https://example.test/app/main.js", code)
        secret = [f for f in findings if f.kind == "secret_assignment"]
        self.assertTrue(secret)
        self.assertGreaterEqual(secret[0].severity, "high")

    def test_vendor_internal_ip_downgraded_but_business_keeps_medium(self) -> None:
        vendor = match_threats("https://example.test/vendor/lib.js", "server at 10.20.22.63:7001")
        internal = [f for f in vendor if f.kind == "internal_ip"]
        self.assertTrue(internal)
        self.assertEqual(internal[0].severity, "info")
        business = match_threats("https://example.test/app/main.js", "server at 10.20.22.63:7001")
        internal2 = [f for f in business if f.kind == "internal_ip"]
        self.assertTrue(internal2)
        self.assertEqual(internal2[0].severity, "medium")


if __name__ == "__main__":
    unittest.main()
