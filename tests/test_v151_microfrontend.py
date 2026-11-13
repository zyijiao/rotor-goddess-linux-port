"""RG-TODO-001a / 001c：微前端入口扇出 + SPA 回退分离。

测试遵循仓库既有约定（见 tests/test_core.py）：
* 主机名/路径用 uuid 随机化，**不硬编码任何真实靶站**
* 用本地 ThreadingHTTPServer 造场景，不依赖外网
"""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

from rotor_goddess import microfrontend
from rotor_goddess.microfrontend import (
    extract_entries,
    registrable_domain,
    same_org,
    select_fanout_hosts,
    summarize,
)
from rotor_goddess.models import Options
from rotor_goddess.scanner import Scanner


def config_table(org: str, apps: tuple[str, ...] = ("alpha", "beta")) -> str:
    """造一张与实测靶站同构的微前端配置表（键→环境→主机）。"""
    parts = []
    for app in apps:
        parts.append(
            f'"{app}-ui":{{'
            f'local:"//{app}.dev.{org}",'
            f'dev:"//{app}.dev.{org}",'
            f'sit:"//{app}.sit.{org}",'
            f'uat:"//{app}.uat.{org}",'
            f'prd:"//{app}.{org}"'
            f"}}"
        )
    return "o={" + ",".join(parts) + "}"


class MicroFrontendExtractionTests(unittest.TestCase):
    def test_nested_app_table_yields_keyed_entries(self) -> None:
        org = f"example-{uuid4().hex[:8]}.com"
        text = config_table(org)
        entries = extract_entries(text, f"http://main.{org}/umi.js")
        self.assertTrue(entries)
        # 每个应用每个环境一条；local 与 dev 同主机只留一条
        apps = {entry.app_key for entry in entries}
        self.assertEqual(apps, {"alpha-ui", "beta-ui"})
        hosts = {entry.host for entry in entries}
        self.assertEqual(len(hosts), 8)  # 2 应用 × (dev/sit/uat/prd)
        # 关键：app_key 必须能还原，这是 RG-TODO-001b 判定"数据不支持"的反例
        self.assertIn(f"alpha-ui", apps)

    def test_anonymous_env_table_is_recognised(self) -> None:
        org = f"anon-{uuid4().hex[:8]}.com"
        text = '{prd:"//a.' + org + '", sit:"//b.' + org + '"}'
        entries = extract_entries(text)
        self.assertEqual({entry.host for entry in entries}, {f"a.{org}", f"b.{org}"})
        self.assertTrue(all(entry.app_key == "" for entry in entries))

    def test_single_environment_is_not_a_table(self) -> None:
        """只有一个环境的对象太弱（压缩代码里遍地都是），不该当入口表。"""
        org = f"solo-{uuid4().hex[:8]}.com"
        self.assertEqual(extract_entries('{prd:"//x.' + org + '"}'), [])

    def test_wrapped_table_not_double_counted(self) -> None:
        """外层容器不能把内层已收录的主机再记一遍成 anonymous。"""
        org = f"wrap-{uuid4().hex[:8]}.com"
        text = config_table(org)
        entries = extract_entries(text)
        anonymous = [item for item in entries if not item.app_key]
        self.assertEqual(anonymous, [], "外层容器被误判为匿名环境表")

    def test_http_and_protocol_relative_both_accepted(self) -> None:
        org = f"proto-{uuid4().hex[:8]}.com"
        text = f'{{prd:"https://a.{org}/", sit:"//b.{org}/"}}'
        hosts = {entry.host for entry in extract_entries(text)}
        self.assertEqual(hosts, {f"a.{org}", f"b.{org}"})

    def test_ignores_non_env_keys(self) -> None:
        org = f"noise-{uuid4().hex[:8]}.com"
        text = f'{{baseUrl:"//a.{org}", prd:"//b.{org}", sit:"//c.{org}"}}'
        envs = {entry.env for entry in extract_entries(text)}
        self.assertNotIn("baseurl", envs)

    def test_summary_groups_by_app(self) -> None:
        org = f"sum-{uuid4().hex[:8]}.com"
        entries = extract_entries(config_table(org))
        summary = summarize(entries)
        self.assertEqual(summary["apps"], 2)
        self.assertEqual(summary["hosts"], 8)
        self.assertIn("alpha-ui", summary["by_app"])


class FanoutGateTests(unittest.TestCase):
    def test_same_org_accepts_sibling_subdomains(self) -> None:
        org = f"org-{uuid4().hex[:8]}.com"
        self.assertTrue(same_org(f"a.{org}", f"main.{org}"))
        self.assertTrue(same_org(f"x.y.{org}", f"main.{org}"))

    def test_same_org_rejects_foreign_domain(self) -> None:
        """跨组织必须不跟（SSO/用户中心常部署在完全不同的域下）。"""
        self.assertFalse(same_org("sso.vendor-example.net", "app.example.com"))

    def test_registrable_domain_keeps_last_two_labels(self) -> None:
        self.assertEqual(registrable_domain("a.b.c.example.com"), "example.com")
        self.assertEqual(registrable_domain("example.com"), "example.com")

    def test_select_excludes_target_host(self) -> None:
        org = f"self-{uuid4().hex[:8]}.com"
        text = config_table(org)
        entries = extract_entries(text)
        picked = select_fanout_hosts(entries, f"alpha.{org}", max_hosts=10)
        self.assertNotIn(f"alpha.{org}", {item.host for item in picked})

    def test_select_honours_budget(self) -> None:
        org = f"budget-{uuid4().hex[:8]}.com"
        entries = extract_entries(config_table(org, apps=("a", "b", "c")))
        self.assertEqual(len(select_fanout_hosts(entries, f"main.{org}", max_hosts=3)), 3)
        self.assertEqual(select_fanout_hosts(entries, f"main.{org}", max_hosts=0), [])

    def test_select_prefers_production_env(self) -> None:
        org = f"pref-{uuid4().hex[:8]}.com"
        entries = extract_entries(config_table(org))
        # 预算 = 生产主机数（2 个应用）时，选出来的必须全是生产环境
        picked = select_fanout_hosts(entries, f"main.{org}", max_hosts=2)
        self.assertTrue(
            all(item.env in {"prd", "prod", "production", "online"} for item in picked),
            picked,
        )

    def test_select_dedupes_same_host_across_envs(self) -> None:
        org = f"dedupe-{uuid4().hex[:8]}.com"
        # local 与 dev 指向同一台主机，只能算一个名额
        text = f'{{"x-ui":{{local:"//same.dev.{org}",dev:"//same.dev.{org}",prd:"//x.{org}"}}}}'
        entries = extract_entries(text)
        picked = select_fanout_hosts(entries, f"main.{org}", max_hosts=10)
        self.assertEqual(len({item.host for item in picked}), len(picked))


class SpaFallbackSplitTests(unittest.TestCase):
    """RG-TODO-001c：SPA 回退 HTML 不能混在真 JS 清单里。"""

    def test_is_spa_fallback_body_recognises_html(self) -> None:
        self.assertTrue(Scanner._is_spa_fallback_body("<!DOCTYPE html><html></html>"))
        self.assertTrue(Scanner._is_spa_fallback_body("<html><body>x</body></html>"))
        self.assertFalse(Scanner._is_spa_fallback_body('{"a":1}'))
        self.assertFalse(Scanner._is_spa_fallback_body("function x(){return 1}"))

    def test_demote_moves_url_between_lists(self) -> None:
        report = _empty_report()
        asset = _asset("http://h/a.js")
        page = _script_page("http://h/a.js", "application/javascript")
        report.javascript_urls.append(asset.url)
        Scanner(Options(), {}, {})._demote_spa_fallback_script(report, asset, page, "<!DOCTYPE html><html></html>")
        self.assertNotIn(asset.url, report.javascript_urls)
        self.assertIn(asset.url, report.javascript_spa_fallback)

    def test_demote_keeps_real_javascript(self) -> None:
        report = _empty_report()
        asset = _asset("http://h/b.js")
        page = _script_page("http://h/b.js", "application/javascript")
        report.javascript_urls.append(asset.url)
        Scanner(Options(), {}, {})._demote_spa_fallback_script(report, asset, page, "var a=1;")
        self.assertIn(asset.url, report.javascript_urls)
        self.assertEqual(report.javascript_spa_fallback, [])


class LiveScanTests(unittest.TestCase):
    """端到端：本地起一台"微前端主站"，确认默认不扇出、开 --fanout 才扇出。"""

    def test_default_does_not_request_subhosts(self) -> None:
        with _micro_frontend_site() as (base, hits, org):
            report = Scanner(Options(max_pages=4, threads=4, timeout=5.0), {}, {}).scan(base)
        # 默认：结构被解析出来
        self.assertIn("alpha-ui", report.micro_frontends.get("by_app", {}))
        # 默认：一个子主机请求都没发
        self.assertEqual(report.fanout_targets, [])
        self.assertFalse(report.micro_frontends.get("enabled"))
        self.assertTrue(any("fanout disabled" in item for item in report.fanout_skipped))

    def test_fanout_enabled_records_targets(self) -> None:
        # 本地夹具跑在 127.0.0.1 上，而配置表里的子主机是 *.mf-xxx.com，
        # 二者注册域不同 —— 同组织闸门会正确地拒绝它们。为了在单机端到端验证
        # "开关打开后会产出扇出目标"，这里只放宽同组织判定，**其余闸门（开关、
        # 按主机预算）保持真实逻辑**。
        from unittest.mock import patch

        with _micro_frontend_site() as (base, hits, org):
            port = int(base.rsplit(":", 1)[1].rstrip("/"))
            with patch(
                "rotor_goddess.microfrontend.select_fanout_hosts",
                return_value=_local_fanout_targets(port, 2),
            ):
                report = Scanner(
                    Options(max_pages=4, threads=4, timeout=5.0, fanout=True, fanout_max_hosts=2),
                    {},
                    {},
                ).scan(base)
        self.assertTrue(report.micro_frontends.get("enabled"))
        self.assertTrue(report.fanout_targets)
        self.assertLessEqual(len(report.fanout_targets), 2)


# ----- 测试夹具 -------------------------------------------------------------


def _empty_report():
    from rotor_goddess.models import ScanReport

    return ScanReport(target="http://h/", started_utc="", tool_version="test")


def _asset(url: str):
    from rotor_goddess.scanner import ScriptAsset

    return ScriptAsset(url, url, 1, "nested-js")


def _script_page(url: str, content_type: str):
    from rotor_goddess.models import PageResult

    return PageResult(url=url, final_url=url, status=200, content_type=content_type, length=10)


class _MicroFrontendHandler(BaseHTTPRequestHandler):
    org = "example.invalid"

    def do_GET(self) -> None:  # noqa: N802
        hits = self.server.hits  # type: ignore[attr-defined]
        hits.append(self.path)
        if self.path in ("/", "/index.html"):
            body = (
                "<!DOCTYPE html><html><head>"
                '<script src="/umi.js"></script></head><body>app</body></html>'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/umi.js"):
            table = config_table(self.org)
            body = (f"var self=window;{table};function boot(){{return 1}}").encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<!DOCTYPE html><html><title>spa</title></html>"
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # noqa: D401
        return


class _micro_frontend_site:
    def __init__(self) -> None:
        self.org = f"mf-{uuid4().hex[:8]}.com"

    def __enter__(self):
        handler = type("H", (_MicroFrontendHandler,), {"org": self.org})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.hits = []  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        port = self.server.server_address[1]
        return f"http://127.0.0.1:{port}/", self.server.hits, self.org

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    unittest.main()


class FanoutExecutionTests(unittest.TestCase):
    """RG-TODO-001a 第二阶段：扇出必须**真的扫**，不能只登记目标。

    1.5.1 初版只填 fanout_targets 不下场，实测接口数一点没变（8 → 8）。
    这里锁住"真的请求了子站"这个行为。
    """

    def test_fanout_actually_requests_subhosts(self) -> None:
        from unittest.mock import patch

        with _two_host_site() as (base, hits, subs):
            port = int(base.rsplit(":", 1)[1].rstrip("/"))
            with patch(
                "rotor_goddess.microfrontend.select_fanout_hosts",
                return_value=_local_fanout_targets(port, 2),
            ):
                report = Scanner(
                    Options(
                        max_pages=3, threads=3, timeout=5.0,
                        fanout=True, fanout_max_hosts=2, fanout_max_pages=3,
                        fanout_time_budget=60.0,
                    ),
                    {},
                    {},
                ).scan(base)
        self.assertTrue(report.fanout_targets, "没有选出扇出目标")
        self.assertTrue(report.fanout_results, "扇出没有执行（fanout_results 为空）")
        # 每台子站都应留下摘要
        self.assertEqual(len(report.fanout_results), len(report.fanout_targets))
        for item in report.fanout_results:
            self.assertIn("host", item)
            self.assertIn("pages", item)

    def test_subhosts_do_not_fanout_again(self) -> None:
        """子站必须关闭 fanout，否则会二级连锁跑飞。"""
        from unittest.mock import patch

        with _two_host_site() as (base, hits, subs):
            port = int(base.rsplit(":", 1)[1].rstrip("/"))
            with patch(
                "rotor_goddess.microfrontend.select_fanout_hosts",
                return_value=_local_fanout_targets(port, 2),
            ):
                report = Scanner(
                    Options(
                        max_pages=3, threads=3, timeout=5.0,
                        fanout=True, fanout_max_hosts=1, fanout_max_pages=2,
                        fanout_time_budget=60.0,
                    ),
                    {},
                    {},
                ).scan(base)
        for item in report.fanout_results:
            self.assertNotIn("fanout_targets", item)

    def test_fanout_budget_caps_hosts(self) -> None:
        from unittest.mock import patch

        with _two_host_site() as (base, hits, subs):
            port = int(base.rsplit(":", 1)[1].rstrip("/"))
            with patch(
                "rotor_goddess.microfrontend.select_fanout_hosts",
                return_value=_local_fanout_targets(port, 2),
            ):
                report = Scanner(
                    Options(
                        max_pages=3, threads=3, timeout=5.0,
                        fanout=True, fanout_max_hosts=1, fanout_max_pages=2,
                        fanout_time_budget=60.0,
                    ),
                    {},
                    {},
                ).scan(base)
        self.assertLessEqual(len(report.fanout_targets), 1)


class _TwoHostSite:
    """一台主站 + N 台子站，各自回应不同的接口集合，用于验证扇出真的抓到了东西。"""

    def __enter__(self):
        org = f"fh-{uuid4().hex[:8]}.com"
        self.org = org
        subs = [f"alpha.{org}", f"beta.{org}"]

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                host = (self.headers.get("Host") or "").split(":")[0]
                self.server.hits.append((host, self.path))  # type: ignore[attr-defined]
                if self.path == "/":
                    body = '<!DOCTYPE html><html><script src="/umi.js"></script></html>'
                    ctype = "text/html"
                elif self.path == "/umi.js":
                    body = config_table(org)
                    ctype = "application/javascript"
                elif host == org or host.startswith("127.0.0.1"):
                    body = "var a=1"
                    ctype = "application/javascript"
                else:
                    # 子站返回一个独有的接口线索
                    body = 'fetch("/api/v1/sub-' + host.split(".")[0] + '/x")'
                    ctype = "application/javascript"
                raw = body.encode()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.hits = []  # type: ignore[attr-defined]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.server.server_address[1]}/", self.server.hits, subs

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def _two_host_site():
    return _TwoHostSite()


def _local_fanout_targets(port: int, count: int = 2):
    """把扇出目标改成同一台本地服务器，避免测试去解析不可达的假域名而等 DNS 超时。"""
    from rotor_goddess.microfrontend import MicroFrontendEntry

    return [
        MicroFrontendEntry(
            app_key=f"app{index}",
            env="prd",
            host=f"127.0.0.1:{port}",
            url=f"http://127.0.0.1:{port}/",
        )
        for index in range(count)
    ]


class HtmlReportRenderTests(unittest.TestCase):
    """HTML 报告必须能渲染出所有新增板块。

    背景：v1.5.2 曾因 `fanout_result_section` 定义在使用之后而抛
    UnboundLocalError —— 443 个测试全过却没发现，因为**没有任何测试
    真的调用过 write_report()**。这个类补上那个盲区。
    """

    def test_html_renders_all_new_sections(self) -> None:
        import tempfile
        from pathlib import Path

        from rotor_goddess.microfrontend import extract_entries
        from rotor_goddess.models import ScanReport
        from rotor_goddess.reporting import write_report

        report = ScanReport(target="http://target.example/", started_utc="", tool_version="test")
        org = f"render-{uuid4().hex[:8]}.com"
        entries = extract_entries(config_table(org))
        from rotor_goddess.microfrontend import summarize

        report.micro_frontends = {**summarize(entries), "enabled": True, "target_host": f"main.{org}"}
        report.fanout_targets = [f"http://alpha.{org}/"]
        report.fanout_skipped = [f"beta.{org} (different organisation)"]
        report.fanout_results = [
            {"host": f"alpha.{org}", "url": f"http://alpha.{org}/", "pages": 3,
             "endpoints": 12, "javascript": 2, "findings": 1, "entry_status": "ok", "seconds": 4.5}
        ]
        report.javascript_urls = ["http://target.example/umi.js"]
        report.javascript_spa_fallback = ["http://target.example/chunk.js"]

        with tempfile.TemporaryDirectory() as tmp:
            json_path, html_path = write_report(report, Path(tmp))
            self.assertTrue(Path(json_path).exists())
            self.assertTrue(Path(html_path).exists())
            html = Path(html_path).read_text(encoding="utf-8")

        # 三个新板块都要出现
        self.assertIn("微前端入口", html)
        self.assertIn("扇出结果", html)
        self.assertIn("扇出子站扫描摘要", html)
        self.assertIn("SPA 回退 HTML", html)
        # 扇出摘要里的数字要真的渲染出来（子站主机名 + 接口数）
        self.assertIn(f"alpha.{org}", html)
        self.assertIn("<td>12</td>", html)

    def test_html_renders_with_no_fanout_data(self) -> None:
        """默认（不扇出）时也不能崩——这是最常见的路径。"""
        import tempfile
        from pathlib import Path

        from rotor_goddess.models import ScanReport
        from rotor_goddess.reporting import write_report

        report = ScanReport(target="http://empty.example/", started_utc="", tool_version="test")
        with tempfile.TemporaryDirectory() as tmp:
            json_path, html_path = write_report(report, Path(tmp))
            self.assertTrue(Path(html_path).exists())
            html = Path(html_path).read_text(encoding="utf-8")
        self.assertNotIn("扇出子站扫描摘要", html)  # 没数据就不渲染该板块
