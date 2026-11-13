from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .config import enabled, int_setting, load_headers, load_settings
from .models import Options
from .reporting import write_report
from .scanner import Scanner, run_wxapkg


LEGACY_FLAG = re.compile(r"--(cer|url|(?:time|proxy|sleep|scan)=.*?)(?=--|$)")


def parse_legacy_target(value: str) -> tuple[str, dict[str, object]]:
    first = value.find("--")
    if first < 0:
        return value, {}
    target = value[:first]
    options: dict[str, object] = {}
    for match in LEGACY_FLAG.finditer(value[first:]):
        item = match.group(1)
        if item == "cer":
            options["verify_tls"] = False
        elif item == "url":
            parts = urlsplit(target if "://" in target else "https://" + target)
            options["custom_base"] = f"{parts.scheme}://{parts.netloc}/"
        else:
            name, raw = item.split("=", 1)
            if name == "time":
                options["timeout"] = float(raw)
            elif name == "proxy":
                options["proxy"] = raw
            elif name == "sleep":
                options["sleep"] = float(raw)
            elif name == "scan":
                options["depth"] = int(raw)
    return target, options


def parser() -> argparse.ArgumentParser:
    package_root = Path(__file__).resolve().parent
    data_root = package_root / "data"
    result = argparse.ArgumentParser(
        prog="rotor-goddess",
        description="Rotor Goddess Linux URL and JavaScript reconnaissance tool",
    )
    result.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    result.add_argument("target", nargs="?", help="single target URL; legacy URL--cer--scan=3 syntax is accepted")
    result.add_argument("--batch", type=Path, help="text file containing one URL per line")
    result.add_argument("--wx", type=Path, metavar="WXAPKG", help="unpack a local .wxapkg file")
    result.add_argument("--wx-output", type=Path, help="optional wxapkg output directory")
    result.add_argument("--wx-binary", type=Path, default=package_root / "bin" / "wxapkg")
    result.add_argument("--cer", action="store_true", help="disable TLS certificate verification")
    result.add_argument("--time", dest="timeout", type=float, default=10.0, help="request timeout in seconds")
    result.add_argument("--proxy", help="HTTP(S) proxy, with or without scheme")
    result.add_argument("--sleep", type=float, default=0.0, help="delay before each request")
    result.add_argument("--scan", dest="depth", type=int, choices=range(1, 6), default=1, help="crawl depth, 1-5")
    result.add_argument("--url-base", dest="custom_base", help="custom base URL for relative paths")
    result.add_argument("--threads", type=int, help="worker count")
    result.add_argument("--max-pages", type=int, default=300)
    result.add_argument("--max-scripts", type=int, default=300)
    result.add_argument("--script-depth", type=int, choices=range(0, 7), default=3)
    result.add_argument("--allow-external", action="store_true", help="permit crawling hosts other than the input host")
    result.add_argument("--active", action="store_true", help="enable SQL error probes")
    result.add_argument("--dynamic", action="store_true", help="enable Playwright network collection")
    result.add_argument("--ai", action="store_true", help="enable optional ZhipuAI review for JavaScript")
    result.add_argument(
        "--discover",
        action="store_true",
        help="enable bounded path discovery and candidate validation",
    )
    result.add_argument("--discover-max-candidates", type=int, default=300)
    result.add_argument("--discover-max-probes", type=int, default=150)
    result.add_argument(
        "--script-time-budget",
        type=float,
        default=180.0,
        help="seconds allowed for the JS-asset phase; on expiry the scan continues with what it has",
    )
    result.add_argument(
        "--probe-post",
        action="store_true",
        help="allow empty-body POST probes for POST-only APIs (default: never send non-idempotent requests)",
    )
    result.add_argument(
        "--fanout",
        action="store_true",
        help=(
            "treat same-organisation micro-frontend entries found in JS as extra scan seeds "
            "(default: record them as evidence only, never request them)"
        ),
    )
    result.add_argument(
        "--fanout-max-hosts",
        type=int,
        default=8,
        help="cap on how many micro-frontend hosts to fan out to (independent per-host budget)",
    )
    result.add_argument(
        "--fanout-max-pages",
        type=int,
        default=40,
        help="pages allowed per fanned-out host (independent of --max-pages)",
    )
    result.add_argument(
        "--fanout-time-budget",
        type=float,
        default=300.0,
        help="total seconds allowed for the fan-out phase across all sub-hosts",
    )
    result.add_argument("--settings", type=Path, default=data_root / "settings.txt")
    result.add_argument("--headers", type=Path, default=data_root / "headers.txt")
    result.add_argument("--output", type=Path, default=Path("RotorGoddess-output"))
    return result


def targets_from_args(args: argparse.Namespace) -> list[tuple[str, dict[str, object]]]:
    values: list[str] = []
    if args.target:
        values.append(args.target)
    if args.batch:
        values.extend(
            line.strip()
            for line in args.batch.read_text(encoding="utf-8-sig", errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
    return [parse_legacy_target(value) for value in values]


def _print_error_summary(errors: list[str], verify_tls: bool) -> None:
    if not errors:
        return
    print(f"[!] 请求错误: {len(errors)}")
    shown: set[str] = set()
    for item in errors:
        if item in shown:
            continue
        shown.add(item)
        print(f"    - {item}")
        if len(shown) >= 3:
            break
    if verify_tls and any(
        token in item
        for item in errors
        for token in (
            "CERTIFICATE_VERIFY_FAILED",
            "certificate verify failed",
            "SSLCertVerificationError",
            "SEC_ERROR_UNKNOWN_ISSUER",
        )
    ):
        print("    - 建议: 目标证书不受信任，可重试 --cer 跳过 TLS 校验")


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.wx:
        result = run_wxapkg(args.wx_binary, args.wx, args.wx_output)
        if result.stdout:
            print(result.stdout, end="")
        if result.stderr:
            print(result.stderr, file=sys.stderr, end="")
        return result.returncode

    targets = targets_from_args(args)
    if not targets:
        parser().error("请提供 target、--batch 或 --wx")
    settings = load_settings(args.settings)
    headers = load_headers(args.headers)
    default_threads = int_setting(settings, "线程数", 10)
    exit_code = 0
    for target, legacy in targets:
        options = Options(
            timeout=max(0.1, float(legacy.get("timeout", args.timeout))),
            verify_tls=bool(legacy.get("verify_tls", not args.cer)),
            proxy=str(legacy.get("proxy", args.proxy)) if legacy.get("proxy", args.proxy) else None,
            sleep=max(0.0, float(legacy.get("sleep", args.sleep))),
            depth=int(legacy.get("depth", args.depth)),
            threads=max(1, args.threads or default_threads),
            max_pages=max(1, args.max_pages),
            max_scripts=max(1, args.max_scripts),
            script_depth=max(0, args.script_depth),
            script_time_budget=max(5.0, float(args.script_time_budget)),
            allow_external=args.allow_external,
            active=args.active,
            dynamic=args.dynamic or enabled(settings, "动态扫描"),
            ai=args.ai,
            discover=args.discover,
            discovery_max_candidates=max(1, args.discover_max_candidates),
            discovery_max_probes=max(1, args.discover_max_probes),
            probe_post=bool(args.probe_post),
            custom_base=str(legacy.get("custom_base", args.custom_base)) if legacy.get("custom_base", args.custom_base) else None,
            fanout=bool(args.fanout),
            fanout_max_hosts=max(0, int(args.fanout_max_hosts)),
            fanout_max_pages=max(1, int(args.fanout_max_pages)),
            fanout_time_budget=max(10.0, float(args.fanout_time_budget)),
        )
        print(f"[*] 扫描目标: {target} depth={options.depth} threads={options.threads}")
        try:
            report = Scanner(options, headers, settings).scan(target)
            json_path, html_path = write_report(report, args.output)
            print(
                f"[+] 完成: 页面={len(report.pages)} URL={len(report.discovered_urls)} "
                f"JS={len(report.javascript_urls)} 接口={len(report.endpoints)} "
                f"候选={len(report.discovery_candidates)} 发现={len(report.findings)}"
            )
            print(f"[+] JSON: {json_path}")
            print(f"[+] HTML: {html_path}")
            _print_error_summary(report.errors, options.verify_tls)
        except Exception as exc:
            exit_code = 1
            print(f"[-] {target}: {type(exc).__name__}: {exc}", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
