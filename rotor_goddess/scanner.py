from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

import requests
import urllib3
from urllib3.exceptions import InsecureRequestWarning

from .config import enabled
from .discovery import (
    DEFAULT_PROBE_PRIORITY,
    PROBE_KIND_FALLBACK_LIMITS,
    PROBE_KIND_PRIORITY,
    SENSITIVE_PATHS,
    expand_path_variants,
    external_api_links,
    extract_path_evidence,
    fetch_robots_paths,
    fetch_sitemap_paths,
    generate_discovery_candidates,
    normalize_fragment,
)
from .extractors import (
    extract_from_html,
    extract_from_script,
    extract_javascript_references,
    extract_source_map_sources,
    is_javascript,
    normalize_url, is_vendor_source,
)
from .models import (
    DiscoveryCandidate,
    DynamicObservation,
    DynamicSnapshot,
    EndpointEvidence,
    Finding,
    Options,
    PageResult,
    PathEvidence,
    RuntimeRoute,
    ScanReport,
)
from .threats import detect_waf, fingerprint, match_threats


MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_PROBE_BYTES = 128 * 1024
MAX_REQUEST_RETRIES = 2
MAX_DYNAMIC_SCRIPT_BYTES = 8 * 1024 * 1024
RETRYABLE_STATUSES = {429, 500, 502, 503, 504}
CACHE_BUSTER_RE = re.compile(r"(?i)[?&](?:s_cache|_t|v|timestamp|ver|rand|rnd|t|nocache|_)=\d+")
# RG-BUG-009：后抓页面（发现阶段之后才抓的那批）里新出现的接口，单独给一个小预算补测。
# 值刻意小：这一轮是查漏，不是第二轮全量扫描。
LATE_DISCOVERY_MAX_CANDIDATES = 120
LATE_DISCOVERY_MAX_PROBES = 40
NOISE_EXT = (
    ".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".swf", ".mp4", ".webm", ".mp3",
)
NOISE_PREFIX = ("/static/", "/dist/", "/assets/", "/public/", "/build/")

VUE_ROUTE_SNAPSHOT_SCRIPT = r"""
() => {
  const routers = [];
  const seenRouters = new Set();
  const nodes = [document.documentElement, ...document.querySelectorAll('*')].slice(0, 5000);
  for (const node of nodes) {
    const candidates = [];
    const app = node && node.__vue_app__;
    const vue = node && node.__vue__;
    if (app && app.config && app.config.globalProperties) {
      candidates.push(app.config.globalProperties.$router);
    }
    if (vue) {
      candidates.push(vue.$router);
      candidates.push(vue.$root && vue.$root.$options && vue.$root.$options.router);
    }
    for (const router of candidates) {
      if (router && !seenRouters.has(router)) {
        seenRouters.add(router);
        routers.push(router);
      }
    }
  }

  const output = [];
  const seen = new Set();
  const joinPath = (parent, child) => {
    if (!child) return parent || '/';
    if (/^(?:https?:)?\/\//i.test(child) || child.startsWith('/')) return child;
    return `${(parent || '').replace(/\/$/, '')}/${child}`.replace(/\/{2,}/g, '/');
  };
  const add = (rawPath, framework, mode, parent = '', base = '/') => {
    if (typeof rawPath !== 'string' || !rawPath.trim()) return;
    const path = joinPath(parent, rawPath.trim());
    if (/^(?:javascript|data|vbscript):/i.test(path)) return;
    const key = `${framework}|${mode}|${path}`;
    if (seen.has(key)) return;
    seen.add(key);
    let url = '';
    try {
      if (/^https?:\/\//i.test(path)) {
        url = path;
      } else if (mode === 'hash') {
        url = `${location.href.split('#')[0]}#${path.startsWith('/') ? path : `/${path}`}`;
      } else {
        const basePath = `/${String(base || '/').replace(/^\/+|\/+$/g, '')}`.replace(/\/{2,}/g, '/');
        const routePath = path.startsWith('/') ? path : `/${path}`;
        const fullPath = basePath !== '/' && !routePath.startsWith(`${basePath}/`)
          ? `${basePath}${routePath}`
          : routePath;
        url = new URL(fullPath, location.origin).href;
      }
    } catch (_) {
      return;
    }
    output.push({path, url, framework, mode});
  };
  const walk = (records, framework, mode, parent = '', base = '/') => {
    if (!Array.isArray(records)) return;
    for (const record of records) {
      if (!record || typeof record !== 'object') continue;
      const rawPath = typeof record.path === 'string' ? record.path : '';
      add(rawPath, framework, mode, parent, base);
      const aliases = Array.isArray(record.alias) ? record.alias : [record.alias];
      for (const alias of aliases) add(alias, framework, mode, parent, base);
      const redirect = typeof record.redirect === 'string'
        ? record.redirect
        : record.redirect && record.redirect.path;
      add(redirect, framework, mode, parent, base);
      walk(record.children, framework, mode, joinPath(parent, rawPath), base);
    }
  };

  for (const router of routers) {
    const framework = typeof router.getRoutes === 'function' ? 'vue-router' : 'vue-router-legacy';
    const history = router.options && router.options.history;
    const mode = location.hash || (history && String(history.base || '').includes('#')) ? 'hash' : 'history';
    const base = (history && history.base) || (router.options && router.options.base) || '/';
    let records = [];
    try {
      records = typeof router.getRoutes === 'function'
        ? router.getRoutes()
        : router.options && router.options.routes;
    } catch (_) {
      records = [];
    }
    walk(records, framework, mode, '', base);
  }
  return output;
}
"""


@dataclass(frozen=True, slots=True)
class ScriptAsset:
    url: str
    source_url: str
    depth: int
    discovery_kind: str


@dataclass(frozen=True, slots=True)
class ProbeResult:
    status: int | None = None
    final_url: str = ""
    length: int = 0
    content_type: str = ""
    digest: str = ""
    normalized_digest: str = ""
    marker_digest: str = ""
    title: str = ""
    is_html: bool = False
    error: str = ""
    attempts: int = 0
    redirect: str = ""
    redirected: bool = False


def _strip_cache_buster(url: str) -> str:
    url = CACHE_BUSTER_RE.sub("", url)
    if "&" in url and "?" not in url:
        url = url.replace("&", "?", 1)
    return url.rstrip("?&;")


def _redirect_identity(location: str) -> str:
    """Normalize a Location header into a comparable path+query signature."""
    parts = urlsplit(location.strip())
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return f"{path}?{parts.query}".lower() if parts.query else path.lower()


def _url_identity(url: str) -> str:
    """Return a request-equivalent key without changing the reported URL."""
    parts = urlsplit(_strip_cache_buster(url))
    path = quote(
        unquote(parts.path or "/"),
        safe="/:@!$&'()*+,;=-._~",
    )
    query = urlencode(parse_qsl(parts.query, keep_blank_values=True), doseq=True)
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, query, ""))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Scanner:
    def __init__(self, options: Options, headers: dict[str, str], settings: dict[str, str]) -> None:
        self.options = options
        self.headers = headers
        self.settings = settings
        self._local = threading.local()
        self._inline_script_urls: set[str] = set()
        self._filtered_statuses = self._numeric_filter("状态码过滤")
        self._filtered_lengths = self._numeric_filter("长度过滤")
        self._forbidden_suffixes = [
            item.strip().lower() for item in settings.get("禁止扫描", "").split("|") if item.strip()
        ]
        # 统一响应指纹去重: {(origin, normalized_digest): [candidate, ...]}
        # 同一 host 下 >=3 个不同路径返回相同响应体 → 判定为统一响应（壳页/fallback）
        self._uniform_seen: dict[tuple[str, str], list[DiscoveryCandidate]] = {}
        self._uniform_lock = threading.Lock()
        # RG-HTTP-008：请求可观测性（尝试次数 / 连接重置比例）
        self._stats_lock = threading.Lock()
        self._stats: dict[str, int] = dict.fromkeys(self.STAT_KEYS, 0)

    STAT_KEYS = (
        "requests", "retries", "transport_errors", "connection_resets",
        "redirect_loops", "redirect_unreachable",
    )

    def _reset_stats(self) -> None:
        with self._stats_lock:
            self._stats = dict.fromkeys(self.STAT_KEYS, 0)

    def _stat(self, name: str, amount: int = 1) -> None:
        with self._stats_lock:
            self._stats[name] = self._stats.get(name, 0) + amount

    def _adaptive_workers(self, base: int) -> int:
        """RG-HTTP-008②：连接重置比例升高时自动降低并发，避免把目标打崩。"""
        base = max(1, base)
        with self._stats_lock:
            requests = self._stats.get("requests", 0)
            resets = self._stats.get("connection_resets", 0)
        if requests < 20 or not resets:
            return min(base, 20)
        ratio = resets / requests
        if ratio >= 0.25:
            return max(1, min(20, base // 3))
        if ratio >= 0.10:
            return max(1, min(20, base // 2))
        return min(base, 20)

    @staticmethod
    def _decode_body(raw: bytes, response: requests.Response) -> str:
        if not raw:
            return ""
        content_type = response.headers.get("content-type", "")
        explicit = re.search(r"charset\s*=\s*[\"']?([^;\s\"']+)", content_type, re.IGNORECASE)
        meta = re.search(
            rb"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)",
            raw[:8192],
            re.IGNORECASE,
        )
        encodings: list[str] = []
        if raw.startswith(b"\xef\xbb\xbf"):
            encodings.append("utf-8-sig")
        try:
            raw.decode("utf-8")
            encodings.append("utf-8")
        except UnicodeDecodeError:
            pass
        if explicit:
            encodings.append(explicit.group(1))
        if meta:
            encodings.append(meta.group(1).decode("ascii", errors="ignore"))
        if response.encoding:
            encodings.append(response.encoding)
        seen: set[str] = set()
        for encoding in encodings:
            key = encoding.lower()
            if not key or key in seen:
                continue
            seen.add(key)
            try:
                return raw.decode(encoding)
            except (LookupError, UnicodeDecodeError):
                continue
        return raw.decode("utf-8", errors="replace")

    @staticmethod
    def _probe_signatures(text: str, content_type: str) -> tuple[str, str, str, bool]:
        is_html = "html" in content_type.lower() or "<html" in text[:2000].lower()
        normalized = re.sub(r"rotor-not-found-[0-9a-f]+", "ROTORTOKEN", text, flags=re.IGNORECASE)
        normalized = re.sub(
            r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b|\b[0-9a-f]{24,}\b|\b\d{10,}\b",
            "DYNAMIC",
            normalized,
            flags=re.IGNORECASE,
        )
        normalized = re.sub(r"\s+", " ", normalized).strip()
        normalized_digest = hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()
        if not is_html:
            return normalized_digest, "", "", False
        title, _ = extract_from_html(text, "https://baseline.invalid/")
        markers = re.findall(
            r"<(?:script|link)\b[^>]*(?:src|href)\s*=\s*[\"']([^\"']+)[\"']",
            text,
            flags=re.IGNORECASE,
        )
        marker_digest = hashlib.sha256("\n".join(sorted(markers)).encode()).hexdigest()
        return normalized_digest, marker_digest, title, True

    def _numeric_filter(self, key: str) -> set[int]:
        values: set[int] = set()
        for item in re.split(r"[|,\s]+", self.settings.get(key, "")):
            try:
                values.add(int(item))
            except ValueError:
                continue
        return values

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            if not self.options.verify_tls:
                urllib3.disable_warnings(InsecureRequestWarning)
            session = requests.Session()
            session.headers.update(self.headers)
            if self.options.proxy:
                proxy = self.options.proxy
                if "://" not in proxy:
                    proxy = "http://" + proxy
                session.proxies.update({"http": proxy, "https": proxy})
            self._local.session = session
        return session

    def _request_get(
        self,
        url: str,
        allow_redirects: bool = True,
        method: str = "GET",
    ) -> tuple[requests.Response | None, str, int]:
        """Perform a bounded retry sequence; returns (response, error, attempts).

        `method="POST"` 只在显式开启 --probe-post 时使用：空 body、单次、不落盘响应体，
        用于确认"业务接口全是 POST"的 SPA 是否真的存在该接口（RG-BUG-004）。
        """
        last_error = ""
        attempts = 0
        for attempt in range(MAX_REQUEST_RETRIES + 1):
            attempts += 1
            self._stat("requests")
            if attempt:
                self._stat("retries")
            try:
                if method == "POST":
                    response = self._session().post(
                        url,
                        json={},
                        timeout=self.options.timeout,
                        verify=self.options.verify_tls,
                        allow_redirects=allow_redirects,
                        stream=True,
                    )
                else:
                    response = self._session().get(
                        url,
                        timeout=self.options.timeout,
                        verify=self.options.verify_tls,
                        allow_redirects=allow_redirects,
                        stream=True,
                    )
                if response.status_code in RETRYABLE_STATUSES and attempt < MAX_REQUEST_RETRIES:
                    response.close()
                    time.sleep(0.25 * (2**attempt))
                    continue
                return response, "", attempts
            except requests.TooManyRedirects as exc:
                # RG-DISC-004：重定向循环时改用 no-follow 重取，保留 3xx + Location 作为证据，
                # 不再让整个变体族因基线失败被静默跳过。
                self._stat("redirect_loops")
                if allow_redirects:
                    response, error, nested_attempts = self._request_get(
                        url, allow_redirects=False, method=method
                    )
                    return response, error, attempts + nested_attempts
                last_error = f"{type(exc).__name__}: {exc}"
                break
            except requests.RequestException as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                self._stat("transport_errors")
                lowered = last_error.lower()
                if "reset" in lowered or "econnreset" in lowered or "connection aborted" in lowered:
                    self._stat("connection_resets")
                if attempt >= MAX_REQUEST_RETRIES:
                    # RG-BUG-008：跟着重定向跳到不可达目标（例：301 → http://host:1080/x）
                    # 时会连接失败。这时不能再把整个请求当传输错误丢掉——**3xx 本身就是
                    # 「该路径存在」的证据**，Location 还常常泄露真实端口。用 no-follow
                    # 单次重取，把 3xx + Location 留下（与 RG-DISC-004 同思路）。
                    if allow_redirects:
                        salvaged, salvaged_error, salvaged_attempts = self._request_no_follow(
                            url
                        )
                        if salvaged is not None:
                            self._stat("redirect_unreachable")
                            return salvaged, "", attempts + salvaged_attempts
                        if salvaged_error:
                            last_error = f"{last_error} | no-follow: {salvaged_error}"
                    break
                time.sleep(0.25 * (2**attempt))
        return None, last_error, attempts

    def _request_no_follow(self, url: str) -> tuple[requests.Response | None, str, int]:
        """单次不跟随重定向的 GET，仅用于从「重定向目标不可达」里抢救 3xx 证据。

        刻意不走 `_request_get` 的重试链：那会为同一个坏跳转再烧 3 次请求。
        """
        self._stat("requests")
        try:
            response = self._session().get(
                url,
                timeout=self.options.timeout,
                verify=self.options.verify_tls,
                allow_redirects=False,
                stream=True,
            )
        except requests.RequestException as exc:
            self._stat("transport_errors")
            return None, f"{type(exc).__name__}: {exc}", 1
        if not response.is_redirect:
            # 不是重定向，说明问题不在跳转上，交回调用方按原错误处理
            response.close()
            return None, "", 1
        return response, "", 1

    def _fetch(self, url: str) -> tuple[PageResult, str]:
        if self.options.sleep:
            time.sleep(self.options.sleep)
        for attempt in range(MAX_REQUEST_RETRIES + 1):
            page, body = self._fetch_once(url)
            if not page.error or attempt >= MAX_REQUEST_RETRIES:
                return page, body
            time.sleep(0.25 * (2**attempt))
        return page, body

    def _fetch_once(self, url: str) -> tuple[PageResult, str]:
        page = PageResult(url=url)
        response, request_error, attempts = self._request_get(url)
        page.attempts = attempts
        if request_error:
            page.error = request_error
            return page, ""
        assert response is not None
        try:
            with response:
                page.status = response.status_code
                page.final_url = response.url
                page.content_type = response.headers.get("content-type", "")
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_content(64 * 1024):
                    if not chunk:
                        continue
                    remaining = MAX_RESPONSE_BYTES - size
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    size += min(len(chunk), remaining)
                raw = b"".join(chunks)
                try:
                    page.length = int(response.headers.get("content-length") or len(raw))
                except ValueError:
                    page.length = len(raw)
                text = self._decode_body(raw, response)
                page.findings.extend(match_threats(response.url, text))
                page.fingerprints.extend(fingerprint(dict(response.headers), text))
                waf_hits = detect_waf(dict(response.headers), text)
                if waf_hits:
                    page.waf.extend(waf_hits)
                    page.findings.append(
                        Finding(
                            "waf_detected",
                            "info",
                            response.url,
                            ", ".join(waf_hits),
                            "响应含 WAF/防护设备指纹：拦截页不等于目标无内容",
                        )
                    )
                extraction_base = self.options.custom_base or response.url
                if urlsplit(response.url).path.lower().endswith(".map"):
                    map_sources = extract_source_map_sources(text)
                    for source in map_sources:
                        urls, endpoints, parameters = extract_from_script(source, extraction_base)
                        page.links.extend(sorted(urls))
                        page.endpoints.extend(sorted(endpoints))
                        page.parameters.extend(sorted(parameters))
                        page.javascript.extend(sorted(extract_javascript_references(source, extraction_base)))
                        if self.options.discover:
                            page.path_evidence.extend(extract_path_evidence(source, response.url))
                elif (
                    "html" in page.content_type.lower()
                    or ("javascript" not in page.content_type.lower() and "<html" in text[:1000].lower())
                ):
                    title, links = extract_from_html(text, extraction_base)
                    page.title = title
                    page.links.extend(sorted(links))
                    page.javascript.extend(sorted(link for link in links if is_javascript(link)))
                    page.javascript.extend(sorted(extract_javascript_references(text, extraction_base)))
                    urls, endpoints, parameters = extract_from_script(text, extraction_base)
                    page.links.extend(sorted(urls - set(page.links)))
                    page.endpoints.extend(sorted(endpoints))
                    page.parameters.extend(sorted(parameters))
                    if self.options.discover:
                        page.path_evidence.extend(extract_path_evidence(text, response.url))
                elif is_javascript(response.url, page.content_type):
                    urls, endpoints, parameters = extract_from_script(text, extraction_base)
                    page.links.extend(sorted(urls))
                    page.endpoints.extend(sorted(endpoints))
                    page.parameters.extend(sorted(parameters))
                    page.javascript.extend(sorted(extract_javascript_references(text, extraction_base)))
                    page.external_api_links.extend(
                        external_api_links(text, response.url, extraction_base)
                    )
                    if self.options.discover:
                        page.path_evidence.extend(extract_path_evidence(text, response.url))
                    if self.options.ai:
                        page.findings.append(self._ai_audit(response.url, text))
                return page, text
        except requests.RequestException as exc:
            page.error = f"{type(exc).__name__}: {exc}"
            return page, ""

    @staticmethod
    def _is_html_page(page: PageResult) -> bool:
        content_type = page.content_type.lower()
        return "html" in content_type or (
            "javascript" not in content_type and bool(page.title or page.links or page.javascript)
        )

    @classmethod
    def _entry_signal_score(cls, page: PageResult) -> int:
        score = 0
        if cls._is_html_page(page):
            score += 8
        if page.status and 200 <= page.status < 400:
            score += 4
        if page.title:
            score += 2
        score += min(len(page.links), 3)
        score += min(len(page.javascript) * 4, 8)
        score += min(len(page.endpoints) * 4, 8)
        if page.status == 404:
            score -= 3
        return score

    def _should_attempt_entry_recovery(self, target: str, report: ScanReport) -> bool:
        if report.runtime_evidence or report.runtime_routes or report.javascript_urls or report.endpoints:
            return False
        path = urlsplit(target).path or "/"
        if path == "/":
            return False
        pages = [page for page in report.pages if page.status is not None]
        if not pages:
            return False
        return any(
            self._is_html_page(page)
            and not page.javascript
            and not page.endpoints
            and len(page.links) <= 4
            for page in pages
        )

    @staticmethod
    def _entry_recovery_candidates(target: str) -> list[str]:
        parts = urlsplit(target)
        segments = [segment for segment in parts.path.split("/") if segment]
        candidates: list[str] = []
        seen: set[str] = set()

        def add(path: str) -> None:
            normalized = normalize_url(urlunsplit((parts.scheme, parts.netloc, path, "", "")))
            if normalized and normalized not in seen and normalized != target:
                seen.add(normalized)
                candidates.append(normalized)

        if len(segments) > 1:
            add("/" + "/".join(segments[:-1]) + "/")
        add("/")
        return candidates

    def _recover_entry_pages(
        self,
        target: str,
        root_host: str,
        report: ScanReport,
        queued: set[str],
        visited: set[str],
        content_hashes: set[str],
    ) -> list[str]:
        if not self._should_attempt_entry_recovery(target, report):
            return []
        baseline = max((self._entry_signal_score(page) for page in report.pages), default=0)
        recovered: list[str] = []
        print("[*] 入口恢复: 初始入口缺少脚本/接口证据，尝试父级或根路径")
        for candidate in self._entry_recovery_candidates(target):
            if candidate in queued or candidate in visited or not self._in_scope(candidate, root_host):
                continue
            visited.add(candidate)
            page, body = self._fetch(candidate)
            if page.error:
                report.errors.append(f"{page.url}: {page.error}")
                continue
            if page.status in self._filtered_statuses or page.length in self._filtered_lengths:
                continue
            if enabled(self.settings, "重复页面过滤") and body:
                marker = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
                if marker in content_hashes:
                    continue
                content_hashes.add(marker)
            score = self._entry_signal_score(page)
            if score <= baseline:
                continue
            page.observed_by = sorted(set(page.observed_by) | {"entry-recovery"})
            self._record_page(report, page)
            if page.status != 404:
                report.findings.extend(page.findings)
                report.endpoints.extend(page.endpoints)
                report.javascript_urls.extend(page.javascript)
            recovered.append(candidate)
            baseline = score
        return recovered

    def _ai_audit(self, url: str, script: str) -> Finding:
        api_key = os.environ.get("ZHIPUAI_API_KEY", "")
        if not api_key:
            return Finding("ai_audit", "info", url, "skipped", "未设置 ZHIPUAI_API_KEY，已跳过 AI 审计")
        try:
            from zhipuai import ZhipuAI
        except ImportError:
            return Finding("ai_audit", "info", url, "skipped", "未安装 zhipuai 可选依赖")
        prompt = (
            "请审计以下 JavaScript，简要说明功能，并列出敏感信息、接口、参数和潜在安全问题。"
            "只依据给出的代码，不要猜测。\n\n" + script[:120_000]
        )
        try:
            client = ZhipuAI(api_key=api_key)
            response = client.chat.completions.create(
                model=os.environ.get("ZHIPUAI_MODEL", "glm-4-plus"),
                messages=[{"role": "user", "content": prompt}],
            )
            content = str(response.choices[0].message.content)
            return Finding("ai_audit", "info", url, content[:1000], "智谱 AI JavaScript 审计")
        except Exception as exc:
            return Finding("ai_audit", "info", url, type(exc).__name__, f"AI 审计失败: {exc}")

    def _in_scope(self, candidate: str, root_host: str) -> bool:
        try:
            host = (urlsplit(candidate).hostname or "").lower()
        except ValueError:
            return False
        if not host:
            return False
        if any(host.endswith(suffix) for suffix in self._forbidden_suffixes):
            return False
        if self.options.allow_external or enabled(self.settings, "外站抓取"):
            return True
        return host == root_host

    def _active_sql_probe(self, page: PageResult) -> list[Finding]:
        if not self.options.active or not page.final_url:
            return []
        parts = urlsplit(page.final_url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if not params:
            return []
        mutated = [(name, value + "'") for name, value in params]
        probe = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(mutated), ""))
        result, _ = self._fetch(probe)
        findings = [finding for finding in result.findings if finding.kind == "sql_error"]
        for finding in findings:
            finding.detail = "主动单引号探测触发数据库错误特征"
        return findings

    def _probe_value(self, url: str) -> ProbeResult:
        return self._probe_value_with_method(url, "GET")

    def _probe_value_with_method(self, url: str, method: str) -> ProbeResult:
        for attempt in range(MAX_REQUEST_RETRIES + 1):
            result = self._probe_value_once(url, method)
            if not result.error or attempt >= MAX_REQUEST_RETRIES:
                return result
            time.sleep(0.25 * (2**attempt))
        return result

    def _probe_value_once(self, url: str, method: str = "GET") -> ProbeResult:
        response, request_error, attempts = self._request_get(url, method=method)
        if request_error:
            return ProbeResult(error=request_error, attempts=attempts)
        assert response is not None
        try:
            with response:
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_content(32 * 1024):
                    if not chunk:
                        continue
                    remaining = MAX_PROBE_BYTES - size
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    size += min(len(chunk), remaining)
                raw = b"".join(chunks)
                digest = hashlib.sha256(raw).hexdigest()
                content_type = response.headers.get("content-type", "")
                text = self._decode_body(raw, response)
                normalized_digest, marker_digest, title, is_html = self._probe_signatures(
                    text,
                    content_type,
                )
                redirect = ""
                if 300 <= response.status_code < 400:
                    redirect = response.headers.get("location", "") or ""
                return ProbeResult(
                    status=response.status_code,
                    final_url=response.url,
                    length=len(raw),
                    content_type=content_type,
                    digest=digest,
                    normalized_digest=normalized_digest,
                    marker_digest=marker_digest,
                    title=title,
                    is_html=is_html,
                    attempts=attempts,
                    redirect=redirect,
                    redirected=bool(redirect),
                )
        except requests.RequestException as exc:
            return ProbeResult(error=f"{type(exc).__name__}: {exc}", attempts=attempts)

    @staticmethod
    def _matches_not_found(candidate: ProbeResult, baseline: ProbeResult) -> bool:
        if baseline.error or candidate.status != baseline.status:
            return False
        if getattr(candidate, "redirected", False) or getattr(baseline, "redirected", False):
            # RG-DISC-004：重定向循环场景按 Location 签名比较，而不是直接判"基线不可用"
            if getattr(candidate, "redirected", False) and getattr(baseline, "redirected", False):
                return _redirect_identity(candidate.redirect) == _redirect_identity(baseline.redirect)
            return False
        if candidate.digest and candidate.digest == baseline.digest:
            return True
        if candidate.normalized_digest and candidate.normalized_digest == baseline.normalized_digest:
            return True
        # 随机内容壳页签名（ekp anonym.jsp 等：固定标题+长度微波动+随机 token）
        # not-found 基线 URL 是随机路径，真实接口与它同类型/同标题/长度±2% ≈ 同一壳页
        if (
            candidate.is_html
            and baseline.is_html
            and candidate.content_type == baseline.content_type
            and candidate.title
            and candidate.title == baseline.title
        ):
            tolerance = max(256, int(max(candidate.length, baseline.length) * 0.02))
            if abs(candidate.length - baseline.length) <= tolerance:
                return True
        return False

    @staticmethod
    def _baseline_scope(candidate_url: str, target_url: str) -> str:
        candidate = urlsplit(candidate_url)
        target = urlsplit(target_url)
        candidate_segments = [item for item in candidate.path.split("/") if item]
        target_segments = [item for item in target.path.split("/") if item]
        if target_segments and candidate_segments[: len(target_segments)] == target_segments:
            path = "/" + "/".join(target_segments)
        elif candidate_segments:
            path = "/" + candidate_segments[0]
        else:
            path = ""
        return urlunsplit((candidate.scheme, candidate.netloc, path, "", ""))

    @staticmethod
    def _not_found_url(scope: str) -> str:
        return scope.rstrip("/") + f"/.rotor-not-found-{uuid.uuid4().hex}"

    # 证据来源不确定的候选类型：路径是工具自己组合出来的，404 不能证明接口不存在
    UNCERTAIN_KINDS = frozenset(
        {
            "client_base_endpoint",
            "client_base_namespace_endpoint",
            "contextual_endpoint",
            "declared_mount_endpoint",
            "inferred_api_prefix",
        }
    )

    def _probe_candidate(
        self,
        candidate: DiscoveryCandidate,
        baseline: ProbeResult,
    ) -> DiscoveryCandidate:
        method = "GET"
        if candidate.method and candidate.method not in {"GET", "HEAD"}:
            # RG-BUG-004：默认仍不代发非幂等方法；显式 --probe-post 时用空 body 探测，
            # 否则"业务接口全是 POST"的站点永远无法确认任何接口。
            if not (self.options.probe_post and candidate.method == "POST"):
                candidate.error = f"not probed: non-idempotent method {candidate.method}"
                return candidate
            method = "POST"
        if method == "POST":
            result = self._probe_value_with_method(candidate.url, "POST")
        else:
            result = self._probe_value(candidate.url)
        candidate.probed = True
        candidate.attempts = getattr(result, "attempts", 0)
        candidate.status = result.status
        candidate.final_url = result.final_url
        candidate.length = result.length
        candidate.content_type = result.content_type
        candidate.error = result.error
        candidate.redirect = getattr(result, "redirect", "")
        if method == "POST":
            candidate.error = candidate.error or ""
        # RG-DISC-009：探测失败必须写明原因，不能留空
        if result.error:
            return candidate
        if result.status is None:
            candidate.error = "no response status"
            return candidate
        if result.status in {404, 410}:
            # RG-BUG-005：只有"运行时确认过的完整路径"上的 404 才能断言不存在。
            # 组合/推断出来的路径上，404 说明不了任何问题——必须标成不确定，
            # 否则报告会用一个假阴性主动劝退人工复核。
            if candidate.candidate_kind in self.UNCERTAIN_KINDS or not candidate.method:
                candidate.inconclusive = True
                candidate.error = (
                    f"http {result.status} (inconclusive: "
                    f"{candidate.candidate_kind}, path/method not runtime-confirmed)"
                )
                return candidate
            candidate.error = f"http {result.status} (not found)"
            return candidate
        if result.status >= 500:
            candidate.error = f"http {result.status} (server error)"
            return candidate
        # 403/401/429 是"被拒/需授权/被限速"，不是接口可用性确认（设计禁令）
        if result.status in {401, 403, 407}:
            candidate.error = f"http {result.status} (access denied, not confirmed)"
            return candidate
        if result.status == 429:
            candidate.error = "http 429 (rate limited, not confirmed)"
            return candidate
        if result.status == 405:
            candidate.error = "http 405 (method not allowed)"
            return candidate
        if getattr(result, "redirected", False):
            # 重定向本身不能作为接口有效性的确认（ARCHITECTURE 设计禁令）
            candidate.error = (
                f"redirect-only: {result.status} -> {result.redirect or '-'} "
                "（未验证，需人工确认目标路径）"
            )
            return candidate
        if self._matches_not_found(result, baseline):
            candidate.error = "matches not-found baseline"
            return candidate
        if (
            candidate.candidate_kind
            in {
                "linked_api",
                "app_mounted_api",
                "contextual_endpoint",
                "declared_mount_endpoint",
                "client_base_endpoint",
                "client_base_namespace_endpoint",
            }
            and result.is_html
        ):
            candidate.error = "unexpected HTML for composed API"
            return candidate
        candidate.accepted = True
        # 统一响应检测：不同路径返回同一响应体 >=3 次 → 壳页/fallback，撤销 accepted。
        # 只对 GET/HEAD 生效：空 body 的 POST 对任何接口都是**非法请求**，
        # 各接口回同一句"参数无效"是正常的，不能当成壳页否定掉（RG-BUG-004 实测）。
        if (
            method in {"GET", "HEAD"}
            and result.status == 200
            and (result.normalized_digest or result.digest)
        ):
            digest = result.normalized_digest or result.digest
            origin = (urlsplit(candidate.url).hostname or "").lower()
            with self._uniform_lock:
                bucket = self._uniform_seen.setdefault((origin, digest), [])
                bucket.append(candidate)
                if len(bucket) >= 3:
                    for prev in bucket:
                        prev.uniform = True
                        prev.accepted = False
                        prev.error = (
                            f"uniform response: {len(bucket)} 个路径返回相同响应体（壳页/fallback）"
                        )
        return candidate

    @staticmethod
    def _is_source_map(url: str) -> bool:
        return urlsplit(url).path.lower().endswith(".map")

    def _initial_script_assets(self, report: ScanReport) -> list[ScriptAsset]:
        assets: list[ScriptAsset] = []
        for page in report.pages:
            source_url = page.final_url or page.url
            for url in page.javascript:
                assets.append(ScriptAsset(url, source_url, 0, "html-or-inline"))
            for url in page.links:
                if self._is_source_map(url):
                    assets.append(ScriptAsset(url, source_url, 0, "source-map"))
        return assets

    def _record_script_page(self, report: ScanReport, page: PageResult) -> None:
        merged = self._record_page(report, page)
        report.findings.extend(merged.findings)
        report.javascript_urls.extend(merged.javascript)
        report.endpoints.extend(merged.endpoints)

    @staticmethod
    def _record_page(report: ScanReport, page: PageResult) -> PageResult:
        key = page.final_url or page.url
        for existing in report.pages:
            if (existing.final_url or existing.url) != key:
                continue
            for field_name in (
                "links",
                "javascript",
                "endpoints",
                "parameters",
                "path_evidence",
                "findings",
                "fingerprints",
                "observed_by",
            ):
                current = getattr(existing, field_name)
                for item in getattr(page, field_name):
                    if item not in current:
                        current.append(item)
            if not existing.title and page.title:
                existing.title = page.title
            if page.length > existing.length:
                existing.length = page.length
            return existing
        report.pages.append(page)
        return page

    @staticmethod
    def _invalid_script_response(asset: ScriptAsset, page: PageResult, body: str) -> bool:
        if page.status in {404, 410} or page.status is None:
            return True
        looks_html = "html" in page.content_type.lower() or "<html" in body[:2000].lower()
        if looks_html:
            return True
        if asset.discovery_kind == "source-map" or asset.url.lower().split("?", 1)[0].endswith(".map"):
            return not body.lstrip().startswith(("{", "["))
        return False

    def _scan_script_assets(
        self,
        report: ScanReport,
        seeds: list[ScriptAsset],
        root_host: str,
        seen: set[str] | None = None,
    ) -> set[str]:
        visited = set(seen or ()) | self._inline_script_urls
        queued = set(visited)
        queue: list[ScriptAsset] = []

        def enqueue(asset: ScriptAsset) -> None:
            url = normalize_url(asset.url, asset.source_url)
            if (
                not url
                or url in queued
                or asset.depth > self.options.script_depth
                or not self._in_scope(url, root_host)
            ):
                return
            if not is_javascript(url) and not self._is_source_map(url):
                return
            queued.add(url)
            queue.append(ScriptAsset(url, asset.source_url, asset.depth, asset.discovery_kind))
            if is_javascript(url):
                report.javascript_urls.append(url)

        for seed in seeds:
            enqueue(seed)

        while queue and len(visited) < self.options.max_scripts:
            batch: list[ScriptAsset] = []
            while queue and len(batch) < self.options.threads and len(visited) + len(batch) < self.options.max_scripts:
                asset = queue.pop(0)
                if asset.url in visited:
                    continue
                visited.add(asset.url)
                batch.append(asset)
            if not batch:
                continue
            with ThreadPoolExecutor(max_workers=self._adaptive_workers(self.options.threads)) as pool:
                futures = {pool.submit(self._fetch, asset.url): asset for asset in batch}
                for future in as_completed(futures):
                    asset = futures[future]
                    try:
                        page, body = future.result()
                    except Exception as exc:
                        report.errors.append(f"script worker: {type(exc).__name__}: {exc}")
                        continue
                    if page.error:
                        report.errors.append(f"{page.url}: {page.error}")
                    if page.status in self._filtered_statuses or page.length in self._filtered_lengths:
                        continue
                    if self._invalid_script_response(asset, page, body):
                        continue
                    self._record_script_page(report, page)
                    if page.status == 404 or asset.depth >= self.options.script_depth:
                        continue
                    source_url = page.final_url or page.url
                    for child in page.javascript:
                        enqueue(ScriptAsset(child, source_url, asset.depth + 1, "nested-js"))
                    for link in page.links:
                        if self._is_source_map(link):
                            enqueue(ScriptAsset(link, source_url, asset.depth + 1, "source-map"))
        return visited

    @staticmethod
    def _has_discovery_seed(report: ScanReport) -> bool:
        if report.runtime_evidence or report.runtime_routes:
            return True
        return any(page.status is not None for page in report.pages)

    def _dynamic_script_page(self, observation: DynamicObservation) -> PageResult:
        page = PageResult(
            url=observation.url,
            final_url=observation.url,
            status=200,
            content_type="application/javascript; runtime-observed",
            length=len(observation.body.encode("utf-8", errors="replace")),
            observed_by=["runtime"],
        )
        urls, endpoints, parameters = extract_from_script(observation.body, observation.url)
        page.links.extend(sorted(urls))
        page.endpoints.extend(sorted(endpoints))
        page.parameters.extend(sorted(parameters))
        page.javascript.extend(sorted(extract_javascript_references(observation.body, observation.url)))
        page.external_api_links.extend(
            external_api_links(observation.body, observation.url, observation.url)
        )
        if self.options.discover:
            page.path_evidence.extend(
                replace(item, provenance="runtime_script")
                for item in extract_path_evidence(observation.body, observation.url)
            )
        page.findings.extend(match_threats(observation.url, observation.body))
        return page

    def _merge_dynamic_snapshot(
        self,
        report: ScanReport,
        snapshot: DynamicSnapshot,
        root_host: str,
    ) -> list[ScriptAsset]:
        seeds: list[ScriptAsset] = []
        for observation in snapshot.observations:
            if not self._in_scope(observation.url, root_host):
                continue
            report.discovered_urls.append(observation.url)
            resource_type = observation.resource_type.lower()
            source_url = observation.frame_url or report.target
            if resource_type == "script":
                report.javascript_urls.append(observation.url)
                if observation.body:
                    page = self._dynamic_script_page(observation)
                    self._inline_script_urls.add(observation.url)
                    self._record_script_page(report, page)
                    for child in page.javascript:
                        seeds.append(ScriptAsset(child, observation.url, 1, "runtime-nested-js"))
                    for link in page.links:
                        if self._is_source_map(link):
                            seeds.append(ScriptAsset(link, observation.url, 1, "runtime-source-map"))
                else:
                    seeds.append(ScriptAsset(observation.url, source_url, 0, "runtime-script"))
            elif resource_type in {"xhr", "fetch"}:
                report.endpoints.append(observation.url)
                if path := normalize_fragment(observation.url):
                    report.runtime_evidence.append(
                        PathEvidence(
                            observation.url,
                            path,
                            "api_endpoint",
                            source_url + "#runtime-network",
                            observation.method.upper(),
                            100,
                            provenance="runtime",
                        )
                    )
                report.endpoint_evidence.append(
                    EndpointEvidence(
                        url=observation.url,
                        provenance="runtime-confirmed",
                        source_url=source_url,
                        method=observation.method.upper(),
                        confidence=100,
                        verified=True,
                    )
                )

        route_keys = {
            (item.path, item.url, item.framework, item.mode, item.frame_url)
            for item in report.runtime_routes
        }
        for raw_route in snapshot.routes:
            route = replace(
                raw_route,
                is_template=raw_route.is_template
                or bool(re.search(r"(?:^|/):[^/]+|\*|EXPR", raw_route.path)),
            )
            if not self._in_scope(route.url, root_host):
                continue
            key = (route.path, route.url, route.framework, route.mode, route.frame_url)
            if key in route_keys:
                continue
            route_keys.add(key)
            report.runtime_routes.append(route)
            report.discovered_urls.append(route.url)
            if route.mode == "history" and (path := normalize_fragment(route.path)):
                report.runtime_evidence.append(
                    PathEvidence(
                        route.path,
                        path,
                        "route",
                        route.url + "#runtime-router",
                        "",
                        100,
                        provenance="runtime",
                    )
                )
        return seeds

    def dynamic_collect_snapshot(self, target: str) -> DynamicSnapshot:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise RuntimeError(
                "请安装可选依赖: pip install -e '.[dynamic]' && playwright install firefox"
            ) from exc

        observations: dict[tuple[str, str, str, str], DynamicObservation] = {}
        launch_options: dict[str, object] = {"headless": True}
        if self.options.proxy:
            proxy = self.options.proxy if "://" in self.options.proxy else "http://" + self.options.proxy
            launch_options["proxy"] = {"server": proxy}

        def on_request(request) -> None:
            try:
                frame_url = request.frame.url
            except Exception:
                frame_url = ""
            key = (request.url, request.resource_type, request.method, frame_url)
            previous = observations.get(key)
            observations[key] = DynamicObservation(
                request.url,
                request.resource_type,
                request.method,
                frame_url,
                previous.body if previous else "",
            )

        def on_response(response) -> None:
            request = response.request
            if request.resource_type != "script":
                return
            try:
                raw = response.body()[:MAX_DYNAMIC_SCRIPT_BYTES]
                body = raw.decode("utf-8", errors="replace")
            except Exception:
                return
            try:
                frame_url = request.frame.url
            except Exception:
                frame_url = ""
            key = (request.url, "script", request.method, frame_url)
            observations[key] = DynamicObservation(
                request.url,
                "script",
                request.method,
                frame_url,
                body,
            )

        routes: list[RuntimeRoute] = []
        with sync_playwright() as playwright:
            browser = playwright.firefox.launch(**launch_options)
            context = browser.new_context(
                extra_http_headers=self.headers,
                ignore_https_errors=not self.options.verify_tls,
            )
            page = context.new_page()
            page.on("request", on_request)
            page.on("response", on_response)
            page.goto(target, timeout=int(self.options.timeout * 1000), wait_until="domcontentloaded")
            try:
                page.wait_for_load_state("networkidle", timeout=int(self.options.timeout * 1000))
            except Exception:
                pass
            for frame in page.frames:
                try:
                    payload = frame.evaluate(VUE_ROUTE_SNAPSHOT_SCRIPT)
                except Exception:
                    payload = []
                for item in payload if isinstance(payload, list) else []:
                    if not isinstance(item, dict):
                        continue
                    path = str(item.get("path") or "").strip()
                    url = str(item.get("url") or "").strip()
                    if path and url:
                        routes.append(
                            RuntimeRoute(
                                path=path,
                                url=url,
                                framework=str(item.get("framework") or "vue-router"),
                                mode=str(item.get("mode") or "history"),
                                frame_url=frame.url,
                                is_template=bool(re.search(r"(?:^|/):[^/]+|\*|EXPR", path)),
                            )
                        )
            context.close()
            browser.close()
        return DynamicSnapshot(list(observations.values()), routes)

    def _discover(
        self,
        base_url: str,
        root_host: str,
        report: ScanReport,
        queued: set[str],
    ) -> list[str]:
        print("[*] 发现阶段: 路径证据 + 有界候选 + HTTP基线验证")
        evidence: list[PathEvidence] = list(report.runtime_evidence)
        for page in report.pages:
            evidence.extend(page.path_evidence)
            source_url = page.final_url or page.url
            strong_paths = {
                item.path
                for item in page.path_evidence
                if item.source_kind == "api_endpoint"
            }
            for endpoint in page.endpoints:
                if (path := normalize_fragment(endpoint)) and path not in strong_paths:
                    evidence.append(
                        PathEvidence(
                            endpoint,
                            path,
                            "api_endpoint",
                            source_url,
                            "",
                            65,
                            provenance="static_extracted",
                        )
                    )

        robots_paths, sitemap_urls = fetch_robots_paths(
            self._session(), base_url, self.options.timeout, self.options.verify_tls
        )
        sitemap_paths = fetch_sitemap_paths(
            self._session(), sitemap_urls, self.options.timeout, self.options.verify_tls
        )
        for raw in robots_paths:
            if path := normalize_fragment(raw):
                evidence.append(PathEvidence(raw, path, "robots", base_url, "", 80))
        for raw in sitemap_paths:
            if path := normalize_fragment(raw):
                evidence.append(PathEvidence(raw, path, "sitemap", base_url, "", 90))
        for raw in SENSITIVE_PATHS:
            evidence.append(PathEvidence(raw, raw, "sensitive", base_url, "", 25))

        variant_inputs = list(report.endpoints) + [page.final_url or page.url for page in report.pages]
        for raw in expand_path_variants(variant_inputs, base_url)[:200]:
            if path := normalize_fragment(raw):
                evidence.append(PathEvidence(raw, path, "variant", base_url, "", 20))

        candidates = generate_discovery_candidates(
            evidence,
            base_url,
            limit=self.options.discovery_max_candidates,
        )
        return self._probe_selected(
            candidates,
            base_url,
            report,
            queued,
            probe_limit=self.options.discovery_max_probes,
            summary_prefix=f"    路径证据={len(evidence)} ",
        )

    def _probe_selected(
        self,
        candidates: list[DiscoveryCandidate],
        base_url: str,
        report: ScanReport,
        queued: set[str],
        *,
        probe_limit: int,
        summary_prefix: str = "    ",
    ) -> list[str]:
        queued_keys = {_url_identity(url) for url in queued}
        to_probe: list[DiscoveryCandidate] = []
        kind_probe_counts: dict[str, int] = {}
        # RG-DISC-006：按证据等级分桶排序后再分配预算；分数只做桶内次序，
        # 避免 contextual/低值类型把 direct_endpoint 的预算吃光。
        probe_order = sorted(
            candidates,
            key=lambda item: (
                PROBE_KIND_PRIORITY.get(item.candidate_kind, DEFAULT_PROBE_PRIORITY),
                -item.score,
                item.url,
            ),
        )
        verified_pages = {
            _url_identity(page.final_url or page.url): page
            for page in report.pages
            if page.status is not None and page.status < 400 and not page.error
        }
        for candidate in probe_order:
            if _url_identity(candidate.url) in queued_keys:
                # 排队 ≠ 已验证：只有真的抓成功过、且方法安全，才算已发现
                page = verified_pages.get(_url_identity(candidate.url))
                if page is not None and (not candidate.method or candidate.method in {"GET", "HEAD"}):
                    candidate.accepted = True
                    candidate.status = page.status
                    candidate.error = "already fetched as page"
                else:
                    candidate.error = "already queued (not verified)"
                continue
            # 只发 GET/HEAD。POST/PUT/DELETE 等只作为证据记录，绝不代发
            # （除非显式 --probe-post：仅 POST、空 body、单次）
            if candidate.method and candidate.method not in {"GET", "HEAD"}:
                if not (self.options.probe_post and candidate.method == "POST"):
                    candidate.error = (
                        f"not probed: non-idempotent method {candidate.method}"
                    )
                    continue
            fallback_limit = PROBE_KIND_FALLBACK_LIMITS.get(candidate.candidate_kind)
            current_kind_count = kind_probe_counts.get(candidate.candidate_kind, 0)
            if fallback_limit is not None and current_kind_count >= fallback_limit:
                candidate.error = "not probed: kind budget"
                continue
            if len(to_probe) < probe_limit:
                to_probe.append(candidate)
                kind_probe_counts[candidate.candidate_kind] = current_kind_count + 1
            else:
                candidate.error = "not probed: discovery budget"

        workers = self._adaptive_workers(self.options.threads)
        scope_urls = {
            self._baseline_scope(candidate.url, base_url): ""
            for candidate in to_probe
        }
        for scope in scope_urls:
            scope_urls[scope] = self._not_found_url(scope)
        baselines: dict[str, ProbeResult] = {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(self._probe_value, baseline_url): scope
                for scope, baseline_url in scope_urls.items()
            }
            for future in as_completed(futures):
                baselines[futures[future]] = future.result()

        valid_probes: list[tuple[DiscoveryCandidate, ProbeResult]] = []
        for candidate in to_probe:
            scope = self._baseline_scope(candidate.url, base_url)
            baseline = baselines[scope]
            candidate.baseline_url = scope_urls[scope]
            if baseline.error:
                reason = (
                    "redirect_loop_baseline"
                    if "TooManyRedirects" in baseline.error
                    else "baseline_unavailable"
                )
                candidate.error = f"{reason}: {baseline.error}"
                continue
            valid_probes.append((candidate, baseline))

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(self._probe_candidate, candidate, baseline)
                for candidate, baseline in valid_probes
            ]
            for future in as_completed(futures):
                future.result()

        report.discovery_candidates.extend(candidates)
        accepted = [
            item.url
            for item in candidates
            if item.probed and item.accepted and not item.uniform and item.url not in queued
        ]
        report.endpoints.extend(accepted)
        uniform_count = sum(1 for item in candidates if item.uniform)
        print(
            f"{summary_prefix}候选={len(candidates)} "
            f"基线={len(baselines)} 已探测={len(valid_probes)} 有效={len(accepted)} "
            f"壳页={uniform_count}"
        )
        return accepted

    def _supplement_discovery(
        self,
        base_url: str,
        root_host: str,
        report: ScanReport,
        queued: set[str],
    ) -> None:
        """RG-BUG-009：把「发现阶段之后才抓到的页面」里的新接口补进候选并探测。

        发现阶段的候选是在 `to_fetch` 之前生成的。那之后才抓的页面，其内联脚本里
        `$.ajax({type:"POST", url:...})` 这类调用只会进报告，**从来没被请求过**——
        真实接口就这样在报告里"看得见、验不了"。这里只补 `api_endpoint`（最硬的
        证据类型），并给独立小预算，不做第二轮全量铺开。
        """
        # 只排除「已经作为候选评估过」的 URL。注意不能用 report.endpoints：
        # 里面同时装着静态提取到的、尚未探测过的接口，排掉就正好漏掉本要补的那批。
        known = {_url_identity(item.url) for item in report.discovery_candidates}
        evidence: list[PathEvidence] = []
        for page in report.pages:
            for item in page.path_evidence:
                if item.source_kind == "api_endpoint":
                    evidence.append(item)
        if not evidence:
            return
        late = [
            candidate
            for candidate in generate_discovery_candidates(
                evidence, base_url, limit=LATE_DISCOVERY_MAX_CANDIDATES
            )
            if _url_identity(candidate.url) not in known
            and self._in_scope(candidate.url, root_host)
        ]
        if not late:
            return
        print(f"[*] 补充发现阶段: 后抓页面里的新接口 {len(late)} 条")
        self._probe_selected(
            late,
            base_url,
            report,
            queued,
            probe_limit=LATE_DISCOVERY_MAX_PROBES,
            summary_prefix="    [补充] ",
        )

    @staticmethod
    def _filter_vendor_endpoints(report: ScanReport) -> list[str]:
        """第三方库 bundle 里的宽泛字符串只保留为证据，不进入接口清单。

        只剔除「全部证据都来自 vendor chunk、置信度≤60、未验证、非 API 形态」的路径；
        根路径、已抓取页面、已验证接口、API 形态路径一律保留。
        """
        pages = {_url_identity(page.final_url or page.url) for page in report.pages}
        accepted = {
            _url_identity(item.url)
            for item in report.discovery_candidates
            if item.probed and item.accepted
        }
        evidence: dict[str, list[EndpointEvidence]] = {}
        for item in report.endpoint_evidence:
            evidence.setdefault(_url_identity(item.url), []).append(item)
        api_shaped = re.compile(
            r"(?i)/(?:api|rest|graphql|gateway|rpc|service)s?(?:/|$)|"
            r"\.(?:do|action|jsp|json)(?:$|\?)"
        )
        kept: list[str] = []
        for url in report.endpoints:
            identity = _url_identity(url)
            path = urlsplit(url).path
            records = evidence.get(identity)
            if (
                not records
                or identity in pages
                or identity in accepted
                or path in {"", "/"}
                or api_shaped.search(path)
            ):
                kept.append(url)
                continue
            if all(
                is_vendor_source(item.source_url)
                and (item.confidence or 0) <= 60
                and not item.verified
                for item in records
            ):
                continue
            kept.append(url)
        return kept

    @staticmethod
    def _finalize_endpoint_evidence(report: ScanReport) -> None:
        allowed = {_url_identity(url): url for url in report.endpoints}
        records: list[EndpointEvidence] = []
        seen: set[tuple[str, str, str, str]] = set()

        def add(record: EndpointEvidence) -> None:
            identity = _url_identity(record.url)
            url = allowed.get(identity)
            if not url:
                return
            normalized = replace(record, url=url)
            key = (
                identity,
                normalized.provenance,
                normalized.source_url,
                normalized.method,
            )
            if key not in seen:
                seen.add(key)
                records.append(normalized)

        for record in report.endpoint_evidence:
            add(record)

        for page in report.pages:
            source_url = page.final_url or page.url
            if "runtime" in page.observed_by and "http" in page.observed_by:
                provenance = "static-and-runtime-script"
            elif "runtime" in page.observed_by:
                provenance = "runtime-script-derived"
            else:
                provenance = "static-extracted"
            for endpoint in page.endpoints:
                path = normalize_fragment(endpoint)
                matching = [
                    item
                    for item in page.path_evidence
                    if item.path == path and item.source_kind == "api_endpoint"
                ]
                best = max(matching, key=lambda item: item.confidence, default=None)
                add(
                    EndpointEvidence(
                        url=endpoint,
                        provenance=provenance,
                        source_url=source_url,
                        method=best.method if best else "",
                        confidence=best.confidence if best else 60,
                    )
                )

        for candidate in report.discovery_candidates:
            if not (candidate.probed and candidate.accepted):
                continue
            add(
                EndpointEvidence(
                    url=candidate.url,
                    provenance=f"validated-{candidate.candidate_kind}",
                    source_url=candidate.source_urls[0] if candidate.source_urls else "",
                    confidence=min(100, max(70, candidate.score // 4)),
                    verified=not candidate.uniform,
                    status=candidate.status,
                    note=candidate.reasons[0] if candidate.reasons else "",
                )
            )

        represented = {_url_identity(item.url) for item in records}
        for identity, endpoint in sorted(allowed.items()):
            if identity not in represented:
                add(EndpointEvidence(endpoint, "extracted", confidence=40))
        report.endpoint_evidence = sorted(
            records,
            key=lambda item: (item.url, not item.verified, -item.confidence, item.provenance),
        )

    def scan(self, target: str) -> ScanReport:
        normalized = normalize_url(target)
        if not normalized:
            raise ValueError(f"无法识别目标 URL: {target!r}")
        root_host = (urlsplit(normalized).hostname or "").lower()
        report = ScanReport(target=normalized, started_utc=utc_now())
        self._reset_stats()
        queue: list[tuple[str, int]] = [(normalized, 0)]
        queued = {normalized}
        visited: set[str] = set()
        content_hashes: set[str] = set()
        while True:
            if not queue or len(visited) >= self.options.max_pages:
                break

            batch: list[tuple[str, int]] = []
            while queue and len(batch) < self.options.threads and len(visited) + len(batch) < self.options.max_pages:
                url, depth = queue.pop(0)
                if url in visited:
                    continue
                visited.add(url)
                batch.append((url, depth))
            if not batch:
                continue

            with ThreadPoolExecutor(max_workers=self._adaptive_workers(self.options.threads)) as pool:
                futures = {pool.submit(self._fetch, url): (url, depth) for url, depth in batch}
                for future in as_completed(futures):
                    _, depth = futures[future]
                    try:
                        page, body = future.result()
                    except Exception as exc:
                        report.errors.append(f"worker: {type(exc).__name__}: {exc}")
                        continue
                    if page.error:
                        report.errors.append(f"{page.url}: {page.error}")
                    if page.status in self._filtered_statuses or page.length in self._filtered_lengths:
                        continue
                    if enabled(self.settings, "重复页面过滤") and body:
                        marker = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
                        if marker in content_hashes:
                            continue
                        content_hashes.add(marker)
                    self._record_page(report, page)
                    if page.status == 404:
                        continue
                    report.findings.extend(page.findings)
                    report.findings.extend(self._active_sql_probe(page))
                    report.javascript_urls.extend(page.javascript)
                    report.endpoints.extend(page.endpoints)
                    if depth >= self.options.depth:
                        continue
                    candidates = list(page.links)
                    if enabled(self.settings, "未知路径抓取"):
                        candidates.extend(page.endpoints)
                    for candidate in candidates:
                        candidate = normalize_url(candidate, page.final_url or page.url)
                        if not candidate or candidate in queued or not self._in_scope(candidate, root_host):
                            continue
                        if is_javascript(candidate) or self._is_source_map(candidate):
                            if is_javascript(candidate):
                                report.javascript_urls.append(candidate)
                            continue
                        queued.add(candidate)
                        queue.append((candidate, depth + 1))

        self._recover_entry_pages(
            normalized,
            root_host,
            report,
            queued,
            visited,
            content_hashes,
        )

        script_seen = self._scan_script_assets(
            report,
            self._initial_script_assets(report),
            root_host,
        )

        if self.options.dynamic:
            try:
                snapshot = self.dynamic_collect_snapshot(normalized)
                dynamic_seeds = self._merge_dynamic_snapshot(report, snapshot, root_host)
                script_seen = self._scan_script_assets(
                    report,
                    dynamic_seeds,
                    root_host,
                    seen=script_seen,
                )
            except Exception as exc:
                report.errors.append(f"dynamic scan: {type(exc).__name__}: {exc}")

        if self.options.discover:
            if not self._has_discovery_seed(report):
                print("[*] 发现阶段跳过: 无成功页面或运行时内容")
            else:
                known_urls = queued | visited | script_seen | set(report.discovered_urls)
                discovered = self._discover(normalized, root_host, report, known_urls)
                remaining = max(0, self.options.max_pages - len(visited))
                to_fetch = discovered[:remaining]
                if to_fetch:
                    with ThreadPoolExecutor(max_workers=self._adaptive_workers(self.options.threads)) as pool:
                        futures = {pool.submit(self._fetch, url): url for url in to_fetch}
                        for future in as_completed(futures):
                            url = futures[future]
                            visited.add(url)
                            try:
                                page, body = future.result()
                            except Exception as exc:
                                report.errors.append(f"discovery worker: {type(exc).__name__}: {exc}")
                                continue
                            if enabled(self.settings, "重复页面过滤") and body:
                                marker = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
                                if marker in content_hashes:
                                    continue
                                content_hashes.add(marker)
                            self._record_page(report, page)
                            if page.error:
                                report.errors.append(f"{page.url}: {page.error}")
                            if page.status != 404:
                                report.findings.extend(page.findings)
                                report.endpoints.extend(page.endpoints)
                                report.javascript_urls.extend(page.javascript)
                # RG-BUG-009：这批页面是在候选生成之后才抓的，它们内联脚本里的接口
                # 以前只进报告、从没被请求过。补一轮有界候选把漏掉的接口探掉。
                self._supplement_discovery(
                    normalized, root_host, report, known_urls | visited
                )

        report.discovered_urls = sorted(visited | script_seen | set(report.discovered_urls))
        report.javascript_urls = sorted(set(report.javascript_urls))
        # post11: 收集 JS/页面中出现的外域与内网主机证据（只标注，不自动扫描）
        external_seen: set[str] = set()
        for page in report.pages:
            for candidate in list(page.links) + list(page.endpoints):
                try:
                    host = (urlsplit(candidate).hostname or "").lower()
                except ValueError:
                    continue
                if not host or host == root_host:
                    continue
                if any(host.endswith(suffix) for suffix in self._forbidden_suffixes):
                    continue
                normalized = normalize_url(candidate, page.final_url or page.url)
                if normalized and normalized not in external_seen:
                    external_seen.add(normalized)
                    report.external_evidence.append(normalized)
        report.external_evidence = sorted(external_seen)
        # RG-COMPOSE-003 / RG-FP-007 / RG-HTTP-008：聚合跨域关联、WAF 指纹与请求可观测性
        waf_seen: set[str] = set()
        external_links: set[str] = set()
        for page in report.pages:
            waf_seen.update(page.waf)
            external_links.update(page.external_api_links)
        report.waf = sorted(waf_seen)
        report.external_api_links = sorted(external_links)
        with self._stats_lock:
            report.request_stats = dict(self._stats)
        endpoint_urls: dict[str, str] = {}
        for url in report.endpoints:
            if (
                urlsplit(url).path.lower().endswith(NOISE_EXT)
                or any(prefix in urlsplit(url).path.lower() for prefix in NOISE_PREFIX)
            ):
                continue
            stripped = _strip_cache_buster(url)
            endpoint_urls.setdefault(_url_identity(stripped), stripped)
        report.endpoints = sorted(endpoint_urls.values())
        # 先构建证据，再按证据来源过滤：vendor bundle 的宽泛串不进接口清单
        self._finalize_endpoint_evidence(report)
        report.endpoints = self._filter_vendor_endpoints(report)
        seen: set[tuple[str, str, str]] = set()
        unique_findings: list[Finding] = []
        for finding in report.findings:
            key = (finding.kind, finding.url, finding.evidence)
            if key not in seen:
                seen.add(key)
                unique_findings.append(finding)
        report.findings = unique_findings
        report.entry_status = self._entry_status(report)
        report.finished_utc = utc_now()
        return report

    def _entry_status(self, report: ScanReport) -> str:
        """post11: 区分 blocked_entry / no_evidence / scan_completed_with_findings。

        入口被拒（403/401/429）或传输失败（TLS/连接/重定向循环）时，报告必须明确说明，
        不能产出无解释的空报告误导使用者。
        """
        target_without_fragment = urlunsplit(urlsplit(report.target)._replace(fragment=""))
        entry_pages = [
            page
            for page in report.pages
            if page.url == report.target or page.url == target_without_fragment
        ]
        if not entry_pages:
            for page in report.pages:
                if page.final_url and urlsplit(page.final_url).path == urlsplit(report.target).path:
                    entry_pages.append(page)
        if entry_pages:
            page = entry_pages[0]
            if page.status in (401, 403, 407):
                return "blocked_by_waf" if report.waf else "blocked_entry"
            if page.status == 429:
                return "blocked_by_waf" if report.waf else "blocked_entry"
            if page.error and any(
                marker in page.error
                for marker in ("SSLError", "ConnectionError", "Timeout", "TooManyRedirects", "Max retries")
            ):
                return "blocked_entry"
        if not report.pages:
            if report.errors:
                return "blocked_entry"
            return "no_evidence"
        has_evidence = bool(
            report.endpoints or report.javascript_urls or report.runtime_routes or report.runtime_evidence
        )
        if not has_evidence and not report.findings:
            return "no_evidence"
        return "scan_completed_with_findings"

    def dynamic_collect(self, target: str) -> list[str]:
        return sorted({item.url for item in self.dynamic_collect_snapshot(target).observations})


def run_wxapkg(binary: Path, package: Path, output: Path | None = None) -> subprocess.CompletedProcess[str]:
    if not binary.is_file():
        raise FileNotFoundError(f"wxapkg Linux binary not found: {binary}")
    if not package.is_file():
        raise FileNotFoundError(f"wxapkg input not found: {package}")
    if os.name != "nt" and not os.access(binary, os.X_OK):
        cache_binary = Path.home() / ".cache" / "rotor-goddess" / "wxapkg"
        cache_binary.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(binary, cache_binary)
        cache_binary.chmod(0o755)
        binary = cache_binary
    command = [str(binary), "unpack", "-r", str(package)]
    if output:
        output.mkdir(parents=True, exist_ok=True)
        command.extend(["-o", str(output)])
    return subprocess.run(command, text=True, capture_output=True, check=False, env=dict(os.environ))
