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
    interleave_sensitive,
    sensitive_path_rank,
    external_api_links,
    extract_path_evidence,
    fetch_robots_paths,
    fetch_sitemap_paths,
    detect_env_api_prefix,
    should_apply_env_prefix,
    generate_discovery_candidates,
    normalize_fragment,
)
from .extractors import (
    NOISE_EXT,
    NOISE_PREFIX,
    NON_API_ROOT_SEGMENTS,
    extract_from_html,
    extract_from_script,
    extract_javascript_references,
    extract_source_map_sources,
    is_informative_external_host,
    is_javascript,
    normalize_url, is_vendor_source,
)
from . import __version__
from . import microfrontend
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
from .soap import (
    MAX_SOAP_ROOTS,
    build_findings as soap_build_findings,
    looks_like_wsdl,
    parse_wsdl,
    service_names_from_listing,
    soap_root_candidates,
    wsdl_candidates,
    wsdl_urls_from_listing,
)
from .threats import (
    detect_shiro_rememberme,
    detect_waf,
    fingerprint,
    known_path_findings,
    match_threats,
)


MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_PROBE_BYTES = 128 * 1024
# RG-BUG-010：无 charset 声明时的候选编码。gb18030 是 GBK/GB2312 的超集，先用它；
# 顺序有讲究——utf-8 严格可解就早退，否则按 _text_quality 打分取胜者。
GUESS_ENCODINGS = ("gb18030", "big5", "shift_jis", "euc-kr", "cp1252")
HAN_CHAR_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
KANA_CHAR_RE = re.compile(r"[\u3040-\u30ff\u31f0-\u31ff]")
HANGUL_CHAR_RE = re.compile(r"[\u1100-\u11ff\u3130-\u318f\uac00-\ud7af]")
# 私用区：GBK/GB18030 解 UTF-8 字节流时的高频产物，出现即为解错
PRIVATE_USE_RE = re.compile(r"[\ue000-\uf8ff]")

# RG-BUG-014：认证墙特征
AUTH_PASSWORD_INPUT_RE = re.compile(r"(?i)<input\b[^>]*type\s*=\s*[\"']?password")
AUTH_FORM_RE = re.compile(r"(?i)<form\b")
AUTH_USER_FIELD_RE = re.compile(
    r"(?i)name\s*=\s*[\"']?(?:user(?:name|id|_id|_name|account)?|loginn?ame|login|account|email|mobile|phone|uid|empcode)"
    r"[\"'\s>/]"
)
AUTH_TITLE_RE = re.compile(r"(?i)登录|登陆|\blogin\b|\blogon\b|sign\s*in|\bsso\b")

# RG-BUG-015：上下文路径种子停用词（通用后缀/顶级域/无意义段）
CONTEXT_PATH_STOPWORDS = frozenset(
    {
        "www", "com", "cn", "net", "org", "edu", "gov", "io", "co",
        "http", "https", "localhost", "index", "default", "root", "webapp",
        "html", "htm", "jsp", "do", "action", "php", "aspx",
    }
)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
# latin-1/cp1252 解 GBK 中文的典型产物：大量 À-ÿ 区间的连串"重音字母"
MOJIBAKE_HINT_RE = re.compile(r"[\u00c0-\u00ff][\u0080-\u00bf\u00c0-\u00ff]{2,}")
_ENCODING_ALIASES = {
    "gbk": "gb18030",
    "gb2312": "gb18030",
    "gb_2312-80": "gb18030",
    "x-gbk": "gb18030",
    "utf8": "utf-8",
}


def _encoding_alias(declared: str) -> str:
    return _ENCODING_ALIASES.get(declared.strip().lower(), declared)


MAX_REQUEST_RETRIES = 2
MAX_DYNAMIC_SCRIPT_BYTES = 8 * 1024 * 1024
RETRYABLE_STATUSES = {429, 500, 502, 503, 504}

# RG-1.5.0：这些 kind 的证据本身**携带取值**，同一 URL 下不同取值是独立信息，
# 去重时必须保留。其余 kind（des_usage / source_map / login_surface …）在同一个
# 文件里命中多少次都只算一个问题，合并后记 occurrences。
VALUE_BEARING_FINDING_KINDS = frozenset(
    {
        "internal_ip",
        "secret_assignment",
        "hardcoded_crypto_key",
        "jwt",
        "cloud_access_key",
        "private_key",
    }
)

# RG-1.5.0：客户端本地地址。前端 JS 里常出现 `http://127.0.0.1:9588/LongListen` 这类
# 「本机 agent / 调试服务」地址，它不是被扫目标的接口（contract 实测混入 3 条）。
CLIENT_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "0.0.0.0", "::1", "[::1]"})


def _merge_evidence(existing: str, incoming: str) -> str:
    """把同一问题的多个证据片段并成一条，去重且限长。"""
    incoming = (incoming or "").strip()
    if not incoming:
        return existing
    parts = [piece.strip() for piece in existing.split(" | ") if piece.strip()]
    if incoming in parts:
        return existing
    parts.append(incoming)
    merged = " | ".join(parts)
    return merged[:240]


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """RG-1.5.0：按 kind 语义合并重复发现，保留首次出现顺序。

    - **带取值的 kind**（`VALUE_BEARING_FINDING_KINDS`）：key 含 evidence，
      同一文件里 4 个不同内网 IP 保持 4 条（合并就丢证据）。
    - **形态型 kind**（des_usage / source_map / login_surface …）：key 只含
      (kind, url)，命中次数记进 `occurrences`，证据片段并进 `evidence`。

    实测依据：aikefu 同文件 6 种 CryptoJS 写法被算成 6 条发现，10.28.0.37 同样；
    真实问题数只有 1 个。报告里的“发现数”必须反映问题，不是正则命中。
    """
    merged: dict[tuple[str, str, str], Finding] = {}
    order: list[tuple[str, str, str]] = []
    for finding in findings:
        if finding.kind in VALUE_BEARING_FINDING_KINDS:
            key = (finding.kind, finding.url, finding.evidence)
        else:
            key = (finding.kind, finding.url, "")
        previous = merged.get(key)
        if previous is None:
            merged[key] = finding
            order.append(key)
            continue
        previous.occurrences += 1
        previous.evidence = _merge_evidence(previous.evidence, finding.evidence)
    return [merged[key] for key in order]


def browser_executable_candidates() -> list[str]:
    """Playwright 该用哪个浏览器可执行文件 —— 兜底候选路径（RG-BUG-024）。

    发行版打包的 `python3-playwright`（Kali/Debian）会把默认路径解析到一个**不存在的
    系统目录**（如 `/usr/lib/firefox/firefox/firefox`），而浏览器其实装在
    `~/.cache/ms-playwright/firefox-<build>/firefox/firefox`。此时 `--dynamic`
    会整个失败，扫描只能退化成静态抓取。

    这里按「环境变量 → 用户缓存 → 系统 firefox」的顺序给出候选，调用方在 launch 失败时
    拿第一个存在的路径重试一次。
    """
    roots: list[str] = []
    env_path = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    if env_path:
        roots.append(env_path)
    roots.append(str(Path.home() / ".cache" / "ms-playwright"))
    found: list[str] = []
    for root in roots:
        base = Path(root)
        if not base.is_dir():
            continue
        for candidate in sorted(base.glob("firefox-*/firefox/firefox"), reverse=True):
            if candidate.is_file():
                found.append(str(candidate))
    for system in (
        "/usr/lib/firefox-esr/firefox-esr",
        "/usr/bin/firefox-esr",
        "/usr/bin/firefox",
    ):
        if Path(system).is_file():
            found.append(system)
    return found

CACHE_BUSTER_RE = re.compile(r"(?i)[?&](?:s_cache|_t|v|timestamp|ver|rand|rnd|t|nocache|_)=\d+")
# RG-BUG-009：后抓页面（发现阶段之后才抓的那批）里新出现的接口，单独给一个小预算补测。
# 值刻意小：这一轮是查漏，不是第二轮全量扫描。
LATE_DISCOVERY_MAX_CANDIDATES = 120
LATE_DISCOVERY_MAX_PROBES = 40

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
    # RG-BUG-014：该响应是"认证墙"（登录页）而不是真实内容。
    # 与"壳页/兜底页"的区别：不存在路径返 404，存在路径返登录页。
    auth_wall: bool = False
    # 跟随重定向时丢掉的跳转链（如 `302 → /<app>/login.jsp`）。
    # 认证墙的证据强度主要来自这里：首跳 302 而最终 200 登录页。
    redirect_chain: str = ""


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
        # RG-BUG-023：跟随重定向掉进不可达端口时（站点把一切未知路径 302 到
        # http://host:80，而该端口不回包），一次 connect 超时就足以学到这件事；
        # 之后所有候选探测都不再跟随跳转，否则每个候选都要白等一个超时。
        self._redirect_unreachable = threading.Event()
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
    def _text_quality(text: str) -> int:
        """给一次解码结果打分，用于在"都没有声明 charset"时挑最像话的那个。

        RG-BUG-010：latin-1 能解**任意**字节，所以"解码不抛异常"根本不是判据——
        中文站点会被整片解成 `ÇëÌîÐ´ÐÂÃÜÂë`，下游把 UI 文案当成高熵密钥报 high，
        中文菜单名/参数名也全丢了。这里按"像不像正常文本"打分：
        CJK 字符加分、替换符/控制字符重罚。
        """
        if not text:
            return 0
        han = len(HAN_CHAR_RE.findall(text))
        kana = len(KANA_CHAR_RE.findall(text))
        hangul = len(HANGUL_CHAR_RE.findall(text))
        cjk = han + kana + hangul
        replacement = text.count("\ufffd")
        control = len(CONTROL_CHAR_RE.findall(text))
        mojibake = len(MOJIBAKE_HINT_RE.findall(text))
        private = len(PRIVATE_USE_RE.findall(text))
        score = cjk * 3 - replacement * 30 - control * 8 - mojibake - private * 30
        # 韩汉混排：真实页面几乎不会这样，这是 GBK 被 cp949/euc-kr 解错的典型产物
        if hangul and han:
            score -= 20 * min(hangul, han)
        # 日文里假名是标志物：真实日文被当成纯汉字解出来时假名数为 0，说明解错了
        if kana:
            score += 6 * kana
        return score

    @classmethod
    def _decode_body(cls, raw: bytes, response: requests.Response) -> str:
        if not raw:
            return ""
        content_type = response.headers.get("content-type", "")
        explicit = re.search(r"charset\s*=\s*[\"']?([^;\s\"']+)", content_type, re.IGNORECASE)
        meta = re.search(
            rb"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)",
            raw[:8192],
            re.IGNORECASE,
        )
        # 1) 站点自己声明了编码 —— 直接信，不猜
        for declared in (
            explicit.group(1) if explicit else "",
            meta.group(1).decode("ascii", errors="ignore") if meta else "",
        ):
            if not declared:
                continue
            for candidate in (declared, _encoding_alias(declared)):
                try:
                    return raw.decode(candidate)
                except (LookupError, UnicodeDecodeError):
                    continue
        if raw.startswith(b"\xef\xbb\xbf"):
            try:
                return raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                pass
        # 2) 没有声明 —— 严格 UTF-8 可解就是权威证据，直接采信。
        #    注意不能"按字符数打分"就完事：一段 UTF-8 中文如果被 GBK 解，
        #    字符数会凭空变多（3 字节/字 → 2 字节/字），打分反而更高。
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            pass
        # 3) 非 UTF-8 的遗留编码：逐个解一遍，按"像不像正常文本"打分取胜者
        best_text = ""
        best_score: int | None = None
        for encoding in GUESS_ENCODINGS:
            try:
                candidate_text = raw.decode(encoding)
            except (LookupError, UnicodeDecodeError):
                continue
            score = cls._text_quality(candidate_text)
            if best_score is None or score > best_score:
                best_text, best_score = candidate_text, score
        if best_text:
            return best_text
        return raw.decode("utf-8", errors="replace")

    @classmethod
    def _looks_like_auth_page(cls, text: str, title: str) -> bool:
        """判断这段 HTML 是不是登录/认证页（RG-BUG-014）。

        只认两个硬特征：口令输入框，或（表单 + 账号类字段名）。
        标题里出现"登录/login"只作为辅助，单独不足以判定——
        很多页面的导航里就有"登录"两个字。
        """
        if AUTH_PASSWORD_INPUT_RE.search(text):
            return True
        if AUTH_FORM_RE.search(text) and AUTH_USER_FIELD_RE.search(text):
            return True
        return bool(AUTH_TITLE_RE.search(title or "")) and bool(AUTH_FORM_RE.search(text))

    @classmethod
    def _probe_signatures(cls, text: str, content_type: str) -> tuple[str, str, str, bool, bool]:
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
            return normalized_digest, "", "", False, False
        title, _ = extract_from_html(text, "https://baseline.invalid/")
        markers = re.findall(
            r"<(?:script|link)\b[^>]*(?:src|href)\s*=\s*[\"']([^\"']+)[\"']",
            text,
            flags=re.IGNORECASE,
        )
        marker_digest = hashlib.sha256("\n".join(sorted(markers)).encode()).hexdigest()
        return normalized_digest, marker_digest, title, True, cls._looks_like_auth_page(text, title)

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
            if allow_redirects and self._redirect_unreachable.is_set():
                # RG-BUG-023：本目标已经证明「跟随跳转必掉进不可达端口」，后续不再跟随。
                # 302 状态码与 Location 依然留在响应里（_probe_value_once 照旧读得到），
                # 所以证据不丢，只是不再为一个必然失败的 connect 反复付超时学费。
                allow_redirects = False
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
                if isinstance(exc, requests.ConnectTimeout) and allow_redirects:
                    # RG-BUG-023：跳到不可达端口导致的连接超时**不是瞬时故障**，重试只会
                    # 再吃满一个超时（实测 28 个 SOAP 根路径 + 300 个候选路径时把扫描
                    # 拖到 20 分钟以上）。立刻记住"本目标跟随跳转不可行"并转 no-follow
                    # 抢救 3xx + Location，之后的候选直接不跟随。
                    self._redirect_unreachable.set()
                    salvaged, salvaged_error, salvaged_attempts = self._request_no_follow(url)
                    if salvaged is not None:
                        self._stat("redirect_unreachable")
                        return salvaged, "", attempts + salvaged_attempts
                    if salvaged_error:
                        last_error = f"{last_error} | no-follow: {salvaged_error}"
                    break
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

    def _probe_shiro_fingerprint(self, report: ScanReport, target: str) -> None:
        """带无效 rememberMe 请求一次，看是否回 `rememberMe=deleteMe`。

        只做一次、只发 GET、不改任何状态；失败静默跳过（指纹探测不值得中断扫描）。
        """
        try:
            self._stat("requests")
            response = self._session().get(
                target,
                timeout=min(self.options.timeout, 10.0),
                verify=self.options.verify_tls,
                # 不跟随跳转：靶站正是先回 302 + deleteMe 再跳登录页，
                # 跟随之后 `response.headers` 只剩最终 200 的头，指纹就丢了。
                allow_redirects=False,
                stream=True,
                headers={"Cookie": "rememberMe=" + "x" * 120},
            )
        except requests.RequestException:
            return
        try:
            headers = {str(key).lower(): str(value) for key, value in response.headers.items()}
        finally:
            response.close()
        finding = detect_shiro_rememberme(headers)
        if finding is not None:
            finding.url = target
            report.findings.append(finding)

    def _fetch(
        self,
        url: str,
        allow_redirects: bool = True,
        retries: int | None = None,
    ) -> tuple[PageResult, str]:
        """抓取一个 URL。

        RG-1.5.0：新增 `retries` 覆盖。批量抓 JS 资产时用 0 ——
        重试是给"业务接口"用的容错，对"一堆静态脚本里某个卡死的地址"毫无价值，
        却会把 8s 超时放大成 8+8+8≈25s（aikefu 实测：150 个脚本 × 该放大系数 → 13 分钟）。
        """
        budget = MAX_REQUEST_RETRIES if retries is None else max(0, retries)
        if self.options.sleep:
            time.sleep(self.options.sleep)
        for attempt in range(budget + 1):
            page, body = self._fetch_once(url, allow_redirects=allow_redirects)
            if not page.error or attempt >= budget:
                return page, body
            time.sleep(0.25 * (2**attempt))
        return page, body

    def _fetch_once(self, url: str, allow_redirects: bool = True) -> tuple[PageResult, str]:
        page = PageResult(url=url)
        response, request_error, attempts = self._request_get(url, allow_redirects=allow_redirects)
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
                # RG-1.5.0：Shiro-550 指纹（10.28.0.37 手工才发现，不该靠人）
                shiro_finding = detect_shiro_rememberme(
                    {str(k).lower(): str(v) for k, v in response.headers.items()}
                )
                if shiro_finding is not None:
                    shiro_finding.url = response.url
                    page.findings.append(shiro_finding)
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
                normalized_digest, marker_digest, title, is_html, auth_wall = self._probe_signatures(
                    text,
                    content_type,
                )
                redirect = ""
                if 300 <= response.status_code < 400:
                    redirect = response.headers.get("location", "") or ""
                # requests 默认跟随跳转，302→登录页 的情形最终只剩 200，
                # 跳转链才是"路径存在且要求认证"的硬证据，别丢。
                redirect_chain = " → ".join(
                    f"{hop.status_code} {hop.headers.get('location', '') or hop.url}"
                    for hop in (getattr(response, "history", None) or [])
                )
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
                    auth_wall=auth_wall,
                    redirect_chain=redirect_chain,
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
        # RG-BUG-016 修正：这里只算「响应体像不像登录页」，**不能**直接当认证墙。
        # 实测反例：某多页 JSP 站点的 404 页头部就挂了一个登录弹窗，全站同款，
        # 若在这里打标，一百多条 404 全被标成「需认证」。
        # 真正的认证墙必须由下面的 uniform 判定确认（共享摘要 ≠ 基线摘要）。
        looks_auth = bool(getattr(result, "auth_wall", False)) and (
            result.status is not None and result.status < 400
        )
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
                bucket.append((candidate, looks_auth))
                if len(bucket) >= 3:
                    # RG-BUG-014：「多个路径返回同一页」有两种完全不同的成因，
                    # 以前一律当壳页丢掉，把认证墙后面那批真接口一起埋了。
                    #   壳页/兜底页：不存在路径也返同一页 → 基线摘要相同
                    #   认证墙    ：不存在路径返 404、存在路径返登录页 → 基线摘要不同
                    # 基线就是 `_not_found_url(scope)` 的结果，判据一直躺在手里。
                    baseline_digests = {baseline.digest, baseline.normalized_digest} - {""}
                    catch_all = digest in baseline_digests
                    same_page = bucket[0][1]  # 同摘要 ⇒ 同一页面，标志必然一致
                    if not catch_all and same_page:
                        for prev, _looks in bucket:
                            prev.uniform = False
                            prev.accepted = True
                            prev.auth_walled = True
                            hop = getattr(result, "redirect_chain", "")
                            prev.error = (
                                f"auth-walled: 路径存在，未认证返回登录页"
                                f"{f'（{hop}）' if hop else ''}"
                                "（不存在路径返 404，故不可能是兜底页）"
                            )
                    else:
                        for prev, _looks in bucket:
                            prev.uniform = True
                            prev.accepted = False
                            prev.auth_walled = False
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

    def _record_script_page(self, report: ScanReport, page: PageResult, body: str = "") -> None:
        merged = self._record_page(report, page)
        report.findings.extend(merged.findings)
        report.javascript_urls.extend(merged.javascript)
        report.endpoints.extend(merged.endpoints)
        # RG-TODO-001a：脚本体不留在 PageResult 里（省内存），所以在**抓到的那一刻**
        # 就把微前端入口结构抽出来，只留结构化结果。
        if body:
            entries = microfrontend.extract_entries(body, page.final_url or page.url)
            if entries:
                self._microfrontend_entries.extend(entries)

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

    def _demote_spa_fallback_script(
        self, report: ScanReport, asset: ScriptAsset, page: PageResult, body: str
    ) -> None:
        """RG-TODO-001c：把"以为是 JS、实际是 SPA 回退 HTML"的资产降级到独立清单。

        为什么要单独一个清单而不是直接删掉：
        * 回退 HTML 说明该路径**不存在**，但"探测过"这件事本身是证据；
        * 同一台主机的 SPA 回退有固定字节数，是判断"服务是否存在"的关键指纹
          （靶站实测：19B = Go 服务不存在；1078/1067/1037/1040/601/1034B = 各子站 SPA；
          4034B = 主站首页）；
        * 与 `endpoints_catch_all` 一致，**分离不删除**。

        注意 content_type 不可信：实测这些回退响应的 content_type 常被写成
        `application/javascript`（因为请求的是 .js），所以只能看响应体首部。
        """
        if asset.discovery_kind == "source-map" or asset.url.lower().split("?", 1)[0].endswith(".map"):
            return  # sourcemap 抓成 HTML 属于另一类问题，不进这个清单
        if not self._is_spa_fallback_body(body):
            return
        url = asset.url
        if url in report.javascript_urls:
            report.javascript_urls = [item for item in report.javascript_urls if item != url]
        if url not in report.javascript_spa_fallback:
            report.javascript_spa_fallback.append(url)
            report.javascript_spa_fallback.sort()

    @staticmethod
    def _is_spa_fallback_body(body: str) -> bool:
        """HTML 首部判定：不只看 `<html`，也要覆盖 `<!DOCTYPE` 和常见的 SPA 壳特征。"""
        head = (body or "")[:2048].lstrip().lower()
        if not head:
            return False
        if head.startswith("<!doctype html") or head.startswith("<html"):
            return True
        # 有些壳页前面有 BOM/注释/`<!--`，再给一次机会
        return "<html" in head or "<title>" in head and "<script" in head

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

        # RG-1.5.0：脚本资产阶段加两道保险，解决 aikefu「13 分钟扫不完」。
        # 采样定位（faulthandler，25s 一次）：瓶颈在 `_scan_script_assets` 的 as_completed。
        # 成因是 8s 超时 × 3 次重试 × 批次数 × 扫描轮次 的乘算 ——
        # 单个卡死脚本 ≈ 25s，150 个脚本 / 12 线程 ≈ 13 批 ≈ 5 分钟，再乘 --scan 轮次。
        #   ① 批量抓脚本不重试（retries=0）：重试救不了本来就抓不到的静态文件；
        #   ② 阶段总预算 + 单批超时：到点就带着已有结果继续，绝不无限等。
        deadline = time.monotonic() + max(5.0, self.options.script_time_budget)
        # 单批超时 = 剩余总预算，而不是按批拍一个固定值。
        # 实测教训：`_adaptive_workers` 在该站因连接重置降到 base//3，
        # 12 个资产的批只能 4 并发跑 → 3 轮 × 8s ≈ 24s，固定 16s/32s 的批超时
        # 会把它当成"卡死"整批丢掉（aikefu: 229 JS → 只剩 7 个页面、435 → 3 接口）。
        # 用"剩余预算"就没这个问题：批内再慢也只是把预算用掉，不会误杀正常响应。
        while queue and len(visited) < self.options.max_scripts:
            if time.monotonic() > deadline:
                report.errors.append(
                    f"script budget exhausted: 已抓 {len(visited)} 个脚本，"
                    f"剩余 {len(queue)} 个未抓（--script-time-budget={self.options.script_time_budget}s）"
                )
                break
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
                futures = {
                    pool.submit(self._fetch, asset.url, True, 0): asset for asset in batch
                }
                remaining = max(5.0, deadline - time.monotonic())
                try:
                    completed = as_completed(futures, timeout=remaining)
                    for future in completed:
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
                            # RG-TODO-001c：入队时已进 javascript_urls，抓回来才发现是
                            # SPA 回退 HTML。必须把它从"真 JS 清单"挪到独立清单，
                            # 否则 chunk 数虚报（靶站实测 326 vs 真实 124）。
                            self._demote_spa_fallback_script(report, asset, page, body)
                            continue
                        self._record_script_page(report, page, body)
                        if page.status == 404 or asset.depth >= self.options.script_depth:
                            continue
                        source_url = page.final_url or page.url
                        for child in page.javascript:
                            enqueue(ScriptAsset(child, source_url, asset.depth + 1, "nested-js"))
                        for link in page.links:
                            if self._is_source_map(link):
                                enqueue(ScriptAsset(link, source_url, asset.depth + 1, "source-map"))
                except TimeoutError:
                    # 单批超时：把未完成的 future 取消，带着已完成的结果继续，
                    # 绝不让一个卡死的静态资源拖住整场扫描。
                    for pending in futures:
                        pending.cancel()
                    report.errors.append(
                        f"script budget exhausted: {len(batch)} 个脚本未在剩余预算内抓完，已跳过"
                    )
        return visited

    def _resolve_micro_frontends(self, report: ScanReport, root_host: str) -> None:
        """RG-TODO-001a：解析微前端入口，并在显式开启时把它们当作额外扫描种子。

        闸门（缺一不可，对应 ARCHITECTURE 原则 1）：
          1. `Options.fanout` 为真
          2. 主机与目标**同组织**（末两级域名相同）
          3. 不超过 `Options.fanout_max_hosts`，每台另有 `fanout_max_pages` 预算

        关闭时（默认）：只填 `report.micro_frontends`，**一个请求都不发**。
        """
        entries = list(self._microfrontend_entries)
        if not entries:
            return
        summary = microfrontend.summarize(entries)
        target_host = (urlsplit(report.target).hostname or root_host or "").lower()

        selected: list[MicroFrontendEntry] = []
        skipped: list[str] = []
        if entries:
            if not self.options.fanout:
                skipped = [
                    f"{entry.host} (fanout disabled; evidence only)"
                    for entry in entries
                ]
            else:
                selected = microfrontend.select_fanout_hosts(
                    entries, target_host, max_hosts=self.options.fanout_max_hosts
                )
                picked = {entry.host for entry in selected}
                for entry in entries:
                    if entry.host in picked or entry.host.split(":")[0] == target_host:
                        continue
                    reason = (
                        "different organisation"
                        if not microfrontend.same_org(entry.host, target_host)
                        else "fanout host budget"
                    )
                    skipped.append(f"{entry.host} ({reason})")

        report.micro_frontends = {
            **summary,
            "enabled": bool(self.options.fanout),
            "target_host": target_host,
        }
        report.fanout_targets = sorted({entry.url for entry in selected})
        report.fanout_skipped = sorted(set(skipped))

    def _run_fanout(self, report: ScanReport) -> None:
        """RG-TODO-001a：真的去扫扇出目标（v1.5.0 起只有登记、没有执行）。

        设计要点：
        * **每个子主机独立 Scanner + 独立预算**，绝不共用 `--max-pages`，
          否则子站会挤掉主目标的页面配额；
        * 子站的 `fanout=False`，**不允许二级扇出**（防连锁、防跑飞）；
        * 结果只做**汇总**（接口/发现/JS 挂到主报告 + 逐主机摘要），
          不把子站页面混进主 `pages`，否则主目标的画像会被污染；
        * 任何子站失败只记 `errors`，不影响主报告。
        """
        if not self.options.fanout or not report.fanout_targets:
            return
        deadline = time.monotonic() + max(10.0, float(self.options.fanout_time_budget))
        results: list[dict] = []
        for url in report.fanout_targets:
            if time.monotonic() > deadline:
                report.errors.append(
                    f"fanout budget exhausted: 剩余 {len(report.fanout_targets) - len(results)} 台未扫"
                    f"（--fanout-time-budget={self.options.fanout_time_budget}s）"
                )
                break
            host = urlsplit(url).hostname or url
            sub_options = replace(
                self.options,
                max_pages=max(1, int(self.options.fanout_max_pages)),
                # 子站不再扇出：防二级连锁
                fanout=False,
                # 子站不需要再跑动态/AI，避免预算爆掉
                dynamic=False,
                ai=False,
            )
            started = time.monotonic()
            try:
                sub_scanner = Scanner(sub_options, self.headers, self.settings)
                sub_report = sub_scanner.scan(url)
            except Exception as exc:  # 子站任何异常都不该拖垮主扫描
                report.errors.append(f"fanout {host}: {type(exc).__name__}: {exc}")
                results.append({"host": host, "url": url, "error": f"{type(exc).__name__}: {exc}"})
                continue
            elapsed = round(time.monotonic() - started, 2)
            summary = {
                "host": host,
                "url": url,
                "pages": len(sub_report.pages),
                "endpoints": len(sub_report.endpoints),
                "javascript": len(sub_report.javascript_urls),
                "findings": len(sub_report.findings),
                "entry_status": sub_report.entry_status,
                "seconds": elapsed,
            }
            results.append(summary)
            # 汇总：子站接口/发现/JS 并入主报告（去重交给下游 sorted(set())）
            report.endpoints.extend(sub_report.endpoints)
            report.findings.extend(sub_report.findings)
            report.javascript_urls.extend(sub_report.javascript_urls)
            report.external_evidence.extend(sub_report.external_evidence)
            report.errors.extend(f"fanout {host}: {item}" for item in sub_report.errors)
        report.fanout_results = results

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
            try:
                browser = playwright.firefox.launch(**launch_options)
            except Exception:
                # RG-BUG-024：默认路径找不到浏览器时，按已知位置兜底重试一次
                fallback = browser_executable_candidates()
                if not fallback:
                    raise
                launch_options["executable_path"] = fallback[0]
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

    # 上下文路径变体：只取"目录本身 + 三种容器默认首页"，不做字典爆破
    CONTEXT_PATH_SUFFIXES = ("/", "/index.jsp", "/login.jsp", "/index.do")
    CONTEXT_PATH_MAX_SEEDS = 6

    @staticmethod
    def _context_path_seeds(base_url: str, root_host: str) -> list[str]:
        """从目标自身信息推候选上下文名（RG-BUG-015）。

        只用三处**本来就在手里**的东西，不引入任何字典：
          1. 域名标签（`hr.example.com` → `hr`）——Java 应用常按主机角色命名
          2. 入口路径首段（`/templates/index/x.jsp` → `templates`）
          3. 入口页标题里的 ASCII 词（中文标题一般提取不到，属正常）
        通用后缀/顶级域不算种子，避免把 `www`/`com` 当上下文去打。
        """
        seeds: list[str] = []
        seen: set[str] = set()

        def push(value: str) -> None:
            token = value.strip().lower()
            if (
                not token
                or token in seen
                or token in CONTEXT_PATH_STOPWORDS
                or len(token) > 24
                or not token.isascii()
            ):
                return
            seen.add(token)
            seeds.append(token)

        for label in (root_host or "").split("."):
            push(label)
        entry = (urlsplit(base_url).path or "").split("/")
        for segment in entry[:2]:
            push(segment)
        return seeds[: Scanner.CONTEXT_PATH_MAX_SEEDS]

    def _context_path_candidates(
        self,
        report: ScanReport,
        base_url: str,
        root_host: str,
    ) -> list[str]:
        # 入口正常就别猜了——上下文路径探测只在"整站 404"时才有意义
        if any(
            page.status is not None and page.status < 400 and not page.error
            for page in report.pages
        ):
            return []
        results: list[str] = []
        for seed in self._context_path_seeds(base_url, root_host):
            for suffix in self.CONTEXT_PATH_SUFFIXES:
                results.append(f"/{seed}{suffix}")
        return results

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
        # RG-BUG-015：入口 404 且是 Java 容器时，应用多半挂在上下文路径下，
        # 只探固定清单会 0 产出（Tomcat 根 404 是常态，不是"目标没东西"）。
        for raw in self._context_path_candidates(report, base_url, root_host):
            evidence.append(PathEvidence(raw, raw, "context_path", base_url, "", 70))

        # RG-COMPOSE-005：把构建期 API 基址回填进接口清单。
        # 业务代码 `get("/sys/user/list")` 实际请求的是 `<baseURL>/sys/user/list`，
        # 只报相对路径的话使用者点开永远是 SPA 首页（target-5.example 实测）。
        # 改写只针对通过 should_apply_env_prefix() 的路径，噪声路径原样保留。
        # 只记录基址；**改写放到流水线最后一步**（见 _apply_env_base 调用处）。
        # 提前改写会让"兜底页剔除"失效：探针是拿未加前缀的路径判的，
        # 路径一变就匹配不上，SPA 首页壳路径会整体回流（实测 397 → 623）。
        api_prefix = detect_env_api_prefix(evidence)
        if api_prefix and api_prefix not in report.api_bases:
            report.api_bases.append(api_prefix)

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
        # RG-BUG-015：敏感路径按中间件分组轮转，避免字母序靠前的通用路径
        # 把 standalone_sensitive 的小预算吃光（实测 JBoss 那组一条都没探到）。
        sensitive_rank: dict[str, int] = {}
        sensitive_raw = [
            (
                *sensitive_path_rank(item.components[0] if item.components else ""),
                item.url,
            )
            for item in candidates
            if item.candidate_kind == "standalone_sensitive"
        ]
        # 组内按"该前缀在组定义中的位置"排（我按出事严重度排过），不按字母序
        sensitive_raw.sort(key=lambda entry: (entry[0], entry[1], entry[2]))
        sensitive_entries = [(group, url) for group, _sub, url in sensitive_raw]
        for rank, (_group, url) in enumerate(interleave_sensitive(sensitive_entries)):
            sensitive_rank[url] = rank
        # RG-DISC-006：按证据等级分桶排序后再分配预算；分数只做桶内次序，
        # 避免 contextual/低值类型把 direct_endpoint 的预算吃光。
        probe_order = sorted(
            candidates,
            key=lambda item: (
                PROBE_KIND_PRIORITY.get(item.candidate_kind, DEFAULT_PROBE_PRIORITY),
                -item.score,
                sensitive_rank.get(item.url, 0),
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

    def _probe_soap(self, report: ScanReport, base_url: str, root_host: str) -> None:
        """发现 SOAP / WSDL 服务面（RG-SOAP-001）。

        HTTP 扫描器只认 ``.do`` / ``.jsp`` / ``.action`` 这类后缀，``/services/*?wsdl``
        这种端点到目前为止从来没被请求过 —— 而企业 Java 系统的 SOAP 同步接口
        普遍不做鉴权，WSDL 直接给出 createUser / initSql / isExecuteSql 这类方法，
        参数还直接拼进 SQL。这里按厂商默认路径有界地探一轮：

        目录列举页 / 已知 ``/services/<name>`` -> 服务名集合 -> ``?wsdl`` -> 方法清单。
        """
        if not self.options.discover:
            return
        max_services = 12
        fetched: set[str] = set()
        service_names: set[str] = set()

        def fetch_text(url: str) -> str:
            if url in fetched:
                return ""
            fetched.add(url)
            try:
                # RG-BUG-023：SOAP 根路径探测**不跟随重定向**。这里只需要判「该路径是不是
                # 服务列举页 / WSDL 本身」，跟到 302 的落点（登录页）没有任何信息量；
                # 而当站点把所有未知路径 302 到 http://host:80 这类黑洞端口时，每次跟随
                # 要吃满一个 connect 超时 × MAX_REQUEST_RETRIES —— 实测 28 个根路径候选
                # 让整趟扫描卡住 20 分钟以上，且重定向链的响应体不关会留下 CLOSE-WAIT。
                page, body = self._fetch(url, allow_redirects=False)
            except Exception as exc:
                report.errors.append(f"soap probe: {type(exc).__name__}: {exc}")
                return ""
            # 注意：XFire/Axis 的服务列表页常以 404 状态码返回正文
            # （/services/ -> 404 + "Available Services:" 列表），
            # 所以这里不能按状态码丢包，只挡传输层错误。
            if page.error or page.status is None:
                return ""
            if not self._in_scope(page.final_url or url, root_host):
                return ""
            limit = MAX_PROBE_BYTES * 4
            return body[:limit] if len(body) > limit else body

        # 1) 已经见过的 /services/<name> 形态地址（JS/页面里出现过的）
        seen_urls = list(report.endpoints) + list(report.discovered_urls)
        for candidate in seen_urls:
            try:
                path = urlsplit(candidate).path.rstrip("/")
            except ValueError:
                continue
            if "/services/" in path:
                tail = path.rsplit("/services/", 1)[-1]
                if re.fullmatch(r"[A-Za-z_][\w.\-]*", tail or ""):
                    service_names.add(tail)

        # 2) 厂商默认 SOAP 根路径有界试探：域名根 + 应用上下文下 两种形态都试
        #    （RG-SOAP-003：只试域名根会漏掉 CXF 部署在 /<app>/webservice/ 的常态形态）
        direct_wsdls: list[str] = []

        def collect_listing(text: str, page_url: str) -> None:
            """列举页上一旦出现 ?wsdl 链接就直接用，不再靠猜服务名拼路径。"""
            for url in wsdl_urls_from_listing(text, page_url):
                if url not in direct_wsdls and len(direct_wsdls) < max_services * 3:
                    direct_wsdls.append(url)
            service_names.update(service_names_from_listing(text, base_url))

        for root in soap_root_candidates(base_url)[:MAX_SOAP_ROOTS]:
            if len(direct_wsdls) >= max_services or len(service_names) >= max_services:
                break
            text = fetch_text(root)
            if not text:
                continue
            if looks_like_wsdl(text):
                # 根路径直接就是一个 WSDL
                parsed = parse_wsdl(text, root)
                if parsed.operations:
                    report.endpoints.append(root)
                    report.findings.extend(soap_build_findings(parsed))
                    return
                continue
            collect_listing(text, root)

        confirmed = 0
        seen_parsed: set[str] = set()
        # 语义去重：同一个服务可能被多条路径命中（列举页给的 //services/X、
        # 兜底拼的 /services/X、应用上下文下的变体…），URL 不同但服务同一个。
        # 按「命名空间 + 方法集合」判重，否则一个服务会被数好遍。
        seen_services: set[tuple[str, tuple[str, ...]]] = set()

        def confirm(wsdl_url: str, service_url: str = "") -> bool:
            nonlocal confirmed
            if wsdl_url in seen_parsed:
                return False
            seen_parsed.add(wsdl_url)
            text = fetch_text(wsdl_url)
            if not text or not looks_like_wsdl(text):
                return False
            parsed = parse_wsdl(text, service_url or wsdl_url)
            if not parsed.operations:
                return False
            fingerprint = (parsed.namespace or "", tuple(sorted(parsed.operation_names)))
            if fingerprint in seen_services:
                return False
            seen_services.add(fingerprint)
            confirmed += 1
            endpoint = service_url or wsdl_url
            if endpoint not in report.endpoints:
                report.endpoints.append(endpoint)
            report.findings.extend(soap_build_findings(parsed))
            return True

        # 2b) 列举页给出的 WSDL 优先级最高（地址是页面自己说的，不用猜）
        for wsdl_url in direct_wsdls[:max_services]:
            confirm(wsdl_url)

        # 3) 兜底：仍然按服务名拼常见路径（列举页没给链接时）
        names = sorted(service_names)
        if not names:
            if confirmed:
                print(f"[*] SOAP: 确认 {confirmed} 个未授权 WSDL 端点")
            return
        if len(names) > max_services:
            print(f"[*] SOAP: 发现 {len(names)} 个服务，按上限只验证 {max_services} 个")
        base_parts = urlsplit(base_url)
        for name in names[:max_services]:
            origin = f"{base_parts.scheme}://{base_parts.netloc}"
            for service_url in (
                f"{origin}/services/{name}",
                f"{origin}/webservice/{name}",
                f"{base_url.rstrip('/')}/services/{name}",
                f"{base_url.rstrip('/')}/{name}",
            ):
                if confirm(f"{service_url}?wsdl", service_url):
                    break
        if confirmed:
            print(f"[*] SOAP: 确认 {confirmed} 个未授权 WSDL 端点")

    @staticmethod
    def _is_noise_endpoint(url: str) -> bool:
        """静态资源/语言包路径不是接口。

        RG-BUG-019：站点根的一级目录（`/js/`、`/assets/`、`/mock/`…）里放的不是接口。
        Vue/date-fns 的 locale 模块名会以 `/js/ar-sa`、`/js/en-gb` 形态被当成接口
        提出来（target-5.example 实测 40 条），数量上不惊人，但会把接口清单的
        整体可信度拉低。只比较**第一段**，避免误杀 `/api/sys/upload/img` 这类合法路径。
        """
        path_lower = urlsplit(url).path.lower()
        # 站点根 `/` 本身不是接口。`/mce_host` 这类 tinymce 内部标识
        # 会被提取成 `https://mce_host/`，路径同样是 `/`，一并挡掉（RG-BUG-020）。
        if not path_lower or path_lower == "/":
            return True
        if path_lower.endswith(NOISE_EXT) or any(
            prefix in path_lower for prefix in NOISE_PREFIX
        ):
            return True
        root_segment = path_lower.strip("/").split("/", 1)[0]
        return root_segment in NON_API_ROOT_SEGMENTS

    @staticmethod
    def _apply_env_base(urls: list[str], prefix: str) -> list[str]:
        """给接口清单补上 API 基址并去重（保持顺序）。"""
        result: list[str] = []
        seen: set[str] = set()
        for url in urls:
            parts = urlsplit(url)
            path = parts.path or "/"
            if should_apply_env_prefix(path, prefix):
                url = urlunsplit(parts._replace(path=prefix + path))
            if url not in seen:
                seen.add(url)
                result.append(url)
        return result

    @staticmethod
    def _append_known_risk_findings(report: ScanReport) -> None:
        """RG-1.5.0：把「路径本身即风险」的接口补进发现。

        cmp.zsins.com 的 `/wls-wsat/CoordinatorPortType` 被工具**正确收录**，
        但发现数 0 —— 认得出路径却不认识含义，等于把判断成本全丢给使用者。
        这里只对**有状态证据**的 URL 报告：
          - 探针探过且状态是 2xx/3xx，或
          - 该 URL 真的被抓成过页面（report.pages）
        没探过的、404 的一律不报，避免为了凑发现而刷路径。
        """
        status_by_url: dict[str, int | None] = {}
        for candidate in report.discovery_candidates:
            if candidate.probed:
                status_by_url[_url_identity(candidate.url)] = candidate.status
        fetched = {_url_identity(page.final_url or page.url) for page in report.pages}
        targets = list(report.endpoints) + list(report.endpoints_catch_all)
        # 粒度是「每主机每类攻击面一条」，不是每路径一条。
        # audit 实测：`/actuator/metrics/*` 24 条子路径各报一条 → 5 条真发现被淹成 35 条。
        # "这台主机暴露了 actuator" 是一个结论，子路径数量记进 occurrences。
        seen: dict[tuple[str, str], Finding] = {}
        for url in targets:
            identity = _url_identity(url)
            status = status_by_url.get(identity)
            reachable = False
            if status is not None and 200 <= int(status) < 400:
                reachable = True
            elif identity in fetched:
                reachable = True
            if not reachable:
                continue
            host = (urlsplit(url).hostname or "").lower()
            for finding in known_path_findings(url):
                key = (finding.kind, host)
                previous = seen.get(key)
                if previous is None:
                    seen[key] = finding
                    report.findings.append(finding)
                    continue
                previous.occurrences += 1

    @staticmethod
    def _split_catch_all_endpoints(report: ScanReport) -> tuple[list[str], list[str]]:
        """RG-BUG-018：剔除已探明是「兜底页/壳页」的路径。

        探针阶段其实已经把这类路径判为 rejected（证据是「响应与 not-found 基线同摘要」），
        但 `report.endpoints` 保存的是**提取清单**，探针结论并没有回写到里面，
        于是报告的「接口 N」把兜底页一起算了进去。

        target-5.example 实测：120 个候选里 116 个命中 not-found 基线（SPA catch-all），
        但 1101 个接口一个没少 —— 虚高一个数量级，用户看到的就是「接口数不可信」。

        只剔除有**探针实证**的兜底页：
          - `uniform` 为真（同摘要 ≥3 次，且与基线一致）
          - 或 rejected 且 error 正是 "matches not-found baseline"
        未探测过的路径、401/403（认证墙）、405（方法不允许）一律保留 —— 它们是真接口。

        RG-1.5.0 两处收紧：
          1. **3xx 判兜底必须靠"同一 Location"**。10.28.0.37 实测：22 条 `/modules/*`
             全是 302 跳 `/login`、空 body —— 那是**重定向型兜底**，与 SPA 壳页是两件事。
             所以 3xx 只有 `uniform`（同摘要/同 Location ≥3 次）才算兜底；
             各自跳向不同地址的 3xx 是**真重定向**，必须留在接口清单里。
          2. **互斥不变式**：同一个 URL 不允许同时出现在 endpoints 与 endpoints_catch_all。
        """
        catch_all: set[str] = set()
        for candidate in report.discovery_candidates:
            if not candidate.probed:
                continue
            if candidate.uniform:
                catch_all.add(_url_identity(candidate.url))
                continue
            # 「响应体等于 not-found 基线」这条只对 2xx 成立：3xx 的 body 通常为空，
            # 空 == 空 会制造假匹配（10.28.0.37 的 302 就是这么被判成壳页的）。
            if candidate.status is not None and 300 <= int(candidate.status) < 400:
                continue
            if not candidate.accepted and (candidate.error or "").strip() == "matches not-found baseline":
                catch_all.add(_url_identity(candidate.url))
        if not catch_all:
            return report.endpoints, []
        # 互斥：先按 catch_all 分桶，再保证 dropped 里的 URL 不会同时留在 kept
        dropped = [url for url in report.endpoints if _url_identity(url) in catch_all]
        dropped_ids = {_url_identity(url) for url in dropped}
        kept = [url for url in report.endpoints if _url_identity(url) not in dropped_ids]
        return kept, dropped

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
        report = ScanReport(
            target=normalized, started_utc=utc_now(), tool_version=__version__
        )
        self._reset_stats()
        self._microfrontend_entries: list[microfrontend.MicroFrontendEntry] = []
        # RG-1.5.0：Shiro-550 指纹。被动检测几乎不可能触发 —— 服务端只在**收到无效
        # rememberMe** 时才回 `deleteMe`。10.28.0.37 这条是手工 curl 才发现的，
        # 工具应当自己发出这一次（单条 GET，带无效 cookie，无破坏性）。
        self._probe_shiro_fingerprint(report, normalized)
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
                # RG-SOAP-001：SOAP/WSDL 是独立协议面，必须单独探（HTTP 后缀规则覆盖不到）
                self._probe_soap(report, normalized, root_host)

        report.discovered_urls = sorted(visited | script_seen | set(report.discovered_urls))
        report.javascript_urls = sorted(set(report.javascript_urls))
        # RG-TODO-001a：从已抓到的 JS 页面里解析微前端入口表。
        # 纯静态、零请求；是否扇出由 Options.fanout 三重闸门决定。
        self._resolve_micro_frontends(report, root_host)
        # RG-TODO-001a：真的去扫扇出目标（默认不开，只有 --fanout 才走到这里）
        self._run_fanout(report)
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
                # RG-BUG-022：规范链接/库文档/正则残留不是"主机证据"，会把真主机淹掉
                if normalized and not is_informative_external_host(normalized):
                    continue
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
        target_host = (urlsplit(report.target).hostname or "").lower()
        for url in report.endpoints:
            if self._is_noise_endpoint(url):
                continue
            # RG-1.5.0：前端 JS 里的「本机 agent/调试服务」地址不是目标接口。
            # 目标是本机时（扫 127.0.0.1）不启用该过滤，否则会把目标自己删光。
            host = (urlsplit(url).hostname or "").lower()
            if host in CLIENT_LOCAL_HOSTS and host != target_host:
                continue
            stripped = _strip_cache_buster(url)
            endpoint_urls.setdefault(_url_identity(stripped), stripped)
        report.endpoints = sorted(endpoint_urls.values())
        # RG-BUG-018 / RG-BUG-021：已探明是兜底页的路径不再计入接口数，
        # 但**保留在 endpoints_catch_all 里**，避免把挂在别的主机上的真接口一并销毁。
        report.endpoints, report.endpoints_catch_all = self._split_catch_all_endpoints(report)
        # 先构建证据，再按证据来源过滤：vendor bundle 的宽泛串不进接口清单
        self._finalize_endpoint_evidence(report)
        report.endpoints = self._filter_vendor_endpoints(report)
        # RG-COMPOSE-005：所有过滤跑完之后，最后才把相对路径改写成真实地址。
        # 顺序很关键 —— 过滤（尤其兜底页剔除）依据的是探针打到的原始路径，
        # 先改写再过滤等于让探针结论全部失配。
        for prefix in report.api_bases:
            report.endpoints = self._apply_env_base(report.endpoints, prefix)
        # RG-1.5.0：已知高危路径（wls-wsat / actuator / druid / swagger / nacos …）。
        # 只在有探针状态证据时报告，避免给 404 路径瞎报。
        self._append_known_risk_findings(report)
        # RG-1.5.0：按 kind 语义去重。
        # 以前 key 含 evidence，于是「同一文件里 AES.encrypt/AES.decrypt/DES.encrypt…」
        # 被算成 6 条发现（aikefu、10.28.0.37 都实测到），"发现数"虚高 3–6 倍。
        # 但 internal_ip 这类**带具体取值**的不能合并：同文件 4 个不同内网 IP 是 4 条信息。
        unique_findings = merge_findings(report.findings)
        report.findings, report.findings_low_signal = self._split_findings(unique_findings)
        report.entry_status = self._entry_status(report)
        report.finished_utc = utc_now()
        return report

    @staticmethod
    def _split_findings(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
        """RG-TODO-002：把「证据形态不足」的发现分离出去，**不删除**。

        与 `_split_catch_all_endpoints` 同一套思路（RG-BUG-021 的教训：过滤写成删除
        会销毁证据）。分离后主列表只留能举证的发现，低信号进 `findings_low_signal`
        并带 `signal_reason`，人工仍可复查。

        不变式：`kept + low_signal == 传入清单` —— 由测试固化，防止以后又变成丢弃。
        """
        kept = [item for item in findings if item.signal != "weak"]
        low_signal = [item for item in findings if item.signal == "weak"]
        return kept, low_signal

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
            report.endpoints
            or report.javascript_urls
            or report.runtime_routes
            or report.runtime_evidence
            or report.findings_low_signal  # RG-TODO-002：弱证据也是证据，不能报"无证据"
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
