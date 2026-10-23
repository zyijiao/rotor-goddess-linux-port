from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit, urlunsplit

from .extractors import (
    NOISE_EXT,
    NOISE_PREFIX,
    amd_noise_spans,
    NON_API_ROOT_SEGMENTS,
    extract_env_base_urls,
    extract_interceptor_prefixes,
    extract_mount_declarations,
    extract_object_member_paths,
    extract_wrapper_calls,
    is_i18n_source,
    resolve_string_binding,
)
from .models import DiscoveryCandidate, PathEvidence


SENSITIVE_PATHS = [
    "/.env", "/.env.backup", "/.env.local", "/.env.production",
    "/.git/config", "/.git/HEAD", "/.svn/entries", "/.hg/store",
    "/WEB-INF/web.xml", "/WEB-INF/classes/application.properties",
    "/META-INF/MANIFEST.MF", "/actuator/health", "/actuator/env", "/actuator/mappings",
    "/swagger-ui.html", "/swagger-ui/index.html", "/swagger-resources",
    "/api-docs", "/v3/api-docs", "/v2/api-docs", "/graphql", "/graphiql",
    "/phpinfo.php", "/info.php", "/test.php", "/server-status", "/server-info",
    "/wp-admin/", "/wp-login.php", "/wp-content/", "/administrator/", "/manager/html",
    "/console", "/admin/", "/admin/index.php", "/backup/", "/backup.zip",
    "/backup.sql", "/dump.sql", "/logs/", "/log/", "/error.log",
    "/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/crossdomain.xml",
    "/clientaccesspolicy.xml", "/favicon.ico", "/.well-known/security.txt",
    "/debug/", "/debug/default/view", "/dev/", "/config.json", "/config.yml",
    "/config.yaml", "/api/", "/api/v1/", "/api/v2/", "/druid/index.html",
    "/druid/websession.html",
    # RG-BUG-015：按中间件分组补齐。之前只有 Tomcat 的 /manager/html，
    # 碰到 JBoss 靶站（8081）整组都没探过，等于对这类目标盲扫。
    # --- JBoss / WildFly ---
    "/jmx-console/", "/jmx-console/HtmlAdaptor", "/web-console/", "/admin-console/",
    "/invoker/JMXInvokerServlet", "/invoker/EJBInvokerServlet", "/status",
    # --- WebLogic / WebSphere ---
    "/console/login/LoginForm.jsp", "/wls-wsat/CoordinatorPortType",
    "/ibm/console", "/ibm/console/logon.jsp",
    # --- Jenkins / GitLab / SonarQube ---
    "/script", "/manage", "/api/json", "/sonar/", "/api/system/status",
    # --- Apache / Nginx / 目录索引 ---
    "/icons/", "/manual/", "/cgi-bin/", "/server-info", "/nginx_status",
    # --- 通用容器上下文 ---
    # 注意：**不要**在这里列举业务上下文名（/xxx/ 这类）。
    # 上下文路径由 scanner._context_path_candidates() 从目标自身的域名标签推导，
    # 推导出来的才是这个站点的，硬编码进来的只是上一个站点的记忆。
    "/app/", "/portal/", "/web/", "/ROOT/", "/manager/",
]

BACKUP_EXTS = [".bak", ".old", ".orig", ".save", ".swp", "~", ".backup", ".tmp", ".disabled"]
ARCHIVE_EXTS = [".zip", ".tar.gz", ".tgz", ".tar", ".7z", ".rar"]
# 归档/压缩变体只对"可打包的产物型文件"生成，避免 robots.txt.zip 这类噪声
ARCHIVE_ELIGIBLE_SUFFIXES = (
    ".php", ".jsp", ".do", ".action", ".asp", ".aspx", ".sql", ".db", ".sqlite",
    ".json", ".xml", ".csv", ".conf", ".config", ".ini", ".properties", ".yml",
    ".yaml", ".env", ".bak", ".zip", ".tar", ".gz", ".tgz", ".log",
)
# .min / .map 变体只对可压缩的前端代码有意义
MINIFIABLE_SUFFIXES = (".js", ".css")
ALT_EXT_MAP = {
    ".jsp": [".do", ".json", ".html", ".action", ".jsp.bak", ".jsp~"],
    ".do": [".jsp", ".json", ".html", ".action", ".do.bak", ".do~"],
    ".php": [".php.bak", ".php~", ".php.old", ".html", ".json"],
    ".asp": [".aspx", ".asp.bak", ".asp~", ".html", ".json"],
    ".aspx": [".asp", ".aspx.bak", ".aspx~", ".html", ".json"],
    ".html": [".htm", ".shtml", ".jsp", ".php", ".json"],
    ".json": [".xml", ".csv", ".yaml", ".yml"],
    ".xml": [".json", ".csv", ".yaml", ".yml"],
}

# RG-BUG-017：sourcemap 的 sourcesContent 会被当作 JS 扫一遍，里面的
# `./App.vue`、`src/api/geo.ts` 这类**源码文件相对路径**会被解析成
# `https://host/js/App.vue` 并进入接口清单（target-5.example 实测 595/1101）。
# 源码后缀与静态资源一样，都不是接口。
APP_ASSET_SEGMENTS = {
    "assets", "build", "chunk", "chunks", "css", "dist", "js", "javascript",
    "public", "resource", "resources", "static",
}
LOW_VALUE_SINGLETONS = {
    "alpha", "beta", "color", "height", "hue", "left", "opacity", "saturation",
    "size", "top", "value", "width", "x", "y",
}
# RG-BUG-007：URL 路径里不可能出现的字符。JS 里任意一个字符串字面量（正则片段、
# 报错文案、表达式残片）都会被当路径，于是一堆 `(string|element)`、`+ result.value });`
# 这类垃圾挤占了候选预算，把真实 API 挤出去。只保留 URL path 合法字符：
# 字母数字（含非 ASCII）、`- . _ ~ / % @`。
PATH_UNSAFE_RE = re.compile(r"[^\w\-.~/%~@]")


@dataclass(frozen=True, slots=True)
class FragmentRule:
    source_kind: str
    confidence: int
    pattern: re.Pattern[str]


FRAGMENT_RULES = (
    FragmentRule(
        "api_endpoint",
        93,
        re.compile(
            r"\b(?:const|let|var)\s+[$A-Za-z_][$\w]*\s*=\s*"
            r"[\"'](?P<path>https?://[^\"'\s<>\\]{2,300})[\"']\s*\+",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "api_endpoint",
        95,
        re.compile(
            r"(?:(?P<fetch>\bfetch)|(?:(?P<client>axios|[$A-Za-z_][$\w]*)\."
            r"(?P<method>get|post|put|delete|patch|request)))\s*\(\s*[\"'`](?P<path>[^\"'`]{2,300})[\"'`]",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "api_endpoint",
        95,
        re.compile(
            r"\b[A-Za-z_$][\w$]*\.open\s*\(\s*[\"'](?P<method>GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)[\"']\s*,\s*[\"'](?P<path>[^\"']{2,300})[\"']",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "api_endpoint",
        90,
        re.compile(
            r"(?:\$|jQuery)\.(?P<method>get|post|put|delete|patch)\s*\(\s*[\"'](?P<path>[^\"']{2,300})[\"']",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "api_endpoint",
        90,
        re.compile(
            # RG-BUG-004：axios 配置对象的 url + method 是**相邻显式字面量**，
            # 不是按函数名猜方法（STATUS §5 的禁令针对的是猜），因此可以安全提取。
            # RG-BUG-006：jQuery 写 `type:` 而不是 `method:`，两者等价。
            r"\burl\s*:\s*[\"'](?P<path>[^\"']{2,300})[\"']\s*,\s*"
            r"(?:method|type)\s*:\s*[\"'](?P<method>post|get|put|patch|delete|head|options)[\"']",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "api_endpoint",
        90,
        re.compile(
            r"\b(?:method|type)\s*:\s*[\"'](?P<method>post|get|put|patch|delete|head|options)[\"']\s*,\s*"
            r"url\s*:\s*[\"'](?P<path>[^\"']{2,300})[\"']",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "api_endpoint",
        90,
        re.compile(
            # RG-BUG-006：jQuery `$.ajax({ type: "POST", url: <表达式> + '/x' })`。
            # 与 axios 规则同理——method 与 url 都来自**同一个配置对象里的显式字面量**，
            # 不是猜。`type`/`url` 顺序不限；url 允许 `baseUrl + '/x'` 这种表达式，
            # 取表达式末尾那个字符串字面量。
            r"(?:\$|jQuery)\.ajax\s*\(\s*\{[^{}]{0,400}?"
            r"(?:method|type)\s*:\s*[\"'](?P<method>post|get|put|patch|delete|head|options)[\"']"
            r"[^{}]{0,400}?\burl\s*:\s*[^\"'\n,;]{0,200}?[\"'](?P<path>[^\"']{2,300})[\"']",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    FragmentRule(
        "api_endpoint",
        90,
        re.compile(
            r"(?:\$|jQuery)\.ajax\s*\(\s*\{[^{}]{0,400}?"
            r"\burl\s*:\s*[^\"'\n,;]{0,200}?[\"'](?P<path>[^\"']{2,300})[\"']"
            r"[^{}]{0,400}?"
            r"(?:method|type)\s*:\s*[\"'](?P<method>post|get|put|patch|delete|head|options)[\"']",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    FragmentRule(
        "api_endpoint",
        88,
        re.compile(
            r"(?:\$|jQuery)\.ajax\s*\(\s*\{[^}]*?\burl\s*:\s*[^\"'\n,;]{0,200}?[\"'](?P<path>[^\"']{2,300})[\"']",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    FragmentRule(
        "api_prefix",
        85,
        re.compile(r"\b(?:baseURL|baseUrl|basePath|apiPrefix|prefix|root)\s*[:=]\s*[\"'](?P<path>[^\"']{2,300})[\"']"),
    ),
    FragmentRule(
        "route",
        75,
        re.compile(r"\b(?:path|redirect)\s*:\s*[\"'](?P<path>[^\"']{2,300})[\"']", re.IGNORECASE),
    ),
    FragmentRule(
        "route",
        80,
        re.compile(
            r"(?:router|\$router)\.(?:push|replace|resolve)\s*\(\s*[\"'`]"
            r"(?P<path>[^\"'`]{2,300})[\"'`]",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "route",
        82,
        re.compile(
            r"\bhistory\.(?:pushState|replaceState)\s*\([^)]*?,\s*[^,)]*,\s*[\"'`]"
            r"(?P<path>[^\"'`]{2,300})[\"'`]\s*\)",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "route",
        82,
        re.compile(
            r"\b(?:window\.)?location\.hash\s*=\s*[\"'`](?P<path>[^\"'`]{2,300})[\"'`]",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "route",
        80,
        re.compile(
            r"\b(?:window\.open|(?:window\.)?location\.(?:assign|replace))\s*\(\s*[\"'`]"
            r"(?P<path>[^\"'`]{2,300})[\"'`]",
            re.IGNORECASE,
        ),
    ),
    FragmentRule(
        "generic",
        55,
        re.compile(r"\b(?:url|href|api|target|to)\s*[:=]\s*[\"'](?P<path>[^\"']{2,300})[\"']", re.IGNORECASE),
    ),
    FragmentRule(
        "component",
        35,
        re.compile(r"(?:import\s*\(|component\s*:)\s*[\"'](?P<path>[^\"']{2,300})[\"']", re.IGNORECASE),
    ),
    FragmentRule(
        "generic",
        45,
        re.compile(r"[\"'](?P<path>/[A-Za-z0-9_./?=&%~-]{2,300})[\"']"),
    ),
)

CLIENT_BASE_RE = re.compile(
    # RG-BUG-002：客户端可以是点号链（`c.a.create`、`axios.default.create`），
    # baseURL 的值可以是字符串字面量，也可以是变量（`baseURL: s`），
    # 变量再经 resolve_string_binding() 还原。
    r"\b(?:const|let|var)?\s*(?P<client>[A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:axios|[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\.\s*create\s*\(\s*\{"
    r"(?:(?!\}\s*\)).){0,2500}?\b(?:baseURL|baseUrl|basePath|apiPrefix)\s*[:=]\s*"
    r"(?:(?P<quote>[\"'])(?P<path>[^\"']{2,300})(?P=quote)|(?P<var>[A-Za-z_$][\w$]*))",
    re.IGNORECASE | re.DOTALL,
)
API_CLIENT_NAME_RE = re.compile(r"(?:api|http|request|client|service|ajax|xhr)", re.IGNORECASE)
API_PREFIX_SEGMENT_RE = re.compile(
    r"^(?:api(?:[-_]?v?\d+)?|gateway|backend|rest|rpc|services?|graphql|v\d+)$",
    re.IGNORECASE,
)
BACKEND_ENDPOINT_SEGMENT_RE = re.compile(
    r"^(?:controller|controllers|service|services|rest|rpc|action|actions|handler|handlers)$",
    re.IGNORECASE,
)
BACKEND_ENDPOINT_SUFFIX_RE = re.compile(
    r"(?:\.(?:action|do|json|noauth)|/(?:query|search|list|detail|create|update|delete|upload|download))$",
    re.IGNORECASE,
)
# RG-BUG-015：敏感路径按中间件分组。分组本身只用于**排序时轮转**——
# 静态清单是有限的、人工维护的，不存在"无限膨胀"问题；真正的风险是
# 按字母序探测时前面的通用路径把预算吃光（实测 JBoss 那组一条都没探到）。
# 组序 = 出事严重度：能直接接管服务的排最前。
SENSITIVE_PATH_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("jboss", ("/jmx-console", "/web-console", "/admin-console", "/invoker/", "/status")),
    ("weblogic", ("/console/login/", "/wls-wsat/", "/ibm/console")),
    ("ci", ("/script", "/manage", "/api/json", "/sonar/", "/api/system/status")),
    ("vcs-config", ("/.env", "/.git", "/.svn", "/.hg", "/config.json", "/config.y", "/crossdomain.xml")),
    ("java-meta", ("/WEB-INF/", "/META-INF/")),
    ("api-doc", ("/actuator", "/swagger", "/api-docs", "/v3/api-docs", "/v2/api-docs", "/graphql", "/druid/", "/api/")),
    ("dump", ("/backup", "/dump.sql", "/logs/", "/log/", "/error.log")),
    ("debug-shell", ("/phpinfo", "/info.php", "/test.php", "/server-status", "/server-info", "/nginx_status", "/debug", "/dev/")),
    ("cms", ("/wp-", "/administrator/", "/manager/html", "/console")),
    ("server-misc", ("/robots.txt", "/sitemap", "/favicon.ico", "/security.txt",
                     "/icons/", "/manual/", "/cgi-bin/", "/clientaccesspolicy.xml")),
)


def sensitive_path_group(path: str) -> int:
    """给敏感路径定组号；未识别的一律进最后一组（不与已知中间件抢预算）。"""
    return sensitive_path_rank(path)[0]


def sensitive_path_rank(path: str) -> tuple[int, int]:
    """(组号, 组内序号)。组内序号取该前缀在组定义里的位置——我按出事严重度排过，
    `/jmx-console` 就在 jboss 组的第一位。组内不再按字母序，否则
    `/admin-console` 会排在 `/jmx-console` 前面把预算占掉。
    """
    lowered = path.lower()
    for group_index, (_name, prefixes) in enumerate(SENSITIVE_PATH_GROUPS):
        for prefix_index, prefix in enumerate(prefixes):
            if lowered.startswith(prefix) or prefix in lowered:
                return group_index, prefix_index
    return len(SENSITIVE_PATH_GROUPS), 0


def interleave_sensitive(
    entries: list[tuple[int, str]],
    head_groups: int = 2,
) -> list[tuple[int, str]]:
    """把 (组号, 路径) 按组轮转排开，让每组都先摸到，避免一组吃光预算。

    前 ``head_groups`` 组（jboss / weblogic —— 直接接管服务的那两类）
    **整组排完**再进入轮转：它们各自只有 4~7 条，代价很小；
    而轮转 4 轮也未必能覆盖一组 7 条，会漏掉 `/invoker/JMXInvokerServlet` 这类关键项。

    同组内保持原有顺序（调用方已按严重度排过）。
    """
    buckets: dict[int, list[tuple[int, str]]] = {}
    for group, path in entries:
        buckets.setdefault(group, []).append((group, path))
    ordered: list[tuple[int, str]] = []
    head = sorted(group for group in buckets if group < head_groups)
    for group in head:
        ordered.extend(buckets.pop(group))
    while any(buckets.values()):
        for group in sorted(buckets):
            if buckets[group]:
                ordered.append(buckets[group].pop(0))
    return ordered


PROBE_KIND_FALLBACK_LIMITS = {
    "standalone_variant": 20,
    # 静态路径已按中间件分组，探测时组间轮转、组内按严重度排序。
    # 42 ≈ 10 组 × 4 轮，保证 jboss 这种一组 7 条也能被整组摸到
    "standalone_sensitive": 42,
    "standalone_route": 25,
    "standalone_generic": 20,
    "contextual_endpoint": 40,
    "declared_mount_endpoint": 40,
    "client_base_endpoint": 30,
    "client_base_namespace_endpoint": 60,
    "direct_endpoint": 120,
}

# RG-DISC-006：探测顺序按证据等级分桶（不按分数），避免高分支先吃光预算。
# 顺序对应 ARCHITECTURE §5.3，低值类型另有独立限额。
PROBE_KIND_PRIORITY = {
    "runtime_aligned_prefix_chain": 0,
    "linked_api": 1,
    # 同 bundle 内 client base + 拦截器前缀 + endpoint：证据强度与 linked_api 同级，
    # 因为它复现的是拦截器里的真实重写逻辑（RG-COMPOSE-004）
    "client_base_namespace_endpoint": 2,
    "app_mounted_api": 2,
    "inferred_api_prefix": 3,
    "declared_mount_endpoint": 4,
    "client_base_endpoint": 4,
    "direct_endpoint": 5,
    "contextual_endpoint": 6,
    "standalone_sitemap": 7,
    # RG-BUG-015：入口 404 时猜出来的应用上下文路径，证据强度接近 robots
    "standalone_context_path": 7,
    "standalone_robots": 8,
    "standalone_api_prefix": 9,
    "standalone_app_mount": 9,
    "standalone_component": 25,
    "standalone_generic": 20,
    "standalone_route": 15,
    "standalone_sensitive": 30,
    "standalone_variant": 31,
}
DEFAULT_PROBE_PRIORITY = 18


def _origin(base_url: str) -> str:
    parts = urlsplit(base_url)
    return urlunsplit((parts.scheme, parts.netloc, "", "", ""))


def normalize_fragment(value: str) -> str | None:
    raw = unquote(value.strip().strip("\"'"))
    if not raw or raw.startswith(("data:", "javascript:", "mailto:", "tel:", "#")):
        return None
    absolute = raw.startswith(("/", "//")) or "://" in raw
    # RG-BUG-007：没有前导斜杠、也不含 `/` 的裸字符串（`Object`、`RegExp`、`body`、
    # `message`、`目标`…）是 JS 标识符/文案，不是路径。以前一律补上 `/` 当路径用，
    # 结果这些词占满了候选预算。
    if not absolute and "/" not in raw:
        return None
    if raw.startswith("//"):
        parsed = urlsplit("http:" + raw)
    elif "://" in raw:
        parsed = urlsplit(raw)
    else:
        parsed = urlsplit(raw if raw.startswith("/") else "/" + raw)
    path = re.sub(r"/{2,}", "/", parsed.path or "/")
    if any(token in path for token in ("${", "{{", "}}", "<", ">", "\\")):
        return None
    # `"/a,/b"` 这类是字符串字面量被当成路径（如 `"x,y".indexOf(url)`），不是真实 URL
    if re.search(r",\s*/", path):
        return None
    # RG-BUG-007：只放行 URL path 合法字符，挡掉正则片段 / 报错文案 / 表达式残片
    if PATH_UNSAFE_RE.search(path):
        return None
    # `.`、`./`、`../` 段在 URL 里没有意义，先折叠再判断（`/.` → `/`，`/./a` → `/a`）
    if "." in _path_segments(path) or ".." in _path_segments(path):
        folded: list[str] = []
        for segment in _path_segments(path):
            if segment == ".":
                continue
            if segment == "..":
                if folded:
                    folded.pop()
                continue
            folded.append(segment)
        path = "/" + "/".join(folded)
    if path.lower().endswith(NOISE_EXT) or any(prefix in path.lower() for prefix in NOISE_PREFIX):
        return None
    if path != "/":
        path = path.rstrip("/")
    return f"{path}?{parsed.query}" if parsed.query else path


def _path_depth(path: str) -> int:
    return len([segment for segment in urlsplit(path).path.split("/") if segment])


def _path_segments(path: str) -> list[str]:
    return [segment for segment in urlsplit(path).path.split("/") if segment]


def _api_prefix_score(item: PathEvidence) -> int:
    lowered = item.path.lower()
    score = item.confidence
    if item.source_kind == "api_prefix":
        score += 25
    if lowered == "/api" or lowered.startswith("/api/"):
        score += 35
    return score


def _endpoint_score(item: PathEvidence) -> int:
    segments = _path_segments(item.path)
    depth = len(segments)
    score = item.confidence
    if item.source_kind == "api_endpoint":
        score += 15
    if depth >= 2:
        score += 25
    else:
        score -= 45
    if any(re.fullmatch(r"[A-Z][A-Z0-9_-]*", segment) for segment in segments):
        score += 20
    if depth == 1 and segments and segments[0].lower() in LOW_VALUE_SINGLETONS:
        score -= 40
    return score


def _trusted_inferred_prefix(item: PathEvidence) -> bool:
    if item.source_kind != "api_prefix" or item.confidence < 90:
        return False
    if not item.raw.strip().startswith(("/", "http://", "https://")):
        return False
    segments = _path_segments(item.path)
    return 0 < len(segments) <= 2 and any(
        API_PREFIX_SEGMENT_RE.fullmatch(segment) for segment in segments
    )


def _backend_shaped_endpoint(item: PathEvidence) -> bool:
    if item.source_kind not in {"api_endpoint", "generic"}:
        return False
    segments = _path_segments(item.path)
    if len(segments) < 2:
        return False
    if any(BACKEND_ENDPOINT_SEGMENT_RE.fullmatch(segment) for segment in segments):
        return True
    if len(segments) >= 3 and segments[0].lower() == segments[1].lower():
        return True
    return bool(BACKEND_ENDPOINT_SUFFIX_RE.search(urlsplit(item.path).path))


def _runtime_confirmed_prefix_suffixes(
    prefix: PathEvidence,
    items: list[PathEvidence],
) -> set[str]:
    prefix_path = urlsplit(prefix.path).path.rstrip("/")
    if not prefix_path:
        return set()
    static_paths = {
        urlsplit(item.path).path
        for item in items
        if item.provenance != "runtime" and item.source_kind in {"api_endpoint", "generic"}
    }
    confirmed: set[str] = set()
    for item in items:
        if item.provenance != "runtime" or item.source_kind != "api_endpoint":
            continue
        runtime_path = urlsplit(item.path).path
        if not runtime_path.startswith(prefix_path + "/"):
            continue
        suffix = runtime_path[len(prefix_path) :]
        if suffix in static_paths:
            confirmed.add(suffix)
    return confirmed


def _path_family_key(path: str) -> str:
    segments = _path_segments(path)
    if not segments:
        return "/"
    if len(segments) == 1:
        return "/" + segments[0].lower()
    return "/" + "/".join(segment.lower() for segment in segments[:2])


def _prefix_chain_candidate(item: PathEvidence) -> bool:
    if item.provenance == "runtime" or item.source_kind not in {"generic", "api_prefix"}:
        return False
    if urlsplit(item.path).query:
        return False
    depth = _path_depth(item.path)
    return 0 < depth <= 2 and not _backend_shaped_endpoint(item)


def _segment_subsequence_index(haystack: list[str], needle: list[str]) -> int:
    lowered_haystack = [segment.lower() for segment in haystack]
    lowered_needle = [segment.lower() for segment in needle]
    for index in range(len(haystack) - len(needle) + 1):
        if lowered_haystack[index : index + len(needle)] == lowered_needle:
            return index
    return -1


def _runtime_aligned_prefix_anchors(
    items: list[PathEvidence],
) -> list[tuple[tuple[PathEvidence, ...], PathEvidence, PathEvidence]]:
    anchors: dict[tuple[str, str, str], tuple[tuple[PathEvidence, ...], PathEvidence, PathEvidence]] = {}
    static_endpoints = [
        item
        for item in items
        if item.provenance != "runtime"
        and item.source_kind in {"api_endpoint", "generic"}
        and _path_depth(item.path) >= 2
    ]
    prefix_candidates = [item for item in items if _prefix_chain_candidate(item)]
    for runtime in items:
        if runtime.provenance != "runtime" or runtime.source_kind != "api_endpoint":
            continue
        runtime_segments = _path_segments(runtime.path)
        for endpoint in static_endpoints:
            endpoint_segments = _path_segments(endpoint.path)
            if len(endpoint_segments) >= len(runtime_segments):
                continue
            if [segment.lower() for segment in runtime_segments[-len(endpoint_segments):]] != [
                segment.lower() for segment in endpoint_segments
            ]:
                continue
            endpoint_start = len(runtime_segments) - len(endpoint_segments)
            matches: list[tuple[int, int, PathEvidence]] = []
            for prefix in prefix_candidates:
                prefix_segments = _path_segments(prefix.path)
                index = _segment_subsequence_index(runtime_segments, prefix_segments)
                if index < 0 or index >= endpoint_start or index + len(prefix_segments) > endpoint_start:
                    continue
                matches.append((index, len(prefix_segments), prefix))
            if not matches:
                continue
            matches.sort(key=lambda item: (item[0], -item[1], -item[2].confidence, item[2].path))
            chain: list[PathEvidence] = []
            cursor = 0
            for index, _, prefix in matches:
                if index < cursor:
                    continue
                chain.append(prefix)
                cursor = index + len(_path_segments(prefix.path))
                if cursor >= endpoint_start:
                    break
            if not chain or cursor != endpoint_start:
                continue
            prefix_path = _join_fragments(*(item.path for item in chain))
            if _join_fragments(prefix_path, endpoint.path) != runtime.path:
                continue
            key = (prefix_path, endpoint.source_url, _path_family_key(endpoint.path))
            anchors[key] = (tuple(chain), endpoint, runtime)
    return list(anchors.values())


def extract_path_evidence(text: str, source_url: str) -> list[PathEvidence]:
    linked_prefixes: dict[int, str] = {}
    linked_clients: set[str] = set()
    client_bases: list[tuple[str, str, int]] = []
    for match in CLIENT_BASE_RE.finditer(text):
        client = match.group("client")
        linked_clients.add(client.lower())
        raw = match.group("path")
        position = match.start("path")
        if raw is None:
            # baseURL 是变量：用同一文件内的字符串绑定还原（RG-BUG-002）
            variable = match.group("var")
            raw = resolve_string_binding(text, variable, match.start("var"))
            position = match.start("var")
        if not raw:
            continue
        if match.group("path") is not None and position >= 0:
            linked_prefixes[position] = f"client:{client.lower()}"
        client_bases.append((raw, client.lower(), position))
    # RG-COMPOSE-005：构建期 env 配置里的 API 基址（Vue CLI / DefinePlugin 形态）。
    # 只收"能落成同源路径前缀"的：跨域基址（如文件服务器）路径会归一成 "/" 而被跳过，
    # 绝对 URL 还要求 host 与来源脚本同源，避免把别的主机的 /api 套到本机路径上。
    source_host = (urlsplit(source_url).hostname or "").lower()
    for key, raw_url in extract_env_base_urls(text):
        base_path = normalize_fragment(raw_url)
        if not base_path or base_path == "/":
            continue
        if "://" in raw_url or raw_url.startswith("//"):
            target = raw_url if "://" in raw_url else "http:" + raw_url
            host = (urlsplit(target).hostname or "").lower()
            if host and source_host and host != source_host:
                continue
        client_bases.append((raw_url, f"env:{key}", -1))
    # RG-NOISE-005：AMD 模块名（define/require 依赖）不是业务路径
    noise_spans = amd_noise_spans(text)
    noise_source = is_i18n_source(source_url)
    evidence: dict[tuple[str, str, str, str], PathEvidence] = {}
    for rule in FRAGMENT_RULES:
        for match in rule.pattern.finditer(text):
            if noise_spans and any(start <= match.start() <= end for start, end in noise_spans):
                continue
            if noise_source and rule.source_kind in {"route", "generic", "component"}:
                continue
            raw = re.sub(r"\$\{[^{}]{1,200}\}", "EXPR", match.group("path"))
            if rule.source_kind == "route" and raw.startswith("#"):
                raw = raw[1:]
            path = normalize_fragment(raw)
            if not path:
                continue
            method = ""
            if "method" in match.groupdict() and match.group("method"):
                method = match.group("method").upper()
            elif "fetch" in match.groupdict() and match.group("fetch"):
                method = "GET"
            relation_id = linked_prefixes.get(match.start("path"), "")
            client = match.groupdict().get("client")
            if client and client.lower() not in {"axios", "$", "jquery"}:
                relation_id = f"client:{client.lower()}"
            source_kind = rule.source_kind
            if (
                source_kind == "api_endpoint"
                and client
                and client.lower() not in {"axios", "$", "jquery"}
                and client.lower() not in linked_clients
                and not API_CLIENT_NAME_RE.search(client)
            ):
                source_kind = "generic"
                method = ""
            confidence = rule.confidence
            lowered = path.lower()
            if "/api/" in lowered or lowered.startswith("/api"):
                confidence += 8
            if re.search(r"/[A-Z][A-Z0-9_-]*(?:/|$)", path):
                confidence += 5
            item = PathEvidence(
                raw,
                path,
                source_kind,
                source_url,
                method,
                min(confidence if source_kind == rule.source_kind else 45, 100),
                relation_id,
                match.start("path"),
            )
            key = (item.path, item.source_kind, item.method, item.relation_id)
            previous = evidence.get(key)
            if previous is None or item.confidence > previous.confidence:
                evidence[key] = item

    def add_item(item: PathEvidence) -> None:
        key = (item.path, item.source_kind, item.method, item.relation_id)
        previous = evidence.get(key)
        if previous is None or item.confidence > previous.confidence:
            evidence[key] = item

    # RG-EXTRACT-002：薄封装调用 l("api/x") —— 关系来自包装函数体里的 client 实例
    for raw, method, client, _wrapper, position in extract_wrapper_calls(text):
        path = normalize_fragment(raw)
        if not path:
            continue
        relation_id = f"client:{client.lower()}" if client else ""
        add_item(
            PathEvidence(
                raw,
                path,
                "api_endpoint",
                source_url,
                method,
                88 if relation_id else 85,
                relation_id,
                position,
            )
        )
    # RG-EXTRACT-002：对象成员拼接 Api.user + "/list"
    for raw in extract_object_member_paths(text):
        path = normalize_fragment(raw)
        if not path:
            continue
        add_item(PathEvidence(raw, path, "api_endpoint", source_url, "", 80, "", -1))
    # RG-COMPOSE-001：显式声明的应用挂载前缀（publicPath / router base / basePath）
    for mount in extract_mount_declarations(text):
        normalized = normalize_fragment(mount)
        if not normalized or normalized == "/":
            continue
        add_item(
            PathEvidence(
                mount,
                normalized,
                "app_mount",
                source_url,
                "",
                90,
                "",
                -1,
                "declared",
            )
        )
    # RG-COMPOSE-004：axios client base（支持 `baseURL: 变量` 的间接写法）
    for raw, client, position in client_bases:
        path = normalize_fragment(raw)
        if not path or path == "/":
            continue
        add_item(
            PathEvidence(raw, path, "client_base", source_url, "", 92, f"client:{client}", position)
        )
    # RG-COMPOSE-004：请求拦截器按条件重写 URL 的前缀。
    # relation_id 记录"所属 client 实例 + 触发条件"，用于把前缀绑定到同一个
    # axios client，而不是同文件里的任意 baseURL。
    for prefix, condition, owner, position in extract_interceptor_prefixes(text):
        path = normalize_fragment(prefix)
        if not path or path == "/":
            continue
        relation = f"interceptor:{owner}"
        if condition:
            relation += f"|cond:{condition}"
        add_item(
            PathEvidence(prefix, path, "interceptor_prefix", source_url, "", 90, relation, position)
        )
    # 同一路径若已有带显式方法的证据，丢掉同一文件内方法为空的重复项，
    # 避免 POST 接口在候选里同时出现"带方法"和"方法未知"两份（RG-BUG-004）。
    with_method = {
        (item.source_url, item.path, item.relation_id)
        for item in evidence.values()
        if item.method
    }
    return sorted(
        (
            item
            for item in evidence.values()
            if item.method
            or (item.source_url, item.path, item.relation_id) not in with_method
        ),
        key=lambda item: (-item.confidence, item.path, item.source_kind),
    )


def extract_js_fragments(text: str) -> list[str]:
    return sorted({item.path for item in extract_path_evidence(text, "")})


def external_api_links(text: str, source_url: str, base_url: str) -> list[str]:
    """RG-COMPOSE-003：把"异域 client baseURL + 同源 bundle 中的 endpoint"串成证据串。

    只做证据标注，绝不请求异域主机（ARCHITECTURE 原则 1）。
    """
    items = extract_path_evidence(text, source_url)
    bases: list[tuple[PathEvidence, str]] = []
    by_relation: dict[str, list[str]] = {}
    all_stems: list[str] = []
    for item in items:
        if item.source_kind == "api_prefix":
            raw = item.raw.strip()
            if raw.startswith(("http://", "https://", "//")):
                absolute = raw if "://" in raw else "https:" + raw
                if not _same_origin(absolute, base_url):
                    bases.append((item, absolute.rstrip("/")))
        elif item.source_kind == "api_endpoint":
            all_stems.append(item.path)
            if item.relation_id:
                by_relation.setdefault(item.relation_id, []).append(item.path)
    if not bases:
        return []
    links: set[str] = set()
    for item, base in bases:
        stems = sorted(set(by_relation.get(item.relation_id, [])))[:20]
        if stems:
            links.update(f"{base} + {stem}  (来源: {source_url})" for stem in stems)
        else:
            fallback = sorted(set(all_stems))[:10]
            links.update(
                f"{base} + {stem}  (同文件拼接，待人工确认；来源: {source_url})"
                for stem in fallback
            )
            links.add(f"{base}  (异域 baseURL，来源: {source_url})")
    return sorted(links)


def _join_fragments(*paths: str) -> str:
    segments: list[str] = []
    final_query = ""
    for index, value in enumerate(paths):
        parsed = urlsplit(value)
        incoming = [segment for segment in parsed.path.split("/") if segment]
        if index == len(paths) - 1:
            final_query = parsed.query
        overlap = 0
        for size in range(min(len(segments), len(incoming)), 0, -1):
            if [item.lower() for item in segments[-size:]] == [item.lower() for item in incoming[:size]]:
                overlap = size
                break
        segments.extend(incoming[overlap:])
    path = "/" + "/".join(segments)
    return f"{path}?{final_query}" if final_query else path


def _candidate_url(base_url: str, path: str) -> str:
    return _origin(base_url) + path


def _same_origin(left: str, right: str) -> bool:
    left_parts = urlsplit(left)
    right_parts = urlsplit(right)
    return (
        left_parts.scheme.lower(),
        left_parts.netloc.lower(),
    ) == (
        right_parts.scheme.lower(),
        right_parts.netloc.lower(),
    )


def _source_context_prefix(source_url: str, base_url: str) -> str | None:
    if not source_url or not _same_origin(source_url, base_url):
        return None
    source_segments = [item for item in urlsplit(source_url).path.split("/") if item]
    if len(source_segments) < 2:
        return None
    first = source_segments[0].lower()
    if first in APP_ASSET_SEGMENTS:
        return None
    if any(item.lower() in APP_ASSET_SEGMENTS for item in source_segments[1:-1]):
        return "/" + source_segments[0]
    if len(source_segments) == 2:
        return "/" + source_segments[0]
    return None


def _context_prefixes(endpoint: PathEvidence, base_url: str) -> list[PathEvidence]:
    if endpoint.source_kind not in {"api_endpoint", "generic"}:
        return []
    raw = endpoint.raw.strip()
    if raw.startswith(("http://", "https://", "//")):
        return []
    prefixes: list[PathEvidence] = []
    target_path = normalize_fragment(urlsplit(base_url).path or "/")
    if target_path and target_path != "/" and _same_origin(endpoint.source_url, base_url):
        prefixes.append(
            PathEvidence(
                target_path,
                target_path,
                "app_base",
                base_url,
                confidence=100,
                provenance="target",
            )
        )
    source_path = _source_context_prefix(endpoint.source_url, base_url)
    if source_path and source_path not in {item.path for item in prefixes}:
        prefixes.append(
            PathEvidence(
                source_path,
                source_path,
                "app_base",
                endpoint.source_url,
                confidence=70,
                provenance="source-context",
            )
        )
    return prefixes


def _parse_interceptor_relation(relation_id: str) -> tuple[str, str]:
    """解析 `interceptor:<owner>|cond:<needle>` → (owner, condition)。"""
    body = relation_id[len("interceptor:") :] if relation_id.startswith("interceptor:") else ""
    owner, _, tail = body.partition("|")
    condition = tail[len("cond:") :] if tail.startswith("cond:") else ""
    return owner, condition


def _applicable_interceptor_prefixes(
    prefixes,
    endpoint_path: str,
    client_owner: str = "",
) -> list[PathEvidence]:
    """按 client 归属与拦截器条件筛选适用于该 endpoint 的前缀。

    - 只有当拦截器所属 client 与 baseURL 所属 client 一致时才组合（明确关联）；
    - 条件命中则只用命中的；都不命中则退回无条件前缀。
    """
    conditional: list[PathEvidence] = []
    fallback: list[PathEvidence] = []
    lowered_path = endpoint_path.lower()
    for item in prefixes:
        owner, condition = _parse_interceptor_relation(item.relation_id)
        # 能确定归属时要求一致；无法确定归属（未找到 .interceptors 挂载点）时放行
        if client_owner and owner and owner != client_owner:
            continue
        if not condition:
            fallback.append(item)
        elif condition.lower() in lowered_path:
            conditional.append(item)
    if conditional:
        return conditional
    return fallback


def _linked_api_parts(prefix: PathEvidence, endpoint: PathEvidence) -> bool:
    if prefix.source_url != endpoint.source_url:
        return False
    if not prefix.relation_id or prefix.relation_id != endpoint.relation_id:
        return False
    if prefix.position < 0 or endpoint.position < 0:
        return False
    return abs(prefix.position - endpoint.position) <= 5000


def should_apply_env_prefix(path: str, env_prefix: str) -> bool:
    """该路径是否应该拼上 API 基址。

    两道闸：**已有前缀的不重复拼**；**提取噪声不拼**。
    后者是必须的 —— `Accept: application/XML/HTML` 会提出 `/XML/HTML`，
    UA 串会提出 `/Chrome/66`，一律套前缀会让报告里塞满 `/api/XML/HTML`
    这种根本不存在的地址（target-5.example 实测翻车过）。
    """
    if not env_prefix or not path or path == "/":
        return False
    if path.startswith(env_prefix + "/") or path == env_prefix:
        return False
    # 一级目录是静态资源/开发期 mock 时不是接口。提取器会把 sourcemap 里的
    # `js/modules/.../XxxTable` 当业务路径，套上 /api 后变成 `/api/js/modules/...`、
    # `/api/dist`、`/api/icons/` —— 401 也照返，看着像接口其实不是（实测）。
    root_segment = path.strip("/").split("/", 1)[0].lower()
    if root_segment in NON_API_ROOT_SEGMENTS:
        return False
    for segment in (part for part in path.split("/") if part):
        if segment.isdigit() or segment.isupper():
            return False
        if not re.fullmatch(r"[A-Za-z0-9_.\-{}]+", segment):
            return False
    return True


def _env_composable_path(item: PathEvidence, env_prefix: str) -> bool:
    """该条路径值不值得"env 基址 + 路径"去探测。

    只收 `api_endpoint`（确实交给 HTTP 客户端调用的路径），并挡掉提取噪声：
    `Accept: application/XML/HTML` 里的 `/XML/HTML`、UA 串里的 `/Chrome/66`
    这类"看着像路径"的普通字符串。它们按字母序排在前面，会把真正的接口
    挤出候选预算（target-5.example 实测：前 60 个全是这类垃圾）。
    """
    if item.source_kind != "api_endpoint" or _path_depth(item.path) < 2:
        return False
    if item.path.startswith(env_prefix + "/"):
        return False
    for segment in (part for part in item.path.split("/") if part):
        if segment.isdigit() or segment.isupper():
            return False
        if not re.fullmatch(r"[A-Za-z0-9_.\-{}]+", segment):
            return False
    return True


def detect_env_api_prefix(evidence: list[PathEvidence]) -> str:
    """返回构建期 env 配置里**唯一**的 API 路径前缀，否则返回空串。

    多个不同基址时不做任何回填 —— 无法判断某条相对路径属于哪个基址，
    与其猜错位置，不如保持原样（使用者至少能看到"这是相对路径"）。
    """
    prefixes = {
        item.path.rstrip("/")
        for item in evidence
        if item.source_kind == "client_base"
        and item.relation_id.startswith("client:env:")
        and item.path.rstrip("/")
    }
    if not prefixes:
        return ""
    # 嵌套前缀去重：Vue CLI 应用常同时声明 `/api`、`/api/cas`、`/api/onlinePreview`，
    # 后两者是前者下的专用通道，不是并列基址。只保留**最短的**那几个，
    # 否则"基址唯一"永远不成立，回填永远不生效（target-5.example 实测）。
    ordered = sorted(prefixes, key=len)
    roots = [
        prefix
        for prefix in ordered
        if not any(prefix.startswith(other + "/") for other in ordered if other != prefix)
    ]
    return roots[0] if len(roots) == 1 else ""


def generate_discovery_candidates(
    evidence: list[PathEvidence],
    base_url: str,
    limit: int = 300,
) -> list[DiscoveryCandidate]:
    limit = max(1, limit)
    unique: dict[tuple[str, str, str], PathEvidence] = {}
    for item in evidence:
        path = normalize_fragment(item.path)
        if not path:
            continue
        normalized = PathEvidence(
            item.raw,
            path,
            item.source_kind,
            item.source_url,
            item.method,
            item.confidence,
            item.relation_id,
            item.position,
            item.provenance,
        )
        key = (
            normalized.path,
            normalized.source_kind,
            normalized.source_url,
            normalized.relation_id,
        )
        previous = unique.get(key)
        if previous is None or normalized.confidence > previous.confidence:
            unique[key] = normalized
    items = sorted(unique.values(), key=lambda item: (-item.confidence, item.path))

    candidates: dict[str, DiscoveryCandidate] = {}

    def add(
        parts: tuple[PathEvidence, ...],
        bonus: int,
        reason: str,
        role_scores: tuple[int, ...] | None = None,
        candidate_kind: str = "standalone",
        score_override: int | None = None,
    ) -> None:
        for item in parts:
            raw = item.raw.strip()
            if raw.startswith(("http://", "https://", "//")) and not _same_origin(raw, base_url):
                return
        path = _join_fragments(*(item.path for item in parts))
        if path == "/":
            return
        url = _candidate_url(base_url, path)
        component_scores = role_scores or tuple(item.confidence for item in parts)
        shared_sources = {parts[0].source_url} if parts[0].source_url else set()
        for item in parts[1:]:
            shared_sources.intersection_update({item.source_url} if item.source_url else set())
        source_bonus = 20 if len(parts) > 1 and shared_sources else 0
        score = score_override if score_override is not None else sum(component_scores) + bonus + source_bonus
        reasons = [
            reason,
            *(
                f"{item.source_kind}:{item.confidence}/role:{role_score}"
                for item, role_score in zip(parts, component_scores)
            ),
        ]
        if source_bonus:
            reasons.append("same source:+20")
        methods = {item.method.upper() for item in parts if item.method}
        candidate = DiscoveryCandidate(
            url=url,
            score=score,
            components=[item.path for item in parts],
            reasons=reasons,
            source_urls=sorted({item.source_url for item in parts if item.source_url}),
            candidate_kind=candidate_kind,
            # 组合候选继承 endpoint 的显式方法（前缀本身没有方法）
            method=methods.pop() if len(methods) == 1 else "",
        )
        previous = candidates.get(url)
        if previous is None or candidate.score > previous.score:
            candidates[url] = candidate

    def standalone_score(item: PathEvidence) -> int:
        if item.source_kind == "api_endpoint":
            return (400 if item.provenance == "runtime" else 300) + item.confidence
        if item.source_kind in {"robots", "sitemap"}:
            return 250 + item.confidence
        if item.source_kind == "context_path":
            # 入口 404 时上下文路径是唯一的破局点，给到 sitemap 同级
            return 250 + item.confidence
        if item.source_kind == "route":
            return 150 + item.confidence
        if item.source_kind == "api_prefix":
            return 120 + item.confidence
        if item.source_kind == "sensitive":
            return 30 + item.confidence
        if item.source_kind == "variant":
            return 10 + item.confidence
        return 80 + item.confidence

    for item in items:
        if item.source_kind in {"app_mount", "client_base", "interceptor_prefix"}:
            continue  # 前缀类证据不是可请求路径，不能单独成候选
        kind = "direct_endpoint" if item.source_kind == "api_endpoint" else f"standalone_{item.source_kind}"
        add(
            (item,),
            0,
            "standalone evidence",
            candidate_kind=kind,
            score_override=standalone_score(item),
        )

    api_prefixes = sorted(
        (
            (item, _api_prefix_score(item))
            for item in items
            if item.source_kind == "api_prefix"
            or item.path.lower() == "/api"
            or item.path.lower().startswith("/api/")
        ),
        key=lambda pair: (-pair[1], pair[0].path),
    )[:20]
    endpoints = sorted(
        (
            (item, _endpoint_score(item))
            for item in items
            if item.source_kind == "api_endpoint"
            or (item.source_kind == "generic" and _path_depth(item.path) >= 2)
        ),
        key=lambda pair: (-pair[1], pair[0].path),
    )[:80]

    app_path = normalize_fragment(urlsplit(base_url).path or "/")
    app_base = None
    if app_path and app_path != "/":
        app_base = PathEvidence(
            app_path,
            app_path,
            "app_base",
            base_url,
            confidence=100,
            provenance="target",
        )

    for prefix, prefix_score in api_prefixes:
        for endpoint, endpoint_score in endpoints:
            if prefix.path == endpoint.path or not _linked_api_parts(prefix, endpoint):
                continue
            add(
                (prefix, endpoint),
                0,
                "linked API client base + endpoint",
                (prefix_score, endpoint_score),
                candidate_kind="linked_api",
                score_override=360,
            )
            if app_base and not prefix.raw.strip().startswith(("http://", "https://")):
                add(
                    (app_base, prefix, endpoint),
                    0,
                    "target app base + linked API client base + endpoint",
                    candidate_kind="app_mounted_api",
                    score_override=320,
                )

    for endpoint, _ in endpoints:
        for context in _context_prefixes(endpoint, base_url):
            mounted_path = _join_fragments(context.path, endpoint.path)
            if mounted_path == endpoint.path:
                continue
            # post9-review #11/#12：挂载候选必须排在显式 client base（linked_api 360）之下，
            # 只作为"页面前缀/同源资产位置"的受控备选，避免抢走 direct_endpoint 预算。
            score = 350 if context.provenance == "target" else 345
            add(
                (context, endpoint),
                0,
                "application context + endpoint",
                (context.confidence, _endpoint_score(endpoint)),
                candidate_kind="contextual_endpoint",
                score_override=score,
            )

    # RG-COMPOSE-001：显式声明的挂载前缀（publicPath / router base / basePath）优先于页面前缀启发式，
    # 但只在同 source bundle 内组合，且根候选保持不变。
    declared_mounts: dict[str, list[PathEvidence]] = {}
    for item in items:
        if item.source_kind == "app_mount":
            declared_mounts.setdefault(item.source_url, []).append(item)
    for endpoint, _ in endpoints:
        for mount in declared_mounts.get(endpoint.source_url, ()):
            mount_prefix = mount.path.rstrip("/")
            if not mount_prefix or endpoint.path == mount_prefix:
                continue
            if endpoint.path.startswith(mount_prefix + "/"):
                continue
            add(
                (mount, endpoint),
                0,
                "declared application mount + endpoint",
                (mount.confidence, _endpoint_score(endpoint)),
                candidate_kind="declared_mount_endpoint",
                score_override=355,
            )

    # RG-COMPOSE-004：同 bundle 内 axios client base + 拦截器前缀 + endpoint。
    # 只在同一 source bundle 内组合（跨 bundle 组合属 ARCHITECTURE §5.5 禁止项）。
    client_bases: dict[str, list[PathEvidence]] = {}
    interceptor_prefixes: dict[str, list[PathEvidence]] = {}
    for item in items:
        if item.source_kind == "client_base":
            # RG-COMPOSE-005：env 基址**不参与**同 bundle 组合。
            # 它是全局构建常量，作用范围是整个应用而不是所在 bundle；
            # 放进这里会把 vendor 包里的路径和它乱拼，挤占候选预算
            # （target-5.example 实测：候选被组合项占满，已探测从 120 掉到 30）。
            # env 基址只用于 `detect_env_api_prefix()` 的路径回填。
            if item.relation_id.startswith("client:env:"):
                continue
            client_bases.setdefault(item.source_url, []).append(item)
        elif item.source_kind == "interceptor_prefix":
            interceptor_prefixes.setdefault(item.source_url, []).append(item)

    # `endpoints` 是全站 top-80 截断的结果，用它做组合会让声明了 client base 的
    # 那个 bundle 里排名靠后的接口全部落选（实测：50 个接口只剩 27 个进入组合）。
    # 因此组合改为"按声明文件分桶、每桶独立截断"，保证同 bundle 内一视同仁。
    composable_endpoints: list[tuple[PathEvidence, int]] = []
    for source_url in client_bases:
        bucket = sorted(
            (
                (item, _endpoint_score(item))
                for item in items
                if item.source_url == source_url
                and (
                    item.source_kind == "api_endpoint"
                    or (item.source_kind == "generic" and _path_depth(item.path) >= 2)
                )
            ),
            key=lambda pair: (-pair[1], pair[0].path),
        )[:80]
        composable_endpoints.extend(bucket)

    for endpoint, _ in composable_endpoints:
        bases = client_bases.get(endpoint.source_url)
        if not bases:
            continue
        for base in bases:
            base_path = base.path.rstrip("/")
            if not base_path or endpoint.path == base_path:
                continue
            if endpoint.path.startswith(base_path + "/"):
                continue
            client_owner = (
                base.relation_id[len("client:") :]
                if base.relation_id.startswith("client:")
                else ""
            )
            prefixes = _applicable_interceptor_prefixes(
                interceptor_prefixes.get(endpoint.source_url, ()),
                endpoint.path,
                client_owner,
            )
            for prefix in prefixes:
                add(
                    (base, prefix, endpoint),
                    0,
                    "同 client base + 拦截器前缀 + endpoint（同 bundle 范围）",
                    (base.confidence, prefix.confidence, _endpoint_score(endpoint)),
                    candidate_kind="client_base_namespace_endpoint",
                    score_override=372,
                )
            add(
                (base, endpoint),
                0,
                "client base + endpoint（同 bundle 范围，未经 client 实例确认）",
                (base.confidence, _endpoint_score(endpoint)),
                candidate_kind="client_base_endpoint",
                score_override=340,
            )

    inferred_prefixes: dict[str, PathEvidence] = {}
    for item in items:
        if not _trusted_inferred_prefix(item):
            continue
        previous = inferred_prefixes.get(item.path)
        if previous is None or item.confidence > previous.confidence:
            inferred_prefixes[item.path] = item

    for prefix in inferred_prefixes.values():
        confirmed_suffixes = _runtime_confirmed_prefix_suffixes(prefix, items)
        runtime_supported = bool(confirmed_suffixes)
        for endpoint in items:
            endpoint_path = urlsplit(endpoint.path).path
            prefix_path = urlsplit(prefix.path).path.rstrip("/")
            if endpoint.provenance == "runtime" or endpoint_path.startswith(prefix_path + "/"):
                continue
            if not _backend_shaped_endpoint(endpoint) and endpoint_path not in confirmed_suffixes:
                continue
            reason = (
                "runtime-confirmed API prefix + extracted endpoint"
                if runtime_supported
                else "trusted API prefix + backend-shaped endpoint"
            )
            add(
                (prefix, endpoint),
                0,
                reason,
                (_api_prefix_score(prefix), _endpoint_score(endpoint)),
                candidate_kind="inferred_api_prefix",
                score_override=390 if runtime_supported else 375,
            )

    for chain, anchored_endpoint, runtime in _runtime_aligned_prefix_anchors(items):
        family = _path_family_key(anchored_endpoint.path)
        for endpoint in items:
            if endpoint.provenance == "runtime" or endpoint.source_url != anchored_endpoint.source_url:
                continue
            if _path_family_key(endpoint.path) != family:
                continue
            add(
                (*chain, endpoint),
                0,
                "runtime-aligned prefix chain + same-family endpoint",
                candidate_kind="runtime_aligned_prefix_chain",
                score_override=440,
            )

    # 截断不能只按分数：高分低价值的直接路径（`/<endpoint>`）会把真正可用的
    # 组合候选（`<client base>/<namespace>/<endpoint>`）挤出名单。
    # 先按证据等级分桶选取，再按分数排序输出（RG-DISC-006 的同一条原则）。
    ranked = sorted(
        candidates.values(),
        key=lambda item: (
            PROBE_KIND_PRIORITY.get(item.candidate_kind, DEFAULT_PROBE_PRIORITY),
            -item.score,
            item.url,
        ),
    )
    kept = ranked[:limit]
    return sorted(kept, key=lambda item: (-item.score, item.url))


def combine_fragments(fragments: list[str], base_url: str) -> list[str]:
    evidence: list[PathEvidence] = []
    for raw in fragments:
        path = normalize_fragment(raw)
        if not path:
            continue
        depth = _path_depth(path)
        kind = "route" if depth == 1 else "api_prefix" if depth == 2 else "api_endpoint"
        evidence.append(PathEvidence(raw, path, kind, "", "", 50 + min(depth * 5, 20)))
    return [item.url for item in generate_discovery_candidates(evidence, base_url, limit=500)]


def fetch_robots_paths(
    session,
    base_url: str,
    timeout: float,
    verify_tls: bool,
) -> tuple[list[str], list[str]]:
    robots_url = _origin(base_url) + "/robots.txt"
    paths: list[str] = []
    sitemaps: list[str] = []
    try:
        # RG-BUG-023：robots.txt 只要 302 就说明「这个文件不存在」，跟随跳转到登录页
        # 既拿不到内容，还会在「站点把一切 302 到黑洞端口」时白等一个 connect 超时。
        response = session.get(
            robots_url, timeout=timeout, verify=verify_tls, allow_redirects=False
        )
        if response.status_code != 200:
            return paths, sitemaps
        for raw_line in response.text.splitlines():
            line = raw_line.strip()
            if ":" not in line:
                continue
            name, value = line.split(":", 1)
            value = value.strip()
            if name.lower() == "sitemap" and value:
                sitemaps.append(value)
            elif name.lower() in {"allow", "disallow"} and value and value != "/" and not value.startswith("*"):
                paths.append(value)
    except Exception:
        return paths, sitemaps
    return paths, sitemaps


def fetch_sitemap_paths(
    session,
    sitemap_urls: list[str],
    timeout: float,
    verify_tls: bool,
    max_sitemaps: int = 10,
) -> list[str]:
    paths: list[str] = []
    seen = set(sitemap_urls)
    queue = list(sitemap_urls)
    loc_re = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
    processed = 0
    while queue and processed < max_sitemaps:
        url = queue.pop(0)
        processed += 1
        try:
            # RG-BUG-023：同 robots.txt —— 非 200 即视为没有该 sitemap，不跟随跳转
            response = session.get(
                url, timeout=timeout, verify=verify_tls, allow_redirects=False
            )
            if response.status_code != 200:
                continue
            for match in loc_re.finditer(response.text):
                found = match.group(1).strip()
                if found.lower().endswith((".xml", ".xml.gz")) and found not in seen:
                    seen.add(found)
                    queue.append(found)
                else:
                    paths.append(found)
        except Exception:
            continue
    return paths


def expand_path_variants(endpoints: list[str], base_url: str) -> list[str]:
    candidates: set[str] = set()
    origin = _origin(base_url)
    for endpoint in endpoints:
        path = urlsplit(endpoint).path
        if not path or path == "/":
            continue
        filename = path.rsplit("/", 1)[-1].lower()
        if "." not in filename:
            continue
        for ext in BACKUP_EXTS:
            candidates.add(path + ext)
        lowered_path = path.lower()
        if lowered_path.endswith(ARCHIVE_ELIGIBLE_SUFFIXES):
            for ext in ARCHIVE_EXTS:
                candidates.add(path + ext)
        for source_ext, targets in ALT_EXT_MAP.items():
            if lowered_path.endswith(source_ext):
                stem = path[: -len(source_ext)]
                for target_ext in targets:
                    candidates.add(stem + target_ext)
        if lowered_path.endswith(MINIFIABLE_SUFFIXES):
            stem, ext = path.rsplit(".", 1)
            candidates.add(f"{stem}.min.{ext}")
            candidates.add(f"{stem}.{ext}.map")
        segments = [segment for segment in path.split("/") if segment]
        if len(segments) >= 3:
            parent = "/" + "/".join(segments[:-1])
            last = segments[-1]
            lowered = last.lower()
            replacements: list[str] = []
            if "list" in lowered:
                replacements = [lowered.replace("list", value) for value in ("view", "edit", "add", "delete")]
            elif "view" in lowered:
                replacements = [lowered.replace("view", value) for value in ("list", "edit")]
            elif "show" in lowered:
                replacements = [lowered.replace("show", value) for value in ("list", "edit")]
            elif "main" in lowered:
                replacements = [lowered.replace("main", value) for value in ("list", "view")]
            for replacement in replacements:
                candidates.add(f"{parent}/{replacement}")
    return sorted(origin + re.sub(r"/{2,}", "/", path) for path in candidates)
