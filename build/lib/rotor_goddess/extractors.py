from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit, urlunsplit


ABSOLUTE_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
ABSOLUTE_ENDPOINT_PREFIX_RE = re.compile(
    r"\b(?:const|let|var)\s+[$A-Za-z_][$\w]*\s*=\s*"
    r"(?P<quote>[\"'])(?P<url>https?://[^\"'\s<>\\]{2,500})(?P=quote)\s*\+",
    re.IGNORECASE,
)
PATH_RE = re.compile(
    r"(?P<quote>[\"'])(?P<path>(?:/|\./|\.\./)[^\"'\s<>]{1,500})(?P=quote)", re.IGNORECASE
)
JS_RE = re.compile(r"(?:\.js(?:[?#][^\s\"'<>]*)?|\.mjs(?:[?#][^\s\"'<>]*)?)$", re.IGNORECASE)
SOURCE_MAP_RE = re.compile(r"sourceMappingURL\s*=\s*([^\s*\"']+)", re.IGNORECASE)
JAVASCRIPT_REFERENCE_RE = re.compile(
    r"(?P<quote>[\"'])(?P<path>(?:(?:https?:)?//|/|\./|\.\./)?[^\"'\s<>]+?\.m?js"
    r"(?:[?#][^\"'\s<>]*)?)(?P=quote)",
    re.IGNORECASE,
)
WEBPACK_PUBLIC_PATH_RE = re.compile(
    r"(?:__webpack_require__|[$A-Za-z_][$\w]*)\.p\s*=\s*[\"'](?P<path>[^\"']*)[\"']"
)
WEBPACK_CHUNK_FUNCTION_RE = re.compile(
    r"(?:__webpack_require__|[$A-Za-z_][$\w]*)\.u\s*=",
    re.IGNORECASE,
)
WEBPACK_MAP_RE = re.compile(
    r"\{(?P<body>(?:\s*(?:\d+|[\"'][^\"']+[\"'])\s*:\s*[\"'][^\"']+[\"']\s*,?){1,})\}"
    r"\s*\[\s*[$A-Za-z_][$\w]*\s*\]"
)
WEBPACK_MAP_ITEM_RE = re.compile(
    r"(?:^|,)\s*(?P<key>\d+|[\"'][^\"']+[\"'])\s*:\s*[\"'](?P<value>[^\"']+)[\"']"
)
WEBPACK_PREFIX_RE = re.compile(r"\breturn\s+[\"'](?P<prefix>[^\"']*)[\"']\s*\+")
NOISE_EXT = (
    ".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".swf", ".mp4", ".webm", ".mp3",
)
PARAMETER_RE = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_.\[\]-]{0,100})=")


class LinkParser(HTMLParser):
    ATTRIBUTES = {"href", "src", "action", "data-url", "data-src"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.values: list[str] = []
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "title":
            self._in_title = True
        for name, value in attrs:
            if value and name.lower() in self.ATTRIBUTES:
                self.values.append(value.strip())

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data.strip()


def normalize_url(value: str, base: str | None = None) -> str | None:
    value = unquote(value.strip().strip("\"'").rstrip("),;}]"))
    if not value or value.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
        return None
    if base:
        value = urljoin(base, value)
    elif "://" not in value:
        value = "https://" + value
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", parts.query, ""))


def extract_from_html(text: str, base: str) -> tuple[str, set[str]]:
    parser = LinkParser()
    try:
        parser.feed(text)
    except Exception:
        pass
    values = set(parser.values)
    values.update(ABSOLUTE_URL_RE.findall(text))
    links = {url for item in values if (url := normalize_url(item, base))}
    return parser.title[:300], links


def extract_from_script(text: str, base: str) -> tuple[set[str], set[str], set[str]]:
    urls = {url for item in ABSOLUTE_URL_RE.findall(text) if (url := normalize_url(item, base))}
    endpoints: set[str] = set()
    for match in ABSOLUTE_ENDPOINT_PREFIX_RE.finditer(text):
        if url := normalize_url(match.group("url"), base):
            if not urlsplit(url).path.lower().endswith(NOISE_EXT):
                endpoints.add(url)
    for match in PATH_RE.finditer(text):
        raw = match.group("path").rstrip("),;}")
        if len(raw) < 2 or any(raw.lower().endswith(ext) for ext in (".png", ".jpg", ".gif", ".svg", ".woff", ".ttf")):
            continue
        path_only = raw.split("?", 1)[0]
        if re.search(r"[\\^$*+{}[\]|()]", path_only):
            continue
        if url := normalize_url(raw, base):
            endpoints.add(url)
    # 变量拼接路径（修复 baseUrl+"/path" 前缀丢失）+ 相对 host 根片段
    endpoints |= extract_concat_paths(text, base)
    endpoints |= extract_root_relative(text, base)
    for source_map in SOURCE_MAP_RE.findall(text):
        if url := normalize_url(source_map, base):
            urls.add(url)
    parameters = set(PARAMETER_RE.findall(text))
    for url in urls | endpoints:
        parameters.update(name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True))
    return urls, endpoints, parameters


def _parse_webpack_map(body: str) -> dict[str, str]:
    return {
        match.group("key").strip("\"'"): match.group("value")
        for match in WEBPACK_MAP_ITEM_RE.finditer(body)
    }


# ===== 以下为 2026-08-18 补丁：变量拼接路径提取（baseUrl+"/path" 前缀丢失修复）=====
# 无前导斜杠、相对 host 根的接口片段（"saleTest/mobileTest"、"pay/getAlipayUrl.do?"）
ROOT_REL_RE = re.compile(
    r"(?P<quote>[\"'])(?P<path>[A-Za-z0-9_][A-Za-z0-9_\-.]{1,200}/[A-Za-z0-9_\-./]{1,200})(?P=quote)",
    re.IGNORECASE,
)
# JS 变量赋值: var name = <expr>;
VAR_ASSIGN_RE = re.compile(r"\bvar\s+([A-Za-z_$][\w$]*)\s*=\s*([^;]+);")
# 拼接使用: <var>[0] + "frag"  或  <var> + "frag"
CONCAT_USE_RE = re.compile(r"([A-Za-z_$][\w$]*)(?:\[\s*0\s*\])?\s*\+\s*[\"']([^\"']+)[\"']")
_TOKEN_RE = re.compile(r"""([\"'])(.*?)\1|([A-Za-z_$][\w$]*)\[0\]|([A-Za-z_$][\w$]*)""")
INTERFACE_EXT_RE = re.compile(r"\.(?:do|action|jsp|json|htm|html|aspx|php)(?:\?[^\"'\s]*)?$", re.IGNORECASE)


def _concat_tokens(expr: str) -> list[tuple[str, str]] | None:
    """把拼接表达式拆成 token 序列：("str", x) / ("host", "") / ("var", name)。"""
    tokens: list[tuple[str, str]] = []
    for match in _TOKEN_RE.finditer(expr):
        if match.group(2) is not None:
            tokens.append(("str", match.group(2)))
        elif match.group(3):
            tokens.append(("host", ""))
        elif match.group(4):
            tokens.append(("var", match.group(4)))
    if not tokens:
        return None
    return tokens


def _resolve_concat(expr, assignments, depth: int = 0, pos: int = 0) -> str | None:
    """解析拼接表达式（字符串或 token 列表）为路径字符串（host 前缀留空，由调用方补全）。"""
    if isinstance(expr, str):
        tokens = _concat_tokens(expr)
    else:
        tokens = expr
    if tokens is None:
        return None

    def lookup(name: str) -> list[tuple[str, str]] | None:
        if isinstance(assignments, dict):
            return assignments.get(name)
        found = None
        for end, n, toks in assignments:
            if n == name and end <= pos:
                found = toks
        return found

    parts: list[str] = []
    for kind, value in tokens:
        if kind == "str":
            parts.append(value)
        elif kind == "host":
            parts.append("")
        else:  # var 引用
            if depth > 2:
                return None
            sub_tokens = lookup(value)
            if sub_tokens is None:
                return None
            sub = _resolve_concat(sub_tokens, assignments, depth + 1, pos)
            if sub is None:
                return None
            parts.append(sub)
    return "".join(parts)


def extract_concat_paths(text: str, base: str) -> set[str]:
    """追踪 JS 变量拼接（baseUrl+"/path"、arr[0]+"frag"），组合出完整接口 URL。

    修复：PATH_RE 只提取字面量路径，丢失变量前缀（如 baseUrl 的 /apis/appsale/appsale）。
    """
    results: set[str] = set()
    assignments: list[tuple[int, str, list[tuple[str, str]]]] = []
    for match in VAR_ASSIGN_RE.finditer(text):
        name, expr = match.group(1), match.group(2)
        tokens = _concat_tokens(expr)
        if tokens and not any(k == "var" and v in ("this",) for k, v in tokens):
            assignments.append((match.end(), name, tokens))

    def latest_tokens(name: str, pos: int) -> list[tuple[str, str]] | None:
        found = None
        for end, n, tokens in assignments:
            if n == name and end <= pos:
                found = tokens
        return found

    for match in CONCAT_USE_RE.finditer(text):
        name, frag = match.group(1), match.group(2)
        frag = frag.rstrip("?")
        if not frag or any(c in frag for c in "(){}[];,"):
            continue
        # 拼接片段需形似路径：含 "/" 或以接口扩展名结尾（排除 "year+'-'" 这类日期拼接）
        if "/" not in frag and not INTERFACE_EXT_RE.search(frag):
            continue
        tokens = latest_tokens(name, match.start())
        if tokens is None:
            continue
        parts = [t for t in tokens]
        parts.append(("str", frag))
        path = _resolve_concat(parts, assignments, pos=match.start())
        if not path:
            continue
        path = path.strip()
        if not path or any(path.lower().endswith(ext) for ext in NOISE_EXT):
            continue
        if path.startswith(("http:", "https:", "//")):
            if url := normalize_url(path, base):
                results.add(url)
            continue
        if not path.startswith("/"):
            parts_base = urlsplit(base)
            path = f"{parts_base.scheme}://{parts_base.netloc}/" + path.lstrip("/")
        if url := normalize_url(path, base):
            results.add(url)
    return results


def extract_root_relative(text: str, base: str) -> set[str]:
    """提取无前导斜杠、相对 host 根的接口片段（"saleTest/mobileTest"、"pay/getAlipayUrl.do?"）。"""
    results: set[str] = set()
    parts_base = urlsplit(base)
    root = f"{parts_base.scheme}://{parts_base.netloc}/"
    for match in ROOT_REL_RE.finditer(text):
        raw = match.group("path").rstrip("),;}")
        if len(raw) < 2:
            continue
        if any(raw.lower().endswith(ext) for ext in NOISE_EXT):
            continue
        if re.search(r"[\\^$*+?{}[\]|()\s]", raw):
            continue
        # 优先接口扩展名；无扩展名时要求至少两级路径且形似业务路径
        if not INTERFACE_EXT_RE.search(raw):
            if raw.count("/") < 1 or raw.endswith(("/", ".")):
                continue
        # 排除 MIME 类型（text/javascript、application/json 等）
        if re.match(r"^(?:text|application|image|font|audio|video|multipart)/", raw, re.IGNORECASE):
            continue
        if url := normalize_url(root + raw.lstrip("/"), base):
            results.add(url)
    return results


def _extract_webpack_chunk_references(text: str, base: str) -> set[str]:
    marker = WEBPACK_CHUNK_FUNCTION_RE.search(text)
    if not marker:
        return set()
    chunk_function = text[marker.start() : marker.start() + 6000]
    public_match = WEBPACK_PUBLIC_PATH_RE.search(text)
    public_path = public_match.group("path") if public_match else ""
    public_base = normalize_url(public_path or "./", base)
    if not public_base:
        return set()

    maps = [
        _parse_webpack_map(match.group("body"))
        for match in WEBPACK_MAP_RE.finditer(chunk_function)
    ]
    maps = [item for item in maps if item]
    if not maps:
        return set()
    prefix_match = WEBPACK_PREFIX_RE.search(chunk_function)
    prefix = prefix_match.group("prefix") if prefix_match else ""
    names = maps[0]
    hashes = maps[1] if len(maps) > 1 else {}
    keys = names.keys() & hashes.keys() if hashes else names.keys()
    references: set[str] = set()
    for key in keys:
        name = names.get(key, key)
        filename = f"{prefix}{name}"
        if hashes:
            filename += f".{hashes[key]}"
        filename += ".js"
        if url := normalize_url(filename, public_base):
            references.add(url)
    return references


def extract_javascript_references(text: str, base: str) -> set[str]:
    """Extract concrete child JavaScript assets relative to their parent asset URL."""
    references = {
        url
        for match in JAVASCRIPT_REFERENCE_RE.finditer(text)
        if (url := normalize_url(match.group("path"), base))
    }
    references.update(_extract_webpack_chunk_references(text, base))
    return {url for url in references if is_javascript(url)}


def extract_source_map_sources(text: str) -> list[str]:
    """Return embedded source contents from a source map when available."""
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        return []
    sources = payload.get("sourcesContent") if isinstance(payload, dict) else None
    if not isinstance(sources, list):
        return []
    return [item for item in sources if isinstance(item, str) and item.strip()]


def is_javascript(url: str, content_type: str = "") -> bool:
    path = urlsplit(url).path.lower()
    return bool(JS_RE.search(path)) or "javascript" in content_type.lower()
