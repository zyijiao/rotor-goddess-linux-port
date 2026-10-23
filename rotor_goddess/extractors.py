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
WEBPACK_CHUNK_ASSIGN_RE = re.compile(
    r"(?:__webpack_require__|[$A-Za-z_][$\w]*)\.u\s*=\s*"
    r"(?:function\s*\((?P<param_fn>[^)]*)\)\s*\{"
    r"|(?:\((?P<param_arrow>[^)]*)\)|(?P<param_bare>[$A-Za-z_][$\w]*))\s*=>)\s*"
    r"(?P<expr>[^;]{0,800})",
    re.IGNORECASE | re.DOTALL,
)
WEBPACK_MAP_LOOKUP_RE = re.compile(
    r"(?P<map>\{[^{}]{1,800}\})\s*\[\s*(?P<index>[$A-Za-z_][$\w]*)\s*\]"
)
# RG-BUG-001：压缩器常把 `__webpack_require__.u` 提升成独立命名函数，
# 此时不存在 `xxx.u =` 赋值形式，必须能从裸函数体里还原 chunk 名。
WEBPACK_BARE_FUNCTION_RE = re.compile(
    r"function\s+(?P<fname>[A-Za-z_$][\w$]*)\s*\(\s*(?P<fparams>[^)]{0,200})\)\s*"
    r"(?P<brace>\{)\s*return\s+",
    re.DOTALL,
)
WEBPACK_MAP_ITEM_RE = re.compile(
    r"(?:^|,)\s*(?P<key>\d+|[\"'][^\"']+[\"'])\s*:\s*[\"'](?P<value>[^\"']+)[\"']"
)
WEBPACK_STRING_RE = re.compile(r"""(["'])(?P<text>(?:\\.|(?!\1).)*)\1""")
VENDOR_SOURCE_RE = re.compile(
    r"(?i)(?:chunk[-_.]?vendors?|chunk[-_.]?libs?|chunk[-_.]?commons?|vendor|polyfills?|"
    r"element[-_.]?ui|monaco|codemirror|echarts|three|antd|lodash|moment|jquery|bootstrap|"
    r"layui|vue(?:\.min)?|react(?:-dom)?|angular|axios|core-js|regenerator)"
)


def is_vendor_source(url: str) -> bool:
    """判断脚本是否来自第三方库 bundle（只用于给证据降级，不用于跳过整份文件）。"""
    lowered = url.lower()
    return bool(VENDOR_SOURCE_RE.search(lowered)) or "/vendor/" in lowered or "/lib/" in lowered


# RG-BUG-017：sourcemap 的 sourcesContent 会被当作 JS 扫一遍，里面的
# `./App.vue`、`src/api/geo.ts` 这类**源码文件相对路径**会被解析成
# `https://host/js/App.vue` 并进入接口清单（target-5.example 实测 595/1101）。
# 源码后缀与静态资源一样，都不是接口。
NOISE_EXT = (
    ".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".swf", ".mp4", ".webm", ".mp3",
    # 源码文件（sourcemap sources / 构建产物路径）
    ".vue", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".scss", ".sass", ".less", ".styl", ".coffee",
)
# RG-BUG-018：静态目录前缀。此前 discovery.py / scanner.py 各抄一份，
# 改一处漏两处；统一收敛到本模块，其余模块一律 import，禁止再复制。
# RG-BUG-019 / RG-BUG-020：站点根一级目录里这些**不是业务接口**，分两类：
#   1. 静态资源目录（`/js/`、`/assets/`…）—— date-fns 语言码 `/js/ar-sa` 就是这么进来的
#   2. 开发期约定目录（`/mock/`）—— webpack devServer / MSW 的 mock 数据，
#      构建产物里只是模板残留，线上根本没有这些路由
# 只比较**第一段**：`/api/sys/upload/img` 里的 `img` 只是路径片段，不能误杀。
NON_API_ROOT_SEGMENTS = frozenset(
    {
        "js", "css", "img", "image", "images", "icons", "icon", "fonts", "font",
        "dist", "assets", "static", "public", "build", "node_modules",
        "media", "video", "audio", "locales", "locale", "lang", "i18n",
        "mock", "mocks", "__mocks__",
    }
)


NOISE_PREFIX = ("/static/", "/dist/", "/assets/", "/public/", "/build/")

# post11 / RG-BUG-022：`external_evidence`（外域/内网主机证据）里的**结构性噪声**。
# 这些出现在 JS 里但绝不可能是目标系统的 API 主机：
#   1. XML 命名空间 / 规范链接（`http://www.w3.org/1998/Math/MathML`）
#   2. 库文档链接（prop-types 的 `fb.me/use-check-prop-types`、`momentjs.com/guides/`、
#      React 报错页 `reactjs.org/docs/error-decoder.html`）
# 它们是**通用库知识**，与具体站点无关，所以放在常量里不违反"不硬编码站点"的约束。
SPEC_HOST_SUFFIXES = frozenset({
    "w3.org", "w3c.org", "xmlsoap.org", "xml.org", "oasis-open.org",
    "ietf.org", "rfc-editor.org", "unicode.org", "whatwg.org",
    "schema.org", "json-schema.org", "ecma-international.org",
})
DOC_HOST_SUFFIXES = frozenset({
    "reactjs.org", "react.dev", "momentjs.com", "momentjs.cn",
    "fb.me", "nodejs.org", "npmjs.com", "mozilla.org",
    "stackoverflow.com", "github.com", "githubusercontent.com",
    "jsdelivr.net", "unpkg.com", "cdnjs.com",
    "single-spa.js.org", "npms.io", "fingerprint.com", "openfpcdn.io",
})


def is_informative_external_host(url: str) -> bool:
    """判断一条外域证据是否值得列进"主机证据"表。

    只剔除**结构性噪声**，不做主观判断：
      - 主机名没有点（`a`、`x`）→ 正则误匹配
      - URL 里含空白/控制字符（`http://a/c d?a=1`）→ 正则误匹配
      - 主机是 XML 命名空间/规范域、库文档域 → 不可能是目标的 API 主机
    IP、单段 `localhost`、真实业务域一律保留。
    """
    if not url or any(ch.isspace() for ch in url):
        return False
    # 模板字符串/代码片段漏进 URL 的典型形态：
    # `https://m1.openfpcdn.io/fingerprintjs/v${g}/npm-monitoring`,`!0),e.send()}catch(e)…`
    if any(ch in url for ch in '`{}()<>,;\'"'):
        return False
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if not host:
        return False
    if "." not in host:
        # 单段主机只放行 localhost；`a`、`x` 这类是正则残留
        return host in {"localhost", "localhost.localdomain"}
    for suffix in SPEC_HOST_SUFFIXES | DOC_HOST_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return False
    return True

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
        # 这里原先只挡图片/字体，NOISE_EXT 里的 .js/.css/.vue/.ts 全放行，
        # 与其它分支不一致 —— 统一改用 NOISE_EXT 单一来源。
        if len(raw) < 2 or any(raw.lower().endswith(ext) for ext in NOISE_EXT):
            continue
        path_only = raw.split("?", 1)[0]
        if re.search(r"[\\^$*+{}[\]|()]", path_only):
            continue
        # RG-BUG-016：PATH_RE 只要求"引号内以 / 开头"，压缩 JS 里
        # `/0q/z` `/F7N` `/5zm` 这类模块名碎片会整片漏进接口列表（靶站实测 153/161 是假的）
        if not _looks_like_path_shape(raw):
            continue
        if url := normalize_url(raw, base):
            endpoints.add(url)
    # 变量拼接路径（修复 baseUrl+"/path" 前缀丢失）+ 相对 host 根片段
    endpoints |= extract_concat_paths(text, base)
    endpoints |= extract_root_relative(text, base)
    # RG-EXTRACT-002：薄封装调用（l("api/x")）与对象成员拼接（Api.user + "/list"）
    for raw_path in extract_object_member_paths(text):
        if url := normalize_url(raw_path, base):
            endpoints.add(url)
    for raw_path, *_meta in extract_wrapper_calls(text):
        if url := normalize_url(raw_path, base):
            endpoints.add(url)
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
# RG-BUG-016：ROOT_REL_RE 只要求"引号内带斜杠且以字母数字开头"，于是压缩产物里
# 大量非路径字符串被当接口上报（靶站实测 31/31 全是垃圾）。三类根因：
#   1. 模块名碎片   "0q/z" "4oU/" "wZ/5"     —— 短且大小写混杂
#   2. CSS 数值     "3.6px/2px"              —— 前端 inline style 简写
#   3. 日期格式     "MM/DD/YYYY" "YYYY/M/D"  —— 组件库的 format 常量
# 这里按"段"做通用形态判定，不含任何站点特征。
_DATE_FORMAT_SEG_RE = re.compile(r"^(?:Y{2,4}|M{1,4}|D{1,2}|H{1,2}|h{1,2}|m{1,2}|s{1,2}|SSS)$")
_CSS_VALUE_SEG_RE = re.compile(r"^[-+]?\d+(?:\.\d+)?(?:px|em|rem|vh|vw|vmin|vmax|pt|pc|%|fr|s|ms|deg|turn)?$", re.IGNORECASE)
#: "像目录名"的段：字母开头，>=3 字符，只含字母数字与 _ -
_WORD_SEG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.\-]{2,}")
# HTML rel / link 关系词，成对出现时是标签属性而不是接口
_LINK_REL_TOKENS = frozenset({
    "prefetch", "preload", "preconnect", "dns-prefetch", "modulepreload",
    "stylesheet", "icon", "manifest", "canonical", "alternate", "appendix",
})


def _looks_like_path_shape(raw: str) -> bool:
    """判断一段路径到底是接口/模块根，还是压缩产物里的噪声。

    同时接受 `saleTest/mobileTest`（无前导斜杠）和 `/api/v1/user` 两种形态。

    靶站实测的噪声形态（全部来自压缩 JS）：
      * 模块名碎片  `/0q/z` `/4O/9` `/5zm` `/GqU` `/b8u`
      * CSS 数值    `3.6px/2px`
      * 日期格式    `MM/DD/YYYY`
      * HTML rel 词 `prefetch/preload`
      * 拼接残渣    `cq/+`

    同时必须保住真东西（换个站就丢过）：`/Seepln-User/` `/Glp/` `/Starbucks/`
    `/Trident/4.0` `/jobClient/` —— 所以**不能**按"含大写就丢"这种粗暴规则判。
    """
    path_only = re.split(r"[?#]", raw, maxsplit=1)[0]
    # 去掉 servlet 容器附在路径里的会话参数（hcmlogon.do;jsessionid=xxx）
    path_only = re.sub(r";jsessionid=[^/?#]*", "", path_only, flags=re.IGNORECASE)
    path_only = re.sub(r"^(?:\.{1,2}/)+", "", path_only).lstrip("/")
    # 路径里不会出现 base64/拼接运算符：(/cq/+ 、/i6+/)
    if re.search(r"[^\w/.~%;\-]", path_only):
        return False
    segments = [seg for seg in path_only.split("/") if seg]
    if not segments:
        return False
    # 整段都是 CSS 数值 / 日期格式 / rel 词 → 不是路径
    if all(_CSS_VALUE_SEG_RE.match(seg) for seg in segments):
        return False
    if all(_DATE_FORMAT_SEG_RE.match(seg) for seg in segments):
        return False
    if all(seg.lower() in _LINK_REL_TOKENS for seg in segments):
        return False
    # 首段以数字开头 → 版本号/编码碎片（0q/z、4O/9、5zm、500）
    if segments[0][0].isdigit():
        return False
    # 至少要有一段像正常目录名：字母开头、>=3 字符、只含字母数字/下划线/连字符
    return any(_WORD_SEG_RE.fullmatch(seg) for seg in segments)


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
    noise = amd_noise_spans(text)
    for match in ROOT_REL_RE.finditer(text):
        if any(start <= match.start() <= end for start, end in noise):
            continue
        raw = match.group("path").rstrip("),;}")
        if len(raw) < 2:
            continue
        if any(raw.lower().endswith(ext) for ext in NOISE_EXT):
            continue
        if re.search(r"[\\^$*+?{}[\]|()\s]", raw):
            continue
        if not _looks_like_path_shape(raw):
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


def _webpack_expression_candidates(text: str) -> list[tuple[str, str]]:
    """收集"可能是 chunk 文件名构造函数"的 (形参名, 拼接表达式)。

    两条策略，各自独立：
      A. `xxx.u = function(...){...}` / 箭头函数（webpack5 / 未压缩写法）
      B. 裸命名函数 `function o(e){return ...}`（压缩器把 `.u` 提升后的写法，RG-BUG-001）

    策略 B 会产生大量噪声，由调用方用"表达式里确实有 {map}[形参] 查表"来过滤，
    这样既不依赖函数名，也不会把无关函数当成 chunk 映射。
    """
    candidates: list[tuple[str, str]] = []
    for match in WEBPACK_CHUNK_ASSIGN_RE.finditer(text):
        param = (
            match.group("param_fn")
            or match.group("param_arrow")
            or match.group("param_bare")
            or "e"
        )
        param = param.split(",")[0].strip()
        expression = re.sub(r"^\s*return\s*", "", match.group("expr")).strip()
        candidates.append((param, expression))
    for match in WEBPACK_BARE_FUNCTION_RE.finditer(text):
        param = _first_parameter(match.group("fparams") or "")
        if not param:
            continue
        # 用大括号配对截断函数体：压缩代码里 return 表达式后面常紧跟下一个函数，
        # 用 `[^;]+` 会一路吞到下一个分号（RG-BUG-001 实测）。
        close = _matching_brace(text, match.start("brace"))
        if close < 0:
            continue
        candidates.append((param, text[match.end() : close].strip()))
    return candidates


def _chunk_expression_uses_param(expression: str, param: str) -> bool:
    """表达式必须形如 `{...}[param]` 查表，才可能是 chunk 名构造函数。"""
    if not param:
        return False
    for lookup in WEBPACK_MAP_LOOKUP_RE.finditer(expression):
        if lookup.group("index") == param:
            return True
    return False


def _webpack_chunk_filenames(text: str) -> list[str]:
    """把 chunk 名构造函数还原成具体文件名。

    支持 `__webpack_require__.u = ...` 赋值写法与压缩后的裸命名函数写法，
    `function(e){return ...}` / `e => ...` / `(e) => ...` 三种形态，
    任意形参名，`({id:hash}[e] || e)` 形式的回退，以及 id/hash 两种 map 顺序。
    """
    for param, expression in _webpack_expression_candidates(text):
        if not _chunk_expression_uses_param(expression, param):
            continue
        filenames = _reduce_chunk_expression(expression, param)
        if filenames:
            return filenames
    return []


def _reduce_chunk_expression(expression: str, param: str) -> list[str]:
    """把单条拼接表达式按 map 查表求值成文件名列表。"""
    maps: list[dict[str, str]] = []

    def replace_lookup(lookup: re.Match[str]) -> str:
        maps.append(_parse_webpack_map(lookup.group("map").strip("{}")))
        return f"\x00{len(maps) - 1}\x00"

    template = WEBPACK_MAP_LOOKUP_RE.sub(replace_lookup, expression)
    if not maps:
        return []

    def evaluate(part: str, key: str) -> str | None:
        part = part.strip().rstrip("}").strip()
        while part.startswith("(") and part.endswith(")"):
            part = part[1:-1].strip()
        if not part:
            return ""
        placeholder = re.fullmatch(r"\x00(\d+)\x00", part)
        if placeholder:
            return maps[int(placeholder.group(1))].get(key)
        if part == param:
            return key
        string = WEBPACK_STRING_RE.fullmatch(part)
        if string:
            return string.group("text")
        if re.fullmatch(r"[\w$.]+\.p", part):  # publicPath 由外层单独解析
            return ""
        return None

    keys: set[str] = set()
    for item in maps:
        keys.update(item)
    filenames: list[str] = []
    for key in sorted(keys):
        pieces: list[str] = []
        for raw_part in template.split("+"):
            part = raw_part.strip()
            while part.startswith("(") and part.endswith(")"):
                part = part[1:-1].strip()
            if "||" in part:
                # ({id:name}[e] || e)：map 里有就用名字，没有就退回 id
                value = None
                for option in part.split("||"):
                    value = evaluate(option, key)
                    if value is not None:
                        break
            else:
                value = evaluate(part, key)
            if value is None:
                pieces = []  # 无法静态求值，整条丢弃，避免拼出假路径
                break
            pieces.append(value)
        if pieces:
            filenames.append("".join(pieces))
    return filenames



def _extract_webpack_chunk_references(text: str, base: str) -> set[str]:
    filenames = _webpack_chunk_filenames(text)
    if not filenames:
        return set()
    public_match = WEBPACK_PUBLIC_PATH_RE.search(text)
    public_path = public_match.group("path") if public_match else ""
    public_base = normalize_url(public_path or "./", base)
    if not public_base:
        return set()
    references: set[str] = set()
    for filename in filenames:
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
    return {
        url
        for url in references
        if is_javascript(url) and not _is_suffix_like_js(url)
    }


def _is_suffix_like_js(url: str) -> bool:
    """过滤 `.chunk.js` / `.js` 这类由正则误当路径的纯后缀片段。"""
    name = urlsplit(url).path.rsplit("/", 1)[-1]
    return name.startswith(".") or name in {"js", "mjs"}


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


# ===== v1.3.1：封装函数 / 对象成员拼接 / AMD 噪声 / 挂载声明 / i18n 来源 =====
# RG-EXTRACT-002：业务代码常用 l("api/x") / r("api/x") 这类薄封装发请求，字面量本身在
# 调用处而不在 fetch/axios 处。识别依据必须是**函数体里确实把某个形参当作 URL 使用**
# （结构证据），不按函数名猜 HTTP 方法（ARCHITECTURE 原则 3 / STATUS 明确不做）。

_WRAPPER_FUNCTION_RE = re.compile(
    r"(?:function\s+(?P<fname>[A-Za-z_$][\w$]*)\s*\((?P<fparams>[^)]{0,200})\)\s*\{)"
    r"|(?:(?:const|let|var)\s+(?P<vname>[A-Za-z_$][\w$]*)\s*=\s*function\s*"
    r"\((?P<vparams>[^)]{0,200})\)\s*\{)"
    r"|(?:(?:const|let|var)\s+(?P<aname>[A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:\((?P<aparams>[^)]{0,200})\)|(?P<asingle>[A-Za-z_$][\w$]*))\s*=>)",
    re.DOTALL,
)
_CLIENT_CALL_RE = re.compile(
    r"(?P<client>[A-Za-z_$][\w$]*)\s*\.\s*"
    r"(?P<method>get|post|put|delete|patch|request)\s*\(\s*"
    r"(?P<arg>[A-Za-z_$][\w$]*)\s*[,)]",
    re.IGNORECASE,
)
_FETCH_CALL_RE = re.compile(r"\bfetch\s*\(\s*(?P<arg>[A-Za-z_$][\w$]*)\s*[,)]")
_XHR_OPEN_RE = re.compile(
    r"\.open\s*\(\s*[\"'](?P<method>[A-Z]+)[\"']\s*,\s*(?P<arg>[A-Za-z_$][\w$]*)\s*[,)]",
    re.IGNORECASE,
)
_URL_PROPERTY_RE = re.compile(r"\burl\s*:\s*(?P<arg>[A-Za-z_$][\w$]*)\s*[,}]")
_AXIOS_DIRECT_RE = re.compile(r"\baxios\s*\(\s*(?P<arg>[A-Za-z_$][\w$]*)\s*[,)]")

_OBJECT_LITERAL_RE = re.compile(
    r"\b(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*\{(?P<body>[^{}]{1,4000})\}",
    re.DOTALL,
)
_OBJECT_PAIR_RE = re.compile(
    r"(?:^|,)\s*(?P<key>[A-Za-z_$][\w$]*|[\"'][^\"']{1,60}[\"'])\s*:\s*"
    r"[\"'](?P<path>/?[A-Za-z0-9_./?=&%~-]{1,300})[\"']"
)
_MEMBER_CONCAT_RE = re.compile(
    r"\b(?P<name>[A-Za-z_$][\w$]*)\s*\.\s*(?P<key>[A-Za-z_$][\w$]*)\s*\+\s*"
    r"[\"'](?P<frag>[^\"']{1,200})[\"']"
)

_AMD_CALL_RE = re.compile(r"\b(?:define|require)(?:\.\w+)?\s*\(", re.IGNORECASE)
_MOUNT_DECL_RE = re.compile(
    r"(?:(?:publicPath|__webpack_public_path__|basePath|contextPath|mountPath)\s*[:=]\s*"
    r"[\"'](?P<p1>[^\"']{0,200})[\"'])"
    r"|(?:(?<![\w.])base\s*:\s*[\"'](?P<p2>[^\"']{0,200})[\"'])"
    r"|(?:createWebHistory\s*\(\s*[\"'](?P<p3>[^\"']{0,200})[\"'])"
    r"|(?:createWebHashHistory\s*\(\s*[\"'](?P<p4>[^\"']{0,200})[\"'])"
    r"|(?:(?:__webpack_require__|[$A-Za-z_][$\w]*)\.p\s*=\s*[\"'](?P<p5>[^\"']{0,200})[\"'])",
    re.IGNORECASE,
)
I18N_SOURCE_RE = re.compile(
    r"(?:^|/)(?:i18n|lang|langs|locale|locales|messages|translations)(?:/|\.|$)",
    re.IGNORECASE,
)
_ABSOLUTE_MOUNT_RE = re.compile(r"^https?://[^/]+(?P<path>/[^?#]*)?$", re.IGNORECASE)
_ASSET_MOUNT_TAIL_RE = re.compile(
    r"/(?:static|assets|dist|build|public|js|javascript|css|resource|resources)/?$",
    re.IGNORECASE,
)


def _matching_paren(text: str, open_index: int, limit: int = 6000) -> int:
    """返回与 text[open_index] == '(' 配对的右括号位置，失败返回 -1。"""
    if open_index >= len(text) or text[open_index] != "(":
        return -1
    depth = 0
    for index in range(open_index, min(len(text), open_index + limit)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
    return -1


def _function_body(text: str, match: re.Match[str]) -> tuple[str, int]:
    """取函数/箭头函数体文本；返回 (body, body_start)。"""
    start = match.end()
    if match.group("aname"):
        cursor = start
        while cursor < len(text) and text[cursor] in " \t\r\n":
            cursor += 1
        if cursor < len(text) and text[cursor] == "{":
            end = _matching_brace(text, cursor)
            if end < 0:
                return "", cursor
            return text[cursor + 1 : end], cursor + 1
        end = text.find(";", cursor)
        if end < 0:
            end = min(len(text), cursor + 400)
        return text[cursor:end], cursor
    end = _matching_brace(text, start - 1)
    if end < 0:
        return "", start
    return text[start:end], start


def _matching_brace(text: str, open_index: int, limit: int = 6000) -> int:
    if open_index < 0 or open_index >= len(text) or text[open_index] != "{":
        # 箭头函数体可能没有大括号，由调用方处理
        return -1
    depth = 0
    for index in range(open_index, min(len(text), open_index + limit)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1


def _first_parameter(params: str) -> str:
    for item in params.split(","):
        name = item.strip().lstrip(".").strip()
        if name:
            return name
    return ""


def _request_usage(body: str, param: str) -> tuple[str, str]:
    """判断函数体是否把 param 当作请求 URL；返回 (client, method)。"""
    if not body or not param:
        return "", ""
    for match in _CLIENT_CALL_RE.finditer(body):
        if match.group("arg") == param:
            client = match.group("client")
            if client.lower() == "axios":
                return "", match.group("method").upper()
            return client, match.group("method").upper()
    for match in _XHR_OPEN_RE.finditer(body):
        if match.group("arg") == param:
            return "", match.group("method").upper()
    for match in _URL_PROPERTY_RE.finditer(body):
        if match.group("arg") == param:
            return "", ""
    if any(match.group("arg") == param for match in _FETCH_CALL_RE.finditer(body)):
        return "", "GET"
    if any(match.group("arg") == param for match in _AXIOS_DIRECT_RE.finditer(body)):
        return "", ""
    return "", ""


def extract_wrapper_definitions(text: str) -> dict[str, dict[str, str]]:
    """识别"把形参当 URL 用"的薄封装函数。

    返回 {函数名: {"client": 客户端变量名或空, "method": 显式方法或空, "param": 形参名}}。
    """
    definitions: dict[str, dict[str, str]] = {}
    for match in _WRAPPER_FUNCTION_RE.finditer(text):
        name = match.group("fname") or match.group("vname") or match.group("aname")
        if not name or len(name) > 40:
            continue
        params = match.group("fparams") or match.group("vparams") or match.group("aparams") or ""
        if match.group("asingle"):
            params = match.group("asingle")
        param = _first_parameter(params)
        body, _ = _function_body(text, match)
        client, method = _request_usage(body, param)
        if not method and not client:
            continue
        definitions[name] = {"client": client, "method": method, "param": param}
        if len(definitions) >= 200:
            break
    return definitions


def extract_wrapper_calls(text: str) -> list[tuple[str, str, str, str, int]]:
    """返回封装调用中的字面量路径：[(path, method, client, wrapper_name, position), ...]。"""
    definitions = extract_wrapper_definitions(text)
    if not definitions:
        return []
    names = sorted(definitions, key=len, reverse=True)
    alternation = "|".join(re.escape(name) for name in names)
    call_re = re.compile(
        rf"(?<![\w$.])(?P<name>{alternation})\s*\(\s*[\"'`](?P<path>[^\"'`]{{2,300}})[\"'`]"
    )
    results: list[tuple[str, str, str, str, int]] = []
    seen: set[tuple[str, str, str]] = set()
    for match in call_re.finditer(text):
        definition = definitions.get(match.group("name"))
        if not definition:
            continue
        path = match.group("path")
        if not path.startswith(("/", "./", "../")) and "/" not in path:
            continue
        # RG-BUG-016：压缩后的 webpack require 函数（`n` / `l` / `t`）会被
        # extract_wrapper_definitions 误认成"把形参当 URL 的薄封装"，
        # 于是 `n("4/ic")` `n("GqU")` `n("b8u")` 这类模块加载全被当成接口
        # （靶站实测 153 条假接口里绝大多数出自这里）。
        # 真正的 URL 参数要么带前导斜杠，要么是多段且有一段是正常目录名。
        if not path.startswith(("/", "./", "../")):
            _segs = [seg for seg in re.split(r"[?#]", path, maxsplit=1)[0].split("/") if seg]
            if len(_segs) < 2 or not any(len(seg) >= 3 and seg.isalpha() for seg in _segs):
                continue
        if not _looks_like_path_shape(path):
            continue
        key = (path, definition["method"], definition["client"])
        if key in seen:
            continue
        seen.add(key)
        results.append(
            (path, definition["method"], definition["client"], match.group("name"), match.start())
        )
        if len(results) >= 200:
            break
    return results


def extract_object_member_paths(text: str) -> set[str]:
    """组合 Apix.member + "/frag" 形式的接口路径（RG-EXTRACT-002）。

    只处理"对象字面量成员值本身是路径"的关系证据，不做跨对象猜测。
    """
    maps: dict[str, dict[str, str]] = {}
    for match in _OBJECT_LITERAL_RE.finditer(text):
        pairs: dict[str, str] = {}
        for pair in _OBJECT_PAIR_RE.finditer(match.group("body")):
            key = pair.group("key").strip("\"'")
            value = pair.group("path")
            if not value.startswith("/"):
                value = "/" + value
            if value == "/":
                continue
            pairs[key] = value
        if pairs:
            maps[match.group("name")] = pairs
    if not maps:
        return set()
    results: set[str] = set()
    for match in _MEMBER_CONCAT_RE.finditer(text):
        pairs = maps.get(match.group("name"))
        if not pairs:
            continue
        base = pairs.get(match.group("key"))
        if not base:
            continue
        frag = match.group("frag").strip()
        if not frag or any(char in frag for char in "(){}[];,${}"):
            continue
        combined = base.rstrip("/") + "/" + frag.lstrip("/")
        results.add(re.sub(r"/{2,}", "/", combined))
        if len(results) >= 200:
            break
    return results


def amd_noise_spans(text: str) -> list[tuple[int, int]]:
    """返回 define() / require() 调用区间：其中的模块名不是业务路径（RG-NOISE-005）。"""
    spans: list[tuple[int, int]] = []
    for match in _AMD_CALL_RE.finditer(text):
        open_index = text.find("(", match.start())
        if open_index < 0:
            continue
        close_index = _matching_paren(text, open_index)
        if close_index < 0:
            close_index = min(len(text), open_index + 2000)
        spans.append((open_index, close_index))
        if len(spans) >= 400:
            break
    return spans


def extract_mount_declarations(text: str) -> set[str]:
    """提取显式挂载前缀（publicPath / router base / basePath / createWebHistory）。

    只保留形似应用挂载点的路径：以 "/" 开头、非 "/"、去掉静态资源尾巴。
    """
    mounts: set[str] = set()
    for match in _MOUNT_DECL_RE.finditer(text):
        raw = next(
            (match.group(name) for name in ("p1", "p2", "p3", "p4", "p5") if match.group(name)),
            "",
        )
        raw = (raw or "").strip()
        if not raw:
            continue
        absolute = _ABSOLUTE_MOUNT_RE.match(raw)
        if absolute:
            raw = absolute.group("path") or "/"
        if not raw.startswith("/") or raw.startswith("//"):
            continue
        raw = raw.split("?", 1)[0].split("#", 1)[0]
        previous = ""
        while previous != raw:
            previous = raw
            raw = _ASSET_MOUNT_TAIL_RE.sub("", raw)
        segments = [segment for segment in raw.split("/") if segment]
        if not segments or len(segments) > 4:
            continue
        if any(segment.lower() in {"api", "js", "css", "static", "assets"} for segment in segments):
            continue
        path = "/" + "/".join(segments)
        if path != "/":
            mounts.add(path)
    return mounts


def is_i18n_source(url: str) -> bool:
    """语言包/翻译资源文件不是业务路由或接口来源。"""
    return bool(I18N_SOURCE_RE.search(urlsplit(url).path or ""))


# ===== RG-COMPOSE-005：构建期 env 配置里的 API 基址 =====
# Vue CLI / webpack DefinePlugin 会把 `process.env.VUE_APP_API_BASE_URL` 在**构建期**
# 内联成字面量，产物里剩下的形态是普通对象属性：
#   const n={VUE_APP_API_BASE_URL:"https://host//api", VUE_APP_FILE_BASE_URL:"http://10.0.0.2"}
# 这种写法不是 `axios.create({baseURL})`，CLIENT_BASE_RE 匹配不到（target-5.example 实测）。
# 键名按"通用命名约定"识别，不针对任何站点硬编码。
ENV_BASE_KEY_RE = re.compile(
    r"(?:BASE_?URL|BASE_?PATH|API_?URL|API_?PREFIX|API_?HOST|API_?ROOT"
    r"|SERVER_?URL|SERVICE_?URL|CONTEXT_?PATH|GATEWAY_?URL)",
    re.IGNORECASE,
)
# 全大写常量键 + 字符串字面量值（env 配置对象/常量表）
ENV_BASE_ENTRY_RE = re.compile(
    r"(?<![\w$.])(?P<key>[A-Z][A-Z0-9_]{2,48})\s*:\s*"
    r"(?P<quote>[\"'])(?P<url>[^\"'\r\n]{1,300})(?P=quote)"
)


def extract_env_base_urls(text: str) -> list[tuple[str, str]]:
    """返回 `[(键名, 基址原文)]`，只收键名像 base/api 地址的那些。

    值可以是绝对 URL（`https://host//api`）或相对路径（`/api`）；
    是否采纳由调用方按"与源同源 / 相对"再筛一次。
    """
    results: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for match in ENV_BASE_ENTRY_RE.finditer(text):
        key = match.group("key")
        if not ENV_BASE_KEY_RE.search(key):
            continue
        url = match.group("url").strip()
        if not url or (key, url) in seen:
            continue
        seen.add((key, url))
        results.append((key, url))
    return results


# ===== RG-COMPOSE-004：axios client base 与请求拦截器前缀 =====
# 压缩后的业务代码常见两种"静态解析拿不到"的形态：
#   1. var b="/app-base", c=c.a.create({baseURL:b,...})   —— baseURL 是变量、客户端是点号链
#   2. u.url.indexOf("needle")>-1 ? u.url="/ns-a"+u.url
#                                : u.url="/ns-b"+u.url   —— 拦截器按条件重写 URL
# 两者都是**显式语法**，不是靠函数名或路径形态猜测，因此可以安全地作为证据。

# 简单字符串绑定：`name = "literal"`（含 `var a=1,b="x",c=...` 多声明符写法）
_STRING_BINDING_RE = re.compile(
    r"(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?P<quote>[\"'])(?P<value>[^\"'\r\n]{0,300})(?P=quote)"
)
# 拦截器里对自身 url 的前缀重写：`X.url = "/prefix" + X.url`
_INTERCEPTOR_REWRITE_RE = re.compile(
    r"(?<![\w$.])(?P<obj>[A-Za-z_$][\w$]*)\s*\.\s*url\s*=\s*"
    r"(?P<quote>[\"'])(?P<prefix>/[^\"'\r\n]{0,120})(?P=quote)\s*\+\s*(?P=obj)\s*\.\s*url"
)
# 条件来源：`X.url.indexOf("login/") > -1`
_INDEXOF_CONDITION_RE = re.compile(
    r"\.\s*indexOf\s*\(\s*(?P<quote>[\"'])(?P<needle>[^\"'\r\n]{1,80})(?P=quote)\s*\)"
)
INTERCEPTOR_GROUP_GAP = 400
INTERCEPTOR_CONDITION_LOOKBACK = 400
INTERCEPTOR_OWNER_LOOKBACK = 2000
# 挂载请求拦截器的客户端：`l.interceptors.request.use(...)`
INTERCEPTOR_OWNER_RE = re.compile(
    r"(?<![\w$.])(?P<owner>[A-Za-z_$][\w$]*)\s*\.\s*interceptors\b"
)


def resolve_string_binding(text: str, name: str, position: int = -1) -> str:
    """解析 `name = "literal"` 的最近一次赋值（在 position 之前）。

    只认字符串字面量；找不到返回空串。用于还原 `baseURL: s` 这类间接写法。
    """
    if not name:
        return ""
    value = ""
    for match in _STRING_BINDING_RE.finditer(text):
        if match.group("name") != name:
            continue
        if position >= 0 and match.start() >= position:
            break
        value = match.group("value")
    return value


def extract_interceptor_prefixes(text: str) -> list[tuple[str, str, str, int]]:
    """提取 axios 拦截器对请求 URL 的前缀重写规则。

    返回 `[(prefix, condition, owner, position)]`：
      - `condition` 为空：无条件前缀；否则仅当请求路径含该子串时使用；
      - `owner` 是挂载 `.interceptors` 的客户端变量名（`X.interceptors.request.use`），
        用于把前缀绑定到**同一个 client 实例**，而不是同文件里的任意 baseURL。
    """
    matches = list(_INTERCEPTOR_REWRITE_RE.finditer(text))
    if not matches:
        return []
    results: list[tuple[str, str, str, int]] = []
    group: list[re.Match[str]] = []

    def flush() -> None:
        if not group:
            return
        window_start = max(0, group[0].start() - INTERCEPTOR_CONDITION_LOOKBACK)
        window = text[window_start : group[0].start()]
        condition = ""
        for candidate in _INDEXOF_CONDITION_RE.finditer(window):
            condition = candidate.group("needle")
        owner_window = text[max(0, group[0].start() - INTERCEPTOR_OWNER_LOOKBACK) : group[0].start()]
        owner = ""
        for candidate in INTERCEPTOR_OWNER_RE.finditer(owner_window):
            owner = candidate.group("owner")
        for index, item in enumerate(group):
            results.append(
                (
                    item.group("prefix"),
                    condition if index == 0 else "",
                    owner,
                    item.start("prefix"),
                )
            )
        group.clear()

    for match in matches:
        if group and match.start() - group[-1].end() > INTERCEPTOR_GROUP_GAP:
            flush()
        group.append(match)
    flush()
    return results

