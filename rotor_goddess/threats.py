from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from .models import Finding


@dataclass(frozen=True, slots=True)
class Rule:
    kind: str
    severity: str
    pattern: re.Pattern[str]
    detail: str


PRIVATE_KEY_MARKER_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    re.IGNORECASE,
)
PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?P<label>(?:RSA |EC |OPENSSH )?PRIVATE KEY)-----"
    r"(?P<body>.{0,20000}?)"
    r"-----END (?P=label)-----",
    re.IGNORECASE | re.DOTALL,
)


RULES = (
    Rule("cloud_access_key", "high", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "疑似云访问密钥"),
    Rule("jwt", "medium", re.compile(r"\beyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b"), "疑似 JWT"),
    Rule(
        "secret_assignment",
        "high",
        re.compile(r"(?i)(?:api[_-]?key|appsecret|access[_-]?key|client[_-]?secret|password|passwd|token)\s*[:=]\s*[\"'][^\"'\r\n+]{6,}[\"']"),
        "疑似敏感配置赋值",
    ),
    Rule(
        "sql_error",
        "high",
        re.compile(r"(?i)(?:SQLSTATE\[|You have an error in your SQL syntax|ORA-\d{3,5}|PDOException|SqlException|SQLite error|PostgreSQL ERROR|mysql_fetch_array)"),
        "响应包含数据库错误特征",
    ),
    Rule("source_map", "low", re.compile(r"(?i)sourceMappingURL\s*=|\.js\.map\b"), "发现 JavaScript source map"),
    Rule("upload_surface", "medium", re.compile(r"(?i)(?:/upload\b|<input[^>]*type=[\"']file[\"'])"), "发现文件上传入口"),
    Rule("login_surface", "info", re.compile(r"(?i)(?:/login\b|/signin\b|手机号登录|用户登录)"), "发现登录入口"),
    Rule("bucket_surface", "medium", re.compile(r"(?i)(?:storage\.googleapis\.com|\.oss-[a-z0-9-]+\.aliyuncs\.com|\.s3\.amazonaws\.com)"), "发现对象存储地址"),
    # ===== 2026-08-18 补丁：硬编码密钥 / 内网 IP / 前端加密 =====
    Rule(
        "hardcoded_crypto_key",
        "high",
        re.compile(r"(?i)(?<![\w-])(?:key|iv|secret|salt)\s*[:=]\s*(?:CryptoJS\.enc\.Utf8\.parse\()?[\"'][^\"']{6,64}[\"']"),
        "疑似硬编码加密密钥/IV（DES/AES）",
    ),
    Rule(
        "des_usage",
        "medium",
        re.compile(r"(?i)CryptoJS\.(?:DES|TripleDES|AES)\.(?:encrypt|decrypt)"),
        "前端使用 DES/AES 加密（密钥若硬编码可离线构造流量）",
    ),
    Rule(
        "internal_ip",
        "medium",
        # RG-BUG-012：不再把 127. 写进正则——回环地址出现在 JSDoc 示例、
        # 本地调试配置里极其常见（`@param domain 如 http://127.0.0.1:8080`），
        # 它不是"内网信息泄露"。链路本地 169.254. 同理。
        # RG-BUG-014：`\d{1,3}` 允许 0-999，把 `10.26.424.298` 这种非法串也当内网 IP。
        # 两个靶站都实测到过（压缩 JS 里的版本号/编码串恰好凑成这个形状）。
        # 这里改用合法的八位组（0-255），并保留 RG-BUG-012 的 127./169.254. 排除。
        re.compile(
            r"(?<![\d.])(?:"
            r"10\.{o}\.{o}\.{o}"
            r"|192\.168\.{o}\.{o}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.{o}\.{o}"
            r")(?!\d)(?!\.\d)".format(o=r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)")
        ),
        "泄露内网 IP 地址",
    ),
)

SSRF_PARAMETER = re.compile(
    r"(?i)^(?:url|uri|redirect|callback|dest|domain|host|path|file|load|open|fetch|site|server|link|goto|forward|srcurl|api)$"
)


def _clean_pem_body(body: str) -> str:
    body = re.sub(r"\\(?:r|n|t)", "", body)
    body = re.sub(r"[\s\"']+", "", body)
    return body.replace("+", "").replace(chr(96), "")


def _looks_like_der_sequence(payload: bytes) -> bool:
    if len(payload) < 4 or payload[0] != 0x30:
        return False
    length_byte = payload[1]
    if length_byte & 0x80:
        length_size = length_byte & 0x7F
        if length_size == 0 or length_size > 4 or 2 + length_size > len(payload):
            return False
        declared_length = int.from_bytes(payload[2 : 2 + length_size], "big")
        header_size = 2 + length_size
    else:
        declared_length = length_byte
        header_size = 2
    return declared_length >= 16 and header_size + declared_length <= len(payload)


def _is_valid_private_key_payload(body: str) -> bool:
    cleaned = _clean_pem_body(body)
    if len(cleaned) < 64 or not re.fullmatch(r"[A-Za-z0-9+/=]+", cleaned):
        return False
    try:
        payload = base64.b64decode(cleaned, validate=True)
    except (ValueError, binascii.Error):
        return False
    return payload.startswith(b"openssh-key-v1\x00") or _looks_like_der_sequence(payload)


def _private_key_findings(url: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in PRIVATE_KEY_BLOCK_RE.finditer(text):
        if _is_valid_private_key_payload(match.group("body")):
            findings.append(
                Finding(
                    "private_key",
                    "critical",
                    url,
                    match.group(0)[:120],
                    "已验证的私钥 PEM 材料",
                )
            )
    if findings:
        return findings
    marker = PRIVATE_KEY_MARKER_RE.search(text)
    if marker:
        # v1.3.9（RG-TODO-002）：只有 marker、没有可解析密钥体 —— 证据形态不足。
        # 加密库（JSEncrypt 等）的代码里必然出现这行字面量，它不是资产。
        # 仍保留为 low_signal，不删除（与 endpoints_catch_all 同一处理原则）。
        return [
            Finding(
                "private_key_marker",
                "info",
                url,
                marker.group(0),
                "发现私钥格式标记，但未验证为连续可解析的私钥材料",
                signal="weak",
                signal_reason="只有 PEM 标记、无可解析密钥体（多为加密库里的字面量）",
            )
        ]
    return findings


# ===== post11: 来源感知降噪 =====
# Monaco 编辑器 token/theme 定义、CSS 属性、常见框架常量（非 first-party secret）
MONACO_KNOWN = re.compile(
    r"(?i)monaco-editor|vs/editor/|monarch|tokenizer|tokeniz|editor\.token|theme\.(?:name|base|inherit)"
    r"|\.tmTheme|grammar"
)
MONACO_VALUE_RE = re.compile(
    r"(?i)(?:token|comment|keyword|string|number|regexp|operator|delimiter|identifier|variable|constant)"
    r"|#[0-9a-f]{3,8}\b|monarch"
)
CSS_PROPERTY_ASSIGN_RE = re.compile(
    r"(?i)(?:background|color|border|margin|padding|width|height|font|display|position|top|left|right|bottom)"
    r"\s*[:=]\s*[\"'][^\"']{2,40}[\"']"
)
LAYUI_CONSTANT_RE = re.compile(r"\bLAY_[A-Z_]+(?:_INIT)?\b")
# source map 内容（.map 文件或 sourcesContent）中的字符串不是独立 finding
SOURCE_MAP_HINT_RE = re.compile(r"(?i)sourceMappingURL\s*=|\.js\.map\b|sourcesContent")
VENDOR_HINT_RE = re.compile(
    r"(?i)(?:jquery|bootstrap|layui|vue(?:\.min)?|react|angular|underscore|lodash|moment"
    # RG-BUG-013：ExtJS/Sencha 这类老牌框架的 bundle 名不一定含 vendor/lib，
    # 之前 ext-all.js 里的 <input type="file"> 被当成业务上传入口报了 medium。
    r"|ext(?:-all|-modern|-classic|-debug|-base)?|sencha|dojo|prototype|mootools"
    r"|swfobject|plupload|webuploader|select2|datatables|codemirror|monaco"
    r"|ckeditor|ueditor|kindeditor|tinymce|echarts|highcharts|ztree|pdf(?:\.min)?"
    r"|video(?:\.min)?|font-?awesome|md5|crypto-?js|base64|xregexp)"
    r"(?:[.\-_][\w.\-]*)?\.js$"
)
# 路径特征：即使文件名不典型，落在这些目录下也算第三方
VENDOR_PATH_HINT_RE = re.compile(r"(?i)/(?:vendor|vendors|lib|libs|3rdparty|thirdparty|plugins?|ext|ext6|extjs|bower_components)/")


# 框架 bundle 里必然出现、且完全没有情报价值的形态。
# 注意：internal_ip / private_key 这类"实证型"不在其中——vendor 里出现真密钥仍是事故。
VENDOR_DROP_KINDS = frozenset({"upload_surface", "login_surface"})


def _is_vendor_source(url: str) -> bool:
    path = (urlsplit(url).path or "").lower()
    if VENDOR_HINT_RE.search(path) or VENDOR_PATH_HINT_RE.search(path):
        return True
    # webpack 产物名千奇百怪（chunk-vendors.abc123.js），按子串兜底
    return "vendor" in path or "chunk-vendor" in path or "/lib/" in path


def _source_aware_severity(url: str, rule: Rule, text: str) -> str | None:
    """根据来源（vendor / monaco / source map / first-party）调整 finding 严重度。

    返回 ``None`` 表示这条 finding 应当**整条丢弃**（不只是降级）。
    """
    path = (urlsplit(url).path or "").lower()
    lowered = path
    # RG-BUG-013：接口侧早就有 vendor 过滤，findings 侧一直没有 → 两套口径不一致。
    # 框架本体里的 <input type="file"> / 登录表单是随代码附带的，不是业务资产。
    # v1.3.9（RG-TODO-002）：① 判据改用 `_is_vendor_source()` —— 原来只比两条正则，
    #   `chunk-vendors.abc.js` 这种命名两边都不匹配，于是 ExtJS 的 file input 一直被报 medium；
    #   ② 处理从「整条丢弃」改为「降为 info + 标低信号」，遵守 RG-BUG-021 的教训。
    if rule.kind in VENDOR_DROP_KINDS and _is_vendor_source(url):
        return "info"
    if rule.kind == "secret_assignment":
        # Monaco 编辑器 token/theme 定义（100% 误报类）
        if MONACO_KNOWN.search(text) and MONACO_VALUE_RE.search(text):
            return "info"
        if CSS_PROPERTY_ASSIGN_RE.search(text):
            return "info"
        # 已知第三方库文件中的赋值降级（防 jsencrypt/select2 类误报）
        if _is_vendor_source(url):
            return "medium"
    if rule.kind == "hardcoded_crypto_key":
        if _is_vendor_source(url) or "/static/" in lowered:
            return "medium"
    if rule.kind == "sql_error":
        # vendor/第三方库中的 SQL 错误特征字符串（chunk-vendors 等）降为 info
        if _is_vendor_source(url):
            return "info"
    if rule.kind == "source_map" and SOURCE_MAP_HINT_RE.search(text):
        return "info"
    if rule.kind == "internal_ip":
        # 第三方库/示例代码中的内网 IP 降为 info；业务代码保持 medium
        if _is_vendor_source(url):
            return "info"
    return rule.severity


# UI/校验文案的标识符特征。真实密钥变量名不会这么叫。
SECRET_UI_IDENT_RE = re.compile(
    r"(?i)(?:MUST|NULL|FILL|PLEASE|TIP|MSG|MESSAGE|ERROR|WRONG|CONFIRM|PLACEHOLDER"
    r"|LABEL|HINT|TITLE|CAPTION|REQUIRED|EMPTY|INVALID|FORMAT|NOTE|WARN|SUCCESS|FAIL)"
)


def _secret_assignment_is_real(text: str, match: re.Match[str]) -> bool:
    """RG-BUG-011：判断 `xxx_password="..."` 到底是密钥还是 UI 文案。

    靶站实测的两个误报根因：
      1. `PLEASE_FILL_NEW_PASSWORD="请填写新密码"` —— 正则从 `PASSWORD` 起匹配，
         把 UI 文案变量名截成 `PASSWORD`，标识符语义全丢了；
      2. 若页面按 latin-1 误码（RG-BUG-010），值变成 `ÇëÌîÐ´ÐÂÃÜÂë`，
         看起来"高熵像密钥"，于是被报成 high。
    修法：向左补全完整标识符 + 按右值形态判断（密钥是 ASCII 无空白的紧凑串）。
    """
    segment = match.group(0)
    sep = re.search(r"[:=]", segment)
    if sep is None:
        return False
    # 向左吃掉标识符字符，还原完整左值名（匹配点是 keyword，不是语句开头）
    start = match.start()
    index = start
    while index > 0 and (text[index - 1].isalnum() or text[index - 1] in "_$"):
        index -= 1
    identifier = text[index : start + sep.start()]
    if not identifier:
        return False
    if SECRET_UI_IDENT_RE.search(identifier):
        return False
    value = segment[sep.end() :].strip().strip("\"'")
    if len(value) < 6:
        return False
    # 真实密钥/口令是紧凑 ASCII；文案含空格、中文、全角标点
    if not value.isascii():
        return False
    if any(char.isspace() for char in value):
        return False
    return True


def _is_member_access_identifier(text: str, match_start: int) -> bool:
    """RG-BUG-015：`key|iv|secret|salt` 前面是 `.` → 它是成员访问（`obj.key`），
    紧跟的 `:` 只能是三元/switch 的冒号，不是对象字面量的属性分隔符。

    靶站实测：压缩后的 `"keys"===t?r.key:"values"===t?r.value:...` 被
    hardcoded_crypto_key 报成 high，证据是 `key:"values"` —— 而 `values` 是
    迭代器的值，跟加密毫无关系。
    """
    i = match_start - 1
    while i >= 0 and text[i] in " \t\r\n":
        i -= 1
    return i >= 0 and text[i] == "."


def _is_object_property_context(text: str, match_start: int) -> bool:
    """判断匹配位置是否为对象字面量属性上下文（前面是 { [ , :，仅空白间隔）。

    Vue/Element-UI 表格列定义 {key:"action", label:"操作"} 等大量此类上下文
    会被 hardcoded_crypto_key 误报，这里统一排除；CryptoJS.parse 用法另行放行。
    """
    i = match_start - 1
    while i >= 0 and text[i] in " \t\r\n":
        i -= 1
    return i >= 0 and text[i] in "{[,:"


# ===== RG-TODO-002（v1.3.9）：发现侧信噪比 —— 分离 + 标注，不是删除 =====
# 靶站实测：53 条发现里约 50 条是库代码噪声 ——
#   `KEY = 'findIndex'`（lodash 的变量名）        → 取值是标识符，不是密钥材料
#   `key: "+C;if("`（压缩代码碎片）                → 取值含 JS 语法
#   `token:"comment"` / `"variable-2"`（Prism）    → 取值是语法高亮器的 token 类型
#   `apiKey:"no-api-key"`                          → 取值是占位符
#   `Password:"/auth/forge-password"`              → 取值是路径，不是口令
#   `upload_surface: /upload`（el-upload 默认值）   → 只有裸路径，没有表单/接口结构
# 判据全部是**形态**（取值能不能当密钥用），不是站点词表，符合 ARCHITECTURE §2 原则 3。
# 处理沿用 RG-BUG-021 的结论：形态不足的移到 report.findings_low_signal 并写明原因，
# 主列表干净、证据不丢、人工仍可复查。
LIBRARY_VOCAB = frozenset(
    {
        # 语法高亮器 / 分词器（Prism、CodeMirror、highlight.js）的 token 类型
        "comment", "string", "keyword", "number", "variable", "variable-2", "variable-3",
        "regexp", "operator", "delimiter", "identifier", "constant", "boolean", "function",
        "atom", "builtin", "tag", "attribute", "property", "punctuation", "meta", "def",
        "class", "namespace", "type", "literal", "text", "html", "css", "json", "xml",
        "true", "false", "null", "undefined", "object", "array", "symbol",
        # 占位符
        "no-api-key", "no-token", "placeholder", "example", "dummy", "sample",
    }
)
# 取值里出现这些字符说明抓到的不是"值"，而是压缩后的代码碎片
_JS_SYNTAX_IN_VALUE = re.compile(r"[;(){}<>`\\]|=>|\bif\b|\breturn\b")
_IDENTIFIER_VALUE_RE = re.compile(r"[A-Za-z_$][\w$]*")
_PATH_LIKE_VALUE_RE = re.compile(r"^(?:/|//|https?://|\.{1,2}/)")
_ASSIGNED_VALUE_RE = re.compile(
    r"[:=]\s*(?:CryptoJS\.enc\.Utf8\.parse\()?[\"'](?P<value>[^\"']*)[\"']"
)
_SURFACE_KINDS = frozenset({"upload_surface", "login_surface"})
_EXCEPTION_CLASS_RE = re.compile(r"[A-Za-z_$]*[Ee]xception", re.IGNORECASE)


def _assigned_value(evidence: str) -> str:
    match = _ASSIGNED_VALUE_RE.search(evidence)
    return match.group("value") if match else ""


def weak_signal_reason(kind: str, url: str, evidence: str) -> str:
    """返回「这条发现为什么只算低信号证据」；空字符串表示信号充分。

    只判**证据形态**，不判站点内容：值像不像密钥、路径有没有表单结构、
    是不是库里的类名。每条理由都要能对着报告里的 `evidence` 逐字复述。
    """
    if kind in ("hardcoded_crypto_key", "secret_assignment"):
        value = _assigned_value(evidence)
        if not value:
            return "取值为空，无法举证"
        if _JS_SYNTAX_IN_VALUE.search(value):
            return "取值含 JS 语法（压缩代码碎片，不是密钥材料）"
        if value.strip().lower() in LIBRARY_VOCAB:
            return f"取值 `{value}` 是语法高亮器/模板的保留字，不是密钥"
        if _PATH_LIKE_VALUE_RE.match(value.strip()):
            return "取值是路径/URL，不是密钥（多为字段名映射）"
        if _IDENTIFIER_VALUE_RE.fullmatch(value) and not any(ch.isdigit() for ch in value):
            return f"取值 `{value}` 是纯字母标识符（变量名/单词），不是密钥材料"
        if len(value) < 8:
            return "取值短于 8 字符，不构成密钥材料"
        return ""
    if kind in _SURFACE_KINDS:
        text = evidence.strip()
        if _is_vendor_source(url):
            return "来自第三方 bundle（vendor），形态型证据不构成业务入口"
        # 真实上传入口的证据是 `<input type="file"`；只剩一个 `/upload` 时
        # 无法区分「目标的上传路由」与「组件库的默认 action」（el-upload 默认 /upload）
        if text.startswith("/") and not re.search(r"[<>\"'=]", text):
            return "只有裸路径，没有表单/接口结构证据（多为组件库默认值）"
        return ""
    if kind == "sql_error":
        if _is_vendor_source(url):
            return "vendor 库代码里的错误特征串，不是目标后端报错"
        if _EXCEPTION_CLASS_RE.fullmatch(evidence.strip()):
            return "证据只是异常类名（`SQLEXCEPTION`），没有真实数据库报错内容"
        return ""
    return ""


def match_threats(url: str, text: str) -> list[Finding]:
    findings = _private_key_findings(url, text)
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            # hardcoded_crypto_key 降噪：对象字面量属性位置（key:"xxx"）排除，
            # 除非匹配文本内含 CryptoJS.enc.Utf8.parse(...)（真实加解密用法）
            if rule.kind == "hardcoded_crypto_key":
                if "CryptoJS.enc.Utf8.parse(" not in match.group(0):
                    if _is_object_property_context(text, match.start()):
                        continue
                    # 冒号 + 成员访问前缀 = 三元表达式，不是对象属性（RG-BUG-015）
                    sep = re.search(r"[:=]", match.group(0))
                    if sep is not None and sep.group(0) == ":" and _is_member_access_identifier(text, match.start()):
                        continue
            if rule.kind == "secret_assignment" and not _secret_assignment_is_real(text, match):
                continue
            evidence = match.group(0)[:240]
            severity = _source_aware_severity(url, rule, text)
            if severity is None:
                # RG-BUG-013：vendor bundle 的形态型 finding，整条不报
                continue
            reason = weak_signal_reason(rule.kind, url, evidence)
            findings.append(
                Finding(
                    rule.kind,
                    # 证据形态不足时 severity 本身不可信（`KEY='findIndex'` 报 high 毫无意义），
                    # 统一降为 info；原始级别不影响判定，级别来自 rule 定义。
                    "info" if reason else severity,
                    url,
                    evidence,
                    rule.detail,
                    signal="weak" if reason else "strong",
                    signal_reason=reason,
                )
            )
            if len(findings) >= 100:
                return findings
    for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if SSRF_PARAMETER.match(name):
            findings.append(Finding("ssrf_parameter", "medium", url, f"{name}={value[:120]}", "疑似可控 URL/主机参数"))
    return findings


def fingerprint(headers: dict[str, str], text: str) -> list[str]:
    results: set[str] = set()
    server = headers.get("server") or headers.get("Server")
    powered = headers.get("x-powered-by") or headers.get("X-Powered-By")
    if server:
        results.add(f"Server: {server}")
    if powered:
        results.add(f"X-Powered-By: {powered}")
    patterns = {
        "WordPress": r"(?i)wp-content|wp-includes",
        "Django": r"(?i)csrfmiddlewaretoken|__admin_media_prefix__",
        "Laravel": r"(?i)laravel_session|csrf-token",
        "ThinkPHP": r"(?i)thinkphp",
        "Vue": r"data-v-[0-9a-f]{6,}|__VUE__",
        "React": r"(?i)(?:\bReact\b|react-dom|data-reactroot|data-reactid|__REACT_|__NEXT_DATA__)",
        "Spring": r"(?i)whitelabel error page|actuator/health",
    }
    for name, pattern in patterns.items():
        if re.search(pattern, text):
            results.add(name)
    return sorted(results)


# ===== v1.3.1 / RG-FP-007：WAF / 防护设备指纹 =====
# 目的：把"被 WAF 拦截"与"目标真的没内容"区分开（某图片站点 Raythunder/雷池 案例）。
# 只依据响应头 / Cookie / 拦截页正文特征，不做任何主动探测。
WAF_SIGNATURES: dict[str, dict[str, tuple[str, ...]]] = {
    "SafeLine(雷池)": {
        "headers": ("sl-session", "x-safeline", "safeline"),
        "cookies": ("sl_session",),
        "body": ("safeline", "雷池"),
    },
    "Cloudflare": {
        "headers": ("cf-ray", "cf-cache-status"),
        "cookies": ("__cf_bm", "cf_clearance"),
        "body": ("cloudflare", "attention required! | cloudflare"),
    },
    "阿里云盾": {
        "headers": ("acw_tc",),
        "cookies": ("acw_sc__v2", "acw_tc"),
        "body": ("aliyun_waf", "errors.aliyun.com"),
    },
    "腾讯云WAF": {
        "headers": ("x-waf-uuid",),
        "cookies": (),
        "body": ("waf.tencent.com", "腾讯云web应用防火墙"),
    },
    "ModSecurity": {
        "headers": ("mod_security",),
        "cookies": (),
        "body": ("modsecurity", "mod_security"),
    },
    "Imperva/Incapsula": {
        "headers": ("x-iinfo",),
        "cookies": ("incap_ses", "visid_incap"),
        "body": ("incapsula",),
    },
    "F5 BIG-IP": {
        "headers": ("bigipserver",),
        "cookies": ("bigipserver",),
        "body": ("big-ip",),
    },
    "安全狗": {
        "headers": (),
        "cookies": ("safedog",),
        "body": ("safedog", "安全狗"),
    },
    "360 WAF": {
        "headers": (),
        "cookies": ("360wzws",),
        "body": ("360wzws",),
    },
    "AWS WAF": {
        "headers": ("x-amzn-waf-action",),
        "cookies": (),
        "body": (),
    },
    "宝塔WAF": {
        "headers": (),
        "cookies": (),
        "body": ("btwaf",),
    },
    "创宇盾": {
        "headers": (),
        "cookies": ("yunsuo_session",),
        "body": ("yunsuo", "创宇盾"),
    },
    "长亭雷池(反向代理)": {
        "headers": ("x-forwarded-by: safeline",),
        "cookies": (),
        "body": ("safe_line", "safeline-waf"),
    },
}


def detect_waf(headers: dict[str, str], text: str) -> list[str]:
    """识别响应中的 WAF / 防护设备指纹，返回排序后的设备名列表。"""
    lowered_headers = {str(key).lower(): str(value).lower() for key, value in headers.items()}
    cookie_text = " ".join(
        value for key, value in lowered_headers.items() if key in {"cookie", "set-cookie"}
    )
    header_blob = " ".join(f"{key}: {value}" for key, value in lowered_headers.items())
    body_blob = text[:200_000].lower()
    hits: list[str] = []
    for name, signature in WAF_SIGNATURES.items():
        matched = any(token in header_blob for token in signature["headers"])
        matched = matched or any(token in cookie_text for token in signature["cookies"])
        matched = matched or any(token in body_blob for token in signature["body"])
        if matched:
            hits.append(name)
    return sorted(set(hits))
