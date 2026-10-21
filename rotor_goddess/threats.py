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
        re.compile(r"(?<!\d)(?:(?:10|127)\.\d{1,3}\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}\.\d{1,3}(?!\d)"),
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
        return [
            Finding(
                "private_key_marker",
                "info",
                url,
                marker.group(0),
                "发现私钥格式标记，但未验证为连续可解析的私钥材料",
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
    r"(?i)(?:jquery|jquery-2\.1\.1|bootstrap|layui|vue(?:\.min)?|react|angular|underscore|lodash|moment)"
    r"(?:\.min)?\.js$"
)


def _source_aware_severity(url: str, rule: Rule, text: str) -> str:
    """根据来源（vendor / monaco / source map / first-party）调整 finding 严重度。"""
    path = (urlsplit(url).path or "").lower()
    lowered = path
    if rule.kind == "secret_assignment":
        # Monaco 编辑器 token/theme 定义（100% 误报类）
        if MONACO_KNOWN.search(text) and MONACO_VALUE_RE.search(text):
            return "info"
        if CSS_PROPERTY_ASSIGN_RE.search(text):
            return "info"
        # 已知第三方库文件中的赋值降级（防 jsencrypt/select2 类误报）
        if VENDOR_HINT_RE.search(lowered) or "/vendor/" in lowered or "/lib/" in lowered:
            return "medium"
    if rule.kind == "hardcoded_crypto_key":
        if "/vendor/" in lowered or "/lib/" in lowered or "/static/" in lowered:
            return "medium"
    if rule.kind == "sql_error":
        # vendor/第三方库中的 SQL 错误特征字符串（chunk-vendors 等）降为 info
        if "vendor" in lowered or "/lib/" in lowered or VENDOR_HINT_RE.search(lowered):
            return "info"
    if rule.kind == "source_map" and SOURCE_MAP_HINT_RE.search(text):
        return "info"
    if rule.kind == "internal_ip":
        # 第三方库/示例代码中的内网 IP 降为 info；业务代码保持 medium
        if VENDOR_HINT_RE.search(lowered) or "/vendor/" in lowered or "/lib/" in lowered:
            return "info"
    return rule.severity


def _is_object_property_context(text: str, match_start: int) -> bool:
    """判断匹配位置是否为对象字面量属性上下文（前面是 { [ , :，仅空白间隔）。

    Vue/Element-UI 表格列定义 {key:"action", label:"操作"} 等大量此类上下文
    会被 hardcoded_crypto_key 误报，这里统一排除；CryptoJS.parse 用法另行放行。
    """
    i = match_start - 1
    while i >= 0 and text[i] in " \t\r\n":
        i -= 1
    return i >= 0 and text[i] in "{[,:"


def match_threats(url: str, text: str) -> list[Finding]:
    findings = _private_key_findings(url, text)
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            # hardcoded_crypto_key 降噪：对象字面量属性位置（key:"xxx"）排除，
            # 除非匹配文本内含 CryptoJS.enc.Utf8.parse(...)（真实加解密用法）
            if rule.kind == "hardcoded_crypto_key":
                if _is_object_property_context(text, match.start()) and "CryptoJS.enc.Utf8.parse(" not in match.group(0):
                    continue
            evidence = match.group(0)[:240]
            severity = _source_aware_severity(url, rule, text)
            findings.append(Finding(rule.kind, severity, url, evidence, rule.detail))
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
# 目的：把"被 WAF 拦截"与"目标真的没内容"区分开（image.zsins.com 雷池案例）。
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
