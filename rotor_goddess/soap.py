"""SOAP / WSDL 服务面发现（XFire / Axis / Axis2 / CXF / .NET 通用）。

企业 Java 系统常把 SOAP 端点挂在 ``/services/*``、``/servlet/XFireServlet/``、
``/axis2/services/*`` 这些路径上，而 HTTP 扫描器只认 ``.do`` / ``.jsp`` / ``.action``
这类后缀，于是一整片 ``?wsdl`` 端点从来没被请求过。

这类端点的问题在于：

* **几乎不做鉴权** —— ``?wsdl`` 直接返回全部业务方法签名；
* **方法名本身就是攻击面** —— 同步接口常见 ``createUser`` / ``removeUser`` /
  ``initSql`` / ``isExecuteSql`` / ``getSysEtoken`` 这类高危方法；
* **参数直接进 SQL** —— 数据同步接口的 ``in0/in1/in2`` 往往被拼进查询串，
  刷成盲注就能整库拖走；
* **异常回显类名** —— Axis 系框架把 ``Error invoking
  'com.x.y.Service.method(java.lang.String, java.util.Map)'`` 原样返回，
  等于把后端类结构交出去。

本模块只做"发现 + 定性"，不发危险请求：拉 WSDL、解析方法名与参数、
按方法名的语义归类打标。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit

from .models import Finding

# 常见 SOAP 容器根路径。都是厂商默认值，不含任何具体站点特征。
SOAP_ROOT_PATHS: tuple[str, ...] = (
    "/services/",
    "/services",
    # CXF 在真实项目里几乎总是挂在应用上下文下的 /webservice/，不是域名根
    "/webservice/",
    "/webservice",
    "/webService/",
    "/ws/",
    "/ws",
    "/soap/",
    "/cxf/",
    "/rpc/",
    "/axis2/services/",
    "/axis2/services/listServices",
    "/axis/services/",
    "/servlet/services/",
    "/servlet/services",
    "/servlet/XFireServlet/",
    "/servlet/XFireServlet",
    "/servlet/AxisServlet",
    "/servlet/MessageBrokerServlet",
)

#: 根路径候选的总预算（域名根 + 应用上下文下，两种都要试）
MAX_SOAP_ROOTS = 28

# WSDL 取法。XFire/Axis 认 ?wsdl，.NET 认 ?WSDL 或 .svc?wsdl，个别实现只认后缀。
WSDL_QUERY_SUFFIXES: tuple[str, ...] = ("?wsdl",)

# 单个 WSDL 里最多解析多少个 operation（防御性上限，避免超大 WSDL 拖垮扫描）
MAX_OPERATIONS_PER_WSDL = 400

#: 单条 finding 的 evidence 里最多列出多少个方法名（RG-SOAP-002）
MAX_OPERATIONS_IN_EVIDENCE = 60

# 方法名语义归类：正则 -> (类别, 严重度, 说明)
# 顺序即优先级，先命中先归类。
OPERATION_RISK_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "sql_execution",
        "critical",
        "方法名表明它直接接受/执行 SQL 语句，未授权可达即为任意 SQL 执行",
        re.compile(
            r"(?i)(exec[a-z_]*sql|sql[a-z_]*exec|run[a-z_]*sql|init[a-z_]*sql"
            r"|execute[a-z_]*query|query[a-z_]*sql|exec[a-z_]*query)"
        ),
    ),
    (
        "data_write",
        "high",
        "方法名表明它会写库（增删改/批量/导入），未授权可达即可篡改业务数据",
        re.compile(
            r"(?i)^(batch)?(create|add|insert|update|modify|delete|remove|drop"
            r"|truncate|import|upload|save|append|reset|change|end|clock|recard)"
        ),
    ),
    (
        "token_disclosure",
        "high",
        "方法名表明它返回令牌/凭据，未授权可达即可冒用身份",
        re.compile(r"(?i)token|credential|passwd|password|secret|apikey"),
    ),
    (
        "credential_oracle",
        "medium",
        "方法名表明它会校验账号口令，未授权可达即为口令 oracle / 账号枚举",
        re.compile(
            r"(?i)(check[a-z_]*logon|validate[a-z_]*user|is[a-z_]*user[a-z_]*name"
            r"|logon|login|auth[a-z_]*user|check[a-z_]*password)"
        ),
    ),
    (
        "data_read",
        "low",
        "方法名表明它读取业务数据，未授权可达即存在数据泄露面",
        re.compile(r"(?i)^(get|list|query|select|find|fetch|load|read|search|show)"),
    ),
)

# WSDL 里出现这些字样，说明是对外可写的服务面
_WSDL_HINT_RE = re.compile(r"(?i)<(wsdl:)?definitions\b|targetNamespace\s*=")
_OPERATION_RE = re.compile(
    r"""<xsd:element\s+name=["']([A-Za-z_][\w.\-]*)["']\s*>"""
    r"""(.*?)"""
    r"""</xsd:element>""",
    re.S,
)
#: portType 里的方法声明：CXF / RPC 风格 WSDL 可能完全没有 <wsdl:types>，
#: 方法只出现在 <wsdl:portType><wsdl:operation name="X"> 里（RG-SOAP-003）。
_PORTTYPE_OP_RE = re.compile(
    r"""<(?:wsdl:)?operation\b[^>]*\bname=["']([A-Za-z_][\w.\-]*)["']""", re.I
)

_PARAM_RE = re.compile(
    r"""<xsd:element[^>]*\bname=["']([A-Za-z_][\w.\-]*)["'][^>]*\btype=["']([^"']+)["']"""
)
_TARGET_NS_RE = re.compile(r"""targetNamespace\s*=\s*["']([^"']+)["']""")
_ADDRESS_RE = re.compile(r"""<(?:wsdlsoap|soap):address[^>]*\blocation=["']([^"']+)["']""")
# 目录列举页里指向某个具体服务名的链接
_SERVICE_LINK_RE = re.compile(
    r"""(?:href|action)\s*=\s*["']([^"'#?]+?)(?:\?wsdl)?["']""", re.I
)
_SERVICE_PATH_RE = re.compile(r"""/services/([A-Za-z_][\w.\-]*)$""")


@dataclass(slots=True)
class SoapOperation:
    """WSDL 里的一个方法。"""

    name: str
    params: tuple[str, ...] = ()
    param_types: tuple[str, ...] = ()

    @property
    def signature(self) -> str:
        if not self.params:
            return f"{self.name}()"
        return f"{self.name}({', '.join(self.params)})"


@dataclass(slots=True)
class SoapService:
    """一个可用的 SOAP 端点。"""

    url: str
    namespace: str = ""
    operations: list[SoapOperation] = field(default_factory=list)

    @property
    def operation_names(self) -> list[str]:
        return [op.name for op in self.operations]


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "", "", ""))


def looks_like_wsdl(text: str) -> bool:
    """粗判一段文本是不是 WSDL 定义（不下完整 XML 解析，容错优先）。"""
    head = text[:4096]
    if "<html" in head.lower():
        return False
    return bool(_WSDL_HINT_RE.search(head)) and "wsdl" in text[:65536].lower()


def parse_wsdl(text: str, url: str = "") -> SoapService:
    """从 WSDL 文本里抽 targetNamespace、operation 及其参数。"""
    service = SoapService(url=url)
    ns_match = _TARGET_NS_RE.search(text)
    if ns_match:
        service.namespace = ns_match.group(1)
    address = _ADDRESS_RE.search(text)
    if address:
        service.url = address.group(1) or url
    seen: set[str] = set()
    for match in _OPERATION_RE.finditer(text):
        name = match.group(1)
        if name in seen or len(service.operations) >= MAX_OPERATIONS_PER_WSDL:
            break
        # 只收请求方法，跳过 XxxResponse 这种响应元素
        if name.endswith("Response"):
            continue
        seen.add(name)
        body = match.group(2)
        params = tuple(m.group(1) for m in _PARAM_RE.finditer(body))
        types = tuple(m.group(2).split(":")[-1] for m in _PARAM_RE.finditer(body))
        service.operations.append(
            SoapOperation(name=name, params=params, param_types=types)
        )

    # CXF / RPC 风格：WSDL 常常没有 <wsdl:types>，方法只写在 <wsdl:portType> 里，
    # 参数结构拿不到（只影响 signature 展示，不影响风险归类）。
    # 不解析这里的话，这类 WSDL 会解析出 0 个方法、被判成"没有 SOAP"，直接漏掉整片服务面。
    known = {op.name for op in service.operations}
    if len(service.operations) < MAX_OPERATIONS_PER_WSDL:
        for match in _PORTTYPE_OP_RE.finditer(text):
            name = match.group(1)
            if name in known or name.endswith("Response"):
                continue
            if len(service.operations) >= MAX_OPERATIONS_PER_WSDL:
                break
            known.add(name)
            service.operations.append(SoapOperation(name=name, params=(), param_types=()))
    return service


def classify_operation(name: str) -> tuple[str, str, str] | None:
    """按方法名归类。返回 (类别, 严重度, 说明)；无风险返回 None。"""
    for category, severity, detail, pattern in OPERATION_RISK_RULES:
        if pattern.search(name):
            return category, severity, detail
    return None


#: 列举页里任何带 ?wsdl 的链接（XFire / Axis / Axis2 / CXF / .NET 通用形态）
_WSDL_LINK_RE = re.compile(r"""(?:href|action|src)\s*=\s*["']([^"'<>]*\?wsdl[^"'<>]*)["']""", re.I)

#: 正文里裸写的 ?wsdl 地址（有的列举页把地址放进 <span> 而不是 <a>）
_WSDL_BARE_RE = re.compile(r"""((?:https?://[^\s"'<>]+|/[^\s"'<>\x00-\x20]*)\?wsdl)""", re.I)

#: CXF 列举页的服务端口名：<span class="porttypename">MobileService</span>
_CXF_PORTTYPE_RE = re.compile(
    r"""<span[^>]*class=["'][^"']*porttypename[^"']*["'][^>]*>\s*([A-Za-z_][\w.\-]*)\s*</span>""",
    re.I,
)


def _absolutise(ref: str, base_url: str) -> str:
    """把列举页里的引用解析成绝对地址；https 页面里的 http 链接同步升级一份。"""
    ref = ref.strip()
    if not ref:
        return ""
    try:
        if ref.startswith("//"):
            scheme = urlsplit(base_url).scheme or "http"
            return f"{scheme}:{ref}"
        if ref.startswith(("http://", "https://")):
            return ref
        return urljoin(base_url, ref)
    except ValueError:
        return ""


def wsdl_urls_from_listing(text: str, base_url: str) -> list[str]:
    """从 SOAP 目录列举页里直接抽出 WSDL 地址（RG-SOAP-003）。

    比"猜服务名再拼 /services/<name>"可靠得多：不同容器（XFire / Axis / Axis2 /
    CXF / .NET）的列举页结构完全不同，但**都会把 WSDL 地址写在页面上**。
    按页面自己给的地址去取 WSDL，就不必猜路径了。
    """
    found: list[str] = []
    seen: set[str] = set()

    def add(url: str) -> None:
        if url and url not in seen:
            seen.add(url)
            found.append(url)

    base_scheme = urlsplit(base_url).scheme or "http"
    for match in _WSDL_LINK_RE.finditer(text):
        add(_absolutise(match.group(1), base_url))
    for match in _WSDL_BARE_RE.finditer(text):
        add(_absolutise(match.group(1), base_url))
    # https 页面里若只给了 http://host:80/... 形式，补一份 https 变体
    for url in list(found):
        parts = urlsplit(url)
        if parts.scheme == "http" and base_scheme == "https":
            netloc = parts.hostname or ""
            if netloc.lower() == (urlsplit(base_url).hostname or "").lower():
                add(urlunsplit(("https", netloc, parts.path, parts.query, "")))
    return found


def service_names_from_listing(text: str, base_url: str) -> set[str]:
    """从 SOAP 目录列举页/聚合 WSDL 里抽服务名。"""
    names: set[str] = set()
    # 1) 链接形式：/services/XxxService
    for match in _SERVICE_LINK_RE.finditer(text):
        candidate = match.group(1)
        parts = urlsplit(candidate)
        path = parts.path or candidate
        found = _SERVICE_PATH_RE.search(path.rstrip("/"))
        if found:
            names.add(found.group(1))
    # 2) 文本里直接出现的 /services/Name
    for found in re.finditer(r"/services/([A-Za-z_][\w.\-]*)", text):
        name = found.group(1)
        if name.lower() not in {"", "list", "listServices".lower()}:
            names.add(name)
    # 3) 聚合 WSDL 的 <wsdl:service name="Xxx">
    for found in re.finditer(
        r"""<(?:wsdl:)?service[^>]*\bname=["']([A-Za-z_][\w.\-]*)["']""", text
    ):
        names.add(found.group(1))
    # 4) CXF 列举页：<span class="porttypename">MobileService</span>
    for found in _CXF_PORTTYPE_RE.finditer(text):
        names.add(found.group(1))
    # 5) 兜底：所有 ?wsdl 地址的最后一段就是服务名
    for url in wsdl_urls_from_listing(text, base_url):
        try:
            tail = urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]
        except ValueError:
            continue
        if re.fullmatch(r"[A-Za-z_][\w.\-]*", tail or ""):
            names.add(tail)
    return {name for name in names if name}


def _service_url(base_url: str, name: str) -> str:
    return f"{_origin(base_url)}/services/{name}"


def _category_summary(service: SoapService) -> dict[str, list[str]]:
    buckets: dict[str, list[str]] = {}
    for op in service.operations:
        verdict = classify_operation(op.name)
        if not verdict:
            continue
        category = verdict[0]
        buckets.setdefault(category, []).append(op.signature)
    return buckets


def build_findings(service: SoapService) -> list[Finding]:
    """把一个已确认的 SOAP 服务转成 finding。

    * 服务本身可达 -> ``soap_endpoint_exposed``（暴露了全部方法签名）
    * 每个高危类别聚合一条 -> ``soap_<类别>``
    """
    findings: list[Finding] = []
    if not service.operations:
        return findings
    # RG-SOAP-002：原先只列 12 个方法名，实测一个 23 方法的服务会丢掉 11 个，
    # 报告读者据此无法构造完整测试计划（target-2站点 119 个方法只写出 79 个）。
    # 放宽到 60，同时把服务地址写进 evidence，避免只看到命名空间看不到端点。
    names = sorted(service.operation_names)
    shown_names = names[:MAX_OPERATIONS_IN_EVIDENCE]
    signatures = ", ".join(shown_names)
    hidden = len(names) - len(shown_names)
    exposure = (
        f"WSDL 未授权可读，暴露 {len(service.operations)} 个方法: {signatures}"
        + (f" …（另有 {hidden} 个未列出）" if hidden > 0 else "")
    )
    findings.append(
        Finding(
            kind="soap_endpoint_exposed",
            severity="medium",
            url=service.url,
            evidence=exposure,
            detail=(
                f"SOAP 服务 {service.namespace or service.url} 的 ?wsdl 无需鉴权即可获取，"
                "攻击者由此获得完整的业务方法清单与参数结构，可直接构造调用请求。"
                "企业 HR/ERP 系统的同步接口普遍只靠参数里的用户名口令做校验，"
                "WSDL 本身不应对外暴露。"
            ),
        )
    )
    buckets = _category_summary(service)
    for category, members in sorted(buckets.items()):
        rule = next(r for r in OPERATION_RISK_RULES if r[0] == category)
        _, severity, detail = rule[0], rule[1], rule[2]
        # RG-SOAP-002：同类方法数超过上限时不再静默丢弃，明确写出隐藏数量
        ordered = sorted(members)
        shown = ", ".join(ordered[:MAX_OPERATIONS_IN_EVIDENCE])
        if len(ordered) > MAX_OPERATIONS_IN_EVIDENCE:
            shown += f" …（另有 {len(ordered) - MAX_OPERATIONS_IN_EVIDENCE} 个未列出）"
        findings.append(
            Finding(
                kind=f"soap_{category}",
                severity=severity,
                url=service.url,
                evidence=f"{detail}: {shown}",
                detail=(
                    f"{service.url} 暴露的 {category} 类方法共 {len(members)} 个。"
                    "手工验证时应优先用这些方法构造请求：先确认是否真的需要"
                    "参数级凭据，再把每个输入参数按 SQL/命令/路径三类载荷逐个试。"
                ),
            )
        )
    return findings


def wsdl_candidates(base_url: str, service_url: str) -> list[str]:
    """一个服务地址上应该尝试的 WSDL 取法。"""
    candidates: list[str] = []
    base = service_url.rstrip("/")
    parts = urlsplit(base)
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    for suffix in WSDL_QUERY_SUFFIXES:
        candidates.append(clean + suffix)
    _ = base_url
    return candidates


def soap_root_candidates(base_url: str) -> list[str]:
    """SOAP 根路径候选：**域名根**和**当前应用上下文下**两种都要试。

    RG-SOAP-003：只试域名根时，挂载在应用上下文里的服务（企业系统里是常态，
    例如 ``/zs_mobile_Survey/webservice/``）一个都发现不了 —— CXF 默认就部署在
    应用上下文下，而不是域名根。两种形态交替排列，保证每种约定都能尽早命中。
    """
    origin = _origin(base_url)
    parts = urlsplit(base_url)
    path = parts.path or "/"
    base_dir = path if path.endswith("/") else path.rsplit("/", 1)[0] + "/"
    candidates: list[str] = []
    seen: set[str] = set()

    def add(url: str) -> None:
        if url and url not in seen:
            seen.add(url)
            candidates.append(url)

    for root in SOAP_ROOT_PATHS:
        rel = root.lstrip("/")
        add(urljoin(origin + "/", rel))
        if base_dir not in ("", "/"):
            add(urljoin(origin + base_dir, rel))
    return candidates
