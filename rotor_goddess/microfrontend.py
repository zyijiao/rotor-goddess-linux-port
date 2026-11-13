"""RG-TODO-001a：微前端入口（single-spa / qiankun / Module Federation）扇出。

## 为什么需要这个模块

实测（2026-11 财产险 SPA 靶站）：主 bundle 里有一张硬编码的配置表

    {"zat-tulips-product-ui":{
        local:"//zsins-property-product-ui.hs.dev.zsins.com",
        dev:  "//zsins-property-product-ui.hs.dev.zsins.com",
        sit:  "//zsins-property-product-ui.hs.sit.zsins.com",
        uat:  "//zsins-property-product-ui.hs.uat.zsins.com",
        prd:  "//zsins-property-product-ui.hs.zsins.com"}, ...}

7 个子应用 × 4 环境 = 28 个入口。每个子应用是**独立前端、独立 bundle、独立 API 面**。
v1.3.8 / v1.3.9 已能把这 28 条收进 `external_evidence`，但**一条都不当扫描种子**，
于是主 bundle 之后那 6 × 1.2MB 代码和其中几百个接口全部够不着。

## 设计约束（对应 ARCHITECTURE 原则 1）

发现 ≠ 扫描。本模块**只负责把入口结构解析出来并标注**，是否真的扇出由
`Options.fanout_hosts` 显式决定，且必须同时满足：

1. 用户显式开启（`Options.fanout_hosts is True`）
2. `same_org(gate)` —— 主机与目标同组织（末两级域名相同）
3. 独立按主机预算（`Options.fanout_max_hosts`）

默认关闭时，行为与 v1.5.0 完全一致：只进 `external_evidence`。

## 识别规则（可复用，不为任何站点硬编码）

不认具体域名，只认**结构**：

* 「环境名 → 主机」的扁平映射：`{prd:"//a.example.com", sit:"//b.example.com"}`
* 外层再包一层应用标识：`{"app-id":{local:"...",dev:"...",...}}`

环境名取通用业界约定（local/dev/sit/uat/test/pre/prd/prod/staging/demo/gray）。
判定一个对象字面量是不是"入口表"，看它的**值的形态**（`//host` 或 `http(s)://host`），
不看它旁边的注释、不看变量名，因此对压缩代码同样有效。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# 通用环境标识（业界约定，非某站点专有）。用于识别「环境→主机」表的键。
ENV_TOKENS = frozenset(
    {
        "local",
        "dev",
        "develop",
        "development",
        "sit",
        "uat",
        "test",
        "testing",
        "qa",
        "pre",
        "preprod",
        "prd",
        "prod",
        "production",
        "staging",
        "stage",
        "demo",
        "gray",
        "grey",
        "sandbox",
        "beta",
        "alpha",
        "release",
        "online",
    }
)

# 主机值：可选协议 + `//` + 主机名（允许端口）。压缩代码里常见裸 `//host`。
_HOST_VALUE_RE = re.compile(
    r"""^(?:(?P<scheme>https?):)?//(?P<host>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?::\d{1,5})?)/?$"""
)

# 对象字面量里的 `键:值` 对。键可带引号（压缩后常见）或不带。
_KEY_VALUE_RE = re.compile(
    r"""["']?(?P<key>[A-Za-z_$][\w$.-]{0,64})["']?\s*:\s*"""
    r"""(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""
)

# 形如 `"app-key":{ ... }` 的外层包裹（键后面直接跟 `{`）。
_WRAPPED_APP_RE = re.compile(
    r"""["'](?P<key>[A-Za-z0-9_$][\w$.-]{2,64})["']\s*:\s*\{"""
)

_MAX_OBJECT_BODY = 4000  # 单个对象字面量的扫描窗口上限，防止在压缩代码里跨函数失控


@dataclass(frozen=True, slots=True)
class MicroFrontendEntry:
    """一条微前端入口。`app_key` 为空表示它是裸的环境表（无外层应用标识）。"""

    app_key: str
    env: str
    host: str
    url: str
    source_url: str = ""

    @property
    def display(self) -> str:
        return f"{self.app_key or '(anonymous)'}[{self.env}]={self.url}"


def is_env_token(value: str) -> bool:
    return value.strip().lower() in ENV_TOKENS


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _host_of(value: str) -> str | None:
    """把 `//host/` / `http://host/` 解析成裸主机名；不是主机形态则返回 None。"""
    match = _HOST_VALUE_RE.match(value.strip())
    if not match:
        return None
    host = match.group("host").strip().lower()
    return host or None


def _object_body(text: str, open_brace: int) -> str | None:
    """从 `{` 位置取出配对的 `{...}` 内容（有深度上限，防跨函数失控）。"""
    if open_brace >= len(text) or text[open_brace] != "{":
        return None
    depth = 0
    limit = min(len(text), open_brace + _MAX_OBJECT_BODY)
    for index in range(open_brace, limit):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace + 1 : index]
    return None


def _env_pairs(body: str) -> list[tuple[str, str]]:
    """从对象字面量体里抽出 (env, host)，只保留键是环境名、值是主机形态的对。"""
    pairs: list[tuple[str, str]] = []
    for match in _KEY_VALUE_RE.finditer(body):
        key = match.group("key")
        if not is_env_token(key):
            continue
        host = _host_of(_unquote(match.group("value")))
        if host:
            pairs.append((key.strip().lower(), host))
    return pairs


def extract_entries(text: str, source_url: str = "") -> list[MicroFrontendEntry]:
    """从一段 JS 文本里提取微前端入口。

    两种形态：

    1. 裸环境表：`{prd:"//a/b", sit:"//c/d"}` → app_key 为空
    2. 包裹的应用表：`{"app-id":{prd:"//a/b", ...}}` → app_key="app-id"

    同一条主机只保留第一次出现的环境（`local` 与 `dev` 常指向同一台）。
    """
    if not text:
        return []

    found: list[MicroFrontendEntry] = []
    seen: set[tuple[str, str]] = set()

    def record(app_key: str, pairs: list[tuple[str, str]]) -> None:
        # 至少 2 个环境才当成"环境表"：单个偶然出现的 `prd:"//x"` 太弱，不入表
        if len({host for _, host in pairs}) < 2:
            return
        for env, host in pairs:
            key = (app_key, host)
            if key in seen:
                continue
            seen.add(key)
            found.append(
                MicroFrontendEntry(
                    app_key=app_key,
                    env=env,
                    host=host,
                    url=f"http://{host}/",
                    source_url=source_url,
                )
            )

    # 形态 2：`"app-key":{...}` —— 先记应用键，再在它的对象体里找环境表
    app_hosts: set[str] = set()
    for match in _WRAPPED_APP_RE.finditer(text):
        app_key = match.group("key")
        if is_env_token(app_key):
            continue  # 这是环境表自身的键，不是应用标识
        body = _object_body(text, match.end() - 1)
        if body is None:
            continue
        pairs = _env_pairs(body)
        if not pairs:
            continue
        record(app_key, pairs)
        app_hosts.update(host for _, host in pairs)

    # 形态 1：裸环境表 —— 只有当这段表里的主机**一个都没被应用表收录过**时才记，
    # 否则它就是外层容器（`{"app-a":{...},"app-b":{...}}`）或重复片段。
    for match in re.finditer(r"\{", text):
        body = _object_body(text, match.start())
        if body is None or not body.strip():
            continue
        pairs = _env_pairs(body)
        if not pairs:
            continue
        if any(host in app_hosts for _, host in pairs):
            continue
        record("", pairs)

    return found


def registrable_domain(host: str) -> str:
    """末两级域名，作为"同组织"的粗判据（对 .com.cn 这类多级后缀会偏松）。"""
    host = (host or "").split(":")[0].strip().lower().strip(".")
    if not host:
        return ""
    parts = [part for part in host.split(".") if part]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


def same_org(host: str, target_host: str) -> bool:
    """主机是否与目标同组织。用于扇出前的范围判定（ARCHITECTURE 原则 1）。"""
    left = registrable_domain(host)
    right = registrable_domain(target_host)
    return bool(left) and left == right


def select_fanout_hosts(
    entries: list[MicroFrontendEntry],
    target_host: str,
    *,
    max_hosts: int,
    prefer_envs: tuple[str, ...] = ("prd", "prod", "production", "online", "uat", "sit"),
) -> list[MicroFrontendEntry]:
    """挑选要扇出的入口主机。

    规则（顺序即优先级）：

    1. 只保留与目标**同组织**的主机（跨组织一律不跟，仅留证据）
    2. 排除目标自身主机（它已经在扫了）
    3. 按 `prefer_envs` 排序：生产优先，其次 uat/sit（非生产环境鉴权常更松，值得覆盖）
    4. 同一主机只取一个环境（`local`/`dev` 常同机）
    5. 截断到 `max_hosts`（独立预算，不占主目标的 max_pages）
    """
    if max_hosts <= 0:
        return []
    target_host = (target_host or "").split(":")[0].lower()
    order = {env: index for index, env in enumerate(prefer_envs)}

    candidates = [
        entry
        for entry in entries
        if entry.host.split(":")[0] != target_host and same_org(entry.host, target_host)
    ]
    candidates.sort(key=lambda item: (order.get(item.env, len(order)), item.host))

    picked: list[MicroFrontendEntry] = []
    seen_hosts: set[str] = set()
    for entry in candidates:
        bare = entry.host.split(":")[0]
        if bare in seen_hosts:
            continue
        seen_hosts.add(bare)
        picked.append(entry)
        if len(picked) >= max_hosts:
            break
    return picked


def summarize(entries: list[MicroFrontendEntry]) -> dict[str, object]:
    """给报告用的聚合视图（按应用分组，便于人读）。"""
    apps: dict[str, list[str]] = {}
    for entry in entries:
        apps.setdefault(entry.app_key or "(anonymous)", []).append(entry.host)
    hosts = {entry.host for entry in entries}
    envs = {entry.env for entry in entries}
    return {
        "entries": len(entries),
        "hosts": len(hosts),
        "apps": len(apps),
        "envs": sorted(envs),
        "by_app": {key: sorted(set(value)) for key, value in sorted(apps.items())},
    }


def host_from_url(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
