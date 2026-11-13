from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class Options:
    timeout: float = 10.0
    verify_tls: bool = True
    proxy: str | None = None
    sleep: float = 0.0
    depth: int = 1
    threads: int = 10
    max_pages: int = 300
    max_scripts: int = 300
    script_depth: int = 3
    # RG-1.5.0：脚本资产阶段总预算（秒）。到点就带着已有结果继续，
    # 避免「8s 超时 × 重试 × 批次数 × 扫描轮次」把一个站点拖到十几分钟。
    script_time_budget: float = 180.0
    allow_external: bool = False
    active: bool = False
    dynamic: bool = False
    ai: bool = False
    discover: bool = False
    discovery_max_candidates: int = 300
    discovery_max_probes: int = 150
    # RG-BUG-004：默认仍只发 GET/HEAD；显式开启后才用空 body POST 探测，
    # 用于验证"业务接口全是 POST"的企业级 SPA（否则永远无法确认任何接口）。
    probe_post: bool = False
    custom_base: str | None = None
    # RG-TODO-001a：微前端入口扇出（默认关闭 = 与 v1.5.0 行为一致）
    #
    # 靶站实测：主 bundle 里有一张 7 应用 × 4 环境 = 28 入口的配置表。
    # 每个子应用是独立前端 + 独立 bundle + 独立 API 面，不扇出就够不着那 6×1.2MB 代码。
    #
    # 但 ARCHITECTURE 原则 1 写明「JS 里出现的外域不得自动请求」，所以这里做成
    # **三重闸门**：显式开关 + 同组织校验 + 独立按主机预算。默认 False 时，
    # 28 个入口仍然只进 external_evidence（与 v1.5.0 完全一致）。
    fanout: bool = False
    fanout_max_hosts: int = 8
    fanout_max_pages: int = 40
    # 扇出阶段总预算（秒）。子站独立但共用这个总闸，防止 6 台子站把扫描拖到几十分钟。
    fanout_time_budget: float = 300.0


@dataclass(frozen=True, slots=True)
class PathEvidence:
    raw: str
    path: str
    source_kind: str
    source_url: str
    method: str = ""
    confidence: int = 0
    relation_id: str = ""
    position: int = -1
    provenance: str = "static"


@dataclass(frozen=True, slots=True)
class DynamicObservation:
    url: str
    resource_type: str
    method: str = "GET"
    frame_url: str = ""
    body: str = ""


@dataclass(frozen=True, slots=True)
class RuntimeRoute:
    path: str
    url: str
    framework: str
    mode: str
    frame_url: str = ""
    is_template: bool = False


@dataclass(slots=True)
class DynamicSnapshot:
    observations: list[DynamicObservation] = field(default_factory=list)
    routes: list[RuntimeRoute] = field(default_factory=list)


@dataclass(slots=True)
class DiscoveryCandidate:
    url: str
    score: int
    components: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    source_urls: list[str] = field(default_factory=list)
    candidate_kind: str = "standalone"
    method: str = ""
    baseline_url: str = ""
    probed: bool = False
    accepted: bool = False
    status: int | None = None
    final_url: str = ""
    length: int = 0
    content_type: str = ""
    error: str = ""
    uniform: bool = False
    attempts: int = 0
    redirect: str = ""
    # RG-BUG-005：探针本身不确定（路径/方法未确认）时置位，
    # 表示"这次 404 不能证明接口不存在"，供报告单列，避免被当成已验证阴性
    inconclusive: bool = False
    # RG-BUG-014：该路径存在，但未认证时返回登录页（认证墙）。
    # 与"壳页"的区别见 scanner._probe_candidate 的 uniform 判定。
    auth_walled: bool = False


@dataclass(frozen=True, slots=True)
class EndpointEvidence:
    url: str
    provenance: str
    source_url: str = ""
    method: str = ""
    confidence: int = 0
    verified: bool = False
    status: int | None = None
    note: str = ""


@dataclass(slots=True)
class Finding:
    kind: str
    severity: str
    url: str
    evidence: str
    detail: str
    # RG-TODO-002：证据形态判定。`strong` = 证据本身可举证；`weak` = 形态不足
    # （压缩代码碎片、库保留字、裸路径），不进主发现列表但**不销毁**。
    signal: str = "strong"
    signal_reason: str = ""
    # RG-1.5.0：同一 (kind, url) 的重复命中合并成一条，此处记录原始命中次数。
    # 「同文件里 AES.encrypt / AES.decrypt / DES.encrypt … 六种写法」是**一个**发现，
    # 而不是六个；报告里的“发现数”必须反映问题个数，不是正则命中个数。
    # 注意：带具体取值的 kind（internal_ip / secret_assignment / jwt …）**不合并** ——
    # 同一文件里的 4 个不同内网 IP 是 4 条独立信息，合并会丢证据。
    occurrences: int = 1


@dataclass(slots=True)
class PageResult:
    url: str
    final_url: str = ""
    status: int | None = None
    content_type: str = ""
    length: int = 0
    title: str = ""
    error: str = ""
    links: list[str] = field(default_factory=list)
    javascript: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    parameters: list[str] = field(default_factory=list)
    path_evidence: list[PathEvidence] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    fingerprints: list[str] = field(default_factory=list)
    observed_by: list[str] = field(default_factory=lambda: ["http"])
    attempts: int = 0
    waf: list[str] = field(default_factory=list)
    external_api_links: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScanReport:
    target: str
    started_utc: str
    # RG-BUG-018：报告必须自带版本号。此前 5 个站点的历史报告都无法确认是哪个版本产的，
    # 只能靠目录名猜；同一目录里新旧报告混放时根本分不清。
    tool_version: str = ""
    finished_utc: str = ""
    entry_status: str = ""  # post11: blocked_entry / no_evidence / scan_completed_with_findings
    pages: list[PageResult] = field(default_factory=list)
    discovered_urls: list[str] = field(default_factory=list)
    javascript_urls: list[str] = field(default_factory=list)
    # RG-TODO-001c：入队时以为是 JS、抓回来发现是 SPA 回退 HTML 的资产。
    # 靶站实测 326 个 webpack chunk 里 202 个是 `<!DOCTYPE html>`（同一份首页），
    # 真 JS 只有 124 个 —— 不加这道分离，chunk 数会虚报 2.6 倍，
    # 下游"每个 chunk 都扫过了"的结论跟着一起虚。
    # 与 endpoints_catch_all 同一原则：**分离不删除**，仍然列出来供人工核对。
    javascript_spa_fallback: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    endpoint_evidence: list[EndpointEvidence] = field(default_factory=list)
    runtime_routes: list[RuntimeRoute] = field(default_factory=list)
    runtime_evidence: list[PathEvidence] = field(default_factory=list)
    discovery_candidates: list[DiscoveryCandidate] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    # RG-TODO-002：形态不足的发现（库代码噪声）。**分离不是删除** —— 与 RG-BUG-021 的
    # endpoints_catch_all 同一个道理：证据可以降级展示，不能凭空消失。
    # 不变式：findings + findings_low_signal == 去重后的全量发现。
    findings_low_signal: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    external_evidence: list[str] = field(default_factory=list)  # post11: JS 中发现的外域/内网主机证据（不自动扫描）
    external_api_links: list[str] = field(default_factory=list)  # v1.3.1: 异域 baseURL + endpoint 关联证据
    api_bases: list[str] = field(default_factory=list)  # RG-COMPOSE-005: 构建期 env 检测到的 API 基址
    # RG-BUG-021：探针判为"壳页/兜底页"的路径。**只是不计入接口数，不销毁** ——
    # SPA 站点的接口常挂在别的主机上，删掉等于把真接口一起扔掉（target-4 实测 97→8）。
    endpoints_catch_all: list[str] = field(default_factory=list)
    # RG-TODO-001a：从 JS 里解析出的微前端入口结构（应用 → 环境 → 主机）。
    # 无论如何都填充（纯静态解析，零请求）；是否真的去扫由 Options.fanout 决定。
    micro_frontends: dict[str, Any] = field(default_factory=dict)
    fanout_targets: list[str] = field(default_factory=list)
    fanout_skipped: list[str] = field(default_factory=list)
    # 每个扇出子站的扫描摘要（页数/接口/发现/耗时）。子站页面不混进主 pages，
    # 避免主目标的画像被子站污染。
    fanout_results: list[dict[str, Any]] = field(default_factory=list)
    waf: list[str] = field(default_factory=list)  # v1.3.1: WAF 指纹（雷池/Cloudflare/安全狗等）
    request_stats: dict[str, int] = field(default_factory=dict)  # v1.3.1: 请求/重试/重置次数

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
