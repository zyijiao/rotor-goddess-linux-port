from __future__ import annotations

import html
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from .models import ScanReport


def safe_name(target: str) -> str:
    parts = urlsplit(target)
    value = parts.netloc or target
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._") or "scan"


def write_report(report: ScanReport, output_root: Path) -> tuple[Path, Path]:
    directory = output_root / safe_name(report.target)
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "report.json"
    html_path = directory / "report.html"
    json_path.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")

    findings = "\n".join(
        "<tr>"
        f"<td>{html.escape(item.severity)}</td>"
        f"<td>{html.escape(item.kind)}</td>"
        f"<td><a href='{html.escape(item.url, quote=True)}'>{html.escape(item.url)}</a></td>"
        f"<td><code>{html.escape(item.evidence)}</code></td>"
        f"<td>{html.escape(item.detail)}</td>"
        "</tr>"
        for item in report.findings
    )
    candidates = "\n".join(
        "<tr>"
        f"<td>{item.score}</td>"
        f"<td>{html.escape(item.candidate_kind)}</td>"
        f"<td>{html.escape(item.method or '-')}</td>"
        f"<td>{'yes' if item.probed else 'no'}</td>"
        f"<td>{'yes' if item.accepted else 'no'}</td>"
        f"<td>{item.status if item.status is not None else '-'}</td>"
        f"<td>{item.attempts}</td>"
        f"<td>{'YES' if item.inconclusive else 'no'}</td>"
        f"<td>{'YES' if item.auth_walled else 'no'}</td>"
        f"<td><a href='{html.escape(item.url, quote=True)}'>{html.escape(item.url)}</a></td>"
        f"<td><code>{html.escape(' + '.join(item.components))}</code></td>"
        f"<td>{html.escape('; '.join(item.reasons))}</td>"
        f"<td><code>{html.escape(item.baseline_url)}</code></td>"
        f"<td>{html.escape(item.redirect)}</td>"
        f"<td>{html.escape(item.error)}</td>"
        "</tr>"
        for item in report.discovery_candidates
    )
    pages = "\n".join(
        "<tr>"
        f"<td>{page.status if page.status is not None else '-'}</td>"
        f"<td><a href='{html.escape(page.final_url or page.url, quote=True)}'>{html.escape(page.final_url or page.url)}</a></td>"
        f"<td>{page.length}</td><td>{page.attempts}</td><td>{html.escape(page.title)}</td>"
        f"<td>{html.escape(', '.join(page.observed_by))}</td>"
        f"<td>{html.escape(', '.join(page.fingerprints))}</td>"
        f"<td>{html.escape(', '.join(page.waf))}</td>"
        f"<td>{html.escape(page.error)}</td>"
        "</tr>"
        for page in report.pages
    )
    endpoint_rows = "\n".join(
        "<tr>"
        f"<td>{'yes' if item.verified else 'no'}</td>"
        f"<td>{item.confidence}</td>"
        f"<td>{html.escape(item.provenance)}</td>"
        f"<td>{html.escape(item.method or '-')}</td>"
        f"<td><code>{html.escape(item.url)}</code></td>"
        f"<td><code>{html.escape(item.source_url)}</code></td>"
        f"<td>{html.escape(item.note)}</td>"
        "</tr>"
        for item in report.endpoint_evidence
    )
    if not endpoint_rows:
        endpoint_rows = "\n".join(
            "<tr><td>no</td><td>0</td><td>legacy</td><td>-</td>"
            f"<td><code>{html.escape(url)}</code></td><td></td><td></td></tr>"
            for url in report.endpoints
        )
    runtime_routes = "\n".join(
        "<tr>"
        f"<td>{html.escape(item.framework)}</td>"
        f"<td>{html.escape(item.mode)}</td>"
        f"<td>{'yes' if item.is_template else 'no'}</td>"
        f"<td><code>{html.escape(item.path)}</code></td>"
        f"<td><a href='{html.escape(item.url, quote=True)}'>{html.escape(item.url)}</a></td>"
        f"<td>{html.escape(item.frame_url)}</td>"
        "</tr>"
        for item in report.runtime_routes
    )
    status_card = ""
    if report.entry_status:
        if report.entry_status == "blocked_entry":
            status_card = (
                "<div class='card' style='border:2px solid #f87171'>⚠️ 入口被拒 "
                f"(<code>{html.escape(report.entry_status)}</code>)：目标入口返回 401/403/429 或 TLS/连接失败。"
                "此结果不表示目标无接口——请尝试授权会话、已验证的入口变体或不同路径。</div>"
            )
        elif report.entry_status == "blocked_by_waf":
            status_card = (
                "<div class='card' style='border:2px solid #f59e0b'>🛡️ 入口被防护设备拦截 "
                f"(<code>{html.escape(report.entry_status)}</code>)：识别到 "
                f"{html.escape(', '.join(report.waf))}。拦截页不是「目标没东西」，"
                "请换入口变体、授权会话或调整来源/UA 后重试。</div>"
            )
        elif report.entry_status == "no_evidence":
            status_card = (
                "<div class='card' style='border:2px solid #fbbf24'>ℹ️ 无证据 "
                f"(<code>{html.escape(report.entry_status)}</code>)：扫描完成但未发现接口/脚本/路由证据。</div>"
            )
    waf_card = ""
    if report.waf:
        waf_card = (
            "<div class='card' style='border:2px solid #f59e0b'>🛡️ WAF/防护指纹："
            f"<code>{html.escape(', '.join(report.waf))}</code></div>"
        )
    # RG-BUG-021：探针判为壳页的路径。不计入接口数，但必须让人看得到 ——
    # SPA 站点的真接口常挂在别的主机上，直接删掉等于把线索销毁。
    catch_all_rows = "\n".join(
        f"<tr><td><code>{html.escape(url)}</code></td></tr>" for url in report.endpoints_catch_all
    )
    catch_all_section = (
        "<h2>壳页/兜底页路径（RG-BUG-021，不计入接口数但保留线索）</h2>"
        "<p>这些路径在目标主机上返回的是 SPA 首页或统一兜底响应，"
        "可能是挂在其他主机上的真实接口，请结合外部主机证据人工确认。</p>"
        f"<table><thead><tr><th>URL</th></tr></thead><tbody>{catch_all_rows}</tbody></table>"
        if report.endpoints_catch_all
        else ""
    )
    # RG-TODO-001a / 001c：微前端入口结构与 SPA 回退分离。两者都属于
    # 「解析到了但（默认）没请求」，必须让人看得到，否则又会变成"判错了和漏了长得一样"。
    mf = report.micro_frontends or {}
    mf_rows = "\n".join(
        "<tr><td><code>{}</code></td><td>{}</td></tr>".format(
            html.escape(str(app)), html.escape(", ".join(hosts))
        )
        for app, hosts in (mf.get("by_app") or {}).items()
    )
    mf_section = (
        "<h2>微前端入口（RG-TODO-001a，默认只解析不请求）</h2>"
        "<p>从 JS 部署清单里解析出的「应用 → 环境 → 主机」。"
        "默认**一个请求都不发**；要真的跟进请加 <code>--fanout</code>"
        "（同组织 + 独立预算闸门）。</p>"
        f"<p>入口 {mf.get('entries', 0)} 条 / 主机 {mf.get('hosts', 0)} 台 / "
        f"应用 {mf.get('apps', 0)} 个 / 环境 {html.escape(', '.join(mf.get('envs') or []))} / "
        f"扇出开关 <b>{'开启' if mf.get('enabled') else '关闭'}</b></p>"
        f"<table><thead><tr><th>应用键</th><th>主机</th></tr></thead><tbody>{mf_rows}</tbody></table>"
        if mf.get("by_app")
        else ""
    )
    fanout_rows = "\n".join(
        f"<tr><td><code>{html.escape(url)}</code></td></tr>" for url in report.fanout_targets
    )
    skipped_rows = "\n".join(
        f"<tr><td>{html.escape(item)}</td></tr>" for item in report.fanout_skipped
    )
    fanout_section = (
        "<h2>扇出结果（RG-TODO-001a）</h2>"
        f"<h3>实际扇出目标 {len(report.fanout_targets)} 台</h3>"
        f"<table><thead><tr><th>URL</th></tr></thead><tbody>{fanout_rows}</tbody></table>"
        f"{fanout_result_section}"
        f"<h3>未扇出 {len(report.fanout_skipped)} 条（含原因）</h3>"
        f"<table><thead><tr><th>主机（原因）</th></tr></thead><tbody>{skipped_rows}</tbody></table>"
        if report.fanout_targets or report.fanout_skipped
        else ""
    )
    fanout_result_rows = "\n".join(
        "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            html.escape(str(item.get("host", ""))),
            html.escape(str(item.get("pages", ""))),
            html.escape(str(item.get("endpoints", ""))),
            html.escape(str(item.get("javascript", ""))),
            html.escape(str(item.get("findings", ""))),
            html.escape(str(item.get("seconds", ""))),
        )
        for item in report.fanout_results
    )
    fanout_result_section = (
        "<h3>扇出子站扫描摘要（RG-TODO-001a 执行结果）</h3>"
        "<p>每个子站用<b>独立 Scanner + 独立预算</b>扫描；子站页面不计入主目标 <code>pages</code>。"
        "子站不再二次扇出。</p>"
        "<table><thead><tr><th>子站</th><th>页面</th><th>接口</th><th>JS</th>"
        "<th>发现</th><th>耗时(s)</th></tr></thead><tbody>"
        f"{fanout_result_rows}</tbody></table>"
        if report.fanout_results
        else ""
    )
    spa_rows = "\n".join(
        f"<tr><td><code>{html.escape(url)}</code></td></tr>"
        for url in report.javascript_spa_fallback
    )
    spa_section = (
        "<h2>SPA 回退 HTML（RG-TODO-001c，不是 JS，已从脚本清单分离）</h2>"
        "<p>这些路径请求后返回的是首页 HTML（状态码多为 200，<code>content_type</code> 还可能被"
        "标成 <code>application/javascript</code>）。<b>分离不删除</b>。</p>"
        "<p>附带价值：同一主机的回退字节数是<b>服务存活指纹</b> —— "
        "实测 19B = 服务不存在；1078/1067/1037/1040/601/1034B = 各子站 SPA；4034B = 主站首页。</p>"
        f"<table><thead><tr><th>URL</th></tr></thead><tbody>{spa_rows}</tbody></table>"
        if report.javascript_spa_fallback
        else ""
    )
    external_rows = "\n".join(
        f"<tr><td><code>{html.escape(url)}</code></td></tr>" for url in report.external_evidence
    )
    external_api_rows = "\n".join(
        f"<tr><td><code>{html.escape(item)}</code></td></tr>" for item in report.external_api_links
    )
    stats = report.request_stats or {}
    stats_cards = "".join(
        f"<div class='card'>{html.escape(name)} {value}</div>" for name, value in stats.items()
    )
    # RG-COMPOSE-005：构建期 env 检测到的 API 基址。业务代码里的相对路径要拼上它
    # 才是真正可访问的地址，只报相对路径会让使用者点到 SPA 首页。
    api_base_cards = "".join(
        f"<div class='card'>API 基址 {html.escape(base)}</div>" for base in report.api_bases
    )
    catch_all_card = (
        f"<div class='card'>壳页路径 {len(report.endpoints_catch_all)}</div>"
        if report.endpoints_catch_all
        else ""
    )
    # RG-TODO-002：低信号发现（库代码噪声）。与壳页路径同理 —— 不进主列表，但必须留痕，
    # 否则「判错了」和「漏了」在报告里长得一模一样。
    low_signal_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(item.severity)}</td>"
        f"<td>{html.escape(item.kind)}</td>"
        f"<td><a href='{html.escape(item.url, quote=True)}'>{html.escape(item.url)}</a></td>"
        f"<td><code>{html.escape(item.evidence)}</code></td>"
        f"<td>{html.escape(item.signal_reason)}</td>"
        "</tr>"
        for item in report.findings_low_signal
    )
    low_signal_section = (
        "<h2>低信号发现（RG-TODO-002，不计入发现数但保留证据）</h2>"
        "<p>这些匹配的<b>证据形态不足</b>：取值是压缩代码碎片 / 库保留字 / 裸路径，"
        "绝大多数来自第三方 bundle 而非业务代码。已从主发现列表分离，不删除，供人工复核。</p>"
        "<table><thead><tr><th>级别</th><th>类型</th><th>URL</th><th>证据</th><th>判为低信号的原因</th></tr></thead>"
        f"<tbody>{low_signal_rows}</tbody></table>"
        if report.findings_low_signal
        else ""
    )
    low_signal_card = (
        f"<div class='card'>低信号 {len(report.findings_low_signal)}</div>"
        if report.findings_low_signal
        else ""
    )
    document = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>Rotor Goddess Linux Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#111827;color:#e5e7eb}}
a{{color:#60a5fa}} table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #374151;padding:.45rem;vertical-align:top}} th{{background:#1f2937}}
code{{white-space:pre-wrap;word-break:break-all}} .summary{{display:flex;gap:1rem;flex-wrap:wrap}}
.card{{background:#1f2937;padding:1rem;border-radius:.5rem}}
</style></head><body>
<h1>Rotor Goddess Linux 扫描报告</h1>
<p>目标：<code>{html.escape(report.target)}</code>{f" ｜ 工具版本：<code>{html.escape(report.tool_version)}</code>" if report.tool_version else ""} ｜ 开始：{html.escape(report.started_utc)}{f" ｜ 结束：{html.escape(report.finished_utc)}" if report.finished_utc else ""}</p>
{status_card}
{waf_card}
<div class="summary"><div class="card">页面 {len(report.pages)}</div><div class="card">发现 {len(report.findings)}</div>{low_signal_card}{catch_all_card}<div class="card">接口 {len(report.endpoints)}</div>{api_base_cards}<div class="card">运行时路由 {len(report.runtime_routes)}</div><div class="card">发现候选 {len(report.discovery_candidates)}</div><div class="card">不确定 {sum(1 for item in report.discovery_candidates if item.inconclusive)}</div><div class="card">需认证 {sum(1 for item in report.discovery_candidates if item.auth_walled)}</div><div class="card">错误 {len(report.errors)}</div>{stats_cards}</div>
{catch_all_section}{mf_section}{fanout_section}{spa_section}<h2>外域/内网主机证据（仅标注，未自动扫描）</h2><table><thead><tr><th>URL</th></tr></thead><tbody>{external_rows}</tbody></table>
<h2>异域 baseURL 关联证据（RG-COMPOSE-003，仅串联不扫描）</h2><table><thead><tr><th>关联</th></tr></thead><tbody>{external_api_rows}</tbody></table>
<h2>威胁匹配</h2><table><thead><tr><th>级别</th><th>类型</th><th>URL</th><th>证据</th><th>说明</th></tr></thead><tbody>{findings}</tbody></table>
{low_signal_section}
<h2>路径发现候选</h2><p><small>「不确定」列标 YES 表示该候选的 404 不能证明接口不存在（路径/方法未获运行时确认，RG-BUG-005）。<br>
「需认证」列标 YES 表示该路径**存在**，但未认证时返回登录页（与「不存在的路径返 404」相对照得出，RG-BUG-014）——这类是需要凭据的真接口，不是壳页噪声。</small></p><table><thead><tr><th>分数</th><th>类型</th><th>方法</th><th>已探测</th><th>有效</th><th>状态</th><th>尝试</th><th>不确定</th><th>需认证</th><th>URL</th><th>组成</th><th>理由</th><th>基线</th><th>重定向</th><th>备注</th></tr></thead><tbody>{candidates}</tbody></table>
<h2>页面</h2><table><thead><tr><th>状态</th><th>URL</th><th>长度</th><th>尝试</th><th>标题</th><th>观测方式</th><th>指纹</th><th>WAF</th><th>错误</th></tr></thead><tbody>{pages}</tbody></table>
<h2>只读运行时路由</h2><table><thead><tr><th>框架</th><th>模式</th><th>模板</th><th>路由</th><th>URL</th><th>来源 frame</th></tr></thead><tbody>{runtime_routes}</tbody></table>
<h2>接口与路径证据</h2><table><thead><tr><th>已验证</th><th>置信度</th><th>来源类型</th><th>方法</th><th>URL</th><th>来源</th><th>备注</th></tr></thead><tbody>{endpoint_rows}</tbody></table>
</body></html>"""
    html_path.write_text(document, encoding="utf-8")
    return json_path, html_path
