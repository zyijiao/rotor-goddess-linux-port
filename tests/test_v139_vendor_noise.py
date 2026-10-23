"""RG-TODO-002 回归：发现侧的库代码噪声（v1.3.9）。

靶站（target-5 = Vue CLI SPA）实测 53 条发现里约 50 条是库代码噪声。
本文件把每一条噪声的**原始 evidence 字符串**固化下来，防止以后又退回去。

判定原则（与 ARCHITECTURE §2 原则 3 一致）：只看**证据形态**，不看站点内容——
取值能不能当密钥用、路径有没有表单结构、来源是不是第三方 bundle。
处理原则（RG-BUG-021 的教训）：**分离 + 标注，不删除**。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from rotor_goddess.models import Finding, ScanReport
from rotor_goddess.reporting import write_report
from rotor_goddess.scanner import Scanner
from rotor_goddess.threats import match_threats, weak_signal_reason

FIRST_PARTY = "https://target.test/js/app.42e267b1.js"
VENDOR = "https://target.test/js/chunk-vendors.06b6b1d2.js"


def _findings(url: str, text: str, kind: str) -> list[Finding]:
    return [item for item in match_threats(url, text) if item.kind == kind]


# ---------- 1. 压缩代码碎片 / 变量名不是密钥 ----------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # lodash 的变量名，被 hardcoded_crypto_key 当成 high 报出来
        ("KEY = 'findIndex'", "纯字母标识符"),
        # 压缩后的代码碎片：`key: "+C;if("`，取值里带分号和括号
        ('key: "+C;if("', "JS 语法"),
        ('key: "+_;if("', "JS 语法"),
        # Vue 内部字段
        ('key="__vlist"', "纯字母标识符"),
        # 短于 8 字符
        ('secret="abc123"', "短于 8 字符"),
    ],
)
def test_crypto_key_noise_is_weak(text: str, expected: str) -> None:
    hits = _findings(FIRST_PARTY, text, "hardcoded_crypto_key")
    assert hits, f"规则本身没命中：{text}"
    assert all(item.signal == "weak" for item in hits), hits
    assert any(expected in item.signal_reason for item in hits), [i.signal_reason for i in hits]
    # 证据不可举证时不允许仍挂着 high
    assert all(item.severity == "info" for item in hits), hits


@pytest.mark.parametrize(
    "text",
    [
        'key = "0123456789abcdef"',  # AES-128 形态
        'secret = "Zm9vYmFyYmF6cXV4MTIzNA=="',
        'iv = "a1b2c3d4e5f60718"',
    ],
)
def test_real_crypto_key_still_strong(text: str) -> None:
    hits = _findings(FIRST_PARTY, text, "hardcoded_crypto_key")
    assert hits, f"真密钥被漏：{text}"
    assert all(item.signal == "strong" for item in hits), [i.signal_reason for i in hits]
    assert all(item.severity == "high" for item in hits), hits


# ---------- 2. 语法高亮器保留字 / 路径不是凭据 ----------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Prism / CodeMirror 的 token 类型
        ('Token="comment"', "保留字"),
        ('token:"keyword"', "保留字"),
        ('token:"variable-2"', "保留字"),
        ('Token="string"', "保留字"),
        # 占位符：字面意思就是"没有 key"
        ('apiKey:"no-api-key"', "保留字"),
        # 表单字段映射，不是口令
        ('Password:"/auth/forge-password"', "路径"),
    ],
)
def test_secret_assignment_noise_is_weak(text: str, expected: str) -> None:
    hits = _findings(FIRST_PARTY, text, "secret_assignment")
    assert hits, f"规则本身没命中：{text}"
    assert all(item.signal == "weak" for item in hits), hits
    assert any(expected in item.signal_reason for item in hits), [i.signal_reason for i in hits]


@pytest.mark.parametrize(
    "text",
    [
        'password = "P@ssw0rd2024"',
        'apiKey:"a8f5f167f44f4964e6c998dee827110c"',
        'token = "eyJhbGciOiJIUzI1NiJ9.abc.def"',
    ],
)
def test_real_secret_still_strong(text: str) -> None:
    hits = _findings(FIRST_PARTY, text, "secret_assignment")
    assert hits, f"真凭据被漏：{text}"
    assert all(item.signal == "strong" for item in hits), [i.signal_reason for i in hits]


# ---------- 3. 形态型 finding：裸路径 vs 真实表单 ----------


def test_bare_upload_path_is_weak() -> None:
    """el-upload 的默认 action 就是 `/upload`，跟业务无关。"""
    hits = _findings(FIRST_PARTY, "action:'/upload'", "upload_surface")
    assert hits
    assert all(item.signal == "weak" for item in hits), hits


def test_real_file_input_form_is_strong() -> None:
    html = '<form action="/uploadFile.do"><input type="file" name="f"></form>'
    hits = _findings("https://target.test/system/up.jsp", html, "upload_surface")
    assert hits
    assert [item for item in hits if item.signal == "strong"], hits


def test_vendor_file_input_is_weak_not_dropped() -> None:
    """RG-BUG-013 的行为升级：vendor 里的形态型 finding 不再"整条丢弃"，
    而是降为 info 进低信号桶 —— 删除会让人分不清"判错了"和"漏了"。"""
    html = '<input data-ref="fileInputEl" class="x" type="file">'
    hits = _findings(VENDOR, html, "upload_surface")
    assert hits, "vendor 里的 file input 被整条删掉了（应降级保留）"
    assert all(item.signal == "weak" for item in hits), hits
    assert all(item.severity == "info" for item in hits), hits
    assert "vendor" in hits[0].signal_reason


def test_chunk_vendors_naming_is_detected_as_vendor() -> None:
    """`chunk-vendors.abc.js` 这种命名用旧的 VENDOR_HINT_RE 判不出来（它要求
    `jquery.js` 这类文件名），必须走 _is_vendor_source()。"""
    html = '<input type="file">'
    assert _findings(VENDOR, html, "upload_surface")[0].signal == "weak"
    # 同样内容在业务文件里仍是 strong
    assert _findings(FIRST_PARTY, html, "upload_surface")[0].signal == "strong"


# ---------- 4. 不能误伤"实证型"发现 ----------


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("var u='http://10.28.0.14/api'", "internal_ip"),
        ("//# sourceMappingURL=app.js.map", "source_map"),
    ],
)
def test_evidence_kinds_stay_strong(text: str, kind: str) -> None:
    """内网 IP、source map 这类"看到就是看到"的证据不受降噪影响。"""
    hits = _findings(FIRST_PARTY, text, kind)
    assert hits
    assert all(item.signal == "strong" for item in hits), hits


def test_sql_error_exception_class_only_is_weak() -> None:
    hits = _findings(FIRST_PARTY, "catch(e){if(e instanceof SQLEXCEPTION){}", "sql_error")
    assert hits
    assert all(item.signal == "weak" for item in hits), hits


def test_private_key_marker_without_body_is_weak() -> None:
    hits = _findings(FIRST_PARTY, 'var k="-----BEGIN RSA PRIVATE KEY-----"+x', "private_key_marker")
    assert hits
    assert all(item.signal == "weak" for item in hits), hits


# ---------- 5. 分离不变式（防"分离"退化成"删除"）----------


def test_split_findings_keeps_everything() -> None:
    findings = [
        Finding("internal_ip", "medium", "u", "10.1.2.3", "d"),
        Finding("upload_surface", "medium", "u", "/upload", "d", signal="weak", signal_reason="裸路径"),
        Finding("secret_assignment", "info", "u", 'token:"comment"', "d", signal="weak", signal_reason="保留字"),
    ]
    kept, low = Scanner._split_findings(findings)
    assert len(kept) + len(low) == len(findings)
    assert [item.evidence for item in kept] == ["10.1.2.3"]
    assert all(item.signal_reason for item in low), "低信号必须带原因，否则等于静默丢弃"


def test_report_json_and_html_carry_low_signal(tmp_path: Path) -> None:
    report = ScanReport(target="https://target.test/", started_utc="2026-10-23T00:00:00Z")
    report.findings = [Finding("internal_ip", "medium", "https://target.test/a.js", "10.1.2.3", "d")]
    report.findings_low_signal = [
        Finding(
            "upload_surface",
            "info",
            "https://target.test/a.js",
            "/upload",
            "d",
            signal="weak",
            signal_reason="只有裸路径，没有表单/接口结构证据（多为组件库默认值）",
        )
    ]
    json_path, html_path = write_report(report, tmp_path)
    payload = json_path.read_text(encoding="utf-8")
    assert "findings_low_signal" in payload
    assert "只有裸路径" in payload  # 原因必须落到报告里，人能复核
    page = html_path.read_text(encoding="utf-8")
    assert "低信号发现" in page
    assert "低信号 1" in page


# ---------- 6. 靶站实测对账（真实数据，不是构造的）----------


def test_worst_case_site_shape() -> None:
    """target-5 的 53 条里，形态型噪声一律进低信号桶，实证型保留。

    这里用同一份真实 evidence 形态做整体断言：只要"裸路径 / 保留字 / 压缩碎片"
    三类都归位，且内网 IP 与 source map 一条不少。
    """
    samples = [
        ("/upload", "upload_surface"),
        ('token:"comment"', "secret_assignment"),
        ("KEY = 'findIndex'", "hardcoded_crypto_key"),
        ("10.28.0.14", "internal_ip"),
        ("//# sourceMappingURL=x.map", "source_map"),
    ]
    weak, strong = [], []
    for text, kind in samples:
        for item in _findings(FIRST_PARTY, text, kind):
            (weak if item.signal == "weak" else strong).append(item.kind)
    assert weak == ["upload_surface", "secret_assignment", "hardcoded_crypto_key"], weak
    assert strong == ["internal_ip", "source_map"], strong


def test_reason_is_always_reproducible_from_evidence() -> None:
    """低信号原因必须能对着报告里的 evidence 逐字复述，不能是"看起来很垃圾"。"""
    reason = weak_signal_reason("hardcoded_crypto_key", FIRST_PARTY, "KEY = 'findIndex'")
    assert "findIndex" in reason
    assert weak_signal_reason("hardcoded_crypto_key", FIRST_PARTY, 'key="a1b2c3d4e5f6"') == ""
