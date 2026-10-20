# -*- coding: utf-8 -*-
"""2026-08-19 全量复测回归：crypto 误报降噪 + 统一响应指纹去重 + sql_error vendor 降级"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rotor_goddess.threats import match_threats, _is_object_property_context
from rotor_goddess.models import Options, DiscoveryCandidate
from rotor_goddess.scanner import Scanner


def _kinds(findings):
    return [f.kind for f in findings]


def _crypto(findings):
    return [f for f in findings if f.kind == "hardcoded_crypto_key"]


# ---------- 1. hardcoded_crypto_key 对象属性上下文降噪 ----------

def test_vue_table_column_key_not_flagged():
    js = 'columns: [{key:"action", label:"操作", width:120},{key:"rowIndex", label:"序号"}]'
    found = _crypto(match_threats("https://x.com/js/app.js", js))
    assert found == [], f"对象属性 key: 不应命中: {found}"


def test_comma_separated_object_key_not_flagged():
    js = 'var cols = [{prop:"name"},{key: "operation"},{key:"company"}]'
    found = _crypto(match_threats("https://x.com/js/app.js", js))
    assert found == []


def test_multiline_object_key_not_flagged():
    js = '{\n  key: "action",\n  label: "操作"\n}'
    found = _crypto(match_threats("https://x.com/js/app.js", js))
    assert found == []


def test_assignment_key_still_flagged():
    js = 'var key = "0123456789abcdef"; CryptoJS.AES.encrypt(data, key)'
    found = _crypto(match_threats("https://x.com/js/app.js", js))
    assert len(found) == 1, f"var key= 赋值应保留: {found}"
    assert found[0].severity == "high"


def test_cryptojs_parse_in_object_kept():
    js = 'CryptoJS.AES.encrypt(msg, key, {iv: CryptoJS.enc.Utf8.parse("1234567890abcdef")})'
    found = _crypto(match_threats("https://x.com/js/app.js", js))
    assert len(found) == 1, f"对象内 CryptoJS.parse 用法应保留: {found}"


def test_secret_assignment_still_flagged():
    js = 'const secret = "mySecretKey123456";'
    found = _crypto(match_threats("https://x.com/js/app.js", js))
    assert len(found) == 1


def test_object_property_context_helper():
    assert _is_object_property_context('{key:"a"}', 1) is True
    assert _is_object_property_context(', key:"a"', 2) is True
    assert _is_object_property_context('var key = "a"', 4) is False
    assert _is_object_property_context('key = "a"', 0) is False


# ---------- 2. sql_error vendor 降级 ----------

def test_sql_error_vendor_downgraded():
    js = 'function handle(e){if(e.message.indexOf("SQLEXCEPTION")>-1){...}}'
    found = [f for f in match_threats("https://x.com/js/chunk-vendors.abc.js", js) if f.kind == "sql_error"]
    assert found and found[0].severity == "info", f"vendor 中 sql_error 应降 info: {found}"


def test_sql_error_business_kept_high():
    js = 'throw new Error("SQLSTATE[HY000]: General error")'
    found = [f for f in match_threats("https://x.com/api/err.jsp", js) if f.kind == "sql_error"]
    assert found and found[0].severity == "high", f"业务代码 sql_error 应保持 high: {found}"


# ---------- 3. 统一响应指纹去重 ----------

class _FakeResult:
    def __init__(self, digest, title="t", length=100):
        self.status = 200
        self.final_url = ""
        self.length = length
        self.content_type = "text/html"
        self.digest = digest
        self.normalized_digest = digest
        self.marker_digest = "m"
        self.title = title
        self.is_html = True
        self.error = None


def _make_scanner():
    return Scanner(Options(), {}, {})


def test_uniform_response_flagged_after_3():
    sc = _make_scanner()
    sc._probe_value = lambda u: _FakeResult("same", title="candidate", length=300)
    baseline = _FakeResult("baseline-digest", title="baseline-title", length=100)  # not-found 基线
    cs = [
        DiscoveryCandidate(url="http://ekp.x/.git/config", score=70, candidate_kind="standalone"),
        DiscoveryCandidate(url="http://ekp.x/.env", score=70, candidate_kind="standalone"),
        DiscoveryCandidate(url="http://ekp.x/actuator/mappings", score=70, candidate_kind="standalone"),
    ]
    for c in cs:
        sc._probe_candidate(c, baseline)
    assert all(c.uniform for c in cs), ">=3 相同响应体应标记 uniform"
    assert all("uniform response" in c.error for c in cs)


def test_distinct_responses_not_flagged():
    sc = _make_scanner()
    baseline = _FakeResult("baseline-digest", title="baseline-title")
    out = []
    for i, url in enumerate(["http://x/a", "http://x/b", "http://x/c"]):
        sc._probe_value = lambda u, i=i: _FakeResult(f"d{i}", title=f"t{i}")
        c = DiscoveryCandidate(url=url, score=70, candidate_kind="standalone")
        sc._probe_candidate(c, baseline)
        out.append(c)
    assert all(not c.uniform for c in out), "不同响应体不应标记 uniform"


def test_random_content_shell_matched_by_length_signature():
    """ekp 型壳页：内容随机（digest 不同）但长度/content-type 恒定 → 按基线签名拒绝"""
    class Rand:
        def __init__(self, length=17431, digest="rand-a"):
            self.status = 200
            self.final_url = ""
            self.length = length
            self.content_type = "text/html"
            self.digest = digest
            self.normalized_digest = digest
            self.marker_digest = "rand"
            self.title = "t"
            self.is_html = True
            self.error = None

    sc = _make_scanner()
    sc._probe_value = lambda u: Rand()
    baseline = Rand()
    c = DiscoveryCandidate(url="http://ekp.x/.env.backup", score=70, candidate_kind="standalone_sensitive")
    sc._probe_candidate(c, baseline)
    assert not c.accepted, "与基线同长度/类型应视为壳页拒绝"
    assert "matches not-found baseline" in c.error
    # 长度不同则放行
    sc2 = _make_scanner()
    sc2._probe_value = lambda u: Rand(length=500, digest="real-1")
    c2 = DiscoveryCandidate(url="http://ekp.x/real", score=70, candidate_kind="standalone")
    sc2._probe_candidate(c2, Rand())
    assert c2.accepted, "长度不同不应被拒绝"
