"""v1.5.4 回归：hardcoded_crypto_key 把 URL 拼接误报成 High 密钥。

实测背景（真实站点的压缩 JS）：13 条 `high` 级 hardcoded_crypto_key，
证据全是 `key="+e,method:"`。真实代码是：

    url: "/api/v1/dict?key=" + e, method: "get"

`?key="` 结尾的引号 + `+e` 变量拼接 + `,method:"` 开头的引号，被正则
`(?:key|iv|secret|salt)\\s*[:=]\\s*["'][^"']{6,64}["']` 当成一个引号内的字面量。

根因：`_JS_SYNTAX_IN_VALUE` 只认 `;(){}<>`\\`=>if return`，不含 `+` 和 `,`，
所以拼接运算符没有被识别成「取值含 JS 语法」。

修复：补 `+` `,`。判据仍是**形态**（密钥材料不含拼接运算符/属性分隔符），
不是站点词表，符合 ARCHITECTURE §2 原则 3。
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rotor_goddess.threats import weak_signal_reason  # noqa: E402


class UrlConcatNotCryptoKeyTests(unittest.TestCase):
    """URL 查询参数拼接不该被当成硬编码密钥。"""

    def test_plus_concat_is_demoted(self):
        for evidence in ('key="+e,method:"', 'key="+t,method:"'):
            reason = weak_signal_reason("hardcoded_crypto_key", "http://x/a.js", evidence)
            assert reason, f"应降噪但保留了: {evidence}"
            assert "JS 语法" in reason, f"应由形态判据降噪: {reason}"
        # 这条被 `_ASSIGNED_VALUE_RE` 取到的是空值/短值，走另一条判据——
        # 只要降噪即可，不锁定具体理由
        assert weak_signal_reason(
            "hardcoded_crypto_key", "http://x/a.js", 'url: "x?key="+n,method:"get"'
        ), "URL 拼接应降噪"

    def test_comma_property_separator_is_demoted(self):
        reason = weak_signal_reason("hardcoded_crypto_key", "http://x/a.js", 'salt="+a,b:"')
        assert reason, "属性分隔符 , 应触发形态判据"


class RealKeyStillReportedTests(unittest.TestCase):
    """真实密钥形态不能被误降噪——这是修复的风险面。"""

    def test_plain_keys_kept(self):
        evidence_list = [
            'key:"a1b2c3d4e5f6g7h8"',
            'iv:"0123456789abcdef"',
            'secret:"my_app_secret_key_123"',
            'salt:"d41d8cd98f00b204"',
            'key:"Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA=="',
            'key:CryptoJS.enc.Utf8.parse("1234567890abcdef")',
        ]
        for evidence in evidence_list:
            assert not weak_signal_reason("hardcoded_crypto_key", "http://x/a.js", evidence), (
                f"真实密钥被误降噪: {evidence}"
            )

    def test_existing_js_syntax_patterns_still_work(self):
        """原有判据（; ( ) { } < > ` => if return）不能因加字符而失效。"""
        for evidence in ('key: "+C;if("', 'key:"(function(){"', 'key:"a=>b"'):
            assert weak_signal_reason("hardcoded_crypto_key", "http://x/a.js", evidence)
