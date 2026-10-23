"""RG-COMPOSE-005：构建期 env API 基址的识别与回填。

来源：target-5.example（Vue CLI + JeecgBoot）。业务代码里的 `get("/sys/user/list")`
真正请求的是 `<baseURL>/sys/user/list`，工具只报相对路径时使用者点开永远是 SPA 首页。
"""

from __future__ import annotations

import pytest

from rotor_goddess.discovery import (
    detect_env_api_prefix,
    should_apply_env_prefix,
)
from rotor_goddess.extractors import extract_env_base_urls
from rotor_goddess.models import PathEvidence
from rotor_goddess.scanner import Scanner

VUE_CONFIG = (
    'Object({NODE_ENV:"production",'
    'VUE_APP_API_BASE_URL:"https://audit.example//api",'
    'VUE_APP_CAS_BASE_URL:"https://audit.example//api/cas",'
    'VUE_APP_ONLINE_BASE_URL:"https://audit.example//api/onlinePreview",'
    'VUE_APP_FILE_BASE_URL:"http://10.28.0.14"})'
)


def _env_evidence(*urls: str, host: str = "https://audit.example") -> list[PathEvidence]:
    return [
        PathEvidence(raw, raw, "client_base", f"{host}/js/app.js", "", 92, "client:env:KEY")
        for raw in urls
    ]


# ===== 提取 =====
def test_extracts_vue_env_base_urls() -> None:
    found = dict(extract_env_base_urls(VUE_CONFIG))
    assert found["VUE_APP_API_BASE_URL"] == "https://audit.example//api"
    assert found["VUE_APP_FILE_BASE_URL"] == "http://10.28.0.14"


def test_ignores_keys_that_are_not_addresses() -> None:
    text = 'Object({NODE_ENV:"production",CHOOSE_ONE:"1",APP_TITLE:"管理后台"})'
    assert extract_env_base_urls(text) == []


# ===== 基址判定 =====
def test_nested_prefixes_collapse_to_shortest() -> None:
    """`/api/cas`、`/api/onlinePreview` 是 `/api` 下的专用通道，不是并列基址。

    不做这层收敛，"基址唯一"永远不成立，回填永远不生效（target-5.example 实测）。
    """
    evidence = _env_evidence("/api", "/api/cas", "/api/onlinePreview")
    assert detect_env_api_prefix(evidence) == "/api"


def test_two_unrelated_prefixes_stay_ambiguous() -> None:
    """真正并列的两个基址不做回填 —— 猜错位置比不填更糟。"""
    assert detect_env_api_prefix(_env_evidence("/api", "/gateway")) == ""


def test_no_env_base_returns_empty() -> None:
    assert detect_env_api_prefix([]) == ""


# ===== 回填守卫 =====
@pytest.mark.parametrize("path", ["/XML/HTML", "/Chrome/66", "/</script", "/api/</script"])
def test_extraction_noise_is_not_prefixed(path: str) -> None:
    """`Accept: application/XML/HTML`、UA 串里的 `/Chrome/66` 不是接口。"""
    assert not should_apply_env_prefix(path, "/api")


@pytest.mark.parametrize(
    "path", ["/js/modules/online/XxxTable", "/dist", "/assets/app", "/icons/", "/mock/api/area"]
)
def test_static_dirs_and_mock_are_not_prefixed(path: str) -> None:
    assert not should_apply_env_prefix(path, "/api")


def test_already_prefixed_path_is_not_prefixed_twice() -> None:
    assert not should_apply_env_prefix("/api/sys/user/list", "/api")


def test_real_api_paths_are_prefixed() -> None:
    assert should_apply_env_prefix("/sys/user/querySysUser", "/api")
    assert should_apply_env_prefix("/online/cgform/api/getData/", "/api")


# ===== 清单改写 =====
def test_apply_env_base_rewrites_and_dedupes() -> None:
    urls = [
        "https://audit.example/sys/user/querySysUser",
        "https://audit.example/api/sys/user/querySysUser",
        "https://audit.example/XML/HTML",
    ]
    result = Scanner._apply_env_base(urls, "/api")
    assert result == [
        "https://audit.example/api/sys/user/querySysUser",
        "https://audit.example/XML/HTML",
    ]
