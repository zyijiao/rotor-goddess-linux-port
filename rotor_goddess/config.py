from __future__ import annotations

import json
import re
from pathlib import Path

from . import __version__


DEFAULT_SETTINGS = {
    "自动更新": "OFF",
    "增强扫描": "OFF",
    "动态扫描": "OFF",
    "禁止扫描": ".gov|.mil.cn",
    "外站抓取": "OFF",
    "状态码过滤": "600|700",
    "长度过滤": "0|1",
    "重复页面过滤": "ON",
    "仅扫描输入域名": "ON",
    "联合Bing搜索": "OFF",
    "Bing搜索页数": "5",
    "Bing搜索语法": "{url}",
    "POST请求": "OFF",
    "Js.map扫描": "OFF",
    "线程数": "10",
    "路径翻译": "OFF",
    "未知路径抓取": "ON",
}


def load_settings(path: Path | None) -> dict[str, str]:
    settings = dict(DEFAULT_SETTINGS)
    if path is None or not path.exists():
        return settings
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    try:
        parsed = json.loads(text)
        settings.update({str(key): str(value) for key, value in parsed.items()})
        return settings
    except json.JSONDecodeError:
        pass
    pattern = re.compile(r'^\s*"([^"]+)"\s*:\s*(?:"([^"]*)"|\'(.*?)\')', re.MULTILINE)
    for match in pattern.finditer(text):
        settings[match.group(1)] = match.group(2) if match.group(2) is not None else match.group(3)
    return settings


def load_headers(path: Path | None) -> dict[str, str]:
    if path is None or not path.exists():
        return {"User-Agent": f"Rotor-Goddess-Linux/{__version__}"}
    headers: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def enabled(settings: dict[str, str], key: str) -> bool:
    return settings.get(key, "OFF").strip().upper() == "ON"


def int_setting(settings: dict[str, str], key: str, default: int) -> int:
    try:
        return int(settings.get(key, default))
    except (TypeError, ValueError):
        return default


