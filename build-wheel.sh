#!/usr/bin/env bash
# 构建 wheel —— 固定短文件名的唯一入口，别手敲 pip wheel。
#
# 为什么需要这个脚本：setuptools 会按 `bin/wxapkg`（Go 编译的 ELF）自动打
# `manylinux_2_17_x86_64` 平台标签，文件名长到 65 字符：
#     rotor_goddess_linux-1.3.9-py3-none-manylinux_2_17_x86_64.whl
# 本脚本构建后用 `wheel tags` 把平台标签改写成等价的短标签 `linux_x86_64`：
#     rotor_goddess_linux-1.3.9-py3-none-linux_x86_64.whl        （50 字符）
# `linux_x86_64` 是 pip 认可的标准标签（本地/离线安装没问题，但没有
# manylinux 的"跨发行版可移植"承诺）——本工具只在 Kali/x86_64 上用，够。
#
# 进一步缩短只有两条路，都会付出代价（别自己悄悄改）：
#   1. `--platform-tag any`（44 字符）：等于宣称纯 Python，但 wheel 里带着
#      x86_64 的 ELF，在别的架构上 `--wx` 会直接崩 —— 属于说谎，不做。
#   2. 改短发行名（如 rotorgoddess，37 字符）：`pip install` 的名字会变，
#      历史文档与 Release 附件也对不上 —— 要改就得一次改干净。
#
# 用法：bash build-wheel.sh [输出目录]   默认 distN 取当前版本号推导
set -euo pipefail

cd "$(dirname "$0")"
PLATFORM="${RG_PLATFORM_TAG:-linux_x86_64}"
# 必须用装了 wheel/pip 的 venv python：Kali 系统 python 受 PEP 668 保护，装不了构建后端
PYTHON="${RG_PYTHON:-python3}"
VERSION="$("${PYTHON}" -c 'import re,pathlib; print(re.search(r"__version__ = \"([^\"]+)\"", pathlib.Path("rotor_goddess/__init__.py").read_text()).group(1))')"
OUT="${1:-dist$(echo "$VERSION" | tr -d '.')}"

echo "[*] 版本 $VERSION -> $OUT/（平台标签 $PLATFORM）"
# build/ 只叠加不清理：残留的旧 .py 会被打进 wheel（README「构建产物的处理」）
rm -rf build/
mkdir -p "$OUT"
rm -f "$OUT"/*.whl

"${PYTHON}" -m pip wheel . -w "$OUT" --no-deps -q

# 重打标签：wheel tags 会同时改写 WHEEL 元数据与文件名，pip 认新名字
long_wheel="$(ls "$OUT"/*.whl)"
"${PYTHON}" -m wheel tags --platform-tag "$PLATFORM" "$long_wheel" >/dev/null
rm -f "$long_wheel"

final="$(ls "$OUT"/*.whl)"
echo "[+] $final"
echo "[+] 长度 $(printf '%s' "$(basename "$final")" | wc -c) 字符"
"${PYTHON}" -m pip install --dry-run --no-deps "$final" >/dev/null && echo "[+] pip 校验通过"
