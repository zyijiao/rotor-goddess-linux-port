> **⚠️ 归档材料 — 内容已并入 [`../CHANGELOG.md`](../CHANGELOG.md)**
> 保留原因：补丁应用方式与 diff 的原始记录。

---

# RotorGoddess 1.2.6.post10 补丁记录（2026-08-18，已并入源码）
# 应用方式: 把以下 3 个文件复制到 site-packages/rotor_goddess/ 覆盖即可
#   状态: 补丁已于 2026-08-19 并入权威源码目录
#   /home/kali/linux-port source code/rotor_goddess/{extractors,threats,discovery}.py
#   （site-packages 已同步；40 个 pytest 用例通过）
#   本目录为交接存档，供开发对照 diff 合入正式仓库

# 1. extractors.py  — 新增 extract_concat_paths + extract_root_relative + 两个正则
#    修复: baseUrl+"/path" 变量拼接前缀丢失（apptest 403 vs 200 误判根因）
#    函数: ROOT_REL_RE / VAR_ASSIGN_RE / CONCAT_USE_RE / _concat_tokens / _resolve_concat
#          extract_concat_paths / extract_root_relative
#    改动点: extract_from_script() 内调用以上两个函数

# 2. threats.py — 新增 3 条规则
#    hardcoded_crypto_key (high)  硬编码 AES/DES 密钥/IV
#    des_usage (medium)           CryptoJS AES/DES 加解密使用
#    internal_ip (medium)         内网 IP 泄露 (10./192.168./172.16-31./127.)

# 3. discovery.py — 本轮未改逻辑（post10 已含 PathEvidence 重构版），
#    如需旧版静态资源变体过滤请参考 PHASE-SUMMARY.md

# 验证: rotor-goddess 扫描 appRequestURl.js 类文件应提取出
#   /apis/appsale/appsale/mobile/policy/non/ocr  (原缺失前缀)
#   且 findings 含 hardcoded_crypto_key / internal_ip
