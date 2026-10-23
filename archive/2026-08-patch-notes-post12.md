> **⚠️ 归档材料 — 内容已并入 [`../CHANGELOG.md`](../CHANGELOG.md)**
> 保留原因：补丁应用方式与 diff 的原始记录。

---

# post12 补丁说明（2026-08-19 全量复测修复）

> 版本: `1.2.6.post12`（dist12/ 已打包）。基于 post11 + 三项修复。测试: 59 passed（47 原有 + 12 新增）。
> 背景: 22 站点全量复测 + 接口分析（recon/dist11-INTERFACE-ANALYSIS.md）暴露的系统性问题。

## P1. hardcoded_crypto_key 系统性误报（threats.py）

**问题**: 全量复测 22 站点共 1859 条 hardcoded_crypto_key，证据全部是 Vue/Element-UI 表格列定义
（`key:"action"` / `key:"rowIndex"` / `key:"operation"` 等 JS 对象字面量属性），非加密密钥。

**修复**:
- 新增 `_is_object_property_context(text, match_start)`：匹配位置前导（跳过空白）为 `{`/`[`/`,`/`:` 判定为对象属性上下文
- `match_threats()`: 对象属性上下文的 crypto 命中直接跳过，**除非**匹配文本内含 `CryptoJS.enc.Utf8.parse(`（真实加解密用法）
- 等号赋值形式（`var key = "..."`）不受影响

**验证**: target-5.example 同参数重扫 hardcoded_crypto_key **456 → 5**（-99%），接口召回 1397 无损。

## P1. 统一响应（壳页）验证失真（scanner.py + models.py）

**问题**: target-6.example 对一切路径（含 `/.git/config`、`/.env`、垃圾路径）返回同一匿名壳页
（302→anonym.jsp，随机 token + 固定标题"登录系统"），72 条"已验证"全为假阳性。

**修复**（`_matches_not_found` 重构，两轮迭代）:
1. `DiscoveryCandidate` 新增 `uniform` 字段（models.py）：同 host ≥3 个不同路径返回相同响应体 → 标记 uniform，verified 降级
2. 壳页签名：与 not-found 基线（随机 URL）**同 content_type + 同标题 + 长度±2%** 即视为同一壳页拒绝
   - 踩坑记录: 精确长度匹配被随机 token 长度波动打败（17453-17513）；原 fallback 依赖 marker_digest 被随机内容污染

**验证**: target-6.example 重扫 verified **87 → 13**，剩余为真实资源（sessionValidate.jsp/e404.jsp/dialog 模板等），`.git/.env/垃圾路径` 全剔除。

## P2. sql_error vendor 降级（threats.py）

**问题**: audit 的 sql_error 命中 chunk-vendors.js 内 "SQLEXCEPTION" 字符串（vendor 未降噪）。

**修复**: `_source_aware_severity` 增加 sql_error 分支：URL 含 vendor → info。

## 测试

- `tests/test_fp_uniform_regressions.py`（12 个场景）:
  - Vue 表格列 `key:`/`{key:`/多行对象不误报；赋值/CryptoJS.parse 保留
  - sql_error vendor 降级、业务代码保持 high
  - 统一响应 3 次触发、不同响应不触发、随机内容壳页按长度签名拒绝

## 给开发的合并清单

- `rotor_goddess/threats.py`: `_is_object_property_context()` + match_threats 过滤 + sql_error 降级分支
- `rotor_goddess/scanner.py`: `_matches_not_found` 壳页签名 + `_uniform_seen` 统一响应检测 + 证据构建 verified 降级
- `rotor_goddess/models.py`: DiscoveryCandidate.uniform
- `tests/test_fp_uniform_regressions.py`: 12 个回归测试

## 补充（发布时发现）

- `rotor_goddess/__init__.py` 的 `__version__` 常量需与 pyproject.toml 同步升级（CLI `--version` 读的是常量，不是包元数据）——本次已同步为 1.2.6.post12
- patches/diff/__init__.py.diff 一并存档
