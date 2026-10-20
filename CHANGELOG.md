# CHANGELOG

> 版本流水。每条只记**改了什么、为什么、验证数据**。
> 未完成项见 [`STATUS.md`](STATUS.md)；架构说明见 [`ARCHITECTURE.md`](ARCHITECTURE.md)。
>
> Release：<https://github.com/zyijiao/rotor-goddess-linux-port/releases>

## 版本号规则

自 `1.3.0` 起采用三段式 `x.y.z`：

```
1.3.0 → 1.3.1 → … → 1.3.10 → 1.4.0 → 1.4.1 → … → 1.4.10 → 1.5.0
```

- `z` 在次版本内从 `0` 递增到 `10`，满了进位到下一个次版本（新次版本从 `.0` 起）
- 版本号只在**有可感知变更**时递增；纯文档整理原则上不占号（`1.3.0` 为例外，标记结构重构里程碑）
- 改版本号时必须**同时**改两处，否则 `--version` 会不一致：
  - `pyproject.toml` → `version`
  - `rotor_goddess/__init__.py` → `__version__`（CLI 读的是这个常量，不是包元数据）

历史版本使用 PEP 440 风格 `1.2.6.postN`，其中 `post12 < 1.3.0`，升级路径正常。

---

## [1.3.0] — 2026-10-20

**里程碑：文档结构重构。功能无变更。**

### Highlights

- 文档从 9 份平铺文件收敛为 **4 个活文档 + 1 个归档目录**
- 待办从 5 处散落收敛到 `STATUS.md` 单一入口
- 核验出 **2 处文档滞后**（私钥校验、findings 定位字段），实际早已实现

### Changes

- 新增 `ARCHITECTURE.md`：合并原 `交接文档 .txt` 的架构部分与 `PATH_COMPOSITION_PLAN.md` 的组合规则
- 新增 `STATUS.md`：合并 `TESTING_NOTES` 待处理 / `POST9_FOLLOWUPS` Delivery Priority /
  `PATH_COMPOSITION` Regression Targets / 交接文档 P1-P2 / `PHASE-SUMMARY` 待改清单
- 新增 `CHANGELOG.md`：吸收 `patches/README-post10-patch.md`、`patches/README-post12-patch.md`
  与交接文档附录 A/B/C 的版本记录
- 归档到 `archive/`：`POST9_FOLLOWUPS` 全文、`TESTING_NOTES` 全文、两份 research 调研、
  两份 patch 说明（均标注结论时效）
- 删除 `patches/` 下 **6 个与源码字节级一致的 `.py` 副本**（保留 `patches/diff/`）
- 版本号 `1.2.6.post12` → `1.3.0`

### Verification

- `diff -rq rotor_goddess/ site-packages/rotor_goddess/` 无差异
- `pytest`：59 passed（重构前后一致）
- 删除的 6 个 `.py` 已逐文件 `diff` 确认与 `rotor_goddess/` 完全相同
- 可回滚锚点：tag `v1.2.6.post12`（基线快照）

---

## [1.2.6.post12] — 2026-08-19

基于 post11 + 22 站点全量复测暴露的三项修复。**59 passed**。

### Fixes

| 问题 | 实现 | 效果 |
|---|---|---|
| `hardcoded_crypto_key` 系统性误报 | `_is_object_property_context()`：匹配位置前导为 `{`/`[`/`,`/`:` 判为对象属性上下文，直接跳过；除非内含 `CryptoJS.enc.Utf8.parse(` | audit.zsins.com **456 → 5**（-99%），接口召回 1397 无损 |
| 统一响应（壳页）验证失真 | `DiscoveryCandidate.uniform`：同 host ≥3 条相同响应体即降级；`_matches_not_found` 按 content_type + 标题 + 长度 ±2% 判同 | ekp.zsins.com verified **87 → 13**，`.git/.env/垃圾路径` 全剔除 |
| `sql_error` 命中 vendor | `_source_aware_severity` 增加分支 | 降为 `info` |

**踩坑记录**：精确长度匹配会被随机 token 的长度波动（17453–17513）打败；
原方案依赖 `marker_digest` 会被随机内容污染 → 最终用「同 content_type + 同标题 + 长度 ±2%」。

### 影响文件

`threats.py` / `scanner.py` / `models.py`；新增回归 `tests/test_fp_uniform_regressions.py`（12 场景）。

---

## [1.2.6.post11] — 2026-08-19

**47 passed**（40 原有 + 7 新增）。

### Changes

1. **`entry_status` 入口状态分类**
   问题：入口 403/401/TLS 失败时产出**无解释的空报告**（10.28.1.168 antfin 案例）。
   实现：`blocked_entry` / `no_evidence` / `scan_completed_with_findings`；HTML 顶部红色警示卡。

2. **来源感知降噪**
   Monaco token/theme、CSS 属性赋值、vendor 中的 secret 命中降级；业务代码保持 `high`。

3. **`external_evidence` 外域/内网主机标注**
   只标注、不扫描，HTML 报告新增证据表。apptest 实测 7 条。

### 影响文件

`models.py` / `scanner.py` / `threats.py` / `reporting.py`；新增 `tests/test_post11_features.py`。

---

## [1.2.6.post10] — 2026-08-18

**40 passed**。

### Fixes

**变量拼接路径前缀丢失（P0）**

- 问题：`baseUrl+"/mobile/user/getUserDetail"`（`baseUrl = arr[0]+"apis/appsale/appsale"`）
  只提取到字面量，丢失前缀 → 实测 403，真实路径 200（apptest 误判根因）
- 实现：`extract_concat_paths()`（var 赋值追踪，位置感知防同名变量跨函数覆盖）+
  `extract_root_relative()`（无前导斜杠片段）
- 效果：apptest endpoints **2 → 11**，findings **0 → 6**

### Changes

`threats.py` 新增三条规则：

- `hardcoded_crypto_key` (high)：硬编码 AES/DES 密钥/IV（`(?<![\w-])` 排除 http-equiv 误报）
- `des_usage` (medium)：CryptoJS AES/DES 加解密使用
- `internal_ip` (medium)：内网 IP 泄露

---

## 早期版本（无完整留存记录）

| 版本 | 内容 |
|---|---|
| `1.2.6.post6` | 已提取 API 前缀进入跨 bundle 接口重建；URL 请求身份统一（百分号编码 / Unicode 查询值 / 主机大小写） |
| `1.2.6.post5` | SPA fallback 与大型 bundle 造成候选污染：soft-404 基线、Vue 路由不再作为 API 前缀、`endpoint_evidence` 引入 |
| `1.2.6.post3` | 种子 URL 瞬时 RST 导致扫描归零：GET 最多 2 次重试 + 指数退避 |
| `post7`–`post9` | 未留存变更记录 |

早期的完整问题案例见 [`archive/testing-notes-full.md`](archive/testing-notes-full.md)。
