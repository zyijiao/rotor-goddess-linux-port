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

## [1.3.3] — 2026-10-21

**第二个站点复测（传统 jQuery 多页应用）。v1.3.2 的 5 个 SPA 修复在这个站点一个都没被触发
——站点里没有 axios、没有拦截器、没有 webpack chunk，所以那批修复只能算「不适用」。
但这轮把另一种技术栈的缺陷全暴露出来了：jQuery 系的 `$.ajax` 支持**整条链路是死的**。**

复测数据（seepln.zsins.com，同一目标 v1.3.2 → v1.3.3）：

| 指标 | v1.3.2 | v1.3.3 |
|---|---:|---:|
| **POST 已验证** | **0** | **1**（`/cas/service/validateWeakPassword`，200/36B） |
| 请求数 | 382 | **326** |
| 重试 | 102 | **46** |
| 传输错误 | 126 | **42** |
| 重定向目标不可达（已抢救） | — | 14 |

| 编号 | 缺陷 | 根因 | 修法 |
|---|---|---|---|
| RG-BUG-006 | jQuery 站点一条接口都验不了 | ① jQuery 用 `type:` 不是 `method:`；② `$.ajax` 的 url 常是 `base + '/x'` 表达式，规则要求紧跟引号；③ **`\b(?:\\$|jQuery)` 里的 `\b` 在 `$` 前不存在，所有 `$.xxx` 规则一直是死的**（只有 `jQuery.xxx` 生效） | `type` 作 `method` 别名；url 允许表达式取末尾字面量；去掉 `\b` |
| RG-BUG-007 | 真实 API 被垃圾串挤出候选预算 | `normalize_fragment` 给**任意** JS 字符串补 `/` 当路径，`Object`/`RegExp`/`(string|element)`/`+ result.value });`/`Please enter a valid URL.` 全成了候选（184/300 条） | 裸词（无前导 `/` 且不含 `/`）不算路径；只放行 URL path 合法字符；`.`/`..` 段折叠 |
| RG-BUG-008 | 重定向目标不可达时丢掉 3xx 证据 | 服务器发 `301 → http://host:1080/x`（坏跳转），跟随后连接失败，整条记成 `ConnectTimeout`，14 条真实目录作废，还白烧 102 次重试 | 传输失败后用 `_request_no_follow` 单次重取，保留 3xx + Location（与 RG-DISC-004 同思路） |
| RG-BUG-009 | 后抓页面里的接口只进报告、从没被请求过 | 候选在 `to_fetch` **之前**生成；那之后抓到的页面，内联脚本里的 `$.ajax` 端点不会进候选 | 抽出 `_probe_selected`，新增 `_supplement_discovery`：对后抓页面补一轮有界候选（120 候选 / 40 探测） |

**关键证据**：`/cas/service/validateWeakPassword` 在 v1.3.2 报告里"看得见、验不了"
（`endpoints` 有、`discovery_candidates` 里 0 条）；v1.3.3 自己找到并验证
`POST → 200, 36B`，与手工 `curl` 结果（`{"code":300,"msg":"参数不完整"}`）逐字节一致。

**本轮不做的事**：`--probe-post` 仍然只管空 body；`/cas/...` 这类接口的真实参数不做猜测。

测试：`142 passed, 1 skipped`（新增 `tests/test_v133_fixes.py` 36 条）。

---

## [1.3.2] — 2026-10-21

> **发版说明**：`v1.3.1` 只打了 wheel（`dist14/`）但**从未提交、未打 tag、未发布**，
> 其源码改动一直留在工作区。本版把 `v1.3.1` 与 `v1.3.2` 的内容**合并为一次提交**，
> 仓库首个包含这些改动的提交与 tag 是 `v1.3.2`。查 v1.3.1 改了什么请直接看下面的 1.3.1 条目。

**里程碑：1.3.1 在真实站点复测暴露的 5 个缺陷全部修复，另修 3 个由此暴露的次生缺陷。106 passed。**
来源：站点缺陷记录 `RotorGoddess-output-combined/10.28.0.23/TOOL-DEFECTS-10.28.0.23.md`
（用一份已人工分析透的站点做基准，反过来验证工具本身；站点记录不随仓库发版）。

### 缺陷修复（RG-BUG-001 ~ 005）

| 缺陷 | 根因 | 修复 | 通用性 |
|---|---|---|---|
| RG-BUG-001 chunk 解析返回 0 | `WEBPACK_CHUNK_ASSIGN_RE` 只认 `xxx.u = ...`；压缩器把 `.u` 提升成裸命名函数 `function o(e){return ...}` | 新增 `WEBPACK_BARE_FUNCTION_RE` + `_matching_brace()` 截断函数体；`_webpack_expression_candidates()` 同时走两条策略，用「表达式里确实有 `{map}[形参]` 查表」过滤噪声，**不靠函数名** | webpack4/5、美化/压缩、任意形参名。实测靶站 11/11 chunk 还原（原 0/11） |
| RG-BUG-002 client base 取不到 | `CLIENT_BASE_RE` 不允许点号链（`c.a.create`）、不允许变量值（`baseURL:s`） | 正则允许任意点号链；新增 `resolve_string_binding()` 还原 `name = "literal"` 绑定（含 `var a=1,b="x"` 多声明符，`VAR_ASSIGN_RE` 在这种形态下会整体吞掉） | 任意压缩变量名 |
| RG-BUG-003 拦截器前缀缺失 | 全项目无任何 interceptor 解析；`runtime_aligned_prefix_chain` 只在登录页有运行时锚点时才能补救 `/api/*` | 新增 `extract_interceptor_prefixes()`：识别 `X.url = "/prefix" + X.url`，条件取自邻近的 `X.url.indexOf("needle")`，**归属取自 `X.interceptors` 挂载点**，把前缀绑定到同一个 client 实例而非同文件任意 baseURL | 任意按子串分流的 axios 封装 |
| RG-BUG-004 method 全为空 | 无规则覆盖 axios 配置对象的相邻 `url:"..." , method:"..."` | 新增两条 `FragmentRule`（前序/后序）+ `$.ajax({...})`；同一路径已有带方法证据时丢弃方法为空的重复项 | 显式字面量优先，不按 `save*/update*` 猜方法（遵守 STATUS §5 禁令） |
| RG-BUG-005 404 谎报"不存在" | 组合/推断路径上的 404 也写成 `http 404 (not found)`，用假阴性劝退人工复核 | 新增 `DiscoveryCandidate.inconclusive`；`UNCERTAIN_KINDS` 或方法未知时写 `http 404 (inconclusive: <kind>, path/method not runtime-confirmed)`；HTML 报告新增「不确定」列与计数卡片 | 与 RG-DISC-009 并存：路径+方法都来自显式证据时仍判 `not found` |

### 次生缺陷（复测中发现，同一版修复）

| 缺陷 | 根因 | 修复 |
|---|---|---|
| 组合候选被截断吞掉 | `generate_discovery_candidates(limit=)` 纯按分数截断，395 分的错误直连路径把 372 分的关键组合候选挤出名单 | 改为**先按 `PROBE_KIND_PRIORITY` 分桶选取、再按分数排序输出**（RG-DISC-006 同一原则前移到生成阶段） |
| 声明了 client base 的 bundle 里接口整批落选 | 组合循环复用全局 `endpoints`（全站 top-80 截断），50 个接口只剩 27 个进入组合 | 新增 `composable_endpoints`：按声明文件分桶、每桶独立 top-80 |
| 空 body POST 被误判壳页 | 统一响应检测（≥3 路径同体）对 POST 也生效；空 body 对任何接口都是非法请求，各接口回同一句「参数无效」被当成 fallback 撤销 | 统一响应检测**只对 GET/HEAD 生效**；未知路径的 JSON fallback 仍由 `_matches_not_found` 基线比对兜住 |

### 新开关

- `--probe-post`：允许用**空 body、单次** POST 探测非幂等接口，默认关闭。
  没有它，业务接口全是 POST 的企业 SPA 永远无法确认任何接口（旧版 50 个 POST 接口只记证据、0 个可验证）。
  设计禁令 `RG-HTTP-010` 由「绝不允许」调整为「默认禁止，显式开启后用最小请求验证」。

### 复测数据（同一目标 10.28.0.23，改前/改后）

| 指标 | v1.3.1 | v1.3.2 |
|---|---|---|
| 接口 | 93 | 259 |
| 候选已验证 | 1 | 40 |
| 其中 POST 已验证 | 0 | 39 |
| 壳页误杀 | — | 0 |
| 请求总数 | 405 | 440 |

工具自行复现了三处人工才找到的关键接口：
`POST /thirdparty/api/internal/exec/HANDLE/A`（任意 SQL 执行入口）、
`POST /thirdparty/api/internal/supplier/QUERY/D`（14502B 未授权 PII）、
`POST /thirdparty/api/internal/code/QUERY/{B,G}`（各 131072B 数据导出）。
旧版对这三个接口**一个都产不出来**。

---

## [1.3.1] — 2026-10-20

**里程碑：`STATUS.md` 里 11 条遗留待办全部落地，另加 16 项源码审计/复核缺陷修复。88 passed。**

### 召回率（RG-EXTRACT-002 / COMPOSE-001 / COMPOSE-003 / NOISE-005）

| 项 | 实现 | 验证 |
|---|---|---|
| 封装函数调用识别 | `extract_wrapper_definitions()` / `extract_wrapper_calls()`：只依据「函数体确实把某个形参当 URL 用」的结构证据识别 `l("api/x")`，方法只取显式语法；`Api.user + "/list"` 由 `extract_object_member_paths()` 组合 | 靶站 `/gateway/wrapped/from-wrapper` 由漏报变 `linked_api` 命中；`/user/list` 由 `/user`+`/list` 碎片变完整路径命中 |
| 显式挂载前缀 | `extract_mount_declarations()`：`publicPath` / `__webpack_require__.p` / `router base` / `createWebHistory`；`app_mount` 证据 → `declared_mount_endpoint`（同 bundle 组合，根候选保留） | 单测 + 靶站 |
| 跨域 baseURL 关联 | `external_api_links()`：异域 client base 与同 bundle endpoint 串成证据串，写入报告 `external_api_links`，**不请求异域主机** | 单测（weixin/dataViewApi 形态） |
| i18n / AMD 噪声 | `amd_noise_spans()` 跳过 `define/require` 依赖；i18n / lang / locale 来源不再产 `route`/`generic` 证据 | 单测（select2 形态） |
| 懒加载 chunk 解析（重写） | 原实现只认「美化过」的 `return "..." +`，压缩代码前缀全丢、key 0 丢失、拼出 `/.chunk.js`。改为把 `__webpack_require__.u` 的拼接表达式还原成模板（任意形参名、`({id:name}[e] \|\| e)` 回退、id/hash 两种顺序、自定义后缀） | 单测 4 种形态；webpack4 压缩写法由错误 URL 变 `js/0.2f3a.chunk.js` |

### 探测正确性（RG-DISC-004 / DISC-006 / FP-007 + 审计 N4/N5/N7）

- **重定向基线**：`_request_get()` 遇 `TooManyRedirects` 自动改 no-follow 重取，保留 3xx + Location；
  `_matches_not_found()` 按 Location 签名比较；`redirect_loop_baseline` / `baseline_unavailable` 分别记录；
  仅 302 的候选标 `redirect-only`，**不判为有效**。
- **探测优先级与配额**：新增 `PROBE_KIND_PRIORITY`，预算按证据等级分桶而不是按分数；
  `PROBE_KIND_FALLBACK_LIMITS` 增加 `direct_endpoint:120` / `contextual_endpoint:40` / `declared_mount_endpoint:40`。
  `contextual_endpoint` 分数 420/405 → 350/345，不再排在 `direct_endpoint`（300+confidence）之前。
- **拒绝原因不再留空**：404/410 → `http 404 (not found)`；5xx → `http 5xx (server error)`；无状态码单独记。
- **只发 GET/HEAD**：候选现在携带 `method`；POST/PUT/DELETE 候选只记证据、不代发请求
  （`not probed: non-idempotent method POST`）。
- **4xx 不等于确认**：401/403/407 → `access denied, not confirmed`；429 → `rate limited`；405 → `method not allowed`，
  全部 `accepted=False`。此前 403 会被当成「已验证接口」，与 ARCHITECTURE 的设计禁令相反。
- **接口清单去 vendor 噪声**：`chunk-libs` / `chunk-elementUI` 这类第三方 bundle 里置信度 ≤60、未验证、
  非 API 形态的宽泛串（`/packages/*.vue`、`/DD/MM/YYYY`、`/browserify-sign`）只保留为证据、不进入 `endpoints`；
  根路径、已抓页面、已验证接口、API 形态路径一律保留（内网靶站实测 227 → 92）。
- **排队 ≠ 已验证**：原先「已进入爬取队列」的候选直接 `accepted=True`，会出现 status 为空、从未探测的「有效接口」。
  现在只有真正抓取成功（<400）且方法为 GET/HEAD 才算，否则记 `already queued (not verified)`。
- **壳页候选剔出**：uniform 命中后 `accepted=False`，不再进入 `report.endpoints` 与回扫（此前只降 verified）。
- **WAF 指纹**：`detect_waf()` 覆盖雷池 SafeLine / Cloudflare / 阿里云盾 / 腾讯云 WAF / ModSecurity /
  Imperva / F5 / 安全狗 / 360 / AWS WAF / 宝塔 / 创宇盾；报告新增 `waf` 字段与 `blocked_by_waf` 入口状态，
  拦截页不再被当成「目标没内容」。

### 可观测性（RG-HTTP-008）

- `PageResult.attempts` / `DiscoveryCandidate.attempts`：每个请求的实际尝试次数进入报告；
- 报告新增 `request_stats`：`requests / retries / transport_errors / connection_resets / redirect_loops`；
- `_adaptive_workers()`：连接重置比例 ≥25% 降到 1/3 并发，≥10% 降到 1/2（请求数 <20 时不干预）。

### 工程卫生（审计 N1/N2/N3/N8/N10 + QA）

- 修两处 GBK 乱码（`scanner.py` 动态扫描报错、`tests/test_core.py` 两个 settings key 含私有区字符）；
- `tests/test_post11_features.py` 不再硬编码 `/home/kali/linux-port source code/...`；
- 默认 UA 改为动态读 `__version__`（原写死 `1.2.6.post3`）；
- `urlsplit(...)._replace()` 改为 `urlunsplit`；
- **`pyproject.toml` 增加 `pythonpath = ["."]`**：此前 `pytest` 会静默使用 site-packages 旧副本，
  源码改动可能没被验证（本轮实测发现：新测试导入失败才暴露）。
- 变体生成边界：`.zip/.tar.gz` 只对可打包产物、`.min/.map` 只对 `.js/.css`，不再产生 `robots.txt.zip`。

### Verification

- `pytest`：**88 passed**（59 原有 + 29 新增，新增覆盖 `tests/test_v131_features.py`）
- Playwright 动态链路在 Kali + firefox 实跑：`/dyn/inline`（内联 fetch）与 `/dyn/from-script`（运行时脚本体）
  均进入 endpoints —— RG-JS-002 的「待 Kali 实跑」已解除
- 本地靶站 before/after：有效候选 **2 → 4**，拒绝原因从空字符串变为明确文本，`request_stats` 可用

### 影响文件

`discovery.py` / `extractors.py` / `scanner.py` / `threats.py` / `models.py` / `reporting.py` /
`pyproject.toml` / `__init__.py`；新增 `tests/test_v131_features.py`（22 例）。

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
