> **⚠️ 归档材料 — 不再更新**
>
> 原《交接文档》。内容已拆分：
> 架构 → [`../ARCHITECTURE.md`](../ARCHITECTURE.md) ｜ 版本记录（附录 A/B/C）→ [`../CHANGELOG.md`](../CHANGELOG.md) ｜ 待办 → [`../STATUS.md`](../STATUS.md)
> 保留原因：完整原文备查，含未逐条搬运的 P1/P2 原始表述与「不应采用的做法」清单。

---

# Rotor Goddess Linux Port
## 项目架构、参数控制与版本变更记录

> 当前项目目录：`linux-port`
>
> 当前正式版本：`1.2.6.post12`
>
> 工具主要输出：HTML 报告和 JSON 报告。

## 1. 工具定位

Rotor Goddess 是一个面向指定站点的前端路由/API 发现工具，核心输入是：

- 页面 HTML；
- 页面引用的 JavaScript；
- JS 中的路由、接口、请求方法、baseURL、上下文前缀等证据；
- 动态浏览阶段捕获的运行时请求；
- 对候选 URL 的有界 HTTP 验证。

工具的目标是发现目标站点中更有价值的页面路由、接口 URL 和前端暴露信息。

工具不应因为 JS 中出现其他域名、内网 IP 或第三方主机，就自动扫描这些主机。用户命令中指定的域名是默认且唯一的自动扫描范围，外部主机只作为证据记录。

## 2. 主要处理流程

```text
命令行参数
  -> 目标 URL 规范化
  -> 页面抓取
  -> HTML/JS 资源提取
  -> 静态路由与 API 证据提取
  -> 动态浏览与运行时请求捕获
  -> baseURL / API namespace / 应用上下文推导
  -> 候选 URL 合并、去重、排序
  -> 有界 HTTP 基线验证
  -> 接口、路由、敏感信息和运行时证据归档
  -> JSON / HTML 报告

3. 核心模块职责
rotor_goddess/discovery.py
负责发现阶段：
收集静态路径证据；
合并运行时路由和请求；
生成候选 endpoint；
推导页面所在应用的上下文前缀；
生成原始路径和上下文路径候选；
控制候选数量、探测数量和排序；
对候选 URL 进行基线验证；
记录 probed、valid、证据来源和失败原因。
重要原则：
原始根路径 endpoint 必须保留；
应用上下文前缀生成独立候选，不应全局覆盖原始路径；
候选应带有来源和假设信息，不能只保存平铺后的 URL；
未实际请求的候选不能标记为已确认。
rotor_goddess/extractors.py
负责从 HTML、JS 和动态文本中提取证据：
路由配置；
fetch、Axios、XHR 等请求；
axios.create({baseURL})；
API 前缀和 endpoint；
HTTP 方法；
字符串拼接生成的完整绝对 URL；
懒加载 chunk 中的接口；
运行时请求相关的静态片段。
当前已支持的典型情况：
const url =
  "http://10.10.12.174:7007/dataViewApi/getAudioTts?content="
  + encodeURIComponent(value);
绝对 URL 只记录为来源证据。若其主机不是用户指定目标，不应自动改造成当前目标域名下的扫描候选。
rotor_goddess/scanner.py
负责整体扫描调度：
页面扫描深度；
页面和脚本数量限制；
静态/动态模式组合；
并发线程；
请求超时；
discovery 阶段预算；
结果汇总；
JSON 和 HTML 报告输出。
rotor_goddess/threats.py
负责前端暴露信息和敏感内容识别：
私钥或 PEM 内容；
token、密钥、凭据等敏感信息；
第三方库、vendor、source map 中的低价值匹配；
finding 等级和证据片段。
JSEncrypt 的 PEM 拼接代码不能直接判定为真实私钥。
当前规则：
只有 -----BEGIN RSA PRIVATE KEY----- 等标记或格式化代码：记录为信息性证据；
只有连续 PEM 内容，并且 Base64 可解码且满足 DER/OpenSSH 结构，才升级为 private_key / critical。


4. 常用命令参数
示例：
rotor-goddess TARGET \
  --discover \
  --dynamic \
  --scan 3 \
  --threads 10 \
  --time 15 \
  --max-pages 200 \
  --max-scripts 300 \
  --script-depth 3 \
  --discover-max-candidates 600 \
  --discover-max-probes 300 \
  --output RotorGoddess-output


P1：上下文/API 前缀泛化
多个站点反复出现：
/api/xxx
/login/checkUser
实际接口却位于：
/w-report-alm-web/api/xxx
/PartManageCloud-app/login/checkUser
/zcpd/api/xxx
后续必须继续验证：
页面 URL 上下文路径；
JS 文件所在目录；
axios baseURL；
publicPath、router base、host 配置；
页面和脚本之间的同源关系。
P1：重定向基线
TooManyRedirects 不应导致整个变体族直接被静默跳过。
应记录：
最终重定向链；
Location；
重定向签名；
是否需要登录；
是否只是入口会话循环。
重定向本身不能作为接口有效性的确认。
P2：候选探测预算
候选数量很大时，应优先探测：
有运行时证据的 URL；
有明确 baseURL 和 endpoint 组合的 URL；
未验证的高价值接口；
登录、认证、验证码等路径；
其他静态猜测候选。
报告必须明确哪些候选实际请求过，哪些只是推导出来但未验证。
P2：误报降噪
后续重点关注：
Monaco 编辑器 token/theme 定义；
vendor 文件；
source map 普通字符串；
内联 map；
第三方库中的私钥格式代码。
原则是来源感知降噪，不要使用全局关键词黑名单，以免漏掉真实 first-party secret。
7. 不应采用的做法
为某个测试站点硬编码路径；
看到一个接口后直接把它写入代码；
把所有 endpoint 强行加上页面路径；
因为 JS 里出现外域就自动扫描外域；
用全局敏感词黑名单压制所有 finding；
把未探测候选标记为有效；
把 302、403 或 TLS 失败当作接口确认；
为减少日志而隐藏请求错误。
8. 下一版建议
post11 建议优先级：
完成上下文前缀和 API namespace 的统一候选模型；
增加 403、TLS、重定向的入口状态分类；
优化候选族排序和探测预算；
完善懒加载 chunk 提取；
增加来源感知的 vendor/source-map/Monaco 降噪；
增加跨域 API 的证据标注，但不自动跟进扫描；
为每个修复增加跨站点回归测试。
所有新规则都必须基于可复用的证据关系，不能基于单个站点的已知 URL 反向硬编码。


新对话开始后，建议第一条消息直接说明：

> 请读取 `C:\Users\14480\Documents\Codex\2026-07-21\he-l\linux-port` 的实际源码，将我提供的 `PROJECT_GUIDE_AND_CHANGELOG.md` 写入项目根目录，并核对文档中的模块名称、版本号和测试数量；发现不准确的地方，以源码为准修正。不要修改业务代码。

---

# 附录 A：2026-08-18 现场补丁记录（已并入源码）

> 背景：Kali 侧测试 target-8.example 时发现工具漏报（2 endpoints），定位到变量拼接前缀丢失，现场修复并回传。补丁已合并进本目录 `rotor_goddess/{extractors,threats}.py`（site-packages 已同步，40 个 pytest 用例通过）。存档：`patches/`（diff 供开发对照合入正式仓库）。

## A1. extractors.py — 变量拼接路径提取（P0）

问题：JS 中 `baseUrl+"/mobile/user/getUserDetail"`（baseUrl = `arr[0]+"apis/appsale/appsale"`）只提取到字面量 `/mobile/user/getUserDetail`，丢失前缀 → 实测 403，真实路径 200（apptest 误判根因）。

新增：
- `extract_concat_paths(text, base)`：var 赋值追踪（位置感知，防同名变量跨函数覆盖）+ 拼接组合
- `extract_root_relative(text, base)`：无前导斜杠片段（`"saleTest/mobileTest"`、`"pay/getAlipayUrl.do?"`）
- 辅助：`ROOT_REL_RE` / `VAR_ASSIGN_RE` / `CONCAT_USE_RE` / `_concat_tokens` / `_resolve_concat`
- `extract_from_script()` 内调用以上两个函数

## A2. threats.py — 3 条新规则

- `hardcoded_crypto_key` (high)：硬编码 AES/DES 密钥/IV（`(?<![\w-])` 排除 http-equiv 误报）
- `des_usage` (medium)：CryptoJS AES/DES 加解密使用
- `internal_ip` (medium)：内网 IP 泄露（10./192.168./172.16-31./127.）

## A3. 验证

- target-8.example 复测：endpoints 2→11（真实前缀找回），findings 0→6
- 单文件提取：appRequestURl.js 2→8 接口
- pytest：40 passed

---

# 附录 B：1.2.6.post11 版本记录（2026-08-19）

> 版本：`1.2.6.post11`（dist11/ 已打包，可直接 pip 安装）。基于 post10 + 附录 A 补丁 + 三项新特性。测试：47 passed（40 原有 + 7 新增）。

## B1. 入口状态分类（entry_status）— 对应"下一版建议"第 2 条

问题：入口 403/401/TLS 失败/重定向循环时产出无解释的空报告（10.28.1.168 antfin 案例）。

实现：
- `ScanReport.entry_status` 新字段：`blocked_entry` / `no_evidence` / `scan_completed_with_findings`
- scanner 扫描结束时计算：入口 401/403/407/429 或传输错误（SSLError/ConnectionError/Timeout/TooManyRedirects）→ `blocked_entry`
- HTML 报告顶部红色警示卡，明确提示"入口被拒 ≠ 无接口"，建议授权会话/变体路径

## B2. 来源感知降噪（source-aware）— 对应 POST9 #4/#13、下一版建议第 5 条

问题：Monaco 编辑器 token/theme 定义、CSS 属性赋值、第三方库字符串产生 secret_assignment 误报。

实现（threats.py）：
- `_source_aware_severity(url, rule, text)`：按来源调整严重度
  - Monaco 编辑器 token/theme/grammar 上下文 → secret_assignment 降为 `info`
  - CSS 属性赋值（background/color/border...）→ `info`
  - vendor/lib/static 路径中的 secret_assignment → `medium`；业务代码保持 `high`
  - vendor 中内网 IP → `info`；业务代码保持 `medium`

## B3. 跨域/内网主机证据标注 — 对应交接文档"范围纪律"

实现：
- `ScanReport.external_evidence` 新字段：JS/页面中出现的外域与内网主机 URL（只标注，不自动扫描）
- scanner 扫描结束收集；HTML 报告新增"外域/内网主机证据"表格
- 实测 apptest：7 条（10.20.22.63:7001 内网、ydapp 环境、跨域配置）

## B4. 验证记录

- pytest：47 passed
- 入口 403 场景（10.28.1.168）：`entry_status=blocked_entry` ✅
- apptest 正常场景：`entry_status=scan_completed_with_findings`，endpoints 9，external_evidence 7 ✅
- 覆盖安装 `pip install --force-reinstall dist11/*.whl` 后功能全部保留 ✅

## B5. 给开发的合并清单

- `rotor_goddess/models.py`：ScanReport + entry_status / external_evidence
- `rotor_goddess/scanner.py`：`_entry_status()`、外域证据收集、`_forbidden_suffixes` 属性
- `rotor_goddess/threats.py`：`_source_aware_severity()` + 辅助正则
- `rotor_goddess/reporting.py`：状态卡 + 外域证据表
- `tests/test_post11_features.py`：7 个新增回归测试



---

# 附录 C：1.2.6.post12 版本记录（2026-08-19）

> 版本：`1.2.6.post12`（dist12/ 已打包，pip 可安装）。基于 post11 + 全量复测（22 站点）暴露的
> 三项修复。测试：59 passed（47 原有 + 12 新增，含回归场景）。
> 补丁存档：`patches/README-post12-patch.md` + `patches/diff/*.diff`（基于 post11 wheel 原始文件）。

## C1. hardcoded_crypto_key 系统性误报修复（P1）

- 背景：22 站点 1859 条 hardcoded_crypto_key，证据全是 Vue/Element-UI 表格列定义
  （`key:"action"`/`key:"rowIndex"`/`key:"operation"` 等 JS 对象字面量属性）
- 实现：`threats.py` 新增 `_is_object_property_context()`；对象属性上下文排除，
  除非匹配文本内含 `CryptoJS.enc.Utf8.parse(`（真实加解密用法）；等号赋值不受影响
- 验证：target-5.example 重扫 hardcoded_crypto_key 456→5（-99%），接口召回 1397 无损

## C2. 统一响应（壳页）验证失真修复（P1）

- 背景：target-6.example 对一切路径返回同一匿名壳页（302→anonym.jsp，随机 token+固定标题），
  72 条"已验证"（.git/.env/actuator）全为假阳性
- 实现：
  - `models.py`：DiscoveryCandidate 新增 `uniform` 字段
  - `scanner.py`：同 host ≥3 个不同路径相同响应体 → uniform 标记，verified 降级
  - `_matches_not_found` 重构：与 not-found 基线（随机 URL）同 content_type+同标题+长度±2%
    视为同一壳页（踩坑：精确长度被随机 token 波动打败；marker_digest 被随机内容污染）
- 验证：target-6.example 重扫 verified 87→13，剩余为真实资源（sessionValidate.jsp/dialog 模板等）

## C3. sql_error vendor 降级（P2）

- `threats.py`：URL 含 vendor → sql_error 降 info（chunk-vendors 内 "SQLEXCEPTION" 误报）

## C4. 给开发的合并清单

- `rotor_goddess/threats.py`：`_is_object_property_context()` + match_threats 过滤 + sql_error 降级
- `rotor_goddess/scanner.py`：`_matches_not_found` 壳页签名 + `_uniform_seen` 检测 + verified 降级
- `rotor_goddess/models.py`：DiscoveryCandidate.uniform
- `tests/test_fp_uniform_regressions.py`：12 个回归测试
