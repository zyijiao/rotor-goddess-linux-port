> **⚠️ 归档材料 — 不再更新**
>
> 4 个 bug 案例的完整复现、原因分析与验收标准。
> 未完成项已提取至 [`../STATUS.md`](../STATUS.md)（RG-HTTP-008 / RG-JS-002 / RG-DISC-003 / RG-DISC-004b）。
> 保留原因：复现步骤对回归测试有长期价值。

---

# Rotor Goddess 测试问题记录

## RG-HTTP-001：种子 URL 瞬时连接重置导致扫描归零

- 状态：核心修复已实现，待真实目标验收；版本号尚未更新
- 发现日期：2026-07-22
- 发现版本：`1.2.6.post3`
- 测试目标：`http://target-9.example/login`
- 影响范围：HTTP 请求可靠性、种子页面失败处理；与路径组合算法无关

### 复现结果

连续执行 5 次 HTTP/1.1 GET：

- 4 次返回 HTTP 200，最终地址为 `/login`，响应长度为 4566 字节
- 1 次发生 `Recv failure: Connection reset by peer`
- RotorGoddess 使用单线程扫描时，种子请求恰好发生相同的 TCP RST，最终输出页面 0、JS 0、接口 0、请求错误 1

### 已确认原因

1. 种子 URL 当前只请求一次，没有针对 `ConnectionReset`、`ConnectionError` 或 `ReadTimeout` 的重试。
2. `--time` 只控制超时时间，不控制重试次数。
3. 种子请求失败后，`--discover` 仍会使用内置敏感路径继续探测；本次显示的 60 条路径证据并非来自目标页面。
4. 默认长度过滤包含 0，失败请求对应的空 `PageResult` 不会进入页面列表。

### 已实现与剩余工作

1. 已实现：GET 请求最多 2 次重试，并使用指数退避；响应读取阶段失败也会重新请求。
2. 已实现：种子基线全部失败时，停止候选验证，不继续把内置路径当作有效发现。
3. 已实现：候选验证复用同一套 GET 重试策略。
4. 已实现：内置敏感路径、robots/sitemap 和变体不再与不同来源的 JS 证据交叉组合。
5. 待处理：报告记录每个请求的实际尝试次数。
6. 待处理：根据主机连接重置比例动态降低并发。

### 验收测试

- 模拟服务第一次连接直接关闭、第二次返回 200：扫描应成功取得页面、HTML 和 JS。
- 模拟服务连续失败三次：扫描应明确报告种子获取失败，且不进入内置路径探测。
- 候选第一次 RST、第二次成功：候选应进入正常响应判定。
- 非幂等主动请求不得因通用网络策略被自动重复提交。
- 重试次数、退避和最终结果应写入 JSON 报告。

## RG-JS-002：懒加载 JS 与运行时路由未进入发现闭环

- 状态：核心实现与本地随机化回归已完成；待 Kali Playwright 实跑
- 实现日期：2026-07-26
- 基线版本：`1.2.6.post3` 源码后续改动

### 已实现

1. 独立的 JS/source map 队列，支持 `max_scripts` 和 `script_depth` 双重边界。
2. 子 JS 按发现它的父 JS URL 解析相对路径，不依赖普通页面 crawl 深度。
3. 支持普通 `.js/.mjs` 引用、动态 import、Vite 引用数组和常见 Webpack publicPath/name/hash 映射。
4. 新增 `history.pushState/replaceState`、`location.hash`、`window.open`、`location.assign/replace` 路由证据。
5. 模板字符串动态段规范化为 `EXPR`，不填入猜测值。
6. Playwright script/fetch/XHR/frame 观察结果回灌 endpoint、JS 和发现证据。
7. Vue Router 运行时枚举只读调用 `getRoutes()` 或读取 route config；不清空守卫、不修改 meta、不主动导航。
8. HTML/JSON 报告增加 `runtime_routes`，记录框架、模式、路由 URL 和来源 frame。

### 已覆盖测试

- 随机父 JS、懒加载 chunk、route、baseURL 和 endpoint，不使用目标专属答案。
- 页面预算为 1 时仍能递归分析子 JS。
- JS 预算为 1 时不会继续抓取子 JS。
- 动态 script body、XHR method 和运行时 route 能进入报告。
- 运行时采集代码不包含守卫/meta 修改和主动导航调用。
- 当前 Windows Python 环境未安装 Playwright，浏览器端到端测试需在 Kali 的 dynamic 环境执行。

## RG-DISC-003：SPA fallback 与大型 bundle 造成候选污染

- 状态：已在 `1.2.6.post5` 修复，待不同真实站点验收
- 发现日期：2026-07-28
- 发现报告：`static-report.json`、`dynamicreport.json`

### 真实报告证据

1. Static 的 150 个已探测候选全部返回 200；Dynamic 有 141 个返回 200。
2. 所有已接受候选均为 `text/html`、长度 23094，并与目标 SPA 首页相同。
3. Dynamic 成功取得 417 条唯一 Vue hash 路由，其中 331 条不在静态 route 证据中。
4. 旧候选前 300 项全部被 `route + api prefix + endpoint` 三段组合占满。
5. 动态脚本回灌产生 18 个与静态抓取重复的页面记录。

### post5 修复

1. 候选按应用路径/首段建立独立 soft-404 基线，支持精确、规范化和 HTML 结构比较。
2. Vue 页面路由不再作为 API 前缀；只组合明确关联的 API 客户端 baseURL 与 endpoint。
3. 目标应用挂载路径只生成一个受控的低优先级备选，不枚举全部 Vue route。
4. 运行时真实接口和直接接口证据优先于组合项，避免候选预算被笛卡尔积占满。
5. HTML 冒充 JS/source map 的响应被拒绝，发现后回扫也应用重复正文过滤。
6. 静态和运行时命中同一脚本时合并页面，并记录 `observed_by`。
7. 新增 `endpoint_evidence`、候选类型/基线、路由模板标记和 UTF-8 优先解码。
8. 普通对象的 `.get()`/`.post()` 不再默认作为高置信 HTTP 接口。

### 本地回归

- 25 个单元/集成测试通过。
- 专用 fixture 覆盖应用目录任意路径返回同一 SPA 首页的情况。
- 500 条页面路由不会挤掉直接 API endpoint。
- 动态脚本与静态脚本合并后只有一个页面记录。

## RG-DISC-004：已提取 API 前缀未进入跨 bundle 接口重建

- 状态：已在 `1.2.6.post6` 修复，待不同真实站点验收
- 发现日期：2026-07-28
- 发现报告：`post5-static-report.json`、`post5-dynamic-report.json`

### post5 报告证据

1. soft-404 基线正确拒绝了全部 SPA 首页伪响应，没有再将首页当成有效接口。
2. 报告已提取高置信 `api_prefix`，但大量后端形态路径仍以无前缀形式探测并命中 SPA fallback。
3. 动态流量确认静态路径前需要同一个 API 前缀，说明可以从真实请求建立前缀映射证据。
4. 同一运行时 GET 的百分号编码 URL 与解码 URL 被视为两个候选，产生一次重复探测。

### post6 修复

1. 可信 API 风格前缀可与 controller/service/RPC 等后端路径形态生成独立的 `inferred_api_prefix` 候选。
2. 运行时请求若与静态路径形成精确的“前缀 + 后缀”关系，会提高该前缀推断的优先级。
3. 推断不使用 Vue route，不把普通跨来源路径任意组合，也不包含目标专属接口字符串。
4. URL 请求身份统一处理百分号编码、Unicode 查询值、主机大小写和缓存参数，避免重复探测与重复 endpoint。

### 本地回归

- 28 个单元/集成测试通过。
- 使用 post5 的原始路径证据离线重放：Static 生成 71 个、Dynamic 生成 131 个高优先级前缀推断候选。
- 编码 URL 与 Unicode URL 的请求身份等价测试通过。
