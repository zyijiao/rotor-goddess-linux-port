> **⚠️ 归档材料（2026-07-25）— 结论有时效**
>
> 同类工具调研：LinkFinder / jsluice / Katana / Playwright / CDP / Source Map。
> 方法论仍适用；文中对「本工具当前不支持 X」的对比可能已过时。

---

# 前端路由、API endpoint、Source Map 与动态请求发现工具调研

调研日期：2026-07-25  
证据范围：项目官方 GitHub 仓库、官方 API/文档（访问时通过 `127.0.0.1:7898` 代理；未依赖第三方博客）。

## 结论先行

没有单一工具能同时可靠覆盖 HTML 中的脚本清单、混淆 JS 中的静态 endpoint、Source Map 还原和用户操作触发的动态请求。受限网络环境最容易迁移的做法是把“获取”和“分析”拆开：先在可联网环境缓存 HTML/JS/map/HAR，再在离线环境做确定性分析。

建议的离线优先流水线：

1. 保存 HTML、所有 `<script src>` 响应、`//# sourceMappingURL` 指向的 `.map`，并记录 URL、响应头、SHA-256 和抓取时间。
2. 用 LinkFinder 做快速正则基线；将其结果与文件名、行号一起保存，便于人工复核。
3. 用 jsluice 做 AST 级补充，重点取 `fetch`、`XMLHttpRequest.open`、jQuery AJAX、`location`/`window.open`，并保留方法、查询参数、请求头和原始 AST 片段。
4. 用 Mozilla `source-map` 消费本地 map；优先使用 `sourcesContent`，否则按 `sourceRoot`/map 所在目录解析相对路径，再对还原出的源文件重复第 2、3 步。
5. 只有需要确认“运行时实际请求”时才启动 Playwright/CDP；一次联网录制后保存 HAR/事件日志，后续用 `routeFromHAR` 或本地 fixture 重放。
6. Katana 适合联网阶段的页面/JS 递归发现；若必须离线，把已缓存站点通过本地 HTTP 镜像提供给它，或只复用其输出和保存的响应，不让爬虫访问真实站点。

## 工具/项目对比

| 项目 | 核心机制 | 输入与输出 | 是否要求目标在线 | 可迁移思路 | 主要限制 |
|---|---|---|---|---|---|
| [LinkFinder](https://github.com/GerbenJavado/LinkFinder) | Python 脚本先用 `jsbeautifier`（HTML 输出时）整理 JS，再用组合正则提取四类字符串：完整 URL、绝对/点号路径、含斜杠相对路径、无斜杠相对路径。 | `-i` 接受 URL、文件或目录（目录可用通配符）；`-o cli` 输出纯文本，否则写 HTML；`-r` 过滤正则；`-d` 从域名枚举 JS；`-b` 读取 Burp 保存文件。输出 endpoint 文本/HTML。 | 仅对 `-i URL` 或 `-d` 在线；读取本地文件/目录完全离线。 | 先把 HTML 和脚本响应缓存到目录，再用 `-i 'cache/*.js' -o cli`；把 `-r '^/api/'` 作为候选过滤而不是最终真值。保留命中脚本和原始字符串，之后交给 AST 工具复核。 | 正则易产生字符串常量误报；不能可靠折叠变量/模板表达式，不提供调用点、HTTP method 或运行时值；默认域名枚举会重新联网。 |
| [jsluice](https://github.com/BishopFox/jsluice) | Go + `go-tree-sitter` 建立 JavaScript AST，在“已知 URL 使用位置”运行 matcher，而非只扫正则。官方 matcher 覆盖 `XMLHttpRequest.open`、jQuery AJAX、`location` 赋值/替换、`window.open`、`fetch` 和 URL-like 字符串；会折叠字符串拼接，未知表达式替换为 `EXPR`。 | CLI/Go 包读取 JS 字节流（可 stdin/文件）；URL 结果为 JSON，字段含 `url`、`queryParams`、`bodyParams`、`method`、`headers`、`contentType`、`type`、`source`、`filename`。支持自定义 URL/secret matcher。 | 分析本地字节流时完全离线；工具本身不抓取 HTML、脚本或动态请求。 | 用本地缓存的 JS 作为输入；把 `EXPR` 视为待运行时确认的占位符；利用 `AddURLMatcher` 为项目自有封装（例如 `apiClient.get`）添加 matcher，并把 `source`/`filename` 写入证据表。 | 只能推断静态语义；运行时拼接、反射、WASM、服务端生成 URL 仍需浏览器证据；AST 解析失败时需要记录语法/编码问题；表达式折叠不是完整求值器。 |
| [Katana](https://github.com/projectdiscovery/katana) | Go 爬虫，标准模式解析响应；`-jc` 开启 JavaScript endpoint 解析/爬取，`-jsl` 使用 jsluice（内存开销较大）；headless 混合模式执行真实浏览器，`-xhr` 抽取 XHR URL/method。支持 scope、速率限制、JSONL、保存响应。 | `-u` 单 URL、`-list` 文件或 stdin；输出 stdout/文件/JSONL。JSONL 可带请求、响应、来源字段；`-store-response` 保存原始请求/响应（官方说明该选项不支持 headless）。 | 标准/Headless 爬取都需要可访问目标；输入列表本身可离线准备。 | 在联网环境运行一次并启用 `-jc -jsl -jsonl`，必要时 `-hl -xhr`；开启 `-store-response` 保存素材。离线复现时用本地 HTTP 镜像提供同一 URL 路径，避免让工具越过镜像访问外网；解析结果可直接作为 LinkFinder/jsluice 的输入索引。 | 目标需要响应且可能受登录、验证码、持续轮询影响；headless 依赖 Chrome，动态覆盖依赖页面状态/等待策略；`-store-response` 与 headless 不兼容；不是 Source Map 解析器。 |
| [Playwright](https://playwright.dev/docs/network)（官方库/API） | 在真实浏览器上下文监听 `request`、`response`、`requestfinished`、`requestfailed`，可用 `page.route`/`browserContext.route` 拦截改写；支持 `recordHar` 录制和 `routeFromHAR` 从 HAR 响应。 | 输入目标 URL、浏览器上下文、用户操作/脚本；事件对象提供 URL、method、headers、post data、响应状态/headers/body（按 API 调用获取）；输出自定义 JSON 日志或 HAR。 | 首次录制/观察需要在线或本地可运行站点；使用 HAR/fixture 重放时可离线，`browserContext.setOffline` 可验证断网行为。 | “联网一次、离线多次”：为每个流程录制 HAR 和操作序列；离线运行时先 `routeFromHAR`，再把未命中请求记录为缺口。按请求 URL + method + postDataHash 去重，保留时间顺序以区分初始化、懒加载和用户动作。 | 这是自动化/网络观测库，不负责静态 JS route 枚举或 Source Map 还原；Service Worker 可能隐藏请求（官方网络文档提示可阻止 Service Worker 以便观测）；HAR 可能包含 cookie/token，必须脱敏并版本化。 |
| [Chrome DevTools Protocol](https://github.com/ChromeDevTools/devtools-protocol)（`Network` domain） | 官方协议 JSON 定义 `Network.enable` 后的事件流：`requestWillBeSent`、`responseReceived`、`loadingFinished`，以及 WebSocket 创建/帧事件；命令可取 `getResponseBody`、`getRequestPostData`、禁用缓存。任意 CDP 客户端均可消费。 | 输入 Chrome 调试端点和 JSON-RPC 命令；输出结构化事件、请求/响应 body、WebSocket 帧。 | 需要正在运行的 Chromium 页面；可连接本地镜像/离线浏览器。协议本身不抓取目标，也不提供 HAR 管理。 | 在已有浏览器/CDP 基础设施中用 `Network.enable` 统一采集所有请求，再以事件时间戳和 `initiator` 关联脚本/动作；缓存事件 JSON 和 body，即使后续没有网络也能分析。Playwright 的 `newCDPSession` 可作为接入方式。 | 协议层次较低，需自己处理重定向、缓存、frame、body 生命周期和去重；不同 Chrome 版本协议变化；不能替代 AST 或 Source Map。 |
| [Mozilla `source-map`](https://github.com/mozilla/source-map)（npm 包） | 实现 Source Map v3 的消费/生成。`SourceMapConsumer` 可按生成位置反查原始文件，列出 `sources`/`eachMapping`，并用 `sourceContentFor` 取内嵌原文；`SourceNode` 可把生成代码和 map 组合回源代码。 | 输入本地 JSON/string map（也可由缓存文件读取）；输出原始 source URL、行列、名称、`sourcesContent` 和映射迭代结果。 | 不需要目标在线；只有 map 缺少 `sourcesContent` 且原始源文件未缓存时才需要补抓。 | 把 `sourceMappingURL` 与 map 文件一起缓存；先检查 `hasContentsOfAllSources()`，为缺失源按 `sourceRoot` 和 map 目录解析并从缓存查找；对还原源再次运行 jsluice。固定 map 与 JS 的 SHA-256，防止错配。 | 它不发现 map URL、不下载资源、不理解路由语义；没有 map 或被移除 `sourcesContent` 时只能得到有限行列信息；相对路径和跨域资源需要调用方处理。 |

## 关键官方证据摘录

### LinkFinder：适合作为快速、可离线的基线

官方 README 的 “About LinkFinder” 明确列出四类正则，并说明 HTML 或纯文本输出。其 usage 表明确认 `-i` 可接 URL、文件或文件夹，示例直接用 `python linkfinder.py -i 'Desktop/*.js' -r ^/api/ -o results.html`，因此缓存后的 JS 可脱离网络运行。该设计的可迁移点是输入/输出简单、依赖少（Python 3、`argparse`、`jsbeautifier`），但不能解释调用上下文。

### jsluice：从字符串命中升级到调用语义

官方 README 的 “Extracting URLs” 说明使用 `go-tree-sitter`，寻找 `document.location`、`window.open()`、`fetch()` 等已知位置；示例输出包含 `queryParams`、`method`、`type` 和 `source`。官方 `url-matchers.go` 源码还明确展示了 `XMLHttpRequest.open`、jQuery `$.post/get/ajax`、`fetch` headers/content type、字符串拼接折叠和 `EXPR` 占位符。该 JSON 结构适合作为本项目的规范化 endpoint 中间格式。

### Katana：联网采集器，标准与浏览器两条覆盖面

官方 README 的 flags 和 “Crawling Mode” 说明：标准模式直接分析 HTTP 响应，不渲染 DOM；headless 模式在浏览器中启用 JavaScript，可发现异步/DOM 后请求。`-jc`、`-jsl`、`-xhr` 分别覆盖 JS 解析、jsluice 解析和 XHR URL/method；`-jsonl` 输出可携带 source/tag/attribute，`-store-response` 可保存原始响应（但官方特别注明不支持 headless）。

### Playwright/CDP：动态请求必须有事件证据

Playwright 官方 Network 文档提供 `page.on('request')`、`page.on('response')`、`page.route()` 示例，并在 BrowserContext API 中提供 `routeFromHAR`；因此可把动态阶段变成一次录制、离线多次回放。CDP 官方协议仓库说明协议类型定义发布在 `types/protocol.d.ts`；`json/browser_protocol.json` 的 Network domain 定义 `Network.enable`、`requestWillBeSent`、`responseReceived`、`loadingFinished`、`getResponseBody` 等原语，可在不绑定 Playwright 的情况下实现同样证据采集。

### Source Map：将“命中位置”还原成可读源码

Mozilla README 的 SourceMapConsumer API 明确列出 `sources`、`sourceRoot`、`sourcesContent`、`mappings` 等字段，并提供 `originalPositionFor`、`eachMapping`、`sourceContentFor`、`hasContentsOfAllSources`。离线流程应把 map 当作普通构建产物处理，而不是假设浏览器一定能在线取到原始文件。

## 推荐的离线数据模型

```json
{
  "artifact": {"url": "https://target/app.js", "sha256": "...", "capturedAt": "2026-07-25T00:00:00Z"},
  "endpoint": {
    "url": "/api/users?limit=EXPR",
    "method": "GET",
    "kind": "fetch",
    "queryParams": ["limit"],
    "source": "src/client/users.ts:42",
    "evidence": "static-js|sourcemap|runtime-cdp",
    "confidence": "candidate"
  }
}
```

建议把同一个 endpoint 的静态、Source Map 和运行时记录合并，而不是互相覆盖：静态结果保留 `candidate`，只有运行时事件能证明一次具体 URL/method；`EXPR`、动态 base URL、未命中的 HAR 请求都作为待补证据。这样即使目标下线，离线报告仍能复查原始 JS、map、请求 body 和时间顺序。

## 官方来源（访问日期：2026-07-25）

- LinkFinder README：<https://raw.githubusercontent.com/GerbenJavado/LinkFinder/master/README.md>
- jsluice README：<https://raw.githubusercontent.com/BishopFox/jsluice/main/README.mkd>
- jsluice URL matcher 源码：<https://raw.githubusercontent.com/BishopFox/jsluice/main/url-matchers.go>
- Katana README：<https://raw.githubusercontent.com/projectdiscovery/katana/main/README.md>
- Playwright Network 文档：<https://playwright.dev/docs/network>
- Playwright BrowserContext API（`routeFromHAR`、`request` 事件）：<https://playwright.dev/docs/api/class-browsercontext>
- Chrome DevTools Protocol 仓库说明：<https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/master/README.md>
- Chrome DevTools Protocol Network 定义：<https://raw.githubusercontent.com/ChromeDevTools/devtools-protocol/master/json/browser_protocol.json>
- Mozilla source-map README/API：<https://raw.githubusercontent.com/mozilla/source-map/master/README.md>

