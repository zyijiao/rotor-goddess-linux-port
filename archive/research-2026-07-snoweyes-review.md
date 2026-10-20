> **⚠️ 归档材料（2026-07-25）— 部分结论已被推翻**
>
> 原文称「Rotor Goddess 当前没有独立的 JS 资产图」，该判断**已过时**：
> post3 起已实现 `max_scripts` / `script_depth` 独立 JS 队列（见 [`../CHANGELOG.md`](../CHANGELOG.md)）。
> 文中引用的源码行号亦已漂移，勿照行号定位。
> 保留原因：「有界 JS 队列 + 动态采集闭环」的设计论证仍有价值。

---

# SnowEyes / SnowEyesPlus 路由发现源码评审

## 范围与结论

本报告只讨论一件事：如何从目标 HTML、JavaScript 和浏览器运行时中发现更多真实页面路由、接口 URL 与嵌套 JavaScript。指纹、DOM XSS、AI、报告 UI 等能力不在评价范围内。

结论先行：两个项目最值得 Rotor Goddess 借鉴的不是它们的 API 正则，而是以下采集闭环：

```text
HTML 静态脚本 + 浏览器真实加载脚本 + DOM 后加载脚本
    -> 按来源页面/frame/父 JS 建立有界队列
    -> 抓取并扫描 JS
    -> 从该 JS 继续发现子 JS
    -> 相对路径按父 JS URL 解析
    -> 路由/API 证据进入现有验证与回扫流程
```

这个闭环提升的是未知站点的素材召回率，不需要预先知道某个目标的接口。SnowEyes 的 Webpack 大正则、目录树猜路和宽泛 API 字符串正则不宜直接移植，它们仍然是针对若干构建产物形态的启发式规则。

## 核查版本与一手来源

- SickleSec/SnowEyes `main`：`51ecf7616ee286cd9cafbf78a1ee7daf34f28fdf`。仓库 README 宣称当前开源版本为 v0.3.0，但 Git 树中的 manifest 仍标为 `0.2.7.3`；真正 v0.3.0 代码来自官方 [v0.3.0 Release](https://github.com/SickleSec/SnowEyes/releases/tag/v0.3.0)。本次同时核查了 Git 源码与 Release 资产；Release ZIP SHA-256 为 `EB863F807357BB0096D1C1491D19A867A84BF88AD12F996B4990AD9439C27A94`。
- fengchenzxc/SnowEyesPlus `main`：`e69fc5d8f4a1d7b61e746e77e57f196aaacd7156`。引用均固定到该提交。
- 当前 Rotor Goddess 对照文件：[`extractors.py`](../rotor_goddess/extractors.py)、[`discovery.py`](../rotor_goddess/discovery.py)、[`scanner.py`](../rotor_goddess/scanner.py)。

## 两个项目实际做了什么

### 1. JS 资产队列与递归扫描

SnowEyes Git 源码维护 `jsQueue`、`queueSet`、`inFlightSet`，并以 10 并发消费；每个已抓取 JS 会再次进入 `collectJsUrls()`，其子 JS 去重后继续入队。参见 [SnowEyes content.js L90-L115](https://github.com/SickleSec/SnowEyes/blob/51ecf7616ee286cd9cafbf78a1ee7daf34f28fdf/content/content.js#L90-L115) 和 [L480-L508](https://github.com/SickleSec/SnowEyes/blob/51ecf7616ee286cd9cafbf78a1ee7daf34f28fdf/content/content.js#L480-L508)。官方 v0.3.0 Release 延续了该队列，并增加 `scannedUrls` 和来源记录。

SnowEyesPlus 保留此设计，而且把 `sourceRef` 写入发现结果；抓取成功后以当前 JS URL 为来源，再次提取子 JS并入队。参见 [SnowEyesPlus content.js L949-L1002](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L949-L1002) 和 [L3406-L3457](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L3406-L3457)。

Rotor Goddess 当前没有独立的“JS 资产图”。HTML 中的脚本会作为普通链接进入爬虫；JS 中发现的 `./child.js` 只有在“未知路径抓取”开启且深度预算允许时，才可能作为 endpoint 被普通页面队列继续请求。JS 响应本身也不会把子脚本写入 `page.javascript`。因此，嵌套 JS 的发现与普通 endpoint 爬取耦合，召回率和可控性都较弱。

### 2. 浏览器真实加载脚本、动态 DOM 与 frame

SnowEyes 不只解析 `<script src>`。其后台 `webRequest` 记录浏览器真实加载的同主机脚本，再交给内容脚本入队；Git 版实现见 [background.js L149-L171](https://github.com/SickleSec/SnowEyes/blob/51ecf7616ee286cd9cafbf78a1ee7daf34f28fdf/background/background.js#L149-L171)。官方 v0.3.0 Release 进一步按 `tabId + frameId` 隔离，并识别 `script` 类型及 `.js/.mjs/.jsx/.ts/.tsx` 后缀。

SnowEyesPlus 将该改进保持在可读源码中：按 frame 存储脚本请求 [background.js L224-L248](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/background.js#L224-L248)，捕获真实脚本请求并做 initiator 同主机过滤 [L483-L515](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/background.js#L483-L515)，manifest 对所有 frame 注入内容脚本 [manifest.json L32-L40](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/manifest.json#L32-L40)。

SnowEyesPlus 的 `MutationObserver` 会直接捕获新增/换 `src` 的 script；开启动态扫描后，还会防抖重扫变化后的 DOM。参见 [content.js L3097-L3186](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L3097-L3186)。它还做两次延迟补扫，以覆盖 SPA 首屏后加载 [L3312-L3333](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L3312-L3333)。

Rotor Goddess 的 Playwright 分支目前只收集 request URL 并写入 `discovered_urls`，[scanner.py L457-L465](../rotor_goddess/scanner.py#L457)；这些 URL 不会分类为脚本/API，不会进入 JS 分析队列，也不会进入 endpoint 验证闭环。这是比继续堆路由正则更优先的缺口。

### 3. 相对路径与嵌套 JS

SnowEyesPlus 将子 JS 相对路径优先按发现它的 JS URL 解析，并对 React `static/js` 子目录做额外处理，见 [content.js L2887-L2915](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L2887-L2915) 和 [L3021-L3053](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L3021-L3053)。其中“以父 JS URL 为 base”是正确的通用原则。

Rotor Goddess 的 `extract_from_script(text, base)` 已能用传入 base 解析相对字符串；问题在于结果没有进入专门的子 JS 队列。另一方面，`normalize_fragment()` 会把不带 `/` 的相对片段强制变成根路径，[discovery.py L131-L148](../rotor_goddess/discovery.py#L131)，这会丢失“相对页面还是相对父 JS”的语义。应在规范化前保留 `raw reference + source URL + resolution mode`。

### 4. Webpack/Vite chunk

SnowEyes Git 版用一个正则识别旧式 `base + chunkId + '.' + hash + '.js'` 结构并拼 URL，见 [content.js L285-L311](https://github.com/SickleSec/SnowEyes/blob/51ecf7616ee286cd9cafbf78a1ee7daf34f28fdf/content/content.js#L285-L311)。SnowEyesPlus 扩充为 name map、hash map、后缀和 `__vitePreload/modulepreload` 线索，见 [content.js L2917-L3008](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L2917-L3008)。

这部分只能视为样本适配器，不是通用 Webpack 解析器：

- 只取一次 `chunk.match(dynamicChunkPattern)`，并用全局 `isUseWebpack` 阻止后续同类解析。
- 对变量名、引号、对象映射和字符集都有固定假设。
- URL 依赖猜出的 base/name/hash，没有求值真实 publicPath；CDN、运行时 public path、数组映射、现代 Webpack/Vite/Rollup 可能漏报或错拼。
- `maxDepth = 3` 在两个项目中都没有形成真实递归深度限制；主要护栏只是 URL 去重和并发。

因此不应复制该大正则。合理做法是把构建器发现拆成多个独立策略，每个候选都保留来源与置信度，并用未知构建样本做盲测：HTML `modulepreload`、静态 `import()` 字符串、Webpack chunk filename/publicPath、Vite preload/manifest、通用引号内 `.js/.mjs` 分别处理；任何策略失败都不能关闭其他策略。

### 5. 页面路由与 API 正则

SnowEyesPlus 的静态页面路由规则覆盖 `router.push/replace`、history、location hash、route object、window.open/location.assign，并对协议、模板插值、静态扩展和空白做过滤，见 [content.js L354-L363](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L354-L363) 和 [L2528-L2563](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L2528-L2563)。这些“调用位置 + 规范化过滤”可以补到 Rotor Goddess 的 route 证据规则中。

但 SnowEyes/SnowEyesPlus 的 API 发现核心仍是“引号中的 path-like 字符串”正则，[SnowEyes scanner.config.js L4-L13](https://github.com/SickleSec/SnowEyes/blob/51ecf7616ee286cd9cafbf78a1ee7daf34f28fdf/content/config/scanner.config.js#L4-L13) 与 [SnowEyesPlus content.js L43-L53](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L43-L53)。它不知道 axios/fetch/XHR 调用语义、HTTP method、`axios.create({baseURL})`、变量关联或自定义 request wrapper。当前 Rotor Goddess 的 `FRAGMENT_RULES` 在这些方面反而更好，[discovery.py L59-L123](../rotor_goddess/discovery.py#L59)。应借鉴 SnowEyes 的素材采集面，不应把其 API 正则替换进来。

### 6. Vue Router 运行时读取

SnowEyesPlus 会在页面主世界寻找 Vue 2/3 实例并调用 `getRoutes()` 或读取 `options.routes`，再把运行时路由合并到独立结果集，[content.js L2620-L2692](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/content.js#L2620-L2692)。这是有价值的方向：框架已经解析出的路由比压缩文本正则更真实。

但是其注入脚本会修改目标：将 route meta 中含 `auth` 的字段改为 `false`，并清空 Vue Router `beforeHooks`，见 [snow_x25.js](https://github.com/fengchenzxc/SnowEyesPlus/blob/e69fc5d8f4a1d7b61e746e77e57f196aaacd7156/snow_x25.js)。这会改变页面行为、污染证据，不能移植。Rotor Goddess 若增加运行时路由读取，只能只读调用 `getRoutes()`/读取 route config，不能改 meta、守卫或导航状态。

## 与 Rotor Goddess 的差距

| 能力 | Rotor Goddess 当前 | SnowEyes 系列 | 判断 |
|---|---|---|---|
| HTML 首层 JS | 已支持 | 已支持 | 保留现有实现 |
| 子 JS 递归 | 依赖普通爬虫配置和 depth，非独立队列 | 独立递归队列 | 高优先级移植思想 |
| 浏览器实际加载 JS | 动态模式只记 URL | webRequest 入 JS 队列 | 高优先级闭环 |
| 动态 DOM 新增 script | 未处理 | MutationObserver + 延迟补扫 | 动态模式高价值 |
| iframe/frame | 静态 iframe 可作为普通链接；无证据隔离 | Plus 按 frame 采集 | 借鉴来源边界 |
| Source Map | 已解析 `sourcesContent` | 两者未解析 | Rotor Goddess 已领先，继续接入 JS 队列 |
| baseURL/fetch/XHR 语义 | 已有初步规则 | 未实现 | 不采用 SnowEyes API 正则 |
| 路由规范化 | 相对片段会根路径化 | 保留相对值并用页面 base 解析 | 修正 Rotor Goddess |
| Webpack chunk | 未实现 | 特定形态正则 | 分策略实现，不复制 |
| Vue 运行时路由 | 未实现 | 已实现但会修改目标 | 只借鉴只读提取思想 |
| 请求/数量边界 | 页面、候选、响应大小有边界 | JS 队列无总量/真实深度上限 | 新 JS 队列必须有界 |

## 建议实施优先级

### P0：建立有界 JS 资产队列

新增内部 `JsAsset`/任务结构，不改变 HTML/JSON 两种输出格式：

```text
url, source_url, source_page, source_frame,
discovery_kind(html|nested|network|dom|sourcemap|chunk), depth
```

种子来自 HTML `script[src]`、`modulepreload/preload as=script`。每个已抓取 JS 先做现有 endpoint/route/source-map 分析，再保守提取 `.js/.mjs` 子资源并按父 JS URL 解析，最后入队。必须设置最大 JS 数、最大递归深度、单文件字节、并发和同源/允许资产域边界。去重应基于规范 URL，并只移除明确的 cache-buster，不按文件名去重。

### P0：让动态采集进入发现闭环

Playwright 捕获的请求应立即分类：真实 script 请求进入 JS 队列；真实 document/frame URL 进入页面候选；真实 fetch/XHR URL 作为高置信 `observed endpoint` 进入现有验证/回扫。这里的目的不是增加日志，而是把目标页面已经真实加载的 URL 变成扫描素材。

同时监听新 page/frame 和 DOM 中新增 script/link。每个候选保留 `source_page/source_frame`，防止不同 frame 的 baseURL、route、endpoint 被交叉组合。

### P1：修正相对路径语义

将当前 `normalize_fragment()` 拆成“解析引用”和“生成候选”两步。保留根相对、页面相对、父 JS 相对、完整 URL、hash route 的区别。`baseURL + endpoint` 只在同一来源脚本或明确关联的 client 实例内组合；不能因为两个字符串出现在同站点就拼接。

### P1：构建器适配器，而非一个 Webpack 正则

先准备未知样本矩阵，再逐个实现小策略：Webpack 4/5、Vite、Rollup、React static/js、动态 import、modulepreload。输出应是带证据的“子 JS 候选”，HTTP 成功且内容像 JS 后才进入深扫。不要为用户报告过的某条 chunk 路径增加固定答案。

### P2：只读框架运行时路由

在 `--dynamic` 下优先读取 Vue Router 的 `getRoutes()`；以后再按样本增加 React/Angular 适配。实现必须只读，不清空守卫、不修改 route meta、不主动导航。静态正则仍作为回退，并记录来源脚本。

### P2：误报控制

- 第三方库文件名规则只降权，不硬跳过；业务 bundle 可能恰好叫 `vue.js`、`axios.js`。
- 异域 JS 默认不递归，但允许配置资产域；常见站点会从自己的 CDN/静态子域加载业务 bundle。
- 宽泛字符串路径只能作为低置信 generic evidence；只有调用语义、浏览器真实请求、运行时路由或 HTTP 验证才能升高置信度。
- 继续保留 Rotor Goddess 已有的同来源组合限制和 HTTP 404 基线验证。

## 明确不应照搬

1. 不复制 SnowEyes/SnowEyesPlus 的单个 Webpack 大正则作为“支持 Webpack”。
2. 不复制全局目录树的首段匹配纠偏；同名目录会跨分支错拼。
3. 不把任意引号内 `/path` 当成已发现 API。
4. 不按文件名硬跳过第三方库，也不按文件名判定同一 JS。
5. 不采用无总量、无真实深度上限的递归队列。
6. 不清空 Vue Router 守卫，不修改 `meta.auth`，不通过改变目标页面来获得路由。
7. 不把同一 JS 文件里出现的所有 route/baseURL/endpoint 无条件笛卡尔积组合；同文件来源只是最低关联条件，不等于属于同一个 client 或路由树。

## 最终建议

下一轮实现应先做 P0：独立、有界、带来源的 JS 资产队列，并把 Playwright 真实 script/fetch/XHR/frame 结果送回现有提取和验证流程。它能直接扩大未知站点的有效 JS 与真实 URL 输入面，而且不依赖预置目标答案。

在此基础上再做相对路径语义和构建器适配器。`baseURL + endpoint` 的深化仍应由 Rotor Goddess 自己建立“client 实例关联”，因为 SnowEyes 两个项目没有可直接复用的实现。
