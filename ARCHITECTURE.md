# ARCHITECTURE — 架构与设计约束

> 面向维护者。描述**工具是什么、怎么组织、什么不能做**。
> 「还欠什么」见 [`STATUS.md`](STATUS.md)；「每个版本改了什么」见 [`CHANGELOG.md`](CHANGELOG.md)。

当前版本：`1.5.3`。版本流水与 tag 对照见 [`CHANGELOG.md`](CHANGELOG.md)。

---

## 1. 工具定位

面向**指定站点**的前端路由 / API 发现工具。核心输入：

- 页面 HTML
- 页面引用的 JavaScript
- JS 中的路由、接口、请求方法、baseURL、上下文前缀等证据
- 动态浏览阶段捕获的运行时请求
- 对候选 URL 的**有界** HTTP 验证

目标是发现目标站点中更有价值的页面路由、接口 URL 和前端暴露信息。

> 它是**发现 + 验证**工具，不是漏洞扫描器。`--active` 之外的主动探测默认关闭。

---

## 2. 三条不可违背的原则

### 原则 1：扫描范围 = 命令行指定的唯一目标

在 JS / 页面中出现的外域域名、内网 IP、第三方主机：

- **记录**为 `external_evidence` 证据
- **不得**自动请求、探测、爬取或动态扫描

跨域跟进若将来实现，必须同时满足：用户显式开启 + 白名单 + 独立的按主机预算。

**v1.5.1 已实现该闸门（`microfrontend.py` + `--fanout`）**，这是目前唯一的跨主机路径：

| 闸门 | 实现 |
|---|---|
| 用户显式开启 | `Options.fanout`（CLI `--fanout`），**默认 False** |
| 白名单 | `same_org()`：末两级域名必须与目标一致（外部 SSO / 用户中心域一律拒绝） |
| 独立预算 | `--fanout-max-hosts`（主机数）+ `--fanout-max-pages`（每主机页数）+ `--fanout-time-budget`（总秒数），不占 `--max-pages` |

**扇出的执行模型（v1.5.2）**：每台子站起**独立 Scanner**，三个隔离必须保持：

1. **预算隔离** —— 子站用自己的 `fanout_max_pages`，绝不共用 `--max-pages`，
   否则子站会挤掉主目标的页面配额
2. **不递归** —— 子站 `fanout=False`，禁止二级扇出（防连锁跑飞）
3. **画像隔离** —— 子站页面**不并入**主 `pages`，只在 `fanout_results` 留摘要、
   接口/发现/JS 汇总到主报告。混进去会让主目标的画像被子站污染

子站任何异常只记 `errors`，不中断主扫描。

默认关闭时，JS 里的微前端入口**只进 `external_evidence` / `micro_frontends`，零请求**。
被闸门拒掉的每一条都必须写进 `fanout_skipped` 并注明原因（`fanout disabled` /
`different organisation` / `fanout host budget`）——沿用「未探测必须写明原因」原则。

### 原则 2：没请求过的东西不准叫「已验证」

生成候选 ≠ 发现接口。只有以下之一才能提升置信度：

1. 运行时真实捕获（`runtime-confirmed`）
2. HTTP 基线验证通过（`validated-*`）
3. 有明确来源关系的静态提取（`static-extracted`，置信度低于前两者）

未探测的候选必须写明**原因**：预算 / 非幂等方法 / 已发现 / 重复身份 / 基线拒绝。

### 原则 3：规则必须可复用，不许为目标硬编码

任何新规则都要基于可复用的证据关系（如 `client_base + endpoint_stem`），
不能因为「某个站点有这条路径」就把它写进代码。

---

## 3. 处理流程

```text
命令行参数
  -> 目标 URL 规范化
  -> 页面抓取
  -> HTML/JS 资源提取
  -> 静态路由与 API 证据提取
  -> 动态浏览与运行时请求捕获
  -> baseURL / API namespace / 应用上下文推导
  -> 候选 URL 合并、去重、按证据等级分桶
  -> 有界 HTTP 基线验证（含壳页/重定向判定）
  -> 接口、路由、敏感信息、运行时证据归档
  -> JSON / HTML 报告
```

---

## 4. 模块职责

### `discovery.py` — 发现阶段

- 收集静态路径证据
- 合并运行时路由与请求
- 生成候选 endpoint
- 推导页面所在应用的上下文前缀
- 生成原始路径与上下文路径**两份**候选
- 控制候选数量、探测数量与排序
- 对候选 URL 做基线验证
- 探测顺序按 `PROBE_KIND_PRIORITY` 分桶，低值类型独立限额
- 记录 `probed` / `valid` / 证据来源 / 失败原因

关键约束：

- 原始根路径 endpoint **必须保留**（不得被上下文前缀覆盖）
- 应用上下文前缀生成**独立候选**，不做全局改写
- 候选必须带来源和假设信息，不能只存平铺后的 URL
- 未实际请求的候选不能标记为已确认

### `extractors.py` — 证据提取

从 HTML、JS、动态文本中提取：

- 路由配置
- `fetch` / Axios / XHR 等请求
- `axios.create({baseURL})`
- API 前缀与 endpoint
- HTTP 方法（**仅从显式语法**）
- 字符串拼接生成的完整绝对 URL
- 懒加载 chunk 中的接口
- 运行时请求相关的静态片段
- 薄封装调用（`l("api/x")`）与对象成员拼接（`Api.user + "/list"`）
- 显式挂载前缀（`publicPath` / `__webpack_require__.p` / router base）
- AMD 模块名与 i18n 资源噪声排除

绝对 URL 只作为**来源证据**记录。其主机若非用户指定目标，不得改造成当前目标下的扫描候选。

### `scanner.py` — 扫描调度

页面深度、页面/脚本数量限制、静态/动态组合、并发、超时、discovery 预算、结果汇总、报告输出。

v1.3.1 起还负责：探测顺序分桶与限额、请求尝试次数与 `request_stats`、
按连接重置比例自适应降并发、重定向循环 no-follow 重取、WAF 指纹与 `blocked_by_waf`。

`--dynamic` 用 Playwright 采集真实 script / fetch / XHR / frame，回灌到同一发现流程；
Vue Router 运行时路由通过**只读** `getRoutes()` / route config 获取，写入 `runtime_routes`。

### `microfrontend.py` — 微前端入口解析与扇出闸门（v1.5.1）

从 JS 里识别「应用键 → 环境名 → 主机」的配置表（single-spa / qiankun / Module Federation
部署清单常见形态），解析成结构化入口。

关键约束：

- **只认结构，不认域名**：识别依据是「键是通用环境名（local/dev/sit/uat/prd/…）且值是主机形态
  的字符串」，对压缩代码同样有效；不为任何站点硬编码
- 至少 2 个不同主机才算「环境表」（单个偶然命中的 `prd:"//x"` 太弱）
- 外层容器 `{"app-a":{…},"app-b":{…}}` 不得把内层已收录主机重复记成匿名表
- **解析 ≠ 请求**：`extract_entries()` 纯静态，扇出与否由 `select_fanout_hosts()`
  在开关 + 同组织 + 预算三重闸门下决定

### `threats.py` — 前端暴露信息识别

私钥/PEM、token、密钥、凭据等敏感内容，以及第三方库/ vendor / source map 的低价值匹配。

关键规则：

- `JSEncrypt` 的 PEM **拼接代码**不能判为真实私钥
- 只有可解析的连续 PEM 块（base64 严格解码 + DER/OpenSSH 结构校验）才升级为 `private_key / critical`
- 来源感知降级：Monaco / CSS 属性 / vendor 中的通用标记降为 `info` 或 `medium`
- WAF / 防护设备指纹（雷池 SafeLine、Cloudflare、阿里云盾、安全狗等）：拦截页不是「无内容」
- 只发 GET/HEAD：候选携带 `method`，POST/PUT/DELETE 只记证据不代发；401/403/407/405/429 一律不判「已验证」

---

## 5. 路径组合规则

> 原则：**先有证据，再组合**。组合失败不得反推全局改写。

### 5.1 证据类型

| 类型 | 含义 |
|---|---|
| `ui_route` | 运行时/静态路由配置与导航 API |
| `app_prefix` | 作为应用挂载点的根层路径段 |
| `api_namespace` | 仅 API 使用的中段前缀，如 `/api/external` |
| `client_base` | 显式 `axios.create({ baseURL })` 或等价物 |
| `endpoint_stem` | 叶子路径，如 `/login/QUERY/B` |
| `full_path` | 运行时或高置信静态提取得到的完整请求路径 |
| `app_mount` | 显式声明的应用挂载前缀（publicPath / router base / basePath） |
| `sensitive_guess` | 内置兜底字典候选 |

每条证据必须保留：`source_url` / `relation_id` / `position` / `provenance`。

### 5.2 允许的组合

1. `client_base + endpoint_stem`
2. `app_prefix + client_base + endpoint_stem`
3. 可信 `api_namespace` + 后端形态 endpoint
4. 运行时确认的 `full_path` 反推为 `app_prefix` / `api_namespace` / `endpoint_stem`，
   且**只能**在**同 family、同 source bundle** 内泛化到兄弟路径
5. `app_mount`（显式声明）+ `endpoint_stem`：优先于页面前缀启发式，且根候选必须保留

### 5.3 探测优先顺序与分数

探测顺序按**证据等级分桶**（`PROBE_KIND_PRIORITY`），分数只在桶内决定先后：

```
1. runtime_aligned_prefix_chain   (440)
2. linked_api                     (360)
3. app_mounted_api                (320)
4. inferred_api_prefix            (375-390)
5. declared_mount_endpoint        (355)
6. direct_endpoint                (300 + confidence)
7. contextual_endpoint            (350 / 345)
8. sitemap / robots / api_prefix
9. route / generic / component
10. sensitive_guess
11. variant
```

低价值类型另有限额（`PROBE_KIND_FALLBACK_LIMITS`）：`direct_endpoint` 120、
`contextual_endpoint` 40、`declared_mount_endpoint` 40、`route` 25、`generic` 20、
`variant` 20、`sensitive_guess` 15。低价值类型被限额挡住时必须在 `error` 写明 `kind budget`。

### 5.4 family 规则

- family key = endpoint 形态路径的**前两个具体路径段**
- 运行时对齐的前缀链只能在**同 family + 同 bundle** 内泛化
- **一个已确认的 family 不得解锁无关 family**

### 5.5 禁止的组合

- 路由重灾区做笛卡尔积
- 跨 bundle 的「通用前缀 + 通用 endpoint」无关系证据组合
- 从一个 family 学到的前缀链全局套用
- 对非文件形态路径生成 `.bak` / `.zip` 等备份变体
- 种子内容获取失败时仍然探测敏感路径字典

---

## 6. 设计禁令

以下做法**明确不做**（完整版见 [`STATUS.md`](STATUS.md) 第三节）：

| 禁止 | 理由 |
|---|---|
| 为某个测试站点硬编码路径 | 规则必须可复用 |
| 看到一条接口就写死进代码 | 同上 |
| 把所有 endpoint 强行加上页面路径 | 会制造伪 200 与新误报 |
| JS 里出现外域就自动扫描外域 | 违反范围纪律 |
| 用全局敏感词黑名单压制 finding | 会漏真实 first-party secret |
| 把未探测候选标记为有效 | 违背证据原则 |
| 把 302 / 403 / TLS 失败当作接口确认 | 同上 |
| 把 WAF 拦截页当作「目标无内容」 | 会误判为已扫干净，必须单独识别 |
| 让统一响应壳页留在 endpoints 里 | verified 降级不够，必须撤销 accepted |
| 从函数名猜 HTTP method（`save*`→POST） | 降低报告可信度 |
| 清空 Vue Router 守卫 / 改 `meta.auth` | 改变目标行为即污染证据 |
| 用单个 Webpack 大正则冒充「支持 Webpack」 | 应拆分多策略并各带置信度 |
| 为减少日志而隐藏请求错误 | 错误本身是证据 |
| 默认扇出 JS 里发现的微前端主机 | 违反原则 1；必须 `--fanout` 显式开启并过同组织闸门 |
| 在代码/注释/测试里写入真实客户域名、项目代号、内网 IP | 仓库对外发布，这些可反推出客户与内网结构。写**现象与经验**，不写**出处** |
| 把 SPA 回退 HTML 当 JS 计入 `javascript_urls` | 会让 chunk 数虚报（实测 326 vs 真实 124） |

---

## 7. 配置

wheel 内置：

- `rotor_goddess/data/settings.txt`
- `rotor_goddess/data/headers.txt`

可用 `--settings` / `--headers` 指向自定义文件。

---

## 8. 相关文档

| 文档 | 内容 |
|---|---|
| [`README.md`](README.md) | 安装、用法、能力边界 |
| [`STATUS.md`](STATUS.md) | 待办与状态总表（**唯一**入口）、测试站点别名 |
| [`CHANGELOG.md`](CHANGELOG.md) | 版本流水、版本号/tag 规则、反复踩到的坑 |

历史材料（调研、评审线程、旧版交接文档）不再单独保存，需要时从 `git log` 取回
（例：`git show d4344d9:<path>`）。
