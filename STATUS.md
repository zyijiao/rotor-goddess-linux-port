# STATUS — 待办与状态总表

> **这是本仓库唯一的「还没做完什么」入口。**
> 其它文档只描述「是什么」和「为什么」，不再各自维护待办清单。
>
> 更新时机：每次发版前（配合 `CHANGELOG.md`），或某条状态发生变化时。
> 最后核对：2026-10-21（v1.3.2：真实站点复测暴露的 5 个缺陷 + 3 个次生缺陷全部修复；逐条对 `rotor_goddess/*.py` 核验）

**图例**：`❌ 未实现` ｜ `🟡 部分` ｜ `✅ 已实现` ｜ `❓ 待核` ｜ `🚫 明确不做`

---

## 一、未完成（按优先级）

**当前没有 P1 / P2 代码待办。** v1.3.4 已修掉第三个站点复测暴露的全部缺陷（见第二节 二 A），
v1.3.3 修掉第二个站点的全部缺陷（见第二节 二 B），v1.3.2 修掉第一个站点（见第二节 二 C）。
剩下的是「真实环境复核」这类动作，不是代码缺陷，见第四节。

---

## 二 A02、v1.3.8（进行中）

| 缺陷 | 现象 | 修复 | 状态 |
|---|---|---|---|---|
| **RG-BUG-022** | `external_evidence`（外域/内网主机证据）49 条里 **19 条是结构性噪声**：XML 命名空间（`www.w3.org/1998/Math/MathML`）、库文档链（`reactjs.org/docs/error-decoder.html`、`fb.me/use-check-prop-types`、`momentjs.com/guides/`）、JS 代码碎片漏进 URL（`…/v${g}/npm-monitoring`,`!0),e.send()…`）、正则误匹配（`http://a/`、`http://a/c d?a=1`、`https://a@b/`）。真主机（`usercenter-server.*` + 28 个微前端子应用入口）被埋在 39% 噪声里 | 新增 `extractors.is_informative_external_host()`：无点主机（非 localhost）、含空白、含 `` ` `` `{}` `()` `<>` `,` `;` `'` `"`、规范域（w3.org/xmlsoap.org/oasis-open.org/ietf.org/schema.org…）、库文档域（reactjs.org/momentjs.com/fb.me/single-spa.js.org/npmjs.com…）一律剔除；内网 IP / localhost / 真实业务域保留。这些是**通用库知识**不是站点信息，放常量不违反"不硬编码站点" | ✅ |

**实测**（target-4）：`external_evidence` **49 → 30**，19 条剔除项全部可举证；接口数 8、壳页保留 60 **均未变**，证明只清表未动发现逻辑。

**364 用例：363 passed, 1 skipped。**

**发现方式**：评估 RG-TODO-001 的收益时先查数据质量 —— 结论是**原方案无效但挖出了这个前置缺陷**（详见下方 TODO 表）。

---

## 二 A01、v1.3.7（修复 v1.3.6 自己引入的回归）

> 来源：**v1.3.6 发布后的三站回归复测**（target-2 / target-1 / target-4）。
> 这是本工具第一次出现"修缺陷的动作本身制造缺陷"，教训记在 CHANGELOG 正文里。

| 缺陷 | 现象 | 修复 | 状态 |
|---|---|---|---|---|
| **RG-BUG-021** | 壳页剔除会销毁真实接口：target-4（SPA）接口数 97 → 8，丢的全是 `/auth/login`、`/dictionary/listByCodes`、`/api/v1/policy` 这类真接口 | 剔除改为**分离**：`Scanner._split_catch_all_endpoints()` 返回 `(kept, dropped)`，壳页路径移入 `report.endpoints_catch_all`，不计入接口数但**一条不丢**；HTML 报告新增「壳页路径 N」卡片与章节；测试断言 `kept + catch_all == 原清单` | ✅ |

**三站对账（业务接口零丢失）**：

| 站点 | 基线 | 现在 | 差额去向 |
|---|---|---|---|---|
| target-4 | 97 | 8 接口 + 60 壳页保留 | 28 条跨域主机（→ `external_evidence`）+ 1 条 `app.ts` 源码 |
| target-1 | 99 | 58 | 41 条全是 select2 插件选项名 `/js/global_assets/…` 与 `/`、`/css`、`/js` |
| target-5 | — | 349 接口 + 97 壳页保留 | 无损失，349/349 带 `/api` 前缀 |

**target-2.example:8088 根路径返回 404**，属站点侧变化，非本工具缺陷。

**346 用例：345 passed, 1 skipped。**

---

## 二 A0、v1.3.6（RG-BUG-017 / 018 / 019 / 020 + RG-COMPOSE-005，第五个站点）

> 来源：`target-5.example`（Vue CLI + SPA catch-all + 7.2MB vendor bundle）

| 缺陷 | 现象 | 修复 | 状态 |
|---|---|---|---|---|
| **RG-BUG-017** | 1101 个接口里 529 个 `.vue` + 66 个 `.ts` —— sourcemap 的 `sourcesContent` 被当 JS 扫，源码相对路径被解析成接口 | `NOISE_EXT` 补源码后缀；**消除 `NOISE_EXT`/`NOISE_PREFIX` 的三处重复定义**（收敛到 `extractors.py`）；`PATH_RE` 分支改用统一常量 | ✅ |
| **RG-BUG-018** | 探针已判 116 个候选为 `matches not-found baseline`，但 `report.endpoints` 一个没少（提取清单未回写探针结论），报告"接口数"与"壳页/有效数"自相矛盾 | 剔除有探针实证的兜底页；401/403/405/未探测一律保留。⚠️ 删除语义在 v1.3.7 被 RG-BUG-021 改为分离 | ✅ |
| **RG-COMPOSE-005** | 报告里是 `/sys/user/querySysUser`，真实地址是 `/api/sys/user/querySysUser` —— 点开只得 SPA 首页 | 新增 `extract_env_base_urls()` 识别 DefinePlugin 内联的 env 配置；`detect_env_api_prefix()` 做嵌套前缀收敛；`should_apply_env_prefix()` 守卫；流水线**最后一步**改写 | ✅ |
| **RG-BUG-019** | 40 条 `/js/ar-sa`、`/js/de-at` 等 date-fns 语言码被当成接口 | `NON_API_ROOT_SEGMENTS` 归一级静态目录，`Scanner._is_noise_endpoint()` 只比第一段 | ✅ |
| **RG-BUG-020** | 15 条 `/mock/api/*`、`/mock/vxe/*` 与 `mce_host` 被当成接口 | `NON_API_ROOT_SEGMENTS` 纳入 mock 系列；`_is_noise_endpoint()` 增加根路径判定 | ✅ |

**实测**：target-5.example **1101 → 349**（降幅 68%，源码/静态/mock 残留 0 条），
**349/349 全部带 `/api` 前缀**（覆盖率 100%），抽样 14 条复核 0 条 SPA 假路径。

**下一轮待修复（用户指示：除 RG-BUG-022 外均**待进行、考虑中**，不排期）**：

| 编号 | 问题 | 现状 | 影响 | 决定 |
|---|---|---|---|---|
| **RG-TODO-001a** | **微前端入口扇出**（建议做） | target-4 的 bundle 里有一张**扁平列表**：7 个子应用 × 4 套环境 = 28 个入口（`*-claim/common/endo/policy/product/quote/renew-ui.hs.*`），另有 `single-spa.js.org/error` 印证是 single-spa 微前端架构。目前只当"证据"列着，**没有任何一个被当作扫描种子** | 每个子应用是独立前端、有独立的 API 调用。扇出（depth+1、同组织、有界、按预算）才真正增加发现。**前提**：这些主机解析到 10.x 内网，只有内网/代理位才有价值 | **待考虑**（收益大但改动大） |
| **RG-TODO-001b** | 路径 → 主机 映射模型（**不建议做**） | 已核实：bundle 里 28 个入口是扁平列表，**没有 key→host 的关联数据**，这个映射关系在数据里根本不存在 | 硬做只能是启发式猜测（"猜路径属于哪个子应用"），收益不确定且会制造新误报 —— 属于"先射箭再画靶"。等真有带 host 分组的配置结构时再做 | **不做**（数据不支持） |
| **RG-TODO-002** | vendor 误报 | 53 条发现里约 50 条是库代码噪声（`KEY='findIndex'`、`token:"comment"`、`upload_surface: /upload`） | 发现列表信噪比低，人工筛选成本高 | **待考虑**（用户 2026-10-23 点名，优先候选） |
| **RG-TODO-003** | target-2 根路径 404 复测 | `target-2.example:8088` 复测时根路径返回 404，1 页 0 接口 | 判断为站点侧变化（服务端确实回 404），但未二次确认，待下轮复测时顺带确认 | **待考虑**（下轮复测时顺带确认） |

---

## 二 A00、v1.3.6 本轮完成（压缩产物噪声 + 两个正则越界）

> 三条全部由**第四个验证站点**（UmiJS 压缩单文件靶站 `target-4.example`）暴露，
> 在target-2（XFire/GBK/多页）和 target-1（jQuery 多页）上一条都看不出来。

- **RG-BUG-016**（最严重）：压缩 JS 产出整片假接口 —— 172 条里 **153 条是垃圾**
  （模块名碎片 `/0q/z` `/GqU` `/b8u`、CSS 数值 `/3.6px/2px`、日期格式 `/MM/DD/YYYY`）。
  三个漏点叠加：`extract_wrapper_calls` 把 webpack 的 `n("4/ic")` 当接口调用、
  `PATH_RE` 循环零形态校验、`ROOT_REL_RE` 过宽。
  修法：新增 `_looks_like_path_shape()` 统一判定，三处调用点全部接入。
  **反面教训**：第一版按"含大写就丢"写，直接杀掉 target-1 15 个真实模块根
  （`/Seepln-User/` `/Glp/` `/Starbucks/`…），改成"整段全是噪声特征才丢"才正确。
- **RG-BUG-014**：`internal_ip` 用 `\d{1,3}` 放过 `10.26.424.298`（424/298 越界）。
  改用合法八位组；修正过程中自己把 `10.` 分支写成两段导致 `10.28.1.165` 漏报，已补第四段。
- **RG-BUG-015**：`hardcoded_crypto_key` 把三元冒号 `r.key:"values"` 当 high 密钥。
  新增成员访问判定，`=` 的成员赋值仍上报。

**验证**：hs 172→97 接口（5→3 发现，两条误报消失）/ target-1 99→97（丢的 2 条是站点根与静态目录）/
target-2 99→97（丢的是等价形式）。真接口零丢失。**311 用例：310 passed, 1 skipped。**

## 二 A0、v1.3.5 本轮完成（SOAP/WSDL 整片协议面漏扫）

### RG-SOAP-001 ✅ 工具不做 SOAP 发现，漏掉 9 个未授权服务 / 约 100 个方法

- **现象**：只探 `.do`/`.jsp`/`.action` 后缀，`/services/*?wsdl` 从未被请求。
  实测站点上有 9 个 XFire 服务全部未授权，WSDL 直出方法清单。
- **修复**：新增 `rotor_goddess/soap.py` + `scanner._probe_soap()`。
  14 条厂商默认根路径 → 抽服务名 → 拉 `?wsdl` → 解析 operation/参数 →
  按方法名语义分 5 类打标（`sql_execution` critical / `data_write`·`token_disclosure` high /
  `credential_oracle` medium / `data_read` low）。
- **坑**：XFire 列表页是 **404 状态码 + 正常正文**，按状态码丢包会全军覆没。
- **验证**：接口 90→99，发现 7→36（1 critical + 8 high + 13 medium + 7 low + 7 info）。
- **RG-SOAP-003**（第四个站点验证暴露）：SOAP 发现只对 XFire 一家成立。
  根路径只试域名根（CXF 在 `/app/webservice/`）、列举页只认 `/services/<name>`、
  `parse_wsdl` 只吃 `<xsd:element>`（CXF 无 `<wsdl:types>`，方法在 `<wsdl:portType>`)。
  修法：应用上下文候选 + 直接从列举页抽 `?wsdl` 链接 + portType 兜底 + 语义去重。
  验证站点从 0 接口/0 发现 → 1 接口/2 发现；target-2 9/98/36、target-1 99/17 均无回归。
- **RG-SOAP-002**（同批）：finding 里方法名 `[:12]` 截断 → 119 个方法只写出 79 个，丢 40 个。
  放宽到 60 + 超出时写明「另有 N 个未列出」。
- **测试**：`tests/test_v135_soap.py` 52 例；全套 246 passed / 1 skipped。

## 二 A、v1.3.4 本轮完成（第三个站点复测暴露的 6 个缺陷）

第三个站点是**target-2 e-HR**（Tomcat/Coyote + GBK + ExtJS/jQuery 多页 JSP，ActiveX 客户端）。
这轮最严重的不是漏报，是**过度过滤**：工具把 59 条真实接口当垃圾页扔了。

| 编号 | 缺陷 | 修复位置 | 验证 |
|---|---|---|---|---|
| RG-BUG-014 | 认证墙被当成壳页丢弃（59 条真接口被剔除，含 `GetPasswordServlet`） | `scanner.py` `_probe_candidate` uniform 判定 + `_looks_like_auth_page()`；`models.py` `auth_walled`；`reporting.py` 新增「需认证」列 | 认出的接口 **9 → 39**，30 条单列为需认证；壳页 59 → 29；3 条单测 |
| RG-BUG-010 | 非 UTF-8 站点 JS 全乱码（`请填写新密码` → `ÇëÌîÐ´ÐÂÃÜÂë`） | `scanner.py` `_decode_body()` + `_text_quality()` | GBK/Big5/Shift_JIS/UTF-8 8 形态单测全过 |
| RG-BUG-011 | UI 文案被当高熵密钥（`PLEASE_FILL_NEW_PASSWORD`） | `threats.py` `_secret_assignment_is_real()` | 5 条误报形态 + 4 条真密钥单测 |
| RG-BUG-012 | 回环地址算「内网泄露」 | `threats.py` `internal_ip` 正则去掉 `127.` | 3 条回环 + 3 条真内网单测 |
| RG-BUG-013 | vendor bundle 的 findings 未过滤（ExtJS 的 file input） | `threats.py` `VENDOR_HINT_RE`/`VENDOR_PATH_HINT_RE`/`VENDOR_DROP_KINDS` | findings 11 → 7，误报 5 → 0 |
| RG-BUG-015 | 中间件盲区 + 敏感路径预算饿死 | `discovery.py` `SENSITIVE_PATH_GROUPS`/`interleave_sensitive()`/`sensitive_path_rank()`；`scanner.py` `_context_path_candidates()` | JBoss 整组 7 条全部探测到；8088/8889 生成并探测上下文路径 |
| RG-BUG-016 | 复测中发现的自伤：「需认证」只凭密码框就打标，target-1 的 404 页带登录弹窗 → 136 条 404 被误标 | `scanner.py` `_probe_candidate`：标签只在 uniform 确认后置位 | target-1 需认证 0 条（与事实相符），target-2 29 条 |
| RG-BUG-017 | 302→登录页 的跳转链被 requests 内部吃掉，报告只剩 200 | `ProbeResult.redirect_chain` 取 `response.history`，写进认证墙备注 | 备注显示 `302 http://.../hrlogon.jsp` |

**次生发现**：`standalone_sensitive` 每类预算只有 15，89 条静态路径按字母序探 →
JBoss 那组一条都没探到（与 RG-DISC-006 同类的"分桶饿死"）。改为组间轮转 + 头两组整组优先。

**回归**：target-1 接口 99→99、已验证 9→9、零丢失；findings 21→17，少掉的全是误报。

---

## 二 B、v1.3.3 本轮完成（第二个站点复测暴露的 4 个缺陷）

第二个站点是**传统 jQuery 多页应用**（非 SPA）。结论先说清楚：
v1.3.2 那 5 个修复在这个站点**一个都没被触发**（没有 axios / 拦截器 / webpack chunk），
属于「不适用」，既不是通过也不是失败。但这轮把另一种技术栈的缺陷全暴露了。

| 编号 | 缺陷 | 修复位置 | 验证 |
|---|---|---|---|---|
| RG-BUG-006 | jQuery 站点一条接口都验不了：`type:` 不被当 method；`$.ajax` 的 url 常是表达式；**`\b(?:\$|jQuery)` 的 `\b` 在 `$` 前不存在，所有 `$.xxx` 规则一直是死的** | `discovery.py` 4 条 `FRAGMENT_RULES`（`type` 别名 / url 表达式 / 去 `\b`） | 6 条单测；靶站 POST 已验证 **0 → 1** |
| RG-BUG-007 | 任意 JS 字符串被补 `/` 当路径，184/300 条候选是垃圾（`(string|element)`、`+ result.value });`、`Object`…），真实 API 被挤出预算 | `discovery.py` `normalize_fragment()` + 新增 `PATH_UNSAFE_RE` | 15 条拒绝 + 8 条保留单测；靶站路径证据 1038 → 439 |
| RG-BUG-008 | 跟随重定向到不可达端口时丢掉 3xx 证据（14 条真实目录作废，白烧 102 次重试） | `scanner.py` `_request_get()` 尾部 + 新增 `_request_no_follow()` + `redirect_unreachable` 计数 | 2 条单测；靶站 `redirect_unreachable=14`、重试 102 → 46 |
| RG-BUG-009 | 发现阶段之后才抓的页面，其内联脚本里的接口只进报告、从没被请求过 | `scanner.py` 抽出 `_probe_selected()` + 新增 `_supplement_discovery()` | 3 条单测；靶站补测 6 条、命中 1 条真实 POST 接口 |

**硬指标**：`POST /cas/service/validateWeakPassword` 在 v1.3.2 报告里 `endpoints` 有、
`discovery_candidates` 里 0 条；v1.3.3 自己找到并验证 `200 / 36B`，
与手工 `curl` 的 `{"code":300,"msg":"参数不完整"}` 逐字节一致。

**设计取舍**：`301 → 不可达目标` 记为 `redirect-only`（`accepted=False`），
因为跳转成功不等于目标可用；但 Location 会完整写进报告——本例里它泄露了内网端口 `:1080`。

---
## 二 C、v1.3.2 本轮完成（复测暴露的 5 个缺陷 + 3 个次生缺陷）

来源 `RotorGoddess-output-combined/10.28.0.23/TOOL-DEFECTS-10.28.0.23.md`（站点记录，不在本仓库）：
拿一份已人工分析透的站点当基准，反向验证工具本身。
全部修复都基于**可复用的语法形态**，未硬编码任何站点路径。

| 编号 | 缺陷 | 修复位置 | 验证 |
|---|---|---|---|---|
| RG-BUG-001 | webpack chunk 解析返回 0（压缩器把 `.u` 提升成裸命名函数） | `extractors.py`：`WEBPACK_BARE_FUNCTION_RE` + `_matching_brace()` + `_webpack_expression_candidates()` | 靶站 11/11（原 0/11）；5 形态单测 |
| RG-BUG-002 | client base 取不到（点号链 `c.a.create` / 变量 `baseURL:s`） | `discovery.py` `CLIENT_BASE_RE` + `extractors.py` `resolve_string_binding()` | 3 形态单测 |
| RG-BUG-003 | 拦截器前缀完全未解析 | `extractors.py` `extract_interceptor_prefixes()` + `discovery.py` `_applicable_interceptor_prefixes()` | 靶站还原 `/api/external`（cond `login/`）与 `/api/internal`，归属 client `l` |
| RG-BUG-004 | method 全空（axios 配置对象相邻字面量未覆盖） | `discovery.py` 两条 `FragmentRule` + 去重 | 靶站 POST 已验证 0 → 39 |
| RG-BUG-005 | 组合路径的 404 谎报 "not found" | `models.py` `inconclusive` + `scanner.py` `UNCERTAIN_KINDS` + `reporting.py` 新增列 | 靶站 48 条标为不确定 |
| 次生 ① | 候选截断纯按分数，组合候选被挤出 | `discovery.py` 生成阶段先按 `PROBE_KIND_PRIORITY` 分桶再排序 | 靶站 `exec/HANDLE/A` 由漏 → 命中 |
| 次生 ② | 全局 top-80 导致声明 client base 的 bundle 接口整批落选 | `discovery.py` `composable_endpoints`（按声明文件分桶） | 靶站同 bundle 组合候选 27 → 77 |
| 次生 ③ | 空 body POST 回同一句"参数无效"被当壳页撤销 | `scanner.py` 统一响应检测只对 GET/HEAD 生效 | 靶站壳页误杀 14 → 0 |

复测（同一目标 v1.3.1 → v1.3.2）：接口 93→259、候选已验证 1→40、POST 已验证 0→39、请求 405→440。
`106 passed, 1 skipped`。

## 三、v1.3.1 本轮完成（11 条待办 + 3 条审计项）

| 编号 | 项 | 实现要点 | 验收 |
|---|---|---|---|---|
| RG-COMPOSE-001 | 应用挂载上下文前缀 | `extract_mount_declarations()` 读 publicPath / `__webpack_require__.p` / router base / `createWebHistory`；`app_mount` 证据 → `declared_mount_endpoint`（同 bundle 组合）；`contextual_endpoint` 保留为受控备选 | 根候选与挂载候选同时存在；4 种已知形态由 `test_v131_features` 覆盖 |
| RG-EXTRACT-002 | 封装函数调用的 API | `extract_wrapper_definitions/calls`：只看函数体是否把形参当 URL，不按函数名猜方法；`Api.user + "/list"` → `extract_object_member_paths` | 靶站 `/gateway/wrapped/*`、`/user/list` 由漏报变命中 |
| RG-COMPOSE-003 | 跨域 baseURL 关联 | `external_api_links()` 输出「异域 base + 同 bundle endpoint」证据串，进报告 `external_api_links`，**不请求异域** | 单测覆盖 weixin/dataViewApi 形态 |
| RG-DISC-004 | 重定向基线 | `TooManyRedirects` → no-follow 重取；Location 签名比较；`redirect_loop_baseline` / `baseline_unavailable` / `redirect-only` 三种明确原因 | 单测：同 Location 判 not-found，异 Location 标 redirect-only 且不判有效 |
| RG-NOISE-005 | i18n / AMD 噪声 | `amd_noise_spans()` 跳过 `define/require` 依赖；i18n 来源不产 `route`/`generic` | 单测（select2 模块名、i18n 路由） |
| RG-DISC-006 | direct_endpoint 分档探测 | `PROBE_KIND_PRIORITY` 按证据等级分桶；`PROBE_KIND_FALLBACK_LIMITS` 增加 direct/contextual/declared 配额 | 单测校验桶序与配额 |
| RG-FP-007 | WAF 指纹识别 | `detect_waf()` 覆盖雷池/Cloudflare/阿里云盾/腾讯云/ModSecurity/Imperva/F5/安全狗/360/AWS/宝塔/创宇盾；`blocked_by_waf` 入口状态 + HTML 警示卡 | 端到端：403 + `CF-RAY` → `blocked_by_waf` |
| RG-HTTP-008 | 请求可观测性 | 每次请求 `attempts` 入报告；`request_stats` 五项计数；`_adaptive_workers()` 按 RST 比例降并发 | 端到端：`attempts>=1`、`requests>0`；单测三档并发 |
| RG-JS-002 | 独立 JS 队列 + 运行时路由 | 既有实现 | ✅ **Kali + Playwright(firefox) 实跑通过**：内联 fetch 与运行时脚本体 endpoints 均命中 |
| RG-DISC-003 | SPA fallback 候选污染 | 既有实现（soft-404 + uniform） | 本地回归覆盖；内网多站点可再复核 |
| RG-DISC-004b | 跨 bundle API 前缀重建 | 既有实现（`inferred_api_prefix`） | 本地回归覆盖；内网多站点可再复核 |
| RG-EXTRACT-003 | 变体生成边界 | `.zip/.tar.gz` 只对可打包产物；`.min/.map` 只对 `.js/.css` | 单测：`robots.txt.zip` 不再生成 |
| RG-DISC-009 | 探测拒绝原因留空 | 404/5xx/无状态码/重定向分别写原因 | 端到端：拒绝候选 `error` 非空 |
| RG-DISC-010 | uniform 壳页未剔出 endpoints | 命中 uniform 后 `accepted=False`，不进 endpoints 与回扫 | 单测：3 条同响应体全部 `accepted=False` |
| RG-DISC-011 | 挂载候选抢预算 | `contextual_endpoint` 420/405 → 350/345，低于 `linked_api` (360)，探测顺序排到 direct 之后 | 单测：contextual.score < linked.score |
| RG-HTTP-009 | `_uniform_seen` 跨线程无锁 | `threading.Lock()` 保护 | 代码核验 |
| RG-QA-001 | pytest 静默跑旧副本 | `pyproject.toml` 加 `pythonpath = ["."]` | 本轮实测：新测试导入失败暴露该问题 |
| RG-HTTP-010 | 非 GET 接口被代发 | 候选新增 `method`；POST/PUT/DELETE 默认只记证据，`_discover` 与 `_probe_candidate` 双重拦截；**v1.3.2 起 `--probe-post` 可显式开启空 body 单次 POST 探测**（默认仍关闭） | 端到端：请求日志中无 `/api/remove`；开 `--probe-post` 后靶站 39 个 POST 接口验证成功 |
| RG-HTTP-011 | 403/401/405/429 被当确认 | 分别写 `access denied` / `method not allowed` / `rate limited`，全部 `accepted=False` | 单测四种状态码 |
| RG-NOISE-006 | vendor bundle 垃圾串进接口清单 | 证据驱动过滤：vendor chunk + 置信度≤60 + 未验证 + 非 API 形态 → 不列入 endpoints（证据保留） | 内网靶站 227→92；单测 |
| RG-DISC-013 | 排队候选冒充已验证 | 只接受抓取成功（<400）且 GET/HEAD 的页面；POST/未抓取记 `already queued (not verified)` | 端到端：404 链接不再被判有效 |
| RG-EXTRACT-004 | webpack chunk 解析失效 | 重写 `_webpack_chunk_filenames()`：模板化还原，支持压缩写法、任意形参、`\|\|` 回退、两种 map 顺序 | 单测 4 形态；旧实现压缩后 URL 全错 |

### 另外修复的编码事故（审计发现，非文档遗留）

| 项 | 位置 |
|---|---|
| 错误信息 GBK 乱码 | `scanner.py` 动态扫描依赖提示 |
| 测试 settings key 含私有区字符 | `tests/test_core.py`（「禁止扫描」「重复页面过滤」） |
| 测试硬编码绝对路径 | `tests/test_post11_features.py` |
| 默认 UA 版本漂移 | `config.py`（写死 `1.2.6.post3`） |

---

## 四、历史已完成（索引，详情见 `CHANGELOG.md`）

| 问题 | 修复版本 | 关键实现 |
|---|---|---|
| 种子 URL 瞬时 RST 导致扫描归零 | post3+ | GET 最多 2 次重试 + 指数退避 |
| 懒加载 JS / 运行时路由未进闭环 | post3+ | `max_scripts` / `script_depth` 独立队列 |
| SPA fallback 污染候选 | post5 | soft-404 基线 + `endpoint_evidence` |
| 变量拼接前缀丢失 | post10 | `extract_concat_paths` / `extract_root_relative` |
| 入口 403 输出无解释空报告 | post11 | `entry_status` |
| Monaco / CSS / vendor secret 误报 | post11 | `_source_aware_severity` |
| 外域与内网主机被误扫描 | post11 | `external_evidence`（只标注） |
| 私钥 JSEncrypt 误报 | 已有 | `_is_valid_private_key_payload()` |
| findings 缺定位字段 | 已有 | `source_url` + `position` |
| `hardcoded_crypto_key` Vue 表格列误报 | post12 | `_is_object_property_context()`（456→5） |
| 壳页统一响应验证失真 | post12 | `uniform` + `_matches_not_found`（87→13） |
| `sql_error` 命中 vendor | post12 | 降级为 info |

---

## 五、发版后需真实环境复核（动作，不是代码待办）

| 项 | 怎么做 |
|---|---|
| 内网授权点 before/after | 同一参数跑 v1.3.0（`/tmp/rg-baseline` 或 tag `v1.3.0`）与 v1.3.1，对比 `endpoints` / `verified` / `uniform` / `findings` |
| 已知漏报形态 | `/common/unlockUserCode` → 挂载前缀；dataView 的 `l("api")` 封装；target-1 的 `Api.X + "path"` |
| WAF 站点 | 雷池（`target-10.example` 形态）确认 `blocked_by_waf` 而不是空报告 |
| 重定向站点 | 确认 `redirect_loop_baseline` / `redirect-only` 出现在候选 `error` 里 |

---

## 六、明确不做（避免以后被重复当 bug 提）

| 做法 | 决定 | 理由 |
|---|---|---|
| 从函数名推断 HTTP method（`save*`→POST） | 🚫 | 会降低报告可信度；只从显式语法提取，未解析的保持空 |
| 默认代发 POST 探测接口 | 🚫 | 非幂等请求可能改数据；只能由使用者显式 `--probe-post` 开启，且限于空 body / 单次 / 不落盘响应体 |
| 自动探测 JS 中出现的外域 / 内网 IP | 🚫 | 扫描范围只能是命令行指定的唯一目标 |
| 清空 Vue Router 守卫 / 改 `meta.auth` | 🚫 | 改变目标行为即污染证据；只能只读调用 `getRoutes()` |
| 用全局关键词黑名单压 finding | 🚫 | 会漏掉真实的 first-party secret；必须来源感知降级 |
| 把未探测候选标记为已验证 | 🚫 | 违背证据原则 |
| 为某个站点硬编码路径 | 🚫 | 规则必须基于可复用的证据关系 |
| 用单个 Webpack 大正则冒充"支持 Webpack" | 🚫 | 应拆分多策略，各自带置信度 |
| 把 WAF 拦截页当作"目标无内容" | 🚫 | 必须有指纹与独立状态（v1.3.1 已实现） |
| 仅凭 3xx 判定接口有效 | 🚫 | 重定向只记录证据，不升级为 verified |

---

## 七、维护规则

1. **只有本文件维护待办**。其它文档出现「待处理 / 待办 / TODO」应改为指向本文件。
2. 状态变化时**改这一格**，不要新开文档。
3. 每次发版：`CHANGELOG.md` 加一条 + 本表对应项从「未完成」移到「已完成」。
4. 新增问题请给编号（`RG-<模块>-<序号>`），便于 commit message 引用。
5. 优先级定义：
   - `P1` — 影响真实召回率或报告正确性，下一版必做
   - `P2` — 影响体验或预算效率，可排期
   - `P3` — 需真实环境/多站点验收，阻塞在外部条件
