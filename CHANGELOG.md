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

## [1.3.8] — 2026-10-23（进行中）

### RG-BUG-022：外域主机证据表被打杂链接淹掉

**发现方式**：评估 RG-TODO-001（跨主机 baseURL 映射）时，先检查现有
`external_evidence` 的数据质量，结果发现 49 条里 15 条是结构性噪声：

```
http://www.w3.org/1998/Math/MathML          ← XML 命名空间
http://fb.me/use-check-prop-types           ← prop-types 的库文档链接
https://reactjs.org/docs/error-decoder.html ← React 报错页
https://m1.openfpcdn.io/fingerprintjs/v${g}/npm-monitoring`,`!0),e.send()}…  ← JS 代码漏进 URL
http://a/ 、http://a/c d?a=1&c=3 、https://a@b/   ← 正则误匹配
```

**为什么是缺陷**：这张表叫「外域/内网主机证据」，用途是让人看出"除了主站还有哪些
主机参与这套系统"。混进 w3.org 和 React 文档链后，真正有价值的
`usercenter-server.*` 和 28 个微前端子应用入口被淹在 34% 的噪声里。

**修复**：新增 `extractors.is_informative_external_host()`，只剔**结构性不可能**
是目标 API 主机的东西，不做主观判断：

| 规则 | 依据 |
|---|---|
| 主机名无点且不是 localhost | 正则残留（`a`、`x`） |
| URL 含空白 | 正则跨词匹配（`/c d?a=1`） |
| URL 含 `` ` `` `{}` `()` `<>` `,` `;` `\` `'` `"` | 模板字符串/代码片段漏进 URL |
| 主机属于规范域（w3.org / xmlsoap.org / oasis-open.org / ietf.org / schema.org…） | XML 命名空间，不可能是 API 主机 |
| 主机属于库文档域（reactjs.org / momentjs.com / fb.me / single-spa.js.org / npmjs.com…） | 库的文档链接 |

内网 IP、`localhost`、真实业务域一律保留。这些域名是**通用库知识**而非站点信息，
放进常量不违反"不硬编码站点"的约束。

**实测**（target-4）：`external_evidence` **49 → 30**，剔掉的 19 条全部可举证为噪声；
剩下 28 条微前端子应用入口 + `usercenter-server.*` + Office 预览服务。
接口数与壳页保留数不变（8 / 60），说明只是清表，没动发现逻辑。

**364 用例：363 passed, 1 skipped。**

### 下一版待办（用户指示：以下均**待进行、考虑中**，不排期）

| 编号 | 事项 | 决定 |
|---|---|---|
| RG-TODO-001a | 微前端入口扇出（28 个子应用入口当扫描种子） | 待考虑 —— 收益大但改动大，且需内网位 |
| RG-TODO-001b | 路径 → 主机 映射模型 | 不做 —— 数据里无 key→host 关联，只能靠猜 |
| RG-TODO-002 | vendor 误报（53 条发现里约 50 条是库代码噪声） | 待考虑 —— 用户点名，优先候选 |
| RG-TODO-003 | target-2 根路径 404 待二次确认 | 待考虑 —— 下轮复测顺带确认 |

---

## [1.3.7] — 2026-10-23

> 本版本只修复 1 条缺陷，但性质特殊：**它是 v1.3.6 自己引入的回归**。
> v1.3.6 发布后按惯例做三站回归复测（target-2 / target-1 / target-4），
> target-4 的接口数从 97 掉到 8 —— 修复缺陷的动作本身把真接口删掉了。
> 教训：**"过滤"必须实现成"分离+标注"，不能实现成"删除"**。

### RG-BUG-021：壳页剔除会销毁真实接口（回归，target-4 97 → 8）

**站点**：target-4.example（UmiJS/React SPA，多主机部署）

**现象**：v1.3.6 复测 target-4 时接口数从 **97 掉到 8**，丢掉的包括
`/auth/login`、`/auth/resetPwd`、`/auth/getSmsCode`、`/dictionary/listByCodes`、
`/urp/user/getCurrentPermissionScope`、`/api/v1/policy`、`/api/v1/quote`…
全是真实的前端接口。

**根因**：这是 RG-BUG-018 引入的**破坏性删除**造成的。target-4 是 SPA，
任何不存在的路径都返回同一个 `index.html`，于是探针如实判成：

```
/api/v1/policy      → uniform（5 个路径返回相同响应体，壳页/fallback）
/auth/login         → matches not-found baseline
/dictionary/listByCodes → matches not-found baseline
```

探针的**判断没错** —— 这些路径在 `target-4.example` 这个主机上确实不存在。
但它们真正的后端在另外 28 个 `app-*.multi-host.example`
主机上。RG-BUG-018 把"本主机没有"直接当成"不是接口"然后删除，
**信息被销毁了，这不是降噪**。

**修复**：把剔除改成**分离**——
- `report.endpoints` 仍只算通过验证的路径（接口数不虚高）
- 壳页路径移入新的 `report.endpoints_catch_all`，**一条都不丢**
- HTML 报告新增「壳页路径 N」卡片和独立章节，注明"可能挂在其他主机上的真实接口，
  请结合外部主机证据人工确认"

**校验方式（关键）**：断言 `kept + catch_all == 原清单`，测试里写死这条不变式，
防止以后再把"过滤"实现成"删除"。

**三站复测对账（业务接口零丢失）**：

| 站点 | 基线 | 现在 | 差额去向 |
|---|---|---|---|
| target-4 | 97 | 8 接口 + 60 壳页保留 | 28 条跨域主机（已归 `external_evidence`）+ 1 条 `app.ts` 源码 |
| target-1 | 99 | 58 | 41 条全是 select2 插件选项名 `/js/global_assets/…` 与 `/`、`/css`、`/js` |
| target-5 | — | 349 接口 + 97 壳页保留 | 无损失，349/349 带 `/api` 前缀 |

### 遗留到下一版（v1.3.8 候选）

- **RG-TODO-001 跨主机 baseURL 映射**：多主机 SPA 的接口归属。target-4 那 60 条壳页路径的
  真实宿主主机目前只能列在 `external_evidence`，**没有建立「路径 → 主机」的对应关系**。
  需要按 `VUE_APP_*_BASE_URL` / `axios.create` 的 host 分组，把每条路径挂到具体主机下。
  **改动面大于本版，单独排期。**
- **RG-TODO-002 vendor 误报**：53 条发现里约 50 条是库代码噪声（`KEY='findIndex'`、`token:"comment"`）。
- **RG-TODO-003 target-2 根路径 404 待二次确认**（初判为站点侧变化）。

---

## [1.3.6] — 2026-10-22

> 本版本累计修复 8 条缺陷，来自**四个验证站点**：
> target-2（多页 jQuery）、target-1（Vue2）、target-4（UmiJS）、**target-5（Vue CLI + SPA catch-all）**。
> 前三条见 RG-BUG-016/014/015；RG-BUG-017/018/019/020 与 RG-COMPOSE-005 来自第五个站点的极端场景。

### RG-BUG-017：sourcemap 源码路径被当成接口（.vue/.ts 占 54%）

**站点**：target-5.example（Vue CLI，215 个 chunk）

**现象**：工具报 1101 个接口，其中 **529 个 `.vue`、66 个 `.ts`**：

```
https://target-5.example/js/App.vue
https://target-5.example/js/account/center/page/Article.vue
https://target-5.example/js/src/api/geo.ts
```

**根因**：`.map` 文件的 `sourcesContent` 会被当作 JS 源码再扫一遍，里面的
`./App.vue`、`src/api/geo.ts` 是**源码文件相对路径**，被解析成绝对 URL 后进入接口清单。

**更深的问题**：`NOISE_EXT` 在 `extractors.py` / `discovery.py` / `scanner.py` **各复制了一份**，
`NOISE_PREFIX` 复制了两份。第一次只改前两处，接口数从 1101 只降到 1098 ——
因为最终清单用的是 `scanner.py` 里那份**没被改到**的副本。

**修复**：
1. `NOISE_EXT` 补源码后缀：`.vue .ts .tsx .jsx .mjs .cjs .scss .sass .less .styl .coffee`
2. **消除重复定义**：`NOISE_EXT` / `NOISE_PREFIX` 统一收敛到 `extractors.py`，
   `discovery.py` / `scanner.py` 改为 import，禁止再复制
3. `PATH_RE` 分支原本只挡图片/字体（自己写死了一个小元组），与其它分支不一致，
   改为统一使用 `NOISE_EXT`

**效果**：1101 → 503（`scanner.py` 生效后），595 条源码路径归零；
`PATH_RE` 统一后进一步降到 397，**源码/静态资源残留 0 条**。

### RG-BUG-018：探针判为兜底页，路径却仍算作接口

**现象**：探针阶段明明把 116 个候选判成 `matches not-found baseline`（SPA catch-all），
但报告的「接口 1101」一个没少。

**根因**：`report.endpoints` 保存的是**提取清单**，探针的拒绝结论只在
`discovery_candidates` 里，**没有回写到 endpoint 清单**。于是"壳页=0、有效=1"的同时，
接口数依然是 1101 —— 两个数字互相矛盾，使用者只会觉得接口数不可信。

**修复**：新增 `Scanner._drop_catch_all_endpoints()`，在最终排序后剔除**有探针实证**的兜底页：
- `uniform` 为真，或
- rejected 且 `error == "matches not-found baseline"`

**保留**：未探测路径、401/403（认证墙）、405（方法不允许）—— 它们是真接口，不能误删。

**效果**：503 → **407**（target-5.example 实测，累计 1101 → 407，降幅 63%）。

### RG-COMPOSE-005：未回填构建期 env API 基址，接口路径全部差一个路径段

**现象**：报告里是 `/sys/user/querySysUser`，真实地址是 `/api/sys/user/querySysUser`。
使用者照着报告点开，拿到的是 SPA 首页（nginx catch-all 返回 index.html），
**看着像"接口不存在"，其实是路径少了一段**。这类偏差比数量虚高更致命 ——
数量虚高只是噪声，路径错误会让人直接放弃一个真实存在的未授权接口。

**根因**：Vue CLI 的 `process.env.VUE_APP_API_BASE_URL` 由 webpack DefinePlugin 在**构建期**
内联成字面量，产物里剩下的是普通对象属性：

```js
Object({NODE_ENV:"production",
        VUE_APP_API_BASE_URL:"https://target-5.example//api",
        VUE_APP_CAS_BASE_URL:"https://target-5.example//api/cas", ...})
```

而工具的 `CLIENT_BASE_RE` 只认 `axios.create({baseURL:...})` 这一种写法，完全匹配不到。

**修复**：
1. 新增 `extract_env_base_urls()`：按**通用命名约定**（`*_BASE_URL` / `*_API_URL` /
   `*_BASE_PATH` / `*_CONTEXT_PATH` …）从大写常量键里取基址，不针对任何站点硬编码
2. 绝对 URL 要求与来源脚本**同源**，跨域基址（如文件服务器 `http://10.28.0.14`）跳过
3. 新增 `detect_env_api_prefix()`：**嵌套前缀收敛** —— `/api`、`/api/cas`、`/api/onlinePreview`
   同时存在时，后两者是前者下的专用通道，只保留最短的 `/api`。
   不做这层收敛，"基址唯一"永远不成立，回填永远不生效（第一版就栽在这里）
4. 新增 `should_apply_env_prefix()` 守卫，逐条挡掉不是接口的路径
5. `Scanner._apply_env_base()` 在**流水线最后一步**改写并去重

**三个必须记住的坑**（都实测翻车过）：
- **不能整份清单套前缀**：`Accept: application/XML/HTML` 会被提取成 `/XML/HTML`，
  UA 串提出 `/Chrome/66`，套完变成 `/api/XML/HTML` —— 满屏不存在的"接口"
- **不能提前到发现阶段改写**：探针是拿未加前缀的路径判兜底页的，路径一变就全部失配，
  RG-BUG-018 的剔除集体失效，接口数从 397 反弹到 623
- **不能让 env 基址参与同 bundle 组合**：它是全局构建常量，混进 `client_bases` 会把
  vendor 包里的路径乱拼，候选池被组合项占满，已探测从 120 掉到 30

**效果**：target-5.example **397 条接口中 357 条（90%）回填为真实地址**，
抽样 16 条复核：**0 条 SPA 假路径**，14 条 401（后端路由存在）、2 条 200 真实 JSON。
`/api/sys/user/querySysUser`、`/api/sys/user/checkOnlyUser`、`/api/sys/getEncryptedString`
三个未授权接口现在都能直接从报告里点开。报告中新增 **「API 基址 /api」** 卡片。

**遗留**（下一轮）：剩余 40 条无前缀项全是 `/js/ar-sa`…`/js/en-nz` 这类 **i18n 语言码**
（date-fns locale 列表），以及模板自带的 `/mock/api/*`、vendor 误报约 50 条。


### RG-BUG-019：站点根一级静态目录被当成接口（i18n 语言码）

**现象**：接口清单里有 40 条 `https://target-5.example/js/ar-sa`、`/js/de-at`、`/js/en-SG`……

**根因**：这些是 date-fns 的 locale 模块名，被提取器当成业务路径。`NOISE_PREFIX` 只挡了
`/static/`、`/dist/`、`/assets/`、`/public/`、`/build/`，**没有挡站点根的一级目录 `/js/`**。

**修复**：新增 `STATIC_ROOT_SEGMENTS`（收敛在 `extractors.py`，避免重犯 RG-BUG-017 的
"三份副本"错误），`Scanner._is_noise_endpoint()` 只比较路径**第一段** ——
`/js/ar-sa` 被剔除，而 `/api/sys/upload/img` 里的 `img` 不会误杀。

**效果**：397 → **362**（−35），语言码残留 0 条，三个未授权接口仍在。

**注意**：只比第一段是这个改动的关键。若改成"任意段命中即剔除"，
`/api/sys/upload/img`、`/sys/media/list` 这类合法路径会被一起杀掉。

### RG-BUG-020：开发期 mock 路由与站点根被当成接口

**现象**：清单里 15 条 `/mock/api/*`、`/mock/vxe/*`（模板自带的 mock 数据），
外加 `https://mce_host/`（tinymce 的内部标识 `mce_host` 被解析成了主机）。

**根因**：
- `/mock/` 是 webpack devServer / MSW 的约定目录，**构建产物里只是模板残留，线上没有这些路由**，
  但 `NON_API_ROOT_SEGMENTS` 之前只收了静态资源目录，漏了它
- `mce_host` 拼出来的 URL 路径是 `/`，而过滤链里**没人检查"路径为空"**这件最基本的事

**修复**：`NON_API_ROOT_SEGMENTS` 纳入 `mock`/`mocks`/`__mocks__`；
`Scanner._is_noise_endpoint()` 增加根路径判定（`path == "/"` 不是接口）——
这一条同时把 `/mce_host/` 和站点根 `/` 一起挡掉了。

**效果**：362 → **349**，`/mock` 与 `mce_host` 残留均为 **0**，
且这是第一次达到 **349/349 全部带 `/api` 前缀**（覆盖率 100%）。
抽样 14 条复核：0 条 SPA 假路径。

> 三条缺陷全部来自**第四个验证站点（UmiJS 压缩单文件靶站）**。
> 在target-2、target-1 上一条都看不出来 —— 又一个"只在一个目标上调通"的例子。

### RG-BUG-016：压缩 JS 产出整片假接口（172 条里 153 条是垃圾）

真实数据：`target-4.example` 的 `umi.js`（1.3MB，无 sourcemap）扫描后报 **172 个接口**，
其中 153 个是假的：

```
/3.6px/2px    /MM/DD/YYYY   /prefetch/preload      ← CSS 数值 / 日期格式 / rel 词
/0q/z  /4O/9  /GqU  /b8u  /xke  /EDT/  /W1b        ← 模块名碎片
/cq/+  /i6+/                                        ← 拼接残渣
```

**三个独立的漏点叠在一起**：

| 漏点 | 说明 |
|---|---|
| `extract_wrapper_calls` | webpack 压缩后 require 函数被重命名成 `n`，恰好命中"薄封装"特征（形参当 URL 用）→ `n("4/ic")` `n("GqU")` 整个模块加载表被当成接口调用 |
| `PATH_RE` 循环 | 只校验长度 ≥2、非图片后缀、无正则特殊字符，任何引号内以 `/` 开头的串都收 |
| `ROOT_REL_RE` | 只要求"引号内带斜杠且字母数字开头"，压缩产物里几乎每条都满足 |

**修法（通用，无站点特征）**：新增 `_looks_like_path_shape()` 统一形态判定 ——

* 剔除 `;jsessionid=xxx`（servlet 会话参数）后再判
* 禁止路径外字符（`+` `=` 等拼接残渣）
* 整段都是 CSS 数值 / 日期格式 / HTML rel 词 → 丢
* 首段以数字开头 → 丢（`0q/z` `4O/9` `5zm` `500`）
* 至少要有一段像目录名：字母开头、≥3 字符、仅含字母数字与 `_-.`

三处调用点全部接入（`PATH_RE` 循环、`extract_wrapper_calls`、`extract_root_relative`），
其中薄封装调用额外要求"带前导斜杠，或至少两段且有一段是正常目录名"。

**关键约束：不能按"含大写就丢"这种粗暴规则判。** 第一版就是这么写的，直接
把 target-1 的 15 个真实模块根全杀了：

```
/Seepln-User/  /SeeplnFoundation/  /Glp/  /Starbucks/  /jobClient/  /DynamicForm/
```

改成"整段全是噪声特征才丢"后，这些全部保住。

**验证**：

| 站点 | 修前 | 修后 | 真接口丢失 |
|---|---|---|---|
| hs（UmiJS 压缩包） | 172 接口 / 5 发现 | **97 / 3** | 0 |
| target-1 | 99 / 17 | 97 / 17 | 0（丢的 2 条是站点根 `/` 与静态目录 `/js`） |
| target-2 | 99 / 36 | 97 / 36 | 0（丢的是等价形式，如 `org_tree.do` 与 `org_tree.do?flag=`） |

**已知残余**：单段 3 字符的模块碎片（`/byt` `/kpp` `/Oqs`）与真实模块根（`/Glp` `/ufh`）
形态完全一致，纯静态无法区分 —— 这类会保留，属于可接受的噪声。

### RG-BUG-014：内网 IP 正则放过越界八位组

`\d{1,3}` 允许 0-999，于是 `10.26.424.298`（末段 424、298 都越界）被当成内网 IP 报 medium。
改用合法八位组 `(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)`，并保留 RG-BUG-012 的 `127.`/`169.254.` 排除。

顺带踩到一个自己挖的坑：`10.` 分支写成两段八位组，导致 `10.28.1.165` 反而不匹配了 ——
已修正为四段，测试里固化了 7 个正例 + 5 个反例。

### RG-BUG-015：三元表达式的冒号被当成对象属性

`hardcoded_crypto_key` 报 high，证据是 `key:"values"`。真实代码是压缩后的迭代器：

```js
"keys"===t ? r.key : "values"===t ? r.value : [r.key,r.value]
//                ^^^^^^^ 成员访问 + 三元冒号，跟加密毫无关系
```

原有降噪只处理"匹配点前是 `{` `[` `,` `:`"的对象字面量位置，漏掉了成员访问这一形态。

**修法**：新增 `_is_member_access_identifier()` —— 分隔符是 `:` 且标识符前是 `.` 时判定为
三元/switch 冒号，跳过。`=` 的成员赋值（`obj.secret="..."`）仍然上报，避免把真密钥吃掉。

## [1.3.5] — 2026-10-21

### RG-SOAP-001：SOAP / WSDL 服务面发现

**缺陷**：工具只认 `.do` / `.jsp` / `.action` 这类 HTTP 后缀，`/services/*?wsdl`
这种 SOAP 端点到目前为止**从来没被请求过**。企业 Java 系统的同步接口几乎不鉴权，
WSDL 直接把方法清单交出去，而方法名本身就是攻击面。

**实测代价**（target-2.example:8888）：漏掉 **9 个未授权 SOAP 服务、约 100 个业务方法**，
其中 `ProcessService.initExecuteSql(sql, ...)` 直接吃 SQL 字符串，
`HrService.createUser/removeUser` 可写库，`HrSoapService.getSysEtoken` 返回令牌。
而工具当次报告只有 7 条 `login_surface`/`info` —— 这整片是空白。

**改了什么**：

* 新增 `rotor_goddess/soap.py`：
  * `SOAP_ROOT_PATHS` —— XFire / Axis / Axis2 / CXF / .NET 的厂商默认根路径（14 条，通用）
  * `looks_like_wsdl()` / `parse_wsdl()` —— 抽 targetNamespace、address、operation 与参数名
  * `classify_operation()` —— 按**方法名语义**归类：`sql_execution`(critical) /
    `data_write`(high) / `token_disclosure`(high) / `credential_oracle`(medium) / `data_read`(low)
  * `service_names_from_listing()` —— 从目录列举页、聚合 WSDL、链接三种形态抽服务名
  * `build_findings()` —— 每服务 1 条 `soap_endpoint_exposed`(medium) + 每类高危聚合 1 条
* `scanner.py` 新增 `_probe_soap()`，挂在 `--discover` 阶段末尾（有界：≤16 根路径 + ≤12 服务）

**关键坑（已写进注释）**：XFire 的服务列表页是以 **HTTP 404 状态码**返回的，
正文才是 `Available Services:` 列表。第一版按状态码丢包，导致 `/services/` 被判死、
一个服务名都拿不到。现在只挡传输层错误，状态码交给内容判定。

**验证**（target-2.example:8888，`--discover`）：

| 指标 | v1.3.4 | v1.3.5 |
|---|---|---|
| 接口数 | 90 | **99**（+9 个 `/services/*`） |
| 发现数 | 7 | **36**（+29 条 SOAP） |
| 请求数 | 267 | 291 |
| 严重度 | 7×info | **1 critical + 8 high + 13 medium + 7 low + 7 info** |

9 个服务全部确认：`HrChangeInfoService` / `HrInfoservice` / `HrService` / `HrSoapService` /
`HrpService` / `HrpServices` / `HrpSynService` / `ProcessService` / `SynToADService`。


### RG-SOAP-003：SOAP 发现只对一家厂商成立（换站全瞎）

**这轮是拿第二个站点（CXF 栈）验证 RG-SOAP-001 时暴露的 —— 典型的"只在一个目标上调通"缺陷。**

真实现象：目标 `/<app>/webservice/` 下有 CXF 服务列表页，`?wsdl` 可读、8 个方法全部未授权。
curl 一行就能看到，工具扫描三遍**全是 0 接口 0 发现**。拆开是三个独立故障叠在一起：

| # | 故障 | 后果 |
|---|---|---|
| 1 | `soap_root_candidates()` 只拼**域名根** | CXF 默认部署在应用上下文下 `/app/webservice/`，一个候选都命中不了 |
| 2 | 列举页只认 `/services/<name>` 形态 | CXF 用 `<span class="porttypename">` + `?wsdl` 链接，抽不出任何服务 |
| 3 | `parse_wsdl()` 只吃 `<xsd:element>` | CXF 的 WSDL **没有 `<wsdl:types>`**，方法只写在 `<wsdl:portType>` 里 → 解析出 0 个方法，整片服务面被判成"不存在" |

**修法（全部通用，无站点特征）**：

* `soap_root_candidates()` —— 域名根 **和** 当前应用上下文下两种形态交替输出；
  `SOAP_ROOT_PATHS` 补 `/webservice/` `/webService/` `/servlet/services/`
* 新增 `wsdl_urls_from_listing()` —— 列举页上只要有 `?wsdl` 链接就直接用，
  **不再靠猜服务名拼路径**（这是跨容器最稳的办法：XFire/Axis/Axis2/CXF/.NET 页面结构完全不同，
  但都会把 WSDL 地址印在页面上）
* `parse_wsdl()` 补 `<wsdl:portType><wsdl:operation name>` 解析，按方法名去重与 types 结果合并
* `_probe_soap()` 内部按「命名空间 + 方法集合」做**语义去重** —— 同一服务会被多条路径命中
  （XFire 列举页给的是 `//services/X`，兜底拼的是 `/services/X`，URL 不同服务同一个），
  不做语义去重会把 9 个服务数成 18 个

**验证（第二个站点，CXF 栈）**：

| 指标 | 修前 | 修后 |
|---|---|---|
| 接口 | 0 | **1**（`/app/webservice/mobileService?wsdl`） |
| 发现 | 0 | **2**（`soap_endpoint_exposed` medium + `soap_data_write` high） |
| 方法 | 0 | **8**（`SaveNewTask` `updateTaskState` … 全部未授权） |

**回归**：

| 站点 | 栈 | 修前 | 修后 | 结论 |
|---|---|---|---|---|
| target-2 | XFire | 9 服务 / 98 接口 / 36 发现 | 9 / 98 / 36 | 一条没丢 |
| target-1 | Spring/网关 | 99 接口 / 17 发现 | 99 / 17 | 无 SOAP 误报 |

> 回归中第一版把target-2数成 18 个服务 —— 那就是上面第 4 条语义去重缺位的表现，被这一轮抓掉了。

**测试**：新增 `TestSoapGeneralisation` 8 例（应用上下文候选、CXF 列举页解析、
portType-only WSDL 解析、types+portType 不重复）。全套 `246 passed, 1 skipped`。


**RG-SOAP-002（同批修的第二个缺陷）**：`soap_endpoint_exposed` 的 evidence 原先
`sorted(operation_names)[:12]` —— 一个 23 方法的服务会静默丢掉 11 个名字。
实测target-2 9 个服务共 **119 个方法，报告里只写出 79 个，40 个名字在报告中完全查不到**，
"照报告做人工测试"必然漏方法。现放宽到 `MAX_OPERATIONS_IN_EVIDENCE = 60`，
超出时明确写「另有 N 个未列出」而不是静默截断；类别聚合列表同样处理。

**测试**：`tests/test_v135_soap.py` 44 个用例（WSDL 解析、方法归类、列表页解析、
候选构造，以及"模块内不得出现站点特征串"的硬约束自检）。全套 `238 passed, 1 skipped`。

**未做（诚实记录）**：只做"发现 + 定性"，**不自动发送危险方法调用**。
`initExecuteSql` / `createUser` 这类方法的实际可利用性需人工确认（凭据门、`conn` 参数等），
写进 finding 的 `detail` 交给人工，避免工具在生产系统上误执行写操作。

## [1.3.4] — 2026-10-21

**第三个站点复测（target-2 e-HR：Tomcat + GBK + ExtJS/JQuery 多页 JSP）。**
这轮抓到的最严重一条不是"漏报"而是"**过度过滤**"——工具把 59 条真实接口当成垃圾页扔了，
其中就包括 `GetPasswordServlet`、`select_user_obj.do` 这类最该看的入口。

复测数据（同一目标 target-2.example:8888，v1.3.3 → v1.3.4）：

| 指标 | v1.3.3 | v1.3.4 |
|---|---:|---:|
| **认出的真实接口** | **9** | **34~39** |
| 其中「存在但需认证」 | 0（全被当壳页丢了） | **30** |
| 被判为壳页 | 59 | 29 |
| findings | 11 | **7** |
| 其中误报 | **5** | **0** |

target-1（第二个站点）回归：接口 99→99、已验证 9→9、**没有丢任何接口**，
findings 21→17，少掉的 4 条全是误报（`Password: 'Change Password'` 这类 UI 文案）。

| 编号 | 缺陷 | 根因 | 修法 |
|---|---|---|---|
| RG-BUG-014 | 认证墙被当成壳页丢弃 | `uniform` 判定只看"多路径同摘要"，把「兜底页」与「未认证返登录页」混为一谈 | 用基线摘要做判别：同摘要＝壳页，不同摘要且是登录页＝`auth_walled`，单列一栏 |
| RG-BUG-010 | 非 UTF-8 站点 JS 全乱码 | 无 charset 时 requests 给 ISO-8859-1，latin-1 能解任意字节 → 直接命中，`gb18030` 从未被试 | 声明优先；无声明时严格 UTF-8 直接采信，否则按"CJK/替换符/控制符/私用区/韩汉混排/假名"打分取胜者 |
| RG-BUG-011 | UI 文案被当高熵密钥 | 正则从 `PASSWORD` 起匹配，把 `PLEASE_FILL_NEW_PASSWORD` 截成 `PASSWORD`；乱码值看着像密钥 | 向左补全完整标识符 + 剔除 UI 词汇 + 右值必须是紧凑 ASCII |
| RG-BUG-012 | 回环地址算「内网泄露」 | 正则里写了 `127\.`，JSDoc 示例 `http://127.0.0.1:8080` 被报 medium | 去掉 `127.`，只保留 10/172.16-31/192.168 |
| RG-BUG-013 | vendor bundle 的 findings 未过滤 | 接口侧有 vendor 过滤，findings 侧没有；ExtJS 本体的 `<input type="file">` 被当业务上传口 | vendor 名单补 ExtJS/Dojo/Select2 等 + 路径特征；`upload_surface`/`login_surface` 在 vendor 里整条丢弃 |
| RG-BUG-015 | 中间件盲区 | 静态清单只有 Tomcat 的 `/manager/html`；Tomcat 根 404 时不做 context-path 探测 | 补 JBoss/WebLogic/WebSphere/Jenkins 等分组；敏感路径**按组轮转 + 组内按严重度排序**探测；入口 404 时从域名标签推上下文路径 |

**隐藏的一条**：`standalone_sensitive` 的每类预算只有 15，89 条静态路径按字母序探，
前面的通用路径（`/.env`、`/actuator/*`）把预算吃光，**JBoss 那组一条都没探到**。
这与 RG-DISC-006 是同一类"分桶饿死"，已用组间轮转 + 头两组整组优先解决。

**复测中又抓到两个自己引入的问题，一并修掉：**

| 编号 | 问题 | 修法 |
|---|---|---|
| RG-BUG-016 | 「需认证」标签只凭响应体里有密码框就打，target-1 的 404 页头部挂着登录弹窗 → 136 条 404 全被标成需认证 | 标签必须由 uniform 判定确认（共享摘要 ≠ 基线摘要）才置位；单条不构成认证墙，只按普通 200 收下 |
| RG-BUG-017 | `requests` 默认跟随跳转，`302 → 登录页` 最终只剩 200，跳转链丢失，报告里看不出墙是 302 拦的 | `ProbeResult` 新增 `redirect_chain`（取 `response.history`），认证墙备注里带上「302 → .../hrlogon.jsp」 |

这两条说明一件事：**认证墙的判据是"与不存在路径的响应做对照"，不是"页面里有没有登录框"。**
target-1 的结果正好反证了这一点（需认证 0 条，与实际相符）。

测试：`193 passed, 1 skipped`（新增 `tests/test_v134_fixes.py` 51 条）。

---

## [1.3.3] — 2026-10-21

**第二个站点复测（传统 jQuery 多页应用）。v1.3.2 的 5 个 SPA 修复在这个站点一个都没被触发
——站点里没有 axios、没有拦截器、没有 webpack chunk，所以那批修复只能算「不适用」。
但这轮把另一种技术栈的缺陷全暴露出来了：jQuery 系的 `$.ajax` 支持**整条链路是死的**。**

复测数据（target-1.example，同一目标 v1.3.2 → v1.3.3）：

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
| `hardcoded_crypto_key` 系统性误报 | `_is_object_property_context()`：匹配位置前导为 `{`/`[`/`,`/`:` 判为对象属性上下文，直接跳过；除非内含 `CryptoJS.enc.Utf8.parse(` | target-5.example **456 → 5**（-99%），接口召回 1397 无损 |
| 统一响应（壳页）验证失真 | `DiscoveryCandidate.uniform`：同 host ≥3 条相同响应体即降级；`_matches_not_found` 按 content_type + 标题 + 长度 ±2% 判同 | target-6.example verified **87 → 13**，`.git/.env/垃圾路径` 全剔除 |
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
