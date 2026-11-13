# CHANGELOG

> **只记两件事：改了什么、验证数字。** 一条缺陷 ≤ 6 行。
> 完整推理与踩坑细节去查 `git log`、对应的 `tests/test_v13*.py`、GitHub Release notes。
> 待办 → [`STATUS.md`](STATUS.md) ｜ 架构与设计禁令 → [`ARCHITECTURE.md`](ARCHITECTURE.md)

## 版本号规则

三段式 `x.y.z`：

```
1.3.0 → 1.3.1 → … → 1.3.10 → 1.4.0 → 1.4.1 → … → 1.4.10 → 1.5.0
```

- `z` 在次版本内递增到 `10` 后进位到新次版本；
  **允许跳段**：本次 1.3.10 → 1.5.0，因为 1.4.x 没有任何改动，硬占号只会制造空版；纯文档整理不占号（`1.3.0` 例外，它是结构重构里程碑）
- 改版本号**必须同时改两处**，否则 `--version` 与 tag 对不上：
  `pyproject.toml` → `version`，`rotor_goddess/__init__.py` → `__version__`（CLI 读后者）
- 历史 PEP 440 风格 `1.2.6.postN`，`post12 < 1.3.0`，升级路径正常

## 版本 / tag / Release 现状

> **tag 和 Release 是两个东西**：`git push --tags` 只推 tag，Releases 页面**不会**变
> （页面读的是 GitHub Release 对象）。发版第 5 步 `gh release create` 漏掉，就会出现
> 「明明推了 tag，打开 Releases 还停在上一版」的现象 —— v1.3.9 发版时就踩过一次。

| 版本 | 代码里的版本号 | git tag | GitHub Release | 说明 |
|---|---|---|---|---|
| 1.2.6.post12 | ✅ | ✅ `e3a8540` | ✅ | 整理前基线快照 |
| 1.3.0 | ✅ | ✅ `3b23e60` | ✅ | 文档重构，功能无变更 |
| 1.3.1 | ❌ 从未提交 | ❌ | ❌ | 只打过 wheel，源码一直留在工作区，内容并入 1.3.2 |
| 1.3.2 | ✅ | ✅ `44cf402` | ✅ | 首个包含 1.3.1 改动的提交 |
| 1.3.3 | ✅ | ✅ `6f56a5d` | ✅ | |
| 1.3.4 / 1.3.5 | ❌ **代码里从未出现** | ❌ | ❌ | 两版的改动与 1.3.6 一起提交（`0b1a57f`，`soap.py` 即此提交新增） |
| 1.3.6 | ✅ | ✅ `47308ca`（补打） | ❌ 无 Release | 有 tag 没发版，wheel 也没留；需要装请用 1.3.9 |
| 1.3.7 | ✅ | ✅ `5d26e3b` | ✅ | |
| 1.3.8 | ✅ | ❌ | ❌ | 外域证据降噪，未单独发版（内容并入 1.3.9） |
| 1.3.9 | ✅ | ✅ `27bab6d` | ✅ | 发现侧信噪比 + wheel 短名 |
| 1.3.10 | ✅ | ❌ | ❌ | 302 黑洞拖死 + `--dynamic` 浏览器兜底（`d28ebff`，已推送但**未打 tag、未发版**） |
| 1.4.x | ❌ 跳过 | ❌ | ❌ | 无改动，不占号（版本规则允许跳段；见下方说明） |
| 1.5.0 | ✅ | ✅ `v1.5.0` | ✅ | 报告可信度五连；wheel `rotor_goddess_linux-1.5.0-py3-none-linux_x86_64.whl` |
| 1.5.1 | ✅ | ✅ `v1.5.1` | ✅ | 微前端入口解析 + SPA 回退分离（tag 在 `release/1.5.1` 分支上，见下方说明） |
| 1.5.2 | ✅ | ✅ `v1.5.2` | ✅ | 扇出真的下场扫；wheel `rotor_goddess_linux-1.5.2-py3-none-linux_x86_64.whl` |
| 1.5.3 | ✅ | ✅ `v1.5.3` | ✅ **Latest** | 纯清理：移除代码/文档中的真实站点标识，行为零变化 |

> 教训 1：CHANGELOG 里写了版本号，代码里却没这个版本号 —— 这样的版本永远打不了 tag，
> 后来的人也无法从 `git log` 定位「这一版到底改了哪些文件」。**版本号必须与 `__init__.py` 同步落地。**
>
> 教训 3：**1.5.1 的 tag 在 `release/1.5.1` 分支上，不在 master**。
> 原因：1.5.1 的代码提交之后紧跟着 1.5.2 的改动，master 上再放 1.5.1 的 wheel 会导致
> 「wheel 版本号 1.5.1 ≠ 该 commit 的 `__version__` 1.5.2」自相矛盾。
> 因此 1.5.1 走独立发布分支，tag 指向「加入 wheel 的那个 commit」，与历史惯例一致。
>
> 教训 2：**tag ≠ Release**。发版是 `commit → tag → push → gh release create`（带 wheel 附件），
> 少最后一步，用户看到的"最新版"就还是上一版。

---

## [1.5.4] — 2026-11-13

> 降噪补丁：修 `hardcoded_crypto_key` 把 **URL 查询参数拼接**误报成「硬编码密钥」。

### 缺陷（RG-BUG-028）

压缩 JS 里到处都是这种写法：

```js
axios({url: "api/xcoa-mobile/v1/iam-law/dictionary?key=" + e, method: "get"})
```

`?key="` 结尾的引号 + `+e` 拼接 + `,method:"` 开头的引号，被规则
`(?:key|iv|secret|salt)\s*[:=]\s*["'][^"']{6,64}["']` 当成一个**引号内的字面量**，
证据记为 `key="+e,method:"`。

根因在降噪判据：`_JS_SYNTAX_IN_VALUE` 只认 `;(){}<>`\`=>if return`，
不含 `+` 和 `,`，所以拼接运算符没被识别成「取值含 JS 语法」。

### 影响（实测数字）

同一份压缩 bundle 在 14 个文件里重复出现该模式 → **13 条 `high` 误报**。
误报率 100%（该目标全部 hardcoded_crypto_key 命中都是这一类），
把真正需要关注的问题淹没了。

### 修复

`_JS_SYNTAX_IN_VALUE` 补 `+` `,`：

```python
-JS_SYNTAX_IN_VALUE = re.compile(r"[;(){}<>`\\]|=>|\bif\b|\breturn\b")
+JS_SYNTAX_IN_VALUE = re.compile(r"[;(){}<>`\\+,]|=>|\bif\b|\breturn\b")
```

判据仍是**取值形态**（密钥材料不含拼接运算符或属性分隔符），不是站点词表，
符合 ARCHITECTURE §2 原则 3。

### 验证

| 项 | 结果 |
|---|---|
| 目标实测 | `high` 13 → **0**；证据转入 `findings_low_signal`（不丢失） |
| 真实密钥保留 | `key:"a1b2c3d4e5f6g7h8"`、`iv:"0123456789abcdef"`、`secret:`、`salt:`、base64、`CryptoJS.enc.Utf8.parse(...)` 全部仍报 |
| 原判据回归 | `;` `(` `)` `=>` `if` `return` 等原有形态仍生效 |
| 单测 | 新增 `tests/test_v154_crypto_key_noise.py` 4 条 |
| 全量 | **449 passed**（原 445 + 4） |

---

## [1.5.3] — 2026-11-13

> 纯清理版：**不改任何探测逻辑**，只把代码/测试/文档里残留的真实站点标识
> 替换为中性描述。全部技术数据与实测结论保留不动。

### 为什么要做

仓库是对外发布的工具，但注释、测试用例、CHANGELOG 里累积了历次实战的
**可识别信息**：真实域名（含主域名与子站命名规则）、项目代号、内网 IP、
站点特征字节数。这些字段对排查有价值，但对发布不合适 —— 别人能从中
反推出客户与内网结构。

原则：**保留「为什么这么改」的经验，去掉「在谁身上发现的」标识。**
不是删注释，是改写描述。

### 改动范围

| 类型 | 处理 |
|---|---|
| 真实域名 | 客户主域名与子站命名规则 → 中性示例或省略 |
| 项目代号 | 站点代号 → `某站点` / 行业代称 |
| 内网 IP | 真实目标 IP → `10.20.30.40` 等文档值（RFC1918 测试网段） |
| 中文口语「靶站」 | → `目标` / `站点` |
| 测试断言字符串 | 含项目名的路径 → `/Acme-User/` 等中性命名（**代码与断言同步改**） |
| 可复用路径样本 | `/Glp/` `/Trident/4.0` `/jobClient/` **保留**（它们是通用反例，不指向具体客户） |

### 验证：清理前后行为逐位相同

同一目标、同参数复测：

| 跑法 | 页面 | JS | 接口 | 发现 | 候选 |
|---|---|---|---|---|---|
| 清理前（1.5.2）默认 | 12 | 10 | 8 | 0 | 269 |
| **清理后（1.5.3）默认** | 12 | 10 | 8 | 0 | 269 |
| 清理前（1.5.2）+ 扇出 | 12 | 89 | 103 | 0 | 269 |
| **清理后（1.5.3）+ 扇出** | 12 | 89 | 103 | 0 | 269 |

零差异，确认是**纯文本清理、非逻辑改动**。

### 一处需要说明的取舍

`extractors.py` 的噪声/真值样本里保留 `/Glp/`、`/Trident/4.0`、`/jobClient/`
这类通用路径。它们是「不能按含大写就丢」这条规则的**反例依据**，本身不指向
任何具体客户，删掉反而会让规则失去可解释性。

## [1.5.2] — 2026-11-13

> 来源：双版本对照实测（1.5.0 vs 1.5.1）。
> **1.5.1 的扇出只登记目标、不下场扫**，实测接口数一点没变（8 → 8）。

### RG-TODO-001a（续）扇出必须真的扫

- **现象**：1.5.1 加了 `--fanout`，`fanout_targets` 正确列出 6 台子站，但
  **主报告 `pages` 全部还停在主站上**，接口数 8 → 8，一个都没多。
  等于"选了目标但没出发"。
- **实测差距**（同参数）：

  | 跑法 | 接口 | 页面 | JS | 耗时 |
  |---|---|---|---|---|
  | 1.5.0 基线 | 8 | 12 | 10 | 15s |
  | 1.5.1 默认（不扇出） | 8 | 12 | 10 | 15s |
  | **1.5.1 + `--fanout`（本版修好）** | **103** | 12 | 89 | 93s |

- **做法**：新增 `_run_fanout()`，真的为每台子站起**独立 Scanner**：
  - 每台独立预算（`--fanout-max-pages`），**不共用** `--max-pages`，子站挤不掉主目标配额
  - 子站 `fanout=False`，**禁止二级扇出**（防连锁跑飞）
  - 子站页面**不并入**主 `pages`（否则主目标画像被污染），只汇总接口/发现/JS
  - 子站异常只记 `errors`，不中断主扫描
  - 新增 `--fanout-time-budget`（默认 300s）总闸
- **子站有独立 API 面**（本版最重要的发现）：子站的 `/api/v1/<domain>` 返回
  `200/54B {"status":401}`，与主站同样形态。主站网关只放行特定前缀，
  **结构性够不着**子站的其他前缀。

### 修正

- `fanout_results` 字段：逐子站摘要（页面/接口/JS/发现/耗时）
- 测试夹具不再解析假域名（39.9s → 2.9s，原先是等 DNS 超时）

## [1.5.1] — 2026-11-12

> 来源：真实 UmiJS/React 微前端站点实测。
> 这一版补的是**发现深度**——v1.5.0 之前，主 bundle 之后的功能面代码完全够不着。

### RG-TODO-001a 微前端入口扇出（关闭 RG-TODO-001b 的「不做」决定）

- **现象**：目标主 bundle 有 `{"app-product-ui":{local:"//…dev…",sit:"//…sit…",uat:"//…uat…",prd:"//…"}}`
  共 **7 应用 × 4 环境 = 28 入口**。v1.3.8 起能收进 `external_evidence`，但**一条都不当扫描种子**，
  于是 6 个子应用各 1.2MB 独立 bundle 和其中几百个接口全部够不着。实测接口差距 **45 倍**（7 → 316）。
- **RG-TODO-001b 的结论是错的**：当时判定「28 个入口是扁平列表，没有 key→host 关联，硬做只能启发式」。
  实测该结构**有明确应用键**（如 `app-product-ui`、`app-claim-ui`），映射数据完全支持。
- **做法**：新增 `microfrontend.py`，只认**结构**不认域名——「环境名→主机」表 + 外层应用键。
  环境名取业界通用集合（local/dev/sit/uat/prd/…），对压缩代码有效。
- **守原则 1**：默认 `fanout=False`，28 个入口仍只进 `external_evidence`，**零请求**。
  显式 `--fanout` 后还要过**同组织闸门**（末两级域名相同）和**独立按主机预算**（`--fanout-max-hosts`）。
- **验证**：真实 umi.js（1.3MB）解析 **28 条 / 7 应用 / 28 主机，0.47s**；跨组织的外部 SSO 域被正确拒绝。

### RG-TODO-001c SPA 回退 HTML 不再混入真 JS 清单

- **现象**：326 个 webpack chunk 下载后 **202 个是 `<!DOCTYPE html>`**（同一份首页回退），真 JS 只有 124 个。
  不分离就会把 chunk 数**虚报 2.6 倍**，"每个 chunk 都扫过"的结论跟着虚。
- **真因**：`javascript_urls.append()` 在**入队时**执行，而 `_invalid_script_response()` 的剔除在**抓取后**，
  被剔除的资产仍留在清单里。
- **做法**：新增 `javascript_spa_fallback` 字段，抓回后发现是 HTML 就从 `javascript_urls` 挪过去。
  沿用 RG-BUG-021 的**分离不删除**原则；同时 `content_type` 不可信（这些回退常被标成
  `application/javascript`），只按响应体首部判。

### 已知边界（本版未做，见 STATUS）

- 扇出后**只登记目标，不递归展开子站的 chunk map**（子站 bundle → chunk 的二次展开留待下版）
- 子站存活判定仍靠调用方看 `javascript_spa_fallback` 字节数，未内建指纹表

## [1.5.0] — 2026-10-26

> 来源：五个实战站点（合同 / 知识库 / 营销 / 客服 / 内部系统）的实测问题清单
> （`/home/kali/recon/TOOL-ISSUES.md`）。这一版只改"报告可信度"，不加新探测能力。

### RG-SCRIPT-001 脚本资产阶段可无限拖长（"`--discover` 卡死"的真因）

- **现象**：某站点加 `--discover` 两次跑到 **13 / 12 分钟**仍无产物，CPU 在烧、`ss` 却无连接。
- **真因**（faulthandler 每 25s 采样）：**不是发现阶段**，是 `_scan_script_assets` 的 `as_completed`。
  8s 超时 × 3 次重试 × 批次数 × `--scan` 轮次 的乘算：单个卡死脚本 ≈ 25s，150 脚本 / 12 线程 ≈ 5 分钟起。
  我最初把它记成"发现阶段空转"，是错的 —— 采样才定位到真位置。
- **修法**：① 批量抓脚本 **不重试**（`_fetch(..., retries=0)`，重试救不了抓不到的静态文件）；
  ② 新增 `--script-time-budget`（默认 180s）阶段总预算，批超时 = **剩余预算**；
  ③ 预算耗尽写进 `errors`，带着已有结果继续。
- **踩坑**：批超时一开始按"固定 16s / 32s"拍，反而把**正常但慢**的响应整批丢掉 ——
  实测 229 JS → 只剩 7 个页面、435 → **3 接口**。因为 `_adaptive_workers` 在该站因连接重置降到 4 并发，
  12 个资产的批要跑 3 轮 × 8s。改成"剩余预算"后完全对齐基线。

### RG-FIND-010 `des_usage` 把库文件 JSDoc 当业务加密

- **现象**：`/js/des/crypto-js.js` 报 6 条 `des_usage`，**6/6 全误报** ——
  命中全在 `@example` 注释里（`* var c = CryptoJS.AES.encrypt(...)`）。
- **修法**：① 匹配前做**注释感知**（`_js_comment_ranges` 状态机跳过字符串/块注释/行注释），
  注释内命中直接跳过；② 加密库文件（crypto-js / aes.js / jsencrypt / sjcl …）里的真实命中
  **降级为低信号**而不是删除（`signal_reason` 写明"crypto library file"）。
- **注意**：`source_map` **不能**做注释过滤 —— `//# sourceMappingURL=` 本身就是注释指令，
  过滤等于废掉这条规则（改坏过一次，被 `test_v139_vendor_noise` 抓住）。
- **验证**：该站 `des_usage` 6 → **0**；另一站真实调用点仍为 medium/strong。

### RG-FIND-011 同一条问题被按"正则命中次数"重复上报

- **现象**：某站同文件 6 种 CryptoJS 写法 = 6 条发现；另一站 4 个内网 IP 也各占一条。
  前者是**一个问题**，后者是**四条独立信息** —— 旧的 `(kind, url, evidence)` 去重把两者混为一谈。
- **修法**：`merge_findings()` 按 kind 语义分治：带取值的 kind（internal_ip / secret_assignment /
  jwt / cloud_access_key …）key 含 evidence，**永不合并**；形态型 kind 只按 `(kind, url)` 合并，
  次数记进新增的 `Finding.occurrences`，证据片段并进 `evidence`。
- **验证**：该站发现数 10 → **4**（3 个问题），接口数 435 不变。

### RG-CATCH-003 3xx 与"兜底页"混为一谈

- **现象**：22 条 `/modules/*` 全是 302 跳 `/login`、空 body，根页面同形态，
  于是被归入 `endpoints_catch_all`，报告只写"壳页/兜底页"，掩盖了"这是重定向型兜底、且前缀猜错"。
- **修法**：3xx 只有在 `uniform`（同摘要/同 Location ≥3 次）时才算兜底；
  各自跳向不同地址的 3xx 是**真重定向**，留在接口清单。
  "`body` 等于 not-found 基线"这条判定**对 3xx 停用**（空 == 空 会制造假匹配）。
  同时补上**互斥不变式**：同一 URL 不允许同时出现在 `endpoints` 与 `endpoints_catch_all`。

### RG-FIND-012 认得出路径，认不出含义

- **现象**：cmp 的 `/wls-wsat/CoordinatorPortType` 被**正确收录**，发现数却是 0 ——
  工具知道"这是个接口"，不知道"这是 CVE-2017-10271 的入口"。
- **修法**：新增 `KNOWN_RISK_PATHS`（wls-wsat / bea_wls_internal / actuator(敏感+泛化) /
  druid / swagger·api-docs / jolokia / tomcat manager / .git·.svn / h2-console / nacos），
  只对**有状态证据**的 URL 报告（探针 2xx–3xx 或确实抓到过页面），不给 404 路径瞎报。
- **Shiro-550**：被动检测几乎不可能触发（服务端只对**无效 rememberMe** 回 `deleteMe`），
  因此新增一次性主动指纹：单条 GET + 120 字符无效 cookie、**不跟随跳转**
  （跟随会把 302 上的 `Set-Cookie` 丢掉，实测踩过）。定级 medium，detail 明写"未验证可利用性"。

### 其它

- `endpoints` 过滤客户端本地地址（`127.0.0.1` / `localhost` / `0.0.0.0`），
  前端 JS 里的本机 agent 地址不再算目标接口（contract 实测混入 3 条）；目标是本机时不启用该过滤。
- 新增 `tests/test_v150_features.py` 20 条回归。

### 验证

- 单测：**419 passed**（含新增 18 条）。
- 基线对齐：**9 页 / 229 JS / 435 接口 / 0 错误 / 46s**（v1.3.10 为 9 / 229 / 435 / 43s），
  发现数 10 → 4。
- 另一站：`des_usage` **6 → 0**；`shiro_rememberme` 由工具自动产出。
- 知识库站：217 页 / 199 接口 / 6 条 `internal_ip`，**4 个不同内网 IP 全部保留**（去重没误伤取值类）。
- contract（`http://`，94s / 344 页）：接口 **1205 → 1202**，减少的正是 3 条 `127.0.0.1:9588`；
  `endpoints ∩ endpoints_catch_all = ∅`；兜底 29 条与旧报告逐条一致。

---

## [1.3.10] — 2026-10-23

### RG-BUG-023/024 扫描被"302→黑洞端口"拖死 + `--dynamic` 找不到浏览器

- **现象**：17 分钟零产物，py-spy 三次抓栈全停在 `sock.connect`，CPU 0、12 个 socket 卡 `CLOSE-WAIT`。
  根因是该站点把一切未知路径 302 到 `http://…:80`（80 端口不回包），而代码**跟随跳转后按 15s 超时 × 重试 3 次**：
  SOAP 根路径 28 个 ≈ 21 分钟，发现阶段 300 个候选 ≈ 22 分钟，robots/sitemap 再 ≈ 90 秒。
- **修法**：① `_probe_soap` 取页不跟随重定向（只需判"是不是服务列举页/WSDL"）；
  ② `ConnectTimeout` 视为终局错误不再重试，并置 `_redirect_unreachable`，之后全站候选不再跟随
  —— **302 + Location 证据照旧保留**（`redirect_chain` 的取证价值未动）；③ robots/sitemap 非 200 即视为不存在。
- **`--dynamic` 复活**：发行版 playwright 默认路径指向不存在的 `/usr/lib/firefox/firefox/firefox`，
  新增 `browser_executable_candidates()`（`PLAYWRIGHT_BROWSERS_PATH` → `~/.cache/ms-playwright` → 系统 firefox）兜底重试。
- **验证**：同一命令 **17 分钟零产物 → 2 分钟**跑完，产出 16 页 / 29 接口 / 3 发现；`tests/test_v1310_scan_stall.py` 7 条回归，全量 400 passed / 1 skipped。

## [1.3.9] — 2026-10-23

### RG-TODO-002 发现侧信噪比：53 条发现里 44 条是库代码噪声

- **现象**（target-5）：53 条里 —— `upload_surface: /upload` ×20（el-upload 默认 action）、
  `secret_assignment` ×10（Prism 的 token 类型 `"comment"` / `"variable-2"`）、
  `hardcoded_crypto_key` ×4（`KEY='findIndex'`、压缩碎片 `key:"+C;if("`）、
  `sql_error` ×2（库里的异常类名）、`private_key_marker` ×3（JSEncrypt 字面量）。
  真正的 4 条内网 IP 与 5 条 source map 埋在噪声里。
- **判据**（`threats.weak_signal_reason()`，只看证据形态、不看站点）：取值是纯字母标识符 / 语法高亮器保留字 /
  路径 / 含 JS 语法 / 短于 8 字符 → 弱；上传登录类只剩裸路径（无表单结构）或来自 vendor → 弱；
  `sql_error` 只有异常类名 → 弱。弱信号一律降 `info`（证据不可举证时 severity 本身不可信）。
- **处理**：**分离不删除**（RG-BUG-021 的教训）—— 进 `report.findings_low_signal` 并带 `signal_reason`，
  HTML 新增「低信号发现」章节与计数卡，断言 `kept + low_signal == 全量`。
  顺带修掉 vendor 判据漏洞：`chunk-vendors.abc.js` 用旧的 `VENDOR_HINT_RE` 判不出来，
  ExtJS 的 `<input type="file">` 一直被报 medium。
- **验证**：真实站点重扫 → 主列表 **53 → 9**、低信号 44、总数守恒；保留的 9 条 = 5 source map +
  4 内网 IP（如 `10.28.0.14`）。接口 347 / 壳页 97 不变（只动发现侧）。**393 passed, 1 skipped。**

### 构建：wheel 文件名从 65 字符改到 51

`setuptools` 会按包内 `bin/wxapkg`（ELF）自动打 `manylinux_2_17_x86_64`。新增 `build-wheel.sh`：
构建后用 `wheel tags --platform-tag linux_x86_64` 改写成等价短标签 →
`rotor_goddess_linux-1.3.9-py3-none-linux_x86_64.whl`。PEP 427 的五段名一段都不能少
（实测 `rotor_goddess_linux_x86_64.whl` 被 pip 判为 `not a valid wheel filename`），取舍见 README。

> 下一版做什么见 [`STATUS.md`](STATUS.md) 第一节。

---

## 历史版本

| 版本 | 日期 | 改了什么 | 关键验证 |
|---|---|---|---|
| **1.3.8** | 10-23 | 外域主机证据表降噪：`extractors.is_informative_external_host()` 只剔「结构性不可能」的主机（无点/含空白或模板符号/规范域 w3.org 等/库文档域 reactjs.org 等），内网 IP 与业务域保留 | target-4 `external_evidence` 49 → 30，接口 8、壳页 60 均未变 |
| **1.3.7** | 10-23 | 修**自己引入的回归**：v1.3.6 的壳页「删除」把真接口一起删了 → 改为「分离 + 标注」，壳页路径移入 `report.endpoints_catch_all`；测试断言 `kept + catch_all == 原清单` | target-4 97 → 8 接口 + 60 壳页保留；三站业务接口零丢失 |
| **1.3.6**<br>（含未单独发版的 1.3.4 / 1.3.5） | 10-23 | 三版合并提交：①认证墙被当壳页丢弃 ②非 UTF-8 站点 JS 乱码 ③UI 文案当高熵密钥 ④中间件盲区+敏感路径饿死 ⑤SOAP/WSDL 整片没探过 ⑥sourcemap 源码路径当接口 ⑦探针结论不回写接口清单 ⑧构建期 env 基址未回填 ⑨i18n 语言码当接口 ⑩mock 路由当接口 ⑪压缩 JS 假接口 ⑫内网 IP 正则越界 ⑬三元冒号当对象属性 | target-2 接口 9→39、SOAP 9 服务/约 100 方法；target-5 1101→**349**，349/349 带 `/api` 前缀 |
| **1.3.3** | 10-21 | jQuery 链路整条是死的（`type:` 不认作 method、`\b(?:\$\|jQuery)` 的 `\b` 让所有 `$.xxx` 规则从未生效）、任意 JS 字符串被补 `/` 当路径挤占预算、坏跳转丢 3xx 证据、后抓页面不补探 | POST 已验证 0 → 1（`200/36B`，与手工 curl 逐字节一致）；请求 382→326、重试 102→46 |
| **1.3.2**<br>（含未发布的 1.3.1） | 10-21 | 首个基线站复测的 5 条：webpack chunk 解析返回 0、client base 取不到（点号链/变量）、拦截器前缀未解析、method 全空、组合路径 404 谎报；次生 3 条：分桶截断、bundle 接口整批落选、空 body POST 被判壳页；新增 `--probe-post` | 接口 93→259、候选已验证 1→40（POST 0→39） |
| **1.3.1** | 10-20 | 未单独提交/发布，只打过 wheel。11 条遗留待办 + 16 项审计：应用挂载前缀、封装调用 `l("api/x")`、跨域 base 串联、重定向基线、探测分桶配额、WAF 指纹、请求可观测、`pythonpath=["."]` | 88 passed（内容随 1.3.2 发布） |
| **1.3.0** | 10-20 | 文档结构重构：9 份平铺 → 4 个活文档，待办收敛到单一入口。功能无变更 | 59 passed |
| **1.2.6.post12** | 08-19 | `hardcoded_crypto_key` 对象属性误报、统一响应（壳页）判据改为「同 content_type + 同标题 + 长度 ±2%」、vendor 的 `sql_error` 降级 | 密钥误报 456→5；verified 87→13 |
| **1.2.6.post11** | 08-19 | `entry_status` 入口状态分类（403/TLS 失败不再产出无解释空报告）、来源感知降噪、外域主机只标注不扫描 | 47 passed |
| **1.2.6.post10** | 08-18 | 变量拼接路径前缀丢失（`baseUrl+"/x"`）、三条新规则（硬编码密钥 / AES-DES 使用 / 内网 IP 泄露） | endpoints 2→11、findings 0→6 |
| 早期 | ≤08-18 | 无完整留存记录，见 `git log d4344d9` 与基线快照 | — |

---

## 反复踩到的 5 个坑（写新规则前先对照）

1. **「过滤」必须实现成「分离 + 标注」，不能实现成「删除」**
   —— RG-BUG-021 一口气删掉 89 条真接口，且修复动作本身是上一个版本的「修复」。
2. **只在一个目标上调通 = 没调通**
   —— XFire 调通后换 CXF 全瞎；SPA 调通后换 jQuery 多页一条接口都验不了；美化代码调通后换压缩产物满屏假接口。
3. **同一个常量不许有多份副本**
   —— `NOISE_EXT` 曾三处重复定义，改了两处没生效，接口数只从 1101 降到 1098。
4. **不能按状态码判内容**
   —— XFire 列举页用 404 返回正常正文；一次坏跳转让 14 条真实目录作废、白烧 102 次重试。
5. **全局常量不能整份套用，也不能提前套**
   —— env 基址套到 `Accept: application/XML/HTML` 上变 `/api/XML/HTML`；提前到发现阶段改写则壳页判定全体失配（397 反弹到 623）。
