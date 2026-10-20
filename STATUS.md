# STATUS — 待办与状态总表

> **这是本仓库唯一的「还没做完什么」入口。**
> 其它文档只描述「是什么」和「为什么」，不再各自维护待办清单。
>
> 更新时机：每次发版前（配合 `CHANGELOG.md`），或某条状态发生变化时。
> 最后核对：2026-10-20（逐条对 `rotor_goddess/*.py` 实际代码核验，非照抄旧文档）

**图例**：`❌ 未实现` ｜ `🟡 部分` ｜ `✅ 已实现` ｜ `❓ 待核` ｜ `🚫 明确不做`

---

## 一、未完成（按优先级）

### P1 — 应用挂载上下文前缀关联 ★最高优先

| 项 | 内容 |
|---|---|
| 编号 | RG-COMPOSE-001 |
| 现象 | 根路径候选 404，加挂载前缀后 200 |
| 典型证据 | `/common/unlockUserCode` → 404<br>`/factoryResource/common/unlockUserCode` → 200 |
| 已复发 | **4 次**：`sfx` / `alm` / `jycloud` / `pandian` |
| 代码状态 | ❌ 未实现 |
| 危害 | 是 endpoint 召回率的最大杀手，批量浪费探测预算 |
| 验收标准 | ① 根候选与挂载候选**同时保留**<br>② 挂载前缀必须来自显式配置/源码位置/运行时证据，**不能**用页面前缀无脑改写<br>③ 回归覆盖 4 个已知形态 |
| 注意 | 根相对路径在浏览器语义里可能是合法根 API，盲目改写会制造新误报 |

### P1 — 封装函数调用的 API 识别

| 项 | 内容 |
|---|---|
| 编号 | RG-EXTRACT-002 |
| 现象 | 业务代码用 `l("api")` / `r("api")` 这类封装发请求，工具看不到字面量 |
| 损失 | dataView 漏 **76** 个接口；seepln 漏 **68** 个（`Api.X + "path"` 拼接） |
| 代码状态 | ❌ 未实现 |
| 验收标准 | 识别常见 wrapper 模式，或提供可配置的 wrapper 规则；不靠函数名硬猜 |

### P1 — 跨域 baseURL 关联

| 项 | 内容 |
|---|---|
| 编号 | RG-COMPOSE-003 |
| 现象 | 前端与后端分属不同域（`app.js` 常量 → 后端域名）时，接口全部漏掉 |
| 案例 | dataView → `weixin.zsins.com` / `10.10.12.174:7007` |
| 代码状态 | 🟡 `external_evidence` 能标注外域，但**不做 baseURL 关联** |
| 边界 | 按既定政策，外域只标注**不自动扫描**；这里的「关联」指把证据串起来提示人工确认，不是自动跟进 |

### P1 — 重定向基线

| 项 | 内容 |
|---|---|
| 编号 | RG-DISC-004 |
| 现象 | 基线请求 `TooManyRedirects` 时，整个变体族被静默跳过 |
| 代码状态 | ❌ 未实现（`TooManyRedirects` 目前只用于 `entry_status` 判定） |
| 验收标准 | ① 基线与候选都用 no-follow 模式重试<br>② 记录 `redirect_loop_baseline` / `baseline_unavailable` 等明确原因<br>③ 不得仅凭 302 判定接口有效 |

### P1 — i18n / AMD 噪声过滤

| 项 | 内容 |
|---|---|
| 编号 | RG-NOISE-005 |
| 案例 | `jsResource_*.js` 误报 5 条；`select2` AMD 模块名 38 条噪声 |
| 代码状态 | ❓ 未逐条验证 |

### P2 — direct_endpoint 分档探测

| 项 | 内容 |
|---|---|
| 编号 | RG-DISC-006 |
| 现象 | 高价值的 direct_endpoint 和低价值变体共享同一预算 |
| 代码状态 | ❌ 无优先级配额 |
| 约束 | POST/登录类接口在拿到安全请求形状前**只作证据不探测**（见「明确不做」） |

### P2 — WAF 指纹识别

| 项 | 内容 |
|---|---|
| 编号 | RG-FP-007 |
| 案例 | `image.zsins.com` 部署雷池 SafeLine，工具未识别，把 WAF 拦截当"无内容" |
| 代码状态 | ❌ 未实现 |

### P2 — 请求可观测性（RG-HTTP-001 遗留）

| 项 | 内容 |
|---|---|
| 编号 | RG-HTTP-008 |
| 内容 | ① 报告记录每个请求的实际尝试次数<br>② 按主机连接重置比例动态降低并发 |
| 代码状态 | ❌ 未实现（重试本身已实现，见已修表） |

### P3 — 待真实环境验收

| 编号 | 内容 | 状态 |
|---|---|---|
| RG-JS-002 | 独立 JS 资产队列 + 运行时路由 | 🟡 已实现，**待 Kali Playwright 实跑** |
| RG-DISC-003 | SPA fallback 候选污染修复（post5） | 🟡 待多站点验收 |
| RG-DISC-004b | 跨 bundle API 前缀重建（post6） | 🟡 待多站点验收 |

---

## 二、已完成（留索引，详情见 `CHANGELOG.md`）

| 问题 | 修复版本 | 关键实现 |
|---|---|---|
| 种子 URL 瞬时 RST 导致扫描归零 | post3+ | GET 最多 2 次重试 + 指数退避 |
| 懒加载 JS / 运行时路由未进闭环 | post3+ | `max_scripts` / `script_depth` 独立队列 |
| SPA fallback 污染候选 | post5 | soft-404 基线 + `endpoint_evidence` |
| 变量拼接前缀丢失 | post10 | `extract_concat_paths` / `extract_root_relative` |
| 入口 403 输出无解释空报告 | post11 | `entry_status` |
| Monaco / CSS / vendor secret 误报 | post11 | `_source_aware_severity` |
| 外域与内网主机被误扫描 | post11 | `external_evidence`（只标注） |
| **私钥 JSEncrypt 误报** | **已有** | `_is_valid_private_key_payload()`：base64 严格解码 + DER SEQUENCE / `openssh-key-v1` 校验 |
| **findings 缺定位字段** | **已有** | `models.py` 的 `source_url` + `position` |
| `hardcoded_crypto_key` Vue 表格列误报 | post12 | `_is_object_property_context()`（456→5） |
| 壳页统一响应验证失真 | post12 | `uniform` + `_matches_not_found`（87→13） |
| `sql_error` 命中 vendor | post12 | 降级为 info |

> ⚠️ 表中加粗两行是本次（2026-10-20）**对代码核验后才确认已修**的。
> `POST9_FOLLOWUPS.md` 与 `PHASE-SUMMARY.md` 仍把它们标为未修，属文档滞后，以本表为准。

---

## 三、明确不做（避免以后被重复当 bug 提）

| 做法 | 决定 | 理由 |
|---|---|---|
| 从函数名推断 HTTP method（`save*`→POST） | 🚫 | 会降低报告可信度；只从显式语法提取，未解析的保持空 |
| 自动探测 JS 中出现的外域 / 内网 IP | 🚫 | 扫描范围只能是命令行指定的唯一目标 |
| 清空 Vue Router 守卫 / 改 `meta.auth` | 🚫 | 改变目标行为即污染证据；只能只读调用 `getRoutes()` |
| 用全局关键词黑名单压 finding | 🚫 | 会漏掉真实的 first-party secret；必须来源感知降级 |
| 把未探测候选标记为已验证 | 🚫 | 违背证据原则 |
| 为某个站点硬编码路径 | 🚫 | 规则必须基于可复用的证据关系 |
| 用单个 Webpack 大正则冒充"支持 Webpack" | 🚫 | 应拆分多策略，各自带置信度 |

---

## 四、维护规则

1. **只有本文件维护待办**。其它文档出现「待处理 / 待办 / TODO」应改为指向本文件。
2. 状态变化时**改这一格**，不要新开文档。
3. 每次发版：`CHANGELOG.md` 加一条 + 本表对应项从「未完成」移到「已完成」。
4. 新增问题请给编号（`RG-<模块>-<序号>`），便于 commit message 引用。
5. 优先级定义：
   - `P1` — 影响真实召回率或报告正确性，下一版必做
   - `P2` — 影响体验或预算效率，可排期
   - `P3` — 需真实环境/多站点验收，阻塞在外部条件
