# CHANGELOG

> **只记两件事：改了什么、验证数字。** 一条缺陷 ≤ 6 行。
> 完整推理与踩坑细节去查 `git log`、对应的 `tests/test_v13*.py`、GitHub Release notes。
> 待办 → [`STATUS.md`](STATUS.md) ｜ 架构与设计禁令 → [`ARCHITECTURE.md`](ARCHITECTURE.md)

## 版本号规则

三段式 `x.y.z`：

```
1.3.0 → 1.3.1 → … → 1.3.10 → 1.4.0 → 1.4.1 → … → 1.4.10 → 1.5.0
```

- `z` 在次版本内递增到 `10` 后进位到新次版本；纯文档整理不占号（`1.3.0` 例外，它是结构重构里程碑）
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
| 1.3.9 | ✅ | ✅ `27bab6d` | ✅ **Latest** | 发现侧信噪比 + wheel 短名 |

> 教训 1：CHANGELOG 里写了版本号，代码里却没这个版本号 —— 这样的版本永远打不了 tag，
> 后来的人也无法从 `git log` 定位「这一版到底改了哪些文件」。**版本号必须与 `__init__.py` 同步落地。**
>
> 教训 2：**tag ≠ Release**。发版是 `commit → tag → push → gh release create`（带 wheel 附件），
> 少最后一步，用户看到的"最新版"就还是上一版。

---

## [1.3.10] — 2026-10-23

### RG-BUG-023/024 扫描被"302→黑洞端口"拖死 + `--dynamic` 找不到浏览器

- **现象**（aml.zsins.com）：17 分钟零产物，py-spy 三次抓栈全停在 `sock.connect`，CPU 0、12 个 socket 卡 `CLOSE-WAIT`。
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
  4 内网 IP `10.28.0.14`。接口 347 / 壳页 97 不变（只动发现侧）。**393 passed, 1 skipped。**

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
