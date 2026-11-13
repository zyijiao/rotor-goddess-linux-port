# Rotor Goddess Linux

根据 Rotor Goddess 1.2.6 的配置格式、静态常量和逆向行为模型编写的 **Linux 兼容实现**。
不是原始 Cython 源码的逐行反编译产物。

当前版本：`1.3.9`（已发布版本与 tag 对照见 [`CHANGELOG.md`](CHANGELOG.md)）

---

## 能力边界（先看这段）

这是**前端路由 / API 发现**工具，不是漏洞扫描器。使用前请明确它的边界：

| 能做 | 不能做 |
|---|---|
| 从 HTML / JS 提取路由、接口、参数、baseURL | 主动打漏洞（默认无 SQL 探测，`--active` 才开） |
| 识别 `l("api/x")` 封装调用与 `Api.user + "/list"` 拼接 | **探测 POST / 登录类接口**（见下） |
| 对候选 URL 做**有界**的 GET/HEAD 基线验证 | 自动跟进 JS 里出现的**外域 / 内网 IP**（只标注） |
| 重定向循环改用 no-follow 重取，记录 Location 证据 | 绕 WAF / 过验证码 / 携带登录态 |
| Playwright 动态采集真实请求 | 脱壳、二进制逆向 |
| 从 source map 还原源码再提取 | 把 WAF 拦截页当成"目标没内容"（已识别并单独报告） |
| 识别前端暴露的密钥、内网 IP、私钥、WAF 指纹 | |

### 关于微前端：默认只解析，`--fanout` 才跟进子应用

UmiJS / single-spa / qiankun 这类架构的主 bundle 里常有一张部署清单：

```javascript
{"app-product-ui":{
   local:"//app-product.dev.example.com",
   sit:  "//app-product.sit.example.com",
   prd:  "//app-product.example.com"}, ...}
```

**默认行为（不改变 v1.5.0）**：解析出结构填进 `micro_frontends`，同时进 `external_evidence`，
**一个请求都不发**。被跳过的每条都写进 `fanout_skipped` 并注明原因。

**要真的跟进子应用，显式加 `--fanout`**：

```bash
rotor-goddess <target> --fanout --fanout-max-hosts 8 --fanout-max-pages 40 \
  --fanout-time-budget 300
```

**扇出会真的去扫**（v1.5.2）：每台子站起独立 Scanner、独立预算，子站页面不并入主
`pages`，子站也不再二次扇出。逐子站结果看 `fanout_results`。

实测价值：某企业级微前端站不开扇出时接口 8 条，开扇出后 **103 条（12.9 倍）**，
其中单个子站最多贡献 70 条。子站有**独立的 API 面**（`/api/v1/<domain>` 返回
`200/54B {"status":401}`，与主站同形态），主站网关只放行特定前缀，
**结构性够不着**子站的其他前缀 —— 这正是扇出的意义。

三重闸门（缺一不扇出）：

1. `--fanout` 显式开启
2. **同组织** —— 子主机与目标末两级域名必须一致；`ssoUrl` 指向的外部域一律拒绝
3. **独立预算** —— `--fanout-max-hosts` 台数 + 每台 `--fanout-max-pages` 页数，不占 `--max-pages`

报告里怎么看：

| 字段 | 含义 |
|---|---|
| `micro_frontends.by_app` | 应用键 → 主机清单（压缩代码里也能还原出应用名） |
| `fanout_targets` | 实际要扇出的主机（空数组 = 没扇出） |
| `fanout_skipped` | 被跳过的主机 + 原因 |

### 关于 SPA 回退：`javascript_spa_fallback`

很多站点对不存在的 `.js` 路径返回**首页 HTML**（状态码还是 200）。这类响应不是 JS，
混进 `javascript_urls` 会把脚本数虚报——实测 326 个 chunk 里 **202 个是回退 HTML**，
真 JS 只有 124 个。

现在它们被分离到 `javascript_spa_fallback`（**分离不删除**，仍列出供核对）。
注意 `content_type` 不可信：这些回退常被标成 `application/javascript`，只能按响应体首部判。

顺带价值：同一主机的回退字节数是**服务存活指纹**（实测 19B = 服务不存在；
1078/1067/1037/1040/601/1034B = 各子站 SPA；4034B = 主站首页）。

### 关于 POST 接口：默认只记录，`--probe-post` 才探测

默认只发 **GET / HEAD**。从 JS 里提取到的 POST 接口会进入报告作为**证据**，
但不会自动探测——因为没有请求体，GET 一下只会得到 404。

判断方法：如果报告 `entry_status` 为 `no_evidence`，且目标是个纯 POST 的接口服务
（例如 `POST /VersionCheck` 这类），那不是"目标没东西"，而是**默认没探**。

**纯 POST 的 SPA 用 `--probe-post` 显式开启探测**（空 body、单次、不落盘响应体）：

```bash
rotor-goddess <target> --discover --probe-post
```

开启后，各接口对空 body 统一返回的「参数无效」不会被误判成壳页
（统一响应检测只对 GET/HEAD 生效）；未知路径的 JSON fallback 仍由 not-found 基线比对兜住。
没有这个开关时，v1.3.1 实测 50 个 POST 业务接口只记证据、**0 个可验证**。

---

## 安装

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install ./rotor_goddess_linux-1.3.1-py3-none-manylinux_2_17_x86_64.whl
```

可选功能：

```bash
pip install './rotor_goddess_linux-1.3.1-py3-none-manylinux_2_17_x86_64.whl[dynamic,ai]'
playwright install firefox
```

## 基础扫描

```bash
rotor-goddess https://example.test --scan 2 --output reports
rotor-goddess https://example.test --cer --proxy 127.0.0.1:8080
rotor-goddess --batch urls.txt --threads 10
rotor-goddess --wx sample.wxapkg
```

## 路径发现

```bash
rotor-goddess https://example.test \
  --scan 2 \
  --max-scripts 300 \
  --script-depth 3 \
  --discover \
  --discover-max-candidates 300 \
  --discover-max-probes 150
```

发现模式会保留 JS 片段来源，并区分应用挂载路径、Vue 页面路由、API 客户端 baseURL 和 endpoint。
同一客户端实例的 baseURL 与调用 endpoint 会直接组合；可信 API 前缀也可与明显的后端路径形态
做**受控**推断，普通页面路由不会成为 API 前缀。

候选验证会按目标应用路径和候选首段分别建立 soft-404 基线，比较正文、规范化正文、
HTML 标题和静态资源结构。返回同一 SPA 首页的伪 200、HTML 冒充的 JavaScript 响应
以及重复正文不会继续进入接口和子脚本提取流程。

JavaScript 资产使用独立预算，不受页面 `--scan` 深度限制：

- `--max-scripts` 控制最多抓取的 JS / source map 数量
- `--script-depth` 控制父 JS 到懒加载子 JS 的递归深度

`--dynamic` 会把浏览器真实观察到的 script、fetch、XHR 和 frame URL 回灌到同一发现流程，
并将 Vue Router 的 `getRoutes()` / route config 结果写入 `runtime_routes`。
运行时枚举**只读**，不会清空路由守卫、修改 meta 或主动导航。

### 报告字段

`discovery_candidates` 记录：

- 候选 URL 与分数
- 组成片段与生成理由
- 是否探测、是否判定有效
- HTTP 状态、最终 URL、长度及错误原因
- 候选类型和用于判断 soft-404 的基线 URL

`endpoint_evidence` 为接口标记来源：`runtime-confirmed` / `runtime-script-derived` /
`static-extracted` / `validated-*`，并记录方法、置信度和验证状态。
运行时路由中的参数与通配符通过 `is_template` 标记为路由模板。

v1.3.1 新增字段：

- `discovery_candidates[].attempts` / `.redirect`：实际尝试次数、3xx 的 Location；
- `discovery_candidates[].error`：**每条未命中候选都有明确原因**（`http 404 (not found)` /
  `matches not-found baseline` / `redirect-only` / `redirect_loop_baseline` / `kind budget` …）；
- `report.request_stats`：`requests / retries / transport_errors / connection_resets / redirect_loops`；
- `report.waf`：识别到的 WAF/防护设备；被拦截时 `entry_status` 为 `blocked_by_waf`；
- `report.external_api_links`：异域 baseURL 与同 bundle endpoint 的关联证据（**只串联，不请求外域**）；
- `report.pages[].attempts` / `.waf`：页面级尝试次数与防护指纹。

## 兼容写法

```bash
rotor-goddess 'https://example.test--cer--time=5--scan=3'
```

主动 SQL 报错探测默认关闭，需要时显式使用 `--active`。
`--discover` 会产生额外路径请求，但不启用 SQL 探测。

## 配置

wheel 内置：

- `rotor_goddess/data/settings.txt`
- `rotor_goddess/data/headers.txt`

可通过 `--settings` 和 `--headers` 指向自定义文件。

---

## 文档索引

| 文档 | 内容 |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | 架构、模块职责、路径组合规则、设计禁令 |
| [`STATUS.md`](STATUS.md) | 待办与状态总表（**唯一**待办入口） |
| [`CHANGELOG.md`](CHANGELOG.md) | 版本流水（每条 ≤6 行）、验证数据、版本号/tag 规则、反复踩到的坑 |
| `RotorGoddess-output-combined111/<站点>/` | **站点测试记录**（扫描报告、漏洞报告、缺陷反馈、复现脚本），不随仓库发版 |

只有这四份活文档。历史材料（调研、评审线程、旧版交接文档）已不再单独保存——
它们要么已并入 `CHANGELOG.md`，要么在 `git log` 里（`git show <commit>:<file>` 可取回）。
新增材料请先问「能不能压成 CHANGELOG 里的一行」，压不进去才考虑新文件。

## 开发

```bash
pytest                    # v1.3.9：393 passed, 1 skipped（共 394 个用例）
rotor-goddess --version   # 读的是 rotor_goddess/__init__.py 的 __version__
```

改版本号时 `pyproject.toml` 与 `__init__.py` **必须同步**，否则 `--version` 会不一致。

> **测试跑的是源码，不是已安装副本。** `pyproject.toml` 的 `pythonpath = ["."]` 保证这一点；
> 以前没有这行时，`pytest` 会静默导入 `site-packages` 里的旧代码，改了源码也可能“测试全绿”。
> 因此改完源码后：`pytest` 验证逻辑，`pip install --force-reinstall distN/*.whl` 验证安装态。

### 发版流程

```bash
# 1. 改版本号（两处，必须同步）
#    pyproject.toml              version = "1.5.4"
#    rotor_goddess/__init__.py   __version__ = "1.5.4"

# 2. 更新 CHANGELOG.md（一条 ≤6 行），状态变化同步 STATUS.md

# 3. 测试 + 构建（构建只走脚本，别手敲 pip wheel / -m build —— 原因见 build-wheel.sh 开头）
pytest
RG_PYTHON=/home/kali/.venv/bin/python bash build-wheel.sh   # 自动产出 dist154/*.whl（短名）

# 4. 提交 + 打 tag
git add -A && git commit -m "..."
git tag -a v1.5.4 -m "..."

# 5. push（网络不稳时需重试，见下）
git push origin master
git push origin v1.5.4

# 6. 发布（wheel 作为 Release 附件）—— 这一步不能省！
#    只 push tag 的话 Releases 页面不会变，显示的最新版还是上一版（v1.3.9 踩过）
gh release create v1.5.4 --title "v1.5.4 — ..." \
    --notes-file /tmp/rel.md dist154/*.whl --latest

# 7. 删除上一版的 dist 目录（附件已在 Release 里，无需留在仓库）
git rm -r dist153
```

> **仓库只保留「当前版本」一个 dist 目录。**
> 历史 wheel 一律看 GitHub Releases；tag 也是快照，老 wheel 仍在对应 tag 里。
> 不要在仓库里堆积 `dist150/ dist152/ dist153/ …` —— v1.5.3 时清过一次。

### wheel 文件名为什么长，以及怎么才能短

wheel 文件名由 PEP 427 规定为五段，**一段都不能少**，少一段 pip 直接
`is not a valid wheel filename`：

```
rotor_goddess_linux - 1.3.9 - py3 - none - linux_x86_64 .whl
└── 发行名 ──────┘   └版本┘   └python┘└abi┘└── 平台 ──┘
```

能省的是**平台段**。setuptools 会按包内的 `bin/wxapkg`（Go 编译的 ELF）自动打
`manylinux_2_17_x86_64`，于是名字长到 65 字符；`build-wheel.sh` 用
`python -m wheel tags --platform-tag linux_x86_64` 改成等价短标签，**51 字符**。
`linux_x86_64` 是 pip 认可的标准标签（本地/离线安装无碍），代价是没有
manylinux 的"跨发行版可移植"承诺——本工具只在 Kali/x86_64 上用，够。

再想短只有两条路，都有代价，别悄悄改：

| 做法 | 长度 | 代价 |
|---|---|---|
| 平台段写 `any` | 45 | 等于宣称纯 Python，但 wheel 里带着 x86_64 的 ELF，换架构 `--wx` 直接崩 —— 属于说谎 |
| 改短发行名（如 `rotorgoddess`） | 47 | `pip install` 的名字会变，历史文档与 Release 附件都得跟着改 |

### 构建产物的处理

仓库里有两个构建相关目录，性质不同：

| 目录 | 是什么 | 进版本控制 | 能否随时删除 |
|---|---|---|---|
| `distN/` | 打包出来的 wheel，发版用 | **是**（只留当前版本） | 上传 Release 后即可删 |
| `build/` | setuptools 的**中间产物**（`build/lib/` 是源码副本） | 否（`.gitignore`） | **可以**，下次构建自动重建 |
| `*.egg-info/` | setuptools 元数据（`PKG-INFO` / `SOURCES.txt` …） | 否（`.gitignore`） | **可以**，下次构建自动重建 |

**`build/` 只叠加、不清理。** 构建时它会把新文件覆盖进去，但**从不删除**源端已删掉的文件：

```text
rotor_goddess/old_module.py            ← 你删了
build/lib/rotor_goddess/old_module.py  ← 它还在
                ↓
        wheel 里可能带上这个僵尸文件
```

所以发版前执行 `rm -rf build/` 是一次**干净重建**，避免残留文件混进 wheel。
平时改代码、跑测试完全用不到 `build/`，删不删都不影响运行。

> **`build/` 与 `*.egg-info/` 已从版本控制移除**（`.gitignore` 忽略，本地文件保留）。
> 移除前做过一次验证：把两目录彻底删光后从零构建，产出的 wheel 与删除前
> **内容完全一致**（17 个条目、`.py` 内容联合指纹相同、大小相同，仅内部时间戳不同），
> 且测试照常全绿。所以清理这两个目录不会影响打包、安装或运行。
