# Rotor Goddess Linux

这是根据 Rotor Goddess 1.2.6 的配置格式、静态常量和逆向行为模型编写的 Linux 兼容实现。它不是原始 Cython 源码的逐行反编译产物。

## 当前能力

- 单 URL 与批量 URL 扫描
- 兼容原版 `--cer`、`--time`、`--url`、`--proxy`、`--sleep`、`--scan` 参数语义
- HTML/JavaScript URL、接口、参数和 source map 提取
- 有界递归 JavaScript 资产队列，支持父 JS 相对路径、动态 import 和常见 Webpack chunk 映射
- 同域范围控制、并发请求、状态码/长度/重复页面过滤
- 常见凭据泄露、云密钥、SQL 报错、SSRF 参数、上传/登录/API 威胁匹配
- CMS/服务器指纹、JSON 与 HTML 报告
- `--discover` 路径证据提取、有界候选生成、404基线识别和验证后回扫
- 可选 Playwright 动态收集 script/fetch/XHR/frame，并只读枚举 Vue Router 运行时路由
- 调用同源 Go `wxapkg` Linux 二进制解包小程序包

## 安装

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install ./rotor_goddess_linux-1.2.6.post10-py3-none-manylinux_2_17_x86_64.whl
```

可选功能：

```bash
pip install './rotor_goddess_linux-1.2.6.post10-py3-none-manylinux_2_17_x86_64.whl[dynamic,ai]'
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

发现模式会保留 JS 片段来源，并区分应用挂载路径、Vue 页面路由、API 客户端 baseURL 和 endpoint。同一客户端实例的 baseURL 与调用 endpoint 会直接组合；可信 API 前缀也可与明显的后端路径形态进行受控推断，普通页面路由不会成为 API 前缀。

候选验证会按目标应用路径和候选首段分别建立 soft-404 基线，比较正文、规范化正文、HTML 标题和静态资源结构。返回同一 SPA 首页的伪 200、HTML 冒充的 JavaScript 响应以及重复正文不会继续进入接口和子脚本提取流程。

JavaScript 资产使用独立预算，不受页面 `--scan` 深度限制。`--max-scripts` 控制最多抓取的 JS/source map 数量，`--script-depth` 控制父 JS 到懒加载子 JS 的递归深度。

`--dynamic` 会把浏览器真实观察到的 script、fetch、XHR 和 frame URL 回灌到同一发现流程，并将 Vue Router 的 `getRoutes()`/route config 结果写入 `runtime_routes`。运行时枚举不会清空路由守卫、修改 meta 或主动导航。

JSON 报告中的 `discovery_candidates` 会记录：

- 候选 URL 与分数
- 组成片段与生成理由
- 是否探测、是否判定有效
- HTTP 状态、最终 URL、长度及错误原因
- 候选类型和用于判断 soft-404 的基线 URL

`endpoint_evidence` 会在不增加新输出文件的前提下，为接口标记 `runtime-confirmed`、`runtime-script-derived`、`static-extracted` 或 `validated-*` 来源，并记录方法、置信度和验证状态。运行时路由中的参数和通配符会通过 `is_template` 标记为路由模板。

## 兼容写法

```bash
rotor-goddess 'https://example.test--cer--time=5--scan=3'
```

主动 SQL 报错探测默认关闭，需要时显式使用 `--active`。`--discover` 会产生额外路径请求，但不启用 SQL 探测。

## 配置

wheel 内置：

- `rotor_goddess/data/settings.txt`
- `rotor_goddess/data/headers.txt`

可通过 `--settings` 和 `--headers` 指向自定义文件。
