# XSS Scanner - 自动化跨站脚本漏洞扫描器

一款功能完整的 XSS 漏洞扫描器，支持反射型、存储型、DOM 型 XSS 检测，具备动态爬虫、上下文感知 Payload、并发扫描、中断恢复、多格式报告等高级特性。

## 功能特点

- **动态爬虫**：基于 Playwright，支持 JavaScript 渲染、SPA 页面、动态链接提取。
- **三种 XSS 检测**：
  - 反射型：GET 参数、表单（含 `multipart/form-data`）
  - 存储型：提交后多页面验证，自动清理测试数据
  - DOM 型：Hook 常见 Sink（`innerHTML`, `eval`, `setTimeout` 等），测试多种 Source（`hash`, `search`）
- **上下文感知**：自动识别 Payload 注入位置（HTML、属性、JS），选择精准 Payload。
- **智能 Payload 库**：包含大小写绕过、HTML 实体、Unicode 编码等变种。
- **高效扫描**：支持并发线程、断点续扫（`Ctrl+C` 保存进度）。
- **报告生成**：CSV + JSON 格式，包含漏洞类型、风险等级、修复建议。
- **灵活配置**：超时、深度、代理、User-Agent、Cookie/Header 导入。

## 安装

### 1. 克隆项目

```bash
git clone https://github.com/AukSoryu/xss_scanner.git
cd xss_scanner
```

### 2. 安装依赖

创建 `requirements.txt`（若不存在）：

```tex
requests
beautifulsoup4
playwright
```

然后执行：

```bash
pip install -r requirements.txt
playwright install chromium
```

## 配置

编辑 `config.py` 可调整以下参数：

| 参数            | 默认值       | 说明                                          |
| :-------------- | :----------- | :-------------------------------------------- |
| `TIMEOUT`       | 10           | HTTP 请求超时（秒）                           |
| `RETRY_TIMES`   | 2            | 请求重试次数                                  |
| `MAX_DEPTH`     | 2            | 爬虫最大深度                                  |
| `MAX_URLS`      | 100          | 最大爬取页面数                                |
| `THREADS`       | 4            | 并发扫描线程数                                |
| `HEADLESS`      | True         | 浏览器无头模式（设为 False 可观察浏览器动作） |
| `PROXY`         | `None`       | HTTP/HTTPS 代理（支持环境变量 `HTTP_PROXY`）  |
| `USER_AGENTS`   | [...]        | 随机 User-Agent 列表                          |
| `LOG_LEVEL`     | `"INFO"`     | 日志级别（未完全集成，预留）                  |
| `OUTPUT_FORMAT` | `"csv,json"` | 报告输出格式                                  |

通过环境变量设置代理：

```bash
export HTTP_PROXY=http://127.0.0.1:8080
```

## 使用

### 基本扫描

```bash
python main.py http://testphp.vulnweb.com
```

### 带 Cookie 扫描

```bash
# 字符串形式
python main.py http://example.com --cookie "sessionid=abc123; user=admin"

# 从文件读取（每行 name=value）
python main.py http://example.com --cookie cookies.txt
```

### 带自定义 Headers（JSON 文件）

```bash
# headers.json 内容：{"Authorization": "Bearer token", "X-Custom": "value"}
python main.py http://example.com --headers headers.json
```

### 扫描过程控制

- 按 `Ctrl+C` 会保存当前进度到 `results/` 目录。
- 再次运行相同目标 URL 会自动恢复进度，继续扫描未完成的页面。
- 扫描完成后进度文件自动删除。

### 输出报告

扫描结束后在 `results/` 目录下生成两个文件：

- **`主机名_时间戳.csv`**：表格形式，包含类型、注入位置、Payload、URL、风险等级、修复建议。
- **`主机名_时间戳.json`**：结构化数据，便于二次处理。

## 检测原理简述

1. **爬虫**：使用 Playwright 访问目标，提取所有同域链接（含 JS 动态生成）。
2. **参数提取**：从每个页面的 URL 查询参数和表单中识别注入点。
3. **上下文探测**：发送探针 Payload（如 `<XSSPROBE123>`），分析返回内容确定注入点所处的上下文（HTML / 属性 / JS）。
4. **精准攻击**：根据上下文选择对应的 Payload 列表，逐个测试并观察是否反射或执行。
5. **存储型验证**：提交 Payload 后，遍历所有已发现页面，轮询等待出现，防止异步存储。
6. **DOM 型检测**：通过浏览器 Hook 监控 Sink 函数，注入包含 `location.hash`/`search` 的 Payload，检查是否有数据流入危险 Sink。

## 扩展开发

- **添加新 Payload**：在 `payloads/` 对应的 `*_payloads.py` 文件列表中追加即可。
- **添加新上下文**：修改 `detectors/context.py` 中的 `detect_context` 函数。
- **添加新 Sink Hook**：编辑 `browser/sink_hook.js`，在 `sinkProps` 数组中增加属性名或函数名。

## 注意事项

- 扫描目标需获得授权，仅用于合法安全测试。

  > **严禁** 用于任何未经授权的扫描、攻击或数据窃取行为。
  >
  > **使用本工具即表示你已阅读、理解并同意** [完整免责声明](DISCLAIMER.md) 中的所有条款。
  > 任何违法违规行为由使用者自行承担全部法律责任，开发者不承担任何连带责任。

- 高并发（`THREADS` 较大）可能对目标服务器造成压力，请谨慎设置。

- 存储型检测会在目标数据库中插入测试数据（如 `XSSPROBE123`），建议在测试环境使用。

- 若需扫描 HTTPS 站点且证书无效，可设置 `VERIFY_SSL = False`。

## 许可证

本项目采用 [MIT License](LICENSE) 开源。  

## 致谢与作者

- **作者**：AukSoryu · https://github.com/AukSoryu  

- **学习交流** ：欢迎大佬带带刚入行的小白

  ![mywechat](README.assets/mywechat.png)

- **开源精神**：欢迎 Star、Fork、提 Issue 或 PR，一起让这个工具更安全、更强大。

**⭐ 如果你觉得这个项目有帮助，请给它一个 Star —— 这是对作者最大的鼓励！**

