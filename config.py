"""
全局配置：超时、深度、代理、请求头、并发等
"""

import os

class Config:
    # 网络请求配置
    TIMEOUT = 10                # 请求超时（秒）
    RETRY_TIMES = 2             # 重试次数
    DELAY = 0.5                 # 请求间隔（秒）
    VERIFY_SSL = False          # 是否验证SSL证书
    USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
    ]
    # 代理配置（从环境变量读取，例如 export HTTP_PROXY=http://127.0.0.1:8080）
    PROXY = os.getenv("HTTP_PROXY") or os.getenv("HTTPS_PROXY") or None

    # 爬虫配置
    MAX_DEPTH = 2               # 最大爬取深度
    MAX_URLS = 100              # 最多爬取URL数量
    HEADLESS = True             # 浏览器无头模式
    BROWSER_WAIT_TIMEOUT = 10000  # 页面加载超时（毫秒）

    # 扫描配置
    THREADS = 4                 # 并发扫描线程数
    LOG_LEVEL = "INFO"          # 日志级别
    OUTPUT_FORMAT = "csv,json"  # 报告格式（逗号分隔）

    # 探针Payload（按上下文区分）
    PROBE_PAYLOAD_HTML = "<XSSPROBE123>"
    PROBE_PAYLOAD_ATTR = "\" onmouseover=XSSPROBE123 "
    PROBE_PAYLOAD_JS = "\";XSSPROBE123;//"