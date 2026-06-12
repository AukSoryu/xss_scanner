"""全局配置：超时、深度、代理、请求头、并发等。"""

import os


def _env_bool(name, default):
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name, default):
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _env_float(name, default):
    try:
        return float(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


class Config:
    # 网络请求配置
    TIMEOUT = _env_float("XSS_TIMEOUT", 10)      # 请求超时（秒）
    RETRY_TIMES = _env_int("XSS_RETRY_TIMES", 2) # 重试次数
    DELAY = _env_float("XSS_DELAY", 0.5)         # 请求间隔（秒）
    VERIFY_SSL = _env_bool("XSS_VERIFY_SSL", True)
    USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
    ]
    # 代理配置（从环境变量读取，例如 export HTTP_PROXY=http://127.0.0.1:8080）
    PROXY = os.getenv("HTTP_PROXY") or os.getenv("HTTPS_PROXY") or None

    # 爬虫配置
    MAX_DEPTH = _env_int("XSS_MAX_DEPTH", 2)     # 最大爬取深度
    MAX_URLS = _env_int("XSS_MAX_URLS", 100)     # 最多爬取URL数量
    HEADLESS = _env_bool("XSS_HEADLESS", True)   # 浏览器无头模式
    ENABLE_BROWSER = _env_bool("XSS_ENABLE_BROWSER", True)
    BROWSER_WAIT_TIMEOUT = _env_int("XSS_BROWSER_WAIT_TIMEOUT", 10000)

    # 扫描配置
    THREADS = _env_int("XSS_THREADS", 4)         # 并发扫描线程数
    ENABLE_DOM = _env_bool("XSS_ENABLE_DOM", True)
    ENABLE_STORED = _env_bool("XSS_ENABLE_STORED", False)
    ENABLE_REFLECTED = _env_bool("XSS_ENABLE_REFLECTED", True)
    ENABLE_VERIFY = _env_bool("XSS_ENABLE_VERIFY", False)
    VERIFY_WAIT_MS = _env_int("XSS_VERIFY_WAIT_MS", 800)
    SAVE_SCREENSHOTS = _env_bool("XSS_SAVE_SCREENSHOTS", True)
    LOG_LEVEL = os.getenv("XSS_LOG_LEVEL", "INFO")
    OUTPUT_FORMAT = os.getenv("XSS_OUTPUT_FORMAT", "csv,json,html,sarif")
    RESULTS_DIR = os.getenv("XSS_RESULTS_DIR", "results")
    MAX_PAYLOADS_PER_CONTEXT = _env_int("XSS_MAX_PAYLOADS_PER_CONTEXT", 12)
    PRODUCTION_MODE = _env_bool("XSS_PRODUCTION_MODE", False)
    REQUIRE_CONFIRM = _env_bool("XSS_REQUIRE_CONFIRM", True)
    READ_ONLY = _env_bool("XSS_READ_ONLY", True)
    REQUEST_BUDGET = _env_int("XSS_REQUEST_BUDGET", 500)
    ALLOWED_HOSTS = [host.strip() for host in os.getenv("XSS_ALLOWED_HOSTS", "").split(",") if host.strip()]
    INCLUDE_PATHS = [path.strip() for path in os.getenv("XSS_INCLUDE_PATHS", "").split(",") if path.strip()]
    EXCLUDE_PATHS = [path.strip() for path in os.getenv("XSS_EXCLUDE_PATHS", "").split(",") if path.strip()]

    # 探针Payload（按上下文区分）
    PROBE_PAYLOAD_HTML = "<XSSPROBE123>"
    PROBE_PAYLOAD_ATTR = "\" onmouseover=XSSPROBE123 "
    PROBE_PAYLOAD_JS = "\";XSSPROBE123;//"
