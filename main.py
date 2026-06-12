"""Command line entry point for the XSS scanner."""

import argparse
import threading
from urllib.parse import urlparse

from config import Config
from core.scanner import XSSScanner
from demo_target import run_demo_server


def normalize_target_url(raw_url):
    """Normalize and validate the target URL."""
    target = raw_url.strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target

    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise argparse.ArgumentTypeError("target must be a valid http(s) URL")

    return target


def parse_args():
    parser = argparse.ArgumentParser(description="XSS Scanner")
    parser.add_argument("url", nargs="?", type=normalize_target_url, help="目标 URL")
    parser.add_argument("--demo", action="store_true", help="启动本地演示靶场并自动扫描")
    parser.add_argument("--cookie", help="Cookie 字符串或文件路径")
    parser.add_argument("--headers", help="Headers JSON 字符串或文件路径")
    parser.add_argument("--threads", type=int, help="并发扫描线程数")
    parser.add_argument("--timeout", type=float, help="HTTP 请求超时（秒）")
    parser.add_argument("--max-depth", type=int, help="爬虫最大深度")
    parser.add_argument("--max-urls", type=int, help="最多爬取 URL 数量")
    parser.add_argument("--delay", type=float, help="每个请求后的延迟（秒）")
    parser.add_argument("--proxy", help="HTTP/HTTPS 代理")
    parser.add_argument(
        "--mode",
        choices=["all", "reflected", "stored", "dom"],
        default="all",
        help="扫描模式",
    )
    parser.add_argument("--verify-browser", action="store_true", help="用浏览器验证 payload 是否真实执行")
    parser.add_argument("--no-verify-browser", action="store_true", help="关闭浏览器执行验证")
    parser.add_argument("--no-browser", action="store_true", help="禁用 Playwright 爬虫和 DOM 检测")
    parser.add_argument("--no-dom", action="store_true", help="禁用 DOM 型检测")
    parser.add_argument("--enable-stored", action="store_true", help="启用存储型检测（会提交表单测试数据）")
    parser.add_argument("--output-format", help="报告格式，逗号分隔：csv,json,html,sarif")
    parser.add_argument("--max-payloads", type=int, help="每种上下文最多测试的 payload 数")
    parser.add_argument("--production-safe", action="store_true", help="启用生产安全模式：只读、预算、危险路径拦截")
    parser.add_argument("--allow-mutation", action="store_true", help="允许提交非 GET 表单（生产环境慎用）")
    parser.add_argument("--allowed-host", action="append", help="允许扫描的 host，可重复传入")
    parser.add_argument("--include-path", action="append", help="允许扫描的路径 glob，例如 /app/*")
    parser.add_argument("--exclude-path", action="append", help="排除扫描的路径 glob，例如 /logout*")
    parser.add_argument("--request-budget", type=int, help="最多发起的 HTTP 请求预算")
    parser.add_argument("--yes", action="store_true", help="跳过生产安全模式确认提示")
    parser.add_argument("--no-verify-ssl", action="store_true", help="关闭 SSL 证书校验")
    parser.add_argument("--results-dir", help="报告和进度文件输出目录")
    return parser.parse_args()


def apply_cli_overrides(args):
    if args.threads is not None:
        Config.THREADS = max(1, args.threads)
    if args.timeout is not None:
        Config.TIMEOUT = max(0.1, args.timeout)
    if args.max_depth is not None:
        Config.MAX_DEPTH = max(0, args.max_depth)
    if args.max_urls is not None:
        Config.MAX_URLS = max(1, args.max_urls)
    if args.delay is not None:
        Config.DELAY = max(0, args.delay)
    if args.proxy:
        Config.PROXY = args.proxy
    if args.mode != "all":
        Config.ENABLE_REFLECTED = args.mode == "reflected"
        Config.ENABLE_STORED = args.mode == "stored"
        Config.ENABLE_DOM = args.mode == "dom"
    if args.no_browser:
        Config.ENABLE_BROWSER = False
        Config.ENABLE_DOM = False
        Config.ENABLE_VERIFY = False
    if args.no_dom:
        Config.ENABLE_DOM = False
    if args.enable_stored:
        Config.ENABLE_STORED = True
    if args.verify_browser:
        Config.ENABLE_VERIFY = True
        Config.ENABLE_BROWSER = True
    if args.no_verify_browser:
        Config.ENABLE_VERIFY = False
    if args.output_format:
        Config.OUTPUT_FORMAT = args.output_format
    if args.max_payloads is not None:
        Config.MAX_PAYLOADS_PER_CONTEXT = max(1, args.max_payloads)
    if args.production_safe:
        Config.PRODUCTION_MODE = True
        Config.READ_ONLY = True
        Config.ENABLE_STORED = False
        Config.THREADS = min(Config.THREADS, 2)
        Config.MAX_DEPTH = min(Config.MAX_DEPTH, 1)
        Config.MAX_URLS = min(Config.MAX_URLS, 50)
        Config.DELAY = max(Config.DELAY, 1)
    if args.allow_mutation:
        Config.READ_ONLY = False
    if args.allowed_host:
        Config.ALLOWED_HOSTS = args.allowed_host
    if args.include_path:
        Config.INCLUDE_PATHS = args.include_path
    if args.exclude_path:
        Config.EXCLUDE_PATHS = args.exclude_path
    if args.request_budget is not None:
        Config.REQUEST_BUDGET = max(1, args.request_budget)
    if args.yes:
        Config.REQUIRE_CONFIRM = False
    if args.no_verify_ssl:
        Config.VERIFY_SSL = False
    if args.results_dir:
        Config.RESULTS_DIR = args.results_dir


def main():
    args = parse_args()
    if not args.demo and not args.url:
        raise SystemExit("必须提供目标 URL，或使用 --demo 启动本地演示")

    apply_cli_overrides(args)

    if args.demo:
        server = run_demo_server()
        host, port = server.server_address
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        Config.ENABLE_REFLECTED = True
        Config.ENABLE_BROWSER = True
        Config.ENABLE_VERIFY = True
        Config.ENABLE_DOM = False
        Config.ENABLE_STORED = False
        Config.THREADS = 1
        Config.MAX_DEPTH = max(Config.MAX_DEPTH, 1)
        Config.MAX_PAYLOADS_PER_CONTEXT = min(Config.MAX_PAYLOADS_PER_CONTEXT, 3)
        target = f"http://{host}:{port}/?q=seed"
        print(f"[demo] target: {target}")
        try:
            paths = XSSScanner(target, cookie=args.cookie, headers=args.headers).run()
        finally:
            server.shutdown()
        print("[demo] reports:")
        for name, path in paths.items():
            print(f"  {name}: {path}")
        return

    scanner = XSSScanner(args.url, cookie=args.cookie, headers=args.headers)
    scanner.run()


if __name__ == "__main__":
    main()
