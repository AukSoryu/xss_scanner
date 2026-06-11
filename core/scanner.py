"""Scan orchestration: crawling, checks, dedupe, progress, and reports."""

import json
import os
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from config import Config
from core.crawler import DynamicCrawler, StaticCrawler
from core.reporter import generate_report
from core.requester import clone_session, get_session, import_cookies, import_headers
from core.safety import SafetyController, SafetyPolicy
from detectors.dom import test_dom_xss
from detectors.reflected import test_reflected_xss
from detectors.stored import test_stored_xss
from utils.dedupe import ResultDeduplicator
from utils.logger import setup_logger
from utils.parser import extract_forms, extract_url_params


class XSSScanner:
    def __init__(self, target_url, cookie=None, headers=None):
        self.target_url = target_url
        self.base_session = get_session()

        if cookie:
            import_cookies(self.base_session, cookie)
        if headers:
            import_headers(self.base_session, headers)

        self.results = []
        self.dedupe = ResultDeduplicator()
        self.scanned_urls = set()
        self.all_urls = []
        self.should_stop = False
        self.lock = threading.Lock()
        self.logger = setup_logger("XSSScanner", Config.LOG_LEVEL)
        self.safety = SafetyController(
            SafetyPolicy(
                target_url=target_url,
                production_mode=Config.PRODUCTION_MODE,
                allowed_hosts=Config.ALLOWED_HOSTS,
                include_paths=Config.INCLUDE_PATHS,
                exclude_paths=Config.EXCLUDE_PATHS,
                read_only=Config.READ_ONLY,
                request_budget=Config.REQUEST_BUDGET,
            )
        )

        os.makedirs(Config.RESULTS_DIR, exist_ok=True)
        safe_target = self._safe_target_name(target_url)
        self.progress_file = os.path.join(Config.RESULTS_DIR, f"{safe_target}_progress.json")

        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, self.signal_handler)

    @staticmethod
    def _safe_target_name(url):
        parsed = urlparse(url)
        host = parsed.netloc.replace(":", "_") or "target"
        path = parsed.path.strip("/").replace("/", "_")
        return "_".join(part for part in [host, path] if part)

    def signal_handler(self, sig, frame):
        self.logger.warning("收到中断信号，保存进度后退出...")
        self.should_stop = True
        self.save_progress()
        sys.exit(0)

    def save_progress(self):
        """保存当前扫描进度。"""
        data = {
            "scanned_urls": sorted(self.scanned_urls),
            "results": self.results,
            "target_url": self.target_url,
        }
        with self.lock:
            with open(self.progress_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        self.logger.info("进度已保存至 %s", self.progress_file)

    def load_progress(self):
        """加载之前未完成的扫描进度。"""
        if not os.path.exists(self.progress_file):
            return

        try:
            with open(self.progress_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("target_url") != self.target_url:
                self.logger.info("目标 URL 不同，不恢复旧进度")
                return

            self.scanned_urls = set(data.get("scanned_urls", []))
            self.results = data.get("results", [])
            for result in self.results:
                self.dedupe.is_duplicate(result)
            self.logger.info(
                "恢复进度: 已扫描 %s 个页面，已有 %s 个结果",
                len(self.scanned_urls),
                len(self.results),
            )
        except Exception as exc:
            self.logger.error("加载进度文件失败: %s", exc)

    def add_results(self, results):
        """添加扫描结果，自动去重。"""
        with self.lock:
            for result in results:
                if not self.dedupe.is_duplicate(result):
                    self.results.append(result)

    def crawl_urls(self):
        """Crawl URLs and gracefully fall back to static crawling."""
        if Config.ENABLE_BROWSER:
            try:
                crawler = DynamicCrawler(self.target_url, max_depth=Config.MAX_DEPTH, safety=self.safety)
                crawler.crawl(self.target_url)
                urls = crawler.get_urls()
            except Exception as exc:
                self.logger.warning("动态爬虫失败，降级为静态爬虫: %s", exc)
                urls = StaticCrawler(self.base_session, self.target_url, Config.MAX_DEPTH, safety=self.safety).crawl()
        else:
            urls = StaticCrawler(self.base_session, self.target_url, Config.MAX_DEPTH, safety=self.safety).crawl()

        if self.target_url not in urls:
            urls.append(self.target_url)
        return sorted(set(urls))

    def scan_url(self, url):
        """扫描单个 URL。"""
        with self.lock:
            if url in self.scanned_urls or self.should_stop:
                return
            self.scanned_urls.add(url)

        self.logger.info("[SCAN] %s", url)
        session = clone_session(self.base_session)
        decision = self.safety.check_url(url)
        if not decision.allowed:
            self.logger.info("[SKIP] %s - %s", url, decision.reason)
            return

        try:
            if not self.safety.consume_request():
                self.logger.warning("请求预算已耗尽，跳过: %s", url)
                return
            resp = session.get(url, timeout=Config.TIMEOUT)
            resp.raise_for_status()
            html = resp.text
        except Exception as exc:
            self.logger.error("页面请求失败: %s - %s", url, exc)
            return

        forms = extract_forms(url, html)
        forms = [form for form in forms if self.safety.check_form(form).allowed]
        params = extract_url_params(url)

        if Config.ENABLE_REFLECTED:
            reflected_results = test_reflected_xss(session, url, params, forms, safety=self.safety)
            self.add_results(reflected_results)

        if Config.ENABLE_STORED:
            stored_results = test_stored_xss(session, url, forms, self.all_urls)
            self.add_results(stored_results)

        if Config.ENABLE_DOM:
            dom_results = test_dom_xss(url)
            self.add_results(dom_results)

        if Config.DELAY:
            time.sleep(Config.DELAY)

        with self.lock:
            scanned_count = len(self.scanned_urls)
        if scanned_count % 10 == 0:
            self.save_progress()

    def run(self):
        """主入口：爬取 URL -> 并发扫描 -> 生成报告。"""
        self.logger.info("开始扫描目标: %s", self.target_url)
        self._confirm_scope()
        self.load_progress()

        crawled_urls = self.crawl_urls()
        self.all_urls = [url for url in crawled_urls if url not in self.scanned_urls]

        total_urls = len(self.scanned_urls) + len(self.all_urls)
        self.logger.info("共发现 %s 个页面，本次待扫描 %s 个", total_urls, len(self.all_urls))

        with ThreadPoolExecutor(max_workers=Config.THREADS) as executor:
            futures = {executor.submit(self.scan_url, url): url for url in self.all_urls}
            for future in as_completed(futures):
                if self.should_stop:
                    executor.shutdown(wait=False, cancel_futures=True)
                    break

                url = futures[future]
                try:
                    future.result()
                except Exception as exc:
                    self.logger.error("扫描 %s 时发生异常: %s", url, exc)

        self.logger.info("扫描结束，共发现 %s 个漏洞", len(self.results))
        report_paths = generate_report(self.results, self.target_url, safety_summary=self.safety.summary())

        if os.path.exists(self.progress_file):
            os.remove(self.progress_file)

        return report_paths

    def _confirm_scope(self):
        if not Config.PRODUCTION_MODE or not Config.REQUIRE_CONFIRM:
            return

        summary = self.safety.summary()["policy"]
        message = (
            "\n生产安全模式已启用，请确认你拥有授权。\n"
            f"目标: {self.target_url}\n"
            f"允许 Host: {', '.join(summary['allowed_hosts'])}\n"
            f"包含路径: {', '.join(summary['include_paths'])}\n"
            f"排除路径: {', '.join(summary['exclude_paths']) or '(无)'}\n"
            f"只读模式: {summary['read_only']}\n"
            f"请求预算: {summary['request_budget']}\n"
            "输入 YES 继续: "
        )
        answer = input(message)
        if answer.strip() != "YES":
            raise SystemExit("用户未确认授权范围，扫描已取消。")
