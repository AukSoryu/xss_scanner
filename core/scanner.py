"""
总调度器：爬取、扫描、去重、报告生成
支持：
- 多线程并发扫描
- Ctrl+C 中断保存进度
- Cookie / Header 导入
- 存储型检测需要 all_urls 参数
"""
import signal
import sys
import json
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from core.crawler import DynamicCrawler
from core.requester import get_session, import_cookies, import_headers
from utils.parser import extract_forms, extract_url_params
from utils.dedupe import ResultDeduplicator
from utils.logger import setup_logger
from detectors.reflected import test_reflected_xss
from detectors.stored import test_stored_xss
from detectors.dom import test_dom_xss
from core.reporter import generate_report
from config import Config


class XSSScanner:
    def __init__(self, target_url, cookie=None, headers=None):
        self.target_url = target_url
        self.session = get_session()
        # 导入 Cookie 和 Header
        if cookie:
            import_cookies(self.session, cookie)
        if headers:
            import_headers(self.session, headers)

        self.results = []
        self.dedupe = ResultDeduplicator()
        self.scanned_urls = set()
        self.all_urls = []          # 存储所有待扫描的URL
        self.should_stop = False
        self.logger = setup_logger("XSSScanner")

        # 进度文件路径
        safe_target = target_url.replace("://", "_").replace("/", "_").replace("?", "_")
        self.progress_file = f"results/{safe_target}_progress.json"

        # 注册信号处理
        signal.signal(signal.SIGINT, self.signal_handler)

    def signal_handler(self, sig, frame):
        self.logger.warning("收到中断信号，保存进度后退出...")
        self.should_stop = True
        self.save_progress()
        sys.exit(0)

    def save_progress(self):
        """保存当前扫描进度（已扫描URL和已发现结果）"""
        os.makedirs("results", exist_ok=True)
        data = {
            "scanned_urls": list(self.scanned_urls),
            "results": self.results,
            "target_url": self.target_url
        }
        with open(self.progress_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        self.logger.info(f"进度已保存至 {self.progress_file}")

    def load_progress(self):
        """加载之前未完成的扫描进度"""
        if os.path.exists(self.progress_file):
            try:
                with open(self.progress_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                # 仅当目标URL一致时才恢复
                if data.get("target_url") == self.target_url:
                    self.scanned_urls = set(data.get("scanned_urls", []))
                    self.results = data.get("results", [])
                    # 恢复去重集合
                    for r in self.results:
                        self.dedupe.is_duplicate(r)
                    self.logger.info(f"恢复进度: 已扫描 {len(self.scanned_urls)} 个页面，已有 {len(self.results)} 个结果")
                else:
                    self.logger.info("目标URL不同，不恢复旧进度")
            except Exception as e:
                self.logger.error(f"加载进度文件失败: {e}")

    def add_results(self, results):
        """添加扫描结果，自动去重"""
        for result in results:
            if not self.dedupe.is_duplicate(result):
                self.results.append(result)

    def scan_url(self, url):
        """扫描单个URL（反射、存储、DOM）"""
        if url in self.scanned_urls or self.should_stop:
            return
        self.scanned_urls.add(url)
        self.logger.info(f"[SCAN] {url}")

        try:
            resp = self.session.get(url, timeout=Config.TIMEOUT)
            html = resp.text
        except Exception as e:
            self.logger.error(f"页面请求失败: {url} - {e}")
            return

        # 提取表单和URL参数
        forms = extract_forms(url, html)
        params = extract_url_params(url)

        # 反射型检测
        reflected_results = test_reflected_xss(self.session, url, params, forms, [])
        self.add_results(reflected_results)

        # 存储型检测（需要传入所有URL列表，用于多页面验证）
        stored_results = test_stored_xss(self.session, url, forms, self.all_urls)
        self.add_results(stored_results)

        # DOM型检测
        dom_results = test_dom_xss(url, [])
        self.add_results(dom_results)

        # 每扫描完10个页面保存一次进度
        if len(self.scanned_urls) % 10 == 0:
            self.save_progress()

    def run(self):
        """主入口：爬取URL -> 并发扫描 -> 生成报告"""
        self.logger.info(f"开始扫描目标: {self.target_url}")
        self.load_progress()   # 尝试恢复进度

        # 1. 爬取所有同域URL
        if not self.scanned_urls:
            # 首次扫描，执行完整爬虫
            crawler = DynamicCrawler(self.target_url, max_depth=Config.MAX_DEPTH)
            crawler.crawl(self.target_url)
            urls = crawler.get_urls()
            if self.target_url not in urls:
                urls.append(self.target_url)
            self.all_urls = list(set(urls))
        else:
            # 已有部分扫描，仍需爬取全部URL，但过滤掉已扫描的
            crawler = DynamicCrawler(self.target_url, max_depth=Config.MAX_DEPTH)
            crawler.crawl(self.target_url)
            urls = crawler.get_urls()
            if self.target_url not in urls:
                urls.append(self.target_url)
            self.all_urls = [u for u in set(urls) if u not in self.scanned_urls]

        total_urls = len(self.scanned_urls) + len(self.all_urls)
        self.logger.info(f"共发现 {total_urls} 个页面，本次待扫描 {len(self.all_urls)} 个")

        # 2. 并发扫描
        with ThreadPoolExecutor(max_workers=Config.THREADS) as executor:
            futures = {executor.submit(self.scan_url, url): url for url in self.all_urls}
            for future in as_completed(futures):
                if self.should_stop:
                    executor.shutdown(wait=False)
                    break
                url = futures[future]
                try:
                    future.result()
                except Exception as e:
                    self.logger.error(f"扫描 {url} 时发生异常: {e}")

        # 3. 扫描完成
        self.logger.info(f"扫描结束，共发现 {len(self.results)} 个漏洞")
        generate_report(self.results, self.target_url)

        # 4. 删除进度文件（扫描完整）
        if os.path.exists(self.progress_file):
            os.remove(self.progress_file)