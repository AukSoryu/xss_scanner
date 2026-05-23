"""
动态爬虫：支持浏览器复用、更丰富的链接提取、去重优化
"""
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urlunparse, parse_qs
from browser.playwright_engine import BrowserEngine
from config import Config
import time

class DynamicCrawler:
    def __init__(self, base_url, max_depth=Config.MAX_DEPTH):
        self.base_url = base_url
        self.max_depth = max_depth
        self.visited = set()          # 已访问URL（规范化后）
        self.urls = set()             # 最终收集到的所有URL
        self.browser_engine = None    # 复用浏览器实例

    def _normalize_url(self, url):
        """规范化URL：去除片段、排序query参数、统一域名小写"""
        parsed = urlparse(url)
        # 排序参数
        query = parse_qs(parsed.query)
        sorted_query = "&".join(f"{k}={v[0]}" for k, v in sorted(query.items()))
        normalized = parsed._replace(query=sorted_query, fragment="")
        return urlunparse(normalized)

    def extract_static_links(self, current_url, html):
        soup = BeautifulSoup(html, "html.parser")
        links = []
        for tag in soup.find_all("a", href=True):
            href = tag["href"]
            full_url = urljoin(current_url, href)
            links.append(full_url)
        return links

    def extract_dynamic_links(self, engine):
        """提取JS生成的链接、以及fetch/XHR请求中的URL（需要配合network hook）"""
        # 1. 从DOM中提取所有链接
        dom_links = engine.page.evaluate("""() => Array.from(document.links).map(a => a.href)""")
        # 2. 从网络日志中提取可能的新URL（可用于SPA发现）
        net_logs = engine.get_network_logs()
        extra_urls = []
        for log in net_logs:
            # 简单提取日志中的URL（格式：[FETCH] ["POST","/api/data"]）
            # 实际可更精细解析，这里简化
            if "http" in log:
                parts = log.split()
                for p in parts:
                    if p.startswith("http"):
                        extra_urls.append(p)
        return list(set(dom_links + extra_urls))

    def is_same_domain(self, url):
        return urlparse(url).netloc == urlparse(self.base_url).netloc

    def crawl(self, url, depth=0):
        if depth > self.max_depth:
            return
        norm_url = self._normalize_url(url)
        if norm_url in self.visited:
            return
        if len(self.visited) >= Config.MAX_URLS:
            return
        self.visited.add(norm_url)
        print(f"[Crawler] {url} (depth={depth})")

        # 复用浏览器实例
        if self.browser_engine is None:
            self.browser_engine = BrowserEngine(headless=Config.HEADLESS)
            self.browser_engine.start()
        engine = self.browser_engine

        # 重试机制
        for attempt in range(Config.RETRY_TIMES + 1):
            try:
                engine.goto(url, timeout=Config.BROWSER_WAIT_TIMEOUT)
                html = engine.page.content()
                break
            except Exception as e:
                if attempt == Config.RETRY_TIMES:
                    print(f"[-] 爬取失败 {url}: {e}")
                    return
                time.sleep(1)
        else:
            return

        # 提取链接
        static_links = self.extract_static_links(url, html)
        dynamic_links = self.extract_dynamic_links(engine)
        all_links = static_links + dynamic_links

        for link in all_links:
            if not self.is_same_domain(link):
                continue
            self.urls.add(link)
            self.crawl(link, depth + 1)

    def get_urls(self):
        # 关闭浏览器
        if self.browser_engine:
            self.browser_engine.close()
        return list(set(self.urls))   # 最终去重