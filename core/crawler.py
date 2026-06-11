"""Crawlers for static HTML pages and JavaScript-rendered pages."""

import time
from collections import deque
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

from browser.playwright_engine import BrowserEngine
from config import Config


def normalize_url(url):
    """Normalize URL for dedupe: drop fragments and sort query parameters."""
    parsed = urlparse(url)
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)), doseq=True)
    normalized = parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
        query=query,
        fragment="",
    )
    return urlunparse(normalized)


class StaticCrawler:
    """Simple same-domain crawler that does not require a browser."""

    def __init__(self, session, base_url, max_depth=Config.MAX_DEPTH, safety=None):
        self.session = session
        self.base_url = base_url
        self.max_depth = max_depth
        self.safety = safety
        self.base_netloc = urlparse(base_url).netloc.lower()
        self.visited = set()
        self.urls = set()

    def is_same_domain(self, url):
        return urlparse(url).netloc.lower() == self.base_netloc

    def extract_links(self, current_url, html):
        soup = BeautifulSoup(html, "html.parser")
        links = []
        for tag in soup.find_all(["a", "area"], href=True):
            links.append(urljoin(current_url, tag["href"]))
        return links

    def crawl(self):
        queue = deque([(self.base_url, 0)])

        while queue and len(self.visited) < Config.MAX_URLS:
            current_url, depth = queue.popleft()
            normalized = normalize_url(current_url)

            if normalized in self.visited or depth > self.max_depth:
                continue
            if self.safety and not self.safety.check_url(normalized).allowed:
                continue

            self.visited.add(normalized)
            self.urls.add(normalized)

            try:
                if self.safety and not self.safety.consume_request():
                    break
                resp = self.session.get(current_url, timeout=Config.TIMEOUT)
                resp.raise_for_status()
            except Exception:
                continue

            for link in self.extract_links(current_url, resp.text):
                normalized_link = normalize_url(link)
                if not self.is_same_domain(normalized_link):
                    continue
                if self.safety and not self.safety.check_url(normalized_link).allowed:
                    continue
                if normalized_link in self.visited:
                    continue
                self.urls.add(normalized_link)
                queue.append((normalized_link, depth + 1))

        return list(self.urls)


class DynamicCrawler:
    def __init__(self, base_url, max_depth=Config.MAX_DEPTH, safety=None):
        self.base_url = base_url
        self.max_depth = max_depth
        self.safety = safety
        self.visited = set()
        self.urls = set()
        self.browser_engine = None

    def _normalize_url(self, url):
        return normalize_url(url)

    def extract_static_links(self, current_url, html):
        soup = BeautifulSoup(html, "html.parser")
        links = []
        for tag in soup.find_all(["a", "area"], href=True):
            links.append(urljoin(current_url, tag["href"]))
        return links

    def extract_dynamic_links(self, engine):
        """Extract DOM links and absolute URLs observed in console network logs."""
        dom_links = engine.page.evaluate("() => Array.from(document.links).map(a => a.href)")
        net_logs = engine.get_network_logs()
        extra_urls = []
        for log in net_logs:
            for part in log.split():
                if part.startswith(("http://", "https://")):
                    extra_urls.append(part)
        return list(set(dom_links + extra_urls))

    def is_same_domain(self, url):
        return urlparse(url).netloc.lower() == urlparse(self.base_url).netloc.lower()

    def crawl(self, url, depth=0):
        if depth > self.max_depth:
            return

        norm_url = self._normalize_url(url)
        if norm_url in self.visited:
            return
        if self.safety and not self.safety.check_url(norm_url).allowed:
            return
        if len(self.visited) >= Config.MAX_URLS:
            return

        self.visited.add(norm_url)
        self.urls.add(norm_url)

        if self.browser_engine is None:
            self.browser_engine = BrowserEngine(headless=Config.HEADLESS)
            self.browser_engine.start()
        engine = self.browser_engine

        html = None
        for attempt in range(Config.RETRY_TIMES + 1):
            try:
                if self.safety and not self.safety.consume_request():
                    return
                engine.goto(url, timeout=Config.BROWSER_WAIT_TIMEOUT)
                html = engine.page.content()
                break
            except Exception:
                if attempt == Config.RETRY_TIMES:
                    return
                time.sleep(1)

        all_links = self.extract_static_links(url, html) + self.extract_dynamic_links(engine)

        for link in all_links:
            norm_link = self._normalize_url(link)
            if not self.is_same_domain(norm_link):
                continue
            if self.safety and not self.safety.check_url(norm_link).allowed:
                continue
            self.urls.add(norm_link)
            self.crawl(norm_link, depth + 1)

    def get_urls(self):
        if self.browser_engine:
            self.browser_engine.close()
            self.browser_engine = None
        return list(self.urls)
