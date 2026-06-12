from pathlib import Path
from playwright.sync_api import sync_playwright


SCRIPT_DIR = Path(__file__).resolve().parent


class BrowserEngine:
    def __init__(self, headless=True):
        self.headless = headless
        self.playwright = None
        self.browser = None
        self.context = None
        self.page = None
        self.console_messages = []
        self.network_logs = []
        self.requests = []   # 新增：记录所有网络请求

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def start(self):
        self.playwright = sync_playwright().start()
        self.browser = self.playwright.chromium.launch(headless=self.headless)
        self.context = self.browser.new_context()
        self.page = self.context.new_page()
        self.page.on("console", self.handle_console)
        # 新增：监听网络请求
        self.page.on("request", self.handle_request)
        self.page.on("framenavigated", self._inject_hooks_to_frame)

    def get_new_requests(self):
        """获取本次导航后新产生的网络请求（需配合监听，简化版返回network_logs）"""
        return self.network_logs

    def _inject_hooks_to_frame(self, frame):
        try:
            with open(SCRIPT_DIR / "sink_hook.js", "r", encoding="utf-8") as f:
                sink_script = f.read()
            with open(SCRIPT_DIR / "network_hook.js", "r", encoding="utf-8") as f:
                net_script = f.read()
            frame.add_script_tag(content=sink_script)
            frame.add_script_tag(content=net_script)
        except Exception:
            pass

    def handle_console(self, msg):
        text = msg.text
        self.console_messages.append(text)
        if "[FETCH]" in text or "[XHR]" in text:
            self.network_logs.append(text)

    def handle_request(self, request):
        """捕获所有网络请求（用于检测外带数据）"""
        self.requests.append({
            "url": request.url,
            "method": request.method,
            "headers": request.headers,
            "post_data": request.post_data
        })

    def goto(self, url, timeout=None):
        timeout_ms = timeout or 10000
        self.page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)

    def get_sink_logs(self):
        return [msg for msg in self.console_messages if "[XSS SINK]" in msg]

    def get_network_logs(self):
        return self.network_logs

    def get_requests(self):
        return self.requests

    def clear_logs(self):
        """清空日志（每次检测前调用）"""
        self.console_messages.clear()
        self.network_logs.clear()
        self.requests.clear()

    def close(self):
        if self.browser:
            self.browser.close()
            self.browser = None
        if self.playwright:
            self.playwright.stop()
            self.playwright = None
