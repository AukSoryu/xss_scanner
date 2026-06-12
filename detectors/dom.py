"""DOM 型 XSS 检测：支持 location.hash 和 location.search source。"""
import urllib.parse
import time
from browser.playwright_engine import BrowserEngine
from payloads.dom_payloads import DOM_PAYLOADS
from config import Config


def test_dom_xss(url, payloads=None):
    found = []
    if payloads is None:
        payloads = DOM_PAYLOADS
    if not Config.ENABLE_BROWSER:
        return found

    # 测试的source列表
    sources = [
        ("hash", lambda u, p: u + "#" + urllib.parse.quote(p)),
        ("search", lambda u, p: u + "?" + urllib.parse.quote(p) if "?" not in u else u + "&x=" + urllib.parse.quote(p)),
    ]

    try:
        with BrowserEngine(headless=Config.HEADLESS) as engine:
            # 注入hook（引擎自动为每个frame注入）
            for source_name, build_url in sources:
                for payload in payloads:
                    test_url = build_url(url, payload)
                    try:
                        engine.clear_logs()
                        engine.goto(test_url, timeout=Config.BROWSER_WAIT_TIMEOUT)
                        time.sleep(0.5)
                        sink_logs = engine.get_sink_logs()
                        for log in sink_logs:
                            if payload in log:
                                found.append(("DOM型-" + source_name, "sink", payload, test_url))
                                break
                    except Exception as exc:
                        print(f"[DOM] 测试失败 {test_url}: {exc}")
    except Exception as exc:
        print(f"[DOM] 浏览器初始化失败，跳过 DOM 检测: {exc}")
    return found


test_dom_xss.__test__ = False
