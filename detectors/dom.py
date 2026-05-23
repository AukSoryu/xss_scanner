"""
DOM型XSS检测：支持location.hash, location.search, 复用浏览器引擎，测试多个source
"""
import urllib.parse
import time
from browser.playwright_engine import BrowserEngine
from payloads.dom_payloads import DOM_PAYLOADS
from config import Config

def test_dom_xss(url, payloads=None):
    found = []
    if payloads is None:
        payloads = DOM_PAYLOADS

    # 测试的source列表
    sources = [
        ("hash", lambda u, p: u + "#" + urllib.parse.quote(p)),
        ("search", lambda u, p: u + "?" + urllib.parse.quote(p) if "?" not in u else u + "&x=" + urllib.parse.quote(p)),
    ]

    with BrowserEngine(headless=Config.HEADLESS) as engine:
        # 注入hook（引擎自动为每个frame注入）
        # 注意：引擎启动时已自动注入，无需额外调用
        for source_name, build_url in sources:
            for payload in payloads:
                test_url = build_url(url, payload)
                try:
                    engine.clear_logs()   # 清空之前日志
                    engine.goto(test_url, timeout=Config.BROWSER_WAIT_TIMEOUT)
                    time.sleep(0.5)       # 等待JS执行
                    sink_logs = engine.get_sink_logs()
                    for log in sink_logs:
                        # 检查payload是否出现在sink中
                        if payload in log:
                            found.append(("DOM型-" + source_name, "sink", payload, test_url))
                            break
                    # 也可以检查控制台报错等
                except Exception as e:
                    print(f"[DOM] 测试失败 {test_url}: {e}")
    return found