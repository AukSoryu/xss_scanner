"""存储型 XSS 检测：提交 payload 后，在已爬取页面中验证。"""
import time
from detectors.context import detect_context
from payloads.payload_manager import get_payloads_by_context, PROBE_PAYLOAD_HTML
from config import Config


def _submit_form(session, method, action, data, enctype):
    if method == "get":
        return session.get(action, params=data, timeout=Config.TIMEOUT)
    if enctype == "multipart/form-data":
        files = {name: (None, value) for name, value in data.items()}
        return session.post(action, files=files, timeout=Config.TIMEOUT)
    return session.post(action, data=data, timeout=Config.TIMEOUT)

def test_stored_xss(session, current_url, forms, all_urls, payloads=None):
    """
    all_urls: 爬虫收集的所有同域URL列表（用于验证存储型）
    """
    found = []

    for form in forms:
        action = form["action"]
        method = form["method"].lower()
        inputs = form["inputs"]
        enctype = form.get("enctype", "application/x-www-form-urlencoded")

        for param in inputs:
            # ---- 1. 探针提交 ----
            probe_data = {}
            for name in inputs:
                probe_data[name] = PROBE_PAYLOAD_HTML if name == param else "test"
            try:
                _submit_form(session, method, action, probe_data, enctype)
            except Exception:
                continue

            # 轮询等待（最多等待5秒，每隔1秒检查一次）
            verified_url = None
            for _ in range(5):
                time.sleep(1)
                # 在所有页面中寻找探针
                for test_url in all_urls:
                    try:
                        resp = session.get(test_url, timeout=Config.TIMEOUT)
                        if PROBE_PAYLOAD_HTML in resp.text:
                            verified_url = test_url
                            break
                    except Exception:
                        pass
                if verified_url:
                    break

            if not verified_url:
                # 未反射探针，无需继续
                # 清理测试数据（可选：再提交一次空值）
                continue

            # ---- 2. 获取上下文 ----
            try:
                resp_ctx = session.get(verified_url, timeout=Config.TIMEOUT)
                contexts = detect_context(resp_ctx.text, PROBE_PAYLOAD_HTML)
            except Exception:
                contexts = []

            # ---- 3. 精确payload攻击 ----
            for ctx in contexts:
                payload_list = get_payloads_by_context(ctx) if payloads is None else payloads
                for p in payload_list:
                    # 构造攻击数据，同时加入唯一标识以便清理
                    attack_data = {}
                    for name in inputs:
                        attack_data[name] = p if name == param else "test"
                    # 可选：添加额外字段用于清理
                    try:
                        _submit_form(session, method, action, attack_data, enctype)
                    except Exception:
                        continue

                    # 轮询验证
                    time.sleep(1)
                    for test_url in all_urls:
                        try:
                            resp = session.get(test_url, timeout=Config.TIMEOUT)
                            if p in resp.text:
                                found.append((f"存储型-{ctx}", param, p, action))
                                break
                        except Exception:
                            pass

            # ---- 4. 清理测试数据（可选：提交空值或删除请求）----
            # 这里简单提交一次空字符串
            clean_data = {name: "" for name in inputs}
            try:
                _submit_form(session, method, action, clean_data, enctype)
            except Exception:
                pass

    return found


test_stored_xss.__test__ = False
