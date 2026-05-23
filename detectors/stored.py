"""
存储型XSS检测：提交payload后，在所有已爬取页面中验证，支持轮询等待，自动清理
"""
import time
import random
from detectors.context import detect_context
from payloads.payload_manager import get_payloads_by_context, PROBE_PAYLOAD_HTML

def test_stored_xss(session, current_url, forms, all_urls, payloads=None):
    """
    all_urls: 爬虫收集的所有同域URL列表（用于验证存储型）
    """
    found = []
    # 生成唯一标识用于清理（避免误删其他数据）
    unique_tag = f"XSS{random.randint(1000,9999)}"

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
                if method == "get":
                    session.get(action, params=probe_data, timeout=10)
                else:
                    if enctype == "multipart/form-data":
                        files = {name: (None, probe_data[name]) for name in inputs}
                        session.post(action, files=files, timeout=10)
                    else:
                        session.post(action, data=probe_data, timeout=10)
            except Exception:
                continue

            # 轮询等待（最多等待5秒，每隔1秒检查一次）
            verified = False
            for _ in range(5):
                time.sleep(1)
                # 在所有页面中寻找探针
                for test_url in all_urls:
                    try:
                        resp = session.get(test_url, timeout=10)
                        if PROBE_PAYLOAD_HTML in resp.text:
                            verified = True
                            break
                    except:
                        pass
                if verified:
                    break

            if not verified:
                # 未反射探针，无需继续
                # 清理测试数据（可选：再提交一次空值）
                continue

            # ---- 2. 获取上下文 ----
            # 使用最初提交的页面或发现探针的页面获取上下文
            ctx_page = current_url  # 简化，可改进
            try:
                resp_ctx = session.get(ctx_page, timeout=10)
                contexts = detect_context(resp_ctx.text, PROBE_PAYLOAD_HTML)
            except:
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
                        if method == "get":
                            session.get(action, params=attack_data, timeout=10)
                        else:
                            if enctype == "multipart/form-data":
                                files = {name: (None, attack_data[name]) for name in inputs}
                                session.post(action, files=files, timeout=10)
                            else:
                                session.post(action, data=attack_data, timeout=10)
                    except:
                        continue

                    # 轮询验证
                    time.sleep(1)
                    for test_url in all_urls:
                        try:
                            resp = session.get(test_url, timeout=10)
                            if p in resp.text:
                                found.append((f"存储型-{ctx}", param, p, action))
                                break
                        except:
                            pass

            # ---- 4. 清理测试数据（可选：提交空值或删除请求）----
            # 这里简单提交一次空字符串
            clean_data = {name: "" for name in inputs}
            try:
                if method == "get":
                    session.get(action, params=clean_data, timeout=10)
                else:
                    session.post(action, data=clean_data, timeout=10)
            except:
                pass

    return found