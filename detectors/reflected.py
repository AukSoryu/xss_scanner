"""
反射型XSS检测：GET参数、表单（支持multipart）
"""
import re
import urllib.parse
from detectors.context import detect_context
from payloads.payload_manager import get_payloads_by_context, PROBE_PAYLOAD_HTML, PROBE_PAYLOAD_ATTR, PROBE_PAYLOAD_JS
from urllib.parse import urlparse, parse_qs, urlunparse, urlencode
import requests

def _replace_url_param(url, param, new_value):
    """安全替换URL中指定参数的值，不破坏结构"""
    parsed = urlparse(url)
    query_dict = parse_qs(parsed.query, keep_blank_values=True)
    if param in query_dict:
        query_dict[param] = [new_value]
    else:
        query_dict[param] = [new_value]
    new_query = urlencode(query_dict, doseq=True)
    return urlunparse(parsed._replace(query=new_query))

def test_reflected_xss(session, url, params, forms, extra_payloads=None):
    found = []

    # ========== GET 参数检测 ==========
    for param in params:
        # 探针选择：需要探测上下文，用三个不同探针分别检测更可靠
        # 但我们先使用一个最通用的HTML探针，然后根据上下文精确测试
        # 改进：同时发送三个请求？效率问题，这里先发送HTML探针，如果反射再细分
        probe_payload = PROBE_PAYLOAD_HTML
        probe_url = _replace_url_param(url, param, probe_payload)
        try:
            probe_resp = session.get(probe_url, timeout=10)
            contexts = detect_context(probe_resp.text, probe_payload)
            # 如果HTML探针没反射，尝试属性和JS探针
            if not contexts:
                # 尝试属性探针
                probe_url_attr = _replace_url_param(url, param, PROBE_PAYLOAD_ATTR)
                resp_attr = session.get(probe_url_attr, timeout=10)
                if PROBE_PAYLOAD_ATTR in resp_attr.text:
                    contexts.append("attribute")
                # 尝试JS探针
                probe_url_js = _replace_url_param(url, param, PROBE_PAYLOAD_JS)
                resp_js = session.get(probe_url_js, timeout=10)
                if PROBE_PAYLOAD_JS in resp_js.text:
                    contexts.append("javascript")

            for ctx in contexts:
                payload_list = get_payloads_by_context(ctx)
                for p in payload_list:
                    test_url = _replace_url_param(url, param, p)
                    resp = session.get(test_url, timeout=10)
                    if p in resp.text:   # 严格匹配，可改进为更智能检测
                        found.append((f"反射型-{ctx}", param, p, test_url))
        except Exception:
            pass

    # ========== 表单检测 ==========
    for form in forms:
        action = form["action"]
        method = form["method"].lower()
        inputs = form["inputs"]
        # 处理enctype（若需要，可扩展）
        enctype = form.get("enctype", "application/x-www-form-urlencoded")

        for param in inputs:
            # 探测上下文（与GET类似，使用HTML探针）
            probe_data = {param: PROBE_PAYLOAD_HTML}
            try:
                if method == "get":
                    probe_resp = session.get(action, params=probe_data, timeout=10)
                else:
                    if enctype == "multipart/form-data":
                        files = {param: (None, PROBE_PAYLOAD_HTML)}
                        probe_resp = session.post(action, files=files, timeout=10)
                    else:
                        probe_resp = session.post(action, data=probe_data, timeout=10)
                contexts = detect_context(probe_resp.text, PROBE_PAYLOAD_HTML)
                if not contexts:
                    # 尝试属性探针
                    probe_data_attr = {param: PROBE_PAYLOAD_ATTR}
                    if method == "get":
                        resp_a = session.get(action, params=probe_data_attr, timeout=10)
                    else:
                        resp_a = session.post(action, data=probe_data_attr, timeout=10)
                    if PROBE_PAYLOAD_ATTR in resp_a.text:
                        contexts.append("attribute")
                    # 尝试JS探针
                    probe_data_js = {param: PROBE_PAYLOAD_JS}
                    if method == "get":
                        resp_j = session.get(action, params=probe_data_js, timeout=10)
                    else:
                        resp_j = session.post(action, data=probe_data_js, timeout=10)
                    if PROBE_PAYLOAD_JS in resp_j.text:
                        contexts.append("javascript")

                for ctx in contexts:
                    payload_list = get_payloads_by_context(ctx)
                    for p in payload_list:
                        data = {param: p}
                        try:
                            if method == "get":
                                resp = session.get(action, params=data, timeout=10)
                            else:
                                if enctype == "multipart/form-data":
                                    files = {param: (None, p)}
                                    resp = session.post(action, files=files, timeout=10)
                                else:
                                    resp = session.post(action, data=data, timeout=10)
                            if p in resp.text:
                                found.append((f"反射型-表单-{ctx}", param, p, action))
                        except Exception:
                            pass
            except Exception:
                pass

    return found