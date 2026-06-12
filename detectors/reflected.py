"""反射型 XSS 检测：GET 参数、表单（支持 multipart）。"""

import time
from browser.xss_verifier import verify_url_execution
from core.finding import make_finding
from detectors.context import detect_context
from payloads.payload_manager import get_payloads_by_context, PROBE_PAYLOAD_HTML, PROBE_PAYLOAD_ATTR, PROBE_PAYLOAD_JS
from urllib.parse import urlparse, parse_qs, urlunparse, urlencode
from config import Config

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

def _guarded_get(session, url, safety=None, **kwargs):
    if safety and not safety.consume_request():
        raise RuntimeError("request budget exceeded")
    return session.get(url, **kwargs)


def _submit_form(session, method, action, data, enctype, safety=None):
    if safety and not safety.consume_request():
        raise RuntimeError("request budget exceeded")
    if method == "get":
        return session.get(action, params=data, timeout=Config.TIMEOUT)
    if enctype == "multipart/form-data":
        files = {name: (None, value) for name, value in data.items()}
        return session.post(action, files=files, timeout=Config.TIMEOUT)
    return session.post(action, data=data, timeout=Config.TIMEOUT)


def _build_form_data(inputs, target_param, value):
    return {name: value if name == target_param else "test" for name in inputs}


def _evidence_snippet(text, payload, radius=120):
    index = text.find(payload)
    if index == -1:
        return ""
    start = max(0, index - radius)
    end = min(len(text), index + len(payload) + radius)
    return text[start:end]


def _payloads_for_context(ctx, extra_payloads=None):
    payloads = list(get_payloads_by_context(ctx))
    if extra_payloads:
        payloads.extend(extra_payloads)

    seen = set()
    unique = []
    for payload in payloads:
        if payload in seen:
            continue
        seen.add(payload)
        unique.append(payload)
        if len(unique) >= Config.MAX_PAYLOADS_PER_CONTEXT:
            break
    return unique


def _make_reflected_finding(ctx, param, payload, url, resp_text, method="GET", safety=None):
    verification = None
    status = "reflected"
    confidence = "medium"

    if method == "GET" and Config.ENABLE_VERIFY and (not safety or safety.consume_request()):
        verification = verify_url_execution(
            lambda candidate: _replace_url_param(url, param, candidate),
            ctx,
            finding_hint=f"{param}_{ctx}",
        )
        if verification.executed:
            payload = verification.payload
            url = verification.evidence.get("url", url)
            status = "confirmed"
            confidence = "high"

    evidence = {
        "reflection_detected": True,
        "response_snippet": _evidence_snippet(resp_text, payload),
    }
    if verification:
        evidence.update(verification.to_dict())

    return make_finding(
        f"反射型-{ctx}",
        param,
        payload,
        url,
        context=ctx,
        method=method,
        status=status,
        confidence=confidence,
        evidence=evidence,
    )


def test_reflected_xss(session, url, params, forms, extra_payloads=None, safety=None):
    found = []

    # ========== GET 参数检测 ==========
    for param in params:
        # 探针选择：需要探测上下文，用三个不同探针分别检测更可靠
        # 但我们先使用一个最通用的HTML探针，然后根据上下文精确测试
        # 改进：同时发送三个请求？效率问题，这里先发送HTML探针，如果反射再细分
        probe_payload = PROBE_PAYLOAD_HTML
        probe_url = _replace_url_param(url, param, probe_payload)
        try:
            probe_resp = _guarded_get(session, probe_url, safety=safety, timeout=Config.TIMEOUT)
            contexts = detect_context(probe_resp.text, probe_payload)
            # 如果HTML探针没反射，尝试属性和JS探针
            if not contexts:
                # 尝试属性探针
                probe_url_attr = _replace_url_param(url, param, PROBE_PAYLOAD_ATTR)
                resp_attr = _guarded_get(session, probe_url_attr, safety=safety, timeout=Config.TIMEOUT)
                contexts.extend(detect_context(resp_attr.text, PROBE_PAYLOAD_ATTR))
                # 尝试JS探针
                probe_url_js = _replace_url_param(url, param, PROBE_PAYLOAD_JS)
                resp_js = _guarded_get(session, probe_url_js, safety=safety, timeout=Config.TIMEOUT)
                contexts.extend(detect_context(resp_js.text, PROBE_PAYLOAD_JS))

            for ctx in set(contexts):
                for p in _payloads_for_context(ctx, extra_payloads):
                    test_url = _replace_url_param(url, param, p)
                    resp = _guarded_get(session, test_url, safety=safety, timeout=Config.TIMEOUT)
                    if p in resp.text:   # 严格匹配，可改进为更智能检测
                        found.append(_make_reflected_finding(ctx, param, p, test_url, resp.text, safety=safety))
                    if Config.DELAY:
                        time.sleep(Config.DELAY)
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
            probe_data = _build_form_data(inputs, param, PROBE_PAYLOAD_HTML)
            try:
                if safety:
                    decision = safety.check_form(form)
                    if not decision.allowed:
                        continue
                probe_resp = _submit_form(session, method, action, probe_data, enctype, safety=safety)
                contexts = detect_context(probe_resp.text, PROBE_PAYLOAD_HTML)
                if not contexts:
                    # 尝试属性探针
                    probe_data_attr = _build_form_data(inputs, param, PROBE_PAYLOAD_ATTR)
                    resp_a = _submit_form(session, method, action, probe_data_attr, enctype, safety=safety)
                    contexts.extend(detect_context(resp_a.text, PROBE_PAYLOAD_ATTR))
                    # 尝试JS探针
                    probe_data_js = _build_form_data(inputs, param, PROBE_PAYLOAD_JS)
                    resp_j = _submit_form(session, method, action, probe_data_js, enctype, safety=safety)
                    contexts.extend(detect_context(resp_j.text, PROBE_PAYLOAD_JS))

                for ctx in set(contexts):
                    for p in _payloads_for_context(ctx, extra_payloads):
                        data = _build_form_data(inputs, param, p)
                        try:
                            resp = _submit_form(session, method, action, data, enctype, safety=safety)
                            if p in resp.text:
                                found.append(
                                    make_finding(
                                        f"反射型-表单-{ctx}",
                                        param,
                                        p,
                                        action,
                                        context=ctx,
                                        method=method,
                                        status="reflected",
                                        confidence="medium",
                                        evidence={
                                            "reflection_detected": True,
                                            "response_snippet": _evidence_snippet(resp.text, p),
                                            "form_action": action,
                                            "enctype": enctype,
                                        },
                                    )
                                )
                            if Config.DELAY:
                                time.sleep(Config.DELAY)
                        except Exception:
                            pass
            except Exception:
                pass

    return found


test_reflected_xss.__test__ = False
