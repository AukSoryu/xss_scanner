"""
作用：统一管理 PAYLOADS
（扩展：上下文payload、WAF绕过编码payload、dom payload）
"""
from payloads.html_payloads import HTML_PAYLOADS
from payloads.attr_payloads import ATTR_PAYLOADS
from payloads.js_payloads import JS_PAYLOADS
from payloads.dom_payloads import DOM_PAYLOADS
from utils.encoder import mixed_encode


def get_payloads_by_context(context, with_encoding=False):
    """根据上下文返回对应的payload列表，可选返回编码后的变种"""
    base_payloads = []
    if context == "html":
        base_payloads = HTML_PAYLOADS
    elif context == "attribute":
        base_payloads = ATTR_PAYLOADS
    elif context == "javascript":
        base_payloads = JS_PAYLOADS
    elif context == "dom":
        base_payloads = DOM_PAYLOADS
    else:
        base_payloads = HTML_PAYLOADS

    if not with_encoding:
        return base_payloads

    # 扩展编码后的payload（用于WAF绕过）
    encoded = []
    for p in base_payloads:
        encoded.append(mixed_encode(p, "url"))       # URL编码
        encoded.append(mixed_encode(p, "html"))      # HTML实体编码
        encoded.append(mixed_encode(p, "unicode"))   # Unicode编码（\uXXXX）
    # 返回原始payload + 编码变种（去重保留顺序）
    all_payloads = base_payloads + encoded
    # 简单去重（保留首次出现）
    seen = set()
    unique = []
    for item in all_payloads:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


# 上下文探针（用于探测注入点类型）
PROBE_PAYLOAD_HTML = "<XSSPROBE123>"
PROBE_PAYLOAD_ATTR = "\" onmouseover=XSSPROBE123 "
PROBE_PAYLOAD_JS = "\";XSSPROBE123;//"