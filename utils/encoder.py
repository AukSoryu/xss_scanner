"""
编码器：用于WAF绕过，支持URL编码、HTML实体、Unicode、双重编码等
"""
import urllib.parse

def url_encode(s, double=False):
    """URL编码，可选双重"""
    encoded = urllib.parse.quote(s, safe='')
    if double:
        encoded = urllib.parse.quote(encoded, safe='')
    return encoded

def html_entity_encode(s):
    """将特殊字符转为HTML实体（十进制）"""
    mapping = {
        '<': '&#60;',
        '>': '&#62;',
        '"': '&#34;',
        "'": '&#39;',
        '/': '&#47;',
    }
    return ''.join(mapping.get(c, c) for c in s)

def unicode_encode(s):
    """将字符转为\\uXXXX格式（适用于JS）"""
    return ''.join(f'\\u{ord(c):04x}' for c in s)

def mixed_encode(payload, method="url"):
    """根据方法随机选择编码（用于fuzzing）"""
    if method == "url":
        return url_encode(payload)
    elif method == "double_url":
        return url_encode(payload, double=True)
    elif method == "html":
        return html_entity_encode(payload)
    elif method == "unicode":
        return unicode_encode(payload)
    else:
        return payload