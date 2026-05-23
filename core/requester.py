"""
HTTP请求封装：会话管理、代理、重试、随机UA、Cookie/Header导入
"""
import random
import os
import json
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from config import Config


def get_session():
    """
    创建一个配置好的 requests.Session 对象
    包含：随机User-Agent、代理、重试策略、SSL验证设置
    """
    session = requests.Session()

    # 1. 设置随机 User-Agent
    if Config.USER_AGENTS:
        user_agent = random.choice(Config.USER_AGENTS)
    else:
        user_agent = "Mozilla/5.0 (XSS Scanner)"
    session.headers.update({"User-Agent": user_agent})
    session.headers.update({"Accept": "text/html,application/xhtml+xml"})

    # 2. 代理配置
    if Config.PROXY:
        session.proxies = {
            "http": Config.PROXY,
            "https": Config.PROXY
        }

    # 3. 重试策略（针对连接错误和5xx状态码）
    retry = Retry(
        total=Config.RETRY_TIMES,
        backoff_factor=0.5,
        status_forcelist=[500, 502, 503, 504]
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    # 4. SSL 验证
    session.verify = Config.VERIFY_SSL

    return session


def import_cookies(session, cookie_input):
    """
    导入 Cookie 到 session
    支持两种格式：
    1. 字符串： "name1=value1; name2=value2"
    2. 文件路径：每行 "name=value"
    """
    cookies = {}
    # 判断是否为文件路径
    if os.path.exists(cookie_input):
        with open(cookie_input, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and "=" in line:
                    k, v = line.split("=", 1)
                    cookies[k] = v
    else:
        # 按分号分割字符串
        for pair in cookie_input.split(";"):
            pair = pair.strip()
            if pair and "=" in pair:
                k, v = pair.split("=", 1)
                cookies[k] = v
    session.cookies.update(cookies)
    return session


def import_headers(session, headers_input):
    """
    导入自定义 Headers 到 session
    支持两种格式：
    1. 字典对象
    2. JSON 文件路径（包含键值对）
    """
    headers = {}
    if isinstance(headers_input, dict):
        headers = headers_input
    elif os.path.exists(headers_input):
        with open(headers_input, "r", encoding="utf-8") as f:
            headers = json.load(f)
    else:
        # 如果不是文件也不是字典，不做处理
        return session
    session.headers.update(headers)
    return session