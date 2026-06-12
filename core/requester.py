"""HTTP request helpers for sessions, retries, proxies, cookies, and headers."""

import json
import os
import random
from http.cookies import SimpleCookie

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config import Config


def get_session():
    """Create a configured requests.Session."""
    session = requests.Session()

    user_agent = random.choice(Config.USER_AGENTS) if Config.USER_AGENTS else "Mozilla/5.0 (XSS Scanner)"
    session.headers.update(
        {
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml",
        }
    )

    if Config.PROXY:
        session.proxies = {
            "http": Config.PROXY,
            "https": Config.PROXY,
        }

    retry = Retry(
        total=Config.RETRY_TIMES,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["HEAD", "GET", "OPTIONS"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.verify = Config.VERIFY_SSL

    return session


def clone_session(base_session):
    """Copy a base session for one worker thread."""
    session = get_session()
    session.headers.update(base_session.headers)
    session.cookies.update(base_session.cookies)
    session.proxies.update(base_session.proxies)
    session.verify = base_session.verify
    return session


def import_cookies(session, cookie_input):
    """
    Import cookies from either a cookie header string or a file.

    File format is one cookie per line: name=value
    """
    cookies = {}

    if os.path.exists(cookie_input):
        with open(cookie_input, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and "=" in line:
                    key, value = line.split("=", 1)
                    cookies[key.strip()] = value.strip()
    else:
        parsed = SimpleCookie()
        parsed.load(cookie_input)
        cookies = {key: morsel.value for key, morsel in parsed.items()}

    session.cookies.update(cookies)
    return session


def import_headers(session, headers_input):
    """Import custom headers from a dict, JSON file, or JSON object string."""
    if isinstance(headers_input, dict):
        headers = headers_input
    elif isinstance(headers_input, str) and os.path.exists(headers_input):
        with open(headers_input, "r", encoding="utf-8") as f:
            headers = json.load(f)
    else:
        try:
            headers = json.loads(headers_input)
        except (TypeError, json.JSONDecodeError):
            return session

    if not isinstance(headers, dict):
        raise ValueError("Headers must be a JSON object or dict")

    session.headers.update(headers)
    return session
