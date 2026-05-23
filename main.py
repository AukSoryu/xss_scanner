"""
程序入口，运行 python main.py http://target.com
"""
import sys
import argparse
from core.scanner import XSSScanner

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="XSS Scanner")
    parser.add_argument("url", help="目标URL")
    parser.add_argument("--cookie", help="Cookie字符串或文件路径")
    parser.add_argument("--headers", help="Headers JSON文件路径")
    args = parser.parse_args()
    target = args.url
    if not target.startswith("http"):
        target = "http://" + target
    scanner = XSSScanner(target, cookie=args.cookie, headers=args.headers)
    scanner.run()