import json
import os
import tempfile
import unittest

from config import Config
from core.finding import make_finding
from core.reporter import generate_report
from core.requester import get_session, import_cookies, import_headers
from main import normalize_target_url
from utils.parser import extract_forms, extract_url_params


class TestParserRequesterReporter(unittest.TestCase):
    def test_normalize_target_url_adds_scheme(self):
        self.assertEqual(normalize_target_url("example.com"), "http://example.com")
        self.assertEqual(normalize_target_url("https://example.com"), "https://example.com")

    def test_extract_forms_keeps_enctype(self):
        html = """
        <form action="/upload" method="post" enctype="multipart/form-data">
            <input name="title">
            <textarea name="body"></textarea>
        </form>
        """
        forms = extract_forms("http://example.com/page", html)
        self.assertEqual(forms[0]["action"], "http://example.com/upload")
        self.assertEqual(forms[0]["method"], "post")
        self.assertEqual(forms[0]["enctype"], "multipart/form-data")
        self.assertEqual(forms[0]["inputs"], ["title", "body"])

    def test_extract_url_params_keeps_blank_params(self):
        self.assertEqual(extract_url_params("http://example.com/?q=&page=1"), ["q", "page"])

    def test_import_cookies_from_header_string(self):
        session = get_session()
        import_cookies(session, "sessionid=abc123; theme=dark")
        self.assertEqual(session.cookies.get("sessionid"), "abc123")
        self.assertEqual(session.cookies.get("theme"), "dark")

    def test_import_headers_from_json_string(self):
        session = get_session()
        import_headers(session, '{"Authorization": "Bearer token"}')
        self.assertEqual(session.headers["Authorization"], "Bearer token")

    def test_generate_report_respects_results_dir(self):
        old_dir = Config.RESULTS_DIR
        old_format = Config.OUTPUT_FORMAT
        with tempfile.TemporaryDirectory() as tmp:
            Config.RESULTS_DIR = tmp
            Config.OUTPUT_FORMAT = "json,html,sarif"
            paths = generate_report(
                [
                    make_finding(
                        "反射型-html",
                        "q",
                        "<script>alert(1)</script>",
                        "http://example.com/?q=x",
                        context="html",
                        status="confirmed",
                        confidence="high",
                        evidence={
                            "browser_evidence": {
                                "console_messages": ["XSS_SCANNER_VERIFY_TOKEN"],
                            }
                        },
                    )
                ],
                "http://example.com",
                safety_summary={
                    "policy": {
                        "production_mode": True,
                        "read_only": True,
                        "request_budget": 50,
                        "allowed_hosts": ["example.com"],
                        "include_paths": ["*"],
                        "exclude_paths": ["/logout*"],
                    },
                    "requests_used": 3,
                    "skipped": {"dangerous_url_keyword": 1},
                },
            )
            self.assertIn("json", paths)
            self.assertIn("html", paths)
            self.assertIn("sarif", paths)
            self.assertTrue(os.path.exists(paths["json"]))
            self.assertTrue(os.path.exists(paths["html"]))
            self.assertTrue(os.path.exists(paths["sarif"]))
            with open(paths["json"], "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["total_vulns"], 1)
            self.assertEqual(data["summary"]["confirmed"], 1)
            self.assertEqual(data["vulnerabilities"][0]["risk_level"], "中危")
            self.assertEqual(data["vulnerabilities"][0]["status"], "confirmed")
            self.assertTrue(data["safety"]["policy"]["production_mode"])
            self.assertEqual(data["safety"]["requests_used"], 3)
            with open(paths["html"], "r", encoding="utf-8") as f:
                html_report = f.read()
            self.assertIn("data-filter=\"confirmed\"", html_report)
            self.assertIn("复制 Payload", html_report)
            with open(paths["sarif"], "r", encoding="utf-8") as f:
                sarif = json.load(f)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        Config.RESULTS_DIR = old_dir
        Config.OUTPUT_FORMAT = old_format


if __name__ == "__main__":
    unittest.main()
