"""
运行测试：python -m unittest discover tests
"""

import unittest
from detectors.context import detect_context

class TestContextDetection(unittest.TestCase):
    def test_html_context(self):
        html = "<div>XSSPROBE123</div>"
        contexts = detect_context(html, "XSSPROBE123")
        self.assertIn("html", contexts)

    def test_attribute_context(self):
        html = '<input value="XSSPROBE123">'
        contexts = detect_context(html, "XSSPROBE123")
        self.assertIn("attribute", contexts)

    def test_js_context(self):
        html = '<script>var x = "XSSPROBE123";</script>'
        contexts = detect_context(html, "XSSPROBE123")
        self.assertIn("javascript", contexts)

if __name__ == "__main__":
    unittest.main()