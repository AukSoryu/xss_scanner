import unittest
from urllib.parse import parse_qs, urlparse

from config import Config
from detectors.reflected import test_reflected_xss


class FakeResponse:
    def __init__(self, text):
        self.text = text


class FakeSession:
    def get(self, url, **kwargs):
        query = parse_qs(urlparse(url).query, keep_blank_values=True)
        reflected = query.get("q", [""])[0]
        return FakeResponse(f"<html><body><div>{reflected}</div></body></html>")


class TestReflectedDetector(unittest.TestCase):
    def test_text_reflection_is_not_mislabeled_as_js_or_attribute(self):
        old_verify = Config.ENABLE_VERIFY
        Config.ENABLE_VERIFY = False
        results = test_reflected_xss(FakeSession(), "http://example.com/?q=seed", ["q"], [])
        Config.ENABLE_VERIFY = old_verify
        self.assertGreater(len(results), 0)
        self.assertEqual({result["type"] for result in results}, {"反射型-html"})
        self.assertEqual({result["context"] for result in results}, {"html"})
        self.assertEqual({result["status"] for result in results}, {"reflected"})
        self.assertTrue(all(result["evidence"]["reflection_detected"] for result in results))


if __name__ == "__main__":
    unittest.main()
