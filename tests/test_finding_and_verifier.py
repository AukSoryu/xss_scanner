import unittest

from browser.xss_verifier import verify_url_execution
from config import Config
from core.finding import make_finding
from utils.dedupe import ResultDeduplicator


class TestFindingAndVerifier(unittest.TestCase):
    def test_make_finding_has_stable_id(self):
        first = make_finding("反射型-html", "q", "p", "http://example.com/?q=p")
        second = make_finding("反射型-html", "q", "p", "http://example.com/?q=p")
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(first["status"], "reflected")

    def test_dedupe_supports_dict_findings(self):
        dedupe = ResultDeduplicator()
        finding = make_finding("反射型-html", "q", "p", "http://example.com/?q=p")
        self.assertFalse(dedupe.is_duplicate(finding))
        self.assertTrue(dedupe.is_duplicate(finding))

    def test_verifier_returns_disabled_result(self):
        old_browser = Config.ENABLE_BROWSER
        old_verify = Config.ENABLE_VERIFY
        Config.ENABLE_BROWSER = False
        Config.ENABLE_VERIFY = False
        result = verify_url_execution(lambda payload: "http://example.com/?q=" + payload, "html")
        Config.ENABLE_BROWSER = old_browser
        Config.ENABLE_VERIFY = old_verify
        self.assertFalse(result.executed)
        self.assertIn("disabled", result.error)


if __name__ == "__main__":
    unittest.main()
