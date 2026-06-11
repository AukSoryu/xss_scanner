import unittest

from core.safety import SafetyController, SafetyPolicy


class TestSafetyPolicy(unittest.TestCase):
    def test_blocks_unapproved_host(self):
        safety = SafetyController(
            SafetyPolicy("https://app.example.com", allowed_hosts=["app.example.com"])
        )
        decision = safety.check_url("https://evil.example.com/page")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "host_not_allowed")

    def test_blocks_dangerous_url_in_production(self):
        safety = SafetyController(
            SafetyPolicy("https://app.example.com", production_mode=True)
        )
        decision = safety.check_url("https://app.example.com/logout")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "dangerous_url_keyword")

    def test_read_only_blocks_post_form(self):
        safety = SafetyController(
            SafetyPolicy("https://app.example.com", production_mode=True, read_only=True)
        )
        decision = safety.check_form(
            {
                "action": "https://app.example.com/profile",
                "method": "post",
                "inputs": ["name"],
            }
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "read_only_blocks_mutation")

    def test_request_budget_is_enforced(self):
        safety = SafetyController(SafetyPolicy("https://app.example.com", request_budget=1))
        self.assertTrue(safety.consume_request())
        self.assertFalse(safety.consume_request())
        self.assertEqual(safety.summary()["skipped"]["request_budget_exceeded"], 1)


if __name__ == "__main__":
    unittest.main()
