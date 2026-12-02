import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unittest
from main import check_policy

class TestPasswordPolicyComplianceChecker(unittest.TestCase):
    def compliant(self):
        return {"name": "Good", "min_length": 14, "require_uppercase": True,
                "require_lowercase": True, "require_digit": True,
                "require_symbol": True, "max_age_days": 60,
                "lockout_threshold": 5, "history_count": 8}

    def test_fully_compliant_policy(self):
        self.assertTrue(all(ok for _, ok, _ in check_policy(self.compliant())))

    def test_short_min_length_fails(self):
        policy = self.compliant()
        policy["min_length"] = 8
        failed = [label for label, ok, _ in check_policy(policy) if not ok]
        self.assertEqual(failed, ["Minimum length"])

    def test_missing_symbol_fails(self):
        policy = self.compliant()
        policy["require_symbol"] = False
        failed = [label for label, ok, _ in check_policy(policy) if not ok]
        self.assertEqual(failed, ["Symbol required"])

    def test_long_max_age_fails(self):
        policy = self.compliant()
        policy["max_age_days"] = 180
        failed = [label for label, ok, _ in check_policy(policy) if not ok]
        self.assertEqual(failed, ["Maximum password age"])

    def test_missing_setting_fails(self):
        policy = self.compliant()
        del policy["history_count"]
        failed = [label for label, ok, _ in check_policy(policy) if not ok]
        self.assertEqual(failed, ["Password history"])

    def test_eight_checks_total(self):
        self.assertEqual(len(check_policy(self.compliant())), 8)

if __name__ == "__main__":
    unittest.main()
