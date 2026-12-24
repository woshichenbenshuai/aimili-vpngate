"""Offline checks for IPLark scores in a temporary shared IP cache."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import iplark
import vpn_utils


NOW = 1_800_000_000.5
IP = "203.0.113.20"
OTHER = "203.0.113.21"


class IPLarkTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for context in (
            patch.multiple(vpn_utils, DATA_DIR=root, IP_CACHE_FILE=root / "ip_cache.json"),
            patch.object(iplark.time, "time", return_value=NOW),
        ):
            context.start()
            self.addCleanup(context.stop)
        self.valid = iplark.result(IP, 38.75, NOW)

    def test_scores_are_exact_finite_numbers_in_range(self):
        for score in (0, 0.01, 37.8, 100):
            self.assertEqual(iplark.result(IP, score, NOW), {
                "iplark_ip": IP, "iplark_status": "verified", "iplark_score": score, "iplark_checked_at": NOW,
            })
        for bad in (True, False, None, "0", [], -1, 100.01, float("nan"), float("inf"), float("-inf")):
            self.assertEqual(iplark.result(IP, bad, NOW), {"iplark_status": "invalid"})
        for bad in (None, 123, "example.org", "127.1", "255.256.0.1", "::1", IP+":443", []):
            self.assertEqual(iplark.result(bad, 0, NOW), {"iplark_status": "invalid"})
            self.assertIsNone(iplark.get_cached(bad))

    def test_status_and_exact_expiry_boundary(self):
        self.assertEqual(iplark.TTL_SECONDS, 7 * 86400)
        self.assertEqual(iplark.status({}, IP, NOW), "unchecked")
        self.assertEqual(iplark.status(self.valid, OTHER, NOW), "mismatch")
        self.assertEqual(iplark.status(self.valid, IP, NOW+iplark.TTL_SECONDS-0.1), "verified")
        self.assertEqual(iplark.status(self.valid, IP, NOW+iplark.TTL_SECONDS), "expired")
        self.assertEqual(iplark.status(self.valid, IP, NOW-0.1), "invalid")
        for bad in (False, -1, 0, None, str(NOW), float("nan"), float("inf")):
            self.assertEqual(iplark.result(IP, 50, bad), {"iplark_status": "invalid"})

    def test_failed_or_delayed_check_cannot_replace_a_newer_result(self):
        iplark.save_cached(self.valid)
        for state in ("unchecked", "disabled", "timeout", "mismatch", "invalid", "unavailable",
                      "rate_limited", "expired", "blocked", "busy", "pending"):
            data = {"iplark_status": state}
            self.assertEqual(iplark.status(data, IP, NOW), state)
            iplark.save_cached(data)
            iplark.save_cached(dict(self.valid, iplark_status=state))
        iplark.save_cached(iplark.result(IP, 0, NOW-1))
        iplark.save_cached(iplark.result(IP, 0, NOW+1))
        self.assertEqual(iplark.get_cached(IP), self.valid)

    def test_wrong_ip_malformed_and_expired_rows_are_cache_misses(self):
        rows = [None, [], dict(self.valid, iplark_status="unknown"), dict(self.valid, iplark_ip=OTHER),
                dict(self.valid, iplark_checked_at=NOW-iplark.TTL_SECONDS),
                dict(self.valid, iplark_checked_at=NOW+1), dict(self.valid, iplark_score=False)]
        rows.extend({k: v for k, v in self.valid.items() if k != field} for field in iplark.FIELDS)
        for row in rows:
            with self.subTest(row=row):
                vpn_utils.save_ip_cache({IP: row})
                self.assertIsNone(iplark.get_cached(IP))

    def test_only_iplark_fields_are_updated_and_returned(self):
        network = dict(owner="Example ISP", cached_at=NOW-600, is_hosting=False, exit_country="德国")
        vpn_utils.save_ip_cache({IP: network})
        pure = dict(ippure_fraud_score=6, ippure_checked_at=NOW-30,
                    ippure_is_residential=True, ippure_is_broadcast=False)
        vpn_utils.save_cached_ippure(IP, pure)
        original = vpn_utils.load_ip_cache()[IP]
        iplark.save_cached(dict(self.valid, owner="other", ippure_fraud_score=98))
        self.assertEqual(vpn_utils.load_ip_cache()[IP], {**original, **self.valid})
        self.assertEqual(vpn_utils.get_cached_ippure(IP), pure)
        vpn_utils.save_cached_ippure(IP, dict(pure, ippure_fraud_score=8))
        self.assertEqual(iplark.get_cached(IP), self.valid)
        self.assertIsNone(iplark.get_cached(OTHER))
        with patch.object(iplark.time, "time", return_value=NOW+iplark.TTL_SECONDS):
            self.assertIsNone(iplark.get_cached(IP))


if __name__ == "__main__":
    unittest.main()
