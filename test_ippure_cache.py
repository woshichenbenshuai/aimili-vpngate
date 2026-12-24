"""Offline IPPure and network metadata cache tests."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import vpn_utils as v


IP = "203.0.113.20"
OTHER = "203.0.113.21"
NOW = 1_800_000_000.75
SCORE = dict(ippure_fraud_score=50.4, ippure_is_residential=True, ippure_is_broadcast=False,
             ippure_checked_at=NOW)
NETWORK = dict(owner="Sample ISP", exit_country="德国", ip_type="residential", quality="normal",
               is_hosting=False, is_proxy=False, is_mobile=False)


class IPPureCacheTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for context in (
            patch.multiple(v, DATA_DIR=root, IP_CACHE_FILE=root / "ip_cache.json"),
            patch.object(v.time, "time", return_value=NOW),
            patch.object(v.urllib.request, "urlopen", side_effect=AssertionError("Unexpected network request")),
            patch.object(v, "fetch_ipwhois_info", side_effect=AssertionError("Unexpected fallback request")),
        ):
            context.start()
            self.addCleanup(context.stop)

    def test_scores_are_unrounded_finite_numbers_in_the_closed_interval(self):
        for value in (0, 0.0, 50.4, 100, 100.0):
            self.assertTrue(v.valid_ippure_score(value))
        for value in (True, False, "5", None, {}, [], -0.01, 100.01, float("inf"), float("-inf"), float("nan")):
            with self.subTest(value=value):
                self.assertFalse(v.valid_ippure_score(value))

    def test_source_fingerprint_is_stable_and_no_url_is_stored(self):
        source = "https://api.example.invalid/risk?version=beta"
        v.save_cached_ippure(IP, dict(SCORE, source=source, owner="wrong", extra="skip"), source=source)
        entry = v.load_ip_cache()[IP]
        self.assertEqual(entry, dict(SCORE, ippure_ip=IP, ippure_source_id=v.ippure_source_id(source)))
        self.assertNotIn("example.invalid", v.IP_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual(v.get_cached_ippure(IP, source=source), SCORE)
        self.assertIsNone(v.get_cached_ippure(IP))
        self.assertIsNone(v.get_cached_ippure(IP, source=source+"2"))
        self.assertIsNone(v.get_cached_ippure(OTHER, source=source))
        self.assertIsNone(v.get_cached_ippure(IP, source=""))

    def test_ttl_uses_measurement_time_and_rejects_future_or_expired_results(self):
        self.assertEqual(v.IPPURE_TTL_SECONDS, 7 * 86400)
        sampled = dict(SCORE, ippure_checked_at=NOW-20.5)
        v.save_cached_ippure(IP, sampled)
        self.assertIsNone(v.get_cached_ippure(IP, 20))
        self.assertEqual(v.get_cached_ippure(IP, 21), sampled)
        with patch.object(v.time, "time", return_value=sampled["ippure_checked_at"] + v.IPPURE_TTL_SECONDS):
            self.assertIsNone(v.get_cached_ippure(IP))
        with patch.object(v.time, "time", return_value=NOW-21):
            self.assertIsNone(v.get_cached_ippure(IP))

    def test_legacy_missing_wrong_and_malformed_cache_keys_are_misses(self):
        complete = dict(SCORE, ippure_ip=IP, ippure_source_id=v.ippure_source_id(v.IPPURE_DEFAULT_URL))
        invalid = [None, "bad", [], dict(SCORE, ippure_cached_at=NOW),
                   dict(complete, ippure_ip=OTHER), dict(complete, ippure_source_id="bad"),
                   dict(complete, ippure_checked_at=NOW+1), dict(complete, ippure_checked_at=str(NOW)),
                   dict(complete, ippure_checked_at=True), dict(complete, ippure_fraud_score=True),
                   dict(complete, ippure_fraud_score=101), dict(complete, ippure_is_residential=1),
                   dict(complete, ippure_is_broadcast="false")]
        invalid.extend({k: val for k, val in complete.items() if k != key} for key in complete)
        for entry in invalid:
            with self.subTest(entry=entry):
                v.save_ip_cache({IP: entry})
                self.assertIsNone(v.get_cached_ippure(IP))
        for data in ("[1]", "null", "{"):
            v.IP_CACHE_FILE.write_text(data, encoding="utf-8")
            self.assertIsNone(v.get_cached_ippure(IP))

    def test_invalid_input_does_not_replace_a_valid_assessment(self):
        v.save_cached_ippure(IP, SCORE)
        for field in SCORE:
            v.save_cached_ippure(IP, {k: val for k, val in SCORE.items() if k != field})
        for changes in (dict(ip=OTHER), dict(ippure_ip=OTHER), dict(ippure_source_id="wrong"),
                        dict(ippure_checked_at=NOW+1), dict(ippure_checked_at=NOW-v.IPPURE_TTL_SECONDS),
                        dict(ippure_is_broadcast=0), dict(ippure_fraud_score=-1)):
            v.save_cached_ippure(IP, dict(SCORE, **changes))
        for bad in (None, "", "host.example.invalid", "999.0.0.1", "127.0.0.1:1080"):
            v.save_cached_ippure(bad, SCORE)
            self.assertIsNone(v.get_cached_ippure(bad))
        self.assertEqual(list(v.load_ip_cache()), [IP])
        self.assertEqual(v.get_cached_ippure(IP), SCORE)

    def test_network_cache_cannot_supply_risk_or_overwrite_live_measurement(self):
        v.save_ip_cache({IP: dict(NETWORK, cached_at=NOW, ip=OTHER, probe_status="available")})
        v.save_cached_ippure(IP, SCORE)
        nodes = [dict(ip=IP), dict(ip=IP, ippure_fraud_score=1)]
        v.enrich_ip_info(nodes)
        self.assertEqual(nodes, [dict(NETWORK, ip=IP), dict(NETWORK, ip=IP, ippure_fraud_score=1)])
        self.assertEqual(v.get_cached_ippure(IP), SCORE)
        v.urllib.request.urlopen.assert_not_called()

    def test_expired_risk_never_leaks_through_fresh_network_cache(self):
        v.save_ip_cache({IP: dict(NETWORK, cached_at=NOW, ippure_ip=IP, **SCORE,
                                  ippure_source_id=v.ippure_source_id(v.IPPURE_DEFAULT_URL))})
        with patch.object(v, "IP_INFO_TTL_SECONDS", v.IPPURE_TTL_SECONDS+5), \
             patch.object(v.time, "time", return_value=NOW+v.IPPURE_TTL_SECONDS):
            self.assertIsNone(v.get_cached_ippure(IP))
            nodes = [dict(ip=IP)]
            v.enrich_ip_info(nodes)
        self.assertEqual(nodes, [dict(NETWORK, ip=IP)])
        v.urllib.request.urlopen.assert_not_called()

    def test_metadata_reload_retains_risk_written_during_fallback(self):
        def fallback(ip):
            v.save_cached_ippure(ip, SCORE)
            return dict(NETWORK, ippure_fraud_score=1, ippure_is_broadcast=True, probe_status="available")

        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = json.dumps([]).encode()
        for bad_time in (NOW-v.IP_INFO_TTL_SECONDS, NOW+1, "yesterday", True):
            with self.subTest(stamp=bad_time):
                v.save_ip_cache({IP: dict(NETWORK, owner="obsolete", cached_at=bad_time)})
                nodes = [dict(ip=IP)]
                with patch.object(v.urllib.request, "urlopen", return_value=response), \
                     patch.object(v, "fetch_ipwhois_info", side_effect=fallback):
                    v.enrich_ip_info(nodes)
                self.assertEqual(nodes, [dict(NETWORK, ip=IP)])
                self.assertEqual(v.get_cached_ippure(IP), SCORE)
                self.assertNotIn("probe_status", v.load_ip_cache()[IP])


if __name__ == "__main__":
    unittest.main()
