"""Offline IPLark checks. No request to the website or a real proxy is made."""

import sys
import time
import unittest
from unittest.mock import MagicMock, patch

import iplark_browser as check


IP = "203.0.113.20"
PROXY = "http://127.0.0.1:8090"


class IPLarkBrowserTests(unittest.TestCase):
    def test_strict_score_formats(self):
        for text, score in (("0 / 100", 0), ("82", 82), ("100/100", 100), (" 2.75 ", 2.75),
                            ("49 / 100分数越高越好", 49), ("0 / 100\n分数越高越好", 0)):
            self.assertEqual(check._score(text), score)
        for bad in ("", "—", "NaN", "101", "-1", "1e2", "98.7/10", "100.001", "1234", "82 / 100 / 100",
                    "49 / 100分数越高越好 1", "49分数越高越好", "49 / 100 未完成", "101 / 100分数越高越好"):
            self.assertIsNone(check._score(bad), bad)

    def test_invalid_arguments_never_start_browser(self):
        api = MagicMock()
        with patch.dict(sys.modules, {"playwright.sync_api": api}):
            for bad in ("http://localhost:80", "http://127.0.0.1:0", "http://127.0.0.1:65536",
                        "http://127.0.0.1:80/path", "socks5://127.0.0.1:80", "http://example.org:80",
                        "http://u@127.0.0.1:80", "", None):
                self.assertEqual(check.run_check(IP, bad, 3), {"iplark_status": "invalid"})
            for bad in ("", "127.1", IP + ":80", "::1", None):
                self.assertEqual(check.run_check(bad, PROXY, 3), {"iplark_status": "invalid"})
            self.assertEqual(check.run_check(IP, PROXY, 0), {"iplark_status": "timeout"})
            api.sync_playwright.assert_not_called()

    def test_browser_proxy_and_navigation_failures(self):
        for status, expected in ((403, "blocked"), (412, "blocked"), (429, "rate_limited"), (503, "unavailable"),
                                 (None, "unavailable"), (200, "verified")):
            with self.subTest(status=status):
                api = MagicMock()
                driver = api.sync_playwright.return_value.__enter__.return_value
                browser = driver.chromium.launch.return_value
                page = browser.new_page.return_value
                page.url = check.CHECK_URL
                if status == 412:
                    page.locator.return_value.wait_for.side_effect = TimeoutError
                page.goto.return_value = MagicMock(status=status, ok=status == 200) if status else None
                verified = {"iplark_status": "verified", "iplark_ip": IP, "iplark_score": 0}
                with patch.dict(sys.modules, {"playwright.sync_api": api}), \
                     patch.object(check, "read_page", return_value=verified) as read:
                    actual = check.run_check(IP, PROXY, 4)
                self.assertEqual(actual, verified if status == 200 else {"iplark_status": expected})
                self.assertEqual(read.call_count, int(status == 200))
                opts = driver.chromium.launch.call_args.kwargs
                self.assertEqual(opts["proxy"], {"server": PROXY})
                self.assertEqual(opts["executable_path"], "/usr/bin/chromium")
                self.assertFalse(browser.new_page.call_args.kwargs.get("ignore_https_errors"))
                self.assertEqual(page.goto.call_args.args, ("https://iplark.com/check",))
                self.assertTrue(0 < page.goto.call_args.kwargs["timeout"] <= 4000)
                browser.close.assert_called_once()

    def test_changed_exit_after_render_discards_score(self):
        page = MagicMock()
        page.wait_for_function.return_value.json_value.side_effect = [
            {"ip": IP, "value": "—"}, {"ip": IP, "value": "82"}]
        page.locator.return_value.input_value.return_value = "203.0.113.21"
        self.assertEqual(check.read_page(page, IP, time.monotonic()+1), {"iplark_status": "mismatch"})


class IPLarkOfflinePageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise unittest.SkipTest("Playwright optional for local HTML fixtures")
        from pathlib import Path
        driver = sync_playwright().start()
        cls.addClassCleanup(driver.stop)
        binary = next((p for p in (driver.chromium.executable_path, "/usr/bin/chromium") if Path(p).is_file()), None)
        if binary is None:
            raise unittest.SkipTest("No local Chromium for offline HTML fixtures")
        browser = driver.chromium.launch(
            executable_path=binary, headless=True, args=["--disable-background-networking",
                                                        "--host-resolver-rules=MAP * ~NOTFOUND"])
        cls.addClassCleanup(browser.close)
        cls.page = browser.new_page(offline=True, service_workers="block")
        cls.page.route("**/*", lambda route: route.abort())

    def fixture(self, on_click, *, ip=IP, initial="—", score_id="result-score", readonly="readonly", wait=2):
        self.page.set_content(f"""
            <label>当前网络 · IP 地址<input id="ip-address" {readonly} value="{ip}"></label>
            <button id="check-start">开始检测</button>
            <span id="{score_id}">{initial}</span>
            <script>
              document.querySelector('#check-start').onclick = () => {{
                document.body.dataset.clicked = 'yes';
                const field = document.querySelector('#ip-address');
                const score = document.querySelector('#{score_id}');
                {on_click}
              }};
            </script>""")
        return check.read_page(self.page, IP, time.monotonic()+wait)

    def test_rendered_scores_and_legacy_selector(self):
        for value, expected, field in (("0 / 100", 0, "result-score"), ("82", 82, "score"),
                                       ("38.75 / 100", 38.75, "result-score")):
            result = self.fixture(f"setTimeout(() => score.textContent = '{value}', 30)", score_id=field)
            self.assertEqual(result, {"iplark_status": "verified", "iplark_ip": IP, "iplark_score": expected})

    def test_waits_for_finished_two_span_score_and_enabled_button(self):
        result = self.fixture("""
            const button = document.querySelector('#check-start');
            score.textContent = '等待检测';
            setTimeout(() => {
                button.disabled = true;
                button.textContent = '检测中…';
                score.textContent = '检测中…';
            }, 200);
            setTimeout(() => score.textContent = '0 / 100', 350);
            setTimeout(() => {
                score.innerHTML = '<span>49 / 100</span><span>分数越高越好</span>';
                button.textContent = '重新检测';
                button.disabled = false;
            }, 550);
        """)
        self.assertEqual(result, {"iplark_status": "verified", "iplark_ip": IP, "iplark_score": 49})

    def test_conflicting_result_ip_or_unfinished_check_is_never_scored(self):
        self.assertEqual(self.fixture("""
            score.textContent = '49 / 100';
            score.insertAdjacentHTML('afterend', '<span id="result-ip">203.0.113.21</span>');
        """), {"iplark_status": "mismatch"})
        for js in ("score.textContent = '等待检测'",
                   "score.ariaBusy = 'true'; score.textContent = '49 / 100'"):
            self.assertEqual(self.fixture(js, wait=0.4), {"iplark_status": "timeout"})

    def test_only_readonly_current_exit_is_checked(self):
        for kwargs, expected in (({"ip": "203.0.113.21"}, "mismatch"), ({"readonly": ""}, "invalid")):
            self.assertEqual(self.fixture("score.textContent = '1'", **kwargs), {"iplark_status": expected})
            self.assertIsNone(self.page.locator("body").get_attribute("data-clicked"))
        result = self.fixture("score.textContent = '1'; field.value = '203.0.113.21'")
        self.assertEqual(result, {"iplark_status": "mismatch"})

    def test_challenges_and_limit_are_not_retried(self):
        for title in ("Security Check", "Slide to complete", "not a robot", "403 Forbidden"):
            self.page.set_content(f"<h1>{title}</h1>")
            self.assertEqual(check.read_page(self.page, IP, time.monotonic()+1), {"iplark_status": "blocked"})
        self.assertEqual(self.fixture("score.textContent = '429 Too Many Requests'"),
                         {"iplark_status": "rate_limited"})
        self.assertEqual(self.fixture("document.body.innerHTML = 'Security Check'"), {"iplark_status": "blocked"})

    def test_unchanged_placeholder_or_old_score_is_not_a_result(self):
        for initial in ("—", "66"):
            self.assertEqual(self.fixture("", initial=initial, wait=0.35), {"iplark_status": "timeout"})
        self.assertEqual(self.fixture("score.textContent = '120 / 100'"), {"iplark_status": "invalid"})


if __name__ == "__main__":
    unittest.main()
