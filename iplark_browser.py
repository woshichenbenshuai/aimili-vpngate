"""Read the current exit's IPLark score through a caller-provided local HTTP proxy."""

from __future__ import annotations

from decimal import Decimal
import ipaddress
import re
import time


CHECK_URL = "https://iplark.com/check"


def _ipv4(value: str) -> bool:
    try:
        return isinstance(value, str) and str(ipaddress.IPv4Address(value)) == value
    except ValueError:
        return False


def _remaining_ms(deadline: float) -> int:
    ms = int((deadline - time.monotonic()) * 1000)
    # In Playwright a zero timeout disables the deadline.
    if ms < 1:
        raise TimeoutError
    return ms


def _failure(exc: Exception) -> dict:
    if isinstance(exc, TimeoutError):
        return {"iplark_status": "timeout"}
    try:
        from playwright.sync_api import TimeoutError as PlaywrightTimeout
    except ImportError:
        return {"iplark_status": "unavailable"}
    return {"iplark_status": "timeout" if isinstance(exc, PlaywrightTimeout) else "unavailable"}


def _score(text: str) -> int | float | None:
    # The live result has two adjacent spans: "49 / 100" and "分数越高越好".
    match = re.fullmatch(r"([0-9]{1,3}(?:\.[0-9]+)?)(?:\s*/\s*100(?:\s*分数越高越好)?)?", text.strip())
    if not match:
        return None
    number = Decimal(match[1])
    if number > 100:
        return None
    return int(number) if number == int(number) else float(number)


# Stay on the ordinary user interface. Only return the requested field values
# and status, never page contents or network responses.
_READ_DOM = r"""
({expected, before}) => {
    const text = document.title + '\n' + (document.body?.innerText || '');
    if (/^\s*(?:HTTP\s*)?429\s*$|too many requests|rate limit(ed)?\b|请求过于频繁|请求频繁|访问过于频繁|查询限流/im.test(text))
        return {status: 'rate_limited'};
    if (/security check|slide to complete|not a robot|403\s*forbidden|access denied|just a moment|verify (?:that )?you are human|安全检查|安全验证|人机验证|滑动验证|访问被拒绝/i.test(text))
        return {status: 'blocked'};
    const field = document.querySelector('#ip-address');
    if (!field || !field.value) return false;
    if (!field.readOnly || document.querySelectorAll('#ip-address').length !== 1)
        return {status: 'invalid'};
    const ip = field.value;
    if (ip !== expected) return {status: 'mismatch'};
    const visible = el => el && el.getClientRects().length && getComputedStyle(el).visibility === 'visible';
    const start = document.querySelector('#check-start');
    const score = document.querySelector('#result-score') || document.querySelector('#score');
    const value = visible(score) ? score.innerText.trim() : '';
    if (before == null) {
        if (!visible(start) || start.disabled) return false;
    } else {
        if (start?.disabled || score?.getAttribute('aria-busy') === 'true') return false;
        if (!value || value === before ||
            /^(?:[-—–]+|…|\.{3}|(?:等待检测|检测中|加载中|loading|checking)[.…。]*)$/i.test(value))
            return false;
        const reported = document.querySelector('#result-ip');
        if (visible(reported) && reported.innerText.trim() !== expected)
            return {status: 'mismatch'};
    }
    return {ip, value};
}
"""


def read_page(page, expected_ip: str, deadline: float) -> dict:
    """Use an already loaded check page. The deadline is an absolute monotonic time."""
    if not _ipv4(expected_ip):
        return {"iplark_status": "invalid"}

    def snapshot(before):
        handle = page.wait_for_function(
            _READ_DOM, arg={"expected": expected_ip, "before": before},
            polling=100, timeout=_remaining_ms(deadline),
        )
        try:
            return handle.json_value()
        finally:
            handle.dispose()

    try:
        initial = snapshot(None)
        if "status" in initial:
            return {"iplark_status": initial["status"]}
        page.locator("#check-start").click(timeout=_remaining_ms(deadline))
        result = snapshot(initial["value"])
        if "status" in result:
            return {"iplark_status": result["status"]}
        actual = page.locator("#ip-address").input_value(timeout=_remaining_ms(deadline))
        if initial["ip"] != expected_ip or result["ip"] != expected_ip or actual != expected_ip:
            return {"iplark_status": "mismatch"}
        score = _score(result["value"])
        if score is None:
            return {"iplark_status": "invalid"}
        return {"iplark_status": "verified", "iplark_ip": actual, "iplark_score": score}
    except Exception as exc:
        return _failure(exc)


def run_check(expected_ip: str, proxy_url: str, timeout: int) -> dict:
    """Open an isolated Chromium instance for a single check, without direct fallback."""
    proxy = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})", proxy_url) if isinstance(proxy_url, str) else None
    if not _ipv4(expected_ip) or not proxy or int(proxy[1]) > 65535 or type(timeout) is not int:
        return {"iplark_status": "invalid"}
    deadline = time.monotonic() + timeout
    try:
        _remaining_ms(deadline)
        from playwright.sync_api import sync_playwright

        with sync_playwright() as driver:
            browser = driver.chromium.launch(
                executable_path="/usr/bin/chromium", headless=False,
                proxy={"server": proxy_url}, timeout=_remaining_ms(deadline),
            )
            try:
                page = browser.new_page(accept_downloads=False, service_workers="block")
                response = page.goto(CHECK_URL, wait_until="domcontentloaded", timeout=_remaining_ms(deadline))
                if response is None:
                    return {"iplark_status": "unavailable"}
                if response.status in (401, 403, 429):
                    return {"iplark_status": "rate_limited" if response.status == 429 else "blocked"}
                # The public page can initially display a connection check
                # before loading the form. Wait only for normal navigation.
                if response.status == 412 or (response.ok and page.title() == "安全验证"):
                    try:
                        page.locator("#check-start").wait_for(state="visible", timeout=_remaining_ms(deadline))
                    except Exception:
                        return {"iplark_status": "blocked"}
                elif not response.ok:
                    return {"iplark_status": "unavailable"}
                if page.url.split("#", 1)[0].rstrip("/") != CHECK_URL:
                    return {"iplark_status": "blocked"}
                return read_page(page, expected_ip, deadline)
            finally:
                browser.close()
    except Exception as exc:
        return _failure(exc)
