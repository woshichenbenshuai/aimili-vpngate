"""Pure calculations for the coverage timeline and node stability ranking."""

from __future__ import annotations

from node_stability import WINDOW_SECONDS


BUCKET_SECONDS = 5 * 60
COUNTS = ("reachable_nodes", "reachable_countries", "redundant_countries",
          "valid_nodes", "valid_countries")


def recent_history(history: list, now: float) -> list[dict[str, int]]:
    """Keep the latest valid sample per UTC bucket in (now - 24h, now]."""
    buckets = {}
    second = int(now)
    for row in history if isinstance(history, list) else ():
        if not isinstance(row, dict):
            continue
        stamp = row.get("at")
        if type(stamp) is not int or stamp < 0 or not second - WINDOW_SECONDS < stamp <= second:
            continue
        if not all(type(row.get(k)) is int and row[k] >= 0 for k in COUNTS):
            continue
        nodes, countries, backed, valid, regions = (row[k] for k in COUNTS)
        if not (backed <= countries <= regions <= valid and countries + backed <= nodes <= valid):
            continue
        bucket = stamp // BUCKET_SECONDS
        if bucket not in buckets or stamp >= buckets[bucket]["at"]:
            buckets[bucket] = {"at": stamp, **{k: row[k] for k in COUNTS}}
    return [buckets[b] for b in sorted(buckets)]


def append_snapshot(history: list, stats: dict, now: float) -> list[dict[str, int]]:
    """Return fresh aggregate rows without persisting per-country or node data."""
    rows = history if isinstance(history, list) else []
    if isinstance(stats, dict):
        rows = [*rows, {**stats, "at": int(now)}]
    return recent_history(rows, now)


def stability_rank(stats: dict) -> tuple[float, int, float]:
    """Sort node_stability.summary results best first, using unrounded counts."""
    checks = stats["checks"]
    # Four checks match one day of six-hour renewals. Cap the sample weight so
    # frequent active checks cannot keep winning merely because of frequency.
    weight = min(checks, 4)
    rate = stats["successes"] / checks if checks else 0
    smoothed = (rate * weight + 1) / (weight + 2)
    return -smoothed, stats["drops"], stats["median_ms"] or float("inf")
