"""Rolling health statistics. Each numeric row stores a Unix second, check,
success and drop counts, then optional successful latencies in arrival order.
The caller supplies the clock and persists the returned rows.
"""

from __future__ import annotations

from statistics import median


WINDOW_SECONDS = 24 * 60 * 60
MAX_LATENCIES = 101


def _window(node: dict, second: int, sample: list[int] | None = None) -> list[list[int]]:
    """Coalesce checks in the same second, retaining (now - 24h, now]."""
    stored = node.get("stability_samples")
    rows = stored if isinstance(stored, list) else []
    if sample is not None:
        rows = [*rows, sample]
    buckets = {}
    for row in rows:
        if not isinstance(row, list) or len(row) < 4:
            continue
        stamp, checks, successes, drops = row[:4]
        if not all(type(value) is int for value in (stamp, checks, successes, drops)):
            continue
        if not second - WINDOW_SECONDS < stamp <= second:
            continue
        if checks <= 0 or not 0 <= successes <= checks or not 0 <= drops <= checks:
            continue
        bucket = buckets.setdefault(stamp, [stamp, 0, 0, 0])
        bucket[1] += checks
        bucket[2] += successes
        bucket[3] += drops
        if successes and len(row) > 4:
            latencies = row[4:][-min(successes, MAX_LATENCIES):]
            bucket.extend(ms for ms in latencies if type(ms) is int and ms > 0)

    # Bound the latency history across all buckets, without sampling the counts.
    ordered = sorted(buckets.values())
    remaining = MAX_LATENCIES
    for bucket in reversed(ordered):
        excess = len(bucket) - 4 - remaining
        if excess > 0:
            del bucket[4:4 + excess]
        remaining -= len(bucket) - 4
    return ordered


def current_samples(node: dict, now: float) -> list[list[int]]:
    """Discard expired samples on catalog refresh, including for idle nodes."""
    return _window(node, int(now))


def record_sample(node: dict, now: float, *, ok: bool, latency_ms: int = 0,
                  dropped: bool = False) -> list[list[int]]:
    """Return a new stability_samples list. Set dropped on a disconnect event only."""
    second = int(now)
    sample = [second, 1, int(ok is True), int(dropped is True)]
    if ok is True and type(latency_ms) is int and latency_ms > 0:
        sample.append(latency_ms)
    return _window(node, second, sample)


def summary(node: dict, now: float) -> dict:
    """Return counts, percentage to one decimal and median successful delay in ms."""
    rows = current_samples(node, now)
    checks = sum(row[1] for row in rows)
    successes = sum(row[2] for row in rows)
    latencies = [ms for row in rows for ms in row[4:]]
    return {
        "checks": checks,
        "successes": successes,
        "success_pct": round(100 * successes / checks, 1) if checks else None,
        "median_ms": median(latencies) if latencies else None,
        "drops": sum(row[3] for row in rows),
    }
