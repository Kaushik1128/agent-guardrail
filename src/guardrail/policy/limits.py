"""Rate limiting with GCRA: one timestamp per key, no window edges to exploit.

Each call pushes a "theoretical arrival time" (TAT) forward by `period / calls`. A call is allowed
while the TAT stays within one period of now, which permits a burst of `calls` and then a steady
rate. Integer microseconds keep the arithmetic exact.
"""

from typing import Protocol

import asyncpg

from guardrail.policy.model import RateLimit


class RateLimiter(Protocol):
    async def acquire(self, key: str, limit: RateLimit, now_us: int) -> bool:
        """Take one call from the allowance, or return False if it is used up."""
        ...


def _period_and_step(limit: RateLimit) -> tuple[int, int]:
    period = limit.per_seconds * 1_000_000
    return period, period // limit.calls


class MemoryRateLimiter:
    """For replays and tests, where time is supplied and state must not be shared."""

    def __init__(self) -> None:
        self._tat: dict[str, int] = {}

    async def acquire(self, key: str, limit: RateLimit, now_us: int) -> bool:
        period, step = _period_and_step(limit)
        tat = max(self._tat.get(key, now_us), now_us) + step
        if tat - now_us > period:
            return False
        self._tat[key] = tat
        return True


class PostgresRateLimiter:
    """Shared by every gateway instance. The single statement is atomic under concurrency."""

    _ACQUIRE = """
        INSERT INTO rate_limits AS r (key, tat_us) VALUES ($1, $2::bigint + $3::bigint)
        ON CONFLICT (key) DO UPDATE SET tat_us = greatest(r.tat_us, $2::bigint) + $3::bigint
        WHERE greatest(r.tat_us, $2::bigint) + $3::bigint - $2::bigint <= $4::bigint
        RETURNING true
    """

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def acquire(self, key: str, limit: RateLimit, now_us: int) -> bool:
        period, step = _period_and_step(limit)
        return await self._pool.fetchval(self._ACQUIRE, key, now_us, step, period) is True
