"""Rate limiting that can be shared by several API replicas.

``memory`` (the default, in ``security.RateLimiter``) is exact but lives in one process. The shared backends here keep
counters in the database or in Redis so every replica sees the same numbers.

Algorithm (both shared backends): time is cut into buckets of ``window`` seconds and each hit increments an atomic counter
for its bucket. The request is allowed when ``this bucket + previous bucket * (share of the previous window still
inside the sliding window) <= limit`` - the usual two-bucket approximation of a sliding window: it never lets through more
than the limit, may refuse slightly earlier than an exact log, and has no boundary burst. A refused request is taken
back out of the counter, so hammering a limited endpoint does not extend the lockout beyond the window.

If the shared store is unreachable the limiter *fails open* by default (the API stays up; the failure is logged) - set
``rate_limit_fail_open = false`` to refuse requests instead.
"""

from __future__ import annotations

import hashlib
import logging
import math
import random
import time
from collections.abc import Callable
from typing import Any, Protocol

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from securescan_server.config import Settings
from securescan_server.db import Database
from securescan_server.models import RateLimitCounter
from securescan_server.security import RateLimiter

log = logging.getLogger("securescan.ratelimit")
SWEEP_PROBABILITY = 1 / 200


class Limiter(Protocol):
    def check(self, key: str, limit: int, window: float) -> tuple[bool, int]:
        """Record a hit. Returns ``(allowed, retry_after_seconds)``."""

    def reset(self) -> None: ...


def _short(key: str) -> str:
    return key if len(key) <= 120 else hashlib.sha256(key.encode()).hexdigest()


class SharedRateLimiter:
    def __init__(self, *, fail_open: bool = True, clock: Callable[[], float] = time.time) -> None:
        self.fail_open = fail_open
        self.clock = clock

    # backend primitives ------------------------------------------------------------------------
    def _hit(self, key: str, bucket: int, window: float) -> int:
        """Atomically add one to the bucket's counter; return its new value."""
        raise NotImplementedError

    def _count(self, key: str, bucket: int) -> int:
        raise NotImplementedError

    def _undo(self, key: str, bucket: int) -> None:
        raise NotImplementedError

    def reset(self) -> None:
        raise NotImplementedError

    # the algorithm -----------------------------------------------------------------------------
    def check(self, key: str, limit: int, window: float) -> tuple[bool, int]:
        window = max(1.0, float(window))
        key = _short(key)
        now = self.clock()
        bucket = int(now // window)
        elapsed = now - bucket * window
        try:
            current = self._hit(key, bucket, window)
            previous = self._count(key, bucket - 1)
        except Exception:
            log.exception("the shared rate-limit store failed; %s", "allowing the request" if self.fail_open
                          else "refusing the request")
            return (True, 0) if self.fail_open else (False, 1)
        if current + previous * (1.0 - elapsed / window) <= limit:
            return True, 0
        try:
            self._undo(key, bucket)
        except Exception:
            log.exception("could not take a refused hit back out of the rate-limit store")
        return False, max(1, math.ceil(window - elapsed))


class DatabaseRateLimiter(SharedRateLimiter):
    """Counters in the application database (SQLite or PostgreSQL): no extra service to run."""

    def __init__(self, db: Database, **kw: Any) -> None:
        super().__init__(**kw)
        self.db = db
        dialect = db.engine.dialect.name
        if dialect not in {"sqlite", "postgresql"}:
            raise RuntimeError(f"the database rate limiter supports SQLite and PostgreSQL, not {dialect}")
        self._insert = pg_insert if dialect == "postgresql" else sqlite_insert

    def _hit(self, key: str, bucket: int, window: float) -> int:
        expires = int((bucket + 2) * window) + 1
        with self.db.session() as s:
            stmt = self._insert(RateLimitCounter).values(key=key, bucket=bucket, count=1, expires_at=expires)
            s.execute(stmt.on_conflict_do_update(index_elements=["key", "bucket"],
                                                 set_={"count": RateLimitCounter.count + 1}))
            count = s.scalar(select(RateLimitCounter.count).where(
                RateLimitCounter.key == key, RateLimitCounter.bucket == bucket)) or 1
            if random.random() < SWEEP_PROBABILITY:  # old buckets of any key, whatever its window
                s.execute(delete(RateLimitCounter).where(RateLimitCounter.expires_at < int(self.clock())))
        return int(count)

    def _count(self, key: str, bucket: int) -> int:
        with self.db.session() as s:
            return int(s.scalar(select(RateLimitCounter.count).where(
                RateLimitCounter.key == key, RateLimitCounter.bucket == bucket)) or 0)

    def _undo(self, key: str, bucket: int) -> None:
        from sqlalchemy import update

        with self.db.session() as s:
            s.execute(update(RateLimitCounter).where(
                RateLimitCounter.key == key, RateLimitCounter.bucket == bucket, RateLimitCounter.count > 0,
            ).values(count=RateLimitCounter.count - 1))

    def reset(self) -> None:
        with self.db.session() as s:
            s.execute(delete(RateLimitCounter))


class RedisRateLimiter(SharedRateLimiter):
    """Counters in Redis: the choice for many replicas or a high request rate (one INCR per hit)."""

    PREFIX = "securescan:rl:"

    def __init__(self, client: Any, **kw: Any) -> None:
        super().__init__(**kw)
        self.r = client

    def _k(self, key: str, bucket: int) -> str:
        return f"{self.PREFIX}{key}:{bucket}"

    def _hit(self, key: str, bucket: int, window: float) -> int:
        k = self._k(key, bucket)
        pipe = self.r.pipeline()
        pipe.incr(k)
        pipe.expire(k, int(window * 2) + 1)
        return int(pipe.execute()[0])

    def _count(self, key: str, bucket: int) -> int:
        return int(self.r.get(self._k(key, bucket)) or 0)

    def _undo(self, key: str, bucket: int) -> None:
        self.r.decr(self._k(key, bucket))

    def reset(self) -> None:
        for k in self.r.scan_iter(match=f"{self.PREFIX}*"):
            self.r.delete(k)


def build_limiter(settings: Settings, db: Database) -> Limiter:
    backend = settings.rate_limit_backend
    if backend == "database":
        return DatabaseRateLimiter(db, fail_open=settings.rate_limit_fail_open)
    if backend == "redis":
        if not settings.redis_url:
            raise RuntimeError("SECURESCAN_REDIS_URL must be set for SECURESCAN_RATE_LIMIT_BACKEND=redis")
        try:
            import redis
        except ImportError:
            raise RuntimeError("the redis rate limiter needs the 'redis' package: pip install 'securescan[redis]'") from None
        client = redis.Redis.from_url(settings.redis_url, socket_timeout=1.0, socket_connect_timeout=1.0)
        return RedisRateLimiter(client, fail_open=settings.rate_limit_fail_open)
    return RateLimiter()
