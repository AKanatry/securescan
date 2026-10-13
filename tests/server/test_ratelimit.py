"""Shared rate limiting: the database and Redis backends behave the same, and several replicas see the same numbers."""

from __future__ import annotations

import sys
import threading

import fakeredis
import pytest
from fastapi.testclient import TestClient

from securescan_server import ratelimit
from securescan_server.config import Settings
from securescan_server.db import Database
from securescan_server.main import create_app
from securescan_server.models import RateLimitCounter
from securescan_server.ratelimit import DatabaseRateLimiter, RedisRateLimiter, build_limiter
from securescan_server.security import RateLimiter


class Clock:
    def __init__(self, t: float = 1_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


@pytest.fixture()
def db(tmp_path):
    database = Database(f"sqlite:///{(tmp_path / 'rl.db').as_posix()}")
    database.create_all()
    yield database
    database.dispose()


@pytest.fixture()
def fake_server():
    return fakeredis.FakeServer()


def make(kind: str, db: Database, server, clock: Clock, **kw):
    if kind == "database":
        return DatabaseRateLimiter(db, clock=clock, **kw)
    return RedisRateLimiter(fakeredis.FakeRedis(server=server), clock=clock, **kw)


@pytest.fixture(params=["database", "redis"])
def kind(request):
    return request.param


@pytest.fixture()
def clock():
    return Clock()


class TestSharedLimiters:
    def test_allows_up_to_the_limit_then_refuses_with_a_retry_time(self, kind, db, fake_server, clock):
        lim = make(kind, db, fake_server, clock)
        assert [lim.check("login:1.2.3.4", 5, 60)[0] for _ in range(5)] == [True] * 5
        allowed, retry = lim.check("login:1.2.3.4", 5, 60)
        assert allowed is False and 1 <= retry <= 60

    def test_keys_are_independent(self, kind, db, fake_server, clock):
        lim = make(kind, db, fake_server, clock)
        for _ in range(3):
            lim.check("a", 3, 60)
        assert lim.check("a", 3, 60)[0] is False
        assert lim.check("b", 3, 60)[0] is True

    def test_refused_requests_do_not_extend_the_lockout(self, kind, db, fake_server, clock):
        lim = make(kind, db, fake_server, clock)
        for _ in range(3):
            lim.check("k", 3, 60)
        for _ in range(50):
            assert lim.check("k", 3, 60)[0] is False
        bucket = int(clock.t // 60)
        assert lim._count("k", bucket) == 3  # the 50 refused hits were taken back out
        clock.t += 120  # two windows later the key is completely free again
        assert lim.check("k", 3, 60)[0] is True

    def test_replicas_share_the_count(self, kind, db, fake_server, clock):
        a, b = make(kind, db, fake_server, clock), make(kind, db, fake_server, clock)
        results = [(a if i % 2 == 0 else b).check("login:x", 6, 60)[0] for i in range(10)]
        assert results.count(True) == 6 and results[:6] == [True] * 6  # six allowed across both, the rest refused

    def test_the_window_slides_instead_of_resetting_at_the_boundary(self, kind, db, fake_server, clock):
        lim = make(kind, db, fake_server, clock)
        clock.t = 1_000_020.0 - (1_000_020.0 % 60) + 59  # one second before a bucket boundary
        for _ in range(10):
            assert lim.check("k", 10, 60)[0]
        clock.t += 2  # just after the boundary: the burst still counts almost fully
        assert lim.check("k", 10, 60)[0] is False
        clock.t += 57  # late in the new bucket the old one has all but faded
        assert lim.check("k", 10, 60)[0] is True

    def test_never_lets_more_than_the_limit_through_under_concurrency(self, kind, db, fake_server, clock):
        limiters = [make(kind, db, fake_server, clock) for _ in range(4)]
        allowed: list[bool] = []
        gate = threading.Barrier(40)

        def go(i):
            gate.wait()
            allowed.append(limiters[i % 4].check("hot", 10, 60)[0])

        threads = [threading.Thread(target=go, args=(i,)) for i in range(40)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert 1 <= allowed.count(True) <= 10

    def test_very_long_keys_work(self, kind, db, fake_server, clock):
        lim = make(kind, db, fake_server, clock)
        key = "login:" + "x" * 600
        assert lim.check(key, 1, 60)[0] and not lim.check(key, 1, 60)[0]

    def test_stored_keys_always_fit_the_column(self, db, fake_server, clock):
        # the key contains an attacker-chosen e-mail; PostgreSQL would reject an over-long value, and failing open would then
        # turn that error into a way around the limit - so every stored key must fit
        lim = make("database", db, fake_server, clock)
        for length in (10, 119, 121, 600, 4000):
            lim.check("login:203.0.113.7:" + "x" * length, 1, 60)
        with db.session() as s:
            stored = [r.key for r in s.query(RateLimitCounter).all()]
        assert len(stored) == 5 and max(len(k) for k in stored) <= 200
        assert not lim.check("login:203.0.113.7:" + "x" * 4000, 1, 60)[0]  # and the shortened key still limits

    def test_redis_counters_expire(self, fake_server, clock, db):
        lim = make("redis", db, fake_server, clock)
        lim.check("k", 5, 60)
        client = fakeredis.FakeRedis(server=fake_server)
        keys = list(client.scan_iter(match="securescan:rl:*"))
        assert keys and all(0 < client.ttl(k) <= 121 for k in keys)  # two windows, so the previous bucket is still readable

    def test_a_sub_second_window_is_treated_as_one_second(self, kind, db, fake_server, clock):
        lim = make(kind, db, fake_server, clock)
        assert lim.check("k", 1, 0.2)[0] and not lim.check("k", 1, 0.2)[0]

    def test_reset_clears_everything(self, kind, db, fake_server, clock):
        lim = make(kind, db, fake_server, clock)
        lim.check("k", 1, 60)
        assert not lim.check("k", 1, 60)[0]
        lim.reset()
        assert lim.check("k", 1, 60)[0]


class TestFailureModes:
    @pytest.mark.parametrize("fail_open,expected", [(True, (True, 0)), (False, (False, 1))])
    def test_a_broken_store(self, kind, db, fake_server, clock, fail_open, expected):
        lim = make(kind, db, fake_server, clock, fail_open=fail_open)

        def broken(*a, **k):
            raise ConnectionError("store down")

        lim._hit = broken  # type: ignore[method-assign]
        assert lim.check("k", 5, 60) == expected

    def test_a_failure_while_taking_back_a_refused_hit_still_refuses(self, db, fake_server, clock):
        lim = make("database", db, fake_server, clock)
        lim.check("k", 1, 60)

        def broken(*a, **k):
            raise ConnectionError("down")

        lim._undo = broken  # type: ignore[method-assign]
        assert lim.check("k", 1, 60)[0] is False


class TestDatabaseHousekeeping:
    def test_expired_buckets_are_swept(self, db, fake_server, clock, monkeypatch):
        lim = make("database", db, fake_server, clock)
        lim.check("old", 5, 60)
        clock.t += 10_000
        monkeypatch.setattr(ratelimit.random, "random", lambda: 0.0)  # force the occasional sweep to run now
        lim.check("new", 5, 60)
        with db.session() as s:
            keys = {r.key for r in s.query(RateLimitCounter).all()}
        assert keys == {"new"}

    def test_only_sqlite_and_postgres_are_supported(self):
        class Fake:
            class engine:
                class dialect:
                    name = "mysql"

        with pytest.raises(RuntimeError, match="SQLite and PostgreSQL"):
            DatabaseRateLimiter(Fake())  # type: ignore[arg-type]


class TestFactory:
    def settings(self, tmp_path, **kw):
        return Settings(environment="test", database_url=f"sqlite:///{(tmp_path / 'f.db').as_posix()}",
                        secret_key="t" * 48, data_dir=tmp_path, **kw)

    def test_memory_is_the_default(self, tmp_path, db):
        assert isinstance(build_limiter(self.settings(tmp_path), db), RateLimiter)

    def test_database(self, tmp_path, db):
        assert isinstance(build_limiter(self.settings(tmp_path, rate_limit_backend="database"), db), DatabaseRateLimiter)

    def test_redis_needs_a_url(self, tmp_path, db):
        with pytest.raises(RuntimeError, match="REDIS_URL"):
            build_limiter(self.settings(tmp_path, rate_limit_backend="redis"), db)

    def test_redis(self, tmp_path, db, monkeypatch):
        import redis

        server = fakeredis.FakeServer()
        monkeypatch.setattr(redis.Redis, "from_url", classmethod(lambda cls, url, **kw: fakeredis.FakeRedis(server=server)))
        lim = build_limiter(self.settings(tmp_path, rate_limit_backend="redis", redis_url="redis://cache:6379/0"), db)
        assert isinstance(lim, RedisRateLimiter) and lim.check("k", 1, 60)[0] and not lim.check("k", 1, 60)[0]

    def test_a_missing_redis_package_is_explained(self, tmp_path, db, monkeypatch):
        monkeypatch.setitem(sys.modules, "redis", None)
        with pytest.raises(RuntimeError, match=r"securescan\[redis\]"):
            build_limiter(self.settings(tmp_path, rate_limit_backend="redis", redis_url="redis://x/0"), db)


class TestSeveralApiReplicas:
    """Two complete apps sharing one database: a limit hit on one is felt on the other."""

    @pytest.fixture()
    def replicas(self, tmp_path, request):
        kw = {}
        extra = request.param
        server = fakeredis.FakeServer()
        if extra == "redis":
            import redis

            monkey = pytest.MonkeyPatch()
            monkey.setattr(redis.Redis, "from_url", classmethod(lambda cls, url, **k: fakeredis.FakeRedis(server=server)))
            request.addfinalizer(monkey.undo)
            kw = {"rate_limit_backend": "redis", "redis_url": "redis://shared/0"}
        else:
            kw = {"rate_limit_backend": "database"}
        settings = Settings(
            environment="test", database_url=f"sqlite:///{(tmp_path / 'shared.db').as_posix()}", data_dir=tmp_path / "data",
            secret_key="t" * 48, scan_mode="inline", log_level="WARNING", log_json=False, login_rate_limit=3,
            scan_executor="external", **kw)
        with TestClient(create_app(settings)) as a, TestClient(create_app(settings)) as b:
            yield a, b

    @pytest.mark.parametrize("replicas", ["database", "redis"], indirect=True)
    def test_failed_logins_are_counted_across_replicas(self, replicas):
        a, b = replicas
        bad = {"email": "nobody@example.com", "password": "wrong-password-123"}
        codes = [a.post("/api/auth/login", json=bad).status_code, b.post("/api/auth/login", json=bad).status_code,
                 a.post("/api/auth/login", json=bad).status_code]
        assert codes == [401, 401, 401]  # three attempts used up, split between the two replicas
        refused = b.post("/api/auth/login", json=bad)
        assert refused.status_code == 429 and int(refused.headers["retry-after"]) >= 1
        assert a.post("/api/auth/login", json=bad).status_code == 429

    def test_the_default_limiter_is_per_process(self, tmp_path):
        settings = Settings(
            environment="test", database_url=f"sqlite:///{(tmp_path / 'm.db').as_posix()}", data_dir=tmp_path / "data",
            secret_key="t" * 48, scan_mode="inline", log_level="WARNING", log_json=False, login_rate_limit=2)
        bad = {"email": "nobody@example.com", "password": "wrong-password-123"}
        with TestClient(create_app(settings)) as a, TestClient(create_app(settings)) as b:
            assert [a.post("/api/auth/login", json=bad).status_code for _ in range(3)] == [401, 401, 429]
            assert b.post("/api/auth/login", json=bad).status_code == 401  # the other replica has not seen them
