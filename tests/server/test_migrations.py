"""The Alembic migrations must build exactly the schema the ORM models describe."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect

from securescan_server.config import get_settings
from securescan_server.db import Base

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def db_url(tmp_path, monkeypatch):
    url = f"sqlite:///{(tmp_path / 'mig.db').as_posix()}"
    monkeypatch.setenv("SECURESCAN_DATABASE_URL", url)
    get_settings.cache_clear()
    yield url
    get_settings.cache_clear()


def _cfg() -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    return cfg


def test_upgrade_creates_every_table_and_matches_models(db_url):
    command.upgrade(_cfg(), "head")
    engine = create_engine(db_url)
    try:
        tables = set(inspect(engine).get_table_names())
        assert {"users", "projects", "scans", "findings", "finding_states", "triage_events", "refresh_tokens"} <= tables
        with engine.connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
        assert diff == [], f"models and migrations have drifted: {diff}"
    finally:
        engine.dispose()


def test_downgrade_to_base_removes_everything(db_url):
    command.upgrade(_cfg(), "head")
    command.downgrade(_cfg(), "base")
    engine = create_engine(db_url)
    try:
        assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    finally:
        engine.dispose()
