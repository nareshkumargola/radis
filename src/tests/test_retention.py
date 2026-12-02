"""Data-retention catalogue + service logic (v9.38.x). The SQL itself is Postgres-specific,
so these exercise the aggregation/purge logic with the per-table query helpers mocked."""
import asyncio
import re

import pytest
from unittest import mock

from retention import service as R
from retention.domains import DOMAINS


def test_domains_catalogue_is_sane():
    ident = re.compile(r"^[a-z_][a-z0-9_]*$")
    for did, d in DOMAINS.items():
        assert ident.match(did), did
        assert d["label"] and d["group"]
        assert 1 <= d["default_days"] <= 3650
        assert d["tables"]
        for t in d["tables"]:
            assert ident.match(t), t


def test_stats_aggregates_domain_tables():
    async def run():
        with mock.patch.object(R, "_public_tables", mock.AsyncMock(return_value={"auth_events", "file_events"})), \
             mock.patch.object(R, "get_policies", mock.AsyncMock(
                 return_value={"siem_endpoint": {"retention_days": 30, "enabled": True}})), \
             mock.patch.object(R, "_time_col", mock.AsyncMock(return_value="timestamp")), \
             mock.patch.object(R, "_table_size", mock.AsyncMock(return_value=1000)), \
             mock.patch.object(R, "_table_rows", mock.AsyncMock(return_value=10)), \
             mock.patch.object(R, "_table_span", mock.AsyncMock(return_value=("2025-01-01", "2025-02-01"))):
            return await R.stats(db=object())

    out = asyncio.run(run())
    se = next(d for d in out["domains"] if d["domain"] == "siem_endpoint")
    assert se["size_bytes"] == 2000       # only the 2 present tables counted
    assert se["rows"] == 20
    assert se["retention_days"] == 30
    assert se["is_default"] is False
    assert out["total"]["size_bytes"] >= 2000


class _Res:
    rowcount = 5


class _FakeDB:
    def __init__(self):
        self.deletes = []

    async def execute(self, stmt, params=None):
        self.deletes.append((str(stmt), params))
        return _Res()

    async def commit(self):
        pass


def test_purge_deletes_per_table_with_bound_interval():
    async def run():
        db = _FakeDB()
        present = set(DOMAINS["siem_endpoint"]["tables"])
        with mock.patch.object(R, "get_policies", mock.AsyncMock(return_value={})), \
             mock.patch.object(R, "_time_col", mock.AsyncMock(return_value="timestamp")):
            out = await R.purge(db, "siem_endpoint", older_than_days=30, present=present)
        return out, db

    out, db = asyncio.run(run())
    n_tables = len(DOMAINS["siem_endpoint"]["tables"])
    assert out["deleted"] == 5 * n_tables
    assert len(db.deletes) == n_tables
    assert all("DELETE FROM" in sql for sql, _ in db.deletes)
    assert all(params == {"n": 30} for _, params in db.deletes)   # days bound as a parameter, not interpolated


def test_set_policy_rejects_unknown_domain():
    with pytest.raises(ValueError):
        asyncio.run(R.set_policy(None, "not_a_domain", 10, True))


def test_purge_rejects_unknown_domain():
    with pytest.raises(ValueError):
        asyncio.run(R.purge(_FakeDB(), "not_a_domain", 30, present=set()))
