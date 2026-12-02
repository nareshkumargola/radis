"""Data-retention accounting and enforcement.

- stats(): per-domain size on disk, (estimated) row count, oldest/newest record and the
  saved policy — and the grand total for the dashboard tile.
- set_policy(): save how many days to keep a domain, and whether purge enforces it.
- purge(): delete rows older than N days across a domain's tables (for the Purge button
  and for scheduled enforcement).

Table names come from retention/domains.py (trusted); every identifier is still checked
against IDENT_RE before it goes into SQL, and a table/column that doesn't exist is skipped.
"""
import re
from typing import Optional

from sqlalchemy import text

from retention.domains import DOMAINS, TIME_CANDIDATES, domain_def
from models.retention_model import RetentionPolicy

IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]*$")


async def _public_tables(db) -> set:
    rows = (await db.execute(text(
        "SELECT table_name FROM information_schema.tables WHERE table_schema='public'"))).scalars().all()
    return set(rows)


async def _time_col(db, table: str) -> Optional[str]:
    cols = set((await db.execute(text(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema='public' AND table_name=:t"), {"t": table})).scalars().all())
    for cand in TIME_CANDIDATES:
        if cand in cols:
            return cand
    return None


async def _table_size(db, table: str) -> int:
    v = (await db.execute(text(
        "SELECT COALESCE(pg_total_relation_size(to_regclass('public.'||:t)), 0)"), {"t": table})).scalar()
    return int(v or 0)


async def _table_rows(db, table: str) -> int:
    v = (await db.execute(text(
        "SELECT COALESCE((SELECT GREATEST(reltuples,0)::bigint FROM pg_class "
        "WHERE oid = to_regclass('public.'||:t)), 0)"), {"t": table})).scalar()
    return int(v or 0)


async def _table_span(db, table: str, col: str):
    if not IDENT_RE.match(table) or not IDENT_RE.match(col):
        return (None, None)
    r = (await db.execute(text(f'SELECT min("{col}"), max("{col}") FROM "{table}"'))).one()
    return (r[0], r[1])


async def get_policies(db) -> dict:
    rows = (await db.execute(text(
        "SELECT domain, retention_days, enabled FROM retention_policies"))).all()
    return {r.domain: {"retention_days": r.retention_days, "enabled": r.enabled} for r in rows}


async def set_policy(db, domain: str, retention_days: int, enabled: bool, user: Optional[str] = None):
    if domain not in DOMAINS:
        raise ValueError(f"unknown retention domain {domain!r}")
    retention_days = max(1, min(int(retention_days), 3650))
    existing = await db.get(RetentionPolicy, domain)
    if existing:
        existing.retention_days = retention_days
        existing.enabled = bool(enabled)
        existing.updated_by = user
    else:
        db.add(RetentionPolicy(domain=domain, retention_days=retention_days,
                               enabled=bool(enabled), updated_by=user))
    await db.commit()
    return {"domain": domain, "retention_days": retention_days, "enabled": bool(enabled)}


async def _domain_stat(db, domain_id: str, ddef: dict, present: set, policies: dict) -> dict:
    size, rows, oldest, newest, covered = 0, 0, None, None, []
    for table in ddef["tables"]:
        if table not in present:
            continue
        col = await _time_col(db, table)
        size += await _table_size(db, table)
        rows += await _table_rows(db, table)
        if col:
            lo, hi = await _table_span(db, table, col)
            if lo and (oldest is None or lo < oldest):
                oldest = lo
            if hi and (newest is None or hi > newest):
                newest = hi
        covered.append({"table": table, "time_column": col})
    pol = policies.get(domain_id, {})
    return {
        "domain": domain_id,
        "label": ddef["label"],
        "group": ddef["group"],
        "retention_days": pol.get("retention_days", ddef["default_days"]),
        "enabled": pol.get("enabled", True),
        "is_default": domain_id not in policies,
        "size_bytes": size,
        "rows": rows,
        "oldest": oldest,
        "newest": newest,
        "tables": covered,
    }


async def stats(db) -> dict:
    present = await _public_tables(db)
    policies = await get_policies(db)
    domains = [await _domain_stat(db, d, ddef, present, policies) for d, ddef in DOMAINS.items()]
    return {
        "domains": domains,
        "total": {
            "size_bytes": sum(d["size_bytes"] for d in domains),
            "rows": sum(d["rows"] for d in domains),
            "domains": len(domains),
        },
    }


async def summary(db) -> dict:
    """Light totals for the dashboard tile (size + rows only, no per-table spans)."""
    present = await _public_tables(db)
    size = rows = 0
    for ddef in DOMAINS.values():
        for table in ddef["tables"]:
            if table in present:
                size += await _table_size(db, table)
                rows += await _table_rows(db, table)
    return {"size_bytes": size, "rows": rows, "domains": len(DOMAINS)}


async def purge(db, domain: str, older_than_days: Optional[int] = None, present: Optional[set] = None) -> dict:
    """Delete rows older than N days (defaults to the domain's policy) across its tables."""
    ddef = domain_def(domain)
    if not ddef:
        raise ValueError(f"unknown retention domain {domain!r}")
    if older_than_days is None:
        pol = (await get_policies(db)).get(domain, {})
        older_than_days = pol.get("retention_days", ddef["default_days"])
    older_than_days = max(1, min(int(older_than_days), 3650))
    if present is None:
        present = await _public_tables(db)
    deleted, per_table = 0, []
    for table in ddef["tables"]:
        if table not in present or not IDENT_RE.match(table):
            continue
        col = await _time_col(db, table)
        if not col:
            continue
        res = await db.execute(
            text(f'DELETE FROM "{table}" WHERE "{col}" < now() - make_interval(days => :n)'),
            {"n": older_than_days})
        n = res.rowcount or 0
        deleted += n
        per_table.append({"table": table, "deleted": n})
    await db.commit()
    return {"domain": domain, "older_than_days": older_than_days, "deleted": deleted, "tables": per_table}


async def enforce_all(db) -> dict:
    """Purge every domain whose policy is enabled (for scheduled enforcement)."""
    present = await _public_tables(db)
    policies = await get_policies(db)
    results = []
    for domain, ddef in DOMAINS.items():
        pol = policies.get(domain, {})
        if not pol.get("enabled", True):
            continue
        results.append(await purge(db, domain, pol.get("retention_days", ddef["default_days"]), present))
    return {"purged": results, "total_deleted": sum(r["deleted"] for r in results)}
