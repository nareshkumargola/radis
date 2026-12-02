"""Primary / DR monitoring (v9.1) — server side.

ingest_health()   called from db.push_data_to_db for postgres/mysql/oracle health events: every
                  event carrying the agent's normalised `replication` section becomes a
                  db_replication_samples row.
pair_status()     the current state of one DR pair: the latest sample of each side, who is
                  primary now, lag, gap, apply / transport state, last role change and last
                  switchover seen in the samples, and a health verdict against the pair's
                  thresholds.
history()         lag / health series per side for the Replication page's chart.
candidates()      every monitored instance that reported a replication role in the last 7 days
                  (what the "Add DR pair" form offers).
check_replication() the DB-REPLICATION-LAG / DB-REPLICATION-BROKEN / DB-ROLE-CHANGE rules
                  (called from detections.apm_checks with the engine's raise_alert, which
                  de-duplicates per rule / agent / entity within the window).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import select, func, and_, or_, insert

from models.db_replication_model import DbReplicationPairs as P, DbReplicationSamples as Sm

ENGINES = {"postgres_health": "postgresql", "mysql_health": "mysql", "oracle_health": "oracle",
           "sqlserver_health": "sqlserver"}
FRESH_S = 600.0                                       # a sample older than this is "stale"


def now():
    return datetime.now(timezone.utc)


def _iso(d):
    return d.isoformat() if d else None


def _ts(v) -> datetime:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if isinstance(v, str) and v:
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return now()


def _f(v):
    try:
        return None if v is None else float(v)
    except (TypeError, ValueError):
        return None


def sample_row(agent: str, ev: dict) -> Optional[dict]:
    """One health event → db_replication_samples row (None when the event has no replication section)."""
    r = ev.get("replication")
    if not isinstance(r, dict) or not ev.get("service_name"):
        return None
    eng = r.get("engine") or ENGINES.get(ev.get("category") or "", ev.get("engine"))
    mode = r.get("mode") if isinstance(r.get("mode"), dict) else {}
    peers = [p for p in (r.get("peers") or []) if isinstance(p, dict)][:20]
    return {"timestamp": _ts(ev.get("timestamp")), "agent_name": str(agent)[:255], "engine": str(eng or "")[:16] or None,
            "service_name": str(ev["service_name"])[:255], "role": str(r.get("role") or "unknown")[:16],
            "health": str(r.get("health") or "unknown")[:16], "apply_lag_s": _f(r.get("apply_lag_s")),
            "transport_lag_s": _f(r.get("transport_lag_s")), "lag_bytes": _f(r.get("lag_bytes")),
            "gap": bool(r.get("gap")) if r.get("gap") is not None else None,
            "apply_running": r.get("apply_running") if isinstance(r.get("apply_running"), bool) else None,
            "transport_running": r.get("transport_running") if isinstance(r.get("transport_running"), bool) else None,
            "switchover_status": (str(r.get("switchover_status"))[:64] if r.get("switchover_status") else None),
            "errors": [str(x)[:400] for x in (r.get("errors") or [])][:20] or None,
            "detail": {"mode": {str(k)[:40]: (v if isinstance(v, (str, int, float, bool)) or v is None else str(v)[:200])
                                for k, v in list(mode.items())[:30]},
                       "peers": peers, "gap_detail": r.get("gap_detail"), "last_received": r.get("last_received"),
                       "last_applied": r.get("last_applied"), "source": r.get("source")}}


async def ingest_health(category: str, records: list[dict]) -> int:
    rows = []
    for ev in records:
        agent = ev.get("agent_name")
        if not agent:
            continue
        row = sample_row(agent, {**ev, "category": category})
        if row:
            rows.append(row)
    if not rows:
        return 0
    from db.db import get_async_session
    try:
        async with get_async_session() as session:
            await session.execute(insert(Sm), rows)
            await session.commit()
    except Exception as e:                                       # noqa: BLE001
        print(f"[replication] {category}: samples dropped ({e!r})"[:300])
        return 0
    return len(rows)


# ── reads ───────────────────────────────────────────────────────────────────────
async def latest(db, agent: str, service: str) -> Optional[Sm]:
    return (await db.execute(select(Sm).where(Sm.agent_name == agent, Sm.service_name == service)
                             .order_by(Sm.timestamp.desc()).limit(1))).scalars().first()


def side_dict(s: Optional[Sm], agent: str, service: str, t: Optional[datetime] = None) -> dict:
    t = t or now()
    if s is None:
        return {"agent_name": agent, "service_name": service, "role": None, "health": "unknown", "stale": True,
                "last_sample": None, "reason": "no replication sample yet — is the inspector for this service running "
                                               "(Agents page) and the agent on v9.1+?"}
    age = (t - s.timestamp).total_seconds()
    return {"agent_name": agent, "service_name": service, "engine": s.engine, "role": s.role, "health": s.health,
            "apply_lag_s": s.apply_lag_s, "transport_lag_s": s.transport_lag_s, "lag_bytes": s.lag_bytes,
            "gap": s.gap, "apply_running": s.apply_running, "transport_running": s.transport_running,
            "switchover_status": s.switchover_status, "errors": s.errors or [], "detail": s.detail or {},
            "last_sample": _iso(s.timestamp), "age_s": round(age), "stale": age > FRESH_S,
            "reason": f"last sample {round(age / 60)} min ago — the inspector stopped reporting" if age > FRESH_S else None}


async def role_changes(db, agent: str, service: str, since: datetime, limit: int = 20) -> list[dict]:
    """[{at, from, to}] where consecutive samples of one instance differ in role."""
    rows = (await db.execute(select(Sm.timestamp, Sm.role, Sm.switchover_status)
                             .where(Sm.agent_name == agent, Sm.service_name == service, Sm.timestamp >= since)
                             .order_by(Sm.timestamp.asc()))).all()
    out, prev = [], None
    for t, role, sw in rows:
        if prev is not None and role != prev and role in ("primary", "standby") and prev in ("primary", "standby"):
            out.append({"at": _iso(t), "from": prev, "to": role})
        prev = role
    return out[-limit:]


def verdict(pair: P, p: dict, s: dict) -> dict:
    """Health of the pair against its thresholds: {state: ok|warn|crit|unknown, reasons: []}."""
    reasons = []
    state = "ok"

    def worse(st):
        nonlocal state
        order = {"ok": 0, "warn": 1, "crit": 2, "unknown": 1}
        state = st if order[st] > order[state] else state
    for side, lbl in ((p, "primary"), (s, "standby")):
        if side.get("stale") or side.get("role") is None:
            worse("unknown")
            reasons.append(f"{lbl} {side['agent_name']}/{side['service_name']}: {side.get('reason')}")
    if p.get("role") and s.get("role"):
        if p["role"] == "standby" and s["role"] == "primary":
            worse("warn")
            reasons.append("roles are swapped: the configured standby is now PRIMARY (switchover / failover happened)")
        elif p["role"] != "primary" and p["role"] is not None:
            worse("crit")
            reasons.append(f"configured primary reports role {p['role']}")
        if s["role"] not in ("standby", "primary") and s["role"] is not None:
            worse("crit")
            reasons.append(f"configured standby reports role {s['role']} (not replicating)")
    stand = s if s.get("role") == "standby" else (p if p.get("role") == "standby" else s)
    prim = p if stand is s else s
    if stand.get("health") == "broken":
        worse("crit")
        reasons += [f"standby: {e}" for e in (stand.get("errors") or [])[:3]] or ["standby: replication broken"]
    if stand.get("gap"):
        worse("crit")
        reasons.append("standby: archive / GTID gap — " + str((stand.get("detail") or {}).get("gap_detail") or "redo is missing"))
    if prim.get("health") == "broken":
        worse("crit")
        reasons += [f"primary: {e}" for e in (prim.get("errors") or [])[:3]] or ["primary: transport broken"]
    lag = stand.get("apply_lag_s")
    if lag is None and prim.get("apply_lag_s") is not None:
        lag = prim["apply_lag_s"]
    if lag is not None:
        if lag >= float(pair.lag_crit_s or 300):
            worse("crit")
            reasons.append(f"apply lag {lag:.0f} s ≥ {pair.lag_crit_s:.0f} s")
        elif lag >= float(pair.lag_warn_s or 60):
            worse("warn")
            reasons.append(f"apply lag {lag:.0f} s ≥ {pair.lag_warn_s:.0f} s")
    for side, lbl in ((prim, "primary"), (stand, "standby")):
        if side.get("health") == "warn":
            worse("warn")
            reasons += [f"{lbl}: {e}" for e in (side.get("errors") or [])[:2]]
    return {"state": state, "reasons": reasons, "lag_s": lag}


def pair_dict(pair: P) -> dict:
    return {"id": pair.id, "name": pair.name, "engine": pair.engine, "primary_agent": pair.primary_agent,
            "primary_service": pair.primary_service, "standby_agent": pair.standby_agent,
            "standby_service": pair.standby_service, "lag_warn_s": pair.lag_warn_s, "lag_crit_s": pair.lag_crit_s,
            "enabled": pair.enabled, "notes": pair.notes, "created_by": pair.created_by,
            "created_at": _iso(pair.created_at), "updated_at": _iso(pair.updated_at)}


async def pair_status(db, pair: P, days: int = 30) -> dict:
    t = now()
    ps = await latest(db, pair.primary_agent, pair.primary_service)
    ss = await latest(db, pair.standby_agent, pair.standby_service)
    p = side_dict(ps, pair.primary_agent, pair.primary_service, t)
    s = side_dict(ss, pair.standby_agent, pair.standby_service, t)
    since = t - timedelta(days=days)
    changes = (await role_changes(db, pair.primary_agent, pair.primary_service, since)
               + await role_changes(db, pair.standby_agent, pair.standby_service, since))
    changes.sort(key=lambda c: c["at"])
    v = verdict(pair, p, s) if pair.enabled else {"state": "disabled", "reasons": ["pair disabled"], "lag_s": None}
    current_primary = (pair.primary_agent, pair.primary_service) if p.get("role") == "primary" else \
        (pair.standby_agent, pair.standby_service) if s.get("role") == "primary" else None
    return {**pair_dict(pair), "primary": p, "standby": s, "state": v["state"], "reasons": v["reasons"],
            "lag_s": v["lag_s"], "current_primary": {"agent_name": current_primary[0], "service_name": current_primary[1]}
            if current_primary else None, "role_changes": changes[-10:],
            "last_role_change": changes[-1] if changes else None,
            "last_switchover_status": (ss.switchover_status if ss is not None else None) or (ps.switchover_status if ps is not None else None)}


async def list_pairs(db, engine: Optional[str] = None) -> list[dict]:
    q = select(P).order_by(P.name)
    if engine:
        q = q.where(P.engine == engine)
    out = []
    for pair in (await db.execute(q)).scalars().all():
        out.append(await pair_status(db, pair))
    return out


async def summary(db) -> dict:
    """Counts for the Agents overview badge."""
    pairs = await list_pairs(db)
    by = {"ok": 0, "warn": 0, "crit": 0, "unknown": 0, "disabled": 0}
    for p in pairs:
        by[p["state"]] = by.get(p["state"], 0) + 1
    return {"pairs": len(pairs), **by, "worst": next((k for k in ("crit", "warn", "unknown") if by.get(k)), "ok" if pairs else None)}


async def history(db, pair: P, hours: float = 24.0, step_minutes: int = 5) -> dict:
    since = now() - timedelta(hours=hours)
    out = {}
    for lbl, (a, s) in (("primary", (pair.primary_agent, pair.primary_service)),
                        ("standby", (pair.standby_agent, pair.standby_service))):
        rows = (await db.execute(select(Sm.timestamp, Sm.apply_lag_s, Sm.transport_lag_s, Sm.lag_bytes, Sm.health, Sm.role, Sm.gap)
                                 .where(Sm.agent_name == a, Sm.service_name == s, Sm.timestamp >= since)
                                 .order_by(Sm.timestamp.asc()).limit(5000))).all()
        pts, last_b = [], None
        for t, al, tl, lb, h, r, g in rows:
            b = int(t.timestamp() // (step_minutes * 60) * (step_minutes * 60))
            if b == last_b and pts:
                pts[-1].update(apply_lag_s=max(pts[-1]["apply_lag_s"] or 0, al or 0) if al is not None or pts[-1]["apply_lag_s"] is not None else None,
                               health=h if h in ("broken", "warn") else pts[-1]["health"], role=r, gap=bool(pts[-1]["gap"] or g))
                continue
            last_b = b
            pts.append({"t": datetime.fromtimestamp(b, timezone.utc).isoformat(), "apply_lag_s": al, "transport_lag_s": tl,
                        "lag_bytes": lb, "health": h, "role": r, "gap": g})
        out[lbl] = pts
    return {"hours": hours, "step_minutes": step_minutes, **out}


async def candidates(db, days: int = 7) -> list[dict]:
    since = now() - timedelta(days=days)
    sub = (select(Sm.agent_name, Sm.service_name, func.max(Sm.timestamp).label("t"))
           .where(Sm.timestamp >= since).group_by(Sm.agent_name, Sm.service_name)).subquery()
    rows = (await db.execute(select(Sm).join(sub, and_(Sm.agent_name == sub.c.agent_name, Sm.service_name == sub.c.service_name,
                                                      Sm.timestamp == sub.c.t)).order_by(Sm.agent_name, Sm.service_name))).scalars().all()
    return [{"agent_name": r.agent_name, "service_name": r.service_name, "engine": r.engine, "role": r.role,
             "health": r.health, "apply_lag_s": r.apply_lag_s, "last_sample": _iso(r.timestamp),
             "peers": [p.get("name") for p in ((r.detail or {}).get("peers") or []) if isinstance(p, dict)][:5]}
            for r in rows]


# ── detection rules ─────────────────────────────────────────────────────────────
REPLICATION_RULES = [
    {"rule_id": "DB-REPLICATION-LAG", "name": "DR standby apply lag", "category": "database", "severity": 3, "technique": None,
     "description": "The standby of a DR pair applies redo / WAL / relay log later than the pair's lag threshold "
                    "(lag_crit_s of the pair; min_seconds is a floor for pairs without one).",
     "params": {"window_minutes": 15, "min_seconds": 60}},
    {"rule_id": "DB-REPLICATION-BROKEN", "name": "DR replication broken", "category": "database", "severity": 4, "technique": None,
     "description": "Apply stopped (MRP / SQL thread / WAL receiver down), an archive or GTID gap, a destination error, "
                    "or no sample from a side of a DR pair for longer than stale_minutes.",
     "params": {"window_minutes": 30, "stale_minutes": 15}},
    {"rule_id": "DB-ROLE-CHANGE", "name": "Database role changed (switchover / failover)", "category": "database", "severity": 4,
     "technique": None,
     "description": "An instance of a DR pair reports a different role than in its previous sample.",
     "params": {"window_minutes": 60}},
]


async def check_replication(db, rules: dict, raise_alert) -> int:
    lag, broken, role = rules.get("DB-REPLICATION-LAG"), rules.get("DB-REPLICATION-BROKEN"), rules.get("DB-ROLE-CHANGE")
    if not any(r and r["enabled"] for r in (lag, broken, role)):
        return 0
    raised = 0
    t = now()
    pairs = (await db.execute(select(P).where(P.enabled.is_(True)))).scalars().all()
    for pair in pairs:
        st = await pair_status(db, pair, days=1)
        ent = f"{pair.engine}:{pair.name}"
        agent = st["standby"]["agent_name"]
        if lag and lag["enabled"] and st.get("lag_s") is not None:
            thr = max(float(pair.lag_crit_s or 0), float(lag["params"].get("min_seconds", 60)))
            if st["lag_s"] >= thr:
                if await raise_alert(db, "DB-REPLICATION-LAG", lag, agent, ent,
                                     f"{pair.name}: apply lag {st['lag_s']:.0f} s on {st['standby']['service_name']} "
                                     f"(threshold {thr:.0f} s)", count=1, category="database", phase="Availability"):
                    raised += 1
        if broken and broken["enabled"]:
            stale_m = float(broken["params"].get("stale_minutes", 15))
            reasons = [r for r in st["reasons"] if "lag" not in r and "swapped" not in r]
            stale = [s for s in (st["primary"], st["standby"]) if s.get("stale") and s.get("last_sample")
                     and (t - _ts(s["last_sample"])).total_seconds() >= stale_m * 60]
            broken_now = st["state"] == "crit" and (any("broken" in r or "gap" in r or "not running" in r or "no WAL" in r
                                                        or "thread" in r for r in reasons) or stale)
            if broken_now:
                if await raise_alert(db, "DB-REPLICATION-BROKEN", broken, agent, ent,
                                     f"{pair.name}: " + "; ".join(reasons[:3] or ["replication broken"]),
                                     count=1, category="database", phase="Availability"):
                    raised += 1
        if role and role["enabled"] and st.get("last_role_change"):
            ch = st["last_role_change"]
            if (t - _ts(ch["at"])).total_seconds() <= float(role["params"].get("window_minutes", 60)) * 60:
                if await raise_alert(db, "DB-ROLE-CHANGE", role, agent, ent,
                                     f"{pair.name}: role changed {ch['from']} → {ch['to']} at {ch['at']}"
                                     + (" (switchover / failover)"), count=1, category="database", phase="Availability"):
                    raised += 1
    return raised
