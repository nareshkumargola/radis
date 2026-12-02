"""APM views computed from stored data: overview, components, requests, service map.

Every function returns an empty-but-well-formed structure when there is no data.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, func, and_, or_, desc
from sqlalchemy.ext.asyncio import AsyncSession

from apm import analytics as A
from apm import hops as H
from apm import setup as SETUP
from apm.setup import anchor as setup_anchor
from apm import queries as Q
from apm import trace as TR
from apm.queries import R, S, G, W, L, now, _iso
from models.appserver_events_model import AppServerEvents
from models.waf_model import WafEvents


def _r(v, n=1):
    return None if v is None else round(float(v), n)


def _pct(a, b):
    return round(100.0 * a / b, 2) if b else None


def _span_seconds(hours: float, first: Optional[datetime]) -> float:
    """Rates use the window, or the time since data started if that is shorter."""
    w = hours * 3600.0
    if first is None:
        return w
    return max(60.0, min(w, (now() - first).total_seconds() + 60.0))


# ── hints shown when a view is empty ───────────────────────────────────────
NGINX_FMT = ("log_format apm '$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent "
             "\"$http_referer\" \"$http_user_agent\" $request_time $upstream_response_time "
             "$upstream_connect_time $upstream_header_time $upstream_addr $request_id';")
APACHE_FMT = 'LogFormat "%h %l %u %t \\"%r\\" %>s %b \\"%{Referer}i\\" \\"%{User-Agent}i\\" %D %{X-Request-ID}i" apm'


def empty_hints(has_web: bool, has_db: bool, has_gw: bool, srcs: list[dict]) -> list[dict]:
    out = []
    if has_web:
        # requests are counted, but some logs carry no timing (or cannot be read): say which and how to fix
        for s in [s for s in srcs if s["kind"] == "web" and s["status"] in ("no_timing", "unparsed", "unreadable")][:5]:
            out.append({"kind": "web", "title": f"{s['engine']} log {s['name']} on {s['agent_name']}: {s['status']}",
                        "text": s.get("hint") or "", "anchor": setup_anchor("web", s["agent_name"], s["name"])})
    if not has_web:
        bad = [s for s in srcs if s["kind"] == "web" and s["status"] not in ("ok", "partial")]
        if bad:
            for s in bad[:5]:
                out.append({"kind": "web", "title": f"{s['engine']} log {s['name']} on {s['agent_name']}: {s['status']}",
                            "text": s.get("hint") or "", "anchor": setup_anchor("web", s["agent_name"], s["name"])})
        else:
            out.append({"kind": "web", "title": "No web request timing received yet",
                        "text": "Run the RADIS-Agent (v8.7+) on the web servers. It tails the nginx / Apache access "
                                "logs; add the timing fields to the log format if they are missing.",
                        "code": [SETUP.NGINX_RID_MAP + "\n" + SETUP.NGINX_LOG_FORMAT, SETUP.APACHE_LOG_FORMAT],
                        "anchor": "setup-ref-nginx"})
    if not has_db:
        bad = [s for s in srcs if s["kind"] == "db" and s["status"] != "ok"]
        if bad:
            for s in bad[:5]:
                out.append({"kind": "db", "title": f"{s['engine']} {s['name']} on {s['agent_name']}: {s['status']}",
                            "text": s.get("hint") or (s.get("detail") or {}).get("detail") or "",
                            "anchor": setup_anchor("db", s["agent_name"], s["name"])})
        else:
            out.append({"kind": "db", "title": "No database statement statistics yet",
                        "text": "Attach a database credential on the Agents page (PostgreSQL needs pg_stat_statements, "
                                "MySQL performance_schema, Oracle SELECT_CATALOG_ROLE, MongoDB profiler level 1).",
                        "anchor": "setup-ref-postgresql"})
    if not has_gw:
        out.append({"kind": "waf", "title": "No WAF gateway timing",
                    "text": "Network / TLS time and the WAF hop come from a RADIS WAF gateway (WAF → Gateways). "
                            "Without it, requests start at the web server.", "anchor": "setup-ref-waf"})
    return out


# ── overview ───────────────────────────────────────────────────────────────
def _tier_rows(tiers: dict, has_gw: bool) -> tuple[list, float]:
    total = sum(tiers.values())
    rows = [
        {"key": "net", "label": "Network / TLS (edge)", "ms": tiers["net"],
         "sub": "WAF gateway: request_time − upstream_response_time + connect" if has_gw else "no WAF gateway data"},
        {"key": "web", "label": "Web server", "ms": tiers["web"], "sub": "request_time − upstream_response_time"},
        {"key": "app", "label": "App server", "ms": tiers["app"], "sub": "upstream_response_time − DB time"},
        {"key": "db", "label": "Database", "ms": tiers["db"],
         "sub": "pg_stat_statements · performance_schema · V$SQLSTATS · profiler"},
    ]
    for t in rows:
        t["pct"] = round(100.0 * t["ms"] / total, 1) if total else 0.0
    return rows, total


async def overview(db: AsyncSession, hours: float, agent: Optional[str] = None, site: Optional[str] = None,
                   region: Optional[str] = None) -> dict:
    t1 = now()
    since, prev_since = t1 - timedelta(hours=hours), t1 - timedelta(hours=2 * hours)
    d = await Q.directory(db)
    links = await Q.db_links(db, prev_since, d)
    services = Q.services_for(links, agent)
    up_ips = d.ips_of(agent) if agent else None

    async def window(a, b):
        web = await Q.web_totals(db, a, b, agent, site)
        gw = await Q.gw_totals(db, a, b, site, up_ips)
        dbt = await Q.db_total(db, a, b, services)
        return web, gw, dbt

    web, gw, dbt = await window(since, None)
    pweb, pgw, pdbt = await window(prev_since, since)

    def kpis(web, gw, dbt, span_from):
        n = web["count"]
        if n == 0 and gw["count"]:
            # no web-server timing: fall back to the gateway's view of the requests
            return {"requests": gw["count"], "apdex": None, "avg_ms": _r(gw["rt_avg"]), "p95_ms": _r(gw["rt_p95"]),
                    "rps": round(gw["count"] / (hours * 3600.0), 3), "error_pct": None, "db_share_pct": None,
                    "source": "gateway"}
        rt_avg = web["rt_sum"] / web["rt_n"] if web["rt_n"] else None
        return {"requests": n, "apdex": A.apdex(web["hist"]), "avg_ms": _r(rt_avg),
                "p95_ms": A.hist_percentile(web["hist"], 0.95, web["rt_max"]),
                "rps": round(n / _span_seconds(hours, span_from), 3) if n else 0.0,
                "error_pct": _pct(web["e5"], n), "db_share_pct": (min(100.0, _pct(dbt["ms"], web["rt_sum"]))
                                                                  if web["rt_sum"] and dbt["ms"] else (0.0 if n else None)),
                "source": "web"}

    k = kpis(web, gw, dbt, web["first"])
    pk = kpis(pweb, pgw, pdbt, None)
    tiers = A.split_tiers(requests=web["rt_n"] or 0, rt_sum=web["rt_sum"], up_n=web["up_n"], up_sum=web["up_sum"],
                          db_ms=dbt["ms"], gw_edge_ms=gw["edge_avg"], gw_connect_ms=gw["uct_avg"])
    tier_rows, total = _tier_rows(tiers, bool(gw["count"]))

    # p95 by tier over time
    step = Q.step_seconds(hours)
    rows = await Q.web_series(db, since, step, agent, site)
    dbs = {r.b: float(r.ms or 0) for r in await Q.db_series(db, since, step, services)}
    series = {"buckets": [], "web": [], "app": [], "db": [], "total": [], "requests": []}
    for r in rows:
        h = Q.hist_of(r)
        p95 = A.hist_percentile(h, 0.95, r.rt_max)
        up95 = float(r.up_p95) if r.up_p95 is not None else None
        n = int(r.rt_n or 0)
        db_per = (dbs.get(r.b, 0.0) / n) if n else 0.0
        if p95 is None:
            continue
        if up95 is not None:
            dbv = min(db_per, up95)
            series["web"].append(round(max(p95 - up95, 0.0), 1))
            series["app"].append(round(max(up95 - dbv, 0.0), 1))
        else:
            dbv = min(db_per, p95)
            series["web"].append(round(max(p95 - dbv, 0.0), 1))
            series["app"].append(0.0)
        series["db"].append(round(dbv, 1))
        series["total"].append(p95)
        series["requests"].append(int(r.count or 0))
        series["buckets"].append(r.b.isoformat())

    srcs = await Q.sources(db, agent)
    has_web, has_db, has_gw = web["count"] > 0, dbt["calls"] > 0, gw["count"] > 0
    out = {"window_hours": hours, "step_seconds": step, "has_data": has_web or has_gw or has_db,
           "coverage": {"web": has_web, "gateway": has_gw, "db": has_db},
           "kpis": k, "previous": pk, "tiers": tier_rows, "total_ms": round(total, 1),
           "tier_series": series, "gateway": {"requests": gw["count"], "blocked": gw["blocked"]},
           "sources": srcs, "hints": empty_hints(has_web, has_db, has_gw, srcs), "region": None}
    if region:
        from apm import geo, regions
        rg = await regions.overview(db, hours, region, agent, site,
                                    db_per_request=(dbt["ms"] / web["rt_n"]) if web["rt_n"] else None,
                                    gw_edge_ms=gw["edge_avg"])
        rows_, tot_ = _tier_rows(rg["tiers"], bool(gw["count"]))
        out.update({"kpis": rg["kpis"], "previous": rg["previous"], "tiers": rows_, "total_ms": round(tot_, 1),
                    "tier_series": rg["tier_series"],
                    "region": {"key": region, "label": geo.label(region), "source": rg["source"], "has_data": rg["has_data"],
                               "note": ("Region figures are weighted estimates from the request samples (slow and failed "
                                        "requests in full, the rest sampled); DB time per request is the window average."
                                        if rg["source"] == "samples" else "Region figures from the WAF gateway's records.")}})
    return out


async def filters(db: AsyncSession, hours: float = 720) -> dict:
    since = now() - timedelta(hours=hours)
    agents = set(a for (a,) in (await db.execute(select(R.agent_name).where(R.timestamp >= since).distinct())).all())
    agents |= set(a for (a,) in (await db.execute(select(S.agent_name).where(S.timestamp >= since).distinct())).all())
    sites = set(s for (s,) in (await db.execute(select(R.site).where(R.timestamp >= since).distinct())).all() if s)
    sites |= set(s for (s,) in (await db.execute(select(G.host).where(G.timestamp >= since).distinct())).all() if s)
    webs = [{"id": f"{a}|{s}", "agent_name": a, "server": s} for a, s in (await db.execute(
        select(R.agent_name, R.server).where(R.timestamp >= since).distinct())).all()]
    return {"agents": sorted(agents), "sites": sorted(sites), "web_servers": webs}


# ── components ─────────────────────────────────────────────────────────────
async def _appserver_latest(db: AsyncSession, agents: list[str]) -> dict:
    """agent → [latest appserver_events row per service] (WildFly / JBoss / Tomcat inspector)."""
    if not agents:
        return {}
    since = now() - timedelta(days=2)
    q = (select(AppServerEvents).where(AppServerEvents.agent_name.in_(agents), AppServerEvents.timestamp >= since)
         .distinct(AppServerEvents.agent_name, AppServerEvents.service_name)
         .order_by(AppServerEvents.agent_name, AppServerEvents.service_name, AppServerEvents.timestamp.desc()))
    out: dict[str, list] = {}
    try:
        for e in (await db.execute(q)).scalars().all():
            out.setdefault(e.agent_name, []).append(e)
    except Exception:                                            # noqa: BLE001
        await db.rollback()
    return out


async def engine_service(db: AsyncSession, agent: str, server: str) -> Optional[str]:
    """service_name of the newest web-server health record (web_server_events) for this agent and
    server — what the DB-health engine page needs in its address. None when the web server was
    never inspected (then the console explains instead of linking to an empty page)."""
    from models.web_server_events_model import WebServerEvents as WE
    try:
        return (await db.execute(select(WE.service_name).where(WE.agent_name == agent, WE.server == server)
                                 .order_by(WE.timestamp.desc()).limit(1))).scalar()
    except Exception:                                            # noqa: BLE001
        await db.rollback()
        return None


async def db_health_record(db: AsyncSession, agent: str, engine: Optional[str], service: str) -> bool:
    """Whether the DB-health engine page has a stored record for this database (else it would only 404)."""
    try:
        from api.v1.db_data_read import ENGINE_MODEL, _canon, _service_col
        model = ENGINE_MODEL.get(_canon(engine))
        col = _service_col(model) if model is not None else None
        if col is None:
            return False
        q = select(func.count()).select_from(model).where(col == service)
        if hasattr(model, "agent_name"):
            q = q.where(model.agent_name == agent)
        return bool((await db.execute(q.limit(1))).scalar())
    except Exception:                                            # noqa: BLE001
        await db.rollback()
        return False


def _app_info(e) -> dict:
    hs = e.health_summary if isinstance(e.health_summary, dict) else {}
    return {"server": e.server, "service_name": e.service_name, "port": e.app_port, "version": e.app_version,
            "heap_pct": e.heap_pct, "threads": e.thread_count, "gc_time_ms": e.gc_time_ms,
            "deployments_ok": e.deployments_ok, "deployments_total": e.deployments_total,
            "health": e.health_status, "ts": _iso(e.timestamp),
            # v9.1 WebLogic: thread pool / JDBC / JMS figures the REST probe promotes
            "stuck_threads": hs.get("stuck_threads"), "hogging_threads": hs.get("hogging_threads"),
            "queue_length": hs.get("queue_length"), "datasource_wait_total": e.datasource_wait_total,
            "datasource_leaked": hs.get("datasource_leaked"), "jms_pending": hs.get("jms_pending"),
            "sessions_open": hs.get("sessions_open"), "server_state": e.server_state, "pid": e.process_pid}


async def _upstreams(db, since, agent=None) -> dict:
    """(agent, server) → [(upstream_addr, est. requests)] from the request samples."""
    q = (select(W.agent_name, W.server, W.upstream_addr, func.sum(W.weight))
         .where(W.timestamp >= since, W.upstream_addr.isnot(None))
         .group_by(W.agent_name, W.server, W.upstream_addr))
    if agent:
        q = q.where(W.agent_name == agent)
    out: dict[tuple, list] = {}
    for a, srv, ups, n in (await db.execute(q)).all():
        out.setdefault((a, srv), []).append((ups, float(n or 0)))
    return out


def _port(addr: Optional[str]) -> Optional[int]:
    m = re.search(r":(\d+)$", addr or "")
    return int(m.group(1)) if m else None


async def components(db: AsyncSession, hours: float, agent: Optional[str] = None) -> dict:
    since = now() - timedelta(hours=hours)
    step = Q.step_seconds(hours)
    d = await Q.directory(db)
    links = await Q.db_links(db, since, d)
    overall = await Q.web_totals(db, since, None, agent)
    total_rt = overall["rt_sum"] or 0.0
    tiles = []

    # web servers: per (agent, server)
    g = (select(R.agent_name, R.server, func.sum(R.count).label("count"), func.sum(R.errors_5xx).label("e5"),
                func.sum(R.rt_n).label("rt_n"), func.sum(R.rt_sum).label("rt_sum"), func.sum(R.up_n).label("up_n"),
                func.sum(R.up_sum).label("up_sum"), func.max(R.rt_max).label("rt_max"),
                func.min(R.timestamp).label("first"), func.array_agg(func.distinct(R.site)).label("sites"),
                (func.sum(R.up_p95 * R.up_n) / func.nullif(func.sum(R.up_n * Q.case_notnull(R.up_p95)), 0)).label("up_p95"),
                *Q.hist_cols())
         .where(*Q.roll_filter(since, None, agent)).group_by(R.agent_name, R.server))
    web_rows = (await db.execute(g)).all()
    ser = {}
    for r in await Q.web_series(db, since, step, agent, None, group_by=("agent_name", "server")):
        own = (float(r.rt_sum or 0) - float(r.up_sum or 0)) / r.rt_n if r.rt_n else None
        ser.setdefault((r.agent_name, r.server), []).append({"t": r.b.isoformat(), "v": _r(own)})
    agents_with_web = sorted({r.agent_name for r in web_rows})
    apps = await _appserver_latest(db, agents_with_web + ([agent] if agent and agent not in agents_with_web else []))
    ups = await _upstreams(db, since, agent)
    app_ser: dict[str, list] = {}
    for r in await Q.web_series(db, since, step, agent, None, group_by=("agent_name",)):
        if r.up_n:
            app_ser.setdefault(r.agent_name, []).append({"t": r.b.isoformat(), "v": _r(float(r.up_sum or 0) / r.up_n)})

    db_per_agent: dict[str, float] = {}
    for r in web_rows:
        svcs = Q.services_for(links, r.agent_name) or set()
        if svcs:
            db_per_agent[r.agent_name] = (await Q.db_total(db, since, None, svcs))["ms"]

    for r in web_rows:
        n = int(r.count or 0)
        h = Q.hist_of(r)
        own_sum = float(r.rt_sum or 0) - float(r.up_sum or 0)
        avg_own = own_sum / r.rt_n if r.rt_n else None
        p95 = A.hist_percentile(h, 0.95, r.rt_max)
        err = _pct(int(r.e5 or 0), n)
        tiles.append({"id": f"web|{r.agent_name}|{r.server}", "tier": "web",
                      "name": f"{'nginx' if r.server == 'nginx' else 'Microsoft IIS' if r.server == 'iis' else 'Apache httpd'} · {r.agent_name}",
                      "engine": r.server, "agent_name": r.agent_name, "detail": ", ".join(sorted(s for s in r.sites or [] if s))[:120],
                      "avg_ms": _r(avg_own), "avg_total_ms": _r(float(r.rt_sum or 0) / r.rt_n) if r.rt_n else None,
                      "share_pct": _r(100.0 * own_sum / total_rt) if total_rt else None, "p95_ms": p95,
                      "throughput": round(n / _span_seconds(hours, r.first), 3), "throughput_unit": "rps",
                      "error_pct": err, "health": A.health(err, p95), "series": ser.get((r.agent_name, r.server), []),
                      "timing": "upstream" if r.up_n else ("total" if r.rt_n else "none")})
        # the app tier behind this web server
        if r.up_n:
            up_sum = float(r.up_sum or 0)
            dbms = min(db_per_agent.get(r.agent_name, 0.0), up_sum)
            app_avg = (up_sum - dbms) / r.up_n
            addrs = sorted(ups.get((r.agent_name, r.server), []), key=lambda x: -x[1])
            evs = apps.get(r.agent_name, [])
            info = next((e for e in evs if any(_port(a) == e.app_port for a, _ in addrs)), evs[0] if evs else None)
            name = (f"{(info.server or 'app').title()} · {info.service_name}" if info else
                    f"Upstream · {addrs[0][0] if addrs else r.agent_name}")
            tiles.append({"id": f"app|{r.agent_name}|{r.server}", "tier": "app", "name": name,
                          "engine": info.server if info else "upstream", "agent_name": r.agent_name,
                          "detail": ", ".join(a for a, _ in addrs[:3]) or "upstream address not logged",
                          "avg_ms": _r(app_avg), "share_pct": _r(100.0 * (up_sum - dbms) / total_rt) if total_rt else None,
                          "p95_ms": _r(r.up_p95), "throughput": round(int(r.up_n) / _span_seconds(hours, r.first), 3),
                          "throughput_unit": "rps", "error_pct": err, "health": A.health(err, r.up_p95),
                          "series": app_ser.get(r.agent_name, []),
                          "appserver": _app_info(info) if info else None})
    # app servers seen by the inspector but with no web upstream timing
    shown = {t["agent_name"] for t in tiles if t["tier"] == "app"}
    for a, evs in apps.items():
        if a in shown:
            continue
        for e in evs:
            tiles.append({"id": f"app|{a}|{e.server}", "tier": "app", "name": f"{(e.server or 'app').title()} · {e.service_name}",
                          "engine": e.server, "agent_name": a, "detail": "no upstream timing from a web server",
                          "avg_ms": None, "share_pct": None, "p95_ms": None, "throughput": None, "throughput_unit": "rps",
                          "error_pct": None, "health": "ok" if (e.health_status or "").lower() in ("healthy", "ok") else "warn",
                          "series": [], "appserver": _app_info(e)})

    # databases
    c = [S.timestamp >= since] + Q.svc_filter(Q.services_for(links, agent))
    dbq = (select(S.agent_name, S.engine, S.service_name, Q.isum(S.calls).label("calls"),
                  func.sum(S.total_ms).label("ms"), func.min(S.timestamp).label("first"),
                  func.percentile_cont(0.95).within_group(S.mean_ms).label("p95"))
           .where(*c).group_by(S.agent_name, S.engine, S.service_name))
    dser = {}
    for r in await Q.db_series(db, since, step, Q.services_for(links, agent), group=True):
        dser.setdefault((r.agent_name, r.service_name), []).append(
            {"t": r.b.isoformat(), "v": _r(float(r.ms or 0) / r.calls) if r.calls else None})
    live = await Q.latest_live(db, 60.0, None)
    blocked = {}
    for x in live:
        if x.blocked_by:
            blocked[(x.agent_name, x.service_name)] = blocked.get((x.agent_name, x.service_name), 0) + 1
    for r in (await db.execute(dbq)).all():
        calls = int(r.calls or 0)
        avg = float(r.ms or 0) / calls if calls else None
        nb = blocked.get((r.agent_name, r.service_name), 0)
        hl = "crit" if nb >= 5 else ("warn" if nb or (r.p95 or 0) >= 1000 else "ok")
        tiles.append({"id": f"db|{r.agent_name}|{r.engine}|{r.service_name}", "tier": "db",
                      "name": f"{ENGINE_LABEL.get(r.engine, r.engine)} · {r.service_name}", "engine": r.engine,
                      "agent_name": r.agent_name, "service_name": r.service_name,
                      "detail": f"{nb} blocked session(s) now" if nb else f"on {r.agent_name}",
                      "avg_ms": _r(avg, 2), "share_pct": _r(min(100.0, 100.0 * float(r.ms or 0) / total_rt)) if total_rt else None,
                      "p95_ms": _r(r.p95, 2), "throughput": round(calls / _span_seconds(hours, r.first), 3),
                      "throughput_unit": "q/s", "error_pct": None, "health": hl, "blocked_now": nb,
                      "series": dser.get((r.agent_name, r.service_name), [])})
    srcs = await Q.sources(db, agent)
    return {"window_hours": hours, "tiles": tiles, "sources": srcs,
            "hints": empty_hints(any(t["tier"] == "web" for t in tiles), any(t["tier"] == "db" for t in tiles), True, srcs)
            if not tiles else []}


ENGINE_LABEL = {"postgresql": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB", "oracle": "Oracle",
                "sqlserver": "SQL Server", "redis": "Redis",
                "mongodb": "MongoDB", "nginx": "nginx", "apache": "Apache httpd", "iis": "Microsoft IIS", "wildfly": "WildFly",
                "jboss": "JBoss", "tomcat": "Tomcat", "weblogic": "WebLogic", "forms": "Oracle Forms",
                "reports": "Oracle Reports"}


ROUTE_SESSION = re.compile(r";jsessionid=[^/?#]*", re.I)
ZOOM_POINTS = 15            # a clicked point shows this many points before and after it


def clean_route(route: Optional[str]) -> Optional[str]:
    """v9.16.1: /forms/lservlet;jsessionid=ABC!123 -> /forms/lservlet. The session id made every visitor a
    route of its own."""
    return ROUTE_SESSION.sub("", route) if route and ";" in route else route


def pick_window(hours: float, start: Optional[datetime], end: Optional[datetime], t_now: Optional[datetime] = None) -> dict:
    """v9.16.1 - the times a component page works with.
    No selection: everything is the last `hours`.
    A selection (the point of a chart that was clicked, `start`..`end`): the totals, routes and requests are
    those of the selection; the charts show ZOOM_POINTS points before and after it at one point per
    minute, so that the moment is seen in its surroundings and every chart shows the same time."""
    t_now = t_now or now()
    if not start or not end:
        since = t_now - timedelta(hours=hours)
        return {"selected": False, "since": since, "until": None, "chart_since": since, "chart_until": t_now, "step": Q.step_seconds(hours)}
    span = (end - start).total_seconds()
    pad = timedelta(seconds=60 * ZOOM_POINTS) if span <= 3600 else timedelta(0)
    step = 60 if span <= 6 * 3600 else 900 if span <= 7 * 86400 else 3600
    return {"selected": True, "since": start, "until": end, "chart_since": start - pad, "chart_until": min(end + pad, max(t_now, end)), "step": step}


def timeline(since: datetime, until: datetime, step: int, limit: int = 2000) -> list[datetime]:
    """Every point of a chart from since to until, so that a minute without requests is a point with 0."""
    t0 = datetime.fromtimestamp((since.timestamp() // step) * step, tz=timezone.utc)
    out = []
    while t0 < until and len(out) < limit:
        out.append(t0)
        t0 += timedelta(seconds=step)
    return out


async def host_series(db: AsyncSession, agent: str, w: dict, buckets: list[datetime]) -> dict:
    """v9.16.1: CPU and memory of the MACHINE the component runs on (the agent's capacity samples), on the same
    points as the request charts. Whole-machine numbers: other programs on the host are in them."""
    from models.event_model import CapacityMonitoringEvents as C
    b = Q.bucket(C.timestamp, w["step"]).label("b")
    rows = (await db.execute(select(b, func.avg(C.cpu_percent), func.avg(C.memory_percent), func.max(C.cpu_percent), func.max(C.memory_percent))
                             .where(C.agent_name == agent, C.timestamp >= w["chart_since"], C.timestamp < w["chart_until"])
                             .group_by("b").order_by("b"))).all()
    by = {r[0].astimezone(timezone.utc): r for r in rows}
    last = (await db.execute(select(C).where(C.agent_name == agent).order_by(desc(C.timestamp)).limit(1))).scalars().first()
    sel = [r for t, r in by.items() if w["since"] <= t < (w["until"] or now())] if w["selected"] else list(by.values())
    cpu = [float(r[1]) for r in sel if r[1] is not None]
    mem = [float(r[2]) for r in sel if r[2] is not None]
    return {"cpu": [_r(by[t][1], 1) if t in by and by[t][1] is not None else None for t in buckets],
            "mem": [_r(by[t][2], 1) if t in by and by[t][2] is not None else None for t in buckets],
            "samples": len(rows), "cpu_avg": _r(sum(cpu) / len(cpu), 1) if cpu else None, "cpu_max": _r(max((float(r[3]) for r in sel if r[3] is not None), default=None), 1),
            "mem_avg": _r(sum(mem) / len(mem), 1) if mem else None, "mem_max": _r(max((float(r[4]) for r in sel if r[4] is not None), default=None), 1),
            "cpu_count": last.cpu_count if last else None, "memory_total_mb": _r(last.memory_total_mb, 0) if last else None,
            "memory_used_mb": _r(last.memory_used_mb, 0) if last else None,
            "last_at": _iso(last.timestamp) if last and last.timestamp else None,
            "note": None if rows else f"The agent on {agent} sent no CPU / memory samples in this time."}


def _range_out(w: dict) -> dict:
    return {"selected": w["selected"], "from": _iso(w["since"]) if w["selected"] else None, "to": _iso(w["until"]) if w["selected"] else None,
            "chart_from": _iso(w["chart_since"]), "chart_to": _iso(w["chart_until"]), "step_seconds": w["step"]}


async def component(db: AsyncSession, cid: str, hours: float, start: Optional[datetime] = None, end: Optional[datetime] = None) -> Optional[dict]:
    parts = cid.split("|")
    tier = parts[0]
    w = pick_window(hours, start, end)
    since, until, step = w["since"], w["until"], w["step"]
    span_s = (until - since).total_seconds() if w["selected"] else None
    if tier in ("web", "app") and len(parts) >= 3:
        agent, server = parts[1], parts[2]
        c = Q.roll_filter(since, until, agent)
        cc = Q.roll_filter(w["chart_since"], w["chart_until"], agent)        # the charts' own (wider) time
        if tier == "web" or server in ("nginx", "apache", "iis"):
            c.append(R.server == server)
            cc.append(R.server == server)
        t = (await db.execute(select(
            func.coalesce(func.sum(R.count), 0).label("count"), func.coalesce(func.sum(R.errors_5xx), 0).label("e5"),
            func.coalesce(func.sum(R.errors_4xx), 0).label("e4"), func.coalesce(func.sum(R.rt_n), 0).label("rt_n"),
            func.coalesce(func.sum(R.rt_sum), 0).label("rt_sum"), func.coalesce(func.sum(R.up_n), 0).label("up_n"),
            func.coalesce(func.sum(R.up_sum), 0).label("up_sum"), func.coalesce(func.sum(R.uct_n), 0).label("uct_n"),
            func.coalesce(func.sum(R.uct_sum), 0).label("uct_sum"), func.max(R.rt_max).label("rt_max"),
            func.min(R.timestamp).label("first"),
            (func.sum(R.up_p95 * R.up_n) / func.nullif(func.sum(R.up_n * Q.case_notnull(R.up_p95)), 0)).label("up_p95"),
            *Q.hist_cols()).where(*c))).one()
        n = int(t.count)
        h = Q.hist_of(t)
        buckets = timeline(w["chart_since"], w["chart_until"], step)
        sq = (select(Q.bucket(R.timestamp, step).label("b"), func.sum(R.rt_n).label("rt_n"),
                     func.sum(R.rt_sum).label("rt_sum"), func.sum(R.up_n).label("up_n"), func.sum(R.up_sum).label("up_sum"),
                     func.max(R.rt_max).label("rt_max"), func.sum(R.count).label("count"), func.sum(R.errors_5xx).label("e5"),
                     func.sum(R.errors_4xx).label("e4"),
                     (func.sum(R.up_p95 * R.up_n) / func.nullif(func.sum(R.up_n * Q.case_notnull(R.up_p95)), 0)).label("up_p95"),
                     *Q.hist_cols()).where(*cc).group_by("b").order_by("b"))
        got = {r.b.astimezone(timezone.utc): r for r in (await db.execute(sq)).all()}
        # v9.16.1: one point per step for the whole time (a minute without requests is 0 requests, not a gap), with
        # the requests per second, the errors and the host's CPU and memory on the same points
        series = {"buckets": [_iso(t) for t in buckets], "avg": [], "p95": [], "count": [], "rps": [], "errors": [], "errors_4xx": [],
                  "step_seconds": step}
        for t_ in buckets:
            r = got.get(t_)
            n_ = int((r.count if tier == "web" else r.up_n) or 0) if r is not None else 0
            series["count"].append(n_)
            series["rps"].append(round(n_ / step, 3))
            series["errors"].append(int(r.e5 or 0) if r is not None else 0)
            series["errors_4xx"].append(int(r.e4 or 0) if r is not None else 0)
            if r is None:
                series["avg"].append(None); series["p95"].append(None)
            elif tier == "web":
                series["avg"].append(_r((float(r.rt_sum or 0) - float(r.up_sum or 0)) / r.rt_n) if r.rt_n else None)
                series["p95"].append(A.hist_percentile(Q.hist_of(r), 0.95, r.rt_max))
            else:
                series["avg"].append(_r(float(r.up_sum or 0) / r.up_n) if r.up_n else None)
                series["p95"].append(_r(r.up_p95))
        host = await host_series(db, agent, w, buckets)
        series["cpu"], series["mem"] = host.pop("cpu"), host.pop("mem")
        rq = (select(R.site, R.method, R.route, func.sum(R.count).label("count"), func.sum(R.errors_5xx).label("e5"),
                     func.sum(R.rt_sum).label("rt_sum"), func.sum(R.rt_n).label("rt_n"), func.sum(R.up_sum).label("up_sum"),
                     func.sum(R.up_n).label("up_n"), func.max(R.rt_max).label("rt_max"), *Q.hist_cols())
              .where(*c).group_by(R.site, R.method, R.route).order_by(desc(func.sum(R.rt_sum))).limit(400))
        merged: dict[tuple, dict] = {}                     # routes that differ only by ;jsessionid=... are one route
        for r in (await db.execute(rq)).all():
            k = (r.site, r.method, clean_route(r.route))
            m = merged.setdefault(k, {"count": 0, "e5": 0, "rt_sum": 0.0, "rt_n": 0, "up_sum": 0.0, "up_n": 0, "rt_max": None, "h": None})
            m["count"] += int(r.count or 0); m["e5"] += int(r.e5 or 0); m["rt_sum"] += float(r.rt_sum or 0); m["rt_n"] += int(r.rt_n or 0)
            m["up_sum"] += float(r.up_sum or 0); m["up_n"] += int(r.up_n or 0)
            m["rt_max"] = max(x for x in (m["rt_max"], r.rt_max) if x is not None) if (m["rt_max"] is not None or r.rt_max is not None) else None
            hh = Q.hist_of(r)
            m["h"] = hh if m["h"] is None else [x + y for x, y in zip(m["h"], hh)]
        routes = []
        for (site_, method_, route_), m in sorted(merged.items(), key=lambda kv: -kv[1]["rt_sum"])[:15]:
            routes.append({"site": site_, "method": method_, "route": route_, "count": m["count"],
                           "error_pct": _pct(m["e5"], m["count"]),
                           "avg_ms": _r(m["rt_sum"] / m["rt_n"]) if m["rt_n"] else None,
                           "upstream_avg_ms": _r(m["up_sum"] / m["up_n"]) if m["up_n"] else None,
                           "p95_ms": A.hist_percentile(m["h"], 0.95, m["rt_max"]),
                           "total_ms": _r(m["rt_sum"])})
        apps = (await _appserver_latest(db, [agent])).get(agent, [])
        ups = (await _upstreams(db, since, agent)).get((agent, server), [])
        srcs = [s for s in await Q.sources(db, agent) if s["kind"] == "web"]
        stats = {"requests": n, "rps": round(n / (span_s or _span_seconds(hours, t.first)), 3) if n else 0.0,
                 "errors_5xx": int(t.e5), "errors_4xx": int(t.e4),
                 "avg_total_ms": _r(float(t.rt_sum) / t.rt_n) if t.rt_n else None,
                 "avg_own_ms": _r((float(t.rt_sum) - float(t.up_sum)) / t.rt_n) if t.rt_n else None,
                 "p95_ms": A.hist_percentile(h, 0.95, t.rt_max), "apdex": A.apdex(h),
                 "upstream_avg_ms": _r(float(t.up_sum) / t.up_n) if t.up_n else None, "upstream_p95_ms": _r(t.up_p95),
                 "connect_avg_ms": _r(float(t.uct_sum) / t.uct_n, 2) if t.uct_n else None,
                 "error_pct": _pct(int(t.e5), n), "client_error_pct": _pct(int(t.e4), n)}
        return {"id": cid, "tier": tier, "agent_name": agent, "server": server, "window_hours": hours,
                "engine_service": await engine_service(db, agent, server) if server in ("nginx", "apache", "iis") else None,
                "title": (f"{ENGINE_LABEL.get(server, server)} · {agent}" if tier == "web" else
                          (f"{(apps[0].server or 'App').title()} · {apps[0].service_name}" if apps else f"Upstream of {agent}")),
                "stats": stats, "series": series, "routes": routes, "host": host, "range": _range_out(w),
                "upstreams": [{"addr": a, "requests_est": round(n2)} for a, n2 in sorted(ups, key=lambda x: -x[1])],
                "appservers": [_app_info(e) for e in apps], "sources": srcs}
    if tier == "db" and len(parts) >= 4:
        agent, engine, svc = parts[1], parts[2], "|".join(parts[3:])
        c = [S.timestamp >= since, S.agent_name == agent, S.service_name == svc] + ([S.timestamp < until] if until else [])
        t = (await db.execute(select(func.coalesce(Q.isum(S.calls), 0).label("calls"),
                                     func.coalesce(func.sum(S.total_ms), 0).label("ms"),
                                     func.min(S.timestamp).label("first"),
                                     func.percentile_cont(0.95).within_group(S.mean_ms).label("p95"),
                                     func.max(S.max_ms).label("max")).where(*c))).one()
        buckets = timeline(w["chart_since"], w["chart_until"], step)
        got = {r.b.astimezone(timezone.utc): r for r in await Q.db_series(db, w["chart_since"], step, {(agent, svc)})}
        series = {"buckets": [_iso(t_) for t_ in buckets], "avg": [], "total": [], "calls": [], "rps": [], "step_seconds": step}
        for t_ in buckets:
            r = got.get(t_)
            calls_ = int(r.calls or 0) if r is not None else 0
            series["avg"].append(_r(float(r.ms or 0) / r.calls, 2) if r is not None and r.calls else None)
            series["total"].append(_r(r.ms) if r is not None else 0)
            series["calls"].append(calls_)
            series["rps"].append(round(calls_ / step, 3))
        host = await host_series(db, agent, w, buckets)
        series["cpu"], series["mem"] = host.pop("cpu"), host.pop("mem")
        live = [Q.live_dict(x) for x in await Q.latest_live(db, 60.0, agent, svc)]
        calls = int(t.calls)
        return {"id": cid, "tier": "db", "agent_name": agent, "engine": engine, "service_name": svc,
                "health_record": await db_health_record(db, agent, engine, svc),
                "window_hours": hours, "title": f"{ENGINE_LABEL.get(engine, engine)} · {svc}",
                "host": host, "range": _range_out(w),
                "stats": {"calls": calls, "qps": round(calls / (span_s or _span_seconds(hours, t.first)), 3) if calls else 0.0,
                          "avg_ms": _r(float(t.ms) / calls, 2) if calls else None, "total_ms": _r(t.ms),
                          "p95_ms": _r(t.p95, 2), "max_ms": _r(t.max, 2), "running_now": len(live),
                          "blocked_now": sum(1 for x in live if x["blocked_by"])},
                "series": series, "statements": await Q.top_statements(db, since, agent=agent, service=svc, limit_per_service=25, until=until),
                "live": live, "sources": [s for s in await Q.sources(db, agent) if s["kind"] == "db" and s["name"] == svc]}
    return None


# ── request flow ───────────────────────────────────────────────────────────
def _gw_dict(g) -> dict:
    return {"id": g.id, "gateway": g.gateway_name, "site_id": g.site_id, "host": g.host, "rt_ms": g.rt_ms,
            "uct_ms": g.uct_ms, "uht_ms": g.uht_ms, "urt_ms": g.urt_ms, "upstream_addr": g.upstream_addr,
            "tls": g.tls, "bytes": g.bytes, "verdict": g.waf_verdict, "rules": g.waf_rules or [], "status": g.status}


def _web_dict(w) -> dict:
    return {"id": w.id, "agent_name": w.agent_name, "server": w.server, "site": w.site, "rt_ms": w.rt_ms,
            "urt_ms": w.urt_ms, "uct_ms": w.uct_ms, "uht_ms": w.uht_ms, "upstream_addr": w.upstream_addr,
            "upstream_status": w.upstream_status, "bytes": w.bytes, "status": w.status,
            "sample_reason": w.sample_reason, "weight": w.weight, "log_path": w.log_path}


def _merge(g, w) -> dict:
    base = w or g
    rid = (g.request_id if g is not None else None) or (w.request_id if w is not None else None)
    key = f"rid:{rid}" if rid else (f"web:{w.id}" if w is not None else f"gw:{g.id}")
    return {"key": key, "request_id": rid, "ts": _iso(max(x.timestamp for x in (g, w) if x is not None)),
            "client_ip": (g.client_ip if g is not None else None) or base.client_ip,
            "country": g.country if g is not None else None,
            "ua": (g.user_agent if g is not None else None) or (w.user_agent if w is not None else None),
            "method": base.method, "path": base.path,
            "site": (g.host if g is not None else None) or (w.site if w is not None else None),
            "status": (g.status if g is not None else None) or (w.status if w is not None else None),
            "live": False, "gateway": _gw_dict(g) if g is not None else None,
            "web": _web_dict(w) if w is not None else None, "db": None}


async def _db_minute_estimates(db, since, agents: set[str], links) -> dict:
    """agent → {minute_epoch: DB ms per request in that minute} (time-window attribution)."""
    out: dict[str, dict] = {}
    for a in agents:
        svcs = Q.services_for(links, a) or set()
        if not svcs:
            continue
        dbm = {int(r.b.timestamp()): float(r.ms or 0) for r in await Q.db_series(db, since - timedelta(minutes=2), 60, svcs)}
        cnt = {int(r.b.timestamp()): int(r.count or 0)
               for r in await Q.web_series(db, since - timedelta(minutes=2), 60, a, None)}
        # minutes without a rollup (agents ≤ v8.7 shipped rollups only alongside evidence): the
        # weighted request samples estimate that minute's request count instead
        b = Q.bucket(W.timestamp, 60).label("b")
        for m, n in (await db.execute(select(b, func.sum(W.weight)).where(W.agent_name == a,
                                                                          W.timestamp >= since - timedelta(minutes=2))
                                      .group_by(b))).all():
            k = int(m.timestamp())
            if not cnt.get(k):
                cnt[k] = int(round(float(n or 0)))
        est = {}
        for m, ms in dbm.items():
            # statement deltas are stamped at the END of the poll interval: spread over the minute before too
            n = cnt.get(m, 0) + cnt.get(m - 60, 0)
            if n:
                est[m] = est.get(m, 0.0) + ms / n
                est[m - 60] = est.get(m - 60, 0.0) + ms / n
        out[a] = est
    return out


async def _request_statements(db, start, end, svcs, limit: int = 15):
    """The statements that ran with a request (v9.8.0). A database counts per statement, not per request, and
    the agent stores what each statement did per collection interval (a row is stamped at the END of its
    interval). So the statements of a request are the rows of the first collection that ended after the
    request began - the interval that contains it. When that collection has not arrived (or the collector
    missed it) the nearest collection within 15 minutes is shown and said to be the nearest.
    Returns (rows, "covering" | "nearest" | "none", collection time)."""
    filt = Q.svc_filter(svcs)
    rows = (await db.execute(select(S).where(S.timestamp >= start - timedelta(seconds=2), S.timestamp <= end + timedelta(minutes=15), *filt)
                             .order_by(S.timestamp.asc(), S.total_ms.desc()).limit(600))).scalars().all()
    cover = [r for r in rows if r.timestamp - timedelta(seconds=float(r.interval_s or 60) + 5) <= end]
    if cover:
        first = {}
        for r in cover:                                          # per database: its first collection after the request began
            first.setdefault((r.agent_name, r.service_name), r.timestamp)
        pick = [r for r in cover if abs((r.timestamp - first[(r.agent_name, r.service_name)]).total_seconds()) < 1.0]
        pick.sort(key=lambda r: -(r.total_ms or 0))
        return pick[:limit], "covering", min(first.values())
    near = (await db.execute(select(S.timestamp).where(S.timestamp >= end - timedelta(minutes=15), S.timestamp <= end + timedelta(minutes=15), *filt)
                             .order_by(func.abs(func.extract("epoch", S.timestamp) - end.timestamp())).limit(1))).scalar()
    if near is None:
        return [], "none", None
    pick = (await db.execute(select(S).where(S.timestamp >= near - timedelta(seconds=1), S.timestamp <= near + timedelta(seconds=1), *filt)
                             .order_by(S.total_ms.desc()).limit(limit))).scalars().all()
    return pick, "nearest", near


def _stmt_note(match: str, at, rows, end) -> str:
    if match == "covering":
        iv = next((r.interval_s for r in rows if r.interval_s), None)
        return ("Every statement the database executed in the collection interval that contains this request"
                + (f" ({int(round(iv))} s, ending {at.strftime('%H:%M:%S')} UTC)" if iv and at else "") +
                ". The database counts per statement, not per request: statements of other requests in the same interval are in the list too.")
    if match == "nearest":
        gap = abs((at - end).total_seconds()) if at else 0
        return (f"The collection that contains this request has not been stored; these are the statements of the nearest collection, "
                f"{int(round(gap))} s {'after' if at and at > end else 'before'} the request.")
    return ("No statement statistics were stored within 15 minutes of this request. The database monitor of this service was not "
            "collecting statements then (see APM -> Setup for the database), or the database executed nothing.")


def _matches(item: dict, q: str) -> bool:
    q = q.lower()
    hay = " ".join(str(x) for x in (item.get("client_ip"), item.get("method"), item.get("path"), item.get("status"),
                                    item.get("site"), item.get("ua"), item.get("country"), item.get("request_id"),
                                    (item.get("db") or {}).get("statement"), (item.get("web") or {}).get("agent_name"))
                   if x is not None).lower()
    return q in hay


async def requests_list(db: AsyncSession, hours: float, mode: str = "all", ip: Optional[str] = None,
                        q: Optional[str] = None, status: Optional[str] = None, stage: Optional[str] = None,
                        web: Optional[str] = None, site: Optional[str] = None, agent: Optional[str] = None,
                        limit: int = 200, order: str = "recent", region: Optional[str] = None,
                        start: Optional[datetime] = None, end: Optional[datetime] = None) -> dict:
    """`start` / `end` (v9.8.0): only requests that finished in that time range - what a click on a chart
    asks for. Running statements ("live") have no place in a past range and are left out."""
    since = now() - timedelta(hours=hours)
    if start is not None:
        since = start
        if mode == "all":
            mode = "completed"
    items: list[dict] = []
    d = await Q.directory(db)
    links = await Q.db_links(db, since - timedelta(hours=1), d)

    if mode in ("all", "completed"):
        gc, wc = [G.timestamp >= since], [W.timestamp >= since]
        if end is not None:
            gc.append(G.timestamp < end); wc.append(W.timestamp < end)
        if ip:
            gc.append(G.client_ip == ip); wc.append(W.client_ip == ip)
        if site:
            gc.append(G.host == site); wc.append(W.site == site)
        if status:
            if status in ("2xx", "3xx", "4xx", "5xx"):
                lo = int(status[0]) * 100
                gc += [G.status >= lo, G.status < lo + 100]; wc += [W.status >= lo, W.status < lo + 100]
            elif status.isdigit():
                gc.append(G.status == int(status)); wc.append(W.status == int(status))
        if agent:
            wc.append(W.agent_name == agent)
        if web:
            a, _, srv = web.partition("|")
            wc.append(W.agent_name == a)
            if srv:
                wc.append(W.server == srv)
        if stage == "blocked":
            gc.append(G.waf_verdict == "block")
        gws = [] if (web or agent) and stage != "blocked" else \
            (await db.execute(select(G).where(*gc).order_by(
                G.rt_ms.desc().nullslast() if order == "slowest" else G.timestamp.desc()).limit(600))).scalars().all()
        wbs = [] if stage == "blocked" else \
            (await db.execute(select(W).where(*wc).order_by(
                W.rt_ms.desc().nullslast() if order == "slowest" else W.timestamp.desc()).limit(600))).scalars().all()
        # complete the joins on request_id
        g_by = {g.request_id: g for g in gws if g.request_id}
        w_by = {w.request_id: w for w in wbs if w.request_id}
        miss_w = [r for r in g_by if r not in w_by]
        if miss_w:
            for w in (await db.execute(select(W).where(W.request_id.in_(miss_w[:500]),
                                                       W.timestamp >= since - timedelta(minutes=5)))).scalars().all():
                w_by.setdefault(w.request_id, w)
        miss_g = [r for r in w_by if r not in g_by]
        if miss_g:
            for g in (await db.execute(select(G).where(G.request_id.in_(miss_g[:500]),
                                                       G.timestamp >= since - timedelta(minutes=5)))).scalars().all():
                g_by.setdefault(g.request_id, g)
        seen = set()
        for g in gws:
            if g.request_id:
                if g.request_id in seen:
                    continue
                seen.add(g.request_id)
                items.append(_merge(g, w_by.get(g.request_id)))
            else:
                items.append(_merge(g, None))
        for w in wbs:
            if w.request_id:
                if w.request_id in seen:
                    continue
                seen.add(w.request_id)
                items.append(_merge(g_by.get(w.request_id), w))
            else:
                items.append(_merge(None, w))
        from apm import clients as CL                      # v9.14: behind a web server, WebLogic logs that server as the client
        await CL.apply(db, items)
        # DB time attributed by time window
        agents = {it["web"]["agent_name"] for it in items if it["web"]}
        est = await _db_minute_estimates(db, since, agents, links)
        for it in items:
            if it["web"]:
                e = est.get(it["web"]["agent_name"])
                if e:
                    m = int(datetime.fromisoformat(it["ts"]).timestamp() // 60 * 60)
                    v = e.get(m)
                    if v:
                        it["db"] = {"est_ms": round(v, 1), "method": "window"}
            it["stage"] = "blocked" if (it["gateway"] or {}).get("verdict") == "block" else "done"
        ctxs = await H.contexts(db, agents, links)
        gw_any = await H.gateways_exist(db)
        for it in items:
            it["hops"] = H.path_for(it, ctxs.get((it["web"] or {}).get("agent_name")), gw_any)

    if mode in ("all", "live") and stage in (None, "", "db") and not web and not status:
        for x in await Q.latest_live(db, 30.0, agent):
            if ip and x.client_addr != ip:
                continue
            items.append({"key": f"live:{x.id}", "request_id": None, "ts": _iso(x.timestamp),
                          "client_ip": x.client_addr, "country": None, "ua": x.program, "method": "DB",
                          "path": (x.statement or "")[:200], "site": f"{x.engine} · {x.service_name}",
                          "status": None, "live": True, "stage": "db", "gateway": None, "web": None,
                          "db": {"est_ms": x.elapsed_ms, "method": "live", "engine": x.engine,
                                 "service_name": x.service_name, "agent_name": x.agent_name,
                                 "wait_class": x.wait_class, "wait_event": x.wait_event, "statement": x.statement,
                                 "session_id": x.session_id, "blocked_by": x.blocked_by}})
            items[-1]["hops"] = H.path_for(items[-1], None, False)
    # client geography: the gateway's country, else the geo lookup (cached); region filter
    from apm import geo
    cc = await geo.resolve(db, [i["client_ip"] for i in items if i["client_ip"] and not i.get("country")])
    for i in items:
        c = i.get("country") or cc.get(i["client_ip"])
        if c and c != geo.INTERNAL:
            i["country"] = c
        i["region"] = geo.group_of(c if c else (geo.INTERNAL if geo.is_internal(i["client_ip"]) else None))
    if region:
        items = [i for i in items if geo.matches(region, i.get("country") or
                                                 (geo.INTERNAL if i["region"] == "internal" else None))]
    if stage in ("done", "blocked", "db"):
        items = [i for i in items if i["stage"] == stage]
    if q:
        items = [i for i in items if _matches(i, q)]
    live_items = [i for i in items if i["live"]]
    if order == "slowest":
        dur = lambda i: max((i.get("gateway") or {}).get("rt_ms") or 0, (i.get("web") or {}).get("rt_ms") or 0)  # noqa: E731
        done_items = sorted([i for i in items if not i["live"]], key=dur, reverse=True)
    else:
        done_items = sorted([i for i in items if not i["live"]], key=lambda i: i["ts"] or "", reverse=True)
    items = (live_items + done_items)
    total = len(items)
    if start is not None:                       # a time range: the clients of exactly these requests
        by_ip: dict = {}
        for i in items:
            if i["client_ip"]:
                c = by_ip.setdefault(i["client_ip"], {"ip": i["client_ip"], "requests": 0, "total_ms": 0.0, "blocked": 0, "live": 0,
                                                      "country": i.get("country"), "region": i.get("region"), "source": "range"})
                c["requests"] += 1
                c["total_ms"] += max((i.get("gateway") or {}).get("rt_ms") or 0, (i.get("web") or {}).get("rt_ms") or 0)
                c["blocked"] += 1 if i.get("stage") == "blocked" else 0
        cl = sorted(by_ip.values(), key=lambda c: -c["requests"])[:200]
    else:
        cl = await clients(db, hours, site, agent, live_items, region)
    return {"requests": items[:limit], "total": total, "distinct_ips": len({i["client_ip"] for i in items if i["client_ip"]}),
            "clients": cl, "window_hours": hours, "mode": mode,
            "region": region, "from": _iso(start) if start else None, "to": _iso(end) if end else None}


async def clients(db, hours: float, site=None, agent=None, live_items=(), region: Optional[str] = None) -> list[dict]:
    since = now() - timedelta(hours=hours)
    by: dict[str, dict] = {}
    if not agent:
        gq = (select(G.client_ip, func.max(G.country), func.count(), func.coalesce(func.sum(G.rt_ms), 0),
                     func.coalesce(func.sum(Q.case_eq(G.waf_verdict, "block")), 0))
              .where(*Q.gw_filter(since, None, site)).group_by(G.client_ip)
              .order_by(desc(func.sum(G.rt_ms))).limit(200))
        for ip_, cc, n, ms, blk in (await db.execute(gq)).all():
            by[ip_] = {"ip": ip_, "country": cc, "requests": int(n), "total_ms": float(ms), "blocked": int(blk),
                       "live": 0, "source": "gateway"}
    wq = (select(W.client_ip, func.sum(W.weight), func.coalesce(func.sum(W.rt_ms * W.weight), 0))
          .where(W.timestamp >= since, W.client_ip.isnot(None), *([W.site == site] if site else []),
                 *([W.agent_name == agent] if agent else []))
          .group_by(W.client_ip).order_by(desc(func.sum(W.rt_ms * W.weight))).limit(200))
    for ip_, n, ms in (await db.execute(wq)).all():
        if ip_ in by:
            continue
        by[ip_] = {"ip": ip_, "country": None, "requests": round(float(n or 0)), "total_ms": float(ms or 0),
                   "blocked": 0, "live": 0, "source": "web (estimated from samples)"}
    for it in live_items:
        ip_ = it.get("client_ip")
        if ip_:
            by.setdefault(ip_, {"ip": ip_, "country": None, "requests": 0, "total_ms": 0.0, "blocked": 0, "live": 0,
                                "source": "live"})["live"] += 1
    from apm import geo
    cc = await geo.resolve(db, [x["ip"] for x in by.values() if not x.get("country")])
    for x in by.values():
        c = x.get("country") or cc.get(x["ip"])
        x["country"] = c if c and c != geo.INTERNAL else x.get("country")
        x["region"] = geo.group_of(c if c else (geo.INTERNAL if geo.is_internal(x["ip"]) else None))
    vals = [x for x in by.values() if not region or geo.matches(region, x.get("country") or
                                                                (geo.INTERNAL if x["region"] == "internal" else None))]
    out = sorted(vals, key=lambda x: -x["total_ms"])[:50]
    for x in out:
        x["total_ms"] = round(x["total_ms"], 1)
    return out


async def request_detail(db: AsyncSession, key: str) -> Optional[dict]:
    kind, _, val = key.partition(":")
    g = w = None
    if kind == "rid" and val:
        g = (await db.execute(select(G).where(G.request_id == val).order_by(G.timestamp.desc()).limit(1))).scalars().first()
        w = (await db.execute(select(W).where(W.request_id == val).order_by(W.timestamp.desc()).limit(1))).scalars().first()
    elif kind == "web" and val.isdigit():
        w = await db.get(W, int(val))
        if w is not None and w.request_id:
            g = (await db.execute(select(G).where(G.request_id == w.request_id).limit(1))).scalars().first()
    elif kind == "gw" and val.isdigit():
        g = await db.get(G, int(val))
        if g is not None and g.request_id:
            w = (await db.execute(select(W).where(W.request_id == g.request_id).limit(1))).scalars().first()
    elif kind == "live" and val.isdigit():
        x = await db.get(L, int(val))
        if x is None:
            return None
        return {"key": key, "request_id": None, "ts": _iso(x.timestamp), "client_ip": x.client_addr, "country": None,
                "ua": x.program, "method": "DB", "path": (x.statement or "")[:200],
                "site": f"{x.engine} · {x.service_name}", "status": None, "live": True, "stage": "db",
                "gateway": None, "web": None,
                "db": {"est_ms": x.elapsed_ms, "method": "live", "engine": x.engine, "service_name": x.service_name,
                       "agent_name": x.agent_name, "statements": [], "live": [Q.live_dict(x)]},
                "waf_event": None, "app": None, "sources": [],
                "hops": H.path_for({"live": True}, None, False)}
    if g is None and w is None:
        return None
    item = _merge(g, w)
    from apm import clients as CL                          # v9.14
    await CL.apply(db, [item])
    item["stage"] = "blocked" if g is not None and g.waf_verdict == "block" else "done"
    d = await Q.directory(db)
    end = datetime.fromisoformat(item["ts"])
    dur = max(float((w.rt_ms if w is not None else None) or (g.rt_ms if g is not None else 0) or 0), 0.0)
    start = end - timedelta(milliseconds=dur)
    links = await Q.db_links(db, end - timedelta(hours=6), d)
    web_agent = w.agent_name if w is not None else (d.resolve(g.upstream_addr) if g is not None else None)

    # WAF event row (feeds the existing WafEventPanel)
    waf_event = None
    if item["request_id"]:
        ev = (await db.execute(select(WafEvents).where(WafEvents.detail.like(f"%[req {item['request_id']}]%"))
                               .order_by(WafEvents.timestamp.desc()).limit(1))).scalars().first()
        if ev is not None:
            waf_event = {"id": ev.id, "site_id": ev.site_id, "hostname": ev.hostname, "rule_kind": ev.rule_kind,
                         "rule_name": ev.rule_name, "action": ev.action, "src_ip": ev.src_ip,
                         "src_country": ev.src_country, "method": ev.method, "path": ev.path,
                         "user_agent": ev.user_agent, "status_code": ev.status_code, "severity": ev.severity,
                         "detail": ev.detail, "timestamp": _iso(ev.timestamp)}

    # database: statements active in the same window, and statements seen running during the request
    db_part = None
    if web_agent:
        svcs = Q.services_for(links, web_agent) or set()
        if svcs:
            est = (await _db_minute_estimates(db, end - timedelta(minutes=3), {web_agent}, links)).get(web_agent, {})
            m = int(end.timestamp() // 60 * 60)
            stm_all, stmt_match, stmt_at = await _request_statements(db, start, end, svcs, limit=120)
            # v9.10.0: the database's own statements and those of monitoring sessions are not the request's
            stm = [s for s in stm_all if not TR.is_internal(s)][:15]
            internal_n = len(stm_all) - len([s for s in stm_all if not TR.is_internal(s)])
            lv = (await db.execute(select(L).where(L.timestamp >= start, L.timestamp <= end + timedelta(seconds=15),
                                                   or_(*[and_(L.agent_name == a, L.service_name == s) for a, s in svcs]))
                                   .order_by(L.elapsed_ms.desc()).limit(50))).scalars().all()
            overl = []
            for x in lv:
                x_start = x.timestamp - timedelta(milliseconds=x.elapsed_ms or 0)
                if x_start <= end and x.timestamp >= start:
                    overl.append(Q.live_dict(x))
            db_part = {"est_ms": round(est.get(m), 1) if est.get(m) else None, "method": "window",
                       "services": [{"agent_name": a, "service_name": s,
                                     "engine": next((e for _c, da, e, sv in links if da == a and sv == s), None)}
                                    for a, s in sorted(svcs)],
                       "statements": [{"engine": s.engine, "service_name": s.service_name, "agent_name": s.agent_name,
                                       "digest": s.digest, "statement": s.statement, "calls": s.calls,
                                       "mean_ms": s.mean_ms, "total_ms": s.total_ms, "db_name": s.db_name,
                                       "findings": s.findings or [], "extra": s.extra or {},
                                       "interval_s": s.interval_s, "collected_at": _iso(s.timestamp)} for s in stm],
                       "statements_match": stmt_match, "statements_at": _iso(stmt_at) if stmt_at else None,
                       "statements_note": _stmt_note(stmt_match, stmt_at, stm_all, end) + (
                           f" {internal_n} statement(s) of the database itself and of monitoring sessions (RADIS's own included) "
                           f"are left out." if internal_n else ""),
                       "statements_internal": internal_n,
                       "live": overl}
            db_part["session_sql"] = await TR.session_sql(db, item, start, end, svcs, web_agent)
    for sv in (db_part or {}).get("services") or []:
        sv["health_record"] = await db_health_record(db, sv["agent_name"], sv.get("engine"), sv["service_name"])
    item["db"] = db_part
    item["waf_event"] = waf_event
    app = None
    if web_agent:
        addr = (w.upstream_addr if w is not None else None) or (g.upstream_addr if g is not None else None)
        evs = (await _appserver_latest(db, [web_agent])).get(web_agent, [])
        info = next((e for e in evs if _port(addr) and e.app_port == _port(addr)), evs[0] if evs else None)
        app = {"agent_name": web_agent, "upstream_addr": w.upstream_addr if w is not None else None,
               "appserver": _app_info(info) if info else None}
    meas = await H.app_measured(db, item["request_id"], end)
    if meas:
        app = dict(app or {"agent_name": meas["agent_name"], "upstream_addr": None, "appserver": None})
        app.update({"measured_ms": meas["ms"], "measured_by": meas["source"], "measured_on": meas["agent_name"]})
    item["app"] = app
    item["sources"] = [s for s in await Q.sources(db, web_agent) if s["kind"] == "web"] if web_agent else []
    if item.get("web"):
        item["web"]["engine_service"] = await engine_service(db, item["web"]["agent_name"], item["web"]["server"])
    ctx = (await H.contexts(db, {web_agent}, links)).get(web_agent) if web_agent else None
    if ctx is not None:
        apps_ = (await _appserver_latest(db, [web_agent])).get(web_agent, [])
        ctx["app_engine"] = (apps_[0].server or "").lower() if apps_ else None
    item["hops"] = H.path_for(item, ctx, await H.gateways_exist(db))
    # v9.10.0: the request on one time axis with its SQL, and what its numbers point to
    sql = (db_part or {}).get("session_sql")
    item["trace"] = TR.waterfall(item, start, end, sql)
    ev_lines = []
    if item["request_id"]:
        from models.apm_model import ApmRequestEvidence as EV
        ev_lines = [{"line": x.line} for x in (await db.execute(select(EV).where(EV.request_id == item["request_id"])
                                                                .order_by(EV.ts.desc()).limit(40))).scalars().all()]
    item["advice"] = TR.advice(item, item["trace"], sql, ev_lines)
    return item


# ── service map ────────────────────────────────────────────────────────────
async def service_map(db: AsyncSession, hours: float) -> dict:
    since = now() - timedelta(hours=hours)
    secs = hours * 3600.0
    d = await Q.directory(db)
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def node(nid, kind, label, sub="", health="ok", **kw):
        n = nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label, "sub": sub, "health": health, **kw})
        return n

    # web tier
    web_nodes: dict[str, list[str]] = {}
    for r in (await db.execute(select(R.agent_name, R.server, func.sum(R.count).label("n"), func.sum(R.errors_5xx).label("e5"),
                                      func.max(R.rt_max).label("rt_max"), *Q.hist_cols())
                               .where(R.timestamp >= since).group_by(R.agent_name, R.server))).all():
        p95 = A.hist_percentile(Q.hist_of(r), 0.95, r.rt_max)
        err = _pct(int(r.e5 or 0), int(r.n or 0))
        nid = f"web|{r.agent_name}|{r.server}"
        node(nid, "web", ENGINE_LABEL.get(r.server, r.server), r.agent_name, A.health(err, p95),
             rps=round(int(r.n) / secs, 3), p95_ms=p95, error_pct=err, component=nid)
        web_nodes.setdefault(r.agent_name, []).append(nid)

    # WAF gateways → web
    gw_rows = (await db.execute(select(G.gateway_name, G.upstream_addr, func.count().label("n"),
                                       func.sum(Q.case_eq(G.waf_verdict, "block")).label("blk"),
                                       func.percentile_cont(0.95).within_group(G.rt_ms).label("p95"))
                                .where(G.timestamp >= since).group_by(G.gateway_name, G.upstream_addr))).all()
    if gw_rows:
        tot = sum(int(r.n) for r in gw_rows)
        node("clients", "clients", "Clients", f"{round(tot / secs, 2)} rps")
        per_gw: dict[str, list] = {}
        for r in gw_rows:
            per_gw.setdefault(r.gateway_name or "gateway", []).append(r)
        for gname, rs in per_gw.items():
            n = sum(int(r.n) for r in rs)
            blk = sum(int(r.blk or 0) for r in rs)
            gid = f"waf|{gname}"
            node(gid, "waf", "WAF gateway", gname, "ok", rps=round(n / secs, 3), blocked=blk)
            p95 = max((float(r.p95) for r in rs if r.p95 is not None), default=None)
            edges.append({"from": "clients", "to": gid, "rps": round(n / secs, 3), "p95_ms": _r(p95), "count": n})
            for r in rs:
                if not r.upstream_addr:
                    continue
                ta = d.resolve(r.upstream_addr)
                targets = web_nodes.get(ta) if ta else None
                if not targets:
                    tid = f"origin|{r.upstream_addr}"
                    node(tid, "web", "Origin", r.upstream_addr, "ok")
                    targets = [tid]
                for t in targets[:1]:
                    edges.append({"from": gid, "to": t, "rps": round(int(r.n) / secs, 3), "p95_ms": _r(r.p95),
                                  "count": int(r.n)})
    elif web_nodes:
        node("clients", "clients", "Clients", "")
        for a, ids in web_nodes.items():
            for nid in ids:
                edges.append({"from": "clients", "to": nid, "rps": nodes[nid].get("rps"), "p95_ms": nodes[nid].get("p95_ms"),
                              "count": None})

    # web → app (upstream addresses seen in samples)
    app_nodes: dict[str, list[str]] = {}
    apps_by_agent = await _appserver_latest(db, list(web_nodes))
    for a, srv, ups, n, p95 in (await db.execute(
            select(W.agent_name, W.server, W.upstream_addr, func.sum(W.weight),
                   func.percentile_cont(0.95).within_group(W.urt_ms))
            .where(W.timestamp >= since, W.upstream_addr.isnot(None))
            .group_by(W.agent_name, W.server, W.upstream_addr))).all():
        ta = d.resolve(ups, local_agent=a) or a
        port = _port(ups)
        info = next((e for e in apps_by_agent.get(ta, []) if port and e.app_port == port), None)
        aid = f"app|{ta}|{port or ups}"
        node(aid, "app", ENGINE_LABEL.get(info.server, (info.server or "").title()) if info else f"App :{port or '?'}",
             info.service_name if info else ups, "ok", component=f"app|{a}|{srv}")
        app_nodes.setdefault(ta, []).append(aid)
        edges.append({"from": f"web|{a}|{srv}", "to": aid, "rps": round(float(n or 0) / secs, 3), "p95_ms": _r(p95),
                      "count": round(float(n or 0)), "estimated": True})

    # app/web → database
    links = await Q.db_links(db, since, d)
    dbstats = {(r.agent_name, r.service_name): r for r in (await db.execute(
        select(S.agent_name, S.service_name, S.engine, Q.isum(S.calls).label("calls"),
               func.percentile_cont(0.95).within_group(S.mean_ms).label("p95"))
        .where(S.timestamp >= since).group_by(S.agent_name, S.service_name, S.engine))).all()}
    blocked = {}
    for x in await Q.latest_live(db, 60.0):
        if x.blocked_by:
            blocked[(x.agent_name, x.service_name)] = blocked.get((x.agent_name, x.service_name), 0) + 1
    for (a, svc), r in dbstats.items():
        nb = blocked.get((a, svc), 0)
        node(f"db|{a}|{svc}", "db", ENGINE_LABEL.get(r.engine, r.engine), svc,
             "crit" if nb >= 5 else ("warn" if nb or (r.p95 or 0) >= 1000 else "ok"),
             qps=round(int(r.calls or 0) / secs, 3), p95_ms=_r(r.p95, 2), blocked=nb,
             component=f"db|{a}|{r.engine}|{svc}")
    for ca, da, eng, svc in links:
        did = f"db|{da}|{svc}"
        if did not in nodes:
            continue
        sources_ = app_nodes.get(ca) or web_nodes.get(ca)
        if not sources_ and ca != da:
            hid = f"host|{ca}"
            node(hid, "app", "Host", ca, "ok")
            sources_ = [hid]
        st = dbstats.get((da, svc))
        for s in sources_ or []:
            edges.append({"from": s, "to": did, "rps": round(int(st.calls or 0) / secs, 3) if st else None,
                          "p95_ms": _r(st.p95, 2) if st else None, "count": int(st.calls or 0) if st else None})
    # de-duplicate edges
    uniq = {}
    for e in edges:
        uniq.setdefault((e["from"], e["to"]), e)
    return {"window_hours": hours, "nodes": list(nodes.values()), "edges": list(uniq.values())}
