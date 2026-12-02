"""
agents/activity.py - an agent's activity grouped by kind (v9.5).

Agents -> full view -> Activity: the agent's telemetry of the window, first by category (process,
network, DNS, file, authentication, USB), then "same kind of events" folded into one group:

    process         process name + executable
    network         remote address + remote port + transport (+ the processes that used it)
                    remote = source for inbound connections, destination otherwise
    dns             the queried name
    file            the file path
    authentication  user + source address + outcome
    usb             vendor + model + serial number

Each group carries counts, first / last seen, the number of high / critical events, the actions
seen (started, stopped, created, modified, ...), the users and what the console can do with it
(`actions`: allow / block / kill ...). `group_events()` is the drill-down: the newest events of one
group with their breakdowns. Everything is read from the event tables; nothing is sampled or made up.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import and_, case, func, literal, literal_column, or_, select

from models.event_model import AuthEvents, FileEvents, NetworkEvents, ProcessEvents, USBEvents

CATEGORIES = ("process", "network", "dns", "file", "authentication", "usb")
LABELS = {"process": "Processes", "network": "Network connections", "dns": "DNS lookups", "file": "Files",
          "authentication": "Logins & authentication", "usb": "USB devices"}
MAX_GROUPS = 200
MAX_EVENTS = 200


class ActivityError(ValueError):
    pass


def _iso(v) -> Optional[str]:
    return v.isoformat() if v else None


def _since(hours: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=hours)


def _high(model):
    return func.sum(case((func.lower(model.severity).in_(("high", "critical")), 1), else_=0))


def _remote_ip():
    # literal_column: no bind parameter, so the SELECT and GROUP BY texts are identical for PostgreSQL
    return case((func.lower(NetworkEvents.network_direction) == literal_column("'inbound'"), NetworkEvents.network_src_ip),
                else_=NetworkEvents.network_dst_ip)


def _remote_port():
    # inbound: the local port that was connected to; otherwise the destination port
    return NetworkEvents.network_dst_port


# key fields per category: (query parameter, SQL expression builder)
def _keys(category: str) -> list[tuple[str, Any]]:
    if category == "process":
        return [("name", ProcessEvents.process_name), ("exe", ProcessEvents.process_executable)]
    if category == "network":
        return [("ip", _remote_ip()), ("port", _remote_port()), ("transport", NetworkEvents.network_transport),
                ("direction", NetworkEvents.network_direction)]
    if category == "dns":
        return [("query", NetworkEvents.network_dns_query)]
    if category == "file":
        return [("path", FileEvents.file_path)]
    if category == "authentication":
        return [("user", AuthEvents.username), ("src", AuthEvents.auth_source_ip), ("outcome", AuthEvents.outcome)]
    if category == "usb":
        return [("vendor", USBEvents.usb_vendor), ("model", USBEvents.usb_model), ("serial", USBEvents.usb_serial_number)]
    raise ActivityError(f"category must be one of {', '.join(CATEGORIES)}")


def _model(category: str):
    return {"process": ProcessEvents, "network": NetworkEvents, "dns": NetworkEvents, "file": FileEvents,
            "authentication": AuthEvents, "usb": USBEvents}[category]


def _base_where(category: str, agent: str, since: datetime):
    m = _model(category)
    conds = [m.agent_name == agent, m.timestamp >= since]
    if category == "dns":
        conds.append(NetworkEvents.network_dns_query.isnot(None))
        conds.append(NetworkEvents.network_dns_query != "")
    elif category == "network":
        conds.append(or_(NetworkEvents.network_dns_query.is_(None), NetworkEvents.network_dns_query == ""))
    return conds


def _extra_cols(category: str) -> list:
    """Per-group extras: (label, aggregate)."""
    if category == "process":
        return [("users", func.array_agg(func.distinct(ProcessEvents.process_user))),
                ("pids", func.count(func.distinct(ProcessEvents.process_pid))),
                ("sha256", func.max(ProcessEvents.process_sha256)),
                ("actions_seen", func.array_agg(func.distinct(ProcessEvents.action))),
                ("anomalies", func.sum(case((ProcessEvents.anomaly.is_(True), 1), else_=0))),
                ("ioc", func.max(ProcessEvents.ioc_match))]
    if category in ("network", "dns"):
        return [("processes", func.array_agg(func.distinct(NetworkEvents.process_name))),
                ("bytes_sent", func.sum(NetworkEvents.network_bytes_sent)),
                ("bytes_recv", func.sum(NetworkEvents.network_bytes_recv)),
                ("private", func.bool_and(NetworkEvents.network_is_private_ip)),
                ("actions_seen", func.array_agg(func.distinct(NetworkEvents.action))),
                ("anomalies", func.sum(case((NetworkEvents.anomaly.is_(True), 1), else_=0))),
                ("ioc", func.max(NetworkEvents.ioc_match))]
    if category == "file":
        return [("users", func.array_agg(func.distinct(FileEvents.user_name))),
                ("sha256", func.max(FileEvents.file_sha256)),
                ("actions_seen", func.array_agg(func.distinct(FileEvents.action))),
                ("anomalies", func.sum(case((FileEvents.anomaly.is_(True), 1), else_=0))),
                ("ioc", func.max(FileEvents.ioc_match))]
    if category == "authentication":
        return [("methods", func.array_agg(func.distinct(AuthEvents.auth_method))),
                ("actions_seen", func.array_agg(func.distinct(AuthEvents.action))),
                ("reasons", func.array_agg(func.distinct(AuthEvents.auth_failure_reason)))]
    return [("mounts", func.array_agg(func.distinct(USBEvents.usb_mountpoint))),
            ("bytes", func.sum(USBEvents.usb_transfer_delta_bytes)),
            ("actions_seen", func.array_agg(func.distinct(USBEvents.action))),
            ("files", func.count(func.distinct(USBEvents.file_path)))]


def _clean(v):
    if isinstance(v, (list, tuple)):
        return sorted({str(x) for x in v if x not in (None, "")})[:20]
    if hasattr(v, "is_integer"):
        return int(v) if float(v).is_integer() else float(v)
    return v


def title_of(category: str, key: dict) -> tuple[str, str]:
    """(title, subtitle) a group is shown with."""
    if category == "process":
        return key.get("name") or (key.get("exe") or "").replace("\\", "/").split("/")[-1] or "(unnamed process)", key.get("exe") or ""
    if category == "network":
        port = f":{key['port']}" if key.get("port") is not None else ""
        return f"{key.get('ip') or '(no address)'}{port}", " · ".join(x for x in (key.get("direction"), key.get("transport")) if x)
    if category == "dns":
        return key.get("query") or "", "DNS query"
    if category == "file":
        p = key.get("path") or ""
        return p.replace("\\", "/").split("/")[-1] or p or "(no path)", p
    if category == "authentication":
        return key.get("user") or "(no user)", " · ".join(x for x in (f"from {key['src']}" if key.get("src") else "", key.get("outcome")) if x)
    return " ".join(x for x in (key.get("vendor"), key.get("model")) if x) or "(unknown device)", \
        f"serial {key['serial']}" if key.get("serial") else ""


def actions_for(category: str, key: dict, extra: dict) -> dict:
    """What the console offers on a group: allow (an allowlist entry pre-filled for this agent),
    block (how), kill (processes: from the drill-down rows that still have a pid)."""
    allow: dict = {"category": [category if category != "dns" else "network"]}
    block: Optional[dict] = None
    if category == "process":
        if key.get("name"):
            allow["process"] = [key["name"]]
        if key.get("exe"):
            allow["image"] = [key["exe"]]
        if extra.get("sha256"):
            allow["sha256"] = [extra["sha256"]]
        block = {"kind": "software", "name": key.get("name"), "path": key.get("exe"), "sha256": extra.get("sha256")}
    elif category == "network":
        if key.get("direction") and str(key["direction"]).lower() == "inbound":
            if key.get("ip"):
                allow["src_ip"] = [key["ip"]]
        elif key.get("ip"):
            allow["dst_ip"] = [key["ip"]]
        if key.get("port") is not None:
            allow["dst_port"] = [str(key["port"])]
        if key.get("ip"):
            block = {"kind": "ip", "ip": key["ip"]}
    elif category == "dns":
        allow["raw"] = [{"field": "network_dns_query", "op": "eq", "value": key.get("query")}]
        if key.get("query"):
            block = {"kind": "domain", "domain": key["query"]}
    elif category == "file":
        if key.get("path"):
            allow["file_path"] = [key["path"]]
        block = {"kind": "deny", "path": key.get("path"), "sha256": extra.get("sha256")} if (key.get("path") or extra.get("sha256")) else None
    elif category == "authentication":
        if key.get("user"):
            allow["user"] = [key["user"]]
        if key.get("src"):
            allow["src_ip"] = [key["src"]]
            block = {"kind": "ip", "ip": key["src"]}
    elif category == "usb":
        allow["raw"] = [{"field": f"usb_{f}" if f != "serial" else "usb_serial_number", "op": "eq", "value": key[f]}
                        for f in ("vendor", "model", "serial") if key.get(f)]
        block = None                       # no agent command blocks a USB device yet
    return {"allow": allow, "block": block, "kill": category == "process"}


async def grouped(db, agent: str, hours: int = 24, categories: Optional[list[str]] = None,
                  limit: int = MAX_GROUPS) -> dict:
    """{"agent_name", "hours", "categories": [{key, label, events, groups_total, groups: [...]}]}."""
    since = _since(hours)
    out = []
    for cat in (categories or CATEGORIES):
        if cat not in CATEGORIES:
            raise ActivityError(f"category must be one of {', '.join(CATEGORIES)}")
        m = _model(cat)
        keys = _keys(cat)
        extras = _extra_cols(cat)
        where = _base_where(cat, agent, since)
        cols = [k[1].label(f"k_{k[0]}") for k in keys] + [
            func.count().label("events"), func.min(m.timestamp).label("first_seen"), func.max(m.timestamp).label("last_seen"),
            _high(m).label("high")] + [e[1].label(f"x_{e[0]}") for e in extras]
        gb = [k[1] for k in keys]
        q = select(*cols).where(and_(*where)).group_by(*gb).order_by(func.max(m.timestamp).desc()).limit(limit)
        rows = (await db.execute(q)).mappings().all()
        tot = (await db.execute(select(func.count(), func.count(func.distinct(func.concat(*[func.coalesce(func.cast(k[1], _txt()), literal("")) for k in keys]))))
                                .where(and_(*where)))).one()
        groups = []
        for r in rows:
            key = {k[0]: r[f"k_{k[0]}"] for k in keys}
            extra = {e[0]: _clean(r[f"x_{e[0]}"]) for e in extras}
            title, sub = title_of(cat, key)
            groups.append({"key": key, "title": title, "subtitle": sub, "events": int(r["events"]),
                           "high": int(r["high"] or 0), "first_seen": _iso(r["first_seen"]), "last_seen": _iso(r["last_seen"]),
                           **extra, "actions": actions_for(cat, key, extra)})
        out.append({"key": cat, "label": LABELS[cat], "events": int(tot[0] or 0), "groups_total": int(tot[1] or 0),
                    "groups": groups, "truncated": int(tot[1] or 0) > len(groups)})
    return {"agent_name": agent, "hours": hours, "categories": out}


def _txt():
    from sqlalchemy import Text
    return Text


def _match(category: str, key: dict) -> list:
    conds = []
    for name, expr in _keys(category):
        v = key.get(name)
        if v is None or v == "":
            conds.append(or_(expr.is_(None), func.cast(expr, _txt()) == "") if name not in ("port",) else expr.is_(None))
        elif name == "port":
            try:
                conds.append(expr == int(v))
            except (TypeError, ValueError):
                raise ActivityError("port must be a number")
        else:
            conds.append(expr == str(v))
    return conds


def _event_row(category: str, e) -> dict:
    base = {"id": e.id, "timestamp": _iso(e.timestamp), "action": e.action, "outcome": e.outcome, "severity": e.severity,
            "collector": getattr(e, "collector", None), "notes": e.notes, "mitre_technique": getattr(e, "mitre_technique", None)}
    if category == "process":
        base.update(pid=e.process_pid, ppid=e.process_ppid, user=e.process_user, command_line=e.process_command_line,
                    sha256=e.process_sha256, cpu=e.process_cpu_percent, rss_mb=e.process_memory_rss_mb,
                    started_at=_iso(e.process_start_time),
                    create_time=e.process_start_time.timestamp() if e.process_start_time else None,
                    process_name=e.process_name, process_executable=e.process_executable, container=e.container_name)
    elif category in ("network", "dns"):
        base.update(direction=e.network_direction, transport=e.network_transport, protocol=e.network_protocol,
                    src=f"{e.network_src_ip or ''}:{e.network_src_port or ''}", dst=f"{e.network_dst_ip or ''}:{e.network_dst_port or ''}",
                    status=e.network_connection_status, bytes_sent=e.network_bytes_sent, bytes_recv=e.network_bytes_recv,
                    dns_query=e.network_dns_query, process_name=e.process_name, pid=e.process_pid, user=e.process_user,
                    process_executable=e.process_executable, container=e.container_name)
    elif category == "file":
        base.update(path=e.file_path, old_path=e.file_old_path, size=e.file_size_bytes, sha256=e.file_sha256,
                    user=e.user_name, owner=e.file_owner, permissions=e.file_permissions)
    elif category == "authentication":
        base.update(user=e.username, src=e.auth_source_ip, method=e.auth_method, reason=e.auth_failure_reason,
                    terminal=e.user_terminal, process_name=e.process_name, sudo=e.auth_sudo_command)
    else:
        base.update(device=e.usb_device_path, mount=e.usb_mountpoint, label=e.usb_label, fstype=e.usb_fstype,
                    path=e.file_path, bytes=e.usb_transfer_delta_bytes, direction=e.usb_transfer_direction,
                    serial=e.usb_serial_number)
    return base


async def group_events(db, agent: str, category: str, key: dict, hours: int = 24, limit: int = 100) -> dict:
    """The drill-down of one group: its newest events (`limit`, max 200) and the counts per action /
    user / process / pid in the window."""
    if category not in CATEGORIES:
        raise ActivityError(f"category must be one of {', '.join(CATEGORIES)}")
    m = _model(category)
    since = _since(hours)
    where = _base_where(category, agent, since) + _match(category, key)
    rows = (await db.execute(select(m).where(and_(*where)).order_by(m.timestamp.desc()).limit(max(1, min(limit, MAX_EVENTS))))).scalars().all()
    facets: dict[str, list] = {}

    async def facet(name, expr):
        res = (await db.execute(select(expr, func.count()).where(and_(*where)).group_by(expr)
                                .order_by(func.count().desc()).limit(12))).all()
        facets[name] = [{"value": v if v not in (None, "") else None, "events": int(n)} for v, n in res]

    await facet("action", m.action)
    await facet("severity", m.severity)
    if category == "process":
        await facet("user", ProcessEvents.process_user)
        await facet("pid", ProcessEvents.process_pid)
    elif category in ("network", "dns"):
        await facet("process", NetworkEvents.process_name)
        await facet("status", NetworkEvents.network_connection_status)
    elif category == "file":
        await facet("user", FileEvents.user_name)
    elif category == "authentication":
        await facet("method", AuthEvents.auth_method)
    total = (await db.execute(select(func.count()).where(and_(*where)))).scalar() or 0
    return {"agent_name": agent, "category": category, "key": key, "hours": hours, "events": int(total),
            "rows": [_event_row(category, e) for e in rows], "facets": facets}
