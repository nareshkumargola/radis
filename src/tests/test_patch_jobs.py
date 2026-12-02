"""Patch jobs (v9.3): install / rollback / OS upgrade batches, schedules, rules - against the real
database and the FastAPI routes, with a fake MQTT (no agent, no package manager is touched).

    cd src && set -a && . ../../patching.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_patch_jobs.py -q

Pure: maintenance windows (daily / weekly, IANA time zones, DST), parameter validation.
DB: planning with the agents' pre-checks, batches / jobs / steps through the loop (concurrency,
offline, window end, stop after failures, pause / resume / cancel, retry), progress events,
reboot -> back online -> verification, status polls, rollback (admin only), the two-step OS
upgrade (24 h pre-check, typed hostname, backup acknowledgement), schedules firing once per
window (missed windows skipped), PATCH-INSTALL-FAILED / PATCH-REBOOT-OVERDUE / OS-UPGRADE-FAILED
raised once, audit rows, the text log.
"""
import asyncio
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patching import schedule as W      # noqa: E402

P = "it-pj-"
EMAIL = "pj-test@example.com"
DB = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


# ═════════════════════════════ pure: windows ══════════════════════════════════
def test_windows_daily_weekly_and_timezone():
    cfg = W.validate("daily", [], "02:00", 120, "Asia/Kolkata")
    ws = W.windows(cfg, datetime(2026, 11, 6, 19, 0, tzinfo=timezone.utc), 3)
    # 02:00 IST = 20:30 UTC the day before
    assert [w["start"] for w in ws] == [datetime(2026, 11, 6, 20, 30, tzinfo=timezone.utc), datetime(2026, 11, 7, 20, 30, tzinfo=timezone.utc),
                                        datetime(2026, 11, 8, 20, 30, tzinfo=timezone.utc)]
    assert ws[0]["end"] - ws[0]["start"] == timedelta(hours=2)
    assert ws[0]["local"].startswith("Sat 2026-11-07 02:00")
    cfg = W.validate("weekly", [5, 6], "23:30", 60, "America/New_York")      # Sat + Sun
    ws = W.windows(cfg, datetime(2026, 11, 3, tzinfo=timezone.utc), 4)   # Tuesday
    assert [w["start"].astimezone(W.zone("America/New_York")).weekday() for w in ws] == [5, 6, 5, 6]
    assert all(w["start"].astimezone(W.zone("America/New_York")).strftime("%H:%M") == "23:30" for w in ws)
    # include_open: a window that started but did not end
    cfg = W.validate("daily", [], "10:00", 180, "UTC")
    assert W.windows(cfg, datetime(2026, 11, 6, 11, 0, tzinfo=timezone.utc), 1, include_open=True)[0]["open"] is True
    assert W.windows(cfg, datetime(2026, 11, 6, 11, 0, tzinfo=timezone.utc), 1)[0]["start"].day == 7


def test_windows_follow_dst():
    cfg = W.validate("weekly", [6], "02:00", 60, "Europe/Berlin")
    ws = W.windows(cfg, datetime(2026, 10, 18, tzinfo=timezone.utc), 3)
    # Oct 18 (CEST, +2) -> 00:00 UTC; Oct 25 (clocks back at 03:00 -> 02:00 is ambiguous, first occurrence, +2) -> 00:00 UTC;
    # Nov 1 (CET, +1) -> 01:00 UTC: the wall time stays 02:00
    assert [w["start"].strftime("%m-%d %H:%M") for w in ws] == ["10-18 00:00", "10-25 00:00", "11-01 01:00"]
    assert all(" 02:00 " in w["local"] for w in ws)
    # a start inside the spring-forward gap moves one hour later
    cfg = W.validate("weekly", [6], "02:30", 60, "Europe/Berlin")
    w = W.windows(cfg, datetime(2026, 3, 28, tzinfo=timezone.utc), 1)[0]
    assert w["local"].startswith("Sun 2026-03-29 03:30")


def test_window_validation():
    for args, msg in ((("yearly", [], "02:00", 60, "UTC"), "daily, weekly or monthly"), (("weekly", [], "02:00", 60, "UTC"), "weekday"),
                      (("daily", [], "25:00", 60, "UTC"), "HH:MM"), (("daily", [], "02:00", 5, "UTC"), "15 minutes"),
                      (("daily", [], "02:00", 60, "Mars/Olympus"), "unknown time zone"), (("daily", [], "02:00", 60, "EST5EDT"), "unknown time zone")):
        with pytest.raises(ValueError) as e:
            W.validate(*args)
        assert msg in str(e.value)
    assert W.describe(W.validate("weekly", [0, 3], "01:15", 90, "UTC")) == "Mon, Thu at 01:15 (UTC), 1 h 30 min window"


def test_validate_params():
    from patching import service as S
    p = S.validate_params("install", {"scope": "items", "items": ["KB5070000", " "], "reboot": {"policy": "always", "delay_minutes": 15, "message": "Save é work"}})
    assert p == {"reboot": {"policy": "always", "delay_minutes": 15, "message": "Save  work"}, "scope": "items", "items": ["KB5070000"]}
    for kind, raw, msg in (("install", {"scope": "items"}, "at least one"), ("install", {"scope": "x"}, "scope must be"),
                           ("install", {"reboot": {"policy": "maybe"}}, "reboot policy"), ("install", {"reboot": {"delay_minutes": 9999}}, "0 to 1440"),
                           ("rollback", {}, "required"), ("os_check", {"method": "iso"}, "ISO")):
        with pytest.raises(ValueError) as e:
            S.validate_params(kind, raw)
        assert msg in str(e.value)
    assert S.validate_params("rollback", {"transaction_id": 12})["transaction_id"] == 12
    # v9.38.x — roll back an apt package to a chosen version, and boot an installed older kernel
    assert S.validate_params("rollback", {"package": "openssl", "version": "3.0.13-0ubuntu3"})["version"] == "3.0.13-0ubuntu3"
    assert S.validate_params("rollback", {"action": "boot_kernel", "kernel": "5.15.0-185-generic"})["kernel"] == "5.15.0-185-generic"
    for raw, msg in (({"action": "boot_kernel"}, "kernel release"), ({"action": "nope", "package": "x"}, "action must be")):
        with pytest.raises(ValueError) as e:
            S.validate_params("rollback", raw)
        assert msg in str(e.value)


# ═════════════════════════════ DB fixtures ════════════════════════════════════
def _tok(role="super_admin", email=EMAIL):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": email, "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


async def _clean():
    from db.db import create_db_and_tables, get_async_session
    from sqlalchemy import delete
    from models.agent_model import Agents, AgentGroups
    from models.patch_job_model import PatchJobBatches, PatchJobs, PatchSchedules
    from models.compliance_model import PatchInventory, PatchItems
    from models.security_alert_model import SecurityAlerts
    from models.audit_log_model import AuditLogs
    await create_db_and_tables()
    async with get_async_session() as db:
        await db.execute(delete(PatchJobs))
        await db.execute(delete(PatchJobBatches))
        await db.execute(delete(PatchSchedules))
        await db.execute(delete(PatchInventory).where(PatchInventory.agent_name.like(P + "%")))
        await db.execute(delete(PatchItems).where(PatchItems.agent_name.like(P + "%")))
        await db.execute(delete(SecurityAlerts).where(SecurityAlerts.rule_id.in_(("PATCH-INSTALL-FAILED", "PATCH-REBOOT-OVERDUE", "OS-UPGRADE-FAILED"))))
        await db.execute(delete(AuditLogs).where(AuditLogs.action.like("patching.%")))
        await db.execute(delete(Agents).where(Agents.agent_name.like(P + "%")))
        await db.execute(delete(AgentGroups).where(AgentGroups.group_name.like(P + "%")))
        await db.commit()


async def _seed():
    """web group: w1 (windows), l1 (linux), l2 (linux, offline); db group: l3 (linux), m1 (macOS); u1 ungrouped linux."""
    from db.db import get_async_session
    from models.agent_model import Agents, AgentGroups
    from models.compliance_model import PatchInventory, PatchItems
    now = datetime.now(timezone.utc)
    async with get_async_session() as db:
        g1, g2 = AgentGroups(group_name=P + "web"), AgentGroups(group_name=P + "db")
        db.add_all([g1, g2]); await db.flush()
        db.add_all([
            Agents(agent_name=P + "w1", host_name="WIN-APP01", os="Windows", agent_version="9.3.0", is_active=True, status="active", group_id=g1.id, last_seen_at=now),
            Agents(agent_name=P + "l1", host_name="ol8-db1.example.com", os="Linux", agent_version="9.3.0", is_active=True, status="active", group_id=g1.id, last_seen_at=now),
            Agents(agent_name=P + "l2", host_name="web2", os="Linux", agent_version="9.3.0", is_active=False, status="disconnected", group_id=g1.id),
            Agents(agent_name=P + "l3", host_name="db3", os="Linux", agent_version="9.3.0", is_active=True, status="active", group_id=g2.id, last_seen_at=now),
            Agents(agent_name=P + "m1", host_name="mac1", os="Darwin", agent_version="9.3.0", is_active=True, status="active", group_id=g2.id, last_seen_at=now),
            Agents(agent_name=P + "u1", host_name=None, os="Linux", agent_version="9.2.1", is_active=True, status="active", last_seen_at=now),
        ])
        db.add_all([
            PatchInventory(agent_name=P + "w1", os_family="windows", os_name="Windows 11 Pro", os_version="24H2", pending_total=3, pending_security=2, reboot_pending=False, received_at=now),
            PatchInventory(agent_name=P + "l1", os_family="linux", os_name="Oracle Linux Server 8.10", os_version="8.10", pending_total=2, pending_security=1, reboot_pending=False, received_at=now),
        ])
        db.add_all([
            PatchItems(agent_name=P + "w1", kind="pending", item_id="KB5070000", title="2026-11 Cumulative Update (KB5070000)", severity="critical"),
            PatchItems(agent_name=P + "w1", kind="pending", item_id="KB5070100", title=".NET (KB5070100)", severity="security"),
            PatchItems(agent_name=P + "w1", kind="pending", item_id="", title="Intel - Display", severity="driver"),
            PatchItems(agent_name=P + "w1", kind="installed", item_id="KB5062553", title="2026-10 Cumulative Update (KB5062553)", severity="security", date=now),
            PatchItems(agent_name=P + "w1", kind="installed", item_id="KB5005112", title="2021-08 Servicing Stack Update (KB5005112)", severity="other", date=now - timedelta(days=900)),
            PatchItems(agent_name=P + "l1", kind="pending", item_id="openssl-libs", title="openssl-libs", severity="critical"),
            PatchItems(agent_name=P + "l1", kind="pending", item_id="curl", title="curl", severity="other"),
        ])
        await db.commit()
        return g1.id, g2.id


class FakeSend:
    """Stands in for mqtt_request: records the calls, answers per (agent, command)."""
    def __init__(self):
        self.calls = []
        self.answers = {}
        self.status = {}             # agent -> patch_job_status result

    async def __call__(self, agent_name, command, args=None, timeout=None):
        self.calls.append((agent_name, command, dict(args or {})))
        a = self.answers.get((agent_name, command), self.answers.get(command, "default"))
        if isinstance(a, Exception):
            raise a
        if a is None:
            return None
        if a != "default":
            return {"result": a}
        if command == "patch_precheck":
            blocking = agent_name.endswith("l3")
            checks = [{"id": "privileges", "label": "Agent runs as SYSTEM / root", "status": "ok", "detail": "running as root"},
                      {"id": "power", "label": "On AC power", "status": "fail" if blocking else "ok",
                       "detail": "laptop on battery (20%)" if blocking else "no battery (desktop / server / VM)"}]
            return {"result": {"success": True, "checks": checks, "blocking": ["power"] if blocking else [], "ok": not blocking,
                               "os": {"name": "x"}, "package_manager": "dnf"}}
        if command == "patch_job_status":
            st = self.status.get(agent_name) or {"success": True, "state": "running", "phase": "installing", "job_id": args.get("job_id")}
            return {"result": st}
        if command == "patch_history":
            return {"result": {"success": True, "tool": "dnf", "transactions": [{"id": 13, "command": "-y upgrade --security", "altered": 2}]}}
        return {"result": {"success": True, "accepted": True, "job_id": args.get("job_id"), "os": {"name": "OS", "version": "1"}}}


async def _settle(S):
    for _ in range(3):
        if S._tasks:
            await asyncio.gather(*list(S._tasks), return_exceptions=True)


async def _jobs(bid):
    from db.db import get_async_session
    from sqlalchemy import select
    from models.patch_job_model import PatchJobs
    async with get_async_session() as db:
        return {j.agent_name.replace(P, ""): j for j in (await db.execute(select(PatchJobs).where(PatchJobs.batch_id == bid))).scalars().all()}


async def _batch(bid):
    from db.db import get_async_session
    from models.patch_job_model import PatchJobBatches
    async with get_async_session() as db:
        return await db.get(PatchJobBatches, bid)


async def _set(model, pk, **kw):
    from db.db import get_async_session
    async with get_async_session() as db:
        o = await db.get(model, pk)
        for k, v in kw.items():
            setattr(o, k, v)
        await db.commit()


async def _agent(name, **kw):
    from db.db import get_async_session
    from sqlalchemy import select
    from models.agent_model import Agents
    async with get_async_session() as db:
        a = (await db.execute(select(Agents).where(Agents.agent_name == P + name))).scalars().first()
        for k, v in kw.items():
            setattr(a, k, v)
        await db.commit()


async def _alerts(rule):
    from db.db import get_async_session
    from sqlalchemy import select
    from models.security_alert_model import SecurityAlerts
    async with get_async_session() as db:
        return (await db.execute(select(SecurityAlerts).where(SecurityAlerts.rule_id == rule))).scalars().all()


def _client():
    from main import app
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")


# ═════════════════════════════ planning + install loop ════════════════════════
@DB
def test_plan_install_progress_reboot_verify():
    async def go():
        from patching import service as S
        from models.patch_job_model import PatchJobs
        await _clean()
        g1, g2 = await _seed()
        fake = FakeSend()
        S._send_override = fake
        c = _client()
        h = _tok()
        try:
            # plan: viewer refused; pre-checks per online agent; macOS skipped; offline agent waits
            r = await c.post("/patching/plan", headers=_tok("view_only"), json={"all": True})
            assert r.status_code == 403
            r = await c.post("/patching/plan", headers=_tok("analyst"), json={"group_ids": [g1, g2], "kind": "install", "params": {"scope": "security"}})
            assert r.status_code == 200, r.text
            pl = {a["agent_name"].replace(P, ""): a for a in r.json()["data"]["agents"]}
            assert set(pl) == {"w1", "l1", "l2", "l3", "m1"}
            assert pl["m1"]["skip"] == "macOS is not supported for patch jobs"
            assert pl["l2"]["precheck"]["error"].startswith("agent offline")
            assert pl["w1"]["precheck"]["ok"] is True and pl["w1"]["matching"] == 2         # critical + security pending
            assert pl["l1"]["matching"] == 1
            assert pl["l3"]["precheck"]["blocking"] == ["power"]
            assert r.json()["data"]["ready"] == 2 and r.json()["data"]["blocked"] == 1
            items = {i["id"] or i["title"]: i for i in r.json()["data"]["pending_items"]}
            assert items["KB5070000"]["severity"] == "critical" and "openssl-libs" in items
            assert sorted(x[1] for x in fake.calls) == ["patch_precheck"] * 3
            # create: validation, viewer 403, analyst ok
            assert (await c.post("/patching/batches", headers=_tok("view_only"), json={"agents": [P + "w1"]})).status_code == 403
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "w1"], "params": {"scope": "items"}})
            assert r.status_code == 422 and "at least one" in r.text
            r = await c.post("/patching/batches", headers=_tok("analyst"), json={
                "agents": [P + "w1", P + "l1", P + "l2", P + "m1"], "concurrency": 1, "stop_after_failures": 0,
                "params": {"scope": "security", "reboot": {"policy": "if_required", "delay_minutes": 10, "message": "Patching tonight"}}})
            assert r.status_code == 201, r.text
            b = r.json()["data"]
            bid = b["id"]
            assert b["counts"]["queued"] == 3 and b["counts"]["skipped"] == 1
            assert b["name"] == "Install security updates - 4 agents"
            # tick 1: one agent at a time (concurrency 1), the online one first by id order
            fake.calls.clear()
            await S.tick()
            await _settle(S)
            sent = [x for x in fake.calls if x[1] == "patch_install"]
            assert len(sent) == 1
            first = sent[0][0].replace(P, "")
            js = await _jobs(bid)
            assert js[first].state == "running"
            args = sent[0][2]
            assert args["scope"] == "security" and args["reboot"] == {"policy": "if_required", "delay_minutes": 10, "message": "Patching tonight"}
            assert args["job_id"] == js[first].agent_job_id and args["job_id"].startswith("gl")
            ajid = js[first].agent_job_id
            # progress events from the agent
            t0 = datetime.now(timezone.utc)
            for ev in ({"phase": "searching", "detail": "3 update(s) offered, 2 match"},
                       {"phase": "downloading", "n": 1, "m": 2, "item": "KB5070000", "detail": "2026-11 Cumulative"},
                       {"phase": "installing", "n": 2, "m": 2, "item": "KB5070100", "detail": ".NET"},
                       {"phase": "reboot_scheduled", "detail": "reboot in 10 min (if_required; Windows Update reports a reboot is required): shutdown /r /t 600"}):
                await S.handle_progress(P + first, {"job_id": ajid, "timestamp": t0.isoformat(), **ev})
            await S.handle_progress(P + "l3", {"job_id": ajid, "phase": "finished", "final_state": "done"})       # wrong agent: ignored
            js = await _jobs(bid)
            j = js[first]
            assert j.state == "rebooting" and j.progress == {"phase": "installing", "n": 2, "m": 2, "item": "KB5070100"}
            assert j.reboot["delay_seconds"] == 600
            assert [s["step"] for s in j.steps if s["src"] == "agent"] == ["reply", "searching", "downloading", "installing", "reboot_scheduled"]
            # still inside the reboot delay: no verify poll
            fake.calls.clear()
            await S.tick()
            await _settle(S)
            assert not [x for x in fake.calls if x[1] == "patch_job_status"]
            # the machine is back (last_seen after reboot_at + delay): verify poll -> agent says rebooted, verifying
            await _set(PatchJobs, j.id, reboot_at=t0 - timedelta(minutes=15), last_poll_at=None)
            await _agent(first, last_seen_at=datetime.now(timezone.utc), is_active=True)
            fake.status[P + first] = {"success": True, "state": "verifying", "phase": "back_online", "rebooted": True,
                                      "os_now": {"name": "Windows 11 Pro", "version": "24H2", "build": "26100.7000"}, "log": "line 1\nline 2\n"}
            await S.tick()
            await _settle(S)
            polls = [x for x in fake.calls if x[1] == "patch_job_status"]
            assert polls and polls[0][2] == {"job_id": ajid, "verify": True}
            j = (await _jobs(bid))[first]
            assert j.state == "verifying" and j.back_online_at and j.log == "line 1\nline 2\n"
            assert any(s["step"] == "back_online" for s in j.steps)
            # finished event -> done; the full record is fetched once
            fake.calls.clear()
            fake.status[P + first] = {"success": True, "state": "done", "phase": "finished", "log": "full log\n",
                                      "result": {"installed": [{"id": "KB5070000"}], "verification": {"ok": True}}}
            await S.handle_progress(P + first, {"job_id": ajid, "phase": "finished", "final_state": "done", "detail": "done",
                                                "result": {"installed": [{"id": "KB5070000"}], "failed": [], "verification": {"ok": True}}})
            await _settle(S)
            j = (await _jobs(bid))[first]
            assert j.state == "done" and j.log == "full log\n" and j.result["verification"]["ok"] is True
            assert [x[1] for x in fake.calls] == ["patch_job_status"]
            # next tick: the other online agent; the offline one waits
            await S.tick()
            await _settle(S)
            js = await _jobs(bid)
            other = "l1" if first == "w1" else "w1"
            assert js[other].state == "running" and js["l2"].state == "queued"
            # a silent running job is polled; the agent reports failed -> failed
            await _set(PatchJobs, js[other].id, last_event_at=datetime.now(timezone.utc) - timedelta(minutes=10))
            fake.status[P + other] = {"success": True, "state": "failed", "phase": "finished", "error": "dnf exit 1: Error: x"}
            await S.tick()
            await _settle(S)
            js = await _jobs(bid)
            assert js[other].state == "failed" and "dnf exit 1" in js[other].error
            # the offline agent: after 24 h it is marked offline; the batch finishes; PATCH-INSTALL-FAILED once
            await _set(S.PatchJobBatches, bid, started_at=datetime.now(timezone.utc) - timedelta(hours=25))
            await S.tick()
            await S.tick()
            js = await _jobs(bid)
            assert js["l2"].state == "offline"
            bb = await _batch(bid)
            assert bb.state == "done" and bb.finished_at and bb.counts["done"] == 1 and bb.counts["failed"] == 1
            al = await _alerts("PATCH-INSTALL-FAILED")
            assert len(al) == 1 and al[0].entity == f"patch-batch-{bid}" and P + other in al[0].detail
            await S.tick()
            assert len(await _alerts("PATCH-INSTALL-FAILED")) == 1
            # log text + API views
            r = await c.get(f"/patching/jobs/{js[first].id}/log", headers=h)
            assert r.status_code == 200 and "RADIS patch job log" in r.text and "reboot_scheduled" in r.text and "full log" in r.text
            r = await c.get(f"/patching/batches/{bid}", headers=h)
            d = r.json()["data"]
            assert len(d["jobs"]) == 4 and {x["state"] for x in d["jobs"]} == {"done", "failed", "offline", "skipped"}
            r = await c.get(f"/patching/agents/{P}{first}/jobs", headers=h)
            assert r.json()["data"][0]["summary"]["verified"] is True
            # retry the failed job: new one-agent batch (the old one is finished)
            r = await c.post(f"/patching/jobs/{js[other].id}/retry", headers=_tok("analyst"))
            assert r.status_code == 201, r.text
            assert r.json()["data"]["batch_id"] != bid and r.json()["data"]["state"] == "queued"
            r = await c.post(f"/patching/jobs/{js[other].id}/retry", headers=h)
            assert r.status_code == 409 and "still queued" in r.text
            # audit
            from db.db import get_async_session
            from sqlalchemy import select
            from models.audit_log_model import AuditLogs
            async with get_async_session() as db:
                acts = [a.action for a in (await db.execute(select(AuditLogs).where(AuditLogs.action.like("patching.%")))).scalars().all()]
            assert "patching.install" in acts and "patching.retry" in acts
        finally:
            S._send_override = None
            await c.aclose()
            await _clean()          # other suites plan batches for "all agents": leave none of ours (seeded active) behind
    asyncio.run(go())


@DB
def test_window_end_start_at_stop_after_failures_and_controls():
    async def go():
        from patching import service as S
        await _clean()
        g1, g2 = await _seed()
        fake = FakeSend()
        S._send_override = fake
        c = _client()
        h = _tok()
        try:
            # start in the future: nothing is sent
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "w1"], "start_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()})
            b1 = r.json()["data"]["id"]
            # window already over: queued agents are skipped
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "l1", P + "l2"], "window_minutes": 15,
                                                                   "start_at": (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()})
            b2 = r.json()["data"]["id"]
            await S.tick()
            await _settle(S)
            assert (await _batch(b1)).state == "queued"
            assert not [x for x in fake.calls if x[0] == P + "w1"]
            js = await _jobs(b2)
            assert js["l1"].state == "skipped" and "maintenance window ended" in js["l1"].error
            assert "(agent offline)" in js["l2"].error
            assert (await _batch(b2)).state == "done"
            # stop after failures: refusals fail the jobs, the rest is skipped
            fake.answers["patch_install"] = {"success": False, "refused": True, "error": "pre-checks failed: On AC power: laptop on battery",
                                             "prechecks": [{"id": "power", "status": "fail"}]}
            r = await c.post("/patching/batches", headers=h, json={"group_ids": [g1, g2], "concurrency": 2, "stop_after_failures": 2})
            b3 = r.json()["data"]["id"]
            await S.tick(); await _settle(S)
            await S.tick(); await _settle(S)
            bb = await _batch(b3)
            js = await _jobs(b3)
            assert bb.state == "stopped" and bb.error == "stopped after 2 failure(s)"
            failed = [k for k, j in js.items() if j.state == "failed"]
            assert len(failed) == 2 and "laptop on battery" in js[failed[0]].error and js[failed[0]].result["prechecks"]
            assert any(j.state == "skipped" and "too many failures" in (j.error or "") for j in js.values())
            # an agent older than 9.3 has no command
            fake.answers["patch_install"] = {"success": False, "error": "unsupported command 'patch_install'"}
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "u1"]})
            b4 = r.json()["data"]["id"]
            await S.tick(); await _settle(S)
            assert "older than 9.3" in (await _jobs(b4))["u1"].error
            # pause / resume / cancel (analyst may control install batches); 409 on a bad transition
            fake.answers.pop("patch_install")
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "l1", P + "l2", P + "l3"], "concurrency": 1})   # w1 still has the queued job of b1
            b5 = r.json()["data"]["id"]
            a = _tok("analyst")
            assert (await c.post(f"/patching/batches/{b5}/pause", headers=a)).json()["data"]["state"] == "paused"
            await S.tick(); await _settle(S)
            assert all(j.state == "queued" for j in (await _jobs(b5)).values())
            assert (await c.post(f"/patching/batches/{b5}/pause", headers=a)).status_code == 409
            assert (await c.post(f"/patching/batches/{b5}/resume", headers=a)).status_code == 200
            await S.tick(); await _settle(S)
            assert sum(1 for j in (await _jobs(b5)).values() if j.state == "running") == 1
            assert (await c.post(f"/patching/batches/{b5}/cancel", headers=a)).status_code == 200
            js = await _jobs(b5)
            assert sum(1 for j in js.values() if j.state == "cancelled") == 2
            assert (await _batch(b5)).state == "cancelled"
            assert (await c.post(f"/patching/batches/{b5}/explode", headers=a)).status_code == 404
            # a lost reply to the start command: the agent is asked before the job fails
            fake.answers[(P + "u1", "patch_install")] = None
            fake.answers[(P + "l3", "patch_install")] = None
            fake.answers[(P + "l3", "patch_job_status")] = None
            fake.status[P + "u1"] = {"success": True, "state": "running", "phase": "installing", "log": "x"}
            r = await c.post("/patching/batches", headers=h, json={"agents": [P + "u1", P + "l3"], "concurrency": 5})   # l1 is still running in b5
            b6 = r.json()["data"]["id"]
            await S.tick(); await _settle(S)
            js = await _jobs(b6)
            assert js["u1"].state == "running" and any(s["step"] == "no_reply" for s in js["u1"].steps)
            assert js["l3"].state == "failed" and "none to a status request" in js["l3"].error
                        # plan skips an agent with an open job
            r = await c.post("/patching/plan", headers=h, json={"agents": [P + "w1"], "prechecks": False})
            assert "still" in r.json()["data"]["agents"][0]["skip"]
        finally:
            S._send_override = None
            await c.aclose()
            await _clean()          # other suites plan batches for "all agents": leave none of ours (seeded active) behind
    asyncio.run(go())


@DB
def test_reboot_timeout_and_reboot_overdue_rule():
    async def go():
        from patching import service as S
        from models.patch_job_model import PatchJobs
        from models.compliance_model import PatchInventory
        await _clean()
        await _seed()
        fake = FakeSend()
        S._send_override = fake
        c = _client()
        try:
            r = await c.post("/patching/batches", headers=_tok(), json={"agents": [P + "w1", P + "l1"], "params": {"reboot": {"policy": "never"}}})
            bid = r.json()["data"]["id"]
            await S.tick(); await _settle(S)
            js = await _jobs(bid)
            # w1: reboot started 2 h ago and never came back -> failed
            await _set(PatchJobs, js["w1"].id, state="rebooting", reboot_at=datetime.now(timezone.utc) - timedelta(hours=2), reboot={"delay_seconds": 0})
            await _agent("w1", is_active=False)
            # l1: finished 25 h ago with a required reboot skipped (policy never) and the inventory still says reboot pending
            await S.handle_progress(P + "l1", {"job_id": js["l1"].agent_job_id, "phase": "reboot_skipped", "detail": "a reboot is required"})
            await S.handle_progress(P + "l1", {"job_id": js["l1"].agent_job_id, "phase": "finished", "final_state": "done", "detail": "done"})
            await _settle(S)
            await _set(PatchJobs, js["l1"].id, finished_at=datetime.now(timezone.utc) - timedelta(hours=25))
            await _set(PatchInventory, P + "l1", reboot_pending=True)
            await S.tick(); await _settle(S)
            await S.tick(); await _settle(S)
            js = await _jobs(bid)
            assert js["w1"].state == "failed" and "did not come back within 60 min" in js["w1"].error
            al = await _alerts("PATCH-REBOOT-OVERDUE")
            assert len(al) == 1 and al[0].agent_name == P + "l1" and "need a reboot" in al[0].detail
            assert "PATCH-REBOOT-OVERDUE" in js["l1"].alerts
            await S.tick()
            assert len(await _alerts("PATCH-REBOOT-OVERDUE")) == 1
        finally:
            S._send_override = None
            await c.aclose()
            await _clean()          # other suites plan batches for "all agents": leave none of ours (seeded active) behind
    asyncio.run(go())


# ═════════════════════════════ rollback ═══════════════════════════════════════
@DB
def test_rollback_admin_only_and_options():
    async def go():
        from patching import service as S
        await _clean()
        await _seed()
        fake = FakeSend()
        S._send_override = fake
        c = _client()
        h = _tok()
        try:
            r = await c.get(f"/patching/agents/{P}w1/rollback-options", headers=h)
            items = {i["kb"]: i for i in r.json()["data"]["items"]}
            assert items["KB5062553"]["removable"] is True and "DISM" in items["KB5062553"]["note"]
            assert items["KB5005112"]["removable"] is False
            r = await c.get(f"/patching/agents/{P}l1/rollback-options", headers=h)
            assert r.json()["data"]["transactions"][0]["id"] == 13 and fake.calls[-1][1] == "patch_history"
            r = await c.get(f"/patching/agents/{P}l2/rollback-options", headers=h)
            assert r.status_code == 409                                                  # offline
            body = {"agent_name": P + "w1", "kb": "KB5062553", "title": "2026-10 Cumulative Update (KB5062553)", "reboot": {"policy": "never"}}
            assert (await c.post("/patching/rollback", headers=_tok("analyst"), json=body)).status_code == 403
            assert (await c.post("/patching/rollback", headers=h, json={"agent_name": P + "w1", "package": "openssl"})).status_code == 422
            assert (await c.post("/patching/rollback", headers=h, json={"agent_name": P + "l1", "kb": "KB1234567"})).status_code == 422
            assert (await c.post("/patching/rollback", headers=h, json={"agent_name": P + "w1", "kb": "5062553"})).status_code == 422
            r = await c.post("/patching/rollback", headers=h, json=body)
            assert r.status_code == 201, r.text
            bid = r.json()["data"]["id"]
            await S.tick(); await _settle(S)
            sent = [x for x in fake.calls if x[1] == "patch_rollback"]
            assert sent[0][2]["kb"] == "KB5062553" and sent[0][2]["reboot"]["policy"] == "never"
            r = await c.post("/patching/rollback", headers=h, json={"agent_name": P + "l1", "transaction_id": 12})
            await S.tick(); await _settle(S)
            assert [x for x in fake.calls if x[1] == "patch_rollback"][-1][2]["transaction_id"] == 12
            # rollback batches are admin-controlled
            assert (await c.post(f"/patching/batches/{bid}/cancel", headers=_tok("analyst"))).status_code == 403
            # a failed rollback raises PATCH-INSTALL-FAILED
            j = (await _jobs(bid))["w1"]
            await S.handle_progress(P + "w1", {"job_id": j.agent_job_id, "phase": "finished", "final_state": "failed",
                                               "detail": "KB5062553: this update cannot be removed with wusa"})
            await _settle(S)
            await S.tick()
            al = await _alerts("PATCH-INSTALL-FAILED")
            assert len(al) == 1 and "Patch rollback" in al[0].detail
        finally:
            S._send_override = None
            await c.aclose()
            await _clean()          # other suites plan batches for "all agents": leave none of ours (seeded active) behind
    asyncio.run(go())


# ═════════════════════════════ OS upgrade: two steps ══════════════════════════
@DB
def test_os_upgrade_two_steps():
    async def go():
        from patching import service as S
        from models.patch_job_model import PatchJobs
        await _clean()
        await _seed()
        fake = FakeSend()
        S._send_override = fake
        c = _client()
        h = _tok()
        try:
            up = {"agent_name": P + "l1", "confirm_hostname": "ol8-db1.example.com", "acknowledge_backup": True,
                  "reboot": {"policy": "always", "delay_minutes": 1}}
            assert (await c.post("/patching/os-upgrade/check", headers=_tok("analyst"), json={"agents": [P + "l1"]})).status_code == 403
            r = await c.post("/patching/os-upgrade/upgrade", headers=h, json=up)
            assert r.status_code == 409 and "run the pre-check first" in r.text
            r = await c.post("/patching/os-upgrade/check", headers=h, json={"agents": [P + "l1"], "target": "9.4"})
            assert r.status_code == 201, r.text
            bid = r.json()["data"]["id"]
            await S.tick(); await _settle(S)
            sent = [x for x in fake.calls if x[1] == "os_upgrade_check"]
            assert sent[0][2]["target"] == "9.4" and sent[0][2]["method"] == "auto"
            chk = (await _jobs(bid))["l1"]
            r = await c.post("/patching/os-upgrade/upgrade", headers=h, json=up)
            assert r.status_code == 409 and "still running" in r.text
            # the pre-check fails with an inhibitor
            rep = {"inhibitors": [{"title": "Missing required answers in the answer file", "commands": ["leapp answer --section x=True"]}]}
            await S.handle_progress(P + "l1", {"job_id": chk.agent_job_id, "phase": "finished", "final_state": "failed", "detail": "1 blocker(s)",
                                               "result": {"passed": False, "blockers": ["Missing required answers in the answer file"], "report": rep, "target": "ol 9"}})
            await _settle(S)
            r = await c.get("/patching/os-upgrade", headers=h)
            row = [a for a in r.json()["data"]["agents"] if a["agent_name"] == P + "l1"][0]
            assert row["check"]["passed"] is False and row["check"]["report"]["inhibitors"][0]["commands"] == ["leapp answer --section x=True"]
            assert row["can_upgrade"] is False and "did not pass" in row["why"]
            # a new pre-check passes
            r = await c.post("/patching/os-upgrade/check", headers=h, json={"agents": [P + "l1"]})
            bid2 = r.json()["data"]["id"]
            await S.tick(); await _settle(S)
            chk2 = (await _jobs(bid2))["l1"]
            await S.handle_progress(P + "l1", {"job_id": chk2.agent_job_id, "phase": "finished", "final_state": "done", "detail": "done",
                                               "result": {"passed": True, "blockers": [], "target": "ol 9"}})
            await _settle(S)
            r = await c.get("/patching/os-upgrade", headers=h)
            row = [a for a in r.json()["data"]["agents"] if a["agent_name"] == P + "l1"][0]
            assert row["can_upgrade"] is True and row["check"]["valid_until"]
            # wrong hostname / no backup acknowledgement / analyst
            assert (await c.post("/patching/os-upgrade/upgrade", headers=h, json={**up, "confirm_hostname": "ol8-db1"})).status_code == 409
            r = await c.post("/patching/os-upgrade/upgrade", headers=h, json={**up, "acknowledge_backup": False})
            assert r.status_code == 409 and "snapshot or backup" in r.text
            assert (await c.post("/patching/os-upgrade/upgrade", headers=_tok("analyst"), json=up)).status_code == 403
            # a stale pre-check (> 24 h) is refused
            await _set(PatchJobs, chk2.id, finished_at=datetime.now(timezone.utc) - timedelta(hours=25))
            r = await c.post("/patching/os-upgrade/upgrade", headers=h, json=up)
            assert r.status_code == 409 and "older than 24 h" in r.text
            await _set(PatchJobs, chk2.id, finished_at=datetime.now(timezone.utc) - timedelta(hours=1))
            r = await c.post("/patching/os-upgrade/upgrade", headers=h, json={**up, "confirm_hostname": "OL8-DB1.example.com"})
            assert r.status_code == 201, r.text
            ub = r.json()["data"]["id"]
            assert (await c.post("/patching/os-upgrade/upgrade", headers=h, json=up)).status_code == 409    # one at a time
            await S.tick(); await _settle(S)
            sent = [x for x in fake.calls if x[1] == "os_upgrade"]
            assert sent[0][2]["precheck_job_id"] == chk2.agent_job_id and sent[0][2]["reboot"]["policy"] == "always"
            # the upgrade fails -> OS-UPGRADE-FAILED once
            uj = (await _jobs(ub))["l1"]
            await S.handle_progress(P + "l1", {"job_id": uj.agent_job_id, "phase": "finished", "final_state": "failed", "detail": "leapp upgrade stopped (exit 1)"})
            await _settle(S)
            await S.tick()
            await S.tick()
            al = await _alerts("OS-UPGRADE-FAILED")
            assert len(al) == 1 and "leapp upgrade stopped" in al[0].detail
            # an OS upgrade is never retried automatically
            r = await c.post(f"/patching/jobs/{uj.id}/retry", headers=h)
            assert r.status_code == 409 and "never retried" in r.text
            from db.db import get_async_session
            from sqlalchemy import select
            from models.audit_log_model import AuditLogs
            async with get_async_session() as db:
                rows = (await db.execute(select(AuditLogs).where(AuditLogs.action == "patching.os_upgrade"))).scalars().all()
            assert len(rows) == 1 and rows[0].detail["confirmed_hostname"] == "ol8-db1.example.com"
        finally:
            S._send_override = None
            await c.aclose()
            await _clean()          # other suites plan batches for "all agents": leave none of ours (seeded active) behind
    asyncio.run(go())


# ═════════════════════════════ schedules ══════════════════════════════════════
@DB
def test_schedules_api_and_firing():
    async def go():
        from patching import service as S
        from models.patch_job_model import PatchSchedules
        await _clean()
        g1, _ = await _seed()
        fake = FakeSend()
        S._send_override = fake
        c = _client()
        h = _tok()
        try:
            body = {"name": "Web servers - Sunday night", "group_ids": [g1], "params": {"scope": "critical_important", "reboot": {"policy": "if_required", "delay_minutes": 5}},
                    "frequency": "weekly", "weekdays": [6], "window_start": "02:00", "window_minutes": 120, "timezone": "Asia/Kolkata"}
            assert (await c.post("/patching/schedules", headers=_tok("analyst"), json=body)).status_code == 403
            r = await c.post("/patching/schedules", headers=h, json={**body, "timezone": "Mars/Olympus"})
            assert r.status_code == 422 and "unknown time zone" in r.text
            r = await c.post("/patching/schedules", headers=h, json={**body, "weekdays": []})
            assert r.status_code == 422
            r = await c.post("/patching/schedules", headers=h, json=body)
            assert r.status_code == 201, r.text
            s = r.json()["data"]
            assert s["description"] == "Sun at 02:00 (Asia/Kolkata), 2 h window"
            nxt = datetime.fromisoformat(s["next_run_at"])
            assert nxt.astimezone(W.zone("Asia/Kolkata")).strftime("%a %H:%M") == "Sun 02:00" and len(s["upcoming"]) == 3
            r = await c.post("/patching/schedules/preview", headers=_tok("view_only"), json={"frequency": "daily", "window_start": "03:00", "window_minutes": 60, "timezone": "UTC", "count": 2})
            assert r.status_code == 200 and len(r.json()["data"]["windows"]) == 2
            r = await c.get("/patching/timezones", headers=h)
            assert "Asia/Kolkata" in r.json()["data"] and r.json()["data"][0] == "UTC"
            # the window opens: one batch limited to the window; it fires once
            sid = s["id"]
            start = datetime.now(timezone.utc) - timedelta(minutes=5)
            await _set(PatchSchedules, sid, next_run_at=start)
            assert len(await S.fire_schedules(datetime.now(timezone.utc))) == 1
            assert await S.fire_schedules(datetime.now(timezone.utc)) == []
            r = await c.get("/patching/schedules", headers=h)
            sv = r.json()["data"][0]
            assert sv["last_batch_id"] and "queued" in sv["last_result"] and datetime.fromisoformat(sv["next_run_at"]) > datetime.now(timezone.utc)
            b = await _batch(sv["last_batch_id"])
            assert b.schedule_id == sid and b.window_end == start + timedelta(minutes=120) and b.params["scope"] == "critical_important"
            assert b.created_by == f"schedule #{sid}"
            await S.tick(); await _settle(S)
            assert {x[0] for x in fake.calls if x[1] == "patch_install"} == {P + "w1", P + "l1"}
            # a missed window (server down) is skipped, not run late
            await _set(PatchSchedules, sid, next_run_at=datetime.now(timezone.utc) - timedelta(hours=5))
            assert await S.fire_schedules(datetime.now(timezone.utc)) == []
            r = await c.get("/patching/schedules", headers=h)
            assert "missed" in r.json()["data"][0]["last_result"]
            # disable / update / delete
            r = await c.put(f"/patching/schedules/{sid}", headers=h, json={**body, "enabled": False})
            assert r.status_code == 200 and r.json()["data"]["next_run_at"] is None and r.json()["data"]["upcoming"] == []
            assert (await c.delete(f"/patching/schedules/{sid}", headers=h)).status_code == 200
            assert (await c.delete(f"/patching/schedules/{sid}", headers=h)).status_code == 404
        finally:
            S._send_override = None
            await c.aclose()
            await _clean()          # other suites plan batches for "all agents": leave none of ours (seeded active) behind
    asyncio.run(go())


@DB
def test_rules_are_registered():
    async def go():
        from db.db import get_async_session
        from detections.engine import load_rules, DEFAULT_RULES
        ids = {r["rule_id"] for r in DEFAULT_RULES}
        assert {"PATCH-INSTALL-FAILED", "PATCH-REBOOT-OVERDUE", "OS-UPGRADE-FAILED"} <= ids
        async with get_async_session() as db:
            rules = await load_rules(db, force=True)
        assert rules["PATCH-REBOOT-OVERDUE"]["params"]["hours"] == 24
    asyncio.run(go())
