"""Patch jobs (v9.3): install updates, roll back an update, OS version upgrade - batches, jobs,
schedules and the loop that drives them (modelled on agent_updates/service.py).

    queued --(online, free slot, inside the window)--> sent --> running --> rebooting --> verifying --> done / partial
                     |                                   |  refused /  |  agent failed  |  not back in time  |  verification failed
                     v                                   v  no answer  v                v                    v
           skipped (window over) / offline (24 h)      failed      failed          failed               failed

The agent answers the start command at once (the work runs in its worker) and reports every
step as a `patch_job_progress` event (handle_progress, from the MQTT ingest): searching,
downloading n/m, installing n/m with names, reboot scheduled / started, back online, post-scan,
verified, finished. Events can be lost (the machine reboots), so the loop also asks the agent
(`patch_job_status`) when a job has been silent for a while, and after a reboot - once the agent
is back online - with `verify: true`, which makes the agent re-scan and verify the updates.

Rules (raised once): PATCH-INSTALL-FAILED per install / rollback batch with failures,
OS-UPGRADE-FAILED per failed OS upgrade (or failed pre-check of an upgrade), PATCH-REBOOT-OVERDUE
per job whose required reboot did not happen within the rule's `hours`.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, func

from db.db import get_async_session
from models.agent_model import Agents, AgentGroups
from models.patch_job_model import PatchJobBatches, PatchJobs, PatchSchedules
from patching import schedule as W
from patching import policy as PP

LOOP_SECONDS = 5
REPLY_TIMEOUT = 120.0                     # the agent answers the start command at once
POLL_SILENT = timedelta(minutes=5)        # ask the agent when a running job was silent that long
POLL_EVERY = timedelta(minutes=2)
VERIFY_POLL_EVERY = timedelta(seconds=60)
OFFLINE_AFTER = timedelta(hours=24)
JOB_TIMEOUT = {"install": timedelta(hours=4), "rollback": timedelta(hours=2), "os_check": timedelta(hours=3), "os_upgrade": timedelta(hours=8)}
REBOOT_TIMEOUT = {"install": timedelta(minutes=60), "rollback": timedelta(minutes=60), "os_upgrade": timedelta(hours=6)}
PRECHECK_VALID = timedelta(hours=24)
KINDS = ("install", "rollback", "os_check", "os_upgrade")
COMMAND = {"install": "patch_install", "rollback": "patch_rollback", "os_check": "os_upgrade_check", "os_upgrade": "os_upgrade"}
ACTIVE = ("sent", "running", "rebooting", "verifying")
TERMINAL = ("done", "partial", "failed", "offline", "skipped", "cancelled")
FAILURES = ("failed",)
BATCH_OPEN = ("queued", "running", "paused")
SCOPES = ("security", "critical_important", "all", "items")
REBOOT_POLICIES = ("never", "if_required", "always")
NO_COMMAND = ("this agent is older than 9.3 and has no patch jobs: upgrade it first (Administration -> Agent updates)")
STATS = {"ticks": 0, "sent": 0, "done": 0, "failed": 0, "polls": 0, "schedules_fired": 0, "last_error": None}
_tasks: set[asyncio.Task] = set()
_agent_locks: dict[str, asyncio.Lock] = {}      # progress events of one agent are applied in arrival order
_send_override = None                      # tests: a fake mqtt_request


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(ts) -> Optional[str]:
    return ts.isoformat() if ts else None


def _parse(s) -> Optional[datetime]:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def os_key(agent_os: Optional[str]) -> Optional[str]:
    s = (agent_os or "").lower()
    if "windows" in s:
        return "windows"
    if "linux" in s or any(k in s for k in ("ubuntu", "debian", "centos", "rhel", "red hat", "oracle", "suse", "fedora", "alma", "rocky")):
        return "linux"
    if "darwin" in s or "mac" in s:
        return "macos"
    return None


def _step(job: PatchJobs, step: str, detail: str = "", t: Optional[str] = None, src: str = "server") -> None:
    steps = list(job.steps or [])
    steps.append({"t": t or _iso(_now()), "step": step, "detail": str(detail or "")[:2000], "src": src})
    job.steps = steps[-400:]
    job.last_event_at = _now()


def _finish(job: PatchJobs, state: str, error: Optional[str] = None, detail: Optional[str] = None) -> None:
    job.state = state
    job.error = error
    job.finished_at = _now()
    _step(job, state, detail or error or "")
    if state in ("done", "partial"):
        STATS["done"] += 1
    elif state in FAILURES:
        STATS["failed"] += 1


def reason(result: dict) -> str:
    r = str((result or {}).get("error") or "the agent refused")
    return NO_COMMAND if "unsupported command" in r else r


# ── planning ────────────────────────────────────────────────────────────────
async def resolve_agents(db, scope: dict) -> list[Agents]:
    kind = scope.get("kind") or "agents"
    q = select(Agents)
    if kind == "agents":
        names = [str(n) for n in (scope.get("agents") or [])]
        q = q.where(Agents.agent_name.in_(names or ["-"]))
    elif kind == "groups":
        ids = [int(g) for g in (scope.get("group_ids") or [])]
        q = q.where(Agents.group_id.in_(ids or [-1]))
    rows = [a for a in (await db.execute(q.order_by(Agents.agent_name))).scalars().all()
            if a.deactivated_at is None and (a.status or "") not in ("removed", "uninstalled")]
    if scope.get("os"):
        rows = [a for a in rows if os_key(a.os) == scope["os"]]
    if scope.get("ring"):                                  # v9.16: only the machines of one patch ring
        settings = await PP.load_settings(db)
        rows = [a for a in rows if PP.ring_of(settings, a.agent_name) == scope["ring"]]
    return rows


def validate_params(kind: str, p: dict) -> dict:
    """Normalized job parameters or ValueError (message for the console)."""
    p = dict(p or {})
    rb = dict(p.get("reboot") or {})
    pol = rb.get("policy") or "if_required"
    if pol not in REBOOT_POLICIES:
        raise ValueError("reboot policy must be never, if_required or always")
    try:
        delay = int(rb.get("delay_minutes") or 0)
    except (TypeError, ValueError):
        raise ValueError("reboot delay must be a number of minutes")
    if delay < 0 or delay > 24 * 60:
        raise ValueError("reboot delay must be 0 to 1440 minutes")
    msg = "".join(ch for ch in str(rb.get("message") or "") if 32 <= ord(ch) < 127)[:250]
    out: dict = {"reboot": {"policy": pol, "delay_minutes": delay, "message": msg}}
    if kind == "install":
        scope = p.get("scope") or "security"
        if scope not in SCOPES:
            raise ValueError("scope must be security, critical_important, all or items")
        items = [str(i).strip()[:128] for i in (p.get("items") or []) if str(i).strip()]
        if scope == "items" and not items:
            raise ValueError("pick at least one KB / package")
        out.update({"scope": scope, "items": items[:500]})
    elif kind == "rollback":
        for k in ("kb", "transaction_id", "package", "title", "version", "kernel", "action"):
            if p.get(k) not in (None, ""):
                out[k] = p[k] if k == "transaction_id" else str(p[k])[:300]
        if out.get("action") not in (None, "boot_kernel"):
            raise ValueError("action must be boot_kernel (or omitted)")
        if out.get("action") == "boot_kernel":
            if not out.get("kernel"):
                raise ValueError("booting a kernel needs the kernel release to boot")
        elif not (out.get("kb") or out.get("transaction_id") is not None or out.get("package")):
            raise ValueError("kb (Windows), transaction_id (dnf / yum) or package (apt) is required")
    elif kind in ("os_check", "os_upgrade"):
        method = p.get("method") or "auto"
        if method not in ("auto", "iso"):
            raise ValueError("method must be auto or iso")
        out["method"] = method
        if method == "iso":
            iso = str(p.get("iso_path") or "").strip()
            if not iso:
                raise ValueError("enter the ISO / setup folder path on the Windows machine")
            out["iso_path"] = iso[:400]
        tgt = str(p.get("target") or "").strip()
        if tgt:
            out["target"] = tgt[:16]
    return out


async def _precheck_one(agent: Agents, kind: str, send) -> dict:
    try:
        reply = await send(agent_name=agent.agent_name, command="patch_precheck",
                           args={"kind": {"os_check": "os_upgrade_check"}.get(kind, kind)}, timeout=45)
    except Exception as e:  # noqa: BLE001
        return {"error": f"could not ask the agent: {getattr(e, 'detail', None) or e}"}
    if not reply:
        return {"error": "no answer within 45 s"}
    res = reply.get("result") if isinstance(reply, dict) else None
    if not isinstance(res, dict):
        return {"error": f"unexpected answer: {str(reply)[:200]}"}
    if not res.get("success"):
        return {"error": reason(res)}
    return {"checks": res.get("checks") or [], "blocking": res.get("blocking") or [], "ok": bool(res.get("ok")),
            "os": res.get("os"), "package_manager": res.get("package_manager"), "running_job": res.get("running_job"),
            "checked_at": res.get("checked_at")}


async def plan(db, kind: str, scope: dict, params: dict, run_prechecks: bool = True, send=None) -> dict:
    """What a batch would do, per agent: OS, online, group, open job, pending updates matching the scope
    (from the inventory), and the agent's own pre-checks (patch_precheck, online agents, in parallel)."""
    from models.compliance_model import PatchInventory, PatchItems
    send = send or _send_override or _mqtt()
    agents = await resolve_agents(db, scope)
    groups = {g.id: g.group_name for g in (await db.execute(select(AgentGroups))).scalars().all()}
    names = [a.agent_name for a in agents]
    inv = {r.agent_name: r for r in (await db.execute(select(PatchInventory).where(PatchInventory.agent_name.in_(names or ["-"])))).scalars().all()}
    pend_rows = (await db.execute(select(PatchItems.agent_name, PatchItems.item_id, PatchItems.title, PatchItems.severity)
                                  .where(PatchItems.agent_name.in_(names or ["-"]), PatchItems.kind == "pending"))).all()
    pending: dict[str, list] = {}
    union: dict[str, dict] = {}
    for a, iid, title, sev in pend_rows:
        pending.setdefault(a, []).append((iid, title, sev))
        key = iid or title
        if key:
            u = union.setdefault(key, {"id": iid, "title": title, "severity": sev, "agents": 0})
            u["agents"] += 1
    busy = {j.agent_name: j for j in (await db.execute(select(PatchJobs).where(PatchJobs.agent_name.in_(names or ["-"]),
                                                                              PatchJobs.state.in_(("queued",) + ACTIVE)))).scalars().all()}
    sc = (params or {}).get("scope")
    items = {str(i).lower() for i in (params or {}).get("items") or []}
    settings = await PP.load_settings(db)
    exceptions = await PP.load_exceptions(db) if kind == "install" else []
    today = _now().date()
    out = []
    for a in agents:
        osn = os_key(a.os)
        p = pending.get(a.agent_name)
        match = None
        if p is not None and kind == "install":
            if sc == "items":
                match = sum(1 for iid, t, s in p if (iid or "").lower() in items or (t or "").lower() in items)
            elif sc in ("security", "critical_important"):
                match = sum(1 for iid, t, s in p if s in (("security", "critical") if sc == "security" else ("critical",)))
            else:
                match = len(p)
        r = inv.get(a.agent_name)
        item = {"agent_name": a.agent_name, "host_name": a.host_name, "os": osn, "os_name": (r.os_name if r else None) or a.os,
                "os_version": r.os_version if r else None, "group": groups.get(a.group_id), "online": bool(a.is_active),
                "agent_version": a.agent_version, "inventory": bool(r), "pending_total": r.pending_total if r else None,
                "pending_security": r.pending_security if r else None, "matching": match,
                "reboot_pending": r.reboot_pending if r else None, "skip": None, "precheck": None,
                "ring": PP.ring_of(settings, a.agent_name), "ha_set": PP.ha_of(settings, a.agent_name), "exception": None}
        ex = PP.machine_exception(exceptions, a.agent_name, today)
        if ex:
            item["exception"] = f"excepted until {ex['expires_on']:%d %b %Y} ({ex['approver']}): {ex['reason'][:160]}"
        if osn not in ("windows", "linux"):
            item["skip"] = "macOS is not supported for patch jobs" if osn == "macos" else f"unknown operating system {a.os!r}"
        elif a.agent_name in busy:
            j = busy[a.agent_name]
            item["skip"] = f"job #{j.id} ({j.kind}) is still {j.state} on this agent"
        out.append(item)
    if run_prechecks:
        sem = asyncio.Semaphore(20)

        async def one(it, a):
            async with sem:
                it["precheck"] = await _precheck_one(a, kind, send)
        await asyncio.gather(*[one(it, a) for it, a in zip(out, agents) if it["online"] and not it["skip"]])
    for it in out:
        if not it["online"] and not it["skip"]:
            it["precheck"] = {"error": "agent offline - pre-checks run when it connects; the job waits for it"}
    ready = sum(1 for i in out if not i["skip"] and (i["precheck"] or {}).get("ok"))
    return {"kind": kind, "agents": out, "to_run": sum(1 for i in out if not i["skip"]), "skipped": sum(1 for i in out if i["skip"]),
            "ready": ready, "blocked": sum(1 for i in out if not i["skip"] and (i["precheck"] or {}).get("blocking")),
            "pending_items": sorted(union.values(), key=lambda u: ({"critical": 0, "security": 1}.get(u["severity"], 2), -u["agents"], u["id"] or ""))[:1000]}


def _agent_job_id(job: PatchJobs) -> str:
    return f"gl{job.id}-{secrets.token_hex(3)}"


async def create_batch(db, *, kind: str, name: str, scope: dict, params: dict, concurrency: int = 5, stop_after_failures: int = 3,
                       start_at: Optional[datetime] = None, window_end: Optional[datetime] = None, schedule_id: Optional[int] = None,
                       created_by: Optional[str] = None, per_agent: Optional[dict] = None,
                       options: Optional[dict] = None) -> tuple[PatchJobBatches, list[PatchJobs]]:
    p = await plan(db, kind, scope, params, run_prechecks=False)
    options = dict(options or {})
    settings = await PP.load_settings(db) if kind == "install" else {}
    exceptions = await PP.load_exceptions(db) if kind == "install" and options.get("policy") else []
    batch = PatchJobBatches(name=name[:200], kind=kind, scope=scope, params=params, options=options,
                            concurrency=max(1, min(int(concurrency or 5), 100)),
                            stop_after_failures=max(0, int(stop_after_failures if stop_after_failures is not None else 3)),
                            start_at=start_at, window_end=window_end, schedule_id=schedule_id, state="queued", created_by=created_by)
    db.add(batch)
    await db.flush()
    jobs = []
    for it in p["agents"]:
        extra = dict((per_agent or {}).get(it["agent_name"]) or {})
        if kind == "install":
            extra["ring"] = PP.ring_of(settings, it["agent_name"])
            if options.get("ha_order") and PP.ha_of(settings, it["agent_name"]):
                extra["ha_set"] = PP.ha_of(settings, it["agent_name"])
        j = PatchJobs(batch_id=batch.id, agent_name=it["agent_name"], os=it["os"], kind=kind, state="queued", created_by=created_by,
                      params=extra, steps=[], alerts={})
        db.add(j)
        await db.flush()
        j.agent_job_id = _agent_job_id(j)
        _step(j, "queued", f"{kind} queued by {created_by or 'schedule'}" + (f" (window until {_iso(window_end)})" if window_end else "")
              + (f"; HA set '{extra['ha_set']}': one machine of it at a time" if extra.get("ha_set") else ""))
        ex = PP.machine_exception(exceptions, it["agent_name"], _now().date()) if exceptions else None
        if it["skip"]:
            _finish(j, "skipped", it["skip"])
        elif ex:
            _finish(j, "skipped", f"this machine is excepted from patching until {ex['expires_on']:%d %b %Y} "
                                  f"(approved by {ex['approver']}: {ex['reason'][:200]})")
        jobs.append(j)
    batch.counts = _counts(jobs)
    if not any(j.state == "queued" for j in jobs):
        batch.state, batch.finished_at = "done", _now()
    await db.commit()
    return batch, jobs


def _counts(jobs: list[PatchJobs]) -> dict:
    c = {"total": len(jobs), "queued": 0, "active": 0, "done": 0, "partial": 0, "failed": 0, "offline": 0, "skipped": 0, "cancelled": 0,
         "rebooting": 0}
    for j in jobs:
        if j.state in ACTIVE:
            c["active"] += 1
            if j.state == "rebooting":
                c["rebooting"] += 1
        elif j.state in c:
            c[j.state] += 1
    return c


def job_args(job: PatchJobs, batch: PatchJobBatches) -> dict:
    """The command arguments the agent gets for this job."""
    p = dict(batch.params or {})
    a = {"job_id": job.agent_job_id, "reboot": p.get("reboot") or {"policy": "if_required"}}
    if job.kind == "install":
        a.update({"scope": p.get("scope") or "security", "items": p.get("items") or []})
    elif job.kind == "rollback":
        for k in ("kb", "transaction_id", "package", "title", "version", "kernel", "action"):
            if p.get(k) not in (None, ""):
                a[k] = p[k]
    else:
        for k in ("method", "iso_path", "target"):
            if p.get(k):
                a[k] = p[k]
        if job.kind == "os_upgrade":
            a["precheck_job_id"] = (job.params or {}).get("precheck_job_id")
    return a


# ── the loop ────────────────────────────────────────────────────────────────
async def run() -> None:
    await asyncio.sleep(4)
    while True:
        try:
            await tick()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            STATS["last_error"] = f"{e!r}"
            print(f"[patch-jobs] tick failed: {e!r}")
        await asyncio.sleep(LOOP_SECONDS)


def _mqtt():
    from utils.mqtt_utils import mqtt_request
    return mqtt_request


async def tick(send=None, now: Optional[datetime] = None) -> None:
    """One pass: fire due schedules, start batches, send to free slots inside the window, supervise
    running / rebooting jobs (status polls, verification after the reboot, timeouts), stop after N
    failures, finish batches, raise the rules."""
    send = send or _send_override or _mqtt()
    STATS["ticks"] += 1
    now = now or _now()
    await fire_schedules(now)
    to_send: list[tuple[int, str, str, dict]] = []
    to_poll: list[tuple[int, str, dict]] = []
    pol = None
    async with get_async_session() as db:
        batches = (await db.execute(select(PatchJobBatches).where(PatchJobBatches.finished_at.is_(None))
                                    .order_by(PatchJobBatches.id))).scalars().all()
        if batches:
            agents = {a.agent_name: a for a in (await db.execute(select(Agents))).scalars().all()}
        for b in batches:
            if b.state == "queued":
                if b.start_at and b.start_at > now:
                    continue
                b.state, b.started_at = "running", now
            jobs = (await db.execute(select(PatchJobs).where(PatchJobs.batch_id == b.id).order_by(PatchJobs.id))).scalars().all()
            _supervise(jobs, agents, now, to_poll)
            failures = sum(1 for j in jobs if j.state in FAILURES)
            if b.state == "running" and b.stop_after_failures and failures >= b.stop_after_failures:
                b.state = "stopped"
                b.error = f"stopped after {failures} failure(s)"
                for j in jobs:
                    if j.state == "queued":
                        _finish(j, "skipped", "batch stopped after too many failures")
            if b.window_end and now >= b.window_end and b.state in ("running", "paused"):
                for j in jobs:
                    if j.state == "queued":
                        _finish(j, "skipped", f"the maintenance window ended at {_iso(b.window_end)} before this agent's turn"
                                + ("" if (agents.get(j.agent_name) and agents[j.agent_name].is_active) else " (agent offline)"))
            if b.state == "running":
                active = sum(1 for j in jobs if j.state in ACTIVE)
                for j in jobs:
                    if active >= b.concurrency:
                        break
                    if j.state != "queued":
                        continue
                    a = agents.get(j.agent_name)
                    if a is None:
                        _finish(j, "failed", "agent is no longer enrolled")
                        continue
                    ha = (j.params or {}).get("ha_set")
                    if ha:                                 # v9.16: one machine of an HA set at a time, the next only after a healthy one
                        hold = ha_hold(j, [x for x in jobs if x.id != j.id and (x.params or {}).get("ha_set") == ha], agents)
                        if hold and hold[0] == "skip":
                            _finish(j, "skipped", hold[1])
                            continue
                        if hold:
                            continue
                    if not a.is_active:
                        if not b.window_end and now - (b.started_at or j.created_at or now) > OFFLINE_AFTER:
                            _finish(j, "offline", "agent stayed offline for 24 h")
                        continue
                    args = job_args(j, b)
                    if j.kind == "install" and (b.options or {}).get("policy"):
                        pol = pol or await _policy_ctx(db)
                        args, why = await apply_policy(db, j, args, pol, now)
                        if args is None:
                            _finish(j, "skipped", why)
                            continue
                        if why:
                            _step(j, "policy", why)
                    j.state, j.sent_at, j.started_at, j.attempts = "sent", now, j.started_at or now, (j.attempts or 0) + 1
                    _step(j, "sent", f"{COMMAND[j.kind]} sent to {j.agent_name} ({a.os}, agent {a.agent_version or 'version unknown'}): "
                                     + json.dumps({k: v for k, v in args.items() if k != "job_id"}, default=str)[:600])
                    to_send.append((j.id, j.agent_name, COMMAND[j.kind], args))
                    active += 1
                    STATS["sent"] += 1
            if not any(j.state in ("queued",) + ACTIVE for j in jobs):
                if b.state in ("running", "cancelled", "stopped", "paused") and not b.finished_at:
                    b.finished_at = now
                    if b.state in ("running", "paused"):
                        b.state = "done"
            b.counts = _counts(jobs)
            if b.finished_at:
                await _alert_batch(db, b, jobs)
        await _alert_jobs(db, now)
        if STATS["ticks"] % 120 == 1:                      # every ~10 minutes: exceptions that ran out
            try:
                z = W.zone((await PP.get_policy(db))["timezone"])
            except ValueError:
                z = timezone.utc
            await PP.record_expired(db, now.astimezone(z).date())
        await db.commit()
    for job_id, agent_name, command, args in to_send:
        _spawn(_send(job_id, agent_name, command, args, send))
    for job_id, agent_name, args in to_poll:
        _spawn(poll(job_id, agent_name, args, send))


# ── v9.16: HA sets, deferral, exceptions ────────────────────────────────────
def ha_hold(job: PatchJobs, mates: list[PatchJobs], agents: dict) -> Optional[tuple[str, str]]:
    """Should this queued job of an HA set wait? None = send it. ("wait", why) = not yet. ("skip", why) = a
    machine of the set did not come through, so this one is left alone - the service keeps a healthy node."""
    for m in mates:
        if m.state in ("failed", "partial", "offline"):
            return "skip", (f"not patched: {m.agent_name}, another machine of HA set '{(job.params or {}).get('ha_set')}', ended {m.state} "
                            f"({(m.error or 'no reason given')[:160]}). This machine is left as it is so that the service keeps a healthy node.")
    for m in mates:
        if m.state in ACTIVE:
            return "wait", f"{m.agent_name} of the same HA set is being patched"
        if m.state == "done":
            a = agents.get(m.agent_name)
            if a is None or not a.is_active:               # the health check: patched, verified, and connected again
                return "wait", f"{m.agent_name} is patched but not connected again yet"
    return None


async def _policy_ctx(db) -> dict:
    return {"policy": await PP.get_policy(db), "approved": await PP.load_approved(db), "exceptions": await PP.load_exceptions(db)}


async def apply_policy(db, job: PatchJobs, args: dict, ctx: dict, now: datetime) -> tuple[Optional[dict], str]:
    """Deferral and exceptions for one install job. Returns (args, note): the arguments unchanged when nothing
    is held back; scope 'items' with the allowed updates when some are; (None, why) when nothing may be
    installed now or the rule cannot be applied safely."""
    from models.compliance_model import PatchInventory, PatchItems
    defer = int(ctx["policy"].get("defer_days") or 0)
    today = now.date()
    mine = [e for e in ctx["exceptions"] if e.get("item_id") and (not e.get("agent_name") or e["agent_name"] == job.agent_name)]
    scope = args.get("scope") or "security"
    if scope == "items":
        defer = 0                                          # a person picked these updates by name
    if not defer and not mine:
        return args, ""
    inv = await db.get(PatchInventory, job.agent_name)
    seen = PP._aware(inv.received_at) if inv else None
    if inv is None or inv.pending_total is None or seen is None or now - seen > PP.INVENTORY_FRESH:
        return None, ("not patched: the update list of this machine is missing or older than 48 hours, so the deferral and the exceptions "
                      "cannot be applied to it. Press Scan now on Compliance > Patches (the agent also scans every 6 hours).")
    rows = (await db.execute(select(PatchItems).where(PatchItems.agent_name == job.agent_name, PatchItems.kind == "pending"))).scalars().all()
    pending = [{"item_id": r.item_id, "title": r.title, "severity": r.severity, "date": r.date, "first_seen": r.first_seen, "extra": r.extra} for r in rows]
    nodate = [p["item_id"] for p in pending if p["date"] is None and p["item_id"]]
    if defer and nodate:
        # an update without a release date ages from the day ANY machine first reported it - one clock for the whole
        # estate, the same one the Approvals tab shows
        first = dict((await db.execute(select(PatchItems.item_id, func.min(PatchItems.first_seen)).where(
            PatchItems.kind == "pending", PatchItems.item_id.in_(nodate)).group_by(PatchItems.item_id))).all())
        for p in pending:
            if p["date"] is None and first.get(p["item_id"]):
                p["first_seen"] = first[p["item_id"]]
    d = PP.decide(pending, scope=scope, items=args.get("items"), defer_days=defer, approved=ctx["approved"], exceptions=mine,
                  agent=job.agent_name, now=now)
    held = len(d["deferred"]) + len(d["excepted"])
    if not held:
        return args, ""
    names = "; ".join(f"{x['key'][:60]} - {x['why']}" for x in (d["deferred"] + d["excepted"])[:8]) + (" ..." if held > 8 else "")
    if not d["allowed"]:
        return None, f"nothing to install now: {len(d['deferred'])} update(s) deferred, {len(d['excepted'])} excepted ({names})"
    out = dict(args)
    out["scope"], out["items"] = "items", [x["key"] for x in d["allowed"]][:500]
    return out, (f"{len(d['allowed'])} update(s) are installed; held back: {len(d['deferred'])} deferred, {len(d['excepted'])} excepted ({names})")


def _spawn(coro) -> None:
    t = asyncio.create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


def _supervise(jobs: list[PatchJobs], agents: dict, now: datetime, to_poll: list) -> None:
    for j in jobs:
        if j.state not in ACTIVE:
            continue
        a = agents.get(j.agent_name)
        if a is None:
            _finish(j, "failed", "agent is no longer enrolled")
            continue
        quiet = now - (j.last_event_at or j.sent_at or now)
        polled = now - (j.last_poll_at or datetime(1970, 1, 1, tzinfo=timezone.utc))
        if j.state == "rebooting":
            limit = REBOOT_TIMEOUT.get(j.kind, timedelta(hours=1))
            delay = timedelta(seconds=int((j.reboot or {}).get("delay_seconds") or 0))
            if now - (j.reboot_at or now) > limit + delay:
                _finish(j, "failed", f"the machine did not come back within {int((limit + delay).total_seconds() // 60)} min after the reboot")
                continue
            if a.is_active and a.last_seen_at and j.reboot_at and a.last_seen_at > j.reboot_at + delay and polled > VERIFY_POLL_EVERY:
                j.last_poll_at = now
                to_poll.append((j.id, j.agent_name, {"job_id": j.agent_job_id, "verify": True}))
            continue
        if now - (j.started_at or now) > JOB_TIMEOUT.get(j.kind, timedelta(hours=4)):
            _finish(j, "failed", f"no result after {int(JOB_TIMEOUT.get(j.kind, timedelta(hours=4)).total_seconds() // 3600)} h")
            continue
        if j.state in ("running", "verifying") and quiet > POLL_SILENT and polled > POLL_EVERY and a.is_active:
            j.last_poll_at = now
            to_poll.append((j.id, j.agent_name, {"job_id": j.agent_job_id, "verify": j.state == "verifying"}))


async def _send(job_id: int, agent_name: str, command: str, args: dict, send) -> None:
    reply, err = None, None
    try:
        reply = await send(agent_name=agent_name, command=command, args=args, timeout=REPLY_TIMEOUT)
    except Exception as e:  # noqa: BLE001
        err = f"could not send the command: {getattr(e, 'detail', None) or e}"
    await on_reply(job_id, reply, err)


async def on_reply(job_id: int, reply: Optional[dict], err: Optional[str] = None) -> None:
    async with get_async_session() as db:
        j = await db.get(PatchJobs, job_id)
        if j is None or j.state in TERMINAL:
            return
        result = (reply or {}).get("result") if isinstance(reply, dict) else None
        if err:
            _finish(j, "failed", err)
        elif reply is None:
            if j.state == "sent":
                # the reply can be lost (the machine restarted right after starting the job): ask before failing
                _step(j, "no_reply", f"no answer to the start command within {int(REPLY_TIMEOUT)} s - asking the agent for the job")
                await db.commit()
                await poll(j.id, j.agent_name, {"job_id": j.agent_job_id}, from_send=True)
                return
        elif not isinstance(result, dict):
            _finish(j, "failed", f"unexpected answer: {str(reply)[:200]}")
        elif result.get("success") and (result.get("accepted") or result.get("duplicate")):
            _step(j, "reply", "agent answered: " + (result.get("message") or f"{j.kind} started in the agent's worker"), src="agent")
            if j.state == "sent":
                j.state = "running"
            if result.get("os") and not j.os_before:
                j.os_before = result.get("os")
            if result.get("duplicate"):
                _apply_status(j, result)
        else:
            if result.get("prechecks"):
                j.result = {**(j.result or {}), "prechecks": result.get("prechecks")}
            _finish(j, "failed", reason(result))
        await db.commit()


def _apply_status(j: PatchJobs, st: dict) -> None:
    """Reconcile a job with what the agent stored for it (patch_job_status / duplicate answer)."""
    if st.get("log"):
        j.log = str(st["log"])[-60000:]
    if isinstance(st.get("result"), dict):
        j.result = {**(j.result or {}), **st["result"]}
    if st.get("reboot"):
        j.reboot = st["reboot"]
    if st.get("os_before") and not j.os_before:
        j.os_before = st["os_before"]
    if st.get("os_now"):
        j.os_after = st["os_now"]
    if st.get("progress"):
        j.progress = st["progress"]
    if st.get("phase"):
        j.phase = st["phase"]
    state = st.get("state")
    if state == "running" and j.state == "sent":
        j.state = "running"
    if state == "reboot_scheduled" and j.state in ("sent", "running"):
        j.state = "rebooting"
        j.reboot_at = j.reboot_at or _parse((st.get("reboot") or {}).get("scheduled_at")) or _now()
    elif state == "verifying" and j.state in ("sent", "running", "rebooting"):
        j.state = "verifying"
        j.back_online_at = j.back_online_at or _now()
    elif state in ("done", "partial", "failed", "interrupted") and j.state not in TERMINAL:
        _finish(j, "failed" if state == "interrupted" else state, st.get("error") if state in ("failed", "interrupted") else None,
                f"agent reports {state}" + (f": {st.get('error')}" if st.get("error") else ""))


async def poll(job_id: int, agent_name: str, args: dict, send=None, from_send: bool = False) -> None:
    """Ask the agent for the job (patch_job_status; with verify after a reboot) and reconcile. from_send: the
    start command got no answer - a job the agent does not know, or no answer at all, fails the job."""
    send = send or _send_override or _mqtt()
    STATS["polls"] += 1
    try:
        reply = await send(agent_name=agent_name, command="patch_job_status", args=args, timeout=60)
    except Exception as e:  # noqa: BLE001
        reply = None
        err = str(getattr(e, "detail", None) or e)
    else:
        err = None
    async with get_async_session() as db:
        j = await db.get(PatchJobs, job_id)
        if j is None or j.state in TERMINAL:
            return
        res = (reply or {}).get("result") if isinstance(reply, dict) else None
        if not isinstance(res, dict) and from_send and j.state == "sent":
            _finish(j, "failed", f"no answer from the agent within {int(REPLY_TIMEOUT)} s, and none to a status request "
                                 f"({err or 'offline?'})")
        elif not isinstance(res, dict):
            _step(j, "poll", f"status request: {err or 'no answer'}")
        elif res.get("unknown"):
            _finish(j, "failed", "the agent does not know this job (its job store was lost or the agent was reinstalled)")
        elif not res.get("success"):
            _step(j, "poll", reason(res))
        else:
            before = j.state
            _apply_status(j, res)
            if args.get("verify") and res.get("rebooted") and before == "rebooting":
                j.back_online_at = j.back_online_at or _now()
                if j.state == "rebooting":
                    j.state = "verifying"
                _step(j, "back_online", f"agent back after the reboot; now {_os_text(res.get('os_now'))}")
            elif args.get("verify") and res.get("rebooted") is False:
                last = (j.steps or [{}])[-1]
                if last.get("detail") != "agent online but the machine has not restarted yet":
                    _step(j, "poll", "agent online but the machine has not restarted yet")
            else:
                _step(j, "poll", f"agent: {res.get('state')} / {res.get('phase')}")
        j.last_poll_at = _now()
        await db.commit()


def _os_text(o) -> str:
    o = o or {}
    name, ver, build = o.get("name"), o.get("version"), o.get("build")
    parts = [name] + ([ver] if ver and str(ver) not in str(name or "") else []) + ([f"(build {build})"] if build else [])
    return " ".join(str(x) for x in parts if x) or "unknown OS"


PHASE_STATE = {"accepted": "running", "searching": "running", "downloading": "running", "installing": "running", "installed": "running",
               "uninstalling": "running", "uninstalled": "running", "checking": "running", "upgrading": "running", "preparing": "running",
               "reboot_scheduled": "rebooting", "reboot_started": "rebooting", "back_online": "verifying", "post_scan": "verifying"}
ORDER = {"sent": 0, "running": 1, "rebooting": 2, "verifying": 3}


async def handle_progress(agent_name: str, event: dict) -> None:
    """MQTT ingest: a `patch_job_progress` event from the agent."""
    ajid = str(event.get("job_id") or "")
    if not ajid:
        return
    lock = _agent_locks.setdefault(agent_name, asyncio.Lock())
    try:
        async with lock, get_async_session() as db:
            j = (await db.execute(select(PatchJobs).where(PatchJobs.agent_job_id == ajid))).scalars().first()
            if j is None or j.agent_name != agent_name or j.state in TERMINAL:
                return
            phase = str(event.get("phase") or event.get("action") or "")
            n, m = event.get("n"), event.get("m")
            detail = str(event.get("detail") or "")
            _step(j, phase, (f"({n}/{m}) " if n is not None and m else "") + detail, event.get("timestamp"), src="agent")
            j.phase = phase
            if n is not None or m is not None:
                j.progress = {"phase": phase, "n": n, "m": m, "item": event.get("item")}
            want = PHASE_STATE.get(phase)
            if want and ORDER.get(want, -1) > ORDER.get(j.state, -1):
                j.state = want
                if want == "rebooting" and not j.reboot_at:
                    j.reboot_at = _parse(event.get("timestamp")) or _now()
                if want == "verifying":
                    j.back_online_at = j.back_online_at or _now()
            if phase == "reboot_scheduled":
                d = (j.reboot or {})
                mm = re.search(r"reboot in (\d+) min", detail)
                if mm:
                    j.reboot = {**d, "delay_seconds": int(mm.group(1)) * 60, "scheduled_at": event.get("timestamp")}
            if phase == "reboot_skipped":
                j.reboot = {**(j.reboot or {}), "required": True, "skipped": True}
            if phase == "finished":
                final = str(event.get("final_state") or event.get("state") or "done")
                if isinstance(event.get("result"), dict):
                    j.result = {**(j.result or {}), **event["result"]}
                _finish(j, "failed" if final == "interrupted" else (final if final in ("done", "partial", "failed") else "done"),
                        detail if final in ("failed", "interrupted") else None, f"agent: {detail}")
                _spawn(_fetch_after_finish(j.id, agent_name, j.agent_job_id))
            await db.commit()
    except Exception as e:  # noqa: BLE001
        print(f"[patch-jobs] progress from {agent_name} not recorded: {e!r}")


async def _fetch_after_finish(job_id: int, agent_name: str, agent_job_id: str, send=None) -> None:
    """After `finished`: fetch the agent's full job record (text log, result, reboot) once."""
    await fetch_status(job_id, send=send)


async def fetch_status(job_id: int, send=None) -> dict:
    """Ask the agent for this job now (patch_job_status) and store its log / result. {"error"} on failure."""
    send = send or _send_override or _mqtt()
    async with get_async_session() as db:
        j = await db.get(PatchJobs, job_id)
        if j is None:
            return {"error": "unknown job"}
        agent_name, ajid = j.agent_name, j.agent_job_id
    try:
        reply = await send(agent_name=agent_name, command="patch_job_status", args={"job_id": ajid}, timeout=30)
    except Exception as e:  # noqa: BLE001
        return {"error": f"could not reach the broker: {getattr(e, 'detail', None) or e}"}
    if not reply:
        return {"error": "no answer from the agent within 30 s (offline?)"}
    res = reply.get("result") if isinstance(reply, dict) else None
    if not isinstance(res, dict):
        return {"error": f"unexpected answer: {str(reply)[:200]}"}
    if not res.get("success"):
        return {"error": reason(res)}
    async with get_async_session() as db:
        j = await db.get(PatchJobs, job_id)
        if j is not None:
            if res.get("log"):
                j.log = str(res["log"])[-60000:]
            if isinstance(res.get("result"), dict):
                j.result = {**(j.result or {}), **res["result"]}
            if res.get("reboot"):
                j.reboot = res["reboot"]
            if res.get("os_before") and not j.os_before:
                j.os_before = res["os_before"]
            if j.state not in TERMINAL:
                _apply_status(j, res)
            await db.commit()
    return res


# ── schedules ───────────────────────────────────────────────────────────────
def schedule_cfg(s: PatchSchedules) -> dict:
    cfg = {"frequency": s.frequency, "weekdays": s.weekdays or [], "window_start": s.window_start,
           "window_minutes": s.window_minutes, "timezone": s.timezone}
    if s.frequency == "monthly":
        cfg["monthly"] = s.monthly or {}
    return cfg


def _ring_name(s: PatchSchedules, start: datetime, ring: Optional[str]) -> str:
    return f"{s.name} - window {start.astimezone(W.zone(s.timezone)):%Y-%m-%d %H:%M}" + (f" - ring {PP.RING_LABEL[ring]}" if ring else "")


async def _schedule_batch(db, s: PatchSchedules, start: datetime, end: datetime, ring: Optional[str], cycle: str):
    scope = dict(s.scope or {})
    if ring:
        scope["ring"] = ring
    return await create_batch(db, kind="install", name=_ring_name(s, start, ring), scope=scope, params=s.params or {},
                              concurrency=s.concurrency, stop_after_failures=s.stop_after_failures, start_at=start, window_end=end,
                              schedule_id=s.id, created_by=f"schedule #{s.id}",
                              options={"policy": True, "ha_order": bool(s.ha_order), "ring": ring, "cycle": cycle})


def _queued(jobs) -> str:
    return f"{sum(1 for j in jobs if j.state == 'queued')} agent(s) queued, {sum(1 for j in jobs if j.state == 'skipped')} skipped"


async def fire_schedules(now: datetime) -> list[int]:
    """Due schedules -> one install batch each, limited to the window; a missed window is skipped, and so is a
    window that touches a blackout day (v9.16). With rings the window starts ring Test only; the following
    rings are started by advance_rings once the ring before succeeded."""
    created = []
    async with get_async_session() as db:
        due = (await db.execute(select(PatchSchedules).where(PatchSchedules.enabled.is_(True), PatchSchedules.next_run_at.isnot(None),
                                                             PatchSchedules.next_run_at <= now))).scalars().all()
        ringing = (await db.execute(select(PatchSchedules).where(PatchSchedules.ring_state.isnot(None)))).scalars().all()
        blackouts = await PP.load_blackouts(db) if due or ringing else []
        for s in due:
            cfg = schedule_cfg(s)
            start = s.next_run_at
            end = start + timedelta(minutes=int(s.window_minutes))
            try:
                nxt = W.next_window(cfg, max(end, now) + timedelta(seconds=1))
            except ValueError as e:
                s.enabled, s.last_result = False, f"disabled: {e}"
                continue
            s.next_run_at = nxt["start"] if nxt else None
            s.last_run_at = now
            if now >= end:
                s.last_result = f"window {_iso(start)} missed (the server was not running) - skipped"
                continue
            hit = PP.blackout_hit(blackouts, start, end, W.zone(s.timezone))
            if hit:
                s.last_result = (f"window {start.astimezone(W.zone(s.timezone)):%a %Y-%m-%d %H:%M} skipped: blackout {PP.blackout_text(hit)} - "
                                 "nothing was installed or restarted")
                continue
            try:
                ring = "test" if s.use_rings else None
                b, jobs = await _schedule_batch(db, s, start, end, ring, _iso(start))
                s.last_batch_id = b.id
                s.last_result = f"batch #{b.id}" + (" (ring Test)" if ring else "") + f": {_queued(jobs)}"
                if ring:
                    if s.ring_state:
                        s.last_result += f"; the cycle of {s.ring_state.get('cycle')} was not finished and is given up"
                    s.ring_state = {"cycle": _iso(start), "ring": "test", "batch_id": b.id, "start": _iso(start), "end": _iso(end)}
                created.append(b.id)
                STATS["schedules_fired"] += 1
            except Exception as e:  # noqa: BLE001
                s.last_result = f"could not create the batch: {e}"
        for s in ringing:
            try:
                bid = await advance_ring(db, s, now, blackouts)
                if bid:
                    created.append(bid)
            except Exception as e:  # noqa: BLE001
                s.last_result, s.ring_state = f"rings stopped: {e}", None
        await db.commit()
    return created


async def advance_ring(db, s: PatchSchedules, now: datetime, blackouts: list) -> Optional[int]:
    """v9.16: the next ring of a schedule's running cycle. It starts only when the batch of the ring before has
    ended AND succeeded (nothing failed, at least one machine patched; a ring without machines is passed over).
    ring_gap_days 0: at once, inside the same window. n: n days after the ring before, same local time and
    window length; a blackout day moves it to the next free day."""
    st = dict(s.ring_state or {})
    if not st or not s.enabled or not s.use_rings:
        s.ring_state = None
        return None
    b = await db.get(PatchJobBatches, st.get("batch_id"))
    if b is not None and not b.finished_at:
        return None
    ring, nxt = st.get("ring"), PP.next_ring(st.get("ring"))
    empty = b is None or not int((b.counts or {}).get("total") or 0)
    ok, why = (True, "it has no machines") if empty else PP.ring_result(b.counts, b.state)
    if not ok:
        s.last_result = (f"ring {PP.RING_LABEL.get(nxt, '-')} NOT started: ring {PP.RING_LABEL[ring]} did not succeed - {why} (batch #{b.id})"
                         if nxt else f"ring {PP.RING_LABEL[ring]} did not succeed - {why} (batch #{b.id})")
        s.ring_state = None
        return None
    if nxt is None:
        s.last_result = f"all rings done: ring {PP.RING_LABEL[ring]} - {why}"
        s.ring_state = None
        return None
    z = W.zone(s.timezone)
    gap = int(s.ring_gap_days or 0)
    if gap <= 0:
        start, end = now, _parse(st.get("end"))
        if end is None or now >= end:
            s.last_result = f"ring {PP.RING_LABEL[nxt]} NOT started: the window ended before ring {PP.RING_LABEL[ring]} had finished ({why})"
            s.ring_state = None
            return None
    else:
        run_at = _parse(st.get("run_at"))
        if run_at is None:
            prev = _parse(st.get("start")) or now
            day = prev.astimezone(z).date() + timedelta(days=gap)
            moved = 0
            while True:
                run_at = W._local_start(day, s.window_start, z)
                if not PP.blackout_hit(blackouts, run_at, run_at + timedelta(minutes=int(s.window_minutes)), z) or moved >= 31:
                    break
                day, moved = day + timedelta(days=1), moved + 1
            st["run_at"] = _iso(run_at)
            s.ring_state = st
            s.last_result = (f"ring {PP.RING_LABEL[ring]} succeeded ({why}); ring {PP.RING_LABEL[nxt]} starts {run_at.astimezone(z):%a %Y-%m-%d %H:%M}"
                             + (f" (moved {moved} day(s) past a blackout)" if moved else ""))
        if now < run_at:
            return None
        start, end = run_at, run_at + timedelta(minutes=int(s.window_minutes))
        if now >= end:
            s.last_result = f"ring {PP.RING_LABEL[nxt]} NOT started: its window {run_at.astimezone(z):%Y-%m-%d %H:%M} was missed (the server was not running)"
            s.ring_state = None
            return None
    nb, jobs = await _schedule_batch(db, s, start, end, nxt, st.get("cycle") or _iso(start))
    s.last_batch_id = nb.id
    s.last_result = f"ring {PP.RING_LABEL[ring]} succeeded ({why}); batch #{nb.id} (ring {PP.RING_LABEL[nxt]}): {_queued(jobs)}"
    s.ring_state = {"cycle": st.get("cycle"), "ring": nxt, "batch_id": nb.id, "start": _iso(start), "end": _iso(end)}
    STATS["schedules_fired"] += 1
    return nb.id


# ── rules ───────────────────────────────────────────────────────────────────
async def _rules(db) -> dict:
    from detections.engine import load_rules
    try:
        return await load_rules(db)
    except Exception:  # noqa: BLE001
        return {}


async def _raise(db, rule_id: str, agent: str, entity: str, detail: str, count: int = 1) -> bool:
    from detections.engine import raise_alert
    rules = await _rules(db)
    rule = rules.get(rule_id)
    if rule is None:
        from detections.patch_job_checks import PATCH_JOB_RULES
        rule = next((r for r in PATCH_JOB_RULES if r["rule_id"] == rule_id), {"severity": 3, "params": {}})
        rule = {**rule, "enabled": True}
    if not rule.get("enabled", True):
        return False
    try:
        return await raise_alert(db, rule_id, rule, agent, entity, detail, count=count, category="patching", phase="Maintenance")
    except Exception as e:  # noqa: BLE001
        print(f"[patch-jobs] alert {rule_id} failed: {e!r}")
        return False


async def _alert_batch(db, b: PatchJobBatches, jobs: list[PatchJobs]) -> None:
    if b.alerted:
        return
    bad = [j for j in jobs if j.state in FAILURES]
    b.alerted = True
    if not bad:
        return
    if b.kind in ("install", "rollback"):
        names = ", ".join(j.agent_name for j in bad[:8]) + (" ..." if len(bad) > 8 else "")
        what = "Patch install" if b.kind == "install" else "Patch rollback"
        await _raise(db, "PATCH-INSTALL-FAILED", bad[0].agent_name, f"patch-batch-{b.id}",
                     f"{what} batch #{b.id} ({b.name}): {len(bad)} of {len(jobs)} agent(s) failed - {names}. "
                     f"First error: {bad[0].error or '-'}. See Compliance -> Patches -> Patch jobs.", count=len(bad))
    for j in bad:
        if j.kind in ("os_upgrade",) and "OS-UPGRADE-FAILED" not in (j.alerts or {}):
            j.alerts = {**(j.alerts or {}), "OS-UPGRADE-FAILED": _iso(_now())}
            await _raise(db, "OS-UPGRADE-FAILED", j.agent_name, f"os-upgrade-{j.id}",
                         f"OS upgrade of {j.agent_name} failed: {j.error or '-'} (from {_os_text(j.os_before)}). "
                         f"Check the machine console; restore the snapshot / backup if it does not boot. Job #{j.id}.")


async def _alert_jobs(db, now: datetime) -> None:
    """PATCH-REBOOT-OVERDUE: a finished job left a required reboot undone for longer than the rule's hours,
    and the agent's latest inventory still says a reboot is pending."""
    from models.compliance_model import PatchInventory
    rules = await _rules(db)
    hours = int(((rules.get("PATCH-REBOOT-OVERDUE") or {}).get("params") or {}).get("hours", 24))
    cutoff = now - timedelta(hours=hours)
    rows = (await db.execute(select(PatchJobs).where(PatchJobs.state.in_(("done", "partial")), PatchJobs.finished_at <= cutoff,
                                                     PatchJobs.finished_at >= cutoff - timedelta(days=30),
                                                     PatchJobs.kind.in_(("install", "rollback", "os_upgrade"))))).scalars().all()
    for j in rows:
        rb = j.reboot or {}
        if not rb.get("required") or rb.get("scheduled_at") and not rb.get("skipped") and not rb.get("error"):
            continue
        if "PATCH-REBOOT-OVERDUE" in (j.alerts or {}):
            continue
        inv = await db.get(PatchInventory, j.agent_name)
        if inv is None or not inv.reboot_pending:
            continue
        j.alerts = {**(j.alerts or {}), "PATCH-REBOOT-OVERDUE": _iso(now)}
        await _raise(db, "PATCH-REBOOT-OVERDUE", j.agent_name, f"patch-job-{j.id}",
                     f"{j.agent_name}: updates installed by patch job #{j.id} need a reboot (policy '{rb.get('policy') or '?'}') and "
                     f"the machine has not restarted for {int((now - j.finished_at).total_seconds() // 3600)} h - the patches are not active yet.")


# ── control ─────────────────────────────────────────────────────────────────
async def set_batch_state(db, batch: PatchJobBatches, action: str) -> str:
    if action == "pause":
        if batch.state not in ("queued", "running"):
            raise ValueError(f"cannot pause a {batch.state} batch")
        batch.state = "paused"
    elif action == "resume":
        if batch.state != "paused":
            raise ValueError(f"cannot resume a {batch.state} batch")
        batch.state = "running"
    elif action == "cancel":
        if batch.state not in BATCH_OPEN:
            raise ValueError(f"cannot cancel a {batch.state} batch")
        batch.state = "cancelled"
        jobs = (await db.execute(select(PatchJobs).where(PatchJobs.batch_id == batch.id))).scalars().all()
        for j in jobs:
            if j.state == "queued":
                _finish(j, "cancelled", "batch cancelled")
        batch.counts = _counts(jobs)
        if not any(j.state in ACTIVE for j in jobs):
            batch.finished_at = _now()
    else:
        raise ValueError(f"unknown action {action!r}")
    await db.commit()
    return batch.state


async def retry_job(db, job: PatchJobs, created_by: Optional[str]) -> PatchJobs:
    """The same work for the same agent again: in its batch when that is still open, else a one-agent batch."""
    if job.state not in TERMINAL:
        raise ValueError(f"job #{job.id} is still {job.state}")
    if job.kind == "os_upgrade":
        raise ValueError("an OS upgrade is never retried automatically: run the pre-check again and confirm a new upgrade")
    busy = (await db.execute(select(PatchJobs).where(PatchJobs.agent_name == job.agent_name,
                                                     PatchJobs.state.in_(("queued",) + ACTIVE)))).scalars().first()
    if busy:
        raise ValueError(f"job #{busy.id} is still {busy.state} on {job.agent_name}")
    b = await db.get(PatchJobBatches, job.batch_id)
    if b is not None and b.state in BATCH_OPEN and not b.finished_at:
        j = PatchJobs(batch_id=b.id, agent_name=job.agent_name, os=job.os, kind=job.kind, state="queued", params=dict(job.params or {}),
                      created_by=created_by, steps=[], alerts={})
        db.add(j)
        await db.flush()
        j.agent_job_id = _agent_job_id(j)
        _step(j, "retry", f"queued again (retry of job #{job.id})")
        await db.commit()
        return j
    nb, jobs = await create_batch(db, kind=job.kind, name=f"Retry {job.agent_name} ({job.kind})",
                                  scope={"kind": "agents", "agents": [job.agent_name]}, params=(b.params if b else {}) or {},
                                  concurrency=1, stop_after_failures=0, created_by=created_by,
                                  per_agent={job.agent_name: dict(job.params or {})})
    if not jobs:
        raise ValueError("agent not found")
    if jobs[0].state == "skipped":
        raise ValueError(jobs[0].error)
    return jobs[0]


async def latest_os_check(db, agent_name: str) -> Optional[PatchJobs]:
    return (await db.execute(select(PatchJobs).where(PatchJobs.agent_name == agent_name, PatchJobs.kind == "os_check")
                             .order_by(PatchJobs.id.desc()).limit(1))).scalars().first()


def check_passed(j: Optional[PatchJobs], now: Optional[datetime] = None) -> tuple[bool, str]:
    """(ok, why) for 'may this agent be upgraded now': its latest pre-check passed within 24 h."""
    now = now or _now()
    if j is None:
        return False, "no OS upgrade pre-check for this agent yet - run the pre-check first"
    if j.state in ("queued",) + ACTIVE:
        return False, f"the pre-check (job #{j.id}) is still {j.state}"
    if j.state != "done" or not (j.result or {}).get("passed"):
        return False, f"the latest pre-check (job #{j.id}) did not pass" + (f": {j.error}" if j.error else "")
    if not j.finished_at or now - j.finished_at > PRECHECK_VALID:
        return False, f"the latest passed pre-check (job #{j.id}) is older than 24 h - run it again"
    return True, f"pre-check job #{j.id} passed {_iso(j.finished_at)}"


# ── views ───────────────────────────────────────────────────────────────────
def job_view(j: PatchJobs, full: bool = True) -> dict:
    elapsed = None
    if j.started_at:
        elapsed = int(((j.finished_at or _now()) - j.started_at).total_seconds())
    d = {"id": j.id, "batch_id": j.batch_id, "agent_name": j.agent_name, "os": j.os, "kind": j.kind, "state": j.state, "phase": j.phase,
         "progress": j.progress, "error": j.error, "reboot": j.reboot, "os_before": j.os_before, "os_after": j.os_after,
         "attempts": j.attempts, "created_at": _iso(j.created_at), "sent_at": _iso(j.sent_at), "started_at": _iso(j.started_at),
         "reboot_at": _iso(j.reboot_at), "back_online_at": _iso(j.back_online_at), "finished_at": _iso(j.finished_at),
         "last_event_at": _iso(j.last_event_at), "elapsed_s": elapsed, "created_by": j.created_by, "agent_job_id": j.agent_job_id,
         "has_log": bool(j.log), "alerts": j.alerts or {}}
    res = j.result or {}
    d["summary"] = {"installed": len(res.get("installed") or []), "failed": len(res.get("failed") or []),
                    "nothing_to_do": bool(res.get("nothing_to_do")), "verified": (res.get("verification") or {}).get("ok"),
                    "passed": res.get("passed"), "target": res.get("target"), "blockers": len(res.get("blockers") or [])}
    if full:
        d["steps"] = j.steps or []
        d["result"] = res
    return d


def batch_view(b: PatchJobBatches) -> dict:
    return {"id": b.id, "name": b.name, "kind": b.kind, "scope": b.scope or {}, "params": b.params or {}, "concurrency": b.concurrency,
            "stop_after_failures": b.stop_after_failures, "start_at": _iso(b.start_at), "window_end": _iso(b.window_end),
            "schedule_id": b.schedule_id, "state": b.state, "counts": b.counts or {}, "error": b.error, "created_by": b.created_by,
            "options": b.options or {},
            "created_at": _iso(b.created_at), "started_at": _iso(b.started_at), "finished_at": _iso(b.finished_at)}


def schedule_view(s: PatchSchedules, now: Optional[datetime] = None, blackouts: Optional[list] = None) -> dict:
    cfg = schedule_cfg(s)
    try:
        z = W.zone(s.timezone)
        upcoming = []
        for w in (W.windows(cfg, now or _now(), 3) if s.enabled else []):
            hit = PP.blackout_hit(blackouts or [], w["start"], w["end"], z)
            upcoming.append({"start": _iso(w["start"]), "end": _iso(w["end"]), "local": w["local"], "blackout": hit["name"] if hit else None})
        desc = W.describe(cfg)
    except ValueError as e:
        upcoming, desc = [], str(e)
    st = s.ring_state or None
    return {"id": s.id, "name": s.name, "enabled": s.enabled, "scope": s.scope or {}, "params": s.params or {}, **cfg,
            "monthly": s.monthly if s.frequency == "monthly" else None,
            "use_rings": bool(s.use_rings), "ring_gap_days": int(s.ring_gap_days or 0), "ha_order": s.ha_order is not False,
            "ring_state": {"ring": st.get("ring"), "batch_id": st.get("batch_id"), "cycle": st.get("cycle"), "run_at": st.get("run_at")} if st else None,
            "concurrency": s.concurrency, "stop_after_failures": s.stop_after_failures, "next_run_at": _iso(s.next_run_at),
            "last_run_at": _iso(s.last_run_at), "last_batch_id": s.last_batch_id, "last_result": s.last_result,
            "description": desc, "upcoming": upcoming, "created_by": s.created_by, "created_at": _iso(s.created_at),
            "updated_by": s.updated_by, "updated_at": _iso(s.updated_at)}


KIND_LABEL = {"install": "Install updates", "rollback": "Roll back", "os_check": "OS upgrade pre-check", "os_upgrade": "OS upgrade"}


def job_log_text(j: PatchJobs, b: Optional[PatchJobBatches] = None, agent: Optional[Agents] = None) -> str:
    """One plain-text log for a job: header, every server and agent step in order, the result, the agent's log."""
    lines = [f"RADIS patch job log - job #{j.id} ({KIND_LABEL.get(j.kind, j.kind)}) - {j.agent_name}",
             f"batch: #{j.batch_id}" + (f" {b.name}" if b else ""),
             f"agent job id: {j.agent_job_id}",
             f"state: {j.state}" + (f" - {j.error}" if j.error else ""),
             f"created {_iso(j.created_at) or '-'} - sent {_iso(j.sent_at) or '-'} - reboot {_iso(j.reboot_at) or '-'} - "
             f"back {_iso(j.back_online_at) or '-'} - finished {_iso(j.finished_at) or '-'} - attempts {j.attempts or 0}"]
    if b is not None:
        lines.append("parameters: " + json.dumps(b.params or {}, default=str))
    if agent is not None:
        lines.append(f"agent now: {agent.os}, version {agent.agent_version or 'unknown'}, online {bool(agent.is_active)}, last seen {_iso(agent.last_seen_at)}")
    if j.os_before or j.os_after:
        lines.append(f"OS before: {_os_text(j.os_before)} - OS now: {_os_text(j.os_after)}")
    lines += ["", "steps (server and agent):"]
    for s in (j.steps or []):
        lines.append(f"  {s.get('t') or '-':32} {s.get('src', 'server')[:6]:6} {str(s.get('step') or '?'):18} {s.get('detail') or ''}")
    if j.result:
        lines += ["", "result:", json.dumps(j.result, indent=1, default=str)[:60000]]
    if j.log:
        lines += ["", "agent log (the job's text log on the machine):", j.log.rstrip()]
    return "\n".join(lines) + "\n"
