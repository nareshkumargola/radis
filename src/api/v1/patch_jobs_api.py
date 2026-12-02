"""
api/v1/patch_jobs_api.py - v9.3 patch jobs (Compliance -> Patches -> Install updates / Patch jobs /
Schedules / OS upgrade).

POST /patching/plan                          per-agent plan + the agents' own pre-checks (analyst)
POST /patching/batches                       install updates now / at a time (analyst; audited)
GET  /patching/batches[?kind=]               batches, newest first
GET  /patching/batches/{id}                  one batch with its jobs
POST /patching/batches/{id}/{pause|resume|cancel}
GET  /patching/jobs/{id}                     one job (steps, progress, result)
GET  /patching/jobs/{id}/log                 the full text log
POST /patching/jobs/{id}/fetch               ask the agent for the job now (log, result)
POST /patching/jobs/{id}/retry               the same work again
GET  /patching/agents/{name}/jobs            one agent's patch job history
GET  /patching/agents/{name}/rollback-options   what can be rolled back (KBs / dnf transactions / apt versions)
POST /patching/rollback                      roll back one update (admin; audited)
GET  /patching/os-upgrade                    per agent: upgrade path, latest pre-check, latest upgrade
POST /patching/os-upgrade/check              step 1: pre-check (admin; audited)
POST /patching/os-upgrade/upgrade            step 2: upgrade, only after a passed pre-check < 24 h and the typed hostname (admin)
GET|POST /patching/schedules, PUT|DELETE /patching/schedules/{id}, POST /patching/schedules/preview
GET  /patching/timezones                     IANA time zones the server knows
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.jwt_auth import verify_token
from db.db import get_async_db
from models.agent_model import Agents
from models.patch_job_model import PatchJobBatches, PatchJobs, PatchSchedules
from patching import service as S
from patching import schedule as W
from patching import policy as PP
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

patch_jobs_router = APIRouter(prefix="/patching")

ADMIN = ("super_admin", "admin")
ANALYST = ("super_admin", "admin", "analyst")


def _admin(user: dict, what: str = "this") -> None:
    if user.get("role") not in ADMIN:
        raise HTTPException(403, f"only an admin can do {what}")


def _analyst(user: dict) -> None:
    if user.get("role") not in ANALYST:
        raise HTTPException(403, "only an analyst or admin can start patch jobs")


def _who(user: dict) -> str:
    return user.get("email") or user.get("sub") or "console"


def _utc(d: Optional[datetime]) -> Optional[datetime]:
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


class Reboot(BaseModel):
    policy: str = Field("if_required", pattern="^(never|if_required|always)$")
    delay_minutes: int = Field(0, ge=0, le=1440)
    message: Optional[str] = Field(None, max_length=250)


class Target(BaseModel):
    agents: Optional[list[str]] = None
    group_ids: Optional[list[int]] = None
    all: bool = False
    os: Optional[str] = Field(None, pattern="^(linux|windows)$")


def _scope(t: Target) -> dict:
    if t.all:
        return {"kind": "all", "os": t.os}
    if t.group_ids:
        return {"kind": "groups", "group_ids": [int(g) for g in t.group_ids], "os": t.os}
    if t.agents:
        return {"kind": "agents", "agents": [a.strip() for a in t.agents if a and a.strip()][:2000], "os": t.os}
    raise HTTPException(400, "give agents, group_ids or all=true")


class PlanRequest(Target):
    kind: str = Field("install", pattern="^(install|rollback|os_check|os_upgrade)$")
    params: dict = Field(default_factory=dict)
    prechecks: bool = True


@patch_jobs_router.post("/plan")
async def plan(body: PlanRequest, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Plans a patch job without starting it (analyst, admin). Per agent: OS, online, group, agent version,
    inventory counts, how many pending updates match the install scope (from the latest inventory), a skip
    reason (macOS / unknown OS / a job already open on that agent) and - with `prechecks` (default) - the
    agent's own pre-checks over MQTT (`patch_precheck`, 45 s, online agents in parallel): privileges
    (SYSTEM / root), free disk, pending reboot, battery / AC, package manager present and not locked
    (Windows: installer busy), each ok | warn | fail. Also returns `pending_items`: the union of pending
    KBs / packages of these agents for the 'specific updates' picker."""
    _analyst(user)
    scope = _scope(body)
    try:
        params = S.validate_params(body.kind, body.params) if body.params else {}
    except ValueError as e:
        raise HTTPException(422, str(e))
    data = await S.plan(db, body.kind, scope, params, run_prechecks=body.prechecks)
    return standard_success_response(data=data, message="plan")


class BatchRequest(Target):
    name: Optional[str] = Field(None, max_length=200)
    params: dict = Field(default_factory=dict)
    concurrency: int = Field(5, ge=1, le=100)
    stop_after_failures: int = Field(3, ge=0, le=1000)
    start_at: Optional[datetime] = None
    window_minutes: Optional[int] = Field(None, ge=15, le=1440)
    ring: Optional[str] = Field(None, pattern="^(test|pilot|production)$", description="v9.16: only the machines of this ring")
    ha_order: bool = True
    blackout_acknowledged: bool = Field(False, description="v9.16: start although today is a blackout day")


SCOPE_LABEL = {"security": "security updates", "critical_important": "critical + important", "all": "all updates", "items": "selected updates"}


@patch_jobs_router.post("/batches", status_code=201)
async def create_batch(body: BatchRequest, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Starts installing updates (analyst, admin; audited). Target: `agents` (names, e.g. the rows selected on
    the Patches tab) | `group_ids` | `all`, optionally one `os`. `params`: scope security | critical_important |
    all | items (+ `items`: KBs / package names), reboot {policy never | if_required | always, delay_minutes,
    message shown to signed-in Windows users}. `concurrency` agents at a time, `stop_after_failures` (0 = never),
    `start_at` (run at a time; default now) and `window_minutes` (agents not started before start_at + window
    are skipped). The loop sends `patch_install` to online agents; offline ones wait (24 h, or until the window
    ends). Returns the batch with one job per agent (skipped ones say why).
    v9.16: the patch policy applies - an excepted machine is skipped, deferred and excepted updates are held
    back (not when you picked updates by name), machines of one HA set go one at a time (`ha_order`), `ring`
    limits the batch to one ring, and on a blackout day the call answers 409 unless `blackout_acknowledged`."""
    _analyst(user)
    scope = _scope(body)
    try:
        params = S.validate_params("install", body.params)
    except ValueError as e:
        raise HTTPException(422, str(e))
    start = _utc(body.start_at)
    end = (start or datetime.now(timezone.utc)) + timedelta(minutes=body.window_minutes) if body.window_minutes else None
    if body.ring:
        scope["ring"] = body.ring
    t0 = start or datetime.now(timezone.utc)
    try:
        zone = W.zone((await PP.get_policy(db))["timezone"])
    except ValueError:
        zone = timezone.utc
    hit = PP.blackout_hit(await PP.load_blackouts(db), t0, end or t0 + timedelta(hours=4), zone)
    if hit and not body.blackout_acknowledged:
        raise HTTPException(409, f"{t0.astimezone(zone):%d %b %Y} is a blackout day: {PP.blackout_text(hit)}. Nothing was started. To patch anyway, "
                                 "confirm it (blackout_acknowledged).")
    p = await S.plan(db, "install", scope, params, run_prechecks=False)
    if not p["agents"]:
        raise HTTPException(400, "no agents match this selection")
    name = (body.name or "").strip() or f"Install {SCOPE_LABEL[params['scope']]} - " + (
        scope["agents"][0] if scope["kind"] == "agents" and len(scope["agents"]) == 1 else f"{len(p['agents'])} agents")
    b, jobs = await S.create_batch(db, kind="install", name=name, scope=scope, params=params, concurrency=body.concurrency,
                                   stop_after_failures=body.stop_after_failures, start_at=start, window_end=end, created_by=_who(user),
                                   options={"policy": True, "ha_order": body.ha_order, "ring": body.ring})
    await audit(db, request, actor=user, action="patching.install", target_type="patch_batch", target_id=b.id,
                detail={"name": name, "scope": scope, "params": params, "agents": len(jobs), "start_at": S._iso(start), "window_end": S._iso(end),
                        "blackout_overridden": hit["name"] if hit else None})
    return standard_success_response(data={**S.batch_view(b), "jobs": [S.job_view(j, False) for j in jobs]},
                                     message=f"patch batch #{b.id}: {sum(1 for j in jobs if j.state == 'queued')} agent(s) queued, "
                                             f"{sum(1 for j in jobs if j.state == 'skipped')} skipped")


@patch_jobs_router.get("/batches")
async def list_batches(kind: Optional[str] = Query(None, pattern="^(install|rollback|os_check|os_upgrade)$"),
                       limit: int = Query(50, ge=1, le=500), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Patch job batches, newest first (optionally one `kind`): id, name, kind, scope, params, concurrency,
    stop_after_failures, start_at, window_end, schedule_id, state (queued | running | paused | done | cancelled |
    stopped), counts {total, queued, active, rebooting, done, partial, failed, offline, skipped, cancelled},
    error, created_by / at, started / finished."""
    q = select(PatchJobBatches).order_by(PatchJobBatches.id.desc()).limit(limit)
    if kind:
        q = q.where(PatchJobBatches.kind == kind)
    rows = (await db.execute(q)).scalars().all()
    return standard_success_response(data=[S.batch_view(b) for b in rows], message="patch batches")


@patch_jobs_router.get("/batches/{bid}")
async def get_batch(bid: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One batch with its jobs: per agent the state, the agent's last phase and progress (n / m and the update
    being installed), every server and agent step, the result (installed / failed updates, verification after
    the reboot, leapp inhibitors), the reboot record and elapsed seconds. Poll it (5 s) for live progress."""
    b = await db.get(PatchJobBatches, bid)
    if b is None:
        raise HTTPException(404, "batch not found")
    jobs = (await db.execute(select(PatchJobs).where(PatchJobs.batch_id == bid).order_by(PatchJobs.id))).scalars().all()
    return standard_success_response(data={**S.batch_view(b), "jobs": [S.job_view(j) for j in jobs]}, message="patch batch")


@patch_jobs_router.post("/batches/{bid}/{action}")
async def batch_action(bid: int, action: str, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """`pause` (stop sending; running agents finish), `resume`, `cancel` (queued agents are cancelled; agents
    already installing finish and are verified). Install batches: analyst or admin; rollback and OS upgrade
    batches: admin. 409 when the batch state does not allow it. Audited."""
    if action not in ("pause", "resume", "cancel"):
        raise HTTPException(404, "unknown action")
    b = await db.get(PatchJobBatches, bid)
    if b is None:
        raise HTTPException(404, "batch not found")
    _analyst(user) if b.kind == "install" else _admin(user, f"{action} a {b.kind} batch")
    try:
        state = await S.set_batch_state(db, b, action)
    except ValueError as e:
        raise HTTPException(409, str(e))
    await audit(db, request, actor=user, action=f"patching.batch_{action}", target_type="patch_batch", target_id=bid, detail={"state": state, "kind": b.kind})
    return standard_success_response(data=S.batch_view(b), message=f"batch #{bid} {state}")


async def _job(db, job_id: int) -> PatchJobs:
    j = await db.get(PatchJobs, job_id)
    if j is None:
        raise HTTPException(404, "unknown job")
    return j


@patch_jobs_router.get("/jobs/{job_id}")
async def get_job(job_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One patch job with steps, progress, result, reboot record and OS before / after."""
    return standard_success_response(data=S.job_view(await _job(db, job_id)), message="patch job")


@patch_jobs_router.get("/jobs/{job_id}/log")
async def job_log(job_id: int, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The complete log of one patch job as plain text: header, parameters, every server and agent step in order
    (sent, accepted, searching, downloading n/m, installing n/m with names, reboot scheduled / started, back
    online, post-scan, verified), the result as JSON and the agent's own text log (package manager / Windows
    Update output). `Content-Disposition` names the file for a download."""
    j = await _job(db, job_id)
    b = await db.get(PatchJobBatches, j.batch_id)
    a = (await db.execute(select(Agents).where(Agents.agent_name == j.agent_name))).scalars().first()
    return PlainTextResponse(S.job_log_text(j, b, a), headers={"Content-Disposition": f'inline; filename="patch-job-{j.id}-{j.agent_name}.log"'})


@patch_jobs_router.post("/jobs/{job_id}/fetch")
async def job_fetch(job_id: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Asks the agent for this job now (`patch_job_status`, 30 s) and stores its text log, result and reboot
    record on the job (analyst, admin; audited). 409 when the agent does not answer or does not know the job."""
    _analyst(user)
    j = await _job(db, job_id)
    res = await S.fetch_status(j.id)
    if res.get("error"):
        raise HTTPException(409, res["error"])
    await audit(db, request, actor=user, action="patching.fetch_log", target_type="patch_job", target_id=j.id)
    return standard_success_response(data={"job_id": j.id, "state": res.get("state"), "phase": res.get("phase")}, message="job status fetched from the agent")


@patch_jobs_router.post("/jobs/{job_id}/retry", status_code=201)
async def job_retry(job_id: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Queues the same work for the same agent again: in its batch when that is still open, else as a new
    one-agent batch (install: analyst or admin; rollback / pre-check: admin; an OS upgrade is never retried -
    run the pre-check and confirm again). 409 while a job is open on that agent. Audited."""
    j = await _job(db, job_id)
    _analyst(user) if j.kind == "install" else _admin(user, f"retry a {j.kind} job")
    try:
        nj = await S.retry_job(db, j, _who(user))
    except ValueError as e:
        raise HTTPException(409, str(e))
    await audit(db, request, actor=user, action="patching.retry", target_type="patch_job", target_id=j.id, detail={"new_job": nj.id, "batch_id": nj.batch_id})
    return standard_success_response(data=S.job_view(nj), message=f"{j.agent_name} queued again (job #{nj.id})")


@patch_jobs_router.get("/agents/{name}/jobs")
async def agent_jobs(name: str, limit: int = Query(30, ge=1, le=200), db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """One agent's patch jobs (install, rollback, OS pre-check, OS upgrade), newest first, with steps and results."""
    rows = (await db.execute(select(PatchJobs).where(PatchJobs.agent_name == name).order_by(PatchJobs.id.desc()).limit(limit))).scalars().all()
    return standard_success_response(data=[S.job_view(j) for j in rows], message="agent patch jobs")


@patch_jobs_router.get("/agents/{name}/rollback-options")
async def rollback_options(name: str, transaction_id: Optional[int] = Query(None, ge=1), package: Optional[str] = Query(None, max_length=128),
                           db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """What can be rolled back on this agent. Windows: the installed KBs from the latest inventory, each with a
    `removable` hint (servicing stack updates never; cumulative updates often only with DISM). Linux: asks the
    agent (`patch_history`): dnf / yum transactions (or, with `transaction_id`, that transaction's packages), or for
    an apt `package` the previous version from dpkg.log, every version installable right now (`available`: the
    repository + the local .deb cache) and, for a kernel, the kernels still installed on the machine
    (`installed_kernels`: bootable without any download)."""
    from models.compliance_model import PatchItems
    a = (await db.execute(select(Agents).where(Agents.agent_name == name))).scalars().first()
    if a is None:
        raise HTTPException(404, "unknown agent")
    osn = S.os_key(a.os)
    if osn == "windows":
        rows = (await db.execute(select(PatchItems).where(PatchItems.agent_name == name, PatchItems.kind == "installed")
                                 .order_by(PatchItems.date.desc().nullslast()).limit(500))).scalars().all()
        items = []
        for i in rows:
            if not (i.item_id or "").upper().startswith("KB"):
                continue
            t = (i.title or "").lower()
            removable, note = True, None
            if "servicing stack" in t:
                removable, note = False, "servicing stack updates cannot be removed"
            elif "cumulative update" in t:
                note = "cumulative updates that include the servicing stack can often only be removed with DISM"
            elif "definition" in t or "security intelligence" in t:
                removable, note = False, "Defender definitions are not uninstalled (they are replaced by the next update)"
            items.append({"kb": i.item_id, "title": i.title, "installed_on": S._iso(i.date), "removable": removable, "note": note})
        return standard_success_response(data={"agent_name": name, "os": osn, "tool": "wusa", "items": items}, message="rollback options")
    if not a.is_active:
        raise HTTPException(409, "the agent is offline - the transaction list comes from the machine")
    args = {}
    if transaction_id:
        args["transaction_id"] = transaction_id
    if package:
        args["package"] = package
    send = S._send_override or S._mqtt()
    reply = await send(agent_name=name, command="patch_history", args=args, timeout=60)
    if not reply:
        raise HTTPException(504, "agent did not answer within 60 s")
    res = reply.get("result") if isinstance(reply, dict) else None
    if not isinstance(res, dict) or not res.get("success"):
        raise HTTPException(409, S.reason(res or {}))
    return standard_success_response(data={"agent_name": name, "os": osn, **{k: v for k, v in res.items() if k != "success"}},
                                     message="rollback options")


class RollbackRequest(BaseModel):
    agent_name: str = Field(..., min_length=1, max_length=200)
    kb: Optional[str] = Field(None, pattern=r"^[Kk][Bb]\d{5,8}$")
    transaction_id: Optional[int] = Field(None, ge=1)
    package: Optional[str] = Field(None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}$")
    title: Optional[str] = Field(None, max_length=300)
    version: Optional[str] = Field(None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.+:~-]{0,159}$")   # apt: roll back to this exact version
    action: Optional[str] = Field(None, pattern=r"^boot_kernel$")                             # kernel: boot an installed older kernel
    kernel: Optional[str] = Field(None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.+~-]{0,119}$")      # the installed release to boot
    reboot: Reboot = Field(default_factory=Reboot)


@patch_jobs_router.post("/rollback", status_code=201)
async def rollback(body: RollbackRequest, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Rolls back one update on one agent (admin only; audited; the console confirms in the page first).
    Windows: `kb` -> `wusa /uninstall /kb:<n> /quiet /norestart` (servicing stack updates are refused, combined
    cumulative updates that wusa cannot remove are reported with the DISM alternative). dnf / yum:
    `transaction_id` -> `dnf history undo <id>`. Debian / Ubuntu: `package` -> `apt-get install
    pkg=<previous version>` when that version is still in the repository or the apt cache; `package` + `version`
    rolls back to that exact version instead; `action: "boot_kernel"` + `kernel` boots an installed older kernel
    via GRUB (no download). `reboot` policy as for installs. The job is verified with a fresh inventory (after the
    reboot when one happens)."""
    _admin(user, "roll back updates")
    a = (await db.execute(select(Agents).where(Agents.agent_name == body.agent_name))).scalars().first()
    if a is None:
        raise HTTPException(404, "unknown agent")
    osn = S.os_key(a.os)
    if osn == "windows" and not body.kb:
        raise HTTPException(422, "Windows: give the KB to remove")
    if osn == "linux" and not (body.transaction_id or body.package or (body.action == "boot_kernel" and body.kernel)):
        raise HTTPException(422, "Linux: give the dnf / yum transaction_id, the apt package, or action boot_kernel with a kernel")
    raw = {"kb": body.kb.upper() if body.kb else None, "transaction_id": body.transaction_id, "package": body.package,
           "title": body.title, "version": body.version, "action": body.action, "kernel": body.kernel,
           "reboot": body.reboot.model_dump()}
    try:
        params = S.validate_params("rollback", raw)
    except ValueError as e:
        raise HTTPException(422, str(e))
    if params.get("action") == "boot_kernel":
        what = f"kernel {params.get('kernel')}"
    elif params.get("kb"):
        what = params["kb"]
    elif params.get("transaction_id"):
        what = f"transaction {params['transaction_id']}"
    else:
        what = f"package {params.get('package')}" + (f" to {params['version']}" if params.get("version") else "")
    b, jobs = await S.create_batch(db, kind="rollback", name=f"Roll back {what} on {body.agent_name}",
                                   scope={"kind": "agents", "agents": [body.agent_name]}, params=params, concurrency=1,
                                   stop_after_failures=0, created_by=_who(user))
    if jobs and jobs[0].state == "skipped":
        raise HTTPException(409, jobs[0].error)
    await audit(db, request, actor=user, action="patching.rollback", target_type="agent", target_id=body.agent_name,
                detail={"batch_id": b.id, "params": params})
    return standard_success_response(data={**S.batch_view(b), "jobs": [S.job_view(j) for j in jobs]}, message=f"rollback of {what} queued (batch #{b.id})")


# ── OS version upgrade ───────────────────────────────────────────────────────
@patch_jobs_router.get("/os-upgrade")
async def os_upgrade_status(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Per enrolled agent: OS (inventory name / version), online, the latest OS upgrade pre-check (state, passed,
    finished, valid until = finished + 24 h, target, blockers, leapp inhibitors with remediation hints and
    commands) and the latest upgrade job (state, phase, OS before / after). `can_upgrade` + `why` say whether
    step 2 is allowed now."""
    from models.compliance_model import PatchInventory
    agents = [a for a in (await db.execute(select(Agents).order_by(Agents.agent_name))).scalars().all()
              if a.deactivated_at is None and (a.status or "") not in ("removed", "uninstalled")]
    inv = {r.agent_name: r for r in (await db.execute(select(PatchInventory))).scalars().all()}
    jobs = (await db.execute(select(PatchJobs).where(PatchJobs.kind.in_(("os_check", "os_upgrade"))).order_by(PatchJobs.id.desc()))).scalars().all()
    latest: dict = {}
    for j in jobs:
        latest.setdefault((j.agent_name, j.kind), j)
    out = []
    now = datetime.now(timezone.utc)
    for a in agents:
        r = inv.get(a.agent_name)
        chk = latest.get((a.agent_name, "os_check"))
        up = latest.get((a.agent_name, "os_upgrade"))
        ok, why = S.check_passed(chk, now)
        if up and up.state in ("queued",) + S.ACTIVE:
            ok, why = False, f"an upgrade (job #{up.id}) is {up.state}"
        res = (chk.result or {}) if chk else {}
        out.append({"agent_name": a.agent_name, "host_name": a.host_name, "os": S.os_key(a.os), "online": bool(a.is_active),
                    "os_name": (r.os_name if r else None) or a.os, "os_version": r.os_version if r else None,
                    "os_build": r.os_build if r else None,
                    "check": None if chk is None else {"job_id": chk.id, "batch_id": chk.batch_id, "state": chk.state, "phase": chk.phase,
                                                       "passed": res.get("passed"), "finished_at": S._iso(chk.finished_at),
                                                       "valid_until": S._iso(chk.finished_at + S.PRECHECK_VALID) if chk.finished_at and res.get("passed") else None,
                                                       "target": res.get("target"), "path": res.get("path"), "blockers": res.get("blockers") or [],
                                                       "report": res.get("report"), "prechecks": res.get("prechecks"), "error": chk.error,
                                                       "method": (chk.params or {}).get("method"), "offered": res.get("offered"), "compat": res.get("compat")},
                    "upgrade": None if up is None else {"job_id": up.id, "batch_id": up.batch_id, "state": up.state, "phase": up.phase,
                                                        "error": up.error, "os_before": up.os_before, "os_after": up.os_after,
                                                        "started_at": S._iso(up.started_at), "finished_at": S._iso(up.finished_at),
                                                        "reboot_at": S._iso(up.reboot_at)},
                    "can_upgrade": ok, "why": why})
    return standard_success_response(data={"agents": out, "precheck_valid_hours": int(S.PRECHECK_VALID.total_seconds() // 3600)},
                                     message="OS upgrade status")


class OsCheckRequest(BaseModel):
    agents: list[str] = Field(..., min_length=1, max_length=200)
    method: str = Field("auto", pattern="^(auto|iso)$")
    iso_path: Optional[str] = Field(None, max_length=400)
    target: Optional[str] = Field(None, pattern=r"^\d+\.\d+$")


@patch_jobs_router.post("/os-upgrade/check", status_code=201)
async def os_upgrade_check(body: OsCheckRequest, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Step 1 of an OS version upgrade (admin; audited): the pre-check job. Oracle Linux / RHEL / Alma / Rocky
    7->8, 8->9: installs `leapp-upgrade` from the vendor repository when missing, runs `leapp preupgrade` and
    returns the inhibitors from /var/log/leapp/leapp-report.json. Ubuntu: `do-release-upgrade -c` (+ pending
    reboot / pending updates). Windows: `method` auto = the feature update Windows Update offers (Upgrades
    category), iso = `setup.exe /auto upgrade /quiet /noreboot /compat scanonly` from `iso_path` (a folder,
    setup.exe or an .iso that is mounted). Changes nothing on the machine except installing leapp. `target`
    (e.g. 9.4) is passed to leapp."""
    _admin(user, "OS upgrades")
    raw = {"method": body.method, "iso_path": body.iso_path, "target": body.target}
    try:
        params = S.validate_params("os_check", raw)
    except ValueError as e:
        raise HTTPException(422, str(e))
    names = [n.strip() for n in body.agents if n.strip()]
    b, jobs = await S.create_batch(db, kind="os_check", name=f"OS upgrade pre-check - {names[0] if len(names) == 1 else f'{len(names)} agents'}",
                                   scope={"kind": "agents", "agents": names}, params=params, concurrency=10, stop_after_failures=0,
                                   created_by=_who(user))
    if not jobs:
        raise HTTPException(404, "no such agent")
    await audit(db, request, actor=user, action="patching.os_check", target_type="patch_batch", target_id=b.id, detail={"agents": names, "params": params})
    return standard_success_response(data={**S.batch_view(b), "jobs": [S.job_view(j) for j in jobs]}, message=f"pre-check queued (batch #{b.id})")


class OsUpgradeRequest(BaseModel):
    agent_name: str = Field(..., min_length=1, max_length=200)
    confirm_hostname: str = Field(..., min_length=1, max_length=255)
    reboot: Reboot = Field(default_factory=lambda: Reboot(policy="always", delay_minutes=1))
    acknowledge_backup: bool = False


@patch_jobs_router.post("/os-upgrade/upgrade", status_code=201)
async def os_upgrade(body: OsUpgradeRequest, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Step 2 of an OS version upgrade (admin; audited). Allowed only when the agent's latest pre-check passed
    within 24 h, no upgrade is open on it, `confirm_hostname` equals the machine's host name (or the agent name
    when no host name is known; case-insensitive) and `acknowledge_backup` is true (a VM snapshot / backup was
    taken). Uses the method / ISO path / target of that pre-check. The machine restarts per `reboot` (leapp and
    feature updates finish during the restart; it is offline for 30-90 min) and the job verifies the new OS
    version when the agent is back. 409 with the reason otherwise."""
    _admin(user, "OS upgrades")
    a = (await db.execute(select(Agents).where(Agents.agent_name == body.agent_name))).scalars().first()
    if a is None:
        raise HTTPException(404, "unknown agent")
    expected = (a.host_name or a.agent_name or "").strip()
    if body.confirm_hostname.strip().lower() != expected.lower():
        raise HTTPException(409, f"type the host name of the machine exactly ({len(expected)} characters) to confirm the upgrade")
    if not body.acknowledge_backup:
        raise HTTPException(409, "confirm that a VM snapshot or backup of this machine was taken")
    chk = await S.latest_os_check(db, a.agent_name)
    ok, why = S.check_passed(chk)
    if not ok:
        raise HTTPException(409, why)
    open_up = (await db.execute(select(PatchJobs).where(PatchJobs.agent_name == a.agent_name, PatchJobs.kind == "os_upgrade",
                                                        PatchJobs.state.in_(("queued",) + S.ACTIVE)))).scalars().first()
    if open_up:
        raise HTTPException(409, f"an upgrade (job #{open_up.id}) is already {open_up.state}")
    raw = {**{k: v for k, v in (chk.params or {}).items() if k in ("method", "iso_path", "target")},
           **{k: v for k, v in ((await db.get(PatchJobBatches, chk.batch_id)).params or {}).items() if k in ("method", "iso_path", "target")},
           "reboot": body.reboot.model_dump()}
    try:
        params = S.validate_params("os_upgrade", raw)
    except ValueError as e:
        raise HTTPException(422, str(e))
    target = (chk.result or {}).get("target")
    b, jobs = await S.create_batch(db, kind="os_upgrade", name=f"OS upgrade {a.agent_name}" + (f" -> {target}" if target else ""),
                                   scope={"kind": "agents", "agents": [a.agent_name]}, params=params, concurrency=1, stop_after_failures=0,
                                   created_by=_who(user), per_agent={a.agent_name: {"precheck_job_id": chk.agent_job_id, "precheck_id": chk.id}})
    if jobs and jobs[0].state == "skipped":
        raise HTTPException(409, jobs[0].error)
    await audit(db, request, actor=user, action="patching.os_upgrade", target_type="agent", target_id=a.agent_name,
                detail={"batch_id": b.id, "precheck_job": chk.id, "target": target, "params": params, "confirmed_hostname": expected})
    return standard_success_response(data={**S.batch_view(b), "jobs": [S.job_view(j) for j in jobs]},
                                     message=f"OS upgrade of {a.agent_name} queued (batch #{b.id}) - the machine will be offline for a long time")


# ── schedules ───────────────────────────────────────────────────────────────
class ScheduleIn(Target):
    name: str = Field(..., min_length=1, max_length=200)
    enabled: bool = True
    params: dict = Field(default_factory=dict)
    frequency: str = Field("weekly", pattern="^(daily|weekly|monthly)$")
    weekdays: list[int] = Field(default_factory=list)
    monthly: Optional[dict] = Field(None, description="v9.16, for frequency monthly: {type: nth_weekday, nth 1-4, weekday 0-6, offset_days 0-27} | "
                                                      "{type: last_weekday, weekday} | {type: day, day 1-31}, plus months [1-12] (empty = every month)")
    window_start: str = Field("02:00", pattern=r"^\d{2}:\d{2}$")
    window_minutes: int = Field(180, ge=15, le=1440)
    timezone: str = Field("UTC", max_length=64)
    concurrency: int = Field(5, ge=1, le=100)
    stop_after_failures: int = Field(3, ge=0, le=1000)
    use_rings: bool = Field(False, description="v9.16: Test, then Pilot, then Production - each ring only after the one before succeeded")
    ring_gap_days: int = Field(0, ge=0, le=30, description="0 = one ring after the other inside the same window; n = n days later at the same time")
    ha_order: bool = Field(True, description="v9.16: machines of the same HA set one at a time, the next only after the one before is patched and connected again")


class PreviewIn(BaseModel):
    frequency: str = Field("weekly", pattern="^(daily|weekly|monthly)$")
    weekdays: list[int] = Field(default_factory=list)
    monthly: Optional[dict] = None
    window_start: str = Field("02:00", max_length=5)
    window_minutes: int = Field(180, ge=15, le=1440)
    timezone: str = Field("UTC", max_length=64)
    count: int = Field(5, ge=1, le=20)


def _cfg(body) -> dict:
    try:
        return W.validate(body.frequency, body.weekdays, body.window_start, body.window_minutes, body.timezone, body.monthly)
    except ValueError as e:
        raise HTTPException(422, str(e))


@patch_jobs_router.post("/schedules/preview")
async def schedule_preview(body: PreviewIn, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """The next `count` maintenance windows of a schedule definition (start / end in UTC and the local start in its
    time zone, DST-aware) and a one-line description. v9.16: monthly rules, and `blackout` = the name of the
    blackout a window touches (that window will be skipped). 422 for an unknown time zone, bad window or rule."""
    cfg = _cfg(body)
    ws = W.windows(cfg, datetime.now(timezone.utc), body.count)
    blackouts = await PP.load_blackouts(db)
    z = W.zone(cfg["timezone"])
    out = []
    for w in ws:
        hit = PP.blackout_hit(blackouts, w["start"], w["end"], z)
        out.append({"start": S._iso(w["start"]), "end": S._iso(w["end"]), "local": w["local"], "blackout": hit["name"] if hit else None})
    return standard_success_response(data={"description": W.describe(cfg), "windows": out}, message="preview")


@patch_jobs_router.get("/timezones")
async def timezones(user: dict = Depends(verify_token)):
    """The IANA time zones the server can schedule in (sorted)."""
    from zoneinfo import available_timezones
    zs = sorted(z for z in available_timezones() if "/" in z and not z.startswith(("Etc/", "SystemV/", "posix/", "right/")))
    return standard_success_response(data=["UTC"] + zs, message="time zones")


@patch_jobs_router.get("/schedules")
async def list_schedules(db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Patch schedules: name, enabled, target, install params (scope, items, reboot), frequency, weekdays, window
    start (local), length, time zone, concurrency, stop after failures, next run (UTC), the next three windows,
    last run / batch / result."""
    rows = (await db.execute(select(PatchSchedules).order_by(PatchSchedules.id))).scalars().all()
    blackouts = await PP.load_blackouts(db)
    return standard_success_response(data=[S.schedule_view(s, blackouts=blackouts) for s in rows], message="patch schedules")


def _apply_schedule(s: PatchSchedules, body: ScheduleIn, user: dict) -> None:
    cfg = _cfg(body)
    try:
        params = S.validate_params("install", body.params)
    except ValueError as e:
        raise HTTPException(422, str(e))
    s.name, s.enabled, s.scope, s.params = body.name.strip(), body.enabled, _scope(body), params
    s.frequency, s.weekdays, s.window_start, s.window_minutes, s.timezone = cfg["frequency"], cfg["weekdays"], cfg["window_start"], cfg["window_minutes"], cfg["timezone"]
    s.concurrency, s.stop_after_failures = body.concurrency, body.stop_after_failures
    s.monthly = cfg.get("monthly")
    if (bool(s.use_rings), int(s.ring_gap_days or 0)) != (body.use_rings, body.ring_gap_days) or not body.enabled:
        s.ring_state = None                                # a changed ring plan does not continue an old cycle
    s.use_rings, s.ring_gap_days, s.ha_order = body.use_rings, body.ring_gap_days, body.ha_order
    nxt = W.next_window(cfg, datetime.now(timezone.utc)) if body.enabled else None
    s.next_run_at = nxt["start"] if nxt else None


@patch_jobs_router.post("/schedules", status_code=201)
async def create_schedule(body: ScheduleIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Creates a recurring patch schedule (admin; audited): target (agents / groups / all, OS), install params,
    daily or weekly (weekdays 0 = Monday) with a window start HH:MM in an IANA time zone and its length; each
    window creates one install batch limited to the window (agents not started inside it are skipped; a window
    missed while the server was down is skipped)."""
    _admin(user, "patch schedules")
    s = PatchSchedules(created_by=_who(user))
    _apply_schedule(s, body, user)
    db.add(s)
    await db.flush()
    await audit(db, request, actor=user, action="patching.schedule_create", target_type="patch_schedule", target_id=s.id,
                detail={"name": s.name, "scope": s.scope, "params": s.params, "cfg": S.schedule_cfg(s)}, commit=False)
    await db.commit()
    return standard_success_response(data=S.schedule_view(s, blackouts=await PP.load_blackouts(db)), message=f"schedule '{s.name}' saved")


@patch_jobs_router.put("/schedules/{sid}")
async def update_schedule(sid: int, body: ScheduleIn, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Replaces a schedule's definition (admin; audited); the next run is recomputed."""
    _admin(user, "patch schedules")
    s = await db.get(PatchSchedules, sid)
    if s is None:
        raise HTTPException(404, "schedule not found")
    _apply_schedule(s, body, user)
    s.updated_by, s.updated_at = _who(user), datetime.now(timezone.utc)
    await audit(db, request, actor=user, action="patching.schedule_update", target_type="patch_schedule", target_id=s.id,
                detail={"name": s.name, "enabled": s.enabled, "scope": s.scope, "params": s.params, "cfg": S.schedule_cfg(s)}, commit=False)
    await db.commit()
    return standard_success_response(data=S.schedule_view(s, blackouts=await PP.load_blackouts(db)), message=f"schedule '{s.name}' saved")


@patch_jobs_router.delete("/schedules/{sid}")
async def delete_schedule(sid: int, request: Request, db: AsyncSession = Depends(get_async_db), user: dict = Depends(verify_token)):
    """Deletes a schedule (admin; audited). Batches it already created are kept."""
    _admin(user, "patch schedules")
    s = await db.get(PatchSchedules, sid)
    if s is None:
        raise HTTPException(404, "schedule not found")
    name = s.name
    await db.delete(s)
    await audit(db, request, actor=user, action="patching.schedule_delete", target_type="patch_schedule", target_id=sid, detail={"name": name}, commit=False)
    await db.commit()
    return standard_success_response(data={"id": sid}, message=f"schedule '{name}' deleted")
