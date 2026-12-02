"""Settings → Data retention (v9.38.x).

/admin/retention                  GET   per-feature policy + size on disk, row estimate, oldest/newest, and the grand total
/admin/retention/summary          GET   total retained size + rows (for the dashboard tile)
/admin/retention/{domain}         PUT   set how many days to keep this feature's data, and whether purge enforces it
/admin/retention/{domain}/purge   POST  delete this feature's data older than N days (defaults to the policy) now

All of /admin/* is gated by the "settings" resource; writes also require the write action.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from auth.rbac import Principal, require
from db.db import get_async_db
from retention import service as R
from schemas.v1.standard_schema import standard_success_response
from utils.audit import audit

retention_router = APIRouter(prefix="/admin/retention")


class PolicyIn(BaseModel):
    retention_days: int = Field(..., ge=1, le=3650)
    enabled: bool = True


class PurgeIn(BaseModel):
    older_than_days: Optional[int] = Field(None, ge=1, le=3650)


@retention_router.get("")
async def list_retention(db: AsyncSession = Depends(get_async_db),
                         p: Principal = Depends(require("settings"))):
    return standard_success_response(data=await R.stats(db))


@retention_router.get("/summary")
async def retention_summary(db: AsyncSession = Depends(get_async_db),
                            p: Principal = Depends(require("settings"))):
    return standard_success_response(data=await R.summary(db))


@retention_router.put("/{domain}")
async def set_retention(domain: str, body: PolicyIn, request: Request,
                        db: AsyncSession = Depends(get_async_db),
                        p: Principal = Depends(require("settings", "write"))):
    out = await R.set_policy(db, domain, body.retention_days, body.enabled, user=p.email)
    await audit(db, request, action="retention.policy",
                actor={"id": p.user_id, "email": p.email, "role": p.tier},
                target_type="domain", target_id=domain,
                detail={"retention_days": out["retention_days"], "enabled": out["enabled"]})
    return standard_success_response(data=out)


@retention_router.post("/{domain}/purge")
async def purge_retention(domain: str, body: PurgeIn, request: Request,
                          db: AsyncSession = Depends(get_async_db),
                          p: Principal = Depends(require("settings", "write"))):
    out = await R.purge(db, domain, body.older_than_days)
    await audit(db, request, action="retention.purge",
                actor={"id": p.user_id, "email": p.email, "role": p.tier},
                target_type="domain", target_id=domain,
                detail={"deleted": out["deleted"], "older_than_days": out["older_than_days"]})
    return standard_success_response(data=out)
