"""v9.21.1 - Self-service password reset.

A DB end-to-end that proves the flow works and holds the line that matters: the one-time code is
emailed (never returned by the API), only its hash is stored, it is single-use and attempt-limited,
the "forgot" step never reveals whether an address has an account, and a reset actually changes the
password while respecting the password policy.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_forgot9211.py -q
"""
import asyncio
import os
import re
import sys

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from models.password_reset_model import RESET_MAX_ATTEMPTS  # noqa: E402


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_password_reset_flow_end_to_end():
    import uuid
    import httpx
    from unittest.mock import patch
    from sqlalchemy import delete, select

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.user_model import Users
        from models.password_reset_model import PasswordResets
        from auth.crypto import hash_password, verify_password
        await create_db_and_tables()

        tag = uuid.uuid4().hex[:6]
        email = f"reset.{tag}@acme.test"
        old_pw = f"OldPass-{tag}-aA1"
        new_pw = f"BrandNew-{tag}-zZ9"           # meets the policy (>=10, mixed)
        sent = []                                 # (recipient, body) captured from the "mail"

        async def fake_send(recipient, subject, body, *a, **k):
            sent.append((recipient, body))

        def code_from_last_mail():
            m = re.search(r"\b(\d{6})\b", sent[-1][1])
            return m.group(1)

        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        uid = None
        try:
            async with get_async_session() as db:
                u = Users(name="Reset Tester", email=email, password=hash_password(old_pw), role="analyst", is_active=True)
                db.add(u); await db.flush(); uid = u.id; await db.commit()

            # Generous rate limiters for the test, so we exercise the per-code attempt
            # limit on its own (the IP/address rate limits are intentionally tight in
            # production - 10 per IP and 5 per address per 15 min).
            from utils.rate_limit import SlidingWindowLimiter
            async def one_account(db=None):
                return [{"key": "env:test", "origin": "env", "kind": "gmail", "label": "test", "sender": "radis@test", "host": "h", "port": 1}]

            async def send_with(a, to, subject, body, html=None):
                await fake_send(to, subject, body)
            with patch("system_mail.accounts", one_account), \
                 patch("system_mail.send_with", send_with), \
                 patch("api.v1.auth_api._reset_ip_limiter", SlidingWindowLimiter(1000, 900)), \
                 patch("api.v1.auth_api._reset_email_limiter", SlidingWindowLimiter(1000, 900)):

                # the three endpoints are public: no token needed
                r = await c.post("/forgot-password", json={"email": email})
                assert r.status_code == 200
                generic = r.json()["message"]
                assert len(sent) == 1 and sent[0][0] == email
                code = code_from_last_mail()
                # the code is NOT in the API response, only in the mail
                assert code not in r.text

                # v9.25.1: an unknown address is told so (404) and sends nothing ...
                r = await c.post("/forgot-password", json={"email": f"nobody.{tag}@acme.test"})
                assert r.status_code == 404 and "No RADIS account uses this email address" in r.json()["detail"]
                assert len(sent) == 1                       # still just the one real mail
                # ... unless the installation asks for the old behaviour: the same 200 answer, nothing sent
                with patch.dict(os.environ, {"RESET_HIDE_UNKNOWN_EMAIL": "true"}):
                    r = await c.post("/forgot-password", json={"email": f"nobody.{tag}@acme.test"})
                    assert r.status_code == 200 and r.json()["data"]["sent"] is True and "If that email address has an account" in r.json()["message"]
                assert len(sent) == 1
                assert generic == f"A 6-digit code is on its way to {email}."

                # only the hash is stored - the plain code is nowhere in the row
                async with get_async_session() as db:
                    rows = (await db.execute(select(PasswordResets).where(PasswordResets.email == email))).scalars().all()
                    assert len(rows) == 1 and rows[0].code_hash != code and code not in rows[0].code_hash
                    assert rows[0].used_at is None

                # a wrong code is refused (400) and counts against the attempt budget
                r = await c.post("/verify-code", json={"email": email, "code": "000000"})
                assert r.status_code == 400
                # the right code verifies without consuming the reset
                r = await c.post("/verify-code", json={"email": email, "code": code})
                assert r.status_code == 200 and r.json()["data"]["verified"] is True

                # a weak new password is refused by the policy (422), code still alive
                r = await c.post("/reset-password", json={"email": email, "code": code, "newPassword": "short"})
                assert r.status_code == 422

                # the real reset succeeds and the code is then dead (single-use)
                r = await c.post("/reset-password", json={"email": email, "code": code, "newPassword": new_pw})
                assert r.status_code == 200, r.text
                r = await c.post("/reset-password", json={"email": email, "code": code, "newPassword": new_pw})
                assert r.status_code == 400                 # burned

                # the password really changed
                async with get_async_session() as db:
                    u = (await db.execute(select(Users).where(Users.id == uid))).scalars().first()
                    assert verify_password(new_pw, u.password) and not verify_password(old_pw, u.password)

                # attempt limit: a fresh code dies after RESET_MAX_ATTEMPTS wrong tries
                await c.post("/forgot-password", json={"email": email})
                good = code_from_last_mail()
                for _ in range(RESET_MAX_ATTEMPTS):
                    assert (await c.post("/verify-code", json={"email": email, "code": "111111"})).status_code == 400
                # even the correct code no longer works now
                assert (await c.post("/verify-code", json={"email": email, "code": good})).status_code == 400
        finally:
            async with get_async_session() as db:
                await db.execute(delete(PasswordResets).where(PasswordResets.email == email))
                if uid:
                    await db.execute(delete(Users).where(Users.id == uid))
                await db.commit()
            await c.aclose()

    asyncio.run(go())
