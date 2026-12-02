"""v9.25.1 - forgot password checks the account first and never calls an unsent mail "sent"; trial accounts and the
users of a customer RADIS (SaaS mode) can reset too; the trial sign-up is open on a new installation because the
standard trial terms apply until the operator saves a text of their own; any SMTP server can be the system mail account.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_reset9251.py -q
"""
import asyncio
import hashlib
import hmac
import os
import re
import socket
import sys
import threading
import uuid

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from core.settings import settings  # noqa: E402
from saas import core as C  # noqa: E402


# ── pure ─────────────────────────────────────────────────────────────────────
def test_standard_terms_apply_until_the_operator_saves_a_text(monkeypatch):
    from types import SimpleNamespace as NS
    monkeypatch.setattr(settings, "saas_operator_name", "Allatone Solutions Private Limited")
    monkeypatch.setattr(settings, "saas_trial_days", 30)
    for empty in (C.DEFAULT_AGREEMENT, "", "   ", None):
        v, text, standard = C.agreement(NS(agreement_text=empty, agreement_version="draft-1"))
        assert standard and v == "standard-1" and text.startswith("RADIS TRIAL TERMS")
        assert "Allatone Solutions Private Limited (\"the Provider\")" in text and "for 30 days" in text and "{" not in text
    assert C.agreement(NS(agreement_text="Our own terms.", agreement_version="v7")) == ("v7", "Our own terms.", False)


def _sink():
    """A one-connection SMTP server on a free port; returns (port, box) - box gets the DATA of the message."""
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    box = {}

    def run():
        conn, _ = srv.accept()
        f = conn.makefile("rwb")

        def say(x):
            f.write(x + b"\r\n"); f.flush()
        say(b"220 sink")
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.strip().upper()
            if cmd.startswith(b"EHLO"):
                say(b"250 sink")
            elif cmd.startswith(b"RCPT"):
                box["to"] = line.decode().strip(); say(b"250 ok")
            elif cmd == b"DATA":
                say(b"354 go"); data = b""
                while not data.endswith(b"\r\n.\r\n"):
                    data += f.readline()
                box["data"] = data.decode(); say(b"250 queued")
            elif cmd == b"QUIT":
                say(b"221 bye"); break
            else:
                say(b"250 ok")
        conn.close(); srv.close()
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], box


_ONE_ACCOUNT = [{"key": "env:test", "origin": "env", "kind": "smtp", "label": "test account", "sender": "radis@test", "host": "h", "port": 1}]


async def _accounts_one(db=None):
    return list(_ONE_ACCOUNT)


async def _accounts_none(db=None):
    return []


def _via(fn):
    async def send_with(a, to, subject, body, html=None):
        return await fn(to, subject, body)
    return send_with


def test_any_smtp_server_can_be_the_system_mail_account(monkeypatch):
    import notifier
    for k in ("SMTP_HOST", "SMTP_FROM", "SMTP_USER", "GMAIL_USER", "GMAIL_APP_PASSWORD", "OUTLOOK_USER", "OUTLOOK_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    assert notifier.system_mail_ready() is False and notifier.system_mail_sender() is None
    with pytest.raises(RuntimeError, match="no system mail account"):
        asyncio.run(notifier.send_system_mail("a@b.test", "s", "b"))
    port, box = _sink()
    monkeypatch.setenv("SMTP_HOST", "127.0.0.1"); monkeypatch.setenv("SMTP_PORT", str(port))
    monkeypatch.setenv("SMTP_SECURITY", "none"); monkeypatch.setenv("SMTP_FROM", "radis@allatone.test")
    assert notifier.system_mail_ready() and notifier.system_mail_sender() == "smtp"
    asyncio.run(notifier.send_system_mail("asha@example.test", "Your RADIS password reset code", "Your verification code is: 123456"))
    assert "asha@example.test" in box["to"] and "From: radis@allatone.test" in box["data"]
    import base64
    assert b"Your verification code is: 123456" == base64.b64decode(box["data"].split("\r\n\r\n", 1)[1].split("\r\n.")[0])


def test_a_customer_radis_gets_no_mail_secret_but_the_way_to_the_operators_server(monkeypatch):
    from types import SimpleNamespace as NS
    from saas import runtime as R
    monkeypatch.setattr(settings, "saas_mqtt_secret", "s3cret-s3cret-s3cret-s3cret-0001")
    monkeypatch.setattr(settings, "public_base_url", "http://radis.test:8000")
    for k in ("GMAIL_APP_PASSWORD", "SMTP_PASSWORD", "OUTLOOK_PASSWORD"):
        monkeypatch.setenv(k, "secret-of-the-operator")
    a = NS(slug="example", slot=1, db_name="radis_example", secrets_enc=None)
    monkeypatch.setattr(C, "unseal", lambda _a: {"jwt": "j" * 40, "cred": "c" * 40, "mqtt_server": "m"})
    env = R.child_env(a)
    assert not [k for k in env if k.startswith(("GMAIL_", "SMTP_", "OUTLOOK_", "SAAS_"))]
    assert env["TENANT_CONTROL_URL"] == "http://127.0.0.1:8000" and env["DEPLOY_MODE"] == "tenant"
    monkeypatch.setattr(settings, "saas_control_url", "http://127.0.0.1:18050")
    assert R.child_env(a)["TENANT_CONTROL_URL"] == "http://127.0.0.1:18050"


# ── the API on PostgreSQL ────────────────────────────────────────────────────
@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_forgot_password_checks_the_account_and_never_says_sent_for_an_unsent_mail(monkeypatch):
    import httpx
    from unittest.mock import patch
    from sqlalchemy import delete, select
    from utils.rate_limit import SlidingWindowLimiter

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.user_model import Users
        from models.password_reset_model import PasswordResets
        from models.audit_log_model import AuditLogs
        from auth.crypto import hash_password
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        on, off = f"on.{tag}@r9251.test", f"off.{tag}@r9251.test"
        sent, fail = [], {"why": None}

        async def send(to, subject, body, html=None):
            if fail["why"]:
                raise RuntimeError(fail["why"])
            sent.append((to, subject, body))
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        try:
            async with get_async_session() as db:
                db.add(Users(name="On", email=on, password=hash_password("Old-passw0rd-1"), role="analyst", is_active=True))
                db.add(Users(name="Off", email=off, password=hash_password("Old-passw0rd-1"), role="analyst", is_active=False))
                await db.commit()
            with patch("api.v1.auth_api._reset_ip_limiter", SlidingWindowLimiter(1000, 900)), patch("api.v1.auth_api._reset_email_limiter", SlidingWindowLimiter(1000, 900)), \
                    patch("system_mail.send_with", _via(send)):
                # 1. no account: 404, nothing stored, nothing sent
                with patch("system_mail.accounts", _accounts_one):
                    r = await c.post("/forgot-password", json={"email": f"  NOBODY.{tag}@r9251.test "})
                    assert r.status_code == 404 and r.json()["detail"].startswith("No RADIS account uses this email address.")
                    # 2. a switched-off account: 403
                    r = await c.post("/forgot-password", json={"email": off})
                    assert r.status_code == 403 and "switched off" in r.json()["detail"]
                    # 3. the mail server refuses: 503 in plain words, the reason only in the audit log, and no code left behind
                    fail["why"] = "535 5.7.8 Username and Password not accepted"
                    r = await c.post("/forgot-password", json={"email": on.upper()})
                    assert r.status_code == 503 and "the mail server did not accept the message" in r.json()["detail"] and "535" not in r.text
                    fail["why"] = None
                # 4. no mail account at all: 503 that says so
                with patch("system_mail.accounts", _accounts_none):
                    r = await c.post("/forgot-password", json={"email": on})
                    assert r.status_code == 503 and "this RADIS has no mail account set up" in r.json()["detail"]
                async with get_async_session() as db:
                    assert (await db.execute(select(PasswordResets).where(PasswordResets.email == on))).scalars().all() == []
                    logs = (await db.execute(select(AuditLogs).where(AuditLogs.action == "auth.password.reset_requested", AuditLogs.target_id == on))).scalars().all()
                    assert any("535" in str(x.detail) for x in logs) and all(x.outcome == "failure" for x in logs)
                assert sent == []
                # 5. it works: 200 names the address, the code is only in the mail
                with patch("system_mail.accounts", _accounts_one):
                    r = await c.post("/forgot-password", json={"email": on})
                assert r.status_code == 200 and r.json()["data"] == {"sent": True, "expires_minutes": 15} and r.json()["message"] == f"A 6-digit code is on its way to {on}."
                code = re.search(r"code is: (\d{6})", sent[-1][2]).group(1)
                assert sent[-1][0] == on and code not in r.text
                assert (await c.post("/reset-password", json={"email": on, "code": code, "newPassword": "New-passw0rd-22"})).status_code == 200
        finally:
            async with get_async_session() as db:
                await db.execute(delete(PasswordResets).where(PasswordResets.email.like(f"%{tag}@r9251.test")))
                await db.execute(delete(Users).where(Users.email.like(f"%{tag}@r9251.test")))
                await db.commit()
            await c.aclose()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_trial_signup_is_open_on_a_new_installation_and_a_trial_account_can_reset_its_password(monkeypatch):
    import httpx
    from unittest.mock import patch
    from sqlalchemy import delete, select, update
    from utils.rate_limit import SlidingWindowLimiter
    monkeypatch.setattr(settings, "deploy_mode", "saas")
    monkeypatch.setattr(settings, "saas_mqtt_secret", "s3cret-s3cret-s3cret-s3cret-0001")
    monkeypatch.setattr(settings, "public_base_url", "http://radis.test:8000")
    mails = []

    async def send_mail(to, subject, body, html=None):
        mails.append((to, subject, body))
        return None

    async def system_mail(to, subject, body):
        mails.append((to, subject, body))
    monkeypatch.setattr(C, "send_mail", send_mail)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from models.saas_model import SaasAccounts, SaasEvents, SaasSettings, SaasTokens
        from models.password_reset_model import PasswordResets
        from auth.crypto import verify_password
        from api.v1 import saas_api
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        mail = f"owner-{tag}@r9251.test"
        form = {"first_name": "Asha", "last_name": "Verma", "phone": "+91 98765 43210", "email": mail, "designation": "IT Manager", "company": f"Reset Traders {tag}"}
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://radis.test:8000/api/v1")
        async with get_async_session() as db:
            st = await C.get_settings_row(db)
            keep = (st.agreement_text, st.agreement_version, st.signup_open)
            st.agreement_text, st.agreement_version, st.signup_open = C.DEFAULT_AGREEMENT, "draft-1", True     # as on a new installation
            await db.commit()
        try:
            with patch("api.v1.auth_api._reset_ip_limiter", SlidingWindowLimiter(1000, 900)), patch("api.v1.auth_api._reset_email_limiter", SlidingWindowLimiter(1000, 900)), \
                    patch("api.v1.saas_api._signup_ip", SlidingWindowLimiter(1000, 900)), patch("system_mail.accounts", _accounts_one), patch("system_mail.send_with", _via(system_mail)):
                info = (await c.get("/saas/info")).json()["data"]
                assert info["signup_open"] is True and info["agreement_standard"] is True and info["agreement_version"] == "standard-1"
                assert (await c.post("/saas/signup", json=form)).json()["data"]["sent"] is True
                raw = re.search(r"verify\?token=([\w-]+)", mails[-1][2]).group(1)
                # not verified yet: no reset, with the reason
                r = await c.post("/forgot-password", json={"email": mail})
                assert r.status_code == 409 and "not verified yet" in r.json()["detail"]
                pt = (await c.post("/saas/verify", json={"token": raw})).json()["data"]["password_token"]
                assert (await c.post("/saas/password", json={"token": pt, "password": "Customer-pass-2026!"})).status_code == 200
                # mid set-up: the reset code goes out, a 10-character password is too short for a trial account, 12 is fine
                assert (await c.post("/forgot-password", json={"email": mail})).status_code == 200
                code = re.search(r"code is: (\d{6})", mails[-1][2]).group(1)
                r = await c.post("/reset-password", json={"email": mail, "code": code, "newPassword": "Short-pw-10"})
                assert r.status_code == 422 and "12 characters" in r.json()["detail"]
                r = await c.post("/reset-password", json={"email": mail, "code": code, "newPassword": "Another-pass-2026!"})
                assert r.status_code == 200 and r.json()["data"] == {"reset": True, "trial_setup": True}
                assert (await c.post("/saas/login", json={"email": mail, "password": "Customer-pass-2026!"})).status_code == 401
                r = await c.post("/saas/login", json={"email": mail, "password": "Another-pass-2026!"})
                assert r.status_code == 200
                O = {"Authorization": "Bearer " + r.json()["data"]["onboarding_token"]}
                # the agreement step shows the standard terms, and accepting records their version and hash
                ob = (await c.get("/saas/onboarding", headers=O)).json()["data"]
                assert ob["agreement"]["version"] == "standard-1" and ob["agreement"]["text"].startswith("RADIS TRIAL TERMS") and settings.saas_operator_name in ob["agreement"]["text"]
                assert (await c.post("/saas/onboarding/payment", headers=O, json={"upi_id": "asha@okbank"})).status_code == 200
                with patch.object(saas_api.R, "provision", lambda _id: asyncio.sleep(0)):
                    assert (await c.post("/saas/onboarding/agreement", headers=O, json={"accepted": True, "full_name": "Asha Verma", "version": "draft-1"})).status_code == 409
                    r = await c.post("/saas/onboarding/agreement", headers=O, json={"accepted": True, "full_name": "Asha Verma", "version": "standard-1"})
                    assert r.status_code == 200, r.text
                async with get_async_session() as db:
                    a = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == mail))).scalars().first()
                    assert a.agreement_version == "standard-1" and a.agreement_sha256 == hashlib.sha256(ob["agreement"]["text"].encode()).hexdigest()
                    assert a.status == "provisioning" and verify_password("Another-pass-2026!", a.password_hash)
                # while the RADIS is being created: try again in a minute
                assert (await c.post("/forgot-password", json={"email": mail})).status_code == 409

                # the operator: sees the standard terms as such; a text of their own (new version) replaces them
                import jwt, time
                A = {"Authorization": "Bearer " + jwt.encode({"sub": "t", "id": 1, "email": "ops@allatone.test", "role": "super_admin", "type": "access", "exp": int(time.time()) + 900},
                                                             settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}
                s = (await c.get("/saas/admin/settings", headers=A)).json()["data"]
                assert s["agreement_is_standard"] is True and s["agreement_version"] == "standard-1" and s["agreement_text"] == ob["agreement"]["text"]
                assert (await c.put("/saas/admin/settings", headers=A, json={"agreement_text": "Our own terms.", "agreement_version": "standard-1"})).status_code == 400
                assert (await c.put("/saas/admin/settings", headers=A, json={"agreement_text": "Our own terms.", "agreement_version": "own-1"})).status_code == 200
                info = (await c.get("/saas/info")).json()["data"]
                assert info["agreement_standard"] is False and info["agreement_version"] == "own-1"
                # switching sign-up off is still the operator's choice
                assert (await c.put("/saas/admin/settings", headers=A, json={"signup_open": False})).status_code == 200
                r = await c.post("/saas/signup", json={**form, "email": f"second-{tag}@r9251.test"})
                assert r.status_code == 403 and "Sign-up is closed" in r.json()["detail"]

                # the mail relay for a customer RADIS: only with the key of that company's own secret
                async with get_async_session() as db:
                    a = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == mail))).scalars().first()
                    a.status = "trial"
                    await db.commit()
                with patch.object(C, "unseal", lambda _a: {"jwt": "tenant-jwt-secret-" + tag}):
                    key = hmac.new(("tenant-jwt-secret-" + tag).encode(), b"reset-mail", hashlib.sha256).hexdigest()
                    body = {"slug": a.slug, "key": "0" * 64, "to": f"user-{tag}@r9251.test", "code": "654321"}
                    assert (await c.post("/saas/internal/reset-mail", json=body)).status_code == 403
                    assert (await c.post("/saas/internal/reset-mail", json={**body, "slug": "no-such-company", "key": key})).status_code == 403
                    assert (await c.post("/saas/internal/reset-mail", json={**body, "key": key, "code": "65432x"})).status_code == 400
                    n = len(mails)
                    r = await c.post("/saas/internal/reset-mail", json={**body, "key": key})
                    assert r.status_code == 200 and r.json()["data"] == {"sent": True, "error": None}
                    assert len(mails) == n + 1 and mails[-1][0] == f"user-{tag}@r9251.test" and "code is: 654321" in mails[-1][2] and "password reset code" in mails[-1][1]
        finally:
            async with get_async_session() as db:
                ids = [r for (r,) in (await db.execute(select(SaasAccounts.id).where(SaasAccounts.email.like(f"%{tag}@r9251.test")))).all()]
                if ids:
                    await db.execute(delete(SaasEvents).where(SaasEvents.account_id.in_(ids)))
                    await db.execute(delete(SaasTokens).where(SaasTokens.account_id.in_(ids)))
                    await db.execute(delete(SaasAccounts).where(SaasAccounts.id.in_(ids)))
                await db.execute(delete(PasswordResets).where(PasswordResets.email.like(f"%{tag}@r9251.test")))
                await db.execute(update(SaasSettings).values(agreement_text=keep[0], agreement_version=keep[1], signup_open=keep[2]))
                await db.commit()
            await c.aclose()
    asyncio.run(go())
