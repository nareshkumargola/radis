"""v9.25.2 - the system mail account: a Gmail sender saved in the console sends verification links too, every account
is tried, a quoted or blank-separated app password works, and the operator can test each account from the console.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_mail9252.py -q
"""
import asyncio
import os
import smtplib
import socket
import sys
import time
import uuid

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"

from core.settings import settings  # noqa: E402
import system_mail as M  # noqa: E402
from tests.test_reset9251 import _sink  # noqa: E402

ENV = ("SMTP_HOST", "SMTP_PORT", "SMTP_FROM", "SMTP_USER", "SMTP_PASSWORD", "SMTP_SECURITY", "GMAIL_USER", "GMAIL_APP_PASSWORD", "GMAIL_FROM",
       "OUTLOOK_USER", "OUTLOOK_PASSWORD", "OUTLOOK_FROM")


def _clear(monkeypatch):
    for k in ENV:
        monkeypatch.delenv(k, raising=False)


def _tok():
    import jwt
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "id": 1, "email": "ops@allatone.test", "role": "super_admin", "type": "access",
                                                      "exp": int(time.time()) + 900}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


# ── pure ─────────────────────────────────────────────────────────────────────
def test_env_values_lose_quotes_and_an_app_password_its_blanks(monkeypatch):
    _clear(monkeypatch)
    assert M.env_accounts() == [] and M.env_notes() == []
    monkeypatch.setenv("GMAIL_USER", ' "ops@gmail.com" ')
    monkeypatch.setenv("GMAIL_APP_PASSWORD", "'abcd efgh ijkl mnop'")
    (a,) = M.env_accounts()
    assert (a["user"], a["password"], a["sender"], a["host"], a["port"]) == ("ops@gmail.com", "abcdefghijklmnop", "ops@gmail.com", "smtp.gmail.com", 587)
    assert M.env_notes() == []
    pub = M.public(a)
    assert "password" not in pub and "abcdefghijklmnop" not in str(pub) and pub["server"] == "smtp.gmail.com:587"


def test_half_filled_settings_are_named(monkeypatch):
    _clear(monkeypatch)
    monkeypatch.setenv("GMAIL_USER", "ops")
    assert M.env_accounts() == []
    notes = " ".join(M.env_notes())
    assert "GMAIL_APP_PASSWORD is empty in the running server" in notes and "full address" in notes
    monkeypatch.setenv("GMAIL_USER", "ops@gmail.com"); monkeypatch.setenv("GMAIL_APP_PASSWORD", "my-normal-password")
    assert "not 16 characters" in " ".join(M.env_notes())


def test_order_is_smtp_gmail_outlook(monkeypatch):
    _clear(monkeypatch)
    for k, v in {"SMTP_HOST": "mail.x.test", "SMTP_FROM": "a@x.test", "GMAIL_USER": "g@gmail.com", "GMAIL_APP_PASSWORD": "abcdabcdabcdabcd",
                 "OUTLOOK_USER": "o@x.test", "OUTLOOK_PASSWORD": "p"}.items():
        monkeypatch.setenv(k, v)
    assert [a["key"] for a in M.env_accounts()] == ["env:smtp", "env:gmail", "env:outlook"]


def test_every_account_is_tried_and_each_failure_is_explained(monkeypatch):
    accs = [{"key": "env:gmail", "origin": "env", "kind": "gmail", "label": "GMAIL_* in .env", "sender": "a@gmail.com", "host": "smtp.gmail.com", "port": 587},
            {"key": "console:7", "origin": "console", "kind": "gmail", "label": "Alerts (console sender)", "sender": "b@gmail.com", "host": "smtp.gmail.com", "port": 587}]

    async def accounts(db=None):
        return list(accs)
    used, fail = [], {"env:gmail": smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")}

    async def send_with(a, to, subject, body, html=None):
        used.append(a["key"])
        if a["key"] in fail:
            raise fail[a["key"]]
    monkeypatch.setattr(M, "accounts", accounts)
    monkeypatch.setattr(M, "send_with", send_with)
    assert asyncio.run(M.send("x@y.test", "s", "b")) is None and used == ["env:gmail", "console:7"]      # the second one sent it
    fail["console:7"] = TimeoutError("timed out")
    err = asyncio.run(M.send("x@y.test", "s", "b"))
    assert "GMAIL_* in .env: The mail server refused the sign-in" in err and "app password" in err and "535" in err
    assert "Alerts (console sender): This server could not reach the mail server" in err and "587 and 465" in err
    res = asyncio.run(M.test("x@y.test"))
    assert [(a["key"], a["ok"]) for a in res["accounts"]] == [("env:gmail", False), ("console:7", False)]
    accs.clear()
    assert asyncio.run(M.send("x@y.test", "s", "b")) == M.NO_ACCOUNT and "no mail account" in M.NO_ACCOUNT


def test_explain_tells_the_usual_failures_apart():
    assert "DNS" in M.explain(socket.gaierror(-2, "Name or service not known"))
    assert "blocked" in M.explain(OSError(101, "Network is unreachable"))
    assert "blocked" in M.explain(ConnectionRefusedError(111, "refused"))
    assert "recipient" in M.explain(smtplib.SMTPRecipientsRefused({"x": (550, b"no")}))
    assert "From address" in M.explain(smtplib.SMTPSenderRefused(553, b"no", "a@b"))


def test_a_real_smtp_conversation_carries_date_and_message_id(monkeypatch):
    _clear(monkeypatch)
    port, box = _sink()
    monkeypatch.setenv("SMTP_HOST", "127.0.0.1"); monkeypatch.setenv("SMTP_PORT", str(port))
    monkeypatch.setenv("SMTP_SECURITY", "none"); monkeypatch.setenv("SMTP_FROM", "radis@allatone.test")

    async def env_only(db=None):
        return M.env_accounts()
    monkeypatch.setattr(M, "accounts", env_only)
    assert asyncio.run(M.send("asha@example.test", "Verify your email", "the link")) is None
    assert "asha@example.test" in box["to"] and "From: radis@allatone.test" in box["data"]
    assert "\r\nDate: " in box["data"] and "\r\nMessage-ID: <" in box["data"] and "@allatone.test>" in box["data"]


def test_gmail_falls_back_to_port_465_only_when_587_cannot_be_reached(monkeypatch):
    calls = []

    def once(a, port, security, msg):
        calls.append((port, security))
        if port == 587:
            raise once.err
    monkeypatch.setattr(M, "_smtp_once", once)
    a = {"kind": "gmail", "host": "smtp.gmail.com", "port": 587, "security": "starttls", "sender": "a@gmail.com", "user": "a@gmail.com", "password": "x"}
    once.err = TimeoutError("timed out")
    M._smtp_send(a, "x@y.test", "s", "b")
    assert calls == [(587, "starttls"), (465, "ssl")]
    calls.clear(); once.err = smtplib.SMTPAuthenticationError(535, b"bad")       # a wrong password is not retried on another port
    with pytest.raises(smtplib.SMTPAuthenticationError):
        M._smtp_send(a, "x@y.test", "s", "b")
    assert calls == [(587, "starttls")]


# ── with the database ────────────────────────────────────────────────────────
@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_a_console_gmail_sender_sends_the_trial_link_and_the_operator_can_test_it(monkeypatch):
    import httpx
    from unittest.mock import patch
    from sqlalchemy import delete, select
    from main import app
    from db.db import create_db_and_tables, get_async_session
    from models.channel_account_model import ChannelAccount
    from models.saas_model import SaasAccounts, SaasEvents, SaasTokens
    from models.audit_log_model import AuditLogs
    from api.v1.channel_account_api import _encrypt
    from saas import core as C
    from utils.rate_limit import SlidingWindowLimiter
    _clear(monkeypatch)
    monkeypatch.setattr(settings, "deploy_mode", "saas")
    monkeypatch.setattr(settings, "public_base_url", "http://radis.test:8000")
    tag = uuid.uuid4().hex[:6]
    mail = f"asha.{tag}@m9252.test"
    sent = []

    async def send_with(a, to, subject, body, html=None):
        if a.get("password") == "wrongwrongwrongw":
            raise smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")
        sent.append((a["key"], a["user"], a["password"], to, subject, body))

    async def go():
        await create_db_and_tables()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://radis.test:8000/api/v1")
        ids = []
        async with get_async_session() as db:
            before = [r.id for r in (await db.execute(select(ChannelAccount).where(ChannelAccount.is_active.is_(True)))).scalars().all()]
            for r in (await db.execute(select(ChannelAccount).where(ChannelAccount.id.in_(before)))).scalars().all():
                r.is_active = False                                  # only this test's senders count
            st = await C.get_settings_row(db)
            keep_open, st.signup_open = st.signup_open, True
            await db.commit()
        try:
            with patch("system_mail.send_with", send_with), patch("api.v1.saas_api._signup_ip", SlidingWindowLimiter(1000, 900)):
                # 1. nothing in .env and no sender in the console: the page is told the truth, the operator sees why
                r = await c.post("/saas/signup", json={"first_name": "Asha", "last_name": "Verma", "phone": "+91 98765 43210", "email": mail,
                                                       "designation": "IT Manager", "company": f"Mail Traders {tag}"})
                d = r.json()["data"]
                assert r.status_code == 200 and d["sent"] is False and "no mail account" in d["mail_error"]
                r = await c.get("/saas/admin/mail", headers=_tok())
                assert r.json()["data"] == {"accounts": [], "notes": [], "ready": False}
                assert (await c.post("/saas/admin/mail/test", headers=_tok(), json={"to": "me@allatone.test"})).status_code == 409
                assert (await c.get("/saas/admin/mail")).status_code in (401, 403)
                # 2. the operator saves a Gmail sender in the console (app password typed the way Google shows it)
                async with get_async_session() as db:
                    for label, user, pw, verified in (("Broken", f"old.{tag}@gmail.com", "wrongwrongwrongw", True), ("Unchecked", f"un.{tag}@gmail.com", "x", False),
                                                      ("Alerts", f"ops.{tag}@gmail.com", "abcd efgh ijkl mnop", True)):
                        row = ChannelAccount(label=label, channel_type="gmail", identifier=user, credentials_enc=_encrypt({"email": user, "password": pw}),
                                             is_verified=verified, is_active=True)
                        db.add(row); await db.flush(); ids.append(row.id)
                    await db.commit()
                r = await c.get("/saas/admin/mail", headers=_tok())
                d = r.json()["data"]
                assert d["ready"] is True and [a["label"] for a in d["accounts"]] == ["Broken (console sender)", "Alerts (console sender)"]
                assert "abcd" not in r.text and "wrong" not in r.text and d["accounts"][1] == {"key": f"console:{ids[2]}", "origin": "console", "kind": "gmail",
                                                                                              "label": "Alerts (console sender)", "sender": f"ops.{tag}@gmail.com", "server": "smtp.gmail.com:587"}
                # 3. signing up again mails a fresh link - the broken sender is skipped, the working one sends it
                r = await c.post("/saas/signup", json={"first_name": "Asha", "last_name": "Verma", "phone": "+91 98765 43210", "email": mail,
                                                       "designation": "IT Manager", "company": f"Mail Traders {tag}"})
                assert r.json()["data"] == {"sent": True, "mail_error": None}
                key, user, pw, to, subject, body = sent[-1]
                assert (key, user, pw, to) == (f"console:{ids[2]}", f"ops.{tag}@gmail.com", "abcdefghijklmnop", mail)
                assert subject == "Verify your email to start your RADIS trial" and "http://radis.test:8000/app/trial/verify?token=" in body
                # 4. the test button: every account answers for itself
                r = await c.post("/saas/admin/mail/test", headers=_tok(), json={"to": " Me@Allatone.test "})
                d = r.json()
                assert r.status_code == 200 and d["message"] == "1 of 2 mail account(s) sent the test mail to me@allatone.test."
                bad, good = d["data"]["accounts"]
                assert bad["ok"] is False and "refused the sign-in" in bad["error"] and "535" in bad["error"] and good == {**good, "ok": True, "error": None}
                assert sent[-1][3] == "me@allatone.test" and sent[-1][4] == "RADIS test mail"
                assert (await c.post("/saas/admin/mail/test", headers=_tok(), json={"to": "not-an-address"})).status_code == 400
                async with get_async_session() as db:
                    log = (await db.execute(select(AuditLogs).where(AuditLogs.action == "saas.mail.test", AuditLogs.target_id == "me@allatone.test"))).scalars().all()
                    assert log and "abcd" not in str(log[-1].detail)
                # 5. forgot password uses the same accounts
                with patch("api.v1.auth_api._reset_ip_limiter", SlidingWindowLimiter(1000, 900)), patch("api.v1.auth_api._reset_email_limiter", SlidingWindowLimiter(1000, 900)):
                    from api.v1.auth_api import _send_reset_mail
                    assert await _send_reset_mail("someone@allatone.test", "123456") is None
                    assert sent[-1][0] == f"console:{ids[2]}" and "123456" in sent[-1][5]
        finally:
            async with get_async_session() as db:
                acc = (await db.execute(select(SaasAccounts.id).where(SaasAccounts.email == mail))).scalars().all()
                if acc:
                    await db.execute(delete(SaasTokens).where(SaasTokens.account_id.in_(acc)))
                    await db.execute(delete(SaasEvents).where(SaasEvents.account_id.in_(acc)))
                    await db.execute(delete(SaasAccounts).where(SaasAccounts.id.in_(acc)))
                await db.execute(delete(ChannelAccount).where(ChannelAccount.id.in_(ids)))
                await db.execute(delete(AuditLogs).where(AuditLogs.action == "saas.mail.test", AuditLogs.target_id == "me@allatone.test"))
                for r in (await db.execute(select(ChannelAccount).where(ChannelAccount.id.in_(before)))).scalars().all():
                    r.is_active = True
                (await C.get_settings_row(db)).signup_open = keep_open
                await db.commit()
            await c.aclose()
    asyncio.run(go())
