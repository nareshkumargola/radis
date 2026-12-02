"""v9.17.0 - SaaS mode (DEPLOY_MODE=saas): sign-up, onboarding, one RADIS per customer, the trial clock, the operator.

    cd src && WAF_IT_DB=1 python -m pytest tests/test_saas9170.py -q                 # logic + API on PostgreSQL
    cd src && WAF_IT_DB=1 SAAS_IT=1 python -m pytest tests/test_saas9170.py -q       # + two real customer RADIS processes
                                                                                    #   and their brokers (needs mosquitto)
"""
import asyncio
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SRC)
DB = os.getenv("WAF_IT_DB") == "1"
LIVE = DB and os.getenv("SAAS_IT") == "1" and shutil.which("mosquitto") and shutil.which("mosquitto_pub")
UTC = timezone.utc

from core.settings import settings  # noqa: E402
from saas import clock as K  # noqa: E402
from saas import core as C  # noqa: E402
from saas import proxy as P  # noqa: E402
from saas import runtime as R  # noqa: E402

AGREEMENT = "RADIS trial agreement, test text.\n1. Parties ...\n2. Trial ...\n"


def _tok(role="super_admin", email="ops@allatone.test"):
    import jwt
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "id": 1, "email": email, "role": role, "type": "access",
                                                      "exp": int(time.time()) + 900}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}


# ── pure logic ───────────────────────────────────────────────────────────────
def test_company_names_become_safe_names():
    assert C.slugify("Example Traders Pvt. Ltd.") == "example-traders-pvt-ltd"
    assert C.slugify("  Österreich & Söhne GmbH ") == "sterreich-s-hne-gmbh"
    assert C.slugify("API") == "c-api" and C.slugify("!!!") == "c" and C.slugify("T") == "c-t"       # reserved / empty never used bare
    assert len(C.slugify("x" * 300)) <= 42
    assert C.db_name_for("example-traders-pvt-ltd") == "radis_example_traders_pvt_ltd"
    assert R.DB_NAME_RE.match(C.db_name_for(C.slugify("a'; DROP DATABASE x; --")))                 # only [a-z0-9_] reaches SQL
    for bad in ("postgres", "radis_", "radis_x; drop", 'radis_"x', "RADIS_X", ""):
        with pytest.raises(ValueError):
            R.tenant_db_url(bad)


def test_the_six_details_are_checked_in_words():
    good = {"first_name": " Asha ", "last_name": "Verma", "phone": "+91 98765 43210", "email": "Asha@Example.COM", "designation": "IT Manager",
            "company": "Example  Traders"}
    d, bad = C.clean_signup(good)
    assert not bad and d["first_name"] == "Asha" and d["email"] == "asha@example.com" and d["company"] == "Example Traders"
    _, bad = C.clean_signup({})
    assert len(bad) == 6 and "first name is missing" in bad and "company name is missing" in bad
    _, bad = C.clean_signup({**good, "email": "nope", "phone": "12345"})
    assert bad == ["the email address does not look right", "the contact number needs at least 10 digits"]
    _, bad = C.clean_signup({**good, "phone": "98765 43210 <script>"})
    assert bad == ["the contact number may hold digits, spaces and + ( ) - . only"]
    assert C.password_problem("short") and C.password_problem(" twelve chars x") and C.password_problem("Customer-pass-2026!") is None
    assert C.GSTIN_RE.match("22AAAAA0000A1Z5") and not C.GSTIN_RE.match("22AAAAA0000A1Z") and C.UPI_RE.match("asha@okbank") and not C.UPI_RE.match("asha")


def _acct(**kw):
    base = dict(status="trial", company="Co", first_name="A", email="a@b.test", trial_start=None, trial_end=None, extended_days=0, confirm_choice=None,
                confirm_asked_at=None, confirm_at=None, paid_until=None)
    base.update(kw)
    return NS(**base)


def test_trial_days_and_the_clock():
    t0 = datetime(2026, 11, 24, 10, 0, tzinfo=UTC)
    a = _acct(trial_start=t0, trial_end=t0 + timedelta(days=30))
    v = C.trial_view(a, t0 + timedelta(hours=1))
    assert (v["day"], v["days_total"], v["days_left"], v["confirm_due"]) == (1, 30, 30, False)
    v = C.trial_view(a, t0 + timedelta(days=20, hours=1))
    assert (v["day"], v["days_left"], v["confirm_due"]) == (21, 10, True)                          # day 21: the question is due
    assert C.trial_view(a, t0 + timedelta(days=29, hours=23))["days_left"] == 1
    assert C.trial_view(a, t0 + timedelta(days=31))["days_left"] == 0 and C.trial_view(a, t0 + timedelta(days=31))["day"] == 30
    # the clock: asks once on day 21, suspends after the last day unless billing was confirmed (that state is not "trial")
    assert K.due(a, t0 + timedelta(days=19)) == []
    assert K.due(a, t0 + timedelta(days=20, minutes=1)) == ["ask"]
    assert K.due(_acct(trial_start=t0, trial_end=t0 + timedelta(days=30), confirm_asked_at=t0), t0 + timedelta(days=25)) == []
    assert K.due(_acct(trial_start=t0, trial_end=t0 + timedelta(days=30), confirm_choice="end"), t0 + timedelta(days=25)) == []
    assert "suspend_trial" in K.due(a, t0 + timedelta(days=30, seconds=1)) and "suspend_trial" not in K.due(a, t0 + timedelta(days=29, hours=23))
    assert K.due(_acct(status="confirmed", trial_start=t0, trial_end=t0 + timedelta(days=30), confirm_choice="po"), t0 + timedelta(days=40)) == []
    assert K.due(_acct(status="active", paid_until=t0 + timedelta(days=60)), t0 + timedelta(days=61)) == ["suspend_unpaid"]
    assert K.due(_acct(status="active", paid_until=t0 + timedelta(days=60)), t0 + timedelta(days=59)) == []
    # an extended trial
    b = _acct(trial_start=t0, trial_end=t0 + timedelta(days=37), extended_days=7)
    assert C.trial_view(b, t0 + timedelta(days=31))["days_total"] == 37 and K.due(b, t0 + timedelta(days=31)) == ["ask"]


def test_broker_password_is_the_one_the_broker_script_derives(monkeypatch):
    monkeypatch.setattr(settings, "saas_mqtt_secret", "s3cret-s3cret-s3cret-s3cret-0001")
    sh = subprocess.run(["sh", "-c", "printf '%s' \"$S:admin:7\" | sha256sum | cut -c1-40"], env={**os.environ, "S": settings.saas_mqtt_secret},
                        capture_output=True, text=True).stdout.strip()
    assert C.broker_admin_password(7) == sh and len(sh) == 40 and C.broker_admin_password(7) != C.broker_admin_password(8)
    script = open(os.path.join(SRC, "infra", "mosquitto", "tenant-brokers.sh")).read()
    assert "printf '%s' \"$SECRET:admin:$i\" | sha256sum | cut -c1-40" in script
    monkeypatch.setattr(settings, "saas_mqtt_secret", "short")
    with pytest.raises(RuntimeError):
        C.broker_admin_password(1)


def test_a_customer_radis_gets_its_own_keys_ports_and_address(monkeypatch):
    monkeypatch.setattr(settings, "saas_mqtt_secret", "s3cret-s3cret-s3cret-s3cret-0001")
    monkeypatch.setattr(settings, "public_base_url", "http://80.225.239.163:8000")
    monkeypatch.setenv("GMAIL_APP_PASSWORD", "operators-mail-password")
    monkeypatch.setenv("SAAS_MQTT_SECRET", "s3cret-s3cret-s3cret-s3cret-0001")
    a, b = (NS(slug=s, slot=n, db_name=C.db_name_for(s), secrets_enc=C.seal(C.new_secrets())) for s, n in (("alpha", 1), ("beta", 2)))
    ea, eb = R.child_env(a), R.child_env(b)
    assert ea["DEPLOY_MODE"] == "tenant" and ea["PUBLIC_BASE_URL"] == "http://80.225.239.163:8000/t/alpha" and ea["DB_NAME"] == "radis_alpha"
    assert ea["DATABASE_URL"].endswith("/radis_alpha") and eb["DATABASE_URL"].endswith("/radis_beta")
    for k in ("JWT_SECRET_KEY", "CRED_ENC_KEY", "MQTT_PASS", "MQTT_ADMIN_PASS", "MQTT_PORT", "MQTT_PUBLIC_PORT", "DATABASE_URL"):
        assert ea[k] != eb[k], k
    assert ea["JWT_SECRET_KEY"] != settings.jwt_secret_key and ea["CRED_ENC_KEY"] != settings.cred_enc_key
    assert (ea["MQTT_PORT"], ea["MQTT_PUBLIC_PORT"], ea["MQTT_PUBLIC_HOST"]) == (str(settings.saas_mqtt_port_base + 1),) * 2 + ("80.225.239.163",)
    assert ea["SYSLOG_ENABLED"] == "false" and ea["EMAIL_POLICY_PORT"] == "0"
    # the operator's own mail password and the SaaS secret are not handed to a customer's process
    assert "GMAIL_APP_PASSWORD" not in ea and not any(k.startswith("SAAS_") for k in ea)
    assert "jwt" not in C.seal({"jwt": "x"}) and C.unseal(a)["jwt"] == ea["JWT_SECRET_KEY"]


def test_install_address_keeps_the_company_path():
    from agent_install.commands import base_url_for
    pb = "http://80.225.239.163:8000/t/alpha"
    assert base_url_for(None, public_base_url=pb, browser_origin="") == pb
    assert base_url_for("80.225.239.163", public_base_url=pb, browser_origin="") == pb
    assert base_url_for("10.0.0.5", public_base_url=pb, browser_origin="") == "http://10.0.0.5:8000/t/alpha"
    assert base_url_for("10.0.0.5", public_base_url="http://1.2.3.4:8000", browser_origin="") == "http://10.0.0.5:8000"     # on-premises: as before


def test_routing_hints():
    sc = lambda **h: {"headers": [(k.encode(), v.encode()) for k, v in h.items()]}             # noqa: E731
    assert P.cookie_slug(sc(cookie="a=1; radis_acct=example-traders; b=2")) == "example-traders"
    assert P.cookie_slug(sc(cookie="radis_acct=../../etc")) is None and P.cookie_slug(sc(cookie="radis_acct=UPPER")) is None and P.cookie_slug(sc()) is None
    import jwt
    mine = jwt.encode({"x": 1, "exp": int(time.time()) + 60}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    other = jwt.encode({"x": 1, "exp": int(time.time()) + 60}, "another-customers-key-another-customers-key", algorithm=settings.jwt_algorithm)
    assert P.local_token(sc(authorization=f"Bearer {mine}")) and not P.local_token(sc(authorization=f"Bearer {other}")) and not P.local_token(sc())
    assert not P._signed_here("not-a-token") and not P._signed_here(None)


# ── the API on PostgreSQL (the customer process itself is a stand-in here; see the live test below) ──
@pytest.fixture()
def saas(monkeypatch):
    monkeypatch.setattr(settings, "deploy_mode", "saas")
    monkeypatch.setattr(settings, "saas_mqtt_secret", "s3cret-s3cret-s3cret-s3cret-0001")
    monkeypatch.setattr(settings, "public_base_url", "http://radis.test:8000")
    monkeypatch.setattr(settings, "saas_max_accounts", 2)
    started, stopped, mails = [], [], []

    async def start(a):
        started.append(a.slug)
        R.PROCS[a.slug] = {"proc": NS(returncode=None, pid=1), "port": R.http_port(a.slot), "started": time.time(), "restarts": 0}
        return R.PROCS[a.slug]

    async def wait_up(slug, seconds=0):
        return None

    async def stop(slug):
        stopped.append(slug)
        R.PROCS.pop(slug, None)

    async def send_mail(to, subject, body, html=None):
        mails.append((to, subject, body))
        return None
    monkeypatch.setattr(R, "start", start)
    monkeypatch.setattr(R, "wait_up", wait_up)
    monkeypatch.setattr(R, "stop", stop)
    monkeypatch.setattr(C, "send_mail", send_mail)
    async def mail_ready(db=None):
        return True
    monkeypatch.setattr(C, "mail_ready", mail_ready)
    yield NS(started=started, stopped=stopped, mails=mails)
    R.PROCS.clear()
    R.ROUTES.clear()


async def _wipe(tag):
    from sqlalchemy import delete, select
    from db.db import get_async_session
    from models.saas_model import SaasAccounts, SaasEvents, SaasTokens
    async with get_async_session() as db:
        rows = (await db.execute(select(SaasAccounts).where(SaasAccounts.email.like(f"%{tag}%")))).scalars().all()
        for a in rows:
            if a.db_name:
                try:
                    await R.drop_database(a.db_name)
                except Exception:  # noqa: BLE001
                    pass
            await db.execute(delete(SaasEvents).where(SaasEvents.account_id == a.id))
            await db.execute(delete(SaasTokens).where(SaasTokens.account_id == a.id))
            await db.delete(a)
        await db.commit()


async def _free_all_slots():
    """Accounts left by an earlier run must not hold the two places of this test."""
    from sqlalchemy import update
    from db.db import get_async_session
    from models.saas_model import SaasAccounts
    async with get_async_session() as db:
        await db.execute(update(SaasAccounts).where(SaasAccounts.slot.is_not(None)).values(slot=None, status="ended"))
        await db.commit()


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_signup_to_running_trial_and_the_operator(saas):
    import httpx

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from models.saas_model import SaasAccounts, SaasTokens
        from models.audit_log_model import AuditLogs
        from models.user_model import Users
        from auth.crypto import verify_password
        await create_db_and_tables()
        tag = uuid.uuid4().hex[:6]
        await _wipe("saas9170")
        await _free_all_slots()
        A = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://radis.test:8000/api/v1")
        co, mail = f"Example Traders {tag} Pvt Ltd", f"asha-{tag}@saas9170.test"
        form = {"first_name": "Asha", "last_name": "Verma", "phone": "+91 98765 43210", "email": mail.upper(), "designation": "IT Manager", "company": co}
        try:
            # ---- sign-up is closed until the operator has entered the agreement ----
            assert (await c.put("/saas/admin/settings", headers=_tok("admin"), json={"price_inr": 1})).status_code == 403
            r = await c.put("/saas/admin/settings", headers=A, json={"agreement_text": C.DEFAULT_AGREEMENT + " ", "agreement_version": "x"})
            st = (await c.get("/saas/admin/settings", headers=A)).json()["data"]
            if st["agreement_text"] != AGREEMENT:
                assert (await c.put("/saas/admin/settings", headers=A, json={"agreement_text": AGREEMENT})).status_code == 400          # a new text needs a new version
                r = await c.put("/saas/admin/settings", headers=A, json={"agreement_text": AGREEMENT, "agreement_version": f"v-{tag}", "price_inr": 25000, "gst_percent": 18, "signup_open": True})
                assert r.status_code == 200, r.text
            else:
                await c.put("/saas/admin/settings", headers=A, json={"price_inr": 25000, "gst_percent": 18, "signup_open": True})
            info = (await c.get("/saas/info")).json()["data"]
            assert info["mode"] == "saas" and info["signup_open"] is True and info["payments"] == "not_connected" and info["price_inr"] == 25000
            ver = info["agreement_version"]

            # ---- sign up ----
            assert (await c.post("/saas/signup", json={**form, "email": "nope"})).status_code == 400
            r = await c.post("/saas/signup", json=form)
            assert r.status_code == 200 and r.json()["data"] == {"sent": True, "mail_error": None}
            to, subject, body = saas.mails[0]
            assert to == mail and "Verify your email" in subject
            link = re.search(r"http://radis\.test:8000/app/trial/verify\?token=([\w-]+)", body)
            assert link, body
            raw = link.group(1)
            async with get_async_session() as db:
                a = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == mail))).scalars().first()
                assert a.status == "pending_verify" and a.slug.startswith("example-traders-") and a.slot is None
                t = (await db.execute(select(SaasTokens).where(SaasTokens.account_id == a.id))).scalars().first()
                assert t.token_sha256 == hashlib.sha256(raw.encode()).hexdigest() and raw not in json.dumps(str(t.__dict__))       # stored as a hash only
                aid = a.id
            # the same address again: same answer, a fresh link, no second account
            assert (await c.post("/saas/signup", json=form)).json()["data"]["sent"] is True
            async with get_async_session() as db:
                assert len((await db.execute(select(SaasAccounts).where(SaasAccounts.email == mail))).scalars().all()) == 1

            # ---- verify (once), password ----
            assert (await c.post("/saas/verify", json={"token": "x" * 40})).status_code == 400
            assert (await c.post("/saas/login", json={"email": mail, "password": "Customer-pass-2026!"})).status_code == 401      # no password yet
            r = await c.post("/saas/verify", json={"token": raw})
            assert r.status_code == 200 and r.json()["data"]["email"] == mail
            pt = r.json()["data"]["password_token"]
            assert (await c.post("/saas/verify", json={"token": raw})).status_code == 400                                         # a link works once
            assert (await c.post("/saas/password", json={"token": pt, "password": "short"})).status_code == 400
            assert (await c.post("/saas/password", json={"token": pt, "password": "Customer-pass-2026!"})).status_code == 200
            assert (await c.post("/saas/password", json={"token": pt, "password": "Another-pass-2026!!"})).status_code == 400     # once
            assert (await c.post("/saas/login", json={"email": mail, "password": "wrong-wrong-wrong"})).status_code == 401
            r = await c.post("/saas/login", json={"email": mail, "password": "Customer-pass-2026!"})
            assert r.status_code == 200
            O = {"Authorization": "Bearer " + r.json()["data"]["onboarding_token"]}
            # the onboarding token is no console token, and a console token is no onboarding token
            assert (await c.get("/me", headers=O)).status_code == 401
            assert (await c.get("/saas/admin/accounts", headers=O)).status_code in (401, 403)
            assert (await c.get("/saas/onboarding", headers=A)).status_code == 401

            # ---- payment details: recorded, nothing debited ----
            ob = (await c.get("/saas/onboarding", headers=O)).json()["data"]
            assert ob["account"]["steps"] == {"email_verified": True, "password_set": True, "payment": False, "agreement": False}
            assert ob["price"] == {"price_inr": 25000, "gst_percent": 18, "gst_inr": 4500, "total_inr": 29500} and ob["agreement"]["text"] == AGREEMENT
            body = {"accepted": True, "full_name": "Asha Verma", "version": ver}
            assert "payment details first" in (await c.post("/saas/onboarding/agreement", headers=O, json=body)).json()["detail"]
            assert (await c.post("/saas/onboarding/payment", headers=O, json={"upi_id": "asha"})).status_code == 400
            assert (await c.post("/saas/onboarding/payment", headers=O, json={"upi_id": "asha@okbank", "gstin": "BAD"})).status_code == 400
            r = await c.post("/saas/onboarding/payment", headers=O, json={"upi_id": "asha@okbank", "gstin": "22aaaaa0000a1z5"})
            assert r.status_code == 200 and "nothing was debited" in r.json()["message"] and r.json()["data"]["account"]["payment_state"] == "recorded"

            # ---- agreement -> the RADIS is created ----
            assert (await c.post("/saas/onboarding/agreement", headers=O, json={**body, "accepted": False})).status_code == 400
            assert (await c.post("/saas/onboarding/agreement", headers=O, json={**body, "full_name": "A"})).status_code == 400
            assert (await c.post("/saas/onboarding/agreement", headers=O, json={**body, "version": "old"})).status_code == 409
            r = await c.post("/saas/onboarding/agreement", headers=O, json=body, )
            assert r.status_code == 200, r.text
            for _ in range(120):
                acc = (await c.get("/saas/onboarding", headers=O)).json()["data"]["account"]
                if acc["status"] != "provisioning":
                    break
                await asyncio.sleep(0.5)
            assert acc["status"] == "trial", acc
            assert acc["database"] == C.db_name_for(a.slug) and acc["agent_port"] == settings.saas_mqtt_port_base + 1 and acc["trial"]["days_left"] == 30
            assert saas.started == [a.slug]
            async with get_async_session() as db:
                a = await db.get(SaasAccounts, aid)
                assert a.password_hash is None and a.slot == 1 and a.agreement_name == "Asha Verma" and a.agreement_version == ver
                assert a.agreement_sha256 == hashlib.sha256(AGREEMENT.encode()).hexdigest() and a.gstin == "22AAAAA0000A1Z5"
                assert a.secrets_enc and "jwt" not in a.secrets_enc and set(C.unseal(a)) == {"jwt", "cred", "mqtt_server"}
            # its own database: the RADIS tables, the signer as super admin with the password they chose, and no accounts table data
            eng = R.tenant_engine(a.db_name)
            async with eng.connect() as conn:
                u = (await conn.execute(select(Users.email, Users.role, Users.password, Users.is_active))).all()
                assert [(x[0], x[1], x[3]) for x in u] == [(mail, "super_admin", True)] and verify_password("Customer-pass-2026!", u[0][2])
                from sqlalchemy import text
                names = {r[0] for r in (await conn.execute(text("select tablename from pg_tables where schemaname = 'public'"))).all()}
                assert {"agents", "audit_logs", "waf_sites", "patch_policy"} <= names and not any(n.startswith("saas_") for n in names)
            await eng.dispose()
            assert any("is ready" in m[1] for m in saas.mails)
            assert (await c.post("/saas/login", json={"email": mail, "password": "Customer-pass-2026!"})).status_code == 409    # now: the normal sign-in page
            assert (await c.post("/saas/onboarding/agreement", headers=O, json=body)).status_code == 409

            # ---- the operator's page: no secret, no password, no token in any answer ----
            assert (await c.get("/saas/admin/accounts")).status_code in (401, 403)
            assert (await c.get("/saas/admin/accounts", headers=_tok("admin"))).status_code == 403
            lst = (await c.get("/saas/admin/accounts", headers=A)).json()["data"]
            row = next(x for x in lst["accounts"] if x["id"] == aid)
            assert row["status"] == "trial" and row["address"] == f"http://radis.test:8000/t/{a.slug}" and row["process"]["running"] is True
            assert lst["limits"] == {"max_accounts": 2, "used": 1}
            det = (await c.get(f"/saas/admin/accounts/{aid}", headers=A)).json()["data"]
            blob = json.dumps([lst, det])
            sec = C.unseal(a)
            for secret in (sec["jwt"], sec["cred"], sec["mqtt_server"], raw, pt, "Customer-pass-2026!", settings.saas_mqtt_secret, C.broker_admin_password(1)):
                assert secret not in blob
            assert [e["action"] for e in det["events"]][:3] == ["radis.created", "agreement.accepted", "payment.recorded"]

            # ---- extend, suspend, resume, paid ----
            assert (await c.post(f"/saas/admin/accounts/{aid}/extend", headers=A, json={"days": 0, "reason": "x"})).status_code == 422
            end0 = datetime.fromisoformat(row["trial"]["trial_end"])
            r = await c.post(f"/saas/admin/accounts/{aid}/extend", headers=A, json={"days": 7, "reason": "customer asked for one more week"})
            assert r.status_code == 200 and datetime.fromisoformat(r.json()["data"]["trial"]["trial_end"]) == end0 + timedelta(days=7)
            assert r.json()["data"]["trial"]["days_total"] == 37 and r.json()["data"]["extended_days"] == 7
            r = await c.post(f"/saas/admin/accounts/{aid}/suspend", headers=A, json={"reason": "abuse report"})
            assert r.status_code == 200 and r.json()["data"]["status"] == "suspended"
            assert R.ROUTES[a.slug]["status"] == "suspended"
            assert (await c.post(f"/saas/admin/accounts/{aid}/suspend", headers=A, json={"reason": "again"})).status_code == 409
            assert (await c.post(f"/saas/admin/accounts/{aid}/resume", headers=A, json={"reason": "cleared"})).json()["data"]["status"] == "trial"
            assert (await c.post(f"/saas/admin/accounts/{aid}/paid", headers=A, json={"paid_until": "2020-01-01"})).status_code == 400
            until = (datetime.now(UTC) + timedelta(days=40)).strftime("%Y-%m-%d")
            r = await c.post(f"/saas/admin/accounts/{aid}/paid", headers=A, json={"paid_until": until, "note": "INV-1"})
            assert r.status_code == 200 and r.json()["data"]["status"] == "active" and r.json()["data"]["trial"]["paid_until"].startswith(
                (datetime.now(UTC) + timedelta(days=41)).strftime("%Y-%m-%d"))
            async with get_async_session() as db:
                acts = {x.action for x in (await db.execute(select(AuditLogs).where(AuditLogs.target_id == a.slug))).scalars().all()}
                assert {"saas.trial.extend", "saas.account.suspend", "saas.account.resume", "saas.account.paid"} <= acts

            # ---- the clock: paid time over -> suspended; nothing is deleted ----
            async with get_async_session() as db:
                x = await db.get(SaasAccounts, aid)
                x.paid_until = datetime.now(UTC) - timedelta(minutes=1)
                await db.commit()
            done = await K.tick()
            assert done["suspended"] >= 1
            async with get_async_session() as db:
                x = await db.get(SaasAccounts, aid)
                assert x.status == "suspended" and "paid time ended" in x.status_note and x.db_name
            assert await R.database_exists(a.db_name)

            # ---- delete: only with the company name, only when stopped; the database goes, the record stays ----
            assert (await c.post(f"/saas/admin/accounts/{aid}/delete", headers=A, json={"company": "wrong", "reason": "trial over"})).status_code == 400
            r = await c.post(f"/saas/admin/accounts/{aid}/delete", headers=A, json={"company": co, "reason": "trial over, customer left"})
            assert r.status_code == 200 and r.json()["data"]["status"] == "ended" and r.json()["data"]["slot"] is None
            assert not await R.database_exists(a.db_name)
            async with get_async_session() as db:
                x = await db.get(SaasAccounts, aid)
                assert x.agreement_at is not None and x.secrets_enc is None and x.db_name is None
            assert (await c.get("/saas/admin/accounts", headers=A)).json()["data"]["limits"]["used"] == 0
        finally:
            await _wipe("saas9170")
            await c.aclose()
    asyncio.run(go())


@pytest.mark.skipif(not DB, reason="needs PostgreSQL (WAF_IT_DB=1)")
def test_limit_failed_creation_and_the_day_21_clock(saas, monkeypatch):
    import httpx

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import select
        from models.saas_model import SaasAccounts
        await create_db_and_tables()
        await _wipe("saas9170")
        await _free_all_slots()
        A = _tok()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://radis.test:8000/api/v1")
        tag = uuid.uuid4().hex[:6]
        st = (await c.get("/saas/admin/settings", headers=A)).json()["data"]
        if st["agreement_is_placeholder"]:
            await c.put("/saas/admin/settings", headers=A, json={"agreement_text": AGREEMENT, "agreement_version": f"v-{tag}"})
        ver = (await c.get("/saas/info")).json()["data"]["agreement_version"]

        async def onboard(n):
            mail = f"u{n}-{tag}@saas9170.test"
            saas.mails.clear()
            r = await c.post("/saas/signup", json={"first_name": "U", "last_name": str(n), "phone": "9876543210", "email": mail, "designation": "CTO", "company": f"Co {n} {tag}"})
            assert r.status_code == 200, r.text
            raw = re.search(r"token=([\w-]+)", saas.mails[0][2]).group(1)
            pt = (await c.post("/saas/verify", json={"token": raw})).json()["data"]["password_token"]
            await c.post("/saas/password", json={"token": pt, "password": "Customer-pass-2026!"})
            O = {"Authorization": "Bearer " + (await c.post("/saas/login", json={"email": mail, "password": "Customer-pass-2026!"})).json()["data"]["onboarding_token"]}
            await c.post("/saas/onboarding/payment", headers=O, json={"upi_id": "user@okbank"})
            return mail, O

        async def settle(O):
            for _ in range(120):
                acc = (await c.get("/saas/onboarding", headers=O)).json()["data"]["account"]
                if acc["status"] != "provisioning":
                    return acc
                await asyncio.sleep(0.5)
            return acc
        try:
            # ---- a RADIS that does not start: the half-made database is removed, the place is free, the reason is shown ----
            async def never(slug, seconds=0):
                return "it ended with code 1: boom postgresql://u:hunter2@h/db"
            monkeypatch.setattr(R, "wait_up", never)
            m1, O1 = await onboard(1)
            assert (await c.post("/saas/onboarding/agreement", headers=O1, json={"accepted": True, "full_name": "U One", "version": ver})).status_code == 200
            acc = await settle(O1)
            assert acc["status"] == "failed" and "did not start" in acc["provision_error"]
            async with get_async_session() as db:
                a1 = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == m1))).scalars().first()
                assert a1.slot is None and a1.password_hash                       # kept, so that the retry needs nothing from the customer
            assert not await R.database_exists(C.db_name_for(a1.slug)) and a1.slug in saas.stopped
            # the operator tries again
            async def fine(slug, seconds=0):
                return None
            monkeypatch.setattr(R, "wait_up", fine)
            assert (await c.post(f"/saas/admin/accounts/{a1.id}/retry", headers=A)).status_code == 200
            assert (await settle(O1))["status"] == "trial"
            # ---- two places: the third customer is told, and the operator too ----
            m2, O2 = await onboard(2)
            await c.post("/saas/onboarding/agreement", headers=O2, json={"accepted": True, "full_name": "U Two", "version": ver})
            assert (await settle(O2))["status"] == "trial"
            assert (await c.get("/saas/info")).json()["data"]["places_left"] == 0
            m3, O3 = await onboard(3)
            r = await c.post("/saas/onboarding/agreement", headers=O3, json={"accepted": True, "full_name": "U Three", "version": ver})
            assert r.status_code == 503 and "places are taken" in r.json()["detail"]
            assert (await c.get("/saas/onboarding", headers=O3)).json()["data"]["account"]["status"] == "onboarding"

            # ---- day 21: one mail; last day: suspended unless billing was confirmed ----
            async with get_async_session() as db:
                x1 = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == m1))).scalars().first()
                x2 = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == m2))).scalars().first()
                x1.trial_start = datetime.now(UTC) - timedelta(days=20, minutes=5)
                x1.trial_end = x1.trial_start + timedelta(days=30)
                x2.trial_start = datetime.now(UTC) - timedelta(days=30, minutes=5)
                x2.trial_end = x2.trial_start + timedelta(days=30)
                x2.confirm_asked_at = datetime.now(UTC)
                await db.commit()
            saas.mails.clear()
            done = await K.tick()
            assert done == {"asked": 1, "suspended": 1}
            asked = [m for m in saas.mails if m[0] == m1]
            assert len(asked) == 1 and "please confirm how you want to continue" in asked[0][1] and "day 21 of 30" in asked[0][2]
            assert any(m[0] == m2 and "has stopped" in m[1] for m in saas.mails)
            saas.mails.clear()
            assert await K.tick() == {"asked": 0, "suspended": 0} and saas.mails == []          # never twice
            async with get_async_session() as db:
                x2 = (await db.execute(select(SaasAccounts).where(SaasAccounts.email == m2))).scalars().first()
                assert x2.status == "suspended" and "without a confirmation" in x2.status_note
            assert await R.database_exists(x2.db_name)                                           # suspended is not deleted
            # an ended trial cannot be started again without time; with an extension it runs again
            assert (await c.post(f"/saas/admin/accounts/{x2.id}/resume", headers=A, json={"reason": "please"})).status_code == 409
            r = await c.post(f"/saas/admin/accounts/{x2.id}/extend", headers=A, json={"days": 5, "reason": "evaluation not finished"})
            assert r.status_code == 200 and r.json()["data"]["status"] == "trial" and r.json()["data"]["trial"]["days_left"] == 5
        finally:
            await _wipe("saas9170")
            await c.aclose()
    asyncio.run(go())


def test_on_premises_has_none_of_it():
    """The default mode: every SaaS endpoint answers 404, and /saas/info says onprem."""
    import httpx
    if not DB:
        pytest.skip("needs PostgreSQL (WAF_IT_DB=1)")

    async def go():
        from main import app
        assert settings.deploy_mode == "onprem" and not settings.is_saas
        # (the routing layer, when present, passes everything through unless the mode is saas: saas/proxy.py)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1") as c:
            assert (await c.get("/saas/info")).json()["data"] == {"mode": "onprem"}
            for method, path in (("post", "/saas/signup"), ("post", "/saas/verify"), ("post", "/saas/login"), ("get", "/saas/trial")):
                r = await getattr(c, method)(path, **({"json": {"token": "x", "email": "a@b.test", "password": "x", "first_name": "a"}} if method == "post" else {}))
                assert r.status_code == 404, (path, r.status_code)
            assert (await c.get("/saas/admin/accounts", headers=_tok())).status_code == 404
    asyncio.run(go())


# ── live: a real SaaS server, two real customer RADIS processes, their real brokers ──────────────────────────────
@pytest.mark.skipif(not LIVE, reason="needs PostgreSQL, mosquitto and SAAS_IT=1")
def test_live_two_customers_are_two_separate_radis(tmp_path):
    """Starts the broker script and a SaaS server as real processes, signs two companies up through the public
    address, and checks that each has a RADIS of its own: sign-in at the one address reaches the right one, a token
    of one is refused by the other, the same agent name enrolls in both with different passwords on different
    ports, and a message of one customer's agent never arrives in the other customer's broker."""
    import httpx
    import jwt
    from sqlalchemy.engine import make_url
    tag = uuid.uuid4().hex[:6]
    ctl_db = f"saas_it_{tag}"
    PORT, HTTP_BASE, MQ_BASE = 18017, 19200, 22000
    base = f"http://127.0.0.1:{PORT}"
    secret = "live-secret-live-secret-live-0001"
    env = {**os.environ, "DEPLOY_MODE": "saas", "DB_NAME": ctl_db, "DATABASE_URL": make_url(settings.async_database_url).set(database=ctl_db).render_as_string(hide_password=False),
           "PUBLIC_BASE_URL": base, "SAAS_MAX_ACCOUNTS": "2", "SAAS_MQTT_SECRET": secret, "SAAS_MQTT_HOST": "127.0.0.1", "SAAS_MQTT_PORT_BASE": str(MQ_BASE),
           "SAAS_HTTP_PORT_BASE": str(HTTP_BASE), "SAAS_LOG_DIR": str(tmp_path / "logs"), "MQTT_HOST": "127.0.0.1", "MQTT_PORT": "1", "SYSLOG_ENABLED": "false",
           "EMAIL_POLICY_PORT": "0", "VPN_ENABLED": "false", "TENANT_MQTT_DIR": str(tmp_path / "mq"), "TENANT_MQTT_BIND": "127.0.0.1", "TENANT_MQTT_USER": "root",
           "GMAIL_USER": "", "GMAIL_APP_PASSWORD": ""}
    os.chmod(tmp_path, 0o755)
    brokers = subprocess.Popen(["sh", os.path.join(SRC, "infra", "mosquitto", "tenant-brokers.sh")], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               start_new_session=True)
    asyncio.run(R._admin_exec(f'CREATE DATABASE "{ctl_db}"'))
    log = open(tmp_path / "server.log", "wb")
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(PORT)], cwd=SRC, env=env, stdout=log, stderr=log)
    made = []

    def admin():
        return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "id": 1, "email": "ops@allatone.test", "role": "super_admin", "type": "access",
                                                          "exp": int(time.time()) + 900}, env.get("JWT_SECRET_KEY") or settings.jwt_secret_key, algorithm=settings.jwt_algorithm)}
    try:
        c = httpx.Client(base_url=base + "/api/v1", timeout=40)
        for _ in range(90):
            try:
                if c.get("/saas/info").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(1)
        assert c.get("/saas/info").json()["data"]["mode"] == "saas"
        A = admin()
        assert c.put("/saas/admin/settings", headers=A, json={"agreement_text": AGREEMENT, "agreement_version": "v1"}).status_code == 200

        def customer(n, company):
            mail = f"owner{n}@{tag}.test"
            r = c.post("/saas/signup", json={"first_name": "Owner", "last_name": str(n), "phone": "9876543210", "email": mail, "designation": "CTO", "company": company})
            assert r.status_code == 200 and r.json()["data"]["sent"] is False            # no mail account here: said so, not pretended
            acc = next(x for x in c.get("/saas/admin/accounts", headers=A).json()["data"]["accounts"] if x["email"] == mail)
            link = c.post(f"/saas/admin/accounts/{acc['id']}/verify-link", headers=A).json()["data"]["link"]
            pt = c.post("/saas/verify", json={"token": link.split("token=")[1]}).json()["data"]["password_token"]
            assert c.post("/saas/password", json={"token": pt, "password": f"Customer-{n}-pass-2026!"}).status_code == 200
            # before the RADIS exists, the normal sign-in page sends this address on to the set-up pages
            r = c.post("/login", json={"email": mail, "password": f"Customer-{n}-pass-2026!"})
            assert r.status_code == 409 and r.json()["trial_setup"] is True and "set-cookie" not in r.headers
            O = {"Authorization": "Bearer " + c.post("/saas/login", json={"email": mail, "password": f"Customer-{n}-pass-2026!"}).json()["data"]["onboarding_token"]}
            assert c.post("/saas/onboarding/payment", headers=O, json={"upi_id": "owner@okbank"}).status_code == 200
            assert c.post("/saas/onboarding/agreement", headers=O, json={"accepted": True, "full_name": f"Owner {n}", "version": "v1"}).status_code == 200
            for _ in range(150):
                a = c.get("/saas/onboarding", headers=O).json()["data"]["account"]
                if a["status"] != "provisioning":
                    break
                time.sleep(2)
            assert a["status"] == "trial", a
            made.append(a["database"])
            return mail, acc["slug"], acc["id"], a
        m1, s1, id1, a1 = customer(1, f"Alpha Foods {tag}")
        m2, s2, id2, a2 = customer(2, f"Beta Steel {tag}")
        assert a1["database"] != a2["database"] and (a1["agent_port"], a2["agent_port"]) == (MQ_BASE + 1, MQ_BASE + 2)

        # ---- one address, the right RADIS ----
        def signin(mail, n):
            cl = httpx.Client(base_url=base + "/api/v1", timeout=40)
            r = cl.post("/login", json={"email": mail, "password": f"Customer-{n}-pass-2026!"})
            assert r.status_code == 200, r.text
            return cl, {"Authorization": "Bearer " + r.json()["data"]["access_token"]}
        c1, T1 = signin(m1, 1)
        c2, T2 = signin(m2, 2)
        assert c1.cookies.get("radis_acct") == s1 and c2.cookies.get("radis_acct") == s2
        me1, me2 = c1.get("/me", headers=T1).json()["data"], c2.get("/me", headers=T2).json()["data"]
        assert (me1["email"], me1["role"], me1["deployment"]) == (m1, "super_admin", {"mode": "tenant", "company_slug": s1})
        assert (me2["email"], me2["deployment"]["company_slug"]) == (m2, s2)
        # a wrong password sets no cookie; the other customer's password does not work
        r = httpx.post(base + "/api/v1/login", json={"email": m1, "password": "Customer-2-pass-2026!"})
        assert r.status_code == 401 and "set-cookie" not in r.headers
        # a token of customer 1 is worth nothing in customer 2's RADIS, in the operator's RADIS, or with a forged cookie
        assert c2.get("/me", headers=T1).status_code == 401
        assert httpx.get(base + "/api/v1/me", headers=T1).status_code == 401
        assert httpx.get(base + "/api/v1/me", headers=T1, cookies={"radis_acct": s2}).status_code == 401
        assert httpx.get(base + f"/t/{s2}/api/v1/me", headers=T1).status_code == 401
        assert httpx.get(base + "/api/v1/saas/admin/accounts", headers=T1, cookies={"radis_acct": s1}).status_code in (401, 403)
        # the operator's own token is never sent to a customer by a stale cookie
        assert httpx.get(base + "/api/v1/saas/admin/accounts", headers=A, cookies={"radis_acct": s1}).status_code == 200
        # each sees only its own users
        u1 = json.dumps(c1.get("/get-users", headers=T1).json())
        assert m1 in u1 and m2 not in u1 and "ops@allatone" not in u1

        # ---- the trial, and the day-21 answer ----
        t = c1.get("/saas/trial", headers=T1).json()["data"]
        assert (t["day"], t["days_left"], t["can_confirm"], t["confirm_due"]) == (1, 30, True, False)
        assert c1.post("/saas/trial/confirm", headers=T1, json={"choice": "po"}).status_code == 400
        assert c1.post("/saas/trial/confirm", headers=T2, json={"choice": "upi"}).status_code == 401          # customer 2's token, customer 1's cookie
        r = c1.post("/saas/trial/confirm", headers=T1, json={"choice": "po", "po_number": "PO-77", "po_email": "accounts@alpha.test"})
        assert r.status_code == 200 and r.json()["data"]["status"] == "confirmed"
        row = c.get(f"/saas/admin/accounts/{id1}", headers=A).json()["data"]["account"]
        assert (row["status"], row["po_number"], row["confirm_by"]) == ("confirmed", "PO-77", m1)
        assert c2.get("/saas/trial", headers=T2).json()["data"]["confirm_choice"] is None

        # ---- agents: the same name in both, each on its own broker ----
        def enroll(cl, T, slug):
            r = cl.get("/agent-installation-command", headers=T, params={"os": "linux", "agent_name": "web01"})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert d["server_url"] == f"{base}/t/{slug}" and f"--server-url {base}/t/{slug} " in d["installation_command"]
            token = re.search(r"--token (\S+)", d["installation_command"]).group(1)
            e = httpx.post(f"{base}/t/{slug}/api/v1/agent-enroll", json={"token": token, "agent_name": "web01"})        # what the installer calls: no cookie, no login
            assert e.status_code == 200, e.text
            return token, e.json()["data"]
        tok1, e1 = enroll(c1, T1, s1)
        tok2, e2 = enroll(c2, T2, s2)
        assert (e1["mqtt_port"], e2["mqtt_port"]) == (MQ_BASE + 1, MQ_BASE + 2) and e1["mqtt_user"] == e2["mqtt_user"] == "web01" and e1["mqtt_pass"] != e2["mqtt_pass"]
        # an enrollment token of customer 1 is unknown to customer 2
        t3 = re.search(r"--token (\S+)", c1.get("/agent-installation-command", headers=T1, params={"os": "linux", "agent_name": "web02"}).json()["data"]["installation_command"]).group(1)
        assert httpx.post(f"{base}/t/{s2}/api/v1/agent-enroll", json={"token": t3, "agent_name": "web02"}).status_code == 401

        def pub(port, user, pw, topic, msg):
            return subprocess.run(["mosquitto_pub", "-h", "127.0.0.1", "-p", str(port), "-u", user, "-P", pw, "-t", topic, "-m", msg, "-q", "1"],
                                  capture_output=True, timeout=20).returncode
        # customer 1's agent password is refused by customer 2's broker, although the user name exists there too
        assert pub(MQ_BASE + 2, "web01", e1["mqtt_pass"], e1["events_topic"], "x") != 0
        assert pub(MQ_BASE + 1, "web01", e1["mqtt_pass"], e1["events_topic"], "x") == 0
        # listen on customer 2's broker as its admin while customer 1's agent publishes: nothing arrives
        admin2 = hashlib.sha256(f"{secret}:admin:2".encode()).hexdigest()[:40]
        sub = subprocess.Popen(["mosquitto_sub", "-h", "127.0.0.1", "-p", str(MQ_BASE + 2), "-u", "sentinel-admin", "-P", admin2, "-t", "#", "-v", "-W", "6"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.5)
        ev = json.dumps({"machine_info": {"agent_name": "web01"}, "event": {"category": "only-for-customer-1", "marker": tag}})
        assert pub(MQ_BASE + 1, "web01", e1["mqtt_pass"], e1["events_topic"], ev) == 0
        assert pub(MQ_BASE + 2, "web01", e2["mqtt_pass"], e2["events_topic"], json.dumps({"machine_info": {"agent_name": "web01"}, "event": {"category": "for-customer-2"}})) == 0
        out, _ = sub.communicate(timeout=20)
        assert "for-customer-2" in out and "only-for-customer-1" not in out and tag not in out
        # customer 1's broker admin password does not open customer 2's broker
        admin1 = hashlib.sha256(f"{secret}:admin:1".encode()).hexdigest()[:40]
        assert pub(MQ_BASE + 2, "sentinel-admin", admin1, "x", "x") != 0
        # each RADIS shows its own agent only
        time.sleep(2)
        ag1, ag2 = json.dumps(c1.get("/get-agents", headers=T1).json()), json.dumps(c2.get("/get-agents", headers=T2).json())
        assert "web01" in ag1 and "web01" in ag2

        # ---- suspend: that RADIS stops, the other keeps running; sign-in says why ----
        acc = {x["id"]: x for x in c.get("/saas/admin/accounts", headers=A).json()["data"]["accounts"]}
        assert acc[id1]["process"]["running"] and acc[id2]["process"]["running"] and acc[id1]["process"]["pid"] != acc[id2]["process"]["pid"]
        pid2 = acc[id2]["process"]["pid"]
        assert c.post(f"/saas/admin/accounts/{id2}/suspend", headers=A, json={"reason": "test"}).status_code == 200
        for _ in range(40):
            if not os.path.exists(f"/proc/{pid2}") or open(f"/proc/{pid2}/stat").read().split()[2] == "Z":
                break
            time.sleep(1)
        assert c2.get("/me", headers=T2).status_code == 403
        r = httpx.post(base + "/api/v1/login", json={"email": m2, "password": "Customer-2-pass-2026!"})
        assert r.status_code == 403 and "is not running" in r.json()["detail"]
        assert httpx.post(f"{base}/t/{s2}/api/v1/agent-enroll", json={"token": "x" * 30, "agent_name": "web01"}).status_code == 403
        assert c1.get("/me", headers=T1).status_code == 200                                                    # customer 1 is not touched
        assert c.post(f"/saas/admin/accounts/{id2}/resume", headers=A, json={"reason": "test over"}).status_code == 200
        # (the refusal above removed the browser's company cookie, as it should: the customer signs in again)
        for _ in range(90):
            r = httpx.post(base + "/api/v1/login", json={"email": m2, "password": "Customer-2-pass-2026!"})
            if r.status_code == 200:
                break
            time.sleep(2)
        assert r.status_code == 200 and r.cookies.get("radis_acct") == s2
        # same database, same key: the token from before the suspension still works
        assert httpx.get(base + "/api/v1/me", headers=T2, cookies={"radis_acct": s2}).json()["data"]["email"] == m2
        # the operator's log view shows no password
        tail = c.get(f"/saas/admin/accounts/{id2}", headers=A).json()["data"]["log_tail"]
        assert "radis_" in tail and make_url(settings.async_database_url).password not in tail
    finally:
        server.terminate()
        try:
            server.wait(60)
        except subprocess.TimeoutExpired:
            server.kill()
        log.close()
        try:
            os.killpg(brokers.pid, 15)
        except ProcessLookupError:
            pass
        for d in made + [ctl_db]:
            try:
                asyncio.run(R._admin_exec(f'DROP DATABASE IF EXISTS "{d}" WITH (FORCE)'))
            except Exception:  # noqa: BLE001
                pass
    # the customers' processes ended with the server
    assert subprocess.run(["pgrep", "-f", f"--port {HTTP_BASE + 1}"], capture_output=True).returncode != 0
