"""v9.3 Monitor credentials per technology: catalog / validation / storage mapping (pure) and the API against the
scratch database with a fake mqtt_request standing in for the agent (cred_test, stop, start). Secrets must never
come back from the API or land in the audit log, and must be Fernet-decryptable for the agent.

    cd src && set -a && . ../../install.env && set +a && WAF_IT_DB=1 python -m pytest tests/test_monitor_credentials.py -q
"""
import asyncio
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("CRED_ENC_KEY", "ftVNu_fBPZ7GuJ5-b3sLHxzUJJTAOOFWmzDORlBvtQ8=")

from monitor_creds import catalog as CAT    # noqa: E402
from monitor_creds import service as SVC    # noqa: E402

DB = os.getenv("WAF_IT_DB") == "1"
AGENT = "it-moncred-agent"
FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                       "frontend", "src", "MonitorCredentials", "__fixtures__", "technologies.json")

# a valid form per technology; the secrets are unique strings so a leak is easy to spot
FORMS = {
    "oracle": {"host": "ora1", "port": 1521, "connect_by": "service_name", "oracle_service_name": "ORCLPDB1",
               "user_name": "GUARDLYNX_MON", "password": "S3cret-oracle", "mode": "normal"},
    "postgresql": {"host": "pg1", "port": 5432, "dbname": "erp", "user_name": "mon", "password": "S3cret-pg", "sslmode": "require"},
    "mysql": {"host": "my1", "port": 3306, "user_name": "mon", "password": "S3cret-my", "tls": "verify", "ssl_ca": "/etc/ca.pem"},
    "mariadb": {"host": "maria1", "user_name": "mon", "password": "S3cret-maria", "port": 3307},
    "mongodb": {"connect_with": "uri", "uri": "mongodb+srv://mon:S3cret-uri@cluster0.example.net/", "auth_db": "admin",
                "user_name": "mon", "password": "S3cret-mongo", "tls": True},
    "redis": {"host": "r1", "port": 6379, "username": "mon", "password": "S3cret-redis", "tls": False},
    "sqlserver": {"deployment": "aws_rds", "host": "sql1.abc.rds.amazonaws.com", "port": 1433, "dbname": "sales",
                  "user_name": "mon", "password": "S3cret-mssql", "encrypt": True},
    "weblogic": {"admin_url": "https://wls1:7002", "user_name": "mon", "password": "S3cret-wls"},
    "wildfly": {"host": "wf1", "port": 9990, "user_name": "mon", "password": "S3cret-wf"},
    "tomcat": {"status_url": "http://tc1:8080/manager/status?XML=true", "user_name": "mon", "password": "S3cret-tc"},
    "apache": {"status_url": "http://web1/server-status?auto", "access_log": "/var/log/httpd/access_log"},
    "nginx": {"status_url": "https://web2:8443/nginx_status", "user_name": "st", "password": "S3cret-nginx"},
    "iis": {"site_name": "Default Web Site", "log_folder": "D:\\logs\\iis"},
    "oracle_forms": {"reports_url": "http://forms1:9002/reports/rwservlet/showjobs?server=rep_wls"},
}


# ── pure ─────────────────────────────────────────────────────────────────────
def test_catalog_shape():
    keys = [t["key"] for t in CAT.catalog()]
    assert set(keys) == set(FORMS)
    for t in CAT.catalog():
        assert t["label"] and t["help"] and t["fields"] and t["engines"]
        assert t["inspector"] or t.get("monitor_note"), t["key"]
        fk = [f["key"] for f in t["fields"]]
        assert "name" in fk and len(fk) == len(set(fk)), t["key"]
        for f in t["fields"]:
            assert f["type"] in ("text", "number", "password", "select", "checkbox")
            if f["type"] == "select":
                assert f["default"] in [o["value"] for o in f["options"]]
            if f["type"] == "password":
                assert f["secret"] is True
        if t["grants"]:
            assert {"title", "where", "lang", "text"} <= set(t["grants"])
    assert CAT.technology_for("httpd") == "apache" and CAT.technology_for("jboss") == "wildfly"
    assert CAT.technology_for("postgres") == "postgresql" and CAT.technology_for("db2") is None
    assert CAT.technology_for("sqlserver") == "sqlserver" and CAT.technology_for("mssql") == "sqlserver"


def test_sqlserver_and_cloud_presets():
    """v9.34.0: SQL Server is a full database technology, and the DB technologies carry a managed-cloud
    deployment selector whose managed grants are tailored."""
    n = SVC.normalize("sqlserver", FORMS["sqlserver"])
    assert n.engine == "sqlserver"
    a = SVC.agent_args(n)
    assert a["engine"] == "sqlserver" and a["category"] == "databases"
    assert a["host"] == "sql1.abc.rds.amazonaws.com" and a["port"] == 1433 and a["dbname"] == "sales"
    assert a["deployment"] == "aws_rds" and a["encrypt"] is True
    # every database technology offers a deployment selector; the managed ones have tailored grants
    for tech in ("oracle", "postgresql", "mysql", "mariadb", "sqlserver"):
        fkeys = [f["key"] for f in CAT.BY_KEY[tech]["fields"]]
        assert "deployment" in fkeys, tech
    for tech, dep in (("postgresql", "aws_aurora"), ("mysql", "aws_rds"), ("oracle", "oracle_dbcs"),
                      ("sqlserver", "aws_rds")):
        gb = CAT.BY_KEY[tech].get("grants_by", {})
        assert dep in gb and {"title", "where", "lang", "text"} <= set(gb[dep]), (tech, dep)


def test_normalize_mapping_per_technology():
    for tech, form in FORMS.items():
        n = SVC.normalize(tech, form)
        assert n.columns.get("host"), tech
        assert n.name and SVC.NAME_RE.match(n.name)
        a = SVC.agent_args(n)
        assert a["technology"] == tech and a["service_name"] == n.name
    o = SVC.normalize("oracle", FORMS["oracle"])
    assert o.name == "ORCLPDB1"                                   # pre-9.3 convention kept
    assert o.extra == {"connect_by": "service_name", "oracle_service_name": "ORCLPDB1", "mode": "normal",
                       "deployment": "self_managed"}
    assert SVC.agent_args(o)["oracle_service_name"] == "ORCLPDB1" and "connect_by" not in SVC.agent_args(o)
    w = SVC.normalize("weblogic", FORMS["weblogic"])
    assert w.columns["host"] == "https://wls1:7002" and SVC.agent_args(w)["admin_url"] == "https://wls1:7002"
    ng = SVC.normalize("nginx", FORMS["nginx"])
    assert (ng.columns["host"], ng.columns["port"]) == ("web2", 8443) and ng.name == "nginx-web2-8443"
    mg = SVC.normalize("mongodb", FORMS["mongodb"])
    assert mg.secrets == {"uri": FORMS["mongodb"]["uri"]} and "host" not in FORMS["mongodb"]
    assert SVC.normalize("wildfly", FORMS["wildfly"], engine_hint="jboss").engine == "jboss"
    assert SVC.normalize("apache", FORMS["apache"], engine_hint="httpd").engine == "httpd"
    assert SVC.normalize("iis", FORMS["iis"]).name == "iis-Default-Web-Site"


def test_normalize_rejects_and_hidden_fields():
    bad = [("oracle", {**FORMS["oracle"], "oracle_service_name": ""}, "Service name is required"),
           ("oracle", {**FORMS["oracle"], "port": 70000}, "between 1 and 65535"),
           ("postgresql", {**FORMS["postgresql"], "sslmode": "sometimes"}, "choose one of"),
           ("tomcat", {**FORMS["tomcat"], "status_url": "tc1:8080/manager"}, "must start with http"),
           ("tomcat", {**FORMS["tomcat"], "password": ""}, "Password is required"),
           ("redis", {**FORMS["redis"], "name": "bad name!"}, "Monitor name"),
           ("nope", {}, "unknown technology")]
    for tech, form, msg in bad:
        with pytest.raises(SVC.CredError) as e:
            SVC.normalize(tech, form)
        assert msg in str(e.value), (tech, str(e.value))
    # SID chosen: the service-name / TNS fields are dropped even when sent
    n = SVC.normalize("oracle", {**FORMS["oracle"], "connect_by": "sid", "sid": "ORCL", "tns_alias": "X",
                                 "wallet_password": "w"})
    assert n.extra.get("sid") == "ORCL" and "oracle_service_name" not in n.extra and "tns_alias" not in n.extra
    assert n.secrets == {}
    # edit: blank secrets keep the stored ones
    prev = SVC.normalize("tomcat", FORMS["tomcat"])
    n = SVC.normalize("tomcat", {**FORMS["tomcat"], "password": ""}, existing=prev)
    assert n.password == "S3cret-tc"


def test_summarize_test_and_old_agent():
    r = SVC.summarize_test({"request_id": "x", "result": {"success": True, "connected": True, "server_version": "v",
                                                          "latency_ms": 3, "missing_privileges": [], "checks": [], "x": 1}})
    assert r == {"success": True, "connected": True, "server_version": "v", "latency_ms": 3, "missing_privileges": [], "checks": []}
    old = SVC.summarize_test({"result": {"success": False, "error": "unsupported command 'cred_test' (category None)"}})
    assert old["connected"] is False and old["agent_too_old"] and "older than 9.3" in old["error"]


def test_frontend_fixture_is_current():
    """frontend/src/MonitorCredentials/__fixtures__/technologies.json (Jest renders every form from it) must equal
    the API catalog. UPDATE_FIXTURES=1 rewrites it."""
    text = json.dumps({"technologies": CAT.catalog()}, indent=1, sort_keys=True) + "\n"
    if os.getenv("UPDATE_FIXTURES") == "1":
        os.makedirs(os.path.dirname(FIXTURE), exist_ok=True)
        with open(FIXTURE, "w", encoding="utf-8") as fh:
            fh.write(text)
    with open(FIXTURE, encoding="utf-8") as fh:
        assert fh.read() == text, "run: UPDATE_FIXTURES=1 python -m pytest tests/test_monitor_credentials.py -k fixture"


# ── API ──────────────────────────────────────────────────────────────────────
def _tok(role="super_admin"):
    import jwt
    from core.settings import settings
    return {"Authorization": "Bearer " + jwt.encode({"sub": "t", "email": f"{role}@moncred.test", "role": role, "type": "access",
                                                      "exp": int(time.time()) + 600}, settings.jwt_secret_key,
                                                     algorithm=settings.jwt_algorithm)}


SECRETS = [v for f in FORMS.values() for k, v in f.items() if isinstance(v, str) and "S3cret" in v]


@pytest.mark.skipif(not DB, reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")
def test_api_crud_test_and_secrets(monkeypatch):
    import httpx
    import utils.mqtt_utils as MU
    from utils import crypto
    sent = []
    mode = {"agent": "online"}

    async def fake(agent_name, command, args=None, timeout=None):
        sent.append((agent_name, command, dict(args or {})))
        if mode["agent"] == "offline":
            return None
        if mode["agent"] == "old" and command == "cred_test":
            return {"request_id": "r", "result": {"success": False, "error": f"unsupported command {command!r} (category None)"}}
        if command == "cred_test":
            return {"request_id": "r", "command": command, "result": {
                "success": True, "connected": True, "technology": args["technology"], "server_version": "PostgreSQL 16.4",
                "latency_ms": 12, "missing_privileges": ["pg_monitor (GRANT pg_monitor TO mon;)"],
                "checks": [{"name": "login", "ok": True, "detail": "mon on erp"}]}}
        if command == "start":
            return {"request_id": "r", "result": {"ok": True, "status": "started"}}
        return {"request_id": "r", "result": {"ok": True}}
    monkeypatch.setattr(MU, "mqtt_request", fake)

    async def go():
        from main import app
        from db.db import create_db_and_tables, get_async_session
        from sqlalchemy import delete, select
        from models.agent_model import Agents
        from models.credential_model import CredentialStorage
        from models.audit_log_model import AuditLogs
        await create_db_and_tables()
        async with get_async_session() as db:
            await db.execute(delete(CredentialStorage).where(CredentialStorage.agent_name == AGENT))
            await db.execute(delete(Agents).where(Agents.agent_name == AGENT))
            await db.execute(delete(AuditLogs).where(AuditLogs.action.like("monitor_credential.%")))
            db.add(Agents(agent_name=AGENT, os="linux", status="active", is_active=True))
            await db.commit()
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t/api/v1")
        bodies = []
        try:
            r = await c.get("/monitor-credentials/technologies", headers=_tok("view_only"))
            assert r.status_code == 200 and len(r.json()["data"]["technologies"]) == len(FORMS)
            pg = {"agent_name": AGENT, "technology": "postgresql", "values": FORMS["postgresql"]}
            assert (await c.post("/monitor-credentials", json=pg, headers=_tok("view_only"))).status_code == 403
            assert (await c.post("/monitor-credentials/test", json=pg, headers=_tok("view_only"))).status_code == 403
            assert (await c.post("/monitor-credentials", json={**pg, "agent_name": "nobody"}, headers=_tok())).status_code == 404

            # Test before saving: the agent gets the password, the console gets the result without it
            r = await c.post("/monitor-credentials/test", json=pg, headers=_tok("analyst"))
            assert r.status_code == 200, r.text
            bodies.append(r.text)
            res = r.json()["data"]
            assert res["connected"] and res["server_version"] == "PostgreSQL 16.4" and res["latency_ms"] == 12
            assert res["missing_privileges"] == ["pg_monitor (GRANT pg_monitor TO mon;)"] and res["tested_by"]
            assert sent[-1][1] == "cred_test" and sent[-1][2]["password"] == "S3cret-pg" and sent[-1][2]["sslmode"] == "require"

            # save one credential per technology
            ids = {}
            for tech, form in FORMS.items():
                before = len(sent)
                r = await c.post("/monitor-credentials", json={"agent_name": AGENT, "technology": tech, "values": form},
                                 headers=_tok("analyst"))
                assert r.status_code == 201, (tech, r.text)
                bodies.append(r.text)
                d = r.json()["data"]
                ids[tech] = d["credential"]["id"]
                assert d["credential"]["technology"] == tech
                inspector = CAT.BY_KEY[tech]["inspector"]
                assert d["monitor"]["started"] is inspector, (tech, d["monitor"])
                if inspector:
                    start = [s for s in sent if s[1] == "start"][-1][2]
                    assert start["service_name"] == d["credential"]["name"] and start["category"] == CAT.BY_KEY[tech]["category"]
                else:
                    assert len(sent) == before, tech                # no live inspector: nothing sent to the agent
            r = await c.post("/monitor-credentials", json={"agent_name": AGENT, "technology": "postgresql",
                                                           "values": FORMS["postgresql"]}, headers=_tok())
            assert r.status_code == 409
            r = await c.post("/monitor-credentials", json={"agent_name": AGENT, "technology": "oracle",
                                                           "values": {**FORMS["oracle"], "port": "x"}}, headers=_tok())
            assert r.status_code == 422

            # list / get: no secret anywhere, which ones are set
            r = await c.get("/monitor-credentials", params={"agent_name": AGENT}, headers=_tok("view_only"))
            bodies.append(r.text)
            items = {i["technology"]: i for i in r.json()["data"]["items"]}
            assert set(items) == set(FORMS)
            assert items["mongodb"]["secrets_set"] == {"uri": True, "password": True}
            assert items["oracle"]["values"]["oracle_service_name"] == "ORCLPDB1" and items["oracle"]["values"]["mode"] == "normal"
            assert items["weblogic"]["values"]["admin_url"] == "https://wls1:7002"
            assert items["iis"]["secrets_set"] == {} and items["iis"]["inspector"] is False
            r = await c.get(f"/monitor-credentials/{ids['redis']}", headers=_tok("view_only"))
            bodies.append(r.text)
            assert r.json()["data"]["values"]["username"] == "mon"

            # edit with blank password = keep; Test with the stored secret; last_test kept
            r = await c.put(f"/monitor-credentials/{ids['postgresql']}",
                            json={**pg, "values": {**FORMS["postgresql"], "password": "", "name": "erp-db"}}, headers=_tok("analyst"))
            assert r.status_code == 200, r.text
            bodies.append(r.text)
            stops = [s for s in sent if s[1] == "stop"][-2:]
            assert {s[2]["service_name"] for s in stops} == {"postgresql-pg1", "erp-db"}        # old name stopped
            assert [s for s in sent if s[1] == "start"][-1][2]["password"] == "S3cret-pg"
            r = await c.post("/monitor-credentials/test", json={**pg, "credential_id": ids["postgresql"],
                                                                 "values": {**FORMS["postgresql"], "password": ""}}, headers=_tok())
            assert r.status_code == 200 and sent[-1][2]["password"] == "S3cret-pg"
            r = await c.get(f"/monitor-credentials/{ids['postgresql']}", headers=_tok())
            assert r.json()["data"]["last_test"]["connected"] is True and r.json()["data"]["name"] == "erp-db"

            # stored encrypted (Fernet), decryptable for the agent
            async with get_async_session() as db:
                row = await db.get(CredentialStorage, ids["mongodb"])
                assert row.password_enc != "S3cret-mongo" and crypto.decrypt(row.password_enc) == "S3cret-mongo"
                assert "S3cret" not in (row.secrets_enc or "") and "S3cret-uri" in crypto.decrypt(row.secrets_enc)
                # a pre-9.3 row (argon2 hash) asks for the password again
                legacy = CredentialStorage(agent_name=AGENT, engine="mysql", host="old", service_name="legacy-my",
                                           user_name="u", password_enc="$argon2id$v=19$m=65536,t=3,p=4$abc$def")
                db.add(legacy)
                await db.commit()
                legacy_id = legacy.id
            r = await c.get(f"/monitor-credentials/{legacy_id}", headers=_tok())
            assert r.json()["data"]["password_reentry_required"] is True and r.json()["data"]["technology"] == "mysql"
            r = await c.put(f"/monitor-credentials/{legacy_id}", json={"agent_name": AGENT, "technology": "mysql",
                            "values": {"host": "old", "user_name": "u", "password": "", "name": "legacy-my"}}, headers=_tok())
            assert r.status_code == 200
            assert [s for s in sent if s[1] == "start"][-1][2].get("password") is None     # hash never sent as a password

            # offline agent: Test → 504, Save still works and says why the monitor did not start
            mode["agent"] = "offline"
            r = await c.post("/monitor-credentials/test", json=pg, headers=_tok())
            assert r.status_code == 504
            r = await c.put(f"/monitor-credentials/{ids['redis']}", json={"agent_name": AGENT, "technology": "redis",
                            "values": {**FORMS["redis"], "password": ""}}, headers=_tok())
            assert r.status_code == 200 and r.json()["data"]["monitor"]["started"] is False
            assert "did not answer" in r.json()["data"]["monitor"]["reason"]
            mode["agent"] = "old"
            r = await c.post("/monitor-credentials/test", json=pg, headers=_tok())
            assert r.status_code == 200 and r.json()["data"]["agent_too_old"] is True
            mode["agent"] = "online"

            # delete: stop sent, row gone, 404 after
            r = await c.delete(f"/monitor-credentials/{ids['redis']}", headers=_tok("view_only"))
            assert r.status_code == 403
            r = await c.delete(f"/monitor-credentials/{ids['redis']}", headers=_tok("analyst"))
            assert r.status_code == 200 and r.json()["data"]["stopped"] is True
            assert sent[-1][1] == "stop" and sent[-1][2]["service_name"] == "redis-r1"
            assert (await c.get(f"/monitor-credentials/{ids['redis']}", headers=_tok())).status_code == 404

            # no secret in any answer or audit entry
            for b in bodies:
                for s in SECRETS:
                    assert s not in b, s
            async with get_async_session() as db:
                audits = (await db.execute(select(AuditLogs).where(AuditLogs.action.like("monitor_credential.%")))).scalars().all()
                acts = {a.action for a in audits}
                assert {"monitor_credential.create", "monitor_credential.update", "monitor_credential.delete",
                        "monitor_credential.test"} <= acts
                dump = json.dumps([a.detail for a in audits], default=str)
                for s in SECRETS:
                    assert s not in dump, s
                await db.execute(delete(CredentialStorage).where(CredentialStorage.agent_name == AGENT))
                await db.execute(delete(Agents).where(Agents.agent_name == AGENT))
                await db.commit()
        finally:
            await c.aclose()
    asyncio.run(go())
