"""
collectors/cred_test.py - "Test" for a monitor credential, run ON the agent (v9.3).

The console's Monitor credentials form sends   cred_test {technology, host, port, user, password, ...}
over MQTT; this module connects the same way the monitor will (collectors/dbprobe/connect.py for the
databases, the web / app-server probes' own URLs and auth), runs a few read-only checks and answers:

    {"success": true,            # the command ran (false only for an unknown technology / bad input)
     "connected": true|false,    # reached the service and logged in
     "technology": "postgresql",
     "server_version": "PostgreSQL 16.4 ...",
     "latency_ms": 12,           # connect + login + version query
     "missing_privileges": ["pg_monitor (GRANT pg_monitor TO mon;)"],
     "checks": [{"name": "...", "ok": true, "detail": "..."}],
     "error": "...",             # the driver's / server's exact message when connected is false
     "hint": "..."}              # what usually fixes that error

Nothing is written to the monitored system. Every check has a short timeout (TIMEOUT seconds) so the
console never waits longer than its own 25 s. All text returned or printed is ASCII (Windows service log
is cp1252; the console shows it as is). Passwords are never echoed back or logged.
"""
from __future__ import annotations

import base64
import os
import re
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from utils.commands import register

TIMEOUT = 8
ALIASES = {"postgres": "postgresql", "pg": "postgresql", "mongo": "mongodb", "httpd": "apache", "nginx.exe": "nginx",
           "jboss": "wildfly", "forms": "oracle_forms", "reports": "oracle_forms", "oracle_reports": "oracle_forms",
           "mssql": "sqlserver", "sql_server": "sqlserver", "sqlsrv": "sqlserver"}

_PUNCT = {"\u2014": "-", "\u2013": "-", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2026": "...",
          "\u2192": "->", "\u00a0": " "}


def ascii_text(s: Any, limit: int = 600) -> str:
    """Any message -> printable ASCII (common punctuation mapped, the rest '?'), cut to `limit` characters."""
    t = str(s if s is not None else "")
    for k, v in _PUNCT.items():
        t = t.replace(k, v)
    t = t.encode("ascii", "replace").decode("ascii")
    t = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", t)
    return t[:limit]


def _p(args: Dict[str, Any]) -> Dict[str, Any]:
    p = dict(args or {})
    if not p.get("user") and p.get("user_name"):
        p["user"] = p["user_name"]
    return p


class Missing(list):
    """Privileges the monitor needs that the user lacks (strings with the grant that fixes each)."""


# ── hints for the usual errors ────────────────────────────────────────────────
_HINTS = [
    (r"refused|ECONNREFUSED|actively refused|10061", "Nothing accepts connections at that host and port from this agent - "
     "check the port, that the service listens on that address (not only 127.0.0.1) and the firewall."),
    (r"timed out|timeout|ETIMEDOUT|10060", "No answer in time - a firewall drops the traffic or the host / port is wrong."),
    (r"Name or service not known|getaddrinfo failed|nodename nor servname|No address associated|11001",
     "The agent cannot resolve that host name - use an IP address or fix DNS on the agent machine."),
    (r"password authentication failed|ORA-01017|Access denied for user|Authentication failed|WRONGPASS|invalid username|"
     r"AuthenticationFailed|HTTP 401", "Wrong user name or password (or the user may not log in from this agent's address)."),
    (r"no pg_hba.conf entry", "PostgreSQL refuses this client address: add a host line for the agent's IP to pg_hba.conf "
     "and reload PostgreSQL."),
    (r"ORA-12514", "The listener does not know this service name - check `lsnrctl status` on the database host."),
    (r"ORA-12505", "The listener does not know this SID - check `lsnrctl status`, or connect by service name."),
    (r"ORA-28009|ORA-01031", "This user may not connect that way - use connect as Normal, or grant SYSDBA."),
    (r"DPY-4027|DPY-4000|tnsnames|TNS_ADMIN", "The TNS alias was not found - set the TNS_ADMIN / wallet folder to the "
     "folder holding tnsnames.ora on the agent machine."),
    (r"SSL|TLS|certificate", "TLS problem - check the TLS / sslmode setting matches the server (and the CA file)."),
    (r"not installed|No module named", "The database driver is missing from this agent build - upgrade the agent."),
    (r"HTTP 403", "The server answered 403 Forbidden - the user lacks the role, or the status page only allows other "
     "addresses (allow this agent's IP)."),
    (r"HTTP 404", "The URL does not exist on that server - check the path (and that the status module is enabled)."),
]


def hint_for(msg: str) -> Optional[str]:
    for pat, hint in _HINTS:
        if re.search(pat, msg or "", re.I):
            return hint
    return None


# ── HTTP helper (status pages, management APIs) ───────────────────────────────
def http(url: str, user: Optional[str] = None, password: Optional[str] = None, timeout: float = TIMEOUT,
         headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], str]:
    """GET -> (status, headers, body). HTTP errors are returned, not raised; network errors raise.
    TLS is not verified (status endpoints are usually internal / self-signed)."""
    h = {"User-Agent": "guardlynx-cred-test", **(headers or {})}
    if user:
        h["Authorization"] = "Basic " + base64.b64encode(f"{user}:{password or ''}".encode()).decode("ascii")
    req = urllib.request.Request(url, headers=h)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(512 * 1024).decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(64 * 1024).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            body = ""
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body


def _url(p: Dict[str, Any], key: str, default_path: str, default_port: int, scheme: str = "http") -> str:
    u = str(p.get(key) or "").strip()
    if u:
        return u if re.match(r"^https?://", u, re.I) else f"{scheme}://{u.lstrip('/')}"
    host = p.get("host") or "127.0.0.1"
    port = int(p.get("port") or default_port)
    return f"{scheme}://{host}:{port}{default_path}"


def _http_fail(st: int, url: str, role_hint: str = "") -> str:
    if st == 401:
        return f"HTTP 401 from {url} - wrong user name or password"
    if st == 403:
        return f"HTTP 403 from {url} - access denied" + (f" ({role_hint})" if role_hint else "")
    if st == 404:
        return f"HTTP 404 from {url} - no such page"
    return f"HTTP {st} from {url}"


# ── databases ─────────────────────────────────────────────────────────────────
def t_postgresql(p) -> Dict[str, Any]:
    import psycopg2
    from collectors.dbprobe.connect import pg_kwargs
    conn = psycopg2.connect(**pg_kwargs(p, TIMEOUT))
    missing, checks = Missing(), []
    try:
        conn.autocommit = True
        cur = conn.cursor()
        cur.execute("SELECT version(), current_user, current_database(), "
                    "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user)")
        ver, who, db, is_super = cur.fetchone()
        checks.append({"name": "login", "ok": True, "detail": f"{who} on database {db}"})
        mon = None
        try:
            cur.execute("SELECT pg_has_role(current_user, 'pg_monitor', 'MEMBER')")
            mon = bool(cur.fetchone()[0])
        except Exception:  # noqa: BLE001 - PostgreSQL < 10 has no pg_monitor
            pass
        ok = bool(is_super) or bool(mon)
        checks.append({"name": "pg_monitor", "ok": ok,
                       "detail": "superuser" if is_super else ("member of pg_monitor" if mon else "not a member of pg_monitor")})
        if not ok:
            missing.append(f"pg_monitor (GRANT pg_monitor TO {who};) - without it other sessions' queries and "
                           "replication details are hidden")
        try:
            cur.execute("SELECT count(*) FROM pg_extension WHERE extname = 'pg_stat_statements'")
            has = bool(cur.fetchone()[0])
            checks.append({"name": "pg_stat_statements", "ok": has,
                           "detail": "installed" if has else "not installed in this database (optional, for APM query times)"})
        except Exception:  # noqa: BLE001
            pass
        return {"server_version": ver, "missing": missing, "checks": checks}
    finally:
        conn.close()


def t_mysql(p) -> Dict[str, Any]:
    import pymysql
    from collectors.dbprobe.connect import mysql_kwargs
    conn = pymysql.connect(**mysql_kwargs(p, TIMEOUT))
    missing, checks = Missing(), []
    try:
        with conn.cursor() as c:
            c.execute("SELECT VERSION(), CURRENT_USER()")
            ver, who = c.fetchone()
            c.execute("SHOW GRANTS")
            grants = " ".join(str(r[0]) for r in c.fetchall()).upper()
        all_priv = "ALL PRIVILEGES ON *.*" in grants
        checks.append({"name": "login", "ok": True, "detail": str(who)})
        user_sql = "'" + str(who).replace("@", "'@'") + "'" if "@" in str(who) else str(who)
        for priv, why in (("PROCESS", "see other sessions' running statements"),
                          ("REPLICATION CLIENT", "read replica / binlog status")):
            alt = {"REPLICATION CLIENT": ("BINLOG MONITOR", "REPLICA MONITOR", "SLAVE MONITOR")}.get(priv, ())
            ok = all_priv or priv in grants or any(a in grants for a in alt)
            checks.append({"name": priv, "ok": ok, "detail": "granted" if ok else "not granted"})
            if not ok:
                missing.append(f"{priv} (GRANT {priv} ON *.* TO {user_sql};) - to {why}")
        try:
            with conn.cursor() as c:
                c.execute("SELECT 1 FROM performance_schema.events_statements_summary_by_digest LIMIT 1")
                c.fetchall()
            checks.append({"name": "performance_schema", "ok": True, "detail": "readable"})
        except Exception as e:  # noqa: BLE001
            checks.append({"name": "performance_schema", "ok": False, "detail": ascii_text(e, 200)})
            missing.append(f"SELECT on performance_schema (GRANT SELECT ON performance_schema.* TO {user_sql};)")
        if p.get("dbname"):
            with conn.cursor() as c:
                c.execute("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s", (p["dbname"],))
                seen = c.fetchone() is not None
            checks.append({"name": f"database {p['dbname']}", "ok": seen, "detail": "visible" if seen else "not visible to this user"})
            if not seen:
                missing.append(f"access to database {p['dbname']} (it does not exist or the user has no privilege on it)")
        return {"server_version": ver, "missing": missing, "checks": checks}
    finally:
        conn.close()


def t_oracle(p) -> Dict[str, Any]:
    from collectors.dbprobe import _thin_guard
    _thin_guard.install()
    import oracledb
    from collectors.dbprobe.connect import oracle_connect_args
    kw = oracle_connect_args(p, oracledb)
    kw["tcp_connect_timeout"] = TIMEOUT
    conn = oracledb.connect(**kw)
    missing, checks = Missing(), []
    try:
        cur = conn.cursor()
        cur.execute("SELECT USER, sys_context('USERENV','DB_NAME'), sys_context('USERENV','CON_NAME') FROM dual")
        who, dbn, con = cur.fetchone()
        checks.append({"name": "login", "ok": True, "detail": f"{who} on {dbn}" + (f" (container {con})" if con else "")})
        for view, sql in (("V$SESSION", "SELECT COUNT(*) FROM v$session WHERE ROWNUM = 1"),
                          ("V$DATABASE", "SELECT name FROM v$database"),
                          ("V$SYSSTAT", "SELECT COUNT(*) FROM v$sysstat WHERE ROWNUM = 1"),
                          ("V$SQLSTATS", "SELECT COUNT(*) FROM v$sqlstats WHERE ROWNUM = 1"),
                          ("DBA_DATA_FILES", "SELECT COUNT(*) FROM dba_data_files WHERE ROWNUM = 1")):
            try:
                cur.execute(sql)
                cur.fetchall()
                checks.append({"name": view, "ok": True, "detail": "readable"})
            except Exception as e:  # noqa: BLE001
                msg = ascii_text(e, 200)
                checks.append({"name": view, "ok": False, "detail": msg})
                missing.append(f"SELECT on {view} (GRANT SELECT_CATALOG_ROLE TO {who};)")
        return {"server_version": f"Oracle Database {conn.version}", "missing": missing, "checks": checks}
    finally:
        conn.close()


def t_sqlserver(p) -> Dict[str, Any]:
    import pymssql
    from collectors.dbprobe.connect import mssql_kwargs
    conn = pymssql.connect(**mssql_kwargs(p, TIMEOUT))
    missing, checks = Missing(), []
    try:
        cur = conn.cursor()
        cur.execute("SELECT @@VERSION, SUSER_SNAME(), DB_NAME(), "
                    "CAST(SERVERPROPERTY('ProductVersion') AS varchar(64))")
        ver, who, db, prodver = cur.fetchone()
        checks.append({"name": "login", "ok": True, "detail": f"{who} on database {db}"})
        # VIEW SERVER STATE is what every server-wide DMV the monitor reads needs.
        try:
            cur.execute("SELECT COUNT(*) FROM sys.dm_exec_sessions")
            cur.fetchall()
            checks.append({"name": "VIEW SERVER STATE", "ok": True, "detail": "server DMVs readable"})
        except Exception as e:  # noqa: BLE001
            checks.append({"name": "VIEW SERVER STATE", "ok": False, "detail": ascii_text(e, 200)})
            missing.append(f"VIEW SERVER STATE (GRANT VIEW SERVER STATE TO [{who}];) - without it sessions, "
                           "waits, blocking and I/O stalls are hidden")
        # sys.master_files drives the database-size section.
        try:
            cur.execute("SELECT COUNT(*) FROM sys.master_files")
            cur.fetchall()
            checks.append({"name": "sys.master_files", "ok": True, "detail": "database sizes readable"})
        except Exception as e:  # noqa: BLE001
            checks.append({"name": "sys.master_files", "ok": False, "detail": ascii_text(e, 200)})
            missing.append("VIEW ANY DEFINITION (GRANT VIEW ANY DEFINITION TO the monitor login) - for database sizes")
        if p.get("dbname"):
            try:
                cur.execute("SELECT 1 FROM sys.databases WHERE name = %s", (p["dbname"],))
                seen = cur.fetchone() is not None
            except Exception:  # noqa: BLE001
                seen = False
            checks.append({"name": f"database {p['dbname']}", "ok": seen,
                           "detail": "visible" if seen else "not visible to this login"})
        prod = f" {prodver}" if prodver else ""
        return {"server_version": (str(ver).splitlines()[0].strip() if ver else f"SQL Server{prod}"),
                "missing": missing, "checks": checks}
    finally:
        conn.close()


def t_mongodb(p) -> Dict[str, Any]:
    from collectors.dbprobe.connect import mongo_client
    cli = mongo_client(p, TIMEOUT * 1000)
    missing, checks = Missing(), []
    try:
        cli.admin.command("ping")
        ver = cli.admin.command("buildInfo").get("version")
        checks.append({"name": "login", "ok": True, "detail": p.get("user") or "no authentication"})
        for cmd, role in (("serverStatus", "clusterMonitor"), ("listDatabases", "clusterMonitor")):
            try:
                cli.admin.command(cmd)
                checks.append({"name": cmd, "ok": True, "detail": "allowed"})
            except Exception as e:  # noqa: BLE001
                checks.append({"name": cmd, "ok": False, "detail": ascii_text(e, 200)})
                if f"{role} role" not in " ".join(missing):
                    missing.append(f'{role} role (db.getSiblingDB("admin").grantRolesToUser("{p.get("user") or "<user>"}", '
                                   f'[{{role: "{role}", db: "admin"}}]))')
        return {"server_version": f"MongoDB {ver}", "missing": missing, "checks": checks}
    finally:
        cli.close()


def t_redis(p) -> Dict[str, Any]:
    from collectors.dbprobe.connect import redis_client
    r = redis_client(p, TIMEOUT)
    missing, checks = Missing(), []
    try:
        r.ping()
        ver = r.info("server").get("redis_version")
        checks.append({"name": "login", "ok": True, "detail": (p.get("username") or p.get("user") or "default user")})
        for name, fn, acl in (("INFO", lambda: r.info(), "+info"), ("SLOWLOG", lambda: r.slowlog_get(1), "+slowlog")):
            try:
                fn()
                checks.append({"name": name, "ok": True, "detail": "allowed"})
            except Exception as e:  # noqa: BLE001
                checks.append({"name": name, "ok": False, "detail": ascii_text(e, 200)})
                missing.append(f"{acl} (ACL SETUSER {p.get('username') or p.get('user') or '<user>'} {acl})")
        return {"server_version": f"Redis {ver}", "missing": missing, "checks": checks}
    finally:
        try:
            r.close()
        except Exception:  # noqa: BLE001
            pass


# ── web / application servers ────────────────────────────────────────────────
def t_apache(p) -> Dict[str, Any]:
    url = _url(p, "status_url", "/server-status", 80)
    if "auto" not in url.split("?", 1)[-1] or "?" not in url:
        url = url + ("&auto" if "?" in url else "?auto")
    st, hdr, body = http(url, p.get("user"), p.get("password"))
    if st != 200:
        raise RuntimeError(_http_fail(st, url, "mod_status allows only some addresses: add `Require ip <agent IP>` "
                                               "inside <Location /server-status>"))
    if not re.search(r"(Total Accesses|BusyWorkers|Scoreboard):", body):
        raise RuntimeError(f"{url} answered 200 but is not mod_status ?auto output - check the URL")
    m = re.search(r"ServerVersion:\s*(.+)", body)
    ver = (m.group(1).strip() if m else None) or hdr.get("server")
    busy = re.search(r"BusyWorkers:\s*(\d+)", body)
    return {"server_version": ver, "missing": Missing(),
            "checks": [{"name": "server-status", "ok": True,
                        "detail": f"{url} readable" + (f", {busy.group(1)} busy workers" if busy else "")}]}


def t_nginx(p) -> Dict[str, Any]:
    url = _url(p, "status_url", "/nginx_status", 80)
    st, hdr, body = http(url, p.get("user"), p.get("password"))
    if st != 200:
        raise RuntimeError(_http_fail(st, url, "stub_status location allows only some addresses: add `allow <agent IP>;`"))
    m = re.search(r"Active connections:\s*(\d+)", body)
    if not m:
        raise RuntimeError(f"{url} answered 200 but is not stub_status output - check the location has `stub_status;`")
    return {"server_version": hdr.get("server"), "missing": Missing(),
            "checks": [{"name": "stub_status", "ok": True, "detail": f"{url} readable, {m.group(1)} active connections"}]}


def t_tomcat(p) -> Dict[str, Any]:
    url = _url(p, "status_url", "/manager/status?XML=true", 8080)
    st, hdr, body = http(url, p.get("user"), p.get("password"))
    if st != 200:
        raise RuntimeError(_http_fail(st, url, "the user needs the manager-status role in tomcat-users.xml, and the "
                                               "Manager app's RemoteAddrValve must allow this agent's IP"))
    if "<status" not in body and "Server Status" not in body:
        raise RuntimeError(f"{url} answered 200 but is not the Manager status page - check the URL")
    checks = [{"name": "manager status", "ok": True, "detail": f"{url} readable"}]
    ver = hdr.get("server")
    m = re.search(r'<jvm>\s*<memory free=[\'"](\d+)[\'"] total=[\'"](\d+)[\'"] max=[\'"](\d+)', body)
    if m:
        checks.append({"name": "jvm", "ok": True, "detail": f"heap {int(m.group(2)) // 1048576} MB of {int(m.group(3)) // 1048576} MB"})
    base = url.split("/manager/", 1)[0]
    try:
        st2, _, info = http(base + "/manager/text/serverinfo", p.get("user"), p.get("password"), timeout=4)
        mv = re.search(r"Tomcat Version:\s*(.+)", info) if st2 == 200 else None
        if mv:
            ver = mv.group(1).strip()
    except Exception:  # noqa: BLE001 - version is a nice-to-have (needs manager-script)
        pass
    return {"server_version": ver, "missing": Missing(), "checks": checks}


def t_wildfly(p) -> Dict[str, Any]:
    import requests
    from requests.auth import HTTPDigestAuth
    host = p.get("host") or "127.0.0.1"
    port = int(p.get("port") or 9990)
    scheme = "https" if str(p.get("scheme") or "").lower() == "https" else "http"
    url = f"{scheme}://{host}:{port}/management"
    auth = HTTPDigestAuth(p["user"], p.get("password") or "") if p.get("user") else None
    r = requests.post(url, json={"operation": "read-resource", "address": [], "include-runtime": True},
                      auth=auth, timeout=TIMEOUT, verify=False)
    if r.status_code != 200:
        raise RuntimeError(_http_fail(r.status_code, url, "use a Management User (add-user.sh, ManagementRealm) - "
                                                          "the Monitor role is enough on RBAC-enabled servers"))
    res = (r.json() or {}).get("result") or {}
    ver = " ".join(str(x) for x in (res.get("product-name"), res.get("product-version") or res.get("release-version")) if x)
    return {"server_version": ver or None, "missing": Missing(),
            "checks": [{"name": "management API", "ok": True,
                        "detail": f"{url} readable, server state {res.get('server-state') or 'unknown'}"}]}


def t_weblogic(p) -> Dict[str, Any]:
    import requests
    from collectors.appprobe import weblogic as W
    base = W.base_url(p.get("admin_url") or p.get("host"), p.get("port"))
    s = requests.Session()
    s.auth = (p.get("user") or "", p.get("password") or "")
    s.verify = False
    try:
        d = W._get(s, base, "", fields="name,state,weblogicVersion,healthState", timeout=TIMEOUT)
    except W.WlsError as e:
        extra = (" Security Realms -> myrealm -> Users -> <user> -> Groups: add Monitors." if "403" in str(e) else "")
        raise RuntimeError(ascii_text(e) + extra) from None
    return {"server_version": f"WebLogic Server {d.get('weblogicVersion')}" if d.get("weblogicVersion") else None,
            "missing": Missing(),
            "checks": [{"name": "REST management", "ok": True,
                        "detail": f"server {d.get('name')} is {d.get('state')}"}]}


def t_iis(p) -> Dict[str, Any]:
    if os.name != "nt":
        raise RuntimeError("IIS runs on Windows only - pick a Windows agent for this credential")
    site = str(p.get("site_name") or "").strip()
    folder = str(p.get("log_folder") or r"C:\inetpub\logs\LogFiles").strip()
    checks, missing = [], Missing()
    ver = None
    try:
        import winreg
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\InetStp")
        ver = f"IIS {winreg.QueryValueEx(k, 'MajorVersion')[0]}.{winreg.QueryValueEx(k, 'MinorVersion')[0]}"
    except Exception:  # noqa: BLE001
        raise RuntimeError("IIS is not installed on this machine (no HKLM\\SOFTWARE\\Microsoft\\InetStp)") from None
    if site:
        appcmd = os.path.join(os.environ.get("windir", r"C:\Windows"), "System32", "inetsrv", "appcmd.exe")
        try:
            r = subprocess.run([appcmd, "list", "site", site, "/text:state"], capture_output=True, text=True,
                               timeout=TIMEOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            state = (r.stdout or "").strip()
            ok = r.returncode == 0 and bool(state)
            checks.append({"name": f"site {site}", "ok": ok, "detail": f"state {state}" if ok else "not found (appcmd list site)"})
            if not ok:
                raise RuntimeError(f"IIS site '{site}' was not found on this machine")
        except (OSError, subprocess.TimeoutExpired) as e:
            checks.append({"name": f"site {site}", "ok": False, "detail": ascii_text(e, 200)})
    if not os.path.isdir(folder):
        raise RuntimeError(f"log folder {folder} does not exist on this machine")
    try:
        n = sum(1 for root, _, files in os.walk(folder) for f in files if f.lower().endswith(".log"))
        checks.append({"name": "log folder", "ok": n > 0, "detail": f"{n} .log files under {folder}"})
    except OSError as e:
        missing.append(f"read access to {folder} for the agent's service account")
        checks.append({"name": "log folder", "ok": False, "detail": ascii_text(e, 200)})
    return {"server_version": ver, "missing": missing, "checks": checks}


def t_oracle_forms(p) -> Dict[str, Any]:
    url = str(p.get("reports_url") or "").strip()
    if not url:
        raise RuntimeError("enter the Reports showjobs URL, e.g. http://host:9002/reports/rwservlet/showjobs?server=rep_wls")
    if "statusformat" not in url:
        url += ("&" if "?" in url else "?") + "statusformat=xml"
    st, hdr, body = http(url, p.get("user"), p.get("password"))
    if st != 200:
        raise RuntimeError(_http_fail(st, url))
    checks = []
    try:
        from collectors.apm_forms import parse_showjobs
        parsed = parse_showjobs(body)
        c = parsed.get("counts") or {}
        checks.append({"name": "showjobs", "ok": True,
                       "detail": f"Reports server {parsed.get('server') or '?'}: {c.get('total', 0)} jobs, "
                                 f"{c.get('running', 0)} running, {c.get('failed', 0)} failed"})
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"{url} answered 200 but is not showjobs XML: {ascii_text(e, 200)}") from None
    try:
        import psutil
        n = sum(1 for pr in psutil.process_iter(["name"]) if (pr.info.get("name") or "").lower().startswith("frmweb"))
        checks.append({"name": "Forms sessions", "ok": True, "detail": f"{n} frmweb processes on this machine"})
    except Exception:  # noqa: BLE001
        pass
    return {"server_version": hdr.get("server"), "missing": Missing(), "checks": checks}


TESTERS = {
    "postgresql": t_postgresql, "mysql": t_mysql, "mariadb": t_mysql, "oracle": t_oracle, "mongodb": t_mongodb,
    "redis": t_redis, "sqlserver": t_sqlserver, "apache": t_apache, "nginx": t_nginx, "tomcat": t_tomcat,
    "wildfly": t_wildfly, "weblogic": t_weblogic, "iis": t_iis, "oracle_forms": t_oracle_forms,
}


def cred_test(args: Dict[str, Any]) -> Dict[str, Any]:
    """Console command `cred_test`: see the module docstring for the answer's shape."""
    tech = str((args or {}).get("technology") or (args or {}).get("engine") or "").strip().lower()
    tech = ALIASES.get(tech, tech)
    fn = TESTERS.get(tech)
    if fn is None:
        return {"success": False, "technology": tech, "connected": False,
                "error": f"unknown technology {tech!r}; this agent can test: {', '.join(sorted(TESTERS))}"}
    p = _p(args)
    t0 = time.monotonic()
    try:
        out = fn(p)
    except Exception as e:  # noqa: BLE001 - the error IS the answer
        msg = ascii_text(f"{type(e).__name__}: {e}" if not str(e) else str(e))
        print(ascii_text(f"[cred_test] {tech} {p.get('host') or ''}: failed - {msg[:200]}"))
        return {"success": True, "technology": tech, "connected": False,
                "latency_ms": int((time.monotonic() - t0) * 1000), "error": msg, "hint": hint_for(msg),
                "missing_privileges": [], "checks": []}
    ms = int((time.monotonic() - t0) * 1000)
    missing = [ascii_text(m, 300) for m in out.get("missing") or []]
    print(ascii_text(f"[cred_test] {tech} {p.get('host') or ''}: connected in {ms} ms, {len(missing)} missing privileges"))
    return {"success": True, "technology": tech, "connected": True, "latency_ms": ms,
            "server_version": ascii_text(out.get("server_version"), 200) if out.get("server_version") else None,
            "missing_privileges": missing,
            "checks": [{"name": ascii_text(c.get("name"), 80), "ok": bool(c.get("ok")), "detail": ascii_text(c.get("detail"), 300)}
                       for c in out.get("checks") or []]}


register("cred_test", cred_test)
