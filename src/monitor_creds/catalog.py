"""
monitor_creds/catalog.py — what each technology's credential form asks for (v9.3).

Served to the console by GET /monitor-credentials/technologies and used by the API to validate and store
a credential. One entry per technology:

    key          technology id (also the agent's cred_test technology)
    engines      engine names stored in credential_storage.engine / reported by the agent's list_services
    category     databases | web_servers | app_servers (the agent's inspector family) | None
    inspector    True when the agent has a live health inspector for it (Save starts it); False = stored and
                 testable, monitored through APM log collection only (monitor_note says how)
    fields       the form, in order: {key, label, type (text|number|password|select|checkbox), required,
                 default, placeholder, help, options [{value, label}], show_if {field: [values]}, secret,
                 column (credential_storage column; None = the `extra` JSON / secrets_enc for secrets)}
    grants       {title, where, lang, text} — the minimum rights, `{user}` / `{dbname}` replaced by the form
    help         one paragraph shown under the technology picker

The texts reuse what APM setup (src/apm/setup.py) already documents for the same engines.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Dict, List, Optional


def F(key, label, type="text", required=False, default=None, placeholder=None, help=None, options=None,
      show_if=None, secret=False, column=None) -> Dict[str, Any]:
    return {"key": key, "label": label, "type": type, "required": required, "default": default,
            "placeholder": placeholder, "help": help,
            "options": [{"value": v, "label": l} for v, l in options] if options else None,
            "show_if": show_if, "secret": secret, "column": column}


NAME = F("name", "Monitor name", required=False, placeholder="generated when left blank",
         help="How this monitor is listed under the agent (letters, digits, . _ - @ :). Unique per agent. Blank: the Oracle service / SID, else technology-host.")
HOST = lambda d="127.0.0.1": F("host", "Host", required=True, default=d, column="host",  # noqa: E731
                               help="As seen from the agent machine (127.0.0.1 when the service runs on the same machine).")
PORT = lambda p: F("port", "Port", type="number", required=True, default=p, column="port")  # noqa: E731
USER = lambda req=True, ph="guardlynx_mon": F("user_name", "User", required=req, placeholder=ph, column="user_name")  # noqa: E731
PASSWORD = lambda req=False: F("password", "Password", type="password", required=req, secret=True,  # noqa: E731
                               help="Stored encrypted; never shown again. Leave blank when editing to keep the saved one.")

# v9.34.0 — where the database runs. Advisory: it tailors the grants and endpoint hint shown below and
# does not change how the agent connects (that is the host / TLS fields). Stored in `extra`.
DEPLOY = lambda options, help: F("deployment", "Deployment", type="select", default="self_managed",  # noqa: E731
                                 options=options, help=help)

TECHNOLOGIES: List[Dict[str, Any]] = [
    {"key": "oracle", "label": "Oracle Database", "group": "Databases", "engines": ["oracle"], "category": "databases",
     "inspector": True,
     "help": "Health (tablespaces, sessions, waits, Data Guard) through the thin driver - no Oracle Client needed on the "
             "agent. Connect by service name (PDBs), SID, or a TNS alias from a tnsnames.ora / wallet folder on the agent. "
             "Oracle Cloud DBCS and AWS RDS for Oracle connect by service name to the cloud endpoint.",
     "fields": [DEPLOY([("self_managed", "Self-managed / on-prem / EC2"), ("oracle_dbcs", "Oracle Cloud DBCS"),
                        ("aws_rds", "AWS RDS for Oracle")],
                       "DBCS: the database host / service from the DBCS console. RDS: the RDS endpoint as the host and the "
                       "DB name as the service name; log in as the RDS master user (SYS is not available on RDS)."),
                HOST(), PORT(1521),
                F("connect_by", "Connect by", type="select", default="service_name",
                  options=[("service_name", "Service name"), ("sid", "SID"), ("tns", "TNS alias / wallet")]),
                F("oracle_service_name", "Service name", required=True, placeholder="ORCLPDB1",
                  show_if={"connect_by": ["service_name"]}, help="lsnrctl status lists the services the listener knows."),
                F("sid", "SID", required=True, placeholder="ORCL", show_if={"connect_by": ["sid"]}),
                F("tns_alias", "TNS alias", required=True, placeholder="PROD_HA", show_if={"connect_by": ["tns"]}),
                F("config_dir", "TNS_ADMIN / wallet folder (on the agent)", placeholder="C:\\oracle\\network\\admin",
                  show_if={"connect_by": ["tns"]}, help="Folder holding tnsnames.ora (and ewallet.pem for a wallet)."),
                F("wallet_password", "Wallet password", type="password", secret=True, show_if={"connect_by": ["tns"]},
                  help="Only for an encrypted ewallet.pem."),
                USER(ph="GUARDLYNX_MON"), PASSWORD(),
                F("mode", "Connect as", type="select", default="normal", options=[("normal", "Normal"), ("sysdba", "SYSDBA")],
                  help="Normal with the grants below is enough; SYSDBA only when your policy requires it."),
                NAME],
     "grants": {"title": "Minimum grants", "where": "SQL*Plus as SYS (in the PDB: ALTER SESSION SET CONTAINER = <pdb>;)",
                "lang": "sql",
                "text": "CREATE USER {user} IDENTIFIED BY \"<password>\";\nGRANT CREATE SESSION TO {user};\n"
                        "GRANT SELECT_CATALOG_ROLE TO {user};\n-- or, narrower:\n"
                        "GRANT SELECT ON SYS.V_$SESSION TO {user};\nGRANT SELECT ON SYS.V_$DATABASE TO {user};\n"
                        "GRANT SELECT ON SYS.V_$SYSSTAT TO {user};\nGRANT SELECT ON SYS.V_$SQLSTATS TO {user};\n"
                        "GRANT SELECT ON SYS.DBA_DATA_FILES TO {user};"},
     "grants_by": {
        "oracle_dbcs": {"title": "Minimum grants (Oracle Cloud DBCS)", "lang": "sql",
                        "where": "SQL*Plus as SYS on the DBCS database (in a PDB: ALTER SESSION SET CONTAINER = <pdb>;)",
                        "text": "CREATE USER {user} IDENTIFIED BY \"<password>\";\nGRANT CREATE SESSION TO {user};\n"
                                "GRANT SELECT_CATALOG_ROLE TO {user};"},
        "aws_rds": {"title": "Minimum grants (AWS RDS for Oracle)", "lang": "sql",
                    "where": "SQL*Plus as the RDS master user (SYS is not available on RDS)",
                    "text": "CREATE USER {user} IDENTIFIED BY \"<password>\";\nGRANT CREATE SESSION TO {user};\n"
                            "GRANT SELECT_CATALOG_ROLE TO {user};\n-- RDS blocks direct SYS.V_$ grants; "
                            "SELECT_CATALOG_ROLE covers the health views."}}},
    {"key": "postgresql", "label": "PostgreSQL", "group": "Databases", "engines": ["postgresql"], "category": "databases",
     "inspector": True,
     "help": "Connections, locks, replication, cache hit ratio, vacuum and bloat. pg_monitor lets the user read every "
             "session without being a superuser. AWS Aurora PostgreSQL and RDS for PostgreSQL connect the same way - "
             "use the cluster writer endpoint and sslmode require.",
     "fields": [DEPLOY([("self_managed", "Self-managed / on-prem / EC2"), ("aws_rds", "AWS RDS for PostgreSQL"),
                        ("aws_aurora", "AWS Aurora PostgreSQL")],
                       "Aurora: use the cluster writer endpoint as the host (the reader endpoint for a read-only monitor). "
                       "RDS / Aurora force TLS - set sslmode to require."),
                HOST(), PORT(5432), F("dbname", "Database", required=True, default="postgres", column="dbname"),
                USER(), PASSWORD(),
                F("sslmode", "sslmode", type="select", default="prefer",
                  options=[(m, m) for m in ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")],
                  help="Managed / cloud PostgreSQL (RDS, Aurora) usually needs require."),
                F("sslrootcert", "CA file (on the agent)", placeholder="/etc/ssl/certs/db-ca.pem",
                  show_if={"sslmode": ["verify-ca", "verify-full"]}),
                NAME],
     "grants": {"title": "Minimum grants", "where": "psql as a superuser", "lang": "sql",
                "text": "CREATE ROLE {user} LOGIN PASSWORD '<password>';\nGRANT pg_monitor TO {user};\n"
                        "GRANT CONNECT ON DATABASE {dbname} TO {user};"},
     "grants_by": {
        "aws_rds": {"title": "Minimum grants (AWS RDS for PostgreSQL)", "lang": "sql",
                    "where": "psql as the RDS master user (a member of rds_superuser)",
                    "text": "CREATE ROLE {user} LOGIN PASSWORD '<password>';\nGRANT pg_monitor TO {user};\n"
                            "GRANT CONNECT ON DATABASE {dbname} TO {user};"},
        "aws_aurora": {"title": "Minimum grants (AWS Aurora PostgreSQL)", "lang": "sql",
                       "where": "psql to the writer endpoint as the Aurora master user",
                       "text": "CREATE ROLE {user} LOGIN PASSWORD '<password>';\nGRANT pg_monitor TO {user};\n"
                               "GRANT CONNECT ON DATABASE {dbname} TO {user};"}}},
    {"key": "mysql", "label": "MySQL", "group": "Databases", "engines": ["mysql"], "category": "databases", "inspector": True,
     "help": "Connections, InnoDB buffer pool, replication and slow statements (performance_schema). AWS Aurora MySQL "
             "and RDS for MySQL connect the same way - use the cluster writer endpoint with TLS required.",
     "fields": [DEPLOY([("self_managed", "Self-managed / on-prem / EC2"), ("aws_rds", "AWS RDS for MySQL"),
                        ("aws_aurora", "AWS Aurora MySQL")],
                       "Aurora: use the cluster writer endpoint as the host (reader endpoint for a read-only monitor). "
                       "RDS / Aurora force TLS - set TLS to Required."),
                HOST(), PORT(3306), F("dbname", "Database (optional)", column="dbname",
                                     help="Only checked for access; the monitor reads the server-wide figures."),
                USER(), PASSWORD(),
                F("tls", "TLS", type="select", default="off",
                  options=[("off", "Off"), ("required", "Required (no certificate check)"), ("verify", "Verify certificate")]),
                F("ssl_ca", "CA file (on the agent)", show_if={"tls": ["verify"]}), NAME],
     "grants": {"title": "Minimum grants", "where": "mysql -u root -p", "lang": "sql",
                "text": "CREATE USER '{user}'@'%' IDENTIFIED BY '<password>';\n"
                        "GRANT PROCESS, REPLICATION CLIENT ON *.* TO '{user}'@'%';\n"
                        "GRANT SELECT ON performance_schema.* TO '{user}'@'%';"},
     "grants_by": {
        "aws_rds": {"title": "Minimum grants (AWS RDS for MySQL)", "lang": "sql",
                    "where": "mysql -h <rds-endpoint> -u <master user> -p (SUPER is not available on RDS; these are enough)",
                    "text": "CREATE USER '{user}'@'%' IDENTIFIED BY '<password>';\n"
                            "GRANT PROCESS, REPLICATION CLIENT ON *.* TO '{user}'@'%';\n"
                            "GRANT SELECT ON performance_schema.* TO '{user}'@'%';"},
        "aws_aurora": {"title": "Minimum grants (AWS Aurora MySQL)", "lang": "sql",
                       "where": "mysql -h <cluster writer endpoint> -u <master user> -p",
                       "text": "CREATE USER '{user}'@'%' IDENTIFIED BY '<password>';\n"
                               "GRANT PROCESS, REPLICATION CLIENT ON *.* TO '{user}'@'%';\n"
                               "GRANT SELECT ON performance_schema.* TO '{user}'@'%';"}}},
    {"key": "mariadb", "label": "MariaDB", "group": "Databases", "engines": ["mariadb"], "category": "databases", "inspector": True,
     "help": "Same health points as MySQL. On MariaDB 10.5+ REPLICATION CLIENT is called BINLOG MONITOR (either works). "
             "AWS RDS for MariaDB connects the same way - use the RDS endpoint with TLS required.",
     "fields": [DEPLOY([("self_managed", "Self-managed / on-prem / EC2"), ("aws_rds", "AWS RDS for MariaDB")],
                       "RDS: use the RDS endpoint as the host and set TLS to Required; grant as the RDS master user."),
                HOST(), PORT(3306), F("dbname", "Database (optional)", column="dbname"), USER(), PASSWORD(),
                F("tls", "TLS", type="select", default="off",
                  options=[("off", "Off"), ("required", "Required (no certificate check)"), ("verify", "Verify certificate")]),
                F("ssl_ca", "CA file (on the agent)", show_if={"tls": ["verify"]}), NAME],
     "grants": {"title": "Minimum grants", "where": "mariadb -u root -p", "lang": "sql",
                "text": "CREATE USER '{user}'@'%' IDENTIFIED BY '<password>';\n"
                        "GRANT PROCESS, BINLOG MONITOR ON *.* TO '{user}'@'%';\n"
                        "GRANT SELECT ON performance_schema.* TO '{user}'@'%';"}},
    {"key": "mongodb", "label": "MongoDB", "group": "Databases", "engines": ["mongodb"], "category": "databases", "inspector": True,
     "help": "serverStatus, replica set state and lag, per-database sizes. A replica set or Atlas cluster is easiest "
             "with a connection URI.",
     "fields": [F("connect_with", "Connect with", type="select", default="host",
                  options=[("host", "Host and port"), ("uri", "Connection URI")]),
                F("uri", "Connection URI", type="password", required=True, secret=True, show_if={"connect_with": ["uri"]},
                  placeholder="mongodb+srv://cluster0.example.net/?replicaSet=rs0",
                  help="Stored encrypted (it may hold a password). Leave blank when editing to keep it."),
                {**HOST(), "show_if": {"connect_with": ["host"]}}, {**PORT(27017), "show_if": {"connect_with": ["host"]}},
                F("auth_db", "Authentication database", default="admin"),
                USER(req=False), PASSWORD(),
                F("tls", "TLS", type="checkbox", default=False),
                F("tls_insecure", "Allow an untrusted certificate", type="checkbox", default=False, show_if={"tls": [True]}),
                NAME],
     "grants": {"title": "Minimum roles", "where": "mongosh as a user administrator", "lang": "js",
                "text": "use admin\ndb.createUser({\n  user: \"{user}\",\n  pwd: passwordPrompt(),\n"
                        "  roles: [ { role: \"clusterMonitor\", db: \"admin\" } ]\n})"}},
    {"key": "redis", "label": "Redis", "group": "Databases", "engines": ["redis"], "category": "databases", "inspector": True,
     "help": "Memory, keyspace, clients, persistence, replication and the slow log. Redis 6+ ACL users are supported; "
             "leave the user blank for the default user / requirepass.",
     "fields": [HOST(), PORT(6379), F("username", "ACL user (optional)", placeholder="guardlynx_mon"), PASSWORD(),
                F("tls", "TLS", type="checkbox", default=False),
                F("tls_insecure", "Allow an untrusted certificate", type="checkbox", default=False, show_if={"tls": [True]}),
                NAME],
     "grants": {"title": "Minimum ACL", "where": "redis-cli as an admin user", "lang": "text",
                "text": "ACL SETUSER {user} on ><password> ~* &* -@all +ping +info +slowlog|get +client|list\nACL SAVE"}},
    {"key": "sqlserver", "label": "Microsoft SQL Server", "group": "Databases", "engines": ["sqlserver", "mssql"],
     "category": "databases", "inspector": True,
     "help": "Sessions, waits, blocking, buffer-cache hit ratio and page life expectancy, I/O stalls, tempdb, last "
             "backups, Always On availability groups and database sizes (pymssql - no SQL Server client needed on the "
             "agent). Self-managed (Windows / Linux / EC2), AWS RDS for SQL Server and Azure SQL Managed Instance. "
             "SQL authentication only (a Windows-auth login is not reachable from a Linux agent).",
     "fields": [DEPLOY([("self_managed", "Self-managed / on-prem / EC2"), ("aws_rds", "AWS RDS for SQL Server"),
                        ("azure_mi", "Azure SQL Managed Instance")],
                       "RDS: the RDS endpoint as the host, the RDS master login for the grants below. Managed instances "
                       "force encryption - tick Encrypt connection."),
                HOST(), PORT(1433),
                F("instance", "Named instance (optional)", placeholder="SQLEXPRESS",
                  help="A named instance reached through the SQL Browser (host\\instance); leave blank to connect by port."),
                F("dbname", "Database (optional)", column="dbname",
                  help="Only checked for access; the monitor reads the server-wide figures."),
                USER(ph="mon"), PASSWORD(),
                F("encrypt", "Encrypt the connection with TLS", type="checkbox", default=False,
                  help="Amazon RDS and Azure SQL force encryption; pymssql negotiates it with the server."),
                NAME],
     "grants": {"title": "Minimum grants", "where": "sqlcmd / SSMS as a sysadmin, in the master database", "lang": "sql",
                "text": "CREATE LOGIN {user} WITH PASSWORD = '<password>';\n"
                        "GRANT VIEW SERVER STATE TO {user};      -- sessions, waits, blocking, I/O\n"
                        "GRANT VIEW ANY DEFINITION TO {user};    -- database sizes and objects\n"
                        "-- optional, for a per-database access check:\n"
                        "-- USE <database>;\n-- CREATE USER {user} FOR LOGIN {user};"},
     "grants_by": {
        "aws_rds": {"title": "Minimum grants (AWS RDS for SQL Server)", "lang": "sql",
                    "where": "sqlcmd / SSMS as the RDS master login, in the master database",
                    "text": "CREATE LOGIN {user} WITH PASSWORD = '<password>';\n"
                            "GRANT VIEW SERVER STATE TO {user};\nGRANT VIEW ANY DEFINITION TO {user};"},
        "azure_mi": {"title": "Minimum grants (Azure SQL Managed Instance)", "lang": "sql",
                     "where": "sqlcmd / SSMS as a server admin, in the master database",
                     "text": "CREATE LOGIN {user} WITH PASSWORD = '<password>';\n"
                             "GRANT VIEW SERVER STATE TO {user};\nGRANT VIEW ANY DEFINITION TO {user};"}}},
    {"key": "weblogic", "label": "Oracle WebLogic Server", "group": "Application servers", "engines": ["weblogic"],
     "category": "app_servers", "inspector": True,
     "help": "Server state, JVM heap, threads (hogging / stuck), JDBC data sources and deployments through the REST "
             "management API (12.2.1+).",
     "fields": [F("admin_url", "Admin server URL", required=True, default="http://127.0.0.1:7001", column="host",
                  help="http://host:7001 (or https://host:7002). The Monitor role is enough."),
                USER(ph="guardlynx_mon"), PASSWORD(req=True), NAME],
     "grants": {"title": "Monitor role", "where": "WebLogic Remote Console / Administration Console", "lang": "text",
                "text": "Security Realms -> myrealm -> Users and Groups -> Users -> New: {user}\n"
                        "{user} -> Groups -> add: Monitors\n(RestfulManagementServices must be enabled on the domain)"}},
    {"key": "wildfly", "label": "WildFly / JBoss EAP", "group": "Application servers", "engines": ["wildfly", "jboss"],
     "category": "app_servers", "inspector": True,
     "help": "Undertow listeners, data sources, deployments and JVM through the HTTP management API (port 9990). "
             "Leave the user blank on the same machine to use jboss-cli instead.",
     "fields": [HOST(), PORT(9990), USER(req=False, ph="monitor"), PASSWORD(), NAME],
     "grants": {"title": "Management user", "where": "on the server, as the user running WildFly", "lang": "shell",
                "text": "$JBOSS_HOME/bin/add-user.sh -m -u {user} -p '<password>'\n"
                        "# RBAC enabled: map the user to the Monitor role\n"
                        "$JBOSS_HOME/bin/jboss-cli.sh -c \"/core-service=management/access=authorization/role-mapping="
                        "Monitor/include={user}:add(name={user},type=USER)\""}},
    {"key": "tomcat", "label": "Apache Tomcat", "group": "Application servers", "engines": ["tomcat"],
     "category": None, "inspector": False,
     "monitor_note": "No live Tomcat inspector in the agent yet: the credential is stored and testable; request times "
                     "and errors come from APM log collection (catalina / access logs).",
     "help": "Reads the Manager app's status page (JVM memory, connector threads, request counts).",
     "fields": [F("status_url", "Manager status URL", required=True, default="http://127.0.0.1:8080/manager/status?XML=true"),
                USER(ph="guardlynx_mon"), PASSWORD(req=True), NAME],
     "grants": {"title": "manager-status role", "where": "conf/tomcat-users.xml, then restart Tomcat", "lang": "xml",
                "text": "<role rolename=\"manager-status\"/>\n<user username=\"{user}\" password=\"<password>\" "
                        "roles=\"manager-status\"/>\n<!-- remote agent: allow its IP in webapps/manager/META-INF/context.xml "
                        "(RemoteAddrValve) -->"}},
    {"key": "apache", "label": "Apache HTTP Server", "group": "Web servers", "engines": ["apache", "httpd"],
     "category": "web_servers", "inspector": True,
     "help": "Workers, requests per second and traffic from mod_status (?auto), plus the access / error logs on the agent.",
     "fields": [F("status_url", "server-status URL", required=True, default="http://127.0.0.1/server-status?auto",
                  help="mod_status machine-readable page (ends in ?auto)."),
                USER(req=False, ph="only when the page needs HTTP Basic auth"), PASSWORD(),
                F("access_log", "Access log (on the agent, optional)"), F("error_log", "Error log (on the agent, optional)"),
                NAME],
     "grants": {"title": "Enable mod_status", "where": "httpd.conf / apache2.conf, then reload", "lang": "apache",
                "text": "ExtendedStatus On\n<Location \"/server-status\">\n    SetHandler server-status\n"
                        "    Require ip 127.0.0.1 <agent IP>\n</Location>"}},
    {"key": "nginx", "label": "nginx", "group": "Web servers", "engines": ["nginx", "nginx.exe"], "category": "web_servers",
     "inspector": True,
     "help": "Active connections and request counters from stub_status, plus the access / error logs on the agent.",
     "fields": [F("status_url", "stub_status URL", required=True, default="http://127.0.0.1/nginx_status"),
                USER(req=False, ph="only when the page needs HTTP Basic auth"), PASSWORD(),
                F("access_log", "Access log (on the agent, optional)"), F("error_log", "Error log (on the agent, optional)"),
                NAME],
     "grants": {"title": "Enable stub_status", "where": "in the server { } block, then nginx -s reload", "lang": "nginx",
                "text": "location = /nginx_status {\n    stub_status;\n    allow 127.0.0.1;\n    allow <agent IP>;\n"
                        "    deny all;\n}"}},
    {"key": "iis", "label": "Microsoft IIS", "group": "Web servers", "engines": ["iis"], "category": None, "inspector": False,
     "monitor_note": "Windows agents only. Requests, status codes and time-taken come from the IIS W3C logs (APM log "
                     "collection); the credential tells the agent which site and log folder to read.",
     "help": "No password: the agent service (LocalSystem) reads the site state and its W3C log files.",
     "fields": [F("site_name", "Site name", required=True, default="Default Web Site"),
                F("log_folder", "Log folder (on the agent)", required=True, default="C:\\inetpub\\logs\\LogFiles"),
                NAME],
     "grants": {"title": "Logging fields", "where": "IIS Manager -> site -> Logging -> Select Fields", "lang": "text",
                "text": "Format: W3C\nFields: date, time, s-ip, cs-method, cs-uri-stem, cs-uri-query, s-port, c-ip, "
                        "cs(User-Agent), sc-status, sc-substatus, time-taken"}},
    {"key": "oracle_forms", "label": "Oracle Forms & Reports", "group": "Application servers",
     "engines": ["oracle_forms"], "category": None, "inspector": False,
     "monitor_note": "Forms sessions and the Reports queue are collected by the agent's APM Forms collector "
                     "(APM_REPORTS_URL on the agent); the credential is stored and testable here.",
     "help": "Reports Server queue through rwservlet showjobs; Forms sessions are counted from frmweb processes.",
     "fields": [F("reports_url", "Reports showjobs URL", required=True,
                  default="http://127.0.0.1:9002/reports/rwservlet/showjobs?server=rep_wls_reports"),
                USER(req=False, ph="only when rwservlet needs authentication"), PASSWORD(), NAME],
     "grants": None},
]

BY_KEY = {t["key"]: t for t in TECHNOLOGIES}
ENGINE_TO_TECH = {e: t["key"] for t in TECHNOLOGIES for e in t["engines"]}
ENGINE_TO_TECH.update({"postgres": "postgresql", "mongo": "mongodb", "forms": "oracle_forms", "reports": "oracle_forms"})


def catalog() -> List[Dict[str, Any]]:
    """The public catalog (a deep copy, safe to hand out)."""
    return deepcopy(TECHNOLOGIES)


def technology_for(engine: Optional[str]) -> Optional[str]:
    """Technology key for an engine name the agent reports or a row stores ('httpd' → 'apache')."""
    return ENGINE_TO_TECH.get(str(engine or "").strip().lower())


def visible(field: Dict[str, Any], values: Dict[str, Any], fields: List[Dict[str, Any]]) -> bool:
    """show_if: every listed field's current value (else its default) must be one of the allowed values."""
    defaults = {f["key"]: f.get("default") for f in fields}
    for k, allowed in (field.get("show_if") or {}).items():
        v = values.get(k, defaults.get(k))
        if v is None:
            v = defaults.get(k)
        if v not in allowed:
            return False
    return True
