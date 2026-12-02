"""
collectors/dbprobe/connect.py - one place that turns a stored credential into driver connect arguments (v9.3).

Used by the health probes (postgres.py, mysql.py, mongo.py, redis.py, oracle.py) AND by the console's
"Test" button (collectors/cred_test.py), so a credential that tests OK is connected exactly the same way
by the monitor afterwards. Every builder accepts the pre-9.3 parameters unchanged (host, port, user,
password, dbname, service_name, sid, connect_timeout, unix_socket) and adds the per-technology ones:

    postgresql  sslmode (disable | allow | prefer | require | verify-ca | verify-full), sslrootcert
    mysql       tls (off | required | verify), ssl_ca
    mongodb     uri (mongodb:// or mongodb+srv://), auth_db, tls (bool), tls_insecure (bool)
    redis       username (ACL user), tls (bool), tls_insecure (bool), db
    oracle      oracle_service_name | sid | tns_alias (+ config_dir = TNS_ADMIN / wallet folder,
                wallet_password), mode (normal | sysdba)

Messages are ASCII (Windows service log is cp1252).
"""
from typing import Any, Dict

PG_SSLMODES = ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")


def _int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _true(v) -> bool:
    return v is True or str(v).strip().lower() in ("1", "true", "yes", "on")


def pg_kwargs(p: Dict[str, Any], timeout: int = 8) -> Dict[str, Any]:
    kw = dict(host=p.get("host") or None, port=_int(p.get("port"), 5432), user=p.get("user"),
              password=p.get("password"), dbname=p.get("dbname") or "postgres",
              connect_timeout=_int(p.get("connect_timeout"), timeout), application_name="sentinel_db_discovery")
    mode = str(p.get("sslmode") or "").strip().lower()
    if mode:
        if mode not in PG_SSLMODES:
            raise ValueError(f"sslmode must be one of {', '.join(PG_SSLMODES)}")
        kw["sslmode"] = mode
    if p.get("sslrootcert"):
        kw["sslrootcert"] = p["sslrootcert"]
    return kw


def mysql_kwargs(p: Dict[str, Any], timeout: int = 8) -> Dict[str, Any]:
    import ssl as _ssl
    kw = dict(host=p.get("host") or "127.0.0.1", port=_int(p.get("port"), 3306), user=p.get("user"),
              password=p.get("password") or "", connect_timeout=_int(p.get("connect_timeout"), timeout),
              read_timeout=10)
    # dbname is NOT selected here: the pre-9.3 probe ignored it and stored rows may hold a placeholder;
    # cred_test checks access to it separately.
    if p.get("unix_socket"):
        kw["unix_socket"] = p["unix_socket"]
    tls = str(p.get("tls") or "off").strip().lower()
    if tls in ("required", "require", "true", "on", "1"):
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE
        kw["ssl"] = ctx
    elif tls in ("verify", "verify-full", "verify_identity"):
        ctx = _ssl.create_default_context(cafile=p.get("ssl_ca") or None)
        kw["ssl"] = ctx
    return kw


def mssql_kwargs(p: Dict[str, Any], timeout: int = 8) -> Dict[str, Any]:
    """Arguments for pymssql.connect(). Managed SQL Server (Amazon RDS, Azure SQL MI) usually
    forces TLS; pymssql negotiates encryption with the server, so `encrypt` only records intent.
    A named instance is reached by host\\instance (no port) or host + port."""
    host = p.get("host") or "127.0.0.1"
    instance = str(p.get("instance") or "").strip()
    server = f"{host}\\{instance}" if instance else host
    kw: Dict[str, Any] = dict(server=server, user=p.get("user"), password=p.get("password") or "",
                              login_timeout=_int(p.get("connect_timeout"), timeout),
                              timeout=_int(p.get("query_timeout"), 15),
                              appname="sentinel_db_discovery", charset="UTF-8")
    # A named instance is resolved by the SQL Browser; otherwise connect by port.
    if not instance:
        kw["port"] = _int(p.get("port"), 1433)
    if p.get("dbname"):
        kw["database"] = p["dbname"]
    tds = str(p.get("tds_version") or "").strip()
    if tds:
        kw["tds_version"] = tds
    return kw


def mongo_client(p: Dict[str, Any], timeout_ms: int = 8000):
    import pymongo
    kw: Dict[str, Any] = dict(serverSelectionTimeoutMS=timeout_ms, connectTimeoutMS=timeout_ms)
    if p.get("user"):
        kw["username"] = p["user"]
        kw["password"] = p.get("password") or ""
        if p.get("auth_db"):
            kw["authSource"] = p["auth_db"]
    if _true(p.get("tls")):
        kw["tls"] = True
        if _true(p.get("tls_insecure")):
            kw["tlsAllowInvalidCertificates"] = True
    uri = str(p.get("uri") or "").strip()
    if uri:
        if not uri.startswith(("mongodb://", "mongodb+srv://")):
            raise ValueError("uri must start with mongodb:// or mongodb+srv://")
        return pymongo.MongoClient(uri, **kw)
    return pymongo.MongoClient(host=p.get("host") or "127.0.0.1", port=_int(p.get("port"), 27017), **kw)


def redis_client(p: Dict[str, Any], timeout: int = 8):
    import redis
    kw: Dict[str, Any] = dict(host=p.get("host") or "127.0.0.1", port=_int(p.get("port"), 6379),
                              password=p.get("password") or None, socket_timeout=timeout,
                              socket_connect_timeout=timeout, decode_responses=True,
                              db=_int(p.get("db", p.get("database", 0)), 0))
    user = p.get("username") or p.get("user")
    if user:
        kw["username"] = user
    if _true(p.get("tls")):
        kw["ssl"] = True
        if _true(p.get("tls_insecure")):
            kw["ssl_cert_reqs"] = None
    return redis.Redis(**kw)


def oracle_connect_args(p: Dict[str, Any], oracledb) -> Dict[str, Any]:
    """Arguments for oracledb.connect(): dsn from oracle_service_name / sid / tns_alias (in that order; the
    pre-9.3 `service_name` is the Oracle service when none of them is given), SYSDBA mode, TNS_ADMIN /
    wallet folder."""
    host = p.get("host") or "127.0.0.1"
    port = _int(p.get("port"), 1521)
    kw: Dict[str, Any] = dict(user=p.get("user"), password=p.get("password") or "")
    if p.get("oracle_service_name"):
        kw["dsn"] = oracledb.makedsn(host, port, service_name=p["oracle_service_name"])
    elif p.get("sid"):
        kw["dsn"] = oracledb.makedsn(host, port, sid=p["sid"])
    elif p.get("tns_alias"):
        kw["dsn"] = p["tns_alias"]
    elif p.get("service_name"):
        kw["dsn"] = oracledb.makedsn(host, port, service_name=p["service_name"])
    else:
        kw["dsn"] = f"{host}:{port}"
    if p.get("config_dir"):
        kw["config_dir"] = p["config_dir"]
        kw["wallet_location"] = p["config_dir"]
    if p.get("wallet_password"):
        kw["wallet_password"] = p["wallet_password"]
    if str(p.get("mode") or "").lower() == "sysdba":
        kw["mode"] = oracledb.AUTH_MODE_SYSDBA
    return kw
