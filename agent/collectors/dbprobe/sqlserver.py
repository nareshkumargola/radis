"""sqlserver.py - the health points for Microsoft SQL Server (pymssql), each its own field.

Covers self-managed SQL Server (Windows / Linux / EC2) and managed instances (Amazon RDS
for SQL Server, Azure SQL Managed Instance). Every query is read-only and wrapped in safe()
because a least-privilege monitor (the VIEW SERVER STATE grant) can still be blocked from a
few DMVs on managed instances - the probe degrades to what it is allowed to read rather than
failing the whole inspection.
"""
from typing import Dict, Any
from collectors.dbprobe._util import rows, one, safe

DRIVER = "pymssql"


def _replication_from_hadr(replicas, hadr_enabled) -> Dict[str, Any]:
    """Normalise Always On availability-replica rows into the shared replication shape
    (dbprobe/replication.py) so the console pairs primary with secondary and alerts on lag."""
    base = {"engine": "sqlserver", "role": "standalone" if not hadr_enabled else "unknown",
            "health": "unknown", "apply_lag_s": None, "transport_lag_s": None, "lag_bytes": None,
            "gap": False, "gap_detail": None, "apply_running": None, "transport_running": None,
            "errors": [], "peers": [], "mode": {}, "switchover_status": None,
            "last_received": None, "last_applied": None, "source": "sys.dm_hadr_availability_replica_states"}
    if not replicas:
        return base
    local = next((r for r in replicas if r.get("is_local")), None)
    role = (local or {}).get("role_desc") or ""
    base["role"] = "primary" if role.upper() == "PRIMARY" else "standby" if role.upper() == "SECONDARY" else "unknown"
    health_vals = [str(r.get("synchronization_health_desc") or "").upper() for r in replicas]
    if any(h == "NOT_HEALTHY" for h in health_vals):
        base["health"] = "broken"
    elif any(h == "PARTIALLY_HEALTHY" for h in health_vals):
        base["health"] = "warn"
    elif health_vals and all(h == "HEALTHY" for h in health_vals):
        base["health"] = "ok"
    base["peers"] = [{"name": r.get("replica_server_name"), "state": r.get("synchronization_health_desc"),
                      "role": r.get("role_desc"), "connected": r.get("connected_state_desc"),
                      "operational": r.get("operational_state_desc")}
                     for r in replicas if not r.get("is_local")]
    base["mode"] = {"availability_group": (local or replicas[0]).get("ag_name"),
                    "sync": (local or {}).get("synchronization_health_desc")}
    base["transport_running"] = None if not replicas else all(
        str(r.get("connected_state_desc") or "").upper() in ("", "CONNECTED") for r in replicas)
    return base


def inspect(params: Dict[str, Any]) -> Dict[str, Any]:
    import pymssql
    from collectors.dbprobe.connect import mssql_kwargs
    conn = pymssql.connect(**mssql_kwargs(params))
    out: Dict[str, Any] = {}
    cur_db: Dict[str, Any] = {}
    try:
        try:
            conn.autocommit(True)
        except Exception:
            pass
        cur = conn.cursor()

        # 1. Basic connectivity & version
        out["basic_connectivity"] = one(cur, """
            SELECT @@VERSION AS version,
                   DB_NAME() AS current_database,
                   SUSER_SNAME() AS login_name,
                   CAST(SERVERPROPERTY('MachineName') AS varchar(128)) AS machine_name,
                   CAST(SERVERPROPERTY('InstanceName') AS varchar(128)) AS instance_name,
                   CAST(SERVERPROPERTY('Edition') AS varchar(128)) AS edition,
                   CAST(SERVERPROPERTY('ProductVersion') AS varchar(64)) AS product_version,
                   CAST(SERVERPROPERTY('ProductLevel') AS varchar(64)) AS product_level,
                   CAST(SERVERPROPERTY('IsHadrEnabled') AS int) AS hadr_enabled""")

        # 2. Database sizes (data + log) from sys.master_files (8 KB pages -> bytes)
        out["database_size"] = {"databases": safe(lambda: rows(cur, """
            SELECT DB_NAME(mf.database_id) AS name,
                   d.state_desc AS state,
                   d.recovery_model_desc AS recovery_model,
                   SUM(CAST(mf.size AS bigint)) * 8 * 1024 AS size_bytes
            FROM sys.master_files mf
            JOIN sys.databases d ON d.database_id = mf.database_id
            GROUP BY mf.database_id, d.state_desc, d.recovery_model_desc
            ORDER BY SUM(CAST(mf.size AS bigint)) DESC"""), [])}

        # 3. Active sessions / requests
        out["active_connections"] = {
            "by_status": safe(lambda: rows(cur, """
                SELECT status, COUNT(*) AS connections
                FROM sys.dm_exec_sessions WHERE is_user_process = 1
                GROUP BY status ORDER BY COUNT(*) DESC"""), []),
            "long_running": safe(lambda: rows(cur, """
                SELECT TOP 10 r.session_id, r.status, r.command,
                       r.total_elapsed_time/1000.0 AS elapsed_seconds,
                       r.wait_type, r.blocking_session_id,
                       DB_NAME(r.database_id) AS database_name
                FROM sys.dm_exec_requests r
                WHERE r.session_id > 50
                ORDER BY r.total_elapsed_time DESC"""), []),
        }

        # 4. Blocking chains
        out["locks_blocking"] = {"blocking": safe(lambda: rows(cur, """
            SELECT r.session_id AS blocked_session,
                   r.blocking_session_id AS blocking_session,
                   r.wait_type, r.wait_time/1000.0 AS wait_seconds,
                   DB_NAME(r.database_id) AS database_name
            FROM sys.dm_exec_requests r
            WHERE r.blocking_session_id <> 0"""), [])}

        # 5. Top waits (idle / benign waits filtered out)
        out["wait_stats"] = {"top": safe(lambda: rows(cur, """
            SELECT TOP 10 wait_type, waiting_tasks_count, wait_time_ms, signal_wait_time_ms,
                   (wait_time_ms - signal_wait_time_ms) AS resource_wait_ms
            FROM sys.dm_os_wait_stats
            WHERE waiting_tasks_count > 0
              AND wait_type NOT IN ('CLR_SEMAPHORE','LAZYWRITER_SLEEP','RESOURCE_QUEUE','SLEEP_TASK',
                   'SLEEP_SYSTEMTASK','SQLTRACE_BUFFER_FLUSH','WAITFOR','LOGMGR_QUEUE','CHECKPOINT_QUEUE',
                   'REQUEST_FOR_DEADLOCK_SEARCH','XE_TIMER_EVENT','BROKER_TO_FLUSH','BROKER_TASK_STOP',
                   'CLR_MANUAL_EVENT','CLR_AUTO_EVENT','DISPATCHER_QUEUE_SEMAPHORE','FT_IFTS_SCHEDULER_IDLE_WAIT',
                   'XE_DISPATCHER_WAIT','XE_DISPATCHER_JOIN','SQLTRACE_INCREMENTAL_FLUSH_SLEEP','ONDEMAND_TASK_QUEUE',
                   'BROKER_EVENTHANDLER','SLEEP_BPOOL_FLUSH','DIRTY_PAGE_POLL','HADR_FILESTREAM_IOMGR_IOCOMPLETION',
                   'SP_SERVER_DIAGNOSTICS_SLEEP','HADR_WORK_QUEUE','HADR_LOGCAPTURE_WAIT','HADR_CLUSAPI_CALL',
                   'QDS_PERSIST_TASK_MAIN_LOOP_SLEEP','QDS_ASYNC_QUEUE','WAIT_XTP_HOST_WAIT','WAIT_XTP_OFFLINE_CKPT_NEW_LOG')
            ORDER BY wait_time_ms DESC"""), [])}

        # 6. Buffer cache hit ratio + page life expectancy (perf counters)
        bc = safe(lambda: one(cur, """
            SELECT
              (SELECT CAST(cntr_value AS float) FROM sys.dm_os_performance_counters
                 WHERE counter_name = 'Buffer cache hit ratio'
                   AND CHARINDEX('Buffer Manager', object_name) > 0) AS cache_hit,
              (SELECT CAST(cntr_value AS float) FROM sys.dm_os_performance_counters
                 WHERE counter_name = 'Buffer cache hit ratio base'
                   AND CHARINDEX('Buffer Manager', object_name) > 0) AS cache_hit_base,
              (SELECT CAST(cntr_value AS bigint) FROM sys.dm_os_performance_counters
                 WHERE counter_name = 'Page life expectancy'
                   AND CHARINDEX('Buffer Manager', object_name) > 0) AS page_life_expectancy_s"""), {}) or {}
        try:
            if bc.get("cache_hit_base"):
                bc["cache_hit_ratio_pct"] = round(100.0 * float(bc.get("cache_hit") or 0) / float(bc["cache_hit_base"]), 2)
        except Exception:
            pass
        out["buffer_cache"] = bc

        # 7. I/O stalls per data / log file (slowest first)
        out["io_stalls"] = {"files": safe(lambda: rows(cur, """
            SELECT TOP 10 DB_NAME(vfs.database_id) AS database_name,
                   mf.name AS logical_name, mf.type_desc AS file_type,
                   vfs.num_of_reads, vfs.num_of_writes,
                   vfs.io_stall_read_ms, vfs.io_stall_write_ms, vfs.io_stall AS io_stall_ms
            FROM sys.dm_io_virtual_file_stats(NULL, NULL) vfs
            JOIN sys.master_files mf ON mf.database_id = vfs.database_id AND mf.file_id = vfs.file_id
            ORDER BY vfs.io_stall DESC"""), [])}

        # 8. Always On availability replicas (only populated when HADR is enabled)
        replicas = safe(lambda: rows(cur, """
            SELECT ag.name AS ag_name, ar.replica_server_name,
                   rs.is_local, rs.role_desc, rs.operational_state_desc,
                   rs.connected_state_desc, rs.synchronization_health_desc
            FROM sys.availability_groups ag
            JOIN sys.availability_replicas ar ON ar.group_id = ag.group_id
            JOIN sys.dm_hadr_availability_replica_states rs ON rs.replica_id = ar.replica_id"""), [])
        out["always_on"] = {"replicas": replicas or []}
        out["replication"] = _replication_from_hadr(replicas or [],
                                                     (out.get("basic_connectivity") or {}).get("hadr_enabled"))

        # 9. tempdb space (bytes)
        out["tempdb"] = safe(lambda: one(cur, """
            SELECT SUM(user_object_reserved_page_count) * 8 * 1024 AS user_objects_bytes,
                   SUM(internal_object_reserved_page_count) * 8 * 1024 AS internal_objects_bytes,
                   SUM(version_store_reserved_page_count) * 8 * 1024 AS version_store_bytes
            FROM tempdb.sys.dm_db_file_space_usage"""), {})

        # 10. Last full / log backup per database (msdb)
        out["backups"] = {"databases": safe(lambda: rows(cur, """
            SELECT d.name AS database_name,
                   MAX(CASE WHEN b.type = 'D' THEN b.backup_finish_date END) AS last_full,
                   MAX(CASE WHEN b.type = 'L' THEN b.backup_finish_date END) AS last_log
            FROM sys.databases d
            LEFT JOIN msdb.dbo.backupset b ON b.database_name = d.name
            GROUP BY d.name ORDER BY d.name"""), [])}

        # 11. Top queries by CPU (plan cache)
        out["top_queries"] = {"by_cpu": safe(lambda: rows(cur, """
            SELECT TOP 10 qs.execution_count,
                   qs.total_worker_time/1000.0 AS total_cpu_ms,
                   qs.total_elapsed_time/1000.0 AS total_elapsed_ms,
                   qs.total_logical_reads,
                   SUBSTRING(st.text, 1, 200) AS query_text
            FROM sys.dm_exec_query_stats qs
            CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) st
            ORDER BY qs.total_worker_time DESC"""), [])}

        # 12. Table count in the current database
        cur_db = safe(lambda: one(cur, "SELECT COUNT(*) AS table_count FROM sys.tables"), {}) or {}

        # 13. One-line health summary
        out["health_summary"] = safe(lambda: one(cur, """
            SELECT GETDATE() AS check_time,
                   (SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE is_user_process = 1) AS total_connections,
                   (SELECT COUNT(*) FROM sys.dm_exec_requests WHERE session_id > 50) AS active_requests,
                   CAST(SERVERPROPERTY('ProductVersion') AS varchar(64)) AS product_version"""), {})

        cur.close()
    finally:
        conn.close()

    bc = out.get("basic_connectivity", {})
    dbs = out.get("database_size", {}).get("databases") or []
    total_bytes = sum(int(d.get("size_bytes") or 0) for d in dbs)
    return {"db_version": bc.get("version"),
            "database_count": len(dbs),
            "databases": dbs,
            "table_count": cur_db.get("table_count"),
            "total_size_bytes": total_bytes or None,
            "current_database": bc.get("current_database"),
            "points": out}
