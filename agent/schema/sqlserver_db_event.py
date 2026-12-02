"""schema/sqlserver_db_event.py — SQL Server health event -> sqlserver_db_events table."""
from dataclasses import dataclass
from typing import Optional, Any, ClassVar, List
from schema.db_event_base import BaseDbEvent

SQLSERVER_SECTIONS = [
    "basic_connectivity", "database_size", "active_connections", "locks_blocking",
    "wait_stats", "buffer_cache", "io_stalls", "always_on", "replication",
    "tempdb", "backups", "top_queries", "system_resources", "health_summary",
]


@dataclass
class SqlServerDbEvent(BaseDbEvent):
    engine: str = "sqlserver"
    category: str = "sqlserver_health"

    basic_connectivity: Optional[Any] = None
    database_size: Optional[Any] = None
    active_connections: Optional[Any] = None
    locks_blocking: Optional[Any] = None
    wait_stats: Optional[Any] = None
    buffer_cache: Optional[Any] = None
    io_stalls: Optional[Any] = None
    always_on: Optional[Any] = None
    replication: Optional[Any] = None            # normalised primary / DR (Always On) state
    tempdb: Optional[Any] = None
    backups: Optional[Any] = None
    top_queries: Optional[Any] = None
    system_resources: Optional[Any] = None
    health_summary: Optional[Any] = None

    SECTIONS: ClassVar[List[str]] = SQLSERVER_SECTIONS
    METRICS: ClassVar[List[tuple]] = []
