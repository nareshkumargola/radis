import os
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import SQLAlchemyError
from dotenv import load_dotenv
from sqlalchemy import insert
from contextlib import asynccontextmanager
from db.base import Base
from models.user_model import Users , CommunicationChannel
from models.password_reset_model import PasswordResets  # noqa: F401  v9.21.1 self-service password reset
from models.agent_model import AgentGroups , Agents
from models.event_model import AuthEvents , ProcessEvents , NetworkEvents , USBEvents , FileEvents
from models.db_events_models import (
    PostgresDbEvents, MysqlDbEvents, OracleDbEvents, RedisDbEvents, MongoDbEvents, SqlServerDbEvents,
)
from models.agent_model import AgentGroups , Agents , ServicesCredentials
from models.fly_events_model import FlyEvents
from models.web_server_events_model import WebServerEvents
from models.event_model import AuthEvents , ProcessEvents , NetworkEvents , USBEvents , FileEvents , CapacityMonitoringEvents
import json
from datetime import datetime
from models.appserver_events_model import AppServerEvents
from models.retention_model import RetentionPolicy  # noqa: F401  v9.38.x per-feature data retention
from models.security_alert_model import SecurityAlerts
from models.audit_log_model import AuditLogs
from models.user_dashboard_model import UserDashboards
from models.syslog_model import SyslogSources, FirewallEvents
from models.netmon_model import NetworkDevices, DeviceMetrics, DeviceConfigs
from models.agent_enrollment_model import AgentEnrollments
from models.channel_account_model import ChannelAccount
from models.credential_model import CredentialStorage, WebInspectConfig
from models.aiflow_model import AiProviders, AiFlows, AiAgentPolicies, AiBlockEvents
from models.waf_model import WafSites, WafRules, WafEvents, WafUrlChecks
from models.waf_model import WafHosts, WafRedirects  # noqa: F401  (v8.7 proxy + redirects)
from models.waf_model import WafDnsProviders, WafDnsChanges  # noqa: F401  (v8.8 DNS provider connectors)
from models.waf_gateway_model import WafGatewayGroups, WafGatewayLogs, WafTrafficRollups  # noqa: F401  (v8.8 gateway HA/logs/traffic)
from models.waf_gateway_model import WafDnsChecks  # noqa: F401  (v8.9 DNS check history for the analytics)
from models.waf_gateway_model import WafNodeMetrics, WafBackendGroups  # noqa: F401  (v8.9 node load + shared backend groups)
from models.waf_site_model import WafSiteDeployState  # noqa: F401  (v9.0 site deployment truth / WAF-SITE-NOT-LIVE)
from models.cloud_model import CloudAccounts, SshKeys, WafCloudNodes, WafCloudLbs  # noqa: F401  (v9.0 Cloud & SSH keys, node jobs)
from models.waf_ops_model import WafSshIdentity, WafNodeAccess, WafNodeRestarts, WafGatewayUpdateJobs  # noqa: F401  (v9.13.0 gateway restart, remote logs)
from models.wls_alert_model import ApmWlsCustomAlerts  # noqa: F401  (v9.14.0 custom WebLogic alerts)
from models.rum_model import ApmRumEvents, ApmRumSites, ApmRumErrors  # noqa: F401  (v9.14.0 browser timing)
from models.vpn_model import VpnConnections, VpnEvents  # noqa: F401  (v9.1 site-to-site VPN connections)
from models.vpn_model import VpnServer, VpnProfiles, VpnServerEvents  # noqa: F401  (v9.1.x remote-access VPN server)
from models.av_model import AvConnectors, AvDetections, AvHostMap, AvPushResults  # noqa: F401  (v9.1 antivirus integrations)
from models.agent_update_model import AgentReleases, AgentUpdateBatches, AgentUpdateJobs, AgentDownloadTokens  # noqa: F401  (v9.1 agent releases / one-click upgrades)
from models.patch_job_model import PatchJobBatches, PatchJobs, PatchSchedules  # noqa: F401  (v9.3 patch jobs / schedules / OS upgrade)
from models.patch_policy_model import PatchPolicy, PatchBlackouts, PatchExceptions, PatchApprovals, PatchAgentSettings  # noqa: F401  (v9.16 patch policy)
from models.response_model import BlockedIps, ResponsePolicy
from models.response_model import IpBlockAgentState, IpBlockEvents  # noqa: F401  (v8.8 endpoint IP blocking)
from models.response_model import SoftwareBlocks, SoftwareBlockEvents  # noqa: F401  (v8.8 software blocking)
from models.response_model import ResponseActions, ResponseTraces  # noqa: F401  (v9.1 kill / trace history)
from models.response_model import TrafficLists  # noqa: F401  (v9.28.0 URL / address lists)
from models.detection_model import DetectionRules
from models.email_model import EmailConnectors, EmailMessages, EmailPolicy, EmailListEntries, EmailSenders
from models.email_model import EmailAuthDomains, DmarcReports, DmarcRows, EmailAuthSettings, EmailAuthTests  # noqa: F401  v9.25.0 SPF / DKIM / DMARC
from models.apm_model import (ApmWebRequests, ApmWebRollups, ApmGatewayRequests, ApmDbStatements,
                              ApmDbLive, ApmSources, ApmPlans, ApmSlos, ApmTransactions, ApmRequestEvidence)
from models.apm_model import ApmIpGeo  # noqa: F401  (v8.8 APM region filter)
from models.apm_model import ApmConfigChanges, ApmFormsReports  # noqa: F401  (v9.1 one-click setup, Forms & Reports)
from models.apm_model import ApmDbSessionSql  # noqa: F401  (v9.10.0 the SQL of each database session)
from models.apm_workflow_model import ApmWorkflowSettings, ApmWorkflowSnapshots  # noqa: F401  (v9.4 APM process workflow)
from models.db_replication_model import DbReplicationPairs, DbReplicationSamples  # noqa: F401  (v9.1 primary / DR)
from models.vapt_model import (VaptTargets, VaptVerifications, VaptScans, VaptFindings, ReportBranding,  # noqa: F401  (v8.8 VAPT)
                               VaptChecks, VaptScreenshots)
from models.compliance_model import (Assets, PatchStatus, RegulatorySources, ComplianceControls,
                                     ComplianceReportRuns, ComplianceDeviations, AlertRoutingRules, ScheduledReports)
from models.compliance_model import AgentPosture, ComplianceAttestations, ScheduledReportRuns  # noqa: F401  (v8.8)
from models.compliance_model import PatchInventory, PatchItems, WindowsBuilds, OsComplianceResults  # noqa: F401  (v9.1 patches / OS benchmark)
from models.aiflow_model import AiProviderIps, DnsObservations  # noqa: F401  (v8.8)
from models.threat_model import ThreatSources, ThreatIndicators, ThreatLookups, ThreatHits, ThreatPolicy, ThreatBlocks, ThreatAllowList, ThreatRules  # noqa: F401  (v9.1 threat intelligence)
from models.cloud_metrics_model import CloudMetrics  # noqa: F401  v9.1.1 shared metric store
from models.identity_model import (AdEvents, AdInventory, AdObjectsSnapshot, PamEvents, PamInventory,  # noqa: F401  (v9.1.1 identity)
                                   EntraConnectors, EntraSignins, EntraAudit, EntraInventory)
from models.cloudmon_model import CloudMonAccounts, CloudResources, CloudEvents, CloudFindings, CloudCosts, CloudFlows, CloudFlowBaselines  # noqa: F401  v9.2 cloud monitoring
from models.dashboard_model import Dashboards, DashboardVersions, DashboardHomes  # noqa: F401  v9.2 dashboards
from models.install_address_model import InstallAddresses  # noqa: F401  v9.3 server addresses for agent installs
from models.desktop_model import DesktopSoftware, DesktopInventoryState  # noqa: F401  v9.3 XDR desktops (software inventory)
from models.rbac_model import Organizations, OrgSites, Roles, UserScopes  # noqa: F401  v9.3 multi-org tenancy / RBAC
from models.event_allowlist_model import EventAllowlist, EventAllowlistHits  # noqa: F401  v9.3 events allowlist / suppression
from models.vuln_model import VulnInventory, VulnFindings, VulnCveCache, VulnSourceCache, VulnSettings  # noqa: F401  v9.3 vulnerabilities
from models.backup_model import BackupDestinations, BackupPolicies, BackupRuns  # noqa: F401  v9.3 backups to cloud buckets
from models.auth_settings_model import AuthSettings  # noqa: F401  v9.6.3 sign-in CAPTCHA
from models.apm_profile_model import ApmProfileTargets, ApmProfileSessions, ApmProfileSlices  # noqa: F401  v9.6.2 code-level profiling
from models.waf_autoscale_model import WafScalingPolicies, WafScalingActions  # noqa: F401  v9.4 WAF HA group autoscaling
from models.k8s_model import K8sClusters, K8sObjects, K8sEvents, K8sMetrics  # noqa: F401  v9.4 Kubernetes monitoring
from models.container_model import ContainerHosts, Containers, ContainerStats, ContainerEvents, K8sNodeEnrollments  # noqa: F401  v9.4 containers
from models.db_index_model import DbIndexBuilds  # noqa: F401  v9.5.3 index builds (Administration -> Database)
from models.edr_model import IsolationState, QuarantinedFiles, HuntQueries  # noqa: F401  v9.19.0 EDR
from models.epp_model import EppPolicies, EppPolicyVersions, EppRules, EppHashes, EppExclusions, EppDetections, EppAgentState  # noqa: F401  v9.20.0 endpoint protection
from models.alerting_model import AlertPolicies, AlertRecipientGroups, AlertTemplates, AlertMetricRules, AlertDeliveries  # noqa: F401  v9.18.0 alert settings
from models.phish_model import (  # noqa: F401  v9.21.0 security awareness / phishing simulation
    PhishAudiences, PhishRecipients, PhishTemplates, PhishLandingPages,
    PhishCampaigns, PhishTargets, PhishEvents, PhishSettings, PhishPrograms,
    PhishLessons, PhishTraining, PhishManagerNotices,   # v9.24.0
)
from models.saas_model import SaasAccounts, SaasTokens, SaasEvents, SaasSettings  # noqa: F401  v9.17.0 SaaS mode (used only when DEPLOY_MODE=saas)
from db.indexes import register as _register_indexes
_register_indexes()   # v9.5.3: performance indexes join the model indexes (create_all, Alembic, upgrade SQL, builder)
import hashlib, json
from rule_based.sigma_rules.sigma_batch import run_sigma_on_batch
from core.settings import settings


DATABASE_URL_ASYNC = settings.async_database_url

async_engine: AsyncEngine = create_async_engine(
    DATABASE_URL_ASYNC,
    pool_size=settings.db_pool_size,
    max_overflow=settings.db_max_overflow,
    pool_pre_ping=True,
    echo=settings.db_echo,
)

AsyncSessionLocal = sessionmaker(
    async_engine, class_=AsyncSession, expire_on_commit=False
)




async def get_async_db():
    """
    Async context manager providing a scoped AsyncSession for a designated target database.

    Examples:
    ---------
    >>> async with get_async_db() as session:
    >>>     result = await session.execute(select(User))
    >>>     data = result.scalars().all()
    """

    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()

get_async_session = asynccontextmanager(get_async_db)

async def create_db_and_tables():
    """Dev-mode schema bootstrap. Production runs `alembic upgrade head` instead
    (AUTO_CREATE_TABLES=false) — see alembic/README.md."""
    from db.timescale import apply_timescale
    from db.wait import wait_for_database

    await wait_for_database()
    if settings.auto_create_tables:
        print("[db] AUTO_CREATE_TABLES=true — running metadata.create_all")
        async with async_engine.begin() as conn:
            try:
                await conn.run_sync(Base.metadata.create_all)
            except SQLAlchemyError as e:
                raise RuntimeError(f"Failed to initialize tables: {e}")
        # columns added by newer versions to tables that already exist
        from db.migrate import apply_sync
        async with async_engine.begin() as conn:
            added = await conn.run_sync(apply_sync)
        for a in added:
            print(f"[db] added column {a}")
    else:
        print("[db] AUTO_CREATE_TABLES=false — expecting schema managed by Alembic")

    if settings.timescale_enabled:
        async with async_engine.begin() as conn:
            await apply_timescale(conn)

    # AI provider catalog: idempotent, adds only missing rows, never edits yours
    from aiflows.catalog import seed_providers
    async with get_async_session() as session:
        added = await seed_providers(session)
        if added:
            print(f"[aiflow] provider catalog: {added} entries added")

    if settings.demo_seed_active:          # explicit dev flag; never in production
        from compliance.seed import seed
        from compliance.seed_xdr import seed_xdr
        from compliance.seed_components import seed_components
        from compliance.seed_waf import seed_waf
        async with get_async_session() as session:
            result = await seed_components(session)
            if result.get("seeded"):
                print(f"[agents] SAMPLE components/AI flows seeded: {result}")
        async with get_async_session() as session:
            result = await seed_waf(session)
            if result.get("seeded"):
                print(f"[waf] SAMPLE sites/policies/events seeded: {result}")
        from compliance.seed_waf import seed_waf_origin
        async with get_async_session() as session:
            result = await seed_waf_origin(session)
            if result.get("seeded"):
                print(f"[waf] SAMPLE origin-side endpoint telemetry seeded: {result}")
        from compliance.seed_history import seed_history
        async with get_async_session() as session:
            result = await seed_history(session)
            if result.get("seeded"):
                print(f"[history] SAMPLE year of component samples seeded: {result}")
        async with get_async_session() as session:
            result = await seed(session)
            if result.get("seeded"):
                print(f"[compliance] SAMPLE data seeded: {result}")
        async with get_async_session() as session:
            result = await seed_xdr(session)
            if result.get("seeded"):
                print(f"[xdr] SAMPLE firewall/device data seeded: {result}")
        from compliance.seed_xdr import preload_sample_geo
        preload_sample_geo()   # map renders offline; real IPs still resolve live
        

CATEGORIES_TABLE_MAPPING = {
    "authentication": AuthEvents ,
    "file": FileEvents,
    "network": NetworkEvents,
    "process": ProcessEvents ,
    "usb" : USBEvents,
    "postgres_health": PostgresDbEvents,
    "mysql_health":    MysqlDbEvents,
    "oracle_health":   OracleDbEvents,
    "redis_health":    RedisDbEvents,
    "mongodb_health":  MongoDbEvents,
    "sqlserver_health": SqlServerDbEvents,
    "web_server_health": WebServerEvents,
    "fly_health" : FlyEvents,
    "resource" : CapacityMonitoringEvents,
    "appserver_health":AppServerEvents,
    "ai_block": AiBlockEvents,          # v8.7: attempts the agent's AI policy blocked / observed
    "ip_block_hit": IpBlockEvents,      # v8.8: attempts the agent's firewall dropped for the IP blocklist
    "software_block_hit": SoftwareBlockEvents,  # v8.8: software blocks the agent enforced (killed, blocked start/connection)
    }
# # per table: which columns define "the same log" (exclude id, timestamp, msg_id, pid, counts)
# FINGERPRINT_FIELDS = {
#     "file":    ["agent_name","action","file_path","file_name","file_extension","user_name"],
#     "process": ["agent_name","process_name","process_command_line","","proces_executable","process_user"],
#     "network": ["agent_name","network_dst_ip","network_dst_port","network_transport","process_command_line","process_name"],
#     "auth":    ["agent_name","action","username","outcome"],
#     "usb":     ["agent_name","action","usb_serial","usb_product"],
# }

# def fingerprint(category, record):
#     fields = FINGERPRINT_FIELDS.get(category, [])
#     vals = {k: record.get(k) for k in fields}
#     blob = json.dumps(vals, sort_keys=True, default=str)
#     return hashlib.sha256(blob.encode()).hexdigest()


# # lives on the consumer, survives across batches
# LAST_FP = {}   # {(agent_id, category): last_fingerprint}

# def drop_adjacent_dupes(category, records):
#     out = []
#     for rec in records:                       # records already in arrival order
#         fp = fingerprint(category, rec)
#         key =(rec.get("agent_name"), category)
#         if LAST_FP.get(key) == fp:
#             continue                          # same as previous -> skip
#         LAST_FP[key] = fp                     # different -> keep, remember it
#         rec["event_fingerprint"] = fp
#         out.append(rec)
#     return out
def _group_by_category(data_to_push):
    meta_data   = data_to_push.get("meta_data") or {}
    events_data = data_to_push.get("event_data") or []
    agent_name  = meta_data.get("agent_name")
    agent_ip = meta_data.get("main_ip")
    category_wise_data = {}
    for ed in events_data:
        cat = ed.get("category")
        if not cat:
            continue
        ed["agent_name"] = agent_name
        ed["agent_ip"]= agent_ip
        if cat not in category_wise_data:
            category_wise_data[cat] = []
            if isinstance(ed.get("tags"), str):
                try:
                    ed["tags"] = json.loads(ed["tags"])
                except Exception:
                    ed["tags"] = [ed["tags"]]
        category_wise_data[cat].append(ed)
    return category_wise_data


async def push_data_to_db(data_to_push):
    await _push_data_to_db(data_to_push)
    # v9.14.0: WebLogic alerts are checked the moment its data arrives, not with the next sweep
    try:
        cats = {e.get("category") for e in (data_to_push.get("event_data") or []) if isinstance(e, dict)}
        if cats & {"apm_web", "apm_evidence", "appserver_health"}:
            from detections.wls_custom import poke
            poke()
    except Exception:                                        # noqa: BLE001 - never stall ingest
        pass


async def _push_data_to_db(data_to_push):
    category_wise_data = _group_by_category(data_to_push)
    # print(category_wise_data)
    for cat, records in category_wise_data.items():
        if cat == "posture":                     # v8.8: endpoint posture → compliance/posture.py
            from compliance.posture import ingest_posture
            await ingest_posture(data_to_push.get("meta_data") or {}, records)
            continue
        if cat == "vuln_inventory":              # v9.3: software inventory → vuln/inventory.py
            from vuln.inventory import ingest_vuln_inventory
            await ingest_vuln_inventory(data_to_push.get("meta_data") or {}, records)
            continue
        if cat in ("container_inventory", "container_stats"):   # v9.4: containers → containers/ingest.py
            from containers.ingest import ingest_containers
            await ingest_containers(cat, data_to_push.get("meta_data") or {}, records)
            continue
        if cat == "patch_inventory":             # v9.1: patch level inventory → compliance/patches.py
            from compliance.patches import ingest_patch_inventory
            await ingest_patch_inventory(data_to_push.get("meta_data") or {}, records)
            continue
        if cat in ("apm_web", "apm_db", "apm_evidence"):   # APM: one event carries many rows → apm/ingest.py
            from apm.ingest import ingest_apm
            await ingest_apm(cat, records)
            continue
        if cat in ("postgres_health", "mysql_health", "oracle_health", "sqlserver_health"):   # v9.1: primary / DR samples
            from apm.replication import ingest_health
            await ingest_health(cat, records)
        if cat in ("ad_event", "ad_inventory", "pam_event", "pam_inventory"):   # v9.1.1: identity → identity/ingest.py
            from identity.ingest import ingest_identity
            await ingest_identity(cat, data_to_push.get("meta_data") or {}, records)
            continue
        if cat == "epp_detection":              # v9.20.0: endpoint protection findings -> epp/service.py (stored + alerted)
            from epp.service import ingest_detections
            try:
                await ingest_detections(records)
            except Exception as e:  # noqa: BLE001
                print(f"[ingest] epp_detection: {e!r}")
            continue
        model_class = CATEGORIES_TABLE_MAPPING.get(cat)
        if not model_class:
            continue                           
        try:
            valid_columns = set(model_class.__table__.columns.keys())
            cleaned = [{k: v for k, v in r.items() if k in valid_columns} for r in records]
            if cleaned:
                async with get_async_session() as session:
                    await session.execute(insert(model_class), cleaned)
                    await session.commit()
        except Exception as e:
            print(f"[ingest] {cat}: batch rolled back ({e})")
            continue

async def on_security_message(data_to_push):
    grouped = _group_by_category(data_to_push)
    if not grouped:
        return
    # EK hi session, poore batch ke liye.
    async with get_async_session() as session:
        for cat, records in grouped.items():
            try:
                result = await run_sigma_on_batch(session, category=cat, rows=records)
                print(result)
                if result.get("findings"):
                    print(f"[sigma-batch] {cat}: {result['findings']} alert(s) "
                          f"from {result.get('batch_size')} events")
            except Exception as e:
                await session.rollback()
                print(f"[sigma] {cat} failed: {e!r}")
 
        
# async def push_data_to_db(data_to_push):
#     meta_data = data_to_push.get("meta_data")
#     events_data = data_to_push.get("event_data")
#     agent_name = meta_data.get("agent_name")
#     category_wise_data = {}
#     available_categories = []
#     for ed in events_data:
#         cat = ed.get("category")
#         if cat:
#             ed["agent_name"] = agent_name
#             if not category_wise_data.get(cat):
#                 available_categories.append(cat)
#                 category_wise_data[cat] = []
#                 if isinstance(ed.get("tags"), str):
#                     try:
#                         ed["tags"] = json.loads(ed["tags"])
#                     except Exception:
#                         ed["tags"] = [ed["tags"]] # Fallback array
            
#             category_wise_data[cat].append(ed)
#     try:
#         for cat, records in category_wise_data.items():
#                 # records = drop_adjacent_dupes(cat, records)
#                 # if not records:
#                 #     continue
#                 model_class = CATEGORIES_TABLE_MAPPING.get(cat)
#                 if not model_class:
#                     return
                
#                 # 1. Get valid column names for this specific SQLAlchemy model
#                 valid_columns = set(model_class.__table__.columns.keys())
#                 # 2. Filter out any extra keys from the incoming dictionaries
#                 cleaned_records = [
#                     {k: v for k, v in record.items() if k in valid_columns}
#                     for record in records
#                 ]
                
#                 # 3. Execute bulk insert if there are valid records to push
#                 if cleaned_records:
#                     async with get_async_session() as session:
#                         await session.execute(
#                             insert(model_class),
#                             cleaned_records
#                         )
#                         await session.commit()
#                         # result = await run_sigma_on_batch(session, category=cat, rows=records)
#                         # if result["findings"]:
#                         #     print(f"[sigma-batch] {cat}: {result['findings']} alert(s) "
#                         #         f"from {result['batch_size']} events")
#     except Exception as e:
#         # print(f"Failed to psuh data in db {str(e)}")
#         print("err")
