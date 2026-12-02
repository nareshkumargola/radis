"""
api/v1 — router registry.

Authentication is enforced at router level: every router except `auth_router`
(login/signup/refresh) and `agent_enroll_router` (installer-facing, token-gated
per route) requires a valid access token. Routes that need admin/super_admin
add their own stricter dependency on top.
"""
from fastapi import APIRouter, Depends

from auth.jwt_auth import verify_token

from .auth_api import auth_router
from .agent_enroll_api import agent_enroll_router
from .license_api import license_router   # v9.32.0: license status (public) + activation (admin)
from .agent_management_api import agent_management_router
from .agent_visualisation_api import agent_visualisation_router
from .agent_report_api import agent_report_router
from .communication_api import communication_router
from .soc2_fleet_pdf_api import soc2_fleet_pdf_router
from .communication_send_api import communication_send_router
from .channel_account_api import channel_account_router
from .db_data_read import router as db_data_router
from .drilldown_api import drilldown_router
from .compliance_api import compliance_router
from .compliance_patch_api import patch_router  # v9.1 patches / OS compliance
from .me_api import me_router
from .syslog_api import syslog_router
from .xdr_api import xdr_router
from .netmon_api import netmon_router
from .agent_components_api import agent_components_router
from .agent_health_api import agent_health_router
from .aiflows_api import aiflows_router
from .waf_api import waf_router
from .waf_certs_api import waf_certs_router
from .waf_routing_api import waf_routing_router
from .waf_gateway_api import waf_gateways_router, waf_gateway_link_router
from .waf_proxy_api import waf_proxy_router
from .waf_dns_api import waf_dns_router
from .waf_ops_api import waf_ops_router
from .waf_analytics_api import waf_analytics_router
from .waf_admin_api import waf_admin_router
from .waf_node_ops_api import waf_node_ops_router
from .waf_site_gateways_api import waf_site_gateways_router
from .waf_autoscale_api import waf_autoscale_router   # v9.4 WAF HA group autoscaling
from .waf_backends_api import waf_backends_router
from .cloud_api import cloud_router, waf_cloud_router, waf_cloud_public_router
from .vpn_api import vpn_router
from .vpn_server_api import vpn_server_router, vpn_server_public_router   # v9.1.x remote-access VPN server
from .cloudmon_api import cloudmon_router   # v9.2 cloud monitoring
from .k8s_api import k8s_router   # v9.4 Kubernetes monitoring (API + node-agent mode)
from .dashboards_api import dashboards_router   # v9.2 dashboards
from .response_api import response_router
from .db_series_api import db_series_router
from .detections_api import detections_router
from .email_api import email_router
from .email_auth_api import email_auth_router   # v9.25.0
from .apm_api import apm_router, apm_gateway_router
from .apm_browser_api import apm_browser_router, apm_rum_public_router   # v9.14.0
from .db_replication_api import db_replication_router   # v9.1 primary / DR
from .integrations_api import integrations_router
from .av_api import av_router
from .agent_updates_api import agent_updates_router, agent_updates_public_router   # v9.1 agent releases / one-click upgrades

from .sample_data_api import sample_data_router
from .vapt_api import vapt_router
from .threat_api import threat_router
from .vuln_api import vuln_router   # v9.3 vulnerabilities
from .identity_api import identity_router   # v9.1.1 identity (AD / PAM / Entra)
from .xdr_drill_api import xdr_drill_router, trace_export_router   # v9.3 XDR port / subnet / desktop drill-downs, trace export
from .rbac_api import rbac_router   # v9.3 organizations, roles, sites, user scopes
from .allowlist_api import allowlist_router   # v9.3 events allowlist / suppression
from .backup_api import backup_router   # v9.3 backups to cloud buckets
from .db_admin_api import db_admin_router   # v9.5.3 Administration -> Database (indexes, sizes, slow queries)
from .retention_api import retention_router   # v9.38.x Settings -> Data retention (per-feature policy, sizes, purge)
from .patch_jobs_api import patch_jobs_router   # v9.3 patch install / rollback / OS upgrade jobs + schedules
from .edr_api import edr_router
from .epp_api import epp_router   # v9.20.0 endpoint protection   # v9.19.0 EDR: isolation, quarantine, hunting, storyline
from .alerting_api import alerting_router   # v9.18.0 alert settings: delivery levels, groups, templates, custom rules
from .saas_api import saas_router   # v9.17.0 SaaS mode: sign-up, onboarding, trial, accounts (404 unless DEPLOY_MODE=saas)
from .patch_policy_api import patch_policy_router   # v9.16 patch policy: SLA, deferral, blackouts, exceptions, rings
from .phish_api import phish_router, phish_public_router   # v9.21.0 security awareness / phishing simulation

v1_api_router = APIRouter(prefix="/v1")

_AUTH = [Depends(verify_token)]

# public / self-authenticating
v1_api_router.include_router(auth_router, tags=["Auth"])
v1_api_router.include_router(saas_router, tags=["SaaS accounts"])   # v9.17.0: own checks per endpoint (public sign-up, onboarding token, super admin)
v1_api_router.include_router(agent_enroll_router, tags=["Agent enrollment"])
v1_api_router.include_router(license_router)   # GET status is public; /machine and /activate are admin-gated inside

# everything else requires a login
v1_api_router.include_router(db_data_router, dependencies=_AUTH)
v1_api_router.include_router(db_series_router, tags=["db-data"], dependencies=_AUTH)
v1_api_router.include_router(drilldown_router, tags=["SOC2 Reports"], dependencies=_AUTH)
v1_api_router.include_router(channel_account_router, tags=["Channel accounts"], dependencies=_AUTH)
v1_api_router.include_router(communication_send_router, prefix="/communication", tags=["Communication"], dependencies=_AUTH)
v1_api_router.include_router(soc2_fleet_pdf_router, prefix="/soc2-report", tags=["SOC2 PDF"], dependencies=_AUTH)
v1_api_router.include_router(agent_management_router, tags=["Agent management"], dependencies=_AUTH)
v1_api_router.include_router(agent_visualisation_router, tags=["Agent visualisation"], dependencies=_AUTH)
v1_api_router.include_router(agent_report_router, tags=["Agent reports"], dependencies=_AUTH)
v1_api_router.include_router(communication_router, tags=["Communication channels"], dependencies=_AUTH)
v1_api_router.include_router(compliance_router, tags=["Compliance"], dependencies=_AUTH)
v1_api_router.include_router(patch_router, tags=["Compliance"], dependencies=_AUTH)  # v9.1
v1_api_router.include_router(me_router, tags=["Me / overview"], dependencies=_AUTH)
v1_api_router.include_router(syslog_router, tags=["Syslog / firewalls"], dependencies=_AUTH)
v1_api_router.include_router(xdr_router, tags=["XDR"], dependencies=_AUTH)
v1_api_router.include_router(netmon_router, tags=["Network devices"], dependencies=_AUTH)
v1_api_router.include_router(agent_components_router, tags=["Agent components"], dependencies=_AUTH)
v1_api_router.include_router(agent_health_router, tags=["Agent health"], dependencies=_AUTH)
from .agent_activity_api import agent_activity_router  # noqa: E402  v9.5 agent activity grouped by kind
v1_api_router.include_router(agent_activity_router, tags=["Agent activity"], dependencies=_AUTH)
from .waf_frontdoor_api import waf_frontdoor_router  # noqa: E402  v9.5 WAF HA front door + AWS / Azure / Google Cloud nodes
v1_api_router.include_router(waf_frontdoor_router, tags=["WAF front door"], dependencies=_AUTH)
v1_api_router.include_router(aiflows_router, tags=["AI & data flows"], dependencies=_AUTH)
v1_api_router.include_router(waf_site_gateways_router, tags=["WAF"], dependencies=_AUTH)   # before waf_router: /waf/sites/gateways is not a site id
v1_api_router.include_router(waf_router, tags=["WAF"], dependencies=_AUTH)
v1_api_router.include_router(waf_certs_router, tags=["WAF"], dependencies=_AUTH)
v1_api_router.include_router(waf_routing_router, tags=["WAF"], dependencies=_AUTH)
v1_api_router.include_router(waf_gateways_router, tags=["WAF"], dependencies=_AUTH)
v1_api_router.include_router(waf_proxy_router, tags=["WAF proxy & redirects"], dependencies=_AUTH)
v1_api_router.include_router(waf_dns_router, tags=["WAF DNS providers"], dependencies=_AUTH)
v1_api_router.include_router(waf_ops_router, tags=["WAF"], dependencies=_AUTH)
v1_api_router.include_router(waf_analytics_router, tags=["WAF analytics"], dependencies=_AUTH)
v1_api_router.include_router(waf_admin_router, tags=["WAF admin"], dependencies=_AUTH)
v1_api_router.include_router(waf_node_ops_router, tags=["WAF node operations"], dependencies=_AUTH)
v1_api_router.include_router(waf_autoscale_router, tags=["WAF autoscaling"], dependencies=_AUTH)   # v9.4
v1_api_router.include_router(waf_backends_router, tags=["WAF backends"], dependencies=_AUTH)
# gateway nodes authenticate with their own token (X-Gateway-Token), not a user session
v1_api_router.include_router(waf_gateway_link_router, tags=["WAF gateway link"])
v1_api_router.include_router(response_router, tags=["Response"], dependencies=_AUTH)
v1_api_router.include_router(detections_router, tags=["Detections"], dependencies=_AUTH)
v1_api_router.include_router(email_router, tags=["Email security"], dependencies=_AUTH)
v1_api_router.include_router(email_auth_router, tags=["Email authentication"], dependencies=_AUTH)   # v9.25.0: SPF / DKIM / DMARC
v1_api_router.include_router(apm_router, tags=["APM"], dependencies=_AUTH)
v1_api_router.include_router(db_replication_router, tags=["Database replication"], dependencies=_AUTH)   # v9.1
# WAF gateway nodes ship request timing with their own token (X-Gateway-Token)
v1_api_router.include_router(apm_gateway_router, tags=["WAF gateway link"])
v1_api_router.include_router(apm_rum_public_router, tags=["APM browser timing (pages)"])   # no sign-in: called by browsers
v1_api_router.include_router(apm_browser_router, tags=["APM"], dependencies=_AUTH)
v1_api_router.include_router(sample_data_router, tags=["Administration"], dependencies=_AUTH)
v1_api_router.include_router(integrations_router, tags=["Integrations"], dependencies=_AUTH)
v1_api_router.include_router(vapt_router, tags=["VAPT"], dependencies=_AUTH)
# v9.0 Cloud & SSH keys + WAF gateway node jobs; new nodes bootstrap with a one-time code (no session)
v1_api_router.include_router(cloud_router, tags=["Cloud"], dependencies=_AUTH)
v1_api_router.include_router(waf_cloud_router, tags=["WAF nodes"], dependencies=_AUTH)
v1_api_router.include_router(waf_cloud_public_router, tags=["WAF gateway link"])
# v9.1 threat intelligence: threat database, GTI / Safe Browsing / feeds, auto-block, custom policies
v1_api_router.include_router(threat_router, tags=["Threat intelligence"], dependencies=_AUTH)
# v9.1 site-to-site VPN (status for everyone, management admin-gated inside the router)
v1_api_router.include_router(vpn_router, tags=["VPN"], dependencies=_AUTH)
v1_api_router.include_router(vpn_server_router, tags=["VPN"], dependencies=_AUTH)          # v9.1.x remote-access server (admin)
v1_api_router.include_router(vpn_server_public_router, tags=["VPN"])                       # v9.1.x installer: profile by enrollment token
# v9.2 cloud monitoring (OCI / AWS / Azure / GCP / Linode)
v1_api_router.include_router(cloudmon_router, tags=["Cloud monitoring"], dependencies=_AUTH)
v1_api_router.include_router(k8s_router, tags=["Kubernetes"], dependencies=_AUTH)   # v9.4 Kubernetes monitoring
v1_api_router.include_router(dashboards_router, tags=["Dashboards"], dependencies=_AUTH)
# v9.1 antivirus / EDR connectors (Integrations → Antivirus)
v1_api_router.include_router(av_router, tags=["Antivirus"], dependencies=_AUTH)
v1_api_router.include_router(agent_updates_router, tags=["Agent updates"], dependencies=_AUTH)   # v9.1
v1_api_router.include_router(agent_updates_public_router, tags=["Agent updates"])   # v9.1: agents download releases with a one-time token
# v9.1.1 identity monitoring: Active Directory, Linux PAM, Entra ID
v1_api_router.include_router(identity_router, tags=["Identity"], dependencies=_AUTH)
# v9.3 Installation page: server address picker + shell-labelled manual commands (admin-gated inside)
from .install_addresses_api import install_addresses_router  # noqa: E402
v1_api_router.include_router(install_addresses_router, tags=["Agent installation"], dependencies=_AUTH)
# v9.3 Monitor credentials per technology with Test (cred_test on the agent)
from .monitor_credentials_api import monitor_credentials_router  # noqa: E402
v1_api_router.include_router(monitor_credentials_router, tags=["Monitor credentials"], dependencies=_AUTH)
v1_api_router.include_router(xdr_drill_router, tags=["XDR"], dependencies=_AUTH)   # v9.3
v1_api_router.include_router(trace_export_router, tags=["Response"], dependencies=_AUTH)   # v9.3
# v9.3 multi-organization tenancy / RBAC (Users page); permission checks in auth/rbac.py
v1_api_router.include_router(rbac_router, tags=["Access (RBAC)"], dependencies=_AUTH)
# v9.3 Events allowlist / suppression (read: everyone; write: admin / analyst inside the router)
v1_api_router.include_router(allowlist_router, tags=["Events allowlist"], dependencies=_AUTH)
# v9.3 vulnerabilities (fleet / site / group, replaces the VAPT menu; the web scanner stays under /vapt)
v1_api_router.include_router(vuln_router, tags=["Vulnerabilities"], dependencies=_AUTH)
v1_api_router.include_router(backup_router, tags=["Backups"], dependencies=_AUTH)   # v9.3 backups (admin only inside)
v1_api_router.include_router(db_admin_router, tags=["Database"], dependencies=_AUTH)   # v9.5.3 database indexes
v1_api_router.include_router(retention_router, tags=["Data retention"], dependencies=_AUTH)   # v9.38.x per-feature retention
v1_api_router.include_router(patch_jobs_router, tags=["Patch jobs"], dependencies=_AUTH)   # v9.3
v1_api_router.include_router(alerting_router, tags=["Alert settings"], dependencies=_AUTH)   # v9.18.0
v1_api_router.include_router(edr_router, tags=["EDR"], dependencies=_AUTH)   # v9.19.0
v1_api_router.include_router(epp_router, tags=["Endpoint protection"], dependencies=_AUTH)   # v9.20.0
v1_api_router.include_router(phish_router, tags=["Phishing simulation"], dependencies=_AUTH)   # v9.21.0 awareness (admin)
v1_api_router.include_router(phish_public_router, tags=["Phishing simulation"])   # v9.21.0: recipients hit these from the email (no login)
v1_api_router.include_router(patch_policy_router, tags=["Patch policy"], dependencies=_AUTH)   # v9.16
from .apm_workflow_api import apm_workflow_router  # noqa: E402
v1_api_router.include_router(apm_workflow_router, tags=["APM"], dependencies=_AUTH)   # v9.4 APM process workflow
from .apm_profiling_api import apm_profiling_router  # noqa: E402
v1_api_router.include_router(apm_profiling_router, tags=["APM"], dependencies=_AUTH)   # v9.6.2 APM code-level profiling
# v9.4 containers: Docker / Podman / containerd / CRI-O on agents + Kubernetes node agent (enroll needs no login)
from .containers_api import containers_router, containers_public_router  # noqa: E402
v1_api_router.include_router(containers_router, tags=["Containers"], dependencies=_AUTH)
v1_api_router.include_router(containers_public_router, tags=["Containers"])   # POST /containers/k8s/enroll (cluster token)
