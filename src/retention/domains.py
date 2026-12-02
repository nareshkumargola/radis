"""The data-retention catalogue: each product area (SIEM, EDR, XDR, WAF, …) and the
tables its data lives in. The service auto-detects each table's timestamp column, so
only table names are listed here; a table that doesn't exist on an install is skipped.

Keep this the single source of truth — add a feature's tables here and it shows up in
Settings → Data retention, counts toward the dashboard total, and is purged by policy.
"""

# domain id -> {label, group, default_days, tables:[...]}
DOMAINS = {
    "siem_endpoint": {
        "label": "SIEM — Endpoint events",
        "group": "SIEM",
        "default_days": 90,
        "tables": ["auth_events", "file_events", "process_events", "usb_events", "capacity_monitoring_events"],
    },
    "siem_network": {
        "label": "SIEM — Network events",
        "group": "SIEM",
        "default_days": 90,
        "tables": ["network_events"],
    },
    "siem_firewall": {
        "label": "SIEM — Firewall / syslog",
        "group": "SIEM",
        "default_days": 60,
        "tables": ["firewall_events"],
    },
    "edr": {
        "label": "EDR / EPP detections",
        "group": "EDR",
        "default_days": 180,
        "tables": ["epp_detections", "av_detections", "quarantined_files"],
    },
    "xdr_netmon": {
        "label": "XDR — Network monitoring",
        "group": "XDR",
        "default_days": 45,
        "tables": ["device_metrics", "cloud_flows"],
    },
    "waf": {
        "label": "WAF",
        "group": "WAF",
        "default_days": 30,
        "tables": ["waf_traffic_rollups", "ip_block_events", "waf_dns_checks"],
    },
    "cloud": {
        "label": "Cloud security",
        "group": "Cloud",
        "default_days": 90,
        "tables": ["cloud_metrics", "cloud_events", "cloud_findings"],
    },
    "apm": {
        "label": "APM / app monitoring",
        "group": "APM",
        "default_days": 30,
        "tables": ["apm_web_requests", "apm_gateway_requests", "apm_rum_events"],
    },
    "identity": {
        "label": "Identity (Active Directory)",
        "group": "Identity",
        "default_days": 180,
        "tables": ["ad_events"],
    },
    "aiflows": {
        "label": "AI flows",
        "group": "AI",
        "default_days": 90,
        "tables": ["ai_block_events", "dns_observations"],
    },
    "appserver": {
        "label": "Application servers",
        "group": "APM",
        "default_days": 45,
        "tables": ["appserver_events", "fly_events", "web_server_events"],
    },
    "audit": {
        "label": "Audit log",
        "group": "Administration",
        "default_days": 365,
        "tables": ["audit_logs"],
    },
}

# Candidate timestamp columns, in the order the service prefers them when auto-detecting.
TIME_CANDIDATES = [
    "timestamp", "ts", "event_time", "occurred_at", "received_at", "start_time", "created_at", "time",
]


def domain_def(domain_id: str):
    return DOMAINS.get(domain_id)
