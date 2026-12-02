// Every console page to capture, grouped by sidebar section, with the tabs worth a separate shot.
// Keep this in sync with frontend/src/Sidebar/navConfig.js. `tabs` are appended as ?tab=<id>.
export const SECTIONS = [
  {
    section: "Overview",
    pages: [
      { name: "Overview", path: "/app/overview" },
      { name: "Agents and services (Dashboard)", path: "/app/dashboard" },
      { name: "Groups", path: "/app/groups" },
      { name: "Custom dashboards", path: "/app/dashboards" },
      { name: "Desktop", path: "/app/desktop" },
    ],
  },
  {
    section: "Monitoring",
    pages: [
      { name: "SOC Center", path: "/app/soc" },
      { name: "Identity (AD / PAM / Entra)", path: "/app/identity" },
      { name: "Events", path: "/app/events", tabs: ["all", "open", "rules"] },
      { name: "Firewall Logs", path: "/app/syslog" },
      { name: "Network Devices", path: "/app/network" },
      { name: "Cloud monitoring", path: "/app/cloud-monitoring" },
      { name: "Kubernetes", path: "/app/kubernetes" },
      { name: "Containers", path: "/app/containers" },
      { name: "APM", path: "/app/apm", tabs: ["overview", "databases", "web"] },
      { name: "Database health", path: "/app/database" },
      { name: "Alerts", path: "/app/messages" },
      { name: "Activity Logs", path: "/app/activity-logs" },
    ],
  },
  {
    section: "Protection",
    pages: [
      { name: "XDR Map", path: "/app/xdr" },
      { name: "Endpoint protection", path: "/app/xdr/protection" },
      { name: "Threat hunting (EDR)", path: "/app/xdr/hunt" },
      { name: "Blocking", path: "/app/xdr/blocking" },
      { name: "Traffic lists", path: "/app/xdr/lists" },
      { name: "Desktops", path: "/app/xdr/desktops" },
      { name: "Email security", path: "/app/xdr/email" },
      { name: "WAF", path: "/app/waf", tabs: ["overview", "logs", "rules"] },
      { name: "AI & Data Flows", path: "/app/flows" },
      { name: "Vulnerabilities (VAPT)", path: "/app/vulnerabilities", tabs: ["hosts", "web", "scans"] },
      { name: "Threat intelligence", path: "/app/threat" },
      { name: "Phishing simulation", path: "/app/awareness/phishing" },
      { name: "Policies", path: "/app/policies" },
      { name: "Integrations", path: "/app/integrations" },
    ],
  },
  {
    section: "Reports",
    pages: [
      { name: "SOC2 Reports", path: "/app/reports/soc2", tabs: ["overview", "system-ops", "access"] },
      { name: "Compliance", path: "/app/compliance" },
    ],
  },
  {
    section: "Administration",
    pages: [
      { name: "Users & access", path: "/app/access" },
      { name: "Settings", path: "/app/settings", tabs: ["general", "design"] },
      { name: "Cloud & SSH keys", path: "/app/cloud" },
      { name: "VPN connections", path: "/app/vpn" },
      { name: "Agent updates", path: "/app/agent-updates" },
      { name: "Backups", path: "/app/backups" },
      { name: "Data retention", path: "/app/retention" },
    ],
  },
];

// Flattened list of { section, name, path, slug } — one entry per page and per tab variant.
export function routeList() {
  const out = [];
  let i = 0;
  for (const { section, pages } of SECTIONS) {
    for (const p of pages) {
      const variants = p.tabs && p.tabs.length ? p.tabs.map((t) => ({ tab: t })) : [{ tab: null }];
      for (const v of variants) {
        i += 1;
        const url = v.tab ? `${p.path}?tab=${v.tab}` : p.path;
        const name = v.tab ? `${p.name} — ${v.tab}` : p.name;
        const slug = String(i).padStart(2, "0") + "-" +
          (p.path.replace(/^\/app\//, "").replace(/\//g, "-") + (v.tab ? "-" + v.tab : ""));
        out.push({ section, name, path: p.path, url, slug });
      }
    }
  }
  return out;
}
