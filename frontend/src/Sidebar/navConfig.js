/**
 * The console's navigation, as data: what the sidebar shows, which item is
 * the current one for any address, and where "Back" goes when there is no
 * history to go back to.
 *
 * Adding a page
 *  - give it a route in App.js, then an entry in NAV_ITEMS and its id in one
 *    section of NAV_SECTIONS (each id appears exactly once — a test enforces it);
 *  - an entry with `children` is a collapsible group (XDR → XDR Map, Email
 *    security). Children are entries like any other;
 *  - `match` lists drill-down pages that belong to the item, so the item stays
 *    highlighted there (they get a Back bar);
 *  - `aliases` lists other addresses of the same page (an old or moved URL):
 *    highlighted the same, and treated as the page itself (no Back bar);
 *  - `query` makes an entry for a page opened with a query string
 *    (e.g. { path: "/app/waf", query: { tab: "logs" } }); it wins over the
 *    plain entry for the same path when the query matches.
 */
import {
  LuListChecks,
  LuLayoutDashboard,
  LuUsers,
  LuFolderTree,
  LuMonitor,
  LuMonitorCog,
  LuBellRing,
  LuShieldCheck,
  LuChartNoAxesColumn,
  LuClipboardList,
  LuPlug,
  LuSettings,
  LuScale,
  LuRadar,
  LuSiren,
  LuFlame,
  LuRouter,
  LuBrickWall,
  LuBrainCircuit,
  LuLayoutGrid,
  LuMailWarning,
  LuActivity,
  LuMap,
  LuSearch,
  LuUserCog, LuBan, LuScanSearch } from "react-icons/lu";
import { MdOutlineEmojiEvents } from "react-icons/md";
import { LuCloud } from "react-icons/lu";   // v9.0 Cloud & SSH keys
import { LuShieldAlert } from "react-icons/lu";   // v9.1 Threat intelligence
import { LuNetwork } from "react-icons/lu";   // v9.1 VPN connections
import { LuCircleArrowUp } from "react-icons/lu";   // v9.1 Agent updates
import { LuFingerprint } from "react-icons/lu";   // v9.1.1 Identity
import { LuCloudCog } from "react-icons/lu";   // v9.2 Cloud monitoring
import { LuDatabaseBackup } from "react-icons/lu";   // v9.3 Backups
import { LuShipWheel } from "react-icons/lu";   // v9.4 Kubernetes
import { LuContainer } from "react-icons/lu";   // v9.4 Containers
import { LuDatabaseZap } from "react-icons/lu";   // v9.5.3 Database
import { LuArchive } from "react-icons/lu";   // v9.38.x Data retention
import { LuFish } from "react-icons/lu";   // v9.21.0 Phishing simulation (security awareness)

export const NAV_ITEMS = {
  desktop: { label: "Desktop", icon: LuMonitor, path: "/app/desktop" },
  overview: { label: "Overview", icon: LuLayoutGrid, path: "/app/overview" },
  // v9.14: one Dashboard entry. The agents list is no longer a menu of its own: the tiles and legends of
  // "Agents and services" (Active, Disconnected, Windows, Linux ...) filter the list on that page.
  "dashboard-menu": { label: "Dashboard", icon: LuLayoutDashboard, children: ["dashboard", "grafana"] },
  dashboard: {
    label: "Agents and services", icon: LuUsers, path: "/app/dashboard",
    // the services panel's database drill-downs open from here; the agent list (old menu "Agents") too
    match: ["/app/db-health", "/app/db-trends", "/app/installation", "/app/agentDetailsCard", "/app/agents"],
    aliases: ["/app/endpoints"],
  },
  groups: { label: "Groups", icon: LuFolderTree, path: "/app/groups" },

  soc: { label: "SOC Center", icon: LuSiren, path: "/app/soc" },
  identity: { label: "Identity", icon: LuFingerprint, path: "/app/identity" },   // v9.1.1 AD / PAM / Entra
  xdr: {
    label: "XDR", icon: LuRadar,
    children: ["xdr-map", "xdr-desktops", "xdr-protect", "xdr-hunt", "xdr-blocking", "xdr-lists", "xdr-email"],
  },
  "xdr-map": { label: "XDR Map", icon: LuMap, path: "/app/xdr", aliases: ["/app/xdr/map", "/app/xdr/connections"] },
  "xdr-protect": { label: "Endpoint protection", icon: LuShieldCheck, path: "/app/xdr/protection" },   // v9.20.0
  "xdr-hunt": { label: "Threat hunting", icon: LuSearch, path: "/app/xdr/hunt" },   // v9.19.0 EDR
  "xdr-blocking": { label: "Blocking", icon: LuBan, path: "/app/xdr/blocking" },
  "xdr-lists": { label: "Traffic lists", icon: LuListChecks, path: "/app/xdr/lists" },   // v9.28.0 URL / address lists
  "xdr-desktops": { label: "Desktops", icon: LuMonitor, path: "/app/xdr/desktops", aliases: ["/app/xdr/desktop"] },   // v9.3
  "xdr-email": {
    label: "Email security", icon: LuMailWarning, path: "/app/xdr/email",
    aliases: ["/app/email"],
  },
  syslog: { label: "Firewall Logs", icon: LuFlame, path: "/app/syslog" },
  network: { label: "Network Devices", icon: LuRouter, path: "/app/network" },
  events: { label: "Events", icon: MdOutlineEmojiEvents, path: "/app/events", aliases: ["/app/alerts"] },
  awareness: { label: "Phishing simulation", icon: LuFish, path: "/app/awareness/phishing" },   // v9.21.0 security awareness
  grafana: {
    label: "Custom dashboards", icon: LuMonitorCog, path: "/app/dashboards",   // v9.2: the builder replaces the Grafana placeholder
    match: ["/app/reports/agent-info", "/app/dashboards/explore"], aliases: ["/app/grafanaDashboard"],
  },
  cloudmon: { label: "Cloud monitoring", icon: LuCloudCog, path: "/app/cloud-monitoring" },   // v9.2
  kubernetes: { label: "Kubernetes", icon: LuShipWheel, path: "/app/kubernetes" },   // v9.4
  containers: { label: "Containers", icon: LuContainer, path: "/app/containers" },   // v9.4
  // v9.18.0: "Messages" became "Alerts" (alert settings + channels); id and address unchanged, so roles keep working
  messages: { label: "Alerts", icon: LuBellRing, path: "/app/messages" },
  activity: { label: "Activity Logs", icon: LuClipboardList, path: "/app/activity-logs" },

  waf: { label: "WAF", icon: LuBrickWall, path: "/app/waf" },
  aiflows: { label: "AI & Data Flows", icon: LuBrainCircuit, path: "/app/flows" },
  apm: { label: "APM", icon: LuActivity, path: "/app/apm" },
  vapt: { label: "Vulnerabilities", icon: LuScanSearch, path: "/app/vulnerabilities", aliases: ["/app/vapt"] },   // v9.3: VAPT → Vulnerabilities (web scans are a tab)
  threat: { label: "Threat intelligence", icon: LuShieldAlert, path: "/app/threat" },

  compliance: { label: "Compliance", icon: LuScale, path: "/app/compliance" },
  reports: {
    label: "SOC2 Reports", icon: LuChartNoAxesColumn, path: "/app/reports/soc2",
    match: ["/app/reports/capacity", "/app/reports/capacity1"],
  },

  policies: { label: "Policies", icon: LuShieldCheck, path: "/app/policies" },
  integrations: { label: "Integrations", icon: LuPlug, path: "/app/integrations" },
  // v9.15: Groups moved here from Overview
  "access-menu": { label: "Users & access", icon: LuUserCog, children: ["users", "groups"] },
  users: { label: "Users", icon: LuUserCog, path: "/app/access" },
  // v9.17.0: only on the operator's RADIS of a SaaS installation, for its super admins (saasOnly)
  "customer-accounts": { label: "Customer accounts", icon: LuUserCog, path: "/app/accounts", saasOnly: true },
  settings: { label: "Settings", icon: LuSettings, path: "/app/settings" },
  cloud: { label: "Cloud & SSH keys", icon: LuCloud, path: "/app/cloud" },
  vpn: { label: "VPN connections", icon: LuNetwork, path: "/app/vpn" },
  "agent-updates": { label: "Agent updates", icon: LuCircleArrowUp, path: "/app/agent-updates" },
  backups: { label: "Backups", icon: LuDatabaseBackup, path: "/app/backups" },   // v9.3
  database: { label: "Database", icon: LuDatabaseZap, path: "/app/database" },   // v9.5.3 indexes, table sizes, slow queries
  retention: { label: "Data retention", icon: LuArchive, path: "/app/retention" },   // v9.38.x per-feature retention + purge
};

/** The menu, grouped by what someone came to do. Each id exactly once. */
export const NAV_SECTIONS = [
  { title: "Overview", items: ["desktop", "overview", "dashboard-menu"] },
  { title: "Monitoring", items: ["soc", "identity", "xdr", "awareness", "syslog", "network", "events", "cloudmon", "containers", "messages", "activity"] },
  { title: "Protection", items: ["waf", "aiflows", "apm", "vapt", "threat"] },
  { title: "Reports", items: ["compliance", "reports"] },
  { title: "Administration", items: ["policies", "integrations", "access-menu", "customer-accounts", "settings", "cloud", "vpn", "agent-updates", "backups", "database", "retention"] },
];

// v9.4: Kubernetes goes right after Cloud monitoring (added as its own line so parallel areas can add theirs)
NAV_SECTIONS.find((s) => s.title === "Monitoring").items.splice(NAV_SECTIONS.find((s) => s.title === "Monitoring").items.indexOf("cloudmon") + 1, 0, "kubernetes");

/**
 * Where Back goes from a page reached without in-app history (a bookmark,
 * a link opened in a new tab). Anything not listed goes to the closest
 * menu entry above it, else to the Overview.
 */
export const PARENT_ROUTES = {
  "/app/soc": "/app/overview",
  "/app/desktop": "/app/overview",
  "/app/db-trends": "/app/db-health",
  "/app/db-health": "/app/dashboard",
  "/app/db-replication": "/app/dashboard",   // v9.1
  "/app/dashboards": "/app/dashboard",
  "/app/cloud-monitoring": "/app/dashboard",
  "/app/kubernetes": "/app/dashboard",   // v9.4
  "/app/reports/agent-info": "/app/dashboards",
  "/app/reports/capacity": "/app/reports/soc2",
  "/app/reports/capacity1": "/app/reports/soc2",
  "/app/installation": "/app/dashboard",
  "/app/agentDetailsCard": "/app/dashboard",
  "/app/xdr/email": "/app/xdr",
  "/app/xdr/blocking": "/app/xdr",
  "/app/xdr/desktops": "/app/xdr",   // v9.3
  "/app/vapt": "/app/dashboard",
  "/app/vulnerabilities": "/app/dashboard",   // v9.3
};

const HOME = "/app/overview";

/** Every entry that is a link (groups are not), with its id. */
export function navLinks() {
  return Object.entries(NAV_ITEMS)
    .filter(([, it]) => it.path)
    .map(([id, it]) => ({ id, ...it }));
}

function pathMatches(pathname, base) {
  return pathname === base || pathname.startsWith(`${base}/`);
}

function queryMatches(search, query) {
  if (!query) return true;
  const sp = new URLSearchParams(search || "");
  return Object.entries(query).every(([k, v]) => sp.get(k) === String(v));
}

/**
 * The id of the menu entry that represents this address, or null.
 *
 * The longest matching path wins (so /app/xdr/email is Email security, not
 * XDR Map); an entry with a matching `query` beats the plain one for the same
 * path; an exact path beats a prefix.
 */
export function activeItemId(pathname, search = "") {
  const path = (pathname || "").replace(/\/+$/, "") || "/";
  let best = null;
  let bestScore = -1;
  navLinks().forEach((it) => {
    const bases = [it.path, ...(it.aliases || []), ...(it.match || [])];
    bases.forEach((base, i) => {
      if (!pathMatches(path, base)) return;
      if (!queryMatches(search, it.query)) return;
      let score = base.length * 10;
      if (path === base) score += 5;
      if (it.query) score += 1000;
      if (i === 0) score += 1; // the entry's own path beats an alias of equal length
      if (score > bestScore) {
        best = it.id;
        bestScore = score;
      }
    });
  });
  return best;
}

/** The group (if any) an entry belongs to. */
export function groupOf(id) {
  const found = Object.entries(NAV_ITEMS).find(([, it]) => (it.children || []).includes(id));
  return found ? found[0] : null;
}

/** True when `pathname` is a menu entry's own page (its path or an alias). */
export function isMenuPage(pathname, search = "") {
  const path = (pathname || "").replace(/\/+$/, "");
  const id = activeItemId(path, search);
  if (!id) return false;
  const it = NAV_ITEMS[id];
  return it.path === path || (it.aliases || []).includes(path);
}

/** The menu label for an address, for "Back to …". */
export function routeLabel(path) {
  const id = activeItemId(path);
  return id ? NAV_ITEMS[id].label : "Overview";
}

/** Where Back goes without history: explicit parent, else the closest menu entry above. */
export function parentRoute(pathname) {
  const path = (pathname || "").replace(/\/+$/, "");
  if (PARENT_ROUTES[path]) return PARENT_ROUTES[path];
  const id = activeItemId(path);
  if (id) {
    const own = NAV_ITEMS[id].path;
    if (own !== path) return own;
    // a menu page itself: its group's first child, else home
    const g = groupOf(id);
    if (g) {
      const first = NAV_ITEMS[NAV_ITEMS[g].children[0]].path;
      if (first !== path) return first;
    }
  }
  const segs = path.split("/").filter(Boolean);
  while (segs.length > 2) {
    segs.pop();
    const up = `/${segs.join("/")}`;
    if (navLinks().some((it) => it.path === up)) return up;
  }
  return path === HOME ? "/app/dashboard" : HOME;
}
