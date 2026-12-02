import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import useUrlFilters from "../hooks/useUrlFilters";
import { formatDateTime, formatAgo } from "../utils/timezone";
import api, { logout } from "../api/api";
import AgentHealthPanel from "./AgentDashboard/AgentHealthPanel";   // v8.9: the agent's own CPU
import AgentActivity from "../Response/AgentActivity";             // v9.5: activity grouped by kind, Allow / Block, Kill / Trace
import AgentPatchCard from "../Compliance/AgentPatchCard";          // v9.1: patch level card
import ReplicationBadge from "../DbHealth/ReplicationBadge";          // v9.1: primary / DR pairs
import AgentAvPanel from "../Integrations/AgentAvPanel";           // v9.1: antivirus coverage, isolate / scan, detections
import { UpgradeBanner, UpgradeButton, AgentUpdatePanel } from "../AgentUpdates/AgentUpgrade";   // v9.1: one-click agent upgrades
import RemoveAgentButton from "./AgentDashboard/RemoveAgent";   // v9.2.1: remove / uninstall an agent
import MonitorCredentialDrawer from "../MonitorCredentials/MonitorCredentialDrawer";   // v9.3: per-technology credentials + Test
import "./Dashboard.css";
import "./DashboardRedesign.css";   // v9.38.x futuristic look + switchable layouts
import { FaLinux, FaWindows } from "react-icons/fa6";
import RetentionTile from "../Retention/RetentionTile";   // v9.38.x total data retained
import {
  LuCalendarDays,
  LuRefreshCw,
  LuDownload,
  LuChevronDown,
  LuChevronUp,
  LuPlus,
  LuLayoutGrid,
  LuList,
  LuX,
} from "react-icons/lu";

import {
  LuActivity,
} from "react-icons/lu";

const ROWS_PER_PAGE_OPTIONS = [10, 25, 50, 100];
const STATUS_COLORS = {
  active: "#00a86b",
  disconnected: "#c41e3a",
  pending: "#ffd700",
  neverConnected: "#4a4a4a",
};
/**
 * The agent's `os` is a full build string ("Windows 10 10.0.19045",
 * "Ubuntu 22.04 5.15.0-91-generic"), so it is close to unique per host and
 * useless as a filter value. The family behind it is what people filter on.
 */
const OS_FAMILIES = [
  { key: "windows", label: "Windows", match: ["windows"] },
  {
    key: "linux",
    label: "Linux",
    match: ["linux", "ubuntu", "debian", "centos", "red hat", "rhel", "fedora", "suse", "alpine"],
  },
  { key: "mac", label: "macOS", match: ["mac", "darwin", "os x"] },
];

/** Which family an OS string belongs to, or "other" when none of them fit. */
function osFamilyOf(os) {
  const value = String(os || "").toLowerCase();
  const family = OS_FAMILIES.find((f) => f.match.some((m) => value.includes(m)));
  return family ? family.key : "other";
}

/** "never_connected" -> "Never connected", for the status dropdown. */
function statusLabel(status) {
  const text = String(status || "").replace(/[_-]+/g, " ").trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : "—";
}

// The two states an agent itself reports for collection. Anything else in the
// status column is a connection state the platform recorded.
const AGENT_RUN_STATES = ["active", "pause"];

/**
 * A disconnected agent has nothing listening on the other end of the MQTT
 * request, so its toggle is inert. Every other state stays clickable —
 * notably `pause`, or a paused agent could never be resumed.
 */
const UNTOGGLEABLE_STATUSES = new Set(["disconnected"]);

const canToggleStatus = (status) =>
  !UNTOGGLEABLE_STATUSES.has(String(status || "").toLowerCase());

/* ── attached components (full view) ─────────────────────────────────────── */

const ENGINE_META = {
  postgresql: { glyph: "PG", label: "PostgreSQL" },
  mysql: { glyph: "My", label: "MySQL" },
  mariadb: { glyph: "Ma", label: "MariaDB" },
  oracle: { glyph: "Or", label: "Oracle" },
  redis: { glyph: "RD", label: "Redis" },
  mongodb: { glyph: "MG", label: "MongoDB" },
  wildfly: { glyph: "WF", label: "WildFly" },
  jboss: { glyph: "JB", label: "JBoss" },
  tomcat: { glyph: "TC", label: "Tomcat" },
  nginx: { glyph: "NG", label: "nginx" },
  apache: { glyph: "AP", label: "Apache" },
  httpd: { glyph: "AP", label: "Apache" },
};
const engineMeta = (engine) =>
  ENGINE_META[String(engine || "").toLowerCase()] ||
  { glyph: String(engine || "?").slice(0, 2).toUpperCase(), label: engine || "Unknown" };

const COMP_STATUS_LABEL = {
  healthy: "Healthy", degraded: "Degraded", critical: "Critical",
  stopped: "Stopped", paused: "Paused", unknown: "No data yet",
};

function fmtCompBytes(n) {
  if (n == null || Number.isNaN(Number(n))) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = Number(n); let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

function fmtCompUptime(sec) {
  if (sec == null) return "—";
  const d = Math.floor(sec / 86400);
  if (d >= 1) return `${d} d`;
  const h = Math.floor(sec / 3600);
  return h >= 1 ? `${h} h` : `${Math.max(1, Math.round(sec / 60))} min`;
}

function compMetricValue(m) {
  if (m.unit === "bytes") return fmtCompBytes(m.value);
  if (m.unit === "s") return fmtCompUptime(m.value);
  if (m.unit === "%") return `${m.value}%`;
  if (m.unit === "ms") return `${Number(m.value).toLocaleString()} ms`;
  return typeof m.value === "number" ? m.value.toLocaleString() : String(m.value);
}

/**
 * The agent's own status out of a /toggle_status response.
 *
 * The agent replies `{request_id, command, result: {success, status}}`, which
 * the API returns as-is — and some deployments wrap that in the project's
 * `{status: "success", message, data}` envelope. A top-level `status` therefore
 * means "the call worked", NOT "the agent is now X": reading it put the word
 * "success" in the status column. Only a value the agent could actually have
 * counts; anything else falls back to what was asked for.
 */
function readAgentStatus(body, fallback) {
  const envelope = body && body.data ? body.data : body;
  const candidates = [
    envelope && envelope.result && envelope.result.status,
    envelope && envelope.status,
    body && body.result && body.result.status,
  ];

  const settled = candidates.find((value) =>
    AGENT_RUN_STATES.includes(String(value || "").toLowerCase())
  );

  return settled ? String(settled).toLowerCase() : fallback;
}

const OS_COLORS = ["#4a9fd8", "#7cb342", "#f44336", "#9c27b0", "#ff9800"];
const GROUP_COLORS = ["#00a86b", "#4a9fd8", "#f44336", "#9c27b0", "#ff9800"];

// The chart radius is 60, so its real circumference is 2πr ≈ 376.99.
// The original code hardcoded 565 (correct only for r≈90) while still
// drawing circles with r=60, so every slice's stroke-dasharray was sized
// as a fraction of the *wrong* path length — slices rendered visibly
// larger/smaller than their real percentage. This constant fixes that.
const RADIUS = 60;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

/**
 * The fleet page. mode="dashboard" (/app/dashboard) is the KPI + charts view
 * with the agent list under it; mode="agents" (/app/agents, also what the old
 * /app/endpoints address opens) is the list on its own.
 *
 * The list's search, filters, date window, view (cards/table), page and page
 * size live in the query string: a reload, a shared link and Back all return
 * to the same view, and clearing a filter clears it in place.
 */
function Dashboard({ mode = "dashboard" }) {
  const agentsOnly = mode === "agents";
  const [uf, setUf] = useUrlFilters({
    q: "", status: "all", os: "all", from: "", to: "", view: "cards", page: 1, rows: 10,
  });
  const [agents, setAgents] = useState([]);
  // Chart data — kept as the API's own aggregate counts, not recomputed
  // from the (possibly filtered/paginated) agents table, since these
  // represent the full account-wide picture regardless of what's on screen.
  const [statusCounts, setStatusCounts] = useState({
    active: 0,
    disconnected: 0,
    pending: 0,
    neverConnected: 0,
  });
  const [osStats, setOsStats] = useState([]);
  const [groupStats, setGroupStats] = useState([]);
  // v9.38.x — dashboard layout (Command Center / Operations Focus / By Module), remembered per viewer
  const [dashLayout, setDashLayout] = useState(() => {
    try { return localStorage.getItem("radis-dash-layout") || "command"; } catch { return "command"; }
  });
  const chooseLayout = (l) => { setDashLayout(l); try { localStorage.setItem("radis-dash-layout", l); } catch { /* ignore */ } };

  const totalAgents =
    statusCounts.active +
    statusCounts.disconnected +
    statusCounts.pending +
    statusCounts.neverConnected;

  const totalOsAgents = osStats.reduce(
    (sum, item) => sum + Number(item.os_count || 0),
    0,
  );

  const totalGroupAgents = groupStats.reduce(
    (sum, item) => sum + Number(item.group_count || 0),
    0,
  );

  // Search
  const searchTerm = uf.q;
  const setSearchTerm = (v) => setUf({ q: v, page: 1 }, { replace: true });

  // Table filters: "all", or one status / OS family. They narrow the same list
  // the search does, so the two compose rather than override each other.
  const statusFilter = uf.status;
  const setStatusFilter = (v) => setUf({ status: v, page: 1 });
  const osFilter = uf.os;
  const setOsFilter = (v) => setUf({ os: v, page: 1 });
  const [filtersOpen, setFiltersOpen] = useState(false);
  const filtersRef = useRef(null);

  // Agent id currently mid toggle_status call, and the last one that failed.
  // The call goes out over MQTT to the machine itself, so it is slow enough to
  // need a pending state and often enough refused to need an error one.
  const [togglingAgent, setTogglingAgent] = useState(null);
  const [toggleError, setToggleError] = useState(null);

  // Date filter
  const [isDatePickerOpen, setIsDatePickerOpen] = useState(false);

  const appliedStartDate = uf.from;
  const appliedEndDate = uf.to;

  const [startDate, setStartDate] = useState(uf.from);
  const [endDate, setEndDate] = useState(uf.to);

  // Available-services expansion: which agent row is open, plus a per-agent
  // cache of { loading, error, list } so re-opening a row doesn't refetch.
  const [expandedAgent, setExpandedAgent] = useState(null);
  const [services, setServices] = useState({});
  // Which engine row inside the open agent panel is showing its services,
  // and which service is waiting on a pause/restart round trip.
  const [expandedEngine, setExpandedEngine] = useState(null);
  // Desktop of agent widgets: default view is cards; clicking one opens a
  // full-view overlay with everything about that agent, services included.
  const agentView = uf.view === "table" ? "table" : "cards"; // "cards" | "table"
  const setAgentView = (v) => setUf({ view: v });
  const [fullViewAgent, setFullViewAgent] = useState(null);
  // per-agent attached components (db / cache / app & web servers), last health
  const [components, setComponents] = useState({});
  const [togglingService, setTogglingService] = useState(null);
  const [serviceError, setServiceError] = useState(null);
  // Said in the services panel, since the popup that used to carry this
  // message is now closed by the time it applies.
  const [serviceMsg, setServiceMsg] = useState(null);
  // Deleting is not undoable and takes the service down on the agent too, so
  // the row asks before it does it. Holds the key of the row asking, and of
  // the one currently being deleted.
  const [confirmDeleteService, setConfirmDeleteService] = useState(null);
  const [deletingService, setDeletingService] = useState(null);

  // v9.3: Monitor credentials drawer (per technology, with Test): null when closed, else
  // { agentName, engine, serviceName } — serviceName set when editing a stored credential.
  const [credDrawer, setCredDrawer] = useState(null);

  // Pagination
  const currentPage = Math.max(1, uf.page);
  const setCurrentPage = (p) => setUf({ page: p });
  const rowsPerPage = [10, 25, 50, 100].includes(uf.rows) ? uf.rows : 10;
  const setRowsPerPage = (n) => setUf({ rows: n, page: 1 });

  const navigate = useNavigate();

  useEffect(() => {
    fetchAgents();
  }, []);


  const parseAgentDate = (value) => {
    if (!value) return null;

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
      return null;
    }

    return date;
  };

  const getOsIcon = (os) => {
    const value = String(os || "").toLowerCase();

    if (value.includes("windows")) {
      return <FaWindows className="windows-icon" />;
    }

    if (
      value.includes("linux") ||
      value.includes("ubuntu") ||
      value.includes("debian") ||
      value.includes("centos") ||
      value.includes("red hat") ||
      value.includes("rhel")
    ) {
      return <FaLinux className="linux-icon" />;
    }

    return null;
  };

  const fetchAgents = () => {
    api
      .get("/get-agents")
      .then((res) => {
        if (res.data.status !== "success" || !res.data.data) return;
        const data = res.data.data;

        if (data.agents) {
          const transformedAgents = data.agents.map((agent) => ({
            id: agent.id,
            name: agent.agent_name || "",
            macAddress: agent.mac_address || "",
            hostName: agent.host_name || "",
            ipAddress: agent.main_ip || "",
            allIps: agent.all_ips || [],
            group: agent.group_name || "default",
            os: `${agent.os || ""} ${agent.release || ""} ${agent.version || ""}`.trim(),
            architecture: agent.machine_architecture || "",
            version: agent.version || "",
            agentVersion: agent.agent_version || "",          // v9.1: the RADIS-Agent's own version
            updateAvailable: !!agent.update_available,
            updateState: agent.update_state || null,
            status:
              agent.status || (agent.is_active ? "active" : "disconnected"),
            isActive: agent.is_active,
            lastSeen: agent.last_seen || agent.lastSeen || "",
          }));
          setAgents(transformedAgents);
        }

        if (data.agent_status_count) {
          const s = data.agent_status_count;
          setStatusCounts({
            active: s.active || 0,
            disconnected: s.disconnected || 0,
            pending: s.pending || 0,
            neverConnected: s.never_connected || 0,
          });
        }

        if (data.agent_os_count) {
          setOsStats(data.agent_os_count);
        }

        if (data.agent_group_count) {
          setGroupStats(data.agent_group_count);
        }
      })
      .catch((error) => {
        console.error("Error fetching agents:", error);
        if (error.response?.status === 401) {
          logout();
        }
      });
  };

  // ---------------------------------------------------------------------
  // Builds cumulative stroke-dasharray/offset segments for a donut chart,
  // against the *real* circumference so slices are proportioned correctly.
  // The chart <g> is also rotated -90deg so the first slice starts at
  // 12 o'clock instead of 3 o'clock.
  // ---------------------------------------------------------------------
  const buildDonutSegments = (items, getCount, getColor) => {
    const total = items.reduce((sum, item) => sum + getCount(item), 0);
    if (total <= 0) return [];

    let cumulative = 0;
    return items.map((item, index) => {
      const count = getCount(item);
      const dasharray = (count / total) * CIRCUMFERENCE;
      const segment = {
        color: getColor(item, index),
        dasharray: dasharray.toFixed(2),
        dashoffset: (-cumulative).toFixed(2),
        percentage: ((count / total) * 100).toFixed(1),
      };
      cumulative += dasharray;
      return segment;
    });
  };

  const statusSegments = useMemo(
    () =>
      buildDonutSegments(
        Object.entries(statusCounts).filter(([, count]) => count > 0),
        ([, count]) => count,
        ([key]) => STATUS_COLORS[key],
      ),
    [statusCounts],
  );

  const osSegments = useMemo(
    () =>
      buildDonutSegments(
        osStats,
        (o) => o.os_count,
        (_, i) => OS_COLORS[i % OS_COLORS.length],
      ),
    [osStats],
  );

  const groupSegments = useMemo(
    () =>
      buildDonutSegments(
        groupStats,
        (g) => g.group_count,
        (_, i) => GROUP_COLORS[i % GROUP_COLORS.length],
      ),
    [groupStats],
  );

  console.log("OS TOTAL:", totalOsAgents);
  console.log("GROUP TOTAL:", totalGroupAgents);

  //   const renderDonut = (segments, emptyColor, total = 0) => (
  //   <div className="donut-wrapper">
  //     <svg width="150" height="150" viewBox="0 0 150 150">
  //       <g transform="rotate(-90 75 75)">
  //         {segments.length > 0 ? (
  //           segments.map((segment, index) => (
  //             <circle
  //               key={index}
  //               cx="75"
  //               cy="75"
  //               r={RADIUS}
  //               fill="none"
  //               stroke={segment.color}
  //               strokeWidth="18"
  //               strokeDasharray={`${segment.dasharray} ${CIRCUMFERENCE.toFixed(2)}`}
  //               strokeDashoffset={segment.dashoffset}
  //             >
  //               <title>{`${segment.percentage}%`}</title>
  //             </circle>
  //           ))
  //         ) : (
  //           <circle
  //             cx="75"
  //             cy="75"
  //             r={RADIUS}
  //             fill="none"
  //             stroke={emptyColor}
  //             strokeWidth="18"
  //             strokeDasharray={`${CIRCUMFERENCE.toFixed(2)} ${CIRCUMFERENCE.toFixed(2)}`}
  //           />
  //         )}
  //       </g>
  //     </svg>

  //     <div className="donut-center">
  //       <strong>{total}</strong>
  //       <span>Total</span>
  //     </div>
  //   </div>
  // );
  const renderDonut = (segments, emptyColor, total = 0) => {
    console.log("RENDER DONUT TOTAL:", total);

    return (
      <div className="donut-wrapper">
        <svg width="150" height="150" viewBox="0 0 150 150">
          <g transform="rotate(-90 75 75)">
            {segments.length > 0 ? (
              segments.map((segment, index) => (
                <circle
                  key={index}
                  cx="75"
                  cy="75"
                  r={RADIUS}
                  fill="none"
                  stroke={segment.color}
                  strokeWidth="18"
                  strokeDasharray={`${segment.dasharray} ${CIRCUMFERENCE.toFixed(2)}`}
                  strokeDashoffset={segment.dashoffset}
                >
                  <title>{`${segment.percentage}%`}</title>
                </circle>
              ))
            ) : (
              <circle
                cx="75"
                cy="75"
                r={RADIUS}
                fill="none"
                stroke={emptyColor}
                strokeWidth="18"
                strokeDasharray={`${CIRCUMFERENCE.toFixed(2)} ${CIRCUMFERENCE.toFixed(2)}`}
              />
            )}
          </g>
        </svg>

        <div className="donut-center">
          <strong>{total}</strong>
          <span>Total</span>
        </div>
      </div>
    );
  };

  // ---------------------------------------------------------------------
  // Search — matches against every visible column of the agents table.
  // ---------------------------------------------------------------------
  const filteredAgents = useMemo(() => {
    let result = [...agents];

    // ---------------------------------------
    // DATE FILTER
    // ---------------------------------------
    if (appliedStartDate || appliedEndDate) {
      const start = appliedStartDate
        ? new Date(`${appliedStartDate}T00:00:00`)
        : null;

      const end = appliedEndDate
        ? new Date(`${appliedEndDate}T23:59:59.999`)
        : null;

      result = result.filter((agent) => {
        const agentDate = parseAgentDate(agent.lastSeen);

        // If agent has no date, don't include it
        // in a date-specific result.
        if (!agentDate) {
          return false;
        }

        if (start && agentDate < start) {
          return false;
        }

        if (end && agentDate > end) {
          return false;
        }

        return true;
      });
    }

    // ---------------------------------------
    // STATUS / OS FILTERS
    // ---------------------------------------
    if (statusFilter !== "all") {
      result = result.filter((agent) => agent.status === statusFilter);
    }

    if (osFilter !== "all") {
      result = result.filter((agent) => osFamilyOf(agent.os) === osFilter);
    }

    // ---------------------------------------
    // SEARCH FILTER
    // ---------------------------------------
    const term = searchTerm.trim().toLowerCase();

    if (term) {
      result = result.filter((agent) =>
        [
          agent.id,
          agent.name,
          agent.macAddress,
          agent.hostName,
          agent.ipAddress,
          agent.os,
          agent.architecture,
          agent.status,
          agent.group,
        ]
          .filter((value) => value !== null && value !== undefined)
          .some((value) => String(value).toLowerCase().includes(term)),
      );
    }

    return result;
  }, [agents, searchTerm, statusFilter, osFilter, appliedStartDate, appliedEndDate]);

  // Changing the search, a filter or the page size goes back to page 1 in the
  // same URL update (see the setters above) — page 4 of the old result set
  // means nothing in the new one. An effect here would also undo a page
  // number restored from the address on reload.

  // Only offer values that are actually present: a dropdown listing statuses
  // no agent has just invites a filter that returns nothing.
  const statusOptions = useMemo(
    () => [...new Set(agents.map((a) => a.status).filter(Boolean))].sort(),
    [agents]
  );

  const osOptions = useMemo(() => {
    const present = new Set(agents.map((a) => osFamilyOf(a.os)));
    const known = OS_FAMILIES.filter((f) => present.has(f.key));
    return present.has("other")
      ? [...known, { key: "other", label: "Other" }]
      : known;
  }, [agents]);

  const activeFilterCount =
    (statusFilter !== "all" ? 1 : 0) + (osFilter !== "all" ? 1 : 0);

  // clears in place: the page, the view and the search stay as they are
  const clearFilters = () => setUf({ status: "all", os: "all", page: 1 });
  // v9.14: a click on a tile or a legend entry filters the agent list below and brings it into view
  const listRef = useRef(null);
  const showAgents = (status, os) => {
    setUf({ status: status || "all", os: os || "all", page: 1 });
    setTimeout(() => { if (listRef.current && listRef.current.scrollIntoView) listRef.current.scrollIntoView({ behavior: "smooth", block: "start" }); }, 0);
  };
  const pick = (status, os, label) => ({
    role: "button", tabIndex: 0, "aria-label": `Show ${label}`, title: `Show ${label} in the list below`,
    onClick: () => showAgents(status, os),
    onKeyDown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); showAgents(status, os); } },
  });

  // A panel that stays open after the pointer has moved on is a nuisance.
  useEffect(() => {
    if (!filtersOpen) return undefined;
    const onDown = (e) => {
      if (filtersRef.current && !filtersRef.current.contains(e.target)) {
        setFiltersOpen(false);
      }
    };
    const onKey = (e) => {
      if (e.key === "Escape") setFiltersOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [filtersOpen]);

  // ---------------------------------------------------------------------
  // Pagination — the "current" page is clamped inline at render time
  // (rather than via a second effect racing the one above) so there's
  // only ever one place that can move the page, avoiding flicker/loops.
  // ---------------------------------------------------------------------
  const totalPages = Math.max(
    1,
    Math.ceil(filteredAgents.length / rowsPerPage),
  );
  const safePage = Math.min(currentPage, totalPages);

  const paginatedAgents = useMemo(() => {
    const start = (safePage - 1) * rowsPerPage;
    return filteredAgents.slice(start, start + rowsPerPage);
  }, [filteredAgents, safePage, rowsPerPage]);

  const rangeStart =
    filteredAgents.length === 0 ? 0 : (safePage - 1) * rowsPerPage + 1;
  const rangeEnd = Math.min(safePage * rowsPerPage, filteredAgents.length);


  const handleDeployAgent = () => {
    navigate("/app/installation");
  };

  const handleRefresh = () => {
    fetchAgents();
  };

  const handleApplyDateFilter = () => {
    if (!startDate || !endDate) {
      return;
    }

    if (startDate > endDate) {
      alert("From Date cannot be greater than To Date.");
      return;
    }

    setUf({ from: startDate, to: endDate, page: 1 });
    setIsDatePickerOpen(false);
  };

  const handleClearDateFilter = () => {
    setStartDate("");
    setEndDate("");
    setUf({ from: "", to: "", page: 1 });
    setIsDatePickerOpen(false);
  };

  const formatDateRange = () => {
    if (!appliedStartDate || !appliedEndDate) {
      return "All dates";
    }

    const start = new Date(`${appliedStartDate}T00:00:00`);
    const end = new Date(`${appliedEndDate}T00:00:00`);

    const options = {
      month: "short",
      day: "numeric",
      year: "numeric",
    };

    return `${start.toLocaleDateString("en-US", options)} – ${end.toLocaleDateString(
      "en-US",
      options,
    )}`;
  };


  const handleExportFormatted = () => {
    if (filteredAgents.length === 0) return;

    const headers = [
      "ID",
      "Agent Name",
      "MAC Address",
      "Host Name",
      "IP Address",
      "Operating System",
      "Architecture",
      "Status",
      "Group",
    ];
    const rows = filteredAgents.map((agent) => [
      agent.id,
      agent.name,
      agent.macAddress,
      agent.hostName,
      agent.ipAddress,
      agent.os,
      agent.architecture,
      agent.status,
      agent.group,
    ]);
    const csv = [headers, ...rows]
      .map((row) =>
        row
          .map((cell) => `"${String(cell ?? "").replace(/"/g, '""')}"`)
          .join(","),
      )
      .join("\n");

    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "agents-export.csv";
    link.click();
    URL.revokeObjectURL(url);
  };



  /**
   * Pause or resume an agent's collection.
   *
   * GET /toggle_status?agent_name=…&action=active|pause — the API forwards it to
   * the agent over MQTT and answers with the status the agent settled on, so
   * that answer (not the value we asked for) is what the row is updated to. An
   * offline agent never replies and the API returns 504.
   */
  const handleToggleStatus = async (agent) => {
    if (togglingAgent) return; // one at a time: each is a round trip to a machine
    if (!canToggleStatus(agent.status)) return; // nothing there to answer

    const next = agent.status === "active" ? "pause" : "active";
    setTogglingAgent(agent.id);
    setToggleError(null);

    try {
      const res = await api.get("/toggle_status", {
        params: { agent_name: agent.name, action: next },
      });

      const settled = readAgentStatus(res.data, next);

      setAgents((prev) =>
        prev.map((a) => (a.id === agent.id ? { ...a, status: settled } : a))
      );
    } catch (error) {
      const status = error.response && error.response.status;
      const detail = error.response && error.response.data && error.response.data.detail;
      setToggleError({
        agentName: agent.name,
        message:
          status === 504
            ? `${agent.name} did not respond — it may be offline.`
            : detail || `Could not ${next === "pause" ? "pause" : "resume"} ${agent.name}.`,
      });
      if (status === 401) logout();
    } finally {
      setTogglingAgent(null);
    }
  };

  // "+" in the first column: expand the row and load that agent's available
  // services. The endpoint queries the agent live over MQTT, so it can time out
  // with a 504 when the agent is offline — that message is surfaced inline.
  const handleToggleServices = (agentName) => {
    setExpandedEngine(null);
    setServiceError(null);
    if (expandedAgent === agentName) {
      setExpandedAgent(null); // clicking an open row collapses it
      return;
    }
    setExpandedAgent(agentName);

    // Reuse a previous successful result; retry if it failed last time.
    const cached = services[agentName];
    if (cached && !cached.error && cached.list) return;

    setServices((prev) => ({
      ...prev,
      [agentName]: { loading: true, error: "", list: null },
    }));

    api
      .get("/available-services", { params: { agent_name: agentName } })
      .then((res) => {
        // `available_engines` is an object keyed by engine name, each value
        // the services stored for it — an engine with no credentials yet
        // comes back with an empty array and still deserves a row.
        const engines = res.data?.data?.available_engines || {};
        const list = Object.entries(engines).map(([engine, entries]) => ({
          engine,
          services: Array.isArray(entries) ? entries : [],
        }));
        setServices((prev) => ({
          ...prev,
          [agentName]: { loading: false, error: "", list },
        }));
      })
      .catch((err) => {
        // FastAPI raises HTTPException -> { detail: "..." }
        const msg =
          err.response?.data?.detail ||
          err.response?.data?.message ||
          "Failed to load services for this agent.";
        setServices((prev) => ({
          ...prev,
          [agentName]: { loading: false, error: msg, list: null },
        }));
      });
  };

  /**
   * Enable or disable one service.
   *
   * `is_enable` is the credential's `is_active` column, and the two endpoints
   * that move it are GET /restart-service and GET /pause-service. Both go on
   * to the agent over MQTT, so they are slow and can time out at 504; the row
   * only flips once the call has actually succeeded.
   */
  const handleToggleService = async (agentName, engine, service) => {
    const key = `${agentName}|${engine}|${service.service_name}`;
    if (togglingService) return; // one round trip at a time

    const enabling = !service.is_enable;
    setTogglingService(key);
    setServiceError(null);

    try {
      await api.get(enabling ? "/restart-service" : "/pause-service", {
        params: { agent_name: agentName, service_name: service.service_name },
      });

      setServices((prev) => {
        const state = prev[agentName];
        if (!state || !state.list) return prev;
        return {
          ...prev,
          [agentName]: {
            ...state,
            list: state.list.map((group) =>
              group.engine !== engine
                ? group
                : {
                    ...group,
                    services: group.services.map((svc) =>
                      svc.service_name === service.service_name
                        ? { ...svc, is_enable: enabling }
                        : svc
                    ),
                  }
            ),
          },
        };
      });
    } catch (error) {
      const status = error.response && error.response.status;
      const detail =
        error.response && error.response.data && error.response.data.detail;
      setServiceError(
        status === 504
          ? `${agentName} did not respond — it may be offline.`
          : detail ||
              `Could not ${enabling ? "start" : "pause"} ${service.service_name}.`
      );
    } finally {
      setTogglingService(null);
    }
  };

  /**
   * Remove one stored credential.
   *
   * DELETE /delete-credential?agent_name=…&service_name=… also tells the agent
   * to stop that service before the row is dropped, so this is not just a list
   * edit — it stops something running. Hence the confirm step in the row.
   */
  const handleDeleteService = async (agentName, engine, service) => {
    const key = `${agentName}|${engine}|${service.service_name}`;
    if (deletingService) return;

    setDeletingService(key);
    setServiceError(null);

    try {
      await api.delete("/delete-credential", {
        params: { agent_name: agentName, service_name: service.service_name },
      });

      // Drop the row only once the server has actually deleted it.
      setServices((prev) => {
        const state = prev[agentName];
        if (!state || !state.list) return prev;
        return {
          ...prev,
          [agentName]: {
            ...state,
            list: state.list.map((group) =>
              group.engine !== engine
                ? group
                : {
                    ...group,
                    services: group.services.filter(
                      (svc) => svc.service_name !== service.service_name
                    ),
                  }
            ),
          },
        };
      });
      setConfirmDeleteService(null);
    } catch (error) {
      const status = error.response && error.response.status;
      const detail =
        error.response && error.response.data && error.response.data.detail;
      setServiceError(
        status === 404
          ? `${service.service_name} was not found — it may already be gone.`
          : status === 504
            ? `${agentName} did not respond — it may be offline.`
            : detail || `Could not delete ${service.service_name}.`
      );
    } finally {
      setDeletingService(null);
    }
  };

  /** Re-read one agent's services, leaving the panel open where it is. */
  const refreshServices = (agentName) => {
    api
      .get("/available-services", { params: { agent_name: agentName } })
      .then((res) => {
        const engines = res.data?.data?.available_engines || {};
        const list = Object.entries(engines).map(([engine, entries]) => ({
          engine,
          services: Array.isArray(entries) ? entries : [],
        }));
        setServices((prev) => ({
          ...prev,
          [agentName]: { loading: false, error: "", list },
        }));
      })
      .catch(() => {
        // The credential was saved either way; a failed refresh just means
        // the table is a moment stale, not that anything went wrong.
      });
  };

  /** Attached components (databases / caches / app & web servers) with their
      last stored health — served from telemetry, so it works offline too. */
  const loadComponentsFor = (agentName) => {
    setComponents((prev) => ({ ...prev, [agentName]: { loading: true, error: "", summary: null, list: [] } }));
    api
      .get("/agent-components", { params: { agent_name: agentName }, skipGlobalLoader: true })
      .then((res) => {
        const d = res.data?.data || {};
        setComponents((prev) => ({
          ...prev,
          [agentName]: { loading: false, error: "", summary: d.summary || null, list: d.components || [] },
        }));
      })
      .catch((err) => {
        const detail = err?.response?.data?.detail || err?.message || "Failed to load components.";
        setComponents((prev) => ({ ...prev, [agentName]: { loading: false, error: detail, summary: null, list: [] } }));
      });
  };

  /** Fetch one agent's services with explicit loading/error state — the
      full-view overlay needs it even when the table expander never ran. */
  const loadServicesFor = (agentName) => {
    setServices((prev) => ({ ...prev, [agentName]: { loading: true, error: "", list: [] } }));
    api
      .get("/available-services", { params: { agent_name: agentName } })
      .then((res) => {
        const engines = res.data?.data?.available_engines || {};
        const list = Object.entries(engines).map(([engine, entries]) => ({
          engine,
          services: Array.isArray(entries) ? entries : [],
        }));
        setServices((prev) => ({ ...prev, [agentName]: { loading: false, error: "", list } }));
      })
      .catch((err) => {
        const detail = err?.response?.data?.detail || err?.message || "Failed to load services for this agent.";
        setServices((prev) => ({ ...prev, [agentName]: { loading: false, error: detail, list: [] } }));
      });
  };

  const openFullView = (agent) => {
    setFullViewAgent(agent);
    loadComponentsFor(agent.name);
    const cached = services[agent.name];
    if (!cached || cached.error) loadServicesFor(agent.name);
  };

  // Escape closes the full view.
  useEffect(() => {
    if (!fullViewAgent) return undefined;
    const onKey = (e) => { if (e.key === "Escape") setFullViewAgent(null); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [fullViewAgent]);

  const renderServices = (agentName) => {
    const state = services[agentName];

    if (!state || state.loading) {
      return <div className="services-status">Loading available services…</div>;
    }
    if (state.error) {
      return (
        <div className="services-status services-error">
          {state.error}
          <button
            className="services-retry"
            onClick={() => {
              // Clear the cached error so the toggle refetches.
              setServices((prev) => {
                const next = { ...prev };
                delete next[agentName];
                return next;
              });
              setExpandedAgent(null);
              handleToggleServices(agentName);
            }}
          >
            Retry
          </button>
        </div>
      );
    }
    if (!state.list.length) {
      return (
        <div className="services-status">
          No services detected on this agent.{" "}
          <button type="button" className="svc-add-btn" onClick={() => handleAddCred(agentName, "")}>
            + Add monitor credential
          </button>
        </div>
      );
    }

    return (
      <>
        {serviceError && (
          <div className="services-status services-error" role="alert">
            {serviceError}
            <button
              type="button"
              className="services-retry"
              onClick={() => setServiceError(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {serviceMsg && (
          <div className="services-status services-ok" role="status">
            {serviceMsg}
            <button
              type="button"
              className="services-retry"
              onClick={() => setServiceMsg(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="svc-toolbar">
          <button type="button" className="svc-add-btn" onClick={() => handleAddCred(agentName, "")}
            title="Monitor a database, web or application server the agent did not detect (e.g. a remote one)">
            + Add monitor credential
          </button>
        </div>
        <table className="services-table">
          <thead>
            <tr>
              <th className="svc-th-expand" aria-label="Show services" />
              <th>Engine</th>
              <th>Services</th>
              <th className="svc-th-action" />
            </tr>
          </thead>
          <tbody>
            {state.list.map((group) => {
              const style = getEngineStyle(group.engine);
              const key = `${agentName}|${group.engine}`;
              const open = expandedEngine === key;
              const count = group.services.length;

              return (
                <Fragment key={group.engine}>
                  <tr className="svc-row">
                    <td className="svc-td-expand">
                      {/* An engine with no stored credentials has nothing to
                          open, so it gets no control rather than an empty one. */}
                      {count > 0 ? (
                        <button
                          type="button"
                          className={`btn-expand ${open ? "open" : ""}`}
                          onClick={() => setExpandedEngine(open ? null : key)}
                          aria-expanded={open}
                          title={
                            open
                              ? `Hide ${group.engine} services`
                              : `Show ${group.engine} services`
                          }
                        >
                          {open ? "−" : "+"}
                        </button>
                      ) : (
                        <span className="svc-expand-empty" aria-hidden="true" />
                      )}
                    </td>

                    <td className="svc-engine">
                      <span className="svc-engine-cell">
                        <span
                          className="engine-avatar engine-avatar-sm"
                          style={{ background: style.color }}
                        >
                          {style.label}
                        </span>
                        <span className="svc-engine-name">{group.engine}</span>
                      </span>
                    </td>

                    <td>
                      {count === 0 ? (
                        <span className="svc-none">No services yet</span>
                      ) : (
                        <span className="svc-count">
                          {count} service{count === 1 ? "" : "s"}
                        </span>
                      )}
                    </td>

                    <td className="svc-td-action">
                      <button
                        type="button"
                        className="svc-add-btn"
                        onClick={() => handleAddCred(agentName, group.engine)}
                        title={`Add a ${group.engine} credential for ${agentName}`}
                      >
                        + Add credential
                      </button>
                    </td>
                  </tr>

                  {open && (
                    <tr className="svc-detail-row">
                      <td colSpan={4}>
                        <table className="svc-detail-table">
                          <thead>
                            <tr>
                              <th className="svc-detail-th-name">Service name</th>
                              <th className="svc-detail-th-action">Actions</th>
                            </tr>
                          </thead>
                          <tbody>
                            {group.services.map((svc) => {
                              const svcKey = `${key}|${svc.service_name}`;
                              const busy = togglingService === svcKey;
                              return (
                                <tr key={svc.service_name}>
                                  <td className="svc-detail-name">
                                    {svc.service_name ? (
                                      <button
                                        type="button"
                                        className="svc-name-btn"
                                        onClick={() =>
                                          navigate(
                                            `/app/db-health?agent=${encodeURIComponent(
                                              agentName
                                            )}&engine=${encodeURIComponent(
                                              group.engine
                                            )}&service=${encodeURIComponent(svc.service_name)}`
                                          )
                                        }
                                        title={`Open the stored health record for ${svc.service_name}`}
                                      >
                                        {svc.service_name}
                                      </button>
                                    ) : (
                                      "—"
                                    )}
                                  </td>
                                  <td className="svc-detail-td-action">
                                    <div className="svc-actions">
                                      <button
                                        type="button"
                                        className={`status-toggle ${
                                          svc.is_enable ? "on" : "off"
                                        }`}
                                        onClick={() =>
                                          handleToggleService(agentName, group.engine, svc)
                                        }
                                        disabled={busy || togglingService !== null}
                                        aria-pressed={Boolean(svc.is_enable)}
                                        title={
                                          svc.is_enable
                                            ? `Pause ${svc.service_name}`
                                            : `Start ${svc.service_name}`
                                        }
                                      >
                                        <span className="status-toggle-track">
                                          <span className="status-toggle-knob" />
                                        </span>
                                        <span className="status-toggle-text">
                                          {busy
                                            ? "…"
                                            : svc.is_enable
                                              ? "Enabled"
                                              : "Disabled"}
                                        </span>
                                      </button>

                                      <button
                                        type="button"
                                        className="svc-edit-btn"
                                        onClick={() => handleEditCred(agentName, group.engine, svc.service_name)}
                                        disabled={deletingService !== null}
                                        title={`Edit or test ${svc.service_name}`}
                                      >
                                        Edit
                                      </button>
                                      {confirmDeleteService === svcKey ? (
                                        <span className="svc-confirm">
                                          <span className="svc-confirm-text">Delete?</span>
                                          <button
                                            type="button"
                                            className="svc-confirm-yes"
                                            onClick={() =>
                                              handleDeleteService(agentName, group.engine, svc)
                                            }
                                            disabled={deletingService === svcKey}
                                          >
                                            {deletingService === svcKey ? "…" : "Yes"}
                                          </button>
                                          <button
                                            type="button"
                                            className="svc-confirm-no"
                                            onClick={() => setConfirmDeleteService(null)}
                                            disabled={deletingService === svcKey}
                                          >
                                            No
                                          </button>
                                        </span>
                                      ) : (
                                        <button
                                          type="button"
                                          className="svc-delete-btn"
                                          onClick={() => setConfirmDeleteService(svcKey)}
                                          disabled={deletingService !== null}
                                          title={`Delete ${svc.service_name}`}
                                        >
                                          Delete
                                        </button>
                                      )}
                                    </div>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </>
    );
  };

  /**
   * "+ Add credential" on an engine row (or the panel's "+ Add monitor credential"): opens the
   * per-technology drawer with that engine's technology preselected. v9.3 — the form asks exactly what the
   * technology needs, can Test from the agent before saving, and stores secrets encrypted.
   */
  const handleAddCred = (agentName, engine = "") => {
    setServiceMsg(null);
    setServiceError(null);
    setCredDrawer({ agentName, engine, serviceName: null });
  };

  /** "Edit" on a service row: the same drawer, loaded with the stored credential (secrets blank = keep). */
  const handleEditCred = (agentName, engine, serviceName) => {
    setServiceMsg(null);
    setServiceError(null);
    setCredDrawer({ agentName, engine, serviceName });
  };

  // Brand-ish accent color + short label per engine for the card avatars.
  const getEngineStyle = (engine) => {
    const key = (engine || "").toLowerCase().replace(/[^a-z]/g, "");
    const styles = {
      postgresql: { color: "#336791", label: "Pg" },
      postgres: { color: "#336791", label: "Pg" },
      mysql: { color: "#00758f", label: "My" },
      mongodb: { color: "#47a248", label: "Mg" },
      oracle: { color: "#c74634", label: "Or" },
      sqlserver: { color: "#a91d22", label: "MS" },
      redis: { color: "#d82c20", label: "Rd" },
    };
    return (
      styles[key] || { color: "var(--accent)", label: (engine || "?").slice(0, 2) }
    );
  };

  const buildTrendData = (agents, type) => {
    if (!agents || agents.length === 0) {
      return [0, 0, 0, 0, 0, 0, 0];
    }

    const total = agents.length;

    const values = [];

    // Agents ko 7 logical segments mein divide kar rahe hain.
    // Har segment actual backend agents ke subset se calculate hoga.
    for (let i = 1; i <= 7; i++) {
      const endIndex = Math.ceil((total * i) / 7);
      const subset = agents.slice(0, endIndex);

      let value = 0;

      switch (type) {
        case "total":
          value = subset.length;
          break;

        case "active":
          value = subset.filter(
            (agent) => agent.status === "active" || agent.is_active === true,
          ).length;
          break;

        case "disconnected":
          value = subset.filter(
            (agent) => agent.status === "disconnected",
          ).length;
          break;

        case "pending":
          value = subset.filter((agent) => agent.status === "pending").length;
          break;

        case "neverConnected":
          value = subset.filter(
            (agent) => agent.status === "never_connected",
          ).length;
          break;

        default:
          value = 0;
      }

      values.push(value);
    }

    return values;
  };

  const totalTrend = buildTrendData(filteredAgents, "total");

  const activeTrend = buildTrendData(filteredAgents, "active");

  const disconnectedTrend = buildTrendData(filteredAgents, "disconnected");

  const pendingTrend = buildTrendData(filteredAgents, "pending");

  const neverConnectedTrend = buildTrendData(filteredAgents, "neverConnected");

  const generateTrendPath = (values) => {
    if (!values || values.length === 0) {
      return "M2 38 L218 38";
    }

    const width = 216;
    const height = 30;
    const startX = 2;
    const bottomY = 40;

    const maxValue = Math.max(...values, 1);

    const points = values.map((value, index) => {
      const x = startX + (index / (values.length - 1)) * width;

      const y = bottomY - (value / maxValue) * height;

      return {
        x,
        y,
      };
    });

    let path = `M ${points[0].x} ${points[0].y}`;

    for (let i = 1; i < points.length; i++) {
      const previous = points[i - 1];
      const current = points[i];

      const controlX = (previous.x + current.x) / 2;

      path += `
      C
      ${controlX} ${previous.y},
      ${controlX} ${current.y},
      ${current.x} ${current.y}
    `;
    }

    return path;
  };

  const goToPage = (page) => {
    setCurrentPage(Math.min(Math.max(page, 1), totalPages));
  };

  // Compact page-number list with ellipses for large page counts.
  const pageNumbers = useMemo(() => {
    const pages = [];
    const windowSize = 1;
    for (let i = 1; i <= totalPages; i++) {
      if (
        i === 1 ||
        i === totalPages ||
        (i >= safePage - windowSize && i <= safePage + windowSize)
      ) {
        pages.push(i);
      } else if (pages[pages.length - 1] !== "...") {
        pages.push("...");
      }
    }
    return pages;
  }, [totalPages, safePage]);

  return (
    <div className="dashboard-container" data-layout={agentsOnly ? "command" : dashLayout}>
      {/* <div className="dashboard-header">
        <h1>Endpoints</h1>
        <div className="header-actions">
          <button className="btn-deploy" onClick={handleDeployAgent}>
            + Deploy new agent
          </button>
          <button className="btn-refresh" onClick={handleRefresh}>
            ↻ Refresh
          </button>
          <button className="btn-export" onClick={handleExportFormatted}>
            ⬇ Export formatted
          </button>
        </div>
      </div> */}

      <div className="dashboard-title-row">
        <div className="dashboard-title">
          <h1>{agentsOnly ? "Agents" : "Dashboard"}</h1>
          <p>
            {agentsOnly
              ? "Every enrolled endpoint agent: where it runs, its state and when it last reported"
              : "Overview of your network security"}
          </p>
        </div>

        <div className="dashboard-title-actions">
          {!agentsOnly && (
            <div className="dash-layout-switch" role="tablist" aria-label="Dashboard layout">
              {[["command", "Command Center"], ["ops", "Operations Focus"], ["module", "By Module"]].map(([k, l]) => (
                <button key={k} type="button" role="tab" aria-selected={dashLayout === k}
                        className={dashLayout === k ? "on" : ""} onClick={() => chooseLayout(k)}>{l}</button>
              ))}
            </div>
          )}
          <ReplicationBadge />
          <button
  type="button"
  className="deploy-header-button"
  onClick={handleDeployAgent}
>
  <LuPlus />
  <span>Deploy new agent</span>
</button>

          <button
            type="button"
            className="grafana-header-button"
            onClick={() => navigate("/app/grafanaDashboard")}
            title="Open the live Grafana dashboard"
          >
            <LuActivity />
            <span>Grafana Dashboard</span>
          </button>

          <div className="date-filter-wrapper">
            <button
              type="button"
              className="date-filter"
              onClick={() => setIsDatePickerOpen((prev) => !prev)}
            >
              <span className="date-filter-icon">
                <LuCalendarDays />
              </span>

              <span className="date-filter-text">{formatDateRange()}</span>

              <span className="date-filter-arrow">
                {isDatePickerOpen ? <LuChevronUp /> : <LuChevronDown />}
              </span>
            </button>

            {isDatePickerOpen && (
              <div className="date-picker-popup">
                <div className="date-picker-header">
                  <div>
                    <h4>Select Date Range</h4>
                    <p>Filter dashboard data by date</p>
                  </div>
                </div>

                <div className="date-picker-body">
                  <div className="date-field">
                    <label>From Date</label>

                    <input
                      type="date"
                      value={startDate}
                      onChange={(e) => setStartDate(e.target.value)}
                    />
                  </div>

                  <div className="date-field">
                    <label>To Date</label>

                    <input
                      type="date"
                      value={endDate}
                      min={startDate || undefined}
                      onChange={(e) => setEndDate(e.target.value)}
                    />
                  </div>
                </div>

                <div className="date-picker-footer">
                  <button
                    type="button"
                    className="date-clear-btn"
                    onClick={handleClearDateFilter}
                  >
                    Clear
                  </button>

                  <button
                    type="button"
                    className="date-apply-btn"
                    onClick={handleApplyDateFilter}
                  >
                    Apply Filter
                  </button>
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            className="btn-refresh"
            onClick={handleRefresh}
            title="Refresh"
          >
            <LuRefreshCw />
          </button>

          <button
            type="button"
            className="btn-export"
            onClick={handleExportFormatted}
          >
            <LuDownload />
            <span> Export</span>
          </button>
        </div>
      </div>

      {/* KPI summary and charts: the dashboard view only */}
      {!agentsOnly && (<>
      {/* KPI Summary */}
      <div className="dashboard-kpi-section">
        <div className="kpi-card kpi-total kpi-click" {...pick(null, null, "all agents")}>
          <div className="kpi-card-top">
            <div>
              <span className="kpi-label">Total Agents</span>
              <strong className="kpi-value">{totalAgents}</strong>
            </div>

            <div className="kpi-icon">◉</div>
          </div>

          <span className="kpi-description">All registered agents</span>

          <div className="kpi-trend">
            <svg viewBox="0 0 220 45" preserveAspectRatio="none">
              {/* <path
                d="M2 34 C20 30,25 35,40 28 S60 38,75 25 S95 35,110 18 S130 31,145 14 S165 30,180 13 S200 22,218 8"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              /> */}
              <path
                d={generateTrendPath(totalTrend)}
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              />
            </svg>
          </div>
        </div>

        <div className="kpi-card kpi-active kpi-click" {...pick("active", null, "active agents")}>
          <div className="kpi-card-top">
            <div>
              <span className="kpi-label">Active Agents</span>
              <strong className="kpi-value">{statusCounts.active}</strong>
            </div>

            <div className="kpi-icon">✓</div>
          </div>

          <span className="kpi-description">
            {totalAgents
              ? ((statusCounts.active / totalAgents) * 100).toFixed(0)
              : 0}
            % of total agents
          </span>

          <div className="kpi-trend">
            <svg viewBox="0 0 220 45" preserveAspectRatio="none">
              {/* <path
                d="M2 35 C20 24,28 36,45 25 S70 39,90 22 S115 31,135 18 S160 35,180 15 S200 28,218 10"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              /> */}
              <path
                d={generateTrendPath(activeTrend)}
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              />
            </svg>
          </div>
        </div>

        <div className="kpi-card kpi-disconnected kpi-click" {...pick("disconnected", null, "disconnected agents")}>
          <div className="kpi-card-top">
            <div>
              <span className="kpi-label">Disconnected</span>
              <strong className="kpi-value">{statusCounts.disconnected}</strong>
            </div>

            <div className="kpi-icon">!</div>
          </div>

          <span className="kpi-description">
            {totalAgents
              ? ((statusCounts.disconnected / totalAgents) * 100).toFixed(0)
              : 0}
            % of total agents
          </span>

          <div className="kpi-trend">
            <svg viewBox="0 0 220 45" preserveAspectRatio="none">
              {/* <path
                d="M2 36 C20 35,30 30,45 34 S65 25,80 31 S100 22,115 27 S135 18,150 25 S170 12,185 23 S205 13,218 18"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              /> */}
              <path
                d={generateTrendPath(disconnectedTrend)}
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              />
            </svg>
          </div>
        </div>

        <div className="kpi-card kpi-pending kpi-click" {...pick("pending", null, "pending agents")}>
          <div className="kpi-card-top">
            <div>
              <span className="kpi-label">Pending</span>
              <strong className="kpi-value">{statusCounts.pending}</strong>
            </div>

            <div className="kpi-icon">◷</div>
          </div>

          <span className="kpi-description">
            {totalAgents
              ? ((statusCounts.pending / totalAgents) * 100).toFixed(0)
              : 0}
            % of total agents
          </span>

          <div className="kpi-trend">
            <svg viewBox="0 0 220 45" preserveAspectRatio="none">
              {/* <path
                d="M2 35 C20 31,28 38,45 30 S70 39,85 25 S110 34,125 20 S145 32,160 18 S185 27,200 13 S210 18,218 10"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              /> */}
              <path
                d={generateTrendPath(pendingTrend)}
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              />
            </svg>
          </div>
        </div>

        <div className="kpi-card kpi-never kpi-click" {...pick("never_connected", null, "agents that never connected")}>
          <div className="kpi-card-top">
            <div>
              <span className="kpi-label">Never Connected</span>
              <strong className="kpi-value">
                {statusCounts.neverConnected}
              </strong>
            </div>

            <div className="kpi-icon">○</div>
          </div>

          <span className="kpi-description">
            {totalAgents
              ? ((statusCounts.neverConnected / totalAgents) * 100).toFixed(0)
              : 0}
            % of total agents
          </span>

          <div className="kpi-trend">
            <svg viewBox="0 0 220 45" preserveAspectRatio="none">
              {/* <path
                d="M2 35 C20 32,30 37,45 29 S65 38,82 27 S105 35,120 21 S145 31,160 19 S180 28,195 14 S210 20,218 11"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              /> */}
              <path
                d={generateTrendPath(neverConnectedTrend)}
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              />
            </svg>
          </div>
        </div>
      </div>

      {/* Statistics Section */}
      <div className="stats-section">
        <RetentionTile />
        {/* <div className="stat-card">
          <h3>AGENTS BY STATUS</h3>
          <div className="pie-chart">
            {renderDonut(statusSegments, "var(--border)")}
          </div>
          <div className="legend">
            <div className="legend-item">
              <span
                className="legend-color"
                style={{ backgroundColor: STATUS_COLORS.active }}
              ></span>{" "}
              Active ({statusCounts.active})
            </div>
            <div className="legend-item">
              <span
                className="legend-color"
                style={{ backgroundColor: STATUS_COLORS.disconnected }}
              ></span>{" "}
              Disconnected ({statusCounts.disconnected})
            </div>
            <div className="legend-item">
              <span
                className="legend-color"
                style={{ backgroundColor: STATUS_COLORS.pending }}
              ></span>{" "}
              Pending ({statusCounts.pending})
            </div>
            <div className="legend-item">
              <span
                className="legend-color"
                style={{ backgroundColor: STATUS_COLORS.neverConnected }}
              ></span>{" "}
              Never connected ({statusCounts.neverConnected})
            </div>
          </div>
        </div> */}

        <div className="stat-card">
          <div className="chart-card-header">
            <h3>Agents by Status</h3>

            <button type="button" className="chart-menu-button">
              ⋮
            </button>
          </div>

          <div className="chart-content">
            <div className="pie-chart">
              {renderDonut(statusSegments, "var(--border)", totalAgents)}
            </div>

            <div className="legend">
              <div className="legend-item legend-click" {...pick("active", null, "active agents")}>
                <span
                  className="legend-color"
                  style={{
                    backgroundColor: STATUS_COLORS.active,
                  }}
                ></span>
                Active ({statusCounts.active})
              </div>

              <div className="legend-item legend-click" {...pick("disconnected", null, "disconnected agents")}>
                <span
                  className="legend-color"
                  style={{
                    backgroundColor: STATUS_COLORS.disconnected,
                  }}
                ></span>
                Disconnected ({statusCounts.disconnected})
              </div>

              <div className="legend-item legend-click" {...pick("pending", null, "pending agents")}>
                <span
                  className="legend-color"
                  style={{
                    backgroundColor: STATUS_COLORS.pending,
                  }}
                ></span>
                Pending ({statusCounts.pending})
              </div>

              <div className="legend-item legend-click" {...pick("never_connected", null, "agents that never connected")}>
                <span
                  className="legend-color"
                  style={{
                    backgroundColor: STATUS_COLORS.neverConnected,
                  }}
                ></span>
                Never connected ({statusCounts.neverConnected})
              </div>
            </div>
          </div>
        </div>

        {/* <div className="stat-card">
          <h3>TOP 5 OS</h3>
          <div className="pie-chart">{renderDonut(osSegments, "var(--border)")}</div>
          <div className="legend">
            {osStats.length > 0 ? (
              osStats.map((os, index) => (
                <div key={index} className="legend-item">
                  <span
                    className="legend-color"
                    style={{
                      backgroundColor: OS_COLORS[index % OS_COLORS.length],
                    }}
                  ></span>{" "}
                  {os.os_name} ({os.os_count})
                </div>
              ))
            ) : (
              <div className="legend-item">
                <span
                  className="legend-color"
                  style={{ backgroundColor: "var(--border-strong)" }}
                ></span>{" "}
                No OS data
              </div>
            )}
          </div>
        </div> */}

        <div className="stat-card">
          <div className="chart-card-header">
            <h3>Top 5 Operating Systems</h3>

            <button type="button" className="chart-menu-button">
              ⋮
            </button>
          </div>

          <div className="chart-content">
            <div className="pie-chart">
              {renderDonut(osSegments, "var(--border)", totalOsAgents)}
            </div>

            <div className="legend">
              {osStats.length > 0 ? (
                osStats.map((os, index) => (
                  <div key={index} className="legend-item legend-click" {...pick(null, osFamilyOf(os.os_name), `${os.os_name} agents`)}>
                    <span
                      className="legend-color"
                      style={{
                        backgroundColor: OS_COLORS[index % OS_COLORS.length],
                      }}
                    ></span>
                    {os.os_name} ({os.os_count})
                  </div>
                ))
              ) : (
                <div className="legend-item">
                  <span
                    className="legend-color"
                    style={{
                      backgroundColor: "var(--border-strong)",
                    }}
                  ></span>
                  No OS data
                </div>
              )}
            </div>
          </div>
        </div>

        {/* <div className="stat-card">
          <h3>TOP 5 GROUPS</h3>
          <div className="pie-chart">
            {renderDonut(groupSegments, "var(--border)")}
          </div>
          <div className="legend">
            {groupStats.length > 0 ? (
              groupStats.map((group, index) => (
                <div key={index} className="legend-item">
                  <span
                    className="legend-color"
                    style={{
                      backgroundColor:
                        GROUP_COLORS[index % GROUP_COLORS.length],
                    }}
                  ></span>{" "}
                  {group.group_name} ({group.group_count})
                </div>
              ))
            ) : (
              <div className="legend-item">
                <span
                  className="legend-color"
                  style={{ backgroundColor: "var(--success)" }}
                ></span>{" "}
                default (0)
              </div>
            )}
          </div>
        </div> */}

        <div className="stat-card">
          <div className="chart-card-header">
            <h3>Top 5 Groups</h3>

            <button type="button" className="chart-menu-button">
              ⋮
            </button>
          </div>

          <div className="chart-content">
            <div className="pie-chart">
              {renderDonut(groupSegments, "var(--border)", totalGroupAgents)}
            </div>

            <div className="legend">
              {groupStats.length > 0 ? (
                groupStats.map((group, index) => (
                  <div key={index} className="legend-item">
                    <span
                      className="legend-color"
                      style={{
                        backgroundColor:
                          GROUP_COLORS[index % GROUP_COLORS.length],
                      }}
                    ></span>
                    {group.group_name} ({group.group_count})
                  </div>
                ))
              ) : (
                <div className="legend-item">
                  <span
                    className="legend-color"
                    style={{
                      backgroundColor: "var(--success)",
                    }}
                  ></span>
                  default (0)
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      </>)}

      {/* Agents Table Section */}
      <div className="agents-section" ref={listRef}>
        <UpgradeBanner agents={agents} onStarted={fetchAgents} />
        {/* <div className="table-header">
          <h2>
            Agents ({filteredAgents.length}
            {filteredAgents.length !== agents.length
              ? ` of ${agents.length}`
              : ""}
            )
          </h2>
          <div className="table-tools">
            <div className="table-search">
              <input
                type="text"
                className="search-input"
                placeholder="Search…"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
              {searchTerm && (
                <button
                  type="button"
                  className="search-clear"
                  onClick={() => setSearchTerm("")}
                  aria-label="Clear search"
                >
                  ✕
                </button>
              )}
            </div>
          </div>
        </div> */}

        <div className="table-header">
          <div className="table-title">
            <h2>
              Agents ({filteredAgents.length}
              {filteredAgents.length !== agents.length
                ? ` of ${agents.length}`
                : ""}
              )
            </h2>

            <span className="table-subtitle">
              Manage and monitor your deployed agents
            </span>
          </div>

          <div className="table-actions">
            <div className="table-search">
              <span className="search-icon">⌕</span>

              <input
                type="text"
                className="search-input"
                placeholder="Search agents..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />

              {searchTerm && (
                <button
                  type="button"
                  className="search-clear"
                  onClick={() => setSearchTerm("")}
                  aria-label="Clear search"
                >
                  ✕
                </button>
              )}
            </div>

            <div className="agent-view-switch" role="group" aria-label="Agents view">
              <button type="button" className={agentView === "cards" ? "is-active" : ""}
                onClick={() => setAgentView("cards")} title="Widget view" aria-pressed={agentView === "cards"}>
                <LuLayoutGrid aria-hidden="true" />
              </button>
              <button type="button" className={agentView === "table" ? "is-active" : ""}
                onClick={() => setAgentView("table")} title="Table view" aria-pressed={agentView === "table"}>
                <LuList aria-hidden="true" />
              </button>
            </div>
            <div className="agents-filter" ref={filtersRef}>
              <button
                type="button"
                className={`filter-button ${activeFilterCount ? "active" : ""}`}
                onClick={() => setFiltersOpen((open) => !open)}
                aria-expanded={filtersOpen}
                aria-haspopup="true"
              >
                ⚱ Filters
                {activeFilterCount > 0 && (
                  <span className="filter-button-count">{activeFilterCount}</span>
                )}
              </button>

              {filtersOpen && (
                <div className="agents-filter-panel" role="group" aria-label="Filter agents">
                  <label className="agents-filter-field">
                    <span className="agents-filter-label">Status</span>
                    <select
                      className="agents-filter-select"
                      value={statusFilter}
                      onChange={(e) => setStatusFilter(e.target.value)}
                    >
                      <option value="all">All statuses</option>
                      {statusOptions.map((s) => (
                        <option key={s} value={s}>
                          {statusLabel(s)}
                        </option>
                      ))}
                    </select>
                  </label>

                  <label className="agents-filter-field">
                    <span className="agents-filter-label">Operating system</span>
                    <select
                      className="agents-filter-select"
                      value={osFilter}
                      onChange={(e) => setOsFilter(e.target.value)}
                    >
                      <option value="all">All systems</option>
                      {osOptions.map((o) => (
                        <option key={o.key} value={o.key}>
                          {o.label}
                        </option>
                      ))}
                    </select>
                  </label>

                  <div className="agents-filter-foot">
                    <span className="agents-filter-count">
                      {filteredAgents.length} of {agents.length} agents
                    </span>
                    <button
                      type="button"
                      className="agents-filter-clear"
                      onClick={clearFilters}
                      disabled={activeFilterCount === 0}
                    >
                      Clear
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* <button
              type="button"
              className="deploy-table-button"
              onClick={handleDeployAgent}
            >
              + Deploy new agent
            </button> */}
          </div>
        </div>

        {toggleError && (
          <div className="agents-toggle-error" role="alert">
            <span>{toggleError.message}</span>
            <button
              type="button"
              className="agents-toggle-error-close"
              onClick={() => setToggleError(null)}
              aria-label="Dismiss"
            >
              ×
            </button>
          </div>
        )}

        {agentView === "cards" && (
          <div className="agents-grid">
            {paginatedAgents.length === 0 ? (
              <div className="agents-grid-empty">
                {searchTerm ? `No agents match "${searchTerm}".` : "No agents found."}
              </div>
            ) : (
              paginatedAgents.map((agent, idx) => (
                <button type="button" key={agent.id}
                  className={`agent-card card-status-${agent.status}`}
                  style={{ "--d": `${idx * 45}ms` }}
                  onClick={() => openFullView(agent)}
                  title={`Open full view for ${agent.name}`}>
                  <span className="agent-card-top">
                    <span className={`agent-avatar agent-avatar-${agent.status}`} aria-hidden="true">
                      {agent.os ? getOsIcon(agent.os) : (agent.name || "?").charAt(0).toUpperCase()}
                    </span>
                    <span className={`status-badge status-${agent.status}`}>
                      <span className="status-dot" />
                      {statusLabel(agent.status)}
                    </span>
                  </span>
                  <span className="agent-card-name">{agent.name}</span>
                  <span className="agent-card-sub">
                    {agent.hostName || agent.macAddress || "Awaiting first check-in"}
                  </span>
                  <span className="agent-card-meta">
                    <span className="agent-card-chip">{agent.ipAddress || "no IP yet"}</span>
                    <span className="agent-card-chip">{agent.os || "unknown OS"}</span>
                    <span className="agent-card-chip agent-card-chip-group">{agent.group}</span>
                    <span className="agent-card-chip" title={agent.lastSeen ? formatDateTime(agent.lastSeen) : undefined}>
                      {agent.lastSeen ? `seen ${formatAgo(agent.lastSeen)}` : "never seen"}
                    </span>
                  </span>
                  <UpgradeButton agent={agent} onStarted={fetchAgents} compact />
                  <span className="agent-card-open" aria-hidden="true">Open full view →</span>
                </button>
              ))
            )}
          </div>
        )}

        {fullViewAgent && (() => {
          const agent =
            paginatedAgents.find((a) => a.id === fullViewAgent.id) ||
            filteredAgents.find((a) => a.id === fullViewAgent.id) ||
            fullViewAgent;
          const isActive = agent.status === "active";
          const busy = togglingAgent === agent.id;
          const reachable = canToggleStatus(agent.status);
          return (
            <div className="agent-fullview" role="dialog" aria-modal="true"
              aria-label={`Agent ${agent.name}`}
              onClick={(e) => { if (e.target === e.currentTarget) setFullViewAgent(null); }}>
              <div className="agent-fullview-panel">
                <div className="agent-fullview-head">
                  <span className={`agent-avatar agent-avatar-lg agent-avatar-${agent.status}`} aria-hidden="true">
                    {agent.os ? getOsIcon(agent.os) : (agent.name || "?").charAt(0).toUpperCase()}
                  </span>
                  <div className="agent-fullview-id">
                    <h3>{agent.name}</h3>
                    <span className="agent-ident-sub">
                      {agent.hostName || agent.macAddress || "Awaiting first check-in"}
                    </span>
                  </div>
                  <span className={`status-badge status-${agent.status}`}>
                    <span className="status-dot" />
                    {statusLabel(agent.status)}
                  </span>
                  <div className="agent-fullview-actions">
                    <button type="button"
                      className={`status-toggle ${isActive ? "on" : "off"} ${reachable ? "" : "unreachable"}`}
                      onClick={() => handleToggleStatus(agent)}
                      disabled={!reachable || busy || togglingAgent !== null}
                      aria-pressed={isActive}
                      title={!reachable
                        ? `${agent.name} is ${statusLabel(agent.status).toLowerCase()} — it cannot be paused or resumed`
                        : isActive ? `Pause collection on ${agent.name}` : `Resume collection on ${agent.name}`}>
                      <span className="status-toggle-track"><span className="status-toggle-knob" /></span>
                      <span className="status-toggle-text">
                        {busy ? "…" : reachable ? (isActive ? "Active" : "Paused") : "—"}
                      </span>
                    </button>
                    <a className="agent-fullview-link"
                      href={`/app/reports/capacity?agent=${encodeURIComponent(agent.name)}`}
                      target="_blank" rel="noopener noreferrer">
                      Capacity report ↗
                    </a>
                    <RemoveAgentButton agent={agent} onRemoved={() => { setFullViewAgent(null); fetchAgents(); }} />
                    <button type="button" className="agent-fullview-close"
                      onClick={() => setFullViewAgent(null)} aria-label="Close full view">
                      <LuX aria-hidden="true" />
                    </button>
                  </div>
                </div>

                <div className="agent-fullview-meta">
                  {[["IP address", agent.ipAddress], ["Operating system", agent.os],
                    ["Architecture", agent.architecture], ["Group", agent.group],
                    ["MAC address", agent.macAddress], ["Agent ID", agent.id],
                    ["Agent version", agent.agentVersion ? `${agent.agentVersion}${agent.updateAvailable ? " · update available" : ""}` : "not reported (older than 9.1)"]].map(([k, v]) => (
                    <div className="agent-meta-item" key={k}>
                      <span>{k}</span>
                      <strong>{v || "—"}</strong>
                    </div>
                  ))}
                </div>

                <AgentHealthPanel agentName={agent.name} key={`health-${agent.name}`} />
                <AgentActivity agentName={agent.name} agentGroup={agent.group} key={`activity-${agent.name}`} />
                <AgentPatchCard agentName={agent.name} key={`patch-${agent.name}`} />
                <AgentAvPanel agentName={agent.name} key={`av-${agent.name}`} />
                <AgentUpdatePanel agentName={agent.name} key={`upd-${agent.name}`} />

                {(() => {
                  const comp = components[agent.name];
                  return (
                    <div className="agent-components">
                      <div className="services-title">
                        <span className="services-title-icon" aria-hidden="true" />
                        <span className="services-title-text">
                          Attached components
                          <em>databases · caches · app & web servers — last reported health</em>
                        </span>
                        {comp?.summary?.total > 0 && (
                          <span className="services-count">{comp.summary.total}</span>
                        )}
                        <button type="button" className="services-add-btn"
                          title={`Refresh component health for ${agent.name}`}
                          onClick={() => loadComponentsFor(agent.name)}>
                          ↻ Refresh
                        </button>
                      </div>
                      {(!comp || comp.loading) && (
                        <div className="services-status">Loading components…</div>
                      )}
                      {comp?.error && (
                        <div className="services-status services-error">{comp.error}</div>
                      )}
                      {comp && !comp.loading && !comp.error && comp.list.length === 0 && (
                        <div className="services-status">
                          No components attached yet — add a credential below and the agent
                          starts inspecting that service.
                        </div>
                      )}
                      {comp?.list?.length > 0 && (
                        <div className="comp-grid">
                          {comp.list.map((c, i) => {
                            const meta = engineMeta(c.engine);
                            return (
                              <article key={`${c.engine}-${c.service_name}`}
                                className={`comp-card comp-${c.status} comp-card-link`}
                                style={{ "--d": `${i * 45}ms` }}
                                role="link" tabIndex={0}
                                title={`Open the ${meta.label} health page for ${c.service_name}`}
                                onClick={() => navigate(
                                  `/app/db-health?agent=${encodeURIComponent(agent.name)}` +
                                  `&engine=${encodeURIComponent(c.engine)}` +
                                  `&service=${encodeURIComponent(c.service_name)}`)}
                                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault(); e.currentTarget.click(); } }}>
                                <header className="comp-head">
                                  <span className={`comp-glyph comp-glyph-${c.category}`} aria-hidden="true">
                                    {meta.glyph}
                                  </span>
                                  <div className="comp-id">
                                    <strong>{c.service_name}</strong>
                                    <span>
                                      {c.version && c.version.toLowerCase().includes(meta.label.toLowerCase())
                                        ? c.version
                                        : `${meta.label}${c.version ? ` · ${c.version}` : ""}`}
                                    </span>
                                  </div>
                                  <span className={`comp-status comp-status-${c.status}`}>
                                    <span className="comp-status-dot" aria-hidden="true" />
                                    {COMP_STATUS_LABEL[c.status] || c.status}
                                  </span>
                                </header>
                                <div className="comp-addr">
                                  {c.host}{c.port ? `:${c.port}` : ""}{c.dbname ? ` · ${c.dbname}` : ""}
                                </div>
                                {c.metrics?.length > 0 && (
                                  <ul className="comp-metrics">
                                    {c.metrics.map((m) => (
                                      <li key={m.label} className={m.tone ? `comp-tone-${m.tone}` : ""}>
                                        <span>{m.label}</span>
                                        <b>{compMetricValue(m)}</b>
                                      </li>
                                    ))}
                                  </ul>
                                )}
                                {c.issues?.length > 0 && (
                                  <ul className="comp-issues">
                                    {c.issues.map((iss, k) => (
                                      <li key={k} className={`comp-issue-${iss.severity || "medium"}`}>
                                        {iss.message || String(iss)}
                                      </li>
                                    ))}
                                  </ul>
                                )}
                                <footer className="comp-foot">
                                  <span>
                                    {c.last_seen
                                      ? `Inspected ${formatDateTime(c.last_seen, { seconds: false })}`
                                      : "Not inspected yet"}
                                  </span>
                                  <span className="comp-open">Open health page →</span>
                                </footer>
                              </article>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })()}

                <div className="services-panel agent-fullview-services">
                  <div className="services-title">
                    <span className="services-title-icon" aria-hidden="true" />
                    <span className="services-title-text">
                      Monitored services
                      <em>live list from the agent · manage credentials</em>
                    </span>
                    {services[agent.name]?.list?.length > 0 && (
                      <span className="services-count">{services[agent.name].list.length}</span>
                    )}
                    <button type="button" className="services-add-btn"
                      title={`Add a new credential for ${agent.name}`}
                      onClick={() => handleAddCred(agent.name)}>
                      + Add credential
                    </button>
                  </div>
                  {renderServices(agent.name)}
                </div>
              </div>
            </div>
          );
        })()}

        {agentView === "table" && (
        <table className="agents-table">
          <thead>
            <tr>
              {/* <th className="col-expand" aria-label="Show available services" /> */}
              {/* <th>
                <input
                  type="checkbox"
                  checked={selectAll}
                  onChange={handleSelectAll}
                />
              </th> */}
              {/* <th>ID</th>
              <th>Agent Name</th>
              <th>MAC Address</th>
              <th>Host Name</th>
              <th>IP Address</th>
              <th>Operating System</th>
              <th>Architecture</th>
              <th>Status</th>
              <th>Actions</th> */}
              <th className="col-expand" aria-label="Show available services" />
              <th>ID</th>
              <th>Agent Name</th>
              <th>IP Address</th>
              <th>Operating System</th>
              <th>Architecture</th>
              <th>Group</th>
              <th>Status</th>
              <th>Last seen</th>
              <th>Version</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {paginatedAgents.length === 0 ? (
              <tr>
                <td colSpan={11} className="no-results">
                  {searchTerm
                    ? `No agents match "${searchTerm}".`
                    : "No agents found."}
                </td>
              </tr>
            ) : (
              paginatedAgents.map((agent) => (
                <Fragment key={agent.id}>
                  <tr>
                    <td className="col-expand">
                      <button
                        type="button"
                        className={`btn-expand ${expandedAgent === agent.name ? "open" : ""}`}
                        onClick={() => handleToggleServices(agent.name)}
                        title={
                          expandedAgent === agent.name
                            ? "Hide available services"
                            : "Show available services"
                        }
                        aria-expanded={expandedAgent === agent.name}
                      >
                        {expandedAgent === agent.name ? "−" : "+"}
                      </button>
                    </td>
                    <td>{agent.id}</td>
                    {/* <td> */}
                    {/* </td>
                  <td>{agent.macAddress}</td>
                  <td>{agent.hostName}</td>
                  <td>{agent.ipAddress}</td>
                  <td>{agent.os}</td>
                  <td>{agent.architecture}</td>
                  <td>
                    <span className={`status-badge status-${agent.status}`}>
                      ● {agent.status}
                    </span>
                  </td> */}
                    {/* <td>{agent.id}</td> */}

                    <td>
                      {/* `agent` scopes the capacity report to this agent — it
                          becomes agent_name on the /capacity-monitoring/overview
                          request the report loads with. */}
                      <span className="agent-ident">
                        <span className={`agent-avatar agent-avatar-${agent.status}`} aria-hidden="true">
                          {agent.os ? getOsIcon(agent.os) : (agent.name || "?").charAt(0).toUpperCase()}
                        </span>
                        <span className="agent-ident-text">
                          <a
                            href={`/app/reports/capacity?agent=${encodeURIComponent(agent.name)}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="agent-name-link"
                            title={`Open the capacity report for ${agent.name}`}
                          >
                            {agent.name}
                          </a>
                          <span className="agent-ident-sub">
                            {agent.hostName || agent.macAddress || "Awaiting first check-in"}
                          </span>
                        </span>
                      </span>
                    </td>

                    <td>{agent.ipAddress ? <code className="agent-ip">{agent.ipAddress}</code> : <span className="cell-empty">—</span>}</td>

                    <td>
                      {agent.os ? (
                        <span className="os-cell">
                          <span className="os-icon">{getOsIcon(agent.os)}</span>
                          <span className="os-name">{agent.os}</span>
                        </span>
                      ) : <span className="cell-empty">—</span>}
                    </td>

                    <td>{agent.architecture || <span className="cell-empty">—</span>}</td>

                    <td>
                      <span className="group-badge">{agent.group}</span>
                    </td>

                    <td>
                      <span className={`status-badge status-${agent.status}`}>
                        <span className="status-dot"></span>
                        {statusLabel(agent.status)}
                      </span>
                    </td>
                    <td>
                      <span className="last-seen" title={agent.lastSeen ? formatAgo(agent.lastSeen) : undefined}>
                        {agent.lastSeen ? formatDateTime(agent.lastSeen) : "Never"}
                      </span>
                    </td>
                    <td><UpgradeButton agent={agent} onStarted={fetchAgents} /></td>
                    <td>
                      <div className="agent-actions">
                        {(() => {
                          const isActive = agent.status === "active";
                          const busy = togglingAgent === agent.id;
                          const reachable = canToggleStatus(agent.status);
                          return (
                            <button
                              type="button"
                              className={`status-toggle ${isActive ? "on" : "off"} ${
                                reachable ? "" : "unreachable"
                              }`}
                              onClick={() => handleToggleStatus(agent)}
                              disabled={!reachable || busy || togglingAgent !== null}
                              aria-pressed={isActive}
                              title={
                                !reachable
                                  ? `${agent.name} is ${statusLabel(agent.status).toLowerCase()} — it cannot be paused or resumed`
                                  : isActive
                                    ? `Pause collection on ${agent.name}`
                                    : `Resume collection on ${agent.name}`
                              }
                            >
                              <span className="status-toggle-track">
                                <span className="status-toggle-knob" />
                              </span>
                              <span className="status-toggle-text">
                                {busy ? "…" : reachable ? (isActive ? "Active" : "Paused") : "—"}
                              </span>
                            </button>
                          );
                        })()}
                      </div>
                    </td>
                  </tr>
                  {expandedAgent === agent.name && (
                    <tr className="services-row">
                      <td colSpan={11}>
                        <div className="services-panel">
                          <div className="services-title">
                            <span className="services-title-icon" aria-hidden="true" />
                            <span className="services-title-text">
                              Monitored services
                              <em>{agent.name}</em>
                            </span>
                            {services[agent.name]?.list?.length > 0 && (
                              <span className="services-count">
                                {services[agent.name].list.length}
                              </span>
                            )}
                            <button
                              type="button"
                              className="services-add-btn"
                              title={`Add a new credential for ${agent.name}`}
                              onClick={() => handleAddCred(agent.name)}
                            >
                              + Add credential
                            </button>
                          </div>
                          {renderServices(agent.name)}
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))
            )}
          </tbody>
        </table>
        )}

        {filteredAgents.length > 0 && (
          <div className="pagination-bar1">
            <div className="pagination-info">
              Showing {rangeStart} to {rangeEnd} of {filteredAgents.length}{" "}
              entries
            </div>

            <div className="pagination-controls">
              <button
                className="btn-page"
                onClick={() => goToPage(safePage - 1)}
                disabled={safePage === 1}
              >
                ‹ Prev
              </button>

              {pageNumbers.map((page, index) =>
                page === "..." ? (
                  <span
                    key={`ellipsis-${index}`}
                    className="pagination-ellipsis"
                  >
                    …
                  </span>
                ) : (
                  <button
                    key={page}
                    className={`btn-page ${page === safePage ? "btn-page-active" : ""}`}
                    onClick={() => goToPage(page)}
                  >
                    {page}
                  </button>
                ),
              )}

              <button
                className="btn-page"
                onClick={() => goToPage(safePage + 1)}
                disabled={safePage === totalPages}
              >
                Next ›
              </button>
            </div>

            <div className="pagination-size">
              <label htmlFor="rows-per-page">Rows per page</label>
              <select
                id="rows-per-page"
                value={rowsPerPage}
                onChange={(e) => setRowsPerPage(Number(e.target.value))}
              >
                {ROWS_PER_PAGE_OPTIONS.map((size) => (
                  <option key={size} value={size}>
                    {size}
                  </option>
                ))}
              </select>
            </div>
          </div>
        )}
      </div>

      {/* v9.3: Monitor credentials per technology (add / edit / Test / delete) */}
      {credDrawer && (
        <MonitorCredentialDrawer
          agentName={credDrawer.agentName}
          engine={credDrawer.engine}
          serviceName={credDrawer.serviceName}
          onClose={() => setCredDrawer(null)}
          onSaved={(message) => {
            const agentName = credDrawer.agentName;
            setCredDrawer(null);
            setServiceMsg(message);
            refreshServices(agentName);
          }}
        />
      )}
    </div>
  );
}

export default Dashboard;
