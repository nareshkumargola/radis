/* Dashboard tile: total data retained across all features (v9.38.x).
 * Hides itself if the summary can't be loaded (e.g. the viewer lacks the settings permission). */
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { LuDatabase } from "react-icons/lu";
import api from "../api/api";
import "./Retention.css";

function fmtBytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB", "TB", "PB"];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`;
}

export default function RetentionTile() {
  const [s, setS] = useState(null);
  const [hidden, setHidden] = useState(false);
  useEffect(() => {
    let on = true;
    api.get("/admin/retention/summary")
      .then((r) => { if (on) setS(r.data?.data || r.data); })
      .catch(() => { if (on) setHidden(true); });
    return () => { on = false; };
  }, []);
  if (hidden || !s) return null;
  return (
    <div className="stat-card rt-tile">
      <div className="chart-card-header"><h3><LuDatabase aria-hidden /> Data retained</h3></div>
      <div className="rt-tile-body">
        <strong className="rt-tile-value">{fmtBytes(s.size_bytes)}</strong>
        <span className="rt-tile-sub">{(s.rows || 0).toLocaleString()} records · {s.domains} features</span>
        <Link to="/app/retention" className="rt-tile-link">Manage retention →</Link>
      </div>
    </div>
  );
}
