/* Settings -> Data retention (v9.38.x)
 * Per-feature retention: how long to keep each product area's data (SIEM / EDR / XDR / WAF / ...),
 * the size it takes on disk, the oldest/newest record, and a Purge action. The total retained size
 * also shows on the dashboard. Reads/writes /admin/retention. */
import { useCallback, useEffect, useMemo, useState } from "react";
import { LuDatabase, LuTrash2, LuSave, LuRefreshCw, LuShieldCheck } from "react-icons/lu";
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
const fmtInt = (n) => (Number(n) || 0).toLocaleString();
const fmtDate = (d) => (d ? new Date(d).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "—");

export default function RetentionPage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [edits, setEdits] = useState({});          // domain -> {retention_days, enabled}
  const [busy, setBusy] = useState(null);          // domain being saved/purged
  const [confirmPurge, setConfirmPurge] = useState(null);
  const [flash, setFlash] = useState(null);

  const load = useCallback(async () => {
    setLoading(true); setError(null);
    try { const r = await api.get("/admin/retention"); setData(r.data?.data || r.data); }
    catch (e) { setError(e?.response?.data?.detail || e.message || "Failed to load"); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const domains = useMemo(() => data?.domains || [], [data]);
  const total = data?.total || {};

  const rowOf = (d) => ({
    retention_days: edits[d.domain]?.retention_days ?? d.retention_days,
    enabled: edits[d.domain]?.enabled ?? d.enabled,
  });
  const dirty = (d) => {
    const e = edits[d.domain];
    return e && (e.retention_days !== d.retention_days || e.enabled !== d.enabled);
  };
  const setEdit = (domain, patch) =>
    setEdits((p) => ({ ...p, [domain]: { ...rowOfById(domain), ...patch } }));
  const rowOfById = (domain) => {
    const d = domains.find((x) => x.domain === domain) || {};
    return { retention_days: edits[domain]?.retention_days ?? d.retention_days, enabled: edits[domain]?.enabled ?? d.enabled };
  };

  async function save(d) {
    const r = rowOf(d);
    setBusy(d.domain);
    try {
      await api.put(`/admin/retention/${d.domain}`, { retention_days: Number(r.retention_days), enabled: !!r.enabled });
      setEdits((p) => { const n = { ...p }; delete n[d.domain]; return n; });
      setFlash(`Saved retention for ${d.label}`);
      await load();
    } catch (e) { setError(e?.response?.data?.detail || e.message); }
    finally { setBusy(null); }
  }

  async function purge(d) {
    setBusy(d.domain); setConfirmPurge(null);
    try {
      const r = await api.post(`/admin/retention/${d.domain}/purge`, {});
      const out = r.data?.data || r.data;
      setFlash(`Purged ${fmtInt(out.deleted)} rows from ${d.label} (older than ${out.older_than_days} days)`);
      await load();
    } catch (e) { setError(e?.response?.data?.detail || e.message); }
    finally { setBusy(null); }
  }

  const sorted = useMemo(() => [...domains].sort((a, b) => b.size_bytes - a.size_bytes), [domains]);

  return (
    <div className="rt-page">
      <header className="rt-head">
        <div>
          <h1><LuDatabase aria-hidden /> Data retention</h1>
          <p>How long each feature's data is kept, what it uses on disk, and one-click purge. The purge for a feature deletes records older than its retention window.</p>
        </div>
        <button className="rt-btn" onClick={load} disabled={loading}><LuRefreshCw aria-hidden /> Refresh</button>
      </header>

      <section className="rt-totals">
        <div className="rt-total-card">
          <span className="rt-total-label">Total data retained</span>
          <strong className="rt-total-value">{fmtBytes(total.size_bytes)}</strong>
          <span className="rt-total-sub">{fmtInt(total.rows)} records across {total.domains || sorted.length} features</span>
        </div>
      </section>

      {flash && <div className="rt-flash" role="status" onAnimationEnd={() => setFlash(null)}>{flash}</div>}
      {error && <div className="rt-error" role="alert">{error}</div>}

      <div className="rt-table-wrap">
        <table className="rt-table">
          <thead>
            <tr>
              <th>Feature</th><th>Keep for</th><th>Enforce</th><th>Size</th><th>Records</th>
              <th>Oldest</th><th>Newest</th><th aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {loading && <tr><td colSpan={8} className="rt-muted">Loading…</td></tr>}
            {!loading && sorted.map((d) => {
              const r = rowOf(d);
              return (
                <tr key={d.domain} className={dirty(d) ? "rt-dirty" : ""}>
                  <td>
                    <div className="rt-feature">{d.label}</div>
                    <div className="rt-group">{d.group}{d.is_default ? " · default policy" : ""}</div>
                  </td>
                  <td>
                    <div className="rt-days">
                      <input type="number" min={1} max={3650} value={r.retention_days}
                             onChange={(e) => setEdit(d.domain, { retention_days: e.target.value })}
                             aria-label={`Retention days for ${d.label}`} />
                      <span>days</span>
                    </div>
                  </td>
                  <td>
                    <label className="rt-switch" title="When on, scheduled purge enforces this window">
                      <input type="checkbox" checked={!!r.enabled}
                             onChange={(e) => setEdit(d.domain, { enabled: e.target.checked })} />
                      <span className="rt-slider" />
                    </label>
                  </td>
                  <td className="rt-num">{fmtBytes(d.size_bytes)}</td>
                  <td className="rt-num">{fmtInt(d.rows)}</td>
                  <td className="rt-num">{fmtDate(d.oldest)}</td>
                  <td className="rt-num">{fmtDate(d.newest)}</td>
                  <td className="rt-actions">
                    {dirty(d) && (
                      <button className="rt-btn rt-btn-primary" onClick={() => save(d)} disabled={busy === d.domain}>
                        <LuSave aria-hidden /> Save
                      </button>)}
                    <button className="rt-btn rt-btn-danger" onClick={() => setConfirmPurge(d)} disabled={busy === d.domain}>
                      <LuTrash2 aria-hidden /> Purge
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {confirmPurge && (
        <div className="rt-modal" role="alertdialog" aria-label="Confirm purge">
          <div className="rt-modal-card">
            <h3><LuShieldCheck aria-hidden /> Purge {confirmPurge.label}?</h3>
            <p>This permanently deletes {confirmPurge.label} records older than <b>{rowOf(confirmPurge).retention_days} days</b>
              {" "}({fmtInt(confirmPurge.rows)} records, {fmtBytes(confirmPurge.size_bytes)} currently stored). This cannot be undone.</p>
            <div className="rt-modal-actions">
              <button className="rt-btn rt-btn-danger" onClick={() => purge(confirmPurge)}>Purge older than {rowOf(confirmPurge).retention_days} days</button>
              <button className="rt-btn" onClick={() => setConfirmPurge(null)}>Cancel</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
