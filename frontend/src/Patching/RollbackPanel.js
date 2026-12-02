/* Roll back an update (v9.3, admin only) - shown in the agent's patch drawer, confirmed in the page.
   Windows: wusa /uninstall /kb:<n> (servicing stack updates cannot be removed; combined cumulative updates often
   only with DISM - said before you confirm). dnf / yum: pick a transaction from the machine's history, see its
   packages, undo it. apt: the previous version from dpkg.log, only when it is still in the repository / cache. */
import React, { useEffect, useState } from "react";

import { REBOOT_POLICIES, errText, rollbackOptions, startRollback } from "./patchJobs";
import "./Patching.css";

function RebootFields({ r, setR }) {
  return (
    <div className="pj-grid">
      <label className="pj-field" htmlFor="pj-rb-pol">Reboot
        <select id="pj-rb-pol" value={r.policy} onChange={(e) => setR({ ...r, policy: e.target.value })}>
          {REBOOT_POLICIES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
      </label>
      {r.policy !== "never" && (
        <label className="pj-field" htmlFor="pj-rb-delay">Delay (minutes)
          <input id="pj-rb-delay" type="number" min="0" max="1440" value={r.delay_minutes} onChange={(e) => setR({ ...r, delay_minutes: e.target.value })} />
        </label>)}
    </div>
  );
}

export default function RollbackPanel({ agentName, osFamily, kb, title, pkg, onDone, onCancel }) {
  const [opts, setOpts] = useState(null);
  const [tx, setTx] = useState(null);
  const [txInfo, setTxInfo] = useState(null);
  const [apt, setApt] = useState(null);
  const [aptName, setAptName] = useState(pkg || "");
  const [pickedVer, setPickedVer] = useState(null);       // roll back to this exact version
  const [pickedKernel, setPickedKernel] = useState(null); // or boot this installed kernel
  const [r, setR] = useState({ policy: "if_required", delay_minutes: 10, message: "" });
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const win = osFamily === "windows";

  useEffect(() => {
    let alive = true;
    setBusy("load");
    rollbackOptions(agentName).then((d) => { if (alive) setOpts(d); }).catch((e) => { if (alive) setError(errText(e)); }).finally(() => alive && setBusy(null));
    return () => { alive = false; };
  }, [agentName]);

  const isApt = opts && opts.tool === "apt";
  useEffect(() => {
    if (isApt && pkg) checkApt(pkg);
  }, [isApt]); // eslint-disable-line react-hooks/exhaustive-deps

  const pickTx = async (id) => {
    setTx(id); setTxInfo(null); setBusy("tx"); setError(null);
    try { const d = await rollbackOptions(agentName, { transaction_id: id }); setTxInfo(d?.transaction || null); } catch (e) { setError(errText(e)); } finally { setBusy(null); }
  };
  async function checkApt(name) {
    if (!name.trim()) return;
    setBusy("apt"); setApt(null); setPickedVer(null); setPickedKernel(null); setError(null);
    try { const d = await rollbackOptions(agentName, { package: name.trim() }); setApt(d?.package || null); } catch (e) { setError(errText(e)); } finally { setBusy(null); }
  }
  const go = async () => {
    setBusy("start"); setError(null);
    const body = { agent_name: agentName, reboot: { policy: r.policy, delay_minutes: Number(r.delay_minutes) || 0, message: r.message || "" } };
    if (win) Object.assign(body, { kb, title });
    else if (isApt) {
      if (pickedKernel) Object.assign(body, { action: "boot_kernel", kernel: pickedKernel });
      else if (pickedVer) Object.assign(body, { package: apt.package, version: pickedVer });
      else body.package = apt.package;                    // the previous version
    } else body.transaction_id = tx;
    try { const d = await startRollback(body); onDone(d?.data, d?.message); } catch (e) { setError(errText(e)); setBusy(null); }
  };

  const winItem = win && opts ? (opts.items || []).find((i) => (i.kb || "").toUpperCase() === String(kb || "").toUpperCase()) : null;
  const blockedWin = win && winItem && winItem.removable === false;
  const ready = win ? !!kb && !blockedWin
    : isApt ? !!(pickedKernel || pickedVer || (apt && apt.previous && apt.source))
      : !!(tx && txInfo);

  return (
    <div className="pj-confirm" role="alertdialog" aria-label="Roll back an update">
      <b>Roll back {win ? kb : isApt ? "a package" : "a transaction"} on {agentName}</b>
      {error && <div className="cp-error" role="alert">{error}</div>}
      {busy === "load" && <span className="pj-hint">Reading what can be rolled back...</span>}
      {win && (
        <>
          <span className="cp-cell-wrap">{title}</span>
          <div className="pj-cmd"><span className="pj-cmd-shell">The agent runs (Windows, as SYSTEM):</span><code>wusa.exe /uninstall /kb:{String(kb || "").replace(/^KB/i, "")} /quiet /norestart</code></div>
          {winItem?.note && <div className="pj-warn">{winItem.note}</div>}
          {blockedWin && <div className="pj-warn">This update cannot be rolled back.</div>}
          <ul>
            <li>Removing a security update re-opens the vulnerability it fixed until it is installed again (the next patch job or schedule reinstalls it unless you hide it in Windows Update).</li>
            <li>Some cumulative and all servicing stack updates cannot be removed with wusa; the job then fails and says how to remove it with DISM.</li>
          </ul>
        </>)}
      {!win && opts && !isApt && (
        <>
          <span className="pj-hint">Transactions from <code>{opts.tool} history list</code> on the machine (newest first). Undo reverts every package change of the transaction.</span>
          <div className="cp-table-wrap"><table className="cp-table cp-table-compact" aria-label="Transactions">
            <thead><tr><th aria-label="Pick" /><th>ID</th><th>Command</th><th>Date</th><th>Action(s)</th><th>Altered</th></tr></thead>
            <tbody>{(opts.transactions || []).map((t) => (
              <tr key={t.id}><td><input type="radio" name="pj-tx" aria-label={`Transaction ${t.id}`} checked={tx === t.id} onChange={() => pickTx(t.id)} /></td>
                <td>{t.id}</td><td className="cp-cell-wrap"><code>{t.command}</code></td><td className="cp-cell-sub">{t.date}</td><td>{t.actions}</td><td>{t.altered}</td></tr>))}</tbody>
          </table></div>
          {!(opts.transactions || []).length && <span className="pj-hint">No transaction in the history.</span>}
          {busy === "tx" && <span className="pj-hint">Reading transaction {tx}...</span>}
          {txInfo && (
            <div aria-label="Transaction packages">
              <span className="pj-hint">Transaction {txInfo.id} ({txInfo.begin || "-"}, {txInfo.command || "-"}) changed:</span>
              <ul className="pj-windows">{(txInfo.packages || []).map((p, i) => <li key={i}><b>{p.action}</b> {p.package} <span className="cp-cell-sub">{p.repo}</span></li>)}</ul>
              <div className="pj-cmd"><span className="pj-cmd-shell">The agent runs (Linux, as root):</span><code>{opts.tool} -y history undo {txInfo.id}</code></div>
              <div className="pj-warn">Undo needs the previous package versions in an enabled repository or the {opts.tool} cache; otherwise the job fails and says so.</div>
            </div>)}
        </>)}
      {!win && isApt && (
        <>
          <div className="pj-actions">
            <input className="cp-input" value={aptName} onChange={(e) => setAptName(e.target.value)} placeholder="package name" aria-label="Package" />
            <button type="button" className="cp-btn cp-btn-ghost" onClick={() => checkApt(aptName)} disabled={busy === "apt"}>{busy === "apt" ? "Checking..." : "Check previous version"}</button>
          </div>
          {apt && (
            <div aria-label="Roll back an apt package">
              {/* kernels still installed on the machine — roll back by booting one (no download) */}
              {Array.isArray(apt.installed_kernels) && apt.installed_kernels.length > 0 && (
                <div className="pj-rb-group">
                  <span className="pj-hint">Kernels still installed on this machine — roll back by booting an older one (nothing is downloaded):</span>
                  <ul className="pj-versions">
                    {apt.installed_kernels.map((k) => (
                      <li key={k.release} className={k.running ? "is-current" : ""}>
                        <label>
                          <input type="radio" name="pj-rbpick" disabled={k.running || !k.vmlinuz}
                                 checked={pickedKernel === k.release}
                                 onChange={() => { setPickedKernel(k.release); setPickedVer(null); }} />
                          <code>{k.release}</code>
                          {k.running
                            ? <span className="pj-badge pj-badge-cur">running</span>
                            : <span className="pj-badge">bootable</span>}
                          {!k.vmlinuz && <span className="pj-badge pj-badge-warn">no /boot image</span>}
                        </label>
                      </li>))}
                  </ul>
                </div>)}

              {/* every version apt can install right now (repository + local .deb cache) */}
              {Array.isArray(apt.available) && apt.available.length > 0 ? (
                <div className="pj-rb-group">
                  <span className="pj-hint">Versions this machine can install right now — pick one to roll back to:</span>
                  <ul className="pj-versions">
                    {apt.available.map((v) => (
                      <li key={v.version} className={v.installed ? "is-current" : ""}>
                        <label>
                          <input type="radio" name="pj-rbpick" disabled={v.installed}
                                 checked={pickedVer === v.version}
                                 onChange={() => { setPickedVer(v.version); setPickedKernel(null); }} />
                          <code>{v.version}</code>
                          {v.installed && <span className="pj-badge pj-badge-cur">installed</span>}
                          {v.older && <span className="pj-badge">older</span>}
                          {(v.sources || []).map((s) => <span key={s} className="pj-badge">{s === "cache" ? "apt cache" : s}</span>)}
                        </label>
                      </li>))}
                  </ul>
                </div>
              ) : (apt.previous
                ? <span>{apt.package}: {apt.current || apt.installed} -&gt; <b>{apt.previous}</b> {apt.source ? `(from the ${apt.source === "cache" ? "apt cache" : "repository"})` : ""}</span>
                : <div className="pj-warn">No earlier version of {apt.package} in dpkg.log - nothing to roll back to.</div>)}

              {/* command preview for the current choice */}
              {pickedKernel ? (
                <div className="pj-cmd"><span className="pj-cmd-shell">The agent runs (Linux, as root):</span><code>grub-reboot &lt;{pickedKernel}&gt; &amp;&amp; reboot&nbsp;&nbsp;# one-time boot of {pickedKernel}</code></div>
              ) : (() => {
                const sel = pickedVer
                  ? (apt.available || []).find((v) => v.version === pickedVer)
                  : (apt.previous && apt.source ? { version: apt.previous, sources: [apt.source], deb: apt.deb } : null);
                if (!sel) {
                  return (apt.previous && !apt.source)
                    ? <div className="pj-warn">{apt.previous} is no longer in the repositories or the apt cache — pick a version above, or boot an installed kernel.</div>
                    : null;
                }
                const fromCache = (sel.sources || []).includes("cache") && !(sel.sources || []).includes("repository");
                const arg = fromCache ? (sel.deb || `${apt.package}=${sel.version}`) : `${apt.package}=${sel.version}`;
                return <div className="pj-cmd"><span className="pj-cmd-shell">The agent runs (Linux, as root):</span><code>apt-get install -y --allow-downgrades {arg}</code></div>;
              })()}
            </div>)}
        </>)}
      <RebootFields r={r} setR={setR} />
      <div className="pj-actions">
        <button type="button" className="cp-btn" onClick={go} disabled={!ready || !!busy}>
          {busy === "start" ? "Starting..."
            : win ? `Roll back ${kb}`
              : isApt ? (pickedKernel ? `Boot ${pickedKernel}` : `Roll back ${apt?.package || "package"}${pickedVer ? ` to ${pickedVer}` : ""}`)
                : tx ? `Undo transaction ${tx}` : "Roll back"}</button>
        <button type="button" className="cp-btn cp-btn-ghost" onClick={onCancel} disabled={busy === "start"}>Cancel</button>
      </div>
    </div>
  );
}
