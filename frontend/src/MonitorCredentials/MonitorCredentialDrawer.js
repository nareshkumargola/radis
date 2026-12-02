/* Monitor credentials per technology (v9.3) — the drawer behind "+ Add credential" / "Edit" in an agent's
   services panel.

   1. Technology picker first (Databases / Web servers / Application servers), preselected from the engine row
      that opened it. Editing keeps the stored technology.
   2. That technology's own form (fields, defaults and help from GET /monitor-credentials/technologies), the
      minimum grants with a Copy button, and what Save does (starts the agent's live monitor, or - for
      technologies without one - how they are monitored).
   3. Test runs on the selected agent (POST /monitor-credentials/test -> cred_test over MQTT) and shows the
      structured result before saving. Save / Cancel; editing leaves secrets blank = keep; Delete asks in the
      page. Passwords are never shown again (the API never returns them). */
import React, { useEffect, useMemo, useRef, useState } from "react";

import api from "../api/api";
import { err } from "../Cloud/CloudPage";
import Drawer from "../components/Drawer/Drawer";
import PasswordField from "../components/PasswordField/PasswordField";
import useCopyFlash from "../hooks/useCopyFlash";
import { grantsText, grouped, initialValues, isVisible, missingRequired, techForEngine, toPayload } from "./credForm";
import TestResult from "./TestResult";
import "./MonitorCredentials.css";

const Q = { skipGlobalLoader: true };
let catalogCache = null;

export async function loadTechnologies() {
  if (catalogCache) return catalogCache;
  const r = await api.get("/monitor-credentials/technologies", Q);
  catalogCache = r?.data?.data?.technologies || [];
  return catalogCache;
}

/** test hook: forget the cached catalog */
export function _resetCatalog() { catalogCache = null; }

function Field({ f, value, onChange, secretSet, disabled }) {
  const id = `mc-f-${f.key}`;
  const label = `${f.label}${f.required && !(f.secret && secretSet) ? " *" : ""}`;
  if (f.type === "checkbox") {
    return (
      <label className="mc-check" htmlFor={id}>
        <input id={id} type="checkbox" checked={!!value} onChange={(e) => onChange(e.target.checked)} disabled={disabled} />
        {f.label}
        {f.help && <span className="cs-sub"> - {f.help}</span>}
      </label>
    );
  }
  return (
    <div className="cs-field mc-field">
      <label htmlFor={id}>{label}</label>
      {f.type === "select" ? (
        <select id={id} value={value ?? ""} onChange={(e) => onChange(e.target.value)} disabled={disabled}>
          {(f.options || []).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
      ) : f.type === "password" ? (
        <PasswordField id={id} value={value || ""} onChange={(e) => onChange(e.target.value)} disabled={disabled}
          autoComplete="new-password" placeholder={secretSet ? "Stored - leave blank to keep" : f.placeholder || ""} />
      ) : (
        <input id={id} type={f.type === "number" ? "number" : "text"} value={value ?? ""} placeholder={f.placeholder || ""}
          min={f.type === "number" ? 1 : undefined} max={f.type === "number" ? 65535 : undefined}
          onChange={(e) => onChange(e.target.value)} disabled={disabled} />
      )}
      {f.help && <span className="cs-sub">{f.help}</span>}
    </div>
  );
}

export default function MonitorCredentialDrawer({ agentName, engine, serviceName, onClose, onSaved }) {
  const [techs, setTechs] = useState(null);
  const [loadError, setLoadError] = useState(null);
  const [existing, setExisting] = useState(null);
  const [techKey, setTechKey] = useState(null);
  const [values, setValues] = useState({});
  const [isActive, setIsActive] = useState(true);
  const [busy, setBusy] = useState(null);                 // "test" | "save" | "delete"
  const [error, setError] = useState(null);
  const [testResult, setTestResult] = useState(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [flash, copy] = useCopyFlash();
  const editing = !!serviceName;
  const resultRef = useRef(null);
  const justTested = useRef(false);
  // a fresh Test answer (or its error) is below the form: bring it into view
  useEffect(() => {
    if (justTested.current && (testResult || error) && resultRef.current && resultRef.current.scrollIntoView) {
      justTested.current = false;
      resultRef.current.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }, [testResult, error]);

  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const list = await loadTechnologies();
        let ex = null;
        if (serviceName) {
          const r = await api.get("/monitor-credentials", { ...Q, params: { agent_name: agentName } });
          ex = (r?.data?.data?.items || []).find((i) => i.name === serviceName) || null;
          if (!ex) throw new Error(`No stored credential named ${serviceName} on ${agentName}`);
        }
        if (!alive) return;
        setTechs(list);
        setExisting(ex);
        const key = ex ? ex.technology : techForEngine(list, engine);
        setTechKey(key);
        if (key) setValues(initialValues(list.find((t) => t.key === key), ex));
        if (ex) {
          setIsActive(ex.is_active);
          setTestResult(ex.last_test || null);
        }
      } catch (e) {
        if (alive) setLoadError(err(e) || String(e.message || e));
      }
    })();
    return () => { alive = false; };
  }, [agentName, engine, serviceName]);

  const tech = useMemo(() => (techs || []).find((t) => t.key === techKey) || null, [techs, techKey]);
  const secretsSet = existing?.secrets_set || {};
  const missing = tech ? missingRequired(tech, values, secretsSet) : [];

  const pick = (key) => {
    setTechKey(key);
    setValues(initialValues((techs || []).find((t) => t.key === key), null));
    setTestResult(null);
    setError(null);
  };
  const set = (k, v) => { setValues((p) => ({ ...p, [k]: v })); setTestResult(null); };

  const body = () => ({ agent_name: agentName, technology: techKey, engine: existing?.engine || engine || null,
    values: toPayload(tech, values) });

  const runTest = async () => {
    setBusy("test"); setError(null); setTestResult(null);
    justTested.current = true;
    try {
      const r = await api.post("/monitor-credentials/test", { ...body(), credential_id: existing?.id ?? null }, Q);
      setTestResult(r?.data?.data || null);
    } catch (e) { setError(err(e)); } finally { setBusy(null); }
  };

  const save = async (e) => {
    e.preventDefault();
    if (missing.length) { setError(`Fill in: ${missing.join(", ")}`); return; }
    setBusy("save"); setError(null);
    try {
      const payload = { ...body(), is_active: isActive };
      const r = existing ? await api.put(`/monitor-credentials/${existing.id}`, payload, Q)
        : await api.post("/monitor-credentials", payload, Q);
      const d = r?.data?.data || {};
      const name = d.credential?.name;
      const mon = d.monitor || {};
      setBusy(null);
      onSaved && onSaved(`${name} ${existing ? "saved" : "added"}${mon.started ? " - monitor started on the agent." : `. ${mon.reason || ""}`}`, name);
    } catch (e2) { setError(err(e2)); setBusy(null); }
  };

  const remove = async () => {
    setBusy("delete"); setError(null);
    try {
      await api.delete(`/monitor-credentials/${existing.id}`, Q);
      setBusy(null);
      onSaved && onSaved(`${existing.name} deleted.`, existing.name);
    } catch (e) { setError(err(e)); setBusy(null); }
  };

  const fields = tech ? tech.fields.filter((f) => isVisible(f, values, tech.fields)) : [];
  // v9.34.0: a managed-cloud deployment (RDS / Aurora / DBCS / Azure MI) shows its own grants when the
  // technology defines grants_by; otherwise the self-managed grants.
  const grantsObj = (tech?.grants_by && tech.grants_by[values.deployment]) || tech?.grants || null;
  const grants = grantsObj ? grantsText(grantsObj, values) : "";

  return (
    <Drawer onClose={onClose} width="xl" className="mc-drawer" footer={false}
      title={editing ? `Edit ${serviceName}` : "Add monitor credential"}
      subtitle={<>Agent <b>{agentName}</b>{tech ? <> - {tech.label}</> : null}</>}>
      {loadError && <div className="cs-msg cs-msg-err" role="alert">{loadError}</div>}
      {!techs && !loadError && <p className="cs-sub">Loading...</p>}
      {techs && (
        <form className="mc-form" onSubmit={save} aria-label="Monitor credential">
          <fieldset className="mc-picker" disabled={editing || !!busy}>
            <legend>Technology</legend>
            {grouped(techs).map((g) => (
              <div key={g.group} className="mc-group">
                <span className="mc-group-name">{g.group}</span>
                <div className="mc-chips" role="radiogroup" aria-label={g.group}>
                  {g.items.map((t) => (
                    <button key={t.key} type="button" role="radio" aria-checked={techKey === t.key}
                      className={`mc-chip ${techKey === t.key ? "active" : ""}`} onClick={() => pick(t.key)}>{t.label}</button>
                  ))}
                </div>
              </div>
            ))}
          </fieldset>
          {!tech && <p className="cs-sub">Pick the technology to monitor: the form asks for exactly what that technology needs.</p>}
          {tech && (
            <>
              <p className="mc-help">{tech.help}</p>
              {!tech.inspector && tech.monitor_note && <div className="cs-msg cs-msg-warn" role="note">{tech.monitor_note}</div>}
              {existing?.password_reentry_required && (
                <div className="cs-msg cs-msg-warn" role="note">This credential was saved before 9.3 as a one-way hash the agent
                  cannot use: type the password again.</div>
              )}
              <div className="mc-grid" data-testid={`mc-form-${tech.key}`}>
                {fields.map((f) => (
                  <Field key={f.key} f={f} value={values[f.key]} onChange={(v) => set(f.key, v)}
                    secretSet={!!secretsSet[f.key] && !existing?.password_reentry_required} disabled={!!busy} />
                ))}
              </div>
              <label className="mc-check"><input type="checkbox" checked={isActive} onChange={(e) => setIsActive(e.target.checked)}
                disabled={!!busy} /> Monitor is active (start it on the agent when saved)</label>

              {grantsObj && (
                <section className="mc-grants" aria-label="Minimum grants">
                  <header>
                    <b>{grantsObj.title}</b>
                    <span className="cs-sub">{grantsObj.where}</span>
                    <button type="button" className="cs-btn mc-copy" onClick={() => copy("grants", grants)}>
                      {flash.id === "grants" ? (flash.ok ? "Copied" : "Select and copy by hand") : "Copy"}</button>
                  </header>
                  <pre><code>{grants}</code></pre>
                </section>
              )}

              <div ref={resultRef}>
                <TestResult result={testResult} />
                {error && <div className="cs-msg cs-msg-err" role="alert">{error}</div>}
              </div>

              <div className="mc-actions">
                <button type="button" className="cs-btn" onClick={runTest} disabled={!!busy || missing.length > 0}
                  title={missing.length ? `Fill in: ${missing.join(", ")}` : `Run the check on ${agentName}`}>
                  {busy === "test" ? "Testing from the agent..." : "Test"}</button>
                <span className="mc-spacer" />
                <button type="button" className="cs-btn" onClick={onClose} disabled={busy === "save"}>Cancel</button>
                <button type="submit" className="cs-btn cs-btn-primary" disabled={!!busy}>{busy === "save" ? "Saving..." : "Save"}</button>
              </div>
              {existing && (
                <div className="mc-danger">
                  {confirmDelete ? (
                    <span className="mc-confirm" role="group" aria-label="Confirm delete">
                      Delete {existing.name}? The monitor stops on the agent; collected history is kept.
                      <button type="button" className="cs-btn cs-btn-danger" onClick={remove} disabled={!!busy}>
                        {busy === "delete" ? "Deleting..." : "Delete"}</button>
                      <button type="button" className="cs-btn" onClick={() => setConfirmDelete(false)} disabled={!!busy}>Keep</button>
                    </span>
                  ) : (
                    <button type="button" className="cs-btn cs-btn-danger" onClick={() => setConfirmDelete(true)} disabled={!!busy}>
                      Delete credential</button>
                  )}
                </div>
              )}
            </>
          )}
        </form>
      )}
    </Drawer>
  );
}
