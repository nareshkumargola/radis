/* v9.3 Monitor credentials per technology: every technology's own form (from the server's catalog fixture,
   kept in sync by pytest), show_if switching, grants with the typed user, Test result rendering, Save /
   Cancel, edit keeps secrets, delete asks in the page. */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

import api from "../api/api";
import catalog from "./__fixtures__/technologies.json";
import { grantsText, initialValues, isVisible, missingRequired, techForEngine, toPayload } from "./credForm";
import MonitorCredentialDrawer, { _resetCatalog } from "./MonitorCredentialDrawer";

jest.mock("../api/api", () => ({ __esModule: true, default: { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() } }));
jest.mock("../utils/clipboard", () => ({ copyText: jest.fn(() => Promise.resolve(true)) }));

const TECHS = catalog.technologies;
const byKey = (k) => TECHS.find((t) => t.key === k);

beforeEach(() => {
  _resetCatalog();
  api.get.mockImplementation((url) => {
    if (url === "/monitor-credentials/technologies") return Promise.resolve({ data: { data: catalog } });
    return Promise.reject({ response: { data: { detail: `not mocked ${url}` } } });
  });
});

function open(props = {}) {
  const onSaved = jest.fn();
  const onClose = jest.fn();
  render(<MonitorCredentialDrawer agentName="db-host-01" engine="" onClose={onClose} onSaved={onSaved} {...props} />);
  return { onSaved, onClose };
}

describe("credForm helpers", () => {
  test("engine names map to technologies", () => {
    expect(techForEngine(TECHS, "httpd")).toBe("apache");
    expect(techForEngine(TECHS, "jboss")).toBe("wildfly");
    expect(techForEngine(TECHS, "postgres")).toBe("postgresql");
    expect(techForEngine(TECHS, "sqlserver")).toBe("sqlserver");
  });

  test("show_if follows the current value or the default", () => {
    const o = byKey("oracle");
    const sid = o.fields.find((f) => f.key === "sid");
    const svc = o.fields.find((f) => f.key === "oracle_service_name");
    expect(isVisible(svc, {}, o.fields)).toBe(true);
    expect(isVisible(sid, {}, o.fields)).toBe(false);
    expect(isVisible(sid, { connect_by: "sid" }, o.fields)).toBe(true);
  });

  test("required fields, payload of visible fields only, typed values", () => {
    const pg = byKey("postgresql");
    const v = initialValues(pg);
    expect(missingRequired(pg, v)).toEqual(["User"]);
    expect(missingRequired(pg, { ...v, user_name: "mon" })).toEqual([]);
    const p = toPayload(pg, { ...v, user_name: " mon ", port: "5433", sslrootcert: "/x" });
    expect(p).toMatchObject({ host: "127.0.0.1", port: 5433, user_name: "mon", sslmode: "prefer" });
    expect(p).not.toHaveProperty("sslrootcert");            // only for verify-ca / verify-full
    const wls = byKey("weblogic");
    expect(missingRequired(wls, { ...initialValues(wls), user_name: "m" })).toEqual(["Password"]);
    expect(missingRequired(wls, { ...initialValues(wls), user_name: "m" }, { password: true })).toEqual([]);  // stored = keep
  });

  test("grants carry the typed user and database", () => {
    const t = grantsText(byKey("postgresql").grants, { user_name: "hrms_mon", dbname: "hrms" });
    expect(t).toContain("GRANT pg_monitor TO hrms_mon;");
    expect(t).toContain("GRANT CONNECT ON DATABASE hrms TO hrms_mon;");
    expect(grantsText(byKey("oracle").grants, {})).toContain("GRANT SELECT_CATALOG_ROLE TO guardlynx_mon;");
  });
});

describe("every technology has its own form", () => {
  test.each(TECHS.map((t) => [t.key, t]))("%s", async (key, tech) => {
    open();
    fireEvent.click(await screen.findByRole("radio", { name: tech.label }));
    const form = await screen.findByTestId(`mc-form-${key}`);
    const visible = tech.fields.filter((f) => isVisible(f, {}, tech.fields));
    const labelRe = (f) => (f.type === "checkbox" ? new RegExp(f.label) : new RegExp(`^${f.label.replace(/[()/\\]/g, ".")}`));
    const found = visible.filter((f) => within(form).queryByLabelText(labelRe(f)));
    expect(found.map((f) => f.key)).toEqual(visible.map((f) => f.key));
    expect(screen.getByText(tech.help)).toBeInTheDocument();
    expect(!!screen.queryByText(tech.monitor_note || "\u0000none")).toBe(!tech.inspector);
    const grants = screen.queryByRole("region", { name: "Minimum grants" });
    expect(grants ? grants.textContent.includes(tech.grants.title) : tech.grants === null).toBe(true);
  });

  test("the database forms differ: Oracle asks for a service name or SID, PostgreSQL for sslmode", async () => {
    open({ engine: "oracle" });
    const form = await screen.findByTestId("mc-form-oracle");
    expect(within(form).getByLabelText(/^Service name/)).toBeInTheDocument();
    expect(within(form).queryByLabelText(/^SID/)).not.toBeInTheDocument();
    expect(within(form).getByLabelText(/^Connect as/)).toHaveValue("normal");
    fireEvent.change(within(form).getByLabelText(/^Connect by/), { target: { value: "sid" } });
    expect(within(form).getByLabelText(/^SID/)).toBeInTheDocument();
    expect(within(form).queryByLabelText(/^Service name/)).not.toBeInTheDocument();
    expect(within(form).queryByLabelText(/^sslmode/)).not.toBeInTheDocument();
  });

  test("MongoDB: a URI replaces host and port", async () => {
    open({ engine: "mongodb" });
    const form = await screen.findByTestId("mc-form-mongodb");
    expect(within(form).getByLabelText(/^Host/)).toBeInTheDocument();
    fireEvent.change(within(form).getByLabelText(/^Connect with/), { target: { value: "uri" } });
    expect(within(form).getByLabelText(/^Connection URI/)).toHaveAttribute("type", "password");
    expect(within(form).queryByLabelText(/^Host/)).not.toBeInTheDocument();
  });
});

describe("Test", () => {
  test("runs on the agent and shows version, latency and missing privileges before Save", async () => {
    api.post.mockResolvedValue({ data: { data: { success: true, connected: true, server_version: "PostgreSQL 16.4",
      latency_ms: 14, missing_privileges: ["pg_monitor (GRANT pg_monitor TO mon;)"],
      checks: [{ name: "login", ok: true, detail: "mon on erp" }, { name: "pg_monitor", ok: false, detail: "not a member" }],
      tested_at: "2026-11-06T10:00:00Z", tested_by: "admin@example.com" } } });
    open({ engine: "postgresql" });
    await screen.findByTestId("mc-form-postgresql");
    expect(screen.getByRole("button", { name: "Test" })).toBeDisabled();       // User still empty
    fireEvent.change(screen.getByLabelText(/^User/), { target: { value: "mon" } });
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Test" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/monitor-credentials/test", expect.objectContaining({
      agent_name: "db-host-01", technology: "postgresql", credential_id: null,
      values: expect.objectContaining({ user_name: "mon", password: "pw", port: 5432 }) }), expect.anything()));
    const r = await screen.findByTestId("cred-test-result");
    expect(r).toHaveTextContent("Connected - privileges missing");
    expect(r).toHaveTextContent("PostgreSQL 16.4");
    expect(r).toHaveTextContent("14 ms");
    expect(r).toHaveTextContent("GRANT pg_monitor TO mon;");
    expect(r).toHaveTextContent("not a member");
    expect(api.put).not.toHaveBeenCalled();
  });

  test("a failed test shows the exact error and the hint", async () => {
    api.post.mockResolvedValue({ data: { data: { success: true, connected: false, latency_ms: 30,
      error: "ORA-12514: TNS:listener does not currently know of service requested",
      hint: "The listener does not know this service name - check `lsnrctl status` on the database host." } } });
    open({ engine: "oracle" });
    await screen.findByTestId("mc-form-oracle");
    fireEvent.change(screen.getByLabelText(/^Service name/), { target: { value: "ORCLPDB1" } });
    fireEvent.change(screen.getByLabelText(/^User/), { target: { value: "mon" } });
    fireEvent.click(screen.getByRole("button", { name: "Test" }));
    const r = await screen.findByTestId("cred-test-result");
    expect(r).toHaveTextContent("Could not connect");
    expect(r).toHaveTextContent("ORA-12514");
    expect(r).toHaveTextContent("lsnrctl status");
  });

  test("an offline agent is reported", async () => {
    api.post.mockRejectedValue({ response: { status: 504, data: { detail: "db-host-01 did not answer within 25 s (offline?)" } } });
    open({ engine: "redis" });
    await screen.findByTestId("mc-form-redis");
    fireEvent.click(screen.getByRole("button", { name: "Test" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("did not answer");
  });
});

describe("Save / Cancel / edit / delete", () => {
  test("Cancel closes without saving", async () => {
    const { onClose } = open({ engine: "nginx" });
    await screen.findByTestId("mc-form-nginx");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalled();
    expect(api.post).not.toHaveBeenCalled();
  });

  test("Save posts the technology's values and reports whether the monitor started", async () => {
    api.post.mockResolvedValue({ data: { data: { credential: { name: "tomcat-tc1" }, monitor: { started: false,
      reason: "No live Tomcat inspector in the agent yet" } } } });
    const { onSaved } = open({ engine: "tomcat" });
    await screen.findByTestId("mc-form-tomcat");
    fireEvent.change(screen.getByLabelText(/^User/), { target: { value: "mon" } });
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.post).toHaveBeenCalledWith("/monitor-credentials", expect.objectContaining({
      technology: "tomcat", is_active: true,
      values: expect.objectContaining({ status_url: "http://127.0.0.1:8080/manager/status?XML=true", user_name: "mon" }) }),
    expect.anything()));
    expect(onSaved).toHaveBeenCalledWith(expect.stringContaining("No live Tomcat inspector"), "tomcat-tc1");
  });

  test("editing loads the stored values, blank password keeps it, and Delete asks first", async () => {
    api.get.mockImplementation((url) => {
      if (url === "/monitor-credentials/technologies") return Promise.resolve({ data: { data: catalog } });
      return Promise.resolve({ data: { data: { items: [{ id: 11, name: "ora-prod", technology: "oracle", engine: "oracle",
        is_active: true, values: { host: "ora1", port: 1522, connect_by: "sid", sid: "PROD", user_name: "MON", mode: "sysdba", name: "ora-prod" },
        secrets_set: { password: true, wallet_password: false },
        last_test: { connected: true, server_version: "Oracle Database 19.21.0.0.0", latency_ms: 40, missing_privileges: [], checks: [] } }] } } });
    });
    api.put.mockResolvedValue({ data: { data: { credential: { name: "ora-prod" }, monitor: { started: true } } } });
    api.delete.mockResolvedValue({ data: { data: { id: 11 } } });
    const { onSaved } = open({ engine: "oracle", serviceName: "ora-prod" });
    expect(await screen.findByText("Edit ora-prod")).toBeInTheDocument();
    const form = await screen.findByTestId("mc-form-oracle");
    expect(within(form).getByLabelText(/^SID/)).toHaveValue("PROD");
    expect(within(form).getByLabelText(/^Connect as/)).toHaveValue("sysdba");
    expect(within(form).getByPlaceholderText("Stored - leave blank to keep")).toHaveValue("");
    expect(screen.getByTestId("cred-test-result")).toHaveTextContent("Oracle Database 19.21");   // last test kept
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.put).toHaveBeenCalledWith("/monitor-credentials/11", expect.objectContaining({
      technology: "oracle", values: expect.objectContaining({ sid: "PROD", password: "" }) }), expect.anything()));
    expect(onSaved).toHaveBeenCalledWith("ora-prod saved - monitor started on the agent.", "ora-prod");

    await waitFor(() => expect(screen.getByRole("button", { name: "Delete credential" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Delete credential" }));
    expect(api.delete).not.toHaveBeenCalled();
    fireEvent.click(within(screen.getByRole("group", { name: "Confirm delete" })).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(api.delete).toHaveBeenCalledWith("/monitor-credentials/11", expect.anything()));
  });
});
