/**
 * useCan(module) — what the signed-in user may do on one console module (v9.3).
 *
 * Module ids are the sidebar ids (Sidebar/navConfig.js NAV_ITEMS keys) plus the
 * api-only "response". The level comes from GET /me `effective_permissions`
 * (the role's matrix after organization / agent-scope limits), so a module
 * the server would refuse shows as "none" here too.
 *
 *   const { read, write, level, loading } = useCan("waf");
 *   <button disabled={!write} title={write ? undefined : READ_ONLY_TIP}>Save</button>
 *
 * While /me is loading `loading` is true and both flags are false. Against a
 * server older than 9.3 (no permissions in /me) everything is allowed — the
 * old role checks on each page still apply.
 */
import useMe from "./useMe";

export const READ_ONLY_TIP = "read-only access";

/** Pages that are open to everyone (own profile & preferences; the design reference). */
export const ALWAYS_OPEN = new Set(["settings", "design-system"]);

/** Pages whose only changes are the user's own (widget layouts, personal dashboards): never greyed out. */
export const SELF_SERVICE = new Set(["overview", "desktop", "grafana", "settings", "design-system"]);

/** Pages added after a role matrix was saved fall back to the module they belong to, so a server that does not
 *  know the id yet (or a custom role saved before it existed) does not lock everyone out of the page. */
export const FALLBACK = { "xdr-desktops": "xdr-map", backups: "settings", vapt: "compliance" };
FALLBACK.database = "settings";   // v9.5.3: a server before 9.5.3 has no Database module
FALLBACK.retention = "settings";   // v9.38.x: Data retention is gated by the Settings module
FALLBACK.containers = "xdr-desktops";   // v9.4: a role saved before Containers existed gets its Desktops level
FALLBACK["customer-accounts"] = "users";   // v9.17.0 SaaS operator page: the server lets super admins only
FALLBACK["xdr-protect"] = "response";   // v9.20.0 endpoint protection: a role from before it gets its Response level
FALLBACK["xdr-lists"] = "xdr-blocking";   // v9.28.0: traffic lists are part of blocking
FALLBACK["xdr-hunt"] = "events";   // v9.19.0 EDR: threat hunting reads the same telemetry as Events

/** "none" | "read" | "write", or null while /me has not arrived. */
export function levelFor(me, module) {
  if (!module || ALWAYS_OPEN.has(module)) return "write";
  if (!me) return null;
  const eff = me.effective_permissions || me.permissions;
  if (!eff) return "write";
  if (eff[module]) return eff[module];
  if (!(module in eff) && FALLBACK[module] && eff[FALLBACK[module]]) return eff[FALLBACK[module]];
  return "none";
}

export function canRead(me, module) {
  const l = levelFor(me, module);
  return l !== null && l !== "none";
}

export function canWrite(me, module) {
  return levelFor(me, module) === "write";
}

export default function useCan(module) {
  const me = useMe();
  const level = levelFor(me, module);
  return {
    loading: level === null,
    level: level || "none",
    read: level !== null && level !== "none",
    write: level === "write",
  };
}
