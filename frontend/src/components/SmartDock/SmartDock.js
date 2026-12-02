/* v9.38.7 — Hidden smart dock.
 *
 * A desktop-style micro-dock pinned to the bottom-centre of the screen. It stays completely
 * concealed (only a slim glowing handle hints at it) until the cursor hovers the bottom edge,
 * at which point the dock pops up with a magnifying row of quick-navigation icons. Clicking an
 * icon jumps to that section; the current section is highlighted. Keyboard users can tab to the
 * handle and the dock opens on focus. Honours prefers-reduced-motion and works on touch (the
 * handle toggles the dock).
 */
import { useEffect, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { NAV_ITEMS } from "../../Sidebar/navConfig";
import "./SmartDock.css";

// Curated quick-jump destinations (keys resolved against the real nav config so labels/icons/paths stay in sync).
const DOCK_KEYS = ["overview", "dashboard", "soc", "xdr-map", "syslog", "vapt", "events", "settings"];

const DOCK_ITEMS = DOCK_KEYS
  .map((key) => {
    const it = NAV_ITEMS[key];
    if (!it || !it.path) return null;
    return { key, label: it.label, Icon: it.icon, path: it.path, aliases: it.aliases || [] };
  })
  .filter(Boolean);

function isActive(pathname, item) {
  if (pathname === item.path || pathname.startsWith(item.path + "/")) return true;
  return item.aliases.some((a) => pathname === a || pathname.startsWith(a + "/"));
}

export default function SmartDock() {
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const closeTimer = useRef(null);

  // the dock is chrome, not a page: hide it on the pre-login / full-screen desktop surfaces
  const hidden = /^\/app\/(login|register|2fa|forgot-password|trial|desktop)\b/.test(pathname);

  const show = () => { if (closeTimer.current) clearTimeout(closeTimer.current); setOpen(true); };
  const hide = () => { closeTimer.current = setTimeout(() => setOpen(false), 260); };

  useEffect(() => () => { if (closeTimer.current) clearTimeout(closeTimer.current); }, []);
  // close whenever we navigate, so it doesn't linger over the new page
  useEffect(() => { setOpen(false); }, [pathname]);

  if (hidden || DOCK_ITEMS.length === 0) return null;

  const go = (path) => { setOpen(false); navigate(path); };

  return (
    <div
      className={`sdock ${open ? "is-open" : ""}`}
      onMouseEnter={show}
      onMouseLeave={hide}
      onFocusCapture={show}
      onBlurCapture={hide}
      role="navigation"
      aria-label="Quick navigation dock"
    >
      {/* always-present hover target along the bottom edge — invisible, just catches the cursor */}
      <div className="sdock-hot" aria-hidden="true" />

      {/* the slim handle: the only visible hint when the dock is concealed */}
      <button
        type="button"
        className="sdock-handle"
        aria-expanded={open}
        aria-label={open ? "Hide quick navigation" : "Show quick navigation"}
        onClick={() => setOpen((v) => !v)}
      >
        <span className="sdock-handle-bar" />
      </button>

      {/* the dock itself */}
      <div className="sdock-bar" role="menu" aria-hidden={!open}>
        {DOCK_ITEMS.map((item) => {
          const active = isActive(pathname, item);
          const Icon = item.Icon;
          return (
            <button
              key={item.key}
              type="button"
              role="menuitem"
              tabIndex={open ? 0 : -1}
              className={`sdock-item ${active ? "active" : ""}`}
              onClick={() => go(item.path)}
              aria-current={active ? "page" : undefined}
            >
              <span className="sdock-ic">{Icon ? <Icon size={22} strokeWidth={1.9} /> : item.label[0]}</span>
              <span className="sdock-tip">{item.label}</span>
              <span className="sdock-dot" aria-hidden="true" />
            </button>
          );
        })}
      </div>
    </div>
  );
}
