import TrialBanner from "../Saas/TrialBanner";   // v9.17.0: a customer's trial in SaaS mode (nothing on-premises)
import React, { useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import Header from "../DashboardHeader/dashboard-Header";
import Sidebar from "../Sidebar/Sidebar";
import BackButton from "./PageHeader/BackButton";
import { isMenuPage } from "../Sidebar/navConfig";
import SmartDock from "./SmartDock/SmartDock";
import "./Layout.css";

/**
 * A page that is not itself a menu entry — a drill-down (DB trends, DB
 * health), a component or report page, the agent installer — was reached
 * from somewhere, and gets a Back control above it. Menu pages do not: the
 * sidebar is their way out.
 */
export function needsBackBar(pathname, search) {
  return !isMenuPage(pathname, search);
}

const Layout = ({ children }) => {
  const { pathname, search } = useLocation();
  const showBack = needsBackBar(pathname, search);

  /**
   * On a wide screen the sidebar is a column of the page, so it starts open;
   * below the 987px breakpoint it is a drawer, so it starts closed. It used
   * to start closed everywhere, which left the navigation invisible until
   * someone went looking for it.
   */
  const [sidebarOpen, setSidebarOpen] = useState(
    () => typeof window === "undefined" || window.innerWidth > 987
  );

  // Crossing the breakpoint changes what the sidebar *is*, so it follows.
  useEffect(() => {
    if (!window.matchMedia) return undefined;

    const wide = window.matchMedia("(min-width: 988px)");
    const onChange = (event) => setSidebarOpen(event.matches);

    if (wide.addEventListener) wide.addEventListener("change", onChange);
    else wide.addListener(onChange);

    return () => {
      if (wide.removeEventListener) wide.removeEventListener("change", onChange);
      else wide.removeListener(onChange);
    };
  }, []);

  const toggleSidebar = () => {
    setSidebarOpen((prev) => !prev);
  };

  const closeSidebar = () => {
    setSidebarOpen(false);
  };

  return (
  <div
    className={`layout ${
      sidebarOpen ? "sidebar-open" : "sidebar-closed"
    }`}
  >
    {/* The first stop for a keyboard: straight past the chrome. */}
    <a className="phi-skip" href="#main-content">
      Skip to content
    </a>

    <Header
      onMenuToggle={toggleSidebar}
      sidebarOpen={sidebarOpen}
    />

    <Sidebar
      isOpen={sidebarOpen}
      onClose={closeSidebar}
    />

    <main className="layout-main" id="main-content" tabIndex={-1}>
      <div className="layout-content">
        {showBack && (
          <div className="layout-backbar">
            <BackButton />
          </div>
        )}
        <TrialBanner />
        {children}
      </div>
    </main>

    <SmartDock />
  </div>
);
};

export default Layout;
