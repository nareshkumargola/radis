import React, { useCallback, useEffect, useState } from "react";
import { LuMoon, LuSun, LuShield } from "react-icons/lu";

import { applyTheme, readStoredTheme, resolveTheme, systemTheme, THEME_LABELS } from "./theme";
import "./ThemeToggle.css";

/**
 * Light / dark, in one button.
 *
 * It shows what a press will *do* — a moon while the page is light, a sun while
 * it is dark — and says so out loud for anyone who cannot see the icon.
 *
 * Until someone presses it the app follows the operating system, and keeps
 * following it: the listener below is what makes a machine that switches to
 * dark at sunset switch the app too.
 */
export default function ThemeToggle({ className = "" }) {
  const [theme, setTheme] = useState(resolveTheme);

  useEffect(() => {
    if (!window.matchMedia) return undefined;

    const query = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => {
      if (!readStoredTheme()) setTheme(systemTheme());
    };

    // Safari below 14 only has the deprecated form.
    if (query.addEventListener) query.addEventListener("change", onChange);
    else query.addListener(onChange);

    return () => {
      if (query.removeEventListener) query.removeEventListener("change", onChange);
      else query.removeListener(onChange);
    };
  }, []);

  // light -> dark -> zero gravity -> light
  const next = theme === "light" ? "dark" : theme === "dark" ? "zg" : "light";
  const toggle = useCallback(() => {
    setTheme(applyTheme(next));
  }, [next]);

  const label = `Switch to ${THEME_LABELS[next]} theme`;
  const Icon = next === "dark" ? LuMoon : next === "zg" ? LuShield : LuSun;

  return (
    <button
      type="button"
      className={`phi-btn phi-btn--secondary phi-btn--icon phi-btn--sm phi-theme-toggle ${className}`.trim()}
      onClick={toggle}
      aria-label={label}
      title={label}
    >
      <Icon aria-hidden="true" />
    </button>
  );
}
