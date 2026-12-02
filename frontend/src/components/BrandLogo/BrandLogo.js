import React from "react";
import "./BrandLogo.css";

/* v9.38.6 — the RADIS / Allatone brand lockup: a radar-shield mark + the RADIS wordmark with "by Allatone
   Solutions" underneath. Used on the sign-in / trial / forgot pages and anywhere the brand is shown.
   Drop-in replacement for the old text "RADIS" mark. Swap the SVG below for the official logo any time. */

export function BrandMark({ size = 40, className = "" }) {
  const id = React.useId();
  return (
    <svg className={`brand-mark ${className}`} width={size} height={size} viewBox="0 0 48 48"
         role="img" aria-label="RADIS" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <linearGradient id={`${id}-g`} x1="4" y1="2" x2="44" y2="46" gradientUnits="userSpaceOnUse">
          <stop stopColor="#6366f1" /><stop offset="0.55" stopColor="#4f46e5" /><stop offset="1" stopColor="#0ea5e9" />
        </linearGradient>
      </defs>
      {/* shield badge */}
      <path d="M24 3.2 41 9.1v11.1c0 10.4-6.8 19.6-17 24.6C13.8 39.8 7 30.6 7 20.2V9.1L24 3.2Z" fill={`url(#${id}-g)`} />
      {/* radar rings + sweep + blip */}
      <g stroke="#ffffff" strokeOpacity="0.9" strokeWidth="1.7" strokeLinecap="round">
        <path d="M24 33a9 9 0 1 0-9-9" fill="none" />
        <path d="M24 28.5a4.5 4.5 0 1 0-4.5-4.5" fill="none" strokeOpacity="0.75" />
        <path d="M24 24 32 16" strokeOpacity="0.95" />
      </g>
      <circle cx="32" cy="16" r="2.3" fill="#ffffff" />
    </svg>
  );
}

export default function BrandLogo({ size = 40, subtitle = true, className = "", onDark = false }) {
  return (
    <span className={`brand-logo${onDark ? " on-dark" : ""} ${className}`}>
      <BrandMark size={size} />
      <span className="brand-text">
        <span className="brand-name">RADIS</span>
        {subtitle && <span className="brand-sub">by Allatone Solutions</span>}
      </span>
    </span>
  );
}
