import React from "react";
import { Link } from "react-router-dom";
import { LuCheck } from "react-icons/lu";

import ThemeToggle from "../../theme/ThemeToggle";
import BrandLogo from "../BrandLogo/BrandLogo";
import "./AuthShell.css";

/* v9.25.1 - the frame of every page a person sees before they are signed in: sign in, forgot password and the
   trial pages. Left: what RADIS is and what happens next on this page's journey. Right: the form.

     <AuthShell side="signin" nav={<Link to="/app/trial">Start a trial</Link>}> ...form... </AuthShell>

   side: "signin" | "trial" | "reset";  journey: index of the current step for side="trial" (0-4);  days: trial length. */

const TRIAL_STEPS = ["Your details", "Verify your email", "Choose a password", "Payment details and agreement", "Your RADIS is created"];

const SIDES = {
  signin: {
    kicker: "SIEM · EDR · XDR",
    title: "One console for your security operations.",
    points: ["Events, alerts and incidents from every agent in one place", "Endpoint, network, mail and application security together",
      "Every action is recorded in the audit log"],
  },
  reset: {
    kicker: "Account recovery",
    title: "Back into your account in three steps.",
    points: ["We check that the email address has an account", "A 6-digit code goes to that address - valid for 15 minutes, once",
      "You choose a new password and sign in"],
  },
};

export function AuthAlert({ kind = "err", children, ...rest }) {
  if (!children) return null;
  return <div className={`auth-alert auth-alert-${kind}`} role={kind === "err" ? "alert" : "status"} {...rest}>{children}</div>;
}

export default function AuthShell({ side = "signin", journey = 0, days = 30, nav = null, wide = false, children }) {
  const s = SIDES[side];
  return (
    <div className="auth-page">
      <aside className="auth-side" aria-label="About RADIS">
        <div className="auth-brandrow">
          <Link className="auth-mark" to="/app/login" aria-label="RADIS home"><BrandLogo size={42} onDark /></Link>
          <span className="auth-allatone" aria-label="Allatone"><img src="/allatone-logo.png" alt="Allatone" /></span>
        </div>
        {side === "trial" ? (
          <div className="auth-pitch">
            <p className="auth-kicker">{days}-day trial</p>
            <h2 className="auth-claim">A RADIS of your own, with its own database.</h2>
            <ol className="auth-journey">
              {TRIAL_STEPS.map((t, i) => (
                <li key={t} className={i < journey ? "done" : i === journey ? "now" : ""} aria-current={i === journey ? "step" : undefined}>
                  <span className="auth-dot" aria-hidden="true">{i < journey ? <LuCheck size={14} /> : i + 1}</span>{t}</li>))}
            </ol>
            <p className="auth-small">Nothing is charged during the trial. You are the super admin of your RADIS and add your own users and agents.</p>
          </div>
        ) : (
          <div className="auth-pitch">
            <p className="auth-kicker">{s.kicker}</p>
            <h2 className="auth-claim">{s.title}</h2>
            <ul className="auth-points">{s.points.map((t) => <li key={t}><LuCheck size={16} aria-hidden="true" /><span>{t}</span></li>)}</ul>
          </div>
        )}
        <div className="auth-rings" aria-hidden="true"><i /><i /><i /><i /></div>
      </aside>
      <div className="auth-main">
        <div className="auth-top">
          <span className="auth-top-brand">
            <Link className="auth-mark-small" to="/app/login" aria-label="RADIS home"><BrandLogo size={34} /></Link>
            <span className="auth-allatone sm" aria-label="Allatone"><img src="/allatone-logo.png" alt="Allatone" /></span>
          </span>
          <div className="auth-nav">{nav}<ThemeToggle /></div>
        </div>
        <main className={`auth-body${wide ? " wide" : ""}`}>{children}</main>
      </div>
    </div>);
}
