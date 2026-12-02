import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { setCookie } from "../api/api";
import {
  errorMessage,
  login as loginRequest,
  readAccessToken,
  readRefreshToken,
  readTempToken,
  readTwoFactorState,
} from "../api/twoFactor";
import { useTwoFactor } from "../TwoFactor/TwoFactorContext";
import { rememberTwoFactorEnabled } from "../TwoFactor/twoFactorPreference";
import { AuthAlert } from "../components/AuthShell/AuthShell";
import PasswordField from "../components/PasswordField/PasswordField";
import ThemeToggle from "../theme/ThemeToggle";
import LoginCaptcha from "./LoginCaptcha";
import { saasInfo } from "../Saas/saasApi";
import "./Login.css";

const TRUST = [
  { icon: <ShieldIcon />, label: "Secure login" },
  { icon: <KeyIcon />, label: "JWT protected" },
  { icon: <FingerIcon />, label: "Role-based access" },
];

/* ── Circuit-board field ───────────────────────────────────────────────────
   A PCB that radiates from the Allatone chip (focal point). Each trace is routed
   PCB-style (0/45/90° bends); a subset carry a bright pulse that flows outward
   from the chip. Generated once, deterministically, so it never re-lays out. */
function buildCircuit() {
  const W = 1440, H = 900, fx = 430, fy = 450;
  let s = 20260117;
  const rnd = () => { s |= 0; s = (s + 0x6d2b79f5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const dirs = [[1, 0], [1, 1], [0, 1], [-1, 1], [-1, 0], [-1, -1], [0, -1], [1, -1]];
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const nodes = [];
  const traces = [];
  const colors = ["g", "c", "b", "c", "g"];

  const N = 52;
  for (let k = 0; k < N; k++) {
    let di = Math.floor((k / N) * 8 + rnd() * 1.4) % 8;
    let [dx, dy] = dirs[di];
    let x = fx + dx * 44 + (dy !== 0 ? (rnd() * 36 - 18) : 0);
    let y = fy + dy * 44 + (dx !== 0 ? (rnd() * 36 - 18) : 0);
    let d = `M${x.toFixed(0)},${y.toFixed(0)}`;
    const segs = 2 + Math.floor(rnd() * 3);
    for (let i = 0; i < segs; i++) {
      const len = 60 + rnd() * 240;
      x = clamp(x + dx * len, 16, W - 16);
      y = clamp(y + dy * len, 16, H - 16);
      d += ` L${x.toFixed(0)},${y.toFixed(0)}`;
      di = (di + pick([-1, 0, 0, 1]) + 8) % 8;
      [dx, dy] = dirs[di];
    }
    nodes.push({ x, y, r: rnd() < 0.35 ? 3.2 : 2.1 });
    const active = rnd() < 0.5;
    traces.push({
      d, active,
      cls: pick(colors),
      dur: (2.2 + rnd() * 2.8).toFixed(2),
      delay: (rnd() * 3.2).toFixed(2),
    });
  }
  const pads = [];
  for (let i = 0; i < 12; i++) pads.push({ x: 60 + rnd() * (W - 140), y: 60 + rnd() * (H - 120), w: 10 + rnd() * 16, h: 5 + rnd() * 7 });
  return { W, H, fx, fy, traces, nodes, pads };
}

const CIRCUIT = buildCircuit();

function CircuitField() {
  const { W, H, traces, nodes, pads } = CIRCUIT;
  return (
    <svg className="cx-circuit" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      <g className="cx-pads">{pads.map((p, i) => <rect key={i} x={p.x} y={p.y} width={p.w} height={p.h} rx="1.5" className="cx-pad" />)}</g>
      <g className="cx-traces">{traces.map((t, i) => <path key={i} className="cx-trace" d={t.d} />)}</g>
      <g className="cx-nodes">{nodes.map((n, i) => <circle key={i} cx={n.x} cy={n.y} r={n.r} className="cx-node" />)}</g>
      <g className="cx-actives">
        {traces.filter((t) => t.active).map((t, i) => (
          <path key={i} className={`cx-pulse ${t.cls}`} d={t.d} pathLength="100"
                style={{ "--dur": `${t.dur}s`, "--delay": `${t.delay}s` }} />
        ))}
      </g>
    </svg>
  );
}

function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [remember, setRemember] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [phase, setPhase] = useState("idle");        // idle | success | error — drives the circuit colour + transition
  const [captcha, setCaptcha] = useState(null);
  const [captchaRequired, setCaptchaRequired] = useState(false);
  const [captchaKey, setCaptchaKey] = useState(0);
  const navigate = useNavigate();
  const location = useLocation();
  const { begin } = useTwoFactor();
  const [saas, setSaas] = useState(null);
  const goTimer = useRef(null);

  useEffect(() => { let on = true; saasInfo().then((d) => { if (on && d && d.mode === "saas") setSaas(d); }); return () => { on = false; }; }, []);
  useEffect(() => { if (location.state && location.state.notice) setNotice(location.state.notice); }, [location.state]);
  useEffect(() => () => { if (goTimer.current) clearTimeout(goTimer.current); }, []);

  const fail = (msg) => { setError(msg); setPhase("error"); setTimeout(() => setPhase((p) => (p === "error" ? "idle" : p)), 1600); };
  const succeedTo = (path, opts) => { setPhase("success"); goTimer.current = setTimeout(() => navigate(path, opts), 850); };
  const pingChip = (e) => { const el = e.currentTarget; el.classList.remove("ping"); void el.offsetWidth; el.classList.add("ping"); };

  const login = async (e) => {
    e.preventDefault();
    setError("");
    if (!email || !password) return fail("Please fill in all fields");
    if (captchaRequired && !captcha) return fail("Complete the CAPTCHA to sign in.");

    setLoading(true);
    setNotice("");
    try {
      const address = email.trim().toLowerCase();
      const response = await loginRequest(address, password, captcha);
      const challengeToken = readTempToken(response);
      const { twoFactorEnabled } = readTwoFactorState(response);

      if (twoFactorEnabled || challengeToken) {
        if (!challengeToken) { fail("Two-step verification could not start. Please try again."); return; }
        begin(challengeToken, address);
        setPhase("success"); goTimer.current = setTimeout(() => navigate("/app/2fa/verify"), 700);
        return;
      }
      const accessToken = readAccessToken(response);
      if (!accessToken) { fail("Sign-in did not complete. Please try again."); return; }

      setCookie("token", accessToken, remember ? 30 : 7);
      const refreshToken = readRefreshToken(response);
      if (refreshToken) setCookie("refresh_token", refreshToken, remember ? 30 : 7);
      localStorage.setItem("auth_email", address);
      rememberTwoFactorEnabled(twoFactorEnabled);
      succeedTo("/app/dashboard", { replace: true });
    } catch (err) {
      if (err?.response?.data?.trial_setup) {
        succeedTo("/app/trial/setup", { state: { email: email.trim().toLowerCase() } });
        return;
      }
      fail(errorMessage(err, "Login failed. Please try again."));
      setCaptchaKey((k) => k + 1);
    } finally {
      setLoading(false);
    }
  };

  const year = new Date().getFullYear();

  return (
    <div className={`cx-page cx-${phase}`}>
      {/* animated circuit-board background (green/blue pulses; red on error) */}
      <div className="cx-bg" aria-hidden="true">
        <div className="cx-hexfield" />
        <CircuitField />
        <div className="cx-vignette" />
      </div>

      <div className="cx-theme"><ThemeToggle /></div>

      {/* left stage: the Allatone chip sits at the heart of the board */}
      <section className="cx-stage">
        <button type="button" className="cx-chip-btn" aria-label="Allatone" onClick={pingChip}>
          <span className="cx-chip-aura" />
          <span className="cx-chip-core"><img src="/allatone-chip.png" alt="Allatone" className="cx-chip-img" /></span>
          <span className="cx-chip-pins" aria-hidden="true">{Array.from({ length: 16 }).map((_, i) => <i key={i} />)}</span>
        </button>
      </section>

      {/* right: light sign-in panel */}
      <section className="cx-card" aria-label="Sign in">
        <div className="cx-card-inner">
          <header className="cx-brandhead">
            <img src="/allatone-chip.png" alt="" className="cx-brandhead-mark" aria-hidden="true" />
            <div className="cx-brandhead-text">
              <span className="cx-brandhead-name">Allatone<i>.</i></span>
              <span className="cx-brandhead-sub">GuardLynx Security</span>
            </div>
          </header>

          <h1 className="cx-welcome">Welcome back</h1>
          <p className="cx-sub">Sign in to your Allatone workspace</p>

          <form className="cx-form" onSubmit={login} noValidate>
            <AuthAlert kind="info">{notice}</AuthAlert>
            <AuthAlert>{error}</AuthAlert>

            <div className="cx-group">
              <label className="cx-label" htmlFor="cx-email">Email address</label>
              <div className="cx-field">
                <MailIcon />
                <input id="cx-email" type="email" name="email" aria-label="Email" placeholder="you@company.com" autoComplete="username" autoFocus
                       value={email} onChange={(e) => setEmail(e.target.value)} disabled={loading || phase === "success"} />
              </div>
            </div>

            <div className="cx-group">
              <label className="cx-label" htmlFor="cx-pass">Password</label>
              <div className="cx-field cx-pwd">
                <LockIcon />
                <PasswordField id="cx-pass" name="password" ariaLabel="Password" placeholder="Enter your password" autoComplete="current-password"
                               value={password} onChange={(e) => setPassword(e.target.value)} disabled={loading || phase === "success"} />
              </div>
            </div>

            <div className="cx-row">
              <label className="cx-remember">
                <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} disabled={loading} />
                <span className="cx-check" aria-hidden="true" />
                <span>Remember me</span>
              </label>
              <Link className="cx-link" to="/app/forgot-password" state={{ email: email.trim() }}>Forgot password?</Link>
            </div>

            <LoginCaptcha reloadKey={captchaKey} onChange={setCaptcha} onRequired={setCaptchaRequired} disabled={loading} />

            <button type="submit" className="cx-btn" disabled={loading || phase === "success"} aria-busy={loading}>
              {loading && <span className="phi-spinner" aria-hidden="true" />}
              <span>{loading ? "Signing in…" : phase === "success" ? "Welcome back" : "Sign in to workspace"}</span>
              {!loading && phase !== "success" && <span className="cx-arrow">→</span>}
            </button>
          </form>

          <div className="cx-divider" />

          <div className="cx-trust">
            {TRUST.map((t) => (
              <div className="cx-trust-item" key={t.label}><span className="cx-trust-ic">{t.icon}</span><span>{t.label}</span></div>
            ))}
          </div>

          <p className="cx-signup">
            New here?{" "}
            {saas ? <Link to="/app/trial">Create an account</Link> : <Link to="/app/register">Create an account</Link>}
          </p>
          <p className="cx-copy">© {year} Allatone. All rights reserved.</p>
        </div>
      </section>

      {/* success transition: white flash + hexagonal grid that tiles away */}
      {phase === "success" && <HexReveal />}
    </div>
  );
}

function HexReveal() {
  const cols = 16, rows = 10;
  const cells = useMemo(() => Array.from({ length: cols * rows }), []);
  return (
    <div className="cx-reveal" aria-hidden="true">
      <div className="cx-flash" />
      <div className="cx-hexwrap" style={{ gridTemplateColumns: `repeat(${cols}, 1fr)` }}>
        {cells.map((_, i) => {
          const r = Math.floor(i / cols), c = i % cols;
          const delay = (r + c) * 15 + Math.random() * 45;
          return <span className="cx-hex" key={i} style={{ animationDelay: `${delay}ms` }} />;
        })}
      </div>
    </div>
  );
}

const MailIcon = () => (<svg className="cx-ic" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5" stroke="currentColor" strokeWidth="1.7"/><path d="m4 7 8 6 8-6" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"/></svg>);
const LockIcon = () => (<svg className="cx-ic" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="5" y="10.5" width="14" height="9.5" rx="2.2" stroke="currentColor" strokeWidth="1.7"/><path d="M8 10.5V8a4 4 0 1 1 8 0v2.5" stroke="currentColor" strokeWidth="1.7"/></svg>);
function ShieldIcon() { return (<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 3 20 6v5c0 5-3.4 8.5-8 10-4.6-1.5-8-5-8-10V6l8-3Z" stroke="currentColor" strokeWidth="1.6"/><path d="m8.5 12 2.4 2.4L15.5 10" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"/></svg>); }
function KeyIcon() { return (<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="4.2" stroke="currentColor" strokeWidth="1.7"/><path d="m11 11 8 8m-3-3 2-2m-4 0 2-2" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"/></svg>); }
function FingerIcon() { return (<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 4a6 6 0 0 1 6 6v3" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"/><path d="M6 10a6 6 0 0 1 9-5.2" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"/><path d="M8.5 11a3.5 3.5 0 0 1 7 0v3.5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"/><path d="M12 11v4.5M6.5 13v2m9 1.5v1.5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"/></svg>); }

export default Login;
