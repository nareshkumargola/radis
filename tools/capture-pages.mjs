#!/usr/bin/env node
/**
 * capture-pages.mjs — screenshot every console page of a RUNNING RADIS, in light mode,
 * and assemble them into one PDF.
 *
 * Why a script (not done in CI): the pages are behind login and render live data from the
 * backend, database, MQTT and agents. Only a running instance with your data shows the real
 * screens, so this runs against your deployment.
 *
 * Prereqs (once):
 *   cd frontend && npm i -D playwright && npx playwright install chromium
 *   # or anywhere with network to your RADIS:  npm i -D playwright && npx playwright install chromium
 *
 * Run:
 *   node tools/capture-pages.mjs --url https://radis.example.com --email you@co.com --password 'secret'
 *
 * Options:
 *   --url URL            base URL of your RADIS console (required), e.g. https://radis.example.com or http://IP:8000
 *   --email / --password credentials of a user that can see the modules you want documented
 *   --out DIR            output folder (default: ./radis-pages)
 *   --theme light|dark|zg   theme to force (default: light)
 *   --otp 123456         a current 2FA code, if the account has 2FA (optional)
 *   --full               full-page screenshots (default). --no-full captures just the viewport
 *   --width 1512         viewport width (default 1512)
 *   --wait 1200          extra settle time per page in ms (default 1200)
 *   --only a,b,c         capture only these route keys (comma-separated; see ROUTES below)
 *   --token COOKIE       skip UI login and use this JWT directly as the `token` cookie
 *
 * Output:
 *   <out>/png/<key>.png  one screenshot per page
 *   <out>/radis-pages-<theme>.pdf   all of them in one document, titled
 */
import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";

// ---- routes to document (the authenticated console; param-only routes are given sensible defaults) ----
// key = file name + caption; path = route under the app. Edit freely.
const ROUTES = [
  ["dashboard",        "/app/dashboard",        "Dashboard"],
  ["agents",           "/app/agents",           "Agents"],
  ["endpoints",        "/app/endpoints",        "Endpoints (EPP)"],
  ["xdr",              "/app/xdr",              "XDR"],
  ["xdr-protection",   "/app/xdr/protection",   "XDR · Endpoint protection"],
  ["xdr-hunt",         "/app/xdr/hunt",         "XDR · Threat hunting"],
  ["soc",              "/app/soc",              "SOC"],
  ["events",           "/app/events",           "Events (EDR)"],
  ["alerts",           "/app/alerts",           "Alerts"],
  ["syslog",           "/app/syslog",           "Syslog"],
  ["network",          "/app/network",          "Network"],
  ["waf",              "/app/waf",              "WAF"],
  ["email",            "/app/email",            "Email security"],
  ["awareness-phishing","/app/awareness/phishing","Security awareness · Phishing"],
  ["flows",            "/app/flows",            "Flows"],
  ["apm",              "/app/apm",              "APM"],
  ["db-health",        "/app/db-health",        "Database health"],
  ["db-trends",        "/app/db-trends",        "Database trends"],
  ["db-replication",   "/app/db-replication",   "Database replication"],
  ["vapt",             "/app/vapt",             "VAPT"],
  ["vulnerabilities",  "/app/vulnerabilities",  "Vulnerabilities"],
  ["threat",           "/app/threat",           "Threat intelligence"],
  ["cloud",            "/app/cloud",            "Cloud"],
  ["cloud-monitoring", "/app/cloud-monitoring", "Cloud monitoring"],
  ["kubernetes",       "/app/kubernetes",       "Kubernetes"],
  ["containers",       "/app/containers",       "Containers"],
  ["vpn",              "/app/vpn",              "VPN"],
  ["dashboards",       "/app/dashboards",       "Grafana dashboards"],
  ["integrations",     "/app/integrations",     "Integrations"],
  ["installation",     "/app/installation",     "Installation"],
  ["agent-updates",    "/app/agent-updates",    "Agent updates"],
  ["backups",          "/app/backups",          "Backups"],
  ["database",         "/app/database",         "Database (admin)"],
  ["retention",        "/app/retention",        "Data retention"],
  ["identity",         "/app/identity",         "Identity"],
  ["groups",           "/app/groups",           "Groups"],
  ["policies",         "/app/policies",         "Policies"],
  ["access",           "/app/access",           "Access control"],
  ["accounts",         "/app/accounts",         "Customer accounts"],
  ["activity-logs",    "/app/activity-logs",    "Activity logs"],
  ["compliance",       "/app/compliance",       "Compliance"],
  ["reports-soc2",     "/app/reports/soc2",     "Reports · SOC 2"],
  ["reports-capacity", "/app/reports/capacity", "Reports · Capacity"],
  ["reports-agent-info","/app/reports/agent-info","Reports · Agent info"],
  ["messages",         "/app/messages",         "Messages"],
  ["settings",         "/app/settings",         "Settings"],
  ["design-system",    "/app/design-system",    "Design system"],
];

// ---- tiny arg parser ----
const args = process.argv.slice(2);
const opt = (name, def = undefined) => {
  const i = args.indexOf(`--${name}`);
  if (i === -1) return def;
  const v = args[i + 1];
  return v && !v.startsWith("--") ? v : true;
};
const flag = (name) => args.includes(`--${name}`);

const BASE = (opt("url") || "").replace(/\/+$/, "");
if (!BASE) { console.error("ERROR: --url https://your-radis is required"); process.exit(2); }
const EMAIL = opt("email");
const PASSWORD = opt("password");
const TOKEN = opt("token");
const THEME = opt("theme", "light");
const OUT = path.resolve(opt("out", "./radis-pages"));
const PNG = path.join(OUT, "png");
const FULL = !flag("no-full");
const WIDTH = parseInt(opt("width", "1512"), 10);
const WAIT = parseInt(opt("wait", "1200"), 10);
const ONLY = opt("only") ? String(opt("only")).split(",").map((s) => s.trim()) : null;
const OTP = opt("otp");

fs.mkdirSync(PNG, { recursive: true });
const routes = ONLY ? ROUTES.filter(([k]) => ONLY.includes(k)) : ROUTES;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({
    viewport: { width: WIDTH, height: 982 },
    deviceScaleFactor: 2,
    ignoreHTTPSErrors: true,
  });

  // Force the theme for every page before any app code runs.
  await ctx.addInitScript((theme) => {
    try { localStorage.setItem("phi-theme", theme); } catch {}
    try { document.documentElement.setAttribute("data-theme", theme); } catch {}
  }, THEME);

  const page = await ctx.newPage();

  // ---- authenticate ----
  if (TOKEN) {
    const host = new URL(BASE).hostname;
    await ctx.addCookies([{ name: "token", value: TOKEN, domain: host, path: "/" }]);
    console.log("• using provided token cookie");
  } else {
    if (!EMAIL || !PASSWORD) { console.error("ERROR: --email and --password (or --token) are required"); process.exit(2); }
    console.log("• logging in as", EMAIL);
    await page.goto(`${BASE}/app/login`, { waitUntil: "networkidle" });
    await page.getByLabel(/email/i).first().fill(EMAIL);
    await page.getByLabel(/password/i).first().fill(PASSWORD);
    await Promise.all([
      page.waitForLoadState("networkidle").catch(() => {}),
      page.getByRole("button", { name: /sign in|log ?in|continue/i }).first().click(),
    ]);
    await sleep(1500);
    if (OTP && /otp|2fa|verify/i.test(page.url())) {
      const boxes = page.locator('input[inputmode="numeric"], input[autocomplete="one-time-code"], input[type="tel"]');
      if (await boxes.count()) {
        const digits = String(OTP).split("");
        if (await boxes.count() >= digits.length) for (let i = 0; i < digits.length; i++) await boxes.nth(i).fill(digits[i]);
        else await boxes.first().fill(String(OTP));
        await page.getByRole("button", { name: /verify|continue|submit/i }).first().click().catch(() => {});
        await sleep(1500);
      }
    }
    if (/\/app\/login/.test(page.url())) {
      console.error("! still on the login page — check credentials / 2FA (pass --otp) and try again.");
      await browser.close(); process.exit(1);
    }
  }

  // ---- capture every route ----
  const shots = [];
  for (const [key, route, title] of routes) {
    const url = `${BASE}${route}`;
    try {
      await page.goto(url, { waitUntil: "networkidle", timeout: 45000 });
    } catch { /* networkidle can time out on pages that poll; carry on and screenshot what rendered */ }
    await sleep(WAIT);
    if (/\/app\/login/.test(page.url())) { console.log(`  ✗ ${key}: redirected to login (no access?) — skipped`); continue; }
    const file = path.join(PNG, `${key}.png`);
    await page.screenshot({ path: file, fullPage: FULL });
    shots.push({ key, title, route, file });
    console.log(`  ✓ ${key.padEnd(20)} ${route}`);
  }

  // ---- assemble a single PDF from the PNGs ----
  if (shots.length) {
    const gallery = await ctx.newPage();
    const cards = shots.map((s) => {
      const data = fs.readFileSync(s.file).toString("base64");
      return `<figure><figcaption><b>${s.title}</b> <span>${s.route}</span></figcaption>
        <img src="data:image/png;base64,${data}"/></figure>`;
    }).join("\n");
    const html = `<!doctype html><meta charset="utf-8"><style>
      @page { margin: 14mm; }
      body { font: 13px/1.4 -apple-system, Segoe UI, Roboto, sans-serif; color: #111; }
      h1 { font-size: 20px; margin: 0 0 4px; }
      .sub { color: #666; margin: 0 0 18px; }
      figure { margin: 0 0 20px; break-inside: avoid; page-break-inside: avoid; }
      figcaption { margin: 0 0 6px; font-size: 13px; } figcaption span { color: #888; margin-left: 8px; }
      img { width: 100%; border: 1px solid #ddd; border-radius: 6px; display: block; }
    </style>
    <h1>RADIS — console pages (${THEME} mode)</h1>
    <p class="sub">${shots.length} pages · ${BASE} · ${new Date().toISOString().slice(0,10)}</p>
    ${cards}`;
    await gallery.setContent(html, { waitUntil: "networkidle" });
    const pdf = path.join(OUT, `radis-pages-${THEME}.pdf`);
    await gallery.pdf({ path: pdf, format: "A4", printBackground: true });
    console.log(`\nDone. ${shots.length} pages → ${pdf}`);
    console.log(`Individual PNGs in ${PNG}`);
  } else {
    console.error("\nNo pages captured.");
  }
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
