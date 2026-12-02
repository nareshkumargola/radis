#!/usr/bin/env node
/**
 * capture.mjs — screenshot every RADIS console page (light mode) from a RUNNING instance and
 * compile them into one HTML + PDF catalog.
 *
 * Usage:
 *   node tools/screenshots/capture.mjs --base https://radis.example.com --email admin@you.com --password 'secret'
 *   RADIS_TOKEN=... node tools/screenshots/capture.mjs --base http://1.2.3.4:8000        # skip login with a token
 *
 * Flags / env:
 *   --base   (RADIS_BASE)      console URL, e.g. https://radis.example.com      (required)
 *   --email  (RADIS_EMAIL)     login email                                      (unless RADIS_TOKEN)
 *   --password (RADIS_PASSWORD) login password                                  (unless RADIS_TOKEN)
 *   --token  (RADIS_TOKEN)     bearer token to inject instead of logging in
 *   --out    (default tools/screenshots/out)   output folder
 *   --theme  (default light)   phi-theme value to force (light | dark | zg)
 *   --width  (default 1440)    viewport width       --wait (default 2500) ms settle per page
 *   --full   (default on)      full-page screenshots; pass --no-full for viewport-only
 *
 * Requires Playwright (the repo already uses it): `npm i -D playwright && npx playwright install chromium`.
 */
import { routeList, SECTIONS } from "./routes.mjs";
import { mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import path from "node:path";

// Resolve Playwright via CommonJS resolution so it works whether installed locally (npm i -D playwright)
// or available globally — ESM bare-import can miss a global install.
const require = createRequire(import.meta.url);
let chromium;
try { ({ chromium } = require("playwright")); }
catch { ({ chromium } = require("playwright-core")); }

const HERE = path.dirname(fileURLToPath(import.meta.url));

function arg(name, envName, def = undefined) {
  const i = process.argv.indexOf(`--${name}`);
  if (i !== -1 && i + 1 < process.argv.length && !process.argv[i + 1].startsWith("--")) return process.argv[i + 1];
  if (process.argv.includes(`--${name}`)) return true;            // boolean flag
  if (process.argv.includes(`--no-${name}`)) return false;
  if (envName && process.env[envName] != null) return process.env[envName];
  return def;
}

const BASE = String(arg("base", "RADIS_BASE", "") || "").replace(/\/+$/, "");
const EMAIL = arg("email", "RADIS_EMAIL");
const PASSWORD = arg("password", "RADIS_PASSWORD");
const TOKEN = arg("token", "RADIS_TOKEN");
const OUT = path.resolve(arg("out", "RADIS_SHOTS_OUT", path.join(HERE, "out")));
const THEME = arg("theme", "RADIS_THEME", "light");
const WIDTH = parseInt(arg("width", "RADIS_WIDTH", "1440"), 10);
const WAIT = parseInt(arg("wait", "RADIS_WAIT", "2500"), 10);
const FULL = arg("full", "RADIS_FULL", true) !== false;

if (!BASE) { console.error("ERROR: --base <url> is required (your running console URL)."); process.exit(2); }
if (!TOKEN && !(EMAIL && PASSWORD)) { console.error("ERROR: give --email and --password, or RADIS_TOKEN."); process.exit(2); }

// Force light theme on first paint, before the app's own theme script runs, on every navigation.
const forceTheme = ({ theme, token }) => {
  try {
    localStorage.setItem("phi-theme", theme);
    document.documentElement.setAttribute("data-theme", theme);
    if (token) { localStorage.setItem("token", token); }
  } catch (e) { /* storage blocked */ }
};

async function login(page) {
  if (TOKEN) {
    // Seed the token as a cookie too (the API reads it from the cookie), then land on the app.
    await page.context().addCookies([
      { name: "token", value: TOKEN, url: BASE },
      { name: "access_token", value: TOKEN, url: BASE },
    ]);
    return;
  }
  await page.goto(`${BASE}/app/login`, { waitUntil: "domcontentloaded" });
  await page.fill('#cx-email, input[name="email"], input[aria-label="Email"]', EMAIL);
  await page.fill('#cx-pass, input[name="password"], input[aria-label="Password"]', PASSWORD);
  await Promise.all([
    page.waitForURL((u) => !/\/app\/login/.test(u.toString()), { timeout: 30000 }).catch(() => {}),
    page.click('button[type="submit"]'),
  ]);
  await page.waitForTimeout(1500);
  if (/\/app\/login/.test(page.url())) {
    console.warn("WARNING: still on the login page — check credentials, or 2FA may be enabled on this account.");
  }
}

async function main() {
  await mkdir(OUT, { recursive: true });
  const routes = routeList();
  console.log(`Capturing ${routes.length} pages from ${BASE} (theme=${THEME}) → ${OUT}`);

  const browser = await chromium.launch();
  const context = await browser.newContext({
    viewport: { width: WIDTH, height: 900 },
    deviceScaleFactor: 2,
    colorScheme: THEME === "dark" ? "dark" : "light",
    ignoreHTTPSErrors: true,
  });
  await context.addInitScript(forceTheme, { theme: THEME, token: TOKEN || null });

  const page = await context.newPage();
  await login(page);

  const results = [];
  for (const r of routes) {
    const file = `${r.slug}.png`;
    try {
      await page.goto(`${BASE}${r.url}`, { waitUntil: "networkidle", timeout: 45000 });
      await page.waitForTimeout(WAIT);                 // let charts/animations settle
      await page.screenshot({ path: path.join(OUT, file), fullPage: FULL });
      results.push({ ...r, file, ok: true });
      console.log(`  ✓ ${r.name}`);
    } catch (e) {
      results.push({ ...r, file, ok: false, error: String(e.message || e).split("\n")[0] });
      console.warn(`  ✗ ${r.name} — ${String(e.message || e).split("\n")[0]}`);
    }
  }

  await browser.close();
  await buildDoc(results);
  const okCount = results.filter((r) => r.ok).length;
  console.log(`\nDone. ${okCount}/${results.length} pages captured.`);
  console.log(`  HTML: ${path.join(OUT, "index.html")}`);
  console.log(`  PDF:  ${path.join(OUT, "radis-screens.pdf")}`);
}

async function buildDoc(results) {
  const bySection = new Map(SECTIONS.map((s) => [s.section, []]));
  for (const r of results) (bySection.get(r.section) || []).push(r);
  const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

  let body = `<header><h1>RADIS console — page catalog</h1>
    <p>${results.filter((r) => r.ok).length} of ${results.length} pages · theme ${esc(THEME)} · ${esc(BASE)} · ${new Date().toISOString().slice(0, 10)}</p></header>`;
  for (const [section, items] of bySection) {
    if (!items.length) continue;
    body += `<section class="grp"><h2>${esc(section)}</h2>`;
    for (const r of items) {
      body += `<figure class="shot">
        <figcaption><b>${esc(r.name)}</b><span>${esc(r.url)}</span></figcaption>
        ${r.ok ? `<img src="./${r.file}" loading="lazy" alt="${esc(r.name)}">`
               : `<div class="miss">Not captured — ${esc(r.error || "error")}</div>`}
      </figure>`;
    }
    body += `</section>`;
  }

  const html = `<!doctype html><html><head><meta charset="utf-8"><title>RADIS page catalog</title>
<style>
  :root{color-scheme:light}
  body{margin:0;background:#eef1f4;color:#0f172a;font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
  header{padding:28px 32px;background:#fff;border-bottom:1px solid #d9dee5}
  header h1{margin:0 0 4px;font-size:22px} header p{margin:0;color:#5b6675}
  .grp{padding:8px 32px 24px} .grp h2{font-size:15px;letter-spacing:.08em;text-transform:uppercase;color:#64748b;margin:28px 0 12px}
  .shot{margin:0 0 26px;background:#fff;border:1px solid #d9dee5;border-radius:12px;overflow:hidden;break-inside:avoid}
  figcaption{display:flex;justify-content:space-between;gap:12px;align-items:baseline;padding:11px 16px;border-bottom:1px solid #eef1f4}
  figcaption span{color:#94a3b8;font-size:12px;font-family:ui-monospace,monospace}
  .shot img{display:block;width:100%;height:auto}
  .miss{padding:40px 16px;color:#b42318;background:#fef3f2;text-align:center}
  @media print{body{background:#fff}.shot{page-break-inside:avoid}}
</style></head><body>${body}</body></html>`;

  await writeFile(path.join(OUT, "index.html"), html);

  // Render the same HTML to a single PDF.
  try {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    await page.goto("file://" + path.join(OUT, "index.html"), { waitUntil: "networkidle" });
    await page.pdf({ path: path.join(OUT, "radis-screens.pdf"), format: "A4", printBackground: true,
                     margin: { top: "12mm", bottom: "12mm", left: "10mm", right: "10mm" } });
    await browser.close();
  } catch (e) {
    console.warn("PDF step skipped:", String(e.message || e).split("\n")[0]);
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
