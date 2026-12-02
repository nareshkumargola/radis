# RADIS console — screenshot catalog

Capture **every** console page (all modules + their tabs) from a **running** RADIS instance, in **light mode**,
and compile them into one HTML + PDF catalog. The pages render with your instance's real data (graphs, tables),
so this needs a live, logged-in instance — it can't be produced from the source tree alone.

## Run it

```bash
cd tools/screenshots
npm init -y >/dev/null 2>&1 || true
npm i -D playwright
npx playwright install chromium        # one-time: fetch the browser

# log in with email + password:
node capture.mjs --base https://radis.yourdomain.com --email admin@you.com --password 'your-password'

# …or skip login with a bearer token:
RADIS_TOKEN=eyJ... node capture.mjs --base http://1.2.3.4:8000
```

Output lands in `tools/screenshots/out/`:
- `radis-screens.pdf` — the full catalog (share this)
- `index.html` — the same catalog as a web page
- one `NN-<page>.png` per page

## Options

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `--base` | `RADIS_BASE` | — | console URL (required) |
| `--email` / `--password` | `RADIS_EMAIL` / `RADIS_PASSWORD` | — | login (unless a token is given) |
| `--token` | `RADIS_TOKEN` | — | bearer token; skips the login form |
| `--out` | `RADIS_SHOTS_OUT` | `./out` | output folder |
| `--theme` | `RADIS_THEME` | `light` | `light`, `dark` or `zg` (cyber) |
| `--width` | `RADIS_WIDTH` | `1440` | viewport width (px) |
| `--wait` | `RADIS_WAIT` | `2500` | settle time per page (ms) — raise if charts need longer |
| `--no-full` | — | full-page on | capture only the viewport instead of the whole scrollable page |

## Notes

- **Which pages**: defined in `routes.mjs`, grouped by sidebar section. Keep it in sync with
  `frontend/src/Sidebar/navConfig.js` when pages are added.
- **Light mode** is forced before first paint (sets `phi-theme=light` + `data-theme="light"`), so there's no
  dark flash.
- **Permissions**: the script only sees pages the login can open — use a **super-admin** account for the full set.
  A page the account can't read is captured as whatever the app shows (empty state / redirect).
- **2FA**: if the account has 2FA, use `--token` instead of email/password (copy the `token` cookie from a
  logged-in browser session).
- A page that fails to load is recorded in the catalog as "Not captured" with the reason, so the run always
  completes and you can see what to retry.
