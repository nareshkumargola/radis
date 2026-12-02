# Releasing RADIS — build to GitHub, end to end

How to publish a new version so anyone can install it with one command. Replace `X.Y.Z` with the version (e.g.
`9.31.0`) and `ashish-allatone/radis` with your repo throughout.

## Automatic release (CI/CD) — the normal way

A GitHub Actions workflow (`.github/workflows/release.yml`) builds and publishes the release for you. You do
**not** run anything locally or touch the browser. **The branch you push to decides the build:**

| Push to… | Build | Published as | Re-release on each push? |
|---|---|---|---|
| **`development`** | **source** (readable code, fast — no Nuitka) | pre-release `vX.Y.Z-dev` | yes — a rolling dev build |
| **`main`** | **compiled** (Nuitka, no readable source) | release `vX.Y.Z` | no — only a `VERSION` bump cuts a new one |

Either way the workflow: (1) runs the test gate (API import check + frontend tests and build); (2) builds the
server image, the runtime bundle and `install.sh` via `tools/release-github.sh`; (3) creates/updates the GitHub
Release and uploads the three artifacts — using the built-in `GITHUB_TOKEN`, so no personal token or own host is
needed.

**To cut a production release:** bump the `VERSION` file to the new `X.Y.Z` and push to `main` (already part of
making a version — commit the note, bump `VERSION`, tag). The `main` build is **idempotent**: if a release for
the current `VERSION` already exists it does nothing, so ordinary pushes to `main` never re-release.

**To test a build:** push to `development` — every push rebuilds and replaces the `vX.Y.Z-dev` pre-release from
the current `VERSION`, so you can install/update a staging box from
`…/releases/download/vX.Y.Z-dev/install.sh`. The dev artifacts carry a readable-source image; the `main` ones are
the compiled, source-protected image.

You can also run it by hand from **Actions → Release → Run workflow**: pick the *Build kind* (`auto` follows the
branch, or force `nuitka` / `source`), optionally override the version, or tick *fast* to skip the headless
Chromium.

Optional repository settings (Settings → Secrets and variables → Actions):
- secret `RADIS_LICENSE_PUBKEY` — baked into the image if your build needs a license public key.
- variable `NUITKA_JOBS` — set to e.g. `2` only if a build ever runs out of memory on the runner.

**One version number.** The agent and the server/release share a single version — the root `VERSION` file. The
agent reports it from `VERSION` (baked into the binary at build time by `agent/build-linux.sh` /
`agent/build-and-install.ps1`), and the server reads the same file, so you never edit a separate
`agent/version.py` number. Because the version is baked into the binary, **rebuild and commit the agent binaries
at `src/binaries/` (`linux_agent`, `window_agent.exe`) whenever you bump `VERSION`** — not only when the agent
code changed — so the shipped binary reports the release version. A test (`src/tests/test_version_sync.py`) fails
the build if the committed Linux binary's version drifts from `VERSION`. Everything below is the **manual
fallback** for building a release from your own machine.

## Rapid deploy / test (source zip + `update.sh`)

For a quick deploy to a server that already runs RADIS — no GitHub release, no browser — build a **source zip** and
run `update.sh` on the server. It builds from source (`docker compose up -d --build`), backs up first, and rolls
back automatically if the new build doesn't become healthy.

1. **Build the zip** (on your machine, in the project):
   ```bash
   tools/make-source-zip.sh              # committed code  → dist/sentinel-agent-v<VERSION>.zip
   tools/make-source-zip.sh --worktree   # include uncommitted edits (for testing work in progress)
   ```
   Its top folder is `sentinel-agent-main/` (what `update.sh` expects) and it omits `src/binaries` (so the
   server keeps its agent binaries and the upload stays small); add `--with-binaries` to include them.

2. **Copy it to the server** (into or beside the RADIS project folder):
   ```bash
   scp dist/sentinel-agent-v<VERSION>.zip user@server:~/
   ```

3. **Deploy** from the RADIS folder on the server:
   ```bash
   cd /path/to/radis          # the folder with docker-compose.yml and .env
   bash update.sh ~/sentinel-agent-v<VERSION>.zip          # prompts before changing anything
   bash update.sh --yes ~/sentinel-agent-v<VERSION>.zip    # unattended
   ```
   `update.sh` backs up the code and bundled DB → `../guardlynx-backups/<time>/`, installs the new code over the
   folder (never touches `.env`, `src/binaries`, GeoIP data), adds any new `.env` settings, rebuilds + restarts,
   waits for health, and **auto-restores the previous version** if it fails. `--force` allows a downgrade;
   `--no-db-backup` skips the DB dump.

First time on a **fresh** box (no `.env`/stack yet): unzip it, then `bash fix-deploy.sh` for a clean start, or use
the release `install.sh` one-liner. After that, `update.sh` is the fast path for every later iteration.

## The flow (same every version — only the version number changes)

`REPO` = your GitHub repo (e.g. `nareshkumargola/radis`). `X.Y.Z` = the new version. The application is **compiled
to a native binary** in the image (no readable source) — that is the default, no flags.

You need once: a machine with **Docker** running and **bash** (Windows + Git Bash + Docker Desktop is fine), and a
GitHub repo. No GitHub CLI needed — you upload the files in the browser.

### 1. Build locally
```bash
bash tools/make-release.sh X.Y.Z https://github.com/REPO/releases/download/vX.Y.Z
```
This writes three files to `dist/`:
- `radis-api-X.Y.Z.tar.gz` — the compiled server image
- `radis-runtime-X.Y.Z.tar.gz` — compose + configs + agent binaries
- `install.sh` — the one-command installer (download URL baked in)

### 2. Create the GitHub release and upload `dist/`
In the browser: **your repo → Releases → Draft a new release → Choose a tag → type `vX.Y.Z` → Create new tag on
publish → Title `RADIS X.Y.Z` → drag the three files from `dist/` into "Attach binaries" → Publish release.**

The version in the command, the tag `vX.Y.Z`, and the URL must all use the **same** `X.Y.Z`.

### 3. Install on any server (step 4 below)

> First build on a machine is slow (it compiles the app). If `make-release` stops with `Killed` / exit 137 it ran
> out of memory — give Docker more RAM, or `NUITKA_JOBS=2 bash tools/make-release.sh …`. If it stops on a missing
> Python import, send me the message — the fix is one line in `tools/build-nuitka.sh`.
>
> Build the Windows agent exe once (see `WINDOWS.md`) and upload it in the console (Administration → Agent
> updates); it is stored on the host and survives updates. The Linux agent is already included.

## Install on any server (fresh)
Run inside **tmux** so an SSH drop can't kill it:
```bash
tmux
curl -fsSL https://github.com/ashish-allatone/radis/releases/download/vX.Y.Z/install.sh | sudo bash -s -- <domain-or-ip>
# detach: Ctrl-b then d   |   reattach after reconnecting: tmux attach
```
Give a **domain** and HTTPS (Caddy on 443, auto Let's Encrypt) is set up automatically — no `--https` to pass.
Give a bare IP to stay on HTTP `:8000`. To store uploaded agent builds on a dedicated host folder, add
`--agent-store /u01/agent`. Everything else (PostgreSQL, MQTT, Caddy, app-only updates) is automatic.

```bash
curl -fsSL https://github.com/ashish-allatone/radis/releases/download/vX.Y.Z/install.sh | sudo bash -s -- radis.allatone.tech --agent-store /u01/agent
```

When done: `docker ps` shows `radis`, `sentinelpg`, `sentinelmqtt` (and `radis-caddy` with a domain); open the
console (`https://<domain>` or `http://<ip>:8000`) at `/app/register` and create the first super admin.

With a domain, also open **TCP 80 and 443** in the cloud firewall / security list (plus **8000, 1883, 8883** for
the console and agents); the installer opens the OS firewall only.

## Update a server already running RADIS
Re-run the one-liner with the **new** version's URL. On a box that already runs PostgreSQL + MQTT it loads the
new image and recreates **only** the `radis` application container — the **database and MQTT are left untouched
and your data is never reset** — then waits until the app reports healthy:
```bash
curl -fsSL https://github.com/ashish-allatone/radis/releases/download/vX.Y.Z/install.sh | sudo bash -s -- <same-address>
```

## Change a server's address later (e.g. move to a domain)
```bash
cd /opt/radis && bash set-address.sh <new-domain-or-ip>
```

## Keep a dynamic IP current (DuckDNS / No-IP / Cloudflare)
Set `DDNS_DOMAIN`, `DDNS_PROVIDER` and the provider details in `/opt/radis/.env`, then:
```bash
cd /opt/radis && sudo bash ddns-update.sh install
```
