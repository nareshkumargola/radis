#Requires -RunAsAdministrator
<#
  RADIS-Agent - build the Windows exe from THIS folder and install it.

  Run from an Administrator PowerShell in the agent folder:
      powershell -ExecutionPolicy Bypass -File .\build-and-install.ps1

  What it does:
    1. builds window_agent.exe in a clean, private Python environment (.build-venv)
    2. checks the exe really contains this folder's code (version check)
    3. stops the agent service AND every other running copy of the agent
    4. installs the exe as C:\sentinel-agent\sentinel-agent.exe (keeps .env, backs up the old exe)
    5. also copies it to ..\src\binaries\window_agent.exe for new installs, if that folder exists
    6. starts the service and shows the log

  Option: -BuildOnly   build and verify, do not touch the installed agent
#>
param([switch]$BuildOnly)

# native tools (pip, PyInstaller) print warnings on stderr; under "Stop" Windows
# PowerShell 5.1 would abort on them, so judge them by exit code instead
$ErrorActionPreference = "Continue"
$Here       = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallDir = "C:\sentinel-agent"
$Target     = Join-Path $InstallDir "sentinel-agent.exe"
$Service    = "sentinel-agent"

function Step($t) { Write-Host "`n== $t" -ForegroundColor Cyan }
function Ok($t)   { Write-Host "   [ok] $t" -ForegroundColor Green }
function Warn($t) { Write-Host "   [!]  $t" -ForegroundColor Yellow }
function Die($t)  { Write-Host "`n   [x] $t" -ForegroundColor Red; exit 1 }

Set-Location $Here

# --- what version is this source? ------------------------------------------
# The agent version is the project release version — the root-level VERSION file (one source of truth).
$VersionFile = Join-Path $Here "..\VERSION"
if (-not (Test-Path $VersionFile)) { Die "root VERSION file not found - run this from the agent folder inside the project checkout." }
$Expected = ((Get-Content $VersionFile -Raw).Trim())
if (-not $Expected) { Die "root VERSION file is empty." }
Step "Agent source: $Here  (release version $Expected)"

# --- 1. Python + clean build environment ------------------------------------
Step "1/6  Python build environment"
$Py = $null
foreach ($c in @("py -3", "python")) {
    try {
        $v = & cmd /c "$c --version 2>nul"
        if ($LASTEXITCODE -eq 0 -and "$v" -match "Python 3\.(1[1-9]|[2-9]\d)") { $Py = $c; break }
    } catch { }
}
if (-not $Py) { Die "Python 3.11 or newer not found. Install it from python.org (tick 'Add to PATH') and run again." }
Ok "using: $Py ($v)"

$Venv = Join-Path $Here ".build-venv"
if (-not (Test-Path "$Venv\Scripts\python.exe")) {
    & cmd /c "$Py -m venv `"$Venv`""
    if ($LASTEXITCODE -ne 0) { Die "could not create the build environment" }
}
$VPy = "$Venv\Scripts\python.exe"
& $VPy -m pip install --upgrade pip --quiet --disable-pip-version-check
& $VPy -m pip install -r requirements.txt --quiet --disable-pip-version-check
if ($LASTEXITCODE -ne 0) { Die "pip install failed (see messages above)" }
Ok "requirements installed"
# v9.20.0: optional YARA engine for endpoint protection. The agent works without it.
& $VPy -m pip install --only-binary=:all: -r requirements-optional.txt --quiet --disable-pip-version-check 2>$null
if ($LASTEXITCODE -eq 0) { Ok "yara-python installed (YARA rules available)" }
else { Warn "yara-python has no ready-made package for this Python: the agent is built without YARA (pattern rules, hashes and heuristics still work)" }

# --- 2. build ----------------------------------------------------------------
Step "2/6  Building window_agent.exe (1-3 minutes)"
foreach ($d in @("build", "dist")) { if (Test-Path $d) { Remove-Item $d -Recurse -Force } }
Get-ChildItem -Filter *.spec | Remove-Item -Force
Get-ChildItem -Recurse -Directory -Filter __pycache__ | Where-Object { $_.FullName -notlike "$Venv*" } |
    Remove-Item -Recurse -Force

# Bake the release version into the exe so `--version` always matches the release (one source of truth).
Set-Content -Path (Join-Path $Here "_version_baked.py") -Value "AGENT_VERSION = `"$Expected`"" -NoNewline

& $VPy -m PyInstaller --noconfirm --onefile --clean --name window_agent `
    --collect-submodules collectors --hidden-import _version_baked `
    --collect-all cryptography --collect-all certifi --collect-all oracledb `
    --hidden-import pywintypes --hidden-import win32timezone `
    --log-level WARN `
    main.py
if ($LASTEXITCODE -ne 0 -or -not (Test-Path "dist\window_agent.exe")) { Die "PyInstaller failed (see messages above)" }
Ok "built dist\window_agent.exe ($([math]::Round((Get-Item dist\window_agent.exe).Length / 1MB, 1)) MB)"

# --- 3. verify it is really the new code -------------------------------------
Step "3/6  Verifying the exe"
$Reported = (& ".\dist\window_agent.exe" --version 2>&1 | Out-String).Trim()
if ($Reported -notmatch [regex]::Escape($Expected)) {
    Die "the exe reports '$Reported' but this folder is version $Expected - build is stale, nothing installed."
}
Ok $Reported
# version.txt next to the exe: the console's Agent updates page reads it when the exe is
# uploaded (Administration -> Agent updates -> Upload Windows build), so the version need not be typed
Set-Content -Path "dist\version.txt" -Value $Expected -NoNewline
Ok "wrote dist\version.txt ($Expected) - upload dist\window_agent.exe (+ version.txt) on Administration -> Agent updates to upgrade installed agents from the console"

if ($BuildOnly) { Write-Host "`nBuild only - installed agent not touched. Exe: $Here\dist\window_agent.exe"; exit 0 }

# --- 4. stop every running copy ----------------------------------------------
Step "4/6  Stopping the agent service and any other running copy"
$svc = Get-Service -Name $Service -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne "Stopped") { Stop-Service -Name $Service -Force -ErrorAction Stop; Ok "service stopped" }
Start-Sleep -Seconds 2
$others = Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.Path -and ($_.Name -in @("sentinel-agent", "window_agent")) -and ($_.Path -notlike "$Here\dist\*")
}
foreach ($p in $others) { Warn "stopping extra copy: $($p.Path) (PID $($p.Id))"; Stop-Process -Id $p.Id -Force }
if (-not $others) { Ok "no other copies running" }
Start-Sleep -Seconds 1

# --- 5. install ------------------------------------------------------------------
Step "5/6  Installing"
if (-not (Test-Path $InstallDir)) { Die "$InstallDir not found - install the agent once from the dashboard's install command first." }
if (-not (Test-Path (Join-Path $InstallDir ".env"))) { Warn "$InstallDir\.env is missing - the agent will not know its name/credentials." }
if (Test-Path $Target) { Copy-Item $Target "$Target.bak" -Force -ErrorAction Stop; Ok "previous exe kept as $Target.bak" }
Copy-Item "dist\window_agent.exe" $Target -Force -ErrorAction Stop
Ok "installed $Target"
# v9.4.2: a service installed before 9.4.2 runs nssm.exe from the installing user's %TEMP% folder - move it next to the agent
$svcPath = (Get-CimInstance Win32_Service -Filter "Name='$Service'" -ErrorAction SilentlyContinue).PathName
if ($svcPath) {
    $nssmNow = $svcPath.Trim().Trim('"')
    $nssmKeep = Join-Path $InstallDir "nssm.exe"
    if ($nssmNow -like "*nssm.exe" -and $nssmNow -ne $nssmKeep) {
        if (Test-Path $nssmNow) {
            Copy-Item $nssmNow $nssmKeep -Force -ErrorAction Stop
            & sc.exe config $Service binPath= $nssmKeep | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "service now runs $nssmKeep (was $nssmNow)" } else { Warn "could not point the service at $nssmKeep (sc.exe config failed)" }
        } else { Warn "the service points at $nssmNow, which no longer exists - reinstall the agent from the Installation page" }
    }
}
$Binaries = Join-Path (Split-Path $Here -Parent) "src\binaries"
if (Test-Path $Binaries) {
    Copy-Item "dist\window_agent.exe" (Join-Path $Binaries "window_agent.exe") -Force
    Ok "also copied to $Binaries\window_agent.exe (served to new installs; copy it to the server too if the server is elsewhere)"
}

# --- 6. start + check ------------------------------------------------------------
Step "6/6  Starting and checking"
if (-not $svc) { Die "service '$Service' not found - install the agent once from the dashboard's install command, then run this again." }
$Log = Join-Path $InstallDir "logs\agent.log"
$before = if (Test-Path $Log) { (Get-Content $Log -ErrorAction SilentlyContinue).Count } else { 0 }
Start-Service -Name $Service -ErrorAction Stop
$ok = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    $new = if (Test-Path $Log) { Get-Content $Log -ErrorAction SilentlyContinue | Select-Object -Skip $before } else { @() }
    if ($new -match "listening for commands") { $ok = $true; break }
}
Write-Host ""
if (Test-Path $Log) { Get-Content $Log -ErrorAction SilentlyContinue | Select-Object -Skip $before | Select-Object -Last 25 }
Write-Host ""
if ($ok) {
    Write-Host "   RADIS-Agent $Expected is running and connected - it should show Online in the dashboard." -ForegroundColor Green
} elseif ($new -match "refused the command subscription") {
    Warn "connected and sending data, but the server has not allowed commands yet - update the server to v8.6, the agent picks it up within a minute."
} else {
    Warn "not connected yet. Check: Get-Content $Log -Tail 40   and   Get-Content $InstallDir\logs\agent.err -Tail 40"
}
