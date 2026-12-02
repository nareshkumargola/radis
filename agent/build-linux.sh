#!/usr/bin/env bash
# RADIS-Agent — build linux_agent that runs on ANY x86_64 Linux with glibc >= 2.17
# (RHEL/CentOS/Oracle Linux 7, 8, 9 · Ubuntu 18.04+ · Debian 10+ · SUSE 15 · Amazon Linux 2+).
#
#     bash agent/build-linux.sh                # result: agent/dist/linux_agent
#     bash agent/build-linux.sh --publish      # also copies it to src/binaries/linux_agent
#
# Why not plain `pip install && pyinstaller`?  A PyInstaller binary needs the glibc of the
# machine it was BUILT on or newer. Built on Ubuntu 24.04 (glibc 2.39) it fails on older
# servers with:  libm.so.6: version `GLIBC_2.29' not found (required by libpython3.11.so)
# This script builds with conda-forge's Python, which is compiled for glibc 2.17, takes the
# manylinux2014 (glibc 2.17) wheels, makes PyInstaller pick those libraries instead of the
# build host's, and then checks every bundled library so a too-new one can never ship.
#
# Needs: x86_64 Linux, bash, curl, ~2 GB free disk. No root, no Docker, no system Python.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
WORK="${GUARDLYNX_BUILD_DIR:-$HOME/.guardlynx-linux-build}"
MAX_GLIBC="2.17"
PUBLISH=0; [ "${1:-}" = "--publish" ] && PUBLISH=1

say() { printf '\n== %s\n' "$*"; }
die() { printf '\n[x] %s\n' "$*" >&2; exit 1; }
[ "$(uname -m)" = "x86_64" ] || die "build on x86_64 Linux"
command -v curl >/dev/null || die "curl is required"

# The agent version is the project release version — the root-level VERSION file (one source of truth).
VERSION=$(tr -d ' \t\r\n' < "$HERE/../VERSION")
[ -n "$VERSION" ] || die "root VERSION file is missing or empty (expected $HERE/../VERSION)"
say "RADIS-Agent $VERSION — build dir $WORK"
mkdir -p "$WORK"; cd "$WORK"

say "1/5 toolchain (micromamba + conda-forge Python 3.11, glibc 2.17)"
if [ ! -x ./micromamba ]; then
  curl -fsSL -o micromamba https://github.com/mamba-org/micromamba-releases/releases/latest/download/micromamba-linux-64
  chmod +x micromamba
fi
export MAMBA_ROOT_PREFIX="$WORK/mm"
if [ ! -x env/bin/python ]; then
  ./micromamba create -y -q -p "$WORK/env" -c conda-forge \
      python=3.11 pip psutil watchdog psycopg2 pyudev certifi
fi
PY="$WORK/env/bin/python"

say "2/5 agent dependencies (pinned as in requirements.txt)"
PIP=("$PY" -m pip install -q --disable-pip-version-check --root-user-action=ignore)
"${PIP[@]}" aiomqtt==2.5.1 diskcache==5.6.3 python-dotenv==1.2.2 requests==2.33.1 \
            PyMySQL==1.2.0 redis==8.0.1 pymongo==4.17.0 oracledb==4.0.1 pyinstaller==6.20.0
# wheels with native code: force the glibc-2.17 builds (pip would pick newer ones on a new host).
# pymssql (v9.34.0, SQL Server) bundles FreeTDS, so it must come from the manylinux2014 wheel too.
rm -rf wheels && "$PY" -m pip download -q --disable-pip-version-check --no-deps --only-binary=:all: \
      --platform manylinux2014_x86_64 --python-version 3.11 -d wheels cryptography cffi pymssql==2.3.11
"${PIP[@]}" --force-reinstall --no-deps wheels/*.whl
# v9.20.0: optional YARA engine for endpoint protection (glibc-2.17 build). The agent works without it.
rm -rf wheels-opt && if "$PY" -m pip download -q --disable-pip-version-check --no-deps --only-binary=:all: \
      --platform manylinux2014_x86_64 --python-version 3.11 -d wheels-opt yara-python==4.5.4 2>/dev/null \
   && "${PIP[@]}" --no-deps wheels-opt/*.whl; then echo "   [ok] yara-python (YARA rules available)"
else echo "   [!]  yara-python could not be installed: the agent is built without YARA (pattern rules, hashes and heuristics still work)"; fi

say "3/5 building linux_agent"
rm -rf src && mkdir src && cp -r "$HERE/." src/
cd src && rm -rf build dist ./*.spec .build-venv tests && find . -name __pycache__ -prune -exec rm -rf {} +
# Bake the release version into the binary so `--version` always matches the release (one source of truth).
printf 'AGENT_VERSION = "%s"\n' "$VERSION" > _version_baked.py
# LD_LIBRARY_PATH: resolve shared libraries from the conda env, never from the build host
LD_LIBRARY_PATH="$WORK/env/lib" "$PY" -m PyInstaller --noconfirm --onefile --clean --name linux_agent \
    --collect-submodules collectors --hidden-import _version_baked \
    --collect-all cryptography --collect-all certifi --collect-all oracledb --collect-all pymssql \
    --log-level WARN main.py
BIN="$WORK/src/dist/linux_agent"

say "4/5 checking every bundled library needs glibc <= $MAX_GLIBC"
"$PY" - "$BIN" "$MAX_GLIBC" <<'EOF'
import re, sys
from PyInstaller.archive.readers import CArchiveReader
binpath, limit = sys.argv[1], tuple(int(x) for x in sys.argv[2].split("."))
pat = re.compile(rb"GLIBC_(2\.\d+(?:\.\d+)?)")
def need(data):
    v = [tuple(int(x) for x in m.decode().split(".")) for m in pat.findall(data)]
    return max(v) if v else None
bad, worst = [], (0,)
items = [("linux_agent (bootloader)", open(binpath, "rb").read(2_000_000))]
arc = CArchiveReader(binpath)
for name in arc.toc:
    if ".so" in name:
        d = arc.extract(name)
        if d: items.append((name, d))
for name, data in items:
    v = need(data)
    if v:
        worst = max(worst, v)
        if v > limit: bad.append(f"{name} needs GLIBC_{'.'.join(map(str, v))}")
print(f"   {len(items)} binaries checked, highest requirement GLIBC_{'.'.join(map(str, worst))}")
if bad:
    print("\n".join("   [x] " + b for b in bad)); sys.exit(1)
EOF
"$BIN" --version | grep -q "$VERSION" || die "built binary does not report version $VERSION"
mkdir -p "$HERE/dist" && cp "$BIN" "$HERE/dist/linux_agent"
echo "   [ok] $HERE/dist/linux_agent ($(du -h "$BIN" | cut -f1)) — $("$BIN" --version)"

if [ "$PUBLISH" = 1 ]; then
  say "5/5 publishing to src/binaries/linux_agent (served to installers immediately)"
  [ -f "$ROOT/src/binaries/linux_agent" ] && cp "$ROOT/src/binaries/linux_agent" "$ROOT/src/binaries/linux_agent.bak"
  cp "$BIN" "$ROOT/src/binaries/linux_agent" && chmod 755 "$ROOT/src/binaries/linux_agent"
  echo "   [ok] $ROOT/src/binaries/linux_agent"
else
  say "5/5 done — copy agent/dist/linux_agent to the server's src/binaries/linux_agent (or rerun with --publish)"
fi
