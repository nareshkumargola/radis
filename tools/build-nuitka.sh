#!/usr/bin/env bash
# Compile ONLY the RADIS application to native code, IN PLACE, and strip the source. Each top-level app package is
# compiled to a single native .so with Nuitka's module mode; third-party libraries are left as normal installed
# packages (they are open source - only YOUR code is hidden). This is far faster and far lighter than a full
# standalone build: it compiles ~40 of your packages, not your whole dependency tree, so it finishes in minutes
# and does not thrash memory. The app still runs under the normal Python interpreter (uvicorn main:app).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${SRC:-src}"
log(){ printf ">> %s\n" "$*"; }
die(){ printf "[ERROR] %s\n" "$*" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || die "python3 required"
python3 -c "import nuitka" 2>/dev/null || die "Nuitka not installed (pip install nuitka)"

cd "$HERE/$SRC"
BUILD="$(mktemp -d)"
JOBS="${NUITKA_JOBS:-$(nproc)}"
# data / dev-only dirs are NOT compiled: scripts+downloadables+binaries ship as served data (their dev .py are
# removed below). tests are not shipped at all.
SKIP_RE='^(tests|__pycache__|binaries|downloadables|scripts)$'
compiled=0

_nuitka_module() {   # $1 = target (package dir or file.py); $2 = package name for data include (empty for a file)
    python3 -m nuitka --module "$1" ${2:+--include-package="$2"} ${2:+--include-package-data="$2"} \
        --output-dir="$BUILD" --no-pyi-file --remove-output --lto=no --quiet --jobs="$JOBS" \
        >/dev/null 2>"$BUILD/err"
}

rm -rf tests __pycache__ 2>/dev/null || true   # never ship tests

log "Compiling the application to native .so (packages, in place). Jobs: $JOBS."
for d in */; do
    name="${d%/}"
    [[ "$name" =~ $SKIP_RE ]] && continue
    # a package to compile = any top-level dir that contains .py anywhere inside (incl. nested namespace packages
    # like api/v1/*.py with no __init__.py). --include-package pulls in every submodule.
    [ -n "$(find "$name" -name '*.py' -print -quit 2>/dev/null)" ] || continue
    log "  package $name"
    _nuitka_module "$name" "$name" && ls "$BUILD/$name".*.so >/dev/null 2>&1 \
        || die "could not compile package '$name': $(tail -3 "$BUILD/err" 2>/dev/null)"
    rm -rf "$name"
    cp "$BUILD/$name".*.so .
    compiled=$((compiled+1))
done
# top-level modules under src/ (main.py, radis_main.py, etc.)
for f in *.py; do
    mod="${f%.py}"
    _nuitka_module "$f" "" && ls "$BUILD/$mod".*.so >/dev/null 2>&1 \
        || die "could not compile module '$f': $(tail -3 "$BUILD/err" 2>/dev/null)"
    cp "$BUILD/$mod".*.so .; rm -f "$f"
    compiled=$((compiled+1))
done

# strip the remaining dev/helper .py from the data dirs (served files are .sh/.ps1/binaries, kept)
find scripts downloadables binaries -name '*.py' -delete 2>/dev/null || true
rm -rf "$BUILD"

rem="$(find . -name '*.py' | wc -l | tr -d '[:space:]')"
log "Compiled $compiled application modules to native .so. Readable .py remaining under src: $rem."
[ "$compiled" -gt 0 ] || die "nothing compiled - check the Nuitka install"
[ "$rem" -eq 0 ] || { echo "[ERROR] $rem readable .py still under src after compile:" >&2; find . -name '*.py' >&2; exit 1; }
