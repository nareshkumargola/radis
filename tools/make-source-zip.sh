#!/usr/bin/env bash
# Build a SOURCE deploy package for rapid deploy / test with update.sh.
#
#   tools/make-source-zip.sh                 # package the committed code (HEAD)
#   tools/make-source-zip.sh --worktree      # package the current working tree (includes uncommitted edits)
#   tools/make-source-zip.sh --with-binaries # also include src/binaries (the committed agent binaries)
#   tools/make-source-zip.sh <git-ref>       # package a specific commit/tag
#
# Produces dist/sentinel-agent-v<VERSION>.zip whose TOP FOLDER is sentinel-agent-main/ — the layout update.sh
# expects. By default it omits src/binaries (update.sh never touches them, and leaving them out keeps the upload
# small); pass --with-binaries to include them. .env, node_modules and other untracked/ignored files are never
# included.
#
# Deploy it on a server that already runs RADIS:
#   upload the zip, then from the RADIS folder:   bash update.sh /path/to/sentinel-agent-v<VERSION>.zip
set -euo pipefail
cd "$(dirname "$0")/.."

WITH_BIN=0 WORKTREE=0 REF=HEAD
for a in "$@"; do case "$a" in
  --with-binaries) WITH_BIN=1 ;;
  --worktree)      WORKTREE=1 ;;
  -h|--help)       sed -n '2,20p' "$0"; exit 0 ;;
  *)               REF="$a" ;;
esac; done

command -v zip >/dev/null || { echo "need 'zip' (apt-get install zip)"; exit 1; }
[ -f VERSION ] || { echo "run from the project root (VERSION not found)"; exit 1; }
V=$(tr -d ' \t\r\n' < VERSION)
OUT="$PWD/dist/sentinel-agent-v$V.zip"
mkdir -p dist; rm -f "$OUT"

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
DEST="$TMP/sentinel-agent-main"
mkdir -p "$DEST"

if [ "$WORKTREE" = 1 ]; then
  # current content of every tracked file (picks up uncommitted edits); respects .gitignore automatically
  git ls-files -z | while IFS= read -r -d '' f; do
    mkdir -p "$DEST/$(dirname "$f")"; cp "$f" "$DEST/$f"
  done
else
  git archive --format=tar "$REF" | tar -x -C "$DEST"
fi

[ "$WITH_BIN" = 1 ] || rm -rf "$DEST/src/binaries"

( cd "$TMP" && zip -rq "$OUT" sentinel-agent-main )
echo "built: $OUT  ($(du -h "$OUT" | cut -f1), $(unzip -l "$OUT" | tail -1 | awk '{print $2}') files, version $V)"
[ "$WITH_BIN" = 1 ] || echo "note: src/binaries omitted (update.sh keeps the server's existing agent binaries) — pass --with-binaries to include them"
echo "deploy: upload it to the server's RADIS folder, then:  bash update.sh \"$(basename "$OUT")\""
