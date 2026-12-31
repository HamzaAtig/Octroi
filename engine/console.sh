#!/usr/bin/env bash
# Starts the console of the engine on this machine:  engine/console.sh [--port 8790] [--no-open] [--demo]
# The pages are built once, and again when their sources change. The server itself needs Python only.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
web="$here/web"
if [ ! -f "$web/dist/index.html" ] \
   || [ -n "$(find "$web/src" "$web/index.html" "$web/package.json" -newer "$web/dist/index.html" -print -quit)" ]; then
  command -v npm >/dev/null || { echo "The console needs Node.js once, to build its pages" >&2; exit 1; }
  echo "Building the pages of the console"
  (cd "$web" && npm install --no-audit --no-fund --silent && npm run build --silent) \
    || { echo "The pages of the console did not build" >&2; exit 1; }
fi
exec python3 -I "$here/server.py" "$@"
