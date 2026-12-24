#!/usr/bin/env bash
# capture.sh — headless screenshots of the ZDS dashboard for the how-to videos.
# Flatpak Chrome is sandboxed: it can only write under paths granted via
# --filesystem, and its cwd resets, so we always write into $WORK and pass
# absolute file:// or http URLs. Output: $WORK/shots/<name>.png at 1366x768.
set -u
WORK="$HOME/zds-videos"
SHOTS="$WORK/shots"
BASE="${BASE:-http://localhost:8899}"
W="${W:-1366}"; H="${H:-768}"
mkdir -p "$SHOTS"

shot() {  # shot <name> <path>
  local name="$1" path="$2"
  flatpak run --filesystem="$WORK" com.google.Chrome \
    --headless=new --no-sandbox --disable-gpu --hide-scrollbars \
    --force-device-scale-factor=1 --virtual-time-budget=2500 \
    --window-size="${W},${H}" \
    --screenshot="$SHOTS/${name}.png" "${BASE}${path}" >>"$WORK/chrome.err" 2>&1
  if [ -f "$SHOTS/${name}.png" ]; then
    echo "  $name <- $path  ($(magick identify -format '%wx%h' "$SHOTS/${name}.png" 2>/dev/null))"
  else
    echo "  $name FAILED ($path)"
  fi
}

# pages: name|path  (read from stdin or the default set)
if [ "$#" -ge 2 ]; then shot "$1" "$2"; exit 0; fi
while IFS='|' read -r name path; do
  [ -z "$name" ] && continue
  shot "$name" "$path"
done
