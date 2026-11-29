#!/bin/bash
# Renders the social preview cards into public/assets/images/og/ with headless Chrome.
# Usage: scripts/og/render.sh   (re-run after changing a card's text)
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
chrome="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
out="$root/public/assets/images/og"
mkdir -p "$out"

enc() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$1"; }

card() { # name kicker title sub
  local url="file://$root/scripts/og/template.html?kicker=$(enc "$2")&title=$(enc "$3")&sub=$(enc "$4")"
  "$chrome" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 \
    --window-size=1200,630 --virtual-time-budget=2000 \
    --screenshot="$out/$1.png" "$url" 2>/dev/null
  echo "wrote public/assets/images/og/$1.png"
}

card default "Swifty Friday" \
  "Making AI agents useful in engineering teams." \
  "Guardrails, workflow and testing, from building with agents every day on a production iOS team."

card ai-for-teams "AI for teams" \
  "AI for teams, step by step" \
  "From one engineer and an agent, through guardrails and team flow, to owning AI like CI."
