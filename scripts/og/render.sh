#!/bin/bash
# Renders the social preview cards (1200x630) into public/assets/images/og/
# with headless Chrome: the site default, the series page and one per post.
# Card text comes from scripts/og/cards.mjs (posts: frontmatter title and description).
# Usage: scripts/og/render.sh [name...]   (no names = every card)
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
chrome="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
out="$root/public/assets/images/og"
mkdir -p "$out"

node --experimental-strip-types --no-warnings "$root/scripts/og/cards.mjs" |
while IFS=$'\t' read -r name url; do
  if [ $# -gt 0 ] && [[ " $* " != *" $name "* ]]; then continue; fi
  "$chrome" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 \
    --window-size=1200,630 --virtual-time-budget=2000 \
    --screenshot="$out/$name.png" "$url" 2>/dev/null </dev/null
  echo "wrote public/assets/images/og/$name.png"
done
