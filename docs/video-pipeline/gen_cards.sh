#!/usr/bin/env bash
# gen_cards.sh — generate all title/content cards for the how-to videos (1366x768,
# app theme). Idempotent; re-run anytime.
set -e
cd "$HOME/zds-videos"; mkdir -p cards
BOLD=/usr/share/fonts/liberation-sans-fonts/LiberationSans-Bold.ttf
REG=/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf
MONO=/usr/share/fonts/adwaita-mono-fonts/AdwaitaMono-Regular.ttf
BG='#0f0f12'; FG='#f7f7f8'; AC='#44ACC6'; DIM='#9a9aa2'

# titlecard <out> <eyebrow> <title> <subtitle>
titlecard() {
  magick -size 1366x768 xc:"$BG" \
    -font "$BOLD" -fill "$AC" -pointsize 28 -annotate +96+300 "$2" \
    -fill "$AC" -draw "rectangle 96,320 168,326" \
    -fill "$FG" -pointsize 80 -annotate +94+412 "$3" \
    -font "$REG" -fill "$DIM" -pointsize 32 -annotate +96+470 "$4" \
    "cards/$1.png"
  echo "  cards/$1.png"
}

# termcard <out> <heading> <line1> [line2] [line3] [line4]
termcard() {
  local out="$1" head="$2"; shift 2
  local args=( -size 1366x768 xc:"$BG"
    -fill '#161619' -stroke '#2c2c30' -strokewidth 2 -draw 'roundrectangle 150,150 1216,620 12,12'
    -strokewidth 0 -fill '#ff5f56' -draw 'circle 184,184 184,191'
    -fill '#ffbd2e' -draw 'circle 210,184 210,191'
    -fill '#27c93f' -draw 'circle 236,184 236,191'
    -font "$BOLD" -fill "$DIM" -pointsize 20 -annotate +96+120 "$head" )
  local y=260
  for line in "$@"; do
    if [[ "$line" == \$* ]]; then
      args+=( -font "$MONO" -fill "$AC" -pointsize 26 -annotate +190+$y '$' \
              -fill '#e6f0ea' -pointsize 26 -annotate +216+$y "${line:2}" )
    else
      args+=( -font "$MONO" -fill "$DIM" -pointsize 24 -annotate +190+$y "$line" )
    fi
    y=$((y+52))
  done
  magick "${args[@]}" "cards/$out.png"
  echo "  cards/$out.png"
}

# helpcard <out> <symptom> <fix>
helpcard() {
  magick -size 1366x768 xc:"$BG" \
    -font "$BOLD" -fill "$AC" -pointsize 26 -annotate +96+280 "WHEN SOMETHING'S OFF" \
    -fill "$FG" -pointsize 52 -annotate +94+380 "$2" \
    -font "$REG" -fill "$DIM" -pointsize 34 -annotate +96+450 "$3" \
    "cards/$1.png"
  echo "  cards/$1.png"
}

echo "title cards:"
titlecard t_server  "GETTING STARTED" "Start the Server"        "One binary — HTTPS, per-agent mTLS, tamper-evidence."
titlecard t_login   "GETTING STARTED" "Log In"                  "One operator key. You run everything."
titlecard t_layout  "THE BASICS"      "The Dashboard"           "Sidebar, customer switcher, per-customer products."
titlecard t_agents  "DEPLOYMENT"      "Deploy & Manage Agents"  "Endpoints dial out — no inbound ports."
titlecard t_actions "OPERATE"         "The Actions Hub"         "Run scans, pull intel — populate the platform."
titlecard t_tour    "THE TOOLS"       "A Tour of the Dashboard" "Every capability — what it shows, what it needs."
titlecard t_flows   "PLAYBOOKS"       "Common Workflows"        "Customer setup, vuln triage, alert to incident."
titlecard t_trouble "HELP"            "When Something's Off"     "Fast fixes for the usual snags."

echo "terminal cards:"
termcard term_serve "Start the server" \
  '$ go build -o zds-core .' \
  '$ ZDS_API_KEY=... ./zds-core serve --port 8443' \
  '' \
  '[*] Web dashboard enabled at /' \
  '[*] API server listening on :8443'
termcard term_prod "Recommended — HTTPS + per-agent mTLS + ledger" \
  '$ ZDS_API_KEY=... ./zds-core serve \' \
  '    --tls --mtls --chain \' \
  '    --tls-hosts zds.example.com'
termcard term_enroll "On the customer's domain controller" \
  '$ zds-agent \' \
  '    -server https://zds.example.com:8443 \' \
  '    -tenant acme -enroll-secret <token> \' \
  '    -server-pin <sha256>'

echo "help cards:"
helpcard help_missing "Page missing from the nav" "Product disabled in Settings, Products — or wrong customer in the switcher."
helpcard help_empty   "A page is empty"           "It needs data. Run the matching Actions item, or enroll an agent."
helpcard help_enroll  "An agent won't enroll"     "Wrong or expired token for that customer. Rotate it on the Customers page."
echo "done"
