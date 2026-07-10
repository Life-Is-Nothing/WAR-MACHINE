#!/usr/bin/env bash
# Directory discovery with ffuf/gobuster
set -euo pipefail
# shellcheck source=lib_common.sh
source "$(cd "$(dirname "$0")" && pwd)/lib_common.sh"

TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <host-or-url>"
  exit 1
fi
if ! wm_validate_target "$TARGET"; then
  exit 1
fi

URL="$(wm_normalize_url "$TARGET")"
HOST="$(wm_host "$TARGET")"
HOST_NOPORT="${HOST%%:*}"
OUT="$(wm_target_dir "$HOST_NOPORT")"
WL="$(wm_wordlist)"

wm_log "Dir discovery $URL"
wm_log "Wordlist: $WL"
wm_filelog "dir_brute $URL"

if wm_need ffuf; then
  ffuf -u "${URL%/}/FUZZ" -w "$WL" -mc 200,201,204,301,302,307,401,403 \
    -t 20 -timeout 8 -s -of json -o "$OUT/ffuf_dirs.json" 2>/dev/null || true
  if wm_need jq && [[ -f "$OUT/ffuf_dirs.json" ]]; then
    jq -r '.results[]? | "\(.url) [\(.status)]"' "$OUT/ffuf_dirs.json" >"$OUT/ffuf_results.txt" 2>/dev/null || true
  fi
  # also write plain count
  if [[ -f "$OUT/ffuf_results.txt" ]]; then
    wm_ok "ffuf: $(wc -l <"$OUT/ffuf_results.txt" | tr -d ' ') hits → $OUT/ffuf_results.txt"
  else
    wm_ok "ffuf → $OUT/ffuf_dirs.json"
  fi
elif wm_need gobuster; then
  gobuster dir -u "$URL" -w "$WL" -q -t 20 -o "$OUT/gobuster.txt" 2>/dev/null || true
  cp -f "$OUT/gobuster.txt" "$OUT/ffuf_results.txt" 2>/dev/null || true
  wm_ok "gobuster → $OUT/gobuster.txt"
else
  wm_warn "ffuf/gobuster manquants"
  exit 1
fi
