#!/usr/bin/env bash
# Recon subdomains + alive + nuclei (authorized only)
set -euo pipefail
# shellcheck source=lib_common.sh
source "$(cd "$(dirname "$0")" && pwd)/lib_common.sh"

TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <domain>"
  exit 1
fi
if ! wm_validate_target "$TARGET"; then
  exit 1
fi

DOMAIN="$(wm_host "$TARGET")"
# strip port for pure subdomain tools
DOMAIN_NOPORT="${DOMAIN%%:*}"

OUT="$(wm_target_dir "$DOMAIN_NOPORT")"
wm_log "RECON domain=$DOMAIN_NOPORT → $OUT"
wm_filelog "recon $DOMAIN_NOPORT"

# 1. Subdomains
: >"$OUT/subs.txt"
if wm_need subfinder; then
  subfinder -d "$DOMAIN_NOPORT" -silent 2>/dev/null | sort -u >>"$OUT/subs.txt" || true
fi
if wm_need assetfinder; then
  assetfinder --subs-only "$DOMAIN_NOPORT" 2>/dev/null | sort -u >>"$OUT/subs.txt" || true
fi
if wm_need findomain; then
  findomain -t "$DOMAIN_NOPORT" -q 2>/dev/null | sort -u >>"$OUT/subs.txt" || true
fi
# always include apex
echo "$DOMAIN_NOPORT" >>"$OUT/subs.txt"
sort -u "$OUT/subs.txt" -o "$OUT/subs.txt"
SUBS=$(wc -l <"$OUT/subs.txt" | tr -d ' ')
wm_ok "Sous-domaines: $SUBS → $OUT/subs.txt"

# 2. Alive hosts
: >"$OUT/alive.txt"
if wm_need httpx; then
  httpx -l "$OUT/subs.txt" -silent -sc -title -tech-detect -o "$OUT/alive.txt" 2>/dev/null || true
elif wm_need curl; then
  while read -r h; do
    [[ -z "$h" ]] && continue
    code=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 "https://$h" 2>/dev/null || echo "000")
    echo "https://$h [$code]" >>"$OUT/alive.txt"
  done <"$OUT/subs.txt"
else
  wm_warn "httpx/curl manquant — skip alive"
fi
ALIVE=$(wc -l <"$OUT/alive.txt" | tr -d ' ')
wm_ok "Hôtes vivants: $ALIVE → $OUT/alive.txt"

# 2b. whatweb on apex (fast fingerprint)
if wm_need whatweb; then
  whatweb -a 1 "https://$DOMAIN_NOPORT" --log-brief="$OUT/whatweb.txt" 2>/dev/null || \
    whatweb -a 1 "http://$DOMAIN_NOPORT" --log-brief="$OUT/whatweb.txt" 2>/dev/null || true
  [[ -f "$OUT/whatweb.txt" ]] && wm_ok "whatweb → $OUT/whatweb.txt"
fi

# 3. Nuclei (if list non-empty)
if wm_need nuclei && [[ -s "$OUT/alive.txt" ]]; then
  if grep -qE 'https?://' "$OUT/alive.txt" 2>/dev/null; then
    awk '{print $1}' "$OUT/alive.txt" >"$OUT/alive_urls.txt"
  else
    sed 's/ .*//; s|^|https://|' "$OUT/alive.txt" >"$OUT/alive_urls.txt"
  fi
  # cap targets for safety/time
  head -n 50 "$OUT/alive_urls.txt" >"$OUT/alive_urls_cap.txt"
  nuclei -l "$OUT/alive_urls_cap.txt" -severity medium,high,critical -silent \
    -o "$OUT/vulns.txt" 2>/dev/null || true
  wm_ok "Nuclei → $OUT/vulns.txt"
else
  wm_warn "Nuclei skip"
fi

# 4. Optional subjack
if wm_need subjack && [[ -s "$OUT/subs.txt" ]]; then
  subjack -w "$OUT/subs.txt" -t 50 -timeout 20 -ssl -o "$OUT/takeover.txt" 2>/dev/null || true
  wm_ok "Subjack → $OUT/takeover.txt"
fi

wm_ok "RECON terminé: $OUT"
