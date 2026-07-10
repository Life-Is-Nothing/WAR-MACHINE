#!/usr/bin/env bash
# Wayback / GAU URL harvest + sensitive patterns
set -euo pipefail
# shellcheck source=../lib_common.sh
source "$(cd "$(dirname "$0")/.." && pwd)/lib_common.sh"

TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <domain>"
  exit 1
fi
if ! wm_validate_target "$TARGET"; then
  exit 1
fi

DOMAIN="$(wm_host "$TARGET")"
DOMAIN="${DOMAIN%%:*}"
OUT="$(wm_target_dir "$DOMAIN")"

wm_log "Deep discovery: $DOMAIN"
wm_filelog "deep_discovery $DOMAIN"
: >"$OUT/wayback.txt"

if wm_need waybackurls; then
  echo "$DOMAIN" | waybackurls >>"$OUT/wayback.txt" 2>/dev/null || true
fi
if wm_need gau; then
  gau --subs "$DOMAIN" >>"$OUT/wayback.txt" 2>/dev/null || true
fi
if [[ ! -s "$OUT/wayback.txt" ]]; then
  wm_warn "waybackurls/gau manquants ou aucun résultat"
  exit 0
fi

sort -u "$OUT/wayback.txt" -o "$OUT/wayback.txt"
wm_ok "URLs: $(wc -l <"$OUT/wayback.txt" | tr -d ' ') → $OUT/wayback.txt"

# Sensitive patterns
grep -EIi '(\.php|\.asp|\.aspx|\.jsp|\.env|id=|url=|path=|file=|token=|redirect=|admin|backup|\.git|api/|swagger|graphql)' \
  "$OUT/wayback.txt" >"$OUT/patterns.txt" 2>/dev/null || true
wm_ok "Patterns: $(wc -l <"$OUT/patterns.txt" | tr -d ' ') → $OUT/patterns.txt"

# Sample unique endpoints (params)
if wm_need jq; then
  true
fi
grep -E '\?' "$OUT/wayback.txt" 2>/dev/null | head -n 200 >"$OUT/urls_with_params.txt" || true
[[ -s "$OUT/urls_with_params.txt" ]] && wm_ok "URLs avec params: $(wc -l <"$OUT/urls_with_params.txt" | tr -d ' ')"
