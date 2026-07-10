#!/usr/bin/env bash
# Nmap profiles — authorized targets only
set -euo pipefail
# shellcheck source=lib_common.sh
source "$(cd "$(dirname "$0")" && pwd)/lib_common.sh"

TARGET_RAW="${1:-}"
MODE="${2:-quick}"

if [[ -z "$TARGET_RAW" ]]; then
  echo "Usage: $0 <target> <quick|stealth|intense|vuln>"
  exit 1
fi

if ! wm_validate_target "$TARGET_RAW"; then
  exit 1
fi

if ! wm_need nmap; then
  exit 1
fi

TARGET="$(wm_host "$TARGET_RAW")"
OUT="$(wm_target_dir "$TARGET")"
wm_log "Nmap profile=$MODE → $TARGET"
wm_log "Output: $OUT"
wm_filelog "nmap $MODE $TARGET"

# -sS needs root; fallback to connect scan for non-root
TCP_SCAN="-sT"
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  TCP_SCAN="-sS"
fi

case "$MODE" in
  stealth)
    # Slow, top ports; SYN if root else connect
    nmap "$TCP_SCAN" -T2 --top-ports 1000 "$TARGET" \
      -oN "$OUT/nmap_stealth.txt" -oX "$OUT/nmap_stealth.xml" || true
    ;;
  intense)
    nmap -sV -sC -T4 --top-ports 1000 "$TARGET" \
      -oN "$OUT/nmap_intense.txt" -oX "$OUT/nmap_intense.xml" || true
    ;;
  vuln)
    nmap -sV --script "default,vuln" --top-ports 200 "$TARGET" \
      -oN "$OUT/nmap_vuln.txt" -oX "$OUT/nmap_vuln.xml" || true
    ;;
  quick|*)
    nmap -F -sV "$TARGET" -oN "$OUT/nmap_quick.txt" -oX "$OUT/nmap_quick.xml" || true
    ;;
esac

wm_ok "Nmap terminé → $OUT"
# quick summary of open ports if any
for f in "$OUT"/nmap_*.txt; do
  [[ -f "$f" ]] || continue
  if grep -qE '[0-9]+/(tcp|udp)\s+open' "$f" 2>/dev/null; then
    wm_log "Ports ouverts ($(basename "$f")):"
    grep -E '[0-9]+/(tcp|udp)\s+open' "$f" | head -20 || true
  fi
done
