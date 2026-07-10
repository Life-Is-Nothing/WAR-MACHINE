#!/usr/bin/env bash
# Full recon pipeline — authorized targets only
set -euo pipefail
# shellcheck source=lib_common.sh
source "$(cd "$(dirname "$0")" && pwd)/lib_common.sh"

TARGET="${1:-}"
PROFILE="${2:-standard}" # quick|standard|deep|stealth

if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <domain> [quick|standard|deep|stealth]"
  exit 1
fi
if ! wm_validate_target "$TARGET"; then
  exit 1
fi

DOMAIN="$(wm_host "$TARGET")"
DOMAIN_NOPORT="${DOMAIN%%:*}"
OUT="$(wm_target_dir "$DOMAIN_NOPORT")"
MOD="$(cd "$(dirname "$0")" && pwd)"
START_TS=$(date +%s)

echo -e "${RED}[!] WAR-MACHINE AUTO — cible: $DOMAIN_NOPORT — profil: $PROFILE${NC}"
echo -e "${YLW}[!] Autorisation écrite obligatoire. Scan éthique uniquement.${NC}"
echo
wm_filelog "full_auto start $DOMAIN_NOPORT profile=$PROFILE"

# 1. Nmap
case "$PROFILE" in
  quick) MODE=quick ;;
  deep) MODE=intense ;;
  stealth) MODE=stealth ;;
  *) MODE=vuln ;;
esac
wm_log "1/6 Nmap ($MODE)"
bash "$MOD/nmap_assault.sh" "$DOMAIN_NOPORT" "$MODE" || true

# 2. Subdomains + nuclei (+ whatweb inside)
if [[ "$PROFILE" != "stealth" ]]; then
  wm_log "2/6 Recon (subfinder/httpx/nuclei/whatweb)"
  bash "$MOD/obliterate.sh" "$DOMAIN_NOPORT" || true
else
  wm_warn "2/6 Recon web skip (stealth — nmap only)"
fi

# 3. Dir brute (on apex)
if [[ "$PROFILE" == "standard" || "$PROFILE" == "deep" ]]; then
  wm_log "3/6 Directory discovery"
  bash "$MOD/dir_brute.sh" "$DOMAIN_NOPORT" || true
else
  wm_warn "3/6 Dir brute skip (profil $PROFILE)"
fi

# 4. Wayback
if [[ "$PROFILE" == "deep" ]]; then
  wm_log "4/6 Deep discovery (wayback/gau)"
  bash "$MOD/discovery/deep_discovery.sh" "$DOMAIN_NOPORT" || true
else
  wm_warn "4/6 Deep discovery skip (profil $PROFILE)"
fi

# 5. Optional dnsrecon
if [[ "$PROFILE" == "deep" ]] && wm_need dnsrecon; then
  wm_log "5/6 DNS recon"
  dnsrecon -d "$DOMAIN_NOPORT" -t std 2>/dev/null | tee "$OUT/dnsrecon.txt" | tail -20 || true
  wm_ok "dnsrecon → $OUT/dnsrecon.txt"
else
  wm_warn "5/6 DNS recon skip"
fi

# 6. Analyse + rapport
wm_log "6/6 Analyse + rapport HTML"
python3 "$WM_ROOT/intelligence/ai_analyser.py" "$DOMAIN_NOPORT" || true

END_TS=$(date +%s)
ELAPSED=$((END_TS - START_TS))
wm_ok "PIPELINE TERMINÉ → $OUT (${ELAPSED}s)"
wm_filelog "full_auto end $DOMAIN_NOPORT elapsed=${ELAPSED}s"
ls -la "$OUT" 2>/dev/null | head -25

# JSON summary sidecar
python3 - "$OUT" "$DOMAIN_NOPORT" "$PROFILE" "$ELAPSED" <<'PY'
import json, sys
from pathlib import Path
from datetime import datetime, timezone
out, domain, profile, elapsed = Path(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
files = sorted(p.name for p in out.iterdir() if p.is_file())
summary = {
    "target": domain,
    "profile": profile,
    "elapsed_sec": elapsed,
    "finished_at": datetime.now(timezone.utc).isoformat(),
    "files": files,
}
(out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(f"[+] summary.json → {out / 'summary.json'}")
PY
