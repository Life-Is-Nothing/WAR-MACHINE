#!/usr/bin/env bash
# Nettoyage LOCAL du workspace WAR-MACHINE uniquement (pas de wipe système)
set -euo pipefail
WM_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

echo "[*] GHOST-MODE (safe) — nettoyage workspace WAR-MACHINE uniquement"
echo "[!] Ne touche PAS aux logs système (/var/log)."

# temp files
find "$WM_ROOT/data" -type f \( -name "*.tmp" -o -name "*.partial" \) -delete 2>/dev/null || true
# optional: clear python cache
find "$WM_ROOT" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true

# optional interactive purge of scan data
if [[ "${1:-}" == "--purge-data" ]]; then
  echo "[!] Purge data/ demandée"
  read -r -p "Supprimer TOUT le contenu de data/ ? [y/N] " ans
  if [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
    find "$WM_ROOT/data" -mindepth 1 -maxdepth 1 ! -name 'mini_wordlist.txt' -exec rm -rf {} + 2>/dev/null || true
    echo "[+] data/ purgé (mini_wordlist conservée si présente)."
  else
    echo "[-] Annulé."
  fi
fi

echo "[+] Workspace nettoyé (tmp + pycache)."
echo "[i] Purge manuelle des scans: bash $0 --purge-data"
