#!/usr/bin/env bash
# Profil firewall "durci" optionnel — demande confirmation
# Ne reset plus UFW en silence (dangereux)
set -euo pipefail

echo "[!] IRON-CURTAIN — profil UFW restrictif (sortant limité)"
echo "[!] Peut COUPER ton accès réseau si mal utilisé."
echo
read -r -p "Activer deny outgoing + allow 53/80/443 uniquement ? [y/N] " ans
if [[ "${ans,,}" != "y" && "${ans,,}" != "yes" ]]; then
  echo "[-] Annulé."
  exit 0
fi

if ! command -v ufw &>/dev/null; then
  echo "[!] ufw non installé"
  exit 1
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[!] Relance avec sudo: sudo bash $0"
  exit 1
fi

ufw --force reset
ufw default deny incoming
ufw default deny outgoing
ufw allow out 53/udp
ufw allow out 53/tcp
ufw allow out 80/tcp
ufw allow out 443/tcp
# SSH in if needed
ufw allow in 22/tcp comment 'SSH'
ufw --force enable
echo "[+] Profil restrictif actif. Désactiver: sudo ufw disable / sudo ufw reset"
