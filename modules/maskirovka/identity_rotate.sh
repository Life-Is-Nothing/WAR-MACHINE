#!/usr/bin/env bash
# MASKIROVKA — DÉSACTIVÉ en mode éthique WAR-MACHINE v10+
# Ancienne version changeait hostname/MAC et purgait journald (dangereux / illégal hors lab).
set -euo pipefail

echo "[!] identity_rotate.sh est désactivé."
echo "[i] WAR-MACHINE ne spoof plus l'identité système ni ne purge /var/log."
echo "[i] Pour un lab local isolé, utilise un VM/container dédié — pas ta machine de prod."
exit 1
