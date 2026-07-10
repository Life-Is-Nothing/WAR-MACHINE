#!/usr/bin/env python3
"""Brute-force helper (hydra) — ROE explicite obligatoire.

Usage (lab autorisé uniquement):
  WM_I_HAVE_AUTH=1 python3 smart_brute.py ssh <target> <userlist> <passlist>
  WM_I_HAVE_AUTH=1 python3 smart_brute.py ftp <target> <userlist> <passlist>
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path


def auth_ok() -> bool:
    return os.environ.get("WM_I_HAVE_AUTH", "").strip().lower() in ("1", "true", "yes", "oui")


def brute(service: str, target: str, user_file: str, pass_file: str) -> int:
    if not auth_ok():
        print("[!] Autorisation requise: export WM_I_HAVE_AUTH=1")
        print("[!] Uniquement sur cibles avec ROE / autorisation écrite explicite (brute-force).")
        return 2
    if not Path(user_file).is_file() or not Path(pass_file).is_file():
        print("[!] Fichier userlist ou passlist introuvable.")
        return 1
    if not shutil.which("hydra"):
        print("[!] hydra manquant dans PATH")
        return 1
    print(f"[*] Hydra {service} → {target} (ROE requis)")
    cmd = ["hydra", "-L", user_file, "-P", pass_file, f"{service}://{target}", "-t", "4", "-V"]
    return subprocess.call(cmd)


def main() -> int:
    if len(sys.argv) < 5:
        print(__doc__)
        print("Usage: smart_brute.py <ssh|ftp> <target> <userlist> <passlist>")
        return 1
    mode = sys.argv[1].lower()
    if mode not in ("ssh", "ftp"):
        print("[!] Mode inconnu (ssh|ftp)")
        return 1
    return brute(mode, sys.argv[2], sys.argv[3], sys.argv[4])


if __name__ == "__main__":
    sys.exit(main())
