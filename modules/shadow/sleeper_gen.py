#!/usr/bin/env python3
"""Sleeper / reverse shell generator — DÉSACTIVÉ hors lab contrôlé.

WAR-MACHINE v10.1 ne génère plus de reverse shells par défaut.
Utilise un lab CTF / VM isolée et des outils dédiés si ton ROE l'autorise.
"""
from __future__ import annotations

import sys


def main() -> int:
    print("[!] sleeper_gen.py désactivé dans WAR-MACHINE éthique.")
    print("[i] Pas de génération de reverse shell depuis ce toolkit.")
    print("[i] Pour un lab autorisé: génère manuellement dans un environnement isolé.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
