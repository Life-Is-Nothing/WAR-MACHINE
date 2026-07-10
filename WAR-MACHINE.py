#!/usr/bin/env python3
"""
WAR-MACHINE v10.1 — Authorized recon toolkit
=============================================
CLI menu + mode non-interactif pour nmap / subdomain recon / dir discovery / analysis.
Strictement réservé aux cibles autorisées.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from core.config import (  # noqa: E402
    LEGAL,
    PROFILES,
    ROOT as WM_ROOT,
    VERSION,
    ensure_dirs,
    host_only,
    is_plausible_target,
    target_dir,
)
from core.tools import inventory_by_category, readiness, which  # noqa: E402
from intelligence.deep_fuzzer import DeepFuzzer  # noqa: E402

# PATH for child processes
os.environ["PATH"] = (
    str(Path.home() / ".local" / "bin")
    + ":"
    + str(Path.home() / "go" / "bin")
    + ":"
    + os.environ.get("PATH", "")
)


def banner() -> None:
    os.system("clear" if os.name != "nt" else "cls")
    print(
        f"""
\033[1;31m
 ██     ██  █████  ██████      ███    ███  █████   ██████ ██   ██ ██ ███    ██ ███████ 
 ██     ██ ██   ██ ██   ██     ████  ████ ██   ██ ██      ██   ██ ██ ████   ██ ██      
 ██  █  ██ ███████ ██████      ██ ████ ██ ███████ ██      ███████ ██ ██ ██  ██ █████   
 ██ ███ ██ ██   ██ ██   ██     ██  ██  ██ ██   ██ ██      ██   ██ ██ ██  ██ ██ ██      
  ███ ███  ██   ██ ██   ██     ██      ██ ██   ██  ██████ ██   ██ ██ ██   ████ ███████ 
\033[0m
  \033[1;33mv{VERSION}\033[0m · Recon autorisé · \033[1;36mPATH tools OK\033[0m
  \033[0;33m{LEGAL}\033[0m
"""
    )


def confirm_auth(force: bool = False) -> bool:
    if force or os.environ.get("WM_I_HAVE_AUTH", "").strip().lower() in ("1", "true", "yes", "oui"):
        return True
    print("\n\033[1;33m[!] Confirmation d'autorisation\033[0m")
    print(LEGAL)
    a = input("J'ai l'autorisation écrite pour cette cible (oui/non): ").strip().lower()
    return a in ("oui", "o", "yes", "y")


def run_bash(script: str, *args: str) -> int:
    path = WM_ROOT / "modules" / script
    if not path.is_file():
        print(f"[!] Script manquant: {path}")
        return 1
    cmd = ["bash", str(path), *args]
    return subprocess.call(cmd)


def tools_status() -> None:
    ready, total, missing_core = readiness()
    print(f"\nOutils: {ready}/{total}")
    if missing_core:
        print(f"\033[31m  Critiques manquants: {', '.join(missing_core)}\033[0m")
    by_cat = inventory_by_category()
    for cat in sorted(by_cat):
        print(f"\n  \033[1;36m[{cat}]\033[0m")
        for name, ok in sorted(by_cat[cat].items()):
            mark = "\033[32m✓\033[0m" if ok else "\033[31m✗\033[0m"
            path = which(name) or ""
            print(f"    {mark} {name:14} {path}")


def list_reports(limit: int = 15) -> None:
    from core.config import REPORTS_DIR

    ensure_dirs()
    files = sorted(REPORTS_DIR.glob("wm_report_*.html"), key=lambda p: p.stat().st_mtime, reverse=True)
    print(f"\nRapports HTML ({min(limit, len(files))}/{len(files)}):")
    if not files:
        print("  (aucun)")
        return
    for p in files[:limit]:
        print(f"  {p}")


def list_targets() -> None:
    from core.config import DATA_DIR

    ensure_dirs()
    dirs = sorted([d for d in DATA_DIR.iterdir() if d.is_dir()], key=lambda p: p.stat().st_mtime, reverse=True)
    print(f"\nCibles scannées ({len(dirs)}):")
    if not dirs:
        print("  (aucune)")
        return
    for d in dirs[:30]:
        nfiles = sum(1 for _ in d.iterdir() if _.is_file())
        print(f"  {d.name:40} {nfiles} fichiers")


def ask_target() -> str | None:
    target = input("Cible (domaine/IP/URL): ").strip()
    if not target:
        print("[!] Cible vide.")
        return None
    if not is_plausible_target(target):
        print(f"[!] Cible douteuse: {target}")
        if input("Continuer quand même ? (oui/non): ").strip().lower() not in ("oui", "o", "yes", "y"):
            return None
    return host_only(target)


def interactive() -> None:
    ensure_dirs()
    fuzzer = DeepFuzzer()

    while True:
        banner()
        print("\033[1;32m[ RECON ]\033[0m")
        print("  1. Auto pipeline (nmap + subs + nuclei + dirs)")
        print("  2. Recon sous-domaines (subfinder/httpx/nuclei)")
        print("  3. Nmap (quick/stealth/intense/vuln)")
        print("  4. Directory discovery (ffuf)")
        print("  5. Deep discovery (wayback/gau)")
        print("  6. Analyse + rapport HTML")
        print()
        print("\033[1;33m[ LAB / OPS ]\033[0m")
        print("  7. Générateur payload lab (local)")
        print("  8. Status outils")
        print("  9. Nettoyage workspace (safe)")
        print("  r. Lister rapports HTML")
        print("  t. Lister cibles (data/)")
        print("  0. Quitter")
        print()

        cmd = input("\033[1;31mWAR-MACHINE > \033[0m").strip().lower()

        if cmd == "0":
            print("Bye.")
            break

        if cmd == "8":
            tools_status()
            input("\nEntrée…")
            continue

        if cmd == "r":
            list_reports()
            input("\nEntrée…")
            continue

        if cmd == "t":
            list_targets()
            input("\nEntrée…")
            continue

        if cmd == "9":
            run_bash("shadow/ghost_mode.sh")
            input("\nEntrée…")
            continue

        if cmd == "7":
            seed = input("Seed (vide = random): ").strip()
            print(f"\n[+] Payload lab: {fuzzer.generate_payload(seed or None)}")
            print("[i] Génération locale uniquement — pas d'envoi réseau.")
            input("\nEntrée…")
            continue

        if cmd in ("1", "2", "3", "4", "5", "6"):
            if not confirm_auth():
                print("[!] Autorisation non confirmée — annulé.")
                input("\nEntrée…")
                continue
            target = ask_target()
            if not target:
                input("\nEntrée…")
                continue

            if cmd == "1":
                profile = input("Profil [quick/standard/deep/stealth] (standard): ").strip() or "standard"
                if profile not in PROFILES:
                    print(f"[!] Profil inconnu, fallback standard. ({', '.join(PROFILES)})")
                    profile = "standard"
                run_bash("full_auto.sh", target, profile)
            elif cmd == "2":
                run_bash("obliterate.sh", target)
            elif cmd == "3":
                mode = input("Mode [quick/stealth/intense/vuln] (quick): ").strip() or "quick"
                run_bash("nmap_assault.sh", target, mode)
            elif cmd == "4":
                run_bash("dir_brute.sh", target)
            elif cmd == "5":
                run_bash("discovery/deep_discovery.sh", target)
            elif cmd == "6":
                subprocess.call(
                    [sys.executable, str(WM_ROOT / "intelligence" / "ai_analyser.py"), target]
                )
            print(f"\n[i] Data: {target_dir(target)}")
            input("\nEntrée…")
            continue

        print("[!] Commande inconnue.")
        input("\nEntrée…")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="WAR-MACHINE",
        description=f"WAR-MACHINE v{VERSION} — recon autorisé (CLI)",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    p.add_argument("--tools", action="store_true", help="Inventaire des outils et quitter")
    p.add_argument("--reports", action="store_true", help="Lister les rapports HTML")
    p.add_argument("--targets", action="store_true", help="Lister les dossiers data/")
    p.add_argument(
        "--i-have-auth",
        action="store_true",
        help="Confirmer l'autorisation écrite (requis pour --scan)",
    )
    p.add_argument(
        "--scan",
        metavar="TARGET",
        help="Lancer le pipeline auto sur TARGET (non-interactif)",
    )
    p.add_argument(
        "--profile",
        default="standard",
        choices=list(PROFILES.keys()),
        help="Profil pipeline (défaut: standard)",
    )
    p.add_argument("--nmap", metavar="TARGET", help="Nmap seul")
    p.add_argument(
        "--nmap-mode",
        default="quick",
        choices=["quick", "stealth", "intense", "vuln"],
        help="Mode nmap",
    )
    p.add_argument("--recon", metavar="TARGET", help="Recon sous-domaines + nuclei")
    p.add_argument("--dirs", metavar="TARGET", help="Directory discovery")
    p.add_argument("--wayback", metavar="TARGET", help="Deep discovery wayback/gau")
    p.add_argument("--analyse", metavar="TARGET", help="Analyse + rapport HTML")
    return p


def main(argv: list[str] | None = None) -> int:
    ensure_dirs()
    argv = list(sys.argv[1:] if argv is None else argv)

    # no args → interactive
    if not argv:
        try:
            interactive()
        except KeyboardInterrupt:
            print("\nInterrupted.")
            return 130
        return 0

    args = build_parser().parse_args(argv)

    if args.tools:
        tools_status()
        return 0
    if args.reports:
        list_reports()
        return 0
    if args.targets:
        list_targets()
        return 0

    def need_auth() -> bool:
        if args.i_have_auth or os.environ.get("WM_I_HAVE_AUTH", "").strip().lower() in (
            "1",
            "true",
            "yes",
            "oui",
        ):
            return True
        print("[!] Pour les scans non-interactifs: --i-have-auth (autorisation écrite requise)")
        return False

    def run_scan(target: str, fn) -> int:
        if not is_plausible_target(target):
            print(f"[!] Cible invalide: {target}")
            return 2
        t = host_only(target)
        return fn(t)

    if args.scan:
        if not need_auth():
            return 2
        return run_scan(args.scan, lambda t: run_bash("full_auto.sh", t, args.profile))

    if args.nmap:
        if not need_auth():
            return 2
        return run_scan(args.nmap, lambda t: run_bash("nmap_assault.sh", t, args.nmap_mode))

    if args.recon:
        if not need_auth():
            return 2
        return run_scan(args.recon, lambda t: run_bash("obliterate.sh", t))

    if args.dirs:
        if not need_auth():
            return 2
        return run_scan(args.dirs, lambda t: run_bash("dir_brute.sh", t))

    if args.wayback:
        if not need_auth():
            return 2
        return run_scan(args.wayback, lambda t: run_bash("discovery/deep_discovery.sh", t))

    if args.analyse:
        t = host_only(args.analyse)
        return subprocess.call([sys.executable, str(WM_ROOT / "intelligence" / "ai_analyser.py"), t])

    build_parser().print_help()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)
