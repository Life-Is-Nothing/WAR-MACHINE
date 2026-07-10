"""Tool detection for WAR-MACHINE."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from core.config import EXTRA_PATHS

# name → category (for status display)
TOOL_CATALOG: dict[str, str] = {
    "nmap": "scan",
    "masscan": "scan",
    "subfinder": "recon",
    "assetfinder": "recon",
    "findomain": "recon",
    "amass": "recon",
    "httpx": "recon",
    "whatweb": "recon",
    "nuclei": "vuln",
    "ffuf": "web",
    "gobuster": "web",
    "katana": "web",
    "waybackurls": "osint",
    "gau": "osint",
    "subjack": "vuln",
    "dnsrecon": "dns",
    "dnstwist": "dns",
    "hydra": "auth",
    "curl": "core",
    "jq": "core",
    "proxychains4": "opsec",
    "bettercap": "network",
}


def ensure_path() -> None:
    parts = os.environ.get("PATH", "").split(":")
    for p in EXTRA_PATHS:
        s = str(p)
        if p.is_dir() and s not in parts:
            parts.insert(0, s)
    os.environ["PATH"] = ":".join(parts)


ensure_path()


def which(name: str) -> str | None:
    ensure_path()
    p = shutil.which(name)
    if p:
        return p
    for base in EXTRA_PATHS:
        cand = base / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def inventory() -> dict[str, bool]:
    return {n: which(n) is not None for n in TOOL_CATALOG}


def inventory_by_category() -> dict[str, dict[str, bool]]:
    inv = inventory()
    out: dict[str, dict[str, bool]] = {}
    for name, cat in TOOL_CATALOG.items():
        out.setdefault(cat, {})[name] = inv.get(name, False)
    return out


def require(name: str) -> str:
    p = which(name)
    if not p:
        raise FileNotFoundError(f"Outil manquant: {name} (installe-le ou ajoute-le au PATH)")
    return p


def readiness() -> tuple[int, int, list[str]]:
    """Return (ready, total, missing_core)."""
    inv = inventory()
    ready = sum(1 for v in inv.values() if v)
    core = ["nmap", "curl"]
    missing_core = [c for c in core if not inv.get(c)]
    return ready, len(inv), missing_core
