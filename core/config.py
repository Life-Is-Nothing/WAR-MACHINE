"""Configuration WAR-MACHINE v10.1 — recon autorisé uniquement."""
from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("WM_DATA", ROOT / "data"))
LOGS_DIR = Path(os.environ.get("WM_LOGS", ROOT / "logs"))
REPORTS_DIR = Path(os.environ.get("WM_REPORTS", ROOT / "reports"))
PAYLOADS_DIR = ROOT / "payloads"

VERSION = "10.1.0"
APP_NAME = "WAR-MACHINE"
TAGLINE = "Authorized recon & assessment toolkit"

LEGAL = (
    "Usage STRICTEMENT réservé aux cibles pour lesquelles tu as une autorisation écrite. "
    "Tout scan hors scope est illégal. Pas d'attaque, pas de doxing, pas de destruction."
)

# Extra PATH for user tools
EXTRA_PATHS = [
    Path.home() / ".local" / "bin",
    Path.home() / "go" / "bin",
]

WORDLISTS = [
    Path.home() / "tools" / "SecLists" / "Discovery" / "Web-Content" / "common.txt",
    Path.home() / "harmattan-pt" / "wordlists" / "common-paths.txt",
    Path("/usr/share/wordlists/dirb/common.txt"),
    Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
]

# Pipeline profiles → nmap mode + flags
PROFILES = {
    "quick": {"nmap": "quick", "dirs": False, "wayback": False, "whatweb": True, "nuclei": True},
    "standard": {"nmap": "vuln", "dirs": True, "wayback": False, "whatweb": True, "nuclei": True},
    "deep": {"nmap": "intense", "dirs": True, "wayback": True, "whatweb": True, "nuclei": True},
    "stealth": {"nmap": "stealth", "dirs": False, "wayback": False, "whatweb": False, "nuclei": False},
}


def ensure_dirs() -> None:
    for d in (DATA_DIR, LOGS_DIR, REPORTS_DIR, PAYLOADS_DIR):
        d.mkdir(parents=True, exist_ok=True)


def host_only(target: str) -> str:
    """Host:port for scanners (no scheme/path)."""
    t = (target or "").strip()
    t = re.sub(r"^https?://", "", t, flags=re.I)
    t = t.split("/")[0].split("?")[0].split("#")[0]
    if "@" in t:
        t = t.rsplit("@", 1)[-1]
    return t or target


def sanitize_target(target: str) -> str:
    """Strip scheme/path and keep a filesystem-safe host/IP label."""
    t = host_only(target)
    t = t.replace(":", "_")  # port → underscore for paths
    safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in t)[:120]
    return safe or "unknown"


def target_dir(target: str) -> Path:
    """Sanitize target for filesystem path."""
    safe = sanitize_target(target)
    p = DATA_DIR / safe
    p.mkdir(parents=True, exist_ok=True)
    return p


def resolve_wordlist() -> Path:
    for w in WORDLISTS:
        if w.is_file() and w.stat().st_size > 50:
            return w
    # fallback mini
    mini = DATA_DIR / "mini_wordlist.txt"
    if not mini.exists():
        mini.write_text(
            "admin\nlogin\napi\nbackup\nconfig\n.env\n.git\nwp-admin\nphpmyadmin\nv1\nrobots.txt\n",
            encoding="utf-8",
        )
    return mini


def is_plausible_target(target: str) -> bool:
    """Lightweight sanity check (domain / IP / hostname)."""
    h = host_only(target)
    if not h or len(h) > 253:
        return False
    # IPv4
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?", h):
        return True
    # IPv6 rough
    if ":" in h and re.search(r"[0-9a-fA-F]", h):
        return True
    # hostname / domain
    if re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", h.split(":")[0]):
        return True
    return False
