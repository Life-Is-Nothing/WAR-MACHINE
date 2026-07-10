#!/usr/bin/env python3
"""Analyse des résultats WAR-MACHINE + rapport HTML/JSON/texte."""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.config import DATA_DIR, REPORTS_DIR, VERSION, ensure_dirs, sanitize_target  # noqa: E402


class AIAnalyser:
    """Heuristiques d'interprétation des sorties outils (pas un vrai LLM)."""

    def __init__(self) -> None:
        self.notes = {
            "sqli": "Injection SQL potentielle — vérifier manuellement, impact données.",
            "xss": "XSS potentielle — impact sessions / phishing interne.",
            "lfi": "LFI potentielle — lecture de fichiers sensibles.",
            "takeover": "Subdomain takeover possible — priorité haute.",
            "critical": "Sévérité critique — traiter en priorité.",
            "high": "Sévérité haute — planifier remédiation rapide.",
            "medium": "Sévérité moyenne — prioriser selon exposition.",
            "low": "Sévérité basse — backlog hygiène.",
        }

    def _read(self, path: Path) -> str:
        if not path.is_file() or path.stat().st_size == 0:
            return ""
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return ""

    def analyse_nuclei(self, path: Path) -> list[str]:
        content = self._read(path)
        if not content.strip():
            return ["[-] Aucun finding Nuclei."]
        out = []
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            sev = "info"
            low = line.lower()
            for s in ("critical", "high", "medium", "low", "info"):
                if f"[{s}]" in low or f"[{s.upper()}]" in line:
                    sev = s
                    break
            note = self.notes.get(sev, "À analyser.")
            out.append(f"[{sev.upper()}] {line}\n    → {note}")
        return out or ["[-] Nuclei: aucune ligne parsable."]

    def analyse_takeover(self, path: Path) -> list[str]:
        content = self._read(path)
        if not content.strip():
            return ["[-] Aucun takeover signalé."]
        out = []
        for line in content.splitlines():
            if re.search(r"vulnerable|takeover", line, re.I):
                out.append(f"[CRITIQUE] {line.strip()}\n    → {self.notes['takeover']}")
        return out or ["[-] Takeover: RAS."]

    def analyse_nmap(self, path: Path) -> list[str]:
        content = self._read(path)
        if not content.strip():
            return []
        out = [f"[INFO] Fichier nmap: {path.name} ({path.stat().st_size} o)"]
        if "VULNERABLE" in content.upper():
            out.append("[CRITIQUE] Script nmap vuln a signalé VULNERABLE.")
        ports = re.findall(r"(\d+)/(tcp|udp)\s+open", content)
        if ports:
            # unique preserve order
            seen = []
            for p, proto in ports:
                key = f"{p}/{proto}"
                if key not in seen:
                    seen.append(key)
            plist = ", ".join(seen[:40])
            out.append(f"[INFO] Ports ouverts: {plist}")
            sensitive = {"21", "22", "23", "445", "3389", "5900", "27017", "6379", "1433", "3306", "5432"}
            for p, _ in ports:
                if p in sensitive:
                    out.append(f"    → Port sensible exposé: {p}")
        elif re.search(r"Nmap done|scan initiated", content, re.I):
            out.append("[INFO] Scan présent mais aucun port open détecté dans le texte (scan incomplet ou filtré).")
        return out

    def analyse_ffuf(self, path: Path) -> list[str]:
        content = self._read(path)
        if not content.strip():
            return ["[-] Pas de résultats dir discovery."]
        out = []
        n = 0
        for line in content.splitlines():
            if not line.strip():
                continue
            n += 1
            low = line.lower()
            if any(x in low for x in (".env", "config", "admin", "backup", ".git", "phpinfo", "actuator", "swagger")):
                out.append(f"[ALERTE] Chemin sensible: {line.strip()}")
        if not out:
            out.append(f"[INFO] {n} chemin(s) trouvé(s) (aucun mot-clé ultra-sensible).")
        else:
            out.insert(0, f"[INFO] {n} chemin(s) total, {len(out)} alerte(s) sensible(s).")
        return out

    def analyse_subs(self, path: Path) -> list[str]:
        content = self._read(path)
        if not content.strip():
            return ["[-] Pas de sous-domaines."]
        n = len([l for l in content.splitlines() if l.strip()])
        return [f"[INFO] {n} sous-domaine(s) listé(s)."]

    def analyse_alive(self, path: Path) -> list[str]:
        content = self._read(path)
        if not content.strip():
            return ["[-] Pas d'hôtes vivants."]
        n = len([l for l in content.splitlines() if l.strip()])
        return [f"[INFO] {n} hôte(s) HTTP vivant(s)."]

    def analyse_whatweb(self, path: Path) -> list[str]:
        content = self._read(path)
        if not content.strip():
            return ["[-] Pas de fingerprint whatweb."]
        lines = [l.strip() for l in content.splitlines() if l.strip()][:15]
        return [f"[INFO] {l}" for l in lines]

    def analyse_wayback(self, path: Path, patterns: Path) -> list[str]:
        content = self._read(path)
        if not content.strip():
            return ["[-] Pas d'URLs wayback/gau."]
        n = len([l for l in content.splitlines() if l.strip()])
        out = [f"[INFO] {n} URL(s) historiques."]
        pat = self._read(patterns)
        if pat.strip():
            pn = len([l for l in pat.splitlines() if l.strip()])
            out.append(f"[ALERTE] {pn} URL(s) avec patterns sensibles (voir patterns.txt).")
            for line in pat.splitlines()[:12]:
                if line.strip():
                    out.append(f"    · {line.strip()[:160]}")
        return out

    def analyse_dns(self, path: Path) -> list[str]:
        content = self._read(path)
        if not content.strip():
            return []
        out = []
        for line in content.splitlines():
            if re.search(r"\b(MX|NS|A|AAAA|TXT|SOA)\b", line):
                out.append(f"[INFO] {line.strip()[:200]}")
        return out[:25] or [f"[INFO] dnsrecon présent ({len(content.splitlines())} lignes)."]

    def collect(self, target: str) -> dict:
        safe = sanitize_target(target)
        base = DATA_DIR / safe
        sections: dict[str, list[str]] = {
            "nmap": [],
            "nuclei": [],
            "takeover": [],
            "dirs": [],
            "subs": [],
            "alive": [],
            "whatweb": [],
            "wayback": [],
            "dns": [],
        }
        for name in (
            "nmap_vuln.txt",
            "nmap_intense.txt",
            "nmap_quick.txt",
            "nmap_stealth.txt",
            "nmap_default.txt",
        ):
            sections["nmap"].extend(self.analyse_nmap(base / name))
        if not sections["nmap"]:
            sections["nmap"] = ["[-] Aucun scan nmap trouvé."]
        sections["nuclei"] = self.analyse_nuclei(base / "vulns.txt")
        sections["takeover"] = self.analyse_takeover(base / "takeover.txt")
        sections["dirs"] = self.analyse_ffuf(base / "ffuf_results.txt")
        sections["subs"] = self.analyse_subs(base / "subs.txt")
        sections["alive"] = self.analyse_alive(base / "alive.txt")
        sections["whatweb"] = self.analyse_whatweb(base / "whatweb.txt")
        sections["wayback"] = self.analyse_wayback(base / "wayback.txt", base / "patterns.txt")
        dns_lines = self.analyse_dns(base / "dnsrecon.txt")
        if dns_lines:
            sections["dns"] = dns_lines
        else:
            sections["dns"] = ["[-] Pas de dnsrecon."]

        findings: list[str] = []
        for v in sections.values():
            findings.extend(v)

        sev = Counter()
        for line in findings:
            m = re.match(r"\[(CRITIQUE|CRITICAL|HIGH|MEDIUM|LOW|ALERTE|INFO)\]", line, re.I)
            if m:
                key = m.group(1).upper()
                if key == "CRITIQUE":
                    key = "CRITICAL"
                if key == "ALERTE":
                    key = "HIGH"
                sev[key] += 1

        return {
            "target": target,
            "dir": str(base),
            "sections": sections,
            "findings": findings,
            "severity": dict(sev),
            "generated_at": datetime.now().isoformat(timespec="seconds"),
        }

    def print_report(self, data: dict) -> None:
        t = data["target"].upper()
        print(f"\n\033[1;33m==== RAPPORT WAR-MACHINE · {t} ====\033[0m")
        print(f"Dossier: {data['dir']}")
        if data.get("severity"):
            print("Sévérités:", ", ".join(f"{k}={v}" for k, v in sorted(data["severity"].items())))
        labels = {
            "nmap": "RECON / NMAP",
            "subs": "SOUS-DOMAINES",
            "alive": "HÔTES VIVANTS",
            "whatweb": "FINGERPRINT",
            "nuclei": "NUCLEI",
            "takeover": "TAKEOVER",
            "dirs": "DIRECTORIES",
            "wayback": "WAYBACK / OSINT",
            "dns": "DNS",
        }
        for key, title in labels.items():
            print(f"\n--- [ {title} ] ---")
            for line in data["sections"].get(key) or []:
                print(line)
        print("\n\033[1;33m===============================================\033[0m\n")

    def write_json(self, data: dict) -> Path:
        ensure_dirs()
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe = sanitize_target(data["target"])[:80]
        out = REPORTS_DIR / f"wm_report_{safe}_{ts}.json"
        # serializable copy without huge duplication if needed
        payload = {
            "target": data["target"],
            "dir": data["dir"],
            "generated_at": data.get("generated_at"),
            "severity": data.get("severity", {}),
            "sections": data["sections"],
            "version": VERSION,
        }
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return out

    def write_html(self, data: dict) -> Path:
        ensure_dirs()
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe = sanitize_target(data["target"])[:80]
        out = REPORTS_DIR / f"wm_report_{safe}_{ts}.html"
        sev = data.get("severity") or {}
        chips = "".join(
            f'<span class="chip chip-{escape(k.lower())}">{escape(k)}: {v}</span>'
            for k, v in sorted(sev.items())
        ) or '<span class="chip">N/A</span>'

        blocks = ""
        for title, key in (
            ("Nmap", "nmap"),
            ("Sous-domaines", "subs"),
            ("Hôtes vivants", "alive"),
            ("Fingerprint", "whatweb"),
            ("Nuclei", "nuclei"),
            ("Takeover", "takeover"),
            ("Directories", "dirs"),
            ("Wayback / OSINT", "wayback"),
            ("DNS", "dns"),
        ):
            lines = data["sections"].get(key) or []
            body = "<br>\n".join(escape(l) for l in lines)
            blocks += f"<h2>{escape(title)}</h2><pre>{body}</pre>\n"

        html = f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>WAR-MACHINE — {escape(data['target'])}</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0b0f14;color:#e8ecf1;padding:24px;max-width:1000px;margin:0 auto}}
h1{{color:#f77f00}} h2{{color:#2fd9d0;border-bottom:1px solid #233;padding-bottom:6px}}
pre{{background:#121820;padding:14px;border-radius:8px;white-space:pre-wrap;font-size:12px;line-height:1.45}}
.meta{{color:#8b96a8;font-size:13px}}
.chip{{display:inline-block;margin:4px 6px 4px 0;padding:4px 10px;border-radius:999px;background:#1a2330;font-size:12px}}
.chip-critical,.chip-critique{{background:#5c1a1a;color:#ffb4b4}}
.chip-high,.chip-alerte{{background:#5c3a1a;color:#ffd9a8}}
.chip-medium{{background:#3a3a1a;color:#f0f0a8}}
.chip-low,.chip-info{{background:#1a2a3a;color:#a8d4ff}}
.banner{{background:#1a1208;border:1px solid #5c3a1a;padding:10px 14px;border-radius:8px;margin:12px 0;font-size:13px}}
</style></head><body>
<h1>WAR-MACHINE Report</h1>
<p class="meta">Cible: <b>{escape(data['target'])}</b> · v{VERSION} · {escape(data.get('generated_at') or datetime.now().isoformat(timespec='seconds'))}</p>
<p class="meta">Dossier: {escape(data['dir'])}</p>
<div class="banner">Usage autorisé uniquement — document confidentiel. Ne pas diffuser hors cadre d'engagement.</div>
<p>{chips}</p>
{blocks}
</body></html>"""
        out.write_text(html, encoding="utf-8")
        return out


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: ai_analyser.py <target>")
        sys.exit(1)
    target = sys.argv[1]
    ensure_dirs()
    a = AIAnalyser()
    data = a.collect(target)
    a.print_report(data)
    html = a.write_html(data)
    j = a.write_json(data)
    print(f"[+] Rapport HTML: {html}")
    print(f"[+] Rapport JSON: {j}")


if __name__ == "__main__":
    main()
