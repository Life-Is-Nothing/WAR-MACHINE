# WAR-MACHINE v10.1

[![Python](https://img.shields.io/badge/Python-3.10+-blue)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Ethics](https://img.shields.io/badge/Use-Authorized%20only-orange)](README.md)

Toolkit de **reconnaissance autorisée** (CLI).  
Refonte éthique : chemins relatifs, détection d’outils, rapports HTML/JSON, garde-fou d’autorisation, modules agressifs neutralisés.

Toolkit de **reconnaissance autorisée** (CLI).  
Refonte éthique : chemins relatifs, détection d’outils, rapports HTML/JSON, garde-fou d’autorisation, modules agressifs neutralisés.

## ⚠ Éthique

- **Uniquement** cibles avec autorisation écrite  
- Pas d’attaque hors scope, pas de wipe logs système, pas de spoof identité  
- Brute-force / hydra : module séparé + `WM_I_HAVE_AUTH=1` + ROE explicite  
- `identity_rotate` et `sleeper_gen` sont **désactivés**

## Lancement

```bash
cd ~/WAR-MACHINE
export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"

# Menu interactif
python3 WAR-MACHINE.py

# Non-interactif (autorisation explicite requise)
python3 WAR-MACHINE.py --tools
python3 WAR-MACHINE.py --targets
python3 WAR-MACHINE.py --reports
python3 WAR-MACHINE.py --i-have-auth --scan example.com --profile quick
python3 WAR-MACHINE.py --i-have-auth --nmap 192.168.1.1 --nmap-mode quick
python3 WAR-MACHINE.py --analyse example.com
```

Variable d’environnement équivalente : `WM_I_HAVE_AUTH=1`.

## Menu interactif

| Touche | Action |
|--------|--------|
| 1 | Pipeline auto (`quick` / `standard` / `deep` / `stealth`) |
| 2 | Recon sous-domaines + httpx + nuclei + whatweb |
| 3 | Nmap |
| 4 | Dir discovery (ffuf) |
| 5 | Wayback / gau |
| 6 | Analyse + rapport HTML/JSON |
| 7 | Payload lab (local) |
| 8 | Status outils (par catégorie) |
| 9 | Nettoyage workspace (safe) |
| r / t | Lister rapports / cibles |
| 0 | Quitter |

## Profils pipeline

| Profil | Nmap | Dirs | Wayback | Nuclei |
|--------|------|------|---------|--------|
| quick | quick | non | non | oui |
| standard | vuln | oui | non | oui |
| deep | intense | oui | oui | oui |
| stealth | stealth | non | non | non |

## Sorties

- Données : `data/<cible>/` (+ `summary.json` après pipeline)  
- Rapports : `reports/wm_report_*.html` et `.json`  
- Logs : `logs/wm.log`

## Outils (PATH)

`nmap`, `subfinder`, `httpx`, `nuclei`, `ffuf`, `gobuster`, `waybackurls`, `gau`, `assetfinder`, `findomain`, `subjack`, `katana`, `whatweb`, `dnsrecon`…

Pack OSINT : `bash ~/tools/osint/install-useful.sh`

## Structure

```
WAR-MACHINE/
  WAR-MACHINE.py      # menu + CLI
  core/               # config + tools
  modules/            # scripts bash recon
  intelligence/       # analyse + rapport
  data/               # résultats par cible
  reports/            # HTML / JSON
  logs/               # journal léger
```
