#!/usr/bin/env bash
# Common helpers for WAR-MACHINE modules
# shellcheck disable=SC2034

WM_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="${HOME}/.local/bin:${HOME}/go/bin:${PATH}"
export WM_ROOT

# Colors
RED='\033[0;31m'
GRN='\033[0;32m'
YLW='\033[1;33m'
CYN='\033[0;36m'
NC='\033[0m'

wm_need() {
  if ! command -v "$1" &>/dev/null; then
    echo -e "${YLW}[!] manquant: $1 — étape ignorée${NC}"
    return 1
  fi
  return 0
}

# host only (no scheme/path), keep port if present
wm_host() {
  local t="$1"
  t="${t#http://}"
  t="${t#https://}"
  t="${t%%/*}"
  t="${t%%\?*}"
  t="${t%%#*}"
  if [[ "$t" == *"@"* ]]; then
    t="${t##*@}"
  fi
  echo "$t"
}

# filesystem-safe label (port separator : → _)
wm_safe_name() {
  local t
  t=$(wm_host "$1")
  t="${t//:/_}"
  t=$(echo "$t" | tr -cd 'A-Za-z0-9._-')
  [[ -z "$t" ]] && t="unknown"
  echo "$t"
}

wm_target_dir() {
  local t="$1"
  local safe
  safe=$(wm_safe_name "$t")
  local d="${WM_ROOT}/data/${safe}"
  mkdir -p "$d"
  echo "$d"
}

wm_wordlist() {
  local candidates=(
    "${HOME}/tools/SecLists/Discovery/Web-Content/common.txt"
    "${HOME}/harmattan-pt/wordlists/common-paths.txt"
    "/usr/share/wordlists/dirb/common.txt"
    "/usr/share/seclists/Discovery/Web-Content/common.txt"
  )
  for w in "${candidates[@]}"; do
    if [[ -f "$w" && -s "$w" ]]; then
      echo "$w"
      return 0
    fi
  done
  local mini="${WM_ROOT}/data/mini_wordlist.txt"
  printf '%s\n' admin login api backup config .env .git wp-admin robots.txt phpmyadmin v1 >"$mini"
  echo "$mini"
}

wm_normalize_url() {
  local t="$1"
  if [[ "$t" == http://* || "$t" == https://* ]]; then
    echo "$t"
  else
    echo "https://$t"
  fi
}

# Reject empty / nonsense targets early
wm_validate_target() {
  local h
  h=$(wm_host "$1")
  if [[ -z "$h" || ${#h} -gt 253 ]]; then
    echo -e "${RED}[!] Cible invalide: '$1'${NC}" >&2
    return 1
  fi
  return 0
}

wm_log() {
  echo -e "${CYN}[*]${NC} $*"
}

wm_ok() {
  echo -e "${GRN}[+]${NC} $*"
}

wm_warn() {
  echo -e "${YLW}[!]${NC} $*"
}

wm_err() {
  echo -e "${RED}[-]${NC} $*" >&2
}

# Timestamped line into logs/
wm_filelog() {
  local msg="$*"
  mkdir -p "${WM_ROOT}/logs"
  printf '%s %s\n' "$(date -Iseconds 2>/dev/null || date)" "$msg" >>"${WM_ROOT}/logs/wm.log"
}
