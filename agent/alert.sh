#!/usr/bin/env bash
set -euo pipefail

ALERT_PREFIX="${ALERT_PREFIX:-[ALERTA]}"

C_RED=$'\033[1;31m'
C_YEL=$'\033[1;33m'
C_BLU=$'\033[1;34m'
C_GRN=$'\033[1;32m'
C_DIM=$'\033[2m'
C_RST=$'\033[0m'

sev_color() {
  case "$1" in
    CRITICAL) printf "%s" "$C_RED" ;;
    HIGH)    printf "%s" "$C_YEL" ;;
    MEDIUM)   printf "%s" "$C_BLU" ;;
    *)       printf "%s" "$C_GRN" ;;
  esac
}

print_alert() {
  local title="$1" tipo="$2" sev="$3"; shift 3
  local color reset
  color="$(sev_color "$sev")"
  reset="$C_RST"
  local horario
  horario="$(date '+%Y-%m-%d %H:%M:%S')"

  printf "\n%s%s %s%s\n" "$color" "$ALERT_PREFIX" "$title" "$reset"
  printf "%sTipo     :%s %s\n" "$C_DIM" "$reset" "$tipo"
  printf "%sSeveridade:%s %s%s%s\n" "$C_DIM" "$reset" "$color" "$sev" "$reset"
  printf "%sHorário  :%s %s\n" "$C_DIM" "$reset" "$horario"
  while (($# > 0)); do
    printf "%s%-9s:%s %s\n" "$C_DIM" "$1" "$reset" "$2"
    shift 2
  done
  echo
}

alert_ddos() {
  local ips="$1" volume="$2" baseline="$3"
  print_alert "Tráfego anormal detectado" "DDoS" "CRITICAL" \
    "IPs" "$ips" \
    "Volume" "$volume req/min (baseline: $baseline req/min)"
}

alert_brute() {
  local ip="$1" attempts="$2" duration="$3"
  print_alert "Tentativa de ataque detectada" "Brute Force" "HIGH" \
    "IP" "$ip" \
    "Endpoint" "POST /login" \
    "Tentativas" "$attempts em $duration"
}

alert_scraping() {
  local ip="$1" ua="$2" pages="$3" duration="$4"
  print_alert "Comportamento suspeito detectado" "Scraping" "MEDIUM" \
    "IP" "$ip" \
    "User-Agent" "$ua" \
    "Páginas" "$pages em $duration"
}

info() { printf "%s[INFO]%s %s\n" "$C_GRN" "$C_RST" "$*"; }
warn() { printf "%s[WARN]%s %s\n" "$C_YEL" "$C_RST" "$*"; }
ok()   { printf "%s[OK]%s %s\n" "$C_GRN" "$C_RST" "$*"; }
