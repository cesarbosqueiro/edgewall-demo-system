#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# shellcheck source=./alert.sh
source "$ROOT/agent/alert.sh"
# shellcheck source=./analyze.sh
source "$ROOT/agent/analyze.sh"

LOG="${1:-$ROOT/data/access.log}"
WATCH_INTERVAL="${WATCH_INTERVAL:-5}"

if [[ ! -e "$LOG" ]]; then
  warn "Log não encontrado: $LOG (gere com 'make baseline' primeiro)"
  exit 1
fi

clear
info "Modo live — analisando $LOG a cada ${WATCH_INTERVAL}s. Ctrl+C para sair."
echo

while true; do
  printf "\n%s── %s ──%s\n" "$C_DIM" "$(date '+%H:%M:%S')" "$C_RST"
  tail -n 5 "$LOG" | awk '{printf "  %s %s %s\n", $1, $6$7, $9}' | sed 's/"//g'
  run_analysis "$LOG"
  sleep "$WATCH_INTERVAL"
done
