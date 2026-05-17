#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# shellcheck source=../lib/log_gen.sh
source "$PROJECT_ROOT/lib/log_gen.sh"

BASELINE_DURATION="${BASELINE_DURATION:-300}"
BASELINE_RPS="${BASELINE_RPS:-5}"
DDOS_RPS="${DDOS_RPS:-500}"
DDOS_WINDOW="${DDOS_WINDOW:-60}"
DDOS_ATTACKER_IPS="${DDOS_ATTACKER_IPS:-192.168.1.45,10.0.0.23,172.16.5.99}"

OUTPUT_LOG="$PROJECT_ROOT/data/access.log"
mkdir -p "$PROJECT_ROOT/data"
: >"$OUTPUT_LOG"

now_epoch=$(date +%s)
baseline_start=$((now_epoch - BASELINE_DURATION - DDOS_WINDOW))
ddos_start=$((now_epoch - DDOS_WINDOW))
baseline_lines=$((BASELINE_DURATION * BASELINE_RPS))
ddos_lines=$((DDOS_RPS * DDOS_WINDOW))

gen_normal_traffic "$baseline_lines" "$baseline_start" "$BASELINE_DURATION" "$OUTPUT_LOG"
gen_ddos_traffic "$ddos_lines" "$ddos_start" "$DDOS_WINDOW" "$OUTPUT_LOG" "$DDOS_ATTACKER_IPS"

echo "$OUTPUT_LOG"
