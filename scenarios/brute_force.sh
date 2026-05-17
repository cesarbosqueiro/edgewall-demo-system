#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# shellcheck source=../lib/log_gen.sh
source "$PROJECT_ROOT/lib/log_gen.sh"

BASELINE_DURATION="${BASELINE_DURATION:-300}"
BASELINE_RPS="${BASELINE_RPS:-5}"
BRUTE_ATTEMPTS="${BRUTE_ATTEMPTS:-100}"
BRUTE_WINDOW="${BRUTE_WINDOW:-102}"
BRUTE_ATTACKER_IP="${BRUTE_ATTACKER_IP:-203.0.113.42}"

OUTPUT_LOG="$PROJECT_ROOT/data/access.log"
mkdir -p "$PROJECT_ROOT/data"
: >"$OUTPUT_LOG"

now_epoch=$(date +%s)
baseline_start=$((now_epoch - BASELINE_DURATION - BRUTE_WINDOW))
brute_start=$((now_epoch - BRUTE_WINDOW))
baseline_lines=$((BASELINE_DURATION * BASELINE_RPS))

gen_normal_traffic "$baseline_lines" "$baseline_start" "$BASELINE_DURATION" "$OUTPUT_LOG"
gen_brute_traffic "$BRUTE_ATTEMPTS" "$brute_start" "$BRUTE_WINDOW" "$OUTPUT_LOG" "$BRUTE_ATTACKER_IP"

echo "$OUTPUT_LOG"
