#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# shellcheck source=../lib/log_gen.sh
source "$PROJECT_ROOT/lib/log_gen.sh"

BASELINE_DURATION="${BASELINE_DURATION:-300}"
BASELINE_RPS="${BASELINE_RPS:-5}"

OUTPUT_LOG="$PROJECT_ROOT/data/access.log"
mkdir -p "$PROJECT_ROOT/data"
: >"$OUTPUT_LOG"

now_epoch=$(date +%s)
baseline_start=$((now_epoch - BASELINE_DURATION))
baseline_lines=$((BASELINE_DURATION * BASELINE_RPS))

gen_normal_traffic "$baseline_lines" "$baseline_start" "$BASELINE_DURATION" "$OUTPUT_LOG"

echo "$OUTPUT_LOG"
