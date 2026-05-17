#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# shellcheck source=../lib/log_gen.sh
source "$PROJECT_ROOT/lib/log_gen.sh"

BASELINE_DURATION="${BASELINE_DURATION:-300}"
BASELINE_RPS="${BASELINE_RPS:-5}"
SCRAPE_PAGES="${SCRAPE_PAGES:-250}"
SCRAPE_WINDOW="${SCRAPE_WINDOW:-252}"
SCRAPE_ATTACKER_IP="${SCRAPE_ATTACKER_IP:-198.51.100.7}"
SCRAPE_USER_AGENT="${SCRAPE_USER_AGENT:-python-requests/2.28.0}"

OUTPUT_LOG="$PROJECT_ROOT/data/access.log"
mkdir -p "$PROJECT_ROOT/data"
: >"$OUTPUT_LOG"

now_epoch=$(date +%s)
baseline_start=$((now_epoch - BASELINE_DURATION - SCRAPE_WINDOW))
scrape_start=$((now_epoch - SCRAPE_WINDOW))
baseline_lines=$((BASELINE_DURATION * BASELINE_RPS))

gen_normal_traffic "$baseline_lines" "$baseline_start" "$BASELINE_DURATION" "$OUTPUT_LOG"
gen_scrape_traffic "$SCRAPE_PAGES" "$scrape_start" "$SCRAPE_WINDOW" "$OUTPUT_LOG" "$SCRAPE_ATTACKER_IP" "$SCRAPE_USER_AGENT"

echo "$OUTPUT_LOG"
