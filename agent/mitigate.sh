#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# shellcheck source=./alert.sh
source "$PROJECT_ROOT/agent/alert.sh"

EXPORT_DIR="${EXPORT_DIR:-$PROJECT_ROOT/exports}"
DATA_DIR="${DATA_DIR:-$PROJECT_ROOT/data}"
BLOCKLIST_FILE="${BLOCKLIST_FILE:-$DATA_DIR/nftables_blocklist.txt}"
NFT_TABLE="${NFT_TABLE:-inet filter}"
NFT_SET="${NFT_SET:-blocklist}"
BLOCK_TTL_SECONDS="${BLOCK_TTL_SECONDS:-3600}"

EXPORT_LABEL="${1:-}"
SNAPSHOT_JSON="${2:-}"

if [[ -z "$SNAPSHOT_JSON" ]]; then
  if [[ -n "$EXPORT_LABEL" ]]; then
    SNAPSHOT_JSON="$EXPORT_DIR/${EXPORT_LABEL}_latest.json"
  else
    SNAPSHOT_JSON="$(ls -t "$EXPORT_DIR"/*_latest.json 2>/dev/null | head -1 || true)"
  fi
fi

if [[ ! -s "$SNAPSHOT_JSON" ]]; then
  warn "Snapshot não encontrado: $SNAPSHOT_JSON (rode um cenário primeiro)"
  exit 1
fi

if [[ -z "$EXPORT_LABEL" ]]; then
  EXPORT_LABEL="$(basename "$SNAPSHOT_JSON" _latest.json)"
fi

extract_alert_section() {
  local section="$1" json="$2"
  gawk -v key="\"$section\"" '
    in_alerts && $0 ~ key { in_section = 1; brace = 0 }
    in_section {
      print
      for (i = 1; i <= length($0); i++) {
        ch = substr($0, i, 1)
        if (ch == "{") brace++
        else if (ch == "}") { brace--; if (brace == 0) { in_section = 0; next_done = 1 } }
      }
      if (next_done) { in_section = 0; next_done = 0 }
    }
    /"alerts":/ { in_alerts = 1 }
  ' "$json"
}

extract_ips() {
  grep -oE '([0-9]+\.){3}[0-9]+' | sort -u
}

extract_severity_from() {
  local block="$1"
  grep -oE '"severity":[[:space:]]*"[^"]+"' <<<"$block" | head -1 | sed -E 's/.*"([^"]+)"$/\1/'
}

now_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
now_human="$(date '+%Y-%m-%d %H:%M:%S')"
mkdir -p "$DATA_DIR" "$EXPORT_DIR"
: >"$DATA_DIR/.mitigation_actions.tmp"

apply_block() {
  local trigger="$1" severity="$2" reason="$3"; shift 3
  local ips=("$@")
  (( ${#ips[@]} == 0 )) && return 0

  local ip_list_pretty
  printf -v ip_list_pretty '%s, ' "${ips[@]}"
  ip_list_pretty="${ip_list_pretty%, }"
  local nft_cmd="nft add element $NFT_TABLE $NFT_SET { $ip_list_pretty }"

  printf "\n%s[MITIGATION]%s Bloqueio aplicado\n" "$C_RED" "$C_RST"
  printf "%sTrigger  :%s %s (%s)\n"    "$C_DIM" "$C_RST" "$trigger" "$severity"
  printf "%sIPs      :%s %s\n"         "$C_DIM" "$C_RST" "$ip_list_pretty"
  printf "%sAção     :%s %s\n"         "$C_DIM" "$C_RST" "$nft_cmd"
  printf "%sTTL      :%s %ss\n"        "$C_DIM" "$C_RST" "$BLOCK_TTL_SECONDS"
  printf "%sMotivo   :%s %s\n"         "$C_DIM" "$C_RST" "$reason"

  for ip in "${ips[@]}"; do
    printf "%s\t%s\t%s\t%s\t%s\n" "$now_iso" "$ip" "$trigger" "$severity" "$reason" \
      >>"$BLOCKLIST_FILE"
    printf '    { "ip": "%s", "trigger": "%s", "severity": "%s", "reason": "%s" },\n' \
      "$ip" "$trigger" "$severity" "$reason" \
      >>"$DATA_DIR/.mitigation_actions.tmp"
  done
}

ddos_block="$(extract_alert_section ddos "$SNAPSHOT_JSON" || true)"
brute_block="$(extract_alert_section brute_force "$SNAPSHOT_JSON" || true)"
scrape_block="$(extract_alert_section scraping "$SNAPSHOT_JSON" || true)"

actions_taken=0

if [[ -n "$ddos_block" ]]; then
  mapfile -t ddos_ips < <(printf "%s\n" "$ddos_block" | extract_ips)
  if (( ${#ddos_ips[@]} > 0 )); then
    severity="$(extract_severity_from "$ddos_block")"
    apply_block "DDoS" "${severity:-CRITICAL}" "Volume anormal acima do baseline" "${ddos_ips[@]}"
    actions_taken=$((actions_taken + 1))
  fi
fi

if [[ -n "$brute_block" ]]; then
  mapfile -t brute_ips < <(printf "%s\n" "$brute_block" | extract_ips)
  if (( ${#brute_ips[@]} > 0 )); then
    severity="$(extract_severity_from "$brute_block")"
    apply_block "Brute Force" "${severity:-HIGH}" "Falhas repetidas em POST /login" "${brute_ips[@]}"
    actions_taken=$((actions_taken + 1))
  fi
fi

if [[ -n "$scrape_block" ]]; then
  mapfile -t scrape_ips < <(printf "%s\n" "$scrape_block" | extract_ips)
  if (( ${#scrape_ips[@]} > 0 )); then
    severity="$(extract_severity_from "$scrape_block")"
    apply_block "Scraping" "${severity:-MEDIUM}" "User-agent automatizado em alto volume" "${scrape_ips[@]}"
    actions_taken=$((actions_taken + 1))
  fi
fi

if (( actions_taken == 0 )); then
  echo
  ok "Nenhuma anomalia ativa — nada a bloquear."
  rm -f "$DATA_DIR/.mitigation_actions.tmp"
  exit 0
fi

active_blocks="$(wc -l <"$BLOCKLIST_FILE" | tr -d ' ')"
echo
info "Blocklist nftables (mock): $BLOCKLIST_FILE"
info "Total de IPs ativos no set '$NFT_SET': $active_blocks"

mitigation_json="$EXPORT_DIR/mitigation_${EXPORT_LABEL:-latest}_$(date -u +%Y%m%dT%H%M%SZ).json"
mitigation_latest="$EXPORT_DIR/mitigation_latest.json"

{
  printf '{\n'
  printf '  "generated_at": "%s",\n' "$now_iso"
  printf '  "source_snapshot": "%s",\n' "$SNAPSHOT_JSON"
  printf '  "nft_table": "%s",\n' "$NFT_TABLE"
  printf '  "nft_set": "%s",\n' "$NFT_SET"
  printf '  "ttl_seconds": %s,\n' "$BLOCK_TTL_SECONDS"
  printf '  "total_active_ips": %s,\n' "$active_blocks"
  printf '  "actions": [\n'
  sed '$ s/,$//' "$DATA_DIR/.mitigation_actions.tmp"
  printf '  ]\n'
  printf '}\n'
} >"$mitigation_json"

cp "$mitigation_json" "$mitigation_latest"
rm -f "$DATA_DIR/.mitigation_actions.tmp"

info "Ação registrada: $mitigation_json"
