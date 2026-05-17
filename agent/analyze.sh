#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# shellcheck source=./alert.sh
source "$PROJECT_ROOT/agent/alert.sh"

AWK_BIN="${AWK_BIN:-gawk}"

DDOS_FACTOR="${DDOS_FACTOR:-10}"
BRUTE_THRESHOLD="${BRUTE_THRESHOLD:-20}"
BRUTE_WINDOW_SEC="${BRUTE_WINDOW_SEC:-120}"
SCRAPE_THRESHOLD="${SCRAPE_THRESHOLD:-100}"

LOG_FILE="${1:-$PROJECT_ROOT/data/access.log}"
EXPORT_DIR="${EXPORT_DIR:-$PROJECT_ROOT/exports}"
EXPORT_LABEL="${EXPORT_LABEL:-analysis}"

ANALYZER_AWK='
function month_to_num(month_name,    M) {
  M["Jan"]=1;M["Feb"]=2;M["Mar"]=3;M["Apr"]=4;M["May"]=5;M["Jun"]=6
  M["Jul"]=7;M["Aug"]=8;M["Sep"]=9;M["Oct"]=10;M["Nov"]=11;M["Dec"]=12
  return M[month_name]
}

function parse_epoch(raw_ts,    parts) {
  gsub(/[:\/]/, " ", raw_ts)
  sub(/ \+.*/, "", raw_ts)
  split(raw_ts, parts, " ")
  return mktime(sprintf("%d %02d %02d %02d %02d %02d",
    parts[3], month_to_num(parts[2]), parts[1], parts[4], parts[5], parts[6]))
}

function format_duration(seconds) {
  return sprintf("%dm%02ds", int(seconds / 60), seconds % 60)
}

function json_escape(raw_string,    escaped) {
  escaped = raw_string
  gsub(/\\/, "\\\\", escaped)
  gsub(/"/,  "\\\"", escaped)
  gsub(/\t/, "\\t",  escaped)
  gsub(/\r/, "\\r",  escaped)
  gsub(/\n/, "\\n",  escaped)
  return escaped
}

function jq(key, value) { return sprintf("\"%s\": \"%s\"", key, json_escape(value)) }
function jn(key, value) { return sprintf("\"%s\": %s",     key, value) }

{
  total_requests++

  client_ip = $1
  status_code = $9
  if (status_code ~ /^[45]/) error_count++

  ip_request_count[client_ip]++

  match($0, /\[[^]]+\]/)
  raw_timestamp = substr($0, RSTART+1, RLENGTH-2)
  minute_bucket = raw_timestamp
  sub(/:[0-9][0-9] .*/, "", minute_bucket)
  minute_request_count[minute_bucket]++
  minute_ip_count[minute_bucket, client_ip]++
  minute_ip_seen[minute_bucket, client_ip] = 1

  match($0, /"[A-Z]+ [^ ]+/)
  request_line = substr($0, RSTART+1, RLENGTH-1)
  endpoint_count[request_line]++

  http_method = $6
  sub(/^"/, "", http_method)
  request_path = $7

  match($0, /"[^"]*"$/)
  user_agent = substr($0, RSTART+1, RLENGTH-2)

  if (http_method == "POST" && request_path == "/login" && (status_code == 401 || status_code == 403)) {
    brute_fail_count[client_ip]++
    brute_event_epoch[client_ip, brute_fail_count[client_ip]] = parse_epoch(raw_timestamp)
  }

  if (http_method == "GET" && user_agent ~ /(python-requests|Scrapy|Go-http-client|wget|libwww)/) {
    scrape_request_count[client_ip]++
    scrape_user_agent[client_ip] = user_agent
    scrape_epoch = parse_epoch(raw_timestamp)
    if (!(client_ip in scrape_first_epoch) || scrape_epoch < scrape_first_epoch[client_ip])
      scrape_first_epoch[client_ip] = scrape_epoch
    if (scrape_epoch > scrape_last_epoch[client_ip]) scrape_last_epoch[client_ip] = scrape_epoch
  }
}

END {
  if (total_requests == 0) exit

  error_rate_pct = (error_count / total_requests) * 100

  bucket_count = 0
  peak_minute_count = 0
  peak_minute_key = ""
  for (bucket in minute_request_count) {
    bucket_values[++bucket_count] = minute_request_count[bucket]
    if (minute_request_count[bucket] > peak_minute_count) {
      peak_minute_count = minute_request_count[bucket]
      peak_minute_key = bucket
    }
  }
  for (i = 1; i <= bucket_count; i++)
    for (j = i+1; j <= bucket_count; j++)
      if (bucket_values[i] > bucket_values[j]) {
        tmp = bucket_values[i]; bucket_values[i] = bucket_values[j]; bucket_values[j] = tmp
      }
  baseline_rpm = (bucket_count > 0) ? bucket_values[int((bucket_count + 1) / 2)] : 0

  printf "SUMMARY\t%d\t%.2f\t%d\n", total_requests, error_rate_pct, baseline_rpm

  ip_sorted_count = 0
  for (ip in ip_request_count) ip_sorted_keys[++ip_sorted_count] = ip
  for (i = 1; i <= ip_sorted_count; i++)
    for (j = i+1; j <= ip_sorted_count; j++)
      if (ip_request_count[ip_sorted_keys[i]] < ip_request_count[ip_sorted_keys[j]]) {
        tmp = ip_sorted_keys[i]; ip_sorted_keys[i] = ip_sorted_keys[j]; ip_sorted_keys[j] = tmp
      }
  top_n_ips = (ip_sorted_count < 5) ? ip_sorted_count : 5
  for (i = 1; i <= top_n_ips; i++)
    printf "TOP_IP\t%d\t%s\n", ip_request_count[ip_sorted_keys[i]], ip_sorted_keys[i]

  ep_sorted_count = 0
  for (ep in endpoint_count) ep_sorted_keys[++ep_sorted_count] = ep
  for (i = 1; i <= ep_sorted_count; i++)
    for (j = i+1; j <= ep_sorted_count; j++)
      if (endpoint_count[ep_sorted_keys[i]] < endpoint_count[ep_sorted_keys[j]]) {
        tmp = ep_sorted_keys[i]; ep_sorted_keys[i] = ep_sorted_keys[j]; ep_sorted_keys[j] = tmp
      }
  top_n_endpoints = (ep_sorted_count < 5) ? ep_sorted_count : 5
  for (i = 1; i <= top_n_endpoints; i++)
    printf "TOP_EP\t%d\t%s\n", endpoint_count[ep_sorted_keys[i]], ep_sorted_keys[i]

  if (baseline_rpm > 0 && peak_minute_count >= baseline_rpm * ddos_factor) {
    peak_ip_count = 0
    for (key in minute_ip_seen) {
      split(key, parts, SUBSEP)
      if (parts[1] == peak_minute_key) peak_ips[++peak_ip_count] = parts[2]
    }
    for (i = 1; i <= peak_ip_count; i++)
      for (j = i+1; j <= peak_ip_count; j++)
        if (minute_ip_count[peak_minute_key, peak_ips[i]] < minute_ip_count[peak_minute_key, peak_ips[j]]) {
          tmp = peak_ips[i]; peak_ips[i] = peak_ips[j]; peak_ips[j] = tmp
        }
    top_attacker_count = (peak_ip_count < 3) ? peak_ip_count : 3
    ddos_attacker_list = ""
    for (i = 1; i <= top_attacker_count; i++)
      ddos_attacker_list = ddos_attacker_list (i == 1 ? "" : ", ") peak_ips[i]
    printf "DDOS\t%d\t%d\t%s\n", peak_minute_count, baseline_rpm, ddos_attacker_list
  }

  best_brute_ip = ""
  best_brute_count = 0
  best_brute_duration = 0
  for (ip in brute_fail_count) {
    total_fails = brute_fail_count[ip]
    if (total_fails < brute_threshold) continue
    best_window_hits = 0
    best_window_span = 0
    for (i = 1; i <= total_fails; i++) {
      window_hits = 0
      for (j = i; j <= total_fails; j++) {
        if (brute_event_epoch[ip, j] - brute_event_epoch[ip, i] <= brute_window_sec) window_hits++
        else break
      }
      if (window_hits > best_window_hits) {
        best_window_hits = window_hits
        best_window_span = brute_event_epoch[ip, i + window_hits - 1] - brute_event_epoch[ip, i]
      }
    }
    if (best_window_hits >= brute_threshold && best_window_hits > best_brute_count) {
      best_brute_ip = ip
      best_brute_count = best_window_hits
      best_brute_duration = best_window_span
    }
  }
  if (best_brute_ip != "")
    printf "BRUTE\t%s\t%d\t%s\n", best_brute_ip, best_brute_count, format_duration(best_brute_duration < 1 ? 1 : best_brute_duration)

  best_scrape_ip = ""
  best_scrape_count = 0
  for (ip in scrape_request_count) {
    if (scrape_request_count[ip] >= scrape_threshold && scrape_request_count[ip] > best_scrape_count) {
      best_scrape_ip = ip
      best_scrape_count = scrape_request_count[ip]
    }
  }
  if (best_scrape_ip != "") {
    scrape_duration = scrape_last_epoch[best_scrape_ip] - scrape_first_epoch[best_scrape_ip]
    if (scrape_duration < 1) scrape_duration = 1
    printf "SCRAPE\t%s\t%d\t%s\t%s\n",
      best_scrape_ip, best_scrape_count, format_duration(scrape_duration), scrape_user_agent[best_scrape_ip]
  }

  if (json_out == "") exit

  generated_at = strftime("%Y-%m-%dT%H:%M:%SZ", systime(), 1)
  printf "{\n"                                                                            > json_out
  printf "  %s,\n", jq("generated_at", generated_at)                                      > json_out
  printf "  %s,\n", jq("label", export_label)                                             > json_out
  printf "  %s,\n", jq("log_file", log_path)                                              > json_out
  printf "  \"summary\": {\n"                                                             > json_out
  printf "    %s,\n",  jn("total_requests", total_requests)                               > json_out
  printf "    %s,\n",  sprintf("\"error_rate_pct\": %.2f", error_rate_pct)                > json_out
  printf "    %s,\n",  jn("error_count", error_count + 0)                                 > json_out
  printf "    %s,\n",  jn("baseline_rpm_median", baseline_rpm)                            > json_out
  printf "    %s,\n",  jn("peak_minute_rpm", peak_minute_count)                           > json_out
  printf "    %s\n",   jq("peak_minute_bucket", peak_minute_key)                          > json_out
  printf "  },\n"                                                                         > json_out

  printf "  \"top_ips\": [\n"                                                             > json_out
  for (i = 1; i <= top_n_ips; i++) {
    printf "    { %s, %s }%s\n",
      jq("ip", ip_sorted_keys[i]),
      jn("count", ip_request_count[ip_sorted_keys[i]]),
      (i < top_n_ips ? "," : "")                                                          > json_out
  }
  printf "  ],\n"                                                                         > json_out

  printf "  \"top_endpoints\": [\n"                                                       > json_out
  for (i = 1; i <= top_n_endpoints; i++) {
    printf "    { %s, %s }%s\n",
      jq("request", ep_sorted_keys[i]),
      jn("count", endpoint_count[ep_sorted_keys[i]]),
      (i < top_n_endpoints ? "," : "")                                                    > json_out
  }
  printf "  ],\n"                                                                         > json_out

  printf "  \"alerts\": {\n"                                                              > json_out

  if (ddos_attacker_list != "") {
    printf "    \"ddos\": {\n"                                                            > json_out
    printf "      %s,\n", jq("severity", "CRITICAL")                                       > json_out
    printf "      %s,\n", jn("peak_rpm", peak_minute_count)                               > json_out
    printf "      %s,\n", jn("baseline_rpm", baseline_rpm)                                > json_out
    printf "      %s,\n", jn("factor", sprintf("%.1f", peak_minute_count / baseline_rpm)) > json_out
    printf "      \"attacker_ips\": ["                                                    > json_out
    n_att = split(ddos_attacker_list, att_arr, ", ")
    for (i = 1; i <= n_att; i++)
      printf "%s\"%s\"", (i == 1 ? "" : ", "), json_escape(att_arr[i])                    > json_out
    printf "]\n"                                                                          > json_out
    printf "    }%s\n", (best_brute_ip != "" || best_scrape_ip != "" ? "," : "")          > json_out
  }

  if (best_brute_ip != "") {
    brute_dur = best_brute_duration < 1 ? 1 : best_brute_duration
    printf "    \"brute_force\": {\n"                                                     > json_out
    printf "      %s,\n", jq("severity", "HIGH")                                          > json_out
    printf "      %s,\n", jq("attacker_ip", best_brute_ip)                                > json_out
    printf "      %s,\n", jq("endpoint", "POST /login")                                   > json_out
    printf "      %s,\n", jn("attempts", best_brute_count)                                > json_out
    printf "      %s,\n", jn("window_seconds", brute_dur)                                 > json_out
    printf "      %s\n",  jq("duration_human", format_duration(brute_dur))                > json_out
    printf "    }%s\n", (best_scrape_ip != "" ? "," : "")                                 > json_out
  }

  if (best_scrape_ip != "") {
    printf "    \"scraping\": {\n"                                                        > json_out
    printf "      %s,\n", jq("severity", "MEDIUM")                                         > json_out
    printf "      %s,\n", jq("attacker_ip", best_scrape_ip)                               > json_out
    printf "      %s,\n", jq("user_agent", scrape_user_agent[best_scrape_ip])             > json_out
    printf "      %s,\n", jn("pages", best_scrape_count)                                  > json_out
    printf "      %s,\n", jn("window_seconds", scrape_duration)                           > json_out
    printf "      %s\n",  jq("duration_human", format_duration(scrape_duration))          > json_out
    printf "    }\n"                                                                      > json_out
  }

  printf "  }\n"                                                                          > json_out
  printf "}\n"                                                                            > json_out
}
'

render_report() {
  local log_path="$1"
  local total_requests=0 error_rate_pct=0 baseline_rpm=0
  local -a top_ip_lines=() top_ep_lines=()
  local ddos_line="" brute_line="" scrape_line=""
  local alert_count=0

  mkdir -p "$EXPORT_DIR"
  local export_timestamp
  export_timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  local json_path="$EXPORT_DIR/${EXPORT_LABEL}_${export_timestamp}.json"
  local json_latest="$EXPORT_DIR/${EXPORT_LABEL}_latest.json"

  while IFS=$'\t' read -r kind a b c d; do
    case "$kind" in
      SUMMARY) total_requests="$a"; error_rate_pct="$b"; baseline_rpm="$c" ;;
      TOP_IP)  top_ip_lines+=("$a"$'\t'"$b") ;;
      TOP_EP)  top_ep_lines+=("$a"$'\t'"$b") ;;
      DDOS)    ddos_line="$a"$'\t'"$b"$'\t'"$c" ;;
      BRUTE)   brute_line="$a"$'\t'"$b"$'\t'"$c" ;;
      SCRAPE)  scrape_line="$a"$'\t'"$b"$'\t'"$c"$'\t'"$d" ;;
    esac
  done < <(
    LC_ALL=C "$AWK_BIN" \
      -v ddos_factor="$DDOS_FACTOR" \
      -v brute_threshold="$BRUTE_THRESHOLD" \
      -v brute_window_sec="$BRUTE_WINDOW_SEC" \
      -v scrape_threshold="$SCRAPE_THRESHOLD" \
      -v json_out="$json_path" \
      -v log_path="$log_path" \
      -v export_label="$EXPORT_LABEL" \
      "$ANALYZER_AWK" "$log_path"
  )

  if [[ -s "$json_path" ]]; then
    cp "$json_path" "$json_latest"
  fi

  echo
  info "Resumo do baseline ($total_requests requisições)"
  printf "  %-22s %s\n" "Req/min (mediana):" "$baseline_rpm"
  printf "  %-22s %s%%\n" "Taxa de erros:" "$error_rate_pct"
  printf "  %-22s\n" "Top 5 IPs:"
  for entry in "${top_ip_lines[@]}"; do
    printf "    %6s  %s\n" "${entry%%$'\t'*}" "${entry#*$'\t'}"
  done
  printf "  %-22s\n" "Top 5 endpoints:"
  for entry in "${top_ep_lines[@]}"; do
    printf "    %6s  %s\n" "${entry%%$'\t'*}" "${entry#*$'\t'}"
  done
  echo

  info "Analisando padrões de tráfego..."

  if [[ -n "$ddos_line" ]]; then
    IFS=$'\t' read -r peak baseline attackers <<<"$ddos_line"
    alert_ddos "$attackers" "$peak" "$baseline"
    alert_count=$((alert_count + 1))
  fi
  if [[ -n "$brute_line" ]]; then
    IFS=$'\t' read -r ip attempts duration <<<"$brute_line"
    alert_brute "$ip" "$attempts" "$duration"
    alert_count=$((alert_count + 1))
  fi
  if [[ -n "$scrape_line" ]]; then
    IFS=$'\t' read -r ip pages duration ua <<<"$scrape_line"
    alert_scraping "$ip" "$ua" "$pages" "$duration"
    alert_count=$((alert_count + 1))
  fi

  if (( alert_count == 0 )); then
    ok "Nenhuma anomalia detectada — tráfego dentro do baseline."
  fi

  if [[ -s "$json_path" ]]; then
    echo
    info "Dados exportados: $json_path"
    info "Snapshot mais recente: $json_latest"
  fi
}

run_analysis() {
  local log_path="$1"
  if [[ ! -s "$log_path" ]]; then
    warn "Log vazio ou inexistente: $log_path"
    return 1
  fi
  render_report "$log_path"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  run_analysis "$LOG_FILE"
fi
