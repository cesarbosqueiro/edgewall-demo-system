#!/usr/bin/env bash
set -euo pipefail

AWK_BIN="${AWK_BIN:-gawk}"

LOG_GEN_AWK='
function rand_int(upper) { return int(rand() * upper) }

function random_ip(    a, b, c, d) {
  a = rand_int(223) + 1
  b = rand_int(256)
  c = rand_int(256)
  d = rand_int(254) + 1
  return sprintf("%d.%d.%d.%d", a, b, c, d)
}

function format_ts(epoch_ts) {
  return strftime("%d/%b/%Y:%H:%M:%S +0000", epoch_ts, 1)
}

function emit_line(client_ip, epoch_ts, http_method, request_path, status_code, user_agent,    body_bytes) {
  body_bytes = rand_int(8000) + 200
  printf "%s - - [%s] \"%s %s HTTP/1.1\" %d %d \"-\" \"%s\"\n",
    client_ip, format_ts(epoch_ts), http_method, request_path,
    status_code, body_bytes, user_agent
}

function pick_browser_ua() { return browser_user_agents[rand_int(browser_ua_count) + 1] }
function pick_endpoint()  { return normal_endpoints[rand_int(endpoint_count) + 1] }
function pick_status()    { return normal_statuses[rand_int(status_count) + 1] }

function setup_pools() {
  browser_user_agents[1] = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
  browser_user_agents[2] = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15"
  browser_user_agents[3] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
  browser_user_agents[4] = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
  browser_ua_count = 4

  normal_endpoints[1]  = "/"
  normal_endpoints[2]  = "/about"
  normal_endpoints[3]  = "/products"
  normal_endpoints[4]  = "/contact"
  normal_endpoints[5]  = "/blog"
  normal_endpoints[6]  = "/api/v1/users"
  normal_endpoints[7]  = "/api/v1/orders"
  normal_endpoints[8]  = "/static/main.css"
  normal_endpoints[9]  = "/static/app.js"
  normal_endpoints[10] = "/images/logo.png"
  normal_endpoints[11] = "/favicon.ico"
  endpoint_count = 11

  split("200 200 200 200 200 200 200 301 304 404 500", normal_statuses, " ")
  status_count = 11

  scrape_paths[1]  = "/articles/1"
  scrape_paths[2]  = "/articles/2"
  scrape_paths[3]  = "/articles/3"
  scrape_paths[4]  = "/products/4"
  scrape_paths[5]  = "/products/5"
  scrape_paths[6]  = "/blog/6"
  scrape_paths[7]  = "/blog/7"
  scrape_paths[8]  = "/category/a"
  scrape_paths[9]  = "/category/b"
  scrape_paths[10] = "/tag/x"
  scrape_path_count = 10
}

BEGIN {
  srand(seed + 0)
  setup_pools()

  if (mode == "normal") {
    for (i = 0; i < line_count; i++) {
      ts = window_start + rand_int(window_seconds)
      emit_line(random_ip(), ts, "GET", pick_endpoint(), pick_status(), pick_browser_ua())
    }
  } else if (mode == "ddos") {
    split(attacker_ips, ddos_pool, ",")
    pool_size = length(ddos_pool)
    for (i = 0; i < line_count; i++) {
      ts = window_start + rand_int(window_seconds)
      attacker = ddos_pool[rand_int(pool_size) + 1]
      emit_line(attacker, ts, "GET", pick_endpoint(), 200, pick_browser_ua())
    }
  } else if (mode == "brute") {
    for (i = 0; i < line_count; i++) {
      ts = window_start + int((i * window_seconds) / line_count)
      status = (rand_int(20) == 0) ? 200 : 401
      emit_line(attacker_ip, ts, "POST", "/login", status, "curl/7.81.0")
    }
  } else if (mode == "scrape") {
    for (i = 0; i < line_count; i++) {
      ts = window_start + int((i * window_seconds) / line_count)
      path = scrape_paths[(i % scrape_path_count) + 1] "?p=" i
      emit_line(attacker_ip, ts, "GET", path, 200, scraper_ua)
    }
  }
}
'

run_log_gen() {
  local mode="$1" output_file="$2"
  shift 2
  LC_TIME=C "$AWK_BIN" -v mode="$mode" "$@" "$LOG_GEN_AWK" >>"$output_file"
}

gen_normal_traffic() {
  local line_count="$1" window_start="$2" window_seconds="$3" output_file="$4"
  run_log_gen normal "$output_file" \
    -v line_count="$line_count" \
    -v window_start="$window_start" \
    -v window_seconds="$window_seconds" \
    -v seed="$RANDOM"
}

gen_ddos_traffic() {
  local line_count="$1" window_start="$2" window_seconds="$3" output_file="$4" attacker_ips="$5"
  run_log_gen ddos "$output_file" \
    -v line_count="$line_count" \
    -v window_start="$window_start" \
    -v window_seconds="$window_seconds" \
    -v attacker_ips="$attacker_ips" \
    -v seed="$RANDOM"
}

gen_brute_traffic() {
  local line_count="$1" window_start="$2" window_seconds="$3" output_file="$4" attacker_ip="$5"
  run_log_gen brute "$output_file" \
    -v line_count="$line_count" \
    -v window_start="$window_start" \
    -v window_seconds="$window_seconds" \
    -v attacker_ip="$attacker_ip" \
    -v seed="$RANDOM"
}

gen_scrape_traffic() {
  local line_count="$1" window_start="$2" window_seconds="$3" output_file="$4" attacker_ip="$5" scraper_ua="$6"
  run_log_gen scrape "$output_file" \
    -v line_count="$line_count" \
    -v window_start="$window_start" \
    -v window_seconds="$window_seconds" \
    -v attacker_ip="$attacker_ip" \
    -v scraper_ua="$scraper_ua" \
    -v seed="$RANDOM"
}
