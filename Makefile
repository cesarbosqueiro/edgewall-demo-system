SHELL := /usr/bin/env bash
ROOT  := $(CURDIR)

BASELINE_DURATION ?= 300
BASELINE_RPS      ?= 5
DDOS_RPS          ?= 500
DDOS_WINDOW       ?= 60
BRUTE_ATTEMPTS    ?= 100
BRUTE_WINDOW      ?= 102
SCRAPE_PAGES      ?= 250
SCRAPE_WINDOW     ?= 252
ALERT_PREFIX      ?= [ALERTA]
WATCH_INTERVAL    ?= 5
BLOCK_TTL_SECONDS ?= 3600
NFT_TABLE         ?= inet filter
NFT_SET           ?= blocklist

export BASELINE_DURATION BASELINE_RPS DDOS_RPS DDOS_WINDOW \
       BRUTE_ATTEMPTS BRUTE_WINDOW SCRAPE_PAGES SCRAPE_WINDOW \
       ALERT_PREFIX WATCH_INTERVAL \
       BLOCK_TTL_SECONDS NFT_TABLE NFT_SET

C_BLU := \033[1;34m
C_GRN := \033[1;32m
C_DIM := \033[2m
C_RST := \033[0m

.PHONY: help setup baseline demo-ddos demo-bruteforce demo-scraping demo-all demo-block mitigate blocklist watch clean

help:
	@printf "$(C_BLU)Anomaly Monitor — Mock Demo$(C_RST)\n\n"
	@printf "Targets:\n"
	@printf "  $(C_GRN)setup$(C_RST)            cria estrutura e valida dependências\n"
	@printf "  $(C_GRN)baseline$(C_RST)         gera tráfego normal e mostra métricas\n"
	@printf "  $(C_GRN)demo-ddos$(C_RST)        cenário DDoS\n"
	@printf "  $(C_GRN)demo-bruteforce$(C_RST)  cenário brute force\n"
	@printf "  $(C_GRN)demo-scraping$(C_RST)    cenário scraping\n"
	@printf "  $(C_GRN)demo-all$(C_RST)         roda todos os cenários em sequência\n"
	@printf "  $(C_GRN)demo-block$(C_RST)       cenário DDoS + análise + mitigação automática\n"
	@printf "  $(C_GRN)mitigate$(C_RST)         lê último snapshot e bloqueia IPs (mock nftables)\n"
	@printf "  $(C_GRN)blocklist$(C_RST)        mostra IPs no blocklist mock\n"
	@printf "  $(C_GRN)watch$(C_RST)            modo live (tail + análise)\n"
	@printf "  $(C_GRN)clean$(C_RST)            remove logs gerados\n"

setup:
	@mkdir -p data scenarios agent lib
	@chmod +x scenarios/*.sh agent/*.sh lib/*.sh 2>/dev/null || true
	@for bin in gawk sed grep sort uniq head tail date mktemp; do \
	  command -v $$bin >/dev/null || { echo "Falta dependência: $$bin (no macOS: brew install gawk)"; exit 1; }; \
	done
	@printf "$(C_GRN)[OK]$(C_RST) Ambiente pronto.\n"

baseline: setup
	@printf "$(C_BLU)▶ Gerando tráfego baseline...$(C_RST)\n"
	@bash scenarios/normal.sh >/dev/null
	@EXPORT_LABEL=baseline bash agent/analyze.sh data/access.log

demo-ddos: setup
	@printf "$(C_BLU)▶ Cenário: DDoS$(C_RST)\n"
	@bash scenarios/ddos.sh >/dev/null
	@EXPORT_LABEL=ddos bash agent/analyze.sh data/access.log

demo-bruteforce: setup
	@printf "$(C_BLU)▶ Cenário: Brute Force$(C_RST)\n"
	@bash scenarios/brute_force.sh >/dev/null
	@EXPORT_LABEL=brute_force bash agent/analyze.sh data/access.log

demo-scraping: setup
	@printf "$(C_BLU)▶ Cenário: Scraping$(C_RST)\n"
	@bash scenarios/scraping.sh >/dev/null
	@EXPORT_LABEL=scraping bash agent/analyze.sh data/access.log

demo-all: setup
	@$(MAKE) -s baseline
	@printf "\n$(C_DIM)── próximo cenário em 2s ──$(C_RST)\n"; sleep 2
	@$(MAKE) -s demo-ddos
	@printf "\n$(C_DIM)── próximo cenário em 2s ──$(C_RST)\n"; sleep 2
	@$(MAKE) -s demo-bruteforce
	@printf "\n$(C_DIM)── próximo cenário em 2s ──$(C_RST)\n"; sleep 2
	@$(MAKE) -s demo-scraping
	@printf "\n$(C_GRN)✔ demo-all concluído$(C_RST)\n"

watch: setup
	@bash agent/tail_log.sh data/access.log

mitigate: setup
	@bash agent/mitigate.sh

demo-block: setup
	@printf "$(C_BLU)▶ Cenário: DDoS + Mitigação automática$(C_RST)\n"
	@bash scenarios/ddos.sh >/dev/null
	@EXPORT_LABEL=ddos bash agent/analyze.sh data/access.log
	@printf "\n$(C_DIM)── aplicando mitigação em 2s ──$(C_RST)\n"; sleep 2
	@bash agent/mitigate.sh ddos

blocklist:
	@if [[ -s data/nftables_blocklist.txt ]]; then \
	  printf "$(C_BLU)nftables mock blocklist (set: $(NFT_SET))$(C_RST)\n"; \
	  printf "$(C_DIM)%-22s %-18s %-14s %-9s %s$(C_RST)\n" "TIMESTAMP" "IP" "TRIGGER" "SEVERITY" "REASON"; \
	  awk -F'\t' '{printf "%-22s %-18s %-14s %-9s %s\n", $$1, $$2, $$3, $$4, $$5}' data/nftables_blocklist.txt; \
	else \
	  printf "$(C_GRN)[OK]$(C_RST) Blocklist vazia.\n"; \
	fi

clean:
	@rm -f data/access.log data/nftables_blocklist.txt
	@rm -rf exports
	@printf "$(C_GRN)[OK]$(C_RST) Logs, exports e blocklist removidos.\n"
