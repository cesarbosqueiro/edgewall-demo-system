# Anomaly Monitor — Mock Demo

Simulação de agente de monitoramento de anomalias em logs nginx.

## Como rodar

```bash
make setup          # valida dependências
make demo-all       # roda baseline + DDoS + brute force + scraping
make watch          # modo live (após gerar algum log)
```

Para cenários individuais: `make baseline | demo-ddos | demo-bruteforce | demo-scraping`. `make clean` apaga `data/access.log`.

## Parâmetros

Sobreponha via env: `DDOS_RPS=1000 make demo-ddos`. Veja `Makefile` para a lista completa.

## Exports

Cada execução salva um snapshot JSON em `exports/`:

```
exports/
├── baseline_<timestamp>.json     baseline_latest.json
├── ddos_<timestamp>.json         ddos_latest.json
├── brute_force_<timestamp>.json  brute_force_latest.json
└── scraping_<timestamp>.json     scraping_latest.json
```

Estrutura: `summary` (total, error rate, RPM mediano, pico), `top_ips`, `top_endpoints` e `alerts` (DDoS / brute force / scraping com severidade e métricas). Esses dados são a base usada pelo agente para decisão.

## Mitigação (mock nftables)

A partir do snapshot, o agente pode bloquear os IPs maliciosos simulando o uso de `nftables`:

```bash
make demo-block       # DDoS + análise + mitigação automática
make mitigate         # mitiga com base no último snapshot
make blocklist        # lista IPs já no blocklist mock
```

A mitigação **não invoca** `nft` de verdade — ela:

1. Imprime o comando `nft add element inet filter blocklist { ... }` que seria executado.
2. Anexa cada IP em `data/nftables_blocklist.txt` (timestamp, IP, trigger, severidade, motivo).
3. Gera `exports/mitigation_<label>_<ts>.json` + `mitigation_latest.json` com a ação completa para auditoria.
