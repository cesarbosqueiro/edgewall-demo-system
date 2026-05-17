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
