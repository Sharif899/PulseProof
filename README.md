# PulseProof

![PulseProof cover](assets/cover.webp)

Senior observability and reliability proof by Sherif Olabode.

PulseProof joins SLO error budgets, multi window burn alerts, alert state machines, trace critical paths, log redaction and pattern mining, robust anomaly detection, capacity forecasting, queueing maths, Prometheus exposition parsing, topology blast radius, chaos game day scoring, observability cost control, SQLite persistence and a hash chained audit log.

## Why this proof

Reliability roles ask for judgement under pressure. PulseProof shows the maths, the state transitions, the failure paths and the honest limits in tested code, not slides.

## Run

```bash
python3 -m pulseproof --db :memory: demo
python3 -m unittest discover -s tests -v
node --check docs/app.js
python3 -m pulseproof --db pulseproof.db serve --port 8765
```

## API

```text
GET  /health
GET  /api/dashboard
GET  /api/slos
GET  /api/alerts
GET  /api/metrics
GET  /api/traces
GET  /api/incidents
GET  /api/export.csv
POST /api/metrics
POST /api/events
POST /api/slos
POST /api/rules
POST /api/incidents
POST /api/spans
POST /api/logs
POST /api/forecast
POST /api/demo
```

## Measured demo

Synthetic labelled demo only. Three services, ninety event windows, one hundred eighty metric points, five spans, health score 74.05. Checkout availability 99.9533 percent, burn rate 0.467, budget remaining 53.3 percent. Search and payments availability 99.9767 percent, burn rate 0.233, budget remaining 76.7 percent.

## Architecture

```text
metrics events spans logs
        |
validated models
        |
SQLite WAL plus hash chained audit
        |
SLO alerts traces anomaly forecast topology cost
        |
HTTP API CLI light console exports
```

## Security

Secrets are redacted from logs. API bodies are bounded. URL credentials are refused by probes. Database files receive owner only permissions where supported. Audit rows are hash chained. See SECURITY.md.

## Limits

Demo telemetry is synthetic and labelled. SQLite suits a single node proof, not a clustered telemetry backend. Alert delivery integrations are not configured. Forecasts are transparent linear and Holt models, not seasonal production forecasting. No external paging provider was called.

## Licence

MIT. Copyright 2026 Sherif Olabode.
