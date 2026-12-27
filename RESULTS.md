# Results

## Measured run

Command `python3 -m pulseproof --db :memory: demo`

Health score 74.05. Metrics 180. Events 90. SLOs 3. Rules 2. Incidents 1. Spans 5. Audit rows 281 and audit chain valid.

Checkout availability 99.9533 percent. Burn rate 0.467. Budget remaining 53.3 percent. Status healthy.

Payments availability 99.9767 percent. Burn rate 0.233. Budget remaining 76.7 percent. Status healthy.

Search availability 99.9767 percent. Burn rate 0.233. Budget remaining 76.7 percent. Status healthy.

Alert transitions pending then firing for checkout latency.

## Tests

63 tests pass with real HTTP server on an ephemeral port. No mocks.

## Honest limits

Synthetic demo data. Single node SQLite. No paging provider delivery. Linear and Holt forecasts only. Probe and TLS functions make real network calls only when invoked.
