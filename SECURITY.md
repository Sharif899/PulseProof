# Security

PulseProof validates names, numbers, timestamps, labels, SLO targets, alert rules, incidents and spans before storage.

Log ingestion redacts bearer tokens, API keys, passwords, secrets, GitHub tokens, AWS access key shapes and private key blocks.

HTTP request bodies are capped at two megabytes. Responses carry content type, frame, referrer and cache protections.

Health probes refuse credentials embedded in URLs and cap response reads at sixty four kilobytes.

SQLite uses WAL mode. Database files receive owner only permissions where the operating system supports it. Audit rows form a SHA256 hash chain and verification recomputes every link.

API key helpers store PBKDF2 hashes with per key salts and verify with constant time comparison. Webhook signatures use HMAC SHA256.

Known limits. The bundled HTTP API has no account system, so deploy it behind authenticated infrastructure. TLS termination belongs to the deployment platform. Rate limiting helpers exist, but the demo server does not claim internet facing abuse protection.
