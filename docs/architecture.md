# Architecture
```mermaid
flowchart LR
 UI[Jinja2 pages + Chart.js] --> R[Flask routes webapp.py]
 R --> C[crypto/engines.py: AES-GCM, ML-KEM, HKDF, RSA-OAEP, package format]
 R --> S[simulation/hndl.py]
 R --> B[benchmarking/bench.py]
 R --> D[(SQLite: users, keys, packages, sims, benchmarks, activity)]
```
## Mode 3 workflow
Receiver ML-KEM keygen → sender encaps (secret, kem_ct) → HKDF-SHA256(secret, info=version|param|fingerprint|SHA256(kem_ct)) → AES-256-GCM with fresh 96-bit nonce, header as AAD → package. Receiver decaps → same HKDF → authenticate-then-decrypt.
## ER
```mermaid
erDiagram
 users ||--o{ keys : owns
 users ||--o{ packages : creates
 keys ||--o{ packages : receives
 users ||--o{ sims : runs
 users ||--o{ benchmarks : runs
 users ||--o{ activity : logs
```
## Benchmark fairness
Compare AES-only vs AES stage of combined; ML-KEM vs RSA key establishment; full workflows separately. ML-KEM-only has no file metrics (N/A). kyber-py (pure Python) vs RSA via OpenSSL (C) is NOT language-fair; native comparison in IMPLEMENTATION_STATUS.md.
