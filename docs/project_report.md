# QuantumShield — project report outline (verified content)
**Title:** Post-Quantum Secure Data Protection Against Harvest-Now, Decrypt-Later Attacks Using ML-KEM and AES-256-GCM. Mohan Babu University, B.Tech CSE (Cyber Security), CS 02-10, supervisor Ms. Ch. Prathima.
## Problem, existing system, proposed system
HNDL threatens long-lived data protected by RSA/ECC key establishment. Existing: RSA-OAEP (or ECDH) + AES. Proposed: ML-KEM (FIPS 203) + HKDF-SHA256 + AES-256-GCM, compared with AES-only, ML-KEM-only and RSA+AES.
## Requirements
Functional: auth, key management, four modes, protection levels, confidentiality duration, sender/receiver, HNDL lab, benchmark, analytics, exports. Non-functional: local/offline, reproducible, authenticated encryption, no secrets in packages/logs.
## Architecture / diagrams
```mermaid
flowchart LR
 U[Browser] --> F[Flask: webapp.py + extra.py] --> C[crypto/engines.py + ML-KEM backend abstraction (pqcrypto native C + kyber-py pure Python)]
 F --> S[simulation/stages.py] & B[benchmarking/bench.py] & D[(SQLite)]
 C --> K1[pqcrypto native] & K2[kyber-py pure Python]
```
```mermaid
sequenceDiagram
 Receiver->>Server: generate ML-KEM keypair (public key published)
 Sender->>Server: file + receiver key id + level + years
 Server->>Server: encaps → HKDF → AES-GCM(header as AAD)
 Server-->>Sender: package (.qspk)
 Receiver->>Server: package + own key
 Server->>Server: decaps → HKDF → authenticate-then-decrypt
 Server-->>Receiver: file (or integrity report)
```
```mermaid
flowchart TD
 A[Generate data] --> B[Keys] --> C[Encrypt 3 modes + KEM transcript] --> D[Transmit] --> E[Capture] --> F[Initial attack fails]
 E --> G[Release RSA key] --> H[Classical recovered] & I[Combined not recovered] & J[AES-only not recovered]
 E --> K[AES key control] & L[ML-KEM key control] & M[KEM-only: no file]
```
```mermaid
erDiagram
 users ||--o{ keys : owns
 users ||--o{ packages : creates
 keys ||--o{ packages : receives
 keys ||--o{ key_grants : shared_via
 users ||--o{ key_grants : granted_to
 users ||--o| sim_state : has
 users ||--o{ sims : runs
 users ||--o{ benchmarks : runs
 users ||--o{ activity : logs
```
Use-case summary: Sender (encrypt, share AES key), Receiver (generate keys, decrypt/verify), Researcher (simulate, benchmark, export). Activity flow: see sequence above.
## Threat model
Passive harvesting attacker with copies of packages/public keys; later obtains a specific private key (modelled). Out of scope: endpoint/server compromise, side channels, public-key substitution (mitigate via fingerprints), real network interception (capture is a local copy).
## Methodology
`perf_counter_ns`, ≥3 measured iterations (default 10), 2 warm-ups, batch CPU time, tracemalloc peak, identical random input per run, equivalent operations only; N/A for unsupported metrics. Native-vs-pure-Python is an implementation comparison, not algorithmic. Security parameters (RSA-2048 vs ML-KEM categories) are not equivalent.
## Measured results (sandbox, Linux, Python 3.12, one session — re-run on your machine)
Backend comparison, mean ms over 50 iterations — kyber-py: ML-KEM-768 keygen 4.01 / encaps 4.82 / decaps 5.98; pqcrypto: 0.098 / 0.127 / 0.143. Key generation vs RSA-2048 (RSA mean ≈ 62–64 ms, high variance): ML-KEM-512/768/1024 = 97.7/96.1/93.9% lower (kyber-py) and 99.9/99.8/99.8% lower (pqcrypto). Combined vs AES-only file encryption was unstable across runs (AES-only 0.20 ms in one run, 1.19 ms in another on the same 1 MB input), so no conclusion is drawn; by construction the combined mode adds key-establishment work and ≈1.1–1.4 KB package overhead.
## Discussion
Research contribution: a working, tested comparison of AES-only, ML-KEM-only, ML-KEM+AES and RSA+AES, plus a controlled key-compromise lab. The ≥10% target is met only for key generation vs RSA-2048, with the implementation/security-category caveats above; it is not met for full-file encryption.
## Limitations & future work
Local single-server trust model; simulated capture; unaudited; backends not formally validated; Windows install of `pqcrypto` not verified; browser tests not run; future: client-side crypto, hybrid ML-KEM+X25519, ML-DSA signatures, real network capture lab.
## References (standards)
NIST FIPS 203 (ML-KEM); NIST FIPS 197 (AES); NIST SP 800-38D (GCM); RFC 5869 (HKDF); RFC 8017 (PKCS#1 v2.2 / RSA-OAEP). Literature-review papers: **supply your base papers** — none are cited here.
