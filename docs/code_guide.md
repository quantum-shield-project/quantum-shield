# File-by-file guide
- `quantumshield/crypto/engines.py` — ALL cryptography. **Know these:** `aes_encrypt/aes_decrypt` (Mode 1), `kem_keygen/kem_encaps/kem_decaps` + `set_backend` (Mode 2, backend abstraction), `derive_key` (HKDF), `combined_encrypt/combined_decrypt` (Mode 3), `rsa_encrypt/rsa_decrypt` (Mode 4), `_seal/_open` (GCM with header as AAD), `pack/unpack` (package format).
- `quantumshield/simulation/hndl.py` — original one-shot HNDL run. `stages.py` — stateful 14-stage lab (`step`, `ORDER`, `DEPS`).
- `quantumshield/benchmarking/bench.py` — `run`, `compare_backends`, `improvement`, `storage_overhead`.
- `quantumshield/webapp.py` — app factory, DB schema, auth, CSRF, key storage (`seal/unseal`), encrypt/decrypt/download, lab, exports.
- `quantumshield/extra.py` — four algorithm pages, ML-KEM-only demo, AES key sharing, simulation routes, background benchmarks, analytics.
- `templates/`, `static/` — Jinja pages, CSS, local Chart.js. `tests/` — pytest suites. `config.py`, `app.py`, `setup.bat`, `run.bat`.
