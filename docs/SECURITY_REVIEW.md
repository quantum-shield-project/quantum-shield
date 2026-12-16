# Security review (source review + executed tests; not a formal audit)
## Fixed in this refinement (each has a regression test in tests/test_refined.py)
| # | Finding | Fix |
|---|---|---|
| 1 | No brute-force protection on login | 5 failures / 5 min per (IP, username) → HTTP 429 (in-memory; resets on restart) |
| 2 | Unbounded password length (hashing DoS) | 8–128 characters |
| 3 | No defensive HTTP headers; authenticated pages cacheable | nosniff, X-Frame-Options DENY, Referrer-Policy, CSP (`default-src 'self'`; inline scripts still allowed), `Cache-Control: no-store` when logged in |
| 4 | Activity log stored a 16-hex-char SHA-256 prefix of recovered plaintext (guess-confirmation oracle for low-entropy files) | logs only byte length |
| 5 | Distinct "key unwrap failed" vs "authentication failed" messages (decryption-oracle hint) | uniform "authentication failed" |
| 6 | Unlimited concurrent benchmark threads (resource exhaustion) | 1 running job per user, ≤3 globally (HTTP 429); sizes ≤10 MB, iterations ≤50 |
| 7 | Raw exception text could reach the UI/log | job errors show a generic message; history stores only the exception class name |
| 8 | CSV formula injection in the activity export | cells starting with `= + - @` are prefixed with `'` |
| 9 | Master/secret key files created with default permissions | `chmod 600` where supported (no-op on Windows) |
| 10 | CSV export crashed on v2 CPU metadata (found by an existing test) | exporter flattens nested metrics |
## Reviewed, no defect found
SQL injection (all queries parameterised; only fixed fragments are interpolated); XSS (Jinja autoescape, `tojson` in scripts); CSRF (token on every POST, constant-time compare); session fixation (session cleared at login); IDOR on keys, packages, benchmark jobs, grants (tested); path traversal (`secure_filename`; uploads are never written to disk); upload limit (20 MB, configurable); open redirect (`next` whitelisted); AES-GCM (fresh random 96-bit nonce per encryption, tag verified before plaintext release, header authenticated as AAD); HKDF-SHA256 (context-bound info; salt omitted because the KEM secret is uniformly random); RSA-OAEP SHA-256; ML-KEM implicit rejection (tested); private/AES keys sealed with AES-GCM at rest; benchmark data isolation per account.
## Remaining limitations (not fixed)
- Master key lives beside the database: sealing protects against a database-only leak, not a full host compromise. The server can use all keys and sees plaintext (trusted single-server prototype).
- AES-only mode reuses one key for many files with random 96-bit nonces; NIST SP 800-38D limits this to ≈2^32 invocations per key. Not enforced by a counter (irrelevant at demo scale).
- CSP still allows inline scripts; no HTTPS (cookies are not `Secure` on localhost HTTP); login throttle is per process and uses `remote_addr`; registration is open; usernames can be enumerated (registration, share dropdown); no password reset or MFA; Flask development server; activity logs are ordinary rows, not tamper-proof.
- Public-key authenticity relies on users comparing fingerprints. Neither ML-KEM backend is formally validated; `pqcrypto` was not part of the dependency audit.
## Dependency check
`pip-audit -r requirements.txt` (run in the Linux build sandbox, resolved pins in requirements.txt): "No known vulnerabilities found". This is a point-in-time result; rerun before submission. Not executed on Windows.
