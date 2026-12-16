# Requirements traceability (V = verified by executed automated test; P = partial; N = not done)
| Requirement | Implementation | Page | Test | Status |
|---|---|---|---|---|
| AES-256-GCM encrypt/decrypt, tamper detection | crypto/engines.py | /aes | test_core, test_app | V |
| ML-KEM 512/768/1024 real ops, sizes | engines.py (2 backends) | /mlkem | test_backends | V |
| ML-KEM-only N/A file metrics, no secrets shown | extra.kem_demo | /mlkem | test_features | V |
| Combined ML-KEM+HKDF+AES-GCM | engines.combined_* | /proposed, /encrypt | test_core, test_features | V |
| RSA-2048-OAEP+AES reference | engines.rsa_* | /classical | test_core | V |
| Backend abstraction, recorded in metadata, interop | engines.set_backend | nav, /benchmark | test_backends | V |
| Auth, CSRF, authorization | webapp.py | /login | test_app | V |
| Keys encrypted at rest, persistence | webapp.seal | /keys | test_app (restart) | V |
| AES sender/receiver provisioning + revocation | extra.aes_share | /aes | test_features | V |
| Protection levels, durations, until-date | webapp.encrypt | pages | test_app | V |
| Interactive HNDL (14 stages, order, reset, isolation) | simulation/stages.py | /simulate | test_features | V |
| Benchmarks (background, sweep, backend compare) | bench.py, extra | /benchmark | test_features | V |
| Analytics charts/filters, CSV/JSON export | extra.analytics | /analytics | test_features, test_app | V (server-rendered data; chart drawing not browser-tested) |
| Print report | analytics.html print CSS | /analytics | — | P (not browser-tested) |
| Browser automation, mobile layout check | — | — | — | N (no browser in sandbox) |
| Windows installation | setup.bat, run.bat | — | — | N (not run on Windows) |
| ≥10% improvement | measured | /analytics | — | Key generation vs RSA only; not for file encryption |
| Literature review with base papers | docs/project_report.md | — | — | N (papers not supplied) |
| Separate Sender/Receiver/Reports pages | merged into algorithm pages, /encrypt, /decrypt, /analytics | — | — | P |
| Exact analytics approach filter, account isolation | extra.analytics | /analytics | test_refined | V |
| Non-destructive migration, legacy package compatibility | webapp._prepare_db, fixtures | — | test_refined | V |
| Login throttle, headers, log redaction, uniform errors | webapp.py, engines.py | — | test_refined | V |
| Activity search/filter/pagination/export, benchmark records | extra.py | /history | test_refined | V |
| CPU methodology v2 + reliability flags | bench._cpu_window | /analytics | test_refined (Linux only) | V on Linux; Windows behaviour not tested |
| Print/PDF layout (A4, white, page breaks) | app.css @media print, analytics.html | /analytics | markup/CSS asserted only | P — rendering not browser-tested |
| Chart layout (2/row, labels, colours) | analytics.html JS | /analytics | chart data asserted only | P — drawing not browser-tested |
