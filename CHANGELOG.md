# Changelog — QuantumShield Refined
**Preserved:** all crypto engines and package format (golden vectors from the previous engines decrypt on both backends), routes, workflows, all 43 earlier tests.
**Analytics:** exact structured approach filter + Reset; default = latest formal single-size session; quick vs formal labels; per-section "Filtered/Global" tags; 2 charts per row (1 on mobile); short labels + full-name tooltips; consistent colours per approach (proposed ★ highlighted, KEM sets ascending); value labels; labelled log axes and an extra log-scale key-generation chart; N/A listed, never plotted as zero; per-approach summary table; proposed-vs-RSA table; dynamic findings from stored sessions only.
**Report/PDF:** A4 print stylesheet, white background, full title + university + team, environment and session block, no page splits inside cards, charts recoloured for print, nav/buttons hidden; no background graphics needed.
**CPU/memory:** methodology v2 (per-thread CPU over ≥0.25 s windows, ≥40 ticks on Windows; reliability flag; utilisation never capped); legacy data untouched and labelled; memory explicitly "tracemalloc, Python allocations only"; package size explicitly "serialized bytes, not network traffic".
**Activity:** human-readable names, success/failure chips, search, category and status filters, pagination (25/page), CSV export, benchmark start/complete/fail records, AES grant/revoke details for both owner and receiver.
**About:** complete page with abstract, threat, objectives, architecture, workflows, four approaches, backends (pqcrypto + kyber-py), methodology, dynamic findings, limitations, future scope, standards references.
**Security:** see docs/SECURITY_REVIEW.md. **Database:** non-destructive transactional migration to schema v2 with one-time `.pre-v2.bak`. **UI:** contrast, focus outlines, sticky sidebar, busy buttons on submit.
## Files
New: tests/test_refined.py, tests/fixtures/legacy_v1.json, tests/fixtures/schema_v1.sql, CHANGELOG.md, docs/SECURITY_REVIEW.md, docs/UPGRADE_AND_BACKUP.md.
Modified: quantumshield/webapp.py, quantumshield/extra.py, quantumshield/crypto/engines.py, quantumshield/benchmarking/bench.py, static/app.css, templates/analytics.html, history.html, about.html, base.html, requirements.txt (versions pinned), README.md, IMPLEMENTATION_STATUS.md, docs/*.

## Access-control update (2026-12-16)
- AES sharing is per file; shared files appear on the Receive page; one access rule covers lists, downloads and decryption.
- Inactive keys cannot be shared; key revocation is logged; duplicate key-form submissions are ignored.
- Registration: full name, password confirmation, Sender/Receiver/Both enforced by the server.
- First start backs up the database and *.key files to instance/backup-pre-access/.
- Limits: still one trusted server (no separate clients, local vaults or HTTPS). Revocation cannot erase recovered files or copied keys.
