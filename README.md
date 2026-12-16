# QuantumShield
**Post-Quantum Secure Data Protection Against Harvest-Now, Decrypt-Later Attacks Using ML-KEM and AES-256-GCM**
Mohan Babu University · B.Tech CSE (Cyber Security) · CS 02-10 · Supervisor: Ms. Ch. Prathima

Modes: ① AES-256-GCM only · ② ML-KEM only (key establishment, no file encryption) · ③ ML-KEM + AES-256-GCM (proposed) · ④ RSA-2048-OAEP + AES-256-GCM (classical reference).
Levels: Standard = ML-KEM-512, High = ML-KEM-768 (default), Maximum = ML-KEM-1024.

## Windows setup (PowerShell, Python 3.10+)
```
cd QuantumShield
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```
(or double-click `setup.bat` then `run.bat`). Open http://127.0.0.1:5000, register two accounts (e.g. sender & receiver). The DB and keys are created in `instance/` on first start and never overwritten.
Tests: `python -m pytest -q` (set `QS_MLKEM_BACKEND=kyber-py` to run on the pure-Python backend)

## ML-KEM backends
`QS_MLKEM_BACKEND=auto|pqcrypto|kyber-py` (default auto = native `pqcrypto` if installed, else pure-Python `kyber-py`; the active backend is shown in the sidebar and stored in every benchmark). Install native with `pip install -r requirements-native.txt` (works in the Linux build sandbox; **not verified on Windows by the authors** — if it fails, the app still runs on kyber-py). Neither backend is claimed to be formally validated. `cryptography` 50 also exposes ML-KEM-768/1024 only (no 512) and is not integrated.

## Demo flow
1. Receiver: Key Management → generate ML-KEM key (and RSA key). Sender: generate an AES key.
2. Comparison Lab → Compare All Approaches (real operations; ML-KEM-only file metrics show N/A).
3. Sender: Encrypt → choose mode, receiver key, duration; download package. Receiver: Decrypt → file recovered; tamper with the package and see it refused.
4. HNDL Simulation → Run. 5. Benchmark → run ≥10 iterations → Analytics (charts, improvement tables, CSV/JSON, Print report).

## Security assumptions & limitations
Local single-server educational app: server holds keys (encrypted at rest with `instance/master.key`) and sees plaintext during processing, so it is NOT end-to-end secure against the server. Verify receiver key fingerprints out of band. Not externally audited; for public deployment use HTTPS, a production WSGI server and proper key management. ML-KEM is the pure-Python `kyber-py`; the HNDL lab models key compromise, it is not a quantum attack. AES key sharing between users is not implemented (AES keys are per-user).
See `IMPLEMENTATION_STATUS.md` and `docs/`.

## Refined release notes
- Upgrade an existing installation **without losing data**: see `docs/UPGRADE_AND_BACKUP.md` (backup `instance\` first, never delete `master.key`). Changes: `CHANGELOG.md`; security review: `docs/SECURITY_REVIEW.md`.
- ML-KEM backends: **pqcrypto** (native C, used when installed) and **kyber-py** (pure Python, educational); selectable and interoperable. AES key sharing is implemented (grant/revoke on the AES page).
- Printing the research report: Analytics → *Print / save PDF* → A4, untick **Headers and footers** (Chrome: *More settings*). Background graphics are not required.
- Tests: `python -m pytest -q` (62 tests). Use `QS_MLKEM_BACKEND=kyber-py` to run on the pure-Python backend.
- Known issues: Windows run of the new analytics/print layout and `pqcrypto` on Windows are verified only by the project team; Python-only memory metric; see security limitations.
