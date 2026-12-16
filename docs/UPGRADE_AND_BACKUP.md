# Safe upgrade, backup, rollback (Windows PowerShell)
Assumptions: your current install is in `$old` (edit the path). The upgrade never touches `instance\` (database, `master.key`, `secret.key`). **Never use `robocopy /MIR` or delete `instance\`.** Losing `master.key` makes every stored private/AES key permanently unreadable.

## 1. Stop the app and take backups
```powershell
$old = "C:\Users\$env:USERNAME\QuantumShield"          # <-- your existing folder
$stamp = Get-Date -Format yyyyMMdd_HHmmss; $bk = "$env:USERPROFILE\QuantumShield_backup_$stamp"
# stop the running server first (Ctrl+C in its window)
Copy-Item -Recurse "$old\instance" "$bk\instance"                       # DB + master.key + secret.key
Compress-Archive -Path "$old\*" -DestinationPath "$bk\code_before_upgrade.zip" -CompressionLevel Fastest   # old code (large if venv\ is inside; optional)
Get-ChildItem "$bk\instance"                                              # confirm quantumshield.db, master.key, secret.key are present
```
Keep `$bk` private (it contains keys); never commit or share it.

## 2. Install the refined code over the old code (instance\ and venv\ excluded)
```powershell
Expand-Archive "$env:USERPROFILE\Downloads\QuantumShield_Refined.zip" -DestinationPath "$env:USERPROFILE\qs_new"
robocopy "$env:USERPROFILE\qs_new\QuantumShield" $old /E /XD instance venv __pycache__ .pytest_cache   # copies/overwrites code only; deletes nothing
cd $old; .\venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -r requirements-native.txt      # optional native ML-KEM (not verified on Windows by the authors)
python -m pytest -q                         # tests use temporary databases/keys, never instance\
python app.py
```
On first start the database is upgraded automatically (schema v2) in one transaction: it adds `activity.status`, `benchmarks.method_version` and `schema_meta`, and first writes a one-time copy `instance\quantumshield.db.pre-v2.bak`. No row is changed or deleted. Existing users, keys, packages, activity and benchmark sessions (including your 50-iteration experiments) stay as they are; old CPU values remain stored untouched and are labelled "legacy methodology v1" in Analytics.

## 3. Verify nothing was lost
```powershell
python - <<'PY'
import sqlite3; c=sqlite3.connect(r"instance\quantumshield.db")
for t in ("users","keys","packages","benchmarks","activity","sims","key_grants"): print(t, c.execute(f"select count(*) from {t}").fetchone()[0])
print("schema", c.execute("select v from schema_meta where k='schema_version'").fetchone())
PY
```
Compare counts with `quantumshield.db.pre-v2.bak` (same query). Then log in, decrypt an old package, open Analytics.

## 4. Rollback
```powershell
# stop the server, then restore data and code
Copy-Item "$bk\instance\*" "$old\instance\" -Force
Expand-Archive "$bk\code_before_upgrade.zip" -DestinationPath "$old" -Force
```
(or restore only `quantumshield.db.pre-v2.bak` over `quantumshield.db`). Schema v2 only *adds* columns/tables, so older code is expected to read a v2 database, but that was not tested — restoring the backup is the guaranteed path.

## 5. Manual verification checklist
- [ ] App starts; login works with an existing account; old packages decrypt (all three modes).
- [ ] Analytics opens the latest **formal** single-size session by default; the approach dropdown filters exactly; Reset restores all; quick sessions are labelled as quick.
- [ ] Charts: two per row on desktop, one on mobile width; full names in tooltips; log axes labelled; proposed ★ highlighted; ML-KEM sets ascending.
- [ ] Print / save PDF (A4, "Headers and footers" unticked): white background, full title and team, no clipped labels, charts not split across pages. In Chrome print preview, "More settings" → Margins "Default".
- [ ] Activity History: search, status filter, category, pagination, CSV export; AES revoke shows key ID and receiver on both accounts.
- [ ] About page lists pqcrypto and kyber-py; Benchmark page runs in the background; CSV/JSON export open correctly.
