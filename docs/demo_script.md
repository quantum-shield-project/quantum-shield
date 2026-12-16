# Demonstration script
Start: `run.bat`, open http://127.0.0.1:5000, register `sender1` and `receiver1` (two browser windows/profiles).
**Intro (say):** "Attackers can store encrypted data today and decrypt it when quantum computers arrive (HNDL). We protect files with ML-KEM for key establishment and AES-256-GCM for file encryption, and we compare it with AES-only, ML-KEM-only and an RSA baseline."
## 5-minute quick demo
1. receiver1 → Key Management → ML-KEM-768 and RSA-2048 keys. 2. sender1 → ③ Proposed → pick receiver key, 10 years, upload `sample_data/demo_confidential.txt`, Encrypt. 3. receiver1 → ③ → choose package → tick "verify only" → Decrypt: integrity verified. Untick to download. 4. HNDL Simulation → Run Complete Simulation. Say: "Captured data alone fails; after the RSA key is released only the RSA file opens; the ML-KEM+AES file does not." 5. Comparison Lab → Compare All (quick results, not formal).
## 15-minute detailed demo
- **① AES-only:** sender creates an AES key, shares it with receiver1 (Grant access), encrypts, receiver verifies/decrypts. Say: "AES is strong, but the key had to be provisioned in advance — trusted sharing, not key exchange."
- **② ML-KEM-only:** pick ML-KEM-768, run. Show VERIFIED agreement, sizes, timings, and N/A for file operations. Say: "ML-KEM is a KEM; it cannot encrypt files."
- **③ Proposed:** repeat for 512/1024; show confidentiality-until date. Tamper with a downloaded package (flip a byte) and import it: refused.
- **④ RSA reference:** encrypt/decrypt; say it is a baseline, not quantum-resistant.
- **HNDL lab:** click stages 1→14 one by one. Explain Stage 7 (simulated compromise, no quantum computer), 8 (classical recovered), 9 (combined protected under classical-only compromise), 10 (AES-only), 11 (ML-KEM-only, N/A file), 12/13 controls ("PQC does not stop key theft"), 14 summary.
- **Benchmark:** run "File-size sweep" (10 iterations) and "Native vs pure-Python ML-KEM". Open Analytics; show keygen improvement table, throughput lines, backend comparison; say which numbers are your own run. Export CSV/JSON; Print report.
**Conclusion (say):** "ML-KEM and AES-GCM are complementary; the combined system gives complete protection; the measured advantage is key generation vs RSA, while combined encryption adds key-establishment cost and ~1 KB overhead."
**Likely questions:** see `docs/viva_questions.md` (esp. 7, 19, 21, 34, 46, 47).
