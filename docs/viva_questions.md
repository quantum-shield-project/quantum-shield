# Viva Questions (60)
1. **What is HNDL?** Attackers copy encrypted data now and decrypt it later when a quantum computer exists.
2. **Why does it matter?** Data that must stay secret for 10–30 years can be harvested today.
3. **What is post-quantum cryptography (PQC)?** Classical-computer algorithms designed to resist known quantum attacks.
4. **Why are quantum computers a threat to RSA?** Shor's algorithm factors large numbers efficiently on a large quantum computer, breaking RSA/ECC key exchange.
5. **What is Shor's algorithm?** A quantum algorithm for factoring/discrete logs in polynomial time.
6. **What is Grover's algorithm?** A quantum search giving a square-root speed-up, so AES-256 keeps about 128-bit effective strength.
7. **Is AES-256 broken by quantum computers?** No. It is considered strong; AES-only security depends on how the key is provisioned.
8. **What is AES?** A symmetric block cipher (FIPS 197).
9. **Why AES-256?** Large security margin, including against Grover.
10. **What is GCM?** Counter mode with a Galois authentication tag (NIST SP 800-38D): confidentiality plus integrity.
11. **What is authenticated encryption?** Encryption that also detects tampering; decryption fails if data is changed.
12. **What is a nonce?** A unique 96-bit value per encryption; reusing it with the same key breaks GCM.
13. **What is an authentication tag?** The 16-byte value GCM checks before releasing plaintext.
14. **What is AAD?** Additional authenticated data: our package header, authenticated but not encrypted.
15. **What is ML-KEM?** NIST FIPS 203 key encapsulation mechanism (formerly Kyber).
16. **What is key encapsulation?** The sender uses a public key to produce a shared secret plus a ciphertext.
17. **What is decapsulation?** The receiver uses the private key and ciphertext to recover the same secret.
18. **What is a shared secret?** A 32-byte value both sides hold; it is never shown or stored in packages.
19. **Can ML-KEM encrypt a file?** No. It is only a KEM, so file metrics are N/A in Mode 2.
20. **Why combine ML-KEM and AES?** ML-KEM establishes the key; AES-GCM efficiently protects the file.
21. **Why not AES alone?** It needs a securely pre-shared key and has no public-key establishment.
22. **Why not ML-KEM alone?** It cannot encrypt files or authenticate data.
23. **What is HKDF?** RFC 5869 key derivation; we use HKDF-SHA256 with context info (version, parameter set, receiver fingerprint, KEM ciphertext hash).
24. **Why not use the shared secret directly?** HKDF gives domain separation and context binding.
25. **Three protection levels?** Standard = ML-KEM-512, High = ML-KEM-768 (default), Maximum = ML-KEM-1024, all with AES-256-GCM.
26. **Security categories?** ML-KEM-512/768/1024 target NIST categories 1/3/5.
27. **What is the confidentiality duration?** Your requirement, not a guaranteed cryptographic lifetime.
28. **Why RSA as a reference?** It shows what a future key break does to a classical system.
29. **RSA-OAEP?** RSA padding (RFC 8017) used here to wrap the AES key.
30. **What is future key compromise?** An attacker later obtains a private key (by breaking RSA, theft or leak).
31. **Is the HNDL simulation a real quantum attack?** No. It releases a demo RSA key to model the consequence.
32. **What does the simulation show?** Captured data is useless without keys; a released RSA key opens the RSA package but not the ML-KEM+AES package.
33. **Why does AES-only survive the RSA compromise?** The RSA key is unrelated to its key; but a leaked AES key breaks it (control).
34. **What if the ML-KEM private key leaks?** The file is recoverable (control). PQC does not stop key theft.
35. **What is implicit rejection?** A corrupted KEM ciphertext gives a different secret, not an error; AES-GCM then fails.
36. **How is the file recovered?** Decapsulate → HKDF → AES-GCM authenticate+decrypt.
37. **What if the package is modified?** The tag check fails and no plaintext is released.
38. **What does the package contain?** Version, mode, parameter set, KEM ciphertext, nonce, KDF, fingerprint, metadata, ciphertext+tag; no keys.
39. **How are private keys stored?** AES-GCM-encrypted with a server master key in `instance/`.
40. **What is the server trust assumption?** The server handles keys/plaintext, so this is not end-to-end secure against the server.
41. **How does AES key sharing work?** Revocable database grants; trusted provisioning, not key exchange.
42. **How is time measured?** `perf_counter_ns` with warm-ups and repeated iterations.
43. **How is CPU measured?** `process_time` over a batch (coarse timer on Windows).
44. **How is memory measured?** `tracemalloc` peak: Python allocations only.
45. **Improvement formula?** ((Baseline − Proposed)/Baseline)×100 for lower-is-better metrics.
46. **Was the 10% target met?** Only for ML-KEM vs RSA key generation, which is a measured, caveated result; the combined mode is not faster than AES-only.
47. **Native vs pure-Python?** Native `pqcrypto` is ~25–45× faster in our runs: an implementation optimisation, not an algorithmic one.
48. **Why can't you compare ML-KEM encapsulation with file encryption?** They are different operations.
49. **Overhead of the proposed system?** About the KEM ciphertext size (1088 B for ML-KEM-768) plus header.
50. **Main limitations?** Local single-server model, simulated capture, unaudited, backends not formally validated, Windows install not verified by me.
51. **Which ML-KEM implementations does the project use?** pqcrypto (native C, preferred) and kyber-py (pure Python, educational); the active one is shown and stored with every benchmark.
52. **Why is native faster?** C vs Python: an implementation-level optimisation, not a new algorithm.
53. **Why did some CPU values exceed 100% or equal 0?** Windows CPU counters update about every 15.6 ms, so very short batches are quantised; methodology v2 measures over longer windows and flags unreliable values.
54. **Why can utilisation exceed 100% in principle?** Multi-threaded work (process CPU time sums threads); v2 uses per-thread time and never caps values.
55. **What does tracemalloc measure?** Peak Python allocations, not total native memory.
56. **Is package size network traffic?** No, it is the serialized package length.
57. **Why can proposed encryption be slower than RSA+AES yet decryption faster?** Encapsulation + HKDF cost on encrypt; ML-KEM decapsulation is cheaper than RSA-2048 private-key operations in these measurements.
58. **Why not claim RSA-2048 vs ML-KEM-768 is like-for-like?** They are different security categories and algorithm families.
59. **What does the database migration do?** Adds columns/tables in one transaction after a one-time backup; no rows change.
60. **Is the activity log tamper-proof?** No; it is ordinary database data.
