import os, pytest
from quantumshield.crypto import engines as E
from quantumshield.simulation import hndl
from quantumshield.benchmarking import bench

DATA = os.urandom(5000)
@pytest.mark.parametrize("p", list(E.KEMS))
def test_kem_agreement(p):
    ek, dk = E.kem_keygen(p); s, ct = E.kem_encaps(p, ek)
    assert E.kem_decaps(p, dk, ct) == s and len(s) == 32
@pytest.mark.parametrize("p", list(E.KEMS))
@pytest.mark.parametrize("d", [b"", b"x", DATA])
def test_combined_roundtrip(p, d):
    ek, dk = E.kem_keygen(p); assert E.combined_decrypt(dk, E.combined_encrypt(d, ek, p)) == d
def test_aes_roundtrip_and_wrong_key():
    k = E.aes_keygen(); b = E.aes_encrypt(k, DATA)
    assert E.aes_decrypt(k, b) == DATA
    with pytest.raises(E.PackageError): E.aes_decrypt(E.aes_keygen(), b)
def test_rsa_roundtrip():
    k = E.rsa_keygen(); assert E.rsa_decrypt(k, E.rsa_encrypt(DATA, k.public_key())) == DATA
def test_tamper_detection():
    ek, dk = E.kem_keygen("ML-KEM-768"); b = E.combined_encrypt(DATA, ek, "ML-KEM-768")
    for i in (len(b) - 1, len(b) - 20, 30, 200):   # tag, ciphertext, header (AAD)
        t = bytearray(b); t[i] ^= 1
        with pytest.raises(E.PackageError): E.combined_decrypt(dk, bytes(t))
def test_malformed_packages():
    ek, dk = E.kem_keygen("ML-KEM-512")
    for bad in (b"", b"junk", E.MAGIC + b"\xff\xff\xff\xff"):
        with pytest.raises(E.PackageError): E.combined_decrypt(dk, bad)
def test_implicit_rejection():
    ek, dk = E.kem_keygen("ML-KEM-768"); s, ct = E.kem_encaps("ML-KEM-768", ek)
    assert E.kem_decaps("ML-KEM-768", dk, bytes([ct[0] ^ 1]) + ct[1:]) != s  # no exception, different secret
def test_no_secrets_in_package():
    k = E.aes_keygen(); ek, dk = E.kem_keygen("ML-KEM-768")
    assert k not in E.aes_encrypt(k, DATA) and dk not in E.combined_encrypt(DATA, ek, "ML-KEM-768")
def test_hndl_outcomes():
    s = hndl.run()["stages"]
    assert not any(s["initial_attack_recovered"].values())
    assert s["classical_recovered_after_rsa_key_release"] is True
    assert s["proposed_recovered_with_rsa_key_only"] is False
    assert s["control_aes_recovered_after_aes_key_release"] and s["control_proposed_recovered_after_mlkem_key_release"]
    assert s["kem_only_attacker_secret_matches"] is False
def test_formulas_and_na():
    assert bench.improvement(100, 80) == 20 and bench.improvement(100, 120, False) == 20
    assert bench.improvement(0, 5) is None and bench.storage_overhead(110, 100) == 10 and bench.storage_overhead(5, 0) is None
def test_benchmark_na_handling():
    m = bench.run(1000, 3)["modes"]
    assert m["ML-KEM-768 only"]["file_enc_ms"] == "N/A" and "enc_ms" not in m["ML-KEM-768 only"]
    assert m["ML-KEM-768 + AES-256-GCM"]["package_bytes"] > 1000 + 1088
