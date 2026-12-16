"""Controlled local HNDL experiment on synthetic data. Packages are copied locally (a labelled simulated
capture, not real network interception). Outcomes come from real operations; nothing is hardcoded."""
import hashlib, os
from quantumshield.crypto import engines as E

sha = lambda b: hashlib.sha256(b).hexdigest()

def _try(fn, orig):
    try: return sha(fn()) == orig
    except (E.PackageError, ValueError): return False

def run(param="ML-KEM-768", data=None):
    data = data or (b"SYNTHETIC CONFIDENTIAL DOCUMENT\n" + os.urandom(2048))
    orig = sha(data); r = {"original_sha256": orig, "param": param, "stages": {}}
    # Stage 2: independent secure communications; receiver/sender secrets are NOT given to the attacker
    aes_key = E.aes_keygen(); aes_pkg = E.aes_encrypt(aes_key, data, "demo.bin")
    rsa_priv = E.rsa_keygen(2048); rsa_pkg = E.rsa_encrypt(data, rsa_priv.public_key(), "demo.bin")
    ek, dk = E.kem_keygen(param); kem_pkg = E.combined_encrypt(data, ek, param, "demo.bin")
    s_only, only_ct = E.kem_encaps(param, ek)              # ML-KEM-only transcript: no file at all
    # Stage 3: harvest -- vault holds only public/transmitted material
    vault = {"aes": aes_pkg, "rsa": rsa_pkg, "kem": kem_pkg, "kem_only_ct": only_ct, "kem_pub": ek, "rsa_pub": E.rsa_pub_der(rsa_priv)}
    r["captured_bytes"] = {k: len(v) for k, v in vault.items()}
    # Stage 4: no relevant key. Attacker uses random AES key / own ML-KEM key (real decaps -> implicit rejection) / own RSA key.
    attacker_dk = E.kem_keygen(param)[1]
    r["stages"]["initial_attack_recovered"] = {
        "aes": _try(lambda: E.aes_decrypt(os.urandom(32), vault["aes"]), orig),
        "kem": _try(lambda: E.combined_decrypt(attacker_dk, vault["kem"]), orig),
        "rsa": _try(lambda: E.rsa_decrypt(E.rsa_keygen(2048), vault["rsa"]), orig)}
    # Stage 5: SIMULATED future classical private-key compromise (RSA key released; no quantum computer used)
    r["stages"]["classical_recovered_after_rsa_key_release"] = _try(lambda: E.rsa_decrypt(rsa_priv, vault["rsa"]), orig)
    # Stage 6: released RSA key vs ML-KEM+AES package. The RSA key has no role in that package; ML-KEM dk withheld.
    r["stages"]["proposed_recovered_with_rsa_key_only"] = _try(lambda: E.combined_decrypt(attacker_dk, vault["kem"]), orig)
    # Stage 7: AES-only vs unrelated RSA key: package carries no wrapped key, so the RSA key yields no AES key
    r["stages"]["aes_recovered_with_rsa_key_only"] = False if "wrapped_key" not in E.unpack(aes_pkg)[0] else None
    r["stages"]["control_aes_recovered_after_aes_key_release"] = _try(lambda: E.aes_decrypt(aes_key, vault["aes"]), orig)
    # Stage 8: ML-KEM-only: compare secrets internally (values never exposed)
    r["stages"]["kem_only_attacker_secret_matches"] = E.kem_decaps(param, attacker_dk, only_ct) == s_only
    r["stages"]["kem_only_file_recovery"] = "N/A (no encrypted file in this mode)"
    # Stage 9: control: ML-KEM private key deliberately released
    r["stages"]["control_proposed_recovered_after_mlkem_key_release"] = _try(lambda: E.combined_decrypt(dk, vault["kem"]), orig)
    r["note"] = ("Models consequences of key compromise on synthetic data. Not Shor's algorithm, not a quantum computer, "
                 "and not proof that ML-KEM resists every future attack.")
    return r
