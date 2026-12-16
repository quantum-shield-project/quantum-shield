"""Stateful, stage-by-stage HNDL lab. Uses isolated demo keys created inside the simulation state (never ordinary user keys).
Every stage performs real cryptographic operations; outcomes are computed, not hardcoded."""
import base64, hashlib, json, os
from cryptography.hazmat.primitives import serialization
from quantumshield.crypto import engines as E
sha = lambda b: hashlib.sha256(b).hexdigest()
ORDER = [("data", "Generate synthetic confidential data", []), ("keys", "Establish cryptographic keys", ["data"]), ("encrypt", "Encrypt demonstration files", ["keys"]),
 ("transmit", "Transmit encrypted packages", ["encrypt"]), ("capture", "Capture encrypted packages (Harvest Now)", ["transmit"]), ("initial", "Attempt initial recovery", ["capture"]),
 ("rsa_release", "Simulate future RSA private-key compromise", ["capture"]), ("classical", "Attempt classical file recovery", ["rsa_release"]),
 ("combined", "Evaluate combined system recovery", ["rsa_release"]), ("aes_only", "Evaluate AES-only protection", ["rsa_release"]),
 ("kem_only", "Evaluate ML-KEM-only key establishment", ["capture"]), ("aes_control", "Run AES-key-compromise control", ["capture"]),
 ("kem_control", "Run ML-KEM private-key-compromise control", ["capture"]), ("final", "Display final comparison", ["capture"])]
DEPS = {k: d for k, _, d in ORDER}
def new_state(param="ML-KEM-768"): return {"param": param, "done": [], "res": {}, "k": {}, "p": {}, "v": {}}
def ser(s): return json.dumps(s, default=lambda b: {"__b": base64.b64encode(b).decode()})
def deser(t): return json.loads(t, object_hook=lambda d: base64.b64decode(d["__b"]) if set(d) == {"__b"} else d)
def step(s, name):
    if name not in DEPS: raise ValueError("unknown stage")
    miss = [d for d in DEPS[name] if d not in s["done"]]
    if miss: raise ValueError("Complete first: " + ", ".join(miss))
    s["res"][name] = globals()["_" + name](s)
    if name not in s["done"]: s["done"].append(name)
def _try(fn, orig):
    try: return sha(fn()) == orig
    except (E.PackageError, ValueError): return False
def _rsa(s): return serialization.load_der_private_key(s["k"]["rsa"], None)
def _data(s):
    s["k"]["data"] = b"SYNTHETIC CONFIDENTIAL DOCUMENT\n" + os.urandom(2048); s["k"]["orig"] = sha(s["k"]["data"])
    return {"ok": None, "text": f"{len(s['k']['data'])} synthetic bytes; SHA-256 {s['k']['orig'][:16]}…"}
def _keys(s):
    p = s["param"]; k = s["k"]; k["aes"] = E.aes_keygen(); k["rsa"] = E.rsa_priv_der(E.rsa_keygen(2048)); k["ek"], k["dk"] = E.kem_keygen(p); k["attacker_dk"] = E.kem_keygen(p)[1]
    return {"ok": None, "text": f"Demo AES-256 key, RSA-2048 pair and {p} pair created inside the simulation (backend: {E.backend_name()}). Private keys stay in the sealed simulation state."}
def _encrypt(s):
    k, p = s["k"], s["param"]; d = k["data"]
    s["p"]["aes"] = E.aes_encrypt(k["aes"], d, "demo.bin"); s["p"]["rsa"] = E.rsa_encrypt(d, _rsa(s).public_key(), "demo.bin"); s["p"]["kem"] = E.combined_encrypt(d, k["ek"], p, "demo.bin")
    k["only_secret"], s["p"]["kem_only_ct"] = E.kem_encaps(p, k["ek"])
    return {"ok": None, "text": "Created independent packages: AES-only, RSA+AES, ML-KEM+AES, plus a separate ML-KEM-only key-establishment transcript (no file)."}
def _transmit(s): return {"ok": None, "text": "Serialized sizes (B): " + ", ".join(f"{n}={len(v)}" for n, v in s["p"].items()) + ". Local simulated transmission, not real network traffic."}
def _capture(s):
    s["v"] = {"aes": s["p"]["aes"], "rsa": s["p"]["rsa"], "kem": s["p"]["kem"], "kem_only_ct": s["p"]["kem_only_ct"], "kem_pub": s["k"]["ek"]}
    return {"ok": None, "text": "Attacker vault holds copies of public/transmitted data only: packages, nonces, tags, KEM ciphertext, RSA-wrapped key, public keys. No plaintext, private keys, AES keys or shared secrets."}
def _initial(s):
    o = s["k"]["orig"]; v = s["v"]
    r = {"aes (random key)": _try(lambda: E.aes_decrypt(os.urandom(32), v["aes"]), o), "ML-KEM+AES (attacker's own ML-KEM key; real decapsulation, implicit rejection)": _try(lambda: E.combined_decrypt(s["k"]["attacker_dk"], v["kem"]), o),
         "RSA (attacker's own RSA key)": _try(lambda: E.rsa_decrypt(E.rsa_keygen(2048), v["rsa"]), o)}
    return {"ok": any(r.values()), "text": "No relevant key available: " + "; ".join(f"{k}: {'recovered' if x else 'not recovered'}" for k, x in r.items())}
def _rsa_release(s):
    s["k"]["rsa_released"] = True
    return {"ok": None, "text": "SIMULATED future classical private-key compromise: the demo RSA private key is released to the attacker. No quantum computer or Shor's algorithm is run."}
def _classical(s): ok = _try(lambda: E.rsa_decrypt(_rsa(s), s["v"]["rsa"]), s["k"]["orig"]); return {"ok": ok, "text": "Attacker unwrapped the AES key with the released RSA key and decrypted the harvested classical package; hash compared with the original."}
def _combined(s): ok = _try(lambda: E.combined_decrypt(s["k"]["attacker_dk"], s["v"]["kem"]), s["k"]["orig"]); return {"ok": ok, "text": "The released RSA key has no role in the ML-KEM+AES package; the ML-KEM private key was withheld. Decapsulation with any other key yields a different secret and GCM authentication fails."}
def _aes_only(s):
    v = s["v"]; no_wrap = "wrapped_key" not in E.unpack(v["aes"])[0]; guess = hashlib.sha256(s["k"]["rsa"]).digest()
    ok = _try(lambda: E.aes_decrypt(guess, v["aes"]), s["k"]["orig"])
    return {"ok": ok, "text": f"Package carries no wrapped key ({'confirmed' if no_wrap else 'unexpected'}); key derived from the released RSA key failed. AES-only safety depends entirely on how its key was provisioned and protected."}
def _kem_only(s):
    m = E.kem_decaps(s["param"], s["k"]["attacker_dk"], s["v"]["kem_only_ct"]) == s["k"]["only_secret"]
    return {"ok": None, "match": m, "text": f"Attacker secret matches real shared secret: {m} (compared internally; values never shown). File recovery: N/A (this mode has no encrypted file)."}
def _aes_control(s): ok = _try(lambda: E.aes_decrypt(s["k"]["aes"], s["v"]["aes"]), s["k"]["orig"]); return {"ok": ok, "text": "Control: the demo AES key is deliberately released; the captured AES-only file is recovered. Key compromise defeats any cipher."}
def _kem_control(s): ok = _try(lambda: E.combined_decrypt(s["k"]["dk"], s["v"]["kem"]), s["k"]["orig"]); return {"ok": ok, "text": "Control: the demo ML-KEM private key is deliberately released; real decapsulation + HKDF + AES-GCM recover the file. PQC does not protect against private-key theft or endpoint compromise."}
def _final(s):
    r = s["res"]; rows = {n: r[n]["ok"] for n in ("initial", "classical", "combined", "aes_only", "aes_control", "kem_control") if n in r}
    return {"ok": None, "rows": rows, "text": "Summary of executed stages. Models consequences of modelled key compromise; it is not proof that ML-KEM resists every future attack."}
