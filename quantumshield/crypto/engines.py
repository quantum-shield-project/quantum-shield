"""Real cryptography only: AES-256-GCM, ML-KEM (FIPS 203 via kyber-py), RSA-OAEP, HKDF-SHA256.
ML-KEM is used ONLY for key establishment; it never encrypts files."""
import base64, hashlib, json, os, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidTag
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

MAGIC = b"QSPK1"
KEMS = {"ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}
LEVELS = {"standard": "ML-KEM-512", "high": "ML-KEM-768", "maximum": "ML-KEM-1024"}
b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode
fingerprint = lambda pub: hashlib.sha256(pub).hexdigest()[:32]

class PackageError(Exception): pass

# Package: MAGIC | u32 header_len | header(JSON) | AES-GCM ciphertext+tag.
# (MAGIC|len|header) is the GCM AAD, so header tampering fails authentication.
def pack(header: dict, ct: bytes) -> bytes:
    h = json.dumps(header, sort_keys=True).encode()
    return MAGIC + struct.pack(">I", len(h)) + h + ct

def unpack(blob: bytes):
    if len(blob) < 9 or blob[:5] != MAGIC: raise PackageError("bad magic")
    n = struct.unpack(">I", blob[5:9])[0]
    if n > 1 << 20 or 9 + n > len(blob): raise PackageError("bad header length")
    try: header = json.loads(blob[9:9 + n])
    except Exception: raise PackageError("bad header")
    if not isinstance(header, dict): raise PackageError("bad header")
    return header, blob[:9 + n], blob[9 + n:]

def _seal(key, plaintext, header):
    nonce = os.urandom(12)
    header = dict(header, nonce=b64(nonce))
    h = json.dumps(header, sort_keys=True).encode()
    aad = MAGIC + struct.pack(">I", len(h)) + h
    return pack(header, AESGCM(key).encrypt(nonce, plaintext, aad))

def _open(key, blob, expect_mode):
    header, aad, ct = unpack(blob)
    if header.get("mode") != expect_mode: raise PackageError("wrong mode identifier")
    try: return AESGCM(key).decrypt(unb64(header["nonce"]), ct, aad)  # no unauthenticated plaintext released
    except (InvalidTag, KeyError, ValueError): raise PackageError("authentication failed")

# Mode 1: AES-256-GCM only (key pre-shared out of band; never in the package)
def aes_keygen(): return AESGCM.generate_key(256)
def aes_encrypt(key, data, filename="file"): return _seal(key, data, {"mode": "AES-256-GCM", "filename": filename})
def aes_decrypt(key, blob): return _open(key, blob, "AES-256-GCM")

# Mode 2: ML-KEM only (key establishment; no file encryption exists in this mode)
class _PyBackend:
    name, label = "kyber-py", "pure-Python educational reference (kyber-py)"
    def keygen(s, p): return KEMS[p].keygen()
    def encaps(s, p, ek): return KEMS[p].encaps(ek)           # (secret, ct)
    def decaps(s, p, dk, ct): return KEMS[p].decaps(dk, ct)
class _PQBackend:
    name, label = "pqcrypto", "native C (PQClean via pqcrypto)"
    def __init__(s):
        import importlib
        s.m = {p: importlib.import_module("pqcrypto.kem." + p.lower().replace("-", "_")) for p in KEMS}
    def keygen(s, p): pk, sk = s.m[p].keygen(); return bytes(pk), bytes(sk)
    def encaps(s, p, ek): ct, ss = s.m[p].encaps(ek); return bytes(ss), bytes(ct)
    def decaps(s, p, dk, ct): return bytes(s.m[p].decaps(dk, ct))
BACKENDS = {"kyber-py": _PyBackend()}
try: BACKENDS["pqcrypto"] = _PQBackend()
except Exception: pass
_active = None
def available_backends(): return list(BACKENDS)
def set_backend(name="auto"):
    """Explicit selection; never switches silently. 'auto' = pqcrypto if installed, else kyber-py (resolved name is displayed/recorded)."""
    global _active
    if name == "auto": name = "pqcrypto" if "pqcrypto" in BACKENDS else "kyber-py"
    if name not in BACKENDS: raise RuntimeError(f"ML-KEM backend '{name}' is not available; installed: {list(BACKENDS)}")
    _active = name; return name
def backend_name(): return _active
def backend_label(): return BACKENDS[_active].label
def backend_versions():
    import importlib.metadata as m
    return {n: m.version(n) for n in ("cryptography", "kyber-py", "pqcrypto") if _has(n, m)}
def _has(n, m):
    try: m.version(n); return True
    except Exception: return False
set_backend(os.environ.get("QS_MLKEM_BACKEND", "auto"))
_B = lambda b: BACKENDS[b or _active]
# Mode 2 primitives: ML-KEM only (key establishment; no file encryption exists here)
def kem_keygen(param, backend=None): return _B(backend).keygen(param)            # (ek public, dk private)
def kem_encaps(param, ek, backend=None): return _B(backend).encaps(param, ek)    # (secret, kem_ct)
def kem_decaps(param, dk, ct, backend=None): return _B(backend).decaps(param, dk, ct)  # implicit rejection: bad ct -> different secret

# HKDF-SHA256 with domain separation + context binding
def derive_key(secret, param, receiver_fp, kem_ct):
    info = b"QuantumShield/v1|" + param.encode() + b"|AES-256-GCM|" + receiver_fp.encode() + b"|" + hashlib.sha256(kem_ct).digest()
    return HKDF(hashes.SHA256(), 32, salt=None, info=info).derive(secret)

# Mode 3: ML-KEM + AES-256-GCM (proposed)
def combined_encrypt(data, ek, param, filename="file", level="high", years=10, sensitivity="general"):
    fp = fingerprint(ek); secret, kct = kem_encaps(param, ek)
    key = derive_key(secret, param, fp, kct)
    return _seal(key, data, {"mode": "ML-KEM+AES-256-GCM", "version": 1, "kem": param, "kdf": "HKDF-SHA256",
        "receiver_fp": fp, "kem_impl": _active, "kem_ct": b64(kct), "filename": filename, "level": level,
        "confidentiality_years": years, "sensitivity": sensitivity})

def combined_decrypt(dk, blob):
    header, _, _ = unpack(blob)
    if header.get("kem") not in KEMS: raise PackageError("invalid algorithm identifier")
    try: kct = unb64(header["kem_ct"]); key = derive_key(kem_decaps(header["kem"], dk, kct), header["kem"], header["receiver_fp"], kct)
    except Exception: raise PackageError("malformed key-establishment data")
    return _open(key, blob, "ML-KEM+AES-256-GCM")

# Mode 4: RSA-OAEP(SHA-256) + AES-256-GCM (classical reference)
_OAEP = lambda: padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
def rsa_keygen(bits=2048): return rsa.generate_private_key(65537, bits)
def rsa_pub_der(priv): return priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
def rsa_priv_der(priv): return priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
def rsa_encrypt(data, pub, filename="file"):
    key = AESGCM.generate_key(256)
    return _seal(key, data, {"mode": "RSA-OAEP+AES-256-GCM", "filename": filename, "wrapped_key": b64(pub.encrypt(key, _OAEP()))})
def rsa_unwrap(priv, blob):
    header, _, _ = unpack(blob); return priv.decrypt(unb64(header["wrapped_key"]), _OAEP())
def rsa_decrypt(priv, blob):
    try: key = rsa_unwrap(priv, blob)
    except Exception: raise PackageError("authentication failed")
    return _open(key, blob, "RSA-OAEP+AES-256-GCM")
