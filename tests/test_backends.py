import os, pytest
from quantumshield.crypto import engines as E
BE = E.available_backends(); D = os.urandom(3000)
@pytest.fixture(autouse=True)
def restore():
    prev = E.backend_name(); yield; E.set_backend(prev)
@pytest.mark.parametrize("be", BE)
@pytest.mark.parametrize("p", list(E.KEMS))
def test_each_backend_roundtrip_and_sizes(be, p):
    E.set_backend(be); ek, dk = E.kem_keygen(p); s, ct = E.kem_encaps(p, ek); assert E.kem_decaps(p, dk, ct) == s and len(s) == 32
    assert E.combined_decrypt(dk, E.combined_encrypt(D, ek, p)) == D
    sizes = {"ML-KEM-512": (800, 1632, 768), "ML-KEM-768": (1184, 2400, 1088), "ML-KEM-1024": (1568, 3168, 1568)}[p]; assert (len(ek), len(dk), len(ct)) == sizes
@pytest.mark.parametrize("p", list(E.KEMS))
def test_cross_backend_interoperability(p):
    if len(BE) < 2: pytest.skip("only one backend installed")
    for a in BE:
        for b in BE:
            ek, dk = E.kem_keygen(p, a); s, ct = E.kem_encaps(p, ek, b); assert E.kem_decaps(p, dk, ct, a) == s
            E.set_backend(b); pkg = E.combined_encrypt(D, ek, p); E.set_backend(a); assert E.combined_decrypt(dk, pkg) == D
def test_backend_recorded_in_package_and_no_silent_switch():
    ek, dk = E.kem_keygen("ML-KEM-768"); assert E.unpack(E.combined_encrypt(D, ek, "ML-KEM-768"))[0]["kem_impl"] == E.backend_name()
    with pytest.raises(RuntimeError): E.set_backend("does-not-exist")
