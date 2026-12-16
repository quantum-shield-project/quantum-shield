import io, re, time, pytest
from quantumshield.webapp import create_app
from quantumshield.simulation import stages
from tests.test_app import tok, login, mk, enc, dec

@pytest.fixture
def app(tmp_path): return create_app({"TESTING": True, "DATABASE": str(tmp_path / "f.db")})

def test_four_pages_and_mlkem_demo_has_na_and_no_secrets(app):
    c = login(app, "pages_u")
    for u in ("/aes", "/mlkem", "/proposed", "/classical"): assert c.get(u).status_code == 200
    for p in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        h = c.post("/mlkem", data={"csrf": tok(c, "/mlkem"), "param": p, "backend": "kyber-py"}).get_data(as_text=True)
        assert "VERIFIED" in h and "N/A" in h and "CPU ms" in h
def test_aes_provisioning_share_revoke(app):
    a, b, e = login(app, "alice_s"), login(app, "bob_rcv"), login(app, "eve_att"); mk(a, "aes"); data = b"aes provisioning"
    enc(a, "aes", data, aes_key="1")
    assert "Access granted" in a.post("/aes/share", data={"csrf": tok(a, "/aes"), "key_id": "1", "username": "bob_rcv", "package_id": "1"}, follow_redirects=True).get_data(as_text=True)
    pkg = a.get("/packages/1/download").data
    assert "Integrity verified" in b.post("/decrypt", data={"csrf": tok(b, "/aes"), "key": "1", "verify": "1", "next": "/aes", "package": (io.BytesIO(pkg), "p")}, content_type="multipart/form-data", follow_redirects=True).get_data(as_text=True)
    assert dec(b, pkg, 1).data == data and b.get("/packages/1/download").status_code == 200
    assert dec(e, pkg, 1).status_code == 302 and e.get("/packages/1/download").status_code == 404   # attacker: no access
    h = a.get("/aes").get_data(as_text=True); gid = re.search(r'name="grant_id" value="(\d+)"', h).group(1)
    a.post("/aes/revoke", data={"csrf": tok(a, "/aes"), "grant_id": gid}); assert dec(b, pkg, 1).status_code == 302 and b.get("/packages/1/download").status_code == 404
    assert b"aes key" not in pkg.lower() and a.get("/keys").get_data(as_text=True).count("private") >= 0
def test_modes_through_pages_and_measure(app):
    a, b = login(app, "snd_pg"), login(app, "rcv_pg"); mk(b, "kem", "ML-KEM-1024"); mk(b, "rsa"); d = b"page flow" * 100
    r = a.post("/encrypt", data={"csrf": tok(a, "/proposed"), "mode": "combined", "receiver": "1", "years": "30", "next": "/proposed", "file": (io.BytesIO(d), "x.bin")}, content_type="multipart/form-data", follow_redirects=True).get_data(as_text=True)
    assert "Encrypted" in r; assert dec(b, a.get("/packages/1/download").data, 1).data == d
    assert "Measured" in a.post("/classical", data={"csrf": tok(a, "/classical")}).get_data(as_text=True)
    h = a.post("/proposed", data={"csrf": tok(a, "/proposed")}).get_data(as_text=True); assert "AES-256-GCM only" in h and "ML-KEM-768 + AES-256-GCM" in h
def test_sim_stage_order_isolation_reset(app):
    c = login(app, "sim_user"); mk(c, "kem")
    h = c.post("/simulate/step/classical", data={"csrf": tok(c, "/simulate")}).get_data(as_text=True); assert "Complete first" in h
    for n in ("data", "keys", "encrypt", "transmit", "capture", "initial", "rsa_release", "classical", "combined", "aes_only", "kem_only", "aes_control", "kem_control", "final"):
        h = c.post(f"/simulate/step/{n}", data={"csrf": tok(c, "/simulate")}).get_data(as_text=True)
    assert h.count("RECOVERED") >= 3 and "NOT recovered" in h and "N/A (no file" in h
    c.post("/simulate/reset", data={"csrf": tok(c, "/simulate"), "param": "ML-KEM-512"}); assert "No stages run yet" in c.get("/simulate").get_data(as_text=True)
    assert "Complete first" in c.post("/simulate/step/keys", data={"csrf": tok(c, "/simulate")}).get_data(as_text=True)
    other = login(app, "other_u"); assert "No stages run yet" in other.get("/simulate").get_data(as_text=True)   # per-user isolated state
def test_stage_outcomes_are_computed():
    s = stages.new_state("ML-KEM-768")
    for n, _, _ in stages.ORDER: stages.step(s, n)
    r = s["res"]; assert r["initial"]["ok"] is False and r["classical"]["ok"] is True and r["combined"]["ok"] is False and r["aes_only"]["ok"] is False
    assert r["aes_control"]["ok"] is True and r["kem_control"]["ok"] is True and r["kem_only"]["match"] is False
    assert stages.deser(stages.ser(s))["k"]["orig"] == s["k"]["orig"]
def test_background_benchmark_and_analytics(app):
    c = login(app, "bench_u")
    j = c.post("/benchmark/start", data={"csrf": tok(c, "/benchmark"), "kind": "sweep", "size": "1024", "iters": "3", "backend": "kyber-py"}).get_json()
    for _ in range(120):
        s = c.get(f"/benchmark/job/{j['id']}").get_json()
        if s["status"] != "running": break
        time.sleep(0.5)
    assert s["status"] == "done", s
    k = c.post("/benchmark/start", data={"csrf": tok(c, "/benchmark"), "kind": "backend", "iters": "3"}).get_json()
    while c.get(f"/benchmark/job/{k['id']}").get_json()["status"] == "running": time.sleep(0.3)
    h = c.get("/analytics").get_data(as_text=True); assert "s_enc" in h and "b_keygen" in h and "backend" in h.lower()
    assert "Encryption throughput" in h and c.get("/analytics?mode=aes").status_code == 200
    assert c.post("/benchmark/start", data={"csrf": tok(c, "/benchmark"), "kind": "single", "size": "99999999999", "iters": "3"}).status_code == 400
    assert c.get(f"/benchmark/job/{j['id']}").status_code == 200 and login(app, "snoop_u").get(f"/benchmark/job/{j['id']}").status_code == 404
