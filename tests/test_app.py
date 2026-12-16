import io, re, pytest
from quantumshield.webapp import create_app

@pytest.fixture
def app(tmp_path): return create_app({"TESTING": True, "DATABASE": str(tmp_path / "t.db")})
def tok(c, url="/login"): return re.search(r'name="csrf" value="(\w+)"', c.get(url).get_data(as_text=True)).group(1)
def login(app, u):
    c = app.test_client(); t = tok(c, "/register")
    c.post("/register", data={"csrf": t, "username": u, "password": "password123", "confirm": "password123", "full_name": u, "role": "both"}); t = tok(c)
    c.post("/login", data={"csrf": t, "username": u, "password": "password123"}); return c
def mk(c, kind, param="ML-KEM-768"):
    c.post("/keys", data={"csrf": tok(c, "/keys"), "kind": kind, "param": param})
def enc(c, mode, data, **kw):
    return c.post("/encrypt", data={"csrf": tok(c, "/encrypt"), "mode": mode, "years": "10", "file": (io.BytesIO(data), "../evil name.bin"), **kw}, content_type="multipart/form-data", follow_redirects=True)
def dec(c, blob, kid):
    return c.post("/decrypt", data={"csrf": tok(c, "/decrypt"), "key": str(kid), "package": (io.BytesIO(blob), "p.qspk")}, content_type="multipart/form-data")

def test_csrf_and_auth(app):
    c = app.test_client(); assert c.get("/").status_code == 302
    assert c.post("/login", data={"username": "x", "password": "y"}).status_code == 400
    assert app.test_client().get("/export.csv").status_code == 302
def test_three_modes_roundtrip_and_tamper(app):
    alice, bob = login(app, "alice"), login(app, "bob"); data = b"\x00secret\xff" * 500
    mk(bob, "kem"); mk(bob, "rsa"); mk(alice, "aes")                       # bob key ids: 1 (kem) 2 (rsa); alice aes: 3
    enc(alice, "combined", data, receiver="1", sensitivity="critical"); enc(alice, "rsa", data, receiver="2"); enc(alice, "aes", data, aes_key="3")
    r = dec(bob, alice.get("/packages/1/download").data, 1); assert r.data == data and "evil" not in r.headers["Content-Disposition"].replace("evil_name", "")
    assert dec(bob, alice.get("/packages/2/download").data, 2).data == data
    assert dec(alice, alice.get("/packages/3/download").data, 3).data == data
    blob = bytearray(alice.get("/packages/1/download").data); blob[-1] ^= 1
    r = dec(bob, bytes(blob), 1); assert r.status_code == 302 and b"secret" not in r.data           # refused, no plaintext
    assert alice.get("/packages/1/download").status_code == 200 and login(app, "eve").get("/packages/1/download").status_code == 404
def test_wrong_key_and_foreign_key(app):
    a, b = login(app, "user_a"), login(app, "user_b"); mk(a, "kem"); mk(b, "kem")
    enc(a, "combined", b"hi", receiver="1"); r = dec(b, a.get("/packages/1/download").data, 2); assert r.status_code == 302
    assert dec(b, a.get("/packages/1/download").data, 1).status_code == 302   # b does not hold key 1
def test_key_persistence_across_restart(tmp_path):
    cfg = {"TESTING": True, "DATABASE": str(tmp_path / "p.db")}; a1 = create_app(cfg); c = login(a1, "user_u"); mk(c, "kem"); enc(c, "combined", b"persist", receiver="1")
    a2 = create_app(cfg); c2 = a2.test_client(); c2.post("/login", data={"csrf": tok(c2), "username": "user_u", "password": "password123"})
    assert dec(c2, c2.get("/packages/1/download").data, 1).data == b"persist"
def test_simulation_benchmark_analytics_exports(app):
    c = login(app, "sim"); assert "Analytics" in c.get("/analytics").get_data(as_text=True) and "No benchmark data" in c.get("/analytics").get_data(as_text=True)
    r = c.post("/simulate", data={"csrf": tok(c, "/simulate"), "param": "ML-KEM-768"}).get_data(as_text=True); assert "RECOVERED" in r and "NOT recovered" in r
    assert c.post("/benchmark", data={"csrf": tok(c, "/benchmark"), "size": "1024", "iters": "3"}).status_code == 302
    assert c.post("/benchmark", data={"csrf": tok(c, "/benchmark"), "size": "999999999", "iters": "3"}).status_code == 302
    assert "c_keygen" in c.get("/analytics").get_data(as_text=True) and c.get("/export.csv").data.startswith(b"session")
    assert c.get("/export.json").get_json()[0]["modes"]; assert "N/A" in c.post("/lab", data={"csrf": tok(c, "/lab")}).get_data(as_text=True)
def test_all_pages_render(app):
    c = login(app, "page_u")
    for u in ["/", "/keys", "/encrypt", "/decrypt", "/lab", "/simulate", "/benchmark", "/analytics", "/history", "/about"]: assert c.get(u).status_code == 200, u
