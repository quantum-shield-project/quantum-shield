from tests.test_app import tok, login, mk, enc, dec
from tests.test_refined import app
def test_share_is_file_specific(app):
    a, b = login(app, "own_a"), login(app, "rcv_b"); mk(a, "aes"); enc(a, "aes", b"one", aes_key="1"); enc(a, "aes", b"two", aes_key="1")
    a.post("/aes/share", data={"csrf": tok(a, "/aes"), "key_id": "1", "username": "rcv_b", "package_id": "1"})
    second = a.get("/packages/2/download").data
    assert b.get("/packages/1/download").status_code == 200 and b.get("/packages/2/download").status_code == 404
    assert dec(b, second, 1).status_code == 302 and "#1 aes" in b.get("/decrypt").get_data(as_text=True)
def test_duplicate_submit_and_revoke_log(app):
    a = login(app, "own_a"); d = {"csrf": tok(a, "/keys"), "kind": "aes", "once": "x1"}
    a.post("/keys", data=d); a.post("/keys", data=d); a.post("/keys/1/revoke", data=d)
    h = a.get("/keys").get_data(as_text=True); assert h.count("/revoke") == 0 and "<td>2</td>" not in h
def test_sender_role_enforced(app):
    c = app.test_client(); p = "password123"
    c.post("/register", data={"csrf": tok(c, "/register"), "username": "only_send", "password": p, "confirm": p, "full_name": "S", "role": "sender"})
    c.post("/login", data={"csrf": tok(c), "username": "only_send", "password": p})
    assert c.post("/keys", data={"csrf": tok(c, "/keys"), "kind": "kem"}).status_code == 403
