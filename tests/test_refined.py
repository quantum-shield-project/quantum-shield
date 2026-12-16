import base64, io, json, os, re, shutil, sqlite3, time, pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from werkzeug.security import generate_password_hash
from quantumshield.webapp import create_app
from quantumshield.crypto import engines as E
from quantumshield.benchmarking import bench
from quantumshield import extra
from tests.test_app import tok, login, mk, enc, dec

HERE = os.path.dirname(__file__); GOLD = json.load(open(os.path.join(HERE, "fixtures", "legacy_v1.json"))); u64 = base64.b64decode
@pytest.fixture
def app(tmp_path): return create_app({"TESTING": True, "DATABASE": str(tmp_path / "r.db")})
def uid(app, name): return sqlite3.connect(app.config["DATABASE"]).execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()[0]
def seed_bench(app, name, label="formal", size=1000, it=3, **kw):
    r = bench.run(size, it, **kw); c = sqlite3.connect(app.config["DATABASE"]); c.execute("INSERT INTO benchmarks(user_id,label,result,created,method_version) VALUES(?,?,?,?,2)", (uid(app, name), label, json.dumps(r), "2026-12-01T10:00:00")); c.commit(); c.close(); return r
def chart_keys(html):
    m = re.search(r"const CH=(\[.*\]);\n", html); return {r["k"] for ch in json.loads(m.group(1)) for r in ch["rows"]}

# ---- golden compatibility: packages written by the pre-refinement engines still decrypt
@pytest.mark.parametrize("be", E.available_backends())
def test_legacy_packages_still_decrypt(be):
    pt = u64(GOLD["plaintext_b64"]); prev = E.backend_name(); E.set_backend(be)
    try:
        assert E.combined_decrypt(u64(GOLD["kem"]["dk"]), u64(GOLD["kem"]["pkg"])) == pt
        assert E.aes_decrypt(u64(GOLD["aes"]["key"]), u64(GOLD["aes"]["pkg"])) == pt
        assert E.rsa_decrypt(serialization.load_der_private_key(u64(GOLD["rsa"]["priv"]), None), u64(GOLD["rsa"]["pkg"])) == pt
    finally: E.set_backend(prev)

# ---- non-destructive migration of a schema-v1 database
def test_migration_is_nondestructive_and_idempotent(tmp_path, monkeypatch):
    mkk = os.urandom(32); monkeypatch.setenv("QS_MASTER_KEY", mkk.hex()); db = str(tmp_path / "legacy.db"); c = sqlite3.connect(db); c.executescript(open(os.path.join(HERE, "fixtures", "schema_v1.sql")).read())
    seal = lambda b: (lambda n: n + AESGCM(mkk).encrypt(n, b, b"qs-key"))(os.urandom(12)); t = "2026-11-20T09:00:00"
    c.execute("INSERT INTO users VALUES(1,'legacy_user',?,?)", (generate_password_hash("password123"), t))
    c.execute("INSERT INTO keys(id,user_id,kind,param,fingerprint,public_blob,private_enc,created) VALUES(1,1,'kem','ML-KEM-768','fp',x'00',?,?)", (seal(u64(GOLD["kem"]["dk"])), t))
    c.execute("INSERT INTO packages(id,user_id,mode,filename,orig_size,pkg_size,receiver_key_id,until,blob,created) VALUES(1,1,'combined','g.txt',10,10,1,'2036-01-01',?,?)", (u64(GOLD["kem"]["pkg"]), t))
    old = bench.run(1000, 3); [old["meta"].pop(k) for k in ("methodology_version", "cpu_method", "memory_method")]; [m.pop("cpu_reliable") for m in old["modes"].values()]   # emulate a v1 record
    c.execute("INSERT INTO benchmarks(user_id,label,result,created) VALUES(1,'formal',?,?)", (json.dumps(old), t))
    c.execute("INSERT INTO activity(user_id,action,detail,created) VALUES(1,'login','',?)", (t,)); c.commit()
    before = {tb: c.execute(f"SELECT * FROM {tb}").fetchall() for tb in ("users", "keys", "packages", "benchmarks", "activity")}; c.close()
    app = create_app({"TESTING": True, "DATABASE": db}); assert os.path.exists(db + ".pre-v2.bak")
    c = sqlite3.connect(db); cols = lambda tb: [r[1] for r in c.execute(f"PRAGMA table_info({tb})")]
    assert "status" in cols("activity") and "method_version" in cols("benchmarks") and c.execute("SELECT v FROM schema_meta WHERE k='schema_version'").fetchone()[0] == "2"
    for tb, rows in before.items(): assert [r[:len(rows[0])] if rows else r for r in c.execute(f"SELECT * FROM {tb}").fetchall()] == rows, tb   # every old row byte-identical
    c.close(); bak = os.stat(db + ".pre-v2.bak").st_size; create_app({"TESTING": True, "DATABASE": db}); assert os.stat(db + ".pre-v2.bak").st_size == bak   # idempotent, backup not overwritten
    cl = app.test_client(); cl.post("/login", data={"csrf": tok(cl), "username": "legacy_user", "password": "password123"})
    r = cl.post("/decrypt", data={"csrf": tok(cl, "/decrypt"), "package_id": "1", "key": "1"}); assert r.data == u64(GOLD["plaintext_b64"])      # legacy key+package work through the real route
    h = cl.get("/analytics").get_data(as_text=True); assert "Legacy CPU methodology" in h; assert "Signed in" in cl.get("/history").get_data(as_text=True)
def test_failed_migration_rolls_back(tmp_path):
    db = str(tmp_path / "bad.db"); c = sqlite3.connect(db); c.executescript(open(os.path.join(HERE, "fixtures", "schema_v1.sql")).read())
    c.execute("INSERT INTO users VALUES(1,'keep_me','h','t')"); c.execute("CREATE VIEW schema_meta AS SELECT 'k' AS k, 'v' AS v"); c.commit(); c.close()   # forces the final INSERT of the migration to fail
    with pytest.raises(Exception): create_app({"TESTING": True, "DATABASE": db})
    c = sqlite3.connect(db); assert "status" not in [r[1] for r in c.execute("PRAGMA table_info(activity)")] and "method_version" not in [r[1] for r in c.execute("PRAGMA table_info(benchmarks)")]   # ALTERs rolled back
    assert c.execute("SELECT username FROM users").fetchone()[0] == "keep_me"

# ---- analytics: exact filter, isolation, defaults
def test_exact_mode_filter_and_isolation(app):
    a = login(app, "res_alpha"); seed_bench(app, "res_alpha"); b = login(app, "res_beta")
    allk = chart_keys(a.get("/analytics").get_data(as_text=True)); assert "AES-256-GCM only" in allk and "ML-KEM-768 + AES-256-GCM" in allk and "RSA-2048 + AES-256-GCM (reference)" in allk
    assert chart_keys(a.get("/analytics?mode=AES-256-GCM only").get_data(as_text=True)) == {"AES-256-GCM only"}                    # NOT substring: combined modes excluded
    assert chart_keys(a.get("/analytics?mode=ML-KEM-768 only").get_data(as_text=True)) == {"ML-KEM-768 only"}
    assert chart_keys(a.get("/analytics?mode=aes").get_data(as_text=True)) == allk                                                   # free text is ignored, no partial matching
    assert "No benchmark data" in b.get("/analytics").get_data(as_text=True)
    sid = sqlite3.connect(app.config["DATABASE"]).execute("SELECT id FROM benchmarks").fetchone()[0]; assert "No benchmark data" in b.get(f"/analytics?id={sid}").get_data(as_text=True)
    assert json.loads(b.get("/export.json").data) == [] and b.get("/export.csv").data.count(b"\n") == 1
def test_default_prefers_latest_formal_and_labels_quick(app):
    c = login(app, "res_gamma"); seed_bench(app, "res_gamma", "formal"); seed_bench(app, "res_gamma", "quick")
    h = c.get("/analytics").get_data(as_text=True); assert "FORMAL research session" in h and "Session #1" in h
    assert "QUICK demonstration" in c.get("/analytics?id=2").get_data(as_text=True)
def test_report_markup_title_and_print_css(app):
    c = login(app, "res_delta"); seed_bench(app, "res_delta"); h = c.get("/analytics").get_data(as_text=True)
    assert "Post-Quantum Secure Data Protection Against Harvest-Now, Decrypt-Later Attacks Using ML-KEM and AES-256-GCM" in h and "Mohan Babu University" in h and "Headers and footers" in h
    css = open(os.path.join(HERE, "..", "static", "app.css")).read(); assert "size:A4" in css and "break-inside:avoid" in css and "background:#fff" in css
def test_na_preserved_not_zero(app):
    c = login(app, "res_eps"); r = seed_bench(app, "res_eps"); h = c.get("/analytics").get_data(as_text=True); m = re.search(r"const CH=(\[.*\]);\n", h)
    for ch in json.loads(m.group(1)):
        if ch["id"] in ("enc", "dec", "pkg", "overhead", "enc_thr"): assert not any(r_["k"].endswith(" only") and r_["k"].startswith("ML-KEM") for r_ in ch["rows"]) and "KEM-512" in " ".join(ch["na"])

# ---- security regressions
def test_login_throttle_and_password_limits(app):
    c = app.test_client(); login(app, "thr_user"); c2 = app.test_client()
    for _ in range(5): assert c2.post("/login", data={"csrf": tok(c2), "username": "thr_user", "password": "wrong-pass"}).status_code == 200
    assert c2.post("/login", data={"csrf": tok(c2), "username": "thr_user", "password": "password123"}).status_code == 429       # even the right password is throttled
    t = tok(c); assert "8-128" in c.post("/register", data={"csrf": t, "username": "long_pw", "password": "x" * 129}).get_data(as_text=True)
def test_security_headers_and_no_store(app):
    c = login(app, "hdr_user"); r = c.get("/keys"); assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["X-Frame-Options"] == "DENY" and "default-src 'self'" in r.headers["Content-Security-Policy"] and r.headers["Cache-Control"] == "no-store"
def test_uniform_decrypt_failures_and_no_plaintext_hash_in_logs(app):
    a, b = login(app, "log_a"), login(app, "log_b"); mk(b, "rsa"); mk(b, "kem"); d = b"secret-plaintext-xyz" * 20
    enc(a, "rsa", d, receiver="1"); pkg = a.get("/packages/1/download").data; assert dec(b, pkg, 1).data == d
    with pytest.raises(E.PackageError, match="authentication failed"): E.rsa_decrypt(E.rsa_keygen(), pkg)                 # wrong RSA key: same message as tag failure
    log_ = sqlite3.connect(app.config["DATABASE"]).execute("SELECT group_concat(action||detail,' ') FROM activity").fetchone()[0]
    import hashlib; assert hashlib.sha256(d).hexdigest()[:16] not in log_ and "secret-plaintext" not in log_ and "bytes recovered" in log_
def test_idor_keys_and_packages(app):
    a, b = login(app, "idor_a"), login(app, "idor_b"); mk(a, "kem"); enc(a, "combined", b"x", receiver="1"); pkg = a.get("/packages/1/download").data
    assert b.get("/packages/1/download").status_code == 404 and dec(b, pkg, 1).status_code == 302
    b.post("/keys/1/revoke", data={"csrf": tok(b, "/keys")}); assert sqlite3.connect(app.config["DATABASE"]).execute("SELECT status FROM keys WHERE id=1").fetchone()[0] == "active"
    assert b.post("/aes/revoke", data={"csrf": tok(b, "/aes"), "grant_id": "1"}).status_code == 302
    assert b.get("/keys/1/public").status_code == 200   # public keys are intentionally readable (needed to encrypt to a receiver)
def test_bad_packages_and_malicious_filename(app):
    a = login(app, "pkg_a"); mk(a, "kem"); r = enc(a, "combined", b"data", receiver="1"); good = a.get("/packages/1/download").data; assert "../" not in a.get("/packages/1/download").headers["Content-Disposition"]
    hdr, aad, ct = E.unpack(good)
    for bad in (good[:12], good[:-40], b"QSPK1\x00\x00\x00\x02{}", good.replace(b'"mode": "ML-KEM+AES-256-GCM"', b'"mode": "AES-256-GCM"')): assert dec(a, bad, 1).status_code == 302
    assert dec(a, good, 1).data == b"data"
def test_aes_revocation_enforced_and_logged(app):
    o, r = login(app, "own_user"), login(app, "rcv_user"); mk(o, "aes")
    enc(o, "aes", b"aes data", aes_key="1"); o.post("/aes/share", data={"csrf": tok(o, "/aes"), "key_id": "1", "username": "rcv_user", "package_id": "1"}); pkg = o.get("/packages/1/download").data; assert dec(r, pkg, 1).data == b"aes data"
    gid = re.search(r'name="grant_id" value="(\d+)"', o.get("/aes").get_data(as_text=True)).group(1); o.post("/aes/revoke", data={"csrf": tok(o, "/aes"), "grant_id": gid})
    assert dec(r, pkg, 1).status_code == 302 and enc(r, "aes", b"new", aes_key="1").status_code == 200 and "Select a valid active key" in enc(r, "aes", b"new", aes_key="1").get_data(as_text=True)
    ho, hr = o.get("/history").get_data(as_text=True), r.get("/history").get_data(as_text=True)
    assert "access removed from rcv_user" in ho and "key #1" in ho and "access revoked by own_user" in hr and "AES key access received" in hr

# ---- activity, exports, benchmark jobs
def test_activity_features(app):
    c = login(app, "act_user"); mk(c, "kem")
    for i in range(30): c.post("/mlkem", data={"csrf": tok(c, "/mlkem"), "param": "ML-KEM-512", "backend": "kyber-py"})
    c.post("/login", data={"csrf": tok(c), "username": "act_user", "password": "bad"}); dec(c, b"junk", 1)
    h = c.get("/history").get_data(as_text=True); assert "ML-KEM-only demonstration" in h and "Page 1 of 2" in h
    p2 = c.get("/history?page=2").get_data(as_text=True); assert "Key generated" in p2 and "Signed in" in p2
    assert "Decryption refused" in c.get("/history?status=fail").get_data(as_text=True) and "Key generated" not in c.get("/history?status=fail").get_data(as_text=True)
    assert "Key generated" in c.get("/history?q=ML-KEM-768").get_data(as_text=True) and "ML-KEM-only demonstration" not in c.get("/history?cat=keys").get_data(as_text=True)
    csv_ = c.get("/history.csv").get_data(as_text=True); assert csv_.splitlines()[0] == "time,action,action_id,status,detail" and "Decryption refused" in csv_
    ids = sqlite3.connect(app.config["DATABASE"]); ids.execute("INSERT INTO activity(user_id,action,detail,created) VALUES(?,?,?,?)", (uid(app, "act_user"), "x", "=HYPERLINK(1)", "2026-01-01T00:00:00")); ids.commit()
    assert "'=HYPERLINK" in c.get("/history.csv").get_data(as_text=True)      # spreadsheet formula injection neutralised
def test_exports_match_database(app):
    c = login(app, "exp_user"); r = seed_bench(app, "exp_user"); j = c.get("/export.json").get_json(); assert len(j) == 1 and j[0]["modes"].keys() == r["modes"].keys()
    rows = c.get("/export.csv").get_data(as_text=True).splitlines(); assert len(rows) > 50 and any("cpu_window.calls" in x for x in rows) and rows[0].startswith("session,label")
def _wait(c, jid):
    for _ in range(200):
        s = c.get(f"/benchmark/job/{jid}").get_json()
        if s["status"] != "running": return s
        time.sleep(0.1)
def test_benchmark_completion_failure_and_limits(app, monkeypatch):
    c = login(app, "job_user"); p = lambda **k: c.post("/benchmark/start", data={"csrf": tok(c, "/benchmark"), "kind": "single", "size": "1024", "iters": "3", **k})
    ok = p().get_json(); assert _wait(c, ok["id"])["status"] == "done"
    orig = extra.bench.run; monkeypatch.setattr(extra.bench, "run", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom /secret/path")))
    bad = p().get_json(); s = _wait(c, bad["id"]); assert s["status"] == "error" and "boom" not in json.dumps(s) and "/secret" not in json.dumps(s)
    h = c.get("/history").get_data(as_text=True); assert "Benchmark completed" in h and "Benchmark failed" in h and "RuntimeError" in h and "/secret" not in h
    monkeypatch.setattr(extra.bench, "run", lambda *a, **k: (time.sleep(1.5), orig(*a, **k))[1]); first = p().get_json(); assert p().status_code == 429       # one running job per user
    assert _wait(c, first["id"])["status"] == "done"
def test_cpu_methodology_v2_metadata_and_semantics():
    r = bench.run(2000, 3); assert r["meta"]["methodology_version"] == 2 and "tracemalloc" in r["meta"]["memory_method"]
    for name, m in r["modes"].items():
        assert isinstance(m["cpu_reliable"], bool) and m["cpu_window"]["calls"] >= 1 and m["cpu_window"]["window_s"] >= 0.25 and m["cpu_util_pct"] >= 0 and m["cpu_ms"]["mean"] >= 0
    assert bench._cpu_window(lambda: sum(range(200000)), 0.3)["util"] > 50      # CPU-bound work is reported as high utilisation, not capped or zeroed
def test_about_page_correct_backends(app):
    h = login(app, "about_u").get("/about").get_data(as_text=True)
    for s in ("pqcrypto", "kyber-py", "Ramisetty Vyshnavi (Team Leader", "FIPS 203", "not</b> a quantum attack", "Harvest-Now"): assert s in h
    assert "only through kyber-py" not in h

def test_existing_master_and_secret_keys_are_never_regenerated(tmp_path):
    db = str(tmp_path / "k.db"); create_app({"TESTING": True, "DATABASE": db}); d = tmp_path; m1, s1 = (d / "master.key").read_bytes(), (d / "secret.key").read_bytes()
    create_app({"TESTING": True, "DATABASE": db}); assert (d / "master.key").read_bytes() == m1 and (d / "secret.key").read_bytes() == s1 and len(m1) == 32
