import csv, datetime, hashlib, io, json, os, re, secrets, sqlite3, time
from functools import wraps
from flask import Flask, g, session, request, redirect, url_for, render_template, flash, abort, Response, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from quantumshield.crypto import engines as E
from quantumshield.simulation import hndl
from quantumshield.benchmarking import bench
from config import Config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS keys(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), kind TEXT NOT NULL CHECK(kind IN('kem','rsa','aes')),
  param TEXT, fingerprint TEXT, public_blob BLOB, private_enc BLOB NOT NULL, status TEXT DEFAULT 'active', created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS packages(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), mode TEXT NOT NULL, filename TEXT, orig_size INTEGER,
  pkg_size INTEGER, receiver_key_id INTEGER REFERENCES keys(id), until TEXT, blob BLOB NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sims(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), result TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS benchmarks(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), label TEXT, result TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL, detail TEXT, created TEXT NOT NULL, status TEXT DEFAULT 'ok');
CREATE TABLE IF NOT EXISTS key_grants(id INTEGER PRIMARY KEY, key_id INTEGER NOT NULL REFERENCES keys(id), grantee_id INTEGER NOT NULL REFERENCES users(id), granted_by INTEGER NOT NULL, created TEXT NOT NULL, UNIQUE(key_id,grantee_id));
CREATE TABLE IF NOT EXISTS sim_state(user_id INTEGER PRIMARY KEY REFERENCES users(id), data BLOB NOT NULL, updated TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_keys_user ON keys(user_id); CREATE INDEX IF NOT EXISTS ix_pkg_user ON packages(user_id);
CREATE TABLE IF NOT EXISTS profiles(user_id INTEGER PRIMARY KEY REFERENCES users(id), full_name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN('sender','receiver','both')));
CREATE TABLE IF NOT EXISTS package_grants(package_id INTEGER NOT NULL REFERENCES packages(id), grantee_id INTEGER NOT NULL REFERENCES users(id), PRIMARY KEY(package_id,grantee_id));
CREATE TABLE IF NOT EXISTS used_tokens(user_id INTEGER NOT NULL, token TEXT NOT NULL, PRIMARY KEY(user_id,token));
"""
# one access rule for every listing, download and decrypt (?1 = current user)
VIS = """(user_id=?1 OR receiver_key_id IN(SELECT id FROM keys WHERE status='active' AND user_id=?1)
 OR (id IN(SELECT package_id FROM package_grants WHERE grantee_id=?1) AND receiver_key_id IN(SELECT id FROM keys WHERE status='active')))"""
now = lambda: datetime.datetime.now().isoformat(timespec="seconds")
FAILS = {}   # in-memory login throttle: (ip, username) -> failure timestamps
def _secret_file(path):
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f: f.write(secrets.token_bytes(32))
        try: os.chmod(path, 0o600)
        except OSError: pass
    return open(path, "rb").read()

def _prepare_db(path):
    """Non-destructive, transactional upgrade to schema v2 (adds activity.status, benchmarks.method_version, schema_meta).
    A one-time copy <db>.pre-v2.bak is written before the first upgrade of an existing database. No rows are modified or deleted."""
    if os.path.exists(path) and os.path.getsize(path) > 0:
        c = sqlite3.connect(path); has = c.execute("SELECT 1 FROM sqlite_master WHERE name='schema_meta'").fetchone(); c.close()
        if not has and not os.path.exists(path + ".pre-v2.bak"):
            import shutil; shutil.copy2(path, path + ".pre-v2.bak")
    fresh_access = True
    if os.path.exists(path) and os.path.getsize(path) > 0:
        c = sqlite3.connect(path); fresh_access = not c.execute("SELECT 1 FROM sqlite_master WHERE name='package_grants'").fetchone()
        if fresh_access:   # back up database and key files before the access-policy upgrade
            import shutil, glob; d = os.path.join(os.path.dirname(path), "backup-pre-access"); os.makedirs(d, exist_ok=True)
            b = sqlite3.connect(os.path.join(d, os.path.basename(path))); c.backup(b); b.close()
            for k in glob.glob(os.path.join(os.path.dirname(path), "*.key")): shutil.copy2(k, d)
        c.close()
    c = sqlite3.connect(path); c.isolation_level = None
    try:
        c.executescript(SCHEMA); c.execute("BEGIN IMMEDIATE")
        c.execute("CREATE TABLE IF NOT EXISTS schema_meta(k TEXT PRIMARY KEY, v TEXT)")
        for tbl, col, ddl in (("activity", "status", "TEXT DEFAULT 'ok'"), ("benchmarks", "method_version", "INTEGER")):
            if col not in [r[1] for r in c.execute(f"PRAGMA table_info({tbl})")]: c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {ddl}")
        c.execute("INSERT OR REPLACE INTO schema_meta VALUES('schema_version','2')")
        if fresh_access and c.execute("SELECT 1 FROM sqlite_master WHERE name='key_grants'").fetchone():   # keep access existing grantees already had
            c.execute("INSERT OR IGNORE INTO package_grants SELECT p.id,g.grantee_id FROM key_grants g JOIN packages p ON p.receiver_key_id=g.key_id")
        c.execute("COMMIT")
    except Exception:
        try: c.execute("ROLLBACK")
        except Exception: pass
        raise
    finally: c.close()

def create_app(overrides=None):
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_object(Config); app.config.update(overrides or {})
    inst = os.path.dirname(app.config["DATABASE"]); os.makedirs(inst, exist_ok=True)
    # Master key encrypts private/symmetric keys at rest (env QS_MASTER_KEY hex, else instance/master.key). Single-server trust model.
    mk = bytes.fromhex(os.environ["QS_MASTER_KEY"]) if os.environ.get("QS_MASTER_KEY") else _secret_file(os.path.join(inst, "master.key"))
    app.config["SECRET_KEY"] = app.config["SECRET_KEY"] or _secret_file(os.path.join(inst, "secret.key")).hex()
    box = AESGCM(mk)
    seal = lambda b: (lambda n: n + box.encrypt(n, b, b"qs-key"))(os.urandom(12))
    unseal = lambda b: box.decrypt(b[:12], b[12:], b"qs-key")

    def db():
        if "db" not in g: g.db = sqlite3.connect(app.config["DATABASE"]); g.db.row_factory = sqlite3.Row; g.db.execute("PRAGMA foreign_keys=ON")
        return g.db
    def q(sql, *a): return db().execute(sql, {str(i + 1): v for i, v in enumerate(a)} if "?1" in sql else a).fetchall()
    def one(sql, *a): r = q(sql, *a); return r[0] if r else None
    def run(sql, *a): c = db().execute(sql, a); db().commit(); return c.lastrowid
    def log(action, detail="", status=None): run("INSERT INTO activity(user_id,action,detail,status,created) VALUES(?,?,?,?,?)", session.get("uid"), action, detail[:300], status or ("fail" if "fail" in action else "ok"), now())
    _prepare_db(app.config["DATABASE"])
    @app.teardown_appcontext
    def _close(_):
        d = g.pop("db", None)
        if d: d.close()

    def login_required(f):
        @wraps(f)
        def w(*a, **k):
            if "uid" not in session: return redirect(url_for("login"))
            return f(*a, **k)
        return w
    @app.before_request
    def csrf():
        session.setdefault("csrf", secrets.token_hex(16))
        if request.method == "POST" and not secrets.compare_digest(request.form.get("csrf", request.headers.get("X-CSRF", "")), session["csrf"]): abort(400, "CSRF check failed")
    @app.before_request
    def roles():
        if request.method != "POST" or "uid" not in session: return
        r = one("SELECT role FROM profiles WHERE user_id=?", session["uid"]); r = r["role"] if r else "both"
        p = request.path
        if (r == "receiver" and p in ("/encrypt", "/aes/share")) or (r == "sender" and (p == "/decrypt" or (p == "/keys" and request.form.get("kind") in ("kem", "rsa")))): abort(403)
    @app.context_processor
    def ctx(): return {"csrf_token": session.get("csrf", ""), "user": session.get("user"), "backend": E.backend_name(), "backend_label": E.backend_label(), "backends": E.available_backends()}
    @app.after_request
    def headers(r):
        r.headers.setdefault("X-Content-Type-Options", "nosniff"); r.headers.setdefault("X-Frame-Options", "DENY"); r.headers.setdefault("Referrer-Policy", "same-origin")
        r.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'")
        if "uid" in session: r.headers["Cache-Control"] = "no-store"
        return r
    @app.errorhandler(413)
    def _big(_): return "File too large for configured limit.", 413

    # ---------- auth ----------
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            u, p = request.form["username"].strip(), request.form["password"]
            full, role = request.form.get("full_name", "").strip(), request.form.get("role", "")
            if not re.fullmatch(r"[A-Za-z0-9_]{3,32}", u) or not 8 <= len(p) <= 128 or p != request.form.get("confirm") or not 1 <= len(full) <= 80 or role not in ("sender", "receiver", "both"): flash("Enter full name and role; username 3-32 letters/digits/_, password 8-128 chars, typed twice.", "err")
            elif one("SELECT 1 FROM users WHERE username=?", u): flash("Username taken.", "err")
            else: nid = run("INSERT INTO users(username,pw_hash,created) VALUES(?,?,?)", u, generate_password_hash(p), now()); run("INSERT INTO profiles VALUES(?,?,?)", nid, full, role); flash("Registered. Please log in.", "ok"); return redirect(url_for("login"))
        return render_template("auth.html", title="Register")
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            uname = request.form["username"].strip().lower(); key = (request.remote_addr, uname); now_ = time.time(); FAILS[key] = [t for t in FAILS.get(key, []) if now_ - t < 300]
            if len(FAILS[key]) >= 5: flash("Too many failed attempts. Please wait 5 minutes.", "err"); return render_template("auth.html", title="Login"), 429
            r = one("SELECT * FROM users WHERE username=?", request.form["username"].strip())
            if r and check_password_hash(r["pw_hash"], request.form["password"]):
                csrf_ = session.get("csrf"); session.clear(); session.update(uid=r["id"], user=r["username"], csrf=csrf_ or secrets.token_hex(16)); FAILS.pop(key, None); log("login"); return redirect(url_for("dashboard"))
            FAILS[key].append(now_); flash("Invalid credentials.", "err")
        return render_template("auth.html", title="Login")
    @app.route("/logout", methods=["POST"])
    def logout(): session.clear(); return redirect(url_for("login"))

    # ---------- dashboard / keys ----------
    @app.route("/")
    @login_required
    def dashboard():
        u = session["uid"]; c = lambda s, *a: one(s, *a)[0]
        st = {"Encryption operations": c("SELECT COUNT(*) FROM activity WHERE user_id=? AND action LIKE 'encrypt%'", u),
              "Decryption operations": c("SELECT COUNT(*) FROM activity WHERE user_id=? AND action LIKE 'decrypt%'", u),
              "Key records": c("SELECT COUNT(*) FROM keys WHERE user_id=?", u), "Simulations": c("SELECT COUNT(*) FROM sims WHERE user_id=?", u),
              "Benchmark sessions": c("SELECT COUNT(*) FROM benchmarks WHERE user_id=?", u)}
        return render_template("dashboard.html", stats=st, recent=q("SELECT * FROM activity WHERE user_id=? ORDER BY id DESC LIMIT 8", u))
    @app.route("/keys", methods=["GET", "POST"])
    @login_required
    def keys():
        if request.method == "POST":
            kind, once = request.form["kind"], request.form.get("once")
            if once:
                try: run("INSERT INTO used_tokens VALUES(?,?)", session["uid"], once)
                except sqlite3.IntegrityError: flash("Duplicate submission ignored; no second key was created.", "err"); return redirect(url_for("keys"))
            if kind == "kem":
                p = request.form.get("param", "ML-KEM-768")
                if p not in E.KEMS: abort(400)
                ek, dk = E.kem_keygen(p); pub, priv = ek, dk
            elif kind == "rsa": k = E.rsa_keygen(2048); p, pub, priv = "RSA-2048", E.rsa_pub_der(k), E.rsa_priv_der(k)
            elif kind == "aes": p, pub, priv = "AES-256", b"", E.aes_keygen()
            else: abort(400)
            run("INSERT INTO keys(user_id,kind,param,fingerprint,public_blob,private_enc,created) VALUES(?,?,?,?,?,?,?)", session["uid"], kind, p, E.fingerprint(pub) if pub else None, pub, seal(priv), now())
            log("key-generate", f"{kind} {p}"); flash("Key created (private material stored encrypted, never displayed).", "ok")
        return render_template("keys.html", once=secrets.token_hex(16), mine=q("SELECT id,kind,param,fingerprint,status,created FROM keys WHERE user_id=? ORDER BY id DESC", session["uid"]))
    @app.route("/keys/<int:kid>/revoke", methods=["POST"])
    @login_required
    def revoke(kid):
        if one("SELECT 1 FROM keys WHERE id=? AND user_id=? AND status='active'", kid, session["uid"]):
            run("UPDATE keys SET status='revoked' WHERE id=?", kid); log("key-revoke", f"key #{kid}")
        return redirect(url_for("keys"))
    @app.route("/keys/<int:kid>/public")
    @login_required
    def pubkey(kid):
        r = one("SELECT public_blob,kind FROM keys WHERE id=? AND kind!='aes'", kid) or abort(404)
        return Response(r["public_blob"], mimetype="application/octet-stream", headers={"Content-Disposition": f"attachment; filename=key{kid}.pub"})

    # ---------- encrypt / decrypt ----------
    def mykey(kid, kind):
        r = one("SELECT * FROM keys WHERE id=? AND user_id=? AND kind=? AND status='active'", kid, session["uid"], kind)
        if not r and kind == "aes": r = one("SELECT k.* FROM keys k JOIN key_grants g ON g.key_id=k.id WHERE k.id=? AND g.grantee_id=? AND k.status='active' AND k.kind='aes'", kid, session["uid"])
        return (r, unseal(r["private_enc"])) if r else (None, None)
    def nxt(default):
        n = request.form.get("next"); return n if n in ("/aes", "/proposed", "/classical", "/mlkem") else url_for(default)
    @app.route("/encrypt", methods=["GET", "POST"])
    @login_required
    def encrypt():
        if request.method == "POST":
            f = request.files.get("file")
            if not f or not f.filename: flash("Choose a file.", "err"); return redirect(nxt("encrypt"))
            data, name, mode = f.read(), secure_filename(f.filename) or "file.bin", request.form["mode"]
            try: years = int(request.form.get("custom_years") or request.form["years"]); assert 1 <= years <= 100
            except Exception: flash("Duration must be 1-100 years.", "err"); return redirect(nxt("encrypt"))
            until = (datetime.date.today() + datetime.timedelta(days=round(365.25 * years))).isoformat(); rid = None
            try:
                if mode == "aes":
                    kr, key = mykey(int(request.form["aes_key"]), "aes")
                    if not kr: raise ValueError("no key")
                    rid = kr["id"]; blob = E.aes_encrypt(key, data, name)
                elif mode == "combined":
                    rid = int(request.form["receiver"]); r = one("SELECT * FROM keys WHERE id=? AND kind='kem' AND status='active'", rid)
                    lvl = {v: k for k, v in E.LEVELS.items()}[r["param"]]
                    blob = E.combined_encrypt(data, bytes(r["public_blob"]), r["param"], name, lvl, years, request.form.get("sensitivity", "general"))
                elif mode == "rsa":
                    rid = int(request.form["receiver"]); r = one("SELECT * FROM keys WHERE id=? AND kind='rsa' AND status='active'", rid)
                    blob = E.rsa_encrypt(data, serialization.load_der_public_key(bytes(r["public_blob"])), name)
                else: abort(400)
            except (TypeError, KeyError, ValueError): flash("Select a valid active key for this mode.", "err"); return redirect(nxt("encrypt"))
            pid = run("INSERT INTO packages(user_id,mode,filename,orig_size,pkg_size,receiver_key_id,until,blob,created) VALUES(?,?,?,?,?,?,?,?,?)", session["uid"], mode, name, len(data), len(blob), rid, until, blob, now())
            log("encrypt-" + mode, f"{name} {len(data)}B -> {len(blob)}B"); flash(f"Encrypted. Intended confidentiality until {until} (a requirement, not a guaranteed security lifetime).", "ok")
            return redirect(nxt("encrypt") + f"#pkg{pid}")
        rec = q("SELECT k.id,k.kind,k.param,k.fingerprint,u.username FROM keys k JOIN users u ON u.id=k.user_id WHERE k.kind IN('kem','rsa') AND k.status='active'")
        return render_template("encrypt.html", receivers=rec, aes=q("SELECT id,created FROM keys WHERE kind='aes' AND status='active' AND (user_id=? OR id IN(SELECT key_id FROM key_grants WHERE grantee_id=?))", session["uid"], session["uid"]),
                               pkgs=q("SELECT id,mode,filename,orig_size,pkg_size,until,created FROM packages WHERE user_id=? ORDER BY id DESC LIMIT 20", session["uid"]), levels=E.LEVELS)
    def can_get(p): return bool(one(f"SELECT 1 FROM packages WHERE id=?2 AND {VIS}", session["uid"], p["id"]))
    @app.route("/packages/<int:pid>/download")
    @login_required
    def pkg_download(pid):
        p = one("SELECT * FROM packages WHERE id=?", pid)
        if not p or not can_get(p): abort(404)
        return Response(p["blob"], mimetype="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={p['filename']}.qspk"})
    @app.route("/decrypt", methods=["GET", "POST"])
    @login_required
    def decrypt():
        if request.method == "POST":
            f = request.files.get("package"); pid = request.form.get("package_id")
            if f and f.filename: blob = f.read()
            elif pid and (p := one("SELECT * FROM packages WHERE id=?", int(pid))) and can_get(p): blob = bytes(p["blob"])
            else: flash("Upload a package or pick an available one.", "err"); return redirect(nxt("decrypt"))
            try:
                header, _, _ = E.unpack(blob); mode = header.get("mode"); kind = {"AES-256-GCM": "aes", "ML-KEM+AES-256-GCM": "kem", "RSA-OAEP+AES-256-GCM": "rsa"}.get(mode)
                if not kind: raise E.PackageError("unknown mode")
                kr, key = mykey(int(request.form["key"]), kind)
                if not kr: raise E.PackageError("you do not hold that active key")
                if kr["user_id"] != session["uid"] and not one(f"SELECT 1 FROM packages WHERE blob=?2 AND receiver_key_id=?3 AND {VIS}", session["uid"], blob, kr["id"]): raise E.PackageError("this file has not been shared with you")
                data = E.aes_decrypt(key, blob) if kind == "aes" else E.combined_decrypt(key, blob) if kind == "kem" else E.rsa_decrypt(__import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).load_der_private_key(key, None), blob)
            except (E.PackageError, ValueError, KeyError, TypeError) as e:
                log("decrypt-fail", str(e)); flash(f"Decryption refused: {e}. No plaintext was released.", "err"); return redirect(nxt("decrypt"))
            log("decrypt-" + kind, f"{len(data)} bytes recovered")
            if request.form.get("verify"): flash(f"Integrity verified: GCM authentication tag valid. Recovered {len(data)} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}.", "ok"); return redirect(nxt("decrypt"))
            return send_file(io.BytesIO(data), as_attachment=True, download_name=secure_filename(header.get("filename", "recovered.bin")) or "recovered.bin")
        return render_template("decrypt.html", keys=q("SELECT id,kind,param,fingerprint FROM keys WHERE status='active' AND (user_id=? OR id IN(SELECT key_id FROM key_grants WHERE grantee_id=?))", session["uid"], session["uid"]),
            avail=q(f"SELECT id,mode,filename,created FROM packages WHERE {VIS} ORDER BY id DESC LIMIT 30", session["uid"]))

    # ---------- research ----------
    def save_bench(label, size, iters):
        r = bench.run(size, iters); run("INSERT INTO benchmarks(user_id,label,result,created,method_version) VALUES(?,?,?,?,?)", session["uid"], label, json.dumps(r), now(), r["meta"].get("methodology_version")); log("benchmark", f"{label} {size}B x{iters}"); return r
    @app.route("/lab", methods=["GET", "POST"])
    @login_required
    def lab():
        res = None
        if request.method == "POST": res = save_bench("lab-quick", 100_000, 5)
        return render_template("lab.html", res=res)
    @app.route("/benchmark", methods=["GET", "POST"])
    @login_required
    def benchmark():
        if request.method == "POST":
            try: size, it = int(request.form["size"]), int(request.form["iters"]); assert 0 < size <= app.config["MAX_BENCH_BYTES"] and 3 <= it <= 50
            except Exception: flash("Size 1B-10MB, iterations 3-50.", "err"); return redirect(url_for("benchmark"))
            save_bench("formal" if it >= 10 else "short", size, it); return redirect(url_for("analytics"))
        return render_template("benchmark.html")
    def sessions(): return [(r["id"], r["label"], r["created"], json.loads(r["result"])) for r in q("SELECT * FROM benchmarks WHERE user_id=? ORDER BY id", session["uid"])]
    @app.route("/export.json")
    @login_required
    def export_json(): return Response(json.dumps([{"id": s[0], "label": s[1], "created": s[2], **s[3]} for s in sessions()], indent=2), mimetype="application/json", headers={"Content-Disposition": "attachment; filename=quantumshield_results.json"})
    @app.route("/export.csv")
    @login_required
    def export_csv():
        o = io.StringIO(); w = csv.writer(o); w.writerow(["session", "label", "file_size", "iterations", "mode", "metric", "mean", "median", "min", "max", "stdev"])
        for sid, lab_, _, r in sessions():
            for m, v in r["modes"].items():
                for k, x in v.items():
                    base = [sid, lab_, r["meta"]["file_size"], r["meta"]["iterations"], m]
                    if isinstance(x, dict) and "mean" in x: w.writerow(base + [k] + [x[s] for s in ("mean", "median", "min", "max", "stdev")])
                    elif isinstance(x, dict):
                        for kk, vv in x.items(): w.writerow(base + [f"{k}.{kk}", vv, "", "", "", ""])   # e.g. cpu_window.calls (methodology v2 metadata)
                    else: w.writerow(base + [k, x, "", "", "", ""])
        return Response(o.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=quantumshield_results.csv"})
    from quantumshield.extra import register_extra
    register_extra(app, dict(q=q, one=one, run=run, log=log, seal=seal, unseal=unseal, login_required=login_required, sessions=sessions, mykey=mykey, vis=VIS))
    return app
