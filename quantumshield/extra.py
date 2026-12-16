import datetime, json, secrets, sqlite3, threading, time, tracemalloc, uuid
from flask import render_template, request, redirect, url_for, flash, session, jsonify, abort
from quantumshield.crypto import engines as E
from quantumshield.simulation import stages
from quantumshield.benchmarking import bench

JOBS, LOCK = {}, threading.Lock()
SIZES = [1024, 10240, 102400, 1048576, 5242880, 10485760]
now = lambda: datetime.datetime.now().isoformat(timespec="seconds")
INFO = {
 "aes": ("① AES-256-GCM Only", "Standalone authenticated symmetric encryption. The AES key is provisioned out of band to an authorised receiver (trusted local key sharing below); it is never inside the package.",
         ["Fast, suitable for large files", "Confidentiality + integrity (GCM tag)", "AES-256 is considered strong against known quantum search attacks"],
         ["No public-key key establishment: needs secure symmetric key provisioning", "Anyone holding the key can decrypt captured files", "Key sharing here is trusted provisioning, not a key-exchange protocol"]),
 "mlkem": ("② ML-KEM Only", "ML-KEM (NIST FIPS 203) is a key encapsulation mechanism. It establishes a shared secret using public keys. It CANNOT encrypt arbitrary files, so file operations are N/A. No AES is used in this demonstration.",
         ["Post-quantum-designed public-key key establishment", "Standardised mechanism", "Small, fast operations"],
         ["Cannot encrypt files or provide authenticated encryption", "Does not authenticate the public-key owner", "Needs a symmetric cipher for real file protection"]),
 "proposed": ("③ ML-KEM + AES-256-GCM (Proposed)", "Receiver ML-KEM key → sender encapsulates → HKDF-SHA256 derives an AES-256 key → AES-GCM encrypts the file (header authenticated). ML-KEM supplies key establishment; AES-GCM supplies file protection.",
         ["Complete public-key-based file protection workflow", "No pre-shared secret", "Key establishment uses a post-quantum KEM"],
         ["Extra computation and ~1 KB KEM ciphertext overhead vs AES-only", "ML-KEM private-key theft still exposes harvested files", "Public-key authenticity must be verified (fingerprints)"]),
 "classical": ("④ RSA-2048 + AES-256-GCM (Classical Reference Baseline)", "RSA-OAEP(SHA-256) wraps a random AES-256 key. Used only as the classical comparison baseline; RSA is not quantum-resistant.",
         ["Mature, widely deployed", "Public-key key transport"], ["Vulnerable to a future large quantum computer (Shor)", "Harvested packages become readable if the RSA key is ever broken"])}
PAGES = {"aes": "/aes", "mlkem": "/mlkem", "proposed": "/proposed", "classical": "/classical"}
MODEMAP = {"aes": "aes", "proposed": "combined", "classical": "rsa"}

def _meas(f, n=20):
    f(); ts = []; c0 = time.process_time_ns()
    for _ in range(n): a = time.perf_counter_ns(); r = f(); ts.append((time.perf_counter_ns() - a) / 1e6)
    cpu = (time.process_time_ns() - c0) / 1e6 / n; tracemalloc.start(); f(); pk = tracemalloc.get_traced_memory()[1] / 1024; tracemalloc.stop()
    return r, sorted(ts)[len(ts) // 2], cpu, pk
def kem_demo(param, be):
    (ek, dk), t1, c1, m1 = _meas(lambda: E.kem_keygen(param, be)); (ss, ct), t2, c2, m2 = _meas(lambda: E.kem_encaps(param, ek, be)); ss2, t3, c3, m3 = _meas(lambda: E.kem_decaps(param, dk, ct, be))
    return {"param": param, "backend": be, "agree": secrets.compare_digest(ss, ss2), "secret_len": len(ss), "pub": len(ek), "priv": len(dk), "ct": len(ct),
            "rows": [("Receiver key generation", t1, c1, m1), ("Sender encapsulation", t2, c2, m2), ("Receiver decapsulation", t3, c3, m3)]}

def register_extra(app, h):
    q, one, run, log, seal, unseal, lr = (h[k] for k in ("q", "one", "run", "log", "seal", "unseal", "login_required"))
    uid = lambda: session["uid"]
    def logfor(u, a, d="", s=None): run("INSERT INTO activity(user_id,action,detail,status,created) VALUES(?,?,?,?,?)", u, a, d[:300], s or ("fail" if "fail" in a else "ok"), now())
    # ---------- four algorithm pages ----------
    def make(m):
        @lr
        def view():
            res = kd = None
            if request.method == "POST":
                if m == "mlkem":
                    p, be = request.form.get("param", "ML-KEM-768"), request.form.get("backend", E.backend_name())
                    if p not in E.KEMS or be not in E.available_backends(): abort(400)
                    kd = kem_demo(p, be); log("kem-only-demo", f"{p} {be}")
                else:
                    g = {"aes": ("aes",), "proposed": ("aes", "combined"), "classical": ("rsa",)}[m]; r = bench.run(100_000, 5, groups=g)
                    res = {"meta": r["meta"], "modes": {k: v for k, v in r["modes"].items() if (m != "classical" or "RSA" in k)}}; log("measure-" + m, "100KB x5")
            u = uid(); cx = {}
            if m == "aes":
                cx = dict(keys=q("SELECT id,created,user_id FROM keys WHERE kind='aes' AND status='active' AND (user_id=? OR id IN(SELECT key_id FROM key_grants WHERE grantee_id=?))", u, u),
                          grants=q("SELECT g.id,g.key_id,us.username FROM key_grants g JOIN keys k ON k.id=g.key_id JOIN users us ON us.id=g.grantee_id WHERE k.user_id=?", u),
                          users=q("SELECT username FROM users WHERE id!=?", u),
                          files=q("SELECT p.id,p.filename,p.receiver_key_id FROM packages p JOIN keys k ON k.id=p.receiver_key_id WHERE k.user_id=? AND k.kind='aes' AND k.status='active'", u))
            elif m in ("proposed", "classical"):
                kind = "kem" if m == "proposed" else "rsa"
                cx = dict(receivers=q("SELECT k.id,k.param,k.fingerprint,us.username FROM keys k JOIN users us ON us.id=k.user_id WHERE k.kind=? AND k.status='active'", kind),
                          keys=q("SELECT id,param FROM keys WHERE kind=? AND status='active' AND user_id=?", kind, u))
            if m != "mlkem":
                mo = MODEMAP[m]
                cx["pkgs"] = q(f"SELECT id,filename,orig_size,pkg_size,until,created FROM packages WHERE mode=?2 AND {h['vis']} ORDER BY id DESC LIMIT 15", u, mo)
            return render_template("mode.html", user_id=u, m=m, info=INFO[m], res=res, kd=kd, kems=list(E.KEMS), **cx)
        return view
    for m, path in PAGES.items(): app.add_url_rule(path, "mode_" + m, make(m), methods=["GET", "POST"])
    # ---------- AES trusted key provisioning ----------
    @app.route("/aes/share", methods=["POST"])
    @lr
    def aes_share():
        k = one("SELECT id FROM keys WHERE id=? AND user_id=? AND kind='aes' AND status='active'", request.form.get("key_id", type=int), uid()); t = one("SELECT id FROM users WHERE username=?", request.form.get("username", ""))
        f = k and one("SELECT id FROM packages WHERE id=? AND receiver_key_id=?", request.form.get("package_id", type=int), k["id"])
        if not f or not t or t["id"] == uid(): flash("Choose an active AES key of yours, a file encrypted with it, and another user.", "err")
        else:
            run("INSERT OR IGNORE INTO key_grants(key_id,grantee_id,granted_by,created) VALUES(?,?,?,?)", k["id"], t["id"], uid(), now()); run("INSERT OR IGNORE INTO package_grants VALUES(?,?)", f["id"], t["id"])
            log("aes-share", f"key #{k['id']} file #{f['id']} access granted to {request.form['username']}"); logfor(t["id"], "aes-access-granted", f"key #{k['id']} file #{f['id']} shared with you by {session['user']}"); flash("Access granted for that file only (server-side provisioning; the key is never displayed).", "ok")
        return redirect("/aes")
    @app.route("/aes/revoke", methods=["POST"])
    @lr
    def aes_revoke():
        gid = request.form.get("grant_id", type=int); g = one("SELECT g.key_id, g.grantee_id, us.username FROM key_grants g JOIN keys k ON k.id=g.key_id JOIN users us ON us.id=g.grantee_id WHERE g.id=? AND k.user_id=?", gid, uid())
        if g:
            run("DELETE FROM key_grants WHERE id=?", gid); run("DELETE FROM package_grants WHERE grantee_id=? AND package_id IN(SELECT id FROM packages WHERE receiver_key_id=?)", g["grantee_id"], g["key_id"]); log("aes-revoke", f"key #{g['key_id']} access removed from {g['username']}"); logfor(g["grantee_id"], "aes-access-removed", f"key #{g['key_id']} access revoked by {session['user']}"); flash("Access removed.", "ok")
        return redirect("/aes")
    # ---------- stateful HNDL ----------
    def load(): r = one("SELECT data FROM sim_state WHERE user_id=?", uid()); return stages.deser(unseal(bytes(r["data"])).decode()) if r else stages.new_state()
    def save(s): run("INSERT OR REPLACE INTO sim_state(user_id,data,updated) VALUES(?,?,?)", uid(), seal(stages.ser(s).encode()), now())
    def sim_page(s):
        st = [dict(id=i, n=n + 1, label=l, done=i in s["done"], ok=all(d in s["done"] for d in dp)) for n, (i, l, dp) in enumerate(stages.ORDER)]
        return render_template("simulate.html", s=s, st=st, order=stages.ORDER)
    @app.route("/simulate", methods=["GET", "POST"])
    @lr
    def simulate():
        if request.method == "POST":
            p = request.form.get("param", "ML-KEM-768"); p in E.KEMS or abort(400)
            s = stages.new_state(p)
            for i, _, _ in stages.ORDER: stages.step(s, i)
            save(s); run("INSERT INTO sims(user_id,result,created) VALUES(?,?,?)", uid(), json.dumps(s["res"]), now()); log("simulation-complete", p); return sim_page(s)
        return sim_page(load())
    @app.route("/simulate/step/<name>", methods=["POST"])
    @lr
    def sim_step(name):
        s = load()
        try: stages.step(s, name); save(s); log("sim-stage", name)
        except ValueError as e: flash(str(e), "err")
        if name == "final" and "final" in s["done"]: run("INSERT INTO sims(user_id,result,created) VALUES(?,?,?)", uid(), json.dumps(s["res"]), now())
        return sim_page(s)
    @app.route("/simulate/reset", methods=["POST"])
    @lr
    def sim_reset():
        p = request.form.get("param", "ML-KEM-768"); p in E.KEMS or abort(400); s = stages.new_state(p); save(s); log("sim-reset", p); return sim_page(s)
    # ---------- background benchmarks ----------
    def worker(jid, u, plan, dbp):
        conn = sqlite3.connect(dbp); desc = JOBS[jid]["desc"]
        try:
            with LOCK:
                for label, fn in plan:
                    r = fn(); conn.execute("INSERT INTO benchmarks(user_id,label,result,created,method_version) VALUES(?,?,?,?,?)", (u, label, json.dumps(r), now(), r["meta"].get("methodology_version"))); conn.commit(); JOBS[jid]["done"] += 1
            JOBS[jid]["status"] = "done"; conn.execute("INSERT INTO activity(user_id,action,detail,status,created) VALUES(?,?,?,?,?)", (u, "benchmark-complete", desc, "ok", now()))
        except Exception as ex:
            JOBS[jid].update(status="error", error="Benchmark failed; see Activity History.")
            conn.execute("INSERT INTO activity(user_id,action,detail,status,created) VALUES(?,?,?,?,?)", (u, "benchmark-fail", f"{desc}: {type(ex).__name__}", "fail", now()))
        finally: conn.commit(); conn.close()
    @app.route("/benchmark/start", methods=["POST"])
    @lr
    def bench_start():
        try:
            kind, it = request.form["kind"], int(request.form["iters"]); size = int(request.form.get("size", 102400)); be = request.form.get("backend") or E.backend_name()
            assert 3 <= it <= 50 and 0 < size <= app.config["MAX_BENCH_BYTES"] and be in E.available_backends() and kind in ("single", "sweep", "backend")
        except Exception: return jsonify(error="Invalid parameters (iterations 3-50, size ≤ 10 MB)."), 400
        tag = "formal" if it >= 10 else "quick"
        if kind == "single": plan = [(tag, lambda: bench.run(size, it, be))]
        elif kind == "sweep": stamp = f"sweep-{tag}-{int(time.time())}"; plan = [(stamp, (lambda sz=sz: bench.run(sz, it, be))) for sz in SIZES]
        else: plan = [(f"backend-compare-{tag}", lambda: bench.compare_backends(it))]
        if any(j["user"] == uid() and j["status"] == "running" for j in JOBS.values()): return jsonify(error="A benchmark is already running for your account."), 429
        if sum(j["status"] == "running" for j in JOBS.values()) >= 3: return jsonify(error="Server busy: too many benchmarks running."), 429
        jid = uuid.uuid4().hex[:10]; JOBS[jid] = dict(user=uid(), status="running", done=0, total=len(plan), error="", desc=f"{kind} {tag} size={size} iters={it} backend={be}"); log("benchmark-start", f"{kind} {tag}")
        threading.Thread(target=worker, args=(jid, uid(), plan, app.config["DATABASE"]), daemon=True).start(); return jsonify(id=jid)
    @app.route("/benchmark/job/<jid>")
    @lr
    def bench_job(jid):
        j = JOBS.get(jid); (j and j["user"] == uid()) or abort(404); return jsonify(status=j["status"], done=j["done"], total=j["total"], error=j["error"])
    # ---------- analytics ----------
    FIELDS = dict(enc="enc_ms", dec="dec_ms", keygen="keygen_ms", encaps="encaps_ms", decaps="decaps_ms", cpu="cpu_ms", cpu_util="cpu_util_pct", mem="peak_mem_kib", pub="public_key_bytes", priv="private_key_bytes",
                  ct="kem_ct_bytes", pkg="package_bytes", overhead="overhead_pct", enc_thr="enc_MBps", dec_thr="dec_MBps")
    # ================= refinement: analytics, history, about =================
    ORD = ["AES-256-GCM only", "ML-KEM-512 only", "ML-KEM-768 only", "ML-KEM-1024 only", "ML-KEM-512 + AES-256-GCM", "ML-KEM-768 + AES-256-GCM", "ML-KEM-1024 + AES-256-GCM", "RSA-2048 + AES-256-GCM (reference)"]
    SHORT = {"AES-256-GCM only": "AES-only", "ML-KEM-512 only": "KEM-512", "ML-KEM-768 only": "KEM-768", "ML-KEM-1024 only": "KEM-1024", "ML-KEM-512 + AES-256-GCM": "KEM-512+AES",
             "ML-KEM-768 + AES-256-GCM": "★ KEM-768+AES (proposed)", "ML-KEM-1024 + AES-256-GCM": "KEM-1024+AES", "RSA-2048 + AES-256-GCM (reference)": "RSA-2048+AES (ref.)"}
    COL = {"AES-256-GCM only": "#60a5fa", "ML-KEM-512 only": "#99f6e4", "ML-KEM-768 only": "#2dd4bf", "ML-KEM-1024 only": "#0f766e", "ML-KEM-512 + AES-256-GCM": "#c4b5fd",
           "ML-KEM-768 + AES-256-GCM": "#22d3ee", "ML-KEM-1024 + AES-256-GCM": "#8b5cf6", "RSA-2048 + AES-256-GCM (reference)": "#f59e0b"}
    META = {k: {"s": SHORT[k], "c": COL[k]} for k in ORD}
    SPECS = [("enc", "Workflow encryption time", "enc_ms", "ms", 0), ("dec", "Workflow decryption time", "dec_ms", "ms", 0), ("keygen", "Key generation time", "keygen_ms", "ms", 0), ("keygen_log", "Key generation time (log scale)", "keygen_ms", "ms", 1),
             ("encaps", "ML-KEM encapsulation time", "encaps_ms", "ms", 0), ("decaps", "ML-KEM decapsulation time", "decaps_ms", "ms", 0), ("cpu", "CPU time per operation", "cpu_ms", "ms", 0), ("cpu_util", "CPU utilisation (not capped)", "cpu_util_pct", "%", 0),
             ("mem", "Peak Python allocations (tracemalloc)", "peak_mem_kib", "KiB", 0), ("pub", "Public key size", "public_key_bytes", "bytes", 0), ("priv", "Private key size", "private_key_bytes", "bytes", 0), ("ct", "KEM ciphertext size", "kem_ct_bytes", "bytes", 0),
             ("pkg", "Serialized package size", "package_bytes", "bytes", 0), ("overhead", "Storage overhead", "overhead_pct", "%", 0), ("enc_thr", "Encryption throughput", "enc_MBps", "MB/s", 0), ("dec_thr", "Decryption throughput", "dec_MBps", "MB/s", 0)]
    kind = lambda l: ("sweep" if (l or "").startswith("sweep") else "backend" if (l or "").startswith("backend") else "single") + ("-formal" if "formal" in (l or "") else "-quick")
    def mean_of(M, k, f):
        v = M.get(k, {}).get(f); v = v.get("mean") if isinstance(v, dict) else v
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    def findings(S):
        out = {}; P, R = "ML-KEM-768 + AES-256-GCM", "RSA-2048 + AES-256-GCM (reference)"; add = lambda a, b: a + b if a is not None and b is not None else None
        def cmp(M):
            d = {x: mean_of(M, k, f) for x, k, f in (("kg_rsa", R, "keygen_ms"), ("kg_kem", "ML-KEM-768 only", "keygen_ms"), ("enc_p", P, "enc_ms"), ("enc_r", R, "enc_ms"), ("dec_p", P, "dec_ms"), ("dec_r", R, "dec_ms"), ("pkg_p", P, "package_bytes"), ("pkg_a", "AES-256-GCM only", "package_bytes"), ("ovh", P, "overhead_pct"))}
            d["kg_imp"] = bench.improvement(d["kg_rsa"], d["kg_kem"]); d["enc_imp"] = bench.improvement(d["enc_r"], d["enc_p"]); d["dec_imp"] = bench.improvement(d["dec_r"], d["dec_p"])
            d["tot_imp"] = bench.improvement(add(d["enc_r"], d["dec_r"]), add(d["enc_p"], d["dec_p"])); d["extra"] = None if d["pkg_p"] is None or d["pkg_a"] is None else int(d["pkg_p"] - d["pkg_a"]); return d
        F = [s for s in S if s[1] == "formal"]
        if F: out["single"] = dict(cmp(F[-1][3]["modes"]), sid=F[-1][0], size=F[-1][3]["meta"]["file_size"], iters=F[-1][3]["meta"]["iterations"], backend=F[-1][3]["meta"].get("mlkem_backend"))
        grp = {}
        for s in S:
            if (s[1] or "").startswith("sweep") and "formal" in s[1]: grp.setdefault(s[1], []).append(s)
        if grp:
            L = sorted(grp[sorted(grp)[-1]], key=lambda s: s[3]["meta"]["file_size"]); rows = [dict(cmp(s[3]["modes"]), size=s[3]["meta"]["file_size"], sid=s[0]) for s in L]
            out["sweep"] = rows; out["sweep_n"] = len(rows); out["sweep_dec10"] = sum(1 for r in rows if (r["dec_imp"] or 0) > 10); out["sweep_tot10"] = sum(1 for r in rows if (r["tot_imp"] or 0) > 10)
            best = max((r for r in rows if r["tot_imp"] is not None), key=lambda r: r["tot_imp"], default=None); out["sweep_best"] = best
        B = [s for s in S if (s[1] or "").startswith("backend")]
        if B:
            B = sorted(B, key=lambda s: ("formal" in s[1], s[0]))[-1]; M = B[3]["modes"]; tot = lambda be: add(add(mean_of(M, f"ML-KEM-768 [{be}]", "keygen_ms"), mean_of(M, f"ML-KEM-768 [{be}]", "encaps_ms")), mean_of(M, f"ML-KEM-768 [{be}]", "decaps_ms"))
            a, b = tot("kyber-py"), tot("pqcrypto"); out["backend"] = dict(sid=B[0], pure=a, native=b, red=bench.improvement(a, b), speedup=(a / b if a and b else None), label=B[1])
        return out
    def fdt(i):
        try: return datetime.datetime.fromisoformat(i).strftime("%d %b %Y, %H:%M:%S")
        except Exception: return i
    @app.route("/analytics")
    @lr
    def analytics():
        S = h["sessions"](); mode = request.args.get("mode", ""); mode = mode if mode in ORD else ""; sel = request.args.get("id", type=int)
        single = [s for s in S if kind(s[1]).startswith("single")]; formal = [s for s in single if kind(s[1]).endswith("formal")]
        cur = next((s for s in S if s[0] == sel), None) or (formal or single or S or [None])[-1]; ctx = dict(S=[(s[0], s[1], s[2], kind(s[1])) for s in S], cur=cur, mode=mode, ORD=ORD, SHORT=SHORT, META=META, fdt=fdt, bench=bench, charts=[], tables=None, sweep=None, bk=None, nat=None, hn=None, fx=findings(S), legacy=False, badcpu=[], kind=kind(cur[1]) if cur else "")
        if cur:
            M = cur[3]["modes"]; ctx["legacy"] = cur[3]["meta"].get("methodology_version", 1) < 2
            for cid, title, f, unit, lg in SPECS:
                rows, na = [], []
                for k in ORD:
                    if k not in M or (mode and k != mode): continue
                    v = mean_of(M, k, f)
                    if v is None: na.append(SHORT[k]); continue
                    if lg and v <= 0: continue
                    rows.append({"k": k, "v": v})
                if rows: ctx["charts"].append(dict(id=cid, title=title, unit=unit, log=bool(lg), rows=rows, na=na))
            ctx["badcpu"] = [SHORT[k] for k in ORD if k in M and isinstance(M[k].get("cpu_ms"), dict) and (M[k]["cpu_ms"]["mean"] == 0 or (M[k].get("cpu_util_pct") or 0) > 100 or M[k].get("cpu_reliable") is False)]
            g = lambda k, f: mean_of(M, k, f); R = "RSA-2048 + AES-256-GCM (reference)"; A = "AES-256-GCM only"
            ctx["tables"] = dict(keygen=[(p, g(R, "keygen_ms"), g(f"{p} only", "keygen_ms"), bench.improvement(g(R, "keygen_ms"), g(f"{p} only", "keygen_ms"))) for p in E.KEMS if g(R, "keygen_ms") and g(f"{p} only", "keygen_ms")],
                vs_rsa=[(p, *(lambda er, dr, ep, dp: (bench.improvement(er, ep), bench.improvement(dr, dp), bench.improvement(er + dr if er and dr else None, ep + dp if ep and dp else None)))(g(R, "enc_ms"), g(R, "dec_ms"), g(f"{p} + AES-256-GCM", "enc_ms"), g(f"{p} + AES-256-GCM", "dec_ms"))) for p in E.KEMS if g(f"{p} + AES-256-GCM", "enc_ms")],
                vs_aes=[(p, g(A, "enc_ms"), g(f"{p} + AES-256-GCM", "enc_ms"), bench.improvement(g(A, "enc_ms"), g(f"{p} + AES-256-GCM", "enc_ms"))) for p in E.KEMS if g(A, "enc_ms") and g(f"{p} + AES-256-GCM", "enc_ms")])
        grp = {}
        for s in S:
            if (s[1] or "").startswith("sweep"): grp.setdefault(s[1], []).append(s)
        if grp:
            L = sorted(grp[sorted(grp)[-1]], key=lambda s: s[3]["meta"]["file_size"]); names = [k for k in ORD if (not mode or k == mode) and any(isinstance(s[3]["modes"].get(k, {}).get("enc_MBps"), float) for s in L)]
            if names: ctx["sweep"] = {"sizes": [s[3]["meta"]["file_size"] for s in L], "label": sorted(grp)[-1], "enc": {n: [mean_of(s[3]["modes"], n, "enc_MBps") for s in L] for n in names}, "dec": {n: [mean_of(s[3]["modes"], n, "dec_MBps") for s in L] for n in names}}
        bs = [s for s in S if (s[1] or "").startswith("backend-compare")]
        if bs:
            M = bs[-1][3]["modes"]; ks = sorted(M, key=lambda k: (k.split(" ")[0], k)); ctx["bk"] = {"label": bs[-1][1], "charts": [dict(id="b_" + o, title={"keygen": "Key generation", "encaps": "Encapsulation", "decaps": "Decapsulation"}[o], unit="ms", log=True, rows=[{"k": k, "v": M[k][o + "_ms"]["mean"]} for k in ks]) for o in ("keygen", "encaps", "decaps")]}
            if "pqcrypto" in E.available_backends(): ctx["nat"] = [(p, o, M[f"{p} [kyber-py]"][o + "_ms"]["mean"], M[f"{p} [pqcrypto]"][o + "_ms"]["mean"]) for p in E.KEMS for o in ("keygen", "encaps", "decaps") if f"{p} [pqcrypto]" in M and f"{p} [kyber-py]" in M]
        sr = one("SELECT result FROM sims WHERE user_id=? ORDER BY id DESC LIMIT 1", uid())
        if sr: r = json.loads(sr["result"]); ctx["hn"] = [{"k": n, "v": 1 if r[n]["ok"] else 0} for n in ("classical", "combined", "aes_only", "aes_control", "kem_control") if n in r and r[n]["ok"] is not None]
        return render_template("analytics.html", **ctx)
    # ---------- activity history ----------
    ACT = {"login": "Signed in", "login-fail": "Failed sign-in", "key-generate": "Key generated", "encrypt-aes": "Encrypted file · AES-256-GCM only", "encrypt-combined": "Encrypted file · ML-KEM + AES-256-GCM", "encrypt-rsa": "Encrypted file · RSA + AES-256-GCM",
           "decrypt-aes": "Decrypted file · AES-256-GCM", "decrypt-kem": "Decrypted file · ML-KEM + AES-256-GCM", "decrypt-rsa": "Decrypted file · RSA + AES-256-GCM", "decrypt-fail": "Decryption refused", "aes-share": "AES key access granted",
           "aes-revoke": "AES key access revoked", "aes-access-granted": "AES key access received", "aes-access-removed": "AES key access removed", "simulation-complete": "HNDL simulation (complete run)", "sim-stage": "HNDL simulation stage", "sim-reset": "HNDL simulation reset",
           "benchmark": "Benchmark (earlier version)", "benchmark-start": "Benchmark started", "benchmark-complete": "Benchmark completed", "benchmark-fail": "Benchmark failed", "kem-only-demo": "ML-KEM-only demonstration"}
    human = lambda a: ACT.get(a) or {"measure": "Measured approach"}.get(a.split("-")[0]) or a.replace("-", " ").capitalize()
    CATS = {"auth": "action LIKE 'login%'", "keys": "action LIKE 'key-%'", "encrypt": "action LIKE 'encrypt-%'", "decrypt": "action LIKE 'decrypt-%'", "sharing": "action LIKE 'aes-%'", "simulation": "(action LIKE 'sim%')", "benchmark": "(action LIKE 'benchmark%' OR action LIKE 'measure%')"}
    def hist_rows(limit, offset):
        cond, args = ["user_id=?"], [uid()]; qq = request.args.get("q", "").strip()[:60]; stt = request.args.get("status", ""); cat = request.args.get("cat", "")
        if qq: cond.append("(action LIKE ? OR detail LIKE ?)"); args += [f"%{qq}%"] * 2
        if stt == "fail": cond.append("(status='fail' OR action LIKE '%fail%')")
        elif stt == "ok": cond.append("(COALESCE(status,'ok')!='fail' AND action NOT LIKE '%fail%')")
        if cat in CATS: cond.append(CATS[cat])
        w = " AND ".join(cond); total = one(f"SELECT COUNT(*) FROM activity WHERE {w}", *args)[0]
        return total, q(f"SELECT * FROM activity WHERE {w} ORDER BY id DESC LIMIT ? OFFSET ?", *args, limit, offset), qq, stt, cat
    @app.route("/history")
    @lr
    def history():
        page = max(1, request.args.get("page", 1, type=int)); total, rows, qq, stt, cat = hist_rows(25, (page - 1) * 25)
        rows = [dict(r=r, name=human(r["action"]), failed=(r["status"] == "fail" or "fail" in r["action"]), when=fdt(r["created"])) for r in rows]
        return render_template("history.html", rows=rows, total=total, page=page, pages=max(1, -(-total // 25)), q=qq, status=stt, cat=cat, cats=list(CATS))
    @app.route("/history.csv")
    @lr
    def history_csv():
        import csv, io; from flask import Response
        total, rows, *_ = hist_rows(5000, 0); o = io.StringIO(); w = csv.writer(o); w.writerow(["time", "action", "action_id", "status", "detail"])
        safe = lambda x: ("'" + x) if isinstance(x, str) and x[:1] in "=+-@\t\r" else x
        for r in rows: w.writerow([r["created"], safe(human(r["action"])), r["action"], "fail" if (r["status"] == "fail" or "fail" in r["action"]) else "ok", safe(r["detail"] or "")])
        return Response(o.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=quantumshield_activity.csv"})
    @app.route("/about")
    @lr
    def about(): return render_template("about.html", fx=findings(h["sessions"]()), levels=E.LEVELS, bench=bench)
