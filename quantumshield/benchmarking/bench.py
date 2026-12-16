import os, platform, statistics as st, time, tracemalloc, datetime, psutil
from quantumshield.crypto import engines as E

def _time(fn, n, warm=2):
    """Per-iteration wall time (perf_counter_ns). CPU time is measured over the whole batch of n calls because
    process_time has coarse resolution on Windows (~15 ms) -> per-call CPU would be unreliable for sub-ms operations."""
    for _ in range(warm): fn()
    t = []; c0 = time.process_time_ns()
    for _ in range(n):
        a = time.perf_counter_ns(); fn(); t.append((time.perf_counter_ns() - a) / 1e6)
    return t, (time.process_time_ns() - c0) / 1e6 / n
def summ(x): return {"mean": st.mean(x), "median": st.median(x), "min": min(x), "max": max(x), "stdev": st.stdev(x) if len(x) > 1 else 0.0}
def peak_kib(fn):  # tracemalloc: Python-level allocations only (native allocations are not fully visible)
    tracemalloc.start(); fn(); p = tracemalloc.get_traced_memory()[1]; tracemalloc.stop(); return p / 1024
def improvement(base, new, lower_is_better=True):
    if not base or new is None: return None
    return ((base - new) / base if lower_is_better else (new - base) / base) * 100
def storage_overhead(pkg, orig): return None if not orig else (pkg - orig) / orig * 100
def _meta(size, iters):
    return {"os": platform.platform(), "cpu": platform.processor() or platform.machine(), "ram_gb": round(psutil.virtual_memory().total / 2**30, 2), "python": platform.python_version(),
            "file_size": size, "iterations": iters, "date": datetime.datetime.now().isoformat(timespec="seconds"), "methodology_version": 2, "cpu_method": "thread_time over >=0.25 s windows (v2)", "memory_method": "tracemalloc peak: Python allocations only, not total native memory", "mlkem_backend": E.backend_name(), "mlkem_backend_label": E.backend_label(), "libraries": E.backend_versions()}
import sys
WIN_TICK = 0.015625   # Windows updates thread/process CPU counters per scheduler tick (~15.6 ms) although Python reports 100 ns; assume the coarse value there
def _cpu_resolution(): r = time.get_clock_info("thread_time").resolution; return max(r, WIN_TICK) if sys.platform == "win32" else r
def _cpu_window(fn, min_s=0.25, max_calls=200000):
    """Methodology v2: CPU time of the CALLING THREAD (time.thread_time) over a window of repeated calls lasting >= min_s, so the
    CPU delta is far above timer resolution (Windows ticks are ~15.6 ms). util = thread CPU / wall (can only exceed 100% via timer noise,
    never capped). 'reliable' = CPU delta >= 20x the clock resolution. Native/OpenSSL worker threads are not included."""
    res = _cpu_resolution(); min_s = max(min_s, 40 * res); n = 0   # window >= 40 ticks => quantisation error <= ~2.5%
    w0 = time.perf_counter(); c0 = time.thread_time()
    while True:
        fn(); n += 1; w = time.perf_counter() - w0
        if w >= min_s or n >= max_calls: break
    c = time.thread_time() - c0
    return {"cpu_ms": c * 1e3 / n, "util": c / w * 100, "reliable": c >= 20 * res, "calls": n, "window_s": w, "resolution_ms": res * 1e3}
def _cm(fn):
    w = _cpu_window(fn)
    return {"cpu_ms": summ([w["cpu_ms"]]), "cpu_util_pct": w["util"], "cpu_reliable": w["reliable"], "cpu_window": {k: w[k] for k in ("calls", "window_s", "resolution_ms")}}

def run(size=100_000, iters=10, backend=None, groups=("aes", "kem", "combined", "rsa")):
    prev = E.backend_name()
    if backend: E.set_backend(backend)
    try: return _run(size, iters, groups)
    finally: E.set_backend(prev)
def _run(size, iters, groups):
    data = os.urandom(size); res = {"meta": _meta(size, iters), "modes": {}}
    thr = lambda ms: size / 1e6 / (ms / 1e3) if size and ms else None
    k = E.aes_keygen(); pkg = E.aes_encrypt(k, data)
    if "aes" in groups:
        t, c = _time(lambda: E.aes_encrypt(k, data), iters); d, _ = _time(lambda: E.aes_decrypt(k, pkg), iters)
        res["modes"]["AES-256-GCM only"] = {"enc_ms": summ(t), "dec_ms": summ(d), **_cm(lambda: E.aes_encrypt(k, data)), "peak_mem_kib": peak_kib(lambda: E.aes_encrypt(k, data)), "package_bytes": len(pkg),
            "overhead_pct": storage_overhead(len(pkg), size), "enc_MBps": thr(st.mean(t)), "dec_MBps": thr(st.mean(d))}
    for p in E.KEMS:
        ek, dk = E.kem_keygen(p); s, ct = E.kem_encaps(p, ek)
        if "kem" in groups:
            kg, _ = _time(lambda: E.kem_keygen(p), iters); en, c1 = _time(lambda: E.kem_encaps(p, ek), iters); de, _ = _time(lambda: E.kem_decaps(p, dk, ct), iters)
            res["modes"][f"{p} only"] = {"keygen_ms": summ(kg), "encaps_ms": summ(en), "decaps_ms": summ(de), **_cm(lambda: E.kem_encaps(p, ek)), "peak_mem_kib": peak_kib(lambda: E.kem_encaps(p, ek)),
                "public_key_bytes": len(ek), "private_key_bytes": len(dk), "kem_ct_bytes": len(ct), "shared_secret_bytes": len(s), "file_enc_ms": "N/A", "file_dec_ms": "N/A", "enc_MBps": "N/A", "package_bytes": "N/A"}
        if "combined" in groups:
            cp = E.combined_encrypt(data, ek, p); t2, c2 = _time(lambda: E.combined_encrypt(data, ek, p), iters); d2, _ = _time(lambda: E.combined_decrypt(dk, cp), iters)
            res["modes"][f"{p} + AES-256-GCM"] = {"enc_ms": summ(t2), "dec_ms": summ(d2), **_cm(lambda: E.combined_encrypt(data, ek, p)), "peak_mem_kib": peak_kib(lambda: E.combined_encrypt(data, ek, p)), "package_bytes": len(cp),
                "overhead_pct": storage_overhead(len(cp), size), "enc_MBps": thr(st.mean(t2)), "dec_MBps": thr(st.mean(d2)), "extra_bytes_vs_aes_only": len(cp) - len(pkg)}
    if "rsa" in groups:
        rk = E.rsa_keygen(2048); rp = E.rsa_encrypt(data, rk.public_key())
        t3, c3 = _time(lambda: E.rsa_encrypt(data, rk.public_key()), iters); d3, _ = _time(lambda: E.rsa_decrypt(rk, rp), iters)
        kg, _ = _time(lambda: E.rsa_keygen(2048), max(3, iters // 3), warm=0)
        res["modes"]["RSA-2048 + AES-256-GCM (reference)"] = {"keygen_ms": summ(kg), "enc_ms": summ(t3), "dec_ms": summ(d3), **_cm(lambda: E.rsa_encrypt(data, rk.public_key())), "peak_mem_kib": peak_kib(lambda: E.rsa_encrypt(data, rk.public_key())),
            "package_bytes": len(rp), "overhead_pct": storage_overhead(len(rp), size), "enc_MBps": thr(st.mean(t3)), "dec_MBps": thr(st.mean(d3)), "public_key_bytes": len(E.rsa_pub_der(rk)), "private_key_bytes": len(E.rsa_priv_der(rk))}
    return res

def compare_backends(iters=20):
    """ML-KEM operations only, per installed backend (implementation comparison, not an algorithmic one)."""
    prev = E.backend_name(); res = {"meta": _meta(0, iters), "modes": {}}
    try:
        for be in E.available_backends():
            E.set_backend(be)
            for p in E.KEMS:
                ek, dk = E.kem_keygen(p); s, ct = E.kem_encaps(p, ek)
                kg, _ = _time(lambda: E.kem_keygen(p), iters); en, c = _time(lambda: E.kem_encaps(p, ek), iters); de, _ = _time(lambda: E.kem_decaps(p, dk, ct), iters)
                res["modes"][f"{p} [{be}]"] = {"keygen_ms": summ(kg), "encaps_ms": summ(en), "decaps_ms": summ(de), "public_key_bytes": len(ek), "private_key_bytes": len(dk), "kem_ct_bytes": len(ct)}
    finally: E.set_backend(prev)
    return res
