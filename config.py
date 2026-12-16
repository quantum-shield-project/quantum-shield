import os
BASE = os.path.dirname(os.path.abspath(__file__))
class Config:
    SECRET_KEY = os.environ.get("QS_SECRET_KEY") or None   # generated into instance/ if absent
    DATABASE = os.environ.get("QS_DATABASE", os.path.join(BASE, "instance", "quantumshield.db"))
    MAX_CONTENT_LENGTH = int(os.environ.get("QS_MAX_UPLOAD_MB", "20")) * 1024 * 1024
    MAX_BENCH_BYTES = 10 * 1024 * 1024
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
