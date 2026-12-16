
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS keys(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), kind TEXT NOT NULL CHECK(kind IN('kem','rsa','aes')),
  param TEXT, fingerprint TEXT, public_blob BLOB, private_enc BLOB NOT NULL, status TEXT DEFAULT 'active', created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS packages(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), mode TEXT NOT NULL, filename TEXT, orig_size INTEGER,
  pkg_size INTEGER, receiver_key_id INTEGER REFERENCES keys(id), until TEXT, blob BLOB NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sims(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), result TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS benchmarks(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), label TEXT, result TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL, detail TEXT, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS key_grants(id INTEGER PRIMARY KEY, key_id INTEGER NOT NULL REFERENCES keys(id), grantee_id INTEGER NOT NULL REFERENCES users(id), granted_by INTEGER NOT NULL, created TEXT NOT NULL, UNIQUE(key_id,grantee_id));
CREATE TABLE IF NOT EXISTS sim_state(user_id INTEGER PRIMARY KEY REFERENCES users(id), data BLOB NOT NULL, updated TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_keys_user ON keys(user_id); CREATE INDEX IF NOT EXISTS ix_pkg_user ON packages(user_id);
