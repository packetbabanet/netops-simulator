-- 003: optional MFA, e-mail change, ACL and sign-in log. Run ONCE in the D1 console (ALTER TABLE fails when run twice: that is harmless).
ALTER TABLE users ADD COLUMN mfa_want INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tokens ADD COLUMN data TEXT;
ALTER TABLE sessions ADD COLUMN country TEXT;
CREATE TABLE IF NOT EXISTS acl (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, value TEXT NOT NULL, note TEXT, created INTEGER NOT NULL, who TEXT, exp INTEGER NOT NULL DEFAULT 0, UNIQUE (kind, value));
CREATE TABLE IF NOT EXISTS auth_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, uid INTEGER, email TEXT, ip TEXT, country TEXT, ua TEXT, ev TEXT NOT NULL, ok INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS auth_log_ts ON auth_log(ts);
CREATE INDEX IF NOT EXISTS auth_log_uid ON auth_log(uid, ts);
DELETE FROM sessions;
