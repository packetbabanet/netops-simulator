-- M1 accounts: run once in the D1 console of netops-db-test, then (after testing) netops-db. Safe to run twice.
-- ===== accounts (registration, e-mail verification, password + TOTP MFA) =====
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,              -- lower-cased
  first TEXT NOT NULL, last TEXT NOT NULL,
  prof TEXT NOT NULL,                      -- netops | secops | sysadmin | developer
  pw TEXT NOT NULL,                        -- pbkdf2$iter$salt$hash (salt + server pepper)
  verified INTEGER NOT NULL DEFAULT 0,
  mfa_enc TEXT,                            -- AES-GCM encrypted TOTP secret
  mfa_on INTEGER NOT NULL DEFAULT 0,
  mfa_step INTEGER NOT NULL DEFAULT 0,     -- last accepted TOTP time step (replay protection)
  role TEXT NOT NULL DEFAULT 'player',     -- player | admin
  status TEXT NOT NULL DEFAULT 'active',   -- active | disabled
  fails INTEGER NOT NULL DEFAULT 0, lock_until INTEGER NOT NULL DEFAULT 0,
  lang TEXT, created INTEGER NOT NULL, last_login INTEGER);
CREATE TABLE IF NOT EXISTS tokens (        -- one-time tokens, only their SHA-256 is stored
  h TEXT PRIMARY KEY, uid INTEGER NOT NULL, kind TEXT NOT NULL, exp INTEGER NOT NULL, n INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS tokens_uid ON tokens(uid, kind);
CREATE TABLE IF NOT EXISTS sessions (
  h TEXT PRIMARY KEY, uid INTEGER NOT NULL, created INTEGER NOT NULL, seen INTEGER NOT NULL, exp INTEGER NOT NULL, ip TEXT, ua TEXT);
CREATE INDEX IF NOT EXISTS sessions_uid ON sessions(uid);
CREATE TABLE IF NOT EXISTS backup_codes (uid INTEGER NOT NULL, h TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (uid, h));
CREATE TABLE IF NOT EXISTS progress (uid INTEGER PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL);
