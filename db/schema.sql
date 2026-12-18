-- NetOps D1 schema. Safe to run more than once.
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS catalog (
  fam TEXT PRIMARY KEY, dom TEXT NOT NULL, kind TEXT NOT NULL, topic TEXT NOT NULL,
  dif INTEGER NOT NULL, lv INTEGER NOT NULL, dif0 INTEGER NOT NULL, lv0 INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS players (
  pid TEXT PRIMARY KEY, nick TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  xp INTEGER NOT NULL DEFAULT 0, level INTEGER NOT NULL DEFAULT 1, lang TEXT, country TEXT,
  solves INTEGER NOT NULL DEFAULT 0, sessions INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS players_seen ON players(last_seen);
CREATE TABLE IF NOT EXISTS solves (
  id INTEGER PRIMARY KEY AUTOINCREMENT, pid TEXT NOT NULL, ts INTEGER NOT NULL,
  mid TEXT, fam TEXT, stars INTEGER, hints INTEGER, secs INTEGER);
CREATE INDEX IF NOT EXISTS solves_pid ON solves(pid);
CREATE INDEX IF NOT EXISTS solves_ts ON solves(ts);
CREATE INDEX IF NOT EXISTS solves_fam ON solves(fam);
CREATE TABLE IF NOT EXISTS ai_usage (day TEXT NOT NULL, kind TEXT NOT NULL, ok INTEGER NOT NULL DEFAULT 0, fail INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, kind));
CREATE TABLE IF NOT EXISTS rate (key TEXT PRIMARY KEY, n INTEGER NOT NULL, exp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, who TEXT NOT NULL, action TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS staff (email TEXT PRIMARY KEY, role TEXT NOT NULL CHECK (role IN ('admin', 'moderator')), added_by TEXT NOT NULL, added_at INTEGER NOT NULL);

INSERT OR IGNORE INTO settings (k, v) VALUES
  ('ai_enabled', '1'), ('model', 'gemini-3.5-flash-lite'), ('ip_hour', '40'), ('day_cap', '1200');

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
  lang TEXT, created INTEGER NOT NULL, last_login INTEGER,
  mfa_want INTEGER NOT NULL DEFAULT 0,
  mfa_req INTEGER NOT NULL DEFAULT 0,      -- admin made the authenticator mandatory
  must_pw INTEGER NOT NULL DEFAULT 0);     -- temporary password set by an admin: change it at the next sign-in    -- asked for MFA at sign-up: the page opens the setup after the first sign-in
CREATE TABLE IF NOT EXISTS tokens (        -- one-time tokens, only their SHA-256 is stored
  h TEXT PRIMARY KEY, uid INTEGER NOT NULL, kind TEXT NOT NULL, exp INTEGER NOT NULL, n INTEGER NOT NULL DEFAULT 0, data TEXT);
CREATE INDEX IF NOT EXISTS tokens_uid ON tokens(uid, kind);
CREATE TABLE IF NOT EXISTS sessions (
  h TEXT PRIMARY KEY, uid INTEGER NOT NULL, created INTEGER NOT NULL, seen INTEGER NOT NULL, exp INTEGER NOT NULL, ip TEXT, ua TEXT, country TEXT);
CREATE INDEX IF NOT EXISTS sessions_uid ON sessions(uid);
CREATE TABLE IF NOT EXISTS backup_codes (uid INTEGER NOT NULL, h TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (uid, h));
CREATE TABLE IF NOT EXISTS progress (uid INTEGER PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL);

-- ===== access control (admin panel) =====
CREATE TABLE IF NOT EXISTS acl (            -- kind: ip (address or CIDR) | country (ISO code) | email | domain
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, value TEXT NOT NULL, note TEXT, created INTEGER NOT NULL, who TEXT, exp INTEGER NOT NULL DEFAULT 0,
  UNIQUE (kind, value));
CREATE TABLE IF NOT EXISTS auth_log (       -- sign-in events, kept 30 days
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, uid INTEGER, email TEXT, ip TEXT, country TEXT, ua TEXT, ev TEXT NOT NULL, ok INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS auth_log_ts ON auth_log(ts);
CREATE INDEX IF NOT EXISTS auth_log_uid ON auth_log(uid, ts);
