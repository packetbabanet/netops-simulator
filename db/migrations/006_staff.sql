-- Admin panel staff managed from the panel itself. The owner(s) stay in ADMIN_EMAILS (wrangler.toml) and are not stored here.
CREATE TABLE IF NOT EXISTS staff (email TEXT PRIMARY KEY, role TEXT NOT NULL CHECK (role IN ('admin', 'moderator')), added_by TEXT NOT NULL, added_at INTEGER NOT NULL);
