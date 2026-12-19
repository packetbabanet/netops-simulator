-- Website visitor statistics (lib/traffic.js). The code also creates this table on first use, so running this file is optional.
-- No cookie and no IP: vid is a daily hash of salt|day|ip|user-agent.
CREATE TABLE IF NOT EXISTS hits (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, path TEXT NOT NULL, vid TEXT NOT NULL,
  first INTEGER NOT NULL DEFAULT 0, ref TEXT, country TEXT, dev TEXT, br TEXT, os TEXT, lang TEXT);
CREATE INDEX IF NOT EXISTS hits_ts ON hits(ts);
CREATE INDEX IF NOT EXISTS hits_vid ON hits(vid, ts);
