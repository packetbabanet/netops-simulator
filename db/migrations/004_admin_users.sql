-- run ONCE on netops-db (and netops-db-test)
ALTER TABLE users ADD COLUMN mfa_req INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN must_pw INTEGER NOT NULL DEFAULT 0;
