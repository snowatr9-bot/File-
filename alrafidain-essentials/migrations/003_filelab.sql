-- File & Folder Forensics Lab: new tables only; no existing table is changed.
BEGIN;
CREATE TABLE filelab_scans (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  state TEXT NOT NULL CHECK (state IN ('finished','cancelled')),
  started_utc TEXT NOT NULL,
  finished_utc TEXT NOT NULL,
  head_json TEXT NOT NULL
);
CREATE TABLE filelab_files (
  scan_id TEXT NOT NULL REFERENCES filelab_scans(id),
  seq INTEGER NOT NULL,
  path TEXT NOT NULL,
  size INTEGER NOT NULL,
  sha256 TEXT,
  status TEXT NOT NULL,
  record_json TEXT NOT NULL,
  PRIMARY KEY (scan_id, seq)
);
CREATE TRIGGER filelab_scans_no_update BEFORE UPDATE ON filelab_scans
BEGIN SELECT RAISE(ABORT, 'scan records are immutable'); END;
CREATE TRIGGER filelab_files_no_update BEFORE UPDATE ON filelab_files
BEGIN SELECT RAISE(ABORT, 'scan records are immutable'); END;
CREATE INDEX idx_filelab_files_sha ON filelab_files(sha256);
INSERT INTO schema_version VALUES (3);
COMMIT;
