-- WebSentinel scan-history schema (SQLite).
-- One row per scan; report_json holds the full JSON report for compare.

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    url         TEXT NOT NULL,
    host        TEXT NOT NULL,
    scanned_at  TEXT NOT NULL,
    score       REAL NOT NULL,
    grade       TEXT NOT NULL,
    status_code INTEGER,
    final_url   TEXT,
    report_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_host ON scans (host);
CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans (scanned_at);

-- Latest scan per host (used by `websentinel history` / compare defaults).
CREATE VIEW IF NOT EXISTS latest_scan_per_host AS
SELECT s.*
FROM scans AS s
WHERE s.id = (
    SELECT MAX(s2.id) FROM scans AS s2 WHERE s2.host = s.host
);
