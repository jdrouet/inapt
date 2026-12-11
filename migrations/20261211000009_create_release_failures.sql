-- First failure per release and format, so a release that keeps failing can be
-- given up on. Cleared when the release is marked scanned.
CREATE TABLE release_failures (
    kind TEXT NOT NULL,  -- 'deb' or 'apk'
    release_id INTEGER NOT NULL,
    repo_owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    first_failed_at TIMESTAMP NOT NULL,
    PRIMARY KEY (kind, repo_owner, repo_name, release_id)
);
