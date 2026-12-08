---
status: accepted
---

# SQLite for storage; inapt runs as a single instance

## Context

Without storage, each restart would re-download every `.deb` and `.apk` Asset to read its metadata. This is slow and uses up the GitHub API rate limit.

## Decision

SQLite stores sync state and package metadata. Storage lets a sync skip scanned releases.

SQLite is one embedded file with no extra service to run. This keeps inapt simple and small, and matches ADR 0001.

## Considered Options

Rejected: Postgres or another server database.

## Consequences

inapt runs as a single instance. Running several replicas behind a load balancer is not supported.
