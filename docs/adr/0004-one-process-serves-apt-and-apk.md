---
status: accepted
---

# One process, config and database serve APT and APK

## Context

Both formats come from the same GitHub Releases, so one deployment serves both (ADR 0001, ADR 0003).

## Decision

- One process, one config and one database serve both APT and APK.
- APK routes sit at the URL root: `/{arch}/APKINDEX.tar.gz` and `/{arch}/{filename}`. Alpine gets no prefix that Debian does not have.

## Considered Options

- Moving the APK routes under a prefix such as `/alpine/`: rejected, so that Alpine gets no prefix that Debian does not have.
- Separate processes per format: no alternative was discussed. Not recorded.

## Consequences

- No route conflicts today: the APK routes are the only two-segment paths.
- Constraint: an APK Architecture must never be named `dists` or `pool`.
- Revisit if a third format or a conflicting route appears.
