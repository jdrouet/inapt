---
status: accepted
---

# Package downloads redirect to GitHub instead of passing through inapt

## Context

Package Assets are stored on GitHub, and inapt answers each Package download.

## Decision

inapt answers a Package download with a redirect to the Asset on GitHub. It does not stream the file.

## Considered Options

A streaming proxy mode stays open as a future option, only for private GitHub repositories.

## Consequences

- inapt carries no download traffic and stores no package files.
- Clients download from GitHub's CDN.
- Known cost: for private GitHub repositories, the client needs GitHub credentials to follow the redirect.
- The redirect status differs today: 308 for `.deb` and 302 for `.apk`. This split is accidental and not part of this decision (tracked in #165).
