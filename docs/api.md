# HTTP API reference

inapt serves an APT repository and an APK repository over HTTP. Every route uses the `GET` method. axum also answers `HEAD` on `GET` routes, with the body removed. The server serves one APT suite, `stable`: the suite is part of each `/dists/stable/...` path, and no other suite name is routed (tracked in [#166](https://github.com/jdrouet/inapt/issues/166)).

Error responses carry a short plain-text body, `Content-Type: text/plain; charset=utf-8`, unless a route says otherwise. axum also returns `405 Method Not Allowed` (empty body, `Allow: GET,HEAD`) for a method other than GET or HEAD on a registered path, and `400 Bad Request` with a plain-text message when a path parameter does not decode to valid UTF-8.

## Summary

| Method | Path | Purpose | Success |
| --- | --- | --- | --- |
| GET | `/health` | Liveness and database check | 200 |
| GET | `/dists/stable/Release` | APT release metadata | 200 |
| GET | `/dists/stable/InRelease` | Release metadata, PGP cleartext-signed | 200 |
| GET | `/dists/stable/Release.gpg` | Detached PGP signature of `Release` | 200 |
| GET | `/dists/stable/main/binary-{arch}/Packages` | Packages index for an architecture | 200 |
| GET | `/dists/stable/main/binary-{arch}/Packages.gz` | Gzip-compressed Packages index | 200 |
| GET | `/dists/stable/main/binary-{arch}/by-hash/SHA256/{hash}` | Packages index selected by SHA256 | 200 |
| GET | `/dists/stable/main/i18n/by-hash/SHA256/{hash}` | `Translation-en` selected by SHA256 | 200 |
| GET | `/dists/stable/main/i18n/{filename}` | Translation files | 200 |
| GET | `/pool/main/{p}/{pkg}/{file}` | `.deb` download | 308 redirect |
| GET | `/{arch}/APKINDEX.tar.gz` | Signed APK index for an architecture | 200 |
| GET | `/{arch}/{filename}` | `.apk` download | 302 redirect |

## Operational

### GET /health

Runs `SELECT 1` against the SQLite database.

- `200 OK`: the query succeeded. Empty body, no `Content-Type`.
- `503 Service Unavailable`: the query failed. Empty body, no `Content-Type`. The error is written to the server log only.

## APT

All APT metadata comes from the latest stored release. The server rebuilds it after each synchronisation with GitHub, unless every configured repository failed and a release already exists. In that case the previous release stays.

### GET /dists/stable/Release

Returns the release metadata as a Debian control document (`Origin`, `Label`, `Suite`, `Version`, `Codename`, `Components`, `Date`, `Acquire-By-Hash: yes`, `Description`, then `MD5Sum` and `SHA256` sections). The `Origin`, `Label`, `Suite`, `Version`, `Codename` and `Description` values come from configuration, so the `Suite:` field can differ from the `stable` in the path. The checksum sections list `main/binary-{arch}/Packages` and `main/binary-{arch}/Packages.gz` for each architecture, then one repository-wide pair, `main/i18n/Translation-en` and `main/i18n/Translation-en.gz`.

- `200 OK`, `Content-Type: text/plain; charset=utf-8` (axum default for a `String` body).
- `404 Not Found`, body `release not found`: no release is stored yet.
- `500 Internal Server Error`: the lookup failed. The body is `internal server error`. The error is written to the server log only.

Whenever the release is rebuilt and no packages are stored, the server serves an empty release: a fresh install where every repository failed, no repositories configured, or repositories with no `.deb` assets ([#171](https://github.com/jdrouet/inapt/issues/171), [#204](https://github.com/jdrouet/inapt/pull/204)). It lists one architecture, `amd64`, whose `Packages` file is empty, so the checksum entries that apt requires are still present. Until a release is stored, the route returns the 404 above.

### GET /dists/stable/InRelease

Returns the same `Release` document as an OpenPGP cleartext-signed message.

- `200 OK`, `Content-Type: text/plain; charset=utf-8`.
- `404 Not Found`, body `release not found`: no release is stored yet.
- `500 Internal Server Error`: lookup or signing failed. The body is `internal server error`. The error is written to the server log only.

### GET /dists/stable/Release.gpg

Returns an ASCII-armored detached signature of the `Release` document.

- `200 OK`, `Content-Type: text/plain; charset=utf-8`.
- `404 Not Found`, body `release not found`: no release is stored yet.
- `500 Internal Server Error`: lookup or signing failed. The body is `internal server error`. The error is written to the server log only.

### GET /dists/stable/main/binary-{arch}/Packages

Path parameter: `arch`, an architecture name such as `amd64`. The server does not validate it against the known architectures.

Returns the package stanzas for that architecture, separated by a blank line.

- `200 OK`, `Content-Type: text/plain; charset=utf-8`. An architecture with no packages, or no stored release, gives an empty body, not a 404.
- `500 Internal Server Error`, body `internal server error`: the lookup failed. The error is written to the server log only.

### GET /dists/stable/main/binary-{arch}/Packages.gz

Path parameter: `arch`, as above.

Returns the `Packages` content gzip-compressed.

- `200 OK`. No `Content-Type` is set explicitly, so axum uses `application/octet-stream` for the `Vec<u8>` body.
- `500 Internal Server Error`, body `internal server error`: the lookup or the compression failed. The error is written to the server log only.

### GET /dists/stable/main/binary-{arch}/by-hash/SHA256/{hash}

Path parameters:

- `arch`: architecture name. It must match the architecture that owns the hash.
- `hash`: the SHA256 listed in `Release` for that architecture's `Packages` (plain) or `Packages.gz` (compressed).

Returns the plain or the gzip-compressed Packages index, depending on which hash matched.

- `200 OK`, `Content-Type: text/plain; charset=utf-8` for the plain hash, `application/gzip` for the compressed hash.
- `404 Not Found`, body `hash not found`: no architecture has this hash, or no release is stored.
- `404 Not Found`, body `hash not found for this architecture`: the hash belongs to a different architecture than `arch`.
- `500 Internal Server Error`, body `internal server error`: the hash lookup, the packages lookup or the compression failed. The error is written to the server log only.

### GET /dists/stable/main/i18n/by-hash/SHA256/{hash}

Path parameter: `hash`, the SHA256 listed in `Release` for `main/i18n/Translation-en` (plain) or `main/i18n/Translation-en.gz` (compressed).

The route returns the same response as `/dists/stable/main/i18n/Translation-en` (plain hash) or `/dists/stable/main/i18n/Translation-en.gz` (compressed hash).

- `200 OK`, `Content-Type: text/plain` for the plain hash, `application/gzip` for the compressed hash.
- `404 Not Found`, body `hash not found`: the hash matches neither Translation hash, or no release is stored.
- `500 Internal Server Error`, body `internal server error`: the hash lookup, the translation lookup or the compression failed. The error is written to the server log only.

### GET /dists/stable/main/i18n/{filename}

Path parameter: `filename`, which must start with `Translation-`. The rest is a language code followed by an optional `.gz`, `.bz2` or `.xz` suffix, for example `Translation-en.gz`.

Only English (`en`) has content: package descriptions for all architectures, one entry per package name. Other languages return an empty file so that clients do not receive 404 errors. `Release` lists only `Translation-en` and `Translation-en.gz`.

| Filename form | Content-Type | Body |
| --- | --- | --- |
| `Translation-{lang}` | `text/plain` (no charset) | Descriptions for `en`; empty for any other language. |
| `Translation-{lang}.gz` | `application/gzip` | Gzip of the descriptions for `en`; a fixed empty gzip stream for any other language, and for `en` when there are no descriptions. |
| `Translation-{lang}.bz2` | `application/x-bzip2` | A fixed empty bzip2 stream for every language, including `en`. |
| `Translation-{lang}.xz` | `application/x-xz` | A fixed empty xz stream for every language, including `en`. |

- `404 Not Found`, body `Invalid translation filename`: `filename` does not start with `Translation-`.
- `500 Internal Server Error`, body `internal server error`: the lookup or the compression failed. The error is written to the server log only.

The server does not check that `{lang}` is a real language code. Any value other than `en` is treated as an unsupported language.

### GET /pool/main/{p}/{pkg}/{file}

Path parameters:

- `p`: pool prefix directory. The server ignores it, so it does not need to match the package name.
- `pkg`: package name, matched against the `Package` field of the stored packages.
- `file`: the asset file name, usually ending in `.deb`. It must equal the stored asset file name.

Redirects the client to the GitHub release asset.

- `308 Permanent Redirect`. `Location` is the asset download URL on GitHub. No body, no `Content-Type`.
- `404 Not Found`, body `package not found`: `file` ends in `.deb` and no stored package has this name and file name.
- `404 Not Found`, body `not found`: `file` does not end in `.deb` and no stored package has this name and file name.
- `500 Internal Server Error`, body `internal server error`: the lookup failed or the asset URL is not a valid `Location` header value. The error is written to the server log only.

The `.deb` route answers 308 while the APK file route answers 302. The difference is accidental and is tracked in [#165](https://github.com/jdrouet/inapt/issues/165).

## APK

The APK routes sit at the root of the server, with the architecture as the first path segment (for example `/x86_64/APKINDEX.tar.gz`).

### GET /{arch}/APKINDEX.tar.gz

Path parameter: `arch`, an APK architecture name such as `x86_64`. The server does not validate it.

Returns the signed index: two concatenated gzip streams, a signature archive followed by the archive that holds `APKINDEX`. It lists the stored packages of that architecture.

- `200 OK`, `Content-Type: application/gzip`. An architecture with no packages still returns a signed index with no entries.
- `500 Internal Server Error`, body `internal server error`: loading or building the signed index failed. The error is written to the server log only.

### GET /{arch}/{filename}

Path parameters:

- `arch`: architecture name. It must equal the architecture of the stored package.
- `filename`: either the asset file name, or `<name>-<version>.apk` built from the package metadata (apk-tools requests this form).

Redirects the client to the GitHub release asset.

- `302 Found`. `Location` is the asset download URL on GitHub. No body, no `Content-Type`.
- `404 Not Found`, body `package not found`: `filename` ends in `.apk` and no stored package matches `arch` and `filename`.
- `404 Not Found`, body `not found`: `filename` does not end in `.apk` and no stored package matches `arch` and `filename`.
- `500 Internal Server Error`, body `internal server error`: the lookup failed or the asset URL is not a valid `Location` header value. The error is written to the server log only.

The router registers this pattern for every two-segment path that no other route matches, so an unknown two-segment path such as `/dists/stable` or `/foo/bar` is looked up like an APK download and gets the responses above. It redirects only if a stored package matches both `arch` and `filename`. When no package matches, such a path gets the body `not found` if its second segment does not end in `.apk`, and `package not found` if it does. The `500` applies as well: the lookup failed, or the stored asset URL is not a valid `Location` header value. It does not get axum's empty 404. The static route `/{arch}/APKINDEX.tar.gz` takes precedence over it. The 302 status is tracked with the 308 above in [#165](https://github.com/jdrouet/inapt/issues/165).

## Unmatched paths

A path that matches no route (a single segment other than `/health`, or three or more segments outside the routes above) returns axum's default `404 Not Found` with an empty body.
