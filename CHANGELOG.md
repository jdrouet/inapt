# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.7](https://github.com/jdrouet/inapt/compare/v0.3.6...v0.3.7) - 2026-12-09

### Fixed

- *(package)* ship an example config that loads ([#237](https://github.com/jdrouet/inapt/pull/237))
- *(http)* say "not found" for unknown paths under /pool ([#227](https://github.com/jdrouet/inapt/pull/227))
- *(sync)* skip apk packages whose architecture is dists or pool ([#226](https://github.com/jdrouet/inapt/pull/226))
- *(http)* say "not found" for unknown two-segment paths ([#223](https://github.com/jdrouet/inapt/pull/223))
- *(apt)* serve a valid empty xz translation file ([#222](https://github.com/jdrouet/inapt/pull/222))
- *(http)* hide internal error details in 5xx responses ([#216](https://github.com/jdrouet/inapt/pull/216))

### Other

- *(release)* run release-plz with a GitHub App token ([#234](https://github.com/jdrouet/inapt/pull/234))
- document APK support in the readme ([#230](https://github.com/jdrouet/inapt/pull/230))
- *(audit)* report cargo audit findings on pull requests ([#228](https://github.com/jdrouet/inapt/pull/228))
- document the CI checks and changelog ownership for contributors ([#221](https://github.com/jdrouet/inapt/pull/221))

## [0.3.6](https://github.com/jdrouet/inapt/compare/v0.3.5...v0.3.6) - 2026-12-08

### Added

- *(worker)* trigger synchronization on SIGHUP ([#137](https://github.com/jdrouet/inapt/pull/137))

### Fixed

- *(apt)* serve an empty release when the first sync fails for every repository ([#204](https://github.com/jdrouet/inapt/pull/204))
- *(deps)* update dependencies with known security advisories ([#199](https://github.com/jdrouet/inapt/pull/199))
- *(sync)* skip release assets whose download returns 404 or 410 ([#194](https://github.com/jdrouet/inapt/pull/194))
- *(apt)* default suite to "stable" to match the served dist ([#192](https://github.com/jdrouet/inapt/pull/192))
- *(sync)* retry releases whose asset download failed ([#188](https://github.com/jdrouet/inapt/pull/188))
- *(apt)* serve Translation-en files by hash ([#182](https://github.com/jdrouet/inapt/pull/182))
- *(sqlite)* serve Packages matching Release hashes after a restart ([#180](https://github.com/jdrouet/inapt/pull/180))
- *(worker)* cap the retry delay after failed syncs at the sync interval ([#177](https://github.com/jdrouet/inapt/pull/177))
- *(github)* report release listing errors instead of an empty repository ([#173](https://github.com/jdrouet/inapt/pull/173))
- *(apt)* keep the release index available when a repository fails to sync ([#167](https://github.com/jdrouet/inapt/pull/167))
- *(apk)* use the control-stream checksum in APKINDEX and serve apk filenames ([#148](https://github.com/jdrouet/inapt/pull/148))
- *(apk)* sign APKINDEX in the format apk-tools verifies ([#147](https://github.com/jdrouet/inapt/pull/147))
- *(sync)* track scanned releases per package format ([#144](https://github.com/jdrouet/inapt/pull/144))
- remove redundant reference in genrsakey print ([#112](https://github.com/jdrouet/inapt/pull/112))

### Other

- *(deps)* Bump bollard from 0.21.1 to 0.22.0 ([#203](https://github.com/jdrouet/inapt/pull/203))
- record existing architectural decisions as ADRs ([#213](https://github.com/jdrouet/inapt/pull/213))
- add HTTP API reference ([#209](https://github.com/jdrouet/inapt/pull/209))
- add project glossary in CONTEXT.md ([#207](https://github.com/jdrouet/inapt/pull/207))
- *(deps)* Bump base64 from 0.22.1 to 0.23.1 ([#149](https://github.com/jdrouet/inapt/pull/149))
- *(deps)* Bump anyhow from 1.0.104 to 1.0.105 ([#153](https://github.com/jdrouet/inapt/pull/153))
- *(apt)* add rsa_signer config to the e2e test ([#184](https://github.com/jdrouet/inapt/pull/184))
- *(deps)* upgrade rsa to 0.10 and sha2 to 0.11 ([#146](https://github.com/jdrouet/inapt/pull/146))
- *(deps)* refresh lockfile with cargo update ([#145](https://github.com/jdrouet/inapt/pull/145))
- *(deps)* bump opentelemetry crates to 0.33 and tracing-opentelemetry to 0.34 ([#143](https://github.com/jdrouet/inapt/pull/143))
- *(deps)* Bump zstd from 0.13.3 to 0.14.4 ([#140](https://github.com/jdrouet/inapt/pull/140))
- *(deps)* Bump reqwest from 0.13.4 to 0.13.5 ([#139](https://github.com/jdrouet/inapt/pull/139))
- *(deps)* Bump toml from 1.1.4+spec-1.1.0 to 1.1.6+spec-1.1.0 ([#138](https://github.com/jdrouet/inapt/pull/138))
- *(deps)* Bump async-trait from 0.1.91 to 0.1.92 ([#132](https://github.com/jdrouet/inapt/pull/132))
- *(deps)* Bump futures from 0.3.33 to 0.3.34 ([#133](https://github.com/jdrouet/inapt/pull/133))
- *(deps)* Bump bollard from 0.21.0 to 0.21.1 ([#134](https://github.com/jdrouet/inapt/pull/134))
- *(deps)* Bump flate2 from 1.1.9 to 1.1.10 ([#135](https://github.com/jdrouet/inapt/pull/135))
- *(deps)* Bump tower-http from 0.7.0 to 0.7.1 ([#136](https://github.com/jdrouet/inapt/pull/136))
- *(deps)* Bump sequoia-openpgp from 2.4.0 to 2.4.1 ([#131](https://github.com/jdrouet/inapt/pull/131))
- *(deps)* Bump anyhow from 1.0.103 to 1.0.104 ([#130](https://github.com/jdrouet/inapt/pull/130))
- *(deps)* Bump thiserror from 2.0.18 to 2.0.20 ([#129](https://github.com/jdrouet/inapt/pull/129))
- *(deps)* Bump serde_json from 1.0.150 to 1.0.151 ([#128](https://github.com/jdrouet/inapt/pull/128))
- *(deps)* Bump serde from 1.0.228 to 1.0.229 ([#127](https://github.com/jdrouet/inapt/pull/127))
- allow the security audit to be run on demand ([#125](https://github.com/jdrouet/inapt/pull/125))
- forbid AI attribution in commits and pull requests ([#124](https://github.com/jdrouet/inapt/pull/124))
- grant checks:write to the security audit job ([#123](https://github.com/jdrouet/inapt/pull/123))
- *(deps)* Bump async-trait from 0.1.89 to 0.1.91 ([#121](https://github.com/jdrouet/inapt/pull/121))
- *(deps)* Bump http from 1.4.2 to 1.5.0 ([#120](https://github.com/jdrouet/inapt/pull/120))
- *(deps)* Bump tokio from 1.52.3 to 1.53.1 ([#119](https://github.com/jdrouet/inapt/pull/119))
- *(deps)* Bump futures from 0.3.32 to 0.3.33 ([#118](https://github.com/jdrouet/inapt/pull/118))
- *(deps)* Bump toml from 1.1.2+spec-1.1.0 to 1.1.4+spec-1.1.0 ([#117](https://github.com/jdrouet/inapt/pull/117))
- *(deps)* Bump actions/cache from 5 to 6 ([#111](https://github.com/jdrouet/inapt/pull/111))
- *(deps)* Bump codecov/codecov-action from 5 to 7 ([#110](https://github.com/jdrouet/inapt/pull/110))
- *(deps)* Bump actions/checkout from 6 to 7 ([#109](https://github.com/jdrouet/inapt/pull/109))
- *(deps)* drop rand in favour of rsa::rand_core::OsRng ([#114](https://github.com/jdrouet/inapt/pull/114))
- run testing on every pull request ([#116](https://github.com/jdrouet/inapt/pull/116))
- *(deps)* Bump md-5 from 0.10.6 to 0.11.0 ([#115](https://github.com/jdrouet/inapt/pull/115))
- *(deps)* Bump reqwest-tracing from 0.6.0 to 0.7.1 ([#106](https://github.com/jdrouet/inapt/pull/106))
- *(deps)* Bump sqlx from 0.8.6 to 0.9.0 ([#108](https://github.com/jdrouet/inapt/pull/108))

## [0.3.5](https://github.com/jdrouet/inapt/compare/v0.3.4...v0.3.5) - 2026-07-09

### Fixed

- *(docker)* correct cargo build cache mount path
- release single stanza ([#103](https://github.com/jdrouet/inapt/pull/103))

### Other

- build release packages natively per architecture
- *(deps)* batch dependabot updates ([#104](https://github.com/jdrouet/inapt/pull/104))

## [0.3.4](https://github.com/jdrouet/inapt/compare/v0.3.3...v0.3.4) - 2026-07-08

### Fixed

- inrelease cleartext ([#96](https://github.com/jdrouet/inapt/pull/96))

## [0.3.3](https://github.com/jdrouet/inapt/compare/v0.3.2...v0.3.3) - 2026-07-08

### Added

- *(apk)* wire APK support into application startup ([#77](https://github.com/jdrouet/inapt/pull/77))
- *(apk)* add HTTP routes for serving APK repository ([#66](https://github.com/jdrouet/inapt/pull/66)) ([#76](https://github.com/jdrouet/inapt/pull/76))
- *(apk)* add APK repository service with sync and index generation ([#65](https://github.com/jdrouet/inapt/pull/65)) ([#75](https://github.com/jdrouet/inapt/pull/75))
- *(apk)* add database storage for APK packages ([#64](https://github.com/jdrouet/inapt/pull/64)) ([#73](https://github.com/jdrouet/inapt/pull/73))
- *(apk)* extend GitHub adapter to support .apk assets ([#63](https://github.com/jdrouet/inapt/pull/63)) ([#72](https://github.com/jdrouet/inapt/pull/72))
- *(rsa)* add RSA signing adapter for APKINDEX ([#62](https://github.com/jdrouet/inapt/pull/62)) ([#71](https://github.com/jdrouet/inapt/pull/71))
- *(apk)* add adapter for extracting metadata from .apk files ([#70](https://github.com/jdrouet/inapt/pull/70))
- *(apk)* add domain entities and traits for APK packages ([#69](https://github.com/jdrouet/inapt/pull/69))
- add health check endpoint ([#52](https://github.com/jdrouet/inapt/pull/52))

### Other

- *(deps)* update all dependencies ([#95](https://github.com/jdrouet/inapt/pull/95))
- *(deps)* Bump tar from 0.4.44 to 0.4.46 ([#93](https://github.com/jdrouet/inapt/pull/93))
- *(deps)* Bump reqwest from 0.13.1 to 0.13.2 ([#79](https://github.com/jdrouet/inapt/pull/79))
- *(apk)* add end-to-end test with Alpine Docker container ([#68](https://github.com/jdrouet/inapt/pull/68)) ([#78](https://github.com/jdrouet/inapt/pull/78))
- *(deps)* Bump keccak from 0.1.5 to 0.1.6 ([#58](https://github.com/jdrouet/inapt/pull/58))
- *(deps)* Bump reqwest-retry from 0.9.0 to 0.9.1 ([#57](https://github.com/jdrouet/inapt/pull/57))
- *(deps)* Bump flate2 from 1.1.8 to 1.1.9 ([#55](https://github.com/jdrouet/inapt/pull/55))
- *(deps)* Bump bytes from 1.11.0 to 1.11.1 ([#54](https://github.com/jdrouet/inapt/pull/54))
- *(deps)* Bump bollard from 0.20.0 to 0.20.1 ([#53](https://github.com/jdrouet/inapt/pull/53))
- add contributing guidelines and apply code style fixes ([#50](https://github.com/jdrouet/inapt/pull/50))

## [0.3.2](https://github.com/jdrouet/inapt/compare/v0.3.1...v0.3.2) - 2026-01-23

### Added

- batch database operations for synchronize_repo ([#47](https://github.com/jdrouet/inapt/pull/47))

### Fixed

- translation route panic and enable e2e tests behind feature flag ([#49](https://github.com/jdrouet/inapt/pull/49))

## [0.3.1](https://github.com/jdrouet/inapt/compare/v0.3.0...v0.3.1) - 2026-01-22

### Added

- add OpenTelemetry semantic convention resource attributes ([#46](https://github.com/jdrouet/inapt/pull/46))
- serve actual package descriptions in Translation-en files ([#44](https://github.com/jdrouet/inapt/pull/44))
- serve empty translation files to avoid APT client 404 errors ([#42](https://github.com/jdrouet/inapt/pull/42))

### Other

- add multiarch Docker image build to release workflow ([#45](https://github.com/jdrouet/inapt/pull/45))
- update README with implemented features and roadmap

## [0.3.0](https://github.com/jdrouet/inapt/compare/v0.2.1...v0.3.0) - 2026-01-21

### Added

- add by-hash support for APT index retrieval ([#40](https://github.com/jdrouet/inapt/pull/40))
- SQLite storage for incremental GitHub release synchronization ([#34](https://github.com/jdrouet/inapt/pull/34))

### Fixed

- builder on the ci

### Other

- add end-to-end tests for APT repository ([#41](https://github.com/jdrouet/inapt/pull/41))
- *(deps)* Bump chrono from 0.4.42 to 0.4.43 ([#39](https://github.com/jdrouet/inapt/pull/39))
- *(deps)* Bump thiserror from 2.0.17 to 2.0.18 ([#38](https://github.com/jdrouet/inapt/pull/38))
- *(deps)* Bump flate2 from 1.1.5 to 1.1.8 ([#37](https://github.com/jdrouet/inapt/pull/37))
- *(deps)* Bump reqwest-tracing from 0.5.8 to 0.6.0 ([#36](https://github.com/jdrouet/inapt/pull/36))
- *(deps)* Bump tracing from 0.1.41 to 0.1.44 ([#31](https://github.com/jdrouet/inapt/pull/31))
- *(deps)* Bump serde_json from 1.0.145 to 1.0.146 ([#32](https://github.com/jdrouet/inapt/pull/32))
- *(deps)* Bump reqwest-retry from 0.7.0 to 0.8.0 ([#33](https://github.com/jdrouet/inapt/pull/33))

## [0.2.1](https://github.com/jdrouet/inapt/compare/v0.2.0...v0.2.1) - 2025-12-20

### Fixed

- use deployment.environment for environment key

### Other

- remove allow unused

## [0.2.0](https://github.com/jdrouet/inapt/compare/v0.1.8...v0.2.0) - 2025-12-20

### Added

- handle release.gpg endpoint ([#26](https://github.com/jdrouet/inapt/pull/26))
- automatically generate gpg private key
- create bin to generate keys
- implement inrelease endpoint

### Fixed

- inrelease signature

### Other

- ignore RUSTSEC-2023-0071
- *(deps)* Bump flate2 from 1.1.2 to 1.1.5 ([#19](https://github.com/jdrouet/inapt/pull/19))
- *(deps)* Bump sequoia-openpgp from 2.0.0 to 2.1.0 ([#20](https://github.com/jdrouet/inapt/pull/20))
- *(deps)* Bump axum from 0.8.6 to 0.8.7 ([#21](https://github.com/jdrouet/inapt/pull/21))
- *(deps)* Bump mockall from 0.13.1 to 0.14.0 ([#22](https://github.com/jdrouet/inapt/pull/22))
- *(deps)* Bump http from 1.3.1 to 1.4.0 ([#23](https://github.com/jdrouet/inapt/pull/23))
- *(deps)* Bump actions/checkout from 5 to 6 ([#24](https://github.com/jdrouet/inapt/pull/24))
- *(deps)* Bump actions/cache from 4 to 5 ([#25](https://github.com/jdrouet/inapt/pull/25))
- *(deps)* Bump reqwest from 0.12.23 to 0.12.24 ([#16](https://github.com/jdrouet/inapt/pull/16))
- *(deps)* Bump tokio from 1.47.1 to 1.48.0 ([#17](https://github.com/jdrouet/inapt/pull/17))
- move configuration to toml file

## [0.1.8](https://github.com/jdrouet/inapt/compare/v0.1.7...v0.1.8) - 2025-10-05

### Fixed

- allow to follow multiple repositories

### Other

- ignore RUSTSEC-2024-0384 considering it's not relevent

## [0.1.7](https://github.com/jdrouet/inapt/compare/v0.1.6...v0.1.7) - 2025-10-05

### Added

- add environment to telemetry
- add github timeout
- add span name to http server
- update client traces

### Other

- remove service name
- update dockerfile to have revision parameter

## [0.1.6](https://github.com/jdrouet/inapt/compare/v0.1.5...v0.1.6) - 2025-10-05

### Added

- add peer.hostname to client tracing

### Other

- use generic span name

## [0.1.5](https://github.com/jdrouet/inapt/compare/v0.1.4...v0.1.5) - 2025-10-05

### Added

- update http server tracing
- update tracing for github client

## [0.1.4](https://github.com/jdrouet/inapt/compare/v0.1.3...v0.1.4) - 2025-10-04

### Added

- use inner client to download file

### Other

- ignore invalid packages

## [0.1.3](https://github.com/jdrouet/inapt/compare/v0.1.2...v0.1.3) - 2025-10-04

### Added

- configure for opentelemetry collector
- prepare for console logs

### Fixed

- remove log

### Other

- prevent building docker image for arm64
- use reqwest to query releases

## [0.1.2](https://github.com/jdrouet/inapt/compare/v0.1.1...v0.1.2) - 2025-10-03

### Added

- write on disk after each sync
- avoid fetching a known package

### Fixed

- please clippy

### Other

- restart inapt after install
- rename storage adapter

## [0.1.1](https://github.com/jdrouet/inapt/compare/v0.1.0...v0.1.1) - 2025-10-01

### Added

- load domain config from env variable
- implement pool redirection
- add Filename to package file

### Fixed

- make the deb build work

### Other

- *(deps)* Bump axum from 0.8.5 to 0.8.6 ([#7](https://github.com/jdrouet/inapt/pull/7))
- add release-package workflow to push deb file
- update deb building process
- *(deps)* Bump actions/checkout from 4 to 5 ([#4](https://github.com/jdrouet/inapt/pull/4))
- *(deps)* Bump octocrab from 0.45.0 to 0.46.0 ([#5](https://github.com/jdrouet/inapt/pull/5))
- *(deps)* Bump thiserror from 2.0.16 to 2.0.17 ([#6](https://github.com/jdrouet/inapt/pull/6))
- *(deps)* Bump axum from 0.8.4 to 0.8.5 ([#3](https://github.com/jdrouet/inapt/pull/3))
- add codecov token
- update readme
- update license section in readme
- add working example with octopus deploy
- update dockerfile to instal certificates
- configure dependabot
- release v0.1.0 ([#1](https://github.com/jdrouet/inapt/pull/1))

## [0.1.0](https://github.com/jdrouet/inapt/releases/tag/v0.1.0) - 2025-09-29

### Added

- implement release date
- implement release endpoint
- implement adapter basics
- prepare test example with http-server
- prepare http handlers
- install tracing
- prepare http server

### Fixed

- please clippy

### Other

- update readme
- add release-plz config
- update cargo.toml
- create workflow for debian package
- basic configuration
- cover more adapters
- cover AptRepositoryReader
- cover AptRepositoryWriter
- create dockerfile
- handle packages file
- download deb files in parallel
- allow no github token
- move serializer
- use hexa arch
- prepare project
