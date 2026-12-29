# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.4](https://github.com/jdrouet/inapt/compare/v0.4.3...v0.4.4) - 2026-12-29

### Other

- *(deps)* bump actions/create-github-app-token from 3.4.0 to 3.5.0 ([#453](https://github.com/jdrouet/inapt/pull/453))
- *(deps)* bump taiki-e/install-action from 2.90.17 to 2.91.9 ([#454](https://github.com/jdrouet/inapt/pull/454))
- *(deps)* bump softprops/action-gh-release from 3.0.5 to 3.1.1 ([#455](https://github.com/jdrouet/inapt/pull/455))
- *(deps)* bump walkdir from 3.0.0 to 3.1.1 ([#443](https://github.com/jdrouet/inapt/pull/443))
- *(deps)* bump tokio from 1.54.1 to 1.54.2 ([#444](https://github.com/jdrouet/inapt/pull/444))

## [0.4.3](https://github.com/jdrouet/inapt/compare/v0.4.2...v0.4.3) - 2026-12-12

### Added

- publish a release without an asset that has kept failing for 7 days ([#432](https://github.com/jdrouet/inapt/pull/432))

### Fixed

- *(ci)* add workflow permission ([#437](https://github.com/jdrouet/inapt/pull/437))
- *(ci)* add permission in tests ([#438](https://github.com/jdrouet/inapt/pull/438))
- retry a release whose package couldn't be read ([#434](https://github.com/jdrouet/inapt/pull/434))
- publish other releases when one release fails to download ([#429](https://github.com/jdrouet/inapt/pull/429))

### Other

- *(deps)* bump walkdir from 2.5.1 to 3.0.0 ([#426](https://github.com/jdrouet/inapt/pull/426))

## [0.4.2](https://github.com/jdrouet/inapt/compare/v0.4.1...v0.4.2) - 2026-12-11

### Fixed

- list architectures in a stable order in Release ([#423](https://github.com/jdrouet/inapt/pull/423))
- flush tracing when startup fails ([#420](https://github.com/jdrouet/inapt/pull/420))
- serve package lists exactly as Release describes them ([#416](https://github.com/jdrouet/inapt/pull/416))
- rebuild the stored release at startup ([#413](https://github.com/jdrouet/inapt/pull/413))
- *(sync)* mark a release scanned only together with its packages ([#410](https://github.com/jdrouet/inapt/pull/410))

### Other

- check for a stored Release without rebuilding it ([#424](https://github.com/jdrouet/inapt/pull/424))
- check that startup rebuilds the stored Release ([#421](https://github.com/jdrouet/inapt/pull/421))
- sign the Release once when it is published ([#419](https://github.com/jdrouet/inapt/pull/419))

## [0.4.1](https://github.com/jdrouet/inapt/compare/v0.4.0...v0.4.1) - 2026-12-11

### Fixed

- *(tracing)* capture test logs through one global subscriber ([#399](https://github.com/jdrouet/inapt/pull/399))

### Other

- *(e2e)* pass APT helper settings by name ([#406](https://github.com/jdrouet/inapt/pull/406))
- cache the e2e image's dependency layer with cargo-chef ([#403](https://github.com/jdrouet/inapt/pull/403))
- pin the Debian e2e images and check them for drift ([#401](https://github.com/jdrouet/inapt/pull/401))
- drop unused workflow_call trigger from code-checking and testing ([#396](https://github.com/jdrouet/inapt/pull/396))

## [0.4.0](https://github.com/jdrouet/inapt/compare/v0.3.8...v0.4.0) - 2026-12-10

### Fixed

- *(apt)* serve a by-hash Packages file from the release it matched ([#390](https://github.com/jdrouet/inapt/pull/390))
- *(apt)* serve a by-hash Translation from the release it matched ([#388](https://github.com/jdrouet/inapt/pull/388))
- *(http)* log each failed request once ([#387](https://github.com/jdrouet/inapt/pull/387))
- *(apt)* [**breaking**] serve the index at the configured suite and codename ([#384](https://github.com/jdrouet/inapt/pull/384))
- *(apt)* redirect .deb downloads with 302 Found like .apk ([#383](https://github.com/jdrouet/inapt/pull/383))

### Other

- *(e2e)* run apt update against a custom suite and codename ([#393](https://github.com/jdrouet/inapt/pull/393))
- *(e2e)* build the inapt image once per test binary ([#391](https://github.com/jdrouet/inapt/pull/391))
- run the APT and APK e2e suites on every pull request ([#379](https://github.com/jdrouet/inapt/pull/379))

## [0.3.8](https://github.com/jdrouet/inapt/compare/v0.3.7...v0.3.8) - 2026-12-10

### Added

- *(config)* let operators leave out sections that need no values ([#333](https://github.com/jdrouet/inapt/pull/333))
- *(config)* warn about unknown fields in the config file ([#270](https://github.com/jdrouet/inapt/pull/270))
- *(genkey)* let users set the key's user ID ([#262](https://github.com/jdrouet/inapt/pull/262))
- write the public key next to a generated private key ([#258](https://github.com/jdrouet/inapt/pull/258))

### Fixed

- *(apt)* serve the Translation-en content the Release hashes describe ([#375](https://github.com/jdrouet/inapt/pull/375))
- *(rsa)* wipe the private key text read at startup ([#369](https://github.com/jdrouet/inapt/pull/369))
- *(keys)* sync the key directory after generating a key pair ([#365](https://github.com/jdrouet/inapt/pull/365))
- *(config)* show the absolute config path in load errors ([#363](https://github.com/jdrouet/inapt/pull/363))
- *(pgp)* wipe the generated private key buffer on drop ([#354](https://github.com/jdrouet/inapt/pull/354))
- *(keys)* sync generated key files to disk before using them ([#351](https://github.com/jdrouet/inapt/pull/351))
- *(github)* flush a downloaded asset before returning it ([#347](https://github.com/jdrouet/inapt/pull/347))
- *(config)* name the config file in config load errors ([#341](https://github.com/jdrouet/inapt/pull/341))
- *(domain)* name the asset file in package download errors ([#329](https://github.com/jdrouet/inapt/pull/329))
- *(storage)* fail the sync when release metadata can't be saved ([#327](https://github.com/jdrouet/inapt/pull/327))
- *(worker)* log the sync retry wait as a warning ([#321](https://github.com/jdrouet/inapt/pull/321))
- *(keys)* remove a partly written private key when the write fails ([#313](https://github.com/jdrouet/inapt/pull/313))
- *(config)* say when the config file is not valid UTF-8 ([#305](https://github.com/jdrouet/inapt/pull/305))
- *(github)* hide the token when the client is debug-printed ([#298](https://github.com/jdrouet/inapt/pull/298))
- *(sync)* log each GitHub failure once ([#289](https://github.com/jdrouet/inapt/pull/289))
- *(domain)* name failed repositories in sync errors ([#287](https://github.com/jdrouet/inapt/pull/287))
- *(github)* fail downloads whose length differs from the asset size ([#285](https://github.com/jdrouet/inapt/pull/285))
- *(worker)* reject a sync interval of 0 at startup ([#281](https://github.com/jdrouet/inapt/pull/281))
- *(keys)* write generated private keys with mode 0600 ([#279](https://github.com/jdrouet/inapt/pull/279))
- *(docker)* make docker compose start a working server ([#256](https://github.com/jdrouet/inapt/pull/256))
- *(genrsakey)* print the public key as SPKI PEM ([#247](https://github.com/jdrouet/inapt/pull/247))
- *(e2e)* give each e2e test its own image tag and docker names ([#245](https://github.com/jdrouet/inapt/pull/245))

### Other

- *(e2e)* check the APT by-hash files through one shell function ([#378](https://github.com/jdrouet/inapt/pull/378))
- *(e2e)* collect container log snapshots through one helper ([#377](https://github.com/jdrouet/inapt/pull/377))
- *(e2e)* check Packages.gz by hash in the APT by-hash script ([#372](https://github.com/jdrouet/inapt/pull/372))
- *(sqlite)* remove comments that restate the code ([#370](https://github.com/jdrouet/inapt/pull/370))
- *(e2e)* show client logs when a client container times out ([#367](https://github.com/jdrouet/inapt/pull/367))
- *(keys)* share the key-file helpers between the PGP and RSA adapters ([#366](https://github.com/jdrouet/inapt/pull/366))
- *(e2e)* report every cleanup failure ([#364](https://github.com/jdrouet/inapt/pull/364))
- *(contributing)* list every accepted commit type ([#362](https://github.com/jdrouet/inapt/pull/362))
- *(readme)* say the PGP key is generated when missing ([#361](https://github.com/jdrouet/inapt/pull/361))
- *(sqlite)* drop comments that restate the release save ([#359](https://github.com/jdrouet/inapt/pull/359))
- *(e2e)* bound the wait for client containers ([#357](https://github.com/jdrouet/inapt/pull/357))
- *(code-checking)* annotate actionlint findings on the PR ([#356](https://github.com/jdrouet/inapt/pull/356))
- *(e2e)* fail the binary-* by-hash check when no hash is found ([#349](https://github.com/jdrouet/inapt/pull/349))
- *(config)* capture warnings with the shared log helper ([#348](https://github.com/jdrouet/inapt/pull/348))
- *(e2e)* report the cleanup error when the test body panics ([#345](https://github.com/jdrouet/inapt/pull/345))
- *(deps)* declare the tokio features the crate uses ([#343](https://github.com/jdrouet/inapt/pull/343))
- *(code-checking)* give every job a read-only token ([#338](https://github.com/jdrouet/inapt/pull/338))
- *(e2e)* keep the config dir until cleanup removes the container ([#337](https://github.com/jdrouet/inapt/pull/337))
- *(domain)* drop Debian example values from the core config comments ([#336](https://github.com/jdrouet/inapt/pull/336))
- *(readme)* mark required and optional keys in the configuration table ([#334](https://github.com/jdrouet/inapt/pull/334))
- *(e2e)* fail the plain Translation-en by-hash check when its entry is missing ([#331](https://github.com/jdrouet/inapt/pull/331))
- *(github)* drop the no-op span enter in the HTTP middleware ([#330](https://github.com/jdrouet/inapt/pull/330))
- *(e2e)* check the server-generated key with apt 3 on Debian trixie ([#324](https://github.com/jdrouet/inapt/pull/324))
- *(domain)* fail the rebuild-metadata test when the sync returns an error ([#320](https://github.com/jdrouet/inapt/pull/320))
- *(worker)* cover the 12-hour default when the interval is omitted ([#319](https://github.com/jdrouet/inapt/pull/319))
- *(e2e)* clean up containers when a test panics ([#316](https://github.com/jdrouet/inapt/pull/316))
- *(sync)* cover the Alpine mixed gone-asset case and the gone-asset warning ([#312](https://github.com/jdrouet/inapt/pull/312))
- *(contributing)* document action pinning and rust-toolchain bumps ([#310](https://github.com/jdrouet/inapt/pull/310))
- share one log-capture helper across tests ([#307](https://github.com/jdrouet/inapt/pull/307))
- *(e2e)* check Translation-en.gz by hash in the APT test ([#303](https://github.com/jdrouet/inapt/pull/303))
- *(workflows)* lint the workflows with actionlint ([#299](https://github.com/jdrouet/inapt/pull/299))
- *(readme)* show core configuration defaults ([#294](https://github.com/jdrouet/inapt/pull/294))
- *(sqlite)* cover extra control fields in the restart test ([#288](https://github.com/jdrouet/inapt/pull/288))
- *(domain)* remove stale incremental-sync comment ([#283](https://github.com/jdrouet/inapt/pull/283))
- *(e2e)* check apt accepts a server-generated PGP key ([#276](https://github.com/jdrouet/inapt/pull/276))
- *(e2e)* define the shared e2e helpers once ([#274](https://github.com/jdrouet/inapt/pull/274))
- *(e2e)* wait for the server instead of fixed sleeps in setup ([#273](https://github.com/jdrouet/inapt/pull/273))
- *(e2e)* remove the generated config dir when a test ends ([#269](https://github.com/jdrouet/inapt/pull/269))
- pin workflow actions to commit SHAs ([#263](https://github.com/jdrouet/inapt/pull/263))
- *(e2e)* use GITHUB_TOKEN for the GitHub sync when set ([#264](https://github.com/jdrouet/inapt/pull/264))
- *(docker)* skip local build output and document the GitHub token ([#261](https://github.com/jdrouet/inapt/pull/261))
- *(e2e)* sign the empty APT release with a freshly generated key ([#259](https://github.com/jdrouet/inapt/pull/259))
- *(e2e)* parse the e2e configs in the normal test run ([#254](https://github.com/jdrouet/inapt/pull/254))
- *(release)* tag the Docker image on a manual dispatch from a release tag ([#253](https://github.com/jdrouet/inapt/pull/253))
- *(release-plz)* mint the App token with its client ID and drop default write scope ([#249](https://github.com/jdrouet/inapt/pull/249))
- *(e2e)* wait for the sync log line instead of sleeping ([#250](https://github.com/jdrouet/inapt/pull/250))
- *(deps)* bump serde family to 1.0.230 to drop yanked 1.0.229 ([#248](https://github.com/jdrouet/inapt/pull/248))
- *(audit)* pin cargo-audit and escape PR annotations ([#243](https://github.com/jdrouet/inapt/pull/243))
- *(readme)* make the setup steps work as written ([#238](https://github.com/jdrouet/inapt/pull/238))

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
