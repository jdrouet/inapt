# inapt

inapt is a proxy that serves APT (Debian/Ubuntu) and APK (Alpine) repositories whose packages are the `.deb` and `.apk` assets attached to GitHub Releases. It builds the repository indexes itself and sends package downloads to GitHub.

## Language

### Source (GitHub side)

**GitHub repository**:
An owner/name project on GitHub that is configured as a source of packages.
_Avoid_: repo, source, upstream, project

**GitHub Release**:
A release of a GitHub repository, identified by its own id. A sync only considers releases that are neither drafts nor prereleases.
_Avoid_: release (unqualified), tag

**Asset**:
A file attached to a GitHub Release; only `.deb` and `.apk` assets matter to inapt.
_Avoid_: artifact, attachment, file, package (for the GitHub file)

### Served side (both formats)

**Repository**:
What inapt serves to clients: an APT repository or an APK repository. Qualify by format when it matters.
_Avoid_: mirror, feed, inapt repository

**Package**:
The installable unit an asset carries; inapt reads its metadata to list it in an index, and does not build packages.
_Avoid_: asset, artifact, deb/apk as nouns

**Version**:
The package's own version, as written in its metadata. It is distinct from the GitHub Release tag and from the Release file's Version field.
_Avoid_: tag, release version

**Architecture**:
The package's architecture label as written in its own metadata. In APT it selects a Packages file; in APK it scopes both the APKINDEX and package downloads. APT and APK name the same CPU differently (amd64 vs x86_64, arm64 vs aarch64) and inapt does not translate between them.
_Avoid_: arch (in prose), platform, target

**Index**:
The package listing a client reads to discover packages: the Packages file in APT, the APKINDEX in APK. The Release file is not an index.
_Avoid_: metadata, manifest, catalog

**Package checksum**:
A checksum a package's index entry carries so clients can verify the download. In APT it covers the whole `.deb`; in APK it covers the package's control data.
_Avoid_: hash, digest

**Package download**:
A client request for a package file, answered by a redirect to the asset on GitHub. APT finds the package through the Pool by package name and asset filename; APK finds it by architecture and file name.
_Avoid_: fetch, mirror download

**Signing key**:
The private key inapt uses to sign what it serves. APT signs the Release file (InRelease, Release.gpg) with an OpenPGP key; APK signs the APKINDEX archive with a separate RSA key.
_Avoid_: GPG key (unless OpenPGP is meant), certificate

### APT-specific

**Release file**:
The top-level APT file for the suite, named Release. It identifies the distribution (suite, codename, components, architectures) and lists checksums of the Packages and Translation files.
_Avoid_: release (unqualified), repository metadata

**InRelease**:
The Release file with an inline OpenPGP signature.
_Avoid_: signed release

**Release.gpg**:
The detached OpenPGP signature of the Release file.
_Avoid_: signature file

**Packages file**:
The APT index for one component and one architecture.
_Avoid_: package list, package index

**Suite**:
The distribution name in a client's `deb` line. inapt serves exactly one suite, always reached as `stable`; the Release file's Suite field names it and defaults to `stable`.
_Avoid_: dist, distribution, channel

**Codename**:
A second distribution name published in the Release file.
_Avoid_: release name, version name

**Component**:
A subdivision of a suite; inapt serves exactly one, `main`.
_Avoid_: section, area

**Origin** (APT):
A Release-file field naming the publisher of the repository, which clients can pin on. APK uses the same word for a different thing: the source package a package was built from.
_Avoid_: publisher, vendor

**Label**:
A Release-file field with a short name for the repository, which clients can also pin on.
_Avoid_: title

**Translation file**:
An APT file holding package descriptions for one language; only English carries descriptions.
_Avoid_: i18n file, description file

**Pool**:
The APT location under which package files are requested; each request there is a Package download.
_Avoid_: downloads

**By-hash**:
APT fetching of a Packages or Translation file by its checksum, as advertised in the Release file.
_Avoid_: hash lookup

### APK-specific

**APKINDEX**:
The APK index for one architecture, listing its packages. Clients download it as the signed APKINDEX.tar.gz archive.
_Avoid_: APK index, Packages (for APK)

### Operation

**Sync**:
One pass over every configured GitHub repository that processes GitHub Releases not yet scanned and stores their packages. APT rebuilds its Release file and Packages files at the end of a sync, and keeps the previous ones if every GitHub repository failed, unless none were published yet; APK builds its APKINDEX when a client requests it.
_Avoid_: refresh, update, poll, import, scan

**Scanned release**:
A GitHub Release marked, per package format, so later syncs skip it. It is marked only after all its assets were fetched, and only together with its packages, so a failed download leaves the release to retry on the next sync until its first recorded failure has reached the give-up limit (then the asset is skipped and the release is marked), and a failed store always leaves it to retry; a scanned release can still yield no packages.
_Avoid_: synced release, processed release, seen release

**Skipped asset**:
An asset that no longer exists on GitHub, whose metadata cannot be read, or whose download has kept failing for the give-up limit (7 days by default, measured from the release's first recorded failure). It is left out and does not stop its GitHub Release from being scanned.
_Avoid_: missing asset, failed asset
