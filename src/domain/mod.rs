use std::{borrow::Cow, collections::BTreeMap, io::Write, marker::PhantomData, sync::Arc};

use anyhow::Context as _;
use flate2::{Compression, write::GzEncoder};

pub(crate) mod entity;
pub(crate) mod prelude;

// APT owns these URL roots (ADR 0004).
const RESERVED_APK_ARCHITECTURES: [&str; 2] = ["dists", "pool"];

/// One tar entry (header and padded data) without end-of-archive blocks. apk's
/// tar reader rejects empty numeric fields, so uid, gid and mtime are set.
fn apk_tar_entry(path: &str, data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut header = tar::Header::new_gnu();
    header.set_path(path)?;
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_cksum();
    let mut entry = header.as_bytes().to_vec();
    entry.extend_from_slice(data);
    entry.resize(entry.len().next_multiple_of(512), 0);
    Ok(entry)
}

pub(crate) fn gzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

/// Records a download failure and decides whether to give up on the asset. Returns `true`
/// once the release has been failing for `give_up_after`, so the caller publishes without it.
async fn give_up_on_failure<C: prelude::Clock>(
    tracker: &impl prelude::ReleaseTracker,
    kind: prelude::ReleaseKind,
    release: &prelude::ReleaseIdentifier,
    asset: &str,
    err: &anyhow::Error,
    give_up_after: std::time::Duration,
) -> anyhow::Result<bool> {
    let now = C::now();
    let first_failed_at = tracker.record_failure(kind, release, now).await?;
    let failing_for = (now - first_failed_at).to_std().unwrap_or_default();
    if failing_for < give_up_after {
        tracing::warn!(
            repo.owner = %release.repo_owner,
            repo.name = %release.repo_name,
            release_id = release.release_id,
            asset = %asset,
            error = ?err,
            "unable to download asset, leaving release unscanned"
        );
        return Ok(false);
    }
    tracing::error!(
        repo.owner = %release.repo_owner,
        repo.name = %release.repo_name,
        release_id = release.release_id,
        asset = %asset,
        failing_for_secs = failing_for.as_secs(),
        error = %format_args!("{err:#}"),
        "giving up on asset, publishing release without it"
    );
    Ok(true)
}

/// Core domain service for synchronizing APK packages from GitHub
/// and serving signed APKINDEX repositories.
#[derive(Clone, Debug)]
pub struct ApkRepositoryService<C, PS, AE, RSA, RT, APKS> {
    pub config: Arc<Config>,
    pub clock: PhantomData<C>,
    pub package_source: PS,
    pub apk_extractor: AE,
    pub rsa_signer: RSA,
    pub release_tracker: RT,
    pub apk_package_store: APKS,
    pub give_up_after: std::time::Duration,
}

impl<C, PS, AE, RSA, RT, APKS> ApkRepositoryService<C, PS, AE, RSA, RT, APKS>
where
    C: prelude::Clock,
    PS: prelude::PackageSource,
    AE: prelude::ApkMetadataExtractor,
    RSA: prelude::RsaSigner,
    RT: prelude::ReleaseTracker,
    APKS: prelude::ApkPackageStore,
{
    /// Downloads and reads an asset. `Err` means only that the download failed, so the
    /// caller leaves just that release unscanned.
    #[tracing::instrument(
        skip(self),
        fields(
            repo.owner = asset.repo_owner,
            repo.name = asset.repo_name,
            filename = asset.filename,
        ),
    )]
    async fn handle_apk_package(
        &self,
        asset: entity::ApkAsset,
    ) -> anyhow::Result<Option<entity::ApkPackage>> {
        let Some(apk_file) = self
            .package_source
            .fetch_apk(&asset)
            .await
            .with_context(|| format!("unable to download {}", asset.filename))?
        else {
            tracing::warn!(
                repo.owner = %asset.repo_owner,
                repo.name = %asset.repo_name,
                release_id = asset.release_id,
                asset = %asset.filename,
                "asset is gone, skipping it"
            );
            return Ok(None);
        };
        match self.apk_extractor.extract_metadata(apk_file.path()).await {
            Ok(metadata) => Ok(Some(entity::ApkPackage { metadata, asset })),
            Err(err) => {
                tracing::warn!(error = ?err, "unable to extract apk metadata");
                Ok(None)
            }
        }
    }

    /// `Err` aborts the repository. `Ok` holds one download error per release left unscanned.
    #[tracing::instrument(skip(self))]
    async fn synchronize_apk_repo(&self, repo: &str) -> anyhow::Result<Vec<anyhow::Error>> {
        tracing::info!("streaming apk releases for incremental sync");
        let releases = self
            .package_source
            .stream_apk_releases_with_assets(repo)
            .await?;

        if releases.is_empty() {
            return Ok(Vec::new());
        }

        let release_identifiers: Vec<prelude::ReleaseIdentifier> = releases
            .iter()
            .map(|r| prelude::ReleaseIdentifier {
                repo_owner: r.repo_owner.clone(),
                repo_name: r.repo_name.clone(),
                release_id: r.release_id,
            })
            .collect();

        let scanned_release_ids = self
            .release_tracker
            .filter_scanned_releases(prelude::ReleaseKind::Apk, &release_identifiers)
            .await?;

        let unscanned_releases: Vec<_> = releases
            .into_iter()
            .filter(|r| !scanned_release_ids.contains(&r.release_id))
            .collect();

        if unscanned_releases.is_empty() {
            tracing::debug!("all apk releases already scanned, nothing to do");
            return Ok(Vec::new());
        }

        tracing::info!(
            unscanned_count = unscanned_releases.len(),
            "processing unscanned apk releases"
        );

        let mut releases_to_mark = Vec::new();
        let mut packages_to_insert = Vec::new();
        let mut failures = Vec::new();
        'releases: for release in unscanned_releases {
            tracing::info!(
                release_id = release.release_id,
                assets = release.assets.len(),
                "processing apk release"
            );

            let id = prelude::ReleaseIdentifier {
                repo_owner: release.repo_owner,
                repo_name: release.repo_name,
                release_id: release.release_id,
            };
            let mut release_packages = Vec::new();
            for asset in release.assets {
                let filename = asset.filename.clone();
                let cached = self
                    .apk_package_store
                    .find_apk_package_by_asset_id(asset.asset_id)
                    .await?;
                let package = if let Some(package) = cached {
                    tracing::debug!(asset = %filename, "apk package already known, using cached value");
                    package
                } else {
                    match self.handle_apk_package(asset).await {
                        Ok(Some(package)) => package,
                        Ok(None) => continue,
                        Err(err) => {
                            if give_up_on_failure::<C>(
                                &self.release_tracker,
                                prelude::ReleaseKind::Apk,
                                &id,
                                &filename,
                                &err,
                                self.give_up_after,
                            )
                            .await?
                            {
                                continue;
                            }
                            failures.push(err);
                            continue 'releases;
                        }
                    }
                };
                if RESERVED_APK_ARCHITECTURES.contains(&package.metadata.architecture.as_str()) {
                    tracing::warn!(
                        repo.owner = %package.asset.repo_owner,
                        repo.name = %package.asset.repo_name,
                        release_id = package.asset.release_id,
                        asset = %package.asset.filename,
                        architecture = %package.metadata.architecture,
                        "apk architecture collides with an APT path, skipping it"
                    );
                    continue;
                }
                release_packages.push(package);
            }
            releases_to_mark.push(id);
            packages_to_insert.extend(release_packages);
        }

        // Mark only releases whose failing assets were all given up on (or none failed),
        // so a release still within the limit is retried next sync.
        if !releases_to_mark.is_empty() {
            self.apk_package_store
                .insert_scanned_apk_packages(&releases_to_mark, &packages_to_insert)
                .await?;
        }

        Ok(failures)
    }

    fn build_apkindex_tar_gz(
        &self,
        packages: &[entity::ApkPackage],
        arch: &str,
    ) -> anyhow::Result<Vec<u8>> {
        let arch_packages: Vec<_> = packages
            .iter()
            .filter(|p| p.metadata.architecture == arch)
            .collect();

        // Every entry, including the last, is terminated by a blank line.
        let index_content: String = arch_packages
            .iter()
            .map(|p| format!("{}\n", p.serialize()))
            .collect();
        let index_bytes = index_content.as_bytes();

        let mut index_tar = apk_tar_entry("APKINDEX", index_bytes)?;
        index_tar.resize(index_tar.len() + 1024, 0); // end-of-archive blocks
        let index_gz = gzip(&index_tar)?;

        // apk reads a signed index as two concatenated gzip streams: a signature
        // tar (no end-of-archive blocks) whose `.SIGN.RSA256.<key>` entry signs
        // the SHA-256 of the raw bytes of the following index gzip stream.
        let signature = self.rsa_signer.sign(&index_gz)?;
        let sign_entry_name = format!(".SIGN.RSA256.{}", self.rsa_signer.key_name());
        let sig_tar = apk_tar_entry(&sign_entry_name, &signature)?;

        let mut output = gzip(&sig_tar)?;
        output.extend_from_slice(&index_gz);
        Ok(output)
    }
}

impl<C, PS, AE, RSA, RT, APKS> prelude::ApkRepositoryWriter
    for ApkRepositoryService<C, PS, AE, RSA, RT, APKS>
where
    C: prelude::Clock,
    PS: prelude::PackageSource,
    AE: prelude::ApkMetadataExtractor,
    RSA: prelude::RsaSigner,
    RT: prelude::ReleaseTracker,
    APKS: prelude::ApkPackageStore,
{
    #[tracing::instrument(skip(self))]
    async fn synchronize(&self) -> anyhow::Result<()> {
        let mut errors = Vec::with_capacity(self.config.repositories.len());
        for repo in self.config.repositories.iter() {
            match self.synchronize_apk_repo(repo.as_str()).await {
                Ok(failures) => {
                    errors.extend(failures.iter().map(|err| format!("{repo}: {err:#}")));
                }
                Err(err) => errors.push(format!("{repo}: {err:#}")),
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "apk synchronization failed: {}",
                errors.join("; ")
            ))
        }
    }
}

impl<C, PS, AE, RSA, RT, APKS> prelude::ApkRepositoryReader
    for ApkRepositoryService<C, PS, AE, RSA, RT, APKS>
where
    C: prelude::Clock,
    PS: prelude::PackageSource,
    AE: prelude::ApkMetadataExtractor,
    RSA: prelude::RsaSigner,
    RT: prelude::ReleaseTracker,
    APKS: prelude::ApkPackageStore,
{
    async fn apk_index(&self, arch: &str) -> anyhow::Result<Vec<u8>> {
        let all_packages = self.apk_package_store.list_all_apk_packages().await?;
        self.build_apkindex_tar_gz(&all_packages, arch)
    }

    async fn apk_package(
        &self,
        arch: &str,
        filename: &str,
    ) -> anyhow::Result<Option<entity::ApkPackage>> {
        let all_packages = self.apk_package_store.list_all_apk_packages().await?;
        // apk-tools always requests `<name>-<version>.apk`, whatever the asset is called.
        Ok(all_packages.into_iter().find(|p| {
            p.metadata.architecture == arch
                && (p.asset.filename == filename
                    || format!("{}-{}.apk", p.metadata.name, p.metadata.version) == filename)
        }))
    }
}

/// Core settings shared by the APT and APK services. Every field except
/// `repositories` fills the APT `Release` header; inapt sets Date,
/// Architectures and Components itself when it builds the release.
#[derive(Debug, serde::Deserialize)]
pub struct Config {
    #[serde(default = "Config::default_origin")]
    pub origin: Cow<'static, str>,
    #[serde(default = "Config::default_label")]
    pub label: Cow<'static, str>,
    #[serde(default = "Config::default_suite")]
    pub suite: Cow<'static, str>,
    #[serde(default = "Config::default_version")]
    pub version: Cow<'static, str>,
    #[serde(default = "Config::default_codename")]
    pub codename: Cow<'static, str>,
    #[serde(default = "Config::default_description")]
    pub description: Cow<'static, str>,
    #[serde(default)]
    pub repositories: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            origin: Self::default_origin(),
            label: Self::default_label(),
            suite: Self::default_suite(),
            version: Self::default_version(),
            codename: Self::default_codename(),
            description: Self::default_description(),
            repositories: Vec::new(),
        }
    }
}

impl Config {
    pub const fn default_origin() -> Cow<'static, str> {
        Cow::Borrowed("GitHub releases")
    }
    pub const fn default_label() -> Cow<'static, str> {
        Cow::Borrowed("Debian")
    }
    pub const fn default_suite() -> Cow<'static, str> {
        Cow::Borrowed("stable")
    }
    pub const fn default_version() -> Cow<'static, str> {
        Cow::Borrowed("0.1.0")
    }
    pub const fn default_codename() -> Cow<'static, str> {
        Cow::Borrowed("cucumber")
    }
    pub const fn default_description() -> Cow<'static, str> {
        Cow::Borrowed("GitHub releases proxy")
    }
}

#[derive(Clone, Debug)]
pub struct AptRepositoryService<C, PS, RS, DE, PGP, RT, PKS> {
    pub config: Arc<Config>,
    pub clock: PhantomData<C>,
    pub package_source: PS,
    pub release_storage: RS,
    pub deb_extractor: DE,
    pub pgp_cipher: PGP,
    pub release_tracker: RT,
    pub package_store: PKS,
    pub give_up_after: std::time::Duration,
    /// The release served to readers. Set only after the release is saved. Rebuilds have a
    /// single writer: startup finishes before the worker starts, and the worker syncs serially.
    pub snapshot: Arc<tokio::sync::RwLock<Option<Arc<entity::ReleaseSnapshot>>>>,
}

impl<C, PS, RS, DE, PGP, RT, PKS> AptRepositoryService<C, PS, RS, DE, PGP, RT, PKS> {
    async fn published(&self) -> Option<Arc<entity::ReleaseSnapshot>> {
        self.snapshot.read().await.clone()
    }
}

impl<C, PS, RS, DE, PGP, RT, PKS> prelude::AptRepositoryReader
    for AptRepositoryService<C, PS, RS, DE, PGP, RT, PKS>
where
    C: Send + Sync + 'static,
    PS: Send + Sync + 'static,
    RS: crate::domain::prelude::ReleaseStore,
    DE: Send + Sync + 'static,
    PGP: crate::domain::prelude::PGPCipher,
    RT: Send + Sync + 'static,
    PKS: Send + Sync + 'static,
{
    async fn snapshot(&self) -> anyhow::Result<Option<Arc<entity::ReleaseSnapshot>>> {
        Ok(self.published().await)
    }

    async fn package(&self, name: &str, filename: &str) -> anyhow::Result<Option<entity::Package>> {
        let Some(snapshot) = self.published().await else {
            return Ok(None);
        };
        Ok(snapshot
            .metadata
            .architectures
            .iter()
            .flat_map(|item| item.packages.iter())
            .find(|item| item.metadata.control.package == name && item.asset.filename == filename)
            .cloned())
    }
}

impl<C, PS, RS, DE, PGP, RT, PKS> AptRepositoryService<C, PS, RS, DE, PGP, RT, PKS>
where
    C: prelude::Clock,
    PS: prelude::PackageSource,
    RS: prelude::ReleaseStore,
    DE: prelude::DebMetadataExtractor,
    PGP: prelude::PGPCipher,
    RT: prelude::ReleaseTracker,
    PKS: prelude::PackageStore,
{
    /// `Err` means only that the download failed, since the store lookup returns no error, so
    /// the caller leaves just that release unscanned.
    #[tracing::instrument(
        skip(self),
        fields(
            repo.owner = asset.repo_owner,
            repo.name = asset.repo_name,
            filename = asset.filename,
        ),
    )]
    async fn handle_package(
        &self,
        asset: entity::DebAsset,
    ) -> anyhow::Result<Option<entity::Package>> {
        // Check if package is already stored
        if let Some(package) = self
            .package_store
            .find_package_by_asset_id(asset.asset_id)
            .await
        {
            tracing::debug!("package already known, using cached value");
            return Ok(Some(package));
        }
        let Some(deb_file) = self
            .package_source
            .fetch_deb(&asset)
            .await
            .with_context(|| format!("unable to download {}", asset.filename))?
        else {
            tracing::warn!(
                repo.owner = %asset.repo_owner,
                repo.name = %asset.repo_name,
                release_id = asset.release_id,
                asset = %asset.filename,
                "asset is gone, skipping it"
            );
            return Ok(None);
        };
        match self.deb_extractor.extract_metadata(deb_file.path()).await {
            Ok(metadata) => Ok(Some(entity::Package { metadata, asset })),
            Err(err) => {
                tracing::warn!(error = ?err, "unable to extract metadata");
                Ok(None)
            }
        }
    }

    /// Rebuilds a stored Release from stored packages and the current config, so served
    /// hashes and names match. A fresh database keeps no Release until the first sync.
    pub async fn rebuild_stored_release(&self) -> anyhow::Result<()> {
        if !self.release_storage.has_release().await? {
            return Ok(());
        }
        self.rebuild_release().await
    }

    async fn rebuild_release(&self) -> anyhow::Result<()> {
        let all_packages = self.package_store.list_all_packages().await?;
        let mut builder = ReleaseMetadataBuilder::new(self.config.clone());
        for package in all_packages {
            builder.insert(package);
        }
        let snapshot = builder.build::<C>(&self.pgp_cipher)?;
        self.release_storage
            .insert_release(snapshot.metadata.clone())
            .await?;
        *self.snapshot.write().await = Some(Arc::new(snapshot));
        Ok(())
    }

    /// `Err` aborts the repository. `Ok` holds one download error per release left unscanned.
    #[tracing::instrument(skip(self))]
    async fn synchronize_repo(&self, repo: &str) -> anyhow::Result<Vec<anyhow::Error>> {
        tracing::info!("streaming releases for incremental sync");
        let releases = self
            .package_source
            .stream_releases_with_assets(repo)
            .await?;

        if releases.is_empty() {
            return Ok(Vec::new());
        }

        // Collect all release identifiers for batch filtering
        let release_identifiers: Vec<prelude::ReleaseIdentifier> = releases
            .iter()
            .map(|r| prelude::ReleaseIdentifier {
                repo_owner: r.repo_owner.clone(),
                repo_name: r.repo_name.clone(),
                release_id: r.release_id,
            })
            .collect();

        // Batch query: find which releases are already scanned
        let scanned_release_ids = self
            .release_tracker
            .filter_scanned_releases(prelude::ReleaseKind::Deb, &release_identifiers)
            .await?;

        // Filter to only unscanned releases
        let unscanned_releases: Vec<_> = releases
            .into_iter()
            .filter(|r| !scanned_release_ids.contains(&r.release_id))
            .collect();

        if unscanned_releases.is_empty() {
            tracing::debug!("all releases already scanned, nothing to do");
            return Ok(Vec::new());
        }

        tracing::info!(
            unscanned_count = unscanned_releases.len(),
            "processing unscanned releases"
        );

        let mut releases_to_mark = Vec::new();
        let mut packages_to_insert = Vec::new();
        let mut failures = Vec::new();
        'releases: for release in unscanned_releases {
            tracing::info!(
                release_id = release.release_id,
                assets = release.assets.len(),
                "processing release"
            );

            let id = prelude::ReleaseIdentifier {
                repo_owner: release.repo_owner,
                repo_name: release.repo_name,
                release_id: release.release_id,
            };
            let mut release_packages = Vec::new();
            for asset in release.assets {
                let filename = asset.filename.clone();
                match self.handle_package(asset).await {
                    Ok(Some(package)) => release_packages.push(package),
                    Ok(None) => {}
                    Err(err) => {
                        if give_up_on_failure::<C>(
                            &self.release_tracker,
                            prelude::ReleaseKind::Deb,
                            &id,
                            &filename,
                            &err,
                            self.give_up_after,
                        )
                        .await?
                        {
                            continue;
                        }
                        failures.push(err);
                        continue 'releases;
                    }
                }
            }
            releases_to_mark.push(id);
            packages_to_insert.extend(release_packages);
        }

        // Mark only releases whose failing assets were all given up on (or none failed),
        // so a release still within the limit is retried next sync.
        if !releases_to_mark.is_empty() {
            self.package_store
                .insert_scanned_packages(&releases_to_mark, &packages_to_insert)
                .await?;
        }

        Ok(failures)
    }
}

impl<C, PS, RS, DE, PGP, RT, PKS> prelude::AptRepositoryWriter
    for AptRepositoryService<C, PS, RS, DE, PGP, RT, PKS>
where
    C: prelude::Clock,
    PS: prelude::PackageSource,
    RS: prelude::ReleaseStore,
    DE: prelude::DebMetadataExtractor,
    PGP: prelude::PGPCipher,
    RT: prelude::ReleaseTracker,
    PKS: prelude::PackageStore,
{
    #[tracing::instrument(skip(self))]
    async fn synchronize(&self) -> anyhow::Result<()> {
        // Sync all repos incrementally
        let mut errors = Vec::with_capacity(self.config.repositories.len());
        let mut aborted = 0;
        for repo in self.config.repositories.iter() {
            // The repository is prefixed only here, not by the failing call.
            match self.synchronize_repo(repo.as_str()).await {
                Ok(failures) => {
                    errors.extend(failures.iter().map(|err| format!("{repo}: {err:#}")));
                }
                Err(err) => {
                    aborted += 1;
                    errors.push(format!("{repo}: {err:#}"));
                }
            }
        }

        // When every repo aborts the published release is still current, unless none is stored:
        // that is a fresh install, so publish the empty one. A failed lookup keeps it too.
        let all_failed = aborted > 0 && aborted == self.config.repositories.len();
        let rebuild = if all_failed {
            match self.release_storage.has_release().await {
                Ok(has) => !has,
                Err(err) => {
                    errors.push(format!("release lookup: {err:#}"));
                    false
                }
            }
        } else {
            true
        };
        if rebuild {
            // A rebuild failure is reported alongside the per-repo errors.
            if let Err(err) = self.rebuild_release().await {
                errors.push(format!("release rebuild: {err:#}"));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "synchronization failed: {}",
                errors.join("; ")
            ))
        }
    }
}

#[derive(Debug)]
struct ReleaseMetadataBuilder {
    config: Arc<Config>,
    architectures: BTreeMap<String, ArchitectureMetadataBuilder>,
}

impl ReleaseMetadataBuilder {
    fn new(config: Arc<Config>) -> Self {
        Self {
            config,
            architectures: Default::default(),
        }
    }

    fn insert(&mut self, package: entity::Package) {
        self.architectures
            .entry(package.metadata.control.architecture.clone())
            .or_default()
            .insert(package);
    }

    fn build<C: prelude::Clock>(
        mut self,
        cipher: &impl prelude::PGPCipher,
    ) -> anyhow::Result<entity::ReleaseSnapshot> {
        // apt rejects a Release without hash entries, so an empty repository lists one empty architecture.
        if self.architectures.is_empty() {
            self.architectures
                .insert("amd64".into(), ArchitectureMetadataBuilder::default());
        }
        let architectures: Vec<entity::ArchitectureMetadata> = self
            .architectures
            .into_iter()
            .map(|(name, values)| values.build(name))
            .collect();

        entity::ReleaseSnapshot::new(
            entity::ReleaseMetadata {
                origin: self.config.origin.clone(),
                label: self.config.label.clone(),
                suite: self.config.suite.clone(),
                version: self.config.version.clone(),
                codename: self.config.codename.clone(),
                date: C::now(),
                architectures,
                components: vec!["main".into()],
                description: self.config.description.clone(),
                translation: Default::default(),
            },
            cipher,
        )
    }
}

#[derive(Debug, Default)]
struct ArchitectureMetadataBuilder {
    packages: BTreeMap<String, BTreeMap<String, entity::Package>>,
}

impl ArchitectureMetadataBuilder {
    fn insert(&mut self, package: entity::Package) {
        let packages = self
            .packages
            .entry(package.metadata.control.package.clone())
            .or_default();
        packages.insert(package.metadata.control.version.clone(), package);
    }

    fn build(self, name: String) -> entity::ArchitectureMetadata {
        let packages = self
            .packages
            .into_values()
            .flat_map(|versions| versions.into_values())
            .collect();
        entity::ArchitectureMetadata {
            name,
            packages,
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::entity::{DebAsset, FileMetadata, Package, PackageControl, PackageMetadata};
    use crate::domain::prelude::{
        AptRepositoryWriter, MockDebMetadataExtractor, MockPGPCipher, MockPackageSource,
        MockPackageStore, MockReleaseStore, MockReleaseTracker,
    };
    use sha2::Digest as _;
    use std::collections::HashMap;
    use std::sync::Arc;

    #[test]
    fn should_default_to_stable_when_suite_is_omitted() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.suite, "stable");
        let config: Config = toml::from_str("suite = \"Stable\"").unwrap();
        assert_eq!(config.suite, "Stable");
    }

    const GIVE_UP_AFTER: std::time::Duration = std::time::Duration::from_secs(60 * 60 * 24 * 7);

    struct UniqueClock;

    impl super::prelude::Clock for UniqueClock {
        fn now() -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp(949453322, 0).unwrap()
        }
    }

    #[test]
    fn should_list_default_architecture_when_release_has_no_packages() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });
        let release = ReleaseMetadataBuilder::new(config)
            .build::<UniqueClock>(&MockPGPCipher::signing())
            .unwrap()
            .metadata;
        assert_eq!(release.architectures.len(), 1);
        let arch = &release.architectures[0];
        assert_eq!(arch.name, "amd64");
        assert!(arch.packages.is_empty());
        assert_eq!(arch.plain_size, 0);
        assert_eq!(
            arch.plain_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let serialized = release.serialize().to_string();
        assert!(serialized.contains(" main/binary-amd64/Packages\n"));
        assert!(serialized.contains(" main/i18n/Translation-en\n"));
    }

    #[test]
    fn should_build_realease_metadata() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });
        let mut builder = ReleaseMetadataBuilder::new(config);
        builder.insert(entity::Package {
            metadata: PackageMetadata {
                control: PackageControl {
                    package: "libcaca".into(),
                    version: "1.1.1".into(),
                    section: Some("section".into()),
                    priority: "priority".into(),
                    architecture: "amd64".into(),
                    maintainer: "notme".into(),
                    description: vec!["description".into()],
                    others: Default::default(),
                },
                file: FileMetadata {
                    size: 512,
                    sha256: "shasha".into(),
                },
            },
            asset: DebAsset {
                repo_owner: "owner".into(),
                repo_name: "name".into(),
                release_id: 1234,
                asset_id: 1234,
                filename: "foo.deb".into(),
                url: "http://example.com/foo.deb".into(),
                size: 123456,
                sha256: Some("sha256".into()),
            },
        });
        let release_metadata = builder
            .build::<UniqueClock>(&MockPGPCipher::signing())
            .unwrap()
            .metadata;
        assert!(!release_metadata.architectures.is_empty());
        similar_asserts::assert_eq!(
            release_metadata.serialize().to_string(),
            r#"Origin: TestOrigin
Label: TestLabel
Suite: test
Version: 0.1.0
Codename: testcode
Components: main
Date: Wed, 2 Feb 2000 01:02:02 +0000
Acquire-By-Hash: yes
Description: Test repo
MD5Sum:
 24494e2b696b17a2eb93c60ba0c748f5 194 main/binary-amd64/Packages
 91d18c5b19270aa56499f4acc31cd4b9 163 main/binary-amd64/Packages.gz
 4560b9c7df212c1581d534d4a0155574 95 main/i18n/Translation-en
 03ba6610c12e09a7f056d6f226897523 96 main/i18n/Translation-en.gz
SHA256:
 8540b64a3eb6bc9b0484d834ff12807404e36bb772ac4e2a670ac9cbbea25835 194 main/binary-amd64/Packages
 50d369648988d47ab31354996318e48efb94480e7691c330bd2eae22da8b2a11 163 main/binary-amd64/Packages.gz
 019bd63f026628d1fcea9640c827b81b62cf4b8663221786ff1115dde1c30067 95 main/i18n/Translation-en
 2b3d9c8e6b3c453c2cf5a460a6ba325bcf41c8c8917c5026dd84221e57c68aac 96 main/i18n/Translation-en.gz
"#
        );
    }

    /// A Debian `Release` file must be a single deb822 stanza: a blank line
    /// terminates the stanza, so any blank line before or between `MD5Sum:` /
    /// `SHA256:` hides the checksums from apt ("No Hash entry ... provides only
    /// weak security information").
    #[test]
    fn release_metadata_is_a_single_deb822_stanza() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });
        let mut builder = ReleaseMetadataBuilder::new(config);
        for arch in ["amd64", "arm64"] {
            builder.insert(entity::Package {
                metadata: PackageMetadata {
                    control: PackageControl {
                        package: "libcaca".into(),
                        version: "1.1.1".into(),
                        section: Some("section".into()),
                        priority: "priority".into(),
                        architecture: arch.into(),
                        maintainer: "notme".into(),
                        description: vec!["description".into()],
                        others: Default::default(),
                    },
                    file: FileMetadata {
                        size: 512,
                        sha256: "shasha".into(),
                    },
                },
                asset: DebAsset {
                    repo_owner: "owner".into(),
                    repo_name: "name".into(),
                    release_id: 1234,
                    asset_id: 1234,
                    filename: format!("foo_{arch}.deb"),
                    url: "http://example.com/foo.deb".into(),
                    size: 123456,
                    sha256: Some("sha256".into()),
                },
            });
        }
        let release_metadata = builder
            .build::<UniqueClock>(&MockPGPCipher::signing())
            .unwrap()
            .metadata;
        let serialized = release_metadata.serialize().to_string();

        // Criterion 1: no blank line anywhere in the body -> exactly one stanza.
        assert!(
            !serialized.contains("\n\n"),
            "Release must be a single deb822 stanza with no blank lines, got:\n{serialized}"
        );
        assert_eq!(
            serialized.split("\n\n").count(),
            1,
            "Release split on blank line yields more than one stanza"
        );
        assert!(
            serialized.ends_with('\n') && !serialized.ends_with("\n\n"),
            "Release body must end with exactly one trailing newline"
        );

        // Criterion 2: a deb822/tag parse of the single stanza finds the SHA256
        // field populated with an entry for every metadata file.
        let sha256_entries = parse_deb822_field_entries(&serialized, "SHA256");
        let mut expected: Vec<String> = Vec::new();
        for arch in ["amd64", "arm64"] {
            expected.push(format!("main/binary-{arch}/Packages"));
            expected.push(format!("main/binary-{arch}/Packages.gz"));
        }
        expected.push("main/i18n/Translation-en".to_string());
        expected.push("main/i18n/Translation-en.gz".to_string());
        for path in &expected {
            assert!(
                sha256_entries
                    .iter()
                    .any(|entry| entry.ends_with(path.as_str())),
                "SHA256 stanza is missing an entry for {path}; parsed entries: {sha256_entries:?}"
            );
        }
    }

    #[test]
    fn release_lists_architectures_in_sorted_order() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });
        let mut builder = ReleaseMetadataBuilder::new(config);
        for arch in ["riscv64", "i386", "arm64", "ppc64el", "amd64", "armhf"] {
            builder.insert(entity::Package {
                metadata: PackageMetadata {
                    control: PackageControl {
                        package: "libcaca".into(),
                        version: "1.1.1".into(),
                        section: Some("section".into()),
                        priority: "priority".into(),
                        architecture: arch.into(),
                        maintainer: "notme".into(),
                        description: vec!["description".into()],
                        others: Default::default(),
                    },
                    file: FileMetadata {
                        size: 512,
                        sha256: "shasha".into(),
                    },
                },
                asset: DebAsset {
                    repo_owner: "owner".into(),
                    repo_name: "name".into(),
                    release_id: 1234,
                    asset_id: 1234,
                    filename: format!("foo_{arch}.deb"),
                    url: "http://example.com/foo.deb".into(),
                    size: 123456,
                    sha256: Some("sha256".into()),
                },
            });
        }
        let release_metadata = builder
            .build::<UniqueClock>(&MockPGPCipher::signing())
            .unwrap()
            .metadata;

        let sorted = ["amd64", "arm64", "armhf", "i386", "ppc64el", "riscv64"];
        let names: Vec<&str> = release_metadata
            .architectures
            .iter()
            .map(|arch| arch.name.as_str())
            .collect();
        assert_eq!(names, sorted);

        let serialized = release_metadata.serialize().to_string();
        let listed: Vec<String> = parse_deb822_field_entries(&serialized, "SHA256")
            .iter()
            .filter_map(|entry| entry.rsplit(' ').next())
            .filter(|path| path.ends_with("/Packages"))
            .map(str::to_string)
            .collect();
        let expected: Vec<String> = sorted
            .iter()
            .map(|arch| format!("main/binary-{arch}/Packages"))
            .collect();
        assert_eq!(listed, expected);
    }

    /// With no architectures the checksum sections are omitted entirely; the
    /// output must still be a single stanza of header fields ending in exactly
    /// one trailing newline (no dangling blank line).
    #[test]
    fn release_metadata_without_architectures_is_a_single_stanza() {
        let value = entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::DateTime::from_timestamp(1286705410, 0).unwrap(),
            architectures: Vec::default(),
            components: vec!["main".into()],
            description: "Test repo".into(),
            translation: Default::default(),
        };
        let serialized = value.serialize().to_string();

        assert!(
            !serialized.contains("\n\n"),
            "empty-architectures Release must have no blank line, got:\n{serialized}"
        );
        assert!(
            !serialized.contains("MD5Sum:") && !serialized.contains("SHA256:"),
            "empty-architectures Release must omit the checksum sections"
        );
        assert!(
            serialized.ends_with("Description: Test repo\n"),
            "empty-architectures Release must end with the last header field and one newline"
        );
    }

    /// Minimal deb822 parser: returns the indented continuation lines (the
    /// checksum entries) that follow a `field:` line within the first stanza.
    /// Stops at a blank line (stanza boundary) or the next unindented field.
    fn parse_deb822_field_entries(stanza: &str, field: &str) -> Vec<String> {
        let mut entries = Vec::new();
        let mut in_field = false;
        for line in stanza.lines() {
            if line.is_empty() {
                break;
            }
            if let Some(rest) = line.strip_prefix(' ') {
                if in_field {
                    entries.push(rest.trim().to_string());
                }
            } else {
                in_field = line == format!("{field}:") || line.starts_with(&format!("{field}: "));
            }
        }
        entries
    }

    #[tokio::test]
    async fn should_do_synchronize_successfully() {
        use crate::domain::entity::ReleaseWithAssets;

        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/testrepo".to_string()],
        });

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_releases_with_assets()
            .returning(|_repo| {
                Box::pin(async {
                    Ok(vec![ReleaseWithAssets {
                        release_id: 1,
                        repo_owner: "owner".to_string(),
                        repo_name: "testrepo".to_string(),
                        assets: vec![
                            DebAsset {
                                repo_owner: "owner".to_string(),
                                repo_name: "testrepo".to_string(),
                                release_id: 1,
                                asset_id: 1,
                                filename: "pkg_1.0.0_amd64.deb".to_string(),
                                url: "http://example.com/pkg_1.0.0_amd64.deb".to_string(),
                                size: 1234,
                                sha256: Some("deadbeef".to_string()),
                            },
                            DebAsset {
                                repo_owner: "owner".to_string(),
                                repo_name: "testrepo".to_string(),
                                release_id: 1,
                                asset_id: 2,
                                filename: "pkg_1.0.0_arm64.deb".to_string(),
                                url: "http://example.com/pkg_1.0.0_arm64.deb".to_string(),
                                size: 1234,
                                sha256: Some("deadbit".to_string()),
                            },
                        ],
                    }])
                })
            });
        mock_package_source
            .expect_fetch_deb()
            .returning(|_asset| Box::pin(async { Ok(Some(temp_file::empty())) }));

        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_insert_release()
            .returning(|_entry| Box::pin(async { Ok(()) }));

        let mut mock_release_tracker = MockReleaseTracker::new();
        // No releases are scanned yet
        mock_release_tracker
            .expect_filter_scanned_releases()
            .returning(|_, _| Box::pin(async { Ok(std::collections::HashSet::new()) }));

        let mut mock_package_store = MockPackageStore::new();
        // Asset 2 is already cached
        mock_package_store
            .expect_find_package_by_asset_id()
            .withf(|id| *id == 2)
            .returning(|_| {
                Box::pin(async {
                    Some(Package {
                        metadata: PackageMetadata {
                            control: PackageControl {
                                package: "pkg".to_string(),
                                version: "1.0.0".to_string(),
                                section: Some("main".to_string()),
                                priority: "optional".to_string(),
                                architecture: "arm64".to_string(),
                                maintainer: "Tester <test@example.com>".to_string(),
                                description: vec!["A test package".to_string()],
                                others: HashMap::new(),
                            },
                            file: FileMetadata {
                                size: 1234,
                                sha256: "deadbit".to_string(),
                            },
                        },
                        asset: DebAsset {
                            repo_owner: "owner".to_string(),
                            repo_name: "testrepo".to_string(),
                            release_id: 1,
                            asset_id: 2,
                            filename: "pkg_1.0.0_arm64.deb".to_string(),
                            url: "http://example.com/pkg_1.0.0_arm64.deb".to_string(),
                            size: 1234,
                            sha256: Some("deadbit".to_string()),
                        },
                    })
                })
            });
        // Asset 1 is not cached
        mock_package_store
            .expect_find_package_by_asset_id()
            .withf(|id| *id == 1)
            .returning(|_| Box::pin(async { None }));
        mock_package_store
            .expect_insert_scanned_packages()
            .returning(|_, _| Box::pin(async { Ok(()) }));
        mock_package_store
            .expect_list_all_packages()
            .returning(|| Box::pin(async { Ok(vec![]) }));

        let mut mock_deb_extractor = MockDebMetadataExtractor::new();
        mock_deb_extractor
            .expect_extract_metadata()
            .returning(|_path| {
                Box::pin(async {
                    Ok(PackageMetadata {
                        control: PackageControl {
                            package: "pkg".to_string(),
                            version: "1.0.0".to_string(),
                            section: Some("main".to_string()),
                            priority: "optional".to_string(),
                            architecture: "amd64".to_string(),
                            maintainer: "Tester <test@example.com>".to_string(),
                            description: vec!["A test package".to_string()],
                            others: HashMap::new(),
                        },
                        file: FileMetadata {
                            size: 1234,
                            sha256: "deadbeef".to_string(),
                        },
                    })
                })
            });

        let mut service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: mock_deb_extractor,
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: mock_release_tracker,
            package_store: mock_package_store,
            snapshot: Default::default(),
        };
        let result = AptRepositoryWriter::synchronize(&service).await;
        assert!(result.is_ok());
        service.deb_extractor.checkpoint();
        service.package_source.checkpoint();
        service.release_storage.checkpoint();
    }

    fn single_failing_repository_service(
        release_storage: MockReleaseStore,
    ) -> AptRepositoryService<
        UniqueClock,
        MockPackageSource,
        MockReleaseStore,
        MockDebMetadataExtractor,
        MockPGPCipher,
        MockReleaseTracker,
        MockPackageStore,
    > {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/testrepo".to_string()],
        });

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_releases_with_assets()
            .returning(|_repo| Box::pin(async { Err(anyhow::anyhow!("fail")) }));

        let mut mock_package_store = MockPackageStore::new();
        mock_package_store
            .expect_list_all_packages()
            .returning(|| Box::pin(async { Ok(vec![]) }));

        AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            package_source: mock_package_source,
            release_storage,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: MockReleaseTracker::new(),
            package_store: mock_package_store,
            snapshot: Default::default(),
        }
    }

    #[tokio::test]
    async fn should_publish_empty_release_when_every_repository_fails_on_fresh_install() {
        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_has_release()
            .times(1)
            .returning(|| Box::pin(async { Ok(false) }));
        mock_release_store
            .expect_insert_release()
            .withf(|release| {
                release.architectures.len() == 1
                    && release.architectures[0].name == "amd64"
                    && release.architectures[0].packages.is_empty()
            })
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = single_failing_repository_service(mock_release_store);
        let result = AptRepositoryWriter::synchronize(&service).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn should_keep_previous_release_when_every_repository_fails() {
        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_has_release()
            .times(1)
            .returning(|| Box::pin(async { Ok(true) }));
        mock_release_store.expect_insert_release().times(0);

        let service = single_failing_repository_service(mock_release_store);
        let result = AptRepositoryWriter::synchronize(&service).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn should_report_lookup_error_and_keep_release_when_every_repository_fails() {
        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_has_release()
            .returning(|| Box::pin(async { Err(anyhow::anyhow!("db gone")) }));
        mock_release_store.expect_insert_release().times(0);

        let service = single_failing_repository_service(mock_release_store);
        let err = AptRepositoryWriter::synchronize(&service)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("release lookup: db gone"), "{err}");
        assert!(err.contains("owner/testrepo: fail"), "{err}");
    }

    #[tokio::test]
    async fn should_fail_startup_rebuild_when_release_lookup_fails() {
        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_has_release()
            .returning(|| Box::pin(async { Err(anyhow::anyhow!("db gone")) }));
        mock_release_store.expect_insert_release().times(0);

        let service = single_failing_repository_service(mock_release_store);
        let err = service.rebuild_stored_release().await.unwrap_err();
        assert!(format!("{err:#}").contains("db gone"));
    }

    #[tokio::test]
    async fn should_publish_release_when_one_repository_fails() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/good".to_string(), "owner/bad".to_string()],
        });

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_releases_with_assets()
            .returning(|repo| {
                let result = if repo == "owner/bad" {
                    Err(anyhow::anyhow!("rate limited"))
                } else {
                    Ok(vec![])
                };
                Box::pin(async move { result })
            });

        let mut mock_package_store = MockPackageStore::new();
        mock_package_store.expect_list_all_packages().returning(|| {
            Box::pin(async {
                Ok(vec![Package {
                    metadata: PackageMetadata {
                        control: PackageControl {
                            package: "good-pkg".to_string(),
                            version: "1.0.0".to_string(),
                            section: Some("main".to_string()),
                            priority: "optional".to_string(),
                            architecture: "amd64".to_string(),
                            maintainer: "Tester <test@example.com>".to_string(),
                            description: vec!["A good package".to_string()],
                            others: HashMap::new(),
                        },
                        file: FileMetadata {
                            size: 1234,
                            sha256: "goodsha".to_string(),
                        },
                    },
                    asset: DebAsset {
                        repo_owner: "owner".to_string(),
                        repo_name: "good".to_string(),
                        release_id: 1,
                        asset_id: 100,
                        filename: "good-pkg_1.0.0_amd64.deb".to_string(),
                        url: "http://example.com/good-pkg_1.0.0_amd64.deb".to_string(),
                        size: 1234,
                        sha256: None,
                    },
                }])
            })
        });

        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_insert_release()
            .withf(|release| {
                release.architectures.iter().any(|arch| {
                    arch.packages
                        .iter()
                        .any(|p| p.metadata.control.package == "good-pkg")
                })
            })
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: MockReleaseTracker::new(),
            package_store: mock_package_store,
            snapshot: Default::default(),
        };
        let result = AptRepositoryWriter::synchronize(&service).await;
        assert_eq!(
            result.unwrap_err().to_string(),
            "synchronization failed: owner/bad: rate limited"
        );
    }

    #[tokio::test]
    async fn should_report_repository_and_rebuild_failures_together() {
        let config = Arc::new(
            toml::from_str::<Config>(r#"repositories = ["owner/good", "owner/bad"]"#).unwrap(),
        );
        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_releases_with_assets()
            .returning(|repo| {
                let result = if repo == "owner/bad" {
                    Err(anyhow::anyhow!("rate limited"))
                } else {
                    Ok(vec![])
                };
                Box::pin(async move { result })
            });
        let mut mock_package_store = MockPackageStore::new();
        mock_package_store
            .expect_list_all_packages()
            .returning(|| Box::pin(async { Err(anyhow::anyhow!("db down")) }));

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            package_source: mock_package_source,
            release_storage: MockReleaseStore::new(),
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: MockReleaseTracker::new(),
            package_store: mock_package_store,
            snapshot: Default::default(),
        };
        let err = AptRepositoryWriter::synchronize(&service)
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "synchronization failed: owner/bad: rate limited; release rebuild: db down"
        );
    }

    #[tokio::test]
    async fn should_store_other_releases_and_retry_when_one_release_download_fails() {
        use crate::domain::entity::ReleaseWithAssets;
        use crate::domain::prelude::AptRepositoryReader;
        use std::collections::HashSet;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        let config =
            Arc::new(toml::from_str::<Config>(r#"repositories = ["owner/repo"]"#).unwrap());
        let scanned = Arc::new(Mutex::new(HashSet::<u64>::new()));
        let stored = Arc::new(Mutex::new(Vec::<Package>::new()));
        let fail_once = Arc::new(AtomicBool::new(true));

        let deb_asset = |release_id: u64, asset_id: u64, version: &str| DebAsset {
            repo_owner: "owner".to_string(),
            repo_name: "repo".to_string(),
            release_id,
            asset_id,
            filename: format!("pkg_{version}_amd64.deb"),
            url: format!("http://example.com/pkg_{version}_amd64.deb"),
            size: 1,
            sha256: None,
        };
        let releases = vec![
            ReleaseWithAssets {
                release_id: 1,
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                assets: vec![deb_asset(1, 100, "1.0.0")],
            },
            ReleaseWithAssets {
                release_id: 2,
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                assets: vec![deb_asset(2, 200, "2.0.0")],
            },
        ];

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_releases_with_assets()
            .returning(move |_repo| {
                let releases = releases.clone();
                Box::pin(async move { Ok(releases) })
            });
        mock_package_source
            .expect_fetch_deb()
            .returning(move |asset| {
                let result = if asset.asset_id == 100 && fail_once.swap(false, Ordering::SeqCst) {
                    Err(anyhow::anyhow!("downloaded 3 bytes, expected 1"))
                } else {
                    Ok(Some(temp_file::with_contents(asset.filename.as_bytes())))
                };
                Box::pin(async move { result })
            });

        let mut mock_release_tracker = MockReleaseTracker::new();
        let tracker_scanned = scanned.clone();
        mock_release_tracker
            .expect_filter_scanned_releases()
            .returning(move |_, _| {
                let scanned = tracker_scanned.lock().unwrap().clone();
                Box::pin(async move { Ok(scanned) })
            });

        mock_release_tracker
            .expect_record_failure()
            .withf(|kind, release, now| {
                *kind == prelude::ReleaseKind::Deb
                    && release.release_id == 1
                    && *now == <UniqueClock as prelude::Clock>::now()
            })
            .returning(|_, _, now| Box::pin(async move { Ok(now) }));

        let mut mock_package_store = MockPackageStore::new();
        mock_package_store
            .expect_find_package_by_asset_id()
            .returning(|_| Box::pin(async { None }));
        let insert_scanned = scanned.clone();
        let insert_stored = stored.clone();
        mock_package_store
            .expect_insert_scanned_packages()
            .returning(move |releases, packages| {
                insert_scanned
                    .lock()
                    .unwrap()
                    .extend(releases.iter().map(|r| r.release_id));
                insert_stored.lock().unwrap().extend(packages.to_vec());
                Box::pin(async { Ok(()) })
            });
        let list_stored = stored.clone();
        mock_package_store
            .expect_list_all_packages()
            .returning(move || {
                let packages = list_stored.lock().unwrap().clone();
                Box::pin(async move { Ok(packages) })
            });

        let mut mock_deb_extractor = MockDebMetadataExtractor::new();
        mock_deb_extractor
            .expect_extract_metadata()
            .returning(|path| {
                let filename = std::fs::read_to_string(path).unwrap();
                let version = filename.split('_').nth(1).unwrap().to_string();
                Box::pin(async move {
                    Ok(PackageMetadata {
                        control: PackageControl {
                            package: "pkg".to_string(),
                            version,
                            section: None,
                            priority: "optional".to_string(),
                            architecture: "amd64".to_string(),
                            maintainer: "Tester <test@example.com>".to_string(),
                            description: vec!["A test package".to_string()],
                            others: HashMap::new(),
                        },
                        file: FileMetadata {
                            size: 1,
                            sha256: "sha".to_string(),
                        },
                    })
                })
            });

        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_has_release()
            .returning(|| Box::pin(async { Ok(true) }));
        mock_release_store
            .expect_insert_release()
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: mock_deb_extractor,
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: mock_release_tracker,
            package_store: mock_package_store,
            snapshot: Default::default(),
        };

        let err = AptRepositoryWriter::synchronize(&service)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "synchronization failed: owner/repo: unable to download pkg_1.0.0_amd64.deb: downloaded 3 bytes, expected 1"
        );
        assert_eq!(*scanned.lock().unwrap(), HashSet::from([2]));
        assert!(
            service
                .package("pkg", "pkg_2.0.0_amd64.deb")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            service
                .package("pkg", "pkg_1.0.0_amd64.deb")
                .await
                .unwrap()
                .is_none()
        );

        AptRepositoryWriter::synchronize(&service).await.unwrap();
        assert_eq!(*scanned.lock().unwrap(), HashSet::from([1, 2]));
        for filename in ["pkg_1.0.0_amd64.deb", "pkg_2.0.0_amd64.deb"] {
            assert!(service.package("pkg", filename).await.unwrap().is_some());
        }
    }

    #[tokio::test]
    async fn should_give_up_on_release_only_once_failing_for_the_limit() {
        use crate::domain::entity::ReleaseWithAssets;
        use std::collections::HashSet;
        use std::sync::Mutex;

        let now = <UniqueClock as prelude::Clock>::now();
        let limit = chrono::Duration::from_std(GIVE_UP_AFTER).unwrap();
        let below = now - limit + chrono::Duration::seconds(1);
        let at_limit = now - limit;

        for (first_failed_at, gives_up) in [(below, false), (at_limit, true)] {
            let logs = crate::tracing::testing::capture_logs();
            let scanned = Arc::new(Mutex::new(HashSet::<u64>::new()));
            let deb_asset = |release_id: u64, asset_id: u64, name: &str| DebAsset {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id,
                asset_id,
                filename: format!("{name}_1.0.0_amd64.deb"),
                url: "http://example.com/pkg.deb".to_string(),
                size: 1,
                sha256: None,
            };
            let releases = vec![
                ReleaseWithAssets {
                    release_id: 1,
                    repo_owner: "owner".to_string(),
                    repo_name: "repo".to_string(),
                    assets: vec![deb_asset(1, 100, "pkg")],
                },
                ReleaseWithAssets {
                    release_id: 2,
                    repo_owner: "owner".to_string(),
                    repo_name: "repo".to_string(),
                    assets: vec![deb_asset(2, 200, "other")],
                },
            ];

            let mut source = MockPackageSource::new();
            source
                .expect_stream_releases_with_assets()
                .returning(move |_| {
                    let releases = releases.clone();
                    Box::pin(async move { Ok(releases) })
                });
            source.expect_fetch_deb().returning(|asset| {
                let result = if asset.asset_id == 100 {
                    Err(anyhow::anyhow!("downloaded 3 bytes, expected 1"))
                } else {
                    Ok(Some(temp_file::with_contents(asset.filename.as_bytes())))
                };
                Box::pin(async move { result })
            });

            let mut tracker = MockReleaseTracker::new();
            tracker
                .expect_filter_scanned_releases()
                .returning(|_, _| Box::pin(async { Ok(HashSet::new()) }));
            tracker
                .expect_record_failure()
                .withf(move |kind, release, at| {
                    *kind == prelude::ReleaseKind::Deb && release.release_id == 1 && *at == now
                })
                .returning(move |_, _, _| Box::pin(async move { Ok(first_failed_at) }));

            let mut store = MockPackageStore::new();
            store
                .expect_find_package_by_asset_id()
                .returning(|_| Box::pin(async { None }));
            let insert_scanned = scanned.clone();
            store
                .expect_insert_scanned_packages()
                .returning(move |releases, _| {
                    insert_scanned
                        .lock()
                        .unwrap()
                        .extend(releases.iter().map(|r| r.release_id));
                    Box::pin(async { Ok(()) })
                });
            store
                .expect_list_all_packages()
                .returning(|| Box::pin(async { Ok(vec![]) }));

            let mut extractor = MockDebMetadataExtractor::new();
            extractor.expect_extract_metadata().returning(|_| {
                let metadata = test_package("other", "1.0.0", "amd64", "d").metadata;
                Box::pin(async move { Ok(metadata) })
            });

            let mut release_store = MockReleaseStore::new();
            release_store
                .expect_has_release()
                .returning(|| Box::pin(async { Ok(true) }));
            release_store
                .expect_insert_release()
                .returning(|_| Box::pin(async { Ok(()) }));

            let service = AptRepositoryService {
                config: Arc::new(
                    toml::from_str::<Config>(r#"repositories = ["owner/repo"]"#).unwrap(),
                ),
                clock: PhantomData::<UniqueClock>,
                give_up_after: GIVE_UP_AFTER,
                package_source: source,
                release_storage: release_store,
                deb_extractor: extractor,
                pgp_cipher: MockPGPCipher::signing(),
                release_tracker: tracker,
                package_store: store,
                snapshot: Default::default(),
            };

            let result = AptRepositoryWriter::synchronize(&service).await;

            let text = logs.text();
            let errors: Vec<_> = text.lines().filter(|l| l.contains(" ERROR ")).collect();
            if gives_up {
                result.unwrap();
                assert_eq!(*scanned.lock().unwrap(), HashSet::from([1, 2]));
                assert_eq!(errors.len(), 1, "{text}");
                assert!(
                    errors[0].ends_with(
                        "giving up on asset, publishing release without it repo.owner=owner repo.name=repo release_id=1 asset=pkg_1.0.0_amd64.deb failing_for_secs=604800 error=unable to download pkg_1.0.0_amd64.deb: downloaded 3 bytes, expected 1"
                    ),
                    "{text}"
                );
            } else {
                result.unwrap_err();
                assert_eq!(*scanned.lock().unwrap(), HashSet::from([2]));
                assert!(errors.is_empty(), "{text}");
                assert!(
                    text.contains("unable to download asset, leaving release unscanned"),
                    "{text}"
                );
            }
        }
    }

    #[tokio::test]
    async fn should_fail_sync_when_release_save_fails() {
        let config =
            Arc::new(toml::from_str::<Config>(r#"repositories = ["owner/good"]"#).unwrap());
        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_releases_with_assets()
            .returning(|_| Box::pin(async { Ok(vec![]) }));
        let mut mock_package_store = MockPackageStore::new();
        mock_package_store
            .expect_list_all_packages()
            .returning(|| Box::pin(async { Ok(vec![]) }));
        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_insert_release()
            .times(1)
            .returning(|_| Box::pin(async { Err(anyhow::anyhow!("disk full")) }));

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: MockReleaseTracker::new(),
            package_store: mock_package_store,
            snapshot: Default::default(),
        };
        let err = AptRepositoryWriter::synchronize(&service)
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(err, "synchronization failed: release rebuild: disk full");
    }

    // Incremental synchronization tests

    #[tokio::test]
    async fn should_skip_already_scanned_releases() {
        use crate::domain::entity::ReleaseWithAssets;

        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/repo".to_string()],
        });

        let mut mock_package_source = MockPackageSource::new();
        // Return two releases: one already scanned (id=1), one new (id=2)
        mock_package_source
            .expect_stream_releases_with_assets()
            .returning(|_repo| {
                Box::pin(async {
                    Ok(vec![
                        ReleaseWithAssets {
                            release_id: 1,
                            repo_owner: "owner".to_string(),
                            repo_name: "repo".to_string(),
                            assets: vec![DebAsset {
                                repo_owner: "owner".to_string(),
                                repo_name: "repo".to_string(),
                                release_id: 1,
                                asset_id: 100,
                                filename: "pkg_1.0.0_amd64.deb".to_string(),
                                url: "http://example.com/pkg_1.0.0_amd64.deb".to_string(),
                                size: 1234,
                                sha256: None,
                            }],
                        },
                        ReleaseWithAssets {
                            release_id: 2,
                            repo_owner: "owner".to_string(),
                            repo_name: "repo".to_string(),
                            assets: vec![DebAsset {
                                repo_owner: "owner".to_string(),
                                repo_name: "repo".to_string(),
                                release_id: 2,
                                asset_id: 200,
                                filename: "pkg_2.0.0_amd64.deb".to_string(),
                                url: "http://example.com/pkg_2.0.0_amd64.deb".to_string(),
                                size: 1234,
                                sha256: None,
                            }],
                        },
                    ])
                })
            });
        // fetch_deb should only be called once (for release 2)
        mock_package_source
            .expect_fetch_deb()
            .times(1)
            .returning(|_asset| Box::pin(async { Ok(Some(temp_file::empty())) }));

        let mut mock_release_tracker = MockReleaseTracker::new();
        // Release 1 is already scanned, release 2 is not
        mock_release_tracker
            .expect_filter_scanned_releases()
            .returning(|_, _| {
                // Return release 1 as already scanned
                let mut scanned = std::collections::HashSet::new();
                scanned.insert(1u64);
                Box::pin(async move { Ok(scanned) })
            });

        let mut mock_package_store = MockPackageStore::new();
        // find_package_by_asset_id should be called for the new package (release 2, asset 200)
        mock_package_store
            .expect_find_package_by_asset_id()
            .withf(|id| *id == 200)
            .times(1)
            .returning(|_| Box::pin(async { None }));
        // only release 2 is marked, and only its new package is inserted
        mock_package_store
            .expect_insert_scanned_packages()
            .withf(|releases, packages| {
                releases.len() == 1 && releases[0].release_id == 2 && packages.len() == 1
            })
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));
        mock_package_store
            .expect_list_all_packages()
            .returning(|| Box::pin(async { Ok(vec![]) }));

        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_insert_release()
            .returning(|_| Box::pin(async { Ok(()) }));

        let mut mock_deb_extractor = MockDebMetadataExtractor::new();
        mock_deb_extractor
            .expect_extract_metadata()
            .returning(|_path| {
                Box::pin(async {
                    Ok(PackageMetadata {
                        control: PackageControl {
                            package: "pkg".to_string(),
                            version: "2.0.0".to_string(),
                            section: Some("main".to_string()),
                            priority: "optional".to_string(),
                            architecture: "amd64".to_string(),
                            maintainer: "Tester <test@example.com>".to_string(),
                            description: vec!["A test package".to_string()],
                            others: HashMap::new(),
                        },
                        file: FileMetadata {
                            size: 1234,
                            sha256: "deadbeef".to_string(),
                        },
                    })
                })
            });

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: mock_deb_extractor,
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: mock_release_tracker,
            package_store: mock_package_store,
            snapshot: Default::default(),
        };

        let result = AptRepositoryWriter::synchronize(&service).await;
        assert!(result.is_ok());
        // The assertions are in the mock expectations (times(1))
    }

    #[tokio::test]
    async fn should_rebuild_metadata_from_stored_packages() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/repo".to_string()],
        });

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_releases_with_assets()
            .returning(|_repo| Box::pin(async { Ok(vec![]) }));

        let mock_release_tracker = MockReleaseTracker::new();
        // No expectations needed - no releases to process

        let mut mock_package_store = MockPackageStore::new();
        // Return some existing packages
        mock_package_store.expect_list_all_packages().returning(|| {
            Box::pin(async {
                Ok(vec![Package {
                    metadata: PackageMetadata {
                        control: PackageControl {
                            package: "existing-pkg".to_string(),
                            version: "1.0.0".to_string(),
                            section: Some("main".to_string()),
                            priority: "optional".to_string(),
                            architecture: "amd64".to_string(),
                            maintainer: "Tester <test@example.com>".to_string(),
                            description: vec!["An existing package".to_string()],
                            others: HashMap::new(),
                        },
                        file: FileMetadata {
                            size: 1234,
                            sha256: "existingsha".to_string(),
                        },
                    },
                    asset: DebAsset {
                        repo_owner: "owner".to_string(),
                        repo_name: "repo".to_string(),
                        release_id: 1,
                        asset_id: 100,
                        filename: "existing-pkg_1.0.0_amd64.deb".to_string(),
                        url: "http://example.com/existing-pkg_1.0.0_amd64.deb".to_string(),
                        size: 1234,
                        sha256: None,
                    },
                }])
            })
        });

        let mut mock_release_store = MockReleaseStore::new();
        // Verify that insert_release is called with metadata built from stored packages
        mock_release_store
            .expect_insert_release()
            .withf(|release| {
                release.architectures.len() == 1
                    && release.architectures[0].packages.len() == 1
                    && release.architectures[0].packages[0]
                        .metadata
                        .control
                        .package
                        == "existing-pkg"
            })
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: mock_release_tracker,
            package_store: mock_package_store,
            snapshot: Default::default(),
        };

        AptRepositoryWriter::synchronize(&service).await.unwrap();
    }

    fn test_config() -> Arc<Config> {
        Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        })
    }

    fn test_package(name: &str, version: &str, arch: &str, description: &str) -> Package {
        Package {
            metadata: PackageMetadata {
                control: PackageControl {
                    package: name.into(),
                    version: version.into(),
                    section: None,
                    priority: "optional".into(),
                    architecture: arch.into(),
                    maintainer: "notme".into(),
                    description: vec![description.into()],
                    others: Default::default(),
                },
                file: FileMetadata {
                    size: 1,
                    sha256: "shasha".into(),
                },
            },
            asset: DebAsset {
                repo_owner: "owner".into(),
                repo_name: "name".into(),
                release_id: 1,
                asset_id: 1,
                filename: format!("{name}_{version}_{arch}.deb"),
                url: "http://example.com/foo.deb".into(),
                size: 1,
                sha256: None,
            },
        }
    }

    fn release_of(packages: Vec<Package>) -> entity::ReleaseMetadata {
        let mut builder = ReleaseMetadataBuilder::new(test_config());
        for package in packages {
            builder.insert(package);
        }
        builder
            .build::<UniqueClock>(&MockPGPCipher::signing())
            .unwrap()
            .metadata
    }

    type PublishedSnapshot = Arc<tokio::sync::RwLock<Option<Arc<entity::ReleaseSnapshot>>>>;

    fn published(metadata: entity::ReleaseMetadata) -> PublishedSnapshot {
        let snapshot = entity::ReleaseSnapshot::new(metadata, &MockPGPCipher::signing()).unwrap();
        Arc::new(tokio::sync::RwLock::new(Some(Arc::new(snapshot))))
    }

    fn test_service(
        release_storage: MockReleaseStore,
        package_store: MockPackageStore,
    ) -> AptRepositoryService<
        UniqueClock,
        MockPackageSource,
        MockReleaseStore,
        MockDebMetadataExtractor,
        MockPGPCipher,
        MockReleaseTracker,
        MockPackageStore,
    > {
        AptRepositoryService {
            config: test_config(),
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            package_source: MockPackageSource::new(),
            release_storage,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: MockReleaseTracker::new(),
            package_store,
            snapshot: Default::default(),
        }
    }

    #[test]
    fn should_find_architecture_by_plain_hash() {
        let snapshot = entity::ReleaseSnapshot::new(
            release_of(vec![test_package("pkg", "1.0", "amd64", "A pkg")]),
            &MockPGPCipher::signing(),
        )
        .unwrap();
        let hash = &snapshot.metadata.architectures[0].plain_sha256;
        let (architecture, compressed, body) = snapshot.packages_by_hash(hash).unwrap();
        assert_eq!(architecture, "amd64");
        assert!(!compressed);
        assert_eq!(body, snapshot.packages("amd64").unwrap().plain);
    }

    #[test]
    fn should_find_architecture_by_compressed_hash() {
        let snapshot = entity::ReleaseSnapshot::new(
            release_of(vec![test_package("pkg", "1.0", "arm64", "A pkg")]),
            &MockPGPCipher::signing(),
        )
        .unwrap();
        let hash = &snapshot.metadata.architectures[0].compressed_sha256;
        let (architecture, compressed, body) = snapshot.packages_by_hash(hash).unwrap();
        assert_eq!(architecture, "arm64");
        assert!(compressed);
        assert_eq!(body, snapshot.packages("arm64").unwrap().compressed);
    }

    #[test]
    fn should_find_translation_by_hash_when_release_lists_translation() {
        let snapshot = entity::ReleaseSnapshot::new(
            release_of(vec![test_package("pkg", "1.0", "amd64", "A pkg")]),
            &MockPGPCipher::signing(),
        )
        .unwrap();
        let translation = &snapshot.metadata.translation;
        assert_eq!(
            snapshot.translation_by_hash(&translation.plain_sha256),
            Some((false, snapshot.translation.plain.as_slice())),
            "plain Translation-en hash"
        );
        assert_eq!(
            snapshot.translation_by_hash(&translation.compressed_sha256),
            Some((true, snapshot.translation.compressed.as_slice())),
            "Translation-en.gz hash"
        );
        assert_eq!(
            snapshot.translation_by_hash(&snapshot.metadata.architectures[0].compressed_sha256),
            None,
            "Packages hash must not match Translation"
        );
        assert_eq!(snapshot.translation_by_hash("unknown"), None);

        let mut no_architectures = snapshot.metadata.clone();
        no_architectures.architectures.clear();
        let empty =
            entity::ReleaseSnapshot::new(no_architectures, &MockPGPCipher::signing()).unwrap();
        assert_eq!(
            empty.translation_by_hash(&empty.metadata.translation.plain_sha256),
            None,
            "Translation not listed in Release when there are no architectures"
        );
    }

    #[test]
    fn should_serve_translation_matching_release_whatever_the_architecture_and_version_order() {
        let built = release_of(vec![
            test_package("tool", "1.0", "amd64", "Amd64 old tool"),
            test_package("tool", "2.0", "amd64", "Amd64 new tool"),
            test_package("tool", "1.0", "arm64", "Arm64 tool"),
            test_package("zeta", "1.0", "amd64", "Zeta tool"),
            test_package("zeta", "1.0", "arm64", "Zeta tool"),
        ]);
        let reference =
            entity::ReleaseSnapshot::new(built.clone(), &MockPGPCipher::signing()).unwrap();

        let mut architectures_reversed = built.clone();
        architectures_reversed.architectures.reverse();
        let mut versions_reversed = built.clone();
        for arch in &mut versions_reversed.architectures {
            arch.packages.reverse();
        }
        let mut both_reversed = architectures_reversed.clone();
        for arch in &mut both_reversed.architectures {
            arch.packages.reverse();
        }

        for (label, variant) in [
            ("as built", built.clone()),
            ("architectures reversed", architectures_reversed),
            ("versions reversed", versions_reversed),
            ("both reversed", both_reversed),
        ] {
            let snapshot =
                entity::ReleaseSnapshot::new(variant, &MockPGPCipher::signing()).unwrap();
            let served = String::from_utf8(snapshot.translation.plain.clone()).unwrap();
            let listed = &snapshot.metadata.translation;

            assert!(
                served.contains("Description-en: Amd64 old tool"),
                "{label}: {served}"
            );
            assert!(!served.contains("Amd64 new tool"), "{label}: {served}");
            assert!(!served.contains("Arm64 tool"), "{label}: {served}");
            assert_eq!(
                snapshot.translation.plain, reference.translation.plain,
                "{label}: plain bytes"
            );
            assert_eq!(
                hex::encode(sha2::Sha256::digest(&snapshot.translation.plain)),
                listed.plain_sha256,
                "{label}: plain hash"
            );
            assert_eq!(
                snapshot.translation.plain.len() as u64,
                listed.plain_size,
                "{label}: plain size"
            );
            assert_eq!(
                hex::encode(sha2::Sha256::digest(&snapshot.translation.compressed)),
                listed.compressed_sha256,
                "{label}: compressed hash"
            );
        }
    }

    #[test]
    fn should_return_none_for_unknown_hash() {
        let snapshot = entity::ReleaseSnapshot::new(
            release_of(vec![test_package("pkg", "1.0", "amd64", "A pkg")]),
            &MockPGPCipher::signing(),
        )
        .unwrap();
        assert_eq!(snapshot.packages_by_hash("unknownhash"), None);
    }

    #[tokio::test]
    async fn should_keep_published_snapshot_when_release_save_fails() {
        let package_a = test_package("pkg", "1.0", "amd64", "Package A");
        let package_b = test_package("pkg", "2.0", "amd64", "Package B");
        let hash_b = release_of(vec![package_b.clone()]).architectures[0]
            .plain_sha256
            .clone();

        let mut package_store = MockPackageStore::new();
        for package in [package_a, package_b] {
            package_store
                .expect_list_all_packages()
                .times(1)
                .returning(move || {
                    let package = package.clone();
                    Box::pin(async move { Ok(vec![package]) })
                });
        }
        let mut release_storage = MockReleaseStore::new();
        release_storage
            .expect_insert_release()
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));
        release_storage
            .expect_insert_release()
            .times(1)
            .returning(|_| Box::pin(async { Err(anyhow::anyhow!("disk full")) }));
        let service = test_service(release_storage, package_store);

        service.rebuild_release().await.unwrap();
        let hash_a = service.published().await.unwrap().metadata.architectures[0]
            .plain_sha256
            .clone();
        assert_ne!(hash_a, hash_b);

        assert!(service.rebuild_release().await.is_err());
        assert_eq!(
            service.published().await.unwrap().metadata.architectures[0].plain_sha256,
            hash_a
        );
    }

    #[test]
    fn should_render_and_sign_release_when_snapshot_built() {
        let metadata = entity::ReleaseMetadata {
            architectures: vec![entity::ArchitectureMetadata {
                name: "amd64".into(),
                packages: vec![test_package("pkg", "1.0", "amd64", "A")],
                ..Default::default()
            }],
            ..release_of(vec![])
        };
        let metadata = entity::ReleaseMetadata {
            translation: Default::default(),
            ..metadata
        };

        let snapshot = entity::ReleaseSnapshot::new(metadata, &MockPGPCipher::signing()).unwrap();

        assert_eq!(snapshot.release, snapshot.metadata.serialize().to_string());
        assert!(
            snapshot
                .release
                .contains(&snapshot.metadata.architectures[0].plain_sha256)
        );
        assert!(snapshot.release.contains("main/binary-amd64/Packages"));
        assert_eq!(
            snapshot.in_release,
            format!("cleartext:{}", snapshot.release)
        );
        assert_eq!(
            snapshot.release_gpg,
            format!("detached:{}", snapshot.release)
        );
    }

    #[tokio::test]
    async fn should_keep_published_release_and_signatures_when_signing_fails() {
        let mut package_store = MockPackageStore::new();
        for description in ["Package A", "Package B"] {
            let package = test_package("pkg", "1.0", "amd64", description);
            package_store
                .expect_list_all_packages()
                .times(1)
                .returning(move || {
                    let package = package.clone();
                    Box::pin(async move { Ok(vec![package]) })
                });
        }
        let mut release_storage = MockReleaseStore::new();
        release_storage
            .expect_insert_release()
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));
        let mut service = test_service(release_storage, package_store);
        let mut cipher = MockPGPCipher::new();
        cipher.expect_sign().returning(|_| Ok("sig".into()));
        cipher
            .expect_sign_cleartext()
            .times(1)
            .returning(|_| Ok("clear".into()));
        cipher
            .expect_sign_cleartext()
            .times(1)
            .returning(|_| Err(anyhow::anyhow!("signing key unavailable")));
        service.pgp_cipher = cipher;
        service.config = Arc::new(toml::from_str::<Config>("repositories = []").unwrap());

        AptRepositoryWriter::synchronize(&service).await.unwrap();
        let first = service.published().await.unwrap();

        let err = AptRepositoryWriter::synchronize(&service)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("release rebuild:"), "{err}");
        assert!(err.contains("signing key unavailable"), "{err}");
        assert!(Arc::ptr_eq(&first, &service.published().await.unwrap()));
    }

    #[tokio::test]
    async fn should_serve_reads_without_storage_once_published() {
        use crate::domain::prelude::AptRepositoryReader as _;

        let metadata = release_of(vec![test_package("pkg", "1.0", "amd64", "A pkg")]);
        let mut service = test_service(MockReleaseStore::new(), MockPackageStore::new());
        service.snapshot = published(metadata);
        let snapshot = service.snapshot().await.unwrap().unwrap();
        let again = service.snapshot().await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&snapshot, &again));

        for _ in 0..2 {
            assert!(Arc::ptr_eq(
                &snapshot,
                &service.snapshot().await.unwrap().unwrap()
            ));
            assert!(
                service
                    .package("pkg", "pkg_1.0_amd64.deb")
                    .await
                    .unwrap()
                    .is_some()
            );
        }
    }

    // APK Repository Service tests

    #[tokio::test]
    async fn should_synchronize_apk_packages_successfully() {
        use crate::domain::entity::{ApkAsset, ApkReleaseWithAssets};
        use crate::domain::prelude::{
            ApkRepositoryWriter, MockApkMetadataExtractor, MockApkPackageStore, MockPackageSource,
            MockReleaseTracker, MockRsaSigner,
        };

        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/apkrepo".to_string()],
        });

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_apk_releases_with_assets()
            .returning(|_repo| {
                Box::pin(async {
                    Ok(vec![ApkReleaseWithAssets {
                        release_id: 1,
                        repo_owner: "owner".to_string(),
                        repo_name: "apkrepo".to_string(),
                        assets: vec![ApkAsset {
                            repo_owner: "owner".to_string(),
                            repo_name: "apkrepo".to_string(),
                            release_id: 1,
                            asset_id: 10,
                            filename: "pkg-1.0.0-r0.apk".to_string(),
                            url: "http://example.com/pkg-1.0.0-r0.apk".to_string(),
                            size: 2048,
                            sha256: None,
                        }],
                    }])
                })
            });
        mock_package_source
            .expect_fetch_apk()
            .returning(|_asset| Box::pin(async { Ok(Some(temp_file::empty())) }));

        let mut mock_release_tracker = MockReleaseTracker::new();
        mock_release_tracker
            .expect_filter_scanned_releases()
            .returning(|_, _| Box::pin(async { Ok(std::collections::HashSet::new()) }));

        let mut mock_apk_extractor = MockApkMetadataExtractor::new();
        mock_apk_extractor
            .expect_extract_metadata()
            .returning(|_path| {
                Box::pin(async {
                    Ok(crate::domain::entity::ApkMetadata {
                        name: "pkg".to_string(),
                        version: "1.0.0-r0".to_string(),
                        architecture: "x86_64".to_string(),
                        installed_size: 4096,
                        description: "A test package".to_string(),
                        url: "https://example.com".to_string(),
                        license: "MIT".to_string(),
                        origin: Some("pkg".to_string()),
                        maintainer: Some("Test <test@example.com>".to_string()),
                        build_date: Some(1700000000),
                        dependencies: vec!["so:libc.musl-x86_64.so.1".to_string()],
                        provides: vec!["cmd:pkg=1.0.0-r0".to_string()],
                        datahash: Some("abc123".to_string()),
                        checksum: "Q1test".to_string(),
                    })
                })
            });

        let mut mock_apk_store = MockApkPackageStore::new();
        mock_apk_store
            .expect_find_apk_package_by_asset_id()
            .returning(|_| Box::pin(async { Ok(None) }));
        mock_apk_store
            .expect_insert_scanned_apk_packages()
            .withf(|_, packages| packages.len() == 1 && packages[0].metadata.name == "pkg")
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let service = ApkRepositoryService {
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            config,
            package_source: mock_package_source,
            apk_extractor: mock_apk_extractor,
            rsa_signer: MockRsaSigner::new(),
            release_tracker: mock_release_tracker,
            apk_package_store: mock_apk_store,
        };

        let result = ApkRepositoryWriter::synchronize(&service).await;
        assert!(result.is_ok());
    }

    fn apk_test_asset(asset_id: u64) -> crate::domain::entity::ApkAsset {
        crate::domain::entity::ApkAsset {
            repo_owner: "owner".to_string(),
            repo_name: "apkrepo".to_string(),
            release_id: 1,
            asset_id,
            filename: format!("pkg-{asset_id}.apk"),
            url: format!("http://example.com/pkg-{asset_id}.apk"),
            size: 2048,
            sha256: None,
        }
    }

    fn apk_test_metadata(architecture: &str) -> crate::domain::entity::ApkMetadata {
        crate::domain::entity::ApkMetadata {
            name: "pkg".to_string(),
            version: "1.0.0-r0".to_string(),
            architecture: architecture.to_string(),
            installed_size: 4096,
            description: "A test package".to_string(),
            url: "https://example.com".to_string(),
            license: "MIT".to_string(),
            origin: Some("pkg".to_string()),
            maintainer: None,
            build_date: None,
            dependencies: vec![],
            provides: vec![],
            datahash: None,
            checksum: "Q1test".to_string(),
        }
    }

    fn apk_reserved_arch_config() -> Arc<Config> {
        Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/apkrepo".to_string()],
        })
    }

    #[tokio::test]
    async fn should_skip_apk_packages_with_reserved_architecture() {
        use crate::domain::entity::ApkReleaseWithAssets;
        use crate::domain::prelude::{
            ApkRepositoryWriter, MockApkMetadataExtractor, MockApkPackageStore, MockPackageSource,
            MockReleaseTracker, MockRsaSigner,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_apk_releases_with_assets()
            .returning(|_repo| {
                Box::pin(async {
                    Ok(vec![ApkReleaseWithAssets {
                        release_id: 1,
                        repo_owner: "owner".to_string(),
                        repo_name: "apkrepo".to_string(),
                        assets: (10..14).map(apk_test_asset).collect(),
                    }])
                })
            });
        mock_package_source
            .expect_fetch_apk()
            .times(4)
            .returning(|_asset| Box::pin(async { Ok(Some(temp_file::empty())) }));

        let mut mock_release_tracker = MockReleaseTracker::new();
        mock_release_tracker
            .expect_filter_scanned_releases()
            .returning(|_, _| Box::pin(async { Ok(std::collections::HashSet::new()) }));

        let calls = AtomicUsize::new(0);
        let mut mock_apk_extractor = MockApkMetadataExtractor::new();
        mock_apk_extractor
            .expect_extract_metadata()
            .returning(move |_path| {
                let arch =
                    ["dists", "pool", "Dists", "x86_64"][calls.fetch_add(1, Ordering::SeqCst)];
                Box::pin(async move { Ok(apk_test_metadata(arch)) })
            });

        let mut mock_apk_store = MockApkPackageStore::new();
        mock_apk_store
            .expect_find_apk_package_by_asset_id()
            .returning(|_| Box::pin(async { Ok(None) }));
        mock_apk_store
            .expect_insert_scanned_apk_packages()
            .withf(|_, packages| {
                packages.len() == 2
                    && packages[0].asset.asset_id == 12
                    && packages[0].metadata.architecture == "Dists"
                    && packages[1].asset.asset_id == 13
                    && packages[1].metadata.architecture == "x86_64"
            })
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let service = ApkRepositoryService {
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            config: apk_reserved_arch_config(),
            package_source: mock_package_source,
            apk_extractor: mock_apk_extractor,
            rsa_signer: MockRsaSigner::new(),
            release_tracker: mock_release_tracker,
            apk_package_store: mock_apk_store,
        };

        let result = ApkRepositoryWriter::synchronize(&service).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn should_skip_cached_apk_package_with_reserved_architecture() {
        use crate::domain::entity::{ApkPackage, ApkReleaseWithAssets};
        use crate::domain::prelude::{
            ApkRepositoryWriter, MockApkMetadataExtractor, MockApkPackageStore, MockPackageSource,
            MockReleaseTracker, MockRsaSigner,
        };

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_apk_releases_with_assets()
            .returning(|_repo| {
                Box::pin(async {
                    Ok(vec![ApkReleaseWithAssets {
                        release_id: 1,
                        repo_owner: "owner".to_string(),
                        repo_name: "apkrepo".to_string(),
                        assets: vec![apk_test_asset(10)],
                    }])
                })
            });

        let mut mock_release_tracker = MockReleaseTracker::new();
        mock_release_tracker
            .expect_filter_scanned_releases()
            .returning(|_, _| Box::pin(async { Ok(std::collections::HashSet::new()) }));

        let mut mock_apk_store = MockApkPackageStore::new();
        mock_apk_store
            .expect_find_apk_package_by_asset_id()
            .returning(|_| {
                Box::pin(async {
                    Ok(Some(ApkPackage {
                        metadata: apk_test_metadata("pool"),
                        asset: apk_test_asset(10),
                    }))
                })
            });
        mock_apk_store
            .expect_insert_scanned_apk_packages()
            .withf(|releases, packages| releases.len() == 1 && packages.is_empty())
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let service = ApkRepositoryService {
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            config: apk_reserved_arch_config(),
            package_source: mock_package_source,
            apk_extractor: MockApkMetadataExtractor::new(),
            rsa_signer: MockRsaSigner::new(),
            release_tracker: mock_release_tracker,
            apk_package_store: mock_apk_store,
        };

        let result = ApkRepositoryWriter::synchronize(&service).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn should_skip_already_scanned_apk_releases() {
        use crate::domain::entity::{ApkAsset, ApkReleaseWithAssets};
        use crate::domain::prelude::{
            ApkRepositoryWriter, MockApkMetadataExtractor, MockApkPackageStore, MockPackageSource,
            MockReleaseTracker, MockRsaSigner,
        };

        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/repo".to_string()],
        });

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_apk_releases_with_assets()
            .returning(|_repo| {
                Box::pin(async {
                    Ok(vec![
                        ApkReleaseWithAssets {
                            release_id: 1,
                            repo_owner: "owner".to_string(),
                            repo_name: "repo".to_string(),
                            assets: vec![ApkAsset {
                                repo_owner: "owner".to_string(),
                                repo_name: "repo".to_string(),
                                release_id: 1,
                                asset_id: 100,
                                filename: "old-1.0.0-r0.apk".to_string(),
                                url: "http://example.com/old.apk".to_string(),
                                size: 1024,
                                sha256: None,
                            }],
                        },
                        ApkReleaseWithAssets {
                            release_id: 2,
                            repo_owner: "owner".to_string(),
                            repo_name: "repo".to_string(),
                            assets: vec![ApkAsset {
                                repo_owner: "owner".to_string(),
                                repo_name: "repo".to_string(),
                                release_id: 2,
                                asset_id: 200,
                                filename: "new-2.0.0-r0.apk".to_string(),
                                url: "http://example.com/new.apk".to_string(),
                                size: 2048,
                                sha256: None,
                            }],
                        },
                    ])
                })
            });
        // Only called for new release (release_id=2)
        mock_package_source
            .expect_fetch_apk()
            .times(1)
            .returning(|_asset| Box::pin(async { Ok(Some(temp_file::empty())) }));

        let mut mock_release_tracker = MockReleaseTracker::new();
        mock_release_tracker
            .expect_filter_scanned_releases()
            .returning(|_, _| {
                let mut scanned = std::collections::HashSet::new();
                scanned.insert(1u64);
                Box::pin(async move { Ok(scanned) })
            });

        let mut mock_apk_extractor = MockApkMetadataExtractor::new();
        mock_apk_extractor
            .expect_extract_metadata()
            .returning(|_path| {
                Box::pin(async {
                    Ok(crate::domain::entity::ApkMetadata {
                        name: "new".to_string(),
                        version: "2.0.0-r0".to_string(),
                        architecture: "x86_64".to_string(),
                        installed_size: 4096,
                        description: "New package".to_string(),
                        url: "https://example.com".to_string(),
                        license: "MIT".to_string(),
                        origin: None,
                        maintainer: None,
                        build_date: None,
                        dependencies: vec![],
                        provides: vec![],
                        datahash: None,
                        checksum: "Q1test".to_string(),
                    })
                })
            });

        let mut mock_apk_store = MockApkPackageStore::new();
        mock_apk_store
            .expect_find_apk_package_by_asset_id()
            .returning(|_| Box::pin(async { Ok(None) }));
        mock_apk_store
            .expect_insert_scanned_apk_packages()
            .withf(|releases, packages| {
                releases.len() == 1 && releases[0].release_id == 2 && packages.len() == 1
            })
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let service = ApkRepositoryService {
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            config,
            package_source: mock_package_source,
            apk_extractor: mock_apk_extractor,
            rsa_signer: MockRsaSigner::new(),
            release_tracker: mock_release_tracker,
            apk_package_store: mock_apk_store,
        };

        let result = ApkRepositoryWriter::synchronize(&service).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn should_abort_apk_repository_when_package_lookup_fails() {
        use crate::domain::entity::ApkReleaseWithAssets;
        use crate::domain::prelude::{
            ApkRepositoryWriter, MockApkMetadataExtractor, MockApkPackageStore, MockPackageSource,
            MockReleaseTracker, MockRsaSigner,
        };

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_apk_releases_with_assets()
            .returning(|_repo| {
                Box::pin(async {
                    Ok(vec![ApkReleaseWithAssets {
                        release_id: 1,
                        repo_owner: "owner".to_string(),
                        repo_name: "apkrepo".to_string(),
                        assets: vec![apk_test_asset(10)],
                    }])
                })
            });
        mock_package_source.expect_fetch_apk().times(0);

        let mut mock_release_tracker = MockReleaseTracker::new();
        mock_release_tracker
            .expect_filter_scanned_releases()
            .returning(|_, _| Box::pin(async { Ok(std::collections::HashSet::new()) }));

        let mut mock_apk_store = MockApkPackageStore::new();
        mock_apk_store
            .expect_find_apk_package_by_asset_id()
            .returning(|_| Box::pin(async { Err(anyhow::anyhow!("db gone")) }));
        mock_apk_store.expect_insert_scanned_apk_packages().times(0);

        let service = ApkRepositoryService {
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            config: apk_reserved_arch_config(),
            package_source: mock_package_source,
            apk_extractor: MockApkMetadataExtractor::new(),
            rsa_signer: MockRsaSigner::new(),
            release_tracker: mock_release_tracker,
            apk_package_store: mock_apk_store,
        };

        let err = ApkRepositoryWriter::synchronize(&service)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "apk synchronization failed: owner/apkrepo: db gone"
        );
    }

    #[tokio::test]
    async fn should_use_cached_apk_package_when_available() {
        use crate::domain::entity::{ApkAsset, ApkMetadata, ApkPackage, ApkReleaseWithAssets};
        use crate::domain::prelude::{
            ApkRepositoryWriter, MockApkMetadataExtractor, MockApkPackageStore, MockPackageSource,
            MockReleaseTracker, MockRsaSigner,
        };

        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/repo".to_string()],
        });

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_apk_releases_with_assets()
            .returning(|_repo| {
                Box::pin(async {
                    Ok(vec![ApkReleaseWithAssets {
                        release_id: 1,
                        repo_owner: "owner".to_string(),
                        repo_name: "repo".to_string(),
                        assets: vec![ApkAsset {
                            repo_owner: "owner".to_string(),
                            repo_name: "repo".to_string(),
                            release_id: 1,
                            asset_id: 10,
                            filename: "cached-1.0.0-r0.apk".to_string(),
                            url: "http://example.com/cached.apk".to_string(),
                            size: 2048,
                            sha256: None,
                        }],
                    }])
                })
            });
        // fetch_apk should NOT be called because the package is cached
        mock_package_source.expect_fetch_apk().times(0);

        let mut mock_release_tracker = MockReleaseTracker::new();
        mock_release_tracker
            .expect_filter_scanned_releases()
            .returning(|_, _| Box::pin(async { Ok(std::collections::HashSet::new()) }));

        let mock_apk_extractor = MockApkMetadataExtractor::new();
        // extract_metadata should NOT be called because the package is cached

        let mut mock_apk_store = MockApkPackageStore::new();
        mock_apk_store
            .expect_find_apk_package_by_asset_id()
            .withf(|id| *id == 10)
            .returning(|_| {
                Box::pin(async {
                    Ok(Some(ApkPackage {
                        metadata: ApkMetadata {
                            name: "cached".to_string(),
                            version: "1.0.0-r0".to_string(),
                            architecture: "x86_64".to_string(),
                            installed_size: 2048,
                            description: "Cached package".to_string(),
                            url: "https://example.com".to_string(),
                            license: "MIT".to_string(),
                            origin: None,
                            maintainer: None,
                            build_date: None,
                            dependencies: vec![],
                            provides: vec![],
                            datahash: None,
                            checksum: "Q1test".to_string(),
                        },
                        asset: ApkAsset {
                            repo_owner: "owner".to_string(),
                            repo_name: "repo".to_string(),
                            release_id: 1,
                            asset_id: 10,
                            filename: "cached-1.0.0-r0.apk".to_string(),
                            url: "http://example.com/cached.apk".to_string(),
                            size: 2048,
                            sha256: None,
                        },
                    }))
                })
            });
        mock_apk_store
            .expect_insert_scanned_apk_packages()
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let service = ApkRepositoryService {
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            config,
            package_source: mock_package_source,
            apk_extractor: mock_apk_extractor,
            rsa_signer: MockRsaSigner::new(),
            release_tracker: mock_release_tracker,
            apk_package_store: mock_apk_store,
        };

        let result = ApkRepositoryWriter::synchronize(&service).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn should_fail_apk_synchronize_when_source_errors() {
        use crate::domain::prelude::{
            ApkRepositoryWriter, MockApkMetadataExtractor, MockApkPackageStore, MockPackageSource,
            MockReleaseTracker, MockRsaSigner,
        };

        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["owner/good".to_string(), "owner/bad".to_string()],
        });

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_apk_releases_with_assets()
            .returning(|repo| {
                let result = if repo == "owner/bad" {
                    Err(anyhow::anyhow!("network failure"))
                } else {
                    Ok(vec![])
                };
                Box::pin(async move { result })
            });

        let service = ApkRepositoryService {
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            config,
            package_source: mock_package_source,
            apk_extractor: MockApkMetadataExtractor::new(),
            rsa_signer: MockRsaSigner::new(),
            release_tracker: MockReleaseTracker::new(),
            apk_package_store: MockApkPackageStore::new(),
        };

        let result = ApkRepositoryWriter::synchronize(&service).await;
        assert_eq!(
            result.unwrap_err().to_string(),
            "apk synchronization failed: owner/bad: network failure"
        );
    }

    #[tokio::test]
    async fn should_generate_valid_apkindex_tar_gz() {
        use crate::domain::entity::{ApkAsset, ApkMetadata, ApkPackage};
        use crate::domain::prelude::{
            ApkRepositoryReader, MockApkMetadataExtractor, MockApkPackageStore, MockPackageSource,
            MockReleaseTracker, MockRsaSigner,
        };
        use flate2::read::GzDecoder;
        use std::io::Read;

        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec![],
        });

        let mut mock_apk_store = MockApkPackageStore::new();
        mock_apk_store.expect_list_all_apk_packages().returning(|| {
            Box::pin(async {
                Ok(vec![
                    ApkPackage {
                        metadata: ApkMetadata {
                            name: "busybox".to_string(),
                            version: "1.37.0-r14".to_string(),
                            architecture: "x86_64".to_string(),
                            installed_size: 817257,
                            description: "Size optimized toolbox of many common UNIX utilities"
                                .to_string(),
                            url: "https://busybox.net/".to_string(),
                            license: "GPL-2.0-only".to_string(),
                            origin: Some("busybox".to_string()),
                            maintainer: Some(
                                "Sören Tempel <soeren+alpine@soeren-tempel.net>".to_string(),
                            ),
                            build_date: Some(1763903404),
                            dependencies: vec!["so:libc.musl-x86_64.so.1".to_string()],
                            provides: vec!["cmd:busybox=1.37.0-r14".to_string()],
                            datahash: Some("dba362ef".to_string()),
                            checksum: "Q1test".to_string(),
                        },
                        asset: ApkAsset {
                            repo_owner: "owner".to_string(),
                            repo_name: "repo".to_string(),
                            release_id: 1,
                            asset_id: 10,
                            filename: "busybox-1.37.0-r14.apk".to_string(),
                            url: "http://example.com/busybox.apk".to_string(),
                            size: 512000,
                            sha256: None,
                        },
                    },
                    ApkPackage {
                        metadata: ApkMetadata {
                            name: "other".to_string(),
                            version: "1.0.0-r0".to_string(),
                            architecture: "aarch64".to_string(),
                            installed_size: 1024,
                            description: "Other arch package".to_string(),
                            url: "https://example.com".to_string(),
                            license: "MIT".to_string(),
                            origin: None,
                            maintainer: None,
                            build_date: None,
                            dependencies: vec![],
                            provides: vec![],
                            datahash: None,
                            checksum: "Q1test".to_string(),
                        },
                        asset: ApkAsset {
                            repo_owner: "owner".to_string(),
                            repo_name: "repo".to_string(),
                            release_id: 1,
                            asset_id: 20,
                            filename: "other-1.0.0-r0.apk".to_string(),
                            url: "http://example.com/other.apk".to_string(),
                            size: 1024,
                            sha256: None,
                        },
                    },
                ])
            })
        });

        let private_key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let signing_key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private_key.clone());
        let mut mock_rsa_signer = MockRsaSigner::new();
        mock_rsa_signer.expect_sign().returning(move |data| {
            use rsa::signature::{SignatureEncoding, Signer};
            Ok(signing_key.sign(data).to_vec())
        });
        mock_rsa_signer
            .expect_key_name()
            .return_const("test.rsa.pub".to_string());

        let service = ApkRepositoryService {
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            config,
            package_source: MockPackageSource::new(),
            apk_extractor: MockApkMetadataExtractor::new(),
            rsa_signer: mock_rsa_signer,
            release_tracker: MockReleaseTracker::new(),
            apk_package_store: mock_apk_store,
        };

        let output = ApkRepositoryReader::apk_index(&service, "x86_64")
            .await
            .unwrap();

        // First gzip stream: the signature tar, with no end-of-archive blocks.
        let mut rest = output.as_slice();
        let mut sig_tar = Vec::new();
        flate2::bufread::GzDecoder::new(&mut rest)
            .read_to_end(&mut sig_tar)
            .unwrap();
        // apk's tar reader rejects empty numeric fields: uid/gid must be octal text.
        let assert_apk_header = |header: &tar::Header| {
            let raw = header.as_bytes();
            assert_eq!(&raw[108..116], b"0000000\0", "uid");
            assert_eq!(&raw[116..124], b"0000000\0", "gid");
            assert_eq!(header.entry_type(), tar::EntryType::Regular);
        };
        let header = tar::Header::from_byte_slice(&sig_tar[..512]);
        assert_apk_header(header);
        assert_eq!(
            header.path().unwrap().to_string_lossy(),
            ".SIGN.RSA256.test.rsa.pub"
        );
        let sig_len = header.size().unwrap() as usize;
        assert_eq!(sig_tar.len(), 512 + sig_len.next_multiple_of(512));
        let signature = &sig_tar[512..512 + sig_len];

        // The signature covers the raw bytes of the second gzip stream, as apk checks it.
        let index_gz = rest;
        let verifying_key =
            rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(private_key.to_public_key());
        rsa::signature::Verifier::verify(
            &verifying_key,
            index_gz,
            &rsa::pkcs1v15::Signature::try_from(signature).unwrap(),
        )
        .unwrap();

        let mut tar_bytes = Vec::new();
        GzDecoder::new(index_gz)
            .read_to_end(&mut tar_bytes)
            .unwrap();
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let mut entries: Vec<(String, String)> = Vec::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().to_string();
            let mut content = String::new();
            entry.read_to_string(&mut content).unwrap();
            entries.push((path, content));
        }
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "APKINDEX");
        assert_apk_header(tar::Header::from_byte_slice(&tar_bytes[..512]));
        assert!(entries[0].1.ends_with("\n\n"));

        // Verify APKINDEX content only contains x86_64 packages
        let index_content = &entries[0].1;
        assert!(index_content.contains("P:busybox"));
        assert!(index_content.contains("V:1.37.0-r14"));
        assert!(index_content.contains("A:x86_64"));
        assert!(index_content.contains("S:512000"));
        assert!(index_content.contains("I:817257"));
        assert!(index_content.contains("D:so:libc.musl-x86_64.so.1"));
        assert!(index_content.contains("p:cmd:busybox=1.37.0-r14"));
        assert!(index_content.contains("C:Q1test\n"));
        // Should NOT contain the aarch64 package
        assert!(!index_content.contains("P:other"));
        assert!(!index_content.contains("A:aarch64"));
    }

    #[tokio::test]
    async fn should_find_apk_package_by_arch_and_filename() {
        use crate::domain::entity::{ApkAsset, ApkMetadata, ApkPackage};
        use crate::domain::prelude::{
            ApkRepositoryReader, MockApkMetadataExtractor, MockApkPackageStore, MockPackageSource,
            MockReleaseTracker, MockRsaSigner,
        };

        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec![],
        });

        let mut mock_apk_store = MockApkPackageStore::new();
        mock_apk_store.expect_list_all_apk_packages().returning(|| {
            Box::pin(async {
                Ok(vec![ApkPackage {
                    metadata: ApkMetadata {
                        name: "busybox".to_string(),
                        version: "1.37.0-r14".to_string(),
                        architecture: "x86_64".to_string(),
                        installed_size: 817257,
                        description: "Busybox".to_string(),
                        url: "https://busybox.net/".to_string(),
                        license: "GPL-2.0-only".to_string(),
                        origin: None,
                        maintainer: None,
                        build_date: None,
                        dependencies: vec![],
                        provides: vec![],
                        datahash: None,
                        checksum: "Q1test".to_string(),
                    },
                    asset: ApkAsset {
                        repo_owner: "owner".to_string(),
                        repo_name: "repo".to_string(),
                        release_id: 1,
                        asset_id: 10,
                        filename: "busybox_1.37.0-r14_linux_amd64.apk".to_string(),
                        url: "http://example.com/busybox.apk".to_string(),
                        size: 512000,
                        sha256: None,
                    },
                }])
            })
        });

        let service = ApkRepositoryService {
            clock: PhantomData::<UniqueClock>,
            give_up_after: GIVE_UP_AFTER,
            config,
            package_source: MockPackageSource::new(),
            apk_extractor: MockApkMetadataExtractor::new(),
            rsa_signer: MockRsaSigner::new(),
            release_tracker: MockReleaseTracker::new(),
            apk_package_store: mock_apk_store,
        };

        // Should find the package
        let result = ApkRepositoryReader::apk_package(&service, "x86_64", "busybox-1.37.0-r14.apk")
            .await
            .unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap().metadata.name, "busybox");

        // Should not find with wrong arch
        let result =
            ApkRepositoryReader::apk_package(&service, "aarch64", "busybox-1.37.0-r14.apk")
                .await
                .unwrap();
        assert!(result.is_none());

        // Should also find by the upstream asset filename
        let result = ApkRepositoryReader::apk_package(
            &service,
            "x86_64",
            "busybox_1.37.0-r14_linux_amd64.apk",
        )
        .await
        .unwrap();
        assert!(result.is_some());

        // Should not find with wrong filename
        let result = ApkRepositoryReader::apk_package(&service, "x86_64", "nonexistent.apk")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn should_serialize_apk_index_entry_correctly() {
        use crate::domain::entity::{ApkAsset, ApkMetadata, ApkPackage};

        let package = ApkPackage {
            metadata: ApkMetadata {
                name: "busybox".to_string(),
                version: "1.37.0-r14".to_string(),
                architecture: "x86_64".to_string(),
                installed_size: 817257,
                description: "Size optimized toolbox of many common UNIX utilities".to_string(),
                url: "https://busybox.net/".to_string(),
                license: "GPL-2.0-only".to_string(),
                origin: Some("busybox".to_string()),
                maintainer: Some("Sören Tempel <soeren+alpine@soeren-tempel.net>".to_string()),
                build_date: Some(1763903404),
                dependencies: vec!["so:libc.musl-x86_64.so.1".to_string()],
                provides: vec!["cmd:busybox=1.37.0-r14".to_string()],
                datahash: Some("dba362ef".to_string()),
                checksum: "Q1p/ydDCbqw8aB8uA/M5rzEgEeRD4=".to_string(),
            },
            asset: ApkAsset {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id: 1,
                asset_id: 10,
                filename: "busybox-1.37.0-r14.apk".to_string(),
                url: "http://example.com/busybox.apk".to_string(),
                size: 512000,
                sha256: None,
            },
        };

        let serialized = package.serialize().to_string();
        similar_asserts::assert_eq!(
            serialized,
            "C:Q1p/ydDCbqw8aB8uA/M5rzEgEeRD4=\n\
             P:busybox\n\
             V:1.37.0-r14\n\
             A:x86_64\n\
             S:512000\n\
             I:817257\n\
             T:Size optimized toolbox of many common UNIX utilities\n\
             U:https://busybox.net/\n\
             L:GPL-2.0-only\n\
             o:busybox\n\
             m:Sören Tempel <soeren+alpine@soeren-tempel.net>\n\
             t:1763903404\n\
             D:so:libc.musl-x86_64.so.1\n\
             p:cmd:busybox=1.37.0-r14\n"
        );
    }

    // APK PackageSource tests

    #[tokio::test]
    async fn should_stream_apk_releases_with_assets() {
        use crate::domain::entity::{ApkAsset, ApkReleaseWithAssets};

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_stream_apk_releases_with_assets()
            .withf(|repo| repo == "owner/repo")
            .returning(|_repo| {
                Box::pin(async {
                    Ok(vec![ApkReleaseWithAssets {
                        release_id: 1,
                        repo_owner: "owner".to_string(),
                        repo_name: "repo".to_string(),
                        assets: vec![
                            ApkAsset {
                                repo_owner: "owner".to_string(),
                                repo_name: "repo".to_string(),
                                release_id: 1,
                                asset_id: 10,
                                filename: "pkg-1.0.0-r0.apk".to_string(),
                                url: "http://example.com/pkg-1.0.0-r0.apk".to_string(),
                                size: 2048,
                                sha256: None,
                            },
                            ApkAsset {
                                repo_owner: "owner".to_string(),
                                repo_name: "repo".to_string(),
                                release_id: 1,
                                asset_id: 11,
                                filename: "pkg-1.0.0-r0-aarch64.apk".to_string(),
                                url: "http://example.com/pkg-1.0.0-r0-aarch64.apk".to_string(),
                                size: 4096,
                                sha256: Some("abc123".to_string()),
                            },
                        ],
                    }])
                })
            });

        let releases = crate::domain::prelude::PackageSource::stream_apk_releases_with_assets(
            &mock_package_source,
            "owner/repo",
        )
        .await
        .unwrap();

        assert_eq!(releases.len(), 1);
        assert_eq!(releases[0].release_id, 1);
        assert_eq!(releases[0].assets.len(), 2);
        assert_eq!(releases[0].assets[0].filename, "pkg-1.0.0-r0.apk");
        assert_eq!(releases[0].assets[1].filename, "pkg-1.0.0-r0-aarch64.apk");
        assert_eq!(releases[0].assets[1].size, 4096);
    }

    #[tokio::test]
    async fn should_fetch_apk_asset() {
        use crate::domain::entity::ApkAsset;

        let mut mock_package_source = MockPackageSource::new();
        mock_package_source
            .expect_fetch_apk()
            .returning(|_asset| Box::pin(async { Ok(Some(temp_file::empty())) }));

        let asset = ApkAsset {
            repo_owner: "owner".to_string(),
            repo_name: "repo".to_string(),
            release_id: 1,
            asset_id: 10,
            filename: "pkg-1.0.0-r0.apk".to_string(),
            url: "http://example.com/pkg-1.0.0-r0.apk".to_string(),
            size: 2048,
            sha256: None,
        };

        let result =
            crate::domain::prelude::PackageSource::fetch_apk(&mock_package_source, &asset).await;
        assert!(result.is_ok());
    }
}
