use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    io::Write,
    marker::PhantomData,
    sync::Arc,
};

use anyhow::Context as _;
use flate2::{Compression, write::GzEncoder};

// md-5 and sha2 are on different digest versions, so each Digest trait must be
// imported for its own hasher.
use md5::Digest as _;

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

fn gzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

/// Core domain service for synchronizing APK packages from GitHub
/// and serving signed APKINDEX repositories.
#[derive(Clone, Debug)]
pub struct ApkRepositoryService<PS, AE, RSA, RT, APKS> {
    pub config: Arc<Config>,
    pub package_source: PS,
    pub apk_extractor: AE,
    pub rsa_signer: RSA,
    pub release_tracker: RT,
    pub apk_package_store: APKS,
}

impl<PS, AE, RSA, RT, APKS> ApkRepositoryService<PS, AE, RSA, RT, APKS>
where
    PS: prelude::PackageSource,
    AE: prelude::ApkMetadataExtractor,
    RSA: prelude::RsaSigner,
    RT: prelude::ReleaseTracker,
    APKS: prelude::ApkPackageStore,
{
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
        if let Some(package) = self
            .apk_package_store
            .find_apk_package_by_asset_id(asset.asset_id)
            .await?
        {
            tracing::debug!("apk package already known, using cached value");
            return Ok(Some(package));
        }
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

    #[tracing::instrument(skip(self))]
    async fn synchronize_apk_repo(&self, repo: &str) -> anyhow::Result<()> {
        tracing::info!("streaming apk releases for incremental sync");
        let releases = self
            .package_source
            .stream_apk_releases_with_assets(repo)
            .await?;

        if releases.is_empty() {
            return Ok(());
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
            return Ok(());
        }

        tracing::info!(
            unscanned_count = unscanned_releases.len(),
            "processing unscanned apk releases"
        );

        let releases_to_mark: Vec<prelude::ReleaseIdentifier> = unscanned_releases
            .iter()
            .map(|r| prelude::ReleaseIdentifier {
                repo_owner: r.repo_owner.clone(),
                repo_name: r.repo_name.clone(),
                release_id: r.release_id,
            })
            .collect();

        let mut packages_to_insert = Vec::new();
        for release in unscanned_releases {
            tracing::info!(
                release_id = release.release_id,
                assets = release.assets.len(),
                "processing apk release"
            );

            for asset in release.assets {
                if let Some(package) = self.handle_apk_package(asset).await? {
                    if RESERVED_APK_ARCHITECTURES.contains(&package.metadata.architecture.as_str())
                    {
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
                    packages_to_insert.push(package);
                }
            }
        }

        // Mark only after every asset is fetched so a failed download is retried;
        // it must still precede the insert (assets reference github_releases).
        self.release_tracker
            .mark_releases_scanned(prelude::ReleaseKind::Apk, &releases_to_mark)
            .await?;

        if !packages_to_insert.is_empty() {
            self.apk_package_store
                .insert_apk_packages(&packages_to_insert)
                .await?;
        }

        Ok(())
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

impl<PS, AE, RSA, RT, APKS> prelude::ApkRepositoryWriter
    for ApkRepositoryService<PS, AE, RSA, RT, APKS>
where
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
            if let Err(err) = self.synchronize_apk_repo(repo.as_str()).await {
                errors.push(format!("{repo}: {err:#}"));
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

impl<PS, AE, RSA, RT, APKS> prelude::ApkRepositoryReader
    for ApkRepositoryService<PS, AE, RSA, RT, APKS>
where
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
    async fn list_packages(&self, arch: &str) -> anyhow::Result<Vec<entity::Package>> {
        let Some(received) = self.release_storage.find_latest_release().await else {
            return Ok(Vec::new());
        };
        Ok(received
            .architectures
            .iter()
            .filter(|item| item.name == arch)
            .flat_map(|item| item.packages.iter())
            .cloned()
            .collect())
    }

    async fn release_metadata(&self) -> anyhow::Result<Option<entity::ReleaseMetadata>> {
        Ok(self.release_storage.find_latest_release().await)
    }

    /// Get the InRelease document: the Release metadata as an OpenPGP cleartext-signed message.
    async fn signed_release_metadata(&self) -> anyhow::Result<Option<String>> {
        let Some(metadata) = self.release_metadata().await? else {
            return Ok(None);
        };

        let metadata = metadata.serialize().to_string();
        let signed = self.pgp_cipher.sign_cleartext(metadata.as_str())?;
        Ok(Some(signed))
    }

    async fn release_gpg_signature(&self) -> anyhow::Result<Option<String>> {
        let Some(metadata) = self.release_metadata().await? else {
            return Ok(None);
        };

        let metadata = metadata.serialize().to_string();
        let signature = self.pgp_cipher.sign(metadata.as_str())?;
        Ok(Some(signature))
    }

    async fn package(&self, name: &str, filename: &str) -> anyhow::Result<Option<entity::Package>> {
        let Some(received) = self.release_storage.find_latest_release().await else {
            return Ok(None);
        };
        Ok(received
            .architectures
            .iter()
            .flat_map(|item| item.packages.iter())
            .find(|item| item.metadata.control.package == name && item.asset.filename == filename)
            .cloned())
    }

    async fn find_architecture_by_hash(
        &self,
        hash: &str,
    ) -> anyhow::Result<Option<prelude::ArchitectureHashMatch>> {
        let Some(received) = self.release_storage.find_latest_release().await else {
            return Ok(None);
        };
        for arch in &received.architectures {
            if arch.plain_sha256 == hash {
                return Ok(Some(prelude::ArchitectureHashMatch {
                    architecture: arch.name.clone(),
                    compressed: false,
                }));
            }
            if arch.compressed_sha256 == hash {
                return Ok(Some(prelude::ArchitectureHashMatch {
                    architecture: arch.name.clone(),
                    compressed: true,
                }));
            }
        }
        Ok(None)
    }

    async fn find_translation_by_hash(
        &self,
        hash: &str,
    ) -> anyhow::Result<Option<prelude::TranslationHashMatch>> {
        let Some(received) = self.release_storage.find_latest_release().await else {
            return Ok(None);
        };
        // Release lists Translation only when there are architectures.
        if received.architectures.is_empty() {
            return Ok(None);
        }
        let translation = &received.translation;
        let compressed = if translation.plain_sha256 == hash {
            false
        } else if translation.compressed_sha256 == hash {
            true
        } else {
            return Ok(None);
        };
        let content = entity::translation_content(&received.architectures);
        let body = if compressed {
            gzip(content.as_bytes()).context("unable to compress translation file")?
        } else {
            content.into_bytes()
        };
        Ok(Some(prelude::TranslationHashMatch { compressed, body }))
    }

    async fn translation_file(&self) -> anyhow::Result<String> {
        let Some(received) = self.release_storage.find_latest_release().await else {
            return Ok(String::new());
        };
        Ok(entity::translation_content(&received.architectures))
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

    async fn rebuild_release(&self) -> anyhow::Result<()> {
        let all_packages = self.package_store.list_all_packages().await?;
        let mut builder = ReleaseMetadataBuilder::new(self.config.clone());
        for package in all_packages {
            builder.insert(package);
        }
        let release = builder.build::<C>()?;
        self.release_storage.insert_release(release).await?;
        Ok(())
    }

    #[tracing::instrument(skip(self))]
    async fn synchronize_repo(&self, repo: &str) -> anyhow::Result<()> {
        tracing::info!("streaming releases for incremental sync");
        let releases = self
            .package_source
            .stream_releases_with_assets(repo)
            .await?;

        if releases.is_empty() {
            return Ok(());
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
            return Ok(());
        }

        tracing::info!(
            unscanned_count = unscanned_releases.len(),
            "processing unscanned releases"
        );

        // Collect identifiers for releases we're about to process
        let releases_to_mark: Vec<prelude::ReleaseIdentifier> = unscanned_releases
            .iter()
            .map(|r| prelude::ReleaseIdentifier {
                repo_owner: r.repo_owner.clone(),
                repo_name: r.repo_name.clone(),
                release_id: r.release_id,
            })
            .collect();

        // Process all assets and collect packages
        let mut packages_to_insert = Vec::new();
        for release in unscanned_releases {
            tracing::info!(
                release_id = release.release_id,
                assets = release.assets.len(),
                "processing release"
            );

            for asset in release.assets {
                if let Some(package) = self.handle_package(asset).await? {
                    packages_to_insert.push(package);
                }
            }
        }

        // Mark only after every asset is fetched so a failed download is retried;
        // it must still precede the insert (assets reference github_releases).
        self.release_tracker
            .mark_releases_scanned(prelude::ReleaseKind::Deb, &releases_to_mark)
            .await?;

        // Batch insert all packages
        if !packages_to_insert.is_empty() {
            self.package_store
                .insert_packages(&packages_to_insert)
                .await?;
        }

        Ok(())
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
        for repo in self.config.repositories.iter() {
            if let Err(err) = self.synchronize_repo(repo.as_str()).await {
                // The repository is prefixed only here, not by the failing call.
                errors.push(format!("{repo}: {err:#}"));
            }
        }

        // When every repo fails the published release is still current, unless none is stored:
        // that is a fresh install, so publish the empty one.
        let all_failed = !errors.is_empty() && errors.len() == self.config.repositories.len();
        if !all_failed || self.release_storage.find_latest_release().await.is_none() {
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
    architectures: HashMap<String, ArchitectureMetadataBuilder>,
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

    fn build<C: prelude::Clock>(mut self) -> anyhow::Result<entity::ReleaseMetadata> {
        // apt rejects a Release without hash entries, so an empty repository lists one empty architecture.
        if self.architectures.is_empty() {
            self.architectures
                .insert("amd64".into(), ArchitectureMetadataBuilder::default());
        }
        let architectures: Vec<entity::ArchitectureMetadata> = self
            .architectures
            .into_iter()
            .map(|(name, values)| values.build(name))
            .collect::<Result<_, _>>()?;

        let translation = entity::TranslationMetadata::from_architectures(&architectures)?;

        Ok(entity::ReleaseMetadata {
            origin: self.config.origin.clone(),
            label: self.config.label.clone(),
            suite: self.config.suite.clone(),
            version: self.config.version.clone(),
            codename: self.config.codename.clone(),
            date: C::now(),
            architectures,
            components: vec!["main".into()],
            description: self.config.description.clone(),
            translation,
        })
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

    fn build(self, name: String) -> anyhow::Result<entity::ArchitectureMetadata> {
        let mut plain_sha256_hasher = sha2::Sha256::new();
        let mut plain_md5_hasher = md5::Md5::new();
        let mut gz_encoder = GzEncoder::new(Vec::new(), Compression::default());

        let mut plain_size = 0u64;

        let mut packages = Vec::new();
        for (index, package) in self
            .packages
            .into_values()
            .flat_map(|versions| versions.into_values())
            .enumerate()
        {
            if index > 0 {
                plain_sha256_hasher.update(b"\n");
                plain_md5_hasher.update(b"\n");
                gz_encoder.write_all(b"\n")?;
                plain_size += 1;
            }
            let display = package.serialize().to_string();
            plain_size += display.len() as u64;
            plain_sha256_hasher.update(display.as_bytes());
            plain_md5_hasher.update(display.as_bytes());
            gz_encoder.write_all(display.as_bytes())?;
            packages.push(package);
        }

        let plain_sha256_hasher = plain_sha256_hasher.finalize();
        let plain_md5_hasher = plain_md5_hasher.finalize();

        let compressed = gz_encoder.finish()?;
        let compressed_md5_hasher = md5::Md5::digest(&compressed);
        let compressed_sha256_hasher = sha2::Sha256::digest(&compressed);

        Ok(entity::ArchitectureMetadata {
            name,
            plain_md5: hex::encode(plain_md5_hasher),
            plain_sha256: hex::encode(plain_sha256_hasher),
            plain_size,
            compressed_md5: hex::encode(compressed_md5_hasher),
            compressed_sha256: hex::encode(compressed_sha256_hasher),
            compressed_size: compressed.len() as u64,
            packages,
        })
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
    use std::collections::HashMap;
    use std::sync::Arc;

    #[test]
    fn should_default_to_stable_when_suite_is_omitted() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.suite, "stable");
        let config: Config = toml::from_str("suite = \"Stable\"").unwrap();
        assert_eq!(config.suite, "Stable");
    }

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
            .build::<UniqueClock>()
            .unwrap();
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
        let release_metadata = builder.build::<UniqueClock>().unwrap();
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
        let release_metadata = builder.build::<UniqueClock>().unwrap();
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
        mock_release_tracker
            .expect_mark_releases_scanned()
            .returning(|_, _| Box::pin(async { Ok(()) }));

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
            .expect_insert_packages()
            .returning(|_| Box::pin(async { Ok(()) }));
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
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: mock_deb_extractor,
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: mock_release_tracker,
            package_store: mock_package_store,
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
            package_source: mock_package_source,
            release_storage,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: mock_package_store,
        }
    }

    #[tokio::test]
    async fn should_publish_empty_release_when_every_repository_fails_on_fresh_install() {
        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_find_latest_release()
            .times(1)
            .returning(|| Box::pin(async { None }));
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
        let existing = crate::domain::entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::Utc::now(),
            architectures: vec![],
            components: vec!["main".to_string()],
            description: "Test repo".into(),
            translation: Default::default(),
        };
        mock_release_store
            .expect_find_latest_release()
            .returning(move || {
                let existing = existing.clone();
                Box::pin(async move { Some(existing) })
            });
        mock_release_store.expect_insert_release().times(0);

        let service = single_failing_repository_service(mock_release_store);
        let result = AptRepositoryWriter::synchronize(&service).await;
        assert!(result.is_err());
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
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: mock_package_store,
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
            package_source: mock_package_source,
            release_storage: MockReleaseStore::new(),
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: mock_package_store,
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
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: mock_package_store,
        };
        let err = AptRepositoryWriter::synchronize(&service)
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(err, "synchronization failed: release rebuild: disk full");
    }

    // AptRepositoryReader tests

    #[tokio::test]
    async fn should_do_list_packages_successfully() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        let package = crate::domain::entity::Package {
            metadata: PackageMetadata {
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
            },
            asset: DebAsset {
                repo_owner: "owner".to_string(),
                repo_name: "testrepo".to_string(),
                release_id: 1,
                asset_id: 1,
                filename: "pkg_1.0.0_amd64.deb".to_string(),
                url: "http://example.com/pkg_1.0.0_amd64.deb".to_string(),
                size: 1234,
                sha256: Some("deadbeef".to_string()),
            },
        };
        let arch_meta = crate::domain::entity::ArchitectureMetadata {
            name: "amd64".to_string(),
            plain_md5: "md5".to_string(),
            plain_sha256: "sha256".to_string(),
            plain_size: 1,
            compressed_md5: "md5".to_string(),
            compressed_sha256: "sha256".to_string(),
            compressed_size: 1,
            packages: vec![package.clone()],
        };
        let release_meta = crate::domain::entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::Utc::now(),
            architectures: vec![arch_meta],
            components: vec!["main".to_string()],
            description: "Test repo".into(),
            translation: Default::default(),
        };
        mock_release_store
            .expect_find_latest_release()
            .returning(move || {
                let release_meta = release_meta.clone();
                Box::pin(async move { Some(release_meta) })
            });

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };
        let result =
            crate::domain::prelude::AptRepositoryReader::list_packages(&service, "amd64").await;
        assert!(result.is_ok());
        let pkgs = result.unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].metadata.control.package, "pkg");
    }

    #[tokio::test]
    async fn should_do_list_packages_empty() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_find_latest_release()
            .returning(|| Box::pin(async { None }));

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };
        let result =
            crate::domain::prelude::AptRepositoryReader::list_packages(&service, "amd64").await;
        assert!(result.is_ok());
        let pkgs = result.unwrap();
        assert_eq!(pkgs.len(), 0);
    }

    #[tokio::test]
    async fn should_do_release_metadata_successfully() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        let release_meta = crate::domain::entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::Utc::now(),
            architectures: vec![],
            components: vec!["main".to_string()],
            description: "Test repo".into(),
            translation: Default::default(),
        };
        mock_release_store
            .expect_find_latest_release()
            .returning(move || {
                let release_meta = release_meta.clone();
                Box::pin(async move { Some(release_meta) })
            });

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };
        let result = crate::domain::prelude::AptRepositoryReader::release_metadata(&service).await;
        assert!(result.is_ok());
        let meta = result.unwrap().unwrap();
        assert_eq!(meta.origin, "TestOrigin");
    }

    #[tokio::test]
    async fn should_do_release_metadata_not_found() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_find_latest_release()
            .returning(|| Box::pin(async { None }));

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };
        let result = crate::domain::prelude::AptRepositoryReader::release_metadata(&service).await;
        assert!(matches!(result, Ok(None)));
    }

    #[tokio::test]
    async fn should_do_release_gpg_signature_successfully() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        let release_meta = crate::domain::entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::Utc::now(),
            architectures: vec![],
            components: vec!["main".to_string()],
            description: "Test repo".into(),
            translation: Default::default(),
        };
        mock_release_store
            .expect_find_latest_release()
            .returning(move || {
                let release_meta = release_meta.clone();
                Box::pin(async move { Some(release_meta) })
            });

        let mut mock_pgp_cipher = MockPGPCipher::new();
        mock_pgp_cipher
            .expect_sign()
            .returning(|_| Ok("SIGNATURE".to_string()));

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: mock_pgp_cipher,
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };
        let result =
            crate::domain::prelude::AptRepositoryReader::release_gpg_signature(&service).await;
        assert!(result.is_ok());
        let signature = result.unwrap().unwrap();
        assert_eq!(signature, "SIGNATURE");
    }

    #[tokio::test]
    async fn should_return_cleartext_signed_inrelease() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        let release_meta = crate::domain::entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::Utc::now(),
            architectures: vec![],
            components: vec!["main".to_string()],
            description: "Test repo".into(),
            translation: Default::default(),
        };
        mock_release_store
            .expect_find_latest_release()
            .returning(move || {
                let release_meta = release_meta.clone();
                Box::pin(async move { Some(release_meta) })
            });

        let mut mock_pgp_cipher = MockPGPCipher::new();
        mock_pgp_cipher.expect_sign_cleartext().returning(|_| {
            Ok(
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nBODY\n-----BEGIN PGP SIGNATURE-----\n\nSIG\n-----END PGP SIGNATURE-----\n"
                    .to_string(),
            )
        });

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: mock_pgp_cipher,
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };
        let result =
            crate::domain::prelude::AptRepositoryReader::signed_release_metadata(&service).await;
        assert!(result.is_ok());
        let signed = result.unwrap().unwrap();
        assert_eq!(
            signed,
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nBODY\n-----BEGIN PGP SIGNATURE-----\n\nSIG\n-----END PGP SIGNATURE-----\n"
        );
    }

    #[tokio::test]
    async fn should_do_release_gpg_signature_not_found() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_find_latest_release()
            .returning(|| Box::pin(async { None }));

        let mock_pgp_cipher = MockPGPCipher::new();

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: mock_pgp_cipher,
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };
        let result =
            crate::domain::prelude::AptRepositoryReader::release_gpg_signature(&service).await;
        assert!(matches!(result, Ok(None)));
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
        // mark_releases_scanned should only be called for release 2
        mock_release_tracker
            .expect_mark_releases_scanned()
            .withf(|_, releases| releases.len() == 1 && releases[0].release_id == 2)
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));

        let mut mock_package_store = MockPackageStore::new();
        // find_package_by_asset_id should be called for the new package (release 2, asset 200)
        mock_package_store
            .expect_find_package_by_asset_id()
            .withf(|id| *id == 200)
            .times(1)
            .returning(|_| Box::pin(async { None }));
        // insert_packages should only be called for the new package
        mock_package_store
            .expect_insert_packages()
            .withf(|packages| packages.len() == 1)
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));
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
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: mock_deb_extractor,
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: mock_release_tracker,
            package_store: mock_package_store,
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
            package_source: mock_package_source,
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: mock_release_tracker,
            package_store: mock_package_store,
        };

        AptRepositoryWriter::synchronize(&service).await.unwrap();
    }

    // find_architecture_by_hash tests

    #[tokio::test]
    async fn should_find_architecture_by_plain_hash() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        let arch_meta = crate::domain::entity::ArchitectureMetadata {
            name: "amd64".to_string(),
            plain_md5: "plainmd5".to_string(),
            plain_sha256: "plainsha256".to_string(),
            plain_size: 100,
            compressed_md5: "compressedmd5".to_string(),
            compressed_sha256: "compressedsha256".to_string(),
            compressed_size: 50,
            packages: vec![],
        };
        let release_meta = crate::domain::entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::Utc::now(),
            architectures: vec![arch_meta],
            components: vec!["main".to_string()],
            description: "Test repo".into(),
            translation: Default::default(),
        };
        mock_release_store
            .expect_find_latest_release()
            .returning(move || {
                let release_meta = release_meta.clone();
                Box::pin(async move { Some(release_meta) })
            });

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };

        let result = crate::domain::prelude::AptRepositoryReader::find_architecture_by_hash(
            &service,
            "plainsha256",
        )
        .await;
        assert!(result.is_ok());
        let hash_match = result.unwrap().unwrap();
        assert_eq!(hash_match.architecture, "amd64");
        assert!(!hash_match.compressed);
    }

    #[tokio::test]
    async fn should_find_translation_by_hash_when_release_lists_translation() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });
        let arch_meta = crate::domain::entity::ArchitectureMetadata {
            name: "amd64".to_string(),
            plain_md5: "plainmd5".to_string(),
            plain_sha256: "plainsha256".to_string(),
            plain_size: 100,
            compressed_md5: "compressedmd5".to_string(),
            compressed_sha256: "compressedsha256".to_string(),
            compressed_size: 50,
            packages: vec![],
        };
        let release_meta = crate::domain::entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::Utc::now(),
            architectures: vec![arch_meta],
            components: vec!["main".to_string()],
            description: "Test repo".into(),
            translation: crate::domain::entity::TranslationMetadata {
                plain_sha256: "trplain".into(),
                compressed_sha256: "trgz".into(),
                ..Default::default()
            },
        };

        async fn lookup(
            config: &Arc<Config>,
            release: &crate::domain::entity::ReleaseMetadata,
            hash: &str,
        ) -> Option<bool> {
            let release = release.clone();
            let mut mock_release_store = MockReleaseStore::new();
            mock_release_store
                .expect_find_latest_release()
                .returning(move || {
                    let release = release.clone();
                    Box::pin(async move { Some(release) })
                });
            let service = AptRepositoryService {
                config: config.clone(),
                clock: PhantomData::<UniqueClock>,
                package_source: MockPackageSource::new(),
                release_storage: mock_release_store,
                deb_extractor: MockDebMetadataExtractor::new(),
                pgp_cipher: MockPGPCipher::new(),
                release_tracker: MockReleaseTracker::new(),
                package_store: MockPackageStore::new(),
            };
            crate::domain::prelude::AptRepositoryReader::find_translation_by_hash(&service, hash)
                .await
                .unwrap()
                .map(|found| found.compressed)
        }

        assert_eq!(
            lookup(&config, &release_meta, "trplain").await,
            Some(false),
            "plain Translation-en hash"
        );
        assert_eq!(
            lookup(&config, &release_meta, "trgz").await,
            Some(true),
            "Translation-en.gz hash"
        );
        assert_eq!(
            lookup(&config, &release_meta, "compressedsha256").await,
            None,
            "Packages hash must not match Translation"
        );
        assert_eq!(
            lookup(&config, &release_meta, "unknown").await,
            None,
            "unknown hash"
        );
        let mut no_architectures = release_meta.clone();
        no_architectures.architectures.clear();
        assert_eq!(
            lookup(&config, &no_architectures, "trplain").await,
            None,
            "Translation not listed in Release when there are no architectures"
        );
    }

    #[tokio::test]
    async fn should_serve_translation_matching_release_whatever_the_architecture_and_version_order()
    {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });
        let package = |name: &str, version: &str, arch: &str, description: &str| Package {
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
        };
        let mut builder = ReleaseMetadataBuilder::new(config.clone());
        builder.insert(package("tool", "1.0", "amd64", "Amd64 old tool"));
        builder.insert(package("tool", "2.0", "amd64", "Amd64 new tool"));
        builder.insert(package("tool", "1.0", "arm64", "Arm64 tool"));
        builder.insert(package("zeta", "1.0", "amd64", "Zeta tool"));
        builder.insert(package("zeta", "1.0", "arm64", "Zeta tool"));
        let built = builder.build::<UniqueClock>().unwrap();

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
            let mut mock_release_store = MockReleaseStore::new();
            mock_release_store
                .expect_find_latest_release()
                .returning(move || {
                    let variant = variant.clone();
                    Box::pin(async move { Some(variant) })
                });
            let service = AptRepositoryService {
                config: config.clone(),
                clock: PhantomData::<UniqueClock>,
                package_source: MockPackageSource::new(),
                release_storage: mock_release_store,
                deb_extractor: MockDebMetadataExtractor::new(),
                pgp_cipher: MockPGPCipher::new(),
                release_tracker: MockReleaseTracker::new(),
                package_store: MockPackageStore::new(),
            };

            let served = crate::domain::prelude::AptRepositoryReader::translation_file(&service)
                .await
                .unwrap();

            assert!(
                served.contains("Description-en: Amd64 old tool"),
                "{label}: {served}"
            );
            assert!(!served.contains("Amd64 new tool"), "{label}: {served}");
            assert!(!served.contains("Arm64 tool"), "{label}: {served}");
            assert_eq!(
                hex::encode(sha2::Sha256::digest(served.as_bytes())),
                built.translation.plain_sha256,
                "{label}: plain hash"
            );
            assert_eq!(
                served.len() as u64,
                built.translation.plain_size,
                "{label}: plain size"
            );
            assert_eq!(
                hex::encode(sha2::Sha256::digest(gzip(served.as_bytes()).unwrap())),
                built.translation.compressed_sha256,
                "{label}: compressed hash"
            );
        }
    }

    #[tokio::test]
    async fn should_find_architecture_by_compressed_hash() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        let arch_meta = crate::domain::entity::ArchitectureMetadata {
            name: "arm64".to_string(),
            plain_md5: "plainmd5".to_string(),
            plain_sha256: "plainsha256".to_string(),
            plain_size: 100,
            compressed_md5: "compressedmd5".to_string(),
            compressed_sha256: "compressedsha256".to_string(),
            compressed_size: 50,
            packages: vec![],
        };
        let release_meta = crate::domain::entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::Utc::now(),
            architectures: vec![arch_meta],
            components: vec!["main".to_string()],
            description: "Test repo".into(),
            translation: Default::default(),
        };
        mock_release_store
            .expect_find_latest_release()
            .returning(move || {
                let release_meta = release_meta.clone();
                Box::pin(async move { Some(release_meta) })
            });

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };

        let result = crate::domain::prelude::AptRepositoryReader::find_architecture_by_hash(
            &service,
            "compressedsha256",
        )
        .await;
        assert!(result.is_ok());
        let hash_match = result.unwrap().unwrap();
        assert_eq!(hash_match.architecture, "arm64");
        assert!(hash_match.compressed);
    }

    #[tokio::test]
    async fn should_return_none_for_unknown_hash() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        let arch_meta = crate::domain::entity::ArchitectureMetadata {
            name: "amd64".to_string(),
            plain_md5: "plainmd5".to_string(),
            plain_sha256: "plainsha256".to_string(),
            plain_size: 100,
            compressed_md5: "compressedmd5".to_string(),
            compressed_sha256: "compressedsha256".to_string(),
            compressed_size: 50,
            packages: vec![],
        };
        let release_meta = crate::domain::entity::ReleaseMetadata {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            date: chrono::Utc::now(),
            architectures: vec![arch_meta],
            components: vec!["main".to_string()],
            description: "Test repo".into(),
            translation: Default::default(),
        };
        mock_release_store
            .expect_find_latest_release()
            .returning(move || {
                let release_meta = release_meta.clone();
                Box::pin(async move { Some(release_meta) })
            });

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };

        let result = crate::domain::prelude::AptRepositoryReader::find_architecture_by_hash(
            &service,
            "unknownhash",
        )
        .await;
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[tokio::test]
    async fn should_return_none_when_no_release() {
        let config = Arc::new(Config {
            origin: "TestOrigin".into(),
            label: "TestLabel".into(),
            suite: "test".into(),
            version: "0.1.0".into(),
            codename: "testcode".into(),
            description: "Test repo".into(),
            repositories: vec!["testrepo".to_string()],
        });

        let mut mock_release_store = MockReleaseStore::new();
        mock_release_store
            .expect_find_latest_release()
            .returning(|| Box::pin(async { None }));

        let service = AptRepositoryService {
            config,
            clock: PhantomData::<UniqueClock>,
            package_source: MockPackageSource::new(),
            release_storage: mock_release_store,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::new(),
            release_tracker: MockReleaseTracker::new(),
            package_store: MockPackageStore::new(),
        };

        let result = crate::domain::prelude::AptRepositoryReader::find_architecture_by_hash(
            &service, "anyhash",
        )
        .await;
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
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
        mock_release_tracker
            .expect_mark_releases_scanned()
            .returning(|_, _| Box::pin(async { Ok(()) }));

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
            .expect_insert_apk_packages()
            .withf(|packages| packages.len() == 1 && packages[0].metadata.name == "pkg")
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = ApkRepositoryService {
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
        mock_release_tracker
            .expect_mark_releases_scanned()
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));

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
            .expect_insert_apk_packages()
            .withf(|packages| {
                packages.len() == 2
                    && packages[0].asset.asset_id == 12
                    && packages[0].metadata.architecture == "Dists"
                    && packages[1].asset.asset_id == 13
                    && packages[1].metadata.architecture == "x86_64"
            })
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = ApkRepositoryService {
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
        mock_release_tracker
            .expect_mark_releases_scanned()
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));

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
        mock_apk_store.expect_insert_apk_packages().times(0);

        let service = ApkRepositoryService {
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
        mock_release_tracker
            .expect_mark_releases_scanned()
            .withf(|_, releases| releases.len() == 1 && releases[0].release_id == 2)
            .times(1)
            .returning(|_, _| Box::pin(async { Ok(()) }));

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
            .expect_insert_apk_packages()
            .withf(|packages| packages.len() == 1)
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = ApkRepositoryService {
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
        mock_release_tracker
            .expect_mark_releases_scanned()
            .returning(|_, _| Box::pin(async { Ok(()) }));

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
            .expect_insert_apk_packages()
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));

        let service = ApkRepositoryService {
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

    fn noisy_package(name: &str, seed: u64) -> Package {
        let mut state = seed;
        let mut noise = String::new();
        while noise.len() < 1_000_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            noise.push_str(&format!("{state:016x}"));
        }
        Package {
            metadata: PackageMetadata {
                control: PackageControl {
                    package: name.to_string(),
                    version: "1.0.0".to_string(),
                    section: None,
                    priority: "optional".to_string(),
                    architecture: "amd64".to_string(),
                    maintainer: "Tester <test@example.com>".to_string(),
                    description: vec![noise],
                    others: HashMap::new(),
                },
                file: FileMetadata {
                    size: 1,
                    sha256: "deadbeef".to_string(),
                },
            },
            asset: DebAsset {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id: 1,
                asset_id: seed,
                filename: format!("{name}_1.0.0_amd64.deb"),
                url: "https://example.com/pkg.deb".to_string(),
                size: 1,
                sha256: None,
            },
        }
    }

    #[test]
    fn should_hash_the_whole_packages_text_when_compressing_large_input() {
        use std::io::Write;

        let mut builder = ArchitectureMetadataBuilder::default();
        for (index, name) in ["a", "b", "c", "d"].into_iter().enumerate() {
            builder.insert(noisy_package(name, index as u64 + 1));
        }
        let metadata = builder.build("amd64".to_string()).unwrap();

        let text = metadata
            .packages
            .iter()
            .map(|package| package.serialize().to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(text.as_bytes()).unwrap();
        let expected = encoder.finish().unwrap();

        assert_eq!(
            metadata.compressed_sha256,
            hex::encode(sha2::Sha256::digest(&expected))
        );
    }
}
