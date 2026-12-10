use chrono::{DateTime, Utc};

use super::entity::*;

pub trait AptRepositoryWriter: Send + Sync + 'static {
    fn synchronize(&self) -> impl Future<Output = anyhow::Result<()>> + Send;
}

/// Represents a logical APT repository (suite/component/arch).
pub trait AptRepositoryReader: Send + Sync + 'static {
    /// List all available packages for a given architecture.
    fn list_packages(
        &self,
        arch: &str,
    ) -> impl Future<Output = anyhow::Result<Vec<Package>>> + Send;

    /// Get the Release metadata for the repository.
    fn release_metadata(
        &self,
    ) -> impl Future<Output = anyhow::Result<Option<ReleaseMetadata>>> + Send;

    /// Get the InRelease document: the Release metadata as an OpenPGP cleartext-signed message.
    fn signed_release_metadata(
        &self,
    ) -> impl Future<Output = anyhow::Result<Option<String>>> + Send;

    /// Get the signature of the Release file.
    fn release_gpg_signature(&self) -> impl Future<Output = anyhow::Result<Option<String>>> + Send;

    /// Get the Packages file content for a given architecture.
    fn packages_file(&self, arch: &str) -> impl Future<Output = anyhow::Result<String>> + Send {
        async {
            Ok(super::entity::packages_content(
                &self.list_packages(arch).await?,
            ))
        }
    }

    /// Get the Translation-en file content.
    /// Returns the translation entries for all unique packages across all architectures.
    fn translation_file(&self) -> impl Future<Output = anyhow::Result<String>> + Send;

    /// Get the package for a given package name and filename
    fn package(
        &self,
        name: &str,
        filename: &str,
    ) -> impl Future<Output = anyhow::Result<Option<Package>>> + Send;

    /// Find architecture metadata by hash (SHA256) for by-hash support. The match carries the
    /// bytes served under the hash, built from the release that matched it.
    fn find_architecture_by_hash(
        &self,
        hash: &str,
    ) -> impl Future<Output = anyhow::Result<Option<ArchitectureHashMatch>>> + Send;

    /// Find the Translation-en file by hash (SHA256), plain or compressed. The match carries
    /// the bytes served under the hash, built from the release that matched it.
    fn find_translation_by_hash(
        &self,
        hash: &str,
    ) -> impl Future<Output = anyhow::Result<Option<TranslationHashMatch>>> + Send;
}

/// Represents a match found when looking up an architecture by hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchitectureHashMatch {
    /// The architecture name (e.g., "amd64", "arm64")
    pub architecture: String,
    /// Whether the hash matched the compressed (.gz) variant
    pub compressed: bool,
    /// The bytes served under the hash, built from the release that matched it
    pub body: Vec<u8>,
}

/// Represents a match found when looking up the Translation-en file by hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslationHashMatch {
    /// Whether the hash matched the compressed (.gz) variant
    pub compressed: bool,
    /// The bytes served under the hash, built from the release that matched it
    pub body: Vec<u8>,
}

#[cfg(test)]
mockall::mock! {
    pub AptRepositoryService {}

    impl Clone for AptRepositoryService {
        fn clone(&self) -> Self;
    }

    impl AptRepositoryReader for AptRepositoryService {
        /// List all available packages for a given architecture.
        fn list_packages(
            &self,
            arch: &str,
        ) -> impl Future<Output = anyhow::Result<Vec<Package>>> + Send;

        /// Get the Release metadata for the repository.
        fn release_metadata(&self) -> impl Future<Output = anyhow::Result<Option<ReleaseMetadata>>> + Send;

        /// Get the InRelease document: the Release metadata as an OpenPGP cleartext-signed message.
        fn signed_release_metadata(&self) -> impl Future<Output = anyhow::Result<Option<String>>> + Send;

        /// Get the signature of the Release file.
        fn release_gpg_signature(&self) -> impl Future<Output = anyhow::Result<Option<String>>> + Send;

        /// Get the Packages file content for a given architecture.
        fn packages_file(&self, arch: &str) -> impl Future<Output = anyhow::Result<String>> + Send;

        /// Get the Translation-en file content.
        fn translation_file(&self) -> impl Future<Output = anyhow::Result<String>> + Send;

        /// Get the package for a given package name and filename
        fn package(
            &self,
            name: &str,
            filename: &str,
        ) -> impl Future<Output = anyhow::Result<Option<Package>>> + Send;

        /// Find architecture metadata by hash (SHA256) for by-hash support. The match carries the
        /// bytes served under the hash, built from the release that matched it.
        fn find_architecture_by_hash(
            &self,
            hash: &str,
        ) -> impl Future<Output = anyhow::Result<Option<ArchitectureHashMatch>>> + Send;

        /// Find the Translation-en file by hash (SHA256), plain or compressed. The match carries
        /// the bytes served under the hash, built from the release that matched it.
        fn find_translation_by_hash(
            &self,
            hash: &str,
        ) -> impl Future<Output = anyhow::Result<Option<TranslationHashMatch>>> + Send;
    }
}

/// Extracts control metadata from a .deb file.
pub trait DebMetadataExtractor: Send + Sync + 'static {
    /// Given a .deb file, extract control fields.
    fn extract_metadata(
        &self,
        path: &std::path::Path,
    ) -> impl Future<Output = anyhow::Result<PackageMetadata>> + Send;
}

#[cfg(test)]
mockall::mock! {
    pub DebMetadataExtractor {}

    impl Clone for DebMetadataExtractor {
        fn clone(&self) -> Self;
    }

    impl DebMetadataExtractor for DebMetadataExtractor {
        fn extract_metadata(
            &self,
            path: &std::path::Path,
        ) -> impl Future<Output = anyhow::Result<PackageMetadata>> + Send;
    }
}

/// Abstracts the source of .deb packages (e.g., GitHub Releases).
pub trait PackageSource: Send + Sync + 'static {
    /// Download a .deb asset. `None` when the asset is permanently gone (HTTP 404 or 410).
    /// `Err` when the download fails or its length differs from the asset's `size`.
    fn fetch_deb(
        &self,
        asset: &DebAsset,
    ) -> impl Future<Output = anyhow::Result<Option<temp_file::TempFile>>> + Send;

    /// Stream releases with their .deb assets for incremental processing.
    fn stream_releases_with_assets(
        &self,
        repo: &str,
    ) -> impl Future<Output = anyhow::Result<Vec<ReleaseWithAssets>>> + Send;

    /// Download an .apk asset. `None` when the asset is permanently gone (HTTP 404 or 410).
    /// `Err` when the download fails or its length differs from the asset's `size`.
    fn fetch_apk(
        &self,
        asset: &ApkAsset,
    ) -> impl Future<Output = anyhow::Result<Option<temp_file::TempFile>>> + Send;

    /// Stream releases with their .apk assets for incremental processing.
    fn stream_apk_releases_with_assets(
        &self,
        repo: &str,
    ) -> impl Future<Output = anyhow::Result<Vec<ApkReleaseWithAssets>>> + Send;
}

#[cfg(test)]
mockall::mock! {
    pub PackageSource {}

    impl Clone for PackageSource {
        fn clone(&self) -> Self;
    }

    impl PackageSource for PackageSource {
        fn fetch_deb(
            &self,
            asset: &DebAsset,
        ) -> impl Future<Output = anyhow::Result<Option<temp_file::TempFile>>> + Send;
        fn stream_releases_with_assets(
            &self,
            repo: &str,
        ) -> impl Future<Output = anyhow::Result<Vec<ReleaseWithAssets>>> + Send;
        fn fetch_apk(
            &self,
            asset: &ApkAsset,
        ) -> impl Future<Output = anyhow::Result<Option<temp_file::TempFile>>> + Send;
        fn stream_apk_releases_with_assets(
            &self,
            repo: &str,
        ) -> impl Future<Output = anyhow::Result<Vec<ApkReleaseWithAssets>>> + Send;
    }
}

/// Caches package metadata and assets.
pub trait ReleaseStore: Send + Sync + 'static {
    /// A failed save returns the error and leaves the latest release unchanged.
    fn insert_release(
        &self,
        entry: ReleaseMetadata,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
    fn find_latest_release(&self) -> impl Future<Output = Option<ReleaseMetadata>> + Send;
}

#[cfg(test)]
mockall::mock! {
    pub ReleaseStore {}

    impl Clone for ReleaseStore {
        fn clone(&self) -> Self;
    }

    impl ReleaseStore for ReleaseStore {
        fn insert_release(&self, entry: ReleaseMetadata)
            -> impl Future<Output = anyhow::Result<()>> + Send;
        fn find_latest_release(&self) -> impl Future<Output = Option<ReleaseMetadata>> + Send;
    }
}

/// Identifies a GitHub release by its owner, name, and ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReleaseIdentifier {
    pub repo_owner: String,
    pub repo_name: String,
    pub release_id: u64,
}

/// Package format a release is scanned for; each format is tracked independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseKind {
    Deb,
    Apk,
}

impl ReleaseKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deb => "deb",
            Self::Apk => "apk",
        }
    }
}

/// Tracks which GitHub releases have been scanned.
pub trait ReleaseTracker: Send + Sync + 'static {
    /// Check which releases from a batch have already been scanned.
    /// Returns a set of release IDs that have been scanned.
    fn filter_scanned_releases(
        &self,
        kind: ReleaseKind,
        releases: &[ReleaseIdentifier],
    ) -> impl Future<Output = anyhow::Result<std::collections::HashSet<u64>>> + Send;

    /// Mark multiple releases as scanned in a single batch operation.
    fn mark_releases_scanned(
        &self,
        kind: ReleaseKind,
        releases: &[ReleaseIdentifier],
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

#[cfg(test)]
mockall::mock! {
    pub ReleaseTracker {}

    impl Clone for ReleaseTracker {
        fn clone(&self) -> Self;
    }

    impl ReleaseTracker for ReleaseTracker {
        fn filter_scanned_releases(
            &self,
            kind: ReleaseKind,
            releases: &[ReleaseIdentifier],
        ) -> impl Future<Output = anyhow::Result<std::collections::HashSet<u64>>> + Send;

        fn mark_releases_scanned(
            &self,
            kind: ReleaseKind,
            releases: &[ReleaseIdentifier],
        ) -> impl Future<Output = anyhow::Result<()>> + Send;
    }
}

/// Stores individual packages for incremental updates.
pub trait PackageStore: Send + Sync + 'static {
    /// Insert multiple packages into storage in a single batch operation.
    fn insert_packages(
        &self,
        packages: &[Package],
    ) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Find a package by its asset ID.
    fn find_package_by_asset_id(
        &self,
        asset_id: u64,
    ) -> impl Future<Output = Option<Package>> + Send;

    /// Get all packages for building ReleaseMetadata.
    fn list_all_packages(&self) -> impl Future<Output = anyhow::Result<Vec<Package>>> + Send;
}

#[cfg(test)]
mockall::mock! {
    pub PackageStore {}

    impl Clone for PackageStore {
        fn clone(&self) -> Self;
    }

    impl PackageStore for PackageStore {
        fn insert_packages(
            &self,
            packages: &[Package],
        ) -> impl Future<Output = anyhow::Result<()>> + Send;

        fn find_package_by_asset_id(
            &self,
            asset_id: u64,
        ) -> impl Future<Output = Option<Package>> + Send;

        fn list_all_packages(&self) -> impl Future<Output = anyhow::Result<Vec<Package>>> + Send;
    }
}

pub trait Clock: Send + Sync + 'static {
    fn now() -> DateTime<Utc>;
}

impl Clock for chrono::Utc {
    fn now() -> DateTime<Utc> {
        Utc::now()
    }
}

#[cfg(test)]
mockall::mock! {
    pub Clock {}

    impl Clock for Clock {
        fn now() -> chrono::DateTime<chrono::Utc>;
    }
}

pub trait PGPCipher: Send + Sync + 'static {
    fn sign(&self, data: &str) -> anyhow::Result<String>;

    /// Produce a full OpenPGP Cleartext Signature Framework document
    /// (BEGIN PGP SIGNED MESSAGE header, Hash armor header, dash-escaped
    /// body, and the armored signature) for the given data.
    fn sign_cleartext(&self, data: &str) -> anyhow::Result<String>;
}

#[cfg(test)]
mockall::mock! {
    pub PGPCipher {}

    impl PGPCipher for PGPCipher {
        fn sign(&self, data: &str) -> anyhow::Result<String>;
        fn sign_cleartext(&self, data: &str) -> anyhow::Result<String>;
    }
}

/// Synchronizes APK packages from upstream sources.
pub trait ApkRepositoryWriter: Send + Sync + 'static {
    fn synchronize(&self) -> impl Future<Output = anyhow::Result<()>> + Send;
}

/// Serves an APK repository (APKINDEX and package lookups).
pub trait ApkRepositoryReader: Send + Sync + 'static {
    /// Get the signed APKINDEX.tar.gz content for a given architecture.
    fn apk_index(&self, arch: &str) -> impl Future<Output = anyhow::Result<Vec<u8>>> + Send;

    /// Find an APK package by architecture and filename for download redirect.
    fn apk_package(
        &self,
        arch: &str,
        filename: &str,
    ) -> impl Future<Output = anyhow::Result<Option<ApkPackage>>> + Send;
}

#[cfg(test)]
mockall::mock! {
    pub ApkRepositoryService {}

    impl Clone for ApkRepositoryService {
        fn clone(&self) -> Self;
    }

    impl ApkRepositoryReader for ApkRepositoryService {
        fn apk_index(&self, arch: &str) -> impl Future<Output = anyhow::Result<Vec<u8>>> + Send;

        fn apk_package(
            &self,
            arch: &str,
            filename: &str,
        ) -> impl Future<Output = anyhow::Result<Option<ApkPackage>>> + Send;
    }
}

/// Extracts metadata from an `.apk` file's `.PKGINFO`.
pub trait ApkMetadataExtractor: Send + Sync + 'static {
    /// Given an `.apk` file, extract package metadata.
    fn extract_metadata(
        &self,
        path: &std::path::Path,
    ) -> impl Future<Output = anyhow::Result<ApkMetadata>> + Send;
}

#[cfg(test)]
mockall::mock! {
    pub ApkMetadataExtractor {}

    impl Clone for ApkMetadataExtractor {
        fn clone(&self) -> Self;
    }

    impl ApkMetadataExtractor for ApkMetadataExtractor {
        fn extract_metadata(
            &self,
            path: &std::path::Path,
        ) -> impl Future<Output = anyhow::Result<ApkMetadata>> + Send;
    }
}

/// Stores APK packages for incremental updates.
pub trait ApkPackageStore: Send + Sync + 'static {
    /// Insert multiple APK packages in a single batch operation.
    fn insert_apk_packages(
        &self,
        packages: &[ApkPackage],
    ) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Find an APK package by its GitHub asset ID.
    fn find_apk_package_by_asset_id(
        &self,
        asset_id: u64,
    ) -> impl Future<Output = anyhow::Result<Option<ApkPackage>>> + Send;

    /// Get all APK packages for building the APKINDEX.
    fn list_all_apk_packages(&self)
    -> impl Future<Output = anyhow::Result<Vec<ApkPackage>>> + Send;
}

#[cfg(test)]
mockall::mock! {
    pub ApkPackageStore {}

    impl Clone for ApkPackageStore {
        fn clone(&self) -> Self;
    }

    impl ApkPackageStore for ApkPackageStore {
        fn insert_apk_packages(
            &self,
            packages: &[ApkPackage],
        ) -> impl Future<Output = anyhow::Result<()>> + Send;

        fn find_apk_package_by_asset_id(
            &self,
            asset_id: u64,
        ) -> impl Future<Output = anyhow::Result<Option<ApkPackage>>> + Send;

        fn list_all_apk_packages(
            &self,
        ) -> impl Future<Output = anyhow::Result<Vec<ApkPackage>>> + Send;
    }
}

/// Signs data with an RSA key for APK repository index signing.
pub trait RsaSigner: Send + Sync + 'static {
    /// Sign raw bytes with RSA PKCS#1 v1.5 over SHA-256 and return the signature.
    fn sign(&self, data: &[u8]) -> anyhow::Result<Vec<u8>>;

    /// The key filename used in the `.SIGN.RSA256.{name}` tar entry; it must match
    /// the public key file name under `/etc/apk/keys/` on clients.
    fn key_name(&self) -> &str;
}

#[cfg(test)]
mockall::mock! {
    pub RsaSigner {}

    impl RsaSigner for RsaSigner {
        fn sign(&self, data: &[u8]) -> anyhow::Result<Vec<u8>>;
        fn key_name(&self) -> &str;
    }
}
