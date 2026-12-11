use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};

use crate::adapter_http_server::handler::ApiError;
use crate::adapter_http_server::{HealthCheck, ServerState};

#[derive(serde::Deserialize)]
pub struct ByHashParams {
    pub(super) arch: String,
    pub(super) hash: String,
}

pub async fn handler<AR, APK, HC>(
    State(state): State<ServerState<AR, APK, HC>>,
    Path(params): Path<ByHashParams>,
) -> Result<impl IntoResponse, ApiError>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    let snapshot = state
        .apt_repository
        .snapshot()
        .await
        .map_err(|err| ApiError::internal("unable to find architecture by hash", err))?;
    let Some((architecture, compressed, body)) = snapshot
        .as_deref()
        .and_then(|snapshot| snapshot.packages_by_hash(&params.hash))
    else {
        return Err(ApiError::not_found("hash not found"));
    };

    // Verify the architecture matches
    if architecture != params.arch {
        return Err(ApiError::not_found("hash not found for this architecture"));
    }

    let content_type = if compressed {
        "application/gzip"
    } else {
        "text/plain; charset=utf-8"
    };
    Ok(([(header::CONTENT_TYPE, content_type)], body.to_vec()).into_response())
}

#[derive(serde::Deserialize)]
pub struct TranslationByHashParams {
    pub(super) hash: String,
}

pub async fn translation_handler<AR, APK, HC>(
    State(state): State<ServerState<AR, APK, HC>>,
    Path(params): Path<TranslationByHashParams>,
) -> Result<Response, ApiError>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    let snapshot = state
        .apt_repository
        .snapshot()
        .await
        .map_err(|err| ApiError::internal("unable to find translation by hash", err))?;
    let Some((compressed, body)) = snapshot
        .as_deref()
        .and_then(|snapshot| snapshot.translation_by_hash(&params.hash))
    else {
        return Err(ApiError::not_found("hash not found"));
    };

    let content_type = if compressed {
        "application/gzip"
    } else {
        "text/plain"
    };
    Ok(([(header::CONTENT_TYPE, content_type)], body.to_vec()).into_response())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::marker::PhantomData;
    use std::sync::Arc;

    use axum::extract::{Path, State};
    use axum::response::IntoResponse;
    use sha2::Digest;

    use crate::adapter_http_server::handler::test_snapshot;
    use crate::adapter_http_server::{HealthCheck, ServerState};
    use crate::adapter_sqlite::SqliteStorage;
    use crate::domain::entity::{
        DebAsset, FileMetadata, Package, PackageControl, PackageMetadata, ReleaseSnapshot,
    };
    use crate::domain::prelude::{
        AptRepositoryWriter, Clock, MockApkRepositoryService, MockAptRepositoryService,
        MockDebMetadataExtractor, MockPackageSource, PGPCipher, PackageStore, ReleaseIdentifier,
    };
    use crate::domain::{AptRepositoryService, Config};

    use super::ByHashParams;

    #[derive(Clone)]
    struct MockHealthCheck;

    impl HealthCheck for MockHealthCheck {
        async fn health_check(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn serving(
        snapshot: Arc<ReleaseSnapshot>,
    ) -> State<ServerState<MockAptRepositoryService, MockApkRepositoryService, MockHealthCheck>>
    {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_snapshot()
            .once()
            .return_once(|| Box::pin(async { Ok(Some(snapshot)) }));
        State(ServerState {
            apt_repository,
            apk_repository: MockApkRepositoryService::new(),
            health_checker: MockHealthCheck,
        })
    }

    fn params(arch: &str, hash: &str) -> Path<ByHashParams> {
        Path(ByHashParams {
            arch: arch.to_string(),
            hash: hash.to_string(),
        })
    }

    #[tokio::test]
    async fn should_return_plain_and_compressed_packages_by_hash() {
        for compressed in [false, true] {
            let snapshot = test_snapshot("A test package");
            let arch = &snapshot.metadata.architectures[0];
            let file = snapshot.packages("amd64").unwrap();
            let (hash, content_type, expected) = if compressed {
                (
                    arch.compressed_sha256.clone(),
                    "application/gzip",
                    file.compressed.clone(),
                )
            } else {
                (
                    arch.plain_sha256.clone(),
                    "text/plain; charset=utf-8",
                    file.plain.clone(),
                )
            };

            let response = super::handler(serving(snapshot), params("amd64", &hash))
                .await
                .unwrap()
                .into_response();

            assert_eq!(response.status(), axum::http::StatusCode::OK);
            assert_eq!(
                response.headers().get("content-type").unwrap(),
                content_type
            );
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(body.as_ref(), expected);
        }
    }

    #[tokio::test]
    async fn should_return_not_found_for_unknown_hash() {
        let other = test_snapshot("Another package");
        let other_hash = other.metadata.architectures[0].plain_sha256.clone();
        for hash in ["unknown".to_string(), other_hash] {
            let err = super::handler(
                serving(test_snapshot("A test package")),
                params("amd64", &hash),
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err.status_code, axum::http::StatusCode::NOT_FOUND);
            assert_eq!(err.message, "hash not found");
        }
    }

    #[tokio::test]
    async fn should_return_not_found_for_mismatched_architecture() {
        let snapshot = test_snapshot("A test package");
        let hash = snapshot.metadata.architectures[0].plain_sha256.clone();
        let err = super::handler(serving(snapshot), params("arm64", &hash))
            .await
            .err()
            .unwrap();
        assert_eq!(err.status_code, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(err.message, "hash not found for this architecture");
    }

    fn unpublished()
    -> State<ServerState<MockAptRepositoryService, MockApkRepositoryService, MockHealthCheck>> {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_snapshot()
            .once()
            .return_once(|| Box::pin(async { Ok(None) }));
        State(ServerState {
            apt_repository,
            apk_repository: MockApkRepositoryService::new(),
            health_checker: MockHealthCheck,
        })
    }

    #[tokio::test]
    async fn should_return_not_found_when_nothing_is_published_for_packages_by_hash() {
        let err = super::handler(unpublished(), params("amd64", "abc"))
            .await
            .err()
            .unwrap();
        assert_eq!(err.status_code, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(err.message, "hash not found");
    }

    #[tokio::test]
    async fn should_return_not_found_when_nothing_is_published_for_translation_by_hash() {
        let err = super::translation_handler(
            unpublished(),
            Path(super::TranslationByHashParams {
                hash: "abc".to_string(),
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.status_code, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(err.message, "hash not found");
    }

    // Counts signatures so a test can prove requests never sign.
    #[derive(Clone, Default)]
    struct CountingPgp(Arc<std::sync::atomic::AtomicUsize>);

    impl PGPCipher for CountingPgp {
        fn sign(&self, data: &str) -> anyhow::Result<String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(format!("detached:{data}"))
        }

        fn sign_cleartext(&self, data: &str) -> anyhow::Result<String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(format!("cleartext:{data}"))
        }
    }

    // Mocks inside ServerState are cloned per request, so each clone must be clonable too.
    fn mock_source() -> MockPackageSource {
        let mut mock = MockPackageSource::new();
        mock.expect_clone().returning(mock_source);
        mock
    }

    fn mock_extractor() -> MockDebMetadataExtractor {
        let mut mock = MockDebMetadataExtractor::new();
        mock.expect_clone().returning(mock_extractor);
        mock
    }

    fn mock_apk() -> MockApkRepositoryService {
        let mut mock = MockApkRepositoryService::new();
        mock.expect_clone().returning(mock_apk);
        mock
    }

    fn package(asset_id: u64, name: &str, arch: &str, description: &[&str]) -> Package {
        Package {
            metadata: PackageMetadata {
                control: PackageControl {
                    package: name.to_string(),
                    version: "1.0.0".to_string(),
                    section: Some("utils".to_string()),
                    priority: "optional".to_string(),
                    architecture: arch.to_string(),
                    maintainer: "Test <test@example.com>".to_string(),
                    description: description.iter().map(|line| line.to_string()).collect(),
                    others: HashMap::new(),
                },
                file: FileMetadata {
                    size: 1024,
                    sha256: format!("sha-{asset_id}"),
                },
            },
            asset: DebAsset {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id: 1,
                asset_id,
                filename: format!("{name}_1.0.0_{arch}.deb"),
                url: "https://example.com/test.deb".to_string(),
                size: 1024,
                sha256: None,
            },
        }
    }

    // A fixed date lets a release rebuilt at startup compare equal to the one built before.
    #[derive(Clone)]
    struct FixedClock;

    impl Clock for FixedClock {
        fn now() -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp(949453322, 0).unwrap()
        }
    }

    type TestService = AptRepositoryService<
        FixedClock,
        MockPackageSource,
        SqliteStorage,
        MockDebMetadataExtractor,
        CountingPgp,
        SqliteStorage,
        SqliteStorage,
    >;

    fn service(storage: &SqliteStorage) -> TestService {
        AptRepositoryService {
            config: Arc::new(Config {
                origin: "o".into(),
                label: "l".into(),
                suite: "s".into(),
                version: "v".into(),
                codename: "c".into(),
                description: "d".into(),
                repositories: vec![],
            }),
            clock: PhantomData,
            package_source: mock_source(),
            release_storage: storage.clone(),
            deb_extractor: mock_extractor(),
            pgp_cipher: CountingPgp::default(),
            release_tracker: storage.clone(),
            package_store: storage.clone(),
            give_up_after: std::time::Duration::from_secs(60 * 60 * 24 * 7),
            snapshot: Default::default(),
        }
    }

    // A new service with an empty snapshot, republished from storage as startup does.
    async fn restarted(storage: &SqliteStorage) -> TestService {
        let service = service(storage);
        service.rebuild_stored_release().await.unwrap();
        service
    }

    async fn serve(apt_repository: TestService) -> std::net::SocketAddr {
        let health_checker = apt_repository.release_storage.clone();
        let app = crate::adapter_http_server::handler::build("stable", "cucumber").with_state(
            ServerState {
                apt_repository,
                apk_repository: mock_apk(),
                health_checker,
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(std::future::IntoFuture::into_future(axum::serve(
            listener, app,
        )));
        addr
    }

    async fn assert_translation_by_hash(addr: std::net::SocketAddr, phase: &str) {
        let release = reqwest::get(format!("http://{addr}/dists/stable/Release"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let sha256_section = release
            .split_once("SHA256:\n")
            .map(|(_, section)| section)
            .unwrap_or_default();
        let hash_of = |suffix: &str, label: &str| {
            sha256_section
                .lines()
                .take_while(|line| line.starts_with(' '))
                .find(|line| line.ends_with(suffix))
                .and_then(|line| line.split_whitespace().next())
                .unwrap_or_else(|| panic!("{phase}: Release lists {label} SHA256"))
                .to_string()
        };
        let named = [
            (
                "Translation-en",
                hash_of(" main/i18n/Translation-en", "Translation-en"),
            ),
            (
                "Translation-en.gz",
                hash_of(" main/i18n/Translation-en.gz", "Translation-en.gz"),
            ),
        ];

        for (name, hash) in named {
            let response = reqwest::get(format!(
                "http://{addr}/dists/stable/main/i18n/by-hash/SHA256/{hash}"
            ))
            .await
            .unwrap();
            assert_eq!(
                response.status().as_u16(),
                200,
                "{phase}: by-hash {name} status"
            );
            let body = response.bytes().await.unwrap();
            assert_eq!(
                hex::encode(sha2::Sha256::digest(&body)),
                hash,
                "{phase}: by-hash {name} bytes must hash to the Release value"
            );
        }

        let unknown = reqwest::get(format!(
            "http://{addr}/dists/stable/main/i18n/by-hash/SHA256/{}",
            "0".repeat(64)
        ))
        .await
        .unwrap();
        assert_eq!(unknown.status().as_u16(), 404, "{phase}: unknown hash");
    }

    #[tokio::test]
    async fn should_serve_translation_by_hash_matching_release_when_storage_reopened() {
        let temp = temp_file::empty();
        let db_path = temp.path().with_extension("db");
        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();
            let alpha = ["Alpha tool", "Long alpha line"];
            storage
                .insert_scanned_packages(
                    &[ReleaseIdentifier {
                        repo_owner: "owner".into(),
                        repo_name: "repo".into(),
                        release_id: 1,
                    }],
                    &[
                        package(1, "alpha", "amd64", &alpha),
                        package(2, "alpha", "arm64", &alpha),
                        package(3, "zeta", "amd64", &["Zeta tool"]),
                    ],
                )
                .await
                .unwrap();
            let synced = service(&storage);
            synced.synchronize().await.unwrap();

            let addr = serve(synced.clone()).await;
            assert_translation_by_hash(addr, "before reopen").await;
        }

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let addr = serve(restarted(&storage).await).await;
        assert_translation_by_hash(addr, "after reopen").await;
    }

    fn failing_source() -> MockPackageSource {
        let mut mock = MockPackageSource::new();
        mock.expect_clone().returning(failing_source);
        mock.expect_stream_releases_with_assets()
            .returning(|_| Box::pin(async { Err(anyhow::anyhow!("repository not found")) }));
        mock
    }

    // The entries of a Release checksum section, in file order.
    fn listed(release: &str, section: &str) -> Vec<(String, usize, String)> {
        release
            .split_once(section)
            .map(|(_, rest)| rest)
            .unwrap_or_default()
            .lines()
            .take_while(|line| line.starts_with(' '))
            .map(|line| {
                let mut parts = line.split_whitespace();
                let checksum = parts.next().unwrap().to_string();
                let size = parts.next().unwrap().parse().unwrap();
                (parts.next().unwrap().to_string(), size, checksum)
            })
            .collect()
    }

    async fn assert_listed_files_match(
        addr: std::net::SocketAddr,
        phase: &str,
        expected_paths: &[&str],
    ) -> String {
        let response = reqwest::get(format!("http://{addr}/dists/stable/Release"))
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200, "{phase}: Release status");
        let release = response.text().await.unwrap();

        // Architecture order is not fixed, so compare sorted: a duplicate still fails.
        let mut sections = Vec::new();
        let mut orders = Vec::new();
        for (name, header) in [("MD5Sum", "MD5Sum:\n"), ("SHA256", "SHA256:\n")] {
            let entries = listed(&release, header);
            let mut paths: Vec<&str> = entries.iter().map(|(path, _, _)| path.as_str()).collect();
            orders.push(
                paths
                    .iter()
                    .map(|path| path.to_string())
                    .collect::<Vec<_>>(),
            );
            paths.sort_unstable();
            assert_eq!(
                paths, expected_paths,
                "{phase}: {name} listed indexes, without duplicates"
            );
            let map: BTreeMap<String, (usize, String)> = entries
                .into_iter()
                .map(|(path, size, checksum)| (path, (size, checksum)))
                .collect();
            sections.push(map);
        }
        assert_eq!(orders[0], orders[1], "{phase}: MD5Sum and SHA256 order");
        let [md5s, sha256s] = <[_; 2]>::try_from(sections).unwrap();

        let client = reqwest::Client::new();
        for (path, (size, sha256)) in &sha256s {
            let (md5_size, md5) = &md5s[path];
            assert_eq!(md5_size, size, "{phase}: {path} MD5Sum and SHA256 sizes");
            let url = format!("http://{addr}/dists/stable/{path}");
            let (parent, _) = path.rsplit_once('/').unwrap();
            let by_hash_url =
                format!("http://{addr}/dists/stable/{parent}/by-hash/SHA256/{sha256}");

            for (kind, url) in [("path", &url), ("by-hash", &by_hash_url)] {
                let response = reqwest::get(url).await.unwrap();
                assert_eq!(
                    response.status().as_u16(),
                    200,
                    "{phase}: {path} {kind} status"
                );
                let body = response.bytes().await.unwrap();
                assert_eq!(body.len(), *size, "{phase}: {path} {kind} size");
                assert_eq!(
                    hex::encode(sha2::Sha256::digest(&body)),
                    *sha256,
                    "{phase}: {path} {kind} sha256"
                );
                assert_eq!(
                    hex::encode(md5::Md5::digest(&body)),
                    *md5,
                    "{phase}: {path} {kind} md5"
                );

                let head = client.head(url).send().await.unwrap();
                assert_eq!(
                    head.status().as_u16(),
                    200,
                    "{phase}: {path} {kind} HEAD status"
                );
                let content_length = head
                    .headers()
                    .get("content-length")
                    .unwrap_or_else(|| panic!("{phase}: {path} {kind} HEAD has no content-length"));
                assert_eq!(
                    content_length.to_str().unwrap().parse::<usize>().unwrap(),
                    *size,
                    "{phase}: {path} {kind} HEAD content-length"
                );
            }
        }

        assert_translation_by_hash(addr, phase).await;
        release
    }

    const EMPTY_PATHS: [&str; 4] = [
        "main/binary-amd64/Packages",
        "main/binary-amd64/Packages.gz",
        "main/i18n/Translation-en",
        "main/i18n/Translation-en.gz",
    ];

    #[tokio::test]
    async fn should_sign_once_at_startup_and_never_per_request() {
        use std::sync::atomic::Ordering::SeqCst;

        let temp = temp_file::empty();
        let db_path = temp.path().with_extension("db");
        let storage = SqliteStorage::new(&db_path).await.unwrap();
        storage
            .insert_scanned_packages(
                &[ReleaseIdentifier {
                    repo_owner: "owner".into(),
                    repo_name: "repo".into(),
                    release_id: 1,
                }],
                &[package(1, "alpha", "amd64", &["Alpha tool"])],
            )
            .await
            .unwrap();
        service(&storage).synchronize().await.unwrap();

        let restarted = restarted(&storage).await;
        let signs = restarted.pgp_cipher.0.clone();
        assert_eq!(
            signs.load(SeqCst),
            2,
            "startup rebuild signs InRelease and Release.gpg once each"
        );

        let addr = serve(restarted).await;
        let mut served = Vec::new();
        for _ in 0..3 {
            for path in ["Release", "InRelease", "Release.gpg"] {
                let response = reqwest::get(format!("http://{addr}/dists/stable/{path}"))
                    .await
                    .unwrap();
                assert_eq!(response.status().as_u16(), 200, "{path}");
                served.push(response.text().await.unwrap());
            }
        }
        assert_eq!(signs.load(SeqCst), 2, "requests must not sign");
        let [release, in_release, release_gpg] = [&served[0], &served[1], &served[2]];
        assert_eq!(in_release, &format!("cleartext:{release}"));
        assert_eq!(release_gpg, &format!("detached:{release}"));
    }

    #[tokio::test]
    async fn should_serve_consistent_empty_release_on_fresh_install_when_every_repository_fails() {
        let temp = temp_file::empty();
        let db_path = temp.path().with_extension("db");
        let first_release = {
            let storage = SqliteStorage::new(&db_path).await.unwrap();
            let mut sync = service(&storage);
            sync.config = Arc::new(Config {
                origin: "o".into(),
                label: "l".into(),
                suite: "s".into(),
                version: "v".into(),
                codename: "c".into(),
                description: "d".into(),
                repositories: vec!["does-not/exist".to_string()],
            });
            sync.package_source = failing_source();
            assert!(sync.synchronize().await.is_err());

            let addr = serve(sync.clone()).await;
            assert_listed_files_match(addr, "fresh install", &EMPTY_PATHS).await
        };

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let addr = serve(restarted(&storage).await).await;
        let reopened_release = assert_listed_files_match(addr, "after reopen", &EMPTY_PATHS).await;
        assert_eq!(reopened_release, first_release);
    }

    #[tokio::test]
    async fn should_serve_every_listed_file_with_release_size_and_checksums() {
        const PATHS: [&str; 6] = [
            "main/binary-amd64/Packages",
            "main/binary-amd64/Packages.gz",
            "main/binary-arm64/Packages",
            "main/binary-arm64/Packages.gz",
            "main/i18n/Translation-en",
            "main/i18n/Translation-en.gz",
        ];
        let with_fields = |mut package: Package| {
            package
                .metadata
                .control
                .others
                .insert("Homepage".into(), vec!["https://example.com/tool".into()]);
            package
                .metadata
                .control
                .others
                .insert("Depends".into(), vec!["libc6 (>= 2.28)".into()]);
            package
        };
        let temp = temp_file::empty();
        let db_path = temp.path().with_extension("db");
        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();
            let alpha = ["Alpha tool", "Long alpha line", "Another alpha line"];
            storage
                .insert_scanned_packages(
                    &[ReleaseIdentifier {
                        repo_owner: "owner".into(),
                        repo_name: "repo".into(),
                        release_id: 1,
                    }],
                    &[
                        with_fields(package(1, "alpha", "amd64", &alpha)),
                        with_fields(package(2, "beta", "amd64", &["Beta tool", "Beta detail"])),
                        with_fields(package(3, "alpha", "arm64", &alpha)),
                        with_fields(package(
                            4,
                            "gamma",
                            "arm64",
                            &["Gamma tool", "Gamma detail"],
                        )),
                    ],
                )
                .await
                .unwrap();
            let synced = service(&storage);
            synced.synchronize().await.unwrap();

            let addr = serve(synced.clone()).await;
            assert_listed_files_match(addr, "after sync", &PATHS).await;
        }

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let addr = serve(restarted(&storage).await).await;
        assert_listed_files_match(addr, "after reopen", &PATHS).await;
    }
}
