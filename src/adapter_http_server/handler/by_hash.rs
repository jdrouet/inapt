use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};

use crate::adapter_http_server::handler::ApiError;
use crate::adapter_http_server::{HealthCheck, ServerState};

#[derive(serde::Deserialize)]
pub struct ByHashParams {
    arch: String,
    hash: String,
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
    let Some(hash_match) = state
        .apt_repository
        .find_architecture_by_hash(&params.hash)
        .await
        .map_err(|err| ApiError::internal("unable to find architecture by hash", err))?
    else {
        return Err(ApiError::not_found("hash not found"));
    };

    // Verify the architecture matches
    if hash_match.architecture != params.arch {
        return Err(ApiError::not_found("hash not found for this architecture"));
    }

    let content_type = if hash_match.compressed {
        "application/gzip"
    } else {
        "text/plain; charset=utf-8"
    };
    Ok(([(header::CONTENT_TYPE, content_type)], hash_match.body).into_response())
}

#[derive(serde::Deserialize)]
pub struct TranslationByHashParams {
    hash: String,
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
    let Some(found) = state
        .apt_repository
        .find_translation_by_hash(&params.hash)
        .await
        .map_err(|err| ApiError::internal("unable to find translation by hash", err))?
    else {
        return Err(ApiError::not_found("hash not found"));
    };

    let content_type = if found.compressed {
        "application/gzip"
    } else {
        "text/plain"
    };
    Ok(([(header::CONTENT_TYPE, content_type)], found.body).into_response())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::marker::PhantomData;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::{Path, State};
    use axum::response::IntoResponse;
    use sha2::Digest;

    use crate::adapter_http_server::{HealthCheck, ServerState};
    use crate::adapter_sqlite::SqliteStorage;
    use crate::domain::entity::{
        ArchitectureMetadata, DebAsset, FileMetadata, Package, PackageControl, PackageMetadata,
        ReleaseMetadata, TranslationMetadata,
    };
    use crate::domain::prelude::{
        AptRepositoryWriter, ArchitectureHashMatch, MockApkRepositoryService,
        MockAptRepositoryService, MockDebMetadataExtractor, MockPackageSource, MockPackageStore,
        MockReleaseStore, MockReleaseTracker, PGPCipher, PackageStore, ReleaseIdentifier,
        ReleaseKind, ReleaseTracker,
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

    #[tokio::test]
    async fn should_return_plain_packages_by_hash() {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_find_architecture_by_hash()
            .withf(|hash| hash == "abc123")
            .once()
            .return_once(|_| {
                Box::pin(async {
                    Ok(Some(ArchitectureHashMatch {
                        architecture: "amd64".to_string(),
                        compressed: false,
                        body: b"Package: test\n".to_vec(),
                    }))
                })
            });

        let res = super::handler(
            State(ServerState {
                apt_repository,
                apk_repository: MockApkRepositoryService::new(),
                health_checker: MockHealthCheck,
            }),
            Path(ByHashParams {
                arch: "amd64".to_string(),
                hash: "abc123".to_string(),
            }),
        )
        .await
        .unwrap();

        let response = res.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/plain; charset=utf-8"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"Package: test\n");
    }

    #[tokio::test]
    async fn should_return_compressed_packages_by_hash() {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_find_architecture_by_hash()
            .withf(|hash| hash == "def456")
            .once()
            .return_once(|_| {
                Box::pin(async {
                    Ok(Some(ArchitectureHashMatch {
                        architecture: "arm64".to_string(),
                        compressed: true,
                        body: vec![0x1f, 0x8b, 0x00, 0xff],
                    }))
                })
            });

        let res = super::handler(
            State(ServerState {
                apt_repository,
                apk_repository: MockApkRepositoryService::new(),
                health_checker: MockHealthCheck,
            }),
            Path(ByHashParams {
                arch: "arm64".to_string(),
                hash: "def456".to_string(),
            }),
        )
        .await
        .unwrap();

        let response = res.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/gzip"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), [0x1f, 0x8b, 0x00, 0xff]);
    }

    #[tokio::test]
    async fn should_return_not_found_for_unknown_hash() {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_find_architecture_by_hash()
            .once()
            .return_once(|_| Box::pin(async { Ok(None) }));

        let result = super::handler(
            State(ServerState {
                apt_repository,
                apk_repository: MockApkRepositoryService::new(),
                health_checker: MockHealthCheck,
            }),
            Path(ByHashParams {
                arch: "amd64".to_string(),
                hash: "unknown".to_string(),
            }),
        )
        .await;

        assert!(result.is_err());
        let err = result.err().unwrap();
        assert_eq!(err.status_code, axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn should_return_not_found_for_mismatched_architecture() {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_find_architecture_by_hash()
            .once()
            .return_once(|_| {
                Box::pin(async {
                    Ok(Some(ArchitectureHashMatch {
                        architecture: "arm64".to_string(),
                        compressed: false,
                        body: Vec::new(),
                    }))
                })
            });

        let result = super::handler(
            State(ServerState {
                apt_repository,
                apk_repository: MockApkRepositoryService::new(),
                health_checker: MockHealthCheck,
            }),
            Path(ByHashParams {
                arch: "amd64".to_string(),
                hash: "somehash".to_string(),
            }),
        )
        .await;

        assert!(result.is_err());
        let err = result.err().unwrap();
        assert_eq!(err.status_code, axum::http::StatusCode::NOT_FOUND);
    }

    #[derive(Clone)]
    struct NoPgp;

    impl PGPCipher for NoPgp {
        fn sign(&self, _data: &str) -> anyhow::Result<String> {
            unreachable!("Release and by-hash requests are not signed")
        }

        fn sign_cleartext(&self, _data: &str) -> anyhow::Result<String> {
            unreachable!("Release and by-hash requests are not signed")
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

    fn service(
        storage: &SqliteStorage,
    ) -> AptRepositoryService<
        chrono::Utc,
        MockPackageSource,
        SqliteStorage,
        MockDebMetadataExtractor,
        NoPgp,
        SqliteStorage,
        SqliteStorage,
    > {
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
            pgp_cipher: NoPgp,
            release_tracker: storage.clone(),
            package_store: storage.clone(),
        }
    }

    async fn serve(storage: &SqliteStorage) -> std::net::SocketAddr {
        let app = crate::adapter_http_server::handler::build("stable", "cucumber").with_state(
            ServerState {
                apt_repository: service(storage),
                apk_repository: mock_apk(),
                health_checker: storage.clone(),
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
            storage
                .mark_releases_scanned(
                    ReleaseKind::Deb,
                    &[ReleaseIdentifier {
                        repo_owner: "owner".into(),
                        repo_name: "repo".into(),
                        release_id: 1,
                    }],
                )
                .await
                .unwrap();
            let alpha = ["Alpha tool", "Long alpha line"];
            storage
                .insert_packages(&[
                    package(1, "alpha", "amd64", &alpha),
                    package(2, "alpha", "arm64", &alpha),
                    package(3, "zeta", "amd64", &["Zeta tool"]),
                ])
                .await
                .unwrap();
            service(&storage).synchronize().await.unwrap();

            let addr = serve(&storage).await;
            assert_translation_by_hash(addr, "before reopen").await;
        }

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let addr = serve(&storage).await;
        assert_translation_by_hash(addr, "after reopen").await;
    }

    fn failing_source() -> MockPackageSource {
        let mut mock = MockPackageSource::new();
        mock.expect_clone().returning(failing_source);
        mock.expect_stream_releases_with_assets()
            .returning(|_| Box::pin(async { Err(anyhow::anyhow!("repository not found")) }));
        mock
    }

    async fn assert_empty_release_is_consistent(addr: std::net::SocketAddr, phase: &str) -> String {
        let response = reqwest::get(format!("http://{addr}/dists/stable/Release"))
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200, "{phase}: Release status");
        let release = response.text().await.unwrap();

        let entries: Vec<(String, usize, String)> = release
            .split_once("SHA256:\n")
            .map(|(_, section)| section)
            .unwrap_or_default()
            .lines()
            .take_while(|line| line.starts_with(' '))
            .map(|line| {
                let mut parts = line.split_whitespace();
                let hash = parts.next().unwrap().to_string();
                let size = parts.next().unwrap().parse().unwrap();
                (parts.next().unwrap().to_string(), size, hash)
            })
            .collect();
        let paths: Vec<&str> = entries.iter().map(|(path, _, _)| path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "main/binary-amd64/Packages",
                "main/binary-amd64/Packages.gz",
                "main/i18n/Translation-en",
                "main/i18n/Translation-en.gz",
            ],
            "{phase}: listed indexes"
        );

        for (path, size, hash) in &entries {
            let response = reqwest::get(format!("http://{addr}/dists/stable/{path}"))
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 200, "{phase}: {path} status");
            let body = response.bytes().await.unwrap();
            assert_eq!(body.len(), *size, "{phase}: {path} size");
            assert_eq!(
                hex::encode(sha2::Sha256::digest(&body)),
                *hash,
                "{phase}: {path} hash"
            );

            if path.contains("binary-amd64/") {
                let response = reqwest::get(format!(
                    "http://{addr}/dists/stable/main/binary-amd64/by-hash/SHA256/{hash}"
                ))
                .await
                .unwrap();
                assert_eq!(
                    response.status().as_u16(),
                    200,
                    "{phase}: by-hash {path} status"
                );
                assert_eq!(
                    response.bytes().await.unwrap(),
                    body,
                    "{phase}: by-hash {path} bytes"
                );
            }
        }

        assert_translation_by_hash(addr, phase).await;
        release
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

            let addr = serve(&storage).await;
            assert_empty_release_is_consistent(addr, "fresh install").await
        };

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let addr = serve(&storage).await;
        let reopened_release = assert_empty_release_is_consistent(addr, "after reopen").await;
        assert_eq!(reopened_release, first_release);
    }

    fn release_with(description: &str) -> ReleaseMetadata {
        let architectures = vec![
            ArchitectureMetadata::from_packages(
                "amd64".into(),
                vec![package(1, "tool", "amd64", &[description])],
            )
            .unwrap(),
        ];
        ReleaseMetadata {
            origin: "o".into(),
            label: "l".into(),
            suite: "s".into(),
            version: "v".into(),
            codename: "c".into(),
            date: chrono::Utc::now(),
            translation: TranslationMetadata::from_architectures(&architectures).unwrap(),
            architectures,
            components: vec!["main".to_string()],
            description: "d".into(),
        }
    }

    // Returns `first` on the first load and `later` afterwards, counting loads.
    fn sequenced_store(
        first: ReleaseMetadata,
        later: ReleaseMetadata,
        loads: Arc<AtomicUsize>,
    ) -> MockReleaseStore {
        let mut mock = MockReleaseStore::new();
        mock.expect_find_latest_release().returning(move || {
            let release = if loads.fetch_add(1, Ordering::SeqCst) == 0 {
                first.clone()
            } else {
                later.clone()
            };
            Box::pin(async move { Some(release) })
        });
        mock
    }

    #[tokio::test]
    async fn should_serve_translation_by_hash_from_matched_release_when_sync_lands_between_loads() {
        let a = release_with("Alpha tool");
        let b = release_with("Beta tool");
        assert_ne!(a.translation.plain_sha256, b.translation.plain_sha256);
        assert_ne!(
            a.translation.compressed_sha256,
            b.translation.compressed_sha256
        );

        for hash in [
            a.translation.plain_sha256.clone(),
            a.translation.compressed_sha256.clone(),
        ] {
            let loads = Arc::new(AtomicUsize::new(0));
            let apt_repository = AptRepositoryService {
                config: Arc::new(Config {
                    origin: "o".into(),
                    label: "l".into(),
                    suite: "s".into(),
                    version: "v".into(),
                    codename: "c".into(),
                    description: "d".into(),
                    repositories: vec![],
                }),
                clock: PhantomData::<chrono::Utc>,
                package_source: mock_source(),
                release_storage: sequenced_store(a.clone(), b.clone(), loads.clone()),
                deb_extractor: mock_extractor(),
                pgp_cipher: NoPgp,
                release_tracker: MockReleaseTracker::new(),
                package_store: MockPackageStore::new(),
            };

            let response = super::translation_handler(
                State(ServerState {
                    apt_repository,
                    apk_repository: mock_apk(),
                    health_checker: MockHealthCheck,
                }),
                Path(super::TranslationByHashParams { hash: hash.clone() }),
            )
            .await
            .unwrap();

            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(hex::encode(sha2::Sha256::digest(&body)), hash);
            assert_eq!(loads.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn should_serve_packages_by_hash_from_matched_release_when_sync_lands_between_loads() {
        let a = release_with("Alpha tool");
        let b = release_with("Beta tool");
        let (a_arch, b_arch) = (&a.architectures[0], &b.architectures[0]);
        assert_ne!(a_arch.plain_sha256, b_arch.plain_sha256);
        assert_ne!(a_arch.compressed_sha256, b_arch.compressed_sha256);

        for hash in [
            a_arch.plain_sha256.clone(),
            a_arch.compressed_sha256.clone(),
        ] {
            let loads = Arc::new(AtomicUsize::new(0));
            let apt_repository = AptRepositoryService {
                config: Arc::new(Config {
                    origin: "o".into(),
                    label: "l".into(),
                    suite: "s".into(),
                    version: "v".into(),
                    codename: "c".into(),
                    description: "d".into(),
                    repositories: vec![],
                }),
                clock: PhantomData::<chrono::Utc>,
                package_source: mock_source(),
                release_storage: sequenced_store(a.clone(), b.clone(), loads.clone()),
                deb_extractor: mock_extractor(),
                pgp_cipher: NoPgp,
                release_tracker: MockReleaseTracker::new(),
                package_store: MockPackageStore::new(),
            };

            let response = super::handler(
                State(ServerState {
                    apt_repository,
                    apk_repository: mock_apk(),
                    health_checker: MockHealthCheck,
                }),
                Path(super::ByHashParams {
                    arch: "amd64".into(),
                    hash: hash.clone(),
                }),
            )
            .await
            .unwrap()
            .into_response();

            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(hex::encode(sha2::Sha256::digest(&body)), hash);
            assert_eq!(loads.load(Ordering::SeqCst), 1);
        }
    }
}
