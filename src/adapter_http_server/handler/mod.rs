use std::borrow::Cow;

use axum::response::IntoResponse;
use axum::routing::get;

use crate::adapter_http_server::{HealthCheck, ServerState};

mod apk_index;
mod apk_redirect;
mod by_hash;
mod health;
mod inrelease;
mod packages;
mod pool_redirect;
mod release;
mod release_gpg;
mod translation;

/// Empty gzip content for empty responses
const EMPTY_GZIP: &[u8] = &[
    0x1f, 0x8b, // magic number
    0x08, // compression method (deflate)
    0x00, // flags
    0x00, 0x00, 0x00, 0x00, // modification time
    0x00, // extra flags
    0xff, // OS (unknown)
    0x03, 0x00, // compressed data (empty deflate block)
    0x00, 0x00, 0x00, 0x00, // CRC32
    0x00, 0x00, 0x00, 0x00, // uncompressed size
];

pub fn build<AR, APK, HC>(suite: &str, codename: &str) -> axum::Router<ServerState<AR, APK, HC>>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    let router = axum::Router::new().route("/health", get(health::handler::<AR, APK, HC>));
    let router = dists_routes(router, suite);
    // axum panics on a duplicate route, so register the codename only when it differs.
    let router = if codename == suite {
        router
    } else {
        dists_routes(router, codename)
    };
    router
        .route(
            "/pool/main/{p}/{pkg}/{file}",
            get(pool_redirect::handler::<AR, APK, HC>),
        )
        // APK repository routes
        .route(
            "/{arch}/APKINDEX.tar.gz",
            get(apk_index::handler::<AR, APK, HC>),
        )
        .route(
            "/{arch}/{filename}",
            get(apk_redirect::handler::<AR, APK, HC>),
        )
}

fn dists_routes<AR, APK, HC>(
    router: axum::Router<ServerState<AR, APK, HC>>,
    name: &str,
) -> axum::Router<ServerState<AR, APK, HC>>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    router
        .route(
            &format!("/dists/{name}/Release"),
            get(release::handler::<AR, APK, HC>),
        )
        .route(
            &format!("/dists/{name}/InRelease"),
            get(inrelease::handler::<AR, APK, HC>),
        )
        .route(
            &format!("/dists/{name}/Release.gpg"),
            get(release_gpg::handler::<AR, APK, HC>),
        )
        .route(
            &format!("/dists/{name}/main/binary-{{arch}}/Packages"),
            get(packages::handler::<AR, APK, HC>),
        )
        .route(
            &format!("/dists/{name}/main/binary-{{arch}}/Packages.gz"),
            get(packages::gz_handler::<AR, APK, HC>),
        )
        .route(
            &format!("/dists/{name}/main/binary-{{arch}}/by-hash/SHA256/{{hash}}"),
            get(by_hash::handler::<AR, APK, HC>),
        )
        .route(
            &format!("/dists/{name}/main/i18n/by-hash/SHA256/{{hash}}"),
            get(by_hash::translation_handler::<AR, APK, HC>),
        )
        // A single filename capture avoids axum's one-parameter-per-segment limit.
        .route(
            &format!("/dists/{name}/main/i18n/{{filename}}"),
            get(translation::handler::<AR, APK, HC>),
        )
}

/// A release with one amd64 package, built through the same path as a published one.
#[cfg(test)]
fn test_snapshot(description: &str) -> std::sync::Arc<crate::domain::entity::ReleaseSnapshot> {
    use crate::domain::entity::{
        ArchitectureMetadata, DebAsset, FileMetadata, Package, PackageControl, PackageMetadata,
        ReleaseMetadata, ReleaseSnapshot,
    };

    let package = Package {
        metadata: PackageMetadata {
            control: PackageControl {
                package: "pkg".into(),
                version: "1.0".into(),
                section: None,
                priority: "optional".into(),
                architecture: "amd64".into(),
                maintainer: "Test <test@example.com>".into(),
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
            filename: "pkg_1.0_amd64.deb".into(),
            url: "http://example.com/pkg.deb".into(),
            size: 1,
            sha256: None,
        },
    };
    let metadata = ReleaseMetadata {
        origin: "o".into(),
        label: "l".into(),
        suite: "s".into(),
        version: "v".into(),
        codename: "c".into(),
        date: chrono::DateTime::from_timestamp(949453322, 0).unwrap(),
        architectures: vec![ArchitectureMetadata {
            name: "amd64".into(),
            packages: vec![package],
            ..Default::default()
        }],
        components: vec!["main".into()],
        description: "d".into(),
        translation: Default::default(),
    };
    std::sync::Arc::new(
        ReleaseSnapshot::new(metadata, &crate::domain::prelude::MockPGPCipher::signing()).unwrap(),
    )
}

#[derive(Debug)]
struct ApiError {
    status_code: axum::http::StatusCode,
    message: Cow<'static, str>,
    source: Option<anyhow::Error>,
}

impl ApiError {
    #[inline]
    fn internal(message: impl Into<Cow<'static, str>>, source: impl Into<anyhow::Error>) -> Self {
        Self {
            status_code: axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
            source: Some(source.into()),
        }
    }

    #[inline]
    fn not_found(message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status_code: axum::http::StatusCode::NOT_FOUND,
            message: message.into(),
            source: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        // Each 5xx is logged once here with its source; handlers must not log it again.
        if self.status_code.is_server_error() {
            if let Some(err) = &self.source {
                tracing::error!(error = ?err, "{}", self.message);
            }
            return (self.status_code, "internal server error").into_response();
        }
        (self.status_code, self.message).into_response()
    }
}

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse;

    use crate::adapter_http_server::{HealthCheck, ServerState};
    use crate::domain::prelude::{MockApkRepositoryService, MockAptRepositoryService};

    #[derive(Clone)]
    struct MockHealthCheck;

    impl HealthCheck for MockHealthCheck {
        async fn health_check(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    async fn body_string(response: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn should_hide_message_when_internal_error() {
        let response = super::ApiError::internal(
            "unable to read key",
            anyhow::anyhow!("open /var/lib/inapt/secret.key: permission denied"),
        )
        .into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(body_string(response).await, "internal server error");
    }

    #[tokio::test]
    async fn should_keep_message_when_not_found() {
        let response = super::ApiError::not_found("release not found").into_response();
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
        assert_eq!(body_string(response).await, "release not found");
    }

    /// Catches invalid route patterns (such as several parameters in one segment) at test time.
    #[test]
    fn should_build_router_without_panicking() {
        let _router =
            super::build::<MockAptRepositoryService, MockApkRepositoryService, MockHealthCheck>(
                "stable", "cucumber",
            );
    }

    fn mock_apt() -> MockAptRepositoryService {
        let mut apt = MockAptRepositoryService::new();
        apt.expect_clone().returning(mock_apt);
        apt.expect_snapshot()
            .returning(|| Box::pin(async { Ok(Some(super::test_snapshot("d"))) }));
        apt
    }

    fn mock_apk() -> MockApkRepositoryService {
        let mut apk = MockApkRepositoryService::new();
        apk.expect_clone().returning(mock_apk);
        apk
    }

    async fn serve(suite: &str, codename: &str) -> std::net::SocketAddr {
        serve_with(suite, codename, mock_apt(), mock_apk()).await
    }

    #[tokio::test]
    async fn should_route_dists_by_configured_suite_and_codename() {
        type Expected<'a> = (&'a str, u16, &'a str);
        let cases: [(&str, &str, &[Expected]); 3] = [
            (
                "bookworm",
                "trixie",
                &[
                    ("/dists/bookworm/InRelease", 200, "cleartext:"),
                    ("/dists/trixie/InRelease", 200, "cleartext:"),
                    ("/dists/bookworm/Release", 200, "Origin:"),
                    ("/dists/trixie/Release", 200, "Origin:"),
                    ("/dists/bookworm/Release.gpg", 200, "detached:"),
                    ("/dists/stable/InRelease", 404, ""),
                    ("/dists/other/Release", 404, ""),
                    ("/dists/other/main/binary-amd64/Packages", 404, ""),
                ],
            ),
            (
                "stable",
                "cucumber",
                &[
                    ("/dists/stable/InRelease", 200, "cleartext:"),
                    ("/dists/cucumber/InRelease", 200, "cleartext:"),
                ],
            ),
            (
                "stable",
                "stable",
                &[("/dists/stable/InRelease", 200, "cleartext:")],
            ),
        ];
        for (suite, codename, requests) in cases {
            let addr = serve(suite, codename).await;
            for (path, status, body) in requests {
                let response = reqwest::get(format!("http://{addr}{path}")).await.unwrap();
                assert_eq!(
                    response.status().as_u16(),
                    *status,
                    "{suite}/{codename} {path}"
                );
                let text = response.text().await.unwrap();
                // Routed rows start with the served document; unrouted rows are empty.
                if *status == 200 {
                    assert!(text.starts_with(body), "{suite}/{codename} {path}: {text}");
                } else {
                    assert_eq!(text, *body, "{suite}/{codename} {path}");
                }
            }
        }
    }

    fn storage_error() -> anyhow::Error {
        anyhow::anyhow!("permission denied").context("loading from storage")
    }

    fn failing_apt() -> MockAptRepositoryService {
        let mut apt = MockAptRepositoryService::new();
        apt.expect_clone().returning(failing_apt);
        apt.expect_snapshot()
            .returning(|| Box::pin(async { Err(storage_error()) }));
        apt.expect_package()
            .returning(|_, _| Box::pin(async { Err(storage_error()) }));
        apt
    }

    fn failing_apk() -> MockApkRepositoryService {
        let mut apk = MockApkRepositoryService::new();
        apk.expect_clone().returning(failing_apk);
        apk.expect_apk_index()
            .returning(|_| Box::pin(async { Err(storage_error()) }));
        apk.expect_apk_package()
            .returning(|_, _| Box::pin(async { Err(storage_error()) }));
        apk
    }

    fn empty_apt() -> MockAptRepositoryService {
        let mut apt = MockAptRepositoryService::new();
        apt.expect_clone().returning(empty_apt);
        apt.expect_snapshot()
            .returning(|| Box::pin(async { Ok(None) }));
        apt
    }

    async fn serve_with(
        suite: &str,
        codename: &str,
        apt: MockAptRepositoryService,
        apk: MockApkRepositoryService,
    ) -> std::net::SocketAddr {
        let app = super::build(suite, codename)
            .layer(super::super::middleware::tracing::layer())
            .with_state(ServerState {
                apt_repository: apt,
                apk_repository: apk,
                health_checker: MockHealthCheck,
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(std::future::IntoFuture::into_future(axum::serve(
            listener, app,
        )));
        addr
    }

    #[tokio::test]
    async fn should_log_one_error_per_failed_request() {
        const DENIED: &str = "permission denied";
        type Row<'a> = (bool, &'a str, u16, usize, &'a [&'a str]);
        let rows: [Row; 10] = [
            (
                true,
                "/dists/stable/Release",
                500,
                1,
                &["unable to fetch release", DENIED],
            ),
            (false, "/dists/stable/Release", 404, 0, &[]),
            (
                true,
                "/dists/stable/InRelease",
                500,
                1,
                &["unable to fetch signed release", DENIED],
            ),
            (false, "/dists/stable/InRelease", 404, 0, &[]),
            (
                true,
                "/dists/stable/Release.gpg",
                500,
                1,
                &["unable to fetch release signature", DENIED],
            ),
            (false, "/dists/stable/Release.gpg", 404, 0, &[]),
            (
                true,
                "/amd64/APKINDEX.tar.gz",
                500,
                1,
                &["unable to fetch APKINDEX", DENIED],
            ),
            (
                true,
                "/dists/stable/main/binary-amd64/Packages",
                500,
                1,
                &["unable to fetch packages", DENIED],
            ),
            (
                true,
                "/pool/main/h/hello/hello_1.0_amd64.deb",
                500,
                1,
                &["unable to fetch package", DENIED],
            ),
            (
                true,
                "/x86_64/busybox.apk",
                500,
                1,
                &["unable to fetch APK package", DENIED],
            ),
        ];
        for (failing, path, status, error_lines, needles) in rows {
            let logs = crate::tracing::testing::capture_logs();
            let (apt, apk) = if failing {
                (failing_apt(), failing_apk())
            } else {
                (empty_apt(), mock_apk())
            };
            let addr = serve_with("stable", "stable", apt, apk).await;
            let response = reqwest::get(format!("http://{addr}{path}")).await.unwrap();
            assert_eq!(response.status().as_u16(), status, "{path}");
            let text = logs.text();
            assert_eq!(
                text.matches(" ERROR ").count(),
                error_lines,
                "{path}\n{text}"
            );
            for needle in needles {
                assert!(text.contains(needle), "{path} missing {needle}\n{text}");
            }
            assert!(text.contains("request started"), "{path}\n{text}");
        }
    }

    /// Fresh mock whose snapshot is A on the first fetch and B on any later one.
    fn switching_state(
        a: std::sync::Arc<crate::domain::entity::ReleaseSnapshot>,
        b: std::sync::Arc<crate::domain::entity::ReleaseSnapshot>,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> axum::extract::State<
        ServerState<MockAptRepositoryService, MockApkRepositoryService, MockHealthCheck>,
    > {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository.expect_snapshot().returning(move || {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let snapshot = if n == 0 { a.clone() } else { b.clone() };
            Box::pin(async move { Ok(Some(snapshot)) })
        });
        axum::extract::State(ServerState {
            apt_repository,
            apk_repository: MockApkRepositoryService::new(),
            health_checker: MockHealthCheck,
        })
    }

    #[tokio::test]
    async fn should_serve_release_and_signatures_from_one_snapshot_when_release_switches() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let a = super::test_snapshot("Package A");
        let b = super::test_snapshot("Package B");
        assert_ne!(a.release, b.release);

        for request in 0..3 {
            let calls = std::sync::Arc::new(AtomicUsize::new(0));
            let state = switching_state(a.clone(), b.clone(), calls.clone());
            let (label, body, from_a, from_b) = match request {
                0 => (
                    "Release",
                    super::release::handler(state).await.unwrap(),
                    &a.release,
                    &b.release,
                ),
                1 => (
                    "InRelease",
                    super::inrelease::handler(state).await.unwrap(),
                    &a.in_release,
                    &b.in_release,
                ),
                _ => (
                    "Release.gpg",
                    super::release_gpg::handler(state).await.unwrap(),
                    &a.release_gpg,
                    &b.release_gpg,
                ),
            };
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{label}: snapshot fetches");
            assert_eq!(&body, from_a, "{label}");
            assert_ne!(&body, from_b, "{label}");
        }
    }

    #[tokio::test]
    async fn should_answer_each_request_from_one_snapshot_when_release_switches() {
        use axum::extract::Path;
        use sha2::Digest;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::by_hash::{ByHashParams, TranslationByHashParams};

        let a = super::test_snapshot("Package A");
        let b = super::test_snapshot("Package B");
        let (arch_a, arch_b) = (&a.metadata.architectures[0], &b.metadata.architectures[0]);
        let (tr_a, tr_b) = (&a.metadata.translation, &b.metadata.translation);
        assert_ne!(arch_a.plain_sha256, arch_b.plain_sha256);
        assert_ne!(arch_a.compressed_sha256, arch_b.compressed_sha256);
        assert_ne!(tr_a.plain_sha256, tr_b.plain_sha256);
        assert_ne!(tr_a.compressed_sha256, tr_b.compressed_sha256);

        let by_hash = |hash: &str| {
            Path(ByHashParams {
                arch: "amd64".to_string(),
                hash: hash.to_string(),
            })
        };
        let tr_by_hash = |hash: &str| {
            Path(TranslationByHashParams {
                hash: hash.to_string(),
            })
        };
        let name = |filename: &str| Path(filename.to_string());
        let amd64 = || Path("amd64".to_string());

        for request in 0..8 {
            let calls = std::sync::Arc::new(AtomicUsize::new(0));
            let state = switching_state(a.clone(), b.clone(), calls.clone());
            let (label, response, size, sha256) = match request {
                0 => (
                    "Packages",
                    super::packages::handler(state, amd64()).await.unwrap(),
                    arch_a.plain_size,
                    &arch_a.plain_sha256,
                ),
                1 => (
                    "Packages.gz",
                    super::packages::gz_handler(state, amd64())
                        .await
                        .unwrap()
                        .into_response(),
                    arch_a.compressed_size,
                    &arch_a.compressed_sha256,
                ),
                2 => (
                    "Translation-en",
                    super::translation::handler(state, name("Translation-en"))
                        .await
                        .unwrap(),
                    tr_a.plain_size,
                    &tr_a.plain_sha256,
                ),
                3 => (
                    "Translation-en.gz",
                    super::translation::handler(state, name("Translation-en.gz"))
                        .await
                        .unwrap(),
                    tr_a.compressed_size,
                    &tr_a.compressed_sha256,
                ),
                4 => (
                    "by-hash Packages",
                    super::by_hash::handler(state, by_hash(&arch_a.plain_sha256))
                        .await
                        .unwrap()
                        .into_response(),
                    arch_a.plain_size,
                    &arch_a.plain_sha256,
                ),
                5 => (
                    "by-hash Packages.gz",
                    super::by_hash::handler(state, by_hash(&arch_a.compressed_sha256))
                        .await
                        .unwrap()
                        .into_response(),
                    arch_a.compressed_size,
                    &arch_a.compressed_sha256,
                ),
                6 => (
                    "by-hash Translation-en",
                    super::by_hash::translation_handler(state, tr_by_hash(&tr_a.plain_sha256))
                        .await
                        .unwrap(),
                    tr_a.plain_size,
                    &tr_a.plain_sha256,
                ),
                _ => (
                    "by-hash Translation-en.gz",
                    super::by_hash::translation_handler(state, tr_by_hash(&tr_a.compressed_sha256))
                        .await
                        .unwrap(),
                    tr_a.compressed_size,
                    &tr_a.compressed_sha256,
                ),
            };

            assert_eq!(calls.load(Ordering::SeqCst), 1, "{label}: snapshot fetches");
            assert_eq!(response.status().as_u16(), 200, "{label}: status");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(body.len() as u64, size, "{label}: size");
            assert_eq!(
                &hex::encode(sha2::Sha256::digest(&body)),
                sha256,
                "{label}: sha256"
            );
        }
    }

    #[test]
    fn should_match_domain_gzip_for_empty_body() {
        assert_eq!(crate::domain::gzip(b"").unwrap(), super::EMPTY_GZIP);
    }
}
