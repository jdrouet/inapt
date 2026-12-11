use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};

use crate::adapter_http_server::{HealthCheck, ServerState};

pub async fn handler<AR, APK, HC>(
    State(state): State<ServerState<AR, APK, HC>>,
    Path(arch): Path<String>,
) -> Result<Response, super::ApiError>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    let snapshot = state
        .apt_repository
        .snapshot()
        .await
        .map_err(|err| super::ApiError::internal("unable to fetch packages", err))?;
    let plain = snapshot
        .and_then(|snapshot| snapshot.packages(&arch).map(|file| file.plain.clone()))
        .unwrap_or_default();
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], plain).into_response())
}

// Example of output
//
// Package: foo
// Version: 1.0.0-1
// Architecture: amd64
// Maintainer: Alice <alice@example.com>
// Installed-Size: 1024
// Depends: bar (>= 2.0)
// Section: utils
// Priority: optional
// Description: Foo package
// Filename: pool/main/f/foo/foo_1.0.0-1_amd64.deb
// Size: 12345
// SHA256: 1111111111111111111111111111111111111111111111111111111111111111

// Package: bar
// Version: 2.0.0-1
// Architecture: amd64
// Maintainer: Bob <bob@example.com>
// Installed-Size: 2048
// Depends: libc6 (>= 2.28)
// Section: libs
// Priority: required
// Description: Bar package
// Filename: pool/main/b/bar/bar_2.0.0-1_amd64.deb
// Size: 23456
// SHA256: 2222222222222222222222222222222222222222222222222222222222222222

pub async fn gz_handler<AR, APK, HC>(
    State(state): State<ServerState<AR, APK, HC>>,
    Path(arch): Path<String>,
) -> Result<Vec<u8>, super::ApiError>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    let snapshot = state
        .apt_repository
        .snapshot()
        .await
        .map_err(|err| super::ApiError::internal("unable to fetch packages", err))?;
    Ok(snapshot
        .and_then(|snapshot| snapshot.packages(&arch).map(|file| file.compressed.clone()))
        .unwrap_or_else(|| super::EMPTY_GZIP.to_vec()))
}

#[cfg(test)]
mod tests {
    use axum::extract::{Path, State};

    use crate::{
        adapter_http_server::{HealthCheck, ServerState},
        domain::prelude::{MockApkRepositoryService, MockAptRepositoryService},
    };

    #[derive(Clone)]
    struct MockHealthCheck;

    impl HealthCheck for MockHealthCheck {
        async fn health_check(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn state_with(
        apt_repository: MockAptRepositoryService,
    ) -> State<ServerState<MockAptRepositoryService, MockApkRepositoryService, MockHealthCheck>>
    {
        State(ServerState {
            apt_repository,
            apk_repository: MockApkRepositoryService::new(),
            health_checker: MockHealthCheck,
        })
    }

    fn serving(
        snapshot: Option<std::sync::Arc<crate::domain::entity::ReleaseSnapshot>>,
    ) -> MockAptRepositoryService {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_snapshot()
            .once()
            .return_once(|| Box::pin(async { Ok(snapshot) }));
        apt_repository
    }

    #[tokio::test]
    async fn should_list_packages_when_requested() {
        let snapshot = super::super::test_snapshot("A test package");
        let expected = snapshot.packages("amd64").unwrap().plain.clone();
        let response = super::handler(state_with(serving(Some(snapshot))), Path("amd64".into()))
            .await
            .unwrap();
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/plain; charset=utf-8"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), expected);
    }

    #[tokio::test]
    async fn should_return_empty_packages_when_nothing_is_published_or_arch_is_unknown() {
        let response = super::handler(state_with(serving(None)), Path("amd64".into()))
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body.is_empty());

        let snapshot = super::super::test_snapshot("A test package");
        let response = super::handler(state_with(serving(Some(snapshot))), Path("arm64".into()))
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn should_return_error_when_packages_fetch_fails() {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_snapshot()
            .once()
            .return_once(|| Box::pin(async { Err(anyhow::anyhow!("fetch error")) }));
        let res = super::handler(state_with(apt_repository), Path("amd64".into())).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn should_return_compressed_packages_when_gz_requested() {
        let snapshot = super::super::test_snapshot("A test package");
        let expected = snapshot.packages("amd64").unwrap().compressed.clone();
        let res = super::gz_handler(state_with(serving(Some(snapshot))), Path("amd64".into()))
            .await
            .unwrap();
        assert_eq!(res, expected);
    }

    #[tokio::test]
    async fn should_return_empty_gzip_when_nothing_is_published_or_arch_is_unknown() {
        let res = super::gz_handler(state_with(serving(None)), Path("amd64".into()))
            .await
            .unwrap();
        assert_eq!(res, super::super::EMPTY_GZIP);

        let snapshot = super::super::test_snapshot("A test package");
        let res = super::gz_handler(state_with(serving(Some(snapshot))), Path("arm64".into()))
            .await
            .unwrap();
        assert_eq!(res, super::super::EMPTY_GZIP);
    }

    #[tokio::test]
    async fn should_return_error_when_gz_packages_fetch_fails() {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_snapshot()
            .once()
            .return_once(|| Box::pin(async { Err(anyhow::anyhow!("fetch error")) }));
        let res = super::gz_handler(state_with(apt_repository), Path("amd64".into())).await;
        assert!(res.is_err());
    }
}
