use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::adapter_http_server::{HealthCheck, ServerState};

/// Redirects to the GitHub asset URL for a given Debian package.
///
/// Returns HTTP 308 (Permanent Redirect) pointing to the upstream download URL.
/// Returns 404 `package not found` for a missing `.deb` name and `not found` for any other unmatched name.
pub async fn handler<AR, APK, HC>(
    State(state): State<ServerState<AR, APK, HC>>,
    Path((_, name, filename)): Path<(String, String, String)>,
) -> Result<Response, super::ApiError>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    let item = state
        .apt_repository
        .package(name.as_str(), filename.as_str())
        .await
        .map_err(|err| {
            tracing::error!(error = ?err, "something went wrong");
            super::ApiError::internal("ooops")
        })?;
    // Only `.deb` names look like a package request; anything else is an unknown path.
    let item = item.ok_or_else(|| {
        super::ApiError::not_found(if filename.ends_with(".deb") {
            "package not found"
        } else {
            "not found"
        })
    })?;
    let location = HeaderValue::try_from(item.asset.url).map_err(|err| {
        tracing::error!(error = ?err, "invalid asset url");
        super::ApiError::internal("invalid asset url")
    })?;
    Ok((
        StatusCode::PERMANENT_REDIRECT,
        [(header::LOCATION, location)],
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use axum::extract::{Path, State};
    use axum::response::{IntoResponse, Response};

    use crate::adapter_http_server::{HealthCheck, ServerState};
    use crate::domain::entity::{DebAsset, FileMetadata, Package, PackageControl, PackageMetadata};
    use crate::domain::prelude::{MockApkRepositoryService, MockAptRepositoryService};

    #[derive(Clone)]
    struct MockHealthCheck;

    impl HealthCheck for MockHealthCheck {
        async fn health_check(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn package(url: &str) -> Package {
        Package {
            metadata: PackageMetadata {
                control: PackageControl {
                    package: "tool".to_string(),
                    version: "1.0.0".to_string(),
                    section: Some("utils".to_string()),
                    priority: "optional".to_string(),
                    architecture: "amd64".to_string(),
                    maintainer: "Test <test@example.com>".to_string(),
                    description: vec!["Tool".to_string()],
                    others: HashMap::new(),
                },
                file: FileMetadata {
                    size: 1024,
                    sha256: "sha-1".to_string(),
                },
            },
            asset: DebAsset {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id: 1,
                asset_id: 1,
                filename: "tool_1.0.0_amd64.deb".to_string(),
                url: url.to_string(),
                size: 1024,
                sha256: None,
            },
        }
    }

    async fn call_with(
        name: &'static str,
        filename: &'static str,
        found: Option<Package>,
    ) -> Response {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_package()
            .withf(move |n, f| n == name && f == filename)
            .once()
            .return_once(|_, _| Box::pin(async move { Ok(found) }));
        super::handler(
            State(ServerState {
                apt_repository,
                apk_repository: MockApkRepositoryService::new(),
                health_checker: MockHealthCheck,
            }),
            Path(("t".to_string(), name.to_string(), filename.to_string())),
        )
        .await
        .into_response()
    }

    async fn call(url: &str) -> Response {
        call_with("tool", "tool_1.0.0_amd64.deb", Some(package(url))).await
    }

    async fn body(response: Response) -> axum::body::Bytes {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn should_return_generic_not_found_when_filename_is_not_deb() {
        let response = call_with("foo", "bar", None).await;
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
        assert_eq!(&body(response).await[..], b"not found");
    }

    #[tokio::test]
    async fn should_return_not_found_when_package_missing() {
        let response = call_with("tool", "nonexistent.deb", None).await;
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
        assert_eq!(&body(response).await[..], b"package not found");
    }

    #[tokio::test]
    async fn should_redirect_when_asset_name_has_no_deb_suffix() {
        let mut pkg = package("https://example.com/tool");
        pkg.asset.filename = "tool".to_string();
        let response = call_with("tool", "tool", Some(pkg)).await;
        assert_eq!(
            response.status(),
            axum::http::StatusCode::PERMANENT_REDIRECT
        );
        assert_eq!(
            response.headers().get("location").unwrap(),
            "https://example.com/tool"
        );
    }

    #[tokio::test]
    async fn should_redirect_to_asset_url() {
        let response = call("https://example.com/test.deb").await;
        assert_eq!(
            response.status(),
            axum::http::StatusCode::PERMANENT_REDIRECT
        );
        assert_eq!(
            response.headers().get("location").unwrap(),
            "https://example.com/test.deb"
        );
    }

    #[tokio::test]
    async fn should_return_generic_error_when_asset_url_is_invalid() {
        let response = call("https://example.com/a\nb").await;
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"internal server error");
    }
}
