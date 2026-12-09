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

pub fn build<AR, APK, HC>() -> axum::Router<ServerState<AR, APK, HC>>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    axum::Router::new()
        .route("/health", get(health::handler::<AR, APK, HC>))
        .route(
            "/dists/stable/Release",
            get(release::handler::<AR, APK, HC>),
        )
        .route(
            "/dists/stable/InRelease",
            get(inrelease::handler::<AR, APK, HC>),
        )
        .route(
            "/dists/stable/Release.gpg",
            get(release_gpg::handler::<AR, APK, HC>),
        )
        .route(
            "/dists/stable/main/binary-{arch}/Packages",
            get(packages::handler::<AR, APK, HC>),
        )
        .route(
            "/dists/stable/main/binary-{arch}/Packages.gz",
            get(packages::gz_handler::<AR, APK, HC>),
        )
        .route(
            "/dists/stable/main/binary-{arch}/by-hash/SHA256/{hash}",
            get(by_hash::handler::<AR, APK, HC>),
        )
        .route(
            "/dists/stable/main/i18n/by-hash/SHA256/{hash}",
            get(by_hash::translation_handler::<AR, APK, HC>),
        )
        .route(
            "/pool/main/{p}/{pkg}/{file}",
            get(pool_redirect::handler::<AR, APK, HC>),
        )
        // Translation files (i18n) - serve actual English descriptions
        // Use a single route with filename capture to avoid Axum's "one parameter per segment" limitation
        .route(
            "/dists/stable/main/i18n/{filename}",
            get(translation::handler::<AR, APK, HC>),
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

#[derive(Debug)]
struct ApiError {
    status_code: axum::http::StatusCode,
    message: Cow<'static, str>,
}

impl ApiError {
    #[inline]
    fn internal(message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status_code: axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }

    #[inline]
    fn not_found(message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status_code: axum::http::StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        // The 5xx message is discarded here; callers must log the underlying error themselves.
        if self.status_code.is_server_error() {
            return (self.status_code, "internal server error").into_response();
        }
        (self.status_code, self.message).into_response()
    }
}

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse;

    use crate::adapter_http_server::HealthCheck;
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
        let response =
            super::ApiError::internal("open /var/lib/inapt/secret.key: permission denied")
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

    /// Test that the router can be built without panicking.
    /// This catches invalid route patterns (like having multiple parameters in one segment)
    /// at test time rather than at runtime.
    #[test]
    fn should_build_router_without_panicking() {
        // This will panic if any route pattern is invalid
        let _router =
            super::build::<MockAptRepositoryService, MockApkRepositoryService, MockHealthCheck>();
    }
}
