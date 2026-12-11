use axum::extract::State;

use crate::adapter_http_server::{HealthCheck, ServerState, handler::ApiError};

/// Serves the Release and its signature as one OpenPGP cleartext-signed document, signed once at publish time.
#[tracing::instrument(skip_all)]
pub async fn handler<AR, APK, HC>(
    State(state): State<ServerState<AR, APK, HC>>,
) -> Result<String, ApiError>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    let snapshot = state
        .apt_repository
        .snapshot()
        .await
        .map_err(|err| ApiError::internal("unable to fetch signed release", err))?
        .ok_or_else(|| ApiError::not_found("release not found"))?;
    Ok(snapshot.in_release.clone())
}

#[cfg(test)]
mod tests {
    use crate::adapter_http_server::HealthCheck;
    use crate::domain::prelude::{MockApkRepositoryService, MockAptRepositoryService};

    #[derive(Clone)]
    struct MockHealthCheck;

    impl HealthCheck for MockHealthCheck {
        async fn health_check(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn should_return_error_if_empty() {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_snapshot()
            .once()
            .return_once(|| Box::pin(async move { Ok(None) }));
        let state = crate::adapter_http_server::ServerState {
            apt_repository,
            apk_repository: MockApkRepositoryService::new(),
            health_checker: MockHealthCheck,
        };
        let err = super::handler(axum::extract::State(state))
            .await
            .unwrap_err();
        assert_eq!(err.status_code, axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn should_return_payload() {
        let snapshot = super::super::test_snapshot("d");
        let expected = snapshot.in_release.clone();
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_snapshot()
            .once()
            .return_once(move || Box::pin(async move { Ok(Some(snapshot)) }));
        let state = crate::adapter_http_server::ServerState {
            apt_repository,
            apk_repository: MockApkRepositoryService::new(),
            health_checker: MockHealthCheck,
        };
        let value = super::handler(axum::extract::State(state)).await.unwrap();
        assert_eq!(value, expected);
        assert!(value.starts_with("cleartext:"));
    }
}
