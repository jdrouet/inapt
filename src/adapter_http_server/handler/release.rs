use axum::extract::State;

use crate::adapter_http_server::handler::ApiError;
use crate::adapter_http_server::{HealthCheck, ServerState};

#[tracing::instrument(skip_all, err(Debug))]
pub async fn handler<AR, APK, HC>(
    State(state): State<ServerState<AR, APK, HC>>,
) -> Result<String, ApiError>
where
    AR: crate::domain::prelude::AptRepositoryReader + Clone,
    APK: crate::domain::prelude::ApkRepositoryReader + Clone,
    HC: HealthCheck + Clone,
{
    let Some(meta) = state
        .apt_repository
        .release_metadata()
        .await
        .map_err(|err| {
            tracing::error!(error = ?err, "unable to fetch release");
            ApiError::internal("unable to fetch release")
        })?
    else {
        return Err(ApiError::not_found("release not found"));
    };
    Ok(meta.serialize().to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::response::IntoResponse;

    use crate::adapter_http_server::HealthCheck;
    use crate::domain::entity::ReleaseMetadata;
    use crate::domain::prelude::{MockApkRepositoryService, MockAptRepositoryService};

    #[derive(Clone)]
    struct MockHealthCheck;

    impl HealthCheck for MockHealthCheck {
        async fn health_check(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    // Example of returned data
    //
    // Origin: Debian
    // Label: Debian
    // Suite: stable
    // Version: 12.5
    // Codename: bookworm
    // Date: Tue, 04 Jun 2024 12:34:56 UTC
    // Architectures: amd64 arm64
    // Components: main contrib non-free
    // Description: Debian 12.5 Release
    //
    // MD5Sum:
    //  1234567890abcdef1234567890abcdef 12345 main/binary-amd64/Packages
    //  abcdef1234567890abcdef1234567890 23456 main/binary-amd64/Packages.gz
    //
    // SHA256:
    //  1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef 12345 main/binary-amd64/Packages
    //  abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890 23456 main/binary-amd64/Packages.gz

    #[tokio::test]
    async fn should_return_error_if_empty() {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_release_metadata()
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

    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn should_log_error_and_return_generic_body_when_lookup_fails() {
        let logs = LogBuffer::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_release_metadata()
            .once()
            .return_once(|| {
                Box::pin(async move {
                    Err(
                        anyhow::anyhow!("open /var/lib/inapt/db.sqlite: permission denied")
                            .context("loading release metadata"),
                    )
                })
            });
        let state = crate::adapter_http_server::ServerState {
            apt_repository,
            apk_repository: MockApkRepositoryService::new(),
            health_checker: MockHealthCheck,
        };
        let response = super::handler(axum::extract::State(state))
            .await
            .unwrap_err()
            .into_response();

        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(body, "internal server error");
        assert!(!body.contains("/var/lib/inapt"));
        let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(logged.contains("loading release metadata"), "{logged}");
        assert!(logged.contains("permission denied"), "{logged}");
    }

    #[tokio::test]
    async fn should_return_payload() {
        let mut apt_repository = MockAptRepositoryService::new();
        apt_repository
            .expect_release_metadata()
            .once()
            .return_once(|| {
                let value = ReleaseMetadata {
                    origin: "GitHub".into(),
                    label: "Debian".into(),
                    suite: "Stable".into(),
                    version: "1.2.3".into(),
                    codename: "Whatever".into(),
                    date: chrono::DateTime::from_timestamp(1286705410, 0).unwrap(),
                    architectures: Vec::default(),
                    components: vec!["main".into()],
                    description: "Mirror to GitHub".into(),
                    translation: Default::default(),
                };
                Box::pin(async move { Ok(Some(value)) })
            });
        let state = crate::adapter_http_server::ServerState {
            apt_repository,
            apk_repository: MockApkRepositoryService::new(),
            health_checker: MockHealthCheck,
        };
        let value = super::handler(axum::extract::State(state)).await.unwrap();
        assert_eq!(
            value,
            "Origin: GitHub\nLabel: Debian\nSuite: Stable\nVersion: 1.2.3\nCodename: Whatever\nComponents: main\nDate: Sun, 10 Oct 2010 10:10:10 +0000\nAcquire-By-Hash: yes\nDescription: Mirror to GitHub\n"
        );
    }
}
