use std::future::Future;

use anyhow::Context;

mod handler;
mod middleware;

/// Trait for components that can report their health status.
/// Used by the HTTP server to implement the `/health` endpoint.
pub trait HealthCheck: Send + Sync + 'static {
    /// Check if the component is healthy.
    /// Returns Ok(()) if healthy, Err with details if not.
    fn health_check(&self) -> impl Future<Output = anyhow::Result<()>> + Send;
}

const DEFAULT_ADDRESS: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
const DEFAULT_PORT: u16 = 3000;

#[derive(serde::Deserialize)]
pub struct Config {
    #[serde(default = "Config::default_address")]
    pub(crate) address: std::net::IpAddr,
    #[serde(default = "Config::default_port")]
    pub(crate) port: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            address: Self::default_address(),
            port: Self::default_port(),
        }
    }
}

impl Config {
    pub const fn default_address() -> std::net::IpAddr {
        DEFAULT_ADDRESS
    }
    pub const fn default_port() -> u16 {
        DEFAULT_PORT
    }

    pub fn builder<AR, APK, HC>(self) -> anyhow::Result<ServerBuilder<AR, APK, HC>> {
        Ok(ServerBuilder {
            address: std::net::SocketAddr::from((self.address, self.port)),
            apt_repository: None,
            apk_repository: None,
            health_checker: None,
            apt_suite: None,
        })
    }
}

#[derive(Debug)]
pub struct ServerBuilder<AR, APK, HC> {
    address: std::net::SocketAddr,
    apt_repository: Option<AR>,
    apk_repository: Option<APK>,
    health_checker: Option<HC>,
    apt_suite: Option<(String, String)>,
}

impl<AR, APK, HC> ServerBuilder<AR, APK, HC>
where
    AR: Clone + crate::domain::prelude::AptRepositoryReader,
    APK: Clone + crate::domain::prelude::ApkRepositoryReader,
    HC: Clone + HealthCheck,
{
    pub fn with_apt_repository(self, value: AR) -> Self {
        Self {
            apt_repository: Some(value),
            ..self
        }
    }

    pub fn with_apk_repository(self, value: APK) -> Self {
        Self {
            apk_repository: Some(value),
            ..self
        }
    }

    pub fn with_health_checker(self, value: HC) -> Self {
        Self {
            health_checker: Some(value),
            ..self
        }
    }

    pub fn with_apt_suite(self, suite: impl Into<String>, codename: impl Into<String>) -> Self {
        Self {
            apt_suite: Some((suite.into(), codename.into())),
            ..self
        }
    }

    pub fn build(self) -> anyhow::Result<Server> {
        let (suite, codename) = self
            .apt_suite
            .ok_or_else(|| anyhow::anyhow!("apt suite not defined"))?;
        check_dist_name("suite", &suite)?;
        check_dist_name("codename", &codename)?;
        let router = handler::build(&suite, &codename)
            .layer(middleware::tracing::layer())
            .with_state(ServerState {
                apt_repository: self
                    .apt_repository
                    .ok_or_else(|| anyhow::anyhow!("apt_repository service not defined"))?,
                apk_repository: self
                    .apk_repository
                    .ok_or_else(|| anyhow::anyhow!("apk_repository service not defined"))?,
                health_checker: self
                    .health_checker
                    .ok_or_else(|| anyhow::anyhow!("health_checker not defined"))?,
            });
        Ok(Server {
            address: self.address,
            router,
        })
    }
}

/// A name becomes one literal `/dists/<name>/` path segment, so it must not
/// contain route syntax, separators or characters that apt percent-encodes.
fn check_dist_name(key: &str, value: &str) -> anyhow::Result<()> {
    let valid = !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'));
    anyhow::ensure!(
        valid,
        "core.{key} {value:?} must be a non-empty name of ASCII letters, digits, '.', '_', '+' or '-', other than '.' or '..'"
    );
    Ok(())
}

#[derive(Debug)]
pub struct Server {
    address: std::net::SocketAddr,
    router: axum::Router,
}

impl Server {
    pub async fn run(self) -> anyhow::Result<()> {
        let listener = tokio::net::TcpListener::bind(self.address).await?;
        tracing::info!(address = ?self.address, "starting server");
        axum::serve(listener, self.router)
            .await
            .context("server crashed")
    }
}

#[derive(Clone)]
pub(crate) struct ServerState<AR, APK, HC>
where
    AR: Clone + crate::domain::prelude::AptRepositoryReader,
    APK: Clone + crate::domain::prelude::ApkRepositoryReader,
    HC: Clone + HealthCheck,
{
    pub(crate) apt_repository: AR,
    pub(crate) apk_repository: APK,
    pub(crate) health_checker: HC,
}

#[cfg(test)]
mod tests {
    use crate::domain::prelude::{MockApkRepositoryService, MockAptRepositoryService};

    #[derive(Clone)]
    struct MockHealthCheck;

    impl super::HealthCheck for MockHealthCheck {
        async fn health_check(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn mock_apt() -> MockAptRepositoryService {
        let mut mock = MockAptRepositoryService::new();
        mock.expect_clone().returning(mock_apt);
        mock
    }

    fn mock_apk() -> MockApkRepositoryService {
        let mut mock = MockApkRepositoryService::new();
        mock.expect_clone().returning(mock_apk);
        mock
    }

    #[test]
    fn should_validate_suite_and_codename_when_building() {
        let cases = [
            ("", "trixie", Some("core.suite")),
            ("a/b", "trixie", Some("core.suite")),
            ("{x}", "trixie", Some("core.suite")),
            ("{x", "trixie", Some("core.suite")),
            ("st able", "trixie", Some("core.suite")),
            ("a~b", "trixie", Some("core.suite")),
            (".", "trixie", Some("core.suite")),
            ("..", "trixie", Some("core.suite")),
            ("bookworm", "{x}", Some("core.codename")),
            ("bookworm", "trixie", None),
            ("stable", "stable", None),
        ];
        for (suite, codename, expected) in cases {
            let result = super::Config::default()
                .builder::<MockAptRepositoryService, MockApkRepositoryService, MockHealthCheck>()
                .unwrap()
                .with_apt_repository(mock_apt())
                .with_apk_repository(mock_apk())
                .with_health_checker(MockHealthCheck)
                .with_apt_suite(suite, codename)
                .build();
            match expected {
                Some(key) => {
                    let error = result.unwrap_err().to_string();
                    assert!(error.contains(key), "{suite:?}/{codename:?}: {error}");
                }
                None => assert!(result.is_ok(), "{suite:?}/{codename:?}"),
            }
        }
    }
}
