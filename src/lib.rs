use std::{marker::PhantomData, sync::Arc, time::Duration};

use anyhow::Context;

use crate::{adapter_apk::ApkReader, adapter_deb::DebReader, domain::AptRepositoryService};

mod adapter_apk;
mod adapter_deb;
mod adapter_github;
mod adapter_http_server;
mod adapter_key_file;
mod adapter_pgp;
mod adapter_rsa;
mod adapter_sqlite;
mod adapter_worker;
mod domain;

pub mod tracing;

#[derive(serde::Deserialize)]
pub struct Config {
    #[serde(rename = "core", default)]
    config: domain::Config,
    #[serde(default)]
    github: adapter_github::Config,
    #[serde(default)]
    http_server: adapter_http_server::Config,
    pgp_cipher: adapter_pgp::Config,
    rsa_signer: adapter_rsa::Config,
    sqlite: adapter_sqlite::Config,
    #[serde(default)]
    worker: adapter_worker::Config,
}

impl Config {
    pub fn from_path(path: impl Into<std::path::PathBuf>) -> anyhow::Result<Self> {
        let path = path.into();
        let (config, unknown) = Self::load(&path)?;
        let shown = display_path(&path);
        for field in unknown {
            ::tracing::warn!(path = %shown.display(), %field, "ignoring unknown config field");
        }
        Ok(config)
    }

    /// Loads the config and returns the dotted paths of unknown fields, in file order.
    pub fn load(path: impl Into<std::path::PathBuf>) -> anyhow::Result<(Self, Vec<String>)> {
        let path = path.into();
        let shown = display_path(&path);
        let bytes = std::fs::read(&path)
            .with_context(|| format!("unable to read file {}", shown.display()))?;
        let content = String::from_utf8(bytes)
            .with_context(|| format!("config file {} is not valid UTF-8", shown.display()))?;
        let mut unknown = Vec::new();
        let config = toml::Deserializer::parse(&content)
            .and_then(|de| serde_ignored::deserialize(de, |field| unknown.push(field.to_string())))
            .with_context(|| format!("invalid config file {}", shown.display()))?;
        Ok((config, unknown))
    }

    pub async fn build(self) -> anyhow::Result<Application> {
        let storage = self.sqlite.build().await?;
        let github = self.github.build()?;
        let config = Arc::from(self.config);
        let give_up_after = Duration::from_secs(self.worker.give_up_after);
        let apt_repository_service = AptRepositoryService {
            package_source: github.clone(),
            release_storage: storage.clone(),
            config: config.clone(),
            clock: PhantomData::<chrono::Utc>,
            deb_extractor: DebReader,
            pgp_cipher: self.pgp_cipher.build()?,
            release_tracker: storage.clone(),
            package_store: storage.clone(),
            give_up_after,
            snapshot: Default::default(),
        };
        let apk_repository_service = domain::ApkRepositoryService {
            config: config.clone(),
            clock: PhantomData::<chrono::Utc>,
            package_source: github.clone(),
            apk_extractor: ApkReader,
            rsa_signer: self.rsa_signer.build()?,
            release_tracker: storage.clone(),
            apk_package_store: storage.clone(),
            give_up_after,
        };
        apt_repository_service
            .rebuild_stored_release()
            .await
            .context("unable to rebuild the stored release")?;
        Ok(Application {
            github,
            http_server: self
                .http_server
                .builder()?
                .with_apt_repository(apt_repository_service.clone())
                .with_apk_repository(apk_repository_service.clone())
                .with_health_checker(storage)
                .with_apt_suite(config.suite.as_ref(), config.codename.as_ref())
                .build()?,
            worker: self
                .worker
                .builder()
                .with_apt_repository(apt_repository_service)
                .with_apk_repository(apk_repository_service)
                .build()?,
        })
    }
}

/// Relative paths are shown absolute so the operator sees which directory was searched;
/// absolute ones are shown as given. Only the message changes, never the file read.
fn display_path(path: &std::path::Path) -> std::path::PathBuf {
    if path.is_relative() {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    }
}

pub struct Application {
    #[expect(unused, reason = "preparation")]
    github: adapter_github::Client,
    http_server: adapter_http_server::Server,
    worker: adapter_worker::Worker,
}

impl Application {
    pub async fn run(self) -> anyhow::Result<()> {
        self.http_server.run().await?;
        self.worker.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::Config;

    const VALID: &str = r#"
[core]
repositories = ["jdrouet/inapt"]
[github]
base_url = "https://api.github.com"
[http_server]
address = "0.0.0.0"
port = 3000
[pgp_cipher]
private_key_path = "/tmp/pgp.pem"
[rsa_signer]
private_key_path = "/tmp/rsa.pem"
[sqlite]
path = "/tmp/inapt.db"
[worker]
interval = 60
"#;

    const MINIMAL: &str = r#"
[pgp_cipher]
private_key_path = "/tmp/pgp.pem"
[rsa_signer]
private_key_path = "/tmp/rsa.pem"
[sqlite]
path = "/tmp/inapt.db"
"#;

    fn temp_config(content: impl AsRef<[u8]>) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(content.as_ref()).unwrap();
        file
    }

    fn with_unknown_fields() -> String {
        format!(
            "{}\n[storage]\npath = \"x\"\n",
            VALID.replace("[github]\n", "[github]\ntokn = \"x\"\n")
        )
    }

    fn warnings(path: &std::path::Path) -> Vec<String> {
        let logs = crate::tracing::testing::capture_logs();
        Config::from_path(path).unwrap();
        logs.text().lines().map(str::to_owned).collect()
    }

    #[test]
    fn should_parse_when_loading_the_packaged_example() {
        let (_, unknown) =
            Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/package/config.toml")).unwrap();
        assert!(unknown.is_empty(), "{unknown:?}");
    }

    #[test]
    fn should_parse_when_loading_the_repository_config() {
        let (_, unknown) =
            Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/config.toml")).unwrap();
        assert!(unknown.is_empty(), "{unknown:?}");
    }

    #[test]
    fn should_report_unknown_fields_when_loading() {
        let file = temp_config(with_unknown_fields());
        let (_, mut unknown) = Config::load(file.path()).unwrap();
        unknown.sort();
        assert_eq!(unknown, ["github.tokn", "storage"]);
    }

    #[test]
    fn should_reject_invalid_utf8_when_loading() {
        let mut bytes = VALID.as_bytes().to_vec();
        bytes.extend_from_slice(b"# \xff\n");
        let file = temp_config(bytes);
        let err = Config::load(file.path())
            .err()
            .expect("invalid UTF-8 was accepted");
        assert_eq!(
            err.to_string(),
            format!("config file {} is not valid UTF-8", file.path().display()),
            "{err:#}"
        );
    }

    #[test]
    fn should_report_a_read_error_when_the_file_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");
        let err = Config::load(&path)
            .err()
            .expect("missing file was accepted");
        assert_eq!(
            err.to_string(),
            format!("unable to read file {}", path.display()),
            "{err:#}"
        );
        assert!(
            matches!(
                err.root_cause()
                    .downcast_ref::<std::io::Error>()
                    .map(|e| e.kind()),
                Some(std::io::ErrorKind::NotFound)
            ),
            "{err:#}"
        );
    }

    #[test]
    fn should_show_the_absolute_path_when_a_relative_config_is_missing() {
        let err = Config::load("./missing-config-342/config.toml")
            .err()
            .expect("missing file was accepted");
        let expected = std::env::current_dir()
            .unwrap()
            .join("missing-config-342/config.toml");
        assert_eq!(
            err.to_string(),
            format!("unable to read file {}", expected.display()),
            "{err:#}"
        );
    }

    #[test]
    fn should_show_an_absolute_config_path_unchanged_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!("{}//./missing.toml", dir.path().display());
        let err = Config::load(&path)
            .err()
            .expect("missing file was accepted");
        assert_eq!(
            err.to_string(),
            format!("unable to read file {path}"),
            "{err:#}"
        );
    }

    #[test]
    fn should_reject_a_zero_worker_interval_when_loading() {
        let file = temp_config(VALID.replace("interval = 60", "interval = 0"));
        let err = Config::load(file.path())
            .err()
            .expect("zero interval was accepted");
        assert_eq!(
            err.to_string(),
            format!("invalid config file {}", file.path().display()),
            "{err:#}"
        );
        assert!(
            format!("{err:#}").contains("worker.interval must be greater than 0"),
            "{err:#}"
        );
    }

    #[test]
    fn should_name_the_path_when_the_file_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let err = Config::load(dir.path())
            .err()
            .expect("a directory was accepted");
        assert_eq!(
            err.to_string(),
            format!("unable to read file {}", dir.path().display()),
            "{err:#}"
        );
    }

    #[test]
    fn should_name_the_path_when_the_config_is_invalid_toml() {
        let file = temp_config("[core\n");
        let err = Config::load(file.path())
            .err()
            .expect("invalid TOML was accepted");
        assert_eq!(
            err.to_string(),
            format!("invalid config file {}", file.path().display()),
            "{err:#}"
        );
    }

    #[test]
    fn should_warn_once_per_unknown_field_when_loading_from_path() {
        let file = temp_config(with_unknown_fields());
        let lines = warnings(file.path());
        assert_eq!(lines.len(), 2, "{lines:?}");
        for field in ["github.tokn", "storage"] {
            let needle = format!("field={field}");
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("WARN") && l.contains(&needle)),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn should_not_warn_when_loading_a_clean_config_from_path() {
        let file = temp_config(VALID);
        let lines = warnings(file.path());
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[test]
    fn should_use_section_defaults_when_optional_sections_are_omitted() {
        let file = temp_config(MINIMAL);
        let (config, unknown) = Config::load(file.path())
            .unwrap_or_else(|err| panic!("minimal config rejected: {err:#}"));
        assert!(unknown.is_empty(), "{unknown:?}");
        assert_eq!(config.config.origin, "GitHub releases");
        assert_eq!(config.config.label, "Debian");
        assert_eq!(config.config.suite, "stable");
        assert_eq!(config.config.version, "0.1.0");
        assert_eq!(config.config.codename, "cucumber");
        assert_eq!(config.config.description, "GitHub releases proxy");
        assert!(config.config.repositories.is_empty());
        assert_eq!(config.github.base_url, "https://api.github.com");
        assert_eq!(config.github.max_retry, 5);
        assert_eq!(config.github.timeout, 60);
        assert_eq!(
            config.http_server.address,
            std::net::IpAddr::from(std::net::Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(config.http_server.port, 3000);
        assert_eq!(config.worker.interval, 43200);
        assert_eq!(config.worker.give_up_after, 604_800);
    }

    #[test]
    fn should_use_configured_give_up_after_when_loading() {
        let file = temp_config(VALID.replace("interval = 60", "give_up_after = 60"));
        let (config, _) = Config::load(file.path()).unwrap();
        assert_eq!(config.worker.give_up_after, 60);
    }

    #[test]
    fn should_reject_a_zero_give_up_after_when_loading() {
        let file = temp_config(VALID.replace("interval = 60", "give_up_after = 0"));
        let err = Config::load(file.path())
            .err()
            .expect("zero give_up_after was accepted");
        assert!(
            format!("{err:#}").contains("worker.give_up_after must be greater than 0"),
            "{err:#}"
        );
    }

    #[test]
    fn should_reject_a_non_integer_give_up_after_when_loading() {
        let file = temp_config(VALID.replace("interval = 60", "give_up_after = \"7d\""));
        let err = Config::load(file.path())
            .err()
            .expect("a non-integer give_up_after was accepted");
        assert!(format!("{err:#}").contains("invalid type"), "{err:#}");
    }

    #[test]
    fn should_name_the_section_when_a_required_section_is_omitted() {
        for (section, header) in [
            (
                "pgp_cipher",
                "[pgp_cipher]\nprivate_key_path = \"/tmp/pgp.pem\"\n",
            ),
            (
                "rsa_signer",
                "[rsa_signer]\nprivate_key_path = \"/tmp/rsa.pem\"\n",
            ),
            ("sqlite", "[sqlite]\npath = \"/tmp/inapt.db\"\n"),
        ] {
            let file = temp_config(MINIMAL.replace(header, ""));
            let err = Config::load(file.path())
                .err()
                .expect("config without a required section was accepted");
            let needle = format!("missing field `{section}`");
            assert!(format!("{err:#}").contains(&needle), "{section}: {err:#}");
        }
    }

    async fn get(url: &str) -> reqwest::Response {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                match reqwest::get(url).await {
                    Ok(response) => return response,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
                }
            }
        })
        .await
        .expect("server did not answer")
    }

    #[tokio::test]
    async fn should_serve_stored_packages_when_built_over_a_stale_stored_release() {
        use sha2::Digest;

        use crate::domain::entity::ReleaseMetadata;
        use crate::domain::prelude::{PackageStore, ReleaseIdentifier, ReleaseStore};

        let dir = tempfile::tempdir().unwrap();
        let storage = crate::adapter_sqlite::SqliteStorage::new(dir.path().join("inapt.db"))
            .await
            .unwrap();
        storage
            .insert_release(ReleaseMetadata {
                origin: "origin".into(),
                label: "label".into(),
                suite: "stable".into(),
                version: "0.1.0".into(),
                codename: "cucumber".into(),
                date: chrono::Utc::now(),
                architectures: vec![],
                components: vec!["main".into()],
                description: "description".into(),
                translation: Default::default(),
            })
            .await
            .unwrap();
        let package = crate::adapter_sqlite::tests::create_test_package(1, 1);
        let scanned = ReleaseIdentifier {
            repo_owner: "owner".into(),
            repo_name: "repo".into(),
            release_id: 1,
        };
        storage
            .insert_scanned_packages(&[scanned], &[package])
            .await
            .unwrap();
        drop(storage);

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let dir_path = dir.path().display();
        let config: Config = toml::from_str(&format!(
            r#"
[http_server]
address = "127.0.0.1"
port = {port}
[pgp_cipher]
private_key_path = "{dir_path}/pgp.pem"
[rsa_signer]
private_key_path = "{dir_path}/rsa.pem"
[sqlite]
path = "{dir_path}/inapt.db"
"#
        ))
        .unwrap();
        let app = config.build().await.unwrap();

        // The worker's first tick would rebuild the Release and hide a missing startup rebuild.
        let _ = app.worker.shutdown().await;
        tokio::spawn(app.http_server.run());

        let base = format!("http://127.0.0.1:{port}/dists/stable");
        let release = get(&format!("{base}/Release")).await;
        assert_eq!(release.status().as_u16(), 200, "served Release");
        let release = release.text().await.unwrap();
        let packages = get(&format!("{base}/main/binary-amd64/Packages")).await;
        assert_eq!(packages.status().as_u16(), 200, "served Packages");
        let packages = packages.bytes().await.unwrap();
        assert!(
            String::from_utf8_lossy(&packages).contains("Package: test-package\n"),
            "{packages:?}"
        );
        let line = format!(
            "{} {} main/binary-amd64/Packages",
            hex::encode(sha2::Sha256::digest(&packages)),
            packages.len()
        );
        assert!(release.contains(&line), "{line}\n{release}");
    }
}
