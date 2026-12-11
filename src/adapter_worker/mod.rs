use std::time::Duration;

use anyhow::Context;

#[derive(serde::Deserialize)]
pub struct Config {
    #[serde(
        default = "Config::default_interval",
        deserialize_with = "positive_interval"
    )]
    pub(crate) interval: u64,
    #[serde(
        default = "Config::default_give_up_after",
        deserialize_with = "positive_give_up_after"
    )]
    pub(crate) give_up_after: u64,
}

fn positive<'de, D: serde::Deserializer<'de>>(deserializer: D, key: &str) -> Result<u64, D::Error> {
    let value = <u64 as serde::Deserialize>::deserialize(deserializer)?;
    if value == 0 {
        return Err(serde::de::Error::custom(format!(
            "worker.{key} must be greater than 0"
        )));
    }
    Ok(value)
}

fn positive_interval<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    positive(deserializer, "interval")
}

fn positive_give_up_after<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u64, D::Error> {
    positive(deserializer, "give_up_after")
}

impl Default for Config {
    fn default() -> Self {
        Self {
            interval: Self::default_interval(),
            give_up_after: Self::default_give_up_after(),
        }
    }
}

impl Config {
    pub const fn default_interval() -> u64 {
        60 * 60 * 12 // 12h
    }

    pub const fn default_give_up_after() -> u64 {
        60 * 60 * 24 * 7 // 7d
    }

    pub fn builder<AR, APK>(self) -> WorkerBuilder<AR, APK> {
        WorkerBuilder {
            apt_repository: None,
            apk_repository: None,
            interval: Duration::from_secs(self.interval),
        }
    }
}

pub struct WorkerBuilder<AR, APK> {
    apt_repository: Option<AR>,
    apk_repository: Option<APK>,
    interval: Duration,
}

impl<AR, APK> WorkerBuilder<AR, APK>
where
    AR: crate::domain::prelude::AptRepositoryWriter,
    APK: crate::domain::prelude::ApkRepositoryWriter,
{
    pub fn with_apt_repository(self, service: AR) -> Self {
        Self {
            apt_repository: Some(service),
            ..self
        }
    }

    pub fn with_apk_repository(self, service: APK) -> Self {
        Self {
            apk_repository: Some(service),
            ..self
        }
    }

    pub fn build(self) -> anyhow::Result<Worker> {
        let runner = Runner {
            sighup: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                .context("unable to listen to SIGHUP")?,
            apt_repository: self
                .apt_repository
                .ok_or_else(|| anyhow::anyhow!("apt repository not specified"))?,
            apk_repository: self
                .apk_repository
                .ok_or_else(|| anyhow::anyhow!("apk repository not specified"))?,
            interval: self.interval,
        };
        let runner = tokio::spawn(runner.run());

        Ok(Worker { runner })
    }
}

#[derive(Debug)]
pub struct Worker {
    runner: tokio::task::JoinHandle<()>,
}

impl Worker {
    pub async fn shutdown(self) -> anyhow::Result<()> {
        self.runner.abort();
        self.runner.await.context("worker didn't stop gracefully")
    }
}

struct Runner<AR, APK> {
    sighup: tokio::signal::unix::Signal,
    apt_repository: AR,
    apk_repository: APK,
    interval: Duration,
}

impl<AR, APK> Runner<AR, APK>
where
    AR: crate::domain::prelude::AptRepositoryWriter,
    APK: crate::domain::prelude::ApkRepositoryWriter,
{
    async fn run(mut self) {
        tracing::info!("starting worker");
        let mut interval = tokio::time::interval(self.interval);
        let mut failures = 0u32;
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = self.sighup.recv() => {
                    tracing::info!("received SIGHUP, forcing synchro");
                    interval.reset();
                }
            }
            tracing::info!("starting synchro");

            let mut has_error = false;

            match self.apt_repository.synchronize().await {
                Ok(_) => tracing::info!("apt synchro completed"),
                Err(err) => {
                    has_error = true;
                    tracing::error!(error = ?err, "apt synchro failed");
                }
            }

            match self.apk_repository.synchronize().await {
                Ok(_) => tracing::info!("apk synchro completed"),
                Err(err) => {
                    has_error = true;
                    tracing::error!(error = ?err, "apk synchro failed");
                }
            }

            if let Some(wait) = on_sync_result(&mut failures, has_error, self.interval) {
                interval.reset_after(wait);
            }
        }
    }
}

fn on_sync_result(failures: &mut u32, has_error: bool, interval: Duration) -> Option<Duration> {
    if has_error {
        *failures = failures.saturating_add(1);
        let wait = retry_delay(*failures, interval);
        tracing::warn!(wait = wait.as_secs(), "synchro failed, retrying later");
        Some(wait)
    } else {
        *failures = 0;
        tracing::info!("synchro completed");
        None
    }
}

// Exponential backoff capped at the sync interval so a failing repository cannot exhaust the GitHub rate limit.
fn retry_delay(failures: u32, interval: Duration) -> Duration {
    Duration::from_secs(30)
        .saturating_mul(2u32.saturating_pow(failures.saturating_sub(1)))
        .min(interval)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERVAL: Duration = Duration::from_secs(60 * 60 * 12);

    fn secs(value: u64) -> Option<Duration> {
        Some(Duration::from_secs(value))
    }

    #[test]
    fn should_double_the_delay_and_reset_when_sync_succeeds() {
        let mut failures = 0;
        let results: Vec<_> = [true, true, true, false, true]
            .into_iter()
            .map(|has_error| on_sync_result(&mut failures, has_error, INTERVAL))
            .collect();
        assert_eq!(results, [secs(30), secs(60), secs(120), None, secs(30)]);
    }

    #[test]
    fn should_grow_the_delay_exponentially_when_failures_repeat() {
        let mut failures = 0;
        let mut last = None;
        for _ in 0..11 {
            last = on_sync_result(&mut failures, true, INTERVAL);
        }
        assert_eq!(last, secs(30720));
    }

    #[test]
    fn should_cap_the_delay_at_the_interval_when_failures_exceed_it() {
        let mut failures = 11;
        assert_eq!(on_sync_result(&mut failures, true, INTERVAL), secs(43200));
    }

    #[test]
    fn should_not_overflow_when_failure_counter_is_saturated() {
        let mut failures = u32::MAX;
        assert_eq!(on_sync_result(&mut failures, true, INTERVAL), secs(43200));
    }

    #[test]
    fn should_use_the_interval_when_it_is_shorter_than_the_first_delay() {
        let mut failures = 0;
        let interval = Duration::from_secs(10);
        assert_eq!(on_sync_result(&mut failures, true, interval), secs(10));
    }

    #[test]
    fn should_default_the_interval_to_12_hours_when_it_is_omitted() {
        // An empty string is the body of a `[worker]` section with no `interval` key.
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.interval, 43_200);
    }

    struct FailingSync;

    impl crate::domain::prelude::AptRepositoryWriter for FailingSync {
        async fn synchronize(&self) -> anyhow::Result<()> {
            anyhow::bail!("boom")
        }
    }

    impl crate::domain::prelude::ApkRepositoryWriter for FailingSync {
        async fn synchronize(&self) -> anyhow::Result<()> {
            anyhow::bail!("boom")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn should_log_one_error_per_format_when_a_sync_cycle_fails() {
        let logs = crate::tracing::testing::capture_logs();
        let runner = Runner {
            sighup: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).unwrap(),
            apt_repository: FailingSync,
            apk_repository: FailingSync,
            interval: INTERVAL,
        };

        let res = tokio::time::timeout(Duration::from_secs(1), runner.run()).await;

        assert!(res.is_err(), "worker loop exited:\n{}", logs.text());
        let text = logs.text();
        let errors: Vec<_> = text.lines().filter(|l| l.contains(" ERROR ")).collect();
        assert_eq!(errors.len(), 2, "{text}");
        assert!(
            errors[0].contains("apt synchro failed") && errors[1].contains("apk synchro failed"),
            "{text}"
        );
        let warns: Vec<_> = text.lines().filter(|l| l.contains(" WARN ")).collect();
        assert_eq!(warns.len(), 1, "{text}");
        assert!(
            warns[0].contains("synchro failed, retrying later") && warns[0].contains("wait=30"),
            "{text}"
        );
    }
}
