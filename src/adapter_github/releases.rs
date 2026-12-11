use crate::adapter_github::entity::Repository;

impl super::Client {
    /// Download a remote asset to a temporary file by URL.
    async fn download_asset(
        &self,
        url: &str,
        size: u64,
    ) -> anyhow::Result<Option<temp_file::TempFile>> {
        use futures::StreamExt;
        use tokio::io::AsyncWriteExt;

        let file = temp_file::empty();
        let mut tmp_file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(file.path())
            .await?;

        let response = self.inner.get(url).send().await?;
        if matches!(
            response.status(),
            reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::GONE
        ) {
            return Ok(None);
        }
        let mut byte_stream = response.error_for_status()?.bytes_stream();
        tracing::info!("downloading file");
        let mut written = 0;
        while let Some(item) = byte_stream.next().await {
            written += tokio::io::copy(&mut item?.as_ref(), &mut tmp_file).await?;
        }
        // Waits for the last write and surfaces its error, so the file is complete when read.
        tmp_file.flush().await?;
        // The body length differs from GitHub's asset size: fail so the next sync retries.
        anyhow::ensure!(
            written == size,
            "downloaded {written} bytes, expected {size}"
        );
        tracing::info!("download complete");

        Ok(Some(file))
    }

    /// Parse a "owner/name" repo string into its two parts.
    fn parse_repo(repo: &str) -> anyhow::Result<(&str, &str)> {
        repo.split_once('/')
            .ok_or_else(|| anyhow::anyhow!("unable to get owner and repo name"))
    }
}

impl crate::domain::prelude::PackageSource for super::Client {
    #[tracing::instrument(skip_all, fields(filename = asset.filename))]
    async fn fetch_deb(
        &self,
        asset: &crate::domain::entity::DebAsset,
    ) -> anyhow::Result<Option<temp_file::TempFile>> {
        self.download_asset(&asset.url, asset.size).await
    }

    #[tracing::instrument(skip(self))]
    async fn stream_releases_with_assets(
        &self,
        repo: &str,
    ) -> anyhow::Result<Vec<crate::domain::entity::ReleaseWithAssets>> {
        let (repo_owner, repo_name) = Self::parse_repo(repo)?;

        let mut result = Vec::new();
        let repo_ref = Repository::new(repo_owner, repo_name);
        let mut release_stream = self.stream_releases(repo_ref);
        while let Some(release) = release_stream.next().await? {
            let assets: Vec<crate::domain::entity::DebAsset> = release
                .assets
                .into_iter()
                .filter(|asset| asset.browser_download_url.ends_with(".deb"))
                .map(|asset| crate::domain::entity::DebAsset {
                    repo_owner: repo_owner.to_string(),
                    repo_name: repo_name.to_string(),
                    release_id: release.id,
                    asset_id: asset.id,
                    filename: asset.name,
                    size: asset.size,
                    url: asset.browser_download_url,
                    sha256: None,
                })
                .collect();

            result.push(crate::domain::entity::ReleaseWithAssets {
                release_id: release.id,
                repo_owner: repo_owner.to_string(),
                repo_name: repo_name.to_string(),
                assets,
            });
        }
        Ok(result)
    }

    #[tracing::instrument(skip_all, fields(filename = asset.filename))]
    async fn fetch_apk(
        &self,
        asset: &crate::domain::entity::ApkAsset,
    ) -> anyhow::Result<Option<temp_file::TempFile>> {
        self.download_asset(&asset.url, asset.size).await
    }

    #[tracing::instrument(skip(self))]
    async fn stream_apk_releases_with_assets(
        &self,
        repo: &str,
    ) -> anyhow::Result<Vec<crate::domain::entity::ApkReleaseWithAssets>> {
        let (repo_owner, repo_name) = Self::parse_repo(repo)?;

        let mut result = Vec::new();
        let repo_ref = Repository::new(repo_owner, repo_name);
        let mut release_stream = self.stream_releases(repo_ref);
        while let Some(release) = release_stream.next().await? {
            let assets: Vec<crate::domain::entity::ApkAsset> = release
                .assets
                .into_iter()
                .filter(|asset| asset.browser_download_url.ends_with(".apk"))
                .map(|asset| crate::domain::entity::ApkAsset {
                    repo_owner: repo_owner.to_string(),
                    repo_name: repo_name.to_string(),
                    release_id: release.id,
                    asset_id: asset.id,
                    filename: asset.name,
                    size: asset.size,
                    url: asset.browser_download_url,
                    sha256: None,
                })
                .collect();

            result.push(crate::domain::entity::ApkReleaseWithAssets {
                release_id: release.id,
                repo_owner: repo_owner.to_string(),
                repo_name: repo_name.to_string(),
                assets,
            });
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::{StatusCode, Uri};

    use crate::domain::prelude::PackageSource;
    use crate::tracing::testing::capture_logs;

    const GIVE_UP_AFTER: std::time::Duration = std::time::Duration::from_secs(60 * 60 * 24 * 7);

    async fn client_for(app: Router) -> crate::adapter_github::Client {
        client_with_retries(app, 0).await
    }

    async fn client_with_retries(app: Router, max_retry: u32) -> crate::adapter_github::Client {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(std::future::IntoFuture::into_future(axum::serve(
            listener, app,
        )));
        crate::adapter_github::Config {
            base_url: format!("http://{addr}").into(),
            max_retry,
            timeout: 5,
            token: None,
        }
        .build()
        .unwrap()
    }

    async fn not_found() -> (StatusCode, &'static str) {
        (StatusCode::NOT_FOUND, r#"{"message":"Not Found"}"#)
    }

    async fn first_page_ok_then_rate_limited(uri: Uri) -> (StatusCode, &'static str) {
        if uri
            .query()
            .is_some_and(|q| q.split('&').any(|p| p == "page=1"))
        {
            (
                StatusCode::OK,
                r#"[{"id":1,"draft":false,"prerelease":false,"assets":[]}]"#,
            )
        } else {
            (
                StatusCode::FORBIDDEN,
                r#"{"message":"API rate limit exceeded"}"#,
            )
        }
    }

    async fn no_release() -> (StatusCode, &'static str) {
        (StatusCode::OK, "[]")
    }

    #[tokio::test]
    async fn should_log_retries_inside_the_request_span() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let app = Router::new().fallback(move || {
            let counter = counter.clone();
            async move {
                if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    (StatusCode::INTERNAL_SERVER_ERROR, "boom")
                } else {
                    (StatusCode::OK, "[]")
                }
            }
        });
        let client = client_with_retries(app, 1).await;
        let logs = capture_logs();
        let releases = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.stream_releases_with_assets("o/r"),
        )
        .await
        .expect("request timed out")
        .unwrap();
        assert!(releases.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 2, "the client did not retry");
        let text = logs.text();
        let line = text
            .lines()
            .find(|l| l.contains("Retry attempt #0"))
            .unwrap_or_else(|| panic!("no retry event logged:\n{text}"));
        assert!(
            line.contains("http.client.request{"),
            "retry event outside the request span: {line}"
        );
    }

    #[tokio::test]
    async fn should_fail_when_repository_does_not_exist() {
        let client = client_for(Router::new().fallback(not_found)).await;
        assert!(client.stream_releases_with_assets("o/r").await.is_err());
        assert!(client.stream_apk_releases_with_assets("o/r").await.is_err());
    }

    #[tokio::test]
    async fn should_fail_when_a_later_page_fails() {
        let client = client_for(Router::new().fallback(first_page_ok_then_rate_limited)).await;
        assert!(client.stream_releases_with_assets("o/r").await.is_err());
        assert!(client.stream_apk_releases_with_assets("o/r").await.is_err());
    }

    #[tokio::test]
    async fn should_return_no_release_when_repository_has_none() {
        let client = client_for(Router::new().fallback(no_release)).await;
        assert!(
            client
                .stream_releases_with_assets("o/r")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            client
                .stream_apk_releases_with_assets("o/r")
                .await
                .unwrap()
                .is_empty()
        );
    }

    async fn unavailable() -> (StatusCode, &'static str) {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    }

    async fn gone() -> (StatusCode, &'static str) {
        (StatusCode::GONE, "gone")
    }

    async fn forbidden() -> (StatusCode, &'static str) {
        (StatusCode::FORBIDDEN, "forbidden")
    }

    async fn too_many_requests() -> (StatusCode, &'static str) {
        (StatusCode::TOO_MANY_REQUESTS, "slow down")
    }

    #[tokio::test]
    async fn should_fail_when_asset_download_returns_error_status() {
        use crate::domain::entity::{ApkAsset, DebAsset};

        let client = client_for(
            Router::new()
                .route("/forbidden", axum::routing::get(forbidden))
                .route("/limited", axum::routing::get(too_many_requests))
                .fallback(unavailable),
        )
        .await;
        let url = format!("{}/asset", client.base_url);
        let deb = DebAsset {
            repo_owner: "o".into(),
            repo_name: "r".into(),
            release_id: 1,
            asset_id: 1,
            filename: "a.deb".into(),
            url: url.clone(),
            size: 1,
            sha256: None,
        };
        let apk = ApkAsset {
            repo_owner: "o".into(),
            repo_name: "r".into(),
            release_id: 1,
            asset_id: 2,
            filename: "a.apk".into(),
            url,
            size: 1,
            sha256: None,
        };
        assert!(
            client.fetch_deb(&deb).await.is_err(),
            "deb download saved an HTTP error response as the asset"
        );
        assert!(
            client.fetch_apk(&apk).await.is_err(),
            "apk download saved an HTTP error response as the asset"
        );
        for path in ["forbidden", "limited"] {
            let deb = DebAsset {
                url: format!("{}/{path}", client.base_url),
                ..deb.clone()
            };
            assert!(
                client.fetch_deb(&deb).await.is_err(),
                "{path} download must not be skipped"
            );
        }
    }

    async fn three_bytes() -> &'static str {
        "abc"
    }

    #[tokio::test]
    async fn should_fail_when_asset_download_size_differs() {
        use crate::domain::entity::{ApkAsset, DebAsset};

        let client = client_for(Router::new().fallback(three_bytes)).await;
        let url = format!("{}/asset", client.base_url);
        let deb = |size| DebAsset {
            repo_owner: "o".into(),
            repo_name: "r".into(),
            release_id: 1,
            asset_id: 1,
            filename: "a.deb".into(),
            url: url.clone(),
            size,
            sha256: None,
        };
        let apk = ApkAsset {
            repo_owner: "o".into(),
            repo_name: "r".into(),
            release_id: 1,
            asset_id: 2,
            filename: "a.apk".into(),
            url: url.clone(),
            size: 4,
            sha256: None,
        };
        assert!(
            client.fetch_deb(&deb(4)).await.is_err(),
            "short deb download was accepted"
        );
        assert!(
            client.fetch_apk(&apk).await.is_err(),
            "short apk download was accepted"
        );
        assert!(
            client.fetch_deb(&deb(2)).await.is_err(),
            "oversized deb download was accepted"
        );
        assert!(
            client.fetch_deb(&deb(3)).await.unwrap().is_some(),
            "matching deb download was rejected"
        );
    }

    #[tokio::test]
    async fn should_return_every_downloaded_byte() {
        use crate::domain::entity::DebAsset;

        let body: Vec<u8> = (0..256 * 1024 + 123).map(|i| (i % 251) as u8).collect();
        let served = body.clone();
        let client = client_for(Router::new().fallback(move || {
            let served = served.clone();
            async move { served }
        }))
        .await;
        let deb = DebAsset {
            repo_owner: "o".into(),
            repo_name: "r".into(),
            release_id: 1,
            asset_id: 1,
            filename: "a.deb".into(),
            url: format!("{}/asset", client.base_url),
            size: body.len() as u64,
            sha256: None,
        };
        let file = client.fetch_deb(&deb).await.unwrap().unwrap();
        let got = std::fs::read(file.path()).unwrap();
        assert!(
            got == body,
            "downloaded file differs: {} of {} bytes",
            got.len(),
            body.len()
        );
    }

    #[tokio::test]
    async fn should_skip_asset_when_download_is_gone() {
        use crate::domain::entity::{ApkAsset, DebAsset};

        let client = client_for(
            Router::new()
                .route("/gone", axum::routing::get(gone))
                .fallback(not_found),
        )
        .await;
        let deb = DebAsset {
            repo_owner: "o".into(),
            repo_name: "r".into(),
            release_id: 1,
            asset_id: 1,
            filename: "a.deb".into(),
            url: format!("{}/missing", client.base_url),
            size: 1,
            sha256: None,
        };
        let apk = ApkAsset {
            repo_owner: "o".into(),
            repo_name: "r".into(),
            release_id: 1,
            asset_id: 2,
            filename: "a.apk".into(),
            url: format!("{}/gone", client.base_url),
            size: 1,
            sha256: None,
        };
        assert!(client.fetch_deb(&deb).await.unwrap().is_none());
        assert!(client.fetch_apk(&apk).await.unwrap().is_none());
    }

    fn assert_no_error_line(text: &str, streaming: &str) {
        assert!(text.contains(streaming), "log capture is broken:\n{text}");
        let errors = text.lines().filter(|l| l.contains(" ERROR ")).count();
        assert_eq!(errors, 0, "failure was logged below the worker:\n{text}");
    }

    fn bad_repo_config() -> std::sync::Arc<crate::domain::Config> {
        std::sync::Arc::new(
            toml::from_str::<crate::domain::Config>(r#"repositories = ["owner/bad"]"#).unwrap(),
        )
    }

    fn apk_service(
        client: crate::adapter_github::Client,
        tracker: crate::domain::prelude::MockReleaseTracker,
        store: crate::domain::prelude::MockApkPackageStore,
    ) -> impl crate::domain::prelude::ApkRepositoryWriter {
        crate::domain::ApkRepositoryService {
            config: bad_repo_config(),
            clock: std::marker::PhantomData::<chrono::Utc>,
            package_source: client,
            apk_extractor: crate::domain::prelude::MockApkMetadataExtractor::new(),
            rsa_signer: crate::domain::prelude::MockRsaSigner::new(),
            release_tracker: tracker,
            apk_package_store: store,
            give_up_after: GIVE_UP_AFTER,
        }
    }

    fn apt_service(
        client: crate::adapter_github::Client,
        tracker: crate::domain::prelude::MockReleaseTracker,
        mut packages: crate::domain::prelude::MockPackageStore,
    ) -> impl crate::domain::prelude::AptRepositoryWriter {
        use crate::domain::prelude::*;

        let mut releases = MockReleaseStore::new();
        releases
            .expect_has_release()
            .returning(|| Box::pin(async { Ok(false) }));
        releases
            .expect_insert_release()
            .returning(|_| Box::pin(async { Ok(()) }));
        packages
            .expect_list_all_packages()
            .returning(|| Box::pin(async { Ok(vec![]) }));
        crate::domain::AptRepositoryService {
            config: bad_repo_config(),
            clock: std::marker::PhantomData::<chrono::Utc>,
            package_source: client,
            release_storage: releases,
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: tracker,
            package_store: packages,
            give_up_after: GIVE_UP_AFTER,
            snapshot: Default::default(),
        }
    }

    #[tokio::test]
    async fn should_log_no_error_when_listing_releases_fails() {
        use crate::domain::prelude::*;

        let logs = capture_logs();
        let client = client_for(
            Router::new()
                .fallback(|| async { (StatusCode::FORBIDDEN, r#"{"message":"forbidden"}"#) }),
        )
        .await;
        let apk = apk_service(
            client.clone(),
            MockReleaseTracker::new(),
            MockApkPackageStore::new(),
        );
        let err = apk.synchronize().await.unwrap_err().to_string();
        assert!(
            err.starts_with("apk synchronization failed: owner/bad: ")
                && err.contains("403 Forbidden"),
            "{err}"
        );
        assert_no_error_line(&logs.text(), "streaming apk releases");

        let logs = capture_logs();
        let apt = apt_service(client, MockReleaseTracker::new(), MockPackageStore::new());
        let err = apt.synchronize().await.unwrap_err().to_string();
        assert!(
            err.starts_with("synchronization failed: owner/bad: ") && err.contains("403 Forbidden"),
            "{err}"
        );
        assert_no_error_line(&logs.text(), "streaming releases");
    }

    fn one_release(ext: &'static str) -> Router {
        let releases = move |headers: axum::http::HeaderMap, uri: Uri| async move {
            let host = headers.get("host").unwrap().to_str().unwrap().to_string();
            if uri
                .query()
                .is_some_and(|q| q.split('&').any(|p| p == "page=1"))
            {
                format!(
                    r#"[{{"id":1,"draft":false,"prerelease":false,"assets":[{{"id":1,"name":"pkg.{ext}","size":1,"browser_download_url":"http://{host}/owner/bad/releases/download/v1/a.{ext}"}}]}}]"#
                )
            } else {
                "[]".to_string()
            }
        };
        Router::new().route("/repos/owner/bad/releases", axum::routing::get(releases))
    }

    fn unscanned_tracker() -> crate::domain::prelude::MockReleaseTracker {
        let mut tracker = crate::domain::prelude::MockReleaseTracker::new();
        tracker
            .expect_filter_scanned_releases()
            .returning(|_, _| Box::pin(async { Ok(Default::default()) }));
        tracker
            .expect_record_failure()
            .returning(|_, _, now| Box::pin(async move { Ok(now) }));
        tracker
    }

    #[tokio::test]
    async fn should_log_no_error_when_apk_download_fails() {
        use crate::domain::prelude::*;

        let logs = capture_logs();
        let client = client_for(one_release("apk").fallback(forbidden)).await;
        let mut store = MockApkPackageStore::new();
        store
            .expect_find_apk_package_by_asset_id()
            .returning(|_| Box::pin(async { Ok(None) }));
        let err = apk_service(client, unscanned_tracker(), store)
            .synchronize()
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("apk synchronization failed: owner/bad: ")
                && err.contains("403 Forbidden"),
            "{err}"
        );
        assert_no_error_line(&logs.text(), "streaming apk releases");
    }

    #[tokio::test]
    async fn should_log_no_error_when_deb_download_fails() {
        use crate::domain::prelude::*;

        let logs = capture_logs();
        let client = client_for(one_release("deb").fallback(forbidden)).await;
        let mut store = MockPackageStore::new();
        store
            .expect_find_package_by_asset_id()
            .returning(|_| Box::pin(async { None }));
        let err = apt_service(client, unscanned_tracker(), store)
            .synchronize()
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("synchronization failed: owner/bad: ") && err.contains("403 Forbidden"),
            "{err}"
        );
        assert_no_error_line(&logs.text(), "streaming releases");
    }

    #[tokio::test]
    async fn should_name_repository_and_file_when_download_fails() {
        use crate::domain::prelude::*;

        let cut = || async {
            axum::body::Body::from_stream(futures::stream::iter([
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"a")),
                Err(std::io::Error::other("cut")),
            ]))
        };
        for ext in ["deb", "apk"] {
            let cases: [(Router, &str); 3] = [
                (
                    one_release(ext)
                        .fallback(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
                    "500 Internal Server Error",
                ),
                (
                    one_release(ext).fallback(three_bytes),
                    "downloaded 3 bytes, expected 1",
                ),
                (one_release(ext).fallback(cut), ""),
            ];
            for (app, cause) in cases {
                let logs = capture_logs();
                let client = client_for(app).await;
                let (prefix, streaming, err) = if ext == "apk" {
                    let mut store = MockApkPackageStore::new();
                    store
                        .expect_find_apk_package_by_asset_id()
                        .returning(|_| Box::pin(async { Ok(None) }));
                    let err = apk_service(client, unscanned_tracker(), store)
                        .synchronize()
                        .await;
                    (
                        "apk synchronization failed: ",
                        "streaming apk releases",
                        err,
                    )
                } else {
                    let mut store = MockPackageStore::new();
                    store
                        .expect_find_package_by_asset_id()
                        .returning(|_| Box::pin(async { None }));
                    let err = apt_service(client, unscanned_tracker(), store)
                        .synchronize()
                        .await;
                    ("synchronization failed: ", "streaming releases", err)
                };
                let err = err.unwrap_err().to_string();
                assert!(
                    err.starts_with(&format!(
                        "{prefix}owner/bad: unable to download pkg.{ext}: "
                    )),
                    "{ext} {cause:?}: {err}"
                );
                assert!(err.contains(cause), "{ext} {cause:?}: {err}");
                assert!(
                    !err.contains("bytes, expected") || cause.contains("bytes, expected"),
                    "{ext}: {err}"
                );
                assert_no_error_line(&logs.text(), streaming);
            }
        }
    }
}
