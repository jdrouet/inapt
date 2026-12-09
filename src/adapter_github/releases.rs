use crate::adapter_github::entity::Repository;

impl super::Client {
    /// Download a remote asset to a temporary file by URL.
    async fn download_asset(
        &self,
        url: &str,
        size: u64,
    ) -> anyhow::Result<Option<temp_file::TempFile>> {
        use futures::StreamExt;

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
    #[tracing::instrument(skip_all, fields(filename = asset.filename), err(Debug))]
    async fn fetch_deb(
        &self,
        asset: &crate::domain::entity::DebAsset,
    ) -> anyhow::Result<Option<temp_file::TempFile>> {
        self.download_asset(&asset.url, asset.size).await
    }

    #[tracing::instrument(skip(self), err(Debug))]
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

    #[tracing::instrument(skip_all, fields(filename = asset.filename), err(Debug))]
    async fn fetch_apk(
        &self,
        asset: &crate::domain::entity::ApkAsset,
    ) -> anyhow::Result<Option<temp_file::TempFile>> {
        self.download_asset(&asset.url, asset.size).await
    }

    #[tracing::instrument(skip(self), err(Debug))]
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

    async fn client_for(app: Router) -> crate::adapter_github::Client {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(std::future::IntoFuture::into_future(axum::serve(
            listener, app,
        )));
        crate::adapter_github::Config {
            base_url: format!("http://{addr}").into(),
            max_retry: 0,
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
}
