use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow};
use sqlx::{FromRow, Row, SqlitePool};
use tokio::sync::RwLock;

use crate::domain::entity::{
    ApkAsset, ApkMetadata, ApkPackage, ArchitectureMetadata, DebAsset, FileMetadata, Package,
    PackageControl, PackageMetadata, ReleaseMetadata, TranslationMetadata,
};

const SQL_SELECT_LATEST_RELEASE_METADATA: &str = r#"
    SELECT id, origin, label, suite, version, codename, date, components, description
    FROM release_metadata
    ORDER BY created_at DESC
    LIMIT 1
"#;

const SQL_SELECT_ARCHITECTURE_METADATA: &str = r#"
    SELECT name, plain_md5, plain_sha256, plain_size,
           compressed_md5, compressed_sha256, compressed_size
    FROM architecture_metadata
    WHERE release_metadata_id = ?
"#;

const SQL_SELECT_PACKAGES_BY_ARCHITECTURES: &str = r#"
    SELECT id, release_id, repo_owner, repo_name, filename, url, size, sha256,
           pkg_name, pkg_version, pkg_section, pkg_priority, pkg_architecture,
           pkg_maintainer, pkg_description, pkg_others, file_size, file_sha256
    FROM deb_assets
    WHERE pkg_architecture IN (
"#;

const SQL_INSERT_RELEASE_METADATA: &str = r#"
    INSERT INTO release_metadata (origin, label, suite, version, codename, date, components, description, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
"#;

const SQL_INSERT_ARCHITECTURE_METADATA: &str = "INSERT INTO architecture_metadata (release_metadata_id, name, plain_md5, plain_sha256, plain_size, compressed_md5, compressed_sha256, compressed_size) ";

const SQL_SELECT_SCANNED_RELEASES_BATCH: &str =
    "SELECT release_id FROM scanned_releases WHERE kind = ";

const SQL_INSERT_SCANNED_RELEASES_BATCH: &str =
    "INSERT OR IGNORE INTO scanned_releases (kind, release_id, repo_owner, repo_name, scanned_at) ";

const SQL_INSERT_GITHUB_RELEASES_BATCH: &str =
    "INSERT OR IGNORE INTO github_releases (id, repo_owner, repo_name, scanned_at) ";

const SQL_INSERT_DEB_ASSETS_BATCH: &str = r#"
    INSERT OR REPLACE INTO deb_assets (
        id, release_id, repo_owner, repo_name, filename, url, size, sha256,
        pkg_name, pkg_version, pkg_section, pkg_priority, pkg_architecture,
        pkg_maintainer, pkg_description, pkg_others, file_size, file_sha256
    ) "#;

const SQL_SELECT_DEB_ASSET_BY_ID: &str = r#"
    SELECT id, release_id, repo_owner, repo_name, filename, url, size, sha256,
           pkg_name, pkg_version, pkg_section, pkg_priority, pkg_architecture,
           pkg_maintainer, pkg_description, pkg_others, file_size, file_sha256
    FROM deb_assets WHERE id = ?
"#;

// The id order makes the highest asset id win a duplicate name+version, like the reload query.
const SQL_SELECT_ALL_DEB_ASSETS: &str = r#"
    SELECT id, release_id, repo_owner, repo_name, filename, url, size, sha256,
           pkg_name, pkg_version, pkg_section, pkg_priority, pkg_architecture,
           pkg_maintainer, pkg_description, pkg_others, file_size, file_sha256
    FROM deb_assets
    ORDER BY id
"#;

const SQL_INSERT_APK_ASSETS_BATCH: &str = r#"
    INSERT OR REPLACE INTO apk_assets (
        id, release_id, repo_owner, repo_name, filename, url, size, sha256,
        pkg_name, pkg_version, pkg_architecture, pkg_installed_size,
        pkg_description, pkg_url, pkg_license, pkg_origin, pkg_maintainer,
        pkg_build_date, pkg_dependencies, pkg_provides, pkg_datahash, pkg_checksum
    ) "#;

const SQL_SELECT_APK_ASSET_BY_ID: &str = r#"
    SELECT id, release_id, repo_owner, repo_name, filename, url, size, sha256,
           pkg_name, pkg_version, pkg_architecture, pkg_installed_size,
           pkg_description, pkg_url, pkg_license, pkg_origin, pkg_maintainer,
           pkg_build_date, pkg_dependencies, pkg_provides, pkg_datahash, pkg_checksum
    FROM apk_assets WHERE id = ?
"#;

const SQL_SELECT_ALL_APK_ASSETS: &str = r#"
    SELECT id, release_id, repo_owner, repo_name, filename, url, size, sha256,
           pkg_name, pkg_version, pkg_architecture, pkg_installed_size,
           pkg_description, pkg_url, pkg_license, pkg_origin, pkg_maintainer,
           pkg_build_date, pkg_dependencies, pkg_provides, pkg_datahash, pkg_checksum
    FROM apk_assets
"#;

struct SqliteWrapper<T>(T);

impl<T> SqliteWrapper<T> {
    fn into_inner(self) -> T {
        self.0
    }
}

struct ReleaseMetadataRow {
    id: i64,
    origin: String,
    label: String,
    suite: String,
    version: String,
    codename: String,
    date: String,
    components: String,
    description: String,
}

impl<'r> FromRow<'r, SqliteRow> for SqliteWrapper<ReleaseMetadataRow> {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(SqliteWrapper(ReleaseMetadataRow {
            id: row.try_get("id")?,
            origin: row.try_get("origin")?,
            label: row.try_get("label")?,
            suite: row.try_get("suite")?,
            version: row.try_get("version")?,
            codename: row.try_get("codename")?,
            date: row.try_get("date")?,
            components: row.try_get("components")?,
            description: row.try_get("description")?,
        }))
    }
}

struct ArchitectureMetadataRow {
    name: String,
    plain_md5: String,
    plain_sha256: String,
    plain_size: i64,
    compressed_md5: String,
    compressed_sha256: String,
    compressed_size: i64,
}

impl<'r> FromRow<'r, SqliteRow> for SqliteWrapper<ArchitectureMetadataRow> {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(SqliteWrapper(ArchitectureMetadataRow {
            name: row.try_get("name")?,
            plain_md5: row.try_get("plain_md5")?,
            plain_sha256: row.try_get("plain_sha256")?,
            plain_size: row.try_get("plain_size")?,
            compressed_md5: row.try_get("compressed_md5")?,
            compressed_sha256: row.try_get("compressed_sha256")?,
            compressed_size: row.try_get("compressed_size")?,
        }))
    }
}

impl ArchitectureMetadataRow {
    fn into_metadata(self, packages: Vec<Package>) -> ArchitectureMetadata {
        ArchitectureMetadata {
            name: self.name,
            plain_md5: self.plain_md5,
            plain_sha256: self.plain_sha256,
            plain_size: self.plain_size as u64,
            compressed_md5: self.compressed_md5,
            compressed_sha256: self.compressed_sha256,
            compressed_size: self.compressed_size as u64,
            packages,
        }
    }
}

impl<'r> FromRow<'r, SqliteRow> for SqliteWrapper<Package> {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        let description: String = row.try_get("pkg_description")?;
        let others: String = row.try_get("pkg_others")?;

        Ok(SqliteWrapper(Package {
            metadata: PackageMetadata {
                control: PackageControl {
                    package: row.try_get("pkg_name")?,
                    version: row.try_get("pkg_version")?,
                    section: row.try_get("pkg_section")?,
                    priority: row.try_get("pkg_priority")?,
                    architecture: row.try_get("pkg_architecture")?,
                    maintainer: row.try_get("pkg_maintainer")?,
                    description: serde_json::from_str(&description).unwrap_or_default(),
                    others: serde_json::from_str(&others).unwrap_or_default(),
                },
                file: FileMetadata {
                    size: row.try_get::<i64, _>("file_size")? as u64,
                    sha256: row.try_get("file_sha256")?,
                },
            },
            asset: DebAsset {
                repo_owner: row.try_get("repo_owner")?,
                repo_name: row.try_get("repo_name")?,
                release_id: row.try_get::<i64, _>("release_id")? as u64,
                asset_id: row.try_get::<i64, _>("id")? as u64,
                filename: row.try_get("filename")?,
                url: row.try_get("url")?,
                size: row.try_get::<i64, _>("size")? as u64,
                sha256: row.try_get("sha256")?,
            },
        }))
    }
}

impl<'r> FromRow<'r, SqliteRow> for SqliteWrapper<ApkPackage> {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        let dependencies: String = row.try_get("pkg_dependencies")?;
        let provides: String = row.try_get("pkg_provides")?;

        Ok(SqliteWrapper(ApkPackage {
            metadata: ApkMetadata {
                name: row.try_get("pkg_name")?,
                version: row.try_get("pkg_version")?,
                architecture: row.try_get("pkg_architecture")?,
                installed_size: row.try_get::<i64, _>("pkg_installed_size")? as u64,
                description: row.try_get("pkg_description")?,
                url: row.try_get("pkg_url")?,
                license: row.try_get("pkg_license")?,
                origin: row.try_get("pkg_origin")?,
                maintainer: row.try_get("pkg_maintainer")?,
                build_date: row
                    .try_get::<Option<i64>, _>("pkg_build_date")?
                    .map(|v| v as u64),
                dependencies: serde_json::from_str(&dependencies).unwrap_or_default(),
                provides: serde_json::from_str(&provides).unwrap_or_default(),
                datahash: row.try_get("pkg_datahash")?,
                checksum: row.try_get("pkg_checksum")?,
            },
            asset: ApkAsset {
                repo_owner: row.try_get("repo_owner")?,
                repo_name: row.try_get("repo_name")?,
                release_id: row.try_get::<i64, _>("release_id")? as u64,
                asset_id: row.try_get::<i64, _>("id")? as u64,
                filename: row.try_get("filename")?,
                url: row.try_get("url")?,
                size: row.try_get::<i64, _>("size")? as u64,
                sha256: row.try_get("sha256")?,
            },
        }))
    }
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct Config {
    pub path: std::path::PathBuf,
}

impl Config {
    pub async fn build(self) -> anyhow::Result<SqliteStorage> {
        SqliteStorage::new(self.path).await
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SqliteStorage {
    pool: SqlitePool,
    // Cache for ReleaseMetadata to avoid rebuilding on every request
    release_cache: Arc<RwLock<Option<ReleaseMetadata>>>,
}

impl SqliteStorage {
    pub async fn new(path: impl AsRef<std::path::Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;

        sqlx::migrate!("./migrations").run(&pool).await?;

        let cached_release = Self::load_latest_release_from_db(&pool).await?;

        Ok(Self {
            pool,
            release_cache: Arc::new(RwLock::new(cached_release)),
        })
    }

    #[tracing::instrument(
        skip(pool),
        fields(
            db.system = "sqlite",
            db.statement = SQL_SELECT_LATEST_RELEASE_METADATA,
            span.type = "sql",
            otel.kind = "client"
        )
    )]
    async fn fetch_latest_release_metadata_row(
        pool: &SqlitePool,
    ) -> anyhow::Result<Option<ReleaseMetadataRow>> {
        let result = sqlx::query_as::<_, SqliteWrapper<ReleaseMetadataRow>>(
            SQL_SELECT_LATEST_RELEASE_METADATA,
        )
        .fetch_optional(pool)
        .await?;

        Ok(result.map(|w| w.into_inner()))
    }

    #[tracing::instrument(
        skip(pool),
        fields(
            db.system = "sqlite",
            db.statement = SQL_SELECT_ARCHITECTURE_METADATA,
            span.type = "sql",
            otel.kind = "client"
        )
    )]
    async fn fetch_architecture_metadata_rows(
        pool: &SqlitePool,
        release_metadata_id: i64,
    ) -> anyhow::Result<Vec<ArchitectureMetadataRow>> {
        let rows: Vec<SqliteWrapper<ArchitectureMetadataRow>> =
            sqlx::query_as(SQL_SELECT_ARCHITECTURE_METADATA)
                .bind(release_metadata_id)
                .fetch_all(pool)
                .await?;

        Ok(rows.into_iter().map(|w| w.into_inner()).collect())
    }

    #[tracing::instrument(
        skip(pool, arch_names),
        fields(
            db.system = "sqlite",
            db.statement = SQL_SELECT_PACKAGES_BY_ARCHITECTURES,
            span.type = "sql",
            otel.kind = "client"
        )
    )]
    async fn fetch_packages_by_architectures(
        pool: &SqlitePool,
        arch_names: &[&str],
    ) -> anyhow::Result<HashMap<String, Vec<Package>>> {
        if arch_names.is_empty() {
            return Ok(HashMap::new());
        }

        let mut query_builder = sqlx::QueryBuilder::new(SQL_SELECT_PACKAGES_BY_ARCHITECTURES);

        let mut separated = query_builder.separated(", ");
        for name in arch_names {
            separated.push_bind(*name);
        }
        // Order and dedup must reproduce the hashes stored at sync time: the builder sorts
        // by name then version, and the highest asset id wins a duplicate.
        separated.push_unseparated(") ORDER BY pkg_name, pkg_version, id");

        let all_packages: Vec<SqliteWrapper<Package>> =
            query_builder.build_query_as().fetch_all(pool).await?;

        let mut map: HashMap<String, Vec<Package>> = HashMap::new();
        for pkg in all_packages {
            let pkg = pkg.into_inner();
            let list = map
                .entry(pkg.metadata.control.architecture.clone())
                .or_default();
            match list.last_mut() {
                Some(last)
                    if last.metadata.control.package == pkg.metadata.control.package
                        && last.metadata.control.version == pkg.metadata.control.version =>
                {
                    *last = pkg;
                }
                _ => list.push(pkg),
            }
        }
        Ok(map)
    }

    async fn load_latest_release_from_db(
        pool: &SqlitePool,
    ) -> anyhow::Result<Option<ReleaseMetadata>> {
        let Some(release_row) = Self::fetch_latest_release_metadata_row(pool).await? else {
            return Ok(None);
        };

        let arch_rows = Self::fetch_architecture_metadata_rows(pool, release_row.id).await?;

        // One query for all architectures, not one per architecture.
        let arch_names: Vec<&str> = arch_rows.iter().map(|r| r.name.as_str()).collect();
        let packages_by_arch = Self::fetch_packages_by_architectures(pool, &arch_names).await?;

        let architectures: Vec<ArchitectureMetadata> = arch_rows
            .into_iter()
            .map(|row| {
                let packages = packages_by_arch.get(&row.name).cloned().unwrap_or_default();
                row.into_metadata(packages)
            })
            .collect();

        let date = chrono::DateTime::parse_from_rfc3339(&release_row.date)
            .map_err(|err| anyhow::anyhow!("invalid date format in database: {err}"))?
            .with_timezone(&Utc);

        let translation = TranslationMetadata::from_architectures(&architectures)?;

        Ok(Some(ReleaseMetadata {
            origin: Cow::Owned(release_row.origin),
            label: Cow::Owned(release_row.label),
            suite: Cow::Owned(release_row.suite),
            version: Cow::Owned(release_row.version),
            codename: Cow::Owned(release_row.codename),
            date,
            architectures,
            components: serde_json::from_str(&release_row.components)?,
            description: Cow::Owned(release_row.description),
            translation,
        }))
    }

    #[tracing::instrument(
        skip(conn, entry, now),
        fields(
            db.system = "sqlite",
            db.statement = SQL_INSERT_RELEASE_METADATA,
            span.type = "sql",
            otel.kind = "client"
        )
    )]
    async fn insert_release_metadata_row(
        conn: &mut sqlx::SqliteConnection,
        entry: &ReleaseMetadata,
        now: &str,
    ) -> anyhow::Result<i64> {
        let components_json = serde_json::to_string(&entry.components)?;

        let result = sqlx::query(SQL_INSERT_RELEASE_METADATA)
            .bind(entry.origin.as_ref())
            .bind(entry.label.as_ref())
            .bind(entry.suite.as_ref())
            .bind(entry.version.as_ref())
            .bind(entry.codename.as_ref())
            .bind(entry.date.to_rfc3339())
            .bind(&components_json)
            .bind(entry.description.as_ref())
            .bind(now)
            .execute(&mut *conn)
            .await?;

        Ok(result.last_insert_rowid())
    }

    #[tracing::instrument(
        skip(conn, architectures),
        fields(
            db.system = "sqlite",
            db.statement = SQL_INSERT_ARCHITECTURE_METADATA,
            span.type = "sql",
            otel.kind = "client"
        )
    )]
    async fn insert_architecture_metadata_rows(
        conn: &mut sqlx::SqliteConnection,
        release_metadata_id: i64,
        architectures: &[ArchitectureMetadata],
    ) -> anyhow::Result<()> {
        if architectures.is_empty() {
            return Ok(());
        }

        let mut query_builder = sqlx::QueryBuilder::new(SQL_INSERT_ARCHITECTURE_METADATA);

        query_builder.push_values(architectures, |mut b, arch| {
            b.push_bind(release_metadata_id)
                .push_bind(&arch.name)
                .push_bind(&arch.plain_md5)
                .push_bind(&arch.plain_sha256)
                .push_bind(arch.plain_size as i64)
                .push_bind(&arch.compressed_md5)
                .push_bind(&arch.compressed_sha256)
                .push_bind(arch.compressed_size as i64);
        });

        query_builder.build().execute(&mut *conn).await?;

        Ok(())
    }

    #[tracing::instrument(
        skip(conn, releases),
        fields(
            db.system = "sqlite",
            db.statement = SQL_INSERT_GITHUB_RELEASES_BATCH,
            span.type = "sql",
            otel.kind = "client",
            releases.count = releases.len()
        )
    )]
    async fn mark_releases_scanned(
        conn: &mut sqlx::SqliteConnection,
        kind: crate::domain::prelude::ReleaseKind,
        releases: &[crate::domain::prelude::ReleaseIdentifier],
    ) -> anyhow::Result<()> {
        if releases.is_empty() {
            return Ok(());
        }

        let now = Utc::now().to_rfc3339();

        let mut query_builder = sqlx::QueryBuilder::new(SQL_INSERT_GITHUB_RELEASES_BATCH);

        query_builder.push_values(releases, |mut b, release| {
            b.push_bind(release.release_id as i64)
                .push_bind(&release.repo_owner)
                .push_bind(&release.repo_name)
                .push_bind(&now);
        });

        // github_releases is the FK target for assets, so it must be written first.
        query_builder.build().execute(&mut *conn).await?;

        let mut query_builder = sqlx::QueryBuilder::new(SQL_INSERT_SCANNED_RELEASES_BATCH);
        query_builder.push_values(releases, |mut b, release| {
            b.push_bind(kind.as_str())
                .push_bind(release.release_id as i64)
                .push_bind(&release.repo_owner)
                .push_bind(&release.repo_name)
                .push_bind(&now);
        });
        query_builder.build().execute(&mut *conn).await?;

        Ok(())
    }

    /// Saves the release and its architectures in one transaction, so a reader never sees a
    /// release without its architectures.
    async fn save_release_to_db(&self, entry: &ReleaseMetadata) -> anyhow::Result<i64> {
        let now = Utc::now().to_rfc3339();

        let mut tx = self.pool.begin().await?;

        let release_id = Self::insert_release_metadata_row(&mut tx, entry, &now).await?;

        Self::insert_architecture_metadata_rows(&mut tx, release_id, &entry.architectures).await?;

        tx.commit().await?;

        Ok(release_id)
    }
}

impl crate::adapter_http_server::HealthCheck for SqliteStorage {
    async fn health_check(&self) -> anyhow::Result<()> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|err| anyhow::anyhow!("database health check failed: {err}"))?;
        Ok(())
    }
}

impl crate::domain::prelude::ReleaseTracker for SqliteStorage {
    #[tracing::instrument(
        skip(self, releases),
        fields(
            db.system = "sqlite",
            db.statement = SQL_SELECT_SCANNED_RELEASES_BATCH,
            span.type = "sql",
            otel.kind = "client",
            releases.count = releases.len()
        )
    )]
    async fn filter_scanned_releases(
        &self,
        kind: crate::domain::prelude::ReleaseKind,
        releases: &[crate::domain::prelude::ReleaseIdentifier],
    ) -> anyhow::Result<std::collections::HashSet<u64>> {
        if releases.is_empty() {
            return Ok(std::collections::HashSet::new());
        }

        let mut query_builder = sqlx::QueryBuilder::new(SQL_SELECT_SCANNED_RELEASES_BATCH);
        query_builder.push_bind(kind.as_str());
        query_builder.push(" AND (");

        for (i, release) in releases.iter().enumerate() {
            if i > 0 {
                query_builder.push(" OR ");
            }
            query_builder.push("(repo_owner = ");
            query_builder.push_bind(&release.repo_owner);
            query_builder.push(" AND repo_name = ");
            query_builder.push_bind(&release.repo_name);
            query_builder.push(" AND release_id = ");
            query_builder.push_bind(release.release_id as i64);
            query_builder.push(")");
        }
        query_builder.push(")");

        let rows: Vec<(i64,)> = query_builder.build_query_as().fetch_all(&self.pool).await?;

        Ok(rows.into_iter().map(|(id,)| id as u64).collect())
    }
}

impl crate::domain::prelude::PackageStore for SqliteStorage {
    #[tracing::instrument(
        skip(self, releases, packages),
        fields(
            db.system = "sqlite",
            db.statement = SQL_INSERT_DEB_ASSETS_BATCH,
            span.type = "sql",
            otel.kind = "client",
            releases.count = releases.len(),
            packages.count = packages.len()
        )
    )]
    async fn insert_scanned_packages(
        &self,
        releases: &[crate::domain::prelude::ReleaseIdentifier],
        packages: &[Package],
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        Self::mark_releases_scanned(&mut tx, crate::domain::prelude::ReleaseKind::Deb, releases)
            .await?;

        if packages.is_empty() {
            tx.commit().await?;
            return Ok(());
        }

        let mut query_builder = sqlx::QueryBuilder::new(SQL_INSERT_DEB_ASSETS_BATCH);

        query_builder.push_values(packages, |mut b, package| {
            let description_json =
                serde_json::to_string(&package.metadata.control.description).unwrap_or_default();
            let others_json =
                serde_json::to_string(&package.metadata.control.others).unwrap_or_default();

            b.push_bind(package.asset.asset_id as i64)
                .push_bind(package.asset.release_id as i64)
                .push_bind(&package.asset.repo_owner)
                .push_bind(&package.asset.repo_name)
                .push_bind(&package.asset.filename)
                .push_bind(&package.asset.url)
                .push_bind(package.asset.size as i64)
                .push_bind(&package.asset.sha256)
                .push_bind(&package.metadata.control.package)
                .push_bind(&package.metadata.control.version)
                .push_bind(&package.metadata.control.section)
                .push_bind(&package.metadata.control.priority)
                .push_bind(&package.metadata.control.architecture)
                .push_bind(&package.metadata.control.maintainer)
                .push_bind(description_json)
                .push_bind(others_json)
                .push_bind(package.metadata.file.size as i64)
                .push_bind(&package.metadata.file.sha256);
        });

        query_builder.build().execute(&mut *tx).await?;
        tx.commit().await?;

        Ok(())
    }

    #[tracing::instrument(
        skip(self),
        fields(
            db.system = "sqlite",
            db.statement = SQL_SELECT_DEB_ASSET_BY_ID,
            span.type = "sql",
            otel.kind = "client"
        )
    )]
    async fn find_package_by_asset_id(&self, asset_id: u64) -> Option<Package> {
        match sqlx::query_as::<_, SqliteWrapper<Package>>(SQL_SELECT_DEB_ASSET_BY_ID)
            .bind(asset_id as i64)
            .fetch_optional(&self.pool)
            .await
        {
            Ok(Some(wrapper)) => Some(wrapper.into_inner()),
            Ok(None) => None,
            Err(err) => {
                tracing::error!(error = ?err, asset_id, "failed to find package by asset_id");
                None
            }
        }
    }

    #[tracing::instrument(
        skip(self),
        fields(
            db.system = "sqlite",
            db.statement = SQL_SELECT_ALL_DEB_ASSETS,
            span.type = "sql",
            otel.kind = "client"
        )
    )]
    async fn list_all_packages(&self) -> anyhow::Result<Vec<Package>> {
        let rows: Vec<SqliteWrapper<Package>> = sqlx::query_as(SQL_SELECT_ALL_DEB_ASSETS)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows.into_iter().map(|w| w.into_inner()).collect())
    }
}

impl crate::domain::prelude::ApkPackageStore for SqliteStorage {
    #[tracing::instrument(
        skip(self, releases, packages),
        fields(
            db.system = "sqlite",
            db.statement = SQL_INSERT_APK_ASSETS_BATCH,
            span.type = "sql",
            otel.kind = "client",
            releases.count = releases.len(),
            packages.count = packages.len()
        )
    )]
    async fn insert_scanned_apk_packages(
        &self,
        releases: &[crate::domain::prelude::ReleaseIdentifier],
        packages: &[ApkPackage],
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        Self::mark_releases_scanned(&mut tx, crate::domain::prelude::ReleaseKind::Apk, releases)
            .await?;

        if packages.is_empty() {
            tx.commit().await?;
            return Ok(());
        }

        let mut query_builder = sqlx::QueryBuilder::new(SQL_INSERT_APK_ASSETS_BATCH);

        query_builder.push_values(packages, |mut b, package| {
            let dependencies_json =
                serde_json::to_string(&package.metadata.dependencies).unwrap_or_default();
            let provides_json =
                serde_json::to_string(&package.metadata.provides).unwrap_or_default();

            b.push_bind(package.asset.asset_id as i64)
                .push_bind(package.asset.release_id as i64)
                .push_bind(&package.asset.repo_owner)
                .push_bind(&package.asset.repo_name)
                .push_bind(&package.asset.filename)
                .push_bind(&package.asset.url)
                .push_bind(package.asset.size as i64)
                .push_bind(&package.asset.sha256)
                .push_bind(&package.metadata.name)
                .push_bind(&package.metadata.version)
                .push_bind(&package.metadata.architecture)
                .push_bind(package.metadata.installed_size as i64)
                .push_bind(&package.metadata.description)
                .push_bind(&package.metadata.url)
                .push_bind(&package.metadata.license)
                .push_bind(&package.metadata.origin)
                .push_bind(&package.metadata.maintainer)
                .push_bind(package.metadata.build_date.map(|v| v as i64))
                .push_bind(dependencies_json)
                .push_bind(provides_json)
                .push_bind(&package.metadata.datahash)
                .push_bind(&package.metadata.checksum);
        });

        query_builder.build().execute(&mut *tx).await?;
        tx.commit().await?;

        Ok(())
    }

    #[tracing::instrument(
        skip(self),
        fields(
            db.system = "sqlite",
            db.statement = SQL_SELECT_APK_ASSET_BY_ID,
            span.type = "sql",
            otel.kind = "client"
        )
    )]
    async fn find_apk_package_by_asset_id(
        &self,
        asset_id: u64,
    ) -> anyhow::Result<Option<ApkPackage>> {
        let result = sqlx::query_as::<_, SqliteWrapper<ApkPackage>>(SQL_SELECT_APK_ASSET_BY_ID)
            .bind(asset_id as i64)
            .fetch_optional(&self.pool)
            .await?;

        Ok(result.map(|w| w.into_inner()))
    }

    #[tracing::instrument(
        skip(self),
        fields(
            db.system = "sqlite",
            db.statement = SQL_SELECT_ALL_APK_ASSETS,
            span.type = "sql",
            otel.kind = "client"
        )
    )]
    async fn list_all_apk_packages(&self) -> anyhow::Result<Vec<ApkPackage>> {
        let rows: Vec<SqliteWrapper<ApkPackage>> = sqlx::query_as(SQL_SELECT_ALL_APK_ASSETS)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows.into_iter().map(|w| w.into_inner()).collect())
    }
}

impl crate::domain::prelude::ReleaseStore for SqliteStorage {
    async fn insert_release(&self, entry: ReleaseMetadata) -> anyhow::Result<()> {
        use anyhow::Context as _;

        self.save_release_to_db(&entry)
            .await
            .context("saving release metadata")?;

        let mut cache = self.release_cache.write().await;
        *cache = Some(entry);
        Ok(())
    }

    async fn find_latest_release(&self) -> Option<ReleaseMetadata> {
        self.release_cache.read().await.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::marker::PhantomData;

    use sha2::Digest;

    use super::*;
    use crate::domain::entity::TranslationEntry;
    use crate::domain::prelude::{
        ApkPackageStore, ApkRepositoryWriter, AptRepositoryReader, AptRepositoryWriter,
        MockApkMetadataExtractor, MockDebMetadataExtractor, MockPGPCipher, MockPackageSource,
        MockRsaSigner, PackageStore, ReleaseIdentifier, ReleaseKind, ReleaseStore, ReleaseTracker,
    };

    async fn create_test_storage() -> SqliteStorage {
        let temp_dir = temp_file::empty();
        let db_path = temp_dir.path().with_extension("db");
        SqliteStorage::new(&db_path).await.unwrap()
    }

    fn create_test_package(asset_id: u64, release_id: u64) -> Package {
        Package {
            metadata: PackageMetadata {
                control: PackageControl {
                    package: "test-package".to_string(),
                    version: "1.0.0".to_string(),
                    section: Some("utils".to_string()),
                    priority: "optional".to_string(),
                    architecture: "amd64".to_string(),
                    maintainer: "Test <test@example.com>".to_string(),
                    description: vec!["A test package".to_string()],
                    others: HashMap::new(),
                },
                file: FileMetadata {
                    size: 1024,
                    sha256: "abc123".to_string(),
                },
            },
            asset: DebAsset {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id,
                asset_id,
                filename: "test-package_1.0.0_amd64.deb".to_string(),
                url: "https://example.com/test.deb".to_string(),
                size: 1024,
                sha256: None,
            },
        }
    }

    #[tokio::test]
    async fn should_track_scanned_releases_when_marked() {
        use crate::domain::prelude::ReleaseIdentifier;

        let storage = create_test_storage().await;

        let releases = vec![
            ReleaseIdentifier {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id: 123,
            },
            ReleaseIdentifier {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id: 456,
            },
        ];

        let scanned = storage
            .filter_scanned_releases(crate::domain::prelude::ReleaseKind::Deb, &releases)
            .await
            .unwrap();
        assert!(scanned.is_empty());

        storage
            .insert_scanned_packages(&[releases[0].clone()], &[])
            .await
            .unwrap();

        let scanned = storage
            .filter_scanned_releases(crate::domain::prelude::ReleaseKind::Deb, &releases)
            .await
            .unwrap();
        assert_eq!(scanned.len(), 1);
        assert!(scanned.contains(&123));
        assert!(!scanned.contains(&456));

        storage
            .insert_scanned_packages(&[releases[1].clone()], &[])
            .await
            .unwrap();

        let scanned = storage
            .filter_scanned_releases(crate::domain::prelude::ReleaseKind::Deb, &releases)
            .await
            .unwrap();
        assert_eq!(scanned.len(), 2);
        assert!(scanned.contains(&123));
        assert!(scanned.contains(&456));
    }

    #[tokio::test]
    async fn should_track_scanned_releases_per_kind() {
        use crate::domain::prelude::{ReleaseIdentifier, ReleaseKind};

        let storage = create_test_storage().await;
        let releases = vec![ReleaseIdentifier {
            repo_owner: "owner".to_string(),
            repo_name: "repo".to_string(),
            release_id: 123,
        }];

        storage
            .insert_scanned_packages(&releases, &[])
            .await
            .unwrap();

        let scanned = storage
            .filter_scanned_releases(ReleaseKind::Apk, &releases)
            .await
            .unwrap();
        assert!(scanned.is_empty(), "deb scan must not hide apk assets");

        storage
            .insert_scanned_apk_packages(&releases, &[])
            .await
            .unwrap();
        for kind in [ReleaseKind::Deb, ReleaseKind::Apk] {
            let scanned = storage
                .filter_scanned_releases(kind, &releases)
                .await
                .unwrap();
            assert!(scanned.contains(&123), "{kind:?} should be scanned");
        }
    }

    #[tokio::test]
    async fn should_store_and_find_packages_when_inserted() {
        use crate::domain::prelude::ReleaseIdentifier;

        let storage = create_test_storage().await;

        let package = create_test_package(100, 1);

        storage
            .insert_scanned_packages(
                &[ReleaseIdentifier {
                    repo_owner: "owner".to_string(),
                    repo_name: "repo".to_string(),
                    release_id: 1,
                }],
                &[package],
            )
            .await
            .unwrap();

        let found = storage.find_package_by_asset_id(100).await;
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(found.metadata.control.package, "test-package");
        assert_eq!(found.metadata.control.version, "1.0.0");
        assert_eq!(found.asset.asset_id, 100);

        let not_found = storage.find_package_by_asset_id(999).await;
        assert!(not_found.is_none());
    }

    #[tokio::test]
    async fn should_list_all_packages_when_multiple_inserted() {
        use crate::domain::prelude::ReleaseIdentifier;

        let storage = create_test_storage().await;

        let package1 = create_test_package(100, 1);
        let package2 = create_test_package(101, 1);
        let package3 = create_test_package(102, 2);

        storage
            .insert_scanned_packages(
                &[
                    ReleaseIdentifier {
                        repo_owner: "owner".to_string(),
                        repo_name: "repo".to_string(),
                        release_id: 1,
                    },
                    ReleaseIdentifier {
                        repo_owner: "owner".to_string(),
                        repo_name: "repo".to_string(),
                        release_id: 2,
                    },
                ],
                &[package1, package2, package3],
            )
            .await
            .unwrap();

        let packages = storage.list_all_packages().await.unwrap();
        assert_eq!(packages.len(), 3);
    }

    #[tokio::test]
    async fn should_reload_translation_metadata_with_lowest_architecture_description() {
        let temp = temp_file::empty();
        let db_path = temp.path().with_extension("db");
        let package = |asset_id: u64, arch: &str, description: &str| {
            let mut package = create_test_package(asset_id, 1);
            package.metadata.control.package = "tool".to_string();
            package.metadata.control.architecture = arch.to_string();
            package.metadata.control.description = vec![description.to_string()];
            package.asset.filename = format!("tool_1.0.0_{arch}.deb");
            package
        };
        let amd64 = package(1, "amd64", "Amd64 tool");
        let arm64 = package(2, "arm64", "Arm64 tool");
        let architecture = |name: &str| ArchitectureMetadata {
            name: name.to_string(),
            plain_md5: "md5".to_string(),
            plain_sha256: "sha".to_string(),
            plain_size: 1,
            compressed_md5: "md5".to_string(),
            compressed_sha256: "sha".to_string(),
            compressed_size: 1,
            packages: vec![],
        };
        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();
            storage
                .insert_scanned_packages(
                    &[ReleaseIdentifier {
                        repo_owner: "owner".into(),
                        repo_name: "repo".into(),
                        release_id: 1,
                    }],
                    &[amd64.clone(), arm64],
                )
                .await
                .unwrap();
            storage
                .insert_release(ReleaseMetadata {
                    origin: "Test".into(),
                    label: "TestLabel".into(),
                    suite: "stable".into(),
                    version: "1.0".into(),
                    codename: "test".into(),
                    date: Utc::now(),
                    architectures: vec![architecture("arm64"), architecture("amd64")],
                    components: vec!["main".to_string()],
                    description: "Test repo".into(),
                    translation: Default::default(),
                })
                .await
                .unwrap();
        }

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let reloaded = storage.find_latest_release().await.unwrap();

        let expected = TranslationEntry {
            package: "tool".into(),
            description_md5: amd64.metadata.control.description_md5(),
            description: vec!["Amd64 tool".into()],
        }
        .to_string();
        assert_eq!(
            reloaded.translation.plain_sha256,
            hex::encode(sha2::Sha256::digest(expected.as_bytes()))
        );
        assert_eq!(reloaded.translation.plain_size, expected.len() as u64);
    }

    #[tokio::test]
    async fn should_persist_release_metadata_when_storage_reopened() {
        let temp_dir = temp_file::empty();
        let db_path = temp_dir.path().with_extension("db");

        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();

            let release = storage.find_latest_release().await;
            assert!(release.is_none());

            let metadata = ReleaseMetadata {
                origin: "Test".into(),
                label: "TestLabel".into(),
                suite: "stable".into(),
                version: "1.0".into(),
                codename: "test".into(),
                date: chrono::DateTime::parse_from_rfc3339("2025-01-21T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
                architectures: vec![ArchitectureMetadata {
                    name: "amd64".to_string(),
                    plain_md5: "abc123".to_string(),
                    plain_sha256: "def456".to_string(),
                    plain_size: 1000,
                    compressed_md5: "ghi789".to_string(),
                    compressed_sha256: "jkl012".to_string(),
                    compressed_size: 500,
                    packages: vec![],
                }],
                components: vec!["main".to_string()],
                description: "Test repo".into(),
                translation: Default::default(),
            };
            storage.insert_release(metadata).await.unwrap();

            let found = storage.find_latest_release().await;
            assert!(found.is_some());
            assert_eq!(found.as_ref().unwrap().origin, "Test");
        }

        // A fresh instance must load the release from the database, not from the cache.
        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();

            let found = storage.find_latest_release().await;
            assert!(found.is_some());
            let found = found.unwrap();
            assert_eq!(found.origin, "Test");
            assert_eq!(found.label, "TestLabel");
            assert_eq!(found.suite, "stable");
            assert_eq!(found.version, "1.0");
            assert_eq!(found.codename, "test");
            assert_eq!(found.components, vec!["main".to_string()]);
            assert_eq!(found.description, "Test repo");

            assert_eq!(found.architectures.len(), 1);
            let arch = &found.architectures[0];
            assert_eq!(arch.name, "amd64");
            assert_eq!(arch.plain_md5, "abc123");
            assert_eq!(arch.plain_sha256, "def456");
            assert_eq!(arch.plain_size, 1000);
            assert_eq!(arch.compressed_md5, "ghi789");
            assert_eq!(arch.compressed_sha256, "jkl012");
            assert_eq!(arch.compressed_size, 500);
        }
    }

    #[tokio::test]
    async fn should_return_latest_release_when_multiple_inserted() {
        let storage = create_test_storage().await;

        let metadata1 = ReleaseMetadata {
            origin: "First".into(),
            label: "First".into(),
            suite: "stable".into(),
            version: "1.0".into(),
            codename: "first".into(),
            date: Utc::now(),
            architectures: vec![],
            components: vec!["main".to_string()],
            description: "First release".into(),
            translation: Default::default(),
        };
        storage.insert_release(metadata1).await.unwrap();

        let metadata2 = ReleaseMetadata {
            origin: "Second".into(),
            label: "Second".into(),
            suite: "stable".into(),
            version: "2.0".into(),
            codename: "second".into(),
            date: Utc::now(),
            architectures: vec![],
            components: vec!["main".to_string()],
            description: "Second release".into(),
            translation: Default::default(),
        };
        storage.insert_release(metadata2).await.unwrap();

        let found = storage.find_latest_release().await;
        assert!(found.is_some());
        assert_eq!(found.unwrap().origin, "Second");
    }

    #[tokio::test]
    async fn should_keep_latest_release_when_packages_inserted() {
        use crate::domain::prelude::ReleaseIdentifier;

        let storage = create_test_storage().await;
        storage
            .insert_release(ReleaseMetadata {
                origin: "Previous".into(),
                label: "Previous".into(),
                suite: "stable".into(),
                version: "1.0".into(),
                codename: "previous".into(),
                date: Utc::now(),
                architectures: vec![],
                components: vec!["main".to_string()],
                description: "Previous release".into(),
                translation: Default::default(),
            })
            .await
            .unwrap();

        storage
            .insert_scanned_packages(
                &[ReleaseIdentifier {
                    repo_owner: "owner".to_string(),
                    repo_name: "repo".to_string(),
                    release_id: 1,
                }],
                &[create_test_package(100, 1)],
            )
            .await
            .unwrap();

        assert_eq!(storage.list_all_packages().await.unwrap().len(), 1);
        let found = storage.find_latest_release().await;
        assert_eq!(found.unwrap().origin, "Previous");
    }

    #[tokio::test]
    async fn should_keep_previous_release_when_release_save_fails() {
        fn release(
            origin: &'static str,
            architectures: Vec<ArchitectureMetadata>,
        ) -> ReleaseMetadata {
            ReleaseMetadata {
                origin: origin.into(),
                label: origin.into(),
                suite: "stable".into(),
                version: "1.0".into(),
                codename: "test".into(),
                date: Utc::now(),
                architectures,
                components: vec!["main".to_string()],
                description: "Test release".into(),
                translation: Default::default(),
            }
        }

        let temp_dir = temp_file::empty();
        let db_path = temp_dir.path().with_extension("db");

        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();
            storage
                .insert_release(release("Previous", vec![]))
                .await
                .unwrap();
            sqlx::query(
                "CREATE TRIGGER refuse_arch BEFORE INSERT ON architecture_metadata \
                 BEGIN SELECT RAISE(ABORT, 'disk refused'); END",
            )
            .execute(&storage.pool)
            .await
            .unwrap();

            let new = release(
                "New",
                vec![ArchitectureMetadata {
                    name: "amd64".to_string(),
                    plain_md5: "abc123".to_string(),
                    plain_sha256: "def456".to_string(),
                    plain_size: 1000,
                    compressed_md5: "ghi789".to_string(),
                    compressed_sha256: "jkl012".to_string(),
                    compressed_size: 500,
                    packages: vec![],
                }],
            );
            let err = storage.insert_release(new).await.unwrap_err();
            assert!(format!("{err:#}").contains("disk refused"));
            assert!(format!("{err:#}").contains("saving release metadata"));

            let found = storage.find_latest_release().await.unwrap();
            assert_eq!(found.origin, "Previous");
        }

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let found = storage.find_latest_release().await.unwrap();
        assert_eq!(found.origin, "Previous");
        assert!(found.architectures.is_empty());
    }

    fn create_test_apk_package(asset_id: u64, release_id: u64) -> ApkPackage {
        ApkPackage {
            metadata: ApkMetadata {
                name: "test-apk".to_string(),
                version: "1.0.0-r0".to_string(),
                architecture: "x86_64".to_string(),
                installed_size: 4096,
                description: "A test APK package".to_string(),
                url: "https://example.com/test-apk".to_string(),
                license: "MIT".to_string(),
                origin: Some("test-apk".to_string()),
                maintainer: Some("Test <test@example.com>".to_string()),
                build_date: Some(1700000000),
                dependencies: vec!["musl>=1.2".to_string(), "libgcc".to_string()],
                provides: vec!["test-apk=1.0.0-r0".to_string()],
                datahash: Some("abc123def456".to_string()),
                checksum: "Q1test".to_string(),
            },
            asset: ApkAsset {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id,
                asset_id,
                filename: "test-apk-1.0.0-r0.apk".to_string(),
                url: "https://example.com/test.apk".to_string(),
                size: 2048,
                sha256: Some("sha256hash".to_string()),
            },
        }
    }

    #[tokio::test]
    async fn should_store_and_find_apk_packages_when_inserted() {
        use crate::domain::prelude::ReleaseIdentifier;

        let storage = create_test_storage().await;

        let package = create_test_apk_package(200, 1);

        storage
            .insert_scanned_apk_packages(
                &[ReleaseIdentifier {
                    repo_owner: "owner".to_string(),
                    repo_name: "repo".to_string(),
                    release_id: 1,
                }],
                &[package],
            )
            .await
            .unwrap();

        let found = storage.find_apk_package_by_asset_id(200).await.unwrap();
        assert!(found.is_some());
        let found = found.unwrap();
        assert_eq!(found.metadata.name, "test-apk");
        assert_eq!(found.metadata.version, "1.0.0-r0");
        assert_eq!(found.metadata.architecture, "x86_64");
        assert_eq!(found.metadata.installed_size, 4096);
        assert_eq!(found.metadata.description, "A test APK package");
        assert_eq!(found.metadata.url, "https://example.com/test-apk");
        assert_eq!(found.metadata.license, "MIT");
        assert_eq!(found.metadata.origin, Some("test-apk".to_string()));
        assert_eq!(
            found.metadata.maintainer,
            Some("Test <test@example.com>".to_string())
        );
        assert_eq!(found.metadata.build_date, Some(1700000000));
        assert_eq!(
            found.metadata.dependencies,
            vec!["musl>=1.2".to_string(), "libgcc".to_string()]
        );
        assert_eq!(
            found.metadata.provides,
            vec!["test-apk=1.0.0-r0".to_string()]
        );
        assert_eq!(found.metadata.datahash, Some("abc123def456".to_string()));
        assert_eq!(found.asset.asset_id, 200);
        assert_eq!(found.asset.size, 2048);
        assert_eq!(found.asset.sha256, Some("sha256hash".to_string()));

        let not_found = storage.find_apk_package_by_asset_id(999).await.unwrap();
        assert!(not_found.is_none());
    }

    #[tokio::test]
    async fn should_list_all_apk_packages_when_multiple_inserted() {
        use crate::domain::prelude::ReleaseIdentifier;

        let storage = create_test_storage().await;

        let package1 = create_test_apk_package(200, 1);
        let package2 = create_test_apk_package(201, 1);
        let package3 = create_test_apk_package(202, 2);

        storage
            .insert_scanned_apk_packages(
                &[
                    ReleaseIdentifier {
                        repo_owner: "owner".to_string(),
                        repo_name: "repo".to_string(),
                        release_id: 1,
                    },
                    ReleaseIdentifier {
                        repo_owner: "owner".to_string(),
                        repo_name: "repo".to_string(),
                        release_id: 2,
                    },
                ],
                &[package1, package2, package3],
            )
            .await
            .unwrap();

        let packages = storage.list_all_apk_packages().await.unwrap();
        assert_eq!(packages.len(), 3);
    }

    #[tokio::test]
    async fn should_handle_apk_packages_with_optional_fields_as_none() {
        use crate::domain::prelude::ReleaseIdentifier;

        let storage = create_test_storage().await;

        let package = ApkPackage {
            metadata: ApkMetadata {
                name: "minimal-apk".to_string(),
                version: "0.1.0-r0".to_string(),
                architecture: "aarch64".to_string(),
                installed_size: 512,
                description: "Minimal package".to_string(),
                url: "https://example.com".to_string(),
                license: "GPL-3.0".to_string(),
                origin: None,
                maintainer: None,
                build_date: None,
                dependencies: vec![],
                provides: vec![],
                datahash: None,
                checksum: "Q1test".to_string(),
            },
            asset: ApkAsset {
                repo_owner: "owner".to_string(),
                repo_name: "repo".to_string(),
                release_id: 1,
                asset_id: 300,
                filename: "minimal-apk-0.1.0-r0.apk".to_string(),
                url: "https://example.com/minimal.apk".to_string(),
                size: 256,
                sha256: None,
            },
        };

        storage
            .insert_scanned_apk_packages(
                &[ReleaseIdentifier {
                    repo_owner: "owner".to_string(),
                    repo_name: "repo".to_string(),
                    release_id: 1,
                }],
                &[package],
            )
            .await
            .unwrap();

        let found = storage
            .find_apk_package_by_asset_id(300)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.metadata.name, "minimal-apk");
        assert_eq!(found.metadata.origin, None);
        assert_eq!(found.metadata.maintainer, None);
        assert_eq!(found.metadata.build_date, None);
        assert!(found.metadata.dependencies.is_empty());
        assert!(found.metadata.provides.is_empty());
        assert_eq!(found.metadata.datahash, None);
        assert_eq!(found.asset.sha256, None);
    }

    #[tokio::test]
    async fn should_return_empty_list_when_no_apk_packages_inserted() {
        let storage = create_test_storage().await;

        let packages = storage.list_all_apk_packages().await.unwrap();
        assert!(packages.is_empty());
    }

    #[tokio::test]
    async fn should_replace_apk_package_when_same_asset_id_inserted() {
        use crate::domain::prelude::ReleaseIdentifier;

        let storage = create_test_storage().await;

        let release = ReleaseIdentifier {
            repo_owner: "owner".to_string(),
            repo_name: "repo".to_string(),
            release_id: 1,
        };
        let package_v1 = create_test_apk_package(200, 1);
        storage
            .insert_scanned_apk_packages(std::slice::from_ref(&release), &[package_v1])
            .await
            .unwrap();

        // Same asset id: the second insert replaces the first.
        let mut package_v2 = create_test_apk_package(200, 1);
        package_v2.metadata.version = "2.0.0-r0".to_string();
        storage
            .insert_scanned_apk_packages(&[release], &[package_v2])
            .await
            .unwrap();

        let packages = storage.list_all_apk_packages().await.unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].metadata.version, "2.0.0-r0");
    }

    fn restart_package(asset_id: u64, release_id: u64, name: &str, sha256: &str) -> Package {
        let mut package = create_test_package(asset_id, release_id);
        package.metadata.control.package = name.to_string();
        package.metadata.file.sha256 = sha256.to_string();
        package.asset.filename = format!("{name}_1.0.0_amd64.deb");
        package
    }

    fn restart_service(
        storage: &SqliteStorage,
        repositories: Vec<String>,
    ) -> crate::domain::AptRepositoryService<
        chrono::Utc,
        MockPackageSource,
        SqliteStorage,
        MockDebMetadataExtractor,
        MockPGPCipher,
        SqliteStorage,
        SqliteStorage,
    > {
        crate::domain::AptRepositoryService {
            config: Arc::new(crate::domain::Config {
                origin: "o".into(),
                label: "l".into(),
                suite: "s".into(),
                version: "v".into(),
                codename: "c".into(),
                description: "d".into(),
                repositories,
            }),
            clock: PhantomData,
            package_source: MockPackageSource::new(),
            release_storage: storage.clone(),
            deb_extractor: MockDebMetadataExtractor::new(),
            pgp_cipher: MockPGPCipher::signing(),
            release_tracker: storage.clone(),
            package_store: storage.clone(),
            snapshot: Default::default(),
        }
    }

    async fn assert_packages_match_release(svc: &impl AptRepositoryReader) -> String {
        let release = svc.release_metadata().await.unwrap().unwrap();
        let arch = release
            .architectures
            .iter()
            .find(|a| a.name == "amd64")
            .unwrap();
        let snapshot = svc.snapshot().await.unwrap().unwrap();
        let file = snapshot.packages("amd64").unwrap();
        let (plain, gz) = (&file.plain, &file.compressed);
        assert_eq!(hex::encode(sha2::Sha256::digest(plain)), arch.plain_sha256);
        assert_eq!(
            hex::encode(sha2::Sha256::digest(gz)),
            arch.compressed_sha256
        );
        assert_eq!(plain.len() as u64, arch.plain_size);
        assert_eq!(gz.len() as u64, arch.compressed_size);
        String::from_utf8(plain.clone()).unwrap()
    }

    #[tokio::test]
    async fn should_serve_packages_matching_release_hashes_when_storage_reopened() {
        let temp = temp_file::empty();
        let db_path = temp.path().with_extension("db");
        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();
            let rel = |release_id| ReleaseIdentifier {
                repo_owner: "owner".into(),
                repo_name: "repo".into(),
                release_id,
            };
            // Many extra fields: a reload rebuilds the maps, reordering them unless sorted.
            let extras: HashMap<String, Vec<String>> = [
                ("Depends", vec!["libc6 (>= 2.34)"]),
                ("Pre-Depends", vec!["dpkg (>= 1.15)"]),
                ("Recommends", vec!["ca-certificates"]),
                ("Suggests", vec!["zstd"]),
                ("Conflicts", vec!["old-tool"]),
                ("Provides", vec!["tool"]),
                ("Installed-Size", vec!["42"]),
                ("Homepage", vec!["https://example.com"]),
                ("Conffiles", vec!["/etc/a.conf 0123", "/etc/b.conf 4567"]),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.into_iter().map(String::from).collect()))
            .collect();
            let mut packages = [
                restart_package(1, 1, "zeta", "z"),
                restart_package(2, 1, "alpha", "a-old"),
                restart_package(3, 2, "alpha", "a-new"),
            ];
            for package in &mut packages {
                package.metadata.control.others = extras.clone();
            }
            storage
                .insert_scanned_packages(&[rel(1), rel(2)], &packages)
                .await
                .unwrap();
            let svc = restart_service(&storage, vec![]);
            svc.synchronize().await.unwrap();
            assert_packages_match_release(&svc).await;
        }

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let svc = restart_service(&storage, vec![]);
        svc.rebuild_stored_release().await.unwrap();
        let plain = assert_packages_match_release(&svc).await;

        assert_eq!(plain.matches("Package: alpha\n").count(), 1);
        assert!(plain.contains("SHA256: a-new"));
        assert!(!plain.contains("a-old"));
        const SORTED: &str = "Conffiles: /etc/a.conf 0123\n /etc/b.conf 4567\nConflicts: old-tool\nDepends: libc6 (>= 2.34)\nHomepage: https://example.com\nInstalled-Size: 42\nPre-Depends: dpkg (>= 1.15)\nProvides: tool\nRecommends: ca-certificates\nSuggests: zstd\n";
        assert_eq!(plain.matches(SORTED).count(), 2);
    }

    fn restart_rel(release_id: u64) -> ReleaseIdentifier {
        ReleaseIdentifier {
            repo_owner: "owner".into(),
            repo_name: "repo".into(),
            release_id,
        }
    }

    #[tokio::test]
    async fn should_serve_packages_matching_release_when_packages_stored_after_release_and_restarted()
     {
        let temp = temp_file::empty();
        let db_path = temp.path().with_extension("db");
        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();
            storage
                .insert_scanned_packages(&[restart_rel(1)], &[restart_package(1, 1, "alpha", "a")])
                .await
                .unwrap();
            restart_service(&storage, vec![])
                .synchronize()
                .await
                .unwrap();
            storage
                .insert_scanned_packages(&[restart_rel(2)], &[restart_package(2, 2, "beta", "b")])
                .await
                .unwrap();
        }

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let svc = restart_service(&storage, vec![]);
        svc.rebuild_stored_release().await.unwrap();
        let plain = assert_packages_match_release(&svc).await;

        assert!(plain.contains("Package: alpha\n"));
        assert!(plain.contains("Package: beta\n"));
    }

    #[tokio::test]
    async fn should_use_configured_suite_and_codename_when_restarted_after_rename() {
        let temp = temp_file::empty();
        let db_path = temp.path().with_extension("db");
        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();
            storage
                .insert_release(ReleaseMetadata {
                    origin: "o".into(),
                    label: "l".into(),
                    suite: "a".into(),
                    version: "v".into(),
                    codename: "x".into(),
                    date: Utc::now(),
                    architectures: vec![],
                    components: vec!["main".to_string()],
                    description: "d".into(),
                    translation: Default::default(),
                })
                .await
                .unwrap();
        }

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let svc = restart_service(&storage, vec![]);
        svc.rebuild_stored_release().await.unwrap();

        let release = svc.release_metadata().await.unwrap().unwrap();
        assert_eq!(release.suite, "s");
        assert_eq!(release.codename, "c");

        let snapshot = svc.snapshot().await.unwrap().unwrap();
        assert!(snapshot.release.contains("Suite: s\n"));
        assert_eq!(
            snapshot.in_release,
            format!("cleartext:{}", snapshot.release)
        );
        assert_eq!(
            snapshot.release_gpg,
            format!("detached:{}", snapshot.release)
        );
    }

    #[tokio::test]
    async fn should_not_create_release_when_none_stored_at_startup() {
        let storage = create_test_storage().await;

        restart_service(&storage, vec![])
            .rebuild_stored_release()
            .await
            .unwrap();

        assert!(storage.find_latest_release().await.is_none());
    }

    #[tokio::test]
    async fn should_fail_startup_rebuild_when_release_save_fails() {
        let temp = temp_file::empty();
        let db_path = temp.path().with_extension("db");
        {
            let storage = SqliteStorage::new(&db_path).await.unwrap();
            storage
                .insert_scanned_packages(&[restart_rel(1)], &[restart_package(1, 1, "alpha", "a")])
                .await
                .unwrap();
            restart_service(&storage, vec![])
                .synchronize()
                .await
                .unwrap();
        }

        let storage = SqliteStorage::new(&db_path).await.unwrap();
        let before = storage.find_latest_release().await;
        sqlx::query(
            "CREATE TRIGGER refuse_arch BEFORE INSERT ON architecture_metadata \
             BEGIN SELECT RAISE(ABORT, 'disk refused'); END",
        )
        .execute(&storage.pool)
        .await
        .unwrap();

        let err = restart_service(&storage, vec![])
            .rebuild_stored_release()
            .await
            .unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains("disk refused"), "{message}");
        assert!(message.contains("saving release metadata"), "{message}");
        assert_eq!(
            format!("{:?}", storage.find_latest_release().await),
            format!("{before:?}")
        );
    }

    fn apk_service(
        storage: &SqliteStorage,
        package_source: MockPackageSource,
        apk_extractor: MockApkMetadataExtractor,
    ) -> crate::domain::ApkRepositoryService<
        MockPackageSource,
        MockApkMetadataExtractor,
        MockRsaSigner,
        SqliteStorage,
        SqliteStorage,
    > {
        crate::domain::ApkRepositoryService {
            config: Arc::new(crate::domain::Config {
                origin: "o".into(),
                label: "l".into(),
                suite: "s".into(),
                version: "v".into(),
                codename: "c".into(),
                description: "d".into(),
                repositories: vec!["owner/repo".to_string()],
            }),
            package_source,
            apk_extractor,
            rsa_signer: MockRsaSigner::new(),
            release_tracker: storage.clone(),
            apk_package_store: storage.clone(),
        }
    }

    async fn is_scanned(storage: &SqliteStorage, kind: ReleaseKind) -> bool {
        storage
            .filter_scanned_releases(
                kind,
                &[ReleaseIdentifier {
                    repo_owner: "owner".into(),
                    repo_name: "repo".into(),
                    release_id: 1,
                }],
            )
            .await
            .unwrap()
            .contains(&1)
    }

    #[tokio::test]
    async fn should_retry_deb_release_when_download_failed() {
        let storage = create_test_storage().await;
        let release = || crate::domain::entity::ReleaseWithAssets {
            release_id: 1,
            repo_owner: "owner".into(),
            repo_name: "repo".into(),
            assets: vec![create_test_package(100, 1).asset],
        };
        let source = |mut source: MockPackageSource| {
            source
                .expect_stream_releases_with_assets()
                .returning(move |_| Box::pin(async move { Ok(vec![release()]) }));
            source
        };
        let repos = vec!["owner/repo".to_string()];

        let mut failing = source(MockPackageSource::new());
        failing
            .expect_fetch_deb()
            .returning(|_| Box::pin(async { Err(anyhow::anyhow!("download failed")) }));
        let mut svc = restart_service(&storage, repos.clone());
        svc.package_source = failing;
        assert!(
            svc.synchronize().await.is_err(),
            "failed download must fail the sync"
        );
        assert!(
            !is_scanned(&storage, ReleaseKind::Deb).await,
            "deb release marked scanned after failed download"
        );

        let mut working = source(MockPackageSource::new());
        working
            .expect_fetch_deb()
            .returning(|_| Box::pin(async { Ok(Some(temp_file::empty())) }));
        let mut extractor = MockDebMetadataExtractor::new();
        extractor
            .expect_extract_metadata()
            .returning(|_| Box::pin(async { Ok(create_test_package(100, 1).metadata) }));
        let mut svc = restart_service(&storage, repos.clone());
        svc.package_source = working;
        svc.deb_extractor = extractor;
        svc.synchronize().await.unwrap();
        assert!(
            storage.find_package_by_asset_id(100).await.is_some(),
            "deb release not retried after failed download"
        );
        assert!(
            is_scanned(&storage, ReleaseKind::Deb).await,
            "deb release not marked scanned after successful retry"
        );

        let mut idle = source(MockPackageSource::new());
        idle.expect_fetch_deb().never();
        let mut extractor = MockDebMetadataExtractor::new();
        extractor.expect_extract_metadata().never();
        let mut svc = restart_service(&storage, repos);
        svc.package_source = idle;
        svc.deb_extractor = extractor;
        svc.synchronize().await.unwrap();
        assert_eq!(storage.list_all_packages().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn should_retry_apk_release_when_download_failed() {
        let storage = create_test_storage().await;
        let source = || {
            let mut source = MockPackageSource::new();
            source
                .expect_stream_apk_releases_with_assets()
                .returning(|_| {
                    Box::pin(async {
                        Ok(vec![crate::domain::entity::ApkReleaseWithAssets {
                            release_id: 1,
                            repo_owner: "owner".into(),
                            repo_name: "repo".into(),
                            assets: vec![create_test_apk_package(100, 1).asset],
                        }])
                    })
                });
            source
        };

        let mut failing = source();
        failing
            .expect_fetch_apk()
            .returning(|_| Box::pin(async { Err(anyhow::anyhow!("download failed")) }));
        let svc = apk_service(&storage, failing, MockApkMetadataExtractor::new());
        assert!(
            svc.synchronize().await.is_err(),
            "failed download must fail the sync"
        );
        assert!(
            !is_scanned(&storage, ReleaseKind::Apk).await,
            "apk release marked scanned after failed download"
        );

        let mut working = source();
        working
            .expect_fetch_apk()
            .returning(|_| Box::pin(async { Ok(Some(temp_file::empty())) }));
        let mut extractor = MockApkMetadataExtractor::new();
        extractor
            .expect_extract_metadata()
            .returning(|_| Box::pin(async { Ok(create_test_apk_package(100, 1).metadata) }));
        apk_service(&storage, working, extractor)
            .synchronize()
            .await
            .unwrap();
        assert!(
            storage
                .find_apk_package_by_asset_id(100)
                .await
                .unwrap()
                .is_some(),
            "apk release not retried after failed download"
        );
        assert!(
            is_scanned(&storage, ReleaseKind::Apk).await,
            "apk release not marked scanned after successful retry"
        );

        let mut idle = source();
        idle.expect_fetch_apk().never();
        let mut extractor = MockApkMetadataExtractor::new();
        extractor.expect_extract_metadata().never();
        apk_service(&storage, idle, extractor)
            .synchronize()
            .await
            .unwrap();
        assert_eq!(storage.list_all_apk_packages().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn should_retry_deb_release_when_storing_packages_failed() {
        let storage = create_test_storage().await;
        sqlx::query(
            "CREATE TRIGGER fail_deb_insert BEFORE INSERT ON deb_assets \
             BEGIN SELECT RAISE(ABORT, 'store failed'); END",
        )
        .execute(&storage.pool)
        .await
        .unwrap();

        let mut source = MockPackageSource::new();
        source.expect_stream_releases_with_assets().returning(|_| {
            Box::pin(async {
                Ok(vec![crate::domain::entity::ReleaseWithAssets {
                    release_id: 1,
                    repo_owner: "owner".into(),
                    repo_name: "repo".into(),
                    assets: vec![create_test_package(100, 1).asset],
                }])
            })
        });
        source
            .expect_fetch_deb()
            .times(2)
            .returning(|_| Box::pin(async { Ok(Some(temp_file::empty())) }));
        let mut extractor = MockDebMetadataExtractor::new();
        extractor
            .expect_extract_metadata()
            .returning(|_| Box::pin(async { Ok(create_test_package(100, 1).metadata) }));
        let mut svc = restart_service(&storage, vec!["owner/repo".into()]);
        svc.package_source = source;
        svc.deb_extractor = extractor;

        assert!(
            svc.synchronize().await.is_err(),
            "failed store must fail the sync"
        );
        assert!(
            !is_scanned(&storage, ReleaseKind::Deb).await,
            "deb release marked scanned after failed store"
        );

        sqlx::query("DROP TRIGGER fail_deb_insert")
            .execute(&storage.pool)
            .await
            .unwrap();
        svc.synchronize().await.unwrap();
        assert!(
            storage.find_package_by_asset_id(100).await.is_some(),
            "deb release not stored again after failed store"
        );
        assert!(is_scanned(&storage, ReleaseKind::Deb).await);
    }

    #[tokio::test]
    async fn should_retry_apk_release_when_storing_packages_failed() {
        let storage = create_test_storage().await;
        sqlx::query(
            "CREATE TRIGGER fail_apk_insert BEFORE INSERT ON apk_assets \
             BEGIN SELECT RAISE(ABORT, 'store failed'); END",
        )
        .execute(&storage.pool)
        .await
        .unwrap();

        let mut source = MockPackageSource::new();
        source
            .expect_stream_apk_releases_with_assets()
            .returning(|_| {
                Box::pin(async {
                    Ok(vec![crate::domain::entity::ApkReleaseWithAssets {
                        release_id: 1,
                        repo_owner: "owner".into(),
                        repo_name: "repo".into(),
                        assets: vec![create_test_apk_package(100, 1).asset],
                    }])
                })
            });
        source
            .expect_fetch_apk()
            .times(2)
            .returning(|_| Box::pin(async { Ok(Some(temp_file::empty())) }));
        let mut extractor = MockApkMetadataExtractor::new();
        extractor
            .expect_extract_metadata()
            .returning(|_| Box::pin(async { Ok(create_test_apk_package(100, 1).metadata) }));
        let svc = apk_service(&storage, source, extractor);

        assert!(
            svc.synchronize().await.is_err(),
            "failed store must fail the sync"
        );
        assert!(
            !is_scanned(&storage, ReleaseKind::Apk).await,
            "apk release marked scanned after failed store"
        );

        sqlx::query("DROP TRIGGER fail_apk_insert")
            .execute(&storage.pool)
            .await
            .unwrap();
        svc.synchronize().await.unwrap();
        assert!(
            storage
                .find_apk_package_by_asset_id(100)
                .await
                .unwrap()
                .is_some(),
            "apk release not stored again after failed store"
        );
        assert!(is_scanned(&storage, ReleaseKind::Apk).await);
    }

    #[derive(Clone, Copy)]
    enum Fetch {
        Gone,
        Fails,
        Healthy,
    }

    fn fetched(id: u64, fetch: Fetch) -> anyhow::Result<Option<temp_file::TempFile>> {
        match fetch {
            Fetch::Gone => Ok(None),
            Fetch::Fails => Err(anyhow::anyhow!("download failed")),
            Fetch::Healthy => Ok(Some(
                temp_file::empty()
                    .with_contents(id.to_string().as_bytes())
                    .unwrap(),
            )),
        }
    }

    async fn scanned_release_ids(storage: &SqliteStorage, kind: ReleaseKind) -> Vec<u64> {
        let ids: Vec<_> = [1, 2]
            .into_iter()
            .map(|release_id| ReleaseIdentifier {
                repo_owner: "owner".into(),
                repo_name: "repo".into(),
                release_id,
            })
            .collect();
        let mut scanned: Vec<u64> = storage
            .filter_scanned_releases(kind, &ids)
            .await
            .unwrap()
            .into_iter()
            .collect();
        scanned.sort();
        scanned
    }

    fn gone_test_deb(asset_id: u64, release_id: u64) -> Package {
        restart_package(asset_id, release_id, &format!("pkg-{asset_id}"), "sha")
    }

    fn gone_test_apk(asset_id: u64, release_id: u64) -> ApkPackage {
        let mut package = create_test_apk_package(asset_id, release_id);
        package.metadata.name = format!("pkg-{asset_id}");
        package.asset.filename = format!("pkg-{asset_id}-1.0.0-r0.apk");
        package
    }

    fn id_of(path: &std::path::Path) -> u64 {
        std::fs::read_to_string(path).unwrap().parse().unwrap()
    }

    fn deb_gone_source(fetches: &[(u64, Fetch)]) -> MockPackageSource {
        let mut source = MockPackageSource::new();
        source.expect_stream_releases_with_assets().returning(|_| {
            Box::pin(async {
                Ok(vec![
                    crate::domain::entity::ReleaseWithAssets {
                        release_id: 1,
                        repo_owner: "owner".into(),
                        repo_name: "repo".into(),
                        assets: vec![gone_test_deb(100, 1).asset, gone_test_deb(101, 1).asset],
                    },
                    crate::domain::entity::ReleaseWithAssets {
                        release_id: 2,
                        repo_owner: "owner".into(),
                        repo_name: "repo".into(),
                        assets: vec![gone_test_deb(200, 2).asset],
                    },
                ])
            })
        });
        for &(id, fetch) in fetches {
            source
                .expect_fetch_deb()
                .withf(move |asset| asset.asset_id == id)
                .times(1)
                .returning(move |_| Box::pin(async move { fetched(id, fetch) }));
        }
        source
    }

    fn apk_gone_source(fetches: &[(u64, Fetch)]) -> MockPackageSource {
        let mut source = MockPackageSource::new();
        source
            .expect_stream_apk_releases_with_assets()
            .returning(|_| {
                Box::pin(async {
                    Ok(vec![
                        crate::domain::entity::ApkReleaseWithAssets {
                            release_id: 1,
                            repo_owner: "owner".into(),
                            repo_name: "repo".into(),
                            assets: vec![gone_test_apk(100, 1).asset, gone_test_apk(101, 1).asset],
                        },
                        crate::domain::entity::ApkReleaseWithAssets {
                            release_id: 2,
                            repo_owner: "owner".into(),
                            repo_name: "repo".into(),
                            assets: vec![gone_test_apk(200, 2).asset],
                        },
                    ])
                })
            });
        for &(id, fetch) in fetches {
            source
                .expect_fetch_apk()
                .withf(move |asset| asset.asset_id == id)
                .times(1)
                .returning(move |_| Box::pin(async move { fetched(id, fetch) }));
        }
        source
    }

    // A release mixing a gone asset and a temporary failure is re-downloaded until it is scanned.
    #[tokio::test]
    async fn should_skip_gone_deb_asset_and_mark_release_scanned() {
        let storage = create_test_storage().await;
        let repos = vec!["owner/repo".to_string()];
        let extractor = || {
            let mut extractor = MockDebMetadataExtractor::new();
            extractor.expect_extract_metadata().returning(|path| {
                let id = id_of(path);
                Box::pin(async move { Ok(gone_test_deb(id, 0).metadata) })
            });
            extractor
        };

        let mut svc = restart_service(&storage, repos.clone());
        svc.package_source = deb_gone_source(&[(100, Fetch::Gone), (101, Fetch::Fails)]);
        assert!(
            svc.synchronize().await.is_err(),
            "temporary failure must fail the sync"
        );
        assert!(
            scanned_release_ids(&storage, ReleaseKind::Deb)
                .await
                .is_empty()
        );

        let mut svc = restart_service(&storage, repos.clone());
        svc.package_source = deb_gone_source(&[
            (100, Fetch::Gone),
            (101, Fetch::Healthy),
            (200, Fetch::Healthy),
        ]);
        svc.deb_extractor = extractor();
        svc.synchronize()
            .await
            .expect("a gone asset must not fail the sync");
        assert!(storage.find_package_by_asset_id(101).await.is_some());
        assert!(storage.find_package_by_asset_id(200).await.is_some());
        assert!(storage.find_package_by_asset_id(100).await.is_none());
        assert_eq!(
            scanned_release_ids(&storage, ReleaseKind::Deb).await,
            vec![1, 2]
        );
        let plain = String::from_utf8(
            svc.snapshot()
                .await
                .unwrap()
                .unwrap()
                .packages("amd64")
                .unwrap()
                .plain
                .clone(),
        )
        .unwrap();
        assert!(plain.contains("Package: pkg-101\n"));
        assert!(plain.contains("Package: pkg-200\n"));
        assert!(!plain.contains("pkg-100"));

        let mut idle = deb_gone_source(&[]);
        idle.expect_fetch_deb().never();
        let mut extractor = MockDebMetadataExtractor::new();
        extractor.expect_extract_metadata().never();
        let mut svc = restart_service(&storage, repos);
        svc.package_source = idle;
        svc.deb_extractor = extractor;
        svc.synchronize().await.unwrap();
        assert_eq!(storage.list_all_packages().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn should_skip_gone_apk_asset_and_mark_release_scanned() {
        use crate::domain::prelude::ApkRepositoryReader;

        let storage = create_test_storage().await;
        let mut extractor = MockApkMetadataExtractor::new();
        extractor.expect_extract_metadata().returning(|path| {
            let id = id_of(path);
            Box::pin(async move { Ok(gone_test_apk(id, 0).metadata) })
        });
        let svc = apk_service(
            &storage,
            apk_gone_source(&[
                (100, Fetch::Gone),
                (101, Fetch::Healthy),
                (200, Fetch::Healthy),
            ]),
            extractor,
        );
        svc.synchronize()
            .await
            .expect("a gone asset must not fail the sync");
        for id in [101, 200] {
            assert!(
                storage
                    .find_apk_package_by_asset_id(id)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        assert!(
            storage
                .find_apk_package_by_asset_id(100)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            scanned_release_ids(&storage, ReleaseKind::Apk).await,
            vec![1, 2]
        );
        for served in ["pkg-101-1.0.0-r0.apk", "pkg-200-1.0.0-r0.apk"] {
            assert!(svc.apk_package("x86_64", served).await.unwrap().is_some());
        }
        assert!(
            svc.apk_package("x86_64", "pkg-100-1.0.0-r0.apk")
                .await
                .unwrap()
                .is_none()
        );

        let mut idle = apk_gone_source(&[]);
        idle.expect_fetch_apk().never();
        let mut extractor = MockApkMetadataExtractor::new();
        extractor.expect_extract_metadata().never();
        apk_service(&storage, idle, extractor)
            .synchronize()
            .await
            .unwrap();
        assert_eq!(storage.list_all_apk_packages().await.unwrap().len(), 2);
    }

    // A temporary failure next to a gone asset must fail the sync and keep the release unscanned.
    #[tokio::test]
    async fn should_fail_apk_sync_and_keep_release_unscanned_when_asset_gone_and_other_fails() {
        let storage = create_test_storage().await;
        let svc = apk_service(
            &storage,
            apk_gone_source(&[(100, Fetch::Gone), (101, Fetch::Fails)]),
            MockApkMetadataExtractor::new(),
        );
        assert!(
            svc.synchronize().await.is_err(),
            "temporary failure must fail the sync"
        );
        assert!(
            scanned_release_ids(&storage, ReleaseKind::Apk)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn should_warn_with_repo_release_and_asset_when_apk_asset_is_gone() {
        let logs = crate::tracing::testing::capture_logs();
        let storage = create_test_storage().await;
        let svc = apk_service(
            &storage,
            apk_gone_source(&[(100, Fetch::Gone), (101, Fetch::Gone), (200, Fetch::Gone)]),
            MockApkMetadataExtractor::new(),
        );
        svc.synchronize().await.unwrap();
        assert_eq!(
            scanned_release_ids(&storage, ReleaseKind::Apk).await,
            vec![1, 2],
            "releases whose assets are all gone must still be marked scanned"
        );
        let text = logs.text();
        assert!(
            text.contains(
                "asset is gone, skipping it repo.owner=owner repo.name=repo release_id=1 asset=pkg-100-1.0.0-r0.apk"
            ),
            "{text}"
        );
    }

    #[tokio::test]
    async fn should_warn_with_repo_release_and_asset_when_deb_asset_is_gone() {
        let logs = crate::tracing::testing::capture_logs();
        let storage = create_test_storage().await;
        let mut svc = restart_service(&storage, vec!["owner/repo".to_string()]);
        svc.package_source =
            deb_gone_source(&[(100, Fetch::Gone), (101, Fetch::Gone), (200, Fetch::Gone)]);
        svc.synchronize().await.unwrap();
        assert_eq!(
            scanned_release_ids(&storage, ReleaseKind::Deb).await,
            vec![1, 2],
            "releases whose assets are all gone must still be marked scanned"
        );
        let text = logs.text();
        assert!(
            text.contains(
                "asset is gone, skipping it repo.owner=owner repo.name=repo release_id=1 asset=pkg-100_1.0.0_amd64.deb"
            ),
            "{text}"
        );
    }
}
