//! End-to-end tests for the APT repository functionality.
//!
//! These tests verify that a real APT client (apt-get) can successfully
//! interact with the inapt repository server.
//!
//! These tests require Docker and are only compiled when the `e2e-docker` feature is enabled.
//! Run with: `cargo test --features e2e-docker`

#![cfg(feature = "e2e-docker")]

use anyhow::{Context, Result, bail, ensure};
use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig};
use bollard::query_parameters::{
    CreateContainerOptions, DownloadFromContainerOptionsBuilder, RemoveContainerOptions,
    StartContainerOptions,
};
use futures::{FutureExt, StreamExt};
use std::io::Read;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

mod e2e_common;
#[path = "e2e_config/apt.rs"]
mod e2e_config;

use e2e_common::{
    acquire_inapt_image, cleanup, container_logs, finish_test, inapt_image, pull_image,
    setup_network, wait_for_exit, wait_for_log,
};

// Pinned to the tag's multi-arch index digest; the pin drift workflow opens an issue when the tag moves.
const DEBIAN_IMAGE: &str =
    "debian:bookworm@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75";
const DEBIAN_TRIXIE_IMAGE: &str =
    "debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2";

/// Settings for one inapt server container.
#[derive(Default)]
struct InaptServer<'a> {
    network_name: &'a str,
    test_name: &'a str,
    repository: &'a str,
    core_extra: &'a str,
    github_extra: &'a str,
    private_key_path: Option<&'a Path>,
}

/// Start the inapt container
async fn start_inapt_container(
    docker: &Docker,
    server: InaptServer<'_>,
    config_dir: &mut Option<TempDir>,
) -> Result<String> {
    let InaptServer {
        network_name,
        test_name,
        repository,
        core_extra,
        github_extra,
        private_key_path,
    } = server;
    let project_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let public_key_path = project_root.join("resources/public-key.pem");
    let rsa_private_key_path = project_root.join("resources/test-rsa-private-key.pem");

    let github_token = std::env::var("GITHUB_TOKEN").ok();
    let config_content = e2e_config::create_test_config(
        3000,
        repository,
        core_extra,
        github_extra,
        github_token.as_deref(),
    );

    // Stored in the caller's slot before the container exists, so it is dropped
    // only after cleanup removes the container.
    let temp_dir = config_dir.insert(
        tempfile::Builder::new()
            .prefix("inapt-e2e-config-")
            .tempdir()?,
    );
    let config_path = temp_dir.path().join("config.toml");
    std::fs::write(&config_path, config_content)?;

    let container_name = format!("inapt-e2e-server-{}", test_name);

    // Remove existing container if it exists
    let _ = docker
        .remove_container(
            &container_name,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await;

    let mut binds = vec![
        format!("{}:/app/config.toml:ro", config_path.to_string_lossy()),
        format!(
            "{}:/app/public-key.pem:ro",
            public_key_path.to_string_lossy()
        ),
        format!(
            "{}:/app/rsa-private-key.pem:ro",
            rsa_private_key_path.to_string_lossy()
        ),
    ];
    // Without a mounted key, the server generates its own.
    if let Some(private_key_path) = private_key_path {
        binds.push(format!(
            "{}:/app/private-key.pem:ro",
            private_key_path.to_string_lossy()
        ));
    }
    let host_config = HostConfig {
        binds: Some(binds),
        network_mode: Some(network_name.to_string()),
        ..Default::default()
    };

    let config = ContainerCreateBody {
        image: Some(inapt_image()),
        hostname: Some(container_name.clone()),
        env: Some(vec!["CONFIG_PATH=/app/config.toml".to_string()]),
        host_config: Some(host_config),
        ..Default::default()
    };

    let create_options = CreateContainerOptions {
        name: Some(container_name.clone()),
        ..Default::default()
    };

    let container = docker
        .create_container(Some(create_options), config)
        .await
        .context("Failed to create inapt container")?;

    docker
        .start_container(&container.id, None::<StartContainerOptions>)
        .await
        .context("Failed to start inapt container")?;

    // Debug: inspect container to verify network
    let container_info = docker.inspect_container(&container.id, None).await?;
    println!(
        "Server container networks: {:?}",
        container_info
            .network_settings
            .as_ref()
            .and_then(|ns| ns.networks.as_ref())
    );

    // The server logs this once its listener is bound.
    wait_for_log(docker, &container.id, "starting server").await?;

    Ok(container.id)
}

/// Settings for one APT client container.
struct AptClient<'a> {
    network_name: &'a str,
    inapt_hostname: &'a str,
    dist: &'a str,
    test_name: &'a str,
    extra_checks: &'a str,
    public_key_path: &'a Path,
    image: &'a str,
}

/// Run apt-get update in a Debian container and verify it works
async fn run_apt_client_test(docker: &Docker, client: AptClient<'_>) -> Result<()> {
    let AptClient {
        network_name,
        inapt_hostname,
        dist,
        test_name,
        extra_checks,
        public_key_path,
        image,
    } = client;
    let container_name = format!("inapt-e2e-client-{}", test_name);

    // Remove existing container if it exists
    let _ = docker
        .remove_container(
            &container_name,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await;

    let host_config = HostConfig {
        binds: Some(vec![format!(
            "{}:/etc/apt/keyrings/inapt.asc:ro",
            public_key_path.to_string_lossy()
        )]),
        network_mode: Some(network_name.to_string()),
        ..Default::default()
    };

    // Create a script that:
    // 1. Adds the inapt repository, verifying it against the repo's signing key
    // 2. Runs apt-get update
    // 3. Verifies packages are available
    let test_script = format!(
        r#"#!/bin/bash
set -e

echo "=== Starting APT client test ==="

# Add the repository, verified against the repo signing key
echo "Adding inapt repository..."
echo "deb [signed-by=/etc/apt/keyrings/inapt.asc] http://{}:3000 {} main" > /etc/apt/sources.list.d/inapt.list

# Show the sources list
echo "Repository configuration:"
cat /etc/apt/sources.list.d/inapt.list

# Run apt-get update
echo "Verifying signed repository (no trusted=yes)..."
apt-get update --error-on=any -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/inapt.list -o Dir::Etc::sourceparts=- 2>&1

# Verify the inapt repository was accessed by checking if packages are available
echo "Checking available packages from inapt..."
apt-cache policy inapt || echo "inapt package check done"

{}
echo "=== APT client test completed ==="
"#,
        inapt_hostname, dist, extra_checks
    );

    let config = ContainerCreateBody {
        image: Some(image.to_string()),
        hostname: Some("apt-client".to_string()),
        cmd: Some(vec![
            "bash".to_string(),
            "-c".to_string(),
            test_script.clone(),
        ]),
        host_config: Some(host_config),
        ..Default::default()
    };

    let create_options = CreateContainerOptions {
        name: Some(container_name.clone()),
        ..Default::default()
    };

    let container = docker
        .create_container(Some(create_options), config)
        .await
        .context("Failed to create APT client container")?;

    docker
        .start_container(&container.id, None::<StartContainerOptions>)
        .await
        .context("Failed to start APT client container")?;

    // Wait for the container to finish and collect logs
    let exit_code = wait_for_exit(docker, &container.id).await?;

    let logs = container_logs(docker, &container.id).await;

    println!("=== Client container logs ===\n{}", logs);

    // Cleanup
    docker
        .remove_container(
            &container.id,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await?;

    match exit_code {
        Some(0) => {}
        Some(code) => bail!("client script failed with exit code {}", code),
        None => bail!("client script exit status unknown"),
    }
    if logs.contains("Conflicting distribution") {
        bail!("apt-get update reported a conflicting distribution");
    }

    let reached = format!("http://{}:3000 {} InRelease", inapt_hostname, dist);
    if !logs
        .lines()
        .any(|l| (l.starts_with("Get:") || l.starts_with("Hit:")) && l.contains(&reached))
    {
        bail!("apt-get update never reached the inapt server");
    }

    // Verify the logs contain expected output
    if !logs.contains("APT client test completed") {
        bail!("Test did not complete successfully");
    }

    Ok(())
}

#[tokio::test]
async fn test_apt_get_update_against_inapt_repository() {
    let docker = Docker::connect_with_local_defaults().expect("Failed to connect to Docker");
    let test_name = &format!("apt-update-{}", std::process::id());

    let mut inapt_container_id: Option<String> = None;
    let mut config_dir: Option<TempDir> = None;

    acquire_inapt_image(&docker)
        .await
        .expect("Failed to build inapt image");
    // Cleanup runs on any returned error or panic, which is re-raised afterwards
    let result = AssertUnwindSafe(async {
        pull_image(&docker, DEBIAN_IMAGE).await?;

        // Setup network
        let net_id = setup_network(&docker, test_name).await?;

        // Start inapt container
        let server_hostname = format!("inapt-e2e-server-{}", test_name);
        let resources = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources");
        let container_id = start_inapt_container(
            &docker,
            InaptServer {
                network_name: &net_id,
                test_name,
                repository: "jdrouet/inapt",
                private_key_path: Some(&resources.join("private-key.pem")),
                ..Default::default()
            },
            &mut config_dir,
        )
        .await?;
        inapt_container_id = Some(container_id.clone());

        println!("Waiting for inapt to sync packages from GitHub...");
        wait_for_log(&docker, &container_id, "apt synchro completed").await?;

        // Run the APT client test
        run_apt_client_test(
            &docker,
            AptClient {
                network_name: &net_id,
                inapt_hostname: &server_hostname,
                dist: "stable",
                test_name,
                extra_checks: "",
                public_key_path: &resources.join("public-key.pem"),
                image: DEBIAN_IMAGE,
            },
        )
        .await?;

        Ok::<(), anyhow::Error>(())
    })
    .catch_unwind()
    .await;

    // Cleanup
    let cleanup_result = cleanup(&docker, inapt_container_id.as_deref(), test_name).await;
    // The container bind-mounts this dir, so remove it only after cleanup
    drop(config_dir);

    finish_test(result, cleanup_result, "E2E test failed");
}

const CUSTOM_SUITE: &str = "e2e-custom";
const CUSTOM_CODENAME: &str = "kohlrabi";

#[tokio::test]
async fn test_apt_get_update_against_custom_suite_and_codename() {
    let docker = Docker::connect_with_local_defaults().expect("Failed to connect to Docker");
    let test_name = &format!("custom-suite-{}", std::process::id());

    let mut inapt_container_id: Option<String> = None;
    let mut config_dir: Option<TempDir> = None;

    acquire_inapt_image(&docker)
        .await
        .expect("Failed to build inapt image");
    let result = AssertUnwindSafe(async {
        pull_image(&docker, DEBIAN_IMAGE).await?;

        let net_id = setup_network(&docker, test_name).await?;

        let server_hostname = format!("inapt-e2e-server-{}", test_name);
        let resources = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources");
        let core_extra = format!("suite = \"{CUSTOM_SUITE}\"\ncodename = \"{CUSTOM_CODENAME}\"");
        let container_id = start_inapt_container(
            &docker,
            InaptServer {
                network_name: &net_id,
                test_name,
                repository: "jdrouet/inapt",
                core_extra: &core_extra,
                private_key_path: Some(&resources.join("private-key.pem")),
                ..Default::default()
            },
            &mut config_dir,
        )
        .await?;
        inapt_container_id = Some(container_id.clone());

        println!("Waiting for inapt to sync packages from GitHub...");
        wait_for_log(&docker, &container_id, "apt synchro completed").await?;

        // The suite line must also install the package, not only update.
        let install_checks = r#"apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates
apt-get install -y -qq --no-install-recommends inapt"#;
        run_apt_client_test(
            &docker,
            AptClient {
                network_name: &net_id,
                inapt_hostname: &server_hostname,
                dist: CUSTOM_SUITE,
                test_name,
                extra_checks: install_checks,
                public_key_path: &resources.join("public-key.pem"),
                image: DEBIAN_IMAGE,
            },
        )
        .await?;

        run_apt_client_test(
            &docker,
            AptClient {
                network_name: &net_id,
                inapt_hostname: &server_hostname,
                dist: CUSTOM_CODENAME,
                test_name,
                extra_checks: "",
                public_key_path: &resources.join("public-key.pem"),
                image: DEBIAN_IMAGE,
            },
        )
        .await?;

        Ok::<(), anyhow::Error>(())
    })
    .catch_unwind()
    .await;

    let cleanup_result = cleanup(&docker, inapt_container_id.as_deref(), test_name).await;
    drop(config_dir);

    finish_test(result, cleanup_result, "E2E custom suite test failed");
}

#[tokio::test]
async fn test_apt_get_update_with_by_hash() {
    let docker = Docker::connect_with_local_defaults().expect("Failed to connect to Docker");
    let test_name = &format!("by-hash-{}", std::process::id());

    let mut inapt_container_id: Option<String> = None;
    let mut config_dir: Option<TempDir> = None;

    acquire_inapt_image(&docker)
        .await
        .expect("Failed to build inapt image");
    let result = AssertUnwindSafe(async {
        pull_image(&docker, DEBIAN_IMAGE).await?;

        // Setup network
        let net_id = setup_network(&docker, test_name).await?;

        // Start inapt container
        let server_hostname = format!("inapt-e2e-server-{}", test_name);
        let private_key = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/private-key.pem");
        let container_id = start_inapt_container(
            &docker,
            InaptServer {
                network_name: &net_id,
                test_name,
                repository: "jdrouet/inapt",
                private_key_path: Some(&private_key),
                ..Default::default()
            },
            &mut config_dir,
        )
        .await?;
        inapt_container_id = Some(container_id.clone());

        println!("Waiting for inapt to sync packages from GitHub...");
        wait_for_log(&docker, &container_id, "apt synchro completed").await?;

        // Check if server is still running
        let server_info = docker.inspect_container(&container_id, None).await?;
        let is_running = server_info
            .state
            .as_ref()
            .and_then(|s| s.running)
            .unwrap_or(false);
        let exit_code = server_info.state.as_ref().and_then(|s| s.exit_code);
        println!(
            "Server container running: {}, exit_code: {:?}",
            is_running, exit_code
        );

        // Always get logs
        let logs = container_logs(&docker, &container_id).await;
        println!("Server logs:\n{}", logs);

        if !is_running {
            bail!(
                "Server container stopped unexpectedly with exit code {:?}",
                exit_code
            );
        }

        // Run a test that specifically checks by-hash is being used
        run_by_hash_verification_test(&docker, &net_id, &server_hostname, test_name).await?;

        Ok::<(), anyhow::Error>(())
    })
    .catch_unwind()
    .await;

    let cleanup_result = cleanup(&docker, inapt_container_id.as_deref(), test_name).await;
    drop(config_dir);

    finish_test(result, cleanup_result, "E2E by-hash test failed");
}

/// Run a test that verifies by-hash is advertised in the Release file
async fn run_by_hash_verification_test(
    docker: &Docker,
    network_name: &str,
    inapt_hostname: &str,
    test_name: &str,
) -> Result<()> {
    let container_name = format!("inapt-e2e-client-{}", test_name);

    // Remove existing container if it exists
    let _ = docker
        .remove_container(
            &container_name,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await;

    let host_config = HostConfig {
        network_mode: Some(network_name.to_string()),
        ..Default::default()
    };

    // Create a script that verifies by-hash support
    let test_script = format!(
        r#"#!/bin/bash
set -e

echo "=== Starting by-hash verification test ==="

# Install curl
apt-get update -qq
apt-get install -y -qq curl ca-certificates

# Debug: check DNS resolution and connectivity
echo "Checking DNS for {}..."
getent hosts {} || echo "WARNING: DNS lookup failed for {}"

echo "Network info:"
cat /etc/resolv.conf

# Try direct DNS query
apt-get install -y -qq dnsutils 2>/dev/null || true
nslookup {} 127.0.0.11 2>&1 || echo "nslookup failed"

# Try with the server's IP directly by checking /etc/hosts alternative
echo "Checking hosts file:"
cat /etc/hosts

# Fetch the Release file and check for Acquire-By-Hash
echo "Fetching Release file from http://{}:3000/dists/stable/Release ..."
RELEASE_CONTENT=$(curl -sf http://{}:3000/dists/stable/Release) || {{
    echo "ERROR: curl failed with exit code $?"
    echo "Trying with verbose output..."
    curl -v http://{}:3000/dists/stable/Release 2>&1 || true
    exit 1
}}

echo "Release file content:"
echo "$RELEASE_CONTENT"

# Check for Acquire-By-Hash: yes
if echo "$RELEASE_CONTENT" | grep -q "Acquire-By-Hash: yes"; then
    echo "SUCCESS: Acquire-By-Hash is enabled!"
else
    echo "FAILURE: Acquire-By-Hash not found in Release file"
    exit 1
fi

PACKAGES_LINE=$(echo "$RELEASE_CONTENT" | sed -n '/^SHA256:/,/^[^ ]/p' | grep " main/binary-[^/]*/Packages$" | head -1)
if [ -z "$PACKAGES_LINE" ]; then
    echo "FAILURE: Release lists no SHA256 entry for main/binary-*/Packages"
    exit 1
fi
ARCH=$(echo "$PACKAGES_LINE" | sed 's/.*binary-\([^/]*\)\/Packages$/\1/')
echo "Found architecture: $ARCH"

check_by_hash() {{
    local path=$1 name=${{1##*/}} hash url actual
    hash=$(echo "$RELEASE_CONTENT" | sed -n '/^SHA256:/,/^[^ ]/p' | awk -v p="$path" '$3 == p {{print $1; exit}}')
    if [ -z "$hash" ]; then
        echo "FAILURE: Release lists no SHA256 entry for $path"
        exit 1
    fi
    echo "Found $name hash: $hash"
    url="http://{}:3000/dists/stable/${{path%/*}}/by-hash/SHA256/$hash"
    if ! curl -sSf --max-time 30 -o /tmp/by-hash-body "$url"; then
        echo "FAILURE: fetching $name from $url failed"
        exit 1
    fi
    actual=$(sha256sum /tmp/by-hash-body | awk '{{print $1}}')
    if [ "$actual" != "$hash" ]; then
        echo "FAILURE: $name by-hash body hashes to $actual, Release lists $hash"
        exit 1
    fi
    echo "SUCCESS: $name by-hash endpoint returned matching content!"
}}

check_by_hash "main/binary-$ARCH/Packages"
check_by_hash "main/binary-$ARCH/Packages.gz"
check_by_hash main/i18n/Translation-en
check_by_hash main/i18n/Translation-en.gz

echo "=== By-hash verification test completed ==="
"#,
        inapt_hostname,
        inapt_hostname,
        inapt_hostname,
        inapt_hostname,
        inapt_hostname,
        inapt_hostname,
        inapt_hostname,
        inapt_hostname
    );

    let config = ContainerCreateBody {
        image: Some(DEBIAN_IMAGE.to_string()),
        hostname: Some("apt-client-byhash".to_string()),
        cmd: Some(vec![
            "bash".to_string(),
            "-c".to_string(),
            test_script.clone(),
        ]),
        host_config: Some(host_config),
        ..Default::default()
    };

    let create_options = CreateContainerOptions {
        name: Some(container_name.clone()),
        ..Default::default()
    };

    let container = docker
        .create_container(Some(create_options), config)
        .await
        .context("Failed to create by-hash verification container")?;

    docker
        .start_container(&container.id, None::<StartContainerOptions>)
        .await
        .context("Failed to start by-hash verification container")?;

    // Debug: inspect client container to verify network
    let client_info = docker.inspect_container(&container.id, None).await?;
    println!(
        "Client container networks: {:?}",
        client_info
            .network_settings
            .as_ref()
            .and_then(|ns| ns.networks.as_ref())
    );

    // Debug: check network state to verify both containers are connected
    let network_state = docker.inspect_network(network_name, None).await?;
    println!(
        "Network {} has {} containers: {:?}",
        network_name,
        network_state
            .containers
            .as_ref()
            .map(|c| c.len())
            .unwrap_or(0),
        network_state
            .containers
            .as_ref()
            .map(|c| c.keys().collect::<Vec<_>>())
    );

    // Wait for completion
    let exit_code = wait_for_exit(docker, &container.id).await?;

    let logs = container_logs(docker, &container.id).await;

    println!("=== By-hash client container logs ===\n{}", logs);

    // Cleanup
    docker
        .remove_container(
            &container.id,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await?;

    match exit_code {
        Some(0) => {}
        Some(code) => bail!("client script failed with exit code {}", code),
        None => bail!("client script exit status unknown"),
    }

    if !logs.contains("Acquire-By-Hash is enabled") {
        bail!("by-hash verification did not find Acquire-By-Hash");
    }

    if !logs.contains("SUCCESS: Translation-en by-hash endpoint") {
        bail!("by-hash verification did not check Translation-en");
    }

    if !logs.contains("SUCCESS: Translation-en.gz by-hash") {
        bail!("by-hash verification did not check Translation-en.gz");
    }

    if !logs.contains("SUCCESS: Packages by-hash endpoint") {
        bail!("by-hash verification did not check binary Packages");
    }

    if !logs.contains("SUCCESS: Packages.gz by-hash") {
        bail!("by-hash verification did not check binary Packages.gz");
    }

    Ok(())
}

/// Generates a key pair with `inapt-genkey` and writes each half into `dir`.
/// The server signs with the secret-key block, so it gets that block alone.
fn generate_key(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    // Read at run time: `cargo check` does not define it at compile time.
    let genkey = std::env::var("CARGO_BIN_EXE_inapt-genkey")?;
    let output = Command::new(genkey)
        .args(["--user-id", "inapt e2e <e2e@localhost>"])
        .output()?;
    ensure!(
        output.status.success(),
        "inapt-genkey failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    let Some((public, private)) = stdout.split_once("-----BEGIN PGP PRIVATE KEY BLOCK-----") else {
        bail!("inapt-genkey output has no private key block");
    };
    ensure!(
        public.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
        "inapt-genkey output does not start with a public key block"
    );
    let private = format!("-----BEGIN PGP PRIVATE KEY BLOCK-----{private}");
    let public_path = dir.join("public.asc");
    let private_path = dir.join("private.asc");
    std::fs::write(&public_path, public)?;
    std::fs::write(&private_path, private)?;
    Ok((public_path, private_path))
}

/// Checks that the empty Release, its signatures and the empty Packages are served and consistent.
fn empty_release_checks(inapt_hostname: &str) -> String {
    format!(
        r#"B=http://{}:3000/dists/stable
H=/usr/lib/apt/apt-helper
$H download-file $B/Release /tmp/Release
$H download-file $B/Release.gpg /tmp/Release.gpg
$H download-file $B/InRelease /tmp/InRelease
$H download-file $B/main/binary-amd64/Packages /tmp/Packages
sed -e '/^-----/d' -e '/^=/d' -e '/^[A-Za-z-]*: /d' -e '/^$/d' /etc/apt/keyrings/inapt.asc | base64 -d > /tmp/inapt.gpg
gpgv --keyring /tmp/inapt.gpg /tmp/Release.gpg /tmp/Release
gpgv --keyring /tmp/inapt.gpg --output /tmp/InRelease.payload /tmp/InRelease
# gpgv appends one newline to the clearsigned payload
head -c -1 /tmp/InRelease.payload | cmp - /tmp/Release
LINE=$(sed -n '/^SHA256:/,$p' /tmp/Release | grep ' main/binary-amd64/Packages$')
[ "$(echo $LINE | cut -d' ' -f1)" = "$(sha256sum /tmp/Packages | cut -d' ' -f1)" ]
[ "$(echo $LINE | cut -d' ' -f2)" = "$(stat -c %s /tmp/Packages)" ]
echo "AC2 checks passed"
"#,
        inapt_hostname
    )
}

/// Verifies the detached signature with sqv under apt's policy; trixie ships no gpgv.
fn sqv_release_checks(inapt_hostname: &str) -> String {
    format!(
        r#"B=http://{}:3000/dists/stable
H=/usr/lib/apt/apt-helper
$H download-file $B/Release /tmp/Release
$H download-file $B/Release.gpg /tmp/Release.gpg
SEQUOIA_CRYPTO_POLICY=/usr/share/apt/default-sequoia.config sqv --keyring /etc/apt/keyrings/inapt.asc /tmp/Release.gpg /tmp/Release
echo "sqv checks passed"
"#,
        inapt_hostname
    )
}

#[tokio::test]
async fn test_apt_get_update_against_fresh_install_with_failing_repository() {
    let docker = Docker::connect_with_local_defaults().expect("Failed to connect to Docker");
    let test_name = &format!("fresh-failing-{}", std::process::id());

    let mut inapt_container_id: Option<String> = None;
    let mut config_dir: Option<TempDir> = None;
    let mut keys_dir: Option<TempDir> = None;

    acquire_inapt_image(&docker)
        .await
        .expect("Failed to build inapt image");
    let result = AssertUnwindSafe(async {
        pull_image(&docker, DEBIAN_IMAGE).await?;

        let net_id = setup_network(&docker, test_name).await?;

        let keys = keys_dir.insert(tempfile::tempdir()?);
        let (public_key, private_key) = generate_key(keys.path())?;

        let server_hostname = format!("inapt-e2e-server-{}", test_name);
        let container_id = start_inapt_container(
            &docker,
            InaptServer {
                network_name: &net_id,
                test_name,
                repository: "does-not/exist",
                github_extra: "timeout = 10\nmax_retry = 0",
                private_key_path: Some(&private_key),
                ..Default::default()
            },
            &mut config_dir,
        )
        .await?;
        inapt_container_id = Some(container_id.clone());

        wait_for_log(&docker, &container_id, "apt synchro failed").await?;

        let checks = empty_release_checks(&server_hostname);
        run_apt_client_test(
            &docker,
            AptClient {
                network_name: &net_id,
                inapt_hostname: &server_hostname,
                dist: "stable",
                test_name,
                extra_checks: &checks,
                public_key_path: &public_key,
                image: DEBIAN_IMAGE,
            },
        )
        .await?;

        Ok::<(), anyhow::Error>(())
    })
    .catch_unwind()
    .await;

    let cleanup_result = cleanup(&docker, inapt_container_id.as_deref(), test_name).await;
    drop(config_dir);
    drop(keys_dir);

    finish_test(result, cleanup_result, "E2E fresh-install test failed");
}

/// Reads a single file out of a container; Docker returns it wrapped in a tar archive.
async fn read_container_file(docker: &Docker, container_id: &str, path: &str) -> Result<Vec<u8>> {
    let options = DownloadFromContainerOptionsBuilder::default()
        .path(path)
        .build();
    let mut stream = docker.download_from_container(container_id, Some(options));
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        buf.extend_from_slice(&chunk?);
    }
    let mut archive = tar::Archive::new(buf.as_slice());
    let Some(entry) = archive.entries()?.next() else {
        bail!("{path} download contained no file");
    };
    let mut content = Vec::new();
    entry?.read_to_end(&mut content)?;
    ensure!(!content.is_empty(), "{path} in the container is empty");
    Ok(content)
}

async fn run_server_generated_key_test(image: &str, name: &str, checks: fn(&str) -> String) {
    let docker = Docker::connect_with_local_defaults().expect("Failed to connect to Docker");
    let test_name = &format!("{name}-{}", std::process::id());

    let mut inapt_container_id: Option<String> = None;
    let mut config_dir: Option<TempDir> = None;
    let mut keys_dir: Option<TempDir> = None;

    acquire_inapt_image(&docker)
        .await
        .expect("Failed to build inapt image");
    let result = AssertUnwindSafe(async {
        pull_image(&docker, image).await?;

        let net_id = setup_network(&docker, test_name).await?;

        let server_hostname = format!("inapt-e2e-server-{}", test_name);
        let container_id = start_inapt_container(
            &docker,
            InaptServer {
                network_name: &net_id,
                test_name,
                repository: "does-not/exist",
                github_extra: "timeout = 10\nmax_retry = 0",
                private_key_path: None,
                ..Default::default()
            },
            &mut config_dir,
        )
        .await?;
        inapt_container_id = Some(container_id.clone());

        wait_for_log(&docker, &container_id, "generated PGP public key").await?;
        wait_for_log(&docker, &container_id, "apt synchro failed").await?;

        let public_key =
            read_container_file(&docker, &container_id, "/app/private-key.pem.pub").await?;
        ensure!(
            public_key.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"),
            "published key is not an armored public key"
        );
        let keys = keys_dir.insert(tempfile::tempdir()?);
        let public_key_path = keys.path().join("server.asc");
        std::fs::write(&public_key_path, public_key)?;

        let checks = checks(&server_hostname);
        run_apt_client_test(
            &docker,
            AptClient {
                network_name: &net_id,
                inapt_hostname: &server_hostname,
                dist: "stable",
                test_name,
                extra_checks: &checks,
                public_key_path: &public_key_path,
                image,
            },
        )
        .await?;

        Ok::<(), anyhow::Error>(())
    })
    .catch_unwind()
    .await;

    let cleanup_result = cleanup(&docker, inapt_container_id.as_deref(), test_name).await;
    drop(config_dir);
    drop(keys_dir);

    finish_test(result, cleanup_result, "E2E generated-key test failed");
}

#[tokio::test]
async fn test_apt_get_update_with_server_generated_key() {
    run_server_generated_key_test(DEBIAN_IMAGE, "generated-key", empty_release_checks).await;
}

#[tokio::test]
async fn test_apt_get_update_with_server_generated_key_on_trixie() {
    run_server_generated_key_test(
        DEBIAN_TRIXIE_IMAGE,
        "generated-key-trixie",
        sqv_release_checks,
    )
    .await;
}
