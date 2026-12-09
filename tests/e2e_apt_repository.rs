//! End-to-end tests for the APT repository functionality.
//!
//! These tests verify that a real APT client (apt-get) can successfully
//! interact with the inapt repository server.
//!
//! These tests require Docker and are only compiled when the `e2e-docker` feature is enabled.
//! Run with: `cargo test --features e2e-docker`

#![cfg(feature = "e2e-docker")]

use anyhow::{Context, Result, bail, ensure};
use bollard::models::{ContainerCreateBody, HostConfig, NetworkCreateRequest};
use bollard::query_parameters::{
    BuildImageOptions, CreateContainerOptions, CreateImageOptions, LogsOptions,
    RemoveContainerOptions, RemoveImageOptions, StartContainerOptions, WaitContainerOptions,
};
use bollard::{Docker, body_full};
use bytes::Bytes;
use futures::StreamExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tempfile::TempDir;
use walkdir::WalkDir;

#[path = "e2e_config/apt.rs"]
mod e2e_config;

const DEBIAN_IMAGE: &str = "debian:bookworm";

/// Per-test image tag, so concurrent tests and runs never build or remove the same tag.
fn inapt_image(test_name: &str) -> String {
    format!("inapt-e2e-test:{test_name}")
}

/// Build the inapt Docker image from the project's Dockerfile
async fn build_inapt_image(docker: &Docker, test_name: &str) -> Result<()> {
    println!("Building inapt Docker image...");

    // Create a tar archive of the build context
    let mut tar_builder = tar::Builder::new(Vec::new());

    // Add necessary files to the tar archive
    let project_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    // Add the e2e Dockerfile (renamed to Dockerfile in the archive)
    let dockerfile_content = std::fs::read(project_root.join("tests/e2e.dockerfile"))
        .context("Failed to read e2e.dockerfile")?;
    let mut header = tar::Header::new_gnu();
    header.set_path("Dockerfile")?;
    header.set_size(dockerfile_content.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar_builder.append(&header, dockerfile_content.as_slice())?;

    // Add Cargo files
    add_file_to_tar(&mut tar_builder, project_root, "Cargo.toml")?;
    add_file_to_tar(&mut tar_builder, project_root, "Cargo.lock")?;

    // Add source directory
    add_dir_to_tar(&mut tar_builder, project_root, "src")?;

    // Add migrations directory
    add_dir_to_tar(&mut tar_builder, project_root, "migrations")?;

    let tar_bytes = tar_builder.into_inner()?;

    let build_options = BuildImageOptions {
        dockerfile: "Dockerfile".to_string(),
        t: Some(inapt_image(test_name)),
        rm: true,
        ..Default::default()
    };

    let mut build_stream =
        docker.build_image(build_options, None, Some(body_full(Bytes::from(tar_bytes))));

    while let Some(result) = build_stream.next().await {
        match result {
            Ok(output) => {
                if let Some(stream) = output.stream {
                    print!("{}", stream);
                }
                if let Some(error_detail) = output.error_detail {
                    let error_msg = error_detail.message.unwrap_or_default();
                    eprintln!("Build error: {}", error_msg);
                    bail!("Docker build error: {}", error_msg);
                }
            }
            Err(e) => {
                eprintln!("Build stream error: {}", e);
                return Err(e).context("Docker build stream error");
            }
        }
    }

    println!("Successfully built inapt image");
    Ok(())
}

fn add_file_to_tar(
    tar_builder: &mut tar::Builder<Vec<u8>>,
    base_path: &std::path::Path,
    relative_path: &str,
) -> Result<()> {
    let full_path = base_path.join(relative_path);
    let content = std::fs::read(&full_path)?;

    let mut header = tar::Header::new_gnu();
    header.set_path(relative_path)?;
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();

    tar_builder.append(&header, content.as_slice())?;
    Ok(())
}

fn add_dir_to_tar(
    tar_builder: &mut tar::Builder<Vec<u8>>,
    base_path: &std::path::Path,
    relative_dir: &str,
) -> Result<()> {
    let full_dir = base_path.join(relative_dir);

    for entry in walk_directory(full_dir.as_path(), relative_dir)? {
        let (rel_path, content, is_dir) = entry;
        let mut header = tar::Header::new_gnu();
        header.set_path(&rel_path)?;

        if is_dir {
            header.set_size(0);
            header.set_mode(0o755);
            header.set_entry_type(tar::EntryType::Directory);
            header.set_cksum();
            tar_builder.append(&header, &[] as &[u8])?;
        } else {
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar_builder.append(&header, content.as_slice())?;
        }
    }

    Ok(())
}

fn walk_directory(path: &std::path::Path, prefix: &str) -> Result<Vec<(String, Vec<u8>, bool)>> {
    let mut results = Vec::new();

    for entry in WalkDir::new(path) {
        let entry = entry?;
        let entry_path = entry.path();
        let rel_path = entry_path.strip_prefix(path)?;
        let full_rel_path = if rel_path.as_os_str().is_empty() {
            prefix.to_string()
        } else {
            format!("{}/{}", prefix, rel_path.to_string_lossy())
        };

        if entry_path.is_dir() {
            results.push((format!("{}/", full_rel_path), Vec::new(), true));
        } else {
            let content = std::fs::read(entry_path)?;
            results.push((full_rel_path, content, false));
        }
    }

    Ok(results)
}

/// Pull a Docker image if it doesn't exist locally
async fn pull_image(docker: &Docker, image: &str) -> Result<()> {
    println!("Pulling image: {}...", image);

    let options = CreateImageOptions {
        from_image: Some(image.to_string()),
        ..Default::default()
    };

    let mut stream = docker.create_image(Some(options), None, None);

    while let Some(result) = stream.next().await {
        match result {
            Ok(info) => {
                if let Some(status) = info.status {
                    print!("{}", status);
                    if let Some(progress_detail) = info.progress_detail
                        && let Some(current) = progress_detail.current
                    {
                        print!(" {}", current);
                    }
                    println!();
                }
            }
            Err(e) => {
                eprintln!("Pull error: {}", e);
                return Err(e).context(format!("Failed to pull image {}", image));
            }
        }
    }

    println!("Successfully pulled {}", image);
    Ok(())
}

/// Setup the test network with a unique name
async fn setup_network(docker: &Docker, test_name: &str) -> Result<String> {
    let network_name = format!("inapt-e2e-{}", test_name);

    // Try to remove existing network first
    let _ = docker.remove_network(&network_name).await;

    let network_config = NetworkCreateRequest {
        name: network_name.clone(),
        driver: Some("bridge".to_string()),
        ..Default::default()
    };

    docker
        .create_network(network_config)
        .await
        .context("Failed to create Docker network")?;

    // Wait a moment for the network to be fully ready
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Debug: verify network was created
    let network_info = docker.inspect_network(&network_name, None).await?;
    println!(
        "Created network {} with ID {:?}",
        network_name, network_info.id
    );

    // Return the network name for DNS resolution (not the ID)
    Ok(network_name)
}

/// Start the inapt container
async fn start_inapt_container(
    docker: &Docker,
    network_name: &str,
    test_name: &str,
    repository: &str,
    github_extra: &str,
    private_key_path: &Path,
) -> Result<(String, TempDir)> {
    let project_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let public_key_path = project_root.join("resources/public-key.pem");
    let rsa_private_key_path = project_root.join("resources/test-rsa-private-key.pem");

    let github_token = std::env::var("GITHUB_TOKEN").ok();
    let config_content =
        e2e_config::create_test_config(3000, repository, github_extra, github_token.as_deref());

    // Create a temp directory for the config
    let temp_dir = tempfile::Builder::new()
        .prefix("inapt-e2e-config-")
        .tempdir()?;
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

    let host_config = HostConfig {
        binds: Some(vec![
            format!("{}:/app/config.toml:ro", config_path.to_string_lossy()),
            format!(
                "{}:/app/private-key.pem:ro",
                private_key_path.to_string_lossy()
            ),
            format!(
                "{}:/app/public-key.pem:ro",
                public_key_path.to_string_lossy()
            ),
            format!(
                "{}:/app/rsa-private-key.pem:ro",
                rsa_private_key_path.to_string_lossy()
            ),
        ]),
        network_mode: Some(network_name.to_string()),
        ..Default::default()
    };

    let config = ContainerCreateBody {
        image: Some(inapt_image(test_name)),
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

    // Wait for the server to be ready
    tokio::time::sleep(Duration::from_secs(5)).await;

    Ok((container.id, temp_dir))
}

/// Run apt-get update in a Debian container and verify it works
async fn run_apt_client_test(
    docker: &Docker,
    network_name: &str,
    inapt_hostname: &str,
    test_name: &str,
    extra_checks: &str,
    public_key_path: &Path,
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
echo "deb [signed-by=/etc/apt/keyrings/inapt.asc] http://{}:3000 stable main" > /etc/apt/sources.list.d/inapt.list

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
        inapt_hostname, extra_checks
    );

    let config = ContainerCreateBody {
        image: Some(DEBIAN_IMAGE.to_string()),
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
    let mut wait_stream = docker.wait_container(
        &container.id,
        Some(WaitContainerOptions {
            condition: "not-running".to_string(),
        }),
    );

    let mut exit_code: Option<i64> = None;
    while let Some(result) = wait_stream.next().await {
        match result {
            Ok(response) => exit_code = Some(response.status_code),
            Err(bollard::errors::Error::DockerContainerWaitError { code, .. }) => {
                exit_code = Some(code);
            }
            Err(e) => eprintln!("Wait error: {}", e),
        }
    }

    // Get logs
    let log_options = LogsOptions {
        stdout: true,
        stderr: true,
        ..Default::default()
    };

    let mut logs_stream = docker.logs(&container.id, Some(log_options));
    let mut logs = String::new();

    while let Some(result) = logs_stream.next().await {
        match result {
            Ok(output) => {
                logs.push_str(&output.to_string());
            }
            Err(e) => {
                eprintln!("Log error: {}", e);
            }
        }
    }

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

    let reached = format!("http://{}:3000 stable InRelease", inapt_hostname);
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

/// Cleanup test resources
async fn cleanup(docker: &Docker, inapt_container_id: Option<&str>, test_name: &str) -> Result<()> {
    if let Some(container_id) = inapt_container_id {
        let _ = docker
            .remove_container(
                container_id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await;
    }

    // Also try to remove by name
    let server_name = format!("inapt-e2e-server-{}", test_name);
    let _ = docker
        .remove_container(
            &server_name,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await;

    let client_name = format!("inapt-e2e-client-{}", test_name);
    let _ = docker
        .remove_container(
            &client_name,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await;

    let _ = docker
        .remove_network(&format!("inapt-e2e-{}", test_name))
        .await;

    match docker
        .remove_image(&inapt_image(test_name), None::<RemoveImageOptions>, None)
        .await
    {
        Ok(_)
        | Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => Ok(()),
        Err(err) => Err(err).context("Failed to remove inapt image"),
    }
}

#[tokio::test]
async fn test_apt_get_update_against_inapt_repository() {
    let docker = Docker::connect_with_local_defaults().expect("Failed to connect to Docker");
    let test_name = &format!("apt-update-{}", std::process::id());

    let mut inapt_container_id: Option<String> = None;
    let mut config_dir: Option<TempDir> = None;

    // Cleanup runs on any returned error
    let result = async {
        // Build the inapt image and pull Debian image
        build_inapt_image(&docker, test_name).await?;
        pull_image(&docker, DEBIAN_IMAGE).await?;

        // Setup network
        let net_id = setup_network(&docker, test_name).await?;

        // Start inapt container
        let server_hostname = format!("inapt-e2e-server-{}", test_name);
        let resources = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources");
        let (container_id, dir) = start_inapt_container(
            &docker,
            &net_id,
            test_name,
            "jdrouet/inapt",
            "",
            &resources.join("private-key.pem"),
        )
        .await?;
        config_dir = Some(dir);
        inapt_container_id = Some(container_id.clone());

        println!("Waiting for inapt to sync packages from GitHub...");
        wait_for_log(&docker, &container_id, "apt synchro completed").await?;

        // Run the APT client test
        run_apt_client_test(
            &docker,
            &net_id,
            &server_hostname,
            test_name,
            "",
            &resources.join("public-key.pem"),
        )
        .await?;

        Ok::<(), anyhow::Error>(())
    }
    .await;

    // Cleanup
    let cleanup_result = cleanup(&docker, inapt_container_id.as_deref(), test_name).await;
    // The container bind-mounts this dir, so remove it only after cleanup
    drop(config_dir);

    // Propagate error after cleanup
    result.and(cleanup_result).expect("E2E test failed");
}

#[tokio::test]
async fn test_apt_get_update_with_by_hash() {
    let docker = Docker::connect_with_local_defaults().expect("Failed to connect to Docker");
    let test_name = &format!("by-hash-{}", std::process::id());

    let mut inapt_container_id: Option<String> = None;
    let mut config_dir: Option<TempDir> = None;

    let result = async {
        // Build the inapt image and pull Debian image
        build_inapt_image(&docker, test_name).await?;
        pull_image(&docker, DEBIAN_IMAGE).await?;

        // Setup network
        let net_id = setup_network(&docker, test_name).await?;

        // Start inapt container
        let server_hostname = format!("inapt-e2e-server-{}", test_name);
        let private_key = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/private-key.pem");
        let (container_id, dir) = start_inapt_container(
            &docker,
            &net_id,
            test_name,
            "jdrouet/inapt",
            "",
            &private_key,
        )
        .await?;
        config_dir = Some(dir);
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
        let log_options = LogsOptions {
            stdout: true,
            stderr: true,
            ..Default::default()
        };
        let mut logs_stream = docker.logs(&container_id, Some(log_options));
        let mut logs = String::new();
        while let Some(result) = logs_stream.next().await {
            if let Ok(output) = result {
                logs.push_str(&output.to_string());
            }
        }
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
    }
    .await;

    let cleanup_result = cleanup(&docker, inapt_container_id.as_deref(), test_name).await;
    drop(config_dir);

    result.and(cleanup_result).expect("E2E by-hash test failed");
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

# Extract a SHA256 hash from the Release file and try to fetch via by-hash
echo "Testing by-hash endpoint..."
SHA256_HASH=$(echo "$RELEASE_CONTENT" | grep -A100 "SHA256:" | grep "main/binary-" | head -1 | awk '{{print $1}}')
ARCH=$(echo "$RELEASE_CONTENT" | grep -A100 "SHA256:" | grep "main/binary-" | head -1 | sed 's/.*binary-\([^/]*\).*/\1/')

if [ -n "$SHA256_HASH" ] && [ -n "$ARCH" ]; then
    echo "Found hash: $SHA256_HASH for architecture: $ARCH"
    BY_HASH_URL="http://{}:3000/dists/stable/main/binary-$ARCH/by-hash/SHA256/$SHA256_HASH"
    echo "Fetching: $BY_HASH_URL"

    HTTP_CODE=$(curl -s -o /dev/null -w "%{{http_code}}" "$BY_HASH_URL")
    if [ "$HTTP_CODE" = "200" ]; then
        echo "SUCCESS: by-hash endpoint returned 200!"
    else
        echo "FAILURE: by-hash endpoint returned $HTTP_CODE"
        exit 1
    fi
else
    echo "No SHA256 hashes found in Release file (repository might be empty)"
fi

TRANSLATION_HASH=$(echo "$RELEASE_CONTENT" | sed -n '/^SHA256:/,/^[^ ]/p' | grep " main/i18n/Translation-en$" | head -1 | awk '{{print $1}}')
if [ -n "$TRANSLATION_HASH" ]; then
    echo "Found Translation-en hash: $TRANSLATION_HASH"
    TRANSLATION_URL="http://{}:3000/dists/stable/main/i18n/by-hash/SHA256/$TRANSLATION_HASH"
    HTTP_CODE=$(curl -s -o /tmp/translation-en -w "%{{http_code}}" "$TRANSLATION_URL")
    if [ "$HTTP_CODE" != "200" ]; then
        echo "FAILURE: Translation-en by-hash endpoint returned $HTTP_CODE"
        exit 1
    fi
    ACTUAL_HASH=$(sha256sum /tmp/translation-en | awk '{{print $1}}')
    if [ "$ACTUAL_HASH" != "$TRANSLATION_HASH" ]; then
        echo "FAILURE: Translation-en by-hash body hashes to $ACTUAL_HASH, Release lists $TRANSLATION_HASH"
        exit 1
    fi
    echo "SUCCESS: Translation-en by-hash endpoint returned matching content!"
else
    echo "No Translation-en entry found in Release file (repository might be empty)"
fi

echo "=== By-hash verification test completed ==="
"#,
        inapt_hostname,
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
    let mut wait_stream = docker.wait_container(
        &container.id,
        Some(WaitContainerOptions {
            condition: "not-running".to_string(),
        }),
    );

    let mut exit_code: Option<i64> = None;
    while let Some(result) = wait_stream.next().await {
        match result {
            Ok(response) => exit_code = Some(response.status_code),
            Err(bollard::errors::Error::DockerContainerWaitError { code, .. }) => {
                exit_code = Some(code);
            }
            Err(e) => eprintln!("Wait error: {}", e),
        }
    }

    // Get logs
    let log_options = LogsOptions {
        stdout: true,
        stderr: true,
        ..Default::default()
    };

    let mut logs_stream = docker.logs(&container.id, Some(log_options));
    let mut logs = String::new();

    while let Some(result) = logs_stream.next().await {
        if let Ok(output) = result {
            logs.push_str(&output.to_string());
        }
    }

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

    Ok(())
}

/// Poll the container logs until `needle` appears, failing with the latest logs on timeout.
async fn wait_for_log(docker: &Docker, container_id: &str, needle: &str) -> Result<()> {
    let mut logs = String::new();
    let poll = async {
        loop {
            let mut stream = docker.logs(
                container_id,
                Some(LogsOptions {
                    stdout: true,
                    stderr: true,
                    ..Default::default()
                }),
            );
            logs.clear();
            while let Some(Ok(output)) = stream.next().await {
                logs.push_str(&output.to_string());
            }
            if logs.contains(needle) {
                return;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    };
    if tokio::time::timeout(Duration::from_secs(90), poll)
        .await
        .is_err()
    {
        bail!(
            "timed out waiting for {:?} in server logs:\n{}",
            needle,
            logs
        );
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

#[tokio::test]
async fn test_apt_get_update_against_fresh_install_with_failing_repository() {
    let docker = Docker::connect_with_local_defaults().expect("Failed to connect to Docker");
    let test_name = &format!("fresh-failing-{}", std::process::id());

    let mut inapt_container_id: Option<String> = None;
    let mut config_dir: Option<TempDir> = None;

    let result = async {
        build_inapt_image(&docker, test_name).await?;
        pull_image(&docker, DEBIAN_IMAGE).await?;

        let net_id = setup_network(&docker, test_name).await?;

        let keys = tempfile::tempdir()?;
        let (public_key, private_key) = generate_key(keys.path())?;

        let server_hostname = format!("inapt-e2e-server-{}", test_name);
        let (container_id, dir) = start_inapt_container(
            &docker,
            &net_id,
            test_name,
            "does-not/exist",
            "timeout = 10\nmax_retry = 0",
            &private_key,
        )
        .await?;
        config_dir = Some(dir);
        inapt_container_id = Some(container_id.clone());

        wait_for_log(&docker, &container_id, "apt synchro failed").await?;

        let checks = empty_release_checks(&server_hostname);
        run_apt_client_test(
            &docker,
            &net_id,
            &server_hostname,
            test_name,
            &checks,
            &public_key,
        )
        .await?;

        Ok::<(), anyhow::Error>(())
    }
    .await;

    let cleanup_result = cleanup(&docker, inapt_container_id.as_deref(), test_name).await;
    drop(config_dir);

    result
        .and(cleanup_result)
        .expect("E2E fresh-install test failed");
}
