//! Docker helpers shared by the e2e suites.
//! It has no `main.rs`, so cargo does not build it as its own test target.

use anyhow::{Context, Result, bail};
use bollard::models::NetworkCreateRequest;
use bollard::query_parameters::{
    BuildImageOptions, CreateImageOptions, LogsOptions, RemoveContainerOptions, RemoveImageOptions,
    WaitContainerOptions,
};
use bollard::{Docker, body_full};
use bytes::Bytes;
use futures::StreamExt;
use std::time::Duration;
use walkdir::WalkDir;

/// Per-test image tag, so concurrent tests and runs never build or remove the same tag.
pub fn inapt_image(test_name: &str) -> String {
    format!("inapt-e2e-test:{test_name}")
}

/// Build the inapt Docker image from the project's Dockerfile
pub async fn build_inapt_image(docker: &Docker, test_name: &str) -> Result<()> {
    println!("Building inapt Docker image...");

    let mut tar_builder = tar::Builder::new(Vec::new());

    let project_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    let dockerfile_content = std::fs::read(project_root.join("tests/e2e.dockerfile"))
        .context("Failed to read e2e.dockerfile")?;
    let mut header = tar::Header::new_gnu();
    header.set_path("Dockerfile")?;
    header.set_size(dockerfile_content.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar_builder.append(&header, dockerfile_content.as_slice())?;

    add_file_to_tar(&mut tar_builder, project_root, "Cargo.toml")?;
    add_file_to_tar(&mut tar_builder, project_root, "Cargo.lock")?;

    add_dir_to_tar(&mut tar_builder, project_root, "src")?;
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
            Err(err) => {
                eprintln!("Build stream error: {}", err);
                return Err(err).context("Docker build stream error");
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
pub async fn pull_image(docker: &Docker, image: &str) -> Result<()> {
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
            Err(err) => {
                eprintln!("Pull error: {}", err);
                return Err(err).context(format!("Failed to pull image {}", image));
            }
        }
    }

    println!("Successfully pulled {}", image);
    Ok(())
}

/// Setup the test network with a unique name
pub async fn setup_network(docker: &Docker, test_name: &str) -> Result<String> {
    let network_name = format!("inapt-e2e-{}", test_name);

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

    let network_info = docker.inspect_network(&network_name, None).await?;
    println!(
        "Created network {} with ID {:?}",
        network_name, network_info.id
    );

    // Return the network name for DNS resolution, not the ID
    Ok(network_name)
}

/// Ends an e2e test. A cleanup error is printed before a body panic resumes, so the panic does not hide it.
#[track_caller]
pub fn finish_test(result: std::thread::Result<Result<()>>, cleanup_result: Result<()>, msg: &str) {
    let result = result.unwrap_or_else(|panic| {
        if let Err(err) = &cleanup_result {
            eprintln!("cleanup also failed: {err:?}");
        }
        std::panic::resume_unwind(panic)
    });
    result.and(cleanup_result).expect(msg);
}

/// Cleanup test resources
pub async fn cleanup(
    docker: &Docker,
    inapt_container_id: Option<&str>,
    test_name: &str,
) -> Result<()> {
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

/// Bounds only the client run, which normally takes seconds; leaves wide margin for a loaded host.
const CLIENT_EXIT_TIMEOUT: Duration = Duration::from_secs(600);

/// Waits for the client container to stop. Returns its exit code, or `None` if Docker never reported one.
pub async fn wait_for_exit(docker: &Docker, container_id: &str) -> Result<Option<i64>> {
    let mut stream = docker.wait_container(
        container_id,
        Some(WaitContainerOptions {
            condition: "not-running".to_string(),
        }),
    );
    let wait = async {
        let mut exit_code = None;
        while let Some(result) = stream.next().await {
            match result {
                Ok(response) => exit_code = Some(response.status_code),
                Err(bollard::errors::Error::DockerContainerWaitError { code, .. }) => {
                    exit_code = Some(code);
                }
                Err(e) => eprintln!("Wait error: {}", e),
            }
        }
        exit_code
    };
    match tokio::time::timeout(CLIENT_EXIT_TIMEOUT, wait).await {
        Ok(exit_code) => Ok(exit_code),
        Err(_) => bail!(
            "client container timed out after {}s without exiting",
            CLIENT_EXIT_TIMEOUT.as_secs()
        ),
    }
}

/// Poll the container logs until `needle` appears, failing with the latest logs on timeout.
pub async fn wait_for_log(docker: &Docker, container_id: &str, needle: &str) -> Result<()> {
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
            tokio::time::sleep(Duration::from_millis(250)).await;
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
