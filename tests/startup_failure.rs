use std::process::{Command, Output};

fn run_with_config(path: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_inapt"))
        .env("CONFIG_PATH", path)
        .env("TRACING_MODE", "console")
        .env("TRACING_CONSOLE_COLOR", "false")
        .env_remove("TRACING_LEVEL")
        .output()
        .expect("binary should run")
}

#[test]
fn failed_startup_is_logged_through_tracing() {
    let output = run_with_config("/nonexistent/inapt-config.toml");

    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ERROR") && stdout.contains("startup failed"),
        "stdout was: {stdout}"
    );
}

#[test]
fn failed_startup_does_not_export_config_contents() {
    let token = "ghp_leakcheck0123456789";
    let path = format!("{}/leak_config.toml", env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(
        &path,
        format!("[github]\ntoken = \"{token}\" trailing-garbage\n"),
    )
    .expect("config should be written");

    let output = run_with_config(&path);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(token), "stdout leaked the token: {stdout}");
    assert!(!output.status.success());
    assert!(
        stdout.contains("startup failed") && stdout.contains("invalid config file"),
        "stdout was: {stdout}"
    );
    assert!(stderr.contains("Caused by"), "stderr was: {stderr}");
}
