use std::process::Command;

#[test]
fn failed_startup_is_logged_through_tracing() {
    let output = Command::new(env!("CARGO_BIN_EXE_inapt"))
        .env("CONFIG_PATH", "/nonexistent/inapt-config.toml")
        .env("TRACING_MODE", "console")
        .env("TRACING_CONSOLE_COLOR", "false")
        .env_remove("TRACING_LEVEL")
        .output()
        .expect("binary should run");

    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ERROR") && stdout.contains("startup failed"),
        "stdout was: {stdout}"
    );
}
