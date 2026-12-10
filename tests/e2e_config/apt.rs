/// Create a test configuration for inapt
pub fn create_test_config(
    inapt_port: u16,
    repository: &str,
    core_extra: &str,
    github_extra: &str,
    github_token: Option<&str>,
) -> String {
    // The token goes through the TOML serializer so any character stays valid.
    let token = github_token
        .filter(|t| !t.is_empty())
        .map(|t| format!("token = {}", toml::Value::String(t.to_owned())))
        .unwrap_or_default();
    format!(
        r#"[core]
repositories = ["{}"]
{}

[github]
base_url = "https://api.github.com"
{}
{}

[http_server]
address = "0.0.0.0"
port = {}

[pgp_cipher]
private_key_path = "/app/private-key.pem"

[rsa_signer]
private_key_path = "/app/rsa-private-key.pem"

[sqlite]
path = "/tmp/inapt.db"

[worker]
interval = 3600
"#,
        repository, core_extra, github_extra, token, inapt_port
    )
}
