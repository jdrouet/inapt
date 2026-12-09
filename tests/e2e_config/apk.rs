/// Create a test configuration for inapt
pub fn create_test_config(inapt_port: u16) -> String {
    format!(
        r#"[core]
# Small upstream project publishing unsigned nfpm-built .apk assets.
repositories = ["goreleaser/example"]

[github]
base_url = "https://api.github.com"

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
        inapt_port
    )
}
