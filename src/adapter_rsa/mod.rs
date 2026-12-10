use std::{
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::Context;
use rsa::PrivateKey;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use rsa::pkcs8::EncodePublicKey;

mod signer;

/// Removes the given files and returns `err`, noting any removal that failed.
fn remove_files(paths: &[&Path], err: anyhow::Error) -> anyhow::Error {
    paths
        .iter()
        .fold(err, |err, path| match std::fs::remove_file(path) {
            Ok(()) => err,
            Err(remove_err) => err.context(format!(
                "cleanup of {} also failed: {remove_err}",
                path.display()
            )),
        })
}

fn write_key_file<W: Write>(
    mut output: W,
    sync: impl FnOnce(&W) -> std::io::Result<()>,
    path: &Path,
    what: &str,
    content: &[u8],
) -> anyhow::Result<()> {
    let written = output
        .write_all(content)
        .and_then(|()| output.flush())
        // Dropping a File ignores close errors; sync_all surfaces write-back errors before the drop.
        .and_then(|()| sync(&output))
        .with_context(|| format!("unable to write {what} file {}", path.display()));
    drop(output);
    // A partial key would block the next start.
    written.map_err(|err| remove_files(&[path], err))
}

/// Makes the key files' directory entries durable; syncing a file covers only its contents.
#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    // `key.pem` has an empty parent, which `File::open` rejects.
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[derive(serde::Deserialize)]
pub struct Config {
    private_key_path: PathBuf,
    #[serde(default = "default_key_name")]
    key_name: String,
}

fn default_key_name() -> String {
    "inapt.rsa.pub".to_string()
}

impl Config {
    fn generate_private_key(
        &self,
        sync_dir: impl Fn(&Path) -> std::io::Result<()>,
    ) -> anyhow::Result<()> {
        let public_key_path = self.private_key_path.with_added_extension("pub");
        if public_key_path.exists() {
            anyhow::bail!(
                "public key file {} already exists; move or delete it to let inapt generate a new key pair",
                public_key_path.display()
            );
        }

        let mut rng = getrandom::SysRng;
        let private_key =
            PrivateKey::new(&mut rng, 4096).context("unable to generate RSA private key")?;

        let pem = private_key
            .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .context("unable to encode RSA private key as PEM")?;
        let public_pem = private_key
            .to_public_key()
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .context("unable to encode RSA public key as PEM")?;

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // Owner-only: the key signs the repository. umask can only clear bits, so the file is at most 0600.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let output = options.open(&self.private_key_path).with_context(|| {
            format!(
                "unable to create RSA private key file {}",
                self.private_key_path.display()
            )
        })?;
        write_key_file(
            output,
            std::fs::File::sync_all,
            &self.private_key_path,
            "RSA private key",
            pem.as_bytes(),
        )?;

        let sync_keys = || {
            sync_dir(&self.private_key_path).with_context(|| {
                format!(
                    "unable to sync the directory holding {}",
                    self.private_key_path.display()
                )
            })
        };
        sync_keys().map_err(|err| remove_files(&[&self.private_key_path], err))?;

        let public_file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&public_key_path)
        {
            Ok(file) => file,
            Err(err) => {
                let err = anyhow::Error::new(err).context(format!(
                    "unable to create RSA public key file {}",
                    public_key_path.display()
                ));
                return Err(remove_files(&[&self.private_key_path], err));
            }
        };
        write_key_file(
            public_file,
            std::fs::File::sync_all,
            &public_key_path,
            "RSA public key",
            public_pem.as_bytes(),
        )
        .map_err(|err| remove_files(&[&self.private_key_path], err))?;
        sync_keys()
            .map_err(|err| remove_files(&[&self.private_key_path, &public_key_path], err))?;

        tracing::info!(path = %public_key_path.display(), "generated RSA public key");

        Ok(())
    }

    pub fn build(self) -> anyhow::Result<RsaClient> {
        if !self.private_key_path.exists() {
            self.generate_private_key(sync_parent_dir)?;
        }

        let pem = std::fs::read_to_string(&self.private_key_path)
            .context("unable to read RSA private key file")?;

        let private_key =
            PrivateKey::from_pkcs1_pem(&pem).context("unable to parse RSA private key from PEM")?;

        Ok(RsaClient {
            private_key,
            key_name: self.key_name,
        })
    }
}

#[derive(Clone)]
pub struct RsaClient {
    private_key: PrivateKey,
    key_name: String,
}

#[cfg(test)]
mod tests {
    use rsa::pkcs1v15::VerifyingKey;
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::Verifier;
    use sha2::Sha256;

    use super::Config;
    use crate::domain::prelude::RsaSigner;

    #[test]
    fn should_generate_key_and_build_when_file_missing() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("test-key.pem");
        let pub_path = dir.path().join("test-key.pem.pub");

        let config = Config {
            private_key_path: key_path.clone(),
            key_name: "test.rsa.pub".to_string(),
        };

        let client = config.build().unwrap();
        assert!(pub_path.exists(), "public key file should exist");
        let pem = std::fs::read_to_string(&pub_path).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        let public_key = rsa::PublicKey::from_public_key_pem(&pem).unwrap();
        let data = b"hello APKINDEX";
        let signature_bytes = client.sign(data).unwrap();
        let signature = rsa::pkcs1v15::Signature::try_from(signature_bytes.as_slice()).unwrap();
        VerifyingKey::<Sha256>::new(public_key)
            .verify(data, &signature)
            .unwrap();
        assert!(key_path.exists());
        assert_eq!(client.key_name, "test.rsa.pub");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let control_path = dir.path().join("control");
            std::fs::File::create(&control_path).unwrap();
            let mode = |path: &std::path::Path| {
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777
            };
            assert_eq!(mode(&key_path), 0o600);
            assert_eq!(mode(&pub_path), mode(&control_path));
        }
    }

    #[test]
    fn should_fail_without_touching_public_key_when_public_key_exists() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("test-key.pem");
        let pub_path = dir.path().join("test-key.pem.pub");
        std::fs::write(&pub_path, b"sentinel").unwrap();

        let config = Config {
            private_key_path: key_path.clone(),
            key_name: "test.rsa.pub".to_string(),
        };

        let Err(err) = config.build() else {
            panic!("build should fail when the public key file exists");
        };
        assert!(format!("{err:#}").contains("already exists"));
        assert_eq!(std::fs::read(&pub_path).unwrap(), b"sentinel");
        assert!(!key_path.exists());
    }

    struct FailingWriter {
        fail_write: bool,
    }

    impl std::io::Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.fail_write {
                Err(std::io::Error::other("write failed"))
            } else {
                Ok(buf.len())
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("flush failed"))
        }
    }

    #[test]
    fn should_remove_private_key_when_write_or_flush_fails() {
        for fail_write in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let key_path = dir.path().join("key.pem");
            std::fs::write(&key_path, b"placeholder").unwrap();

            let err = super::write_key_file(
                FailingWriter { fail_write },
                |_| Ok(()),
                &key_path,
                "RSA private key",
                b"partial",
            )
            .unwrap_err();

            assert!(format!("{err:#}").contains(&key_path.display().to_string()));
            assert!(!key_path.exists(), "fail_write={fail_write}");
        }
    }

    #[test]
    fn should_remove_key_files_when_directory_sync_fails() {
        for failing_call in [1, 2] {
            let dir = tempfile::tempdir().unwrap();
            let key_path = dir.path().join("key.pem");
            let calls = std::cell::Cell::new(0);
            let config = Config {
                private_key_path: key_path.clone(),
                key_name: "test.rsa.pub".to_string(),
            };

            let err = config
                .generate_private_key(|_| {
                    calls.set(calls.get() + 1);
                    let public_exists = key_path.with_added_extension("pub").exists();
                    assert!(key_path.exists());
                    assert_eq!(public_exists, calls.get() == 2, "call {}", calls.get());
                    if calls.get() == failing_call {
                        Err(std::io::Error::other("dir sync failed"))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();

            let message = format!("{err:#}");
            let expected = format!(
                "unable to sync the directory holding {}",
                key_path.display()
            );
            assert!(
                message.contains(&expected),
                "call {failing_call}: {message}"
            );
            assert!(message.contains("dir sync failed"), "call {failing_call}");
            assert!(!key_path.exists(), "call {failing_call}");
            assert!(
                !key_path.with_added_extension("pub").exists(),
                "call {failing_call}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn should_sync_current_directory_for_bare_file_name() {
        super::sync_parent_dir(std::path::Path::new("key.pem")).unwrap();
    }

    #[test]
    fn should_remove_key_file_when_sync_fails() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.pem");
        std::fs::write(&key_path, b"placeholder").unwrap();

        let err = super::write_key_file(
            Vec::<u8>::new(),
            |_| Err(std::io::Error::other("sync failed")),
            &key_path,
            "RSA private key",
            b"key",
        )
        .unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains(&key_path.display().to_string()));
        assert!(message.contains("sync failed"));
        assert!(!key_path.exists());
    }

    #[test]
    fn should_load_existing_key_from_pem() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("existing-key.pem");

        // Generate a key first
        let mut rng = getrandom::SysRng;
        let private_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let pem =
            rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_pem(&private_key, rsa::pkcs1::LineEnding::LF)
                .unwrap();
        std::fs::write(&key_path, pem.as_bytes()).unwrap();
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        #[cfg(unix)]
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let pub_path = dir.path().join("existing-key.pem.pub");

        let config = Config {
            private_key_path: key_path.clone(),
            key_name: "existing.rsa.pub".to_string(),
        };

        let client = config.build().unwrap();
        assert_eq!(client.key_name, "existing.rsa.pub");
        assert!(!pub_path.exists());
        assert_eq!(std::fs::read(&key_path).unwrap(), pem.as_bytes());
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }
}
