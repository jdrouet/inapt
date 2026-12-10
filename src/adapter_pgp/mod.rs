use std::{
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::Context;
use sequoia_openpgp::{
    Cert,
    crypto::{KeyPair, Password, mem::Protected},
    parse::Parse,
    policy::StandardPolicy,
};

mod cipher;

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
    #[serde(default)]
    passphrase: Option<String>,
}

impl Config {
    fn generate_private_key(
        &self,
        sync_dir: impl Fn(&Path) -> std::io::Result<()>,
    ) -> anyhow::Result<()> {
        use sequoia_openpgp::{
            cert::CertBuilder,
            serialize::{Serialize, SerializeInto},
            types::KeyFlags,
        };

        let public_key_path = self.private_key_path.with_added_extension("pub");
        if public_key_path.exists() {
            anyhow::bail!(
                "public key file {} already exists; move or delete it to let inapt generate a new key pair",
                public_key_path.display()
            );
        }

        let (cert, _) = CertBuilder::new()
            .set_validity_period(None)
            .add_subkey(
                KeyFlags::empty().set_transport_encryption().set_group_key(),
                None,
                None,
            )
            .add_signing_subkey()
            .add_certification_subkey()
            .add_storage_encryption_subkey()
            .generate()?;

        let encoder = cert.as_tsk().armored();
        // Sized once and never grown: a reallocation would free an un-wiped copy of the key.
        let mut private_armored = Protected::new(encoder.serialized_len());
        let private_len = encoder
            .serialize_into(&mut private_armored)
            .context("unable to serialize PGP private key")?;

        let mut public_armored = Vec::new();
        cert.armored()
            .serialize(&mut public_armored)
            .context("unable to serialize PGP public key")?;

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // Owner-only: the key signs the repository. umask can only clear bits, so the file is at most 0600.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let output = options.open(&self.private_key_path).with_context(|| {
            format!(
                "unable to create PGP private key file {}",
                self.private_key_path.display()
            )
        })?;
        write_key_file(
            output,
            std::fs::File::sync_all,
            &self.private_key_path,
            "PGP private key",
            &private_armored[..private_len],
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
                    "unable to create public key file {}",
                    public_key_path.display()
                ));
                return Err(remove_files(&[&self.private_key_path], err));
            }
        };
        write_key_file(
            public_file,
            std::fs::File::sync_all,
            &public_key_path,
            "public key",
            &public_armored,
        )
        .map_err(|err| remove_files(&[&self.private_key_path], err))?;
        sync_keys()
            .map_err(|err| remove_files(&[&self.private_key_path, &public_key_path], err))?;

        tracing::info!(path = %public_key_path.display(), "generated PGP public key");

        Ok(())
    }

    pub fn build(self) -> anyhow::Result<PGPClient> {
        if !self.private_key_path.exists() {
            self.generate_private_key(sync_parent_dir)?;
        }

        let private_key = Cert::from_file(self.private_key_path)?;

        let policy = StandardPolicy::new();
        let keypair = private_key
            .keys()
            .secret()
            .with_policy(&policy, None)
            .alive()
            .revoked(false)
            .for_signing()
            .secret()
            .next()
            .context("signing key not found")?;

        let mut private_key = keypair.key().clone();
        if private_key.secret().is_encrypted()
            && let Some(password) = self.passphrase
        {
            let password = Password::from(password);
            private_key
                .secret_mut()
                .decrypt_in_place(keypair.key(), &password)
                .context("unable to decrypt private key")?;
        };
        let keypair = private_key
            .into_keypair()
            .context("unable to convert to key pair")?;

        Ok(PGPClient { keypair })
    }
}

#[derive(Clone)]
pub struct PGPClient {
    keypair: KeyPair,
}

#[cfg(test)]
mod tests {
    use sequoia_openpgp::{
        Cert,
        cert::CertBuilder,
        parse::{
            Parse,
            stream::{DetachedVerifierBuilder, MessageLayer, MessageStructure, VerificationHelper},
        },
        policy::StandardPolicy,
        serialize::Serialize,
    };

    use super::Config;
    use crate::domain::prelude::PGPCipher;

    struct Helper<'a> {
        cert: &'a Cert,
    }

    impl VerificationHelper for Helper<'_> {
        fn get_certs(
            &mut self,
            _ids: &[sequoia_openpgp::KeyHandle],
        ) -> sequoia_openpgp::Result<Vec<Cert>> {
            Ok(vec![self.cert.clone()])
        }

        fn check(&mut self, structure: MessageStructure) -> sequoia_openpgp::Result<()> {
            let good = structure.into_iter().any(|layer| {
                matches!(layer, MessageLayer::SignatureGroup { results } if results.iter().any(|r| r.is_ok()))
            });
            if good {
                Ok(())
            } else {
                anyhow::bail!("no valid signature")
            }
        }
    }

    fn config(key_path: &std::path::Path) -> Config {
        Config {
            private_key_path: key_path.to_path_buf(),
            passphrase: None,
        }
    }

    #[test]
    fn should_write_public_key_when_private_key_generated() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.asc");
        let pub_path = dir.path().join("key.asc.pub");

        let Ok(client) = config(&key_path).build() else {
            panic!("build failed");
        };

        assert!(pub_path.exists(), "public key file should exist");
        let content = std::fs::read_to_string(&pub_path).unwrap();
        assert!(content.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        let public = Cert::from_file(&pub_path).unwrap();
        assert!(!public.is_tsk());
        let private = Cert::from_file(&key_path).unwrap();
        assert_eq!(public.fingerprint(), private.fingerprint());

        let body = "Origin: inapt\nSuite: stable\n";
        let sig = client.sign(body).unwrap();
        let policy = StandardPolicy::new();
        let mut verifier = DetachedVerifierBuilder::from_bytes(sig.as_bytes())
            .unwrap()
            .with_policy(&policy, None, Helper { cert: &public })
            .unwrap();
        verifier.verify_bytes(body.as_bytes()).unwrap();
    }

    #[test]
    fn should_not_write_public_key_when_private_key_exists() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.asc");
        let pub_path = dir.path().join("key.asc.pub");
        let (cert, _) = CertBuilder::new()
            .set_validity_period(None)
            .add_signing_subkey()
            .generate()
            .unwrap();
        let mut file = std::fs::File::create(&key_path).unwrap();
        cert.as_tsk().armored().serialize(&mut file).unwrap();
        drop(file);
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        #[cfg(unix)]
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let before = std::fs::read(&key_path).unwrap();

        assert!(config(&key_path).build().is_ok());

        assert!(!pub_path.exists());
        assert_eq!(std::fs::read(&key_path).unwrap(), before);
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn should_fail_without_touching_public_key_when_public_key_exists() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.asc");
        let pub_path = dir.path().join("key.asc.pub");
        std::fs::write(&pub_path, b"sentinel").unwrap();

        let result = config(&key_path).build();

        let Err(err) = result else {
            panic!("build should fail when the public key file exists");
        };
        assert!(format!("{err:#}").contains("already exists"));
        assert_eq!(std::fs::read(&pub_path).unwrap(), b"sentinel");
        assert!(!key_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn should_write_private_key_owner_only_and_public_key_as_before() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.asc");
        let pub_path = dir.path().join("key.asc.pub");
        let control_path = dir.path().join("control");

        assert!(config(&key_path).build().is_ok());
        std::fs::File::create(&control_path).unwrap();

        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&key_path), 0o600);
        assert_eq!(mode(&pub_path), mode(&control_path));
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
            let key_path = dir.path().join("key.asc");
            std::fs::write(&key_path, b"placeholder").unwrap();

            let err = super::write_key_file(
                FailingWriter { fail_write },
                |_| Ok(()),
                &key_path,
                "PGP private key",
                b"partial",
            )
            .unwrap_err();

            assert!(format!("{err:#}").contains(&key_path.display().to_string()));
            assert!(!key_path.exists(), "fail_write={fail_write}");
            assert!(config(&key_path).build().is_ok());
            assert!(key_path.exists());
            assert!(key_path.with_added_extension("pub").exists());
        }
    }

    #[test]
    fn should_remove_key_files_when_directory_sync_fails() {
        for failing_call in [1, 2] {
            let dir = tempfile::tempdir().unwrap();
            let key_path = dir.path().join("key.asc");
            let calls = std::cell::Cell::new(0);

            let err = config(&key_path)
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
        let key_path = dir.path().join("key.asc");
        std::fs::write(&key_path, b"placeholder").unwrap();

        let err = super::write_key_file(
            Vec::<u8>::new(),
            |_| Err(std::io::Error::other("sync failed")),
            &key_path,
            "PGP private key",
            b"key",
        )
        .unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains(&key_path.display().to_string()));
        assert!(message.contains("sync failed"));
        assert!(!key_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn should_remove_private_key_when_public_key_cannot_be_created() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("key.asc");
        let pub_path = dir.path().join("key.asc.pub");
        let target = dir.path().join("missing");
        // A dangling symlink passes the exists() pre-check but fails create_new.
        std::os::unix::fs::symlink(&target, &pub_path).unwrap();

        let result = config(&key_path).build();

        assert!(result.is_err());
        assert!(!key_path.exists());
        assert!(std::fs::symlink_metadata(&pub_path).is_ok());
        assert!(!target.exists());
    }
}
