use std::{
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::Context;
use sequoia_openpgp::{
    Cert,
    crypto::{KeyPair, Password},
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

#[derive(serde::Deserialize)]
pub struct Config {
    private_key_path: PathBuf,
    #[serde(default)]
    passphrase: Option<String>,
}

impl Config {
    fn generate_private_key(&self) -> anyhow::Result<()> {
        use sequoia_openpgp::{cert::CertBuilder, serialize::Serialize, types::KeyFlags};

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

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // Owner-only: the key signs the repository. umask can only clear bits, so the file is at most 0600.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut output = options.open(&self.private_key_path).with_context(|| {
            format!(
                "unable to create PGP private key file {}",
                self.private_key_path.display()
            )
        })?;
        cert.as_tsk().armored().serialize(&mut output)?;
        output
            .flush()
            .context("unable to flush private key content")?;

        let mut public_file = match std::fs::OpenOptions::new()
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
        let written = cert
            .armored()
            .serialize(&mut public_file)
            .and_then(|()| public_file.flush().map_err(Into::into))
            .with_context(|| {
                format!(
                    "unable to write public key file {}",
                    public_key_path.display()
                )
            });
        if let Err(err) = written {
            return Err(remove_files(
                &[&public_key_path, &self.private_key_path],
                err,
            ));
        }

        tracing::info!(path = %public_key_path.display(), "generated PGP public key");

        Ok(())
    }

    pub fn build(self) -> anyhow::Result<PGPClient> {
        if !self.private_key_path.exists() {
            self.generate_private_key()?;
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
