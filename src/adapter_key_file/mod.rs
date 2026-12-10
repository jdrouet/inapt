//! Key-file writes shared by the PGP and RSA adapters.

use std::{io::Write, path::Path};

use anyhow::Context;

/// Removes the given files and returns `err`, noting any removal that failed.
pub(crate) fn remove_files(paths: &[&Path], err: anyhow::Error) -> anyhow::Error {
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

pub(crate) fn write_key_file<W: Write>(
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
pub(crate) fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    // `key.pem` has an empty parent, which `File::open` rejects.
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
pub(crate) fn sync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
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
                "private key",
                b"partial",
            )
            .unwrap_err();

            assert!(format!("{err:#}").contains(&key_path.display().to_string()));
            assert!(!key_path.exists(), "fail_write={fail_write}");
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
            "private key",
            b"key",
        )
        .unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains(&key_path.display().to_string()));
        assert!(message.contains("sync failed"));
        assert!(!key_path.exists());
    }
}
