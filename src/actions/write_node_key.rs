//! Creates the node key file (`shipped-algorithms.md`, "`node.key`").

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;

use super::Error;
use crate::config::Context;
use crate::shipped::SerializedNodeKey;

/// `node.key` is readable and writable by its owner only.
const MODE: u32 = 0o600;

/// Creates `node.key` in the state directory. An existing file is an error: it is never
/// overwritten.
pub struct WriteNodeKey {
    pub node_key: SerializedNodeKey,
}

impl WriteNodeKey {
    pub fn run(&self, context: &Context) -> Result<(), Error> {
        let path = context.node_key_path();

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(MODE)
            .open(&path)
            .map_err(|source| match source.kind() {
                ErrorKind::AlreadyExists => Error::NodeKeyExists(path.clone()),
                _ => Error::Io {
                    path: path.clone(),
                    source,
                },
            })?;
        file.write_all(self.node_key.as_bytes())
            .map_err(|source| Error::Io { path, source })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shipped::{NodeKey, SignAlgorithm};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn state_directory(temporary: &tempfile::TempDir) -> PathBuf {
        temporary
            .path()
            .canonicalize()
            .expect("canonical temporary directory")
    }

    fn context_in(temporary: &tempfile::TempDir) -> Context {
        Context {
            state_directory: state_directory(temporary).into(),
        }
    }

    fn serialized() -> SerializedNodeKey {
        let node_key = NodeKey::generate(&[SignAlgorithm::Ed25519]).expect("generate");
        node_key.serialize().expect("serialize")
    }

    #[test]
    fn creates_node_key_in_the_state_directory_with_mode_0600() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let context = context_in(&temporary);
        let unit = WriteNodeKey {
            node_key: serialized(),
        };

        unit.run(&context).expect("write");

        let path = state_directory(&temporary).join("node.key");
        assert!(path.is_file());
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        assert_eq!(fs::read(&path).expect("read"), unit.node_key.as_bytes());
    }

    #[test]
    fn never_overwrites_an_existing_node_key() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let context = context_in(&temporary);
        let path = state_directory(&temporary).join("node.key");
        fs::write(&path, b"existing").expect("write the existing file");
        let unit = WriteNodeKey {
            node_key: serialized(),
        };

        let written = unit.run(&context);

        assert!(matches!(written, Err(Error::NodeKeyExists(found)) if found == path));
        assert_eq!(fs::read(&path).expect("read"), b"existing");
    }
}
