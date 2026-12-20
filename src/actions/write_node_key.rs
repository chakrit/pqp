//! Creates the node key file (`shipped-algorithms.md`, "`node.key`").

use std::fs::Permissions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;

use tempfile::NamedTempFile;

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
        let io_error = |source| Error::Io {
            path: path.clone(),
            source,
        };

        let mut file = NamedTempFile::new_in(&context.state_directory).map_err(io_error)?;
        file.as_file()
            .set_permissions(Permissions::from_mode(MODE))
            .map_err(io_error)?;
        file.write_all(self.node_key.as_bytes()).map_err(io_error)?;
        file.as_file().sync_all().map_err(io_error)?;

        file.persist_noclobber(&path)
            .map(|_| ())
            .map_err(|error| error.error)
            .map_err(|source| match source.kind() {
                ErrorKind::AlreadyExists => Error::NodeKeyExists(path.clone()),
                _ => io_error(source),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shipped::{NodeKey, SignAlgorithm};
    use std::fs;
    use zeroize::Zeroizing;

    fn context_in(temporary: &tempfile::TempDir) -> Context {
        let directory = temporary
            .path()
            .canonicalize()
            .expect("canonical temporary directory");
        fs::set_permissions(&directory, Permissions::from_mode(0o700))
            .expect("restrict state directory");

        Context {
            state_directory: directory.into(),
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
        let directory_mode = fs::metadata(&context.state_directory)
            .expect("state directory metadata")
            .permissions()
            .mode();
        assert_eq!(directory_mode & 0o7777, 0o700);

        let unit = WriteNodeKey {
            node_key: serialized(),
        };

        unit.run(&context).expect("write");

        let path = context.state_directory.join("node.key");
        assert!(path.is_file());
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        let stored = Zeroizing::new(fs::read(&path).expect("read"));
        assert!(stored.as_slice() == unit.node_key.as_bytes());
    }

    #[test]
    fn never_overwrites_an_existing_node_key() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let context = context_in(&temporary);
        let path = context.state_directory.join("node.key");
        fs::write(&path, b"existing").expect("write the existing file");
        let unit = WriteNodeKey {
            node_key: serialized(),
        };

        let written = unit.run(&context);

        assert!(matches!(written, Err(Error::NodeKeyExists(found)) if found == path));
        let stored = Zeroizing::new(fs::read(&path).expect("read"));
        assert!(stored.as_slice() == b"existing");
    }
}
