//! Creates the node key file (`shipped-algorithms.md`, "`node.key`").

use std::io::ErrorKind;

use super::{Error, Writer};
use crate::config::Context;
use crate::shipped::SerializedNodeKey;

pub struct WriteNodeKey<'a> {
    pub writer: &'a Writer,
    pub node_key: SerializedNodeKey,
}

impl WriteNodeKey<'_> {
    pub fn run(&self, context: &Context) -> Result<(), Error> {
        let state = self.writer.state(context)?;
        state
            .publish("node.key", self.node_key.as_bytes())
            .map_err(|error| match error {
                Error::Io { ref source, .. } if source.kind() == ErrorKind::AlreadyExists => {
                    Error::NodeKeyExists(context.node_key_path())
                }
                other => other,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shipped::{NodeKey, SignAlgorithm};
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use zeroize::Zeroizing;

    fn context_in(temporary: &tempfile::TempDir) -> Context {
        let directory = temporary
            .path()
            .canonicalize()
            .expect("canonical temporary directory");
        fs::set_permissions(&directory, Permissions::from_mode(0o700))
            .expect("restrict state directory");

        Context::new(directory.clone(), directory.join("run"))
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

        let writer = super::super::MakeStateDirectories
            .run(&context)
            .expect("lock");
        let unit = WriteNodeKey {
            writer: &writer,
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
        let writer = super::super::MakeStateDirectories
            .run(&context)
            .expect("lock");
        let unit = WriteNodeKey {
            writer: &writer,
            node_key: serialized(),
        };

        let written = unit.run(&context);

        assert!(matches!(written, Err(Error::NodeKeyExists(found)) if found == path));
        let stored = Zeroizing::new(fs::read(&path).expect("read"));
        assert!(stored.as_slice() == b"existing");
    }
}
