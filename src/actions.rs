//! Every unit of work that changes something outside the process (`crate.md`, "Units of
//! work").

mod append_custody_event;
mod append_fleet_statement;
pub(crate) mod append_record_entry;
mod bind_local_socket;
pub mod call_gpg_agent;
pub mod call_ssh_agent;
mod clear_held_statement;
mod dial_node;
mod directory;
mod hold_fleet_statement;
mod listen_for_nodes;
mod make_state_directories;
mod read_fleet;
mod remove_local_socket;
pub mod start_tool;
pub mod stop_tool;
mod write_anchor;
pub mod write_node_key;
mod write_scratch_file;
mod write_statement_draft;

pub use append_custody_event::{AppendCustodyEvent, read_custody};
pub use append_fleet_statement::AppendFleetStatement;
pub use bind_local_socket::{BindLocalSocket, BoundSocket};
pub use clear_held_statement::ClearHeldStatement;
pub use dial_node::{DialNode, Purpose};
pub use hold_fleet_statement::{Destination, HoldFleetStatement};
pub use listen_for_nodes::{ListenForNodes, Listener, Slot, Slots};
pub use make_state_directories::{MakeStateDirectories, Writer};
pub use read_fleet::{Pair, StoredFleet, read_fleet, read_node_key};
pub use remove_local_socket::RemoveLocalSocket;
pub use write_anchor::WriteAnchor;
pub use write_node_key::WriteNodeKey;
pub use write_scratch_file::{Scratch, WriteScratchFile};
pub use write_statement_draft::{Output, WriteStatementDraft};

use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("set XDG_STATE_HOME or HOME")]
    MissingHome,
    #[error("{} already exists; it is never overwritten", .0.display())]
    NodeKeyExists(PathBuf),
    #[error("{}: invalid or incomplete state", .0.display())]
    Invalid(PathBuf),
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: io::Error },
}

fn at<T, E: Into<io::Error>>(path: &Path, result: Result<T, E>) -> Result<T, Error> {
    result.map_err(|source| Error::Io {
        path: path.to_owned(),
        source: source.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Context;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use tempfile::TempDir;

    fn state() -> (TempDir, Context) {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let root = temporary.path().canonicalize().expect("canonical path");
        fs::set_permissions(&root, Permissions::from_mode(0o700)).expect("private root");
        let context = Context::new(root.join("state/pqp"), root.join("runtime/pqp"));
        (temporary, context)
    }

    #[test]
    fn private_directories_and_stable_exclusive_lock() {
        let (_root, context) = state();
        let writer = MakeStateDirectories.run(&context).expect("lock");
        let lock = context.state_directory.join("lock");
        let other = Context::new(
            context.state_directory.to_path_buf(),
            context.runtime_directory.join("other"),
        );
        assert!(MakeStateDirectories.run(&other).is_err());
        for path in [&context.state_directory, &context.runtime_directory] {
            assert_eq!(
                fs::metadata(path).expect("directory").mode() & 0o7777,
                0o700
            );
        }
        let inode = fs::metadata(&lock).expect("lock").ino();
        drop(writer);
        let _writer = MakeStateDirectories.run(&context).expect("lock again");
        assert_eq!(fs::metadata(&lock).expect("lock").ino(), inode);
    }

    #[test]
    fn rejects_symlinks_loose_modes_and_nonregular_files() {
        let (_root, context) = state();
        let state = &context.state_directory;
        fs::create_dir_all(state).expect("state");
        fs::set_permissions(state, Permissions::from_mode(0o755)).expect("public");
        assert!(MakeStateDirectories.run(&context).is_err());
        assert!(read_fleet(&context).is_err());
        fs::set_permissions(state, Permissions::from_mode(0o700)).expect("private");
        symlink("other", state.join("lock")).expect("lock symlink");
        assert!(MakeStateDirectories.run(&context).is_err());
        symlink("other", state.join("anchor")).expect("anchor symlink");
        assert!(read_fleet(&context).is_err());
        fs::create_dir(state.join("node.key")).expect("directory");
        assert!(read_node_key(&context).is_err());
    }

    #[test]
    fn writer_does_not_recreate_a_missing_log_after_joining() {
        let (_root, context) = state();
        let writer = MakeStateDirectories.run(&context).expect("lock");
        WriteAnchor {
            writer: &writer,
            digest: &format!("sha256:{}", "a".repeat(64)),
        }
        .run(&context)
        .expect("anchor");
        drop(writer);
        let fleet = context.state_directory.join("fleet");
        let archive = context.state_directory.join("archive");
        fs::rename(&fleet, archive).expect("simulate missing log");
        assert!(MakeStateDirectories.run(&context).is_err());
        assert!(!fleet.exists());
    }

    #[test]
    fn anchor_and_log_are_append_only_and_partial_pairs_stop_readers() {
        let (_root, context) = state();
        assert!(read_fleet(&context).expect("missing").anchor.is_none());
        let writer = MakeStateDirectories.run(&context).expect("lock");
        let digest = format!("sha256:{}", "a".repeat(64));
        let anchor = WriteAnchor {
            writer: &writer,
            digest: &digest,
        };
        anchor.run(&context).expect("anchor");
        assert!(anchor.run(&context).is_err());
        let append = AppendFleetStatement {
            writer: &writer,
            serial: 1,
            body: b"body",
            signatures: b"sigs",
        };
        append.run(&context).expect("append");
        assert!(append.run(&context).is_err());
        let fleet = read_fleet(&context).expect("read");
        assert_eq!(fleet.anchor.as_deref(), Some(digest.as_str()));
        assert_eq!(fleet.log.len(), 1);
        assert_eq!(&*fleet.log[0].body, b"body");
        assert_eq!(&*fleet.log[0].signatures, b"sigs");
        let path = context.state_directory.join("fleet/000001.toml");
        fs::remove_file(path).expect("simulate interrupted write");
        assert!(read_fleet(&context).is_err());
    }

    #[test]
    fn held_slot_keeps_first_pair_and_clearing_preserves_fork_evidence() {
        let (_root, context) = state();
        let writer = MakeStateDirectories.run(&context).expect("lock");
        let pair = HoldFleetStatement {
            writer: &writer,
            serial: 2,
            body: b"held",
            signatures: b"sigs",
            destination: Destination::Held,
        };
        pair.run(&context).expect("stage");
        HoldFleetStatement {
            body: b"other",
            ..pair
        }
        .run(&context)
        .expect("retain");
        let fleet = read_fleet(&context).expect("read");
        assert_eq!(&*fleet.held.expect("held").body, b"held");
        HoldFleetStatement {
            destination: Destination::Fork,
            ..pair
        }
        .run(&context)
        .expect("fork");
        ClearHeldStatement { writer: &writer }
            .run(&context)
            .expect("clear");
        let cleared = read_fleet(&context).expect("read cleared");
        assert!(cleared.held.is_none());
        assert_eq!(&*cleared.forks[0].body, b"held");
    }

    #[test]
    fn drafts_cannot_overwrite_or_enter_state_through_a_symlink() {
        let (_root, context) = state();
        let _writer = MakeStateDirectories.run(&context).expect("lock");
        let parent = context.state_directory.parent().expect("parent");
        let path = parent.join("draft.toml");
        let draft = WriteStatementDraft {
            path: &path,
            bytes: b"draft",
            output: Output::Create,
        };
        draft.run(&context).expect("draft");
        assert!(draft.run(&context).is_err());
        symlink(&context.state_directory, parent.join("alias")).expect("alias");
        let target = parent.join("alias/fleet/bad.sigs");
        let invalid = WriteStatementDraft {
            path: &target,
            output: Output::Signatures,
            ..draft
        };
        assert!(invalid.run(&context).is_err());
    }
}
