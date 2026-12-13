//! Every unit of work that changes something outside the process (`crate.md`, "Units of
//! work").

pub mod write_node_key;

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{} already exists; it is never overwritten", .0.display())]
    NodeKeyExists(PathBuf),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}
