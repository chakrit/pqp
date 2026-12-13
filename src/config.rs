//! `agent.toml` and the file locations (`agent.md`, "Files").

use std::path::{Path, PathBuf};

/// What every unit of work takes (`crate.md`, "Units of work"): so far only the state
/// directory, `$XDG_STATE_HOME/pqp`.
pub struct Context {
    pub state_directory: Box<Path>,
}

impl Context {
    /// `$XDG_STATE_HOME/pqp/node.key`.
    pub fn node_key_path(&self) -> PathBuf {
        self.state_directory.join("node.key")
    }
}
