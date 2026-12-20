//! `agent.toml` and the file locations (`agent.md`, "Files").

use std::env;
use std::path::{Path, PathBuf};

use crate::actions::Error;

/// File locations shared by the commands and their units of work.
pub struct Context {
    pub state_directory: Box<Path>,
    pub runtime_directory: Box<Path>,
}

impl Context {
    pub fn new(state_directory: PathBuf, runtime_directory: PathBuf) -> Self {
        Self {
            state_directory: state_directory.into(),
            runtime_directory: runtime_directory.into(),
        }
    }

    pub fn from_env() -> Result<Self, Error> {
        let state = location("XDG_STATE_HOME")
            .or_else(|| location("HOME").map(|home| home.join(".local/state")))
            .ok_or(Error::MissingHome)?
            .join("pqp");
        let runtime = location("XDG_RUNTIME_DIR")
            .map(|directory| directory.join("pqp"))
            .unwrap_or_else(|| state.join("run"));
        Ok(Self::new(state, runtime))
    }

    /// `$XDG_STATE_HOME/pqp/node.key`.
    pub fn node_key_path(&self) -> PathBuf {
        self.state_directory.join("node.key")
    }
}

fn location(variable: &str) -> Option<PathBuf> {
    env::var_os(variable)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}
