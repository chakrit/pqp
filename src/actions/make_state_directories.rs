use super::Error;
use super::directory::{Access, Directory};
use crate::config::Context;
use std::fs::File;
use std::io::ErrorKind;

/// The lifetime of this handle is the exclusive write interval.
pub struct Writer {
    state: Directory,
    fleet: Directory,
    _lock: File,
}

impl Writer {
    pub(super) fn state(&self, context: &Context) -> Result<&Directory, Error> {
        if self.state.path != *context.state_directory {
            return Err(Error::Invalid(context.state_directory.to_path_buf()));
        }
        Ok(&self.state)
    }

    pub(super) fn fleet(&self, context: &Context) -> Result<&Directory, Error> {
        self.state(context)?;
        Ok(&self.fleet)
    }
}

pub struct MakeStateDirectories;

impl MakeStateDirectories {
    pub fn run(&self, context: &Context) -> Result<Writer, Error> {
        let state = Directory::open(&context.state_directory, Access::Create)?;
        let lock = state.lock()?;
        Directory::open(&context.runtime_directory, Access::Create)?;
        let access = match state.read("anchor") {
            Ok(_) => Access::Existing,
            Err(Error::Io { source, .. }) if source.kind() == ErrorKind::NotFound => Access::Create,
            Err(error) => return Err(error),
        };
        let fleet = state.child("fleet", access)?;
        fleet.child("fork", access)?;
        fleet.child("held", access)?;
        Ok(Writer {
            state,
            fleet,
            _lock: lock,
        })
    }
}
