use super::{Error, at};
use crate::config::Context;
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::Path;
use tempfile::NamedTempFile;

pub enum Output {
    Create,
    Signatures,
}

pub struct WriteStatementDraft<'a> {
    pub path: &'a Path,
    pub bytes: &'a [u8],
    pub output: Output,
}

impl WriteStatementDraft<'_> {
    pub fn run(&self, context: &Context) -> Result<(), Error> {
        let invalid = || Error::Invalid(self.path.to_owned());
        let parent = self.path.parent().ok_or_else(invalid)?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let directory = at(parent, parent.canonicalize())?;
        let path = directory.join(self.path.file_name().ok_or_else(invalid)?);
        let state = &context.state_directory;
        let state = match state.canonicalize() {
            Ok(path) => path,
            Err(error) if error.kind() == ErrorKind::NotFound => state.to_path_buf(),
            Err(error) => return at(state, Err(error)),
        };
        if path.starts_with(state) {
            return Err(invalid());
        }

        let mut file = at(&path, NamedTempFile::new_in(&directory))?;
        at(&path, file.write_all(self.bytes))?;
        at(&path, file.as_file().sync_all())?;
        let result = match self.output {
            Output::Create => file.persist_noclobber(&path),
            Output::Signatures => {
                match path.symlink_metadata() {
                    Ok(metadata) if metadata.is_file() => (),
                    Ok(_) => return Err(invalid()),
                    Err(error) if error.kind() == ErrorKind::NotFound => (),
                    Err(error) => return at(&path, Err(error)),
                }
                file.persist(&path)
            }
        };
        at(&path, result.map_err(|error| error.error))?;
        at(
            &directory,
            File::open(&directory).and_then(|file| file.sync_all()),
        )
    }
}
