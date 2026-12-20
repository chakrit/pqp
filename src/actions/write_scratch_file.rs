//! Each tool invocation gets a private, short-lived directory under runtime/scratch.
use super::directory::{Access, Directory};
use crate::config::Context;
use rustix::fs::OFlags;
use std::{
    fs::{File, Permissions},
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use tempfile::{Builder, TempDir};

pub struct WriteScratchFile<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
}

pub struct Scratch {
    directory: Directory,
    cleanup: TempDir,
}

impl Scratch {
    pub fn path(&self) -> &Path {
        self.cleanup.path()
    }

    fn check(name: &str) -> io::Result<()> {
        if Path::new(name).file_name().is_some_and(|file| file == name) {
            return Ok(());
        }
        Err(io::ErrorKind::InvalidInput.into())
    }

    pub(crate) fn add(&self, name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
        Self::check(name)?;
        let mut file = self
            .directory
            .open_file(name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)
            .map_err(io::Error::other)?;
        file.write_all(bytes)?;
        Ok(self.path().join(name))
    }

    pub(crate) fn read(&self, name: &str) -> io::Result<File> {
        Self::check(name)?;
        self.directory.read(name).map_err(io::Error::other)
    }
}

impl WriteScratchFile<'_> {
    pub fn run(&self, context: &Context) -> io::Result<Scratch> {
        let root = Directory::open(&context.runtime_directory, Access::Create)
            .and_then(|runtime| runtime.child("scratch", Access::Create))
            .map_err(io::Error::other)?;
        let cleanup = Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(&root.path)?;
        let directory =
            Directory::open(cleanup.path(), Access::Existing).map_err(io::Error::other)?;
        let scratch = Scratch { directory, cleanup };
        scratch.add(self.name, self.bytes)?;
        Ok(scratch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{MetadataExt, symlink},
    };

    #[test]
    fn concurrent_calls_get_private_files_and_independent_cleanup() {
        let tmp = tempfile::tempdir().expect("temporary root");
        let root = tmp.path().canonicalize().expect("canonical path");
        let context = Context::new(root.join("state"), root.join("runtime"));
        let request = WriteScratchFile {
            name: "message",
            bytes: b"\0private\n",
        };
        let first = request.run(&context);
        assert!(first.is_ok());
        let first = first.expect("first operation");
        let second = request.run(&context).expect("second operation");
        assert_ne!(first.path(), second.path());
        let directory = first.path().to_owned();
        assert_eq!(
            directory.parent(),
            Some(root.join("runtime/scratch").as_path())
        );
        assert_eq!(
            fs::metadata(&directory).expect("directory").mode() & 0o777,
            0o700
        );
        let file = directory.join("message");
        assert_eq!(fs::metadata(&file).expect("message").mode() & 0o777, 0o600);
        assert!(fs::read(&file).expect("contents") == request.bytes);
        assert!(
            WriteScratchFile {
                name: "../escape",
                ..request
            }
            .run(&context)
            .is_err()
        );
        drop(first);
        assert!(!directory.exists());
        assert!(second.path().join("message").exists());
        drop(second);
        fs::rename(root.join("runtime/scratch"), root.join("saved")).expect("move scratch");
        symlink(root.join("saved"), root.join("runtime/scratch")).expect("redirect");
        assert!(request.run(&context).is_err());
    }
}
