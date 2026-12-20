//! Descriptor-relative access to the private state tree (agent.md, "Target state ownership").
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{self, AtFlags, Dir, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use rustix::process::geteuid;

use super::{Error, at};

pub(super) struct Directory {
    pub path: PathBuf,
    pub file: File,
}

#[derive(Clone, Copy)]
pub(super) enum Access {
    Existing,
    Create,
}

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn check(path: &Path, file: &File, mode: u32) -> Result<(), Error> {
    let metadata = at(path, file.metadata())?;
    if metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o7777 != mode {
        return Err(Error::Invalid(path.to_owned()));
    }
    Ok(())
}

impl Directory {
    pub fn open(path: &Path, access: Access) -> Result<Self, Error> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(Error::Invalid(path.to_owned()));
        }
        let mut directory = Self {
            path: PathBuf::from("/"),
            file: at(path, File::open("/"))?,
        };
        for component in path.components() {
            match component {
                Component::RootDir => continue,
                Component::Normal(name) => {
                    directory = directory.descend(Path::new(name), &access)?
                }
                _ => return Err(Error::Invalid(path.to_owned())),
            }
        }
        directory.checked()
    }

    fn checked(self) -> Result<Self, Error> {
        check(&self.path, &self.file, 0o700)?;
        Ok(self)
    }

    fn descend(&self, name: &Path, access: &Access) -> Result<Self, Error> {
        let path = self.path.join(name);
        let open = || fs::openat(&self.file, name, directory_flags(), Mode::empty());
        let fd = match open() {
            Err(Errno::NOENT) if matches!(access, Access::Create) => {
                match fs::mkdirat(&self.file, name, Mode::RWXU) {
                    Ok(()) => self.sync()?,
                    Err(Errno::EXIST) => (),
                    Err(error) => return at(&path, Err(error)),
                }
                at(&path, open())?
            }
            result => at(&path, result)?,
        };
        Ok(Self {
            path,
            file: fd.into(),
        })
    }

    pub fn child(&self, name: &str, access: Access) -> Result<Self, Error> {
        self.descend(Path::new(name), &access)?.checked()
    }

    pub fn entries(&self) -> Result<Vec<String>, Error> {
        let entries = at(&self.path, Dir::read_from(&self.file))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = at(&self.path, entry)?;
            let name = entry
                .file_name()
                .to_str()
                .map_err(|_| Error::Invalid(self.path.clone()))?;
            if !matches!(name, "." | "..") {
                names.push(name.to_owned());
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    pub(super) fn open_file(&self, name: &str, flags: OFlags) -> Result<File, Error> {
        let path = self.path.join(name);
        let flags = flags | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = at(
            &path,
            fs::openat(&self.file, name, flags, Mode::RUSR | Mode::WUSR),
        )?;
        let file = File::from(fd);
        let metadata = at(&path, file.metadata())?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(Error::Invalid(path));
        }
        check(&path, &file, 0o600)?;
        Ok(file)
    }

    pub fn read(&self, name: &str) -> Result<File, Error> {
        self.open_file(name, OFlags::RDONLY)
    }

    pub fn lock(&self) -> Result<File, Error> {
        let file = self.open_file("lock", OFlags::RDWR | OFlags::CREATE)?;
        at(
            &self.path.join("lock"),
            fs::flock(&file, fs::FlockOperation::NonBlockingLockExclusive),
        )?;
        self.sync()?;
        Ok(file)
    }

    pub(super) fn sync(&self) -> Result<(), Error> {
        at(&self.path, self.file.sync_all())
    }

    fn stage(&self, name: &str, bytes: &[u8]) -> Result<String, Error> {
        let temporary = format!(".{name}.pending");
        let path = self.path.join(&temporary);
        let mut file =
            self.open_file(&temporary, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        at(&path, file.write_all(bytes))?;
        at(&path, file.sync_all())?;
        Ok(temporary)
    }

    fn install(&self, temporary: &str, name: &str) -> Result<(), Error> {
        let result = fs::renameat_with(
            &self.file,
            temporary,
            &self.file,
            name,
            RenameFlags::NOREPLACE,
        );
        if let Err(error) = result {
            self.remove(temporary)?;
            return at(&self.path.join(name), Err(error));
        }
        self.sync()
    }

    pub fn publish(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        let temporary = self.stage(name, bytes)?;
        self.install(&temporary, name)
    }

    pub fn pair(&self, stem: &str, body: &[u8], signatures: &[u8]) -> Result<(), Error> {
        let toml = format!("{stem}.toml");
        let sigs = format!("{stem}.sigs");
        for name in [&toml, &sigs] {
            match self.read(name) {
                Ok(_) => return Err(Error::Invalid(self.path.join(name))),
                Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }

        let staged_body = self.stage(&toml, body)?;
        let staged_signatures = self.stage(&sigs, signatures)?;
        self.install(&staged_signatures, &sigs)?;
        self.install(&staged_body, &toml)
    }

    pub fn remove(&self, name: &str) -> Result<(), Error> {
        at(
            &self.path.join(name),
            fs::unlinkat(&self.file, name, AtFlags::empty()),
        )?;
        self.sync()
    }
}
