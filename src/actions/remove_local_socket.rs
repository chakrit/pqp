use super::BoundSocket;
use super::directory::{Access, Directory};
use crate::config::Context;
use crate::control::Endpoint;
use rustix::process::geteuid;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};

pub(super) struct SocketFile {
    endpoint: Endpoint,
    device: u64,
    inode: u64,
}

impl SocketFile {
    pub(super) fn inspect(context: &Context, endpoint: Endpoint) -> io::Result<Self> {
        let path = context.runtime_directory.join(endpoint.filename());
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != geteuid().as_raw()
            || metadata.nlink() != 1
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            endpoint,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    pub(super) fn remove(&self, context: &Context) -> io::Result<()> {
        let directory = Directory::open(&context.runtime_directory, Access::Existing)
            .map_err(io::Error::other)?;
        let current = Self::inspect(context, self.endpoint)?;
        if current.device != self.device || current.inode != self.inode {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        directory
            .remove(self.endpoint.filename())
            .map_err(io::Error::other)
    }
}

pub struct RemoveLocalSocket<'a> {
    pub socket: &'a BoundSocket,
}

impl RemoveLocalSocket<'_> {
    pub fn run(&self, context: &Context) -> io::Result<()> {
        self.socket.file.remove(context)
    }
}
